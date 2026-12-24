//! Container images.

use super::*;

pub(crate) fn container_image_probe_args<'a>(
    runtime: &ContainerRuntime,
    image: &'a str,
) -> [&'a str; 3] {
    match runtime {
        ContainerRuntime::Docker => ["image", "inspect", image],
        ContainerRuntime::Podman => ["image", "exists", image],
    }
}

/// Check only the exact immutable image reference in the local runtime cache. The selected CLI
/// operations are local queries; a cache hit avoids contacting the registry entirely.
pub(crate) fn container_runtime_image_exists(
    binary: &str,
    runtime: &ContainerRuntime,
    image: &str,
) -> Result<bool> {
    let args = container_image_probe_args(runtime, image);
    let runtime_name = match runtime {
        ContainerRuntime::Docker => "Docker",
        ContainerRuntime::Podman => "Podman",
    };
    let mut child = system_command(binary)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("probe local {runtime_name} image cache"))?;
    let stderr = child
        .stderr
        .take()
        .context("container image cache probe stderr was not captured")?;
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        CONTAINER_IMAGE_CACHE_PROBE_TIMEOUT,
        "container image cache probe",
    );
    let stderr_result = join_capture(stderr_capture, "container image cache probe stderr");
    let status = status_result?;
    if stderr_result?.exceeded {
        bail!("container image cache probe error output exceeds its limit")
    }
    Ok(status.success())
}

pub(crate) fn run_container_runtime_command(
    mut command: Command,
    timeout: Duration,
    display_name: &str,
    operation: &str,
) -> Result<String> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("run {display_name} {operation}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container runtime stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("container runtime stderr was not captured")?;
    let stdout_capture = std::thread::spawn(move || {
        drain_bounded(stdout, homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES)
    });
    // Error details are useful for an authorized administrator, but only a small prefix is
    // retained. The rest is still drained to avoid deadlocking a noisy runtime process.
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
    let status_result = wait_for_child_with_timeout(&mut child, timeout, operation);
    let stdout_result = join_capture(stdout_capture, "container runtime stdout");
    let stderr_result = join_capture(stderr_capture, "container runtime stderr");
    let status = status_result?;
    let stdout = stdout_result?;
    let stderr = stderr_result?;
    if stdout.exceeded {
        bail!("{display_name} {operation} output exceeds its limit")
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr.bytes);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!("{display_name} {operation} failed")
        }
        // This response crosses back to an authorized container administrator. Bound it so a
        // malicious image/runtime cannot turn an error into an unbounded helper response.
        let detail: String = detail.chars().take(1024).collect();
        bail!("{display_name} {operation} failed: {detail}")
    }
    String::from_utf8(stdout.bytes)
        .with_context(|| format!("{display_name} {operation} output is not UTF-8"))
}

pub(crate) fn pull_container_image_if_missing(
    binary: &str,
    runtime: &ContainerRuntime,
    display_name: &str,
    image: &str,
) -> Result<String> {
    if container_runtime_image_exists(binary, runtime, image)? {
        return Ok("immutable image digest is already present locally".to_owned());
    }

    let mut command = system_command(binary);
    command.args(["image", "pull", image]);
    run_container_runtime_command(
        command,
        homekhelper_privileged::container_action_timeout(&ContainerAction::PullImage),
        display_name,
        "image pull",
    )
}

pub(crate) const TPM_CREDENTIAL_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn finish_tpm_credential_output(
    output: std::io::Result<zeroize::Zeroizing<Vec<u8>>>,
    status: Result<ExitStatus>,
    max_output: usize,
) -> Result<Vec<u8>> {
    let mut output = output.context("read systemd-creds TPM output")?;
    if output.len() > max_output {
        bail!("systemd-creds TPM output exceeds its size limit")
    }
    if !status?.success() {
        bail!("systemd-creds TPM operation failed")
    }
    Ok(std::mem::take(&mut *output))
}

/// Run only the fixed systemd-creds TPM profile. Plaintext and ciphertext travel through pipes;
/// the daemon supplies no filename, key selector, or command arguments.
pub(crate) fn systemd_creds_tpm(
    operation: &str,
    input: &[u8],
    max_output: usize,
) -> Result<Vec<u8>> {
    systemd_creds_tpm_named(operation, input, max_output, "homekhelper-secret")
}

/// Use the fixed TPM backend while binding the ciphertext to a validated credential name.
/// The name is not a path or command selector; systemd-creds embeds it for authenticated
/// decryption by `LoadCredentialEncrypted=`.
pub(crate) fn systemd_creds_tpm_named(
    operation: &str,
    input: &[u8],
    max_output: usize,
    credential_name: &str,
) -> Result<Vec<u8>> {
    if !matches!(operation, "encrypt" | "decrypt") {
        bail!("unsupported TPM credential operation")
    }
    if credential_name.is_empty()
        || credential_name.len() > 128
        || !credential_name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
    {
        bail!("systemd credential name is invalid")
    }
    if input.len() > homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES {
        bail!("TPM credential input exceeds its size limit")
    }
    let name_argument = format!("--name={credential_name}");
    let mut child = system_command("systemd-creds")
        .args([operation, "--with-key=tpm2"])
        .arg(name_argument)
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed systemd-creds TPM operation")?;
    let mut stdout = child
        .stdout
        .take()
        .context("open systemd-creds TPM output")?;
    let output_reader = std::thread::spawn(move || {
        let mut output = zeroize::Zeroizing::new(Vec::new());
        stdout
            .by_ref()
            .take(max_output as u64 + 1)
            .read_to_end(&mut output)
            .map(|_| output)
    });
    let mut stdin = child.stdin.take().context("open systemd-creds TPM input")?;
    let input_result = stdin.write_all(input);
    drop(stdin);
    if let Err(error) = input_result {
        let _ = child.kill();
        let _ = child.wait();
        let _ = output_reader.join();
        return Err(error).context("write transient TPM credential input");
    }
    let status = wait_for_child_with_timeout(
        &mut child,
        TPM_CREDENTIAL_COMMAND_TIMEOUT,
        "systemd-creds TPM operation",
    );
    let output = output_reader
        .join()
        .map_err(|_| anyhow::anyhow!("systemd-creds TPM output worker panicked"))?;
    finish_tpm_credential_output(output, status, max_output)
}

/// Wait for a fixed privileged provider command without allowing a stuck runtime client to
/// block the helper forever. On timeout the child is killed and reaped before returning.
pub(crate) fn wait_for_child_with_timeout(
    child: &mut Child,
    timeout: Duration,
    operation: &str,
) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("wait for {operation}"))?
        {
            return Ok(status);
        }

        let now = Instant::now();
        if now >= deadline {
            // `kill` can report that the process exited between try_wait and kill. In either
            // case wait() reaps the child; if kill genuinely fails while it is still alive,
            // return that error rather than risk waiting without a deadline.
            if let Err(kill_error) = child.kill()
                && child
                    .try_wait()
                    .with_context(|| format!("check {operation} after timeout"))?
                    .is_none()
            {
                return Err(kill_error).with_context(|| format!("terminate timed-out {operation}"));
            }
            child
                .wait()
                .with_context(|| format!("reap timed-out {operation}"))?;
            bail!(
                "{operation} timed out after {:.3} seconds",
                timeout.as_secs_f64()
            )
        }

        std::thread::sleep(Duration::from_millis(25).min(deadline.saturating_duration_since(now)));
    }
}
