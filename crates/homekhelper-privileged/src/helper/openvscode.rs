//! Openvscode.

use super::*;

/// Network creation is an `ensure` operation at the plugin API. Check through the fixed runtime
/// command first so a retry or another workload in the same stack never fails merely because the
/// named network already exists.
pub(crate) fn openvscode_container_id(id: uuid::Uuid) -> String {
    format!("hk-openvscode-{id}")
}

pub(crate) fn openvscode_network_id(id: uuid::Uuid) -> String {
    format!("hk-openvscode-net-{id}")
}

pub(crate) fn openvscode_network_create_argv(network: &str) -> Vec<OsString> {
    [
        "network".into(),
        "create".into(),
        "--driver".into(),
        "bridge".into(),
        "--internal".into(),
        network.into(),
    ]
    .into()
}

pub(crate) fn checked_openvscode_workspace(
    root: &Path,
    id: uuid::Uuid,
    daemon_uid: u32,
    daemon_gid: u32,
) -> Result<PathBuf> {
    let root_metadata =
        fs::symlink_metadata(root).context("inspect dedicated OpenVSCode workspace root")?;
    if root_metadata.file_type().is_symlink()
        || !root_metadata.is_dir()
        || root_metadata.uid() != daemon_uid
        || root_metadata.gid() != daemon_gid
        || root_metadata.permissions().mode() & 0o777 != 0o700
    {
        bail!("dedicated OpenVSCode workspace root is not a real directory")
    }
    let root = fs::canonicalize(root).context("resolve OpenVSCode workspace root")?;
    let session = root.join(id.to_string());
    let session_metadata =
        fs::symlink_metadata(&session).context("inspect staged OpenVSCode session directory")?;
    if session_metadata.file_type().is_symlink()
        || !session_metadata.is_dir()
        || session_metadata.uid() != daemon_uid
        || session_metadata.gid() != daemon_gid
        || session_metadata.permissions().mode() & 0o777 != 0o700
    {
        bail!("staged OpenVSCode session directory is not private to the daemon identity")
    }
    let workspace = session.join("workspace");
    let metadata =
        fs::symlink_metadata(&workspace).context("inspect staged OpenVSCode workspace")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != daemon_uid
        || metadata.gid() != daemon_gid
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        bail!("staged OpenVSCode workspace is not a real directory")
    }
    let canonical = fs::canonicalize(&workspace).context("resolve staged OpenVSCode workspace")?;
    if canonical != workspace || !canonical.starts_with(&root) {
        bail!("staged OpenVSCode workspace escaped its managed root")
    }
    let entries = fs::read_dir(&canonical)
        .context("list staged OpenVSCode workspace")?
        .collect::<std::io::Result<Vec<_>>>()?;
    if entries.len() != 1 {
        bail!("staged OpenVSCode workspace must contain exactly one file")
    }
    let item_type = entries[0]
        .file_type()
        .context("inspect staged OpenVSCode file")?;
    if !item_type.is_file() {
        bail!("staged OpenVSCode workspace may contain only one regular file")
    }
    let file_metadata = entries[0]
        .metadata()
        .context("inspect staged OpenVSCode file metadata")?;
    if file_metadata.uid() != daemon_uid
        || file_metadata.gid() != daemon_gid
        || file_metadata.permissions().mode() & 0o777 != 0o600
    {
        bail!("staged OpenVSCode file ownership or mode is invalid")
    }
    Ok(canonical)
}

pub(crate) fn openvscode_create_argv(
    container: &str,
    network: &str,
    image: &str,
    workspace: &Path,
    uid: u32,
    gid: u32,
) -> Vec<OsString> {
    [
        "create".into(),
        "--pull".into(),
        "never".into(),
        "--name".into(),
        container.into(),
        "--user".into(),
        format!("{uid}:{gid}").into(),
        "--env".into(),
        "HOME=/tmp/home".into(),
        "--read-only".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges:true".into(),
        "--memory".into(),
        "2g".into(),
        "--pids-limit".into(),
        "256".into(),
        "--network".into(),
        network.into(),
        "--tmpfs".into(),
        "/tmp:rw,nosuid,nodev,size=128m".into(),
        "--mount".into(),
        // Read/write is the container runtime default; the --mount parser rejects `rw` as a
        // bare option (unlike --volume), so omit it explicitly for Docker/Podman compatibility.
        format!("type=bind,src={},dst=/workspace", workspace.display()).into(),
        "--workdir".into(),
        "/workspace".into(),
        image.into(),
    ]
    .into()
}

pub(crate) fn run_openvscode_argv(binary: &str, argv: Vec<OsString>) -> Result<()> {
    run_openvscode_output(binary, argv).map(|_| ())
}

/// Add timing-only diagnostics for the fixed editor lifecycle. Stage names are static and the
/// log deliberately excludes runtime arguments, paths, identities, and subprocess output.
pub(crate) fn run_openvscode_stage(
    binary: &str,
    argv: Vec<OsString>,
    stage: &'static str,
) -> Result<String> {
    let started = std::time::Instant::now();
    let result = run_openvscode_output(binary, argv);
    eprintln!(
        "OpenVSCode runtime stage {stage} outcome={} elapsed_ms={}",
        if result.is_ok() { "success" } else { "error" },
        started.elapsed().as_millis()
    );
    result
}

pub(crate) fn run_openvscode_output(binary: &str, argv: Vec<OsString>) -> Result<String> {
    let mut child = system_command(binary)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run OpenVSCode runtime command via {binary}"))?;
    let stdout = child
        .stdout
        .take()
        .context("OpenVSCode runtime stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("OpenVSCode runtime stderr was not captured")?;
    let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, 4 * 1024));
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 4 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        OPENVSCODE_HELPER_ACTION_TIMEOUT,
        "OpenVSCode runtime command",
    );
    let stdout_result = join_capture(stdout_capture, "OpenVSCode runtime command stdout");
    let stderr_result = join_capture(stderr_capture, "OpenVSCode runtime command");
    let status = status_result?;
    let stdout = stdout_result?;
    let stderr = stderr_result?;
    if stdout.exceeded {
        bail!("OpenVSCode runtime response exceeds its output limit")
    }
    if !status.success() {
        let raw_details = String::from_utf8_lossy(&stderr.bytes);
        let details = redact_openvscode_diagnostic(&raw_details);
        let truncation = if stderr.exceeded { " (truncated)" } else { "" };
        bail!("OpenVSCode runtime command failed with {status}{truncation}: {details}")
    }
    String::from_utf8(stdout.bytes).context("OpenVSCode runtime response is not UTF-8")
}

#[derive(Deserialize)]
pub(crate) struct OpenVsCodeRuntimeNetwork {
    #[serde(rename = "IPAddress")]
    pub(crate) ip_address: String,
}

pub(crate) fn openvscode_container_endpoint(
    binary: &str,
    id: uuid::Uuid,
) -> Result<OpenVsCodeEndpoint> {
    let container_id = openvscode_container_id(id);
    let network = openvscode_network_id(id);
    let inspected_name = run_openvscode_stage(
        binary,
        ["inspect", "--format", "{{.Name}}", &container_id]
            .into_iter()
            .map(OsString::from)
            .collect(),
        "container_inspect_name",
    )?;
    if !openvscode_inspected_name_matches(&inspected_name, &container_id) {
        bail!("OpenVSCode runtime inspected an unexpected container")
    }
    let network_output = run_openvscode_stage(
        binary,
        [
            "inspect",
            "--format",
            "{{json .NetworkSettings.Networks}}",
            &container_id,
        ]
        .into_iter()
        .map(OsString::from)
        .collect(),
        "container_inspect_network",
    )?;
    let networks: BTreeMap<String, OpenVsCodeRuntimeNetwork> =
        serde_json::from_str(network_output.trim())
            .context("parse OpenVSCode container network inspection")?;
    let network_state = networks
        .get(&network)
        .context("OpenVSCode container is not attached to its exact private network")?;
    let address: std::net::Ipv4Addr = network_state
        .ip_address
        .parse()
        .context("OpenVSCode runtime returned an invalid private network address")?;
    let endpoint = OpenVsCodeEndpoint {
        container_id,
        address: std::net::SocketAddr::from((address, 3000)),
    };
    validate_openvscode_endpoint(&endpoint, id)?;
    Ok(endpoint)
}

pub(crate) fn openvscode_inspected_name_matches(inspected_name: &str, expected_name: &str) -> bool {
    let inspected_name = inspected_name.trim();
    let inspected_name = inspected_name.strip_prefix('/').unwrap_or(inspected_name);
    inspected_name == expected_name
}
