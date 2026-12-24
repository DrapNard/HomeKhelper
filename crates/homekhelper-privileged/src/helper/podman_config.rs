//! Podman config.

use super::*;

#[derive(Default)]
pub(crate) struct LinuxActions {
    pub(crate) pending_podman_runtime_change:
        Mutex<Option<homekhelper_privileged::podman_runtime::PendingPodmanRuntimeChange>>,
}

#[cfg(target_os = "linux")]
pub(crate) struct LinuxPodmanRuntimeConfig;

#[cfg(target_os = "linux")]
impl homekhelper_privileged::podman_runtime::PodmanRuntimeConfigBackend
    for LinuxPodmanRuntimeConfig
{
    fn read_override(&mut self) -> Result<Option<Vec<u8>>> {
        let path = Path::new(PODMAN_RUNTIME_OVERRIDE_FILE);
        ensure_root_owned_directory(
            path.parent()
                .context("Podman runtime override has no parent")?,
            0o755,
        )?;
        read_podman_runtime_override(path)
    }

    fn write_override(&mut self, contents: &[u8]) -> Result<()> {
        if contents != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
            && contents
                != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
        {
            bail!("Podman runtime override content is not one of the fixed settings")
        }
        write_podman_runtime_override(Path::new(PODMAN_RUNTIME_OVERRIDE_FILE), contents)
    }

    fn remove_override(&mut self) -> Result<()> {
        let path = Path::new(PODMAN_RUNTIME_OVERRIDE_FILE);
        let Some(contents) = read_podman_runtime_override(path)? else {
            return Ok(());
        };
        if contents != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
            && contents
                != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
        {
            bail!("refusing to remove an unrecognized Podman runtime override")
        }
        fs::remove_file(path).context("remove HomeKhelper Podman runtime override")?;
        sync_directory(
            path.parent()
                .context("Podman runtime override has no parent")?,
        )
    }

    fn reload_and_restart_homekhelper(&mut self) -> Result<()> {
        run_podman_systemctl(&["daemon-reload"], Duration::from_secs(20))
            .context("reload systemd for Podman runtime configuration")?;
        run_podman_systemctl(
            &["restart", "homekhelperd.service"],
            Duration::from_secs(90),
        )
        .context("restart HomeKhelper after Podman runtime configuration")?;

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match run_podman_systemctl(
                &["is-active", "--quiet", "homekhelperd.service"],
                Duration::from_secs(5),
            ) {
                Ok(()) => return Ok(()),
                Err(error) if Instant::now() < deadline => {
                    let _ = error;
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(error) => {
                    return Err(error).context(
                        "HomeKhelper did not become active after the Podman runtime restart",
                    );
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn run_podman_systemctl(args: &[&str], timeout: Duration) -> Result<()> {
    let mut child = system_command("/usr/bin/systemctl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed systemd action for Podman runtime change")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        timeout,
        "systemd action for Podman runtime change",
    )?;
    if !status.success() {
        bail!("fixed systemd action for Podman runtime change failed")
    }
    Ok(())
}
