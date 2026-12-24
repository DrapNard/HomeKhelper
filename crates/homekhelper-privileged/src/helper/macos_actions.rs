//! Macos actions.

#[allow(unused_imports)]
use super::*;

/// Narrow macOS privileged backend.  It deliberately implements only operations with a reviewed
/// macOS equivalent.  In particular, generation jobs are executed by the fixed root-owned
/// build worker, which in turn activates a generation through `corec activate-launchd` when the
/// submitted job requests activation.  There is no generic command execution surface.
#[cfg(target_os = "macos")]
pub(crate) struct MacosActions;

#[cfg(target_os = "macos")]
pub(crate) fn macos_system_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C");
    command
}

#[cfg(target_os = "macos")]
pub(crate) fn validate_macos_buildd() -> Result<()> {
    let path = Path::new(MACOS_BUILDD_PATH);
    let metadata = fs::metadata(path).context("inspect fixed macOS generation worker")?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        bail!("fixed macOS generation worker is not a root-owned non-writable executable")
    }
    if metadata.mode() & 0o111 == 0 {
        bail!("fixed macOS generation worker is not executable")
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl SystemActions for MacosActions {
    fn manage_apfs_volume(
        &self,
        command: &homekhelper_privileged::ApfsVolumeCommand,
    ) -> Result<homekhelper_privileged::ManagedApfsVolume> {
        homekhelper_privileged::apfs::manage(command)
    }

    fn validate_samba(&self, _: &Path) -> Result<()> {
        bail!("Samba configuration is unavailable through the macOS helper")
    }

    fn reload_samba(&self) -> Result<()> {
        bail!("Samba configuration is unavailable through the macOS helper")
    }

    fn reload_nfs(&self) -> Result<()> {
        bail!("NFS configuration is unavailable through the macOS helper")
    }

    fn manage_webdav(&self, _: &Path) -> Result<()> {
        bail!("WebDAV service management is unavailable through the macOS helper")
    }

    fn validate_caddy(&self, _: &Path) -> Result<()> {
        bail!("Caddy configuration is unavailable through the macOS helper")
    }

    fn reload_caddy(&self) -> Result<()> {
        bail!("Caddy configuration is unavailable through the macOS helper")
    }

    fn validate_dnsmasq(&self, _: &Path) -> Result<()> {
        bail!("dnsmasq configuration is unavailable through the macOS helper")
    }

    fn reload_dnsmasq(&self) -> Result<()> {
        bail!("dnsmasq configuration is unavailable through the macOS helper")
    }

    fn validate_unbound(&self, _: &Path) -> Result<()> {
        bail!("Unbound configuration is unavailable through the macOS helper")
    }

    fn reload_unbound(&self) -> Result<()> {
        bail!("Unbound configuration is unavailable through the macOS helper")
    }

    fn apply_wireguard(&self, _: &[WireGuardInterfaceApply]) -> Result<()> {
        bail!("WireGuard configuration is unavailable through the macOS helper")
    }

    fn remove_wireguard(&self, _: &[String]) -> Result<()> {
        bail!("WireGuard configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn(&self, _: &[OpenVpnServerApply], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn remove_openvpn(&self, _: &[String], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn_clients(&self, _: &[OpenVpnClientApply], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn remove_openvpn_clients(&self, _: &[String], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn_client_dns(&self, _: &OpenVpnClientDnsApply, _: &Path) -> Result<()> {
        bail!("OpenVPN DNS is unavailable through the macOS helper")
    }

    fn clear_openvpn_client_dns(&self, _: &str, _: &Path) -> Result<()> {
        bail!("OpenVPN DNS is unavailable through the macOS helper")
    }

    fn manage_container(&self, _: ContainerCommand<'_>) -> Result<String> {
        bail!("container management is unavailable through the macOS helper")
    }

    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
        homekhelper_privileged::hostfs::list(path)
    }

    fn read_host_text_file(&self, path: &Path) -> Result<String> {
        homekhelper_privileged::hostfs::read_text(path)
    }

    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
        homekhelper_privileged::hostfs::write_text(path, content)
    }

    fn create_host_archive(&self, request: &HostFilesystemArchiveRequest) -> Result<(usize, u64)> {
        homekhelper_privileged::hostfs::create_archive(request)
    }

    fn format_storage(&self, _: &StorageFormatCommand) -> Result<()> {
        bail!("storage formatting is unavailable through the macOS helper")
    }

    fn power(&self, action: &PowerAction) -> Result<()> {
        let arguments = match action {
            PowerAction::Poweroff => ["-h", "now"],
            PowerAction::Reboot => ["-r", "now"],
        };
        let status = macos_system_command("/sbin/shutdown")
            .args(arguments)
            .status()
            .context("request macOS host power transition")?;
        if !status.success() {
            bail!("macOS host power transition request failed")
        }
        Ok(())
    }

    fn run_generation_job(&self, job_id: uuid::Uuid) -> Result<()> {
        validate_macos_buildd()?;
        let status = macos_system_command(MACOS_BUILDD_PATH)
            .arg(job_id.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("run fixed macOS signed generation deployment job")?;
        if !status.success() {
            bail!("macOS signed generation deployment job failed")
        }
        Ok(())
    }
}
