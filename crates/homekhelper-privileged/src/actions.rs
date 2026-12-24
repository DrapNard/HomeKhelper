//! Actions.

use super::*;

/// Borrowed, fully validated container lifecycle values passed across the final helper boundary.
/// Grouping the values makes the narrow interface less error-prone than a long positional list.
pub struct ContainerCommand<'a> {
    pub runtime: &'a ContainerRuntime,
    pub action: &'a ContainerAction,
    /// Stable HomeKhelper workload identity used for storage and internal coordination.
    pub workload_id: Option<&'a str>,
    /// Name used to address the runtime instance. Defaults to `workload_id` for old requests.
    pub runtime_name: Option<&'a str>,
    pub new_id: Option<&'a str>,
    pub image: Option<&'a str>,
    pub devices: &'a [ContainerDevice],
    pub ports: &'a [ContainerPort],
    pub volumes: &'a [ContainerVolume],
    pub environment: &'a [ContainerEnvironment],
    pub seed_files: &'a [ContainerSeedFile],
    pub tmpfs_mounts: &'a [ContainerTmpfs],
    pub command: &'a [String],
    pub network: Option<&'a str>,
    pub confirmation: Option<&'a str>,
    /// Immutable runtime instance identity captured by a Compose plan. If present, destructive
    /// lifecycle actions must target this exact ID rather than resolving the reusable name.
    pub expected_runtime_id: Option<&'a str>,
    pub expected_runtime_state: Option<&'a ContainerRuntimeState>,
}

pub struct OpenVsCodeCommand<'a> {
    pub runtime: &'a ContainerRuntime,
    pub action: &'a OpenVsCodeAction,
    pub workspace_root: &'a Path,
    pub uid: u32,
    pub gid: u32,
}

pub fn validate_openvscode_action(action: &OpenVsCodeAction) -> Result<()> {
    match action {
        OpenVsCodeAction::Create { id, image } => {
            if id.is_nil() {
                bail!("OpenVSCode session id is invalid")
            }
            validate_container_image(image)?;
        }
        OpenVsCodeAction::Stop { id } | OpenVsCodeAction::Remove { id } if id.is_nil() => {
            bail!("OpenVSCode session id is invalid")
        }
        _ => {}
    }
    Ok(())
}

/// The helper's narrow system boundary. Production implementations may only perform
/// these named actions after a typed share configuration has been rendered and written.
pub trait SystemActions {
    /// Persist the fixed Podman runtime switch and restart HomeKhelper transactionally.
    fn set_podman_runtime_enabled(&self, _: bool) -> Result<()> {
        bail!("Podman runtime configuration is unavailable")
    }
    /// Complete a prepared Podman runtime change after the helper has sent its IPC reply.
    fn restart_homekhelper_after_podman_runtime_change(&self) -> Result<()> {
        bail!("Podman runtime restart is unavailable")
    }
    fn inspect_system_packages(
        &self,
        _: &[SystemPackageSet],
    ) -> Result<Vec<SystemPackageSetStatus>> {
        bail!("system package inspection is unavailable")
    }
    fn list_system_packages(&self, _: &str, _: u32, _: u16) -> Result<Vec<SystemPackageInfo>> {
        bail!("system package inventory is unavailable")
    }
    fn apply_system_packages(&self, _: SystemPackageAction, _: &[SystemPackageSet]) -> Result<()> {
        bail!("system package management is unavailable")
    }
    fn apply_system_package_names(
        &self,
        _: SystemPackageAction,
        _: uuid::Uuid,
        _: &[String],
    ) -> Result<()> {
        bail!("system package installation by package name is unavailable")
    }
    fn encrypt_tpm_credential(&self, _: &[u8]) -> Result<Vec<u8>> {
        bail!("TPM credential encryption is unavailable")
    }
    fn decrypt_tpm_credential(&self, _: &[u8]) -> Result<Vec<u8>> {
        bail!("TPM credential decryption is unavailable")
    }
    fn validate_samba(&self, configuration: &Path) -> Result<()>;
    fn reload_samba(&self) -> Result<()>;
    /// Provision a Samba password for an existing local identity. Implementations must not put
    /// the password in argv, a generated configuration file, or a log.
    fn apply_samba_accounts(&self, _: &[SambaAccountApply]) -> Result<()> {
        bail!("Samba account provisioning is unavailable")
    }
    fn sync_unix_user(&self, _: &UnixUserApply) -> Result<()> {
        bail!("HomeKhelper Unix account provisioning is unavailable")
    }
    fn ensure_unix_user_identity(&self, _: &str, _: &str) -> Result<()> {
        bail!("HomeKhelper Unix account provisioning is unavailable")
    }
    fn ensure_unix_group(&self, _: &str) -> Result<()> {
        bail!("HomeKhelper Unix group provisioning is unavailable")
    }
    fn remove_unix_group(&self, _: &str) -> Result<()> {
        bail!("HomeKhelper Unix group removal is unavailable")
    }
    fn set_unix_group_membership(&self, _: &str, _: &str, _: bool) -> Result<()> {
        bail!("HomeKhelper Unix group membership management is unavailable")
    }
    fn set_unix_ssh_public_key(&self, _: &str, _: &str) -> Result<()> {
        bail!("HomeKhelper Unix SSH key provisioning is unavailable")
    }
    /// Remove Samba passdb entries without changing local Unix accounts or share data.
    fn remove_samba_accounts(&self, _: &[String]) -> Result<()> {
        bail!("Samba account removal is unavailable")
    }
    /// Set the passdb enabled flag and reload Samba, compensating on service failure.
    fn set_samba_account_enabled(&self, _: &str, _: bool, _: bool) -> Result<()> {
        bail!("Samba account state changes are unavailable")
    }
    /// Check that an SMB identity exists in Samba's passdb. A default error is safer than
    /// silently accepting an account restriction when a platform cannot verify it.
    fn samba_account_exists(&self, _: &str) -> Result<bool> {
        bail!("Samba account verification is unavailable")
    }
    fn reload_nfs(&self) -> Result<()>;
    fn manage_webdav(&self, configuration: &Path) -> Result<()>;
    fn validate_caddy(&self, configuration: &Path) -> Result<()>;
    fn reload_caddy(&self) -> Result<()>;
    fn apply_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux external firewall provider is unavailable")
    }
    fn check_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux external firewall provider readiness check is unavailable")
    }
    fn apply_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux nftables external firewall provider is unavailable")
    }
    fn check_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        bail!("Linux nftables external firewall readiness check is unavailable")
    }
    fn validate_traefik(&self, _: &Path) -> Result<()> {
        bail!("Traefik support is unavailable")
    }
    fn reload_traefik(&self) -> Result<()> {
        bail!("Traefik support is unavailable")
    }
    fn validate_dnsmasq(&self, configuration: &Path) -> Result<()>;
    fn reload_dnsmasq(&self) -> Result<()>;
    fn validate_unbound(&self, configuration: &Path) -> Result<()>;
    fn reload_unbound(&self) -> Result<()>;
    fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()>;
    fn remove_wireguard(&self, names: &[String]) -> Result<()>;
    fn apply_openvpn(&self, servers: &[OpenVpnServerApply], runtime_directory: &Path)
    -> Result<()>;
    fn remove_openvpn(&self, ids: &[String], runtime_directory: &Path) -> Result<()>;
    fn apply_openvpn_clients(
        &self,
        clients: &[OpenVpnClientApply],
        runtime_directory: &Path,
    ) -> Result<()>;
    fn remove_openvpn_clients(&self, ids: &[String], runtime_directory: &Path) -> Result<()>;
    fn apply_openvpn_client_dns(
        &self,
        request: &OpenVpnClientDnsApply,
        runtime_directory: &Path,
    ) -> Result<()>;
    fn clear_openvpn_client_dns(&self, id: &str, runtime_directory: &Path) -> Result<()>;
    fn apply_tailnet_dns(&self, _: &TailnetDnsApply) -> Result<()> {
        bail!("local Tailnet split DNS is unavailable")
    }
    fn clear_tailnet_dns(&self) -> Result<()> {
        bail!("local Tailnet split DNS is unavailable")
    }
    fn manage_container(&self, command: ContainerCommand<'_>) -> Result<String>;
    fn purge_managed_volumes(
        &self,
        runtime: &ContainerRuntime,
        request_id: Uuid,
        container: &str,
        volumes: &[ContainerVolume],
        confirmation: &str,
    ) -> Result<ManagedVolumePurgeReceipt> {
        let _ = (runtime, request_id, container, volumes, confirmation);
        bail!("managed-volume purge receipts are unavailable")
    }
    fn acknowledge_managed_volume_purge(&self, request_id: Uuid, receipt_id: Uuid) -> Result<()> {
        let _ = (request_id, receipt_id);
        bail!("managed-volume purge receipt acknowledgement is unavailable")
    }
    fn manage_openvscode(&self, _: OpenVsCodeCommand<'_>) -> Result<String> {
        bail!("OpenVSCode runtime is unavailable")
    }
    fn list_managed_volume_roots(&self) -> Result<Vec<ManagedVolumeRoot>> {
        bail!("managed workload storage roots are unavailable")
    }
    fn list_managed_volume_copies(&self, _: &str) -> Result<Vec<ManagedVolumeCopyReceiptSummary>> {
        bail!("managed workload volume receipts are unavailable")
    }
    fn register_managed_volume_root(&self, _: &str, _: &Path) -> Result<ManagedVolumeRoot> {
        bail!("managed workload storage roots are unavailable")
    }
    fn unregister_managed_volume_root(&self, _: &str) -> Result<()> {
        bail!("managed workload storage roots are unavailable")
    }
    fn preflight_managed_volume_copy(&self, _: &ManagedVolumeCopy) -> Result<()> {
        bail!("managed workload volume preflight is unavailable")
    }
    fn copy_managed_volume(&self, _: &ManagedVolumeCopy) -> Result<String> {
        bail!("managed workload volume migration is unavailable")
    }
    fn recover_managed_volume_copies(&self, _: &ManagedVolumeCopyRecovery) -> Result<usize> {
        bail!("managed workload volume recovery is unavailable")
    }
    fn rollback_managed_volume_copy(&self, _: &ManagedVolumeCopyRollback) -> Result<bool> {
        bail!("managed workload volume rollback is unavailable")
    }
    fn retire_managed_volume(&self, _: &ManagedVolumeRetirement) -> Result<()> {
        bail!("managed workload volume retirement is unavailable")
    }
    fn create_managed_backup_snapshot(
        &self,
        _: &ManagedBackupVolumeSource,
        _: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        bail!("managed app-volume backup snapshots are unavailable")
    }
    fn create_managed_state_backup_snapshot(
        &self,
        _: ManagedTreeBackupRoot,
        _: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        bail!("managed state-tree backup snapshots are unavailable")
    }
    fn release_managed_state_backup_snapshot(&self, _: &str) -> Result<bool> {
        bail!("managed state-tree backup snapshot release is unavailable")
    }
    fn release_managed_backup_snapshot(&self, _: &str) -> Result<bool> {
        bail!("managed app-volume backup snapshot release is unavailable")
    }
    fn list_managed_backup_snapshots(&self) -> Result<Vec<ManagedBackupSnapshotLeaseSummary>> {
        bail!("managed app-volume backup snapshot inventory is unavailable")
    }
    fn list_untracked_managed_backup_snapshots(
        &self,
    ) -> Result<Vec<ManagedBackupSnapshotOrphanSummary>> {
        bail!("untracked managed app-volume backup snapshot inventory is unavailable")
    }
    fn cleanup_managed_backup_snapshot(&self, _: &ManagedBackupSnapshotCleanup) -> Result<bool> {
        bail!("managed app-volume backup snapshot recovery is unavailable")
    }
    fn prepare_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<ManagedBackupVolumeRestoreLease> {
        bail!("managed app-volume restore staging is unavailable")
    }
    fn commit_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<()> {
        bail!("managed app-volume restore publication is unavailable")
    }
    fn finalize_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<()> {
        bail!("managed app-volume restore finalization is unavailable")
    }
    fn abort_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<bool> {
        bail!("managed app-volume restore recovery is unavailable")
    }
    fn resume_managed_backup_volume_restore(
        &self,
        _: &ManagedBackupVolumeRestore,
        _: &str,
    ) -> Result<()> {
        bail!("managed app-volume restore resume is unavailable")
    }
    fn list_managed_backup_volume_restores(
        &self,
    ) -> Result<Vec<ManagedBackupVolumeRestoreSummary>> {
        bail!("managed app-volume restore inventory is unavailable")
    }
    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>>;
    fn read_host_text_file(&self, _: &Path) -> Result<String> {
        bail!("host text file reading is unavailable")
    }
    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize>;
    fn create_host_archive(&self, _: &HostFilesystemArchiveRequest) -> Result<(usize, u64)> {
        bail!("host archive creation is unavailable")
    }
    fn format_storage(&self, command: &StorageFormatCommand) -> Result<()>;
    fn create_md_raid(&self, _: &MdRaidCreateCommand) -> Result<()> {
        bail!("Linux md RAID creation is unavailable")
    }
    fn assemble_md_raid(&self, _: &MdRaidAssembleCommand) -> Result<()> {
        bail!("Linux md RAID assembly is unavailable")
    }
    fn mount_storage(&self, _: &StorageMountCommand) -> Result<PathBuf> {
        bail!("storage mounting is unavailable")
    }
    fn unmount_storage(&self, _: &StorageUnmountCommand) -> Result<bool> {
        bail!("storage unmounting is unavailable")
    }
    fn recover_storage_mount(&self, _: &StorageMountRecoveryCommand) -> Result<(PathBuf, bool)> {
        bail!("storage mount recovery is unavailable")
    }
    fn list_storage_mounts(&self) -> Result<Vec<ManagedStorageMount>> {
        bail!("managed storage mount inventory is unavailable")
    }
    fn inspect_btrfs_mount(&self, _: &str) -> Result<BtrfsMountDiagnostics> {
        bail!("Btrfs diagnostics are unavailable")
    }
    fn format_luks(&self, _: &LuksFormatCommand) -> Result<()> {
        bail!("LUKS storage is unavailable")
    }
    fn open_luks(&self, _: &LuksOpenCommand) -> Result<bool> {
        bail!("LUKS storage is unavailable")
    }
    fn open_luks_and_mount(&self, _: &LuksOpenAndMountCommand) -> Result<(PathBuf, bool, bool)> {
        bail!("LUKS encrypted mounting is unavailable")
    }
    fn enable_luks_boot_unlock(&self, _: &LuksBootUnlockProvisionCommand) -> Result<()> {
        bail!("LUKS boot unlock is unavailable")
    }
    fn disable_luks_boot_unlock(&self, _: &LuksBootUnlockRevokeCommand) -> Result<()> {
        bail!("LUKS boot unlock is unavailable")
    }
    fn close_luks(&self, _: &LuksCloseCommand) -> Result<bool> {
        bail!("LUKS storage is unavailable")
    }
    fn luks_status(&self, _: &LuksStatusCommand) -> Result<bool> {
        bail!("LUKS storage is unavailable")
    }
    fn rotate_luks_key(&self, _: &LuksRotateKeyCommand) -> Result<()> {
        bail!("LUKS key rotation is unavailable")
    }
    fn enroll_luks_recovery_key(&self, _: &LuksEnrollRecoveryKeyCommand) -> Result<()> {
        bail!("LUKS recovery key enrollment is unavailable")
    }
    fn remove_luks_recovery_key(&self, _: &LuksRemoveRecoveryKeyCommand) -> Result<()> {
        bail!("LUKS recovery key removal is unavailable")
    }
    fn rotate_luks_recovery_key(&self, _: &LuksRotateRecoveryKeyCommand) -> Result<()> {
        bail!("LUKS recovery key rotation is unavailable")
    }
    fn manage_apfs_volume(&self, _: &ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
        bail!("managed APFS volumes are unavailable on this platform")
    }
    fn power(&self, _: &PowerAction) -> Result<()> {
        bail!("host power management is unavailable")
    }
    /// Require a fixed local libvirt connection, exact root-owned node/domain allowlisting,
    /// persistent autostart disablement, and durable receipt storage.
    fn fence_libvirt_node(&self, _: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        bail!("libvirt VM fencing is unavailable")
    }
    fn verify_libvirt_fence(&self, _: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        bail!("libvirt VM fencing verification is unavailable")
    }
    fn check_libvirt_authority(&self, _: &LibvirtAuthorityCheckCommand) -> Result<()> {
        bail!("libvirt authority validation is unavailable")
    }
    fn run_generation_job(&self, _: Uuid) -> Result<()> {
        bail!("generation deployment is unavailable")
    }
    fn refresh_core_release(&self, _: &str, _: &str) -> Result<()> {
        bail!("HomeKhelper core release refresh is unavailable")
    }
    fn prepare_core_release(&self, _: Uuid, _: &str, _: &str) -> Result<Uuid> {
        bail!("HomeKhelper core release preparation is unavailable")
    }
}

/// Accept only semantic version release tags without build metadata. This is intentionally
/// narrower than GitHub's general tag grammar because tags are interpolated as a systemd
/// template instance.
pub fn validate_core_release_tag(tag: &str) -> Result<()> {
    let version = tag
        .strip_prefix('v')
        .context("HomeKhelper release tag must start with v")?;
    if tag.len() > 128 || version.contains('+') || semver::Version::parse(version).is_err() {
        bail!("HomeKhelper release tag must contain a valid semantic version")
    }
    Ok(())
}

pub fn system_package_confirmation(
    action: SystemPackageAction,
    package_sets: &[SystemPackageSet],
) -> String {
    let mut ids = package_sets.iter().map(|set| set.id()).collect::<Vec<_>>();
    ids.sort_unstable();
    let verb = match action {
        SystemPackageAction::Install => "INSTALL",
        SystemPackageAction::Remove => "REMOVE",
    };
    format!("{verb} HOMEKHELPER DEBIAN PACKAGES {}", ids.join(","))
}

pub fn system_package_names_confirmation(
    action: SystemPackageAction,
    packages: &[String],
) -> String {
    let mut names = packages.iter().map(String::as_str).collect::<Vec<_>>();
    names.sort_unstable();
    let verb = match action {
        SystemPackageAction::Install => "INSTALL",
        SystemPackageAction::Remove => "REMOVE",
    };
    format!("{verb} HOMEKHELPER DEBIAN PACKAGES {}", names.join(","))
}

pub fn validate_system_package_names(packages: &[String]) -> Result<()> {
    if packages.is_empty() || packages.len() > 25 {
        bail!("select between one and twenty-five Debian packages")
    }
    let mut unique = BTreeSet::new();
    for package in packages {
        let (name, architecture) = package
            .split_once(':')
            .map_or((package.as_str(), None), |(name, architecture)| {
                (name, Some(architecture))
            });
        if name.is_empty()
            || name.len() > 128
            || !name.as_bytes()[0].is_ascii_lowercase() && !name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
            })
            || architecture.is_some_and(|architecture| {
                architecture.is_empty()
                    || architecture.len() > 32
                    || !architecture.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
            || !unique.insert(package)
        {
            bail!("package names must be unique valid Debian package identifiers")
        }
    }
    Ok(())
}

pub fn validate_system_package_query(query: &str, offset: u32, limit: u16) -> Result<()> {
    if query.len() > 96
        || query.starts_with('-')
        || query
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || b" +._-".contains(&byte)))
        || offset > 100_000
        || !(1..=100).contains(&limit)
    {
        bail!("package search query or result limit is invalid")
    }
    Ok(())
}

pub(crate) fn validate_system_package_sets(package_sets: &[SystemPackageSet]) -> Result<()> {
    if package_sets.is_empty() || package_sets.len() > 12 {
        bail!("select between one and twelve reviewed package sets")
    }
    let unique = package_sets.iter().copied().collect::<BTreeSet<_>>();
    if unique.len() != package_sets.len() {
        bail!("system package sets must be unique")
    }
    Ok(())
}

/// Decode exactly one bounded JSON request. Both stdin mode and the Unix-socket service use this
/// function so their input limits cannot drift apart.
pub fn request_from_reader(reader: &mut impl Read) -> Result<PrivilegedRequest> {
    use zeroize::Zeroize;

    let mut input = Vec::new();
    reader.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut input)?;
    if input.len() as u64 > MAX_REQUEST_BYTES {
        input.zeroize();
        bail!("privileged helper request exceeds 1 MiB")
    }
    let request = serde_json::from_slice(&input);
    input.zeroize();
    request.context("invalid privileged helper request")
}
