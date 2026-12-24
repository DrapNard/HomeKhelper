//! Validate storage.

use super::*;

pub(crate) fn linux_core_release_target() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        match std::env::consts::ARCH {
            "x86_64" => Some("linux-x86_64"),
            "aarch64" => Some("linux-aarch64"),
            _ => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(crate) fn resolve_container_runtime_name(
    action: &ContainerAction,
    workload_id: Option<&str>,
    runtime_name: Option<&str>,
) -> Option<String> {
    if matches!(
        action,
        ContainerAction::NetworkCreate | ContainerAction::NetworkRemove
    ) {
        return runtime_name.map(str::to_owned);
    }
    runtime_name.or(workload_id).map(str::to_owned)
}

pub(crate) fn validate_storage_format(command: &StorageFormatCommand) -> Result<()> {
    let name = command.device.file_name().and_then(|part| part.to_str());
    if !command.device.is_absolute()
        || command.device.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("storage format target must be one direct portable /dev device path")
    }
    if command.confirmation != format!("ERASE {}", command.device.display()) {
        bail!("storage format confirmation does not match the selected device")
    }
    if let Some(label) = &command.label
        && (label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'_' | b'-' | b'.')
            }))
    {
        bail!("storage format label is invalid")
    }
    Ok(())
}

pub fn validate_libvirt_fence_command(command: &LibvirtFenceCommand) -> Result<()> {
    let valid_id = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    if !valid_id(&command.cluster_id) || !valid_id(&command.node_id) {
        bail!("libvirt fencing cluster and node IDs must be portable identifiers")
    }
    if command.authority_epoch == 0 {
        bail!("libvirt fencing authority epoch must be nonzero")
    }
    if !valid_id(&command.operation_id) {
        bail!("libvirt fencing operation ID must be a portable identifier")
    }
    let claims = &command.grant.claims;
    if claims.version != 1
        || claims.cluster_id != command.cluster_id
        || claims.node_id != command.node_id
        || claims.authority_epoch != command.authority_epoch
        || claims.operation_id != command.operation_id
        || claims.issued_at_unix_seconds == 0
        || claims.expires_at_unix_seconds <= claims.issued_at_unix_seconds
        || command.grant.signatures.is_empty()
        || command.grant.signatures.len() > 16
    {
        bail!("libvirt fencing grant does not bind the exact request")
    }
    for signature in &command.grant.signatures {
        if !valid_id(&signature.key_id)
            || signature.signature_hex.len() != 128
            || !signature
                .signature_hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("libvirt fencing grant signature is malformed")
        }
    }
    Ok(())
}

pub fn validate_libvirt_authority_check(command: &LibvirtAuthorityCheckCommand) -> Result<()> {
    let valid_id = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    if !valid_id(&command.cluster_id) || !valid_id(&command.node_id) || command.authority_epoch == 0
    {
        bail!("libvirt authority check identity or epoch is invalid")
    }
    Ok(())
}

impl LuksFormatCommand {
    pub fn mapper_name(&self) -> String {
        format!(
            "hkh-{}",
            self.device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        )
    }
}

pub(crate) fn validate_luks_device(device: &Path, identity: &str, mapper: &str) -> Result<()> {
    let name = device.file_name().and_then(|part| part.to_str());
    if !device.is_absolute()
        || device.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("LUKS target must be one direct portable /dev device path")
    }
    let mut identity_parts = identity.split(':');
    let valid_identity = identity_parts
        .next()
        .is_some_and(|part| !part.is_empty() && part.parse::<u32>().is_ok())
        && identity_parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.parse::<u32>().is_ok())
        && identity_parts.next().is_none();
    if !valid_identity {
        bail!("LUKS device identity must be a major:minor pair")
    }
    if !mapper.starts_with("hkh-")
        || mapper.len() > 52
        || !mapper
            .as_bytes()
            .get(4)
            .is_some_and(u8::is_ascii_alphanumeric)
        || !mapper[4..].bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
        || mapper.len() == 4
    {
        bail!("LUKS mapper name is outside the HomeKhelper namespace")
    }
    Ok(())
}

pub fn validate_luks_key(key: &LuksKeyMaterial) -> Result<()> {
    if !(8..=4096).contains(&key.0.len()) || key.0.contains(&0) {
        bail!("LUKS key material must contain 8 to 4096 non-NUL bytes")
    }
    Ok(())
}

pub(crate) fn validate_luks_format(command: &LuksFormatCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &command.mapper_name(),
    )?;
    validate_luks_key(&command.key)?;
    if command.confirmation != format!("FORMAT LUKS {}", command.device.display()) {
        bail!("LUKS format confirmation does not match the selected device")
    }
    Ok(())
}

pub(crate) fn validate_luks_open(command: &LuksOpenCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)?;
    validate_luks_key(&command.key)
}

pub(crate) fn validate_luks_open_and_mount(command: &LuksOpenAndMountCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)?;
    validate_luks_key(&command.key)?;
    command.mount.validate()?;
    let expected_mapper = format!(
        "hkh-{}",
        command
            .device
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase()
    );
    if command.mapper != expected_mapper {
        bail!("LUKS mapper does not match the selected device")
    }
    Ok(())
}

pub(crate) fn validate_luks_close(command: &LuksCloseCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)
}

pub(crate) fn validate_luks_status(command: &LuksStatusCommand) -> Result<()> {
    validate_luks_device(&command.device, &command.device_identity, &command.mapper)
}

pub(crate) fn validate_luks_rotate_key(command: &LuksRotateKeyCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.old_key)?;
    validate_luks_key(&command.new_key)?;
    if !valid_secret_reference(&command.old_secret_key)
        || !valid_secret_reference(&command.new_secret_key)
        || command.old_secret_key == command.new_secret_key
    {
        bail!("LUKS rotation SecretStore references are invalid")
    }
    if command.old_key.0 == command.new_key.0 {
        bail!("replacement LUKS key must differ from the current key")
    }
    if command.confirmation != format!("ROTATE LUKS KEY {}", command.device.display()) {
        bail!("LUKS key rotation confirmation does not match the selected device")
    }
    Ok(())
}

pub(crate) fn validate_luks_recovery_enrollment(
    command: &LuksEnrollRecoveryKeyCommand,
) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.current_key)?;
    validate_luks_key(&command.recovery_key)?;
    if command.current_key.0 == command.recovery_key.0 {
        bail!("recovery LUKS key must differ from the current key")
    }
    if command.confirmation != format!("ENROLL LUKS RECOVERY KEY {}", command.device.display()) {
        bail!("LUKS recovery enrollment confirmation does not match the selected device")
    }
    Ok(())
}

pub(crate) fn validate_luks_recovery_removal(command: &LuksRemoveRecoveryKeyCommand) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.current_key)?;
    validate_luks_key(&command.recovery_key)?;
    if command.current_key.0 == command.recovery_key.0 {
        bail!("recovery LUKS key must differ from the current key")
    }
    if command.confirmation != format!("REMOVE LUKS RECOVERY KEY {}", command.device.display()) {
        bail!("LUKS recovery removal confirmation does not match the selected device")
    }
    Ok(())
}

pub(crate) fn validate_luks_recovery_rotation(
    command: &LuksRotateRecoveryKeyCommand,
) -> Result<()> {
    validate_luks_device(
        &command.device,
        &command.device_identity,
        &format!(
            "hkh-{}",
            command
                .device
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
    )?;
    validate_luks_key(&command.current_key)?;
    validate_luks_key(&command.old_recovery_key)?;
    validate_luks_key(&command.new_recovery_key)?;
    if command.current_key.0 == command.old_recovery_key.0
        || command.current_key.0 == command.new_recovery_key.0
        || command.old_recovery_key.0 == command.new_recovery_key.0
    {
        bail!("current and old/new recovery LUKS keys must all differ")
    }
    if command.confirmation != format!("ROTATE LUKS RECOVERY KEY {}", command.device.display()) {
        bail!("LUKS recovery rotation confirmation does not match the selected device")
    }
    Ok(())
}

pub(crate) fn validate_power_confirmation(action: &PowerAction, confirmation: &str) -> Result<()> {
    let expected = match action {
        PowerAction::Poweroff => "POWER OFF THIS HOST",
        PowerAction::Reboot => "REBOOT THIS HOST",
    };
    if confirmation != expected {
        bail!("host power confirmation does not match the requested action")
    }
    Ok(())
}

pub fn validate_managed_volume_root_id(id: &str) -> Result<()> {
    if id == "default" || !valid_container_identifier(id) {
        bail!("managed workload storage root identifier is invalid or reserved")
    }
    Ok(())
}

pub fn validate_managed_volume_copy_list_container(container: &str) -> Result<()> {
    if !valid_container_identifier(container) {
        bail!("managed workload volume receipt container identifier is invalid")
    }
    Ok(())
}

pub fn validate_managed_volume_copy(copy: &ManagedVolumeCopy) -> Result<()> {
    if !valid_container_identifier(&copy.container)
        || !valid_managed_volume_identifier(&copy.volume)
        || copy.stopped_container.as_ref().is_some_and(|stopped| {
            !valid_container_identifier(stopped) || stopped == &copy.container
        })
        || !(copy.source_root == "default"
            || validate_managed_volume_root_id(&copy.source_root).is_ok())
        || !(copy.target_root == "default"
            || validate_managed_volume_root_id(&copy.target_root).is_ok())
        || copy.source_root == copy.target_root
    {
        bail!("managed workload volume copy identity is invalid")
    }
    validate_managed_volume_copy_scope(&copy.container, copy.shared_scope.as_deref())?;
    let mut expected = format!(
        "COPY MANAGED VOLUME {}/{} FROM {} TO {}",
        copy.container, copy.volume, copy.source_root, copy.target_root
    );
    if let Some(stopped_container) = &copy.stopped_container {
        expected.push_str(&format!(" WITH STOPPED CONTAINER {stopped_container}"));
    }
    if let Some(scope) = &copy.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if copy.confirmation != expected {
        bail!("managed workload volume copy confirmation does not match the request")
    }
    Ok(())
}

pub fn validate_managed_volume_copy_rollback(rollback: &ManagedVolumeCopyRollback) -> Result<()> {
    if !valid_container_identifier(&rollback.container)
        || !valid_managed_volume_identifier(&rollback.volume)
        || !(rollback.source_root == "default"
            || validate_managed_volume_root_id(&rollback.source_root).is_ok())
        || !(rollback.target_root == "default"
            || validate_managed_volume_root_id(&rollback.target_root).is_ok())
        || rollback.source_root == rollback.target_root
    {
        bail!("managed workload volume rollback identity is invalid")
    }
    validate_managed_volume_copy_scope(&rollback.container, rollback.shared_scope.as_deref())?;
    let target_uuid = uuid::Uuid::parse_str(&rollback.target_subvolume_uuid)
        .context("managed volume rollback receipt is not a Btrfs subvolume UUID")?;
    if target_uuid.is_nil() || target_uuid.to_string() != rollback.target_subvolume_uuid {
        bail!("managed volume rollback receipt is not a canonical Btrfs subvolume UUID")
    }
    let mut expected = format!(
        "ROLL BACK MANAGED VOLUME COPY {}/{} FROM {} TO {} UUID {}",
        rollback.container,
        rollback.volume,
        rollback.source_root,
        rollback.target_root,
        rollback.target_subvolume_uuid
    );
    if let Some(scope) = &rollback.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if rollback.confirmation != expected {
        bail!("managed volume rollback confirmation does not match the copy receipt")
    }
    Ok(())
}

pub fn validate_managed_volume_retirement(retirement: &ManagedVolumeRetirement) -> Result<()> {
    if !valid_container_identifier(&retirement.container)
        || !valid_managed_volume_identifier(&retirement.volume)
        || !(retirement.source_root == "default"
            || validate_managed_volume_root_id(&retirement.source_root).is_ok())
        || !(retirement.target_root == "default"
            || validate_managed_volume_root_id(&retirement.target_root).is_ok())
        || retirement.source_root == retirement.target_root
    {
        bail!("managed workload volume retirement identity is invalid")
    }
    validate_managed_volume_copy_scope(&retirement.container, retirement.shared_scope.as_deref())?;
    let target_uuid = uuid::Uuid::parse_str(&retirement.target_subvolume_uuid)
        .context("managed volume retirement receipt is not a Btrfs subvolume UUID")?;
    if target_uuid.is_nil() || target_uuid.to_string() != retirement.target_subvolume_uuid {
        bail!("managed volume retirement receipt is not a canonical Btrfs subvolume UUID")
    }
    let mut expected = format!(
        "RETIRE OLD MANAGED VOLUME {}/{} FROM {} AFTER COPY TO {} UUID {}",
        retirement.container,
        retirement.volume,
        retirement.source_root,
        retirement.target_root,
        retirement.target_subvolume_uuid
    );
    if let Some(scope) = &retirement.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if retirement.confirmation != expected {
        bail!("managed workload volume retirement confirmation does not match the request")
    }
    Ok(())
}

pub fn validate_managed_backup_volume_source(source: &ManagedBackupVolumeSource) -> Result<()> {
    if !(source.storage_root_id == "default"
        || (source.storage_root_id != "."
            && source.storage_root_id != ".."
            && validate_managed_volume_root_id(&source.storage_root_id).is_ok()))
        || source.app_id == "."
        || source.app_id == ".."
        || !valid_container_identifier(&source.app_id)
        || source.shared_scope.as_deref().is_some_and(|scope| {
            !valid_container_identifier(scope)
                || scope != source.app_id.as_str()
                || source.quiesce_runtime.is_some()
        })
        || !valid_managed_volume_identifier(&source.volume_id)
    {
        bail!("managed app-volume backup source identity is invalid")
    }
    Ok(())
}

pub fn validate_managed_backup_volume_restore_target(
    target: &ManagedBackupVolumeRestore,
) -> Result<()> {
    if !(target.storage_root_id == "default"
        || validate_managed_volume_root_id(&target.storage_root_id).is_ok())
        || !valid_container_identifier(&target.container)
        || !valid_managed_volume_identifier(&target.volume)
        || target.shared_scope.as_deref().is_some_and(|scope| {
            !valid_container_identifier(scope) || scope != target.container.as_str()
        })
    {
        bail!("managed app-volume restore target identity is invalid")
    }
    Ok(())
}

pub fn validate_managed_backup_volume_restore_confirmation(
    target: &ManagedBackupVolumeRestore,
    job_id: &str,
    version: &str,
    confirmation: &str,
) -> Result<()> {
    if !valid_container_identifier(job_id)
        || version.len() != 20
        || !version.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("backup restore confirmation identity is invalid")
    }
    let destination_kind = if target.shared_scope.is_some() {
        "VOLUME-SHARED"
    } else {
        "VOLUME"
    };
    let expected = format!(
        "RESTORE BACKUP {job_id} VERSION {version} TO {destination_kind}:{}/{}/{}",
        target.storage_root_id, target.container, target.volume
    );
    if confirmation != expected {
        bail!("backup volume restore confirmation does not match the target")
    }
    Ok(())
}

pub fn validate_managed_backup_snapshot_lease_id(lease_id: &str) -> Result<()> {
    let parsed = uuid::Uuid::parse_str(lease_id)
        .context("managed backup snapshot lease id is not a UUID")?;
    if parsed.to_string() != lease_id {
        bail!("managed backup snapshot lease id is not canonical")
    }
    Ok(())
}

pub fn validate_managed_backup_snapshot_cleanup(
    cleanup: &ManagedBackupSnapshotCleanup,
) -> Result<()> {
    validate_managed_backup_snapshot_lease_id(&cleanup.lease_id)?;
    if let Some(root_id) = cleanup.storage_root_id.as_deref()
        && root_id != "default"
    {
        validate_managed_volume_root_id(root_id)
            .context("managed backup snapshot storage root id is invalid")?;
    }
    let expected = match cleanup.storage_root_id.as_deref() {
        Some(root_id) => format!(
            "CLEAN UP STALE BACKUP SNAPSHOT {} ON ROOT {root_id}",
            cleanup.lease_id
        ),
        None => format!("CLEAN UP STALE BACKUP SNAPSHOT {}", cleanup.lease_id),
    };
    if cleanup.confirmation != expected {
        bail!("managed backup snapshot cleanup confirmation does not match the lease")
    }
    Ok(())
}

pub fn validate_managed_volume_copy_recovery(recovery: &ManagedVolumeCopyRecovery) -> Result<()> {
    if !valid_container_identifier(&recovery.container)
        || !(recovery.source_root == "default"
            || validate_managed_volume_root_id(&recovery.source_root).is_ok())
        || !(recovery.target_root == "default"
            || validate_managed_volume_root_id(&recovery.target_root).is_ok())
        || recovery.source_root == recovery.target_root
    {
        bail!("managed workload volume recovery identity is invalid")
    }
    validate_managed_volume_copy_scope(&recovery.container, recovery.shared_scope.as_deref())?;
    let mut expected = format!(
        "RECOVER MANAGED VOLUME COPIES {} FROM {} TO {}",
        recovery.container, recovery.source_root, recovery.target_root
    );
    if let Some(scope) = &recovery.shared_scope {
        expected.push_str(&format!(" SHARED SCOPE {scope}"));
    }
    if recovery.confirmation != expected {
        bail!("managed workload volume recovery confirmation does not match the request")
    }
    Ok(())
}

pub fn validate_managed_volume_mount_path(path: &Path) -> Result<()> {
    let raw_path = path
        .to_str()
        .context("managed workload storage mountpoint must be UTF-8")?;
    if !path.is_absolute()
        || path == Path::new("/")
        || path.as_os_str().is_empty()
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || raw_path.ends_with('/')
        || raw_path.contains("//")
        || raw_path.contains(',')
        || raw_path
            .split('/')
            .any(|component| matches!(component, "." | ".."))
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        bail!("managed workload storage mount must be a normalized, non-root absolute path")
    }
    Ok(())
}

pub(crate) fn validate_host_directory_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("host filesystem path is invalid")
    }
    #[cfg(target_os = "macos")]
    if path.starts_with("/System/Volumes/Data") {
        bail!("use the canonical host namespace instead of the APFS Data-volume alias")
    }
    // Kernel virtual filesystems are not a file-browser surface. In particular, browsing them
    // can expose volatile process data or block on device-backed pseudo-files.
    for prohibited in [
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/var/run",
        "/private/var/run",
        "/System/Volumes/Data/private/var/run",
        "/System/Volumes/Data/dev",
    ] {
        if path == Path::new(prohibited) || path.starts_with(prohibited) {
            bail!("host filesystem path is not browseable")
        }
    }
    Ok(path.to_path_buf())
}

pub(crate) fn validate_host_file_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("host filesystem path is invalid")
    }
    #[cfg(target_os = "macos")]
    if path.starts_with("/System/Volumes/Data") {
        bail!("use the canonical host namespace instead of the APFS Data-volume alias")
    }
    for prohibited in [
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/var/run",
        "/private/var/run",
        "/System/Volumes/Data/private/var/run",
        "/System/Volumes/Data/dev",
    ] {
        if path == Path::new(prohibited) || path.starts_with(prohibited) {
            bail!("host filesystem path is not writeable")
        }
    }
    Ok(path.to_path_buf())
}
