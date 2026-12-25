//! Luks boot and libvirt.

use super::*;

#[cfg(target_os = "linux")]
pub(crate) fn managed_storage_mount_path(id: &str) -> Result<PathBuf> {
    homekhelper_privileged::validate_storage_mount_id(id)?;
    Ok(Path::new(STORAGE_MOUNT_ROOT).join(id))
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_storage_mount_record(
    registry_id: &str,
    record: &StorageMountRecord,
    mount_root: &Path,
) -> Result<()> {
    homekhelper_privileged::validate_storage_mount_id(registry_id)?;
    let command = StorageMountCommand {
        id: registry_id.to_owned(),
        filesystem_uuid: record.filesystem_uuid.clone(),
        filesystem: record.filesystem.clone(),
    };
    command.validate()?;
    if record.id != registry_id
        || record.mount_path != mount_root.join(registry_id)
        || !valid_systemd_device_source(&record.device_source)
        || record.description != storage_mount_description(registry_id)
        || record
            .legacy_mount_major_minor
            .as_deref()
            .is_some_and(|identity| !valid_major_minor(identity))
        || record
            .block_device_major_minor
            .as_deref()
            .is_some_and(|identity| !valid_major_minor(identity))
    {
        bail!("storage mount registry entry is inconsistent")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_root_owned_directory(path: &Path, final_mode: u32) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if !path.is_absolute() || path == Path::new("/") {
        bail!("storage mount directory must be a non-root absolute path")
    }
    let mut current = PathBuf::from("/");
    for component in path.components() {
        let std::path::Component::Normal(name) = component else {
            if matches!(component, std::path::Component::RootDir) {
                continue;
            }
            bail!("storage mount directory contains an unsafe component")
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o022 != 0
                {
                    bail!("storage mount directory has unsafe ownership or permissions")
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(if current == path { final_mode } else { 0o755 })
                    .create(&current)
                    .with_context(|| {
                        format!("create storage mount directory {}", current.display())
                    })?;
                let metadata = fs::symlink_metadata(&current)?;
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o022 != 0
                {
                    bail!("created storage mount directory has unsafe ownership or permissions")
                }
                if current == path {
                    // DirBuilder's mode is filtered through the helper's systemd UMask=0007.
                    // Apply the already-validated exact mode after creation so secure 0755
                    // systemd drop-in directories do not become stranded at 0750.
                    fs::set_permissions(&current, fs::Permissions::from_mode(final_mode))
                        .context("set managed directory permissions")?;
                }
            }
            Err(error) => return Err(error).context("inspect storage mount directory"),
        }
    }
    if fs::symlink_metadata(path)?.permissions().mode() & 0o777 != final_mode {
        bail!("storage mount directory permissions do not match the managed policy")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn with_storage_mount_registry_lock<T>(
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = Path::new(STORAGE_MOUNTS_FILE)
        .parent()
        .context("storage mount registry has no parent")?;
    let metadata = fs::symlink_metadata(parent).context("inspect storage mount registry parent")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        bail!("storage mount registry parent is not securely owned")
    }
    let lock_path = parent.join(".storage-mounts.lock");
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .context("open storage mount registry lock")?;
    let lock_metadata = fs::symlink_metadata(&lock_path)?;
    if lock_metadata.file_type().is_symlink()
        || !lock_metadata.is_file()
        || lock_metadata.uid() != 0
        || lock_metadata.mode() & 0o077 != 0
    {
        bail!("storage mount registry lock is not securely owned")
    }
    // SAFETY: `lock` remains live for the complete critical section and is unlocked before drop.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock storage mount registry");
    }
    let result = operation();
    // SAFETY: this is the same live descriptor successfully locked above.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock storage mount registry");
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn with_managed_storage_topology_lock<T>(
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    with_managed_storage_topology_lock_at(parent, 0, || with_storage_mount_registry_lock(operation))
}

#[cfg(target_os = "linux")]
pub(crate) fn with_managed_storage_topology_lock_at<T>(
    parent: &Path,
    expected_owner: u32,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    with_container_volume_registry_lock_at(parent, expected_owner, operation)
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_luks_boot_directories() -> Result<()> {
    ensure_luks_boot_directories_at(
        Path::new(PRIVILEGED_STATE_DIRECTORY),
        Path::new(LUKS_BOOT_DIRECTORY),
        Path::new(LUKS_BOOT_CREDENTIAL_DIRECTORY),
        0,
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_luks_boot_directories_at(
    root: &Path,
    boot_dir: &Path,
    cred_dir: &Path,
    owner_uid: u32,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root_metadata = fs::symlink_metadata(root).context("inspect privileged state directory")?;
    if !root_metadata.is_dir()
        || root_metadata.file_type().is_symlink()
        || root_metadata.uid() != owner_uid
        || root_metadata.mode() & 0o022 != 0
    {
        bail!("privileged state directory is not securely root-owned")
    }
    for directory in [boot_dir, cred_dir] {
        match fs::symlink_metadata(directory) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == owner_uid
                    && metadata.mode() & 0o077 == 0 => {}
            Ok(_) => bail!("LUKS boot credential directory is not securely root-owned"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if directory.parent() != Some(root) && directory.parent() != Some(boot_dir) {
                    bail!("LUKS boot credential directory escaped its fixed parent")
                }
                fs::create_dir(directory).context("create fixed LUKS boot credential directory")?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
                let metadata = fs::symlink_metadata(directory)?;
                if metadata.uid() != owner_uid || metadata.mode() & 0o077 != 0 {
                    bail!("new LUKS boot credential directory is not securely owned")
                }
            }
            Err(error) => return Err(error).context("inspect LUKS boot credential directory"),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn with_luks_boot_registry_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    ensure_luks_boot_directories()?;
    let lock_path = Path::new(LUKS_BOOT_DIRECTORY).join("registry.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)
        .context("open LUKS boot registry lock")?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        bail!("LUKS boot registry lock is not securely root-owned")
    }
    // SAFETY: `lock` is an open descriptor to a fixed root-owned regular file and remains alive
    // until after the matching unlock below.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock LUKS boot registry");
    }
    let result = operation();
    // SAFETY: the same live descriptor is still locked by this function.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock LUKS boot registry");
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_luks_boot_record(id: &str, record: &LuksBootUnlockRecord) -> Result<()> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    if record.id != id
        || record.credential_name != format!("homekhelper-luks-{id}")
        || record.mapper != homekhelper_privileged::luks_mapper_for_device(&record.device)?
        || record.secret_key.is_empty()
        || record.secret_key.len() > 128
        || !record
            .secret_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("LUKS boot registry entry is invalid")
    }
    homekhelper_privileged::validate_luks_boot_record_fields(
        &record.device,
        &record.device_identity,
        &record.mapper,
        &record.mount,
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn read_luks_boot_registry_at(
    path: &Path,
    owner_uid: u32,
) -> Result<BTreeMap<String, LuksBootUnlockRecord>> {
    use std::os::unix::fs::MetadataExt;

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect LUKS boot registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("LUKS boot registry is not securely owned or exceeds its limit")
    }
    let registry: LuksBootUnlockRegistry =
        serde_json::from_slice(&fs::read(path)?).context("parse LUKS boot registry")?;
    if registry.volumes.len() > 128 {
        bail!("LUKS boot registry exceeds its entry limit")
    }
    for (id, record) in &registry.volumes {
        validate_luks_boot_record(id, record)?;
    }
    Ok(registry.volumes)
}

#[cfg(target_os = "linux")]
pub(crate) fn write_luks_boot_registry_at(
    boot_dir: &Path,
    registry_path: &Path,
    volumes: &BTreeMap<String, LuksBootUnlockRecord>,
    owner_uid: u32,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let parent_metadata = fs::symlink_metadata(boot_dir)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o077 != 0
    {
        bail!("LUKS boot registry parent is not securely root-owned")
    }
    for (id, record) in volumes {
        validate_luks_boot_record(id, record)?;
    }
    let borrowed = volumes
        .iter()
        .map(|(id, record)| (id.as_str(), record))
        .collect();
    let bytes = serde_json::to_vec(&LuksBootUnlockRegistryWrite { volumes: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("LUKS boot registry exceeds its size limit")
    }
    write_owned_atomic(registry_path, &bytes, 0o600, owner_uid)
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_libvirt_domain_uuid(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || ![8, 13, 18, 23].iter().all(|index| bytes[*index] == b'-')
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit())
    {
        bail!("configured libvirt domain UUID is invalid")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn read_secure_libvirt_config_owned_by(
    path: &Path,
    owner_uid: u32,
) -> Result<LibvirtFencingConfig> {
    use std::os::unix::fs::MetadataExt;

    let parent = path
        .parent()
        .context("libvirt fencing configuration has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("libvirt fencing configuration directory is not securely owned")
    }
    let metadata =
        fs::symlink_metadata(path).context("read libvirt fencing configuration metadata")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("libvirt fencing configuration is not a secure root-owned regular file")
    }
    let bytes = fs::read(path).context("read libvirt fencing configuration")?;
    let config: LibvirtFencingConfig =
        serde_json::from_slice(&bytes).context("parse libvirt fencing configuration")?;
    if config.clusters.is_empty() {
        bail!("libvirt fencing configuration has no cluster allowlist")
    }
    let valid_identity = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    };
    let mut configured_domains = BTreeSet::new();
    for (cluster, nodes) in &config.clusters {
        if !valid_identity(cluster) || nodes.is_empty() {
            bail!("libvirt fencing cluster allowlist has no nodes")
        }
        for (node, domain_uuid) in nodes {
            if !valid_identity(node) {
                bail!("libvirt fencing node identifier is invalid")
            }
            validate_libvirt_domain_uuid(domain_uuid)?;
            if !configured_domains.insert(domain_uuid.to_ascii_lowercase()) {
                bail!("libvirt fencing domain UUID is assigned more than once")
            }
        }
    }
    Ok(config)
}

#[cfg(target_os = "linux")]
pub(crate) fn decode_fixed_hex<const N: usize>(value: &str, description: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        bail!("{description} has an invalid encoded length")
    }
    let mut decoded = [0_u8; N];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let high = nibble(chunk[0]).context("invalid hexadecimal encoding")?;
        let low = nibble(chunk[1]).context("invalid hexadecimal encoding")?;
        decoded[index] = (high << 4) | low;
    }
    Ok(decoded)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_secure_libvirt_trust_owned_by(
    path: &Path,
    owner_uid: u32,
) -> Result<LibvirtFencingTrust> {
    use std::os::unix::fs::MetadataExt;

    let parent = path
        .parent()
        .context("libvirt trust configuration has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("libvirt trust configuration directory is not securely owned")
    }
    let metadata = fs::symlink_metadata(path).context("inspect libvirt trust configuration")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 16 * 1024
    {
        bail!("libvirt trust configuration is not a secure owner-owned file")
    }
    let bytes = fs::read(path).context("read libvirt trust configuration")?;
    let trust: LibvirtFencingTrust =
        serde_json::from_slice(&bytes).context("parse libvirt trust configuration")?;
    if trust.keys.is_empty()
        || trust.keys.len() > 32
        || trust.threshold == 0
        || trust.threshold > trust.keys.len()
    {
        bail!("libvirt fencing trust threshold or key count is invalid")
    }
    for (key_id, encoded_key) in &trust.keys {
        if key_id.is_empty()
            || key_id.len() > 64
            || !key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("libvirt fencing trust key ID is invalid")
        }
        let key_bytes = decode_fixed_hex::<32>(encoded_key, "public key")?;
        VerifyingKey::from_bytes(&key_bytes).context("parse Ed25519 trust key")?;
    }
    Ok(trust)
}

#[cfg(target_os = "linux")]
pub(crate) fn libvirt_grant_signing_bytes(
    claims: &homekhelper_privileged::LibvirtFenceGrantClaims,
) -> Result<Vec<u8>> {
    let mut bytes = b"HomeKhelper-LibvirtFenceGrant-v1\0".to_vec();
    bytes.extend(serde_json::to_vec(claims).context("serialize libvirt fencing grant")?);
    Ok(bytes)
}

#[cfg(target_os = "linux")]
pub(crate) fn unix_time_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock predates Unix epoch")?
        .as_secs())
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_libvirt_fence_grant_at(
    command: &LibvirtFenceCommand,
    trust_path: &Path,
    owner_uid: u32,
    now_unix_seconds: u64,
) -> Result<()> {
    use std::collections::BTreeSet;

    homekhelper_privileged::validate_libvirt_fence_command(command)?;
    let claims = &command.grant.claims;
    if claims.issued_at_unix_seconds > now_unix_seconds
        || claims.expires_at_unix_seconds <= now_unix_seconds
        || claims.expires_at_unix_seconds - claims.issued_at_unix_seconds > 300
        || now_unix_seconds - claims.issued_at_unix_seconds > 300
    {
        bail!("libvirt fencing grant is stale or expired")
    }
    let trust = read_secure_libvirt_trust_owned_by(trust_path, owner_uid)?;
    let message = libvirt_grant_signing_bytes(claims)?;
    let mut accepted = BTreeSet::new();
    for signed in &command.grant.signatures {
        if !accepted.insert(signed.key_id.as_str()) {
            bail!("libvirt fencing grant repeats a signing key")
        }
        let encoded_key = trust
            .keys
            .get(&signed.key_id)
            .context("libvirt fencing grant uses an untrusted key")?;
        let key_bytes = decode_fixed_hex::<32>(encoded_key, "public key")?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).context("parse Ed25519 trust key")?;
        let signature_bytes = decode_fixed_hex::<64>(&signed.signature_hex, "signature")?;
        let signature = Signature::from_bytes(&signature_bytes);
        verifying_key
            .verify_strict(&message, &signature)
            .context("libvirt fencing grant signature is invalid")?;
    }
    if accepted.len() < trust.threshold {
        bail!("libvirt fencing grant does not meet the trusted signing threshold")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn read_libvirt_fence_ledger_owned_by(
    path: &Path,
    owner_uid: u32,
) -> Result<LibvirtFenceLedger> {
    use std::os::unix::fs::MetadataExt;

    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != owner_uid
                || metadata.mode() & 0o077 != 0
                || metadata.len() > 256 * 1024
            {
                bail!("libvirt fencing ledger is not a secure root-owned file")
            }
            let bytes = fs::read(path).context("read libvirt fencing ledger")?;
            serde_json::from_slice(&bytes).context("parse libvirt fencing ledger")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(LibvirtFenceLedger::default())
        }
        Err(error) => Err(error).context("inspect libvirt fencing ledger"),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn write_libvirt_fence_ledger_owned_by(
    path: &Path,
    ledger: &LibvirtFenceLedger,
    owner_uid: u32,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let bytes = serde_json::to_vec(ledger).context("serialize libvirt fencing ledger")?;
    if bytes.len() > 256 * 1024 {
        bail!("libvirt fencing ledger exceeds its size limit")
    }
    let parent = path
        .parent()
        .context("libvirt fencing ledger has no parent")?;
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        bail!("libvirt fencing ledger directory is not securely owned")
    }
    let temporary = parent.join(format!(".libvirt-fencing-{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .context("create temporary libvirt fencing ledger")?;
    let result = (|| {
        file.write_all(&bytes)
            .context("write libvirt fencing ledger")?;
        file.sync_all().context("sync libvirt fencing ledger")?;
        fs::rename(&temporary, path).context("install libvirt fencing ledger")?;
        File::open(parent)?
            .sync_all()
            .context("sync libvirt fencing ledger directory")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn libvirt_command(virsh: &Path, arguments: &[&str]) -> Result<String> {
    let mut child = Command::new(virsh)
        .env_clear()
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .args(["--connect", "qemu:///system"])
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("execute fixed libvirt operation")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(10),
        "fixed libvirt operation",
    )?;
    if !status.success() {
        bail!("fixed libvirt operation failed")
    }
    let stdout = child
        .stdout
        .take()
        .context("capture fixed libvirt output")?;
    let mut output = Vec::new();
    stdout
        .take(16 * 1024 + 1)
        .read_to_end(&mut output)
        .context("read fixed libvirt output")?;
    if output.len() > 16 * 1024 {
        bail!("libvirt returned unexpectedly large output")
    }
    String::from_utf8(output).context("libvirt returned non-UTF-8 output")
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_libvirt_persistent_off(virsh: &Path, domain_uuid: &str) -> Result<()> {
    validate_libvirt_domain_uuid(domain_uuid)?;
    let domain_state = libvirt_command(virsh, &["domstate", "--domain", domain_uuid])?;
    if domain_state.trim() != "shut off" {
        bail!("allowlisted libvirt domain is not shut off")
    }
    let info = libvirt_command(virsh, &["dominfo", "--domain", domain_uuid])?;
    let has_uuid = info.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, value)| {
            key.trim() == "UUID" && value.trim().eq_ignore_ascii_case(domain_uuid)
        })
    });
    let autostart_disabled = info.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, value)| key.trim() == "Autostart" && value.trim() == "disable")
    });
    if !has_uuid || !autostart_disabled {
        bail!("libvirt did not confirm exact UUID and persistent autostart disablement")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) struct LibvirtFenceLock(pub(crate) PathBuf);

#[cfg(target_os = "linux")]
impl Drop for LibvirtFenceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        if let Some(parent) = self.0.parent() {
            let _ = File::open(parent).and_then(|directory| directory.sync_all());
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn acquire_libvirt_fence_lock(path: &Path, owner_uid: u32) -> Result<LibvirtFenceLock> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let parent = path
        .parent()
        .context("libvirt fencing lock has no parent")?;
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        bail!("libvirt fencing lock directory is not securely owned")
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .context("libvirt fencing lock is held or unavailable")?;
    writeln!(file, "pid={}", std::process::id())?;
    file.sync_all()?;
    File::open(parent)?.sync_all()?;
    Ok(LibvirtFenceLock(path.to_path_buf()))
}

#[cfg(target_os = "linux")]
pub(crate) fn fence_libvirt_domain_with(
    command: &LibvirtFenceCommand,
    backend: &LibvirtFenceBackend<'_>,
) -> Result<LibvirtFenceReceipt> {
    let _lock = acquire_libvirt_fence_lock(backend.lock_path, backend.owner_uid)?;
    verify_libvirt_fence_grant_at(
        command,
        backend.trust_path,
        backend.owner_uid,
        backend.now_unix_seconds,
    )?;
    let config = read_secure_libvirt_config_owned_by(backend.config_path, backend.owner_uid)?;
    let domain_uuid = config
        .clusters
        .get(&command.cluster_id)
        .and_then(|nodes| nodes.get(&command.node_id))
        .context("requested node is not in the libvirt fencing allowlist")?
        .clone();
    let mut ledger = read_libvirt_fence_ledger_owned_by(backend.ledger_path, backend.owner_uid)?;
    let ledger_key = format!("{}:{}", command.cluster_id, command.node_id);
    if let Some(previous) = ledger.fences.get(&ledger_key) {
        if previous.cluster_id != command.cluster_id {
            bail!("node identity is already fenced under a different cluster")
        }
        if command.authority_epoch < previous.authority_epoch {
            bail!("libvirt fence request would roll back the authority epoch")
        }
        if command.authority_epoch == previous.authority_epoch
            && previous.operation_id != command.operation_id
        {
            bail!("libvirt fence epoch is already bound to another operation")
        }
    }

    // Persist intent before the first libvirt mutation. If the helper or host stops between
    // disabling autostart and writing the completed receipt, the pending record still blocks
    // this VM from holding policy authority after restart. Repeating the same signed operation
    // is safe: the fixed libvirt operations below are idempotent and the epoch/operation binding
    // above rejects a conflicting retry.
    let record = LibvirtFenceRecord {
        cluster_id: command.cluster_id.clone(),
        node_id: command.node_id.clone(),
        domain_uuid: domain_uuid.clone(),
        authority_epoch: command.authority_epoch,
        operation_id: command.operation_id.clone(),
        state: LibvirtFenceRecordState::Pending,
    };
    ledger.fences.insert(ledger_key.clone(), record.clone());
    write_libvirt_fence_ledger_owned_by(backend.ledger_path, &ledger, backend.owner_uid)
        .context("durably record pending libvirt fence before stopping VM")?;

    if let Err(error) = libvirt_command(backend.virsh, &["autostart", "--disable", &domain_uuid]) {
        return Err(error).context("disable persistent libvirt autostart");
    }
    let state = libvirt_command(backend.virsh, &["domstate", "--domain", &domain_uuid])?;
    if state.trim() != "shut off" {
        libvirt_command(backend.virsh, &["destroy", "--domain", &domain_uuid])
            .context("force-stop allowlisted libvirt domain")?;
    }
    validate_libvirt_persistent_off(backend.virsh, &domain_uuid)?;

    let mut record = record;
    record.state = LibvirtFenceRecordState::Fenced;
    ledger.fences.insert(ledger_key, record);
    write_libvirt_fence_ledger_owned_by(backend.ledger_path, &ledger, backend.owner_uid)
        .context("durably record persistent libvirt fence")?;
    Ok(LibvirtFenceReceipt {
        cluster_id: command.cluster_id.clone(),
        node_id: command.node_id.clone(),
        domain_uuid,
        authority_epoch: command.authority_epoch,
        operation_id: command.operation_id.clone(),
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_libvirt_fence_with(
    command: &LibvirtFenceCommand,
    backend: &LibvirtFenceBackend<'_>,
) -> Result<LibvirtFenceReceipt> {
    let _lock = acquire_libvirt_fence_lock(backend.lock_path, backend.owner_uid)?;
    verify_libvirt_fence_grant_at(
        command,
        backend.trust_path,
        backend.owner_uid,
        backend.now_unix_seconds,
    )?;
    let config = read_secure_libvirt_config_owned_by(backend.config_path, backend.owner_uid)?;
    let domain_uuid = config
        .clusters
        .get(&command.cluster_id)
        .and_then(|nodes| nodes.get(&command.node_id))
        .context("requested node is not in the libvirt fencing allowlist")?;
    let ledger = read_libvirt_fence_ledger_owned_by(backend.ledger_path, backend.owner_uid)?;
    let ledger_key = format!("{}:{}", command.cluster_id, command.node_id);
    let record = ledger
        .fences
        .get(&ledger_key)
        .context("no durable libvirt fencing record exists")?;
    if record.cluster_id != command.cluster_id
        || record.domain_uuid != *domain_uuid
        || record.authority_epoch != command.authority_epoch
        || record.operation_id != command.operation_id
        || record.state != LibvirtFenceRecordState::Fenced
    {
        bail!("durable libvirt fencing record is incomplete or does not match the request")
    }
    validate_libvirt_persistent_off(backend.virsh, domain_uuid)?;
    Ok(LibvirtFenceReceipt {
        cluster_id: command.cluster_id.clone(),
        node_id: command.node_id.clone(),
        domain_uuid: domain_uuid.clone(),
        authority_epoch: command.authority_epoch,
        operation_id: command.operation_id.clone(),
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn check_libvirt_authority_with(
    command: &LibvirtAuthorityCheckCommand,
    backend: &LibvirtFenceBackend<'_>,
) -> Result<()> {
    use homekhelper_privileged::validate_libvirt_authority_check;

    validate_libvirt_authority_check(command)?;
    let _lock = acquire_libvirt_fence_lock(backend.lock_path, backend.owner_uid)?;
    let config = read_secure_libvirt_config_owned_by(backend.config_path, backend.owner_uid)?;
    let domain_uuid = config
        .clusters
        .get(&command.cluster_id)
        .and_then(|nodes| nodes.get(&command.node_id))
        .context("requested node is not in the local libvirt fencing allowlist")?;
    let ledger = read_libvirt_fence_ledger_owned_by(backend.ledger_path, backend.owner_uid)?;
    if ledger
        .fences
        .contains_key(&format!("{}:{}", command.cluster_id, command.node_id))
    {
        bail!("node has a durable libvirt fence record and requires explicit re-enrollment")
    }

    let state = libvirt_command(backend.virsh, &["domstate", "--domain", domain_uuid])?;
    if state.trim() != "running" {
        bail!("allowlisted libvirt domain is not running")
    }
    let info = libvirt_command(backend.virsh, &["dominfo", "--domain", domain_uuid])?;
    let autostart = info
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("Autostart")
                .then_some(value.trim())
        })
        .ok_or_else(|| anyhow!("libvirt did not report domain autostart state"))?;
    if !autostart.eq_ignore_ascii_case("enable") {
        bail!("allowlisted libvirt domain does not have persistent autostart enabled")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn write_root_owned_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_owned_atomic(path, bytes, mode, 0)
}

#[cfg(target_os = "linux")]
pub(crate) fn write_owned_atomic(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    owner_uid: u32,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = path.parent().context("atomic file has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir()
        || parent_metadata.file_type().is_symlink()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("atomic file parent is not securely root-owned")
    }
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != owner_uid
            || metadata.mode() & 0o077 != 0)
    {
        bail!("atomic file destination is not securely root-owned")
    }
    let temporary = parent.join(format!(".luks-boot-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn prune_expired_core_release_candidates(
    root: &Path,
    active_job: uuid::Uuid,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    for entry in fs::read_dir(root).context("list root-only core release candidates")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            bail!("core release candidate root contains a non-UTF-8 entry")
        };
        let Ok(job_id) = uuid::Uuid::parse_str(name) else {
            bail!("core release candidate root contains an unexpected entry")
        };
        if job_id == active_job {
            continue;
        }
        let path = entry.path();
        let metadata =
            fs::symlink_metadata(&path).context("inspect abandoned core release candidate")?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
        {
            bail!("abandoned core release candidate has unsafe metadata")
        }
        let expired = metadata
            .modified()
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age >= CORE_RELEASE_CANDIDATE_MAX_AGE);
        if expired {
            fs::remove_dir_all(&path).context("remove expired core release candidate")?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn read_root_core_release_candidate_id(candidate: &Path) -> Result<uuid::Uuid> {
    use std::os::unix::fs::MetadataExt;

    let expected_root = Path::new(CORE_RELEASE_PREPARED_ROOT);
    let job_directory = candidate
        .parent()
        .context("core release candidate has no job directory")?;
    if job_directory.parent() != Some(expected_root) {
        bail!("core release candidate is outside its fixed root-only directory")
    }
    for path in [expected_root, job_directory, candidate] {
        let metadata = fs::symlink_metadata(path).context("inspect core release candidate path")?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
        {
            bail!("core release candidate directories must be root-only real directories")
        }
    }
    let manifest = candidate.join("generation.json");
    let metadata =
        fs::symlink_metadata(&manifest).context("inspect prepared generation manifest")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 1024 * 1024
    {
        bail!("prepared generation manifest has unsafe metadata")
    }
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).context("read prepared generation manifest")?)?;
    let id = value
        .get("id")
        .or_else(|| {
            value
                .get("unsigned")
                .and_then(|unsigned| unsigned.get("id"))
        })
        .and_then(serde_json::Value::as_str)
        .context("prepared generation manifest has no unsigned id")?;
    uuid::Uuid::parse_str(id).context("prepared generation manifest id is invalid")
}

#[cfg(target_os = "linux")]
pub(crate) fn read_podman_runtime_override(path: &Path) -> Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect Podman runtime override"),
    };
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o644
        || metadata.len() > 4096
    {
        bail!("Podman runtime override is not a bounded root-owned regular file")
    }
    fs::read(path)
        .map(Some)
        .context("read HomeKhelper Podman runtime override")
}

#[cfg(target_os = "linux")]
pub(crate) fn write_podman_runtime_override(path: &Path, contents: &[u8]) -> Result<()> {
    if contents != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
        && contents
            != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
    {
        bail!("Podman runtime override content is not one of the fixed settings")
    }
    let parent = path
        .parent()
        .context("Podman runtime override has no parent")?;
    ensure_root_owned_directory(parent, 0o755)?;
    if let Some(current) = read_podman_runtime_override(path)?
        && current != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=true\n"
        && current
            != b"# Managed by HomeKhelper. Do not edit.\n[Service]\nEnvironment=HOMEKHELPER_PODMAN_RUNTIME=false\n"
    {
        bail!("refusing to replace an unrecognized Podman runtime override")
    }
    let temporary = parent.join(format!(".homekhelper-podman-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .context("create temporary Podman runtime override")?;
    let result = (|| -> Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644))?;
        fs::rename(&temporary, path).context("publish Podman runtime override")?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn with_podman_runtime_config_lock<T>(
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    const LOCK_PATH: &str = "/run/homekhelper-podman-runtime.lock";
    let parent = Path::new("/run");
    let metadata = fs::symlink_metadata(parent).context("inspect Podman runtime lock parent")?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        bail!("Podman runtime lock parent is not securely root-owned")
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(LOCK_PATH)
        .context("open Podman runtime configuration lock")?;
    let metadata = lock.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        bail!("Podman runtime configuration lock is not a private root-owned file")
    }
    // SAFETY: `lock` owns a successfully opened regular-file descriptor and remains alive for
    // the entire lock scope; flock only changes this descriptor's advisory lock state.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock Podman runtime configuration");
    }
    let result = operation();
    // SAFETY: the same live `lock` descriptor acquired LOCK_EX above is used to release that
    // advisory lock; no pointer or memory access is involved.
    let unlock = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    if unlock != 0 {
        let error = std::io::Error::last_os_error();
        return match result {
            Ok(_) => Err(error).context("unlock Podman runtime configuration"),
            Err(operation_error) => Err(operation_error).context(format!(
                "Podman runtime configuration lock could not be released: {error}"
            )),
        };
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn luks_boot_credential_path_in(cred_dir: &Path, id: &str) -> Result<PathBuf> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    Ok(cred_dir.join(format!("{id}.cred")))
}

#[cfg(target_os = "linux")]
pub(crate) fn read_luks_boot_credential_file_at(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<Vec<u8>>> {
    use std::os::unix::fs::MetadataExt;

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect encrypted LUKS credential"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || !(1..=homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES as u64).contains(&metadata.len())
    {
        bail!("encrypted LUKS credential is not securely owned or exceeds its size limit")
    }
    let bytes = fs::read(path).context("read encrypted LUKS credential")?;
    if bytes.len() as u64 != metadata.len() {
        bail!("encrypted LUKS credential changed while it was read")
    }
    Ok(Some(bytes))
}

#[cfg(target_os = "linux")]
pub(crate) fn encrypt_luks_boot_key(id: &str, key: &[u8]) -> Result<Vec<u8>> {
    use zeroize::Zeroize;

    let name = format!("homekhelper-luks-{id}");
    let mut ciphertext = systemd_creds_tpm_named(
        "encrypt",
        key,
        homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES,
        &name,
    )?;
    let mut decrypted = systemd_creds_tpm_named(
        "decrypt",
        &ciphertext,
        homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES,
        &name,
    )?;
    if decrypted.as_slice() != key {
        decrypted.zeroize();
        ciphertext.zeroize();
        bail!("systemd TPM credential round trip did not match the LUKS key")
    }
    decrypted.zeroize();
    Ok(ciphertext)
}

#[cfg(target_os = "linux")]
pub(crate) trait LuksBootBackend {
    fn owner_uid(&self) -> u32;
    fn boot_dir(&self) -> &Path;
    fn cred_dir(&self) -> &Path;
    fn registry_path(&self) -> &Path;
    fn verify_device_identity(&self, device: &Path, identity: &str) -> Result<()>;
    fn test_key(&self, device: &Path, identity: &str, key: &[u8]) -> Result<bool>;
    fn add_key(&self, device: &Path, identity: &str, old_key: &[u8], new_key: &[u8]) -> Result<()>;
    fn remove_key(&self, device: &Path, identity: &str, key: &[u8]) -> Result<()>;
    fn ensure_unmounted(&self, device: &Path) -> Result<()>;
    fn ensure_no_holders(&self, device: &Path) -> Result<()>;
    fn read_storage_mounts(&self) -> Result<BTreeMap<String, StorageMountRecord>>;
    fn encrypt_boot_key(&self, id: &str, key: &[u8]) -> Result<Vec<u8>>;
    fn enable_boot_unit(&self, id: &str) -> Result<()>;
    fn disable_boot_unit(&self, id: &str) -> Result<()>;
    fn open_and_mount(&self, command: &LuksOpenAndMountCommand) -> Result<()>;
}

#[cfg(target_os = "linux")]
struct LinuxLuksBootBackend;

#[cfg(target_os = "linux")]
impl LuksBootBackend for LinuxLuksBootBackend {
    fn owner_uid(&self) -> u32 {
        0
    }

    fn boot_dir(&self) -> &Path {
        Path::new(LUKS_BOOT_DIRECTORY)
    }

    fn cred_dir(&self) -> &Path {
        Path::new(LUKS_BOOT_CREDENTIAL_DIRECTORY)
    }

    fn registry_path(&self) -> &Path {
        Path::new(LUKS_BOOT_REGISTRY_FILE)
    }

    fn verify_device_identity(&self, device: &Path, identity: &str) -> Result<()> {
        verify_luks_device_identity(device, identity)
    }

    fn test_key(&self, device: &Path, identity: &str, key: &[u8]) -> Result<bool> {
        test_luks_key(device, identity, key)
    }

    fn add_key(&self, device: &Path, identity: &str, old_key: &[u8], new_key: &[u8]) -> Result<()> {
        add_luks_key(device, identity, old_key, new_key)
    }

    fn remove_key(&self, device: &Path, identity: &str, key: &[u8]) -> Result<()> {
        remove_luks_key(device, identity, key)
    }

    fn ensure_unmounted(&self, device: &Path) -> Result<()> {
        ensure_storage_device_is_unmounted(device)
    }

    fn ensure_no_holders(&self, device: &Path) -> Result<()> {
        ensure_luks_device_has_no_holders(device)
    }

    fn read_storage_mounts(&self) -> Result<BTreeMap<String, StorageMountRecord>> {
        read_storage_mount_registry()
    }

    fn encrypt_boot_key(&self, id: &str, key: &[u8]) -> Result<Vec<u8>> {
        encrypt_luks_boot_key(id, key)
    }

    fn enable_boot_unit(&self, id: &str) -> Result<()> {
        enable_luks_boot_unit(id)
    }

    fn disable_boot_unit(&self, id: &str) -> Result<()> {
        disable_luks_boot_unit(id)
    }

    fn open_and_mount(&self, command: &LuksOpenAndMountCommand) -> Result<()> {
        LinuxActions::default()
            .open_luks_and_mount(command)
            .map(|_| ())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn provision_luks_boot_unlock(
    command: &LuksBootUnlockProvisionCommand,
) -> Result<String> {
    command.validate()?;
    with_luks_boot_registry_lock(|| provision_luks_boot_unlock_with(command, &LinuxLuksBootBackend))
}

#[cfg(target_os = "linux")]
pub(crate) fn provision_luks_boot_unlock_with(
    command: &LuksBootUnlockProvisionCommand,
    backend: &dyn LuksBootBackend,
) -> Result<String> {
    command.validate()?;
    let owner_uid = backend.owner_uid();
    backend.verify_device_identity(&command.device, &command.device_identity)?;
    if !backend.test_key(&command.device, &command.device_identity, &command.key.0)? {
        bail!("LUKS boot credential does not unlock the selected device")
    }
    let mounts = backend.read_storage_mounts()?;
    let registered_mount = mounts
        .get(&command.mount.id)
        .context("LUKS boot unlock requires an already registered storage mount")?;
    if registered_mount.filesystem_uuid != command.mount.filesystem_uuid
        || registered_mount.filesystem != command.mount.filesystem
        || registered_mount.device_source != Path::new("/dev/mapper").join(&command.mapper)
    {
        bail!("registered storage mount does not match the LUKS mapper and filesystem")
    }
    let name = command.credential_name()?;
    let credential = backend.encrypt_boot_key(&command.id, &command.key.0)?;
    let path = luks_boot_credential_path_in(backend.cred_dir(), &command.id)?;
    let previous_credential = read_luks_boot_credential_file_at(&path, owner_uid)?;
    let mut volumes = read_luks_boot_registry_at(backend.registry_path(), owner_uid)?;
    let previous_registry = volumes.clone();
    let record = LuksBootUnlockRecord {
        id: command.id.clone(),
        device: command.device.clone(),
        device_identity: command.device_identity.clone(),
        mapper: command.mapper.clone(),
        secret_key: command.secret_key.clone(),
        mount: command.mount.clone(),
        credential_name: name.clone(),
    };
    if volumes
        .values()
        .any(|entry| entry.device_identity == record.device_identity && entry.id != record.id)
    {
        bail!("selected LUKS device already has a different boot-unlock enrollment")
    }
    volumes.insert(command.id.clone(), record);
    let result = (|| -> Result<()> {
        write_owned_atomic(&path, &credential, 0o600, owner_uid)?;
        write_luks_boot_registry_at(
            backend.boot_dir(),
            backend.registry_path(),
            &volumes,
            owner_uid,
        )?;
        backend.enable_boot_unit(&command.id)
    })();
    if let Err(error) = result {
        let rollback_files = restore_luks_boot_files_at(
            backend.cred_dir(),
            backend.boot_dir(),
            backend.registry_path(),
            &command.id,
            previous_credential.as_deref(),
            &previous_registry,
            owner_uid,
        );
        let rollback_unit = if previous_credential.is_none() {
            backend.disable_boot_unit(&command.id)
        } else {
            Ok(())
        };
        if let Err(rollback_error) = rollback_files {
            bail!(
                "LUKS boot enrollment failed ({error:#}); credential/registry rollback also failed ({rollback_error:#})"
            )
        }
        if let Err(rollback_error) = rollback_unit {
            bail!(
                "LUKS boot enrollment failed ({error:#}); unit rollback also failed ({rollback_error:#})"
            )
        }
        return Err(error).context("LUKS boot enrollment failed; prior state restored");
    }
    Ok(name)
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_luks_boot_files_at(
    cred_dir: &Path,
    boot_dir: &Path,
    registry_path: &Path,
    id: &str,
    credential: Option<&[u8]>,
    volumes: &BTreeMap<String, LuksBootUnlockRecord>,
    owner_uid: u32,
) -> Result<()> {
    let path = luks_boot_credential_path_in(cred_dir, id)?;
    match credential {
        Some(bytes) => write_owned_atomic(&path, bytes, 0o600, owner_uid)?,
        None => match fs::remove_file(&path) {
            Ok(()) => sync_directory(cred_dir)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).context("remove staged LUKS credential during rollback");
            }
        },
    }
    write_luks_boot_registry_at(boot_dir, registry_path, volumes, owner_uid)
}

#[cfg(target_os = "linux")]
pub(crate) fn enable_luks_boot_unit(id: &str) -> Result<()> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    let unit = format!("homekhelper-luks-boot@{id}.service");
    let status = system_command("systemctl")
        .args(["enable", "--no-reload", &unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("enable fixed LUKS boot unit")?;
    if !status.success() {
        bail!("systemd refused to enable the fixed LUKS boot unit")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn disable_luks_boot_unit(id: &str) -> Result<()> {
    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    let unit = format!("homekhelper-luks-boot@{id}.service");
    let status = system_command("systemctl")
        .args(["disable", "--no-reload", &unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("disable fixed LUKS boot unit")?;
    if !status.success() {
        bail!("systemd refused to disable the fixed LUKS boot unit")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn revoke_luks_boot_unlock(command: &LuksBootUnlockRevokeCommand) -> Result<()> {
    command.validate()?;
    with_luks_boot_registry_lock(|| revoke_luks_boot_unlock_with(command, &LinuxLuksBootBackend))
}

#[cfg(target_os = "linux")]
pub(crate) fn revoke_luks_boot_unlock_with(
    command: &LuksBootUnlockRevokeCommand,
    backend: &dyn LuksBootBackend,
) -> Result<()> {
    command.validate()?;
    let owner_uid = backend.owner_uid();
    backend.verify_device_identity(&command.device, &command.device_identity)?;
    let mut volumes = read_luks_boot_registry_at(backend.registry_path(), owner_uid)?;
    let record = volumes
        .get(&command.id)
        .context("LUKS boot-unlock enrollment is not registered")?;
    if record.device != command.device
        || record.device_identity != command.device_identity
        || record.mount.id != command.mount_id
    {
        bail!("LUKS boot-unlock record does not match the selected device")
    }
    let cred_path = luks_boot_credential_path_in(backend.cred_dir(), &command.id)?;
    let previous_credential = read_luks_boot_credential_file_at(&cred_path, owner_uid)?
        .context("registered LUKS boot credential is missing")?;
    let previous_registry = volumes.clone();
    if let Err(error) = backend.disable_boot_unit(&command.id) {
        return match backend.enable_boot_unit(&command.id) {
            Ok(()) => {
                Err(error).context("could not disable LUKS boot unit; previous enablement restored")
            }
            Err(rollback_error) => Err(error).context(format!(
                "could not disable LUKS boot unit and could not restore enablement: {rollback_error:#}"
            )),
        };
    }
    volumes.remove(&command.id);
    let result = (|| -> Result<()> {
        write_luks_boot_registry_at(
            backend.boot_dir(),
            backend.registry_path(),
            &volumes,
            owner_uid,
        )?;
        fs::remove_file(&cred_path)?;
        sync_directory(backend.cred_dir())?;
        Ok(())
    })();
    if let Err(error) = result {
        let rollback = restore_luks_boot_files_at(
            backend.cred_dir(),
            backend.boot_dir(),
            backend.registry_path(),
            &command.id,
            Some(&previous_credential),
            &previous_registry,
            owner_uid,
        );
        let reenable = backend.enable_boot_unit(&command.id);
        if let Err(rollback_error) = rollback {
            bail!("revocation failed ({error:#}); state rollback also failed ({rollback_error:#})")
        }
        if let Err(rollback_error) = reenable {
            bail!(
                "revocation failed ({error:#}); unit re-enable rollback also failed ({rollback_error:#})"
            )
        }
        return Err(error).context("LUKS boot-unlock revocation failed; previous state restored");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn rotate_luks_key_locked(command: &LuksRotateKeyCommand) -> Result<()> {
    rotate_luks_key_with(command, &LinuxLuksBootBackend)
}

#[cfg(target_os = "linux")]
pub(crate) fn rotate_luks_key_with(
    command: &LuksRotateKeyCommand,
    backend: &dyn LuksBootBackend,
) -> Result<()> {
    backend.verify_device_identity(&command.device, &command.device_identity)?;
    backend.ensure_unmounted(&command.device)?;
    backend.ensure_no_holders(&command.device)?;
    if command.old_key.0 == command.new_key.0 {
        bail!("replacement LUKS key must differ from the current key")
    }
    let old_key_works = backend.test_key(
        &command.device,
        &command.device_identity,
        &command.old_key.0,
    )?;
    let new_key_works = backend.test_key(
        &command.device,
        &command.device_identity,
        &command.new_key.0,
    )?;
    if !old_key_works {
        if new_key_works {
            sync_luks_boot_credentials_for_rotation_with(command, backend)?;
            return Ok(());
        }
        bail!("neither supplied LUKS key is valid")
    }
    if !new_key_works {
        backend.add_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
            &command.new_key.0,
        )?;
        if !backend.test_key(
            &command.device,
            &command.device_identity,
            &command.new_key.0,
        )? {
            bail!("replacement LUKS key verification failed; the old key remains usable")
        }
    }
    sync_luks_boot_credentials_for_rotation_with(command, backend)?;
    for _ in 0..32 {
        if !backend.test_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
        )? {
            break;
        }
        let removal = backend.remove_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
        );
        let old_key_still_works = backend.test_key(
            &command.device,
            &command.device_identity,
            &command.old_key.0,
        )?;
        if removal.is_err() && old_key_still_works {
            return removal
                .context("remove previous LUKS key while retaining the verified replacement");
        }
        if old_key_still_works {
            bail!("previous LUKS key remains valid after removing a matching keyslot")
        }
    }
    if backend.test_key(
        &command.device,
        &command.device_identity,
        &command.old_key.0,
    )? {
        bail!("previous LUKS key remains valid after keyslot rotation")
    }
    if !backend.test_key(
        &command.device,
        &command.device_identity,
        &command.new_key.0,
    )? {
        bail!("replacement LUKS key could not be verified after removing the previous key")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn sync_luks_boot_credentials_for_rotation_with(
    command: &LuksRotateKeyCommand,
    backend: &dyn LuksBootBackend,
) -> Result<()> {
    let owner_uid = backend.owner_uid();
    match fs::symlink_metadata(backend.registry_path()) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect LUKS boot registry before key rotation"),
    }
    {
        let mut volumes = read_luks_boot_registry_at(backend.registry_path(), owner_uid)?;
        let ids: Vec<String> = volumes
            .iter()
            .filter(|(_, record)| {
                record.device == command.device
                    && record.device_identity == command.device_identity
                    && record.secret_key == command.old_secret_key
            })
            .map(|(id, _)| id.clone())
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let old_registry = volumes.clone();
        let mut old_credentials = BTreeMap::new();
        for id in &ids {
            old_credentials.insert(
                id.clone(),
                fs::read(luks_boot_credential_path_in(backend.cred_dir(), id)?)?,
            );
        }
        let mut encrypted = BTreeMap::new();
        for id in &ids {
            encrypted.insert(
                id.clone(),
                backend.encrypt_boot_key(id, &command.new_key.0)?,
            );
            let record = volumes.get_mut(id).context("rotation record disappeared")?;
            record.secret_key.clone_from(&command.new_secret_key);
        }
        let result = (|| -> Result<()> {
            for (id, bytes) in &encrypted {
                write_owned_atomic(
                    &luks_boot_credential_path_in(backend.cred_dir(), id)?,
                    bytes,
                    0o600,
                    owner_uid,
                )?;
            }
            write_luks_boot_registry_at(
                backend.boot_dir(),
                backend.registry_path(),
                &volumes,
                owner_uid,
            )
        })();
        if let Err(error) = result {
            for (id, bytes) in &old_credentials {
                if let Ok(path) = luks_boot_credential_path_in(backend.cred_dir(), id) {
                    let _ = write_owned_atomic(&path, bytes, 0o600, owner_uid);
                }
            }
            let _ = write_luks_boot_registry_at(
                backend.boot_dir(),
                backend.registry_path(),
                &old_registry,
                owner_uid,
            );
            return Err(error)
                .context("LUKS key rotation could not synchronize its TPM boot credential");
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_luks_boot_key_from_systemd_at(
    id: &str,
    registry_path: &Path,
    credentials_dir: &Path,
    owner_uid: u32,
) -> Result<LuksKeyMaterial> {
    use std::os::unix::fs::MetadataExt;

    homekhelper_privileged::validate_luks_boot_unlock_id(id)?;
    let expected_name = format!("homekhelper-luks-{id}");
    let registry = read_luks_boot_registry_at(registry_path, owner_uid)?;
    let record = registry
        .get(id)
        .context("LUKS boot-unlock id is not registered")?;
    if record.credential_name != expected_name {
        bail!("LUKS boot credential name does not match its registry id")
    }
    let metadata =
        fs::symlink_metadata(credentials_dir).context("inspect systemd credential directory")?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
    {
        bail!("systemd credential directory is not securely root-owned")
    }
    let path = credentials_dir.join(expected_name);
    let metadata = fs::symlink_metadata(&path).context("inspect decrypted systemd credential")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner_uid
        || metadata.mode() & 0o077 != 0
        || !(8..=4096).contains(&(metadata.len() as usize))
    {
        bail!("decrypted LUKS systemd credential is not securely owned or has an invalid size")
    }
    let key = LuksKeyMaterial(fs::read(path).context("read systemd LUKS credential")?);
    homekhelper_privileged::validate_luks_key(&key)?;
    Ok(key)
}

#[cfg(target_os = "linux")]
pub(crate) fn run_luks_boot_unlock(id: &str) -> Result<()> {
    with_luks_boot_registry_lock(|| run_luks_boot_unlock_locked(id))
}

#[cfg(target_os = "linux")]
pub(crate) fn run_luks_boot_unlock_locked(id: &str) -> Result<()> {
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY")
        .context("systemd did not provide a credential directory")?;
    run_luks_boot_unlock_with(id, &PathBuf::from(directory), &LinuxLuksBootBackend)
}

#[cfg(target_os = "linux")]
pub(crate) fn run_luks_boot_unlock_with(
    id: &str,
    credentials_dir: &Path,
    backend: &dyn LuksBootBackend,
) -> Result<()> {
    let volumes = read_luks_boot_registry_at(backend.registry_path(), backend.owner_uid())?;
    let record = volumes
        .get(id)
        .context("LUKS boot-unlock id is not registered")?;
    backend.verify_device_identity(&record.device, &record.device_identity)?;
    let key = read_luks_boot_key_from_systemd_at(
        id,
        backend.registry_path(),
        credentials_dir,
        backend.owner_uid(),
    )?;
    let command = LuksOpenAndMountCommand {
        device: record.device.clone(),
        device_identity: record.device_identity.clone(),
        mapper: record.mapper.clone(),
        key,
        mount: record.mount.clone(),
    };
    backend
        .open_and_mount(&command)
        .context("LUKS boot unlock or managed mount failed")
}
