//! Storage mounts.

use super::*;

#[cfg(target_os = "linux")]
pub(crate) fn read_storage_mount_registry() -> Result<BTreeMap<String, StorageMountRecord>> {
    use std::os::unix::fs::MetadataExt;

    let path = Path::new(STORAGE_MOUNTS_FILE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect storage mount registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("storage mount registry is not securely owned or exceeds its limit")
    }
    let registry: StorageMountRegistry =
        serde_json::from_slice(&fs::read(path)?).context("parse storage mount registry")?;
    if registry.mounts.len() > 128 {
        bail!("storage mount registry exceeds its entry limit")
    }
    for (id, record) in &registry.mounts {
        validate_storage_mount_record(id, record, Path::new(STORAGE_MOUNT_ROOT))?;
    }
    Ok(registry.mounts)
}

#[cfg(target_os = "linux")]
pub(crate) fn write_storage_mount_registry(
    mounts: &BTreeMap<String, StorageMountRecord>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let destination = Path::new(STORAGE_MOUNTS_FILE);
    let parent = destination
        .parent()
        .context("storage mount registry has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink()
        || !parent_metadata.is_dir()
        || parent_metadata.uid() != 0
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("storage mount registry parent is not securely owned")
    }
    if let Ok(metadata) = fs::symlink_metadata(destination)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0)
    {
        bail!("storage mount registry is not securely owned")
    }
    let borrowed = mounts
        .iter()
        .map(|(id, record)| (id.as_str(), record))
        .collect();
    let bytes = serde_json::to_vec(&StorageMountRegistryWrite { mounts: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("storage mount registry exceeds its size limit")
    }
    let temporary = parent.join(format!(".storage-mounts-{}.tmp", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .context("create temporary storage mount registry")?;
    let result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, destination)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn storage_mount_description(id: &str) -> String {
    format!("HomeKhelper managed storage volume {id}")
}

#[cfg(target_os = "linux")]
pub(crate) fn valid_major_minor(value: &str) -> bool {
    let mut parts = value.split(':');
    parts.next().is_some_and(|part| part.parse::<u32>().is_ok())
        && parts.next().is_some_and(|part| part.parse::<u32>().is_ok())
        && parts.next().is_none()
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostMountInfo {
    pub(crate) mount_major_minor: String,
    pub(crate) mount_path: PathBuf,
    pub(crate) filesystem_type: String,
    pub(crate) source: String,
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_host_mountinfo(input: &str) -> Vec<HostMountInfo> {
    input
        .lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let before: Vec<_> = before.split_whitespace().collect();
            let after: Vec<_> = after.split_whitespace().collect();
            if before.len() < 6 || after.len() < 2 || !valid_major_minor(before[2]) {
                return None;
            }
            Some(HostMountInfo {
                mount_major_minor: before[2].to_owned(),
                mount_path: PathBuf::from(unescape_mount_field(before[4])),
                filesystem_type: after[0].to_owned(),
                source: unescape_mount_field(after[1]),
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn host_mount_at(target: &Path) -> Result<Option<HostMountInfo>> {
    let contents = fs::read_to_string("/proc/1/mountinfo")
        .context("read host mount inventory through PID 1")?;
    Ok(parse_host_mountinfo(&contents)
        .into_iter()
        .rfind(|mount| mount.mount_path == target))
}

#[cfg(target_os = "linux")]
pub(crate) fn storage_mount_unit(target: &Path) -> Result<String> {
    let output = system_command("/usr/bin/systemd-escape")
        .args(["--path", "--suffix=mount"])
        .arg(target)
        .output()
        .context("derive transient systemd mount unit")?;
    if !output.status.success() || output.stdout.len() > 256 {
        bail!("could not derive the managed systemd mount unit")
    }
    let unit = String::from_utf8(output.stdout)?.trim().to_owned();
    if !container_supervision::valid_mount_unit(&unit) {
        bail!("systemd returned an invalid mount unit name")
    }
    Ok(unit)
}

#[cfg(target_os = "linux")]
pub(crate) fn systemd_mount_properties(target: &Path) -> Result<BTreeMap<String, String>> {
    let unit = storage_mount_unit(target)?;
    let output = system_command("/usr/bin/systemctl")
        .args([
            "show",
            "--no-pager",
            "--property=LoadState",
            "--property=ActiveState",
            "--property=Where",
            "--property=What",
            "--property=Type",
            "--property=Options",
            "--property=Description",
            "--property=FragmentPath",
            "--property=SubState",
            "--property=Result",
        ])
        .arg(&unit)
        .output()
        .context("inspect transient systemd mount unit")?;
    if !output.status.success() || output.stdout.len() > 16 * 1024 {
        bail!("could not inspect the transient systemd mount unit")
    }
    let text =
        std::str::from_utf8(&output.stdout).context("systemd mount properties are not UTF-8")?;
    let mut properties = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if properties
            .insert(key.to_owned(), value.to_owned())
            .is_some()
        {
            bail!("systemd returned duplicate mount properties")
        }
    }
    Ok(properties)
}

#[cfg(target_os = "linux")]
pub(crate) fn normalized_mount_options(value: &str) -> BTreeSet<&str> {
    value
        .split(',')
        .filter(|option| !option.is_empty())
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn storage_mount_options_are_safe(
    filesystem: &ManagedStorageFilesystem,
    options: &BTreeSet<&str>,
) -> bool {
    options.iter().all(|option| {
        matches!(
            *option,
            "rw" | "nosuid"
                | "nodev"
                | "noexec"
                | "relatime"
                | "noatime"
                | "strictatime"
                | "lazytime"
                | "diratime"
                | "seclabel"
        ) || match filesystem {
            ManagedStorageFilesystem::Btrfs => {
                matches!(
                    *option,
                    "discard=async"
                        | "discard=sync"
                        | "nodiscard"
                        | "space_cache=v1"
                        | "space_cache=v2"
                        | "ssd"
                        | "ssd_spread"
                        | "nossd"
                ) || option
                    .strip_prefix("subvolid=")
                    .is_some_and(|id| id.parse::<u64>().is_ok_and(|id| id >= 5))
                    || option
                        .strip_prefix("subvol=")
                        .is_some_and(valid_btrfs_subvolume_option)
            }
            ManagedStorageFilesystem::Ext4 => false,
            ManagedStorageFilesystem::Ntfs3 => {
                matches!(
                    *option,
                    "acl"
                        | "noacsrules"
                        | "windows_names"
                        | "showmeta"
                        | "hide_dot_files"
                        | "nohidden"
                        | "sys_immutable"
                        | "sparse"
                        | "disable_sparse"
                        | "nocase"
                ) || ["uid=", "gid=", "iocharset=", "fmask=", "dmask="]
                    .iter()
                    .any(|prefix| {
                        option.strip_prefix(prefix).is_some_and(|value| {
                            !value.is_empty()
                                && value.len() <= 64
                                && value.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric()
                                        || matches!(byte, b'_' | b'-' | b'.')
                                })
                        })
                    })
            }
        }
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_inactive_storage_mount_unit(
    record: &StorageMountRecord,
    properties: &BTreeMap<String, String>,
) -> Result<()> {
    if properties.get("ActiveState").map(String::as_str) == Some("active") {
        bail!("storage recovery cannot replace an active mount unit")
    }
    match properties.get("LoadState").map(String::as_str) {
        Some("not-found") => {
            if properties.get("ActiveState").map(String::as_str) != Some("inactive") {
                bail!("missing storage mount unit has an unexpected active state")
            }
            if ["Where", "What", "Type", "Options", "FragmentPath"]
                .iter()
                .any(|key| properties.get(*key).is_some_and(|value| !value.is_empty()))
            {
                bail!("missing storage mount unit returned unexpected metadata")
            }
            return Ok(());
        }
        Some("loaded") => {}
        _ => bail!("storage recovery found an unexpected systemd unit state"),
    }
    let fragment_path = properties
        .get("FragmentPath")
        .map(String::as_str)
        .unwrap_or_default();
    let where_path = properties
        .get("Where")
        .map(String::as_str)
        .unwrap_or_default();
    let what_path = properties
        .get("What")
        .map(String::as_str)
        .unwrap_or_default();
    let fs_type = properties
        .get("Type")
        .map(String::as_str)
        .unwrap_or_default();
    let description = properties
        .get("Description")
        .map(String::as_str)
        .unwrap_or_default();
    let actual_options = normalized_mount_options(
        properties
            .get("Options")
            .map(String::as_str)
            .unwrap_or_default(),
    );
    let required_options = normalized_mount_options("rw,nosuid,nodev,noexec");
    let unsafe_options = normalized_mount_options("ro,suid,dev,exec,bind,rbind,remount");
    if !fragment_path.starts_with("/run/systemd/transient/")
        || where_path != record.mount_path.to_string_lossy()
        || what_path != record.device_source.to_string_lossy()
        || fs_type != record.filesystem.systemd_type()
        || description != record.description
        || !required_options.is_subset(&actual_options)
        || !actual_options.is_disjoint(&unsafe_options)
        || !storage_mount_options_are_safe(&record.filesystem, &actual_options)
    {
        bail!("inactive storage mount unit does not match the recorded safe HomeKhelper mount")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_storage_recovery_target_unoccupied(
    target: &Path,
    mount: Option<&HostMountInfo>,
) -> Result<()> {
    if mount.is_some_and(|mount| mount.mount_path == target) {
        bail!("storage recovery target is occupied by an unverified filesystem")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn storage_blkid_filesystem_type(filesystem: &ManagedStorageFilesystem) -> &'static str {
    match filesystem {
        ManagedStorageFilesystem::Btrfs => "btrfs",
        ManagedStorageFilesystem::Ext4 => "ext4",
        ManagedStorageFilesystem::Ntfs3 => "ntfs",
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StorageBlockIdentity {
    pub(crate) source: PathBuf,
    pub(crate) major_minor: String,
    pub(crate) filesystem_type: String,
    pub(crate) filesystem_uuid: String,
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_storage_block_identity(output: &[u8]) -> Result<StorageBlockIdentity> {
    if output.len() > 4096 {
        bail!("storage device identity output exceeds its limit")
    }
    let value: serde_json::Value =
        serde_json::from_slice(output).context("storage device identity is invalid JSON")?;
    let devices = value
        .get("blockdevices")
        .and_then(serde_json::Value::as_array)
        .context("storage device identity omitted blockdevices")?;
    if devices.len() != 1 {
        bail!("storage UUID did not resolve to exactly one block device")
    }
    let device = &devices[0];
    let source = device
        .get("name")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted the device path")?;
    let major_minor = device
        .get("maj:min")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted the device number")?;
    let filesystem_type = device
        .get("fstype")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted its filesystem type")?;
    let filesystem_uuid = device
        .get("uuid")
        .and_then(serde_json::Value::as_str)
        .context("storage identity omitted its filesystem UUID")?;
    let source = PathBuf::from(source);
    if !valid_systemd_device_source(&source) || !valid_major_minor(major_minor) {
        bail!("storage block identity contains an invalid source or device number")
    }
    Ok(StorageBlockIdentity {
        source,
        major_minor: major_minor.to_owned(),
        filesystem_type: filesystem_type.to_owned(),
        filesystem_uuid: filesystem_uuid.to_owned(),
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_storage_block_identity(
    identity: &StorageBlockIdentity,
    record: &StorageMountRecord,
) -> Result<()> {
    let Some(expected_major_minor) = record.block_device_major_minor.as_deref() else {
        bail!("legacy storage mount record has no block-device identity; unmount and remount it")
    };
    if identity.source != record.device_source
        || identity.major_minor != expected_major_minor
        || identity.filesystem_uuid != record.filesystem_uuid
        || identity.filesystem_type != storage_blkid_filesystem_type(&record.filesystem)
    {
        bail!("storage UUID, filesystem, or block-device identity changed since registration")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn host_mount_matches_storage_record(
    mount: &HostMountInfo,
    record: &StorageMountRecord,
) -> bool {
    mount.mount_path == record.mount_path
        && mount.filesystem_type == record.filesystem.systemd_type()
        && mount.source == record.device_source.to_string_lossy()
}

#[cfg(target_os = "linux")]
pub(crate) fn storage_block_identity_for_uuid(
    filesystem_uuid: &str,
) -> Result<StorageBlockIdentity> {
    if filesystem_uuid.is_empty()
        || filesystem_uuid.len() > 64
        || !filesystem_uuid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        bail!("storage UUID for block identity query is invalid")
    }
    let uuid_path = format!("/dev/disk/by-uuid/{filesystem_uuid}");
    let unit = format!(
        "homekhelper-storage-verify-{}.service",
        uuid::Uuid::new_v4()
    );
    let output = system_command("/usr/bin/systemd-run")
        .args([
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--unit",
            &unit,
            "--property=PrivateDevices=no",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=PrivateTmp=yes",
            "--property=NoNewPrivileges=yes",
            "--property=CapabilityBoundingSet=",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=User=root",
            "--property=Group=root",
            "--property=TimeoutStartSec=15s",
            "/usr/bin/lsblk",
            "--paths",
            "--nodeps",
            "--json",
            "--output",
            "NAME,MAJ:MIN,FSTYPE,UUID",
            "--",
            &uuid_path,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .context("query host block identity for the filesystem UUID")?;
    if !output.status.success() {
        bail!("storage UUID is missing or could not be inspected")
    }
    parse_storage_block_identity(&output.stdout)
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_recorded_storage_device(record: &StorageMountRecord) -> Result<()> {
    let identity = storage_block_identity_for_uuid(&record.filesystem_uuid)?;
    validate_storage_block_identity(&identity, record)
}

#[cfg(target_os = "linux")]
pub(crate) fn valid_btrfs_subvolume_option(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && !path.contains(',')
        && !path.bytes().any(|byte| byte.is_ascii_control())
        && path
            .split('/')
            .all(|component| !matches!(component, "." | ".."))
}

#[cfg(target_os = "linux")]
pub(crate) fn valid_systemd_device_source(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(std::path::Component::RootDir))
        && matches!(components.next(), Some(std::path::Component::Normal(name)) if name == "dev")
        && components.all(|component| {
            matches!(component, std::path::Component::Normal(name)
            if !name.is_empty()
                && name.to_string_lossy().len() <= 128
                && name.to_string_lossy().bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                }))
        })
        && path.components().count() >= 3
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_homekhelper_storage_mount(record: &StorageMountRecord) -> Result<bool> {
    let properties = systemd_mount_properties(&record.mount_path)?;
    let active = properties.get("ActiveState").map(String::as_str) == Some("active");
    if !active {
        return Ok(false);
    }
    let required_options = normalized_mount_options("rw,nosuid,nodev,noexec");
    let unsafe_options = normalized_mount_options("ro,suid,dev,exec,bind,rbind,remount");
    let actual_options = normalized_mount_options(
        properties
            .get("Options")
            .map(String::as_str)
            .unwrap_or_default(),
    );
    let device_source = properties
        .get("What")
        .map(PathBuf::from)
        .unwrap_or_default();
    let fragment_path = properties
        .get("FragmentPath")
        .map(String::as_str)
        .unwrap_or_default();
    if properties.get("Where").map(String::as_str)
        != Some(record.mount_path.to_string_lossy().as_ref())
        || !valid_systemd_device_source(&device_source)
        || device_source != record.device_source
        || properties.get("Type").map(String::as_str) != Some(record.filesystem.systemd_type())
        || !required_options.is_subset(&actual_options)
        || !actual_options.is_disjoint(&unsafe_options)
        || !storage_mount_options_are_safe(&record.filesystem, &actual_options)
        || properties.get("Description").map(String::as_str) != Some(&record.description)
        || !fragment_path.starts_with("/run/systemd/transient/")
    {
        bail!("mountpoint is active but is not the recorded HomeKhelper transient mount")
    }
    let host_mount = host_mount_at(&record.mount_path)?.ok_or_else(|| {
        anyhow::anyhow!("systemd reports the mount active but the host mount table does not")
    })?;
    if !host_mount_matches_storage_record(&host_mount, record) {
        bail!("host mount identity no longer matches the HomeKhelper record")
    }
    // The mountinfo major:minor describes the mounted filesystem's current kernel identity. It
    // can differ from the underlying block device, and Btrfs can assign a new value on remount.
    // Validate the stable block identity separately through lsblk + UUID for current records.
    if record.block_device_major_minor.is_some() {
        verify_recorded_storage_device(record)?;
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
pub(crate) fn run_systemd_mount_command(args: &[&str]) -> Result<()> {
    // The main privileged helper must keep `PrivateDevices=yes`. A minimal, one-shot
    // systemd-mount client needs host /dev only to resolve UUID=; it still asks PID 1 to mount.
    // Run that fixed client in a transient, capability-free service rather than widening the
    // long-lived helper's device namespace.
    let unit = format!("homekhelper-storage-mount-{}.service", uuid::Uuid::new_v4());
    let mut child = system_command("/usr/bin/systemd-run")
        .args([
            "--quiet",
            "--wait",
            "--collect",
            "--unit",
            &unit,
            "--property=PrivateDevices=no",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=PrivateTmp=yes",
            "--property=NoNewPrivileges=yes",
            "--property=CapabilityBoundingSet=",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--property=User=root",
            "--property=Group=root",
            "/usr/bin/systemd-mount",
        ])
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start the isolated systemd mount client")?;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child
            .try_wait()
            .context("wait for systemd mount operation")?
        {
            if !status.success() {
                bail!("systemd mount operation failed")
            }
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("systemd mount operation timed out")
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn mount_managed_storage(command: &StorageMountCommand) -> Result<PathBuf> {
    command.validate()?;
    let target = managed_storage_mount_path(&command.id)?;
    ensure_root_owned_directory(Path::new(STORAGE_MOUNT_ROOT), STORAGE_MOUNT_ROOT_MODE)?;
    // Serialize filesystem topology changes with managed workload-root registration. Without
    // this shared lock, a concurrent root registration could observe a mount partway through
    // activation and leave a root record whose device identity was never committed.
    with_managed_storage_topology_lock(|| {
        let mut mounts = read_storage_mount_registry()?;
        if let Some(record) = mounts.get(&command.id) {
            if record.filesystem_uuid != command.filesystem_uuid
                || record.filesystem != command.filesystem
            {
                bail!("storage mount id is already registered to a different volume")
            }
            if verify_homekhelper_storage_mount(record)? {
                return Ok(record.mount_path.clone());
            }
            bail!("recorded storage mount is inactive; recover it before reusing this id")
        }
        ensure_storage_uuid_is_unique(&mounts, &command.id, &command.filesystem_uuid)?;
        // The target directory must be private before a new filesystem covers it. Once mounted,
        // however, its mode belongs to the filesystem and must not block an idempotent request;
        // the registered systemd unit and host mount identity above are the ownership proof.
        ensure_root_owned_directory(&target, 0o700)?;
        if host_mount_at(&target)?.is_some() {
            bail!("storage mount target is already mounted outside the HomeKhelper registry")
        }
        if fs::read_dir(&target)?.next().is_some() {
            bail!("storage mount target contains files and will not be covered")
        }
        let existing = systemd_mount_properties(&target)?;
        if existing.get("ActiveState").map(String::as_str) == Some("active") {
            bail!("storage mount target is already used by another mount")
        }
        let uuid_source = format!("UUID={}", command.filesystem_uuid);
        let description = storage_mount_description(&command.id);
        let fs_type = command.filesystem.systemd_type();
        let target_text = target
            .to_str()
            .context("storage mount target is not UTF-8")?;
        let suspended_consumers = suspend_homekhelper_mount_consumers(&target)?;
        run_systemd_mount_command(&[
            "--no-block",
            "--collect",
            "--quiet",
            "--no-ask-password",
            "--fsck=no",
            "--type",
            fs_type,
            "--options",
            "rw,nosuid,nodev,noexec",
            "--description",
            &description,
            &uuid_source,
            target_text,
        ])?;
        let record_result = (|| -> Result<StorageMountRecord> {
            // The transient unit is asynchronous. Wait for its systemd state in a bounded interval,
            // then compare the host mount table before publishing ownership to the daemon.
            let deadline = std::time::Instant::now() + Duration::from_secs(60);
            let mut active_properties = None;
            while std::time::Instant::now() < deadline {
                let properties = systemd_mount_properties(&target)?;
                match properties.get("ActiveState").map(String::as_str) {
                    Some("active") => {
                        active_properties = Some(properties);
                        break;
                    }
                    Some("failed") => bail!("systemd rejected the requested filesystem mount"),
                    _ => std::thread::sleep(Duration::from_millis(250)),
                }
            }
            let properties = active_properties.ok_or_else(|| {
                anyhow::anyhow!("systemd mount did not become active before timeout")
            })?;
            let host_mount = host_mount_at(&target)?.ok_or_else(|| {
                anyhow::anyhow!("systemd mount is active but absent from the host mount table")
            })?;
            if host_mount.filesystem_type != fs_type {
                bail!("host mounted an unexpected filesystem type")
            }
            let device_source = properties
                .get("What")
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("systemd mount has no source path"))?;
            if !valid_systemd_device_source(&device_source)
                || host_mount.source != device_source.to_string_lossy()
            {
                bail!("host mount source does not match the systemd mount source")
            }
            let block_device = storage_block_identity_for_uuid(&command.filesystem_uuid)?;
            let record = StorageMountRecord {
                id: command.id.clone(),
                filesystem_uuid: command.filesystem_uuid.clone(),
                filesystem: command.filesystem.clone(),
                mount_path: target.clone(),
                device_source,
                description,
                legacy_mount_major_minor: None,
                block_device_major_minor: Some(block_device.major_minor),
            };
            // Verify all transient unit properties and PID 1 mount identity before writing the
            // root-owned ownership record. This prevents later unmounts from trusting daemon state.
            if !verify_homekhelper_storage_mount(&record)? {
                bail!("new storage mount did not pass ownership verification")
            }
            Ok(record)
        })();
        let record = match record_result {
            Ok(record) => record,
            Err(error) => {
                let rollback = run_systemd_mount_command(&["--umount", "--quiet", target_text]);
                return match rollback {
                    Ok(()) => Err(error)
                        .context("mount validation failed; the temporary mount was rolled back"),
                    Err(rollback_error) => Err(error).context(format!(
                        "mount validation failed and rollback also failed: {rollback_error:#}"
                    )),
                };
            }
        };
        mounts.insert(command.id.clone(), record);
        if let Err(error) = write_storage_mount_registry(&mounts) {
            mounts.remove(&command.id);
            let registry_rollback = write_storage_mount_registry(&mounts);
            let mount_rollback = run_systemd_mount_command(&["--umount", "--quiet", target_text]);
            return match (registry_rollback, mount_rollback) {
                (Ok(()), Ok(())) => Err(error).context(
                    "could not persist mount ownership; the temporary mount was rolled back",
                ),
                (registry, mount) => Err(error).context(format!(
                    "could not persist mount ownership; rollback results: registry={}, mount={}",
                    registry
                        .err()
                        .map(|error| format!("failed ({error:#})"))
                        .unwrap_or_else(|| "restored".into()),
                    mount
                        .err()
                        .map(|error| format!("failed ({error:#})"))
                        .unwrap_or_else(|| "unmounted".into()),
                )),
            };
        }
        restore_homekhelper_mount_consumers(&suspended_consumers)
            .context("storage mount succeeded, but restoring workload mount dependencies failed")?;
        Ok(target)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_storage_uuid_is_unique(
    mounts: &BTreeMap<String, StorageMountRecord>,
    requested_id: &str,
    requested_uuid: &str,
) -> Result<()> {
    if mounts.iter().any(|(registered_id, record)| {
        registered_id != requested_id && record.filesystem_uuid.eq_ignore_ascii_case(requested_uuid)
    }) {
        bail!("filesystem UUID is already registered under another HomeKhelper mount id")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn recover_managed_storage_mount(
    command: &homekhelper_privileged::StorageMountRecoveryCommand,
) -> Result<(PathBuf, bool)> {
    command.validate()?;
    with_managed_storage_topology_lock(|| {
        let mounts = read_storage_mount_registry()?;
        let record = mounts
            .get(&command.id)
            .ok_or_else(|| anyhow::anyhow!("storage mount has no persistent HomeKhelper record"))?;
        validate_storage_mount_record(&command.id, record, Path::new(STORAGE_MOUNT_ROOT))?;

        if verify_homekhelper_storage_mount(record)? {
            return Ok((record.mount_path.clone(), true));
        }
        // A missing legacy block identity is not inferred from the old mountinfo major:minor.
        // Only active legacy mounts can be returned above; inactive ones must be unmounted and
        // remounted to create a record with a verified lsblk identity.
        verify_recorded_storage_device(record)?;

        // A stale root-owned record is not permission to cover an arbitrary directory or mount.
        // Recovery is allowed only when the exact fixed target is presently unoccupied.
        let occupied_mount = host_mount_at(&record.mount_path)?;
        ensure_storage_recovery_target_unoccupied(&record.mount_path, occupied_mount.as_ref())?;
        let properties = systemd_mount_properties(&record.mount_path)?;
        validate_inactive_storage_mount_unit(record, &properties)?;
        ensure_root_owned_directory(Path::new(STORAGE_MOUNT_ROOT), STORAGE_MOUNT_ROOT_MODE)?;
        ensure_root_owned_directory(&record.mount_path, 0o700)?;
        if fs::read_dir(&record.mount_path)?.next().is_some() {
            bail!("storage recovery target is not empty")
        }

        // A systemd mount unit may still have Wants edges from a prior workload start. Preserve
        // their exact bytes, temporarily remove only HomeKhelper-owned edges, and reload PID 1
        // before mounting. This prevents an implicit stale workload start while allowing us to
        // restore the dependencies after the mount has passed identity verification.
        let suspended_consumers = suspend_homekhelper_mount_consumers(&record.mount_path)?;

        // The source path and every mount setting are reconstructed from the validated record
        // and fixed policy. The only source selector sent to PID 1 is its previously recorded UUID.
        let target_text = record
            .mount_path
            .to_str()
            .context("recorded storage target is not UTF-8")?;
        let uuid_source = format!("UUID={}", record.filesystem_uuid);
        run_systemd_mount_command(&[
            "--no-block",
            "--collect",
            "--quiet",
            "--no-ask-password",
            "--fsck=no",
            "--type",
            record.filesystem.systemd_type(),
            "--options",
            "rw,nosuid,nodev,noexec",
            "--description",
            &record.description,
            &uuid_source,
            target_text,
        ])?;

        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            match verify_homekhelper_storage_mount(record) {
                Ok(true) => {
                    restore_homekhelper_mount_consumers(&suspended_consumers).context(
                        "storage recovery validated, but restoring workload mount dependencies failed",
                    )?;
                    return Ok((record.mount_path.clone(), false));
                }
                Ok(false) => {}
                Err(error) => {
                    let rollback = rollback_verified_storage_mount(record);
                    return match rollback {
                        Ok(()) => Err(error).context("recovered mount failed validation and was rolled back"),
                        Err(rollback_error) => Err(error).context(format!(
                            "recovered mount failed validation and could not be safely rolled back: {rollback_error:#}"
                        )),
                    };
                }
            }
            if std::time::Instant::now() >= deadline {
                let error = anyhow::anyhow!(
                    "systemd mount did not pass recovery verification before timeout"
                );
                let rollback = rollback_verified_storage_mount(record);
                return match rollback {
                    Ok(()) => Err(error),
                    Err(rollback_error) => Err(error).context(format!(
                        "recovered mount could not be verified or safely rolled back: {rollback_error:#}"
                    )),
                };
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn rollback_verified_storage_mount(record: &StorageMountRecord) -> Result<()> {
    if !verify_homekhelper_storage_mount(record)? {
        bail!("mount identity cannot be proven for a safe recovery rollback")
    }
    run_systemd_mount_command(&[
        "--umount",
        "--quiet",
        record
            .mount_path
            .to_str()
            .context("recorded storage target is not UTF-8")?,
    ])
}

#[cfg(target_os = "linux")]
pub(crate) fn unmount_managed_storage(command: &StorageUnmountCommand) -> Result<bool> {
    command.validate()?;
    let target = managed_storage_mount_path(&command.id)?;
    // Keep the managed-root inventory stable from the last root check through systemd's
    // unmount. Root registration uses this lock too, so a Btrfs root cannot appear between
    // the check and the actual unmount.
    with_managed_storage_topology_lock(|| {
        let mut mounts = read_storage_mount_registry()?;
        let Some(record) = mounts.get(&command.id).cloned() else {
            let properties = systemd_mount_properties(&target)?;
            if properties.get("ActiveState").map(String::as_str) == Some("active") {
                bail!("refusing to unmount a target not registered by HomeKhelper")
            }
            return Ok(true);
        };
        if !verify_homekhelper_storage_mount(&record)? {
            if host_mount_at(&target)?.is_some() {
                bail!("recorded systemd unit is inactive but the target remains mounted")
            }
            mounts.remove(&command.id);
            write_storage_mount_registry(&mounts)?;
            return Ok(true);
        }
        let roots = configured_managed_volume_roots()?;
        for (root_id, root) in &roots {
            if registered_managed_root_mount_path(root_id, root)?.as_deref()
                == Some(target.as_path())
            {
                bail!("unregister the managed workload root before unmounting its filesystem")
            }
        }
        let host_mounts = fs::read_to_string("/proc/1/mountinfo")
            .context("read host mount inventory before unmount")?;
        if parse_host_mountinfo(&host_mounts)
            .iter()
            .any(|mount| mount.mount_path != target && mount.mount_path.starts_with(&target))
        {
            bail!("refusing to unmount a filesystem with mounted child filesystems")
        }
        let target_text = target
            .to_str()
            .context("storage mount target is not UTF-8")?;
        run_systemd_mount_command(&["--umount", "--quiet", target_text])?;
        let properties = systemd_mount_properties(&target)?;
        if properties.get("ActiveState").map(String::as_str) == Some("active")
            || host_mount_at(&target)?.is_some()
        {
            bail!("systemd did not remove the HomeKhelper storage mount")
        }
        mounts.remove(&command.id);
        write_storage_mount_registry(&mounts)?;
        Ok(false)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn list_managed_storage_mounts() -> Result<Vec<ManagedStorageMount>> {
    with_storage_mount_registry_lock(|| {
        read_storage_mount_registry()?
            .into_values()
            .map(|record| {
                let mounted = verify_homekhelper_storage_mount(&record)?;
                if !mounted && host_mount_at(&record.mount_path)?.is_some() {
                    bail!("registered storage mount target is occupied by an unverified filesystem")
                }
                Ok(ManagedStorageMount {
                    id: record.id,
                    filesystem_uuid: record.filesystem_uuid,
                    filesystem: record.filesystem,
                    mount_path: record.mount_path,
                    mounted,
                })
            })
            .collect()
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn inspect_registered_btrfs_mount(id: &str) -> Result<BtrfsMountDiagnostics> {
    homekhelper_privileged::validate_storage_mount_id(id)?;
    with_storage_mount_registry_lock(|| {
        let mounts = read_storage_mount_registry()?;
        let record = mounts
            .get(id)
            .ok_or_else(|| anyhow!("storage volume is not registered with HomeKhelper"))?;
        validate_storage_mount_record(id, record, Path::new(STORAGE_MOUNT_ROOT))?;
        if record.filesystem != ManagedStorageFilesystem::Btrfs {
            bail!("read-only Btrfs diagnostics require a registered Btrfs volume")
        }
        if !verify_homekhelper_storage_mount(record)? {
            bail!("Btrfs diagnostics require the verified HomeKhelper mount to be active")
        }

        let filesystem_usage = run_btrfs_diagnostic(
            &["filesystem", "usage", "--raw"],
            &record.mount_path,
            "filesystem usage",
        )?;
        let device_stats = run_btrfs_diagnostic(
            &["device", "stats"],
            &record.mount_path,
            "device statistics",
        )?;
        let subvolumes = run_btrfs_diagnostic(
            &["subvolume", "list"],
            &record.mount_path,
            "subvolume inventory",
        )?;
        Ok(BtrfsMountDiagnostics {
            id: record.id.clone(),
            filesystem_uuid: record.filesystem_uuid.clone(),
            mount_path: record.mount_path.clone(),
            filesystem_usage,
            device_stats,
            subvolumes,
        })
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn run_btrfs_diagnostic(
    arguments: &[&str],
    mount_path: &Path,
    operation: &str,
) -> Result<String> {
    const OUTPUT_LIMIT: usize = 32 * 1024;
    const STDERR_LIMIT: usize = 1024;
    const TIMEOUT: Duration = Duration::from_secs(20);

    let mut child = system_command("/usr/bin/btrfs")
        .args(arguments)
        .arg(mount_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("start read-only Btrfs {operation}"))?;
    let stdout = child
        .stdout
        .take()
        .context("Btrfs stdout was not captured")?;
    let stderr = child
        .stderr
        .take()
        .context("Btrfs stderr was not captured")?;
    let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, OUTPUT_LIMIT));
    let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, STDERR_LIMIT));
    let status_result = wait_for_child_with_timeout(&mut child, TIMEOUT, operation);
    let stdout = join_capture(stdout_capture, "Btrfs diagnostic stdout")?;
    let stderr = join_capture(stderr_capture, "Btrfs diagnostic stderr")?;
    if stdout.exceeded {
        bail!("Btrfs {operation} output exceeded its {OUTPUT_LIMIT}-byte limit")
    }
    let status = status_result?;
    if !status.success() && !stderr.exceeded {
        let detail = String::from_utf8_lossy(&stderr.bytes);
        if !detail.trim().is_empty() {
            bail!("Btrfs {operation} failed: {}", detail.trim())
        }
    }
    if !status.success() {
        bail!("Btrfs {operation} failed with {status}")
    }
    String::from_utf8(stdout.bytes).context("Btrfs diagnostic output is not UTF-8")
}

/// Temporarily remove only HomeKhelper-generated mount Wants before PID 1 mounts a filesystem.
/// Those Wants could start workloads before this helper validates the mounted Btrfs subvolumes.
/// The caller must restore the exact returned snapshot only after successful mount verification.
#[cfg(target_os = "linux")]
pub(crate) fn suspend_homekhelper_mount_consumers(
    mount_path: &Path,
) -> Result<Vec<container_supervision::FileChange>> {
    let mount_unit = storage_mount_unit(mount_path)?;
    let directory = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT).join(format!("{mount_unit}.d"));
    let metadata = match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("inspect managed storage mount dependencies"),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0 =>
        {
            bail!("managed storage mount dependency directory is not securely root-owned")
        }
        Ok(metadata) => metadata,
    };
    let _ = metadata;

    let mut entries = fs::read_dir(&directory)
        .context("list managed storage mount dependencies")?
        .collect::<std::io::Result<Vec<_>>>()
        .context("read managed storage mount dependency entries")?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut consumers = Vec::new();
    for entry in entries {
        let Some(filename) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        consumers.push((entry.path(), filename));
    }
    let mut store = ContainerSupervisorFileStore;
    let suspended = container_supervision::suspend_mount_consumer_dropins(&mut store, consumers)?;
    if suspended.is_empty() {
        return Ok(suspended);
    }
    reload_systemd_units().context(
        "could not reload systemd after disabling implicit workload starts; mount recovery was not attempted",
    )?;
    Ok(suspended)
}

/// Restore validated workload dependency files exactly as they were before mount validation.
/// `daemon-reload` refreshes unit definitions without activating the restored Wants.
#[cfg(target_os = "linux")]
pub(crate) fn restore_homekhelper_mount_consumers(
    snapshot: &[container_supervision::FileChange],
) -> Result<()> {
    if snapshot.is_empty() {
        return Ok(());
    }
    let mut store = ContainerSupervisorFileStore;
    container_supervision::restore_file_changes(&mut store, snapshot)?;
    reload_systemd_units()
}
