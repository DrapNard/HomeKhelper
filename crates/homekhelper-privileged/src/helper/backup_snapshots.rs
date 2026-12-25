//! Backup snapshots.

use super::*;

pub(crate) fn create_managed_backup_snapshot(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    if source.quiesce_runtime.is_some() {
        return with_container_snapshot_quiescence_lock(|| {
            recover_pending_container_snapshot_quiescence_locked()?;
            create_managed_backup_snapshot_inner(source, lease_id)
        });
    }
    create_managed_backup_snapshot_inner(source, lease_id)
}

pub(crate) fn create_managed_backup_snapshot_inner(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    homekhelper_privileged::validate_managed_backup_volume_source(source)?;
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    // A graceful snapshot caller already holds the global quiescence lock. Acquire this workload
    // lock second and keep it through identity inspection, stop, snapshot and restart, matching
    // the global-then-workload order used by crash recovery and container lifecycle requests.
    let _operation_lock = managed_container_operation_lock(&source.app_id)?;
    // A repeated request may be a retry after the first response was lost. Its snapshot is
    // already immutable, so do not stop the workload a second time.
    let existing = with_container_volume_registry_lock(|| {
        if backup_snapshot_lease_is_registered(source, lease_id)? {
            return create_managed_backup_snapshot_locked(source, lease_id).map(Some);
        }
        if source.quiesce_runtime.is_some() {
            // Validate storage before interrupting the workload. The snapshot function repeats
            // these live checks after the stop signal at the mutation boundary.
            validate_managed_backup_snapshot_source(source)?;
        }
        Ok(None)
    })?;
    if let Some(lease) = existing {
        return Ok(lease);
    }
    if let Some(runtime) = source.quiesce_runtime.clone() {
        let runtime_id = container_runtime_full_id(
            binary_for_container_runtime(&runtime),
            &runtime,
            &source.app_id,
        )?;
        let initial_control = LinuxSnapshotContainerControl {
            runtime: runtime.clone(),
            container: &source.app_id,
            expected_runtime_id: Some(&runtime_id),
        };
        if !initial_control.is_running()? {
            return with_container_volume_registry_lock(|| {
                create_managed_backup_snapshot_locked(source, lease_id)
            });
        }
        let record = ContainerSnapshotQuiescenceRecord {
            runtime,
            container: source.app_id.clone(),
            runtime_id: runtime_id.clone(),
        };
        write_container_snapshot_quiescence_record(&record)?;
        let control = LinuxSnapshotContainerControl {
            runtime: initial_control.runtime,
            container: &source.app_id,
            expected_runtime_id: Some(&runtime_id),
        };
        let operation = with_container_gracefully_stopped(&control, || {
            control.verify_identity()?;
            if control.is_running()? {
                bail!("snapshot workload remained running after quiescing")
            }
            with_container_volume_registry_lock(|| {
                create_managed_backup_snapshot_locked(source, lease_id)
            })
        });
        let restored = control
            .verify_identity()
            .and_then(|()| control.is_running());
        match restored {
            Ok(true) => {
                clear_container_snapshot_quiescence_record()?;
                operation
            }
            Ok(false) => Err(operation.err().unwrap_or_else(|| {
                anyhow!("snapshot finished but the original workload remains stopped")
            })
            .context("durable snapshot quiescence record retained for exact-ID recovery")),
            Err(recovery_error) => match operation {
                Err(operation_error) => Err(operation_error.context(format!(
                    "could not verify or restore original snapshot workload {}; durable recovery record retained: {recovery_error:#}",
                    source.app_id
                ))),
                Ok(_) => Err(recovery_error.context(format!(
                    "snapshot completed but could not verify or restore original workload {}; durable recovery record retained",
                    source.app_id
                ))),
            },
        }
    } else {
        with_container_volume_registry_lock(|| {
            create_managed_backup_snapshot_locked(source, lease_id)
        })
    }
}

/// Snapshot the installer's fixed Btrfs state subvolume. Only `data/` or `files/` is made
/// readable by the daemon; database, credentials, and other state remain inaccessible.
pub(crate) fn create_managed_state_backup_snapshot(
    root: ManagedTreeBackupRoot,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    with_container_volume_registry_lock(|| {
        let state_root = Path::new(MANAGED_STATE_BACKUP_ROOT);
        validate_managed_state_backup_source(state_root, root)?;
        if !filesystem_is_btrfs(state_root)? {
            bail!("tree-consistent managed data backups require the Btrfs state subvolume")
        }
        ensure_btrfs_subvolume(state_root)?;
        ensure_no_nested_btrfs_subvolumes(state_root)
            .context("tree-consistent state backups cannot omit nested Btrfs subvolumes")?;
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")
            .context("read mount inventory for managed state snapshot")?;
        let canonical_state_root = fs::canonicalize(state_root)?;
        validate_managed_volume_root_mount_layout(
            &canonical_state_root,
            None,
            &parse_mountinfo_mounts(&mountinfo),
        )
        .context("tree-consistent state backups cannot cross nested mounts")?;

        let snapshot_root = Path::new(MANAGED_STATE_BACKUP_SNAPSHOT_ROOT);
        ensure_backup_snapshot_root(snapshot_root)?;
        if btrfs_filesystem_id(state_root)? != btrfs_filesystem_id(snapshot_root)? {
            bail!("managed state snapshot destination is not on the source Btrfs filesystem")
        }
        grant_daemon_traversal_to_privileged_state()?;

        let mut leases = read_managed_state_backup_lease_registry()?;
        let already_registered = if let Some(record) = leases.get(lease_id) {
            if record.root != root {
                bail!("managed state snapshot lease identifier is bound to another root")
            }
            let snapshot = snapshot_root.join(lease_id);
            match fs::symlink_metadata(&snapshot) {
                Ok(_) => {
                    validate_existing_managed_subvolume(&snapshot, snapshot_root)?;
                    // Reconcile interrupted or pre-hardening leases before returning a path to
                    // the daemon. The exported snapshot contains only the selected tree, and its
                    // subvolume root is root-owned so an owner ACL cannot override traversal-only.
                    set_btrfs_readonly(&snapshot, false)?;
                    retain_managed_state_backup_tree(&snapshot, root)?;
                    secure_managed_state_backup_root(&snapshot)?;
                    grant_managed_state_snapshot_read_access(&snapshot, root)?;
                    set_btrfs_readonly(&snapshot, true)?;
                    verify_backup_snapshot_readonly(&snapshot)?;
                    return Ok(ManagedBackupSnapshotLease {
                        lease_id: lease_id.to_owned(),
                        snapshot_path: managed_state_snapshot_source(&snapshot, root),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                Err(error) => return Err(error).context("inspect managed state snapshot retry"),
            }
        } else {
            false
        };

        let snapshot = snapshot_root.join(lease_id);
        if !already_registered && fs::symlink_metadata(&snapshot).is_ok() {
            bail!("managed state snapshot path exists without a matching lease")
        }
        // Persist the intent before creating the snapshot. If the helper is killed after
        // `btrfs subvolume snapshot`, retrying the same lease ID can reconcile it safely.
        if !already_registered {
            leases.insert(
                lease_id.to_owned(),
                ManagedStateBackupLeaseRecord {
                    root,
                    created_at_unix_seconds: current_unix_seconds()?,
                },
            );
            write_managed_state_backup_lease_registry(&leases)?;
        }

        let creation = (|| -> Result<()> {
            run_btrfs([
                "subvolume",
                "snapshot",
                state_root
                    .to_str()
                    .context("managed state subvolume path")?,
                snapshot.to_str().context("managed state snapshot path")?,
            ])?;
            validate_existing_managed_subvolume(&snapshot, snapshot_root)?;
            retain_managed_state_backup_tree(&snapshot, root)?;
            secure_managed_state_backup_root(&snapshot)?;
            grant_managed_state_snapshot_read_access(&snapshot, root)?;
            set_btrfs_readonly(&snapshot, true)?;
            verify_backup_snapshot_readonly(&snapshot)?;
            sync_directory(snapshot_root)
        })();
        if let Err(error) = creation {
            // Retain the intent if cleanup fails; a retry or explicit release can reconcile it.
            if delete_managed_subvolume(&snapshot).is_ok() {
                leases.remove(lease_id);
                let _ = write_managed_state_backup_lease_registry(&leases);
            }
            return Err(error);
        }
        Ok(ManagedBackupSnapshotLease {
            lease_id: lease_id.to_owned(),
            snapshot_path: managed_state_snapshot_source(&snapshot, root),
        })
    })
}

/// Remove unrelated top-level state from the writable Btrfs snapshot before exposing it to the
/// daemon. A traversal-only ACL on the snapshot root alone is not a privacy boundary when that
/// root is owned by the daemon: owner ACL entries take precedence over named-user entries.
pub(crate) fn retain_managed_state_backup_tree(
    snapshot: &Path,
    root: ManagedTreeBackupRoot,
) -> Result<()> {
    let selected_name = match root {
        ManagedTreeBackupRoot::Data => "data",
        ManagedTreeBackupRoot::Files => "files",
    };
    let selected = snapshot.join(selected_name);
    for entry in fs::read_dir(snapshot).context("list writable managed state snapshot")? {
        let entry = entry?;
        if entry.file_name() == selected_name {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            fs::remove_dir_all(&path).with_context(|| {
                format!(
                    "remove unrelated state subtree from snapshot {}",
                    path.display()
                )
            })?;
        } else {
            fs::remove_file(&path).with_context(|| {
                format!(
                    "remove unrelated state entry from snapshot {}",
                    path.display()
                )
            })?;
        }
    }
    let metadata = fs::symlink_metadata(&selected)
        .context("inspect selected state tree in backup snapshot")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("selected managed state backup tree is not a real directory")
    }
    if fs::canonicalize(&selected)?.parent() != Some(fs::canonicalize(snapshot)?.as_path()) {
        bail!("selected managed state backup tree escaped its snapshot")
    }
    Ok(())
}

/// The snapshot root is not itself part of the backup. Make it root-owned and searchable only so
/// the daemon can reach the selected child by its known name without enumerating state entries.
pub(crate) fn secure_managed_state_backup_root(snapshot: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(snapshot).context("inspect managed state snapshot root")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed state snapshot root is not a real directory")
    }
    let status = system_command("/usr/bin/chown")
        .args(["root:root", "--"])
        .arg(snapshot)
        .status()
        .context("make managed state snapshot root root-owned")?;
    if !status.success() {
        bail!("could not make managed state snapshot root root-owned")
    }
    fs::set_permissions(snapshot, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub(crate) fn release_managed_state_backup_snapshot(lease_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    with_container_volume_registry_lock(|| {
        let mut leases = read_managed_state_backup_lease_registry()?;
        let Some(_record) = leases.get(lease_id) else {
            return Ok(true);
        };
        let snapshot_root = Path::new(MANAGED_STATE_BACKUP_SNAPSHOT_ROOT);
        validate_backup_snapshot_root(snapshot_root)?;
        let snapshot = snapshot_root.join(lease_id);
        match fs::symlink_metadata(&snapshot) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("managed state snapshot is not a real directory")
                }
                let canonical = fs::canonicalize(&snapshot)?;
                if canonical != snapshot || canonical.parent() != Some(snapshot_root) {
                    bail!("managed state snapshot escaped its dedicated root")
                }
                ensure_btrfs_subvolume(&canonical)?;
                delete_managed_subvolume(&canonical)?;
                sync_directory(snapshot_root)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect managed state backup snapshot"),
        }
        leases.remove(lease_id);
        write_managed_state_backup_lease_registry(&leases)?;
        Ok(false)
    })
}

pub(crate) fn managed_state_snapshot_source(
    snapshot: &Path,
    root: ManagedTreeBackupRoot,
) -> PathBuf {
    snapshot.join(match root {
        ManagedTreeBackupRoot::Data => "data",
        ManagedTreeBackupRoot::Files => "files",
    })
}

pub(crate) fn validate_managed_state_backup_source(
    state_root: &Path,
    root: ManagedTreeBackupRoot,
) -> Result<()> {
    let metadata = fs::symlink_metadata(state_root).context("inspect managed state directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed state root is not a real directory")
    }
    let path = state_root.join(match root {
        ManagedTreeBackupRoot::Data => "data",
        ManagedTreeBackupRoot::Files => "files",
    });
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("managed backup source {} is unavailable", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed backup source root is not a real directory")
    }
    let canonical_root = fs::canonicalize(state_root)?;
    if fs::canonicalize(&path)?.parent() != Some(canonical_root.as_path()) {
        bail!("managed backup source root escaped the HomeKhelper state directory")
    }
    Ok(())
}

/// Read the Btrfs filesystem UUID, which is stable across sibling subvolumes. `st_dev` is not
/// suitable here: Linux exposes a different device number for different Btrfs subvolume mounts
/// even when they belong to the same filesystem.
#[cfg(target_os = "linux")]
pub(crate) fn btrfs_filesystem_id(path: &Path) -> Result<uuid::Uuid> {
    #[repr(C)]
    struct BtrfsIoctlFsInfoArgs {
        max_id: u64,
        num_devices: u64,
        fsid: [u8; 16],
        nodesize: u32,
        sectorsize: u32,
        clone_alignment: u32,
        csum_type: u16,
        csum_size: u16,
        flags: u64,
        generation: u64,
        metadata_uuid: [u8; 16],
        reserved: [u8; 944],
    }

    // Linux UAPI: _IOR(BTRFS_IOCTL_MAGIC, 31, struct btrfs_ioctl_fs_info_args).
    // The request encodes the complete 1 KiB structure size, including its reserved padding.
    const BTRFS_IOCTL_FS_INFO: libc::c_ulong = 0x8400_941f;
    const _: () = assert!(std::mem::size_of::<BtrfsIoctlFsInfoArgs>() == 1024);

    let file = fs::File::open(path).with_context(|| {
        format!(
            "open Btrfs path {} to inspect filesystem identity",
            path.display()
        )
    })?;
    let mut info = std::mem::MaybeUninit::<BtrfsIoctlFsInfoArgs>::zeroed();
    // SAFETY: BTRFS_IOC_FS_INFO is the Linux Btrfs read-only ioctl. `file` is an open descriptor
    // for the selected directory, and `info` points to a correctly laid out, writable 1,024-byte
    // UAPI structure. The kernel initializes the structure before this call returns success.
    let result = unsafe { libc::ioctl(file.as_raw_fd(), BTRFS_IOCTL_FS_INFO, info.as_mut_ptr()) };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("read Btrfs filesystem UUID from filesystem info ioctl");
    }
    // SAFETY: the successful ioctl above initialized the complete UAPI structure.
    let info = unsafe { info.assume_init() };
    let id = uuid::Uuid::from_bytes(info.fsid);
    if id.is_nil() {
        bail!("Btrfs filesystem returned a nil filesystem UUID")
    }
    Ok(id)
}

pub(crate) fn grant_managed_state_snapshot_read_access(
    snapshot: &Path,
    root: ManagedTreeBackupRoot,
) -> Result<()> {
    grant_backup_snapshot_directory_access(snapshot)?;
    let selected = managed_state_snapshot_source(snapshot, root);
    let selected_metadata =
        fs::symlink_metadata(&selected).context("inspect selected managed state snapshot tree")?;
    if selected_metadata.file_type().is_symlink() || !selected_metadata.is_dir() {
        bail!("selected managed state snapshot root is not a real directory")
    }
    let canonical_snapshot = fs::canonicalize(snapshot)?;
    if fs::canonicalize(&selected)?.parent() != Some(canonical_snapshot.as_path()) {
        bail!("selected managed state snapshot escaped its immutable snapshot")
    }
    let status = system_command("/usr/bin/setfacl")
        .args(["-R", "-m", "u:homekhelper:rX", "--"])
        .arg(&selected)
        .status()
        .context("grant daemon read access to selected managed state snapshot tree")?;
    if !status.success() {
        bail!("could not grant daemon read access to managed state snapshot tree")
    }
    Ok(())
}

pub(crate) fn read_managed_state_backup_lease_registry()
-> Result<BTreeMap<String, ManagedStateBackupLeaseRecord>> {
    let path = Path::new(MANAGED_STATE_BACKUP_LEASES_FILE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect managed state backup lease registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("managed state backup lease registry is not securely owned")
    }
    let registry: ManagedStateBackupLeaseRegistry = serde_json::from_slice(&fs::read(path)?)?;
    if registry.leases.len() > 4096 {
        bail!("managed state backup lease registry exceeds its entry limit")
    }
    for lease_id in registry.leases.keys() {
        homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    }
    Ok(registry.leases)
}

pub(crate) fn write_managed_state_backup_lease_registry(
    leases: &BTreeMap<String, ManagedStateBackupLeaseRecord>,
) -> Result<()> {
    let borrowed = leases
        .iter()
        .map(|(id, lease)| (id.as_str(), lease))
        .collect();
    let bytes = serde_json::to_vec(&ManagedStateBackupLeaseRegistryWrite { leases: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("managed state backup lease registry exceeds its size limit")
    }
    publish_privileged_state(Path::new(MANAGED_STATE_BACKUP_LEASES_FILE), &bytes, true)
}

pub(crate) fn validate_managed_backup_snapshot_source(
    source: &ManagedBackupVolumeSource,
) -> Result<()> {
    let root = managed_volume_root(Some(&source.storage_root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("app-volume backup snapshots require a registered Btrfs root")
    }
    if source.storage_root_id == "default" {
        grant_daemon_traversal_to_privileged_state()?;
    }
    let app_root = managed_backup_source_container_root(&root, source)?;
    let volume_path = app_root.join(&source.volume_id);
    validate_existing_managed_subvolume(&volume_path, &app_root)?;
    ensure_no_nested_btrfs_subvolumes(&volume_path)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainerSnapshotQuiescenceRecord {
    pub(crate) runtime: ContainerRuntime,
    pub(crate) container: String,
    pub(crate) runtime_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotQuiescenceRecoveryAction {
    ClearRecovered,
    StartExactRuntimeId(String),
}

pub(crate) fn snapshot_quiescence_recovery_action(
    record: &ContainerSnapshotQuiescenceRecord,
    observed_runtime_id: Option<&str>,
    is_running: bool,
) -> Result<SnapshotQuiescenceRecoveryAction> {
    let Some(observed_runtime_id) = observed_runtime_id else {
        bail!("recorded snapshot workload is absent or its identity cannot be inspected")
    };
    homekhelper_privileged::validate_expected_container_runtime_id(&record.runtime_id)?;
    homekhelper_privileged::validate_expected_container_runtime_id(observed_runtime_id)?;
    if !record.runtime_id.eq_ignore_ascii_case(observed_runtime_id) {
        bail!("snapshot recovery found a different runtime ID; no workload was started")
    }
    Ok(if is_running {
        SnapshotQuiescenceRecoveryAction::ClearRecovered
    } else {
        SnapshotQuiescenceRecoveryAction::StartExactRuntimeId(
            record.runtime_id.to_ascii_lowercase(),
        )
    })
}

pub(crate) fn validate_container_snapshot_quiescence_record(
    record: &ContainerSnapshotQuiescenceRecord,
) -> Result<()> {
    if !valid_container_component(&record.container) {
        bail!("snapshot quiescence journal has an invalid container identity")
    }
    homekhelper_privileged::validate_expected_container_runtime_id(&record.runtime_id)
}

pub(crate) fn read_container_snapshot_quiescence_record_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<Option<ContainerSnapshotQuiescenceRecord>> {
    let Some(parent) = path.parent() else {
        bail!("snapshot quiescence journal has no parent directory")
    };
    match fs::symlink_metadata(parent) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect snapshot quiescence state directory"),
        Ok(_) => {}
    }
    let Some(file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(16 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 16 * 1024 {
        bail!("snapshot quiescence journal exceeds its size limit")
    }
    let record: ContainerSnapshotQuiescenceRecord =
        serde_json::from_slice(&bytes).context("snapshot quiescence journal is malformed")?;
    validate_container_snapshot_quiescence_record(&record)?;
    Ok(Some(record))
}

pub(crate) fn write_container_snapshot_quiescence_record_at(
    path: &Path,
    record: &ContainerSnapshotQuiescenceRecord,
    require_root_owner: bool,
) -> Result<()> {
    validate_container_snapshot_quiescence_record(record)?;
    let bytes = serde_json::to_vec(record)?;
    if bytes.len() > 16 * 1024 {
        bail!("snapshot quiescence journal exceeds its size limit")
    }
    publish_privileged_state(path, &bytes, require_root_owner)
}

pub(crate) fn clear_container_snapshot_quiescence_record_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<()> {
    if read_container_snapshot_quiescence_record_at(path, require_root_owner)?.is_none() {
        return Ok(());
    }
    fs::remove_file(path).context("remove completed snapshot quiescence journal")?;
    File::open(
        path.parent()
            .context("snapshot quiescence journal has no parent")?,
    )?
    .sync_all()
    .context("sync snapshot quiescence journal removal")
}

pub(crate) fn with_container_snapshot_quiescence_lock<T>(
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let path = Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_LOCK_FILE);
    let parent = path
        .parent()
        .context("snapshot quiescence lock has no parent directory")?;
    validate_root_owned_registry_parent(parent)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open snapshot quiescence lock")?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        bail!("snapshot quiescence lock has unsafe ownership or permissions")
    }
    // SAFETY: the file remains open for the complete operation, and `flock` does not retain the
    // descriptor after it is explicitly unlocked below.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock snapshot quiescence state");
    }
    let result = operation();
    // SAFETY: same live descriptor as the successful lock above.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock snapshot quiescence state");
    }
    result
}

pub(crate) fn recover_pending_container_snapshot_quiescence() -> Result<()> {
    let journal = Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE);
    let Some(parent) = journal.parent() else {
        bail!("snapshot quiescence journal has no parent directory")
    };
    if matches!(
        fs::symlink_metadata(parent),
        Err(ref error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(());
    }
    with_container_snapshot_quiescence_lock(recover_pending_container_snapshot_quiescence_locked)
}

pub(crate) fn recover_pending_container_snapshot_quiescence_locked() -> Result<()> {
    let Some(record) = read_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        true,
    )?
    else {
        return Ok(());
    };
    let _operation_lock = managed_container_operation_lock(&record.container)?;
    let binary = binary_for_container_runtime(&record.runtime);
    let actual_runtime_id = container_runtime_full_id(binary, &record.runtime, &record.container)?;
    let running = container_runtime_is_running(binary, &record.runtime_id)?;
    match snapshot_quiescence_recovery_action(&record, Some(&actual_runtime_id), running)? {
        SnapshotQuiescenceRecoveryAction::ClearRecovered => {}
        SnapshotQuiescenceRecoveryAction::StartExactRuntimeId(expected_runtime_id) => {
            let control = LinuxSnapshotContainerControl {
                runtime: record.runtime.clone(),
                container: &record.container,
                expected_runtime_id: Some(&expected_runtime_id),
            };
            control.start()?;
            if !control.is_running()? {
                bail!("original snapshot workload did not resume; recovery journal retained")
            }
        }
    }
    clear_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        true,
    )
    .context("original snapshot workload is restored but its recovery journal remains")
}

pub(crate) fn write_container_snapshot_quiescence_record(
    record: &ContainerSnapshotQuiescenceRecord,
) -> Result<()> {
    write_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        record,
        true,
    )
}

pub(crate) fn clear_container_snapshot_quiescence_record() -> Result<()> {
    clear_container_snapshot_quiescence_record_at(
        Path::new(CONTAINER_SNAPSHOT_QUIESCENCE_FILE),
        true,
    )
}

pub(crate) trait SnapshotContainerControl {
    /// Verify the logical name still resolves to the exact runtime object being manipulated.
    fn verify_identity(&self) -> Result<()> {
        Ok(())
    }
    fn is_running(&self) -> Result<bool>;
    fn stop_gracefully(&self) -> Result<()>;
    fn last_exit_code(&self) -> Result<i32>;
    fn start(&self) -> Result<()>;
}

pub(crate) struct LinuxSnapshotContainerControl<'a> {
    pub(crate) runtime: ContainerRuntime,
    pub(crate) container: &'a str,
    pub(crate) expected_runtime_id: Option<&'a str>,
}

impl SnapshotContainerControl for LinuxSnapshotContainerControl<'_> {
    fn verify_identity(&self) -> Result<()> {
        if let Some(expected) = self.expected_runtime_id {
            let actual = container_runtime_full_id(
                binary_for_container_runtime(&self.runtime),
                &self.runtime,
                self.container,
            )?;
            verify_container_runtime_identity(expected, &actual)
                .context("snapshot workload identity changed; refusing to affect a replacement")?;
        }
        Ok(())
    }

    fn is_running(&self) -> Result<bool> {
        self.verify_identity()?;
        match self.inspect("{{.State.Running}}")?.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => bail!("container runtime returned an invalid running state"),
        }
    }

    fn stop_gracefully(&self) -> Result<()> {
        self.verify_identity()?;
        if let Some(unit) = self.supervisor_unit()? {
            self.validate_supervisor_runtime_id()?;
            if !systemd_container_unit_is_active(&unit)? {
                bail!(
                    "managed container is running while its HomeKhelper supervisor unit is inactive"
                )
            }
            systemd_container_action("stop", &unit)?;
        } else {
            let target = self.expected_runtime_id.unwrap_or(self.container);
            self.verify_identity()?;
            let _ = self.run(&["stop", "--time", "120", target], Duration::from_secs(130))?;
        }
        self.verify_identity()?;
        Ok(())
    }

    fn last_exit_code(&self) -> Result<i32> {
        self.verify_identity()?;
        self.inspect("{{.State.ExitCode}}")?
            .parse()
            .context("container runtime returned an invalid exit code")
    }

    fn start(&self) -> Result<()> {
        self.verify_identity()?;
        if let Some(unit) = self.supervisor_unit()? {
            self.validate_supervisor_runtime_id()?;
            systemd_container_action("start", &unit)?;
        } else {
            let target = self.expected_runtime_id.unwrap_or(self.container);
            let _ = self.run(&["start", target], Duration::from_secs(45))?;
        }
        self.verify_identity()?;
        Ok(())
    }
}

impl LinuxSnapshotContainerControl<'_> {
    pub(crate) fn validate_supervisor_runtime_id(&self) -> Result<()> {
        let Some(expected) = self.expected_runtime_id else {
            return Ok(());
        };
        let unit = container_supervision::unit_name(self.container)?;
        let path = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT).join(&unit);
        let mut store = ContainerSupervisorFileStore;
        let content = container_supervision::FileStore::read(&mut store, &path)?
            .context("HomeKhelper supervisor unit disappeared during app-volume snapshot")?;
        validate_supervised_runtime_content(self.container, &self.runtime, expected, &content)?;
        let output = system_command("/usr/bin/systemctl")
            .args(["show", "--property=ExecStart", "--value", &unit])
            .output()
            .context("inspect loaded HomeKhelper container service command")?;
        if !output.status.success() {
            bail!("could not inspect loaded HomeKhelper container service command")
        }
        let output = std::str::from_utf8(&output.stdout)
            .context("systemd returned a non-UTF-8 container service command")?;
        validate_loaded_container_unit_target(output, &self.runtime, expected)
    }

    pub(crate) fn supervisor_unit(&self) -> Result<Option<String>> {
        let unit = container_supervision::unit_name(self.container)?;
        let output = system_command("/usr/bin/systemctl")
            .args(["show", "--property=LoadState", "--value", &unit])
            .output()
            .context("inspect HomeKhelper container supervisor unit")?;
        if !output.status.success() {
            bail!("could not inspect HomeKhelper container supervisor unit")
        }
        match std::str::from_utf8(&output.stdout)
            .context("systemd returned a non-UTF-8 container unit load state")?
            .trim()
        {
            "loaded" => Ok(Some(unit)),
            "not-found" => Ok(None),
            state => bail!("HomeKhelper container supervisor has unexpected load state {state:?}"),
        }
    }

    pub(crate) fn inspect(&self, format: &str) -> Result<String> {
        self.verify_identity()?;
        let target = self.expected_runtime_id.unwrap_or(self.container);
        self.run(
            &["inspect", "--format", format, target],
            Duration::from_secs(30),
        )
    }

    pub(crate) fn run(&self, arguments: &[&str], timeout: Duration) -> Result<String> {
        let binary = match self.runtime {
            ContainerRuntime::Docker => "/usr/bin/docker",
            ContainerRuntime::Podman => "/usr/bin/podman",
        };
        let mut child = system_command(binary)
            .args(arguments)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("start container snapshot lifecycle command")?;
        let stdout = child
            .stdout
            .take()
            .context("container snapshot command stdout was not captured")?;
        let stderr = child
            .stderr
            .take()
            .context("container snapshot command stderr was not captured")?;
        let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, 4096));
        let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
        let deadline = std::time::Instant::now() + timeout;
        let status = loop {
            if let Some(status) = child
                .try_wait()
                .context("wait for container snapshot lifecycle command")?
            {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = join_capture(stdout_capture, "container snapshot command stdout");
                let _ = join_capture(stderr_capture, "container snapshot command stderr");
                bail!("container snapshot lifecycle command timed out")
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let stdout = join_capture(stdout_capture, "container snapshot command stdout")?;
        let stderr = join_capture(stderr_capture, "container snapshot command stderr")?;
        if stdout.exceeded || stderr.exceeded {
            bail!("container snapshot lifecycle command output exceeded its limit")
        }
        if !status.success() {
            let detail = String::from_utf8_lossy(&stderr.bytes);
            let detail = detail.trim();
            if detail.is_empty() {
                bail!("container snapshot lifecycle command failed")
            }
            bail!("container snapshot lifecycle command failed: {detail}")
        }
        let output = String::from_utf8(stdout.bytes)
            .context("container snapshot command output is not UTF-8")?;
        Ok(output.trim().to_owned())
    }
}

/// Stop a runtime workload before creating a Btrfs snapshot, then restore its previous running
/// state regardless of snapshot success. A force-killed workload is rejected: returning a
/// crash-consistent snapshot under the app-consistent source form would be misleading.
pub(crate) fn with_container_gracefully_stopped<T>(
    control: &impl SnapshotContainerControl,
    snapshot: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if !control.is_running()? {
        return snapshot();
    }

    if let Err(stop_error) = control.stop_gracefully() {
        return restore_container_after_snapshot_error(control, stop_error);
    }
    let stopped = match control.is_running() {
        Ok(running) => !running,
        Err(error) => {
            return restore_container_after_snapshot_error(
                control,
                error.context("verify workload state after graceful stop"),
            );
        }
    };
    if !stopped {
        return Err(anyhow::anyhow!(
            "container remained running after its graceful stop request"
        ));
    }
    let exit_code = match control.last_exit_code() {
        Ok(exit_code) => exit_code,
        Err(error) => {
            return restore_container_after_snapshot_error(
                control,
                error.context("verify the graceful workload exit code"),
            );
        }
    };
    if exit_code == 137 {
        return restore_container_after_snapshot_error(
            control,
            anyhow::anyhow!("container required a force kill; refusing a graceful-stop snapshot"),
        );
    }

    let snapshot_result = snapshot().and_then(|value| {
        if control.is_running()? {
            bail!("container restarted while its app-consistent snapshot was being created")
        }
        Ok(value)
    });
    let restart_result = restart_container_if_stopped(control);
    match (snapshot_result, restart_result) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(snapshot_error), Ok(())) => Err(snapshot_error),
        (Ok(_), Err(restart_error)) => Err(restart_error)
            .context("snapshot was created but workload restart failed; lease cleanup is required"),
        (Err(snapshot_error), Err(restart_error)) => Err(snapshot_error).context(format!(
            "workload restart also failed and must be repaired: {restart_error:#}"
        )),
    }
}

pub(crate) fn restore_container_after_snapshot_error<T>(
    control: &impl SnapshotContainerControl,
    primary: anyhow::Error,
) -> Result<T> {
    match control.is_running() {
        Ok(true) => Err(primary),
        Ok(false) => match restart_container_if_stopped(control) {
            Ok(()) => Err(primary),
            Err(restart) => Err(primary).context(format!(
                "workload restart also failed and must be repaired: {restart:#}"
            )),
        },
        Err(state_error) => Err(primary).context(format!(
            "cannot determine workload state after stop failure; inspect it manually: {state_error:#}"
        )),
    }
}

pub(crate) fn restart_container_if_stopped(control: &impl SnapshotContainerControl) -> Result<()> {
    if !control.is_running()? {
        control.start()?;
    }
    if control.is_running()? {
        Ok(())
    } else {
        bail!("container did not return to its prior running state")
    }
}

pub(crate) fn backup_snapshot_lease_is_registered(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<bool> {
    let leases = read_backup_snapshot_lease_registry()?;
    match leases.get(lease_id) {
        Some(existing) if existing.source == *source => Ok(true),
        Some(_) => bail!("backup snapshot lease identifier is already bound to another source"),
        None => Ok(false),
    }
}

pub(crate) fn create_managed_backup_snapshot_locked(
    source: &ManagedBackupVolumeSource,
    lease_id: &str,
) -> Result<ManagedBackupSnapshotLease> {
    let root = managed_volume_root(Some(&source.storage_root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("app-volume backup snapshots require a registered Btrfs root")
    }
    let app_root = managed_backup_source_container_root(&root, source)?;
    let volume_path = app_root.join(&source.volume_id);
    validate_existing_managed_subvolume(&volume_path, &app_root)?;
    ensure_no_nested_btrfs_subvolumes(&volume_path)?;

    let snapshot_root = managed_backup_snapshot_root(&source.storage_root_id, &root)?;
    ensure_backup_snapshot_root(&snapshot_root)?;
    let snapshot_path = snapshot_root.join(lease_id);
    let mut leases = read_backup_snapshot_lease_registry()?;
    if let Some(existing) = leases.get(lease_id) {
        if existing.source != *source {
            bail!("backup snapshot lease identifier is already bound to another source")
        }
        validate_backup_snapshot_root(&snapshot_root)?;
        validate_existing_managed_subvolume(&snapshot_path, &snapshot_root)?;
        verify_backup_snapshot_readonly(&snapshot_path)?;
        return Ok(ManagedBackupSnapshotLease {
            lease_id: lease_id.to_owned(),
            snapshot_path,
        });
    }
    if fs::symlink_metadata(&snapshot_path).is_ok() {
        bail!("backup snapshot path exists without a matching registered lease")
    }
    let record = BackupSnapshotLeaseRecord {
        source: source.clone(),
        created_at_unix_seconds: current_unix_seconds()?,
    };
    run_btrfs([
        "subvolume",
        "snapshot",
        volume_path.to_str().context("managed app-volume path")?,
        snapshot_path
            .to_str()
            .context("managed backup snapshot path")?,
    ])?;

    let finalize = (|| -> Result<()> {
        validate_existing_managed_subvolume(&snapshot_path, &snapshot_root)?;
        grant_backup_snapshot_read_access(&snapshot_path, &snapshot_root)?;
        set_btrfs_readonly(&snapshot_path, true)?;
        verify_backup_snapshot_readonly(&snapshot_path)?;
        leases.insert(lease_id.to_owned(), record);
        write_backup_snapshot_lease_registry(&leases)?;
        Ok(())
    })();
    if let Err(error) = finalize {
        let cleanup = delete_managed_subvolume(&snapshot_path);
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error).context(format!(
                "backup snapshot creation failed and temporary snapshot {} needs cleanup: {cleanup:#}",
                snapshot_path.display()
            )),
        };
    }
    Ok(ManagedBackupSnapshotLease {
        lease_id: lease_id.to_owned(),
        snapshot_path,
    })
}

pub(crate) fn release_managed_backup_snapshot(lease_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
    with_container_volume_registry_lock(|| release_managed_backup_snapshot_locked(lease_id))
}

pub(crate) fn release_managed_backup_snapshot_locked(lease_id: &str) -> Result<bool> {
    let mut leases = read_backup_snapshot_lease_registry()?;
    let Some(record) = leases.get(lease_id).cloned() else {
        return Ok(true);
    };
    let root = managed_volume_root(Some(&record.source.storage_root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("backup snapshot root is no longer a registered Btrfs filesystem")
    }
    let snapshot_root = managed_backup_snapshot_root(&record.source.storage_root_id, &root)?;
    validate_backup_snapshot_root(&snapshot_root)?;
    let snapshot_path = snapshot_root.join(lease_id);
    match fs::symlink_metadata(&snapshot_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("leased backup snapshot is not a real directory")
            }
            let canonical = fs::canonicalize(&snapshot_path)?;
            if canonical != snapshot_path || canonical.parent() != Some(snapshot_root.as_path()) {
                bail!("leased backup snapshot escaped its dedicated root")
            }
            ensure_btrfs_subvolume(&canonical)?;
            verify_backup_snapshot_readonly(&canonical)?;
            delete_managed_subvolume(&canonical)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect leased backup snapshot"),
    }
    leases.remove(lease_id);
    write_backup_snapshot_lease_registry(&leases)?;
    Ok(false)
}

/// Return lease identifiers and app-volume identities only. Host paths remain helper-owned.
pub(crate) fn list_managed_backup_snapshots() -> Result<Vec<ManagedBackupSnapshotLeaseSummary>> {
    with_container_volume_registry_lock(|| {
        let leases = read_backup_snapshot_lease_registry()?;
        Ok(leases
            .into_iter()
            .map(|(lease_id, record)| ManagedBackupSnapshotLeaseSummary {
                lease_id,
                source: record.source,
                created_at_unix_seconds: record.created_at_unix_seconds,
            })
            .collect())
    })
}

pub(crate) fn list_untracked_managed_backup_snapshots()
-> Result<Vec<ManagedBackupSnapshotOrphanSummary>> {
    use std::os::unix::fs::MetadataExt;

    with_container_volume_registry_lock(|| {
        let leases = read_backup_snapshot_lease_registry()?;
        let root_ids = configured_managed_volume_roots()?.into_keys();
        let mut snapshots = Vec::new();
        let mut entries_examined = 0;
        for root_id in root_ids {
            let root = managed_volume_root(Some(&root_id)).with_context(|| {
                format!(
                    "inspect registered managed root {root_id} while listing untracked backup snapshots"
                )
            })?;
            if !filesystem_is_btrfs(&root).with_context(|| {
                format!(
                    "inspect filesystem for registered root {root_id} while listing untracked backup snapshots"
                )
            })? {
                continue;
            }
            let snapshot_root = managed_backup_snapshot_root(&root_id, &root)?;
            match fs::symlink_metadata(&snapshot_root) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error).context("inspect managed backup snapshot root"),
                Ok(_) => validate_backup_snapshot_root(&snapshot_root).with_context(|| {
                    format!("validate backup snapshot directory for registered root {root_id}")
                })?,
            }
            for entry in fs::read_dir(&snapshot_root)
                .with_context(|| format!("list backup snapshots for registered root {root_id}"))?
            {
                entries_examined += 1;
                if entries_examined > MAX_UNTRACKED_BACKUP_SNAPSHOT_ENTRIES {
                    bail!("untracked managed backup snapshot inventory exceeds its scan limit")
                }
                let entry = entry?;
                let Some(lease_id) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if homekhelper_privileged::validate_managed_backup_snapshot_lease_id(&lease_id)
                    .is_err()
                    || leases.contains_key(&lease_id)
                {
                    continue;
                }
                let snapshot_path = entry.path();
                let metadata = fs::symlink_metadata(&snapshot_path)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("untracked backup snapshot entry is not a real directory")
                }
                let canonical = fs::canonicalize(&snapshot_path)?;
                if canonical != snapshot_path || canonical.parent() != Some(snapshot_root.as_path())
                {
                    bail!("untracked backup snapshot escaped its dedicated root")
                }
                ensure_btrfs_subvolume(&canonical)?;
                ensure_no_nested_btrfs_subvolumes(&canonical)?;
                verify_backup_snapshot_readonly(&canonical)?;
                let changed_at_unix_seconds = u64::try_from(metadata.ctime())
                    .context("untracked backup snapshot has an invalid change time")?;
                snapshots.push(ManagedBackupSnapshotOrphanSummary {
                    lease_id,
                    storage_root_id: root_id.clone(),
                    changed_at_unix_seconds,
                });
                if snapshots.len() > MAX_UNTRACKED_BACKUP_SNAPSHOT_ENTRIES {
                    bail!("untracked managed backup snapshot inventory exceeds its limit")
                }
            }
        }
        snapshots.sort_by(|left, right| {
            left.storage_root_id
                .cmp(&right.storage_root_id)
                .then_with(|| left.lease_id.cmp(&right.lease_id))
        });
        Ok(snapshots)
    })
}

/// Cleanup is deliberately separate from normal backup release. An operator must attest that
/// the backup job is no longer active, and the helper independently refuses leases younger than
/// one day to reduce the chance of racing a slow backup.
pub(crate) fn cleanup_managed_backup_snapshot(
    cleanup: &ManagedBackupSnapshotCleanup,
) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_cleanup(cleanup)?;
    with_container_volume_registry_lock(|| {
        let leases = read_backup_snapshot_lease_registry()?;
        let Some(record) = leases.get(&cleanup.lease_id) else {
            let Some(root_id) = cleanup.storage_root_id.as_deref() else {
                // Preserve the original idempotent release behavior for callers that do not
                // explicitly identify a root while recovering an interrupted snapshot create.
                return Ok(true);
            };
            return cleanup_untracked_backup_snapshot(root_id, &cleanup.lease_id);
        };
        if cleanup
            .storage_root_id
            .as_deref()
            .is_some_and(|root_id| root_id != record.source.storage_root_id)
        {
            bail!("backup snapshot lease belongs to a different storage root")
        }
        if !backup_snapshot_cleanup_age_allowed(
            record.created_at_unix_seconds,
            current_unix_seconds()?,
        ) {
            bail!("backup snapshot lease is less than 24 hours old and cannot be recovered yet")
        }
        release_managed_backup_snapshot_locked(&cleanup.lease_id)
    })
}

/// Recover a Btrfs snapshot created immediately before a crash prevented its lease record from
/// being committed. The administrator must provide both its canonical lease UUID and root ID;
/// the helper accepts only an old, read-only subvolume at that exact reserved path.
pub(crate) fn cleanup_untracked_backup_snapshot(root_id: &str, lease_id: &str) -> Result<bool> {
    let root = managed_volume_root(Some(root_id))?;
    if !filesystem_is_btrfs(&root)? {
        bail!("untracked backup snapshot recovery requires a registered Btrfs root")
    }
    let snapshot_root = managed_backup_snapshot_root(root_id, &root)?;
    let now = current_unix_seconds()?;
    cleanup_untracked_backup_snapshot_with(
        &snapshot_root,
        lease_id,
        now,
        validate_backup_snapshot_root,
        |canonical| {
            ensure_btrfs_subvolume(canonical)?;
            ensure_no_nested_btrfs_subvolumes(canonical)?;
            verify_backup_snapshot_readonly(canonical)
        },
        delete_managed_subvolume,
    )
}

pub(crate) fn cleanup_untracked_backup_snapshot_with(
    snapshot_root: &Path,
    lease_id: &str,
    now_unix_seconds: u64,
    validate_root: impl FnOnce(&Path) -> Result<()>,
    verify_btrfs_ro_subvolume: impl FnOnce(&Path) -> Result<()>,
    delete_subvolume: impl FnOnce(&Path) -> Result<()>,
) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;

    let snapshot_path = snapshot_root.join(lease_id);
    match fs::symlink_metadata(&snapshot_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error).context("inspect untracked backup snapshot"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("untracked backup snapshot is not a real directory")
        }
        Ok(_) => {}
    }
    validate_root(snapshot_root)?;
    let canonical = fs::canonicalize(&snapshot_path)?;
    if canonical != snapshot_path || canonical.parent() != Some(snapshot_root) {
        bail!("untracked backup snapshot escaped its dedicated root")
    }
    verify_btrfs_ro_subvolume(&canonical)?;
    let metadata = fs::symlink_metadata(&canonical)?;
    if !backup_snapshot_orphan_cleanup_age_allowed(metadata.ctime(), now_unix_seconds) {
        bail!("untracked backup snapshot is less than 24 hours old and cannot be recovered yet")
    }
    delete_subvolume(&canonical)?;
    sync_directory(snapshot_root)?;
    Ok(false)
}

/// Keep snapshot subvolumes on the same Btrfs filesystem as their source. The default managed
/// root is itself a mountpoint, so its parent lives on the host filesystem; registered roots keep
/// the internal snapshot directory beside their `.homekhelper/containers` tree.
pub(crate) fn managed_backup_snapshot_root(root_id: &str, root: &Path) -> Result<PathBuf> {
    if root_id == "default" {
        Ok(root.join(".homekhelper-backup-snapshots"))
    } else {
        Ok(root
            .parent()
            .context("managed app-volume root has no snapshot parent")?
            .join("backup-snapshots"))
    }
}

pub(crate) fn backup_snapshot_parent_needs_privileged_state_traversal(parent: &Path) -> bool {
    parent == Path::new(DEFAULT_CONTAINER_VOLUME_ROOT)
}

#[cfg(test)]
#[test]
pub(crate) fn backup_snapshot_root_stays_on_the_btrfs_volume() {
    let default_root = Path::new("/mnt/homekhelper/containers");
    assert_eq!(
        managed_backup_snapshot_root("default", default_root).unwrap(),
        default_root.join(".homekhelper-backup-snapshots")
    );

    let registered_root = Path::new("/mnt/archive/.homekhelper/containers");
    assert_eq!(
        managed_backup_snapshot_root("archive", registered_root).unwrap(),
        Path::new("/mnt/archive/.homekhelper/backup-snapshots")
    );
}

#[cfg(test)]
#[test]
pub(crate) fn backup_snapshot_traversal_is_limited_to_the_default_container_root() {
    assert!(backup_snapshot_parent_needs_privileged_state_traversal(
        Path::new(DEFAULT_CONTAINER_VOLUME_ROOT)
    ));
    assert!(!backup_snapshot_parent_needs_privileged_state_traversal(
        Path::new("/mnt/archive/.homekhelper/containers")
    ));
}

#[cfg(test)]
#[test]
pub(crate) fn managed_state_snapshot_selector_never_accepts_a_caller_path() {
    let snapshot = Path::new(
        "/var/lib/homekhelper-privileged/state-backup-snapshots/123e4567-e89b-42d3-a456-426614174000",
    );
    assert_eq!(
        managed_state_snapshot_source(snapshot, ManagedTreeBackupRoot::Data),
        snapshot.join("data")
    );
    assert_eq!(
        managed_state_snapshot_source(snapshot, ManagedTreeBackupRoot::Files),
        snapshot.join("files")
    );
    let encoded = serde_json::to_string(&ManagedTreeBackupRoot::Files).unwrap();
    assert_eq!(encoded, "\"files\"");
    assert!(serde_json::from_str::<ManagedTreeBackupRoot>("\"/etc\"").is_err());
}

#[cfg(test)]
#[test]
pub(crate) fn managed_state_snapshot_source_rejects_symlinked_roots() {
    let temp = std::env::temp_dir().join(format!(
        "homekhelper-state-snapshot-source-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let state = temp.join("state");
    let outside = temp.join("outside");
    fs::create_dir_all(state.join("data")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    validate_managed_state_backup_source(&state, ManagedTreeBackupRoot::Data).unwrap();
    fs::remove_dir(state.join("data")).unwrap();
    std::os::unix::fs::symlink(&outside, state.join("data")).unwrap();
    assert!(validate_managed_state_backup_source(&state, ManagedTreeBackupRoot::Data).is_err());
    fs::remove_dir_all(temp).unwrap();
}

pub(crate) fn backup_snapshot_cleanup_age_allowed(created_at: u64, now: u64) -> bool {
    now.saturating_sub(created_at) >= 24 * 60 * 60
}

pub(crate) fn backup_snapshot_orphan_cleanup_age_allowed(changed_at: i64, now: u64) -> bool {
    u64::try_from(changed_at)
        .is_ok_and(|changed_at| backup_snapshot_cleanup_age_allowed(changed_at, now))
}

pub(crate) fn current_unix_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

pub(crate) fn ensure_backup_snapshot_root(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("backup snapshot root has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        bail!("backup snapshot parent is not a real directory")
    }
    match fs::symlink_metadata(path) {
        Ok(_) => validate_backup_snapshot_root(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder.create(path)?;
        }
        Err(error) => return Err(error).context("inspect backup snapshot root"),
    }
    // The default volume root is nested below the private privileged-state directory. Grant
    // only execute permission on that ancestor so the daemon can reach a leased snapshot without
    // listing or reading helper state. Registered storage roots use their own provider ACLs.
    if backup_snapshot_parent_needs_privileged_state_traversal(parent) {
        grant_daemon_traversal_to_privileged_state()?;
    }
    // Reconcile these ACLs on existing roots too: upgrades may encounter a snapshot root created
    // by an older helper that granted access only during initial creation.
    grant_backup_snapshot_parent_traverse(parent)?;
    grant_backup_snapshot_directory_access(path)
}

pub(crate) fn validate_backup_snapshot_root(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("backup snapshot root has no parent")?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    let metadata = fs::symlink_metadata(path)?;
    if parent_metadata.file_type().is_symlink()
        || !parent_metadata.is_dir()
        || metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        bail!("backup snapshot root is not securely owned")
    }
    Ok(())
}

pub(crate) fn grant_backup_snapshot_parent_traverse(path: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args(["-m", "u:homekhelper:--x", "--"])
        .arg(path)
        .status()
        .context("grant daemon traversal to managed backup snapshot parent")?;
    if !status.success() {
        bail!("could not grant daemon traversal to managed backup snapshot parent")
    }
    Ok(())
}

pub(crate) fn grant_backup_snapshot_directory_access(path: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args(["-m", "u:homekhelper:--x", "--"])
        .arg(path)
        .status()
        .context("grant daemon access to managed backup snapshot root")?;
    if !status.success() {
        bail!("could not grant daemon access to managed backup snapshot root")
    }
    Ok(())
}

pub(crate) fn grant_backup_snapshot_read_access(snapshot: &Path, root: &Path) -> Result<()> {
    // The dedicated lease root grants traversal only, so the daemon cannot enumerate other
    // leases. The exact snapshot tree gets read/traverse ACLs and disappears on release. The
    // managed `containers` directory remains inaccessible to the daemon.
    let parent = root
        .parent()
        .context("backup snapshot root has no parent")?;
    grant_backup_snapshot_parent_traverse(parent)?;
    let status = system_command("/usr/bin/setfacl")
        .args(["-R", "-m", "u:homekhelper:rX", "--"])
        .arg(snapshot)
        .status()
        .context("grant daemon read access to the leased backup snapshot")?;
    if !status.success() {
        bail!("could not grant daemon read access to the leased backup snapshot")
    }
    Ok(())
}

pub(crate) fn verify_backup_snapshot_readonly(path: &Path) -> Result<()> {
    if !backup_snapshot_is_readonly(path)? {
        bail!("managed backup snapshot is not verified read-only")
    }
    Ok(())
}

pub(crate) fn backup_snapshot_is_readonly(path: &Path) -> Result<bool> {
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get"])
        .arg(path)
        .arg("ro")
        .output()
        .context("inspect leased Btrfs backup snapshot read-only state")?;
    if !output.status.success() {
        bail!("managed backup snapshot read-only state could not be queried")
    }
    let output =
        std::str::from_utf8(&output.stdout).context("Btrfs read-only state is not UTF-8")?;
    match output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["ro=true"] => Ok(true),
        ["ro=false"] => Ok(false),
        _ => bail!("managed backup snapshot read-only state is invalid"),
    }
}

pub(crate) fn read_backup_snapshot_lease_registry()
-> Result<BTreeMap<String, BackupSnapshotLeaseRecord>> {
    let path = Path::new(BACKUP_SNAPSHOT_LEASES_FILE);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).context("inspect backup snapshot lease registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        bail!("backup snapshot lease registry is not securely owned")
    }
    let contents = fs::read(path).context("read backup snapshot lease registry")?;
    let registry: BackupSnapshotLeaseRegistry =
        serde_json::from_slice(&contents).context("parse backup snapshot lease registry")?;
    if registry.leases.len() > 4096 {
        bail!("backup snapshot lease registry exceeds its entry limit")
    }
    for (lease_id, record) in &registry.leases {
        homekhelper_privileged::validate_managed_backup_snapshot_lease_id(lease_id)?;
        homekhelper_privileged::validate_managed_backup_volume_source(&record.source)?;
    }
    Ok(registry.leases)
}

pub(crate) fn write_backup_snapshot_lease_registry(
    leases: &BTreeMap<String, BackupSnapshotLeaseRecord>,
) -> Result<()> {
    let destination = Path::new(BACKUP_SNAPSHOT_LEASES_FILE);
    let parent = destination
        .parent()
        .context("backup snapshot lease registry has no parent")?;
    validate_root_owned_registry_parent(parent)?;
    if let Ok(metadata) = fs::symlink_metadata(destination)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0)
    {
        bail!("backup snapshot lease registry is not securely owned")
    }
    let borrowed = leases
        .iter()
        .map(|(id, record)| (id.as_str(), record))
        .collect();
    let bytes = serde_json::to_vec(&BackupSnapshotLeaseRegistryWrite { leases: borrowed })?;
    if bytes.len() > 64 * 1024 {
        bail!("backup snapshot lease registry exceeds its size limit")
    }
    let temporary = parent.join(format!(
        ".backup-snapshot-leases-{}.tmp",
        uuid::Uuid::new_v4()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .context("create temporary backup snapshot lease registry")?;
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

pub(crate) fn interrupted_copy_subvolumes(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let container_path = match shared_scope {
        Some(scope) if scope == container && valid_container_component(scope) => {
            root.join(".homekhelper-shared").join(scope)
        }
        Some(_) => bail!("managed shared-volume recovery scope is invalid"),
        None => root.join(container),
    };
    let metadata = match fs::symlink_metadata(&container_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("inspect container root during copy recovery"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container root is not a real directory")
    }
    let container_path = fs::canonicalize(container_path)?;
    let expected_parent = if shared_scope.is_some() {
        fs::canonicalize(root.join(".homekhelper-shared"))?
    } else {
        root.to_path_buf()
    };
    if container_path.parent() != Some(expected_parent.as_path()) {
        bail!("managed container root escaped its storage boundary")
    }

    let mut stale = Vec::new();
    for entry in fs::read_dir(&container_path)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(suffix) = name.strip_prefix("homekhelper-copy-") else {
            continue;
        };
        let Ok(parsed) = uuid::Uuid::parse_str(suffix) else {
            continue;
        };
        if parsed.to_string() != suffix {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("interrupted managed-volume copy is not a real subvolume")
        }
        let canonical = fs::canonicalize(&path)?;
        if canonical.parent() != Some(container_path.as_path()) {
            bail!("interrupted managed-volume copy escaped its storage boundary")
        }
        ensure_btrfs_subvolume(&canonical)?;
        stale.push(canonical);
    }
    Ok(stale)
}

pub(crate) fn with_copy_cleanup(
    error: anyhow::Error,
    source_snapshot: &Path,
    received_snapshot: &Path,
    newly_created_container_root: Option<(&Path, &Path)>,
    container_root_is_btrfs: bool,
) -> anyhow::Error {
    with_copy_cleanup_using(
        error,
        source_snapshot,
        received_snapshot,
        newly_created_container_root,
        container_root_is_btrfs,
        delete_managed_subvolume,
    )
}

pub(crate) fn with_copy_cleanup_using(
    error: anyhow::Error,
    source_snapshot: &Path,
    received_snapshot: &Path,
    newly_created_container_root: Option<(&Path, &Path)>,
    container_root_is_btrfs: bool,
    mut delete_subvolume: impl FnMut(&Path) -> Result<()>,
) -> anyhow::Error {
    let mut cleanup_errors = Vec::new();
    for path in [source_snapshot, received_snapshot] {
        if let Err(cleanup_error) = delete_subvolume(path) {
            cleanup_errors.push(format!("{}: {cleanup_error}", path.display()));
        }
    }
    if cleanup_errors.is_empty()
        && let Some((container_root, storage_root)) = newly_created_container_root
        && let Err(cleanup_error) = remove_empty_managed_container_root_for_filesystem(
            container_root,
            storage_root,
            container_root_is_btrfs,
        )
    {
        cleanup_errors.push(format!("{}: {cleanup_error}", container_root.display()));
    }
    if cleanup_errors.is_empty() {
        error
    } else {
        error.context(format!(
            "temporary Btrfs migration state needs recovery: {}",
            cleanup_errors.join("; ")
        ))
    }
}

#[cfg(test)]
pub(crate) fn rollback_failed_copy_publication(
    sync_error: anyhow::Error,
    published_target: &Path,
    source_snapshot: &Path,
    received_snapshot: &Path,
    newly_created_container_root: Option<(&Path, &Path)>,
    container_root_is_btrfs: bool,
    delete_subvolume: impl FnMut(&Path) -> Result<()>,
) -> anyhow::Error {
    match fs::rename(published_target, received_snapshot) {
        Ok(()) => with_copy_cleanup_using(
            sync_error.context("sync published managed volume directory"),
            source_snapshot,
            received_snapshot,
            newly_created_container_root,
            container_root_is_btrfs,
            delete_subvolume,
        ),
        Err(rollback_error) => anyhow::anyhow!(
            "managed volume was published at {} but could not be synced or staged for cleanup (sync: {sync_error}; rollback: {rollback_error}); the original source remains intact",
            published_target.display()
        ),
    }
}

pub(crate) fn managed_container_root(
    root: &Path,
    container: &str,
    create: bool,
) -> Result<PathBuf> {
    let path = root.join(container);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed container root is not a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            run_btrfs([
                "subvolume",
                "create",
                path.to_str().context("managed container root path")?,
            ])?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error).context("managed source container root does not exist");
        }
        Err(error) => return Err(error).context("inspect managed container root"),
    }
    let canonical = fs::canonicalize(&path)?;
    if canonical.parent() != Some(root) {
        bail!("managed container root escaped its storage boundary")
    }
    ensure_btrfs_subvolume(&canonical)?;
    Ok(canonical)
}

pub(crate) fn managed_volume_migration_container_root(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
    create: bool,
) -> Result<PathBuf> {
    let Some(scope) = shared_scope else {
        return managed_container_root(root, container, create);
    };
    if scope != container || !valid_container_component(scope) {
        bail!("shared volume migration scope does not match its stack identity")
    }
    let shared_parent = root.join(".homekhelper-shared");
    match fs::symlink_metadata(&shared_parent) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed shared-volume root is not a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            fs::create_dir(&shared_parent).context("create managed shared-volume root")?;
            sync_directory(root)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error).context("inspect managed shared-volume root");
        }
        Err(error) => return Err(error).context("inspect managed shared-volume root"),
    }
    let canonical_parent = fs::canonicalize(&shared_parent)?;
    if canonical_parent.parent() != Some(root) {
        bail!("managed shared-volume root escaped its registered storage root")
    }
    let stack_root = canonical_parent.join(scope);
    match fs::symlink_metadata(&stack_root) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed shared stack root is not a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            run_btrfs([
                "subvolume",
                "create",
                stack_root
                    .to_str()
                    .context("managed shared stack root path")?,
            ])?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error).context("managed shared stack root does not exist");
        }
        Err(error) => return Err(error).context("inspect managed shared stack root"),
    }
    let canonical_stack_root = fs::canonicalize(&stack_root)?;
    if canonical_stack_root.parent() != Some(canonical_parent.as_path()) {
        bail!("managed shared stack root escaped its namespace")
    }
    ensure_btrfs_subvolume(&canonical_stack_root)?;
    Ok(canonical_stack_root)
}

pub(crate) fn managed_volume_migration_container_root_if_present(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> Result<Option<PathBuf>> {
    if shared_scope.is_none() {
        return managed_container_root_if_present(root, container);
    }
    let path = match shared_scope {
        Some(scope) => {
            if scope != container || !valid_container_component(scope) {
                bail!("shared volume migration scope does not match its stack identity")
            }
            root.join(".homekhelper-shared").join(scope)
        }
        None => root.join(container),
    };
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect managed volume migration root"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed volume migration root is not a real directory")
        }
        Ok(_) => {
            managed_volume_migration_container_root(root, container, shared_scope, false).map(Some)
        }
    }
}

pub(crate) fn managed_backup_source_container_root(
    root: &Path,
    source: &ManagedBackupVolumeSource,
) -> Result<PathBuf> {
    let Some(scope) = source.shared_scope.as_deref() else {
        return managed_container_root(root, &source.app_id, false);
    };
    if scope != source.app_id {
        bail!("shared backup scope does not match its stack identity")
    }
    let parent = root.join(".homekhelper-shared");
    let metadata =
        fs::symlink_metadata(&parent).context("inspect managed shared-volume root for backup")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed shared-volume root is not a real directory")
    }
    let canonical_parent = fs::canonicalize(&parent)?;
    if canonical_parent.parent() != Some(root) {
        bail!("managed shared-volume root escaped its registered storage root")
    }
    let stack_root = canonical_parent.join(scope);
    let stack_metadata =
        fs::symlink_metadata(&stack_root).context("inspect shared stack volume root for backup")?;
    if stack_metadata.file_type().is_symlink() || !stack_metadata.is_dir() {
        bail!("shared stack volume root is not a real directory")
    }
    let canonical_stack_root = fs::canonicalize(&stack_root)?;
    if canonical_stack_root.parent() != Some(canonical_parent.as_path()) {
        bail!("shared stack volume root escaped its registered storage root")
    }
    ensure_btrfs_subvolume(&canonical_stack_root)?;
    Ok(canonical_stack_root)
}

pub(crate) fn validate_existing_managed_subvolume(path: &Path, parent: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect managed Btrfs volume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed Btrfs volume is not a real directory")
    }
    let canonical = fs::canonicalize(path)?;
    if canonical.parent() != Some(parent) {
        bail!("managed Btrfs volume escaped its storage boundary")
    }
    ensure_btrfs_subvolume(&canonical)
}

pub(crate) fn receive_managed_volume_snapshot(
    source_snapshot: &Path,
    target_container: &Path,
) -> Result<()> {
    let mut sender = system_command("/usr/bin/btrfs")
        .args(["send"])
        .arg(source_snapshot)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start Btrfs managed-volume sender")?;
    let sender_stdout = sender
        .stdout
        .take()
        .context("Btrfs sender output was not captured")?;
    let mut receiver = match system_command("/usr/bin/btrfs")
        .args(["receive"])
        .arg(target_container)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(receiver) => receiver,
        Err(error) => {
            let _ = sender.kill();
            let _ = sender.wait();
            return Err(error).context("start Btrfs managed-volume receiver");
        }
    };
    let receiver_stdin = receiver
        .stdin
        .take()
        .context("Btrfs receiver input was not captured")?;
    let mut receiver_stdin = receiver_stdin;
    let transfer = std::io::copy(
        &mut std::io::BufReader::new(sender_stdout),
        &mut receiver_stdin,
    );
    drop(receiver_stdin);
    if transfer.is_err() {
        let _ = sender.kill();
        let _ = receiver.kill();
    }
    let sender_status = sender.wait().context("wait for Btrfs sender")?;
    let receiver_status = receiver.wait().context("wait for Btrfs receiver")?;
    transfer.context("stream Btrfs managed-volume snapshot")?;
    if !sender_status.success() || !receiver_status.success() {
        bail!("Btrfs managed-volume copy failed")
    }
    Ok(())
}

pub(crate) fn set_btrfs_readonly(path: &Path, readonly: bool) -> Result<()> {
    let value = if readonly { "true" } else { "false" };
    let path = path.to_str().context("managed Btrfs subvolume path")?;
    // `btrfs receive` marks the received subvolume with a receive UUID. The fixed `-f` is
    // required to detach that replication identity before making this independent app copy
    // writable; it does not touch the source subvolume.
    run_btrfs(["property", "set", "-f", path, "ro", value])?;
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get", path, "ro"])
        .output()
        .context("verify Btrfs subvolume read-only state")?;
    if !output.status.success() {
        bail!("Btrfs subvolume read-only state could not be verified")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("Btrfs read-only property output is not UTF-8")?;
    let expected = format!("ro={value}");
    let matches = stdout
        .lines()
        .filter(|line| line.trim() == expected)
        .count();
    if matches != 1
        || stdout
            .lines()
            .filter(|line| line.starts_with("ro="))
            .count()
            != 1
    {
        bail!("Btrfs subvolume read-only state did not match the requested value")
    }
    Ok(())
}

pub(crate) fn delete_managed_subvolume(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect temporary managed subvolume"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("temporary managed subvolume is not a real directory")
        }
        Ok(_) => {
            ensure_btrfs_subvolume(path)?;
            run_btrfs([
                "subvolume",
                "delete",
                path.to_str().context("temporary managed subvolume path")?,
            ])
        }
    }
}

pub(crate) fn verify_btrfs_compression(output: &str, expected: &str) -> Result<()> {
    // `btrfs property set <subvolume> compression ""` clears the local property. On current
    // btrfs-progs, a successful `property get` then prints no line at all; an empty result is the
    // expected inherited/default policy, not a malformed response.
    if expected.is_empty() && output.trim().is_empty() {
        return Ok(());
    }
    let mut values = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("compression=").map(str::trim));
    let actual = values
        .next()
        .context("Btrfs compression property is missing")?;
    if values.next().is_some() || actual != expected {
        bail!("Btrfs did not apply the requested managed-volume compression policy")
    }
    Ok(())
}

pub(crate) fn requested_btrfs_compression_name(
    compression: Option<&ContainerVolumeBtrfsCompression>,
) -> &'static str {
    match compression {
        Some(ContainerVolumeBtrfsCompression::Zstd) => "zstd",
        Some(ContainerVolumeBtrfsCompression::Lzo) => "lzo",
        Some(ContainerVolumeBtrfsCompression::Zlib) => "zlib",
        None => "",
    }
}

/// Verify the stored policy on a receipt's staged or published subvolume before returning a
/// successful retry. The request key intentionally identifies the volume location; without this
/// check, a retry with a changed compression choice could receive success for an older policy.
pub(crate) fn verify_managed_volume_copy_compression(
    path: &Path,
    requested: Option<&ContainerVolumeBtrfsCompression>,
) -> Result<()> {
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get"])
        .arg(path)
        .arg("compression")
        .output()
        .context("read managed-volume copy compression policy")?;
    if !output.status.success() {
        bail!("managed-volume copy compression policy could not be read")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("managed-volume copy compression policy is not UTF-8")?;
    verify_btrfs_compression(stdout, requested_btrfs_compression_name(requested))
        .context("managed-volume copy compression does not match the retry request")
}

pub(crate) fn verified_device_path(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path).context("resolve requested container device")?;
    if !resolved.starts_with("/dev/") {
        bail!("resolved container device escapes /dev")
    }
    let file_type = fs::metadata(&resolved)?.file_type();
    if !file_type.is_char_device() && !file_type.is_block_device() {
        bail!("requested container path is not a device")
    }
    Ok(resolved)
}
