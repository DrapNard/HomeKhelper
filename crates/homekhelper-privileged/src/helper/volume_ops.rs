//! Volume ops.

use super::*;

/// Permanently delete data belonging to a *removed* workload. `remove` itself intentionally
/// retains data, so this is only reached after a separately-confirmed purge request.  On Btrfs
/// every immediate managed volume is a child subvolume; deleting children before the container
/// subvolume avoids recursive delete semantics and refuses unexpected layouts.
pub(crate) fn purge_managed_volume_request(
    ledger_path: &Path,
    runtime: &ContainerRuntime,
    request_id: uuid::Uuid,
    container: &str,
    volumes: &[ContainerVolume],
    confirmation: &str,
) -> Result<ManagedVolumePurgeReceipt> {
    homekhelper_privileged::validate_managed_volume_purge_request(
        request_id,
        container,
        volumes,
        confirmation,
    )?;

    with_container_volume_registry_lock(|| {
        let key = request_id.to_string();
        let mut ledger = read_managed_volume_purge_receipt_ledger_at(ledger_path)?;
        if let Some(existing) = ledger.receipts.get(&key) {
            if existing.runtime != *runtime
                || existing.container != container
                || existing.requested_volumes != volumes
            {
                bail!("managed-volume purge request ID was reused with different workload data")
            }
            if existing.receipt.complete {
                return Ok(existing.receipt.clone());
            }
        } else {
            make_room_for_managed_volume_purge_receipt(&mut ledger)?;
            // Both runtime inventories are checked because a shared host path may have a
            // consumer from the other runtime even when this request names only one runtime.
            if container_runtime_has_id(restore_runtime_binary(runtime), container)? {
                bail!("remove the workload before purging its managed volumes")
            }
            let targets = plan_managed_volume_purge(container, volumes)?;
            for target in &targets {
                ensure_managed_volume_unmounted(&target.path, managed_volume_is_mounted)
                    .context("refuse to purge a managed volume still used by Docker or Podman")?;
            }
            let mut entries = Vec::with_capacity(volumes.len());
            for volume in volumes {
                let root = managed_volume_root(volume.storage_root.as_deref())?;
                let (_, expected_parent) =
                    managed_volume_container_root(&root, container, volume.shared_scope.as_deref());
                let target = targets.iter().find(|target| {
                    target.container_parent == expected_parent
                        && target.path.file_name().and_then(|name| name.to_str())
                            == Some(volume.name.as_str())
                });
                let Some(target) = target else {
                    entries.push(ManagedVolumePurgeReceiptEntry {
                        name: volume.name.clone(),
                        mount_path: volume.mount_path.clone(),
                        shared_scope: volume.shared_scope.clone(),
                        storage_root: volume.storage_root.clone(),
                        subvolume_uuid: None,
                        device: 0,
                        inode: 0,
                        state: ManagedVolumePurgeState::AlreadyAbsent,
                    });
                    continue;
                };
                let metadata = fs::symlink_metadata(&target.path)?;
                let subvolume_uuid = if target.is_btrfs_subvolume {
                    Some(btrfs_subvolume_uuid(&target.path)?)
                } else {
                    None
                };
                entries.push(ManagedVolumePurgeReceiptEntry {
                    name: volume.name.clone(),
                    mount_path: volume.mount_path.clone(),
                    shared_scope: volume.shared_scope.clone(),
                    storage_root: volume.storage_root.clone(),
                    subvolume_uuid,
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    state: ManagedVolumePurgeState::Pending,
                });
            }
            let receipt = ManagedVolumePurgeReceipt {
                request_id,
                receipt_id: uuid::Uuid::new_v4(),
                runtime: runtime.clone(),
                container: container.to_owned(),
                complete: false,
                volumes: entries,
            };
            ledger.receipts.insert(
                key.clone(),
                ManagedVolumePurgeReceiptRecord {
                    runtime: runtime.clone(),
                    request_id,
                    container: container.to_owned(),
                    requested_volumes: volumes.to_vec(),
                    receipt,
                    acknowledged: false,
                },
            );
            // Durable intent and identities must exist before the first irreversible delete.
            write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        }

        let mut record = ledger
            .receipts
            .get(&key)
            .cloned()
            .context("managed-volume purge receipt disappeared")?;
        if container_runtime_has_id(restore_runtime_binary(runtime), container)? {
            bail!("workload identity changed before managed-volume purge")
        }
        for index in 0..record.receipt.volumes.len() {
            if record.receipt.volumes[index].state != ManagedVolumePurgeState::Pending {
                continue;
            }
            let expected = record.receipt.volumes[index].clone();
            let declaration = volumes
                .iter()
                .find(|volume| {
                    volume.name == expected.name
                        && volume.mount_path == expected.mount_path
                        && volume.shared_scope == expected.shared_scope
                        && volume.storage_root == expected.storage_root
                })
                .context("purge receipt no longer matches its declaration")?;
            let targets = plan_managed_volume_purge(container, std::slice::from_ref(declaration))?;
            let Some(target) = targets.first() else {
                // A prior attempt may have deleted the target and crashed before persisting its
                // completion. The original inode/subvolume identity proves this is that target.
                record.receipt.volumes[index].state = ManagedVolumePurgeState::Removed;
                ledger.receipts.insert(key.clone(), record.clone());
                write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
                continue;
            };
            let metadata = fs::symlink_metadata(&target.path)?;
            if metadata.dev() != expected.device || metadata.ino() != expected.inode {
                bail!("managed volume identity changed after purge was prepared")
            }
            if let Some(expected_uuid) = expected.subvolume_uuid.as_deref()
                && btrfs_subvolume_uuid(&target.path)? != expected_uuid
            {
                bail!("managed Btrfs subvolume identity changed after purge was prepared")
            }
            ensure_managed_volume_unmounted(&target.path, managed_volume_is_mounted)
                .context("refuse to purge a managed volume still used by Docker or Podman")?;
            execute_managed_volume_purge_targets(vec![ManagedVolumePurgeTarget {
                container_root: target.container_root.clone(),
                container_parent: target.container_parent.clone(),
                path: target.path.clone(),
                is_btrfs_subvolume: target.is_btrfs_subvolume,
            }])?;
            record.receipt.volumes[index].state = ManagedVolumePurgeState::Removed;
            ledger.receipts.insert(key.clone(), record.clone());
            write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        }
        record.receipt.complete = true;
        ledger.receipts.insert(key, record.clone());
        write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        Ok(record.receipt)
    })
}

pub(crate) fn acknowledge_managed_volume_purge_receipt(
    ledger_path: &Path,
    request_id: uuid::Uuid,
    receipt_id: uuid::Uuid,
) -> Result<()> {
    if request_id.is_nil() || receipt_id.is_nil() {
        bail!("managed-volume purge acknowledgement identifiers are invalid")
    }
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_volume_purge_receipt_ledger_at(ledger_path)?;
        if mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id)? {
            write_managed_volume_purge_receipt_ledger_at(ledger_path, &ledger)?;
        }
        Ok(())
    })
}

/// Returns whether the ledger changed. Missing and already-acknowledged entries are idempotent
/// no-ops; a present receipt with a different identity remains a hard rejection.
pub(crate) fn mark_managed_volume_purge_acknowledged(
    ledger: &mut ManagedVolumePurgeReceiptLedger,
    request_id: uuid::Uuid,
    receipt_id: uuid::Uuid,
) -> Result<bool> {
    let key = request_id.to_string();
    let Some(record) = ledger.receipts.get(&key) else {
        return Ok(false);
    };
    if !record.receipt.complete || record.receipt.receipt_id != receipt_id {
        bail!("managed-volume purge receipt is incomplete or does not match")
    }
    if record.acknowledged {
        return Ok(false);
    }
    ledger
        .receipts
        .get_mut(&key)
        .context("managed-volume purge receipt disappeared")?
        .acknowledged = true;
    Ok(true)
}

pub(crate) fn make_room_for_managed_volume_purge_receipt(
    ledger: &mut ManagedVolumePurgeReceiptLedger,
) -> Result<()> {
    if ledger.receipts.len() >= MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        ledger.receipts.retain(|_, record| !record.acknowledged);
    }
    if ledger.receipts.len() >= MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        bail!("managed-volume purge receipt ledger is full; reconcile pending receipts first")
    }
    Ok(())
}

pub(crate) fn purge_managed_container_volumes(
    container: &str,
    volumes: &[ContainerVolume],
) -> Result<()> {
    if volumes.is_empty() {
        bail!("managed-volume purge requires explicit volume declarations")
    }

    // Validate every requested target before deleting any of them. A typo, symlink, unexpected
    // layout, or non-subvolume on Btrfs must not turn a multi-volume purge into a partial purge.
    // This cannot make device I/O failures transactional, but it catches all request/layout
    // failures before the first irreversible operation.
    with_container_volume_registry_lock(|| {
        let targets = plan_managed_volume_purge(container, volumes)?;
        for target in &targets {
            ensure_managed_volume_unmounted(&target.path, managed_volume_is_mounted)
                .context("refuse to purge a managed volume still used by Docker or Podman")?;
        }
        execute_managed_volume_purge_targets(targets)
    })
}

pub(crate) fn managed_volume_is_mounted(volume_path: &Path) -> Result<bool> {
    for binary in ["/usr/bin/docker", "/usr/bin/podman"] {
        if !Path::new(binary).exists() {
            continue;
        }
        let output = system_command(binary)
            .args(["ps", "--all", "--quiet", "--no-trunc"])
            .output()
            .with_context(|| format!("list {binary} containers before purging a shared volume"))?;
        if !output.status.success() {
            bail!("{binary} could not verify shared managed-volume use")
        }
        let ids = std::str::from_utf8(&output.stdout)
            .with_context(|| format!("{binary} returned invalid container IDs"))?;
        for id in ids.lines().filter(|id| !id.is_empty()) {
            if !valid_container_component(id) {
                bail!("{binary} returned an invalid container ID")
            }
            let mounts = container_runtime_inspect(binary, "{{json .Mounts}}", id)?;
            if container_runtime_mounts_overlap_source(&mounts, volume_path)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(crate) fn execute_managed_volume_purge_targets(
    targets: Vec<ManagedVolumePurgeTarget>,
) -> Result<()> {
    let mut container_roots = BTreeSet::new();
    for target in targets {
        let result = if target.is_btrfs_subvolume {
            run_btrfs([
                "subvolume",
                "delete",
                target.path.to_str().context("managed volume path")?,
            ])
        } else {
            fs::remove_dir_all(&target.path).context("remove managed container volume directory")
        };
        result?;
        container_roots.insert((target.container_root, target.container_parent));
    }
    for (container_root, container_parent) in container_roots {
        remove_empty_managed_container_root(&container_root, &container_parent)?;
    }
    Ok(())
}

pub(crate) struct ManagedVolumePurgeTarget {
    pub(crate) container_root: PathBuf,
    pub(crate) container_parent: PathBuf,
    pub(crate) path: PathBuf,
    pub(crate) is_btrfs_subvolume: bool,
}

pub(crate) fn plan_managed_volume_purge(
    container: &str,
    volumes: &[ContainerVolume],
) -> Result<Vec<ManagedVolumePurgeTarget>> {
    let mut roots = BTreeMap::<(PathBuf, Option<String>), Vec<&ContainerVolume>>::new();
    for volume in volumes {
        let root = managed_volume_root(volume.storage_root.as_deref())?;
        roots
            .entry((root, volume.shared_scope.clone()))
            .or_default()
            .push(volume);
    }

    let mut targets = Vec::new();
    for ((root, shared_scope), volumes) in roots {
        let is_btrfs = filesystem_is_btrfs(&root)?;
        targets.extend(plan_managed_volume_purge_at_root(
            container,
            &root,
            shared_scope.as_deref(),
            &volumes,
            is_btrfs,
        )?);
    }
    Ok(targets)
}

pub(crate) fn plan_managed_volume_purge_at_root(
    container: &str,
    root: &Path,
    shared_scope: Option<&str>,
    volumes: &[&ContainerVolume],
    is_btrfs: bool,
) -> Result<Vec<ManagedVolumePurgeTarget>> {
    let (container_root, container_parent) =
        managed_volume_container_root(root, container, shared_scope);
    if shared_scope.is_some() {
        let shared_parent = root.join(".homekhelper-shared");
        let metadata = match fs::symlink_metadata(&shared_parent) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error).context("inspect managed shared-volume root"),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed shared-volume root is not a real directory")
        }
    }
    let container_metadata = match fs::symlink_metadata(&container_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("inspect managed container volume root"),
    };
    if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
        bail!("managed container volume root is not a real directory")
    }
    let canonical_container_root = fs::canonicalize(&container_root)?;
    if canonical_container_root.parent() != Some(container_parent.as_path()) {
        bail!("managed container volume root escaped its boundary")
    }
    if is_btrfs {
        ensure_btrfs_subvolume(&canonical_container_root)?;
    }

    let mut targets = Vec::new();
    for volume in volumes {
        let path = canonical_container_root.join(&volume.name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).context("inspect managed container volume"),
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed container volume is not a real directory")
        }
        let canonical_path = fs::canonicalize(&path)?;
        if canonical_path.parent() != Some(canonical_container_root.as_path()) {
            bail!("managed container volume escaped its boundary")
        }
        if is_btrfs {
            ensure_btrfs_subvolume(&canonical_path)?;
            ensure_no_nested_btrfs_subvolumes(&canonical_path)?;
        }
        targets.push(ManagedVolumePurgeTarget {
            container_root: canonical_container_root.clone(),
            container_parent: container_parent.clone(),
            path: canonical_path,
            is_btrfs_subvolume: is_btrfs,
        });
    }
    Ok(targets)
}

pub(crate) fn ensure_btrfs_subvolume(path: &Path) -> Result<()> {
    let status = system_command("/usr/bin/btrfs")
        .args(["subvolume", "show"])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("verify managed Btrfs volume before purge")?;
    if !status.success() {
        bail!("managed Btrfs volume is not an eligible subvolume")
    }
    Ok(())
}

/// `btrfs send` does not include nested subvolumes. Treating a parent volume as a complete
/// managed-volume copy would therefore silently omit data. Purge preflight uses the same check
/// before deleting any selected volume, preventing a nested child from causing a partial purge.
pub(crate) fn ensure_no_nested_btrfs_subvolumes(path: &Path) -> Result<()> {
    let mut child = system_command("/usr/bin/btrfs")
        .args(["subvolume", "list", "-o"])
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("inspect nested Btrfs subvolumes")?;
    let stdout = child
        .stdout
        .take()
        .context("nested Btrfs subvolume listing stdout was not captured")?;
    let captured = std::thread::spawn(move || drain_bounded(stdout, 1024 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "inspect nested Btrfs subvolumes",
    );
    let captured_result = join_capture(captured, "nested Btrfs subvolume listing");
    let status = status_result?;
    let captured = captured_result?;
    if captured.exceeded {
        bail!("nested Btrfs subvolume listing exceeds its response limit")
    }
    if !status.success() {
        bail!("could not inspect nested Btrfs subvolumes")
    }
    let listing = std::str::from_utf8(&captured.bytes)
        .context("nested Btrfs subvolume listing is not UTF-8")?;
    if btrfs_subvolume_listing_has_children(listing)? {
        bail!(
            "managed Btrfs volume contains nested subvolumes, which this operation cannot safely snapshot, copy, or purge"
        )
    }
    Ok(())
}

pub(crate) fn btrfs_subvolume_listing_has_children(listing: &str) -> Result<bool> {
    let listing = listing.trim();
    if listing.is_empty() {
        return Ok(false);
    }
    for line in listing.lines() {
        let mut fields = line.split_whitespace();
        let valid = fields.next() == Some("ID")
            && fields
                .next()
                .is_some_and(|field| field.parse::<u64>().is_ok())
            && fields.next() == Some("gen")
            && fields
                .next()
                .is_some_and(|field| field.parse::<u64>().is_ok())
            && fields.next() == Some("top")
            && fields.next() == Some("level")
            && fields
                .next()
                .is_some_and(|field| field.parse::<u64>().is_ok())
            && fields.next() == Some("path")
            && fields.next().is_some();
        if !valid {
            bail!("Btrfs returned an invalid nested-subvolume listing")
        }
    }
    Ok(true)
}

pub(crate) fn remove_empty_managed_container_root(
    container_root: &Path,
    root: &Path,
) -> Result<()> {
    let is_btrfs = filesystem_is_btrfs(root)?;
    remove_empty_managed_container_root_for_filesystem(container_root, root, is_btrfs)
}

pub(crate) fn remove_empty_managed_container_root_for_filesystem(
    container_root: &Path,
    root: &Path,
    is_btrfs: bool,
) -> Result<()> {
    let metadata = match fs::symlink_metadata(container_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect managed container root"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container root is not a real directory")
    }
    let canonical = fs::canonicalize(container_root)?;
    if canonical.parent() != Some(root) || fs::read_dir(&canonical)?.next().is_some() {
        return Ok(());
    }
    if is_btrfs {
        run_btrfs([
            "subvolume",
            "delete",
            canonical.to_str().context("managed container root path")?,
        ])
    } else {
        fs::remove_dir(canonical).context("remove empty managed container root")
    }
}

pub(crate) fn valid_container_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Best-effort compensation for a failed container creation.  The paths were freshly created
/// by this request, live below a root-owned helper directory, and are deleted in reverse order
/// so a future nested layout remains safe.  We intentionally preserve the original runtime
/// error: a cleanup failure must not make the browser believe the workload was created.
pub(crate) fn rollback_newly_created_managed_volumes(
    volumes: &[NewlyCreatedManagedVolume],
) -> Result<()> {
    rollback_newly_created_managed_volumes_with(volumes, |volume| {
        if volume.is_btrfs_subvolume {
            run_btrfs([
                "subvolume",
                "delete",
                volume.path.to_string_lossy().as_ref(),
            ])
        } else {
            fs::remove_dir(&volume.path).map_err(Into::into)
        }
    })
}

/// A failed runtime command only permits deleting newly allocated data after a fresh inventory
/// proves that the requested workload is absent. Runtime inspection errors are ambiguous and
/// must preserve the subvolumes.
pub(crate) fn container_absence_allows_volume_rollback(container_exists: Result<bool>) -> bool {
    matches!(container_exists, Ok(false))
}

pub(crate) fn rollback_newly_created_managed_volumes_with(
    volumes: &[NewlyCreatedManagedVolume],
    mut remove: impl FnMut(&NewlyCreatedManagedVolume) -> Result<()>,
) -> Result<()> {
    let mut failures = Vec::new();
    for volume in volumes.iter().rev() {
        if let Err(error) = remove(volume) {
            eprintln!(
                "homekhelper-privileged: could not roll back newly created managed volume {}: {error:#}",
                volume.path.display(),
            );
            failures.push(format!("{}: {error:#}", volume.path.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!(
            "could not remove newly created managed volumes: {}",
            failures.join("; ")
        )
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn filesystem_is_btrfs(path: &Path) -> Result<bool> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .context("managed volume path contains a NUL byte")?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` is NUL-terminated and `stat` supplies enough writable memory for libc to
    // initialize. Neither pointer escapes this call.
    let result = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("inspect managed volume filesystem");
    }
    // Linux's BTRFS_SUPER_MAGIC from <linux/magic.h>.
    const BTRFS_SUPER_MAGIC: libc::c_long = 0x9123_683e_u32 as libc::c_long;
    // SAFETY: `statfs` returned success above, so libc initialized the entire `stat` value.
    Ok(unsafe { stat.assume_init() }.f_type == BTRFS_SUPER_MAGIC)
}

/// Btrfs is a Linux-only managed-volume backend.  macOS uses the APFS SnapshotFS backend and
/// must report that a path is not Btrfs rather than depending on Linux `statfs` layout details.
#[cfg(not(target_os = "linux"))]
pub(crate) fn filesystem_is_btrfs(_: &Path) -> Result<bool> {
    Ok(false)
}

pub(crate) fn run_btrfs<const N: usize>(arguments: [&str; N]) -> Result<()> {
    // Keep the privileged helper's stdout reserved for its single structured response.  Some
    // Btrfs commands (notably subvolume delete) print successful progress messages to stdout;
    // inheriting that stream corrupts the helper protocol for clients expecting JSON.
    let output = system_command("/usr/bin/btrfs")
        .args(arguments)
        .output()
        .context("run Btrfs managed-volume operation")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!(
                "Btrfs managed-volume operation failed with {}",
                output.status
            )
        }
        bail!("Btrfs managed-volume operation failed: {detail}")
    }
    Ok(())
}

pub(crate) fn set_btrfs_compression(path: &str, algorithm: &str) -> Result<()> {
    if !matches!(algorithm, "" | "zstd" | "lzo" | "zlib") {
        bail!("unsupported managed-volume compression policy")
    }
    run_btrfs(["property", "set", path, "compression", algorithm])?;
    let output = system_command("/usr/bin/btrfs")
        .args(["property", "get", path, "compression"])
        .output()
        .context("verify Btrfs managed-volume compression")?;
    if !output.status.success() {
        bail!("Btrfs managed-volume compression could not be verified")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("Btrfs compression property output is not UTF-8")?;
    verify_btrfs_compression(stdout, algorithm)
}

/// Check migration prerequisites before the app editor stops or renames its workload. This is
/// intentionally read-only and permits the current source container to still be running; the
/// copy operation repeats all relevant checks after the workload transition.
pub(crate) fn preflight_managed_volume_copy(copy: &ManagedVolumeCopy) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_copy(copy)?;
    with_container_volume_registry_lock(|| {
        let target_root = managed_volume_root(Some(&copy.target_root))?;
        let receipt_key = managed_volume_copy_request_key(copy);
        let ledger = read_managed_volume_copy_receipts()?;
        if let Some(receipt) = ledger.receipts.get(&receipt_key) {
            if configured_managed_volume_roots()?.contains_key(&copy.source_root) {
                let source_root = managed_volume_root(Some(&copy.source_root))?;
                validate_distinct_managed_volume_roots(&source_root, &target_root)?;
            } else if !receipt.published {
                bail!("pending managed-volume copy source root is unavailable")
            }
            let action = inspect_managed_volume_copy_receipt(&target_root, &receipt_key, receipt)?;
            let target_container = managed_volume_migration_container_root(
                &target_root,
                &receipt.container,
                receipt.shared_scope.as_deref(),
                false,
            )?;
            let path = match action {
                ManagedVolumeCopyRetryAction::PublishStaged => {
                    target_container.join(format!("homekhelper-copy-{}", receipt.token))
                }
                ManagedVolumeCopyRetryAction::CommitPublished
                | ManagedVolumeCopyRetryAction::ReturnCommitted => {
                    target_container.join(&receipt.volume)
                }
            };
            verify_managed_volume_copy_compression(&path, copy.compression.as_ref())?;
            return Ok(());
        }
        let source_root = managed_volume_root(Some(&copy.source_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume copies require Btrfs source and destination roots")
        }

        let source_container = managed_volume_migration_container_root(
            &source_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            false,
        )?;
        let source = source_container.join(&copy.volume);
        validate_existing_managed_subvolume(&source, &source_container)?;
        ensure_no_nested_btrfs_subvolumes(&source)?;

        validate_managed_volume_copy_target_at_root(
            &target_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            &copy.volume,
            ensure_btrfs_subvolume,
        )
    })
}

pub(crate) fn validate_managed_volume_copy_target_at_root(
    target_root: &Path,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
    validate_container_subvolume: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let target_container = match shared_scope {
        Some(scope) => {
            if scope != container || !valid_container_component(scope) {
                bail!("shared volume target scope does not match its stack identity")
            }
            target_root.join(".homekhelper-shared").join(scope)
        }
        None => target_root.join(container),
    };
    match fs::symlink_metadata(&target_container) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect managed volume destination root"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed volume destination root is not a real directory")
        }
        Ok(_) => {}
    }
    let canonical = fs::canonicalize(&target_container)?;
    let expected_parent = if shared_scope.is_some() {
        fs::canonicalize(target_root.join(".homekhelper-shared"))?
    } else {
        target_root.to_path_buf()
    };
    if canonical.parent() != Some(expected_parent.as_path()) {
        bail!("managed volume destination root escaped its boundary")
    }
    validate_container_subvolume(&canonical)?;
    let target = canonical.join(volume);
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect managed volume destination"),
        Ok(_) => bail!("managed volume destination already exists"),
    }
}

/// Copy one stopped workload subvolume across registered Btrfs roots using a read-only snapshot
/// and the kernel-checked send/receive stream. The source is deliberately retained until an
/// administrator verifies the destination and separately chooses to retire the old copy.
pub(crate) fn copy_managed_volume(copy: &ManagedVolumeCopy) -> Result<String> {
    let mut operation_ids =
        managed_volume_operation_ids(&copy.container, copy.shared_scope.as_deref());
    if let Some(stopped_container) = &copy.stopped_container {
        operation_ids.push(stopped_container);
    }
    // The replacement's rollback container and its public app ID are locked together in a
    // stable order. A typed Start/Restart for either name cannot run while this copy checks
    // runtime state, snapshots the source, or publishes the received subvolume.
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match copy.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };

    with_container_volume_registry_lock(|| {
        if copy.shared_scope.is_none() && container_runtime_has_id(binary, &copy.container)? {
            bail!("remove the workload before copying its managed volume")
        }
        if let Some(stopped_container) = &copy.stopped_container {
            if !container_runtime_has_id(binary, stopped_container)? {
                bail!("stopped rollback workload is unavailable for managed-volume copy")
            }
            if container_runtime_is_running(binary, stopped_container)? {
                bail!("stop the rollback workload before copying its managed volume")
            }
        }
        let source_root = managed_volume_root(Some(&copy.source_root))?;
        if copy.shared_scope.is_some() {
            let source_container = managed_volume_migration_container_root(
                &source_root,
                &copy.container,
                copy.shared_scope.as_deref(),
                false,
            )?;
            let source = source_container.join(&copy.volume);
            validate_existing_managed_subvolume(&source, &source_container)?;
            ensure_managed_volume_copy_source_quiescent(
                copy.shared_scope.as_deref(),
                &source,
                ensure_shared_volume_consumers_stopped,
            )?;
        }
        let receipt_key = managed_volume_copy_request_key(copy);
        let mut receipt_ledger = read_managed_volume_copy_receipts()?;
        if let Some(receipt) = receipt_ledger.receipts.get(&receipt_key) {
            let target_root = managed_volume_root(Some(&copy.target_root))?;
            return resume_managed_volume_copy_receipt(
                &target_root,
                &receipt_key,
                receipt,
                copy.compression.as_ref(),
            );
        }
        let target_root = managed_volume_root(Some(&copy.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume copies require Btrfs source and destination roots")
        }

        let source_container = managed_volume_migration_container_root(
            &source_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            false,
        )?;
        let source = source_container.join(&copy.volume);
        validate_existing_managed_subvolume(&source, &source_container)?;
        ensure_no_nested_btrfs_subvolumes(&source)?;
        if let Some(stopped_container) = &copy.stopped_container
            && !container_runtime_has_managed_source_mount(binary, stopped_container, &source)?
        {
            bail!("stopped rollback workload does not mount the selected source volume")
        }

        let target_container_path = match copy.shared_scope.as_deref() {
            Some(scope) => target_root.join(".homekhelper-shared").join(scope),
            None => target_root.join(&copy.container),
        };
        let target_container_parent = match copy.shared_scope.as_deref() {
            Some(_) => target_root.join(".homekhelper-shared"),
            None => target_root.clone(),
        };
        let target_container_preexisting = match fs::symlink_metadata(&target_container_path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context("inspect managed volume destination root"),
        };
        let target_container = managed_volume_migration_container_root(
            &target_root,
            &copy.container,
            copy.shared_scope.as_deref(),
            true,
        )?;
        let target = target_container.join(&copy.volume);
        match fs::symlink_metadata(&target) {
            Ok(_) => bail!("managed volume destination already exists"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect managed volume destination"),
        }

        let snapshot_name = format!("homekhelper-copy-{}", uuid::Uuid::new_v4());
        let source_snapshot = source_container.join(&snapshot_name);
        let received_snapshot = target_container.join(&snapshot_name);
        run_btrfs([
            "subvolume",
            "snapshot",
            "-r",
            source.to_str().context("managed source volume path")?,
            source_snapshot
                .to_str()
                .context("managed source snapshot path")?,
        ])?;

        let transfer_result = receive_managed_volume_snapshot(&source_snapshot, &target_container);
        if let Err(error) = transfer_result {
            return Err(with_copy_cleanup(
                error,
                &source_snapshot,
                &received_snapshot,
                (!target_container_preexisting)
                    .then_some((&target_container, &target_container_parent)),
                true,
            ));
        }

        let staged_result = (|| -> Result<String> {
            validate_existing_managed_subvolume(&received_snapshot, &target_container)?;
            set_btrfs_readonly(&received_snapshot, false)?;
            let compression = match copy.compression.as_ref() {
                Some(ContainerVolumeBtrfsCompression::Zstd) => "zstd",
                Some(ContainerVolumeBtrfsCompression::Lzo) => "lzo",
                Some(ContainerVolumeBtrfsCompression::Zlib) => "zlib",
                None => "",
            };
            let received_path = received_snapshot
                .to_str()
                .context("managed destination volume path")?;
            set_btrfs_compression(received_path, compression)?;
            if let Some(arguments) = managed_volume_copy_recompression_arguments(
                &received_snapshot,
                copy.compression.as_ref(),
            )? {
                run_managed_volume_recompression(arguments)?;
            }
            let target_subvolume_uuid = btrfs_subvolume_uuid(&received_snapshot)?;
            // Do not publish a migration receipt until the destination data and subvolume
            // metadata have reached stable storage. A directory fsync after rename only persists
            // the name; it does not flush the files received by `btrfs receive`.
            sync_managed_filesystem(&target_container)?;
            Ok(target_subvolume_uuid)
        })();
        let target_subvolume_uuid = match staged_result {
            Ok(uuid) => uuid,
            Err(error) => {
                return Err(with_copy_cleanup(
                    error,
                    &source_snapshot,
                    &received_snapshot,
                    (!target_container_preexisting)
                        .then_some((&target_container, &target_container_parent)),
                    true,
                ));
            }
        };
        let token = snapshot_name
            .strip_prefix("homekhelper-copy-")
            .context("managed-volume copy snapshot token is missing")?
            .to_owned();
        let receipt = ManagedVolumeCopyReceipt {
            source_root: copy.source_root.clone(),
            target_root: copy.target_root.clone(),
            container: copy.container.clone(),
            shared_scope: copy.shared_scope.clone(),
            volume: copy.volume.clone(),
            token,
            target_subvolume_uuid,
            published: false,
        };
        validate_managed_volume_copy_receipt(&receipt)?;
        receipt_ledger
            .receipts
            .insert(receipt_key.clone(), receipt.clone());
        if let Err(error) = write_managed_volume_copy_receipts(&receipt_ledger) {
            return Err(with_copy_cleanup(
                error.context("persist pending managed-volume copy receipt"),
                &source_snapshot,
                &received_snapshot,
                (!target_container_preexisting)
                    .then_some((&target_container, &target_container_parent)),
                true,
            ));
        }

        // Once this intent is durable, failures deliberately leave the token-bound stage or
        // destination in place. Repeating the same request can finish publication and recover
        // the exact UUID instead of mistaking the published destination for unrelated data.
        resume_managed_volume_copy_receipt(
            &target_root,
            &receipt_key,
            &receipt,
            copy.compression.as_ref(),
        )
    })
}

pub(crate) fn btrfs_subvolume_uuid(path: &Path) -> Result<String> {
    let output = system_command("/usr/bin/btrfs")
        .arg("subvolume")
        .arg("show")
        .arg(path)
        .output()
        .context("read Btrfs managed-volume copy receipt")?;
    if !output.status.success() {
        bail!("Btrfs managed-volume copy receipt could not be read")
    }
    let stdout = std::str::from_utf8(&output.stdout)
        .context("Btrfs managed-volume copy receipt is not UTF-8")?;
    parse_btrfs_subvolume_uuid(stdout)
}

pub(crate) fn managed_volume_copy_receipt_key(
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
) -> String {
    // All fields have already passed the ASCII identifier validator, so the unit separator
    // cannot occur in any field and this key is unambiguous without a new hashing dependency.
    match shared_scope {
        Some(scope) => {
            [source_root, target_root, container, "shared", scope, volume].join("\u{1f}")
        }
        None => [source_root, target_root, container, volume].join("\u{1f}"),
    }
}

pub(crate) fn validate_managed_volume_copy_receipt(
    receipt: &ManagedVolumeCopyReceipt,
) -> Result<()> {
    for value in [
        receipt.source_root.as_str(),
        receipt.target_root.as_str(),
        receipt.container.as_str(),
        receipt.volume.as_str(),
    ] {
        if !valid_container_component(value) {
            bail!("managed-volume copy receipt contains an invalid identifier")
        }
    }
    if receipt.source_root == receipt.target_root {
        bail!("managed-volume copy receipt roots must differ")
    }
    if receipt
        .shared_scope
        .as_deref()
        .is_some_and(|scope| scope != receipt.container || !valid_container_component(scope))
    {
        bail!("managed-volume copy receipt shared scope is invalid")
    }
    let token = uuid::Uuid::parse_str(&receipt.token)
        .context("managed-volume copy receipt token is invalid")?;
    if token.is_nil() || token.to_string() != receipt.token {
        bail!("managed-volume copy receipt token is not canonical")
    }
    let target_uuid = uuid::Uuid::parse_str(&receipt.target_subvolume_uuid)
        .context("managed-volume copy receipt target UUID is invalid")?;
    if target_uuid.is_nil() || target_uuid.to_string() != receipt.target_subvolume_uuid {
        bail!("managed-volume copy receipt target UUID is not canonical")
    }
    Ok(())
}

pub(crate) fn read_managed_volume_copy_receipt_ledger_at(
    path: &Path,
) -> Result<ManagedVolumeCopyReceiptLedger> {
    let Some(mut file) = open_checked_state_file(path, true)? else {
        return Ok(ManagedVolumeCopyReceiptLedger::default());
    };
    let length = file.metadata()?.len();
    if length > homekhelper_privileged::MAX_REQUEST_BYTES {
        bail!("managed-volume copy receipt ledger exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.read_to_end(&mut bytes)
        .context("read managed-volume copy receipt ledger")?;
    let ledger: ManagedVolumeCopyReceiptLedger =
        serde_json::from_slice(&bytes).context("decode managed-volume copy receipt ledger")?;
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_COPY_RECEIPTS {
        bail!("managed-volume copy receipt ledger version or size is invalid")
    }
    for (key, receipt) in &ledger.receipts {
        validate_managed_volume_copy_receipt(receipt)?;
        if key
            != &managed_volume_copy_receipt_key(
                &receipt.source_root,
                &receipt.target_root,
                &receipt.container,
                receipt.shared_scope.as_deref(),
                &receipt.volume,
            )
        {
            bail!("managed-volume copy receipt ledger key does not match its record")
        }
    }
    Ok(ledger)
}

pub(crate) fn read_managed_volume_purge_receipt_ledger_at(
    path: &Path,
) -> Result<ManagedVolumePurgeReceiptLedger> {
    let Some(mut file) = open_checked_state_file(path, true)? else {
        return Ok(ManagedVolumePurgeReceiptLedger::default());
    };
    let length = file.metadata()?.len();
    if length > homekhelper_privileged::MAX_REQUEST_BYTES {
        bail!("managed-volume purge receipt ledger exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.read_to_end(&mut bytes)
        .context("read managed-volume purge receipt ledger")?;
    let ledger: ManagedVolumePurgeReceiptLedger =
        serde_json::from_slice(&bytes).context("decode managed-volume purge receipt ledger")?;
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        bail!("managed-volume purge receipt ledger version or size is invalid")
    }
    for (key, record) in &ledger.receipts {
        let receipt = &record.receipt;
        if key != &record.request_id.to_string()
            || record.request_id != receipt.request_id
            || record.runtime != receipt.runtime
            || record.container != receipt.container
            || receipt.receipt_id.is_nil()
            || receipt.volumes.len() != record.requested_volumes.len()
            || receipt
                .volumes
                .iter()
                .zip(&record.requested_volumes)
                .any(|(evidence, requested)| {
                    evidence.name != requested.name
                        || evidence.mount_path != requested.mount_path
                        || evidence.shared_scope != requested.shared_scope
                        || evidence.storage_root != requested.storage_root
                })
        {
            bail!("managed-volume purge receipt ledger record is inconsistent")
        }
        homekhelper_privileged::validate_managed_volume_purge_request(
            record.request_id,
            &record.container,
            &record.requested_volumes,
            &format!("PURGE MANAGED VOLUMES {}", record.container),
        )?;
    }
    Ok(ledger)
}

pub(crate) fn write_managed_volume_purge_receipt_ledger_at(
    path: &Path,
    ledger: &ManagedVolumePurgeReceiptLedger,
) -> Result<()> {
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        bail!("managed-volume purge receipt ledger version or size is invalid")
    }
    let bytes = serde_json::to_vec(ledger)?;
    if bytes.len() > homekhelper_privileged::MAX_REQUEST_BYTES as usize {
        bail!("managed-volume purge receipt ledger exceeds its size limit")
    }
    publish_privileged_state(path, &bytes, true)
}

pub(crate) fn write_managed_volume_copy_receipt_ledger_at(
    path: &Path,
    ledger: &ManagedVolumeCopyReceiptLedger,
) -> Result<()> {
    if ledger.version != 1 || ledger.receipts.len() > MAX_MANAGED_VOLUME_COPY_RECEIPTS {
        bail!("managed-volume copy receipt ledger version or size is invalid")
    }
    for (key, receipt) in &ledger.receipts {
        validate_managed_volume_copy_receipt(receipt)?;
        if key
            != &managed_volume_copy_receipt_key(
                &receipt.source_root,
                &receipt.target_root,
                &receipt.container,
                receipt.shared_scope.as_deref(),
                &receipt.volume,
            )
        {
            bail!("managed-volume copy receipt ledger key does not match its record")
        }
    }
    let bytes = serde_json::to_vec(ledger)?;
    if bytes.len() > homekhelper_privileged::MAX_REQUEST_BYTES as usize {
        bail!("managed-volume copy receipt ledger exceeds its size limit")
    }
    publish_privileged_state(path, &bytes, true)
}

pub(crate) fn read_managed_volume_copy_receipts() -> Result<ManagedVolumeCopyReceiptLedger> {
    read_managed_volume_copy_receipt_ledger_at(Path::new(MANAGED_VOLUME_COPY_RECEIPTS_FILE))
}

pub(crate) fn list_managed_volume_copies(
    container: &str,
) -> Result<Vec<ManagedVolumeCopyReceiptSummary>> {
    homekhelper_privileged::validate_managed_volume_copy_list_container(container)?;
    with_container_volume_registry_lock(|| {
        let ledger = read_managed_volume_copy_receipts()?;
        let mut copies = Vec::new();
        for receipt in ledger
            .receipts
            .values()
            .filter(|receipt| receipt.container == container && receipt.published)
        {
            validate_managed_volume_copy_receipt(receipt)?;
            let target_root = managed_volume_root(Some(&receipt.target_root))?;
            if !filesystem_is_btrfs(&target_root)? {
                continue;
            }
            let target_container = managed_volume_migration_container_root(
                &target_root,
                container,
                receipt.shared_scope.as_deref(),
                false,
            )?;
            let target = target_container.join(&receipt.volume);
            let destination_matches =
                validate_existing_managed_subvolume(&target, &target_container)
                    .and_then(|()| ensure_no_nested_btrfs_subvolumes(&target))
                    .and_then(|()| btrfs_subvolume_uuid(&target))
                    .is_ok_and(|uuid| uuid == receipt.target_subvolume_uuid);
            if !destination_matches {
                // A stale or replaced destination is never offered as a usable receipt. The
                // destructive operation independently repeats this UUID check at commit time.
                continue;
            }

            let source_present = (|| -> Result<bool> {
                let source_root = managed_volume_root(Some(&receipt.source_root))?;
                let Some(source_container) = managed_volume_migration_container_root_if_present(
                    &source_root,
                    container,
                    receipt.shared_scope.as_deref(),
                )?
                else {
                    return Ok(false);
                };
                let source = source_container.join(&receipt.volume);
                match fs::symlink_metadata(&source) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                    Err(error) => Err(error.into()),
                    Ok(_) => {
                        Ok(validate_existing_managed_subvolume(&source, &source_container).is_ok())
                    }
                }
            })()
            .unwrap_or(false);

            copies.push(ManagedVolumeCopyReceiptSummary {
                container: receipt.container.clone(),
                shared_scope: receipt.shared_scope.clone(),
                volume: receipt.volume.clone(),
                source_root: receipt.source_root.clone(),
                target_root: receipt.target_root.clone(),
                target_subvolume_uuid: receipt.target_subvolume_uuid.clone(),
                destination_verified: true,
                source_present,
            });
        }
        copies.sort_by(|left, right| {
            left.volume
                .cmp(&right.volume)
                .then(left.source_root.cmp(&right.source_root))
                .then(left.target_root.cmp(&right.target_root))
        });
        Ok(copies)
    })
}

pub(crate) fn write_managed_volume_copy_receipts(
    ledger: &ManagedVolumeCopyReceiptLedger,
) -> Result<()> {
    write_managed_volume_copy_receipt_ledger_at(
        Path::new(MANAGED_VOLUME_COPY_RECEIPTS_FILE),
        ledger,
    )
}

pub(crate) fn managed_volume_copy_request_key(copy: &ManagedVolumeCopy) -> String {
    managed_volume_copy_receipt_key(
        &copy.source_root,
        &copy.target_root,
        &copy.container,
        copy.shared_scope.as_deref(),
        &copy.volume,
    )
}

pub(crate) fn managed_volume_copy_receipt_matches_recovery(
    receipt: &ManagedVolumeCopyReceipt,
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
) -> bool {
    receipt.source_root == source_root
        && receipt.target_root == target_root
        && receipt.container == container
        && receipt.shared_scope.as_deref() == shared_scope
}

pub(crate) fn remove_managed_volume_copy_receipt(
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
    expected_target_uuid: &str,
) -> Result<()> {
    let key =
        managed_volume_copy_receipt_key(source_root, target_root, container, shared_scope, volume);
    let mut ledger = read_managed_volume_copy_receipts()?;
    if ledger
        .receipts
        .get(&key)
        .is_some_and(|receipt| receipt.target_subvolume_uuid == expected_target_uuid)
    {
        ledger.receipts.remove(&key);
        write_managed_volume_copy_receipts(&ledger)?;
    }
    Ok(())
}

pub(crate) fn require_published_managed_volume_copy_receipt(
    ledger: &ManagedVolumeCopyReceiptLedger,
    source_root: &str,
    target_root: &str,
    container: &str,
    shared_scope: Option<&str>,
    volume: &str,
    expected_target_uuid: &str,
) -> Result<()> {
    let key =
        managed_volume_copy_receipt_key(source_root, target_root, container, shared_scope, volume);
    let receipt = ledger
        .receipts
        .get(&key)
        .context("managed-volume destructive action has no matching copy receipt")?;
    validate_managed_volume_copy_receipt(receipt)?;
    if !receipt.published || receipt.target_subvolume_uuid != expected_target_uuid {
        bail!("managed-volume destructive action does not match a published copy receipt")
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManagedVolumeCopyRetryAction {
    PublishStaged,
    CommitPublished,
    ReturnCommitted,
}

pub(crate) fn managed_volume_copy_retry_action(
    receipt: &ManagedVolumeCopyReceipt,
    target_uuid: Option<&str>,
    staged_uuid: Option<&str>,
) -> Result<ManagedVolumeCopyRetryAction> {
    validate_managed_volume_copy_receipt(receipt)?;
    match (target_uuid, staged_uuid, receipt.published) {
        (Some(target), None, true) if target == receipt.target_subvolume_uuid => {
            Ok(ManagedVolumeCopyRetryAction::ReturnCommitted)
        }
        (Some(target), None, false) if target == receipt.target_subvolume_uuid => {
            Ok(ManagedVolumeCopyRetryAction::CommitPublished)
        }
        (None, Some(staged), false) if staged == receipt.target_subvolume_uuid => {
            Ok(ManagedVolumeCopyRetryAction::PublishStaged)
        }
        (None, None, _) => {
            bail!(
                "managed-volume copy receipt has no published or staged destination; preserve it for recovery"
            )
        }
        (Some(_), Some(_), _) => {
            bail!("managed-volume copy receipt has conflicting staged and published destinations")
        }
        (Some(_), None, _) => {
            bail!("managed-volume copy receipt does not match the published destination UUID")
        }
        (None, Some(_), _) => {
            bail!("managed-volume copy receipt does not match the staged destination UUID")
        }
    }
}

pub(crate) fn inspect_managed_volume_copy_receipt(
    target_root: &Path,
    receipt_key: &str,
    receipt: &ManagedVolumeCopyReceipt,
) -> Result<ManagedVolumeCopyRetryAction> {
    validate_managed_volume_copy_receipt(receipt)?;
    if receipt_key
        != managed_volume_copy_receipt_key(
            &receipt.source_root,
            &receipt.target_root,
            &receipt.container,
            receipt.shared_scope.as_deref(),
            &receipt.volume,
        )
    {
        bail!("managed-volume copy receipt does not belong to this request")
    }
    let target_container = managed_volume_migration_container_root(
        target_root,
        &receipt.container,
        receipt.shared_scope.as_deref(),
        false,
    )?;
    let target = target_container.join(&receipt.volume);
    let staged = target_container.join(format!("homekhelper-copy-{}", receipt.token));
    let target_uuid = managed_subvolume_uuid_if_present(&target, &target_container)?;
    let staged_uuid = managed_subvolume_uuid_if_present(&staged, &target_container)?;
    managed_volume_copy_retry_action(receipt, target_uuid.as_deref(), staged_uuid.as_deref())
}

pub(crate) fn managed_subvolume_uuid_if_present(
    path: &Path,
    parent: &Path,
) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect managed-volume copy receipt path"),
        Ok(_) => {
            validate_existing_managed_subvolume(path, parent)?;
            ensure_no_nested_btrfs_subvolumes(path)?;
            btrfs_subvolume_uuid(path).map(Some)
        }
    }
}

pub(crate) fn resume_managed_volume_copy_receipt(
    target_root: &Path,
    receipt_key: &str,
    receipt: &ManagedVolumeCopyReceipt,
    requested_compression: Option<&ContainerVolumeBtrfsCompression>,
) -> Result<String> {
    validate_managed_volume_copy_receipt(receipt)?;
    if receipt_key
        != managed_volume_copy_receipt_key(
            &receipt.source_root,
            &receipt.target_root,
            &receipt.container,
            receipt.shared_scope.as_deref(),
            &receipt.volume,
        )
    {
        bail!("managed-volume copy receipt does not belong to this request")
    }
    let target_container = managed_volume_migration_container_root(
        target_root,
        &receipt.container,
        receipt.shared_scope.as_deref(),
        false,
    )?;
    let target = target_container.join(&receipt.volume);
    let staged = target_container.join(format!("homekhelper-copy-{}", receipt.token));
    let action = inspect_managed_volume_copy_receipt(target_root, receipt_key, receipt)?;
    let compression_path = match action {
        ManagedVolumeCopyRetryAction::PublishStaged => &staged,
        ManagedVolumeCopyRetryAction::CommitPublished
        | ManagedVolumeCopyRetryAction::ReturnCommitted => &target,
    };
    verify_managed_volume_copy_compression(compression_path, requested_compression)?;

    let mut committed_receipt = receipt.clone();
    match action {
        ManagedVolumeCopyRetryAction::PublishStaged => {
            // The pending intent was durably written only after the staged Btrfs filesystem was
            // flushed. Reflush on retry before the atomic name change as an additional guard.
            sync_managed_filesystem(&target_container)?;
            fs::rename(&staged, &target)
                .context("resume publication of the staged managed-volume copy")?;
            sync_directory(&target_container)
                .context("sync resumed managed-volume copy publication")?;
            mark_managed_volume_copy_published(receipt_key, receipt)?;
            committed_receipt.published = true;
        }
        ManagedVolumeCopyRetryAction::CommitPublished => {
            // A previous invocation renamed the destination but lost power or its response
            // before the committed bit reached the durable ledger.
            sync_directory(&target_container)
                .context("sync previously published managed-volume copy")?;
            mark_managed_volume_copy_published(receipt_key, receipt)?;
            committed_receipt.published = true;
        }
        ManagedVolumeCopyRetryAction::ReturnCommitted => {
            committed_receipt.published = true;
        }
    }

    // The original source is never removed here. Only the helper-created read-only snapshot is
    // disposable, and its generated token is part of the root-owned receipt. Retry this cleanup
    // even for an already-published receipt: the prior call may have committed the destination
    // and then failed while deleting the temporary source snapshot.
    let source_root_registered =
        configured_managed_volume_roots()?.contains_key(&receipt.source_root);
    if managed_volume_copy_source_snapshot_cleanup_required(
        committed_receipt.published,
        source_root_registered,
    )? {
        let source_root = managed_volume_root(Some(&receipt.source_root))?;
        let source_snapshot = managed_volume_migration_container_root(
            &source_root,
            &receipt.container,
            receipt.shared_scope.as_deref(),
            false,
        )?
        .join(format!("homekhelper-copy-{}", receipt.token));
        delete_managed_subvolume(&source_snapshot)
            .context("remove temporary source snapshot after durable copy receipt")?;
    }

    Ok(receipt.target_subvolume_uuid.clone())
}

pub(crate) fn managed_volume_copy_source_snapshot_cleanup_required(
    receipt_published: bool,
    source_root_registered: bool,
) -> Result<bool> {
    if source_root_registered {
        return Ok(true);
    }
    if receipt_published {
        return Ok(false);
    }
    bail!(
        "pending managed-volume copy source root is unavailable; preserve the receipt for recovery"
    )
}

pub(crate) fn mark_managed_volume_copy_published(
    receipt_key: &str,
    receipt: &ManagedVolumeCopyReceipt,
) -> Result<()> {
    let mut ledger = read_managed_volume_copy_receipts()?;
    let stored = ledger
        .receipts
        .get_mut(receipt_key)
        .context("managed-volume copy pending receipt disappeared")?;
    if stored != receipt {
        bail!("managed-volume copy pending receipt changed during publication")
    }
    stored.published = true;
    write_managed_volume_copy_receipts(&ledger)
}

pub(crate) fn validate_distinct_managed_volume_roots(source: &Path, target: &Path) -> Result<()> {
    if source == target || source.starts_with(target) || target.starts_with(source) {
        bail!("managed volume source and destination roots must be distinct and non-overlapping")
    }
    Ok(())
}

pub(crate) fn parse_btrfs_subvolume_uuid(output: &str) -> Result<String> {
    let value = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("UUID:").map(str::trim))
        .context("Btrfs subvolume information has no UUID")?;
    let uuid = uuid::Uuid::parse_str(value).context("Btrfs subvolume UUID is invalid")?;
    if uuid.is_nil() || uuid.to_string() != value {
        bail!("Btrfs subvolume UUID is not canonical")
    }
    Ok(value.to_owned())
}

pub(crate) fn rollback_managed_volume_copy(rollback: &ManagedVolumeCopyRollback) -> Result<bool> {
    homekhelper_privileged::validate_managed_volume_copy_rollback(rollback)?;
    let operation_ids =
        managed_volume_operation_ids(&rollback.container, rollback.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match rollback.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    if rollback.shared_scope.is_none() && container_runtime_has_id(binary, &rollback.container)? {
        bail!("remove the workload before rolling back its managed volume copy")
    }

    with_container_volume_registry_lock(|| {
        let source_root = managed_volume_root(Some(&rollback.source_root))?;
        let target_root = managed_volume_root(Some(&rollback.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume copy rollback requires Btrfs source and target roots")
        }
        let source_container = managed_volume_migration_container_root(
            &source_root,
            &rollback.container,
            rollback.shared_scope.as_deref(),
            false,
        )?;
        let source = source_container.join(&rollback.volume);
        validate_existing_managed_subvolume(&source, &source_container)?;

        let target_container_path = match rollback.shared_scope.as_deref() {
            Some(scope) => target_root.join(".homekhelper-shared").join(scope),
            None => target_root.join(&rollback.container),
        };
        let target_container = match fs::symlink_metadata(&target_container_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                remove_managed_volume_copy_receipt(
                    &rollback.source_root,
                    &rollback.target_root,
                    &rollback.container,
                    rollback.shared_scope.as_deref(),
                    &rollback.volume,
                    &rollback.target_subvolume_uuid,
                )?;
                return Ok(true);
            }
            Err(error) => {
                return Err(error).context("inspect copied managed-volume container root");
            }
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                bail!("managed container root is not a real directory")
            }
            Ok(_) => managed_volume_migration_container_root(
                &target_root,
                &rollback.container,
                rollback.shared_scope.as_deref(),
                false,
            )?,
        };
        let target = target_container.join(&rollback.volume);
        match fs::symlink_metadata(&target) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                finish_idempotent_managed_volume_copy_rollback(&target_container, &target_root)?;
                remove_managed_volume_copy_receipt(
                    &rollback.source_root,
                    &rollback.target_root,
                    &rollback.container,
                    rollback.shared_scope.as_deref(),
                    &rollback.volume,
                    &rollback.target_subvolume_uuid,
                )?;
                return Ok(true);
            }
            Err(error) => return Err(error).context("inspect copied managed-volume target"),
            Ok(_) => {}
        }
        validate_existing_managed_subvolume(&target, &target_container)?;
        ensure_no_nested_btrfs_subvolumes(&target)?;
        if rollback.shared_scope.is_some() {
            ensure_shared_volume_consumers_stopped(&target)?;
        }
        let actual_uuid = btrfs_subvolume_uuid(&target)?;
        let receipt_ledger = read_managed_volume_copy_receipts()?;
        remove_copy_destination_after_receipt(
            CopyDestinationRollbackRequest {
                ledger: &receipt_ledger,
                source_root: &rollback.source_root,
                target_root: &rollback.target_root,
                container: &rollback.container,
                shared_scope: rollback.shared_scope.as_deref(),
                volume: &rollback.volume,
                source: &source,
                target: &target,
                expected_uuid: &rollback.target_subvolume_uuid,
                actual_uuid: &actual_uuid,
            },
            delete_managed_subvolume,
        )
        .context("remove only the destination identified by the copy receipt")?;
        let target_parent = if rollback.shared_scope.is_some() {
            target_root.join(".homekhelper-shared")
        } else {
            target_root.clone()
        };
        remove_empty_managed_container_root(&target_container, &target_parent)?;
        sync_directory(&target_parent)?;
        remove_managed_volume_copy_receipt(
            &rollback.source_root,
            &rollback.target_root,
            &rollback.container,
            rollback.shared_scope.as_deref(),
            &rollback.volume,
            &rollback.target_subvolume_uuid,
        )?;
        Ok(false)
    })
}

pub(crate) fn finish_idempotent_managed_volume_copy_rollback(
    target_container: &Path,
    target_root: &Path,
) -> Result<()> {
    remove_empty_managed_container_root(target_container, target_root)?;
    sync_directory(target_root)
}

pub(crate) struct CopyDestinationRollbackRequest<'a> {
    pub(crate) ledger: &'a ManagedVolumeCopyReceiptLedger,
    pub(crate) source_root: &'a str,
    pub(crate) target_root: &'a str,
    pub(crate) container: &'a str,
    pub(crate) shared_scope: Option<&'a str>,
    pub(crate) volume: &'a str,
    pub(crate) source: &'a Path,
    pub(crate) target: &'a Path,
    pub(crate) expected_uuid: &'a str,
    pub(crate) actual_uuid: &'a str,
}

pub(crate) fn remove_copy_destination_after_receipt(
    request: CopyDestinationRollbackRequest<'_>,
    remove_target: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    require_published_managed_volume_copy_receipt(
        request.ledger,
        request.source_root,
        request.target_root,
        request.container,
        request.shared_scope,
        request.volume,
        request.expected_uuid,
    )?;
    let source_metadata = fs::symlink_metadata(request.source)?;
    let target_metadata = fs::symlink_metadata(request.target)?;
    if source_metadata.file_type().is_symlink()
        || !source_metadata.is_dir()
        || target_metadata.file_type().is_symlink()
        || !target_metadata.is_dir()
    {
        bail!("managed-volume rollback source and destination must be real directories")
    }
    let source = fs::canonicalize(request.source)?;
    let target = fs::canonicalize(request.target)?;
    if source == target || source.starts_with(&target) || target.starts_with(&source) {
        bail!("managed-volume rollback source and destination are not distinct volumes")
    }
    if request.expected_uuid != request.actual_uuid {
        bail!("managed volume rollback receipt does not match the current destination")
    }
    remove_target(&target)
}

/// Retire only one old source after an operator-confirmed migration. The target must already
/// exist as a valid Btrfs subvolume at the corresponding app/volume identity, and no runtime
/// workload may exist while the old path is removed.
pub(crate) fn retire_managed_volume(retirement: &ManagedVolumeRetirement) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_retirement(retirement)?;
    let operation_ids =
        managed_volume_operation_ids(&retirement.container, retirement.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match retirement.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    with_container_volume_registry_lock(|| {
        let source_root = managed_volume_root(Some(&retirement.source_root))?;
        let target_root = managed_volume_root(Some(&retirement.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume retirement requires Btrfs source and target roots")
        }
        let source_container = managed_volume_migration_container_root_if_present(
            &source_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
        )?;
        let target_container = managed_volume_migration_container_root(
            &target_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
            false,
        )?;
        let target = target_container.join(&retirement.volume);
        validate_existing_managed_subvolume(&target, &target_container)?;
        ensure_no_nested_btrfs_subvolumes(&target)?;
        let target_subvolume_uuid = btrfs_subvolume_uuid(&target)?;

        let source = source_container
            .as_ref()
            .map(|container_root| container_root.join(&retirement.volume))
            .unwrap_or_else(|| {
                let parent = match retirement.shared_scope.as_deref() {
                    Some(scope) => source_root.join(".homekhelper-shared").join(scope),
                    None => source_root.join(&retirement.container),
                };
                parent.join(&retirement.volume)
            });
        match fs::symlink_metadata(&source) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // The source may already have been removed by a previous invocation that lost
                // its response after the Btrfs delete. The target UUID is the durable receipt;
                // verify it again and finish the directory sync rather than leaving an
                // unretryable half-success.
                complete_idempotent_managed_volume_retirement(
                    &source,
                    source_container.as_deref(),
                    &source_root,
                    &target,
                    &target_container,
                    &retirement.target_subvolume_uuid,
                    &target_subvolume_uuid,
                )?;
                remove_managed_volume_copy_receipt(
                    &retirement.source_root,
                    &retirement.target_root,
                    &retirement.container,
                    retirement.shared_scope.as_deref(),
                    &retirement.volume,
                    &retirement.target_subvolume_uuid,
                )?;
                return Ok(());
            }
            Err(error) => {
                return Err(error).context("inspect old managed volume before retirement");
            }
            Ok(_) => {}
        }
        let source_container = source_container
            .as_ref()
            .context("old managed volume exists without a managed container root")?;
        validate_existing_managed_subvolume(&source, source_container)?;
        ensure_no_nested_btrfs_subvolumes(&source)?;
        if retirement.shared_scope.is_some() {
            ensure_shared_volume_consumers_stopped(&source)?;
        }
        let receipt_ledger = read_managed_volume_copy_receipts()?;
        require_published_managed_volume_copy_receipt(
            &receipt_ledger,
            &retirement.source_root,
            &retirement.target_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
            &retirement.volume,
            &retirement.target_subvolume_uuid,
        )?;
        let runtime_present = retirement.shared_scope.is_none()
            && container_runtime_has_id(binary, &retirement.container)?;
        let runtime_mounts = runtime_present
            .then(|| container_runtime_inspect(binary, "{{json .Mounts}}", &retirement.container))
            .transpose()?;
        validate_managed_volume_retirement_mount_state(
            runtime_present,
            runtime_mounts.as_deref(),
            &source,
        )?;
        retire_verified_managed_volume_source(
            &source,
            &target,
            &retirement.target_subvolume_uuid,
            &target_subvolume_uuid,
            delete_managed_subvolume,
        )
        .context("retire old managed application volume after receipt-verified migration")?;
        let source_parent = if retirement.shared_scope.is_some() {
            source_root.join(".homekhelper-shared")
        } else {
            source_root.clone()
        };
        remove_empty_managed_container_root(source_container, &source_parent)?;
        sync_directory(&source_parent)?;
        remove_managed_volume_copy_receipt(
            &retirement.source_root,
            &retirement.target_root,
            &retirement.container,
            retirement.shared_scope.as_deref(),
            &retirement.volume,
            &retirement.target_subvolume_uuid,
        )?;
        Ok(())
    })
}

/// The app may continue running on the verified destination after a migration. Retiring the old
/// source is safe when the runtime no longer bind-mounts that exact subvolume; requiring the
/// entire container to be absent made the supported cleanup path unusable for live workloads.
pub(crate) fn validate_managed_volume_retirement_mount_state(
    workload_present: bool,
    mounts_output: Option<&str>,
    source: &Path,
) -> Result<()> {
    if !workload_present {
        return Ok(());
    }
    let mounts_output = mounts_output
        .context("managed-volume retirement could not inspect the running workload's mounts")?;
    if container_runtime_mounts_overlap_source(mounts_output, source)? {
        bail!("workload still mounts the old managed volume selected for retirement")
    }
    Ok(())
}

pub(crate) fn complete_idempotent_managed_volume_retirement(
    source: &Path,
    source_container: Option<&Path>,
    source_root: &Path,
    target: &Path,
    target_container: &Path,
    expected_target_uuid: &str,
    actual_target_uuid: &str,
) -> Result<()> {
    match fs::symlink_metadata(source) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("recheck retired managed volume source"),
        Ok(_) => bail!("managed volume source reappeared during idempotent retirement"),
    }
    let target_metadata = fs::symlink_metadata(target)
        .context("inspect retained target after managed-volume retirement")?;
    if target_metadata.file_type().is_symlink() || !target_metadata.is_dir() {
        bail!("retained managed-volume target is not a real directory")
    }
    let target = fs::canonicalize(target)?;
    let target_container = fs::canonicalize(target_container)?;
    if target.parent() != Some(target_container.as_path()) {
        bail!("retained managed-volume target escaped its container root")
    }
    if expected_target_uuid != actual_target_uuid {
        bail!("managed volume retirement receipt does not match the current destination")
    }
    if let Some(container_root) = source_container {
        remove_empty_managed_container_root(container_root, source_root)?;
    }
    sync_directory(source_root)
}

pub(crate) fn managed_container_root_if_present(
    root: &Path,
    container: &str,
) -> Result<Option<PathBuf>> {
    let path = root.join(container);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect managed container root"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container root is not a real directory")
    }
    let canonical = fs::canonicalize(path)?;
    if canonical.parent() != Some(root) {
        bail!("managed container root escaped its boundary")
    }
    ensure_btrfs_subvolume(&canonical)?;
    Ok(Some(canonical))
}

pub(crate) fn retire_verified_managed_volume_source(
    source: &Path,
    target: &Path,
    expected_target_uuid: &str,
    actual_target_uuid: &str,
    retire_source: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let source_metadata = fs::symlink_metadata(source)
        .context("inspect old managed volume selected for retirement")?;
    let target_metadata =
        fs::symlink_metadata(target).context("inspect retained migrated managed volume")?;
    if source_metadata.file_type().is_symlink()
        || !source_metadata.is_dir()
        || target_metadata.file_type().is_symlink()
        || !target_metadata.is_dir()
    {
        bail!("managed volume retirement source and target must be real directories")
    }
    let source = fs::canonicalize(source)?;
    let target = fs::canonicalize(target)?;
    if source == target || source.starts_with(&target) || target.starts_with(&source) {
        bail!("managed volume retirement source and target are not distinct subvolumes")
    }
    if expected_target_uuid != actual_target_uuid {
        bail!("managed volume retirement receipt does not match the current destination")
    }
    retire_source(&source)
}

pub(crate) fn recover_managed_volume_copies(recovery: &ManagedVolumeCopyRecovery) -> Result<usize> {
    let operation_ids =
        managed_volume_operation_ids(&recovery.container, recovery.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    let binary = match recovery.runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    if recovery.shared_scope.is_none() && container_runtime_has_id(binary, &recovery.container)? {
        bail!("remove the workload before recovering interrupted managed-volume copies")
    }

    with_container_volume_registry_lock(|| {
        let source_root = managed_volume_root(Some(&recovery.source_root))?;
        let target_root = managed_volume_root(Some(&recovery.target_root))?;
        validate_distinct_managed_volume_roots(&source_root, &target_root)?;
        if !filesystem_is_btrfs(&source_root)? || !filesystem_is_btrfs(&target_root)? {
            bail!("managed volume recovery requires Btrfs source and destination roots")
        }
        let mut stale = interrupted_copy_subvolumes(
            &source_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?;
        stale.extend(interrupted_copy_subvolumes(
            &target_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?);

        // A prepared copy receipt owns its token-named staging directories. Keep them available
        // so a retry of the same typed copy request can finish publication and return the UUID.
        let receipts = read_managed_volume_copy_receipts()?;
        let protected_tokens: BTreeSet<_> = receipts
            .receipts
            .values()
            .filter(|receipt| {
                !receipt.published
                    && managed_volume_copy_receipt_matches_recovery(
                        receipt,
                        &recovery.source_root,
                        &recovery.target_root,
                        &recovery.container,
                        recovery.shared_scope.as_deref(),
                    )
            })
            .map(|receipt| format!("homekhelper-copy-{}", receipt.token))
            .collect();
        stale.retain(|path| {
            !path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|name| protected_tokens.contains(name))
        });

        for path in &stale {
            delete_managed_subvolume(path).with_context(|| {
                format!("remove interrupted managed-volume copy {}", path.display())
            })?;
        }
        let source_container = managed_volume_migration_container_root_if_present(
            &source_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?;
        let target_container = managed_volume_migration_container_root_if_present(
            &target_root,
            &recovery.container,
            recovery.shared_scope.as_deref(),
        )?;
        let source_parent = if recovery.shared_scope.is_some() {
            source_root.join(".homekhelper-shared")
        } else {
            source_root.clone()
        };
        let target_parent = if recovery.shared_scope.is_some() {
            target_root.join(".homekhelper-shared")
        } else {
            target_root.clone()
        };
        if let Some(container) = source_container {
            remove_empty_managed_container_root(&container, &source_parent)?;
        }
        if let Some(container) = target_container {
            remove_empty_managed_container_root(&container, &target_parent)?;
        }
        Ok(stale.len())
    })
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
pub(crate) struct RestoreRuntimeMount {
    #[serde(rename = "Type")]
    pub(crate) mount_type: String,
    #[serde(rename = "Source")]
    pub(crate) source: String,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
pub(crate) struct RestoreRuntimeInspect {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) running: bool,
    pub(crate) mounts: Vec<RestoreRuntimeMount>,
}
