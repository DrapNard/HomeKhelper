//! Managed volumes.

use super::*;

pub(crate) struct ManagedVolumePath {
    pub(crate) path: PathBuf,
    pub(crate) created: Vec<NewlyCreatedManagedVolume>,
}

pub(crate) fn managed_volume_path(
    container: &str,
    volume: &ContainerVolume,
) -> Result<ManagedVolumePath> {
    // Root registration/unregistration uses the same lock. Without it, a create could pass the
    // empty-root check while another helper request renames and unregisters that root, leaving a
    // newly-created subvolume stranded under the retired directory. Per-container locks alone do
    // not serialize operations against root lifecycle changes.
    with_container_volume_registry_lock(|| {
        managed_volume_path_under_registry_lock(container, volume)
    })
}

pub(crate) fn write_managed_container_seed_files(
    container: &str,
    volumes: &[ContainerVolume],
    seed_files: &[homekhelper_privileged::ContainerSeedFile],
) -> Result<()> {
    for seed in seed_files {
        let volume = volumes
            .iter()
            .find(|volume| volume.name == seed.volume_name)
            .context("container seed file refers to an undeclared managed volume")?;
        let root = managed_volume_path(container, volume)?.path;
        let metadata = fs::symlink_metadata(&root).context("inspect managed-volume seed target")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed-volume seed target is not a real directory")
        }
        let target = root.join(&seed.filename);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                bail!("managed-volume seed target is not a regular file")
            }
            Ok(_) => {
                let existing = fs::read(&target).context("read existing managed-volume seed")?;
                if existing != seed.contents.as_bytes() {
                    bail!("managed-volume seed already exists with different content")
                }
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect managed-volume seed file"),
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o640);
        }
        let mut file = options
            .open(&target)
            .context("create managed-volume seed file")?;
        use std::io::Write;
        file.write_all(seed.contents.as_bytes())
            .context("write managed-volume seed file")?;
        file.sync_all().context("sync managed-volume seed file")?;
        if let Ok(directory) = fs::File::open(&root) {
            let _ = directory.sync_all();
        }
    }
    Ok(())
}

pub(crate) fn managed_volume_path_under_registry_lock(
    container: &str,
    volume: &ContainerVolume,
) -> Result<ManagedVolumePath> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    let btrfs = filesystem_is_btrfs(&root)?;
    let (container_root, container_parent) =
        managed_volume_container_root(&root, container, volume.shared_scope.as_deref());
    let shared_parent = volume
        .shared_scope
        .is_some()
        .then(|| root.join(".homekhelper-shared"));
    let mut created = Vec::new();
    let mut created_shared_parent_identity = None;
    // A failure after creating a directory or subvolume used to leak it when, for example, a
    // requested Btrfs compression property was invalid. The caller only receives `created` on
    // success, so perform compensation here for every later validation or property error. Keep
    // parent creation and boundary validation inside this guarded scope too: canonicalization
    // can fail immediately after `.homekhelper-shared` was created.
    let result = (|| -> Result<PathBuf> {
        if let Some(shared_parent) = &shared_parent {
            match fs::symlink_metadata(shared_parent) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    bail!("managed shared-volume root is not a real directory")
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(shared_parent)?;
                    let metadata = fs::symlink_metadata(shared_parent)
                        .context("identify newly created shared-volume root")?;
                    // Record the inode before validating ownership or type. If a later check
                    // fails, the compensation path can still remove only this exact empty dir.
                    created_shared_parent_identity = Some((metadata.dev(), metadata.ino()));
                    if metadata.file_type().is_symlink()
                        || !metadata.is_dir()
                        || metadata.uid() != 0
                    {
                        bail!("new shared-volume root is not securely owned")
                    }
                }
                Err(error) => return Err(error).context("inspect managed shared-volume root"),
            }
        }
        let canonical_parent = fs::canonicalize(&container_parent)?;
        if canonical_parent != container_parent
            && (volume.shared_scope.is_some() || canonical_parent != root)
        {
            bail!("managed container volume parent escaped its storage boundary")
        }
        if volume.shared_scope.is_some() && canonical_parent.parent() != Some(root.as_path()) {
            bail!("managed shared-volume root escaped its storage boundary")
        }
        if !container_root.exists() {
            if btrfs {
                run_btrfs([
                    "subvolume",
                    "create",
                    container_root
                        .to_str()
                        .context("managed container root path")?,
                ])?;
            } else {
                fs::create_dir(&container_root)?;
            }
            created.push(NewlyCreatedManagedVolume {
                path: container_root.clone(),
                is_btrfs_subvolume: btrfs,
            });
        }
        let container_metadata = fs::symlink_metadata(&container_root)?;
        if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
            bail!("managed container root is not a real directory")
        }
        let canonical_container_root = fs::canonicalize(&container_root)?;
        if canonical_container_root.parent() != Some(canonical_parent.as_path()) {
            bail!("managed container root escaped its storage boundary")
        }
        if btrfs {
            // A managed container root is part of the per-workload isolation boundary. Never
            // silently reuse a plain directory on Btrfs; doing so would make its child volumes
            // share the parent's subvolume and weaken snapshot/purge guarantees.
            ensure_btrfs_subvolume(&canonical_container_root)?;
        }
        let path = container_root.join(&volume.name);
        if !path.exists() {
            if btrfs {
                run_btrfs([
                    "subvolume",
                    "create",
                    path.to_str().context("managed volume path")?,
                ])?;
            } else {
                fs::create_dir(&path)?;
            }
            created.push(NewlyCreatedManagedVolume {
                path: path.clone(),
                is_btrfs_subvolume: btrfs,
            });
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed container volume is not a real directory")
        }
        let path = fs::canonicalize(path)?;
        if !path.starts_with(&root) {
            bail!("managed container volume escaped its root")
        }
        if btrfs {
            ensure_btrfs_subvolume(&path)?;
            ensure_no_nested_btrfs_subvolumes(&path)?;
        }
        let created_volume = created.iter().any(|created| created.path == path);
        apply_managed_volume_owner(&path, volume, created_volume)?;
        if volume.btrfs_compression.is_some() && !btrfs {
            bail!("Btrfs compression was requested for a non-Btrfs managed volume root")
        }
        let requested_compression = volume
            .btrfs_compression
            .as_ref()
            .map(container_volume_compression_name);
        let current_compression_output = if created_volume || requested_compression.is_none() {
            None
        } else {
            let output = system_command("/usr/bin/btrfs")
                .args([
                    "property",
                    "get",
                    path.to_str().context("managed volume path")?,
                    "compression",
                ])
                .output()
                .context("inspect retained managed-volume compression policy")?;
            if !output.status.success() {
                bail!("retained managed-volume compression policy could not be verified")
            }
            Some(
                String::from_utf8(output.stdout)
                    .context("retained Btrfs compression property is not UTF-8")?,
            )
        };
        if let Some(algorithm) = managed_volume_compression_create_action(
            created_volume,
            requested_compression,
            current_compression_output.as_deref(),
        )? {
            set_btrfs_compression(path.to_str().context("managed volume path")?, algorithm)?;
        }
        // The caller immediately publishes this path as a Docker/Podman bind mount. Flush the
        // Btrfs transaction first when this request created either the workload subvolume or its
        // named volume, so a power loss cannot leave a successfully created workload pointing at
        // directory entries that were never committed. Existing-volume starts avoid the sync.
        if btrfs && !created.is_empty() {
            sync_managed_filesystem(&path)
                .context("persist newly created managed Btrfs volume before workload creation")?;
        }
        Ok(path)
    })();
    match result {
        Ok(path) => Ok(ManagedVolumePath {
            path,
            created: std::mem::take(&mut created),
        }),
        Err(error) => {
            let volume_cleanup = rollback_newly_created_managed_volumes(&created);
            let shared_parent_cleanup = if let Some(identity) = created_shared_parent_identity {
                shared_parent
                    .as_deref()
                    .map(|path| remove_created_empty_shared_volume_root(path, &root, identity, 0))
                    .transpose()
            } else {
                Ok(None)
            };
            match (volume_cleanup, shared_parent_cleanup) {
                (Ok(()), Ok(_)) => Err(error),
                (volume_cleanup, shared_parent_cleanup) => {
                    let cleanup_errors = [
                        volume_cleanup
                            .err()
                            .map(|error| format!("managed volumes: {error:#}")),
                        shared_parent_cleanup
                            .err()
                            .map(|error| format!("shared-volume root: {error:#}")),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                    Err(error.context(format!(
                        "cleanup of newly created managed storage also failed: {}",
                        cleanup_errors.join("; ")
                    )))
                }
            }
        }
    }
}

/// Remove only the shared-volume parent created by the current failed request. This directory
/// is outside the tracked container/subvolume list, so without explicit compensation a failed
/// create could leave an empty `.homekhelper-shared` behind and make an otherwise empty root
/// impossible to unregister. Recheck its identity and emptiness before the non-recursive remove.
pub(crate) fn remove_created_empty_shared_volume_root(
    path: &Path,
    root: &Path,
    expected_identity: (u64, u64),
    expected_owner_uid: u32,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect created shared-volume root"),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || metadata.uid() != expected_owner_uid
                || (metadata.dev(), metadata.ino()) != expected_identity =>
        {
            bail!("created shared-volume root is no longer a real directory")
        }
        Ok(_) => {}
    }
    if fs::canonicalize(path)?.parent() != Some(root) {
        bail!("created shared-volume root escaped its registered storage root")
    }
    if fs::read_dir(path)?.next().is_some() {
        return Ok(());
    }
    fs::remove_dir(path).context("remove empty shared-volume root created by failed request")
}

pub(crate) fn managed_volume_container_root(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> (PathBuf, PathBuf) {
    match shared_scope {
        Some(scope) => (
            root.join(".homekhelper-shared").join(scope),
            root.join(".homekhelper-shared"),
        ),
        None => (root.join(container), root.to_path_buf()),
    }
}

pub(crate) fn existing_managed_volume_container_root(
    root: &Path,
    container: &str,
    shared_scope: Option<&str>,
) -> Result<PathBuf> {
    let (container_root, parent) = managed_volume_container_root(root, container, shared_scope);
    let canonical_parent =
        fs::canonicalize(&parent).context("inspect retained managed container volume parent")?;
    if shared_scope.is_some() && canonical_parent.parent() != Some(root) {
        bail!("managed shared-volume root escaped its registered storage root")
    }
    let metadata = fs::symlink_metadata(&container_root)
        .context("inspect retained managed container volume root")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume root is not a real directory")
    }
    let canonical_root = fs::canonicalize(&container_root)?;
    if canonical_root.parent() != Some(canonical_parent.as_path()) {
        bail!("managed container volume root escaped its boundary")
    }
    ensure_btrfs_subvolume(&canonical_root)?;
    Ok(canonical_root)
}

/// Apply requested numeric ownership only to a freshly created managed volume. Existing
/// application data is never recursively chowned as a side effect of starting a container.
pub(crate) fn apply_managed_volume_owner(
    path: &Path,
    volume: &ContainerVolume,
    created: bool,
) -> Result<()> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open managed volume without following symlinks")?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let Some((uid, gid)) = requested_managed_volume_owner(
        created,
        (metadata.uid(), metadata.gid()),
        volume.owner_uid.zip(volume.owner_gid),
    )?
    else {
        return Ok(());
    };

    // SAFETY: `directory` owns a live descriptor opened as a directory with O_NOFOLLOW; fchown
    // applies only to that verified inode even if the pathname changes after open.
    let result = unsafe {
        libc::fchown(
            directory.as_raw_fd(),
            uid as libc::uid_t,
            gid as libc::gid_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("set managed volume owner");
    }
    let updated = directory.metadata()?;
    if updated.uid() != uid || updated.gid() != gid {
        bail!("managed volume owner could not be verified")
    }
    Ok(())
}

/// Decide whether to apply ownership without ever changing a retained volume implicitly.
/// Kept separate from filesystem calls so the refusal path can be fixture-tested without disk
/// mutation.
pub(crate) fn requested_managed_volume_owner(
    created: bool,
    current: (u32, u32),
    requested: Option<(u32, u32)>,
) -> Result<Option<(u32, u32)>> {
    let Some(requested) = requested else {
        return Ok(None);
    };
    if created {
        return Ok(Some(requested));
    }
    if current == requested {
        return Ok(None);
    }
    bail!("retained managed volume ownership differs from its declared owner")
}

pub(crate) fn container_volume_compression_name(
    compression: &ContainerVolumeBtrfsCompression,
) -> &'static str {
    match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    }
}

pub(crate) fn managed_volume_compression_create_action<'a>(
    created: bool,
    requested: Option<&'a str>,
    current_property: Option<&str>,
) -> Result<Option<&'a str>> {
    let Some(requested) = requested else {
        return Ok(None);
    };
    if created {
        return Ok(Some(requested));
    }
    let current_property = current_property
        .context("retained managed-volume compression policy could not be verified")?;
    verify_btrfs_compression(current_property, requested).context(
        "retained volume has a different compression policy; use set_managed_volume_compression",
    )?;
    Ok(None)
}

pub(crate) fn ensure_managed_volume_unmounted(
    path: &Path,
    check_mounts: impl FnOnce(&Path) -> Result<bool>,
) -> Result<()> {
    if check_mounts(path)? {
        bail!("remove every Docker and Podman consumer before changing this managed volume")
    }
    Ok(())
}

/// Apply a Btrfs compression policy only to a retained immediate child volume. Unlike creation,
/// this never creates a path: a typo must not manufacture storage outside the workload lifecycle.
pub(crate) fn set_managed_volume_compression(
    container: &str,
    volume: &ContainerVolume,
) -> Result<()> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    if !filesystem_is_btrfs(&root)? {
        bail!("Btrfs compression is unavailable because the managed volume root is not Btrfs")
    }
    let container_root =
        existing_managed_volume_container_root(&root, container, volume.shared_scope.as_deref())?;
    let path = container_root.join(&volume.name);
    let metadata = fs::symlink_metadata(&path).context("inspect retained managed volume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let path = fs::canonicalize(path)?;
    if path.parent() != Some(container_root.as_path()) {
        bail!("managed container volume escaped its boundary")
    }
    validate_existing_managed_subvolume(&path, &container_root)?;
    ensure_no_nested_btrfs_subvolumes(&path)?;
    ensure_managed_volume_unmounted(&path, managed_volume_is_mounted)?;
    let algorithm = match volume.btrfs_compression.as_ref() {
        Some(ContainerVolumeBtrfsCompression::Zstd) => "zstd",
        Some(ContainerVolumeBtrfsCompression::Lzo) => "lzo",
        Some(ContainerVolumeBtrfsCompression::Zlib) => "zlib",
        None => "",
    };
    set_btrfs_compression(path.to_str().context("managed volume path")?, algorithm)
}

/// Recompress existing extents of one stopped managed Btrfs volume. Setting a subvolume's
/// compression property alone only affects newly written data; recursive defragmentation is an
/// explicit, separately confirmed operation because Btrfs may break reflink/shared-extent links.
pub(crate) fn recompress_managed_volume(container: &str, volume: &ContainerVolume) -> Result<()> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    if !filesystem_is_btrfs(&root)? {
        bail!("managed volume recompression requires a Btrfs storage root")
    }
    let container_root =
        existing_managed_volume_container_root(&root, container, volume.shared_scope.as_deref())?;
    let path = container_root.join(&volume.name);
    let metadata = fs::symlink_metadata(&path).context("inspect retained managed volume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let path = fs::canonicalize(path)?;
    if path.parent() != Some(container_root.as_path()) {
        bail!("managed container volume escaped its boundary")
    }
    validate_existing_managed_subvolume(&path, &container_root)?;
    ensure_no_nested_btrfs_subvolumes(&path)?;
    ensure_managed_volume_unmounted(&path, managed_volume_is_mounted)?;

    let compression = volume
        .btrfs_compression
        .as_ref()
        .expect("validated compression request");
    let algorithm = match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    };
    set_btrfs_compression(path.to_str().context("managed volume path")?, algorithm)?;

    let arguments = managed_volume_recompression_arguments(&path, algorithm)?;
    run_managed_volume_recompression(arguments)
}

pub(crate) fn run_managed_volume_recompression(arguments: Vec<OsString>) -> Result<()> {
    let mut child = system_command("/usr/bin/btrfs")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start Btrfs managed-volume recompression")?;
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(homekhelper_privileged::MANAGED_VOLUME_RECOMPRESS_TIMEOUT_SECS),
        "managed volume recompression",
    )?;
    if !status.success() {
        bail!(
            "Btrfs recompression did not complete; retrying is safe and the new-write policy remains active"
        )
    }
    Ok(())
}

/// An explicit compression choice during migration applies to received data as well as future
/// writes. The subvolume property alone affects only new extents, so recompress the staged copy
/// before publishing it. The source remains untouched and can be retained as a rollback copy.
pub(crate) fn managed_volume_copy_recompression_arguments(
    path: &Path,
    compression: Option<&ContainerVolumeBtrfsCompression>,
) -> Result<Option<Vec<OsString>>> {
    let Some(compression) = compression else {
        return Ok(None);
    };
    let algorithm = match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    };
    managed_volume_recompression_arguments(path, algorithm).map(Some)
}

pub(crate) fn managed_volume_recompression_arguments(
    path: &Path,
    algorithm: &str,
) -> Result<Vec<OsString>> {
    if !matches!(algorithm, "zstd" | "lzo" | "zlib") || !path.is_absolute() {
        bail!("managed volume recompression arguments are invalid")
    }
    Ok(vec![
        "filesystem".into(),
        "defragment".into(),
        "-r".into(),
        format!("-c{algorithm}").into(),
        path.as_os_str().to_owned(),
    ])
}

/// Resolve a managed container root by an opaque key. The registry itself is root-owned and the
/// daemon never controls paths in it, so a compromised API cannot turn a named volume into an
/// arbitrary host bind mount.
pub(crate) fn managed_volume_root(requested_root: Option<&str>) -> Result<PathBuf> {
    let root_id = requested_root.unwrap_or("default");
    if !valid_container_component(root_id) {
        bail!("managed container storage root identifier is invalid")
    }
    let mut roots = configured_managed_volume_roots()?;
    let root = roots
        .remove(root_id)
        .ok_or_else(|| anyhow::anyhow!("managed container storage root is not registered"))?;
    if root_id == "default" {
        validate_privileged_state_parent(&root, true)?;
    }
    let registered_mount_path = registered_managed_root_mount_path(root_id, &root)?;
    if let Some(mount_path) = &registered_mount_path {
        // A removable or otherwise external Btrfs root may disappear after registration. Check
        // the exact live mount before inspecting or creating anything below its former path;
        // otherwise an ordinary directory left underneath the mount could receive app data.
        validate_live_btrfs_mountpoint(mount_path)?;
        validate_secure_managed_directory(&mount_path.join(".homekhelper"))?;
    }
    let metadata = fs::symlink_metadata(&root)
        .context("inspect managed container volume root; rerun the HomeKhelper installer")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != 0 {
        bail!("managed container volume root is not securely owned")
    }
    validate_secure_managed_directory(&root)
        .context("validate managed container volume root permissions")?;
    let canonical_root =
        fs::canonicalize(&root).context("canonicalize managed container volume root")?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .context("read mount inventory for managed volume root")?;
    validate_managed_volume_root_mount_layout(
        &canonical_root,
        registered_mount_path.as_deref(),
        &parse_mountinfo_mounts(&mountinfo),
    )?;
    Ok(canonical_root)
}

/// The managed root is a directory inside its registered filesystem, not another mount target.
/// A nested mount can otherwise hide the registered `.homekhelper/containers` tree or redirect
/// one app-volume path onto an unrelated filesystem while the parent mount still appears healthy.
pub(crate) fn validate_managed_volume_root_mount_layout(
    root: &Path,
    expected_mount_path: Option<&Path>,
    mounts: &[LiveMount],
) -> Result<()> {
    let visible_mount = mounts
        .iter()
        .filter(|mount| root.starts_with(&mount.mount_path))
        .max_by_key(|mount| mount.mount_path.components().count())
        .context("managed container volume root is not on a mounted filesystem")?;
    if let Some(expected_mount_path) = expected_mount_path
        && (visible_mount.mount_path != expected_mount_path
            || visible_mount.filesystem_type != "btrfs"
            || visible_mount.read_only)
    {
        bail!("managed workload root is covered by an unexpected or unsafe mount")
    }
    if mounts.iter().any(|mount| {
        mount.mount_path != visible_mount.mount_path && mount.mount_path.starts_with(root)
    }) {
        bail!("managed container volume root contains a nested mount")
    }
    Ok(())
}

pub(crate) fn registered_managed_root_mount_path(
    root_id: &str,
    root: &Path,
) -> Result<Option<PathBuf>> {
    if root_id == "default" {
        return Ok(None);
    }
    let containers = root
        .parent()
        .context("registered managed volume root has no reserved parent")?;
    let mount_path = containers
        .parent()
        .context("registered managed volume root has no mountpoint")?;
    if containers.file_name() != Some(std::ffi::OsStr::new(".homekhelper"))
        || root.file_name() != Some(std::ffi::OsStr::new("containers"))
        || root != mount_path.join(".homekhelper/containers")
    {
        bail!("registered managed volume root is outside its fixed mount directory")
    }
    Ok(Some(mount_path.to_path_buf()))
}

pub(crate) fn configured_managed_volume_roots() -> Result<BTreeMap<String, PathBuf>> {
    let roots = BTreeMap::from([(
        "default".to_owned(),
        PathBuf::from(DEFAULT_CONTAINER_VOLUME_ROOT),
    )]);
    let registry_path = Path::new(CONTAINER_VOLUME_ROOTS_FILE);
    let metadata = match fs::symlink_metadata(registry_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(roots),
        Err(error) => return Err(error).context("inspect managed container storage root registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed container storage root registry is not securely owned")
    }
    let registry: ContainerVolumeRootRegistry = serde_json::from_slice(
        &fs::read(registry_path).context("read managed container storage root registry")?,
    )
    .context("parse managed container storage root registry")?;
    merge_configured_managed_volume_roots(roots, registry)
}

pub(crate) fn merge_configured_managed_volume_roots(
    mut roots: BTreeMap<String, PathBuf>,
    registry: ContainerVolumeRootRegistry,
) -> Result<BTreeMap<String, PathBuf>> {
    if registry.roots.len() > 64 {
        bail!("managed container storage root registry exceeds its limit")
    }
    for (id, path) in registry.roots {
        if id == "default"
            || !valid_container_component(&id)
            || !path.is_absolute()
            || path == Path::new("/")
        {
            bail!("managed container storage root registry entry is invalid")
        }
        if let Some(mount_path) = registered_managed_root_mount_path(&id, &path)? {
            validate_managed_volume_root_path_available(&mount_path, roots.values())
                .context("managed container storage mount overlaps an existing managed root")?;
        }
        // Root IDs are authorization resources (`storage:workload-root:<id>`). Aliased or
        // nested roots could expose the same data through different ACL resources, or allow a
        // newly registered mount to hide an existing root's managed-volume tree. Validate the
        // persisted registry again at every read boundary.
        validate_managed_volume_root_path_available(&path, roots.values())
            .context("managed container storage root registry contains overlapping paths")?;
        roots.insert(id, path);
    }
    Ok(roots)
}

pub(crate) fn list_managed_volume_roots() -> Result<Vec<ManagedVolumeRoot>> {
    #[cfg(target_os = "linux")]
    {
        // Keep the workload-root registry and storage-mount inventory stable together. An
        // unplugged external disk is a normal state, though: omit that root from the usable
        // workload choices while keeping the default root available.
        with_managed_storage_topology_lock(list_managed_volume_roots_locked)
    }
    #[cfg(not(target_os = "linux"))]
    {
        configured_managed_volume_roots()?
            .into_keys()
            .map(|id| {
                let directory = managed_volume_root(Some(&id))?;
                let mount_path = live_mount_containing(&directory)?
                    .map(|mount| mount.mount_path)
                    .ok_or_else(|| {
                        anyhow::anyhow!("managed volume root is not on a mounted filesystem")
                    })?;
                Ok(ManagedVolumeRoot {
                    id,
                    mount_path,
                    directory,
                })
            })
            .collect()
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn list_managed_volume_roots_locked() -> Result<Vec<ManagedVolumeRoot>> {
    let roots = configured_managed_volume_roots()?;
    let mounts = read_storage_mount_registry()?;
    let mut available = Vec::with_capacity(roots.len());
    for (id, root) in roots {
        if let Some(expected_mount_path) = registered_managed_root_mount_path(&id, &root)? {
            let record = mounts
                .values()
                .find(|record| record.mount_path == expected_mount_path)
                .context("registered managed workload root has no storage mount record")?;
            let mounted = verify_homekhelper_storage_mount(record)?;
            let target_occupied = host_mount_at(&record.mount_path)?.is_some();
            if !managed_volume_root_should_be_listed(&id, mounted, target_occupied)? {
                continue;
            }
        }

        let directory = managed_volume_root(Some(&id))?;
        let mount_path = live_mount_containing(&directory)?
            .map(|mount| mount.mount_path)
            .ok_or_else(|| anyhow::anyhow!("managed volume root is not on a mounted filesystem"))?;
        available.push(ManagedVolumeRoot {
            id,
            mount_path,
            directory,
        });
    }
    Ok(available)
}

#[cfg(target_os = "linux")]
pub(crate) fn managed_volume_root_should_be_listed(
    root_id: &str,
    registered_mount_verified: bool,
    mount_target_occupied: bool,
) -> Result<bool> {
    if root_id == "default" {
        return Ok(true);
    }
    if registered_mount_verified {
        return Ok(true);
    }
    if mount_target_occupied {
        bail!("registered workload storage target is occupied by an unverified filesystem")
    }
    Ok(false)
}

pub(crate) fn register_managed_volume_root(
    id: &str,
    mount_path: &Path,
) -> Result<ManagedVolumeRoot> {
    homekhelper_privileged::validate_managed_volume_root_id(id)?;
    homekhelper_privileged::validate_managed_volume_mount_path(mount_path)?;
    with_container_volume_registry_lock(|| {
        validate_live_btrfs_mountpoint(mount_path)?;
        let directory = mount_path.join(".homekhelper/containers");
        let mut roots = configured_managed_volume_roots()?;
        if roots.contains_key(id) {
            bail!("managed workload storage root identifier is already registered")
        }
        if roots.values().any(|root| root == &directory) {
            bail!("managed workload storage mount is already registered")
        }
        validate_managed_volume_root_path_available(&directory, roots.values())?;
        validate_managed_volume_root_path_available(mount_path, roots.values())
            .context("managed workload storage mount overlaps an existing managed root")?;

        let reserved_parent = mount_path.join(".homekhelper");
        let created_parent = create_secure_managed_directory(&reserved_parent, true)?;
        let created_root = match create_secure_managed_directory(&directory, false) {
            Ok(created) => created,
            Err(error) => {
                if created_parent {
                    let _ = fs::remove_dir(&reserved_parent);
                }
                return Err(error);
            }
        };
        roots.insert(id.to_owned(), directory.clone());
        // The registry is the durable reference to this tree. Persist the containing directory
        // entries from the outside in before publishing that reference, so a sudden power loss
        // cannot leave a committed root ID whose Btrfs directory creation was never durable.
        if let Err(error) = commit_managed_volume_root_registration(
            mount_path,
            &reserved_parent,
            sync_directory,
            || write_container_volume_root_registry(&roots),
        ) {
            if created_root {
                let _ = fs::remove_dir(&directory);
            }
            if created_parent {
                let _ = fs::remove_dir(&reserved_parent);
            }
            return Err(error);
        }
        Ok(ManagedVolumeRoot {
            id: id.to_owned(),
            mount_path: mount_path.to_path_buf(),
            directory,
        })
    })
}

pub(crate) fn commit_managed_volume_root_registration(
    mount_path: &Path,
    reserved_parent: &Path,
    mut sync_directory: impl FnMut(&Path) -> Result<()>,
    publish_registry: impl FnOnce() -> Result<()>,
) -> Result<()> {
    sync_directory(mount_path).context("sync storage mount directory before registration")?;
    sync_directory(reserved_parent)
        .context("sync managed storage directory before registration")?;
    publish_registry().context("publish managed storage root registry")
}

pub(crate) fn validate_managed_volume_root_path_available<'a>(
    candidate: &Path,
    registered_roots: impl IntoIterator<Item = &'a PathBuf>,
) -> Result<()> {
    if registered_roots.into_iter().any(|registered| {
        candidate == registered
            || candidate.starts_with(registered)
            || registered.starts_with(candidate)
    }) {
        bail!("managed workload storage roots must not alias or overlap")
    }
    Ok(())
}

pub(crate) fn unregister_managed_volume_root(id: &str) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_root_id(id)?;
    with_container_volume_registry_lock(|| {
        let mut roots = configured_managed_volume_roots()?;
        let directory = roots
            .remove(id)
            .ok_or_else(|| anyhow::anyhow!("managed workload storage root is not registered"))?;
        let suffix = Path::new(".homekhelper/containers");
        let mount_path = directory
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow::anyhow!("registered managed volume root has no mountpoint"))?;
        if directory != mount_path.join(suffix) {
            bail!("registered managed volume root is outside its fixed directory")
        }
        validate_live_btrfs_mountpoint(mount_path)?;
        validate_secure_managed_directory(&mount_path.join(".homekhelper"))?;
        validate_secure_managed_directory(&directory)?;
        let backup_leases = read_backup_snapshot_lease_registry()?;
        validate_managed_volume_root_backup_state(id, mount_path, &backup_leases)?;
        if fs::read_dir(&directory)?.next().is_some() {
            bail!("managed workload storage root is not empty; remove its workloads first")
        }

        // Hide the empty directory before publishing the registry update. If the update fails,
        // restore the original name. The helper never recursively removes a volume or file.
        let retired =
            directory.with_file_name(format!(".containers-remove-{}", uuid::Uuid::new_v4()));
        fs::rename(&directory, &retired).context("stage empty managed volume root removal")?;
        let parent = directory.parent().context("managed root has no parent")?;
        sync_directory(parent)?;
        if let Err(error) = write_container_volume_root_registry(&roots) {
            let _ = fs::rename(&retired, &directory);
            let _ = sync_directory(parent);
            return Err(error);
        }
        if let Err(error) = fs::remove_dir(&retired) {
            // The root is already unregistered but remains as an empty hidden directory. Do not
            // recurse or risk deleting data if a concurrent writer raced the empty check.
            return Err(error).context("remove retired empty managed volume root");
        }
        sync_directory(parent)?;
        Ok(())
    })
}

/// Prevent a storage root from being detached while a backup still holds an immutable snapshot
/// there. This runs under the shared volume registry lock, the same lock used when creating and
/// releasing leases, so a new lease cannot race between this check and root unregistration.
pub(crate) fn validate_managed_volume_root_backup_state(
    root_id: &str,
    mount_path: &Path,
    leases: &BTreeMap<String, BackupSnapshotLeaseRecord>,
) -> Result<()> {
    if leases
        .values()
        .any(|lease| lease.source.storage_root_id == root_id)
    {
        bail!("managed workload storage root still has backup snapshot leases")
    }

    // A helper crash can leave a snapshot before its lease is durably registered. Refuse to
    // unregister the filesystem while any untracked entry remains in the dedicated snapshot
    // directory rather than leaving orphan data behind on an inaccessible root.
    let snapshots = mount_path.join(".homekhelper/backup-snapshots");
    match fs::symlink_metadata(&snapshots) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect managed backup snapshots before root removal"),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed backup snapshot directory is not a real directory")
        }
        Ok(_) if fs::read_dir(&snapshots)?.next().is_some() => {
            bail!(
                "managed backup snapshot directory is not empty; release or recover its snapshots first"
            )
        }
        Ok(_) => Ok(()),
    }
}

pub(crate) fn create_secure_managed_directory(path: &Path, allow_existing: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            validate_secure_managed_directory(path)?;
            if allow_existing {
                return Ok(false);
            }
            bail!("reserved managed volume directory already exists without a registry entry")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect managed volume directory"),
    }
    fs::create_dir(path)
        .with_context(|| format!("create managed volume directory {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    validate_secure_managed_directory(path)?;
    sync_directory(
        path.parent()
            .context("managed volume directory has no parent")?,
    )?;
    Ok(true)
}

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .with_context(|| format!("open directory {} for sync", path.display()))?
        .sync_all()
        .with_context(|| format!("sync directory {}", path.display()))
}

/// Flush all data and metadata on the managed volume's filesystem before publishing a migration
/// receipt. `sync_all` on the subvolume directory itself is insufficient for its descendant
/// files, while `syncfs` is scoped to the filesystem containing this verified directory.
#[cfg(target_os = "linux")]
pub(crate) fn sync_managed_filesystem(path: &Path) -> Result<()> {
    sync_managed_filesystem_with(path, |fd| {
        // SAFETY: `fd` is a live directory descriptor retained by the caller for this call.
        if unsafe { libc::syncfs(fd) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn sync_managed_filesystem_with(
    path: &Path,
    sync: impl FnOnce(std::os::fd::RawFd) -> std::io::Result<()>,
) -> Result<()> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open managed filesystem {} for sync", path.display()))?;
    let metadata = directory
        .metadata()
        .context("inspect managed filesystem sync descriptor")?;
    if !metadata.is_dir() {
        bail!("managed filesystem sync path is not a directory")
    }
    sync(directory.as_raw_fd()).context("flush managed Btrfs destination filesystem")
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn sync_managed_filesystem(_: &Path) -> Result<()> {
    bail!("Btrfs managed-volume copy is available only on Linux")
}

pub(crate) fn validate_secure_managed_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect managed volume directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != 0 {
        bail!("managed volume directory is not securely owned")
    }
    let permissions = metadata.mode() & 0o077;
    if permissions != 0 && !(permissions == 0o010 && has_only_homekhelper_traverse_acl(path)?) {
        bail!("managed volume directory is not securely owned")
    }
    Ok(())
}

/// The backup snapshot lease needs traversal through `.homekhelper` while keeping the directory
/// unlistable. POSIX ACLs expose their mask in the group mode bits, so permit that one exact
/// state only when `getfacl` confirms there are no additional named users/groups or permissions.
pub(crate) fn has_only_homekhelper_traverse_acl(path: &Path) -> Result<bool> {
    let uid = system_command("/usr/bin/id")
        .args(["-u", "homekhelper"])
        .output()
        .context("resolve HomeKhelper service UID for managed-directory ACL validation")?;
    if !uid.status.success() {
        return Ok(false);
    }
    let uid = std::str::from_utf8(&uid.stdout)
        .context("HomeKhelper service UID is not UTF-8")?
        .trim();
    if uid.is_empty() || !uid.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(false);
    }

    let acl = system_command("/usr/bin/getfacl")
        .args(["-cpn", "--"])
        .arg(path)
        .output()
        .context("inspect HomeKhelper managed-directory ACL")?;
    if !acl.status.success() {
        return Ok(false);
    }
    let acl =
        std::str::from_utf8(&acl.stdout).context("managed-directory ACL output is not UTF-8")?;
    Ok(managed_directory_acl_is_only_homekhelper_traverse(acl, uid))
}

pub(crate) fn managed_directory_acl_is_only_homekhelper_traverse(acl: &str, uid: &str) -> bool {
    let entries: Vec<_> = acl
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let expected = [
        "user::rwx".to_owned(),
        format!("user:{uid}:--x"),
        "group::---".to_owned(),
        "mask::--x".to_owned(),
        "other::---".to_owned(),
    ];
    entries
        .iter()
        .copied()
        .eq(expected.iter().map(String::as_str))
}

pub(crate) fn validate_live_btrfs_mountpoint(path: &Path) -> Result<()> {
    homekhelper_privileged::validate_managed_volume_mount_path(path)?;
    validate_no_symlink_path_components(path)?;
    if fs::canonicalize(path)? != path {
        bail!("managed workload mountpoint must not use a path alias")
    }
    let mount = live_mount_at(path)?;
    validate_btrfs_mount_snapshot(path, mount.as_ref(), filesystem_is_btrfs(path)?)
}

pub(crate) fn validate_btrfs_mount_snapshot(
    expected_path: &Path,
    mount: Option<&LiveMount>,
    filesystem_btrfs: bool,
) -> Result<()> {
    let mount = mount
        .filter(|mount| mount.mount_path == expected_path)
        .ok_or_else(|| anyhow::anyhow!("selected path is not an exact live mountpoint"))?;
    if mount.filesystem_type != "btrfs" || mount.read_only || !filesystem_btrfs {
        bail!("managed workload roots require an exact writable Btrfs mount")
    }
    Ok(())
}

pub(crate) fn validate_no_symlink_path_components(path: &Path) -> Result<()> {
    let mut current = PathBuf::from("/");
    for component in path.components().skip(1) {
        let std::path::Component::Normal(name) = component else {
            bail!("managed workload mountpoint is not normalized")
        };
        current.push(name);
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("inspect mountpoint component {}", current.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed workload mountpoint has a symlink or non-directory component")
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveMount {
    pub(crate) mount_path: PathBuf,
    pub(crate) filesystem_type: String,
    pub(crate) read_only: bool,
}

pub(crate) fn parse_mountinfo_mounts(input: &str) -> Vec<LiveMount> {
    let mut mounts = Vec::new();
    for line in input.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let before: Vec<_> = before.split_whitespace().collect();
        let after: Vec<_> = after.split_whitespace().collect();
        if before.len() < 6 || after.len() < 2 {
            continue;
        }
        mounts.push(LiveMount {
            mount_path: PathBuf::from(unescape_mount_field(before[4])),
            filesystem_type: after[0].to_owned(),
            read_only: before[5].split(',').any(|option| option == "ro"),
        });
    }
    mounts
}

pub(crate) fn unescape_mount_field(value: &str) -> String {
    value
        .replace(r"\040", " ")
        .replace(r"\011", "\t")
        .replace(r"\012", "\n")
        .replace(r"\134", r"\")
}

pub(crate) fn live_mount_at(path: &Path) -> Result<Option<LiveMount>> {
    let contents =
        fs::read_to_string("/proc/self/mountinfo").context("read live Linux mount inventory")?;
    // Mountinfo may contain overmounts. The last entry is the visible mount at that path.
    Ok(parse_mountinfo_mounts(&contents)
        .into_iter()
        .rfind(|mount| mount.mount_path == path))
}

pub(crate) fn live_mount_containing(path: &Path) -> Result<Option<LiveMount>> {
    let contents =
        fs::read_to_string("/proc/self/mountinfo").context("read live Linux mount inventory")?;
    Ok(parse_mountinfo_mounts(&contents)
        .into_iter()
        .filter(|mount| path.starts_with(&mount.mount_path))
        .max_by_key(|mount| mount.mount_path.components().count()))
}

pub(crate) fn with_container_volume_registry_lock<T>(
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    with_container_volume_registry_lock_at(parent, 0, operation)
}

pub(crate) fn with_container_volume_registry_lock_at<T>(
    parent: &Path,
    expected_owner: u32,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    validate_registry_parent_owner(parent, expected_owner)?;
    let lock_path = parent.join(".container-volume-roots.lock");
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .context("open managed volume registry lock")?;
    let metadata = fs::symlink_metadata(&lock_path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != expected_owner
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed volume registry lock is not securely owned")
    }
    // SAFETY: `lock` remains alive across both lock and unlock calls; flock does not retain the
    // descriptor after this function returns.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock managed volume registry");
    }
    let result = operation();
    // SAFETY: the same live file descriptor is unlocked before drop.
    let unlock_result = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
    if unlock_result != 0 {
        return Err(std::io::Error::last_os_error()).context("unlock managed volume registry");
    }
    result
}

/// Serialize runtime lifecycle changes against operations on the matching managed data volume.
/// Without this lock a container could start after a migration's "stopped" check and keep
/// writing while Btrfs snapshots/copies or receipt-bound rollback are in progress. The lock is
/// keyed only by the validated container id so Docker and Podman cannot race over the same path.
pub(crate) fn managed_container_operation_lock(container: &str) -> Result<File> {
    let mut locks = managed_container_operation_locks(&[container])?;
    locks
        .pop()
        .context("managed container operation lock was not acquired")
}

/// Lock both one workload and, when applicable, its shared Compose volume namespace. A migration
/// operates on the whole shared subvolume, so serializing only the selected service would allow a
/// sibling service to start after the stopped-consumer check and write during `btrfs send` or
/// retirement.
pub(crate) fn managed_volume_operation_ids<'a>(
    container: &'a str,
    shared_scope: Option<&'a str>,
) -> Vec<&'a str> {
    let mut ids = vec![container];
    if let Some(scope) = shared_scope {
        ids.push(scope);
    }
    ids
}

pub(crate) fn managed_container_operation_locks(containers: &[&str]) -> Result<Vec<File>> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    validate_root_owned_registry_parent(parent)?;
    managed_container_operation_locks_at(parent, containers)
}

pub(crate) fn managed_container_operation_locks_at(
    parent: &Path,
    containers: &[&str],
) -> Result<Vec<File>> {
    let mut containers = containers.to_vec();
    containers.sort_unstable();
    containers.dedup();
    containers
        .into_iter()
        .map(|container| managed_container_operation_lock_at(parent, container))
        .collect()
}

pub(crate) fn managed_container_operation_lock_at(parent: &Path, container: &str) -> Result<File> {
    if container.is_empty()
        || container.len() > 128
        || !container
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("managed container operation lock id is invalid")
    }
    let parent_metadata = fs::symlink_metadata(parent)
        .context("inspect managed container operation lock directory")?;
    if parent_metadata.file_type().is_symlink()
        || !parent_metadata.is_dir()
        || parent_metadata.mode() & 0o022 != 0
    {
        bail!("managed container operation lock directory is not secure")
    }
    let lock_path = parent.join(format!(".container-volume-operation-{container}.lock"));
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .context("open managed container operation lock")?;
    let metadata = fs::symlink_metadata(&lock_path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != parent_metadata.uid()
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed container operation lock is not securely owned")
    }
    // SAFETY: the returned File owns this descriptor and retains the exclusive flock until it is
    // dropped, including across the runtime/storage operation protected by the caller.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("lock managed container volume operation");
    }
    Ok(lock)
}

pub(crate) fn validate_root_owned_registry_parent(parent: &Path) -> Result<()> {
    validate_registry_parent_owner(parent, 0)
}

pub(crate) fn validate_registry_parent_owner(parent: &Path, expected_owner: u32) -> Result<()> {
    let metadata =
        fs::symlink_metadata(parent).context("inspect managed volume registry parent")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != expected_owner
        || metadata.mode() & 0o022 != 0
    {
        bail!("managed volume registry parent is not securely owned")
    }
    Ok(())
}

pub(crate) fn write_container_volume_root_registry(
    roots: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    let parent = Path::new(CONTAINER_VOLUME_ROOTS_FILE)
        .parent()
        .context("managed volume registry has no parent directory")?;
    validate_root_owned_registry_parent(parent)?;
    let destination = Path::new(CONTAINER_VOLUME_ROOTS_FILE);
    if let Ok(metadata) = fs::symlink_metadata(destination)
        && (metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0)
    {
        bail!("managed volume root registry is not securely owned")
    }
    let entries = roots
        .iter()
        .filter(|(id, _)| id.as_str() != "default")
        .map(|(id, path)| (id.as_str(), path.as_path()))
        .collect();
    let bytes = serde_json::to_vec(&ContainerVolumeRootRegistryWrite { roots: entries })?;
    let temporary = parent.join(format!(
        ".container-volume-roots.{}.tmp",
        uuid::Uuid::new_v4()
    ));
    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, destination).context("publish managed volume root registry")?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}
