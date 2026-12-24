//! Backup restore.

use super::*;

#[cfg(target_os = "linux")]
pub(crate) fn restore_runtime_binary(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_runtime_inspect_template(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => {
            r#"{"id":{{json .Id}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
        }
        ContainerRuntime::Podman => {
            r#"{"id":{{json .ID}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_runtime_inspect(
    runtime: &ContainerRuntime,
    container_id: &str,
) -> Result<RestoreRuntimeInspect> {
    let binary = restore_runtime_binary(runtime);
    let raw = container_runtime_inspect(
        binary,
        restore_runtime_inspect_template(runtime),
        container_id,
    )?;
    let mut inspect: RestoreRuntimeInspect =
        serde_json::from_str(raw.trim()).context("parse exact container restore identity")?;
    inspect.name = inspect.name.trim_start_matches('/').to_owned();
    if !restore_runtime_id_is_valid(&inspect.id)
        || inspect.id != container_id
        || !valid_restore_container_name(&inspect.name)
    {
        bail!("container runtime returned an invalid or changed restore identity")
    }
    Ok(inspect)
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_runtime_id_is_valid(value: &str) -> bool {
    (12..=64).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "linux")]
pub(crate) fn valid_restore_container_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(target_os = "linux")]
pub(crate) fn list_restore_runtime_ids(runtime: &ContainerRuntime) -> Result<Vec<String>> {
    let binary = restore_runtime_binary(runtime);
    if !Path::new(binary).is_file() {
        return Ok(Vec::new());
    }
    let mut child = system_command(binary)
        .args(["ps", "--all", "--no-trunc", "--format", "{{.ID}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("list containers for shared-volume restore")?;
    let stdout = child
        .stdout
        .take()
        .context("container restore inventory stdout was not captured")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 256 * 1024));
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "list containers for shared-volume restore",
    )?;
    let capture = join_capture(capture, "container restore inventory")?;
    if !status.success() || capture.exceeded {
        bail!("container runtime could not provide a bounded restore inventory")
    }
    let text =
        std::str::from_utf8(&capture.bytes).context("container restore inventory is not UTF-8")?;
    let ids = text.lines().map(str::trim).filter(|id| !id.is_empty());
    let mut result = Vec::new();
    for id in ids {
        if !restore_runtime_id_is_valid(id) || result.len() >= 4096 {
            bail!("container restore inventory contains an invalid or excessive identity")
        }
        result.push(id.to_owned());
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
pub(crate) fn discover_shared_volume_consumers(
    target: &ManagedBackupVolumeRestore,
    volume_path: &Path,
) -> Result<Vec<ManagedBackupVolumeRestoreConsumerRecord>> {
    if target.shared_scope.is_none() {
        return Ok(Vec::new());
    }
    let canonical_volume = match fs::canonicalize(volume_path) {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = volume_path
                .parent()
                .context("shared-volume restore target has no parent")?;
            fs::canonicalize(parent)
                .context("resolve shared-volume parent during restore recovery")?
                .join(
                    volume_path
                        .file_name()
                        .context("shared-volume restore target has no name")?,
                )
        }
        Err(error) => return Err(error).context("resolve shared-volume restore target"),
    };
    let mut consumers = Vec::new();
    for runtime in [ContainerRuntime::Docker, ContainerRuntime::Podman] {
        for id in list_restore_runtime_ids(&runtime)? {
            let inspect = restore_runtime_inspect(&runtime, &id)?;
            let mut consumes = false;
            for mount in &inspect.mounts {
                if mount.mount_type != "bind" {
                    continue;
                }
                let source = PathBuf::from(&mount.source);
                if !source.is_absolute() {
                    bail!("container runtime returned a relative bind mount")
                }
                if source.starts_with(&canonical_volume) {
                    let source = match fs::canonicalize(&source) {
                        Ok(canonical) => canonical,
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => source,
                        Err(error) => {
                            return Err(error)
                                .context("resolve a possible shared-volume consumer mount");
                        }
                    };
                    if source.starts_with(&canonical_volume) {
                        consumes = true;
                        break;
                    }
                }
            }
            if consumes {
                if consumers.len() >= 1024 {
                    bail!("shared-volume consumer inventory exceeds its safety limit")
                }
                consumers.push(ManagedBackupVolumeRestoreConsumerRecord {
                    runtime: runtime.clone(),
                    container_id: inspect.id,
                    container_name: inspect.name,
                    was_running: inspect.running,
                    state: if inspect.running {
                        ManagedBackupVolumeRestoreConsumerState::PendingStop
                    } else {
                        ManagedBackupVolumeRestoreConsumerState::UnchangedStopped
                    },
                });
            }
        }
    }
    consumers.sort_by(|left, right| {
        let runtime_order = |runtime: &ContainerRuntime| match runtime {
            ContainerRuntime::Docker => 0,
            ContainerRuntime::Podman => 1,
        };
        (runtime_order(&left.runtime), &left.container_id)
            .cmp(&(runtime_order(&right.runtime), &right.container_id))
    });
    Ok(consumers)
}

#[cfg(target_os = "linux")]
pub(crate) fn prepare_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<ManagedBackupVolumeRestoreLease> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    let operation_scope = target.shared_scope.as_deref().unwrap_or(&target.container);
    let _operation_locks = managed_container_operation_locks(&[operation_scope])?;
    with_container_volume_registry_lock(|| {
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        if !filesystem_is_btrfs(&root)? {
            bail!("direct app-volume restore requires a registered Btrfs root")
        }
        let source = restore_source_identity(target);
        if target.shared_scope.is_none() {
            let possible_shared = root
                .join(".homekhelper-shared")
                .join(&target.container)
                .join(&target.volume);
            match fs::symlink_metadata(&possible_shared) {
                Ok(_) => bail!(
                    "restore target also exists in the Compose shared-volume namespace; shared-volume restore requires a shared-scoped destination"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .context("inspect possible Compose shared-volume restore target");
                }
            }
        }
        let container_root = managed_backup_source_container_root(&root, &source)?;
        let volume_path = container_root.join(&target.volume);
        validate_existing_managed_subvolume(&volume_path, &container_root)?;
        ensure_no_nested_btrfs_subvolumes(&volume_path)?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        ensure_backup_snapshot_root(&restore_root)?;
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        if let Some(existing) = ledger.restores.get(restore_id) {
            if existing.target != *target {
                bail!("restore lease is already bound to a different volume target")
            }
            if existing.state != ManagedBackupVolumeRestoreState::Prepared {
                bail!("restore lease is already being published; resume or recover it first")
            }
            let current_target_uuid = btrfs_subvolume_uuid(&volume_path)?;
            if current_target_uuid != existing.original_uuid {
                bail!("restore target changed after staging was prepared")
            }
            let current_stage_uuid = btrfs_subvolume_uuid(&stage)?;
            if current_stage_uuid != existing.staging_uuid {
                bail!("restore staging subvolume no longer matches its durable lease")
            }
            return Ok(ManagedBackupVolumeRestoreLease {
                restore_id: restore_id.to_owned(),
                staging_path: stage,
            });
        }
        match fs::symlink_metadata(&stage) {
            Ok(_) => bail!("restore staging path exists without a matching durable lease"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect app-volume restore staging path"),
        }
        run_btrfs([
            "subvolume",
            "create",
            stage.to_str().context("restore staging path")?,
        ])?;
        let finalized = (|| -> Result<ManagedBackupVolumeRestoreLease> {
            validate_existing_managed_subvolume(&stage, &restore_root)?;
            grant_backup_restore_write_access(&stage)?;
            let consumers = discover_shared_volume_consumers(target, &volume_path)?;
            let record = ManagedBackupVolumeRestoreRecord {
                target: target.clone(),
                staging_uuid: btrfs_subvolume_uuid(&stage)?,
                original_uuid: btrfs_subvolume_uuid(&volume_path)?,
                state: ManagedBackupVolumeRestoreState::Prepared,
                was_running: false,
                consumers,
            };
            ledger.restores.insert(restore_id.to_owned(), record);
            write_managed_backup_volume_restore_ledger(&ledger)?;
            Ok(ManagedBackupVolumeRestoreLease {
                restore_id: restore_id.to_owned(),
                staging_path: stage.clone(),
            })
        })();
        if finalized.is_err() {
            let _ = delete_managed_subvolume(&stage);
        }
        finalized
    })
}

pub(crate) fn commit_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
    job_id: &str,
    version: &str,
    confirmation: &str,
) -> Result<()> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_confirmation(
        target,
        job_id,
        version,
        confirmation,
    )?;
    if target.shared_scope.is_some() {
        return advance_shared_backup_volume_restore(target, restore_id);
    }
    let _operation_lock = managed_container_operation_locks(&[target.container.as_str()])?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let record = ledger
            .restores
            .get(restore_id)
            .cloned()
            .context("managed app-volume restore lease does not exist")?;
        if record.target != *target {
            bail!("restore lease is bound to a different volume target")
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        validate_backup_snapshot_root(&restore_root)?;
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let container_root =
            managed_backup_source_container_root(&root, &restore_source_identity(target))?;
        let volume_path = container_root.join(&target.volume);
        if record.state == ManagedBackupVolumeRestoreState::Committed {
            if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid {
                bail!("committed restore target no longer matches its recorded subvolume UUID")
            }
            match fs::symlink_metadata(&previous) {
                Ok(_) => {
                    if btrfs_subvolume_uuid(&previous)? != record.original_uuid {
                        bail!("preserved app-volume UUID changed; refusing cleanup")
                    }
                    delete_managed_subvolume(&previous)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).context("inspect preserved app-volume before cleanup");
                }
            }
            return Ok(());
        }
        validate_existing_managed_subvolume(
            &container_root,
            container_root.parent().unwrap_or(&root),
        )?;
        let control = LinuxSnapshotContainerControl {
            runtime: target.runtime.clone(),
            container: &target.container,
            expected_runtime_id: None,
        };
        with_container_gracefully_stopped(&control, || {
            if control.is_running()? {
                bail!("runtime restarted the workload during volume restore publication")
            }
            let owner_metadata = match fs::symlink_metadata(&volume_path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::symlink_metadata(&previous)
                        .context("inspect preserved app-volume owner before restore publication")?
                }
                Err(error) => {
                    return Err(error)
                        .context("inspect app-volume owner before restore publication");
                }
            };
            if owner_metadata.file_type().is_symlink() || !owner_metadata.is_dir() {
                bail!("app-volume owner source is not a real directory")
            }
            let owner_uid = owner_metadata.uid();
            let owner_gid = owner_metadata.gid();
            match fs::symlink_metadata(&stage) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_dir() {
                        bail!("app-volume restore staging path is not a real directory")
                    }
                    ensure_no_nested_btrfs_subvolumes(&stage)?;
                    apply_restore_stage_owner(&stage, owner_uid, owner_gid)?;
                    revoke_backup_restore_write_access(&stage)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ensure_no_nested_btrfs_subvolumes(&volume_path)?;
                }
                Err(error) => {
                    return Err(error).context("inspect app-volume restore staging before publish");
                }
            }
            publish_managed_backup_volume_restore(
                &mut ledger,
                target,
                restore_id,
                &volume_path,
                &stage,
                &previous,
                &record,
            )
        })?;
        let final_uuid = btrfs_subvolume_uuid(&volume_path)?;
        if final_uuid != record.staging_uuid {
            bail!("published app-volume UUID does not match verified restore staging")
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn advance_shared_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<()> {
    let scope = target
        .shared_scope
        .as_deref()
        .context("shared-volume restore has no stack scope")?;
    let _operation_locks = managed_container_operation_locks(&[scope])?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let record = ledger
            .restores
            .get(restore_id)
            .cloned()
            .context("shared-volume restore transaction does not exist")?;
        if record.target != *target {
            bail!("shared-volume restore ID is bound to a different target")
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        validate_backup_snapshot_root(&restore_root)?;
        let source = restore_source_identity(target);
        let container_root = managed_backup_source_container_root(&root, &source)?;
        let volume_path = container_root.join(&target.volume);
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let current_uuid = managed_subvolume_uuid_if_present(&volume_path, &container_root)?;
        let previous_uuid = managed_subvolume_uuid_if_present(&previous, &restore_root)?;
        let stage_uuid = managed_subvolume_uuid_if_present(&stage, &restore_root)?;
        if current_uuid.is_some() {
            validate_existing_managed_subvolume(&volume_path, &container_root)?;
            ensure_no_nested_btrfs_subvolumes(&volume_path)?;
        } else if record.state != ManagedBackupVolumeRestoreState::Swapping
            || previous_uuid.as_deref() != Some(record.original_uuid.as_str())
        {
            bail!("shared-volume restore target is absent without a recoverable swap journal")
        }
        if stage_uuid
            .as_deref()
            .is_some_and(|uuid| uuid != record.staging_uuid)
        {
            bail!("shared-volume restore stage no longer matches its durable journal")
        }

        if record.state == ManagedBackupVolumeRestoreState::Committed {
            if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid {
                bail!("completed shared-volume restore target changed after finalization")
            }
            return Ok(());
        }
        if current_uuid.is_some() {
            verify_shared_restore_consumer_set(target, &volume_path, &record.consumers)?;
        }

        let mut volume_published = matches!(
            record.state,
            ManagedBackupVolumeRestoreState::RestartIncomplete
                | ManagedBackupVolumeRestoreState::Published
        ) || (record.state == ManagedBackupVolumeRestoreState::Swapping
            && current_uuid.as_deref() == Some(record.staging_uuid.as_str())
            && previous_uuid.as_deref() == Some(record.original_uuid.as_str()));
        if volume_published && record.state == ManagedBackupVolumeRestoreState::Swapping {
            if let Some(saved) = ledger.restores.get_mut(restore_id) {
                saved.state = ManagedBackupVolumeRestoreState::RestartIncomplete;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
            volume_published = true;
        }
        if volume_published {
            if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid
                || btrfs_subvolume_uuid(&previous)? != record.original_uuid
            {
                bail!("published shared-volume restore no longer matches its durable subvolumes")
            }
        } else {
            if record.state == ManagedBackupVolumeRestoreState::Prepared {
                if let Some(saved) = ledger.restores.get_mut(restore_id) {
                    saved.state = ManagedBackupVolumeRestoreState::Quiescing;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
            }

            for index in 0..record.consumers.len() {
                let consumer = ledger
                    .restores
                    .get(restore_id)
                    .and_then(|restore| restore.consumers.get(index))
                    .cloned()
                    .context("shared-volume restore consumer disappeared from its journal")?;
                if !consumer.was_running {
                    let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
                    verify_restore_consumer_identity(&consumer, &live)?;
                    if live.running {
                        bail!(
                            "a container originally stopped is now running; refusing shared-volume restore"
                        )
                    }
                    continue;
                }
                if consumer.state == ManagedBackupVolumeRestoreConsumerState::Stopped {
                    let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
                    verify_restore_consumer_identity(&consumer, &live)?;
                    if live.running {
                        bail!("a shared-volume consumer restarted during the restore transaction")
                    }
                    continue;
                }
                if consumer.state == ManagedBackupVolumeRestoreConsumerState::Started {
                    bail!(
                        "shared-volume restore already restarted a consumer; resume the pending restart"
                    )
                }
                if let Some(saved) = ledger
                    .restores
                    .get_mut(restore_id)
                    .and_then(|restore| restore.consumers.get_mut(index))
                {
                    saved.state = ManagedBackupVolumeRestoreConsumerState::StopIntent;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
                set_restore_consumer_running(&consumer, false)?;
                if let Some(saved) = ledger
                    .restores
                    .get_mut(restore_id)
                    .and_then(|restore| restore.consumers.get_mut(index))
                {
                    saved.state = ManagedBackupVolumeRestoreConsumerState::Stopped;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
            }

            verify_shared_restore_consumer_set(target, &volume_path, &record.consumers)?;
            for consumer in &record.consumers {
                let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
                verify_restore_consumer_identity(consumer, &live)?;
                if live.running {
                    bail!("a shared-volume consumer is still running before publication")
                }
            }

            let owner_path = if current_uuid.as_deref() == Some(record.original_uuid.as_str()) {
                &volume_path
            } else if previous_uuid.as_deref() == Some(record.original_uuid.as_str()) {
                &previous
            } else {
                bail!("shared-volume owner cannot be identified before restore publication")
            };
            let owner_metadata = fs::symlink_metadata(owner_path)
                .context("inspect shared-volume owner before restore publication")?;
            if owner_metadata.file_type().is_symlink() || !owner_metadata.is_dir() {
                bail!("shared app-volume owner source is not a real directory")
            }
            apply_restore_stage_owner(&stage, owner_metadata.uid(), owner_metadata.gid())?;
            revoke_backup_restore_write_access(&stage)?;
            if let Some(saved) = ledger.restores.get_mut(restore_id) {
                saved.state = ManagedBackupVolumeRestoreState::Swapping;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
            publish_managed_backup_volume_restore(
                &mut ledger,
                target,
                restore_id,
                &volume_path,
                &stage,
                &previous,
                &record,
            )?;
            if let Some(saved) = ledger.restores.get_mut(restore_id) {
                saved.state = ManagedBackupVolumeRestoreState::RestartIncomplete;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
        }

        for index in 0..record.consumers.len() {
            let consumer = ledger
                .restores
                .get(restore_id)
                .and_then(|restore| restore.consumers.get(index))
                .cloned()
                .context("shared-volume restore consumer disappeared from its journal")?;
            if !consumer.was_running {
                continue;
            }
            let live = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
            verify_restore_consumer_identity(&consumer, &live)?;
            if live.running {
                if let Some(saved) = ledger
                    .restores
                    .get_mut(restore_id)
                    .and_then(|restore| restore.consumers.get_mut(index))
                {
                    saved.state = ManagedBackupVolumeRestoreConsumerState::Started;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
                continue;
            }
            if let Some(saved) = ledger
                .restores
                .get_mut(restore_id)
                .and_then(|restore| restore.consumers.get_mut(index))
            {
                saved.state = ManagedBackupVolumeRestoreConsumerState::StartIntent;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
            if let Err(error) = set_restore_consumer_running(&consumer, true) {
                if let Some(saved) = ledger.restores.get_mut(restore_id) {
                    saved.state = ManagedBackupVolumeRestoreState::RestartIncomplete;
                }
                write_managed_backup_volume_restore_ledger(&ledger)?;
                return Err(error).context(format!(
                    "shared volume is published and its original is retained; resume restore {restore_id} to retry remaining consumers"
                ));
            }
            if let Some(saved) = ledger
                .restores
                .get_mut(restore_id)
                .and_then(|restore| restore.consumers.get_mut(index))
            {
                saved.state = ManagedBackupVolumeRestoreConsumerState::Started;
            }
            write_managed_backup_volume_restore_ledger(&ledger)?;
        }

        if let Some(saved) = ledger.restores.get_mut(restore_id) {
            saved.state = ManagedBackupVolumeRestoreState::Published;
        }
        write_managed_backup_volume_restore_ledger(&ledger)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_restore_consumer_identity(
    expected: &ManagedBackupVolumeRestoreConsumerRecord,
    live: &RestoreRuntimeInspect,
) -> Result<()> {
    if live.id != expected.container_id || live.name != expected.container_name {
        bail!("shared-volume consumer identity changed; refusing to operate on a replacement")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn verify_shared_restore_consumer_set(
    target: &ManagedBackupVolumeRestore,
    volume_path: &Path,
    expected: &[ManagedBackupVolumeRestoreConsumerRecord],
) -> Result<()> {
    let current = discover_shared_volume_consumers(target, volume_path)?;
    let key = |consumer: &ManagedBackupVolumeRestoreConsumerRecord| {
        (
            match &consumer.runtime {
                ContainerRuntime::Docker => 0,
                ContainerRuntime::Podman => 1,
            },
            consumer.container_id.clone(),
            consumer.container_name.clone(),
        )
    };
    let mut expected_keys = expected.iter().map(key).collect::<Vec<_>>();
    let mut current_keys = current.iter().map(key).collect::<Vec<_>>();
    expected_keys.sort_unstable();
    current_keys.sort_unstable();
    if expected_keys != current_keys {
        bail!("shared-volume consumer set changed during restore; refusing publication")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn set_restore_consumer_running(
    consumer: &ManagedBackupVolumeRestoreConsumerRecord,
    running: bool,
) -> Result<()> {
    let before = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
    verify_restore_consumer_identity(consumer, &before)?;
    if before.running == running {
        return Ok(());
    }
    let unit = container_supervision::unit_name(&consumer.container_name)?;
    let unit_loaded = container_supervision_unit_is_loaded(&unit)?;
    if unit_loaded {
        if running {
            systemd_container_action("start", &unit)?;
        } else {
            if !systemd_container_unit_is_active(&unit)? {
                bail!("shared-volume consumer is running while its supervisor unit is inactive")
            }
            systemd_container_action("stop", &unit)?;
        }
    } else {
        let binary = restore_runtime_binary(&consumer.runtime);
        let mut command = system_command(binary);
        if running {
            command.args(["start", &consumer.container_id]);
        } else {
            command.args(["stop", "--time", "120", &consumer.container_id]);
        }
        run_bounded_status(command, Duration::from_secs(if running { 45 } else { 130 }))
            .context("change shared-volume consumer runtime state")?;
    }
    let after = restore_runtime_inspect(&consumer.runtime, &consumer.container_id)?;
    verify_restore_consumer_identity(consumer, &after)?;
    if after.running != running {
        bail!("container runtime did not reach the requested shared-volume restore state")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn container_supervision_unit_is_loaded(unit: &str) -> Result<bool> {
    let output = system_command("/usr/bin/systemctl")
        .args(["show", "--property=LoadState", "--value", unit])
        .output()
        .context("inspect HomeKhelper supervisor unit")?;
    if !output.status.success() {
        bail!("could not inspect HomeKhelper supervisor unit")
    }
    match std::str::from_utf8(&output.stdout)
        .context("systemd returned non-UTF-8 supervisor state")?
        .trim()
    {
        "loaded" => Ok(true),
        "not-found" => Ok(false),
        state => bail!("HomeKhelper supervisor has unexpected load state {state:?}"),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn run_bounded_status(mut command: Command, timeout: Duration) -> Result<()> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .context("start container restore lifecycle command")?;
    let stdout = child
        .stdout
        .take()
        .context("capture runtime command stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("capture runtime command stderr")?;
    let out_capture = std::thread::spawn(move || drain_bounded(stdout, 4096));
    let err_capture = std::thread::spawn(move || drain_bounded(stderr, 4096));
    let status =
        wait_for_child_with_timeout(&mut child, timeout, "container restore lifecycle command")?;
    let out_capture = join_capture(out_capture, "container restore stdout")?;
    let err_capture = join_capture(err_capture, "container restore stderr")?;
    if out_capture.exceeded || err_capture.exceeded {
        bail!("container restore lifecycle command exceeded its output limit")
    }
    if !status.success() {
        let detail = String::from_utf8_lossy(&err_capture.bytes);
        bail!(
            "container restore lifecycle command failed: {}",
            detail.trim()
        )
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn resume_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<()> {
    if target.shared_scope.is_none() {
        bail!("only a coordinated shared-volume restore can be resumed")
    }
    if read_managed_backup_volume_restore_ledger()?
        .restores
        .get(restore_id)
        .is_some_and(|record| record.state == ManagedBackupVolumeRestoreState::Finalizing)
    {
        return finalize_managed_backup_volume_restore(target, restore_id);
    }
    advance_shared_backup_volume_restore(target, restore_id)
}

#[cfg(target_os = "linux")]
pub(crate) fn list_managed_backup_volume_restores() -> Result<Vec<ManagedBackupVolumeRestoreSummary>>
{
    let ledger = read_managed_backup_volume_restore_ledger()?;
    Ok(summarize_managed_backup_volume_restores(ledger))
}

#[cfg(target_os = "linux")]
pub(crate) fn summarize_managed_backup_volume_restores(
    ledger: ManagedBackupVolumeRestoreLedger,
) -> Vec<ManagedBackupVolumeRestoreSummary> {
    ledger
        .restores
        .into_iter()
        .filter(|(_, record)| {
            record.target.shared_scope.is_some()
                && record.state != ManagedBackupVolumeRestoreState::Committed
        })
        .map(|(restore_id, record)| ManagedBackupVolumeRestoreSummary {
            restore_id,
            target: record.target,
            state: match record.state {
                ManagedBackupVolumeRestoreState::Prepared => "prepared",
                ManagedBackupVolumeRestoreState::Quiescing => "quiescing",
                ManagedBackupVolumeRestoreState::Swapping => "swapping",
                ManagedBackupVolumeRestoreState::Published => "published",
                ManagedBackupVolumeRestoreState::Finalizing => "finalizing",
                ManagedBackupVolumeRestoreState::RestartIncomplete => "restart_incomplete",
                ManagedBackupVolumeRestoreState::Committed => "committed",
            }
            .to_owned(),
            consumers: record
                .consumers
                .into_iter()
                .map(|consumer| ManagedBackupVolumeRestoreConsumer {
                    runtime: consumer.runtime,
                    container_id: consumer.container_id,
                    container_name: consumer.container_name,
                    was_running: consumer.was_running,
                    state: match consumer.state {
                        ManagedBackupVolumeRestoreConsumerState::PendingStop => "pending_stop",
                        ManagedBackupVolumeRestoreConsumerState::StopIntent => "stop_intent",
                        ManagedBackupVolumeRestoreConsumerState::Stopped => "stopped",
                        ManagedBackupVolumeRestoreConsumerState::StartIntent => "start_intent",
                        ManagedBackupVolumeRestoreConsumerState::Started => "started",
                        ManagedBackupVolumeRestoreConsumerState::UnchangedStopped => {
                            "unchanged_stopped"
                        }
                    }
                    .to_owned(),
                })
                .collect(),
        })
        .collect()
}

pub(crate) fn finalize_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<()> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    let _operation_locks = target
        .shared_scope
        .as_deref()
        .map(managed_container_operation_lock)
        .transpose()?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let record = ledger
            .restores
            .get(restore_id)
            .cloned()
            .context("managed app-volume restore lease does not exist")?;
        if record.target != *target {
            bail!("restore lease is bound to a different volume target")
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let container_root =
            managed_backup_source_container_root(&root, &restore_source_identity(target))?;
        let volume_path = container_root.join(&target.volume);
        if btrfs_subvolume_uuid(&volume_path)? != record.staging_uuid {
            bail!("published app-volume no longer matches its durable restore lease")
        }
        if target.shared_scope.is_some()
            && record.state == ManagedBackupVolumeRestoreState::Finalizing
            && matches!(fs::symlink_metadata(&previous), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            if let Some(committed) = ledger.restores.get_mut(restore_id) {
                committed.state = ManagedBackupVolumeRestoreState::Committed;
            }
            return write_managed_backup_volume_restore_ledger(&ledger)
                .context("complete restore journal after original volume was already removed");
        }
        if target.shared_scope.is_some() {
            if !matches!(
                record.state,
                ManagedBackupVolumeRestoreState::Published
                    | ManagedBackupVolumeRestoreState::Finalizing
                    | ManagedBackupVolumeRestoreState::Committed
            ) {
                bail!("shared-volume restore has not restarted every original consumer")
            }
            for consumer in &record.consumers {
                if consumer.was_running
                    && consumer.state != ManagedBackupVolumeRestoreConsumerState::Started
                {
                    bail!("shared-volume restore still has a consumer that needs recovery")
                }
            }
        }
        if record.state != ManagedBackupVolumeRestoreState::Committed {
            if btrfs_subvolume_uuid(&previous)? != record.original_uuid {
                bail!("preserved original app-volume no longer matches its restore lease")
            }
            if target.shared_scope.is_some() {
                with_shared_restore_consumers_running(
                    &record.consumers,
                    |consumer| restore_runtime_inspect(&consumer.runtime, &consumer.container_id),
                    || Ok(()),
                )?;
            }
            if let Some(committed) = ledger.restores.get_mut(restore_id) {
                committed.state = if target.shared_scope.is_some() {
                    ManagedBackupVolumeRestoreState::Finalizing
                } else {
                    ManagedBackupVolumeRestoreState::Committed
                };
            }
            write_managed_backup_volume_restore_ledger(&ledger).context(
                "record durable restore-finalization intent before deleting the original volume",
            )?;
        }
        match fs::symlink_metadata(&previous) {
            Ok(_) => {
                let delete_previous = || {
                    if btrfs_subvolume_uuid(&previous)? != record.original_uuid {
                        bail!("preserved original volume changed; refusing final cleanup")
                    }
                    delete_managed_subvolume(&previous)
                };
                if target.shared_scope.is_some() {
                    with_shared_restore_consumers_running(
                        &record.consumers,
                        |consumer| {
                            restore_runtime_inspect(&consumer.runtime, &consumer.container_id)
                        },
                        delete_previous,
                    )?;
                } else {
                    delete_previous()?;
                }
                if target.shared_scope.is_some() {
                    if let Some(committed) = ledger.restores.get_mut(restore_id) {
                        committed.state = ManagedBackupVolumeRestoreState::Committed;
                    }
                    write_managed_backup_volume_restore_ledger(&ledger)
                        .context("record completed shared-volume restore finalization")?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if target.shared_scope.is_some()
                    && record.state == ManagedBackupVolumeRestoreState::Finalizing
                {
                    if let Some(committed) = ledger.restores.get_mut(restore_id) {
                        committed.state = ManagedBackupVolumeRestoreState::Committed;
                    }
                    write_managed_backup_volume_restore_ledger(&ledger)
                        .context("complete restore journal after original volume was removed")?;
                }
            }
            Err(error) => {
                return Err(error).context("inspect preserved app-volume before final cleanup");
            }
        }
        Ok(())
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn with_shared_restore_consumers_running<I, D>(
    consumers: &[ManagedBackupVolumeRestoreConsumerRecord],
    mut inspect: I,
    after_check: D,
) -> Result<()>
where
    I: FnMut(&ManagedBackupVolumeRestoreConsumerRecord) -> Result<RestoreRuntimeInspect>,
    D: FnOnce() -> Result<()>,
{
    for consumer in consumers.iter().filter(|consumer| consumer.was_running) {
        if consumer.state != ManagedBackupVolumeRestoreConsumerState::Started {
            bail!("shared-volume restore still has a consumer that needs recovery")
        }
        let live = inspect(consumer)?;
        verify_restore_consumer_identity(consumer, &live)?;
        if !live.running {
            bail!("a shared-volume consumer stopped before the original volume could be deleted")
        }
    }
    after_check()
}

pub(crate) fn publish_managed_backup_volume_restore(
    ledger: &mut ManagedBackupVolumeRestoreLedger,
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
    volume_path: &Path,
    stage: &Path,
    previous: &Path,
    record: &ManagedBackupVolumeRestoreRecord,
) -> Result<()> {
    let root = volume_path
        .parent()
        .context("managed app-volume has no parent")?;
    let current = managed_subvolume_uuid_if_present(volume_path, root)?;
    let previous_uuid =
        managed_subvolume_uuid_if_present(previous, previous.parent().unwrap_or(root))?;
    let stage_uuid = managed_subvolume_uuid_if_present(stage, stage.parent().unwrap_or(root))?;
    if current.as_deref() == Some(record.staging_uuid.as_str()) {
        if previous_uuid.as_deref() != Some(record.original_uuid.as_str()) {
            bail!("published restore has no matching preserved original subvolume")
        }
        if let Some(saved) = ledger.restores.get_mut(restore_id) {
            saved.state = ManagedBackupVolumeRestoreState::Published;
        }
        return write_managed_backup_volume_restore_ledger(ledger);
    }
    if stage_uuid.as_deref() != Some(record.staging_uuid.as_str()) {
        bail!("restore staging UUID does not match its durable lease")
    }
    match (current.as_deref(), previous_uuid.as_deref()) {
        (Some(current), None) if current == record.original_uuid => {}
        (None, Some(previous)) if previous == record.original_uuid => {}
        _ => bail!("restore target and rollback subvolume do not match the durable journal"),
    }
    if let Some(saved) = ledger.restores.get_mut(restore_id) {
        saved.state = ManagedBackupVolumeRestoreState::Swapping;
    }
    write_managed_backup_volume_restore_ledger(ledger)?;
    if current.as_deref() == Some(record.original_uuid.as_str()) {
        fs::rename(volume_path, previous).context("preserve original app-volume subvolume")?;
        sync_directory(volume_path.parent().context("app-volume has no parent")?)?;
        sync_directory(
            previous
                .parent()
                .context("restore transaction has no parent")?,
        )?;
    }
    let rename_new = fs::rename(stage, volume_path).context("publish verified app-volume restore");
    if let Err(error) = rename_new {
        let rollback = (|| -> Result<()> {
            fs::rename(previous, volume_path)
                .context("roll back original app-volume subvolume after publication failure")?;
            sync_directory(volume_path.parent().context("app-volume has no parent")?)?;
            sync_directory(
                previous
                    .parent()
                    .context("restore transaction has no parent")?,
            )?;
            Ok(())
        })();
        return match rollback {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(error).context(format!(
                "original app-volume rollback also failed and needs recovery: {rollback_error:#}"
            )),
        };
    }
    sync_directory(volume_path.parent().context("app-volume has no parent")?)?;
    if btrfs_subvolume_uuid(volume_path)? != record.staging_uuid {
        bail!("published app-volume does not match the verified staging UUID")
    }
    if let Some(saved) = ledger.restores.get_mut(restore_id) {
        saved.state = ManagedBackupVolumeRestoreState::Published;
    }
    write_managed_backup_volume_restore_ledger(ledger)?;
    let _ = target;
    Ok(())
}

pub(crate) fn abort_managed_backup_volume_restore(
    target: &ManagedBackupVolumeRestore,
    restore_id: &str,
) -> Result<bool> {
    homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
    homekhelper_privileged::validate_managed_backup_volume_restore_target(target)?;
    let operation_ids =
        managed_volume_operation_ids(&target.container, target.shared_scope.as_deref());
    let _operation_locks = managed_container_operation_locks(&operation_ids)?;
    with_container_volume_registry_lock(|| {
        let mut ledger = read_managed_backup_volume_restore_ledger()?;
        let Some(record) = ledger.restores.get(restore_id).cloned() else {
            return Ok(true);
        };
        if record.target != *target {
            bail!("restore lease is bound to a different volume target")
        }
        if record.state == ManagedBackupVolumeRestoreState::Committed {
            bail!("committed app-volume restore cannot be aborted")
        }
        if target.shared_scope.is_some()
            && record.state != ManagedBackupVolumeRestoreState::Prepared
        {
            bail!(
                "shared-volume restore has started quiescing consumers; use resume recovery instead of abort"
            )
        }
        let root = managed_volume_root(Some(&target.storage_root_id))?;
        let restore_root = managed_backup_snapshot_root(&target.storage_root_id, &root)?;
        let stage = restore_root.join(format!("restore-{restore_id}"));
        let previous = restore_root.join(format!("restore-{restore_id}.previous"));
        let source = restore_source_identity(target);
        let container_root = managed_backup_source_container_root(&root, &source)?;
        let volume_path = container_root.join(&target.volume);
        let current = managed_subvolume_uuid_if_present(&volume_path, &container_root)?;
        let old = managed_subvolume_uuid_if_present(&previous, &restore_root)?;
        let staged = managed_subvolume_uuid_if_present(&stage, &restore_root)?;
        if current.as_deref() == Some(record.staging_uuid.as_str()) {
            if old.as_deref() != Some(record.original_uuid.as_str()) {
                bail!("published restore has no matching original subvolume to roll back")
            }
            let control = LinuxSnapshotContainerControl {
                runtime: target.runtime.clone(),
                container: &target.container,
                expected_runtime_id: None,
            };
            with_container_gracefully_stopped(&control, || {
                fs::rename(&volume_path, &stage).context("stage restored volume for rollback")?;
                fs::rename(&previous, &volume_path).context("restore original app-volume")?;
                sync_directory(container_root.as_path())?;
                sync_directory(restore_root.as_path())?;
                Ok(())
            })?;
        } else if current.as_deref() != Some(record.original_uuid.as_str()) && current.is_some() {
            bail!("app-volume changed during restore recovery; refusing rollback")
        }
        if old.as_deref() == Some(record.original_uuid.as_str()) && volume_path.exists() {
            bail!("original app-volume exists at both live and rollback paths")
        }
        if staged
            .as_deref()
            .is_some_and(|uuid| uuid != record.staging_uuid.as_str())
        {
            bail!("restore staging path no longer matches its durable lease")
        }
        if staged.is_some() {
            delete_managed_subvolume(&stage)?;
        }
        if old.as_deref() == Some(record.original_uuid.as_str()) {
            if !volume_path.exists() {
                fs::rename(&previous, &volume_path).context("recover original app-volume")?;
            } else {
                delete_managed_subvolume(&previous)?;
            }
        }
        ledger.restores.remove(restore_id);
        write_managed_backup_volume_restore_ledger(&ledger)?;
        Ok(false)
    })
}

pub(crate) fn restore_source_identity(
    target: &ManagedBackupVolumeRestore,
) -> ManagedBackupVolumeSource {
    ManagedBackupVolumeSource {
        storage_root_id: target.storage_root_id.clone(),
        shared_scope: target.shared_scope.clone(),
        app_id: target.container.clone(),
        volume_id: target.volume.clone(),
        quiesce_runtime: Some(target.runtime.clone()),
    }
}

pub(crate) fn apply_restore_stage_owner(
    stage: &Path,
    owner_uid: u32,
    owner_gid: u32,
) -> Result<()> {
    let metadata = fs::symlink_metadata(stage).context("inspect restore staging subvolume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("restore staging path is not a real directory")
    }
    ensure_restore_tree_has_no_links_or_special_files(stage)?;
    let owner = format!("{owner_uid}:{owner_gid}");
    let status = system_command("/usr/bin/chown")
        .args(["--recursive", "--no-dereference", "--", &owner])
        .arg(stage)
        .status()
        .context("assign restored files to the existing app-volume owner")?;
    if !status.success() {
        bail!("could not apply the existing app-volume owner to restored data")
    }
    let updated = fs::symlink_metadata(stage)?;
    if updated.uid() != owner_uid || updated.gid() != owner_gid {
        bail!("restored app-volume root owner could not be verified")
    }
    Ok(())
}

pub(crate) fn ensure_restore_tree_has_no_links_or_special_files(path: &Path) -> Result<()> {
    for entry in fs::read_dir(path).context("read staged app-volume restore")? {
        let entry = entry.context("read staged app-volume restore entry")?;
        let child = entry.path();
        let metadata =
            fs::symlink_metadata(&child).context("inspect staged app-volume restore entry")?;
        if metadata.file_type().is_symlink() {
            bail!("staged app-volume restore contains a symbolic link")
        }
        if metadata.is_dir() {
            ensure_restore_tree_has_no_links_or_special_files(&child)?;
        } else if !metadata.is_file() {
            bail!("staged app-volume restore contains a special file")
        }
    }
    Ok(())
}

pub(crate) fn read_managed_backup_volume_restore_ledger() -> Result<ManagedBackupVolumeRestoreLedger>
{
    let path = Path::new(MANAGED_BACKUP_VOLUME_RESTORES_FILE);
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ManagedBackupVolumeRestoreLedger {
                version: 1,
                restores: BTreeMap::new(),
            });
        }
        Err(error) => return Err(error).context("read managed backup volume restore ledger"),
    };
    let metadata = file
        .metadata()
        .context("inspect managed backup volume restore ledger")?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        bail!("managed backup volume restore ledger has unsafe ownership or permissions")
    }
    if metadata.len() > 1024 * 1024 {
        bail!("managed backup volume restore ledger exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .context("read managed backup volume restore ledger contents")?;
    let ledger: ManagedBackupVolumeRestoreLedger =
        serde_json::from_slice(&bytes).context("decode managed backup volume restore ledger")?;
    if ledger.version != 1 || ledger.restores.len() > 4096 {
        bail!("managed backup volume restore ledger version or size is invalid")
    }
    for (restore_id, record) in &ledger.restores {
        homekhelper_privileged::validate_managed_backup_snapshot_lease_id(restore_id)?;
        homekhelper_privileged::validate_managed_backup_volume_restore_target(&record.target)?;
        uuid::Uuid::parse_str(&record.staging_uuid).context("restore staging UUID is invalid")?;
        uuid::Uuid::parse_str(&record.original_uuid).context("restore original UUID is invalid")?;
        if record.consumers.len() > 1024
            || (record.target.shared_scope.is_none() && !record.consumers.is_empty())
        {
            bail!("managed backup volume restore consumer inventory is invalid")
        }
        let mut consumer_keys = BTreeSet::new();
        for consumer in &record.consumers {
            if !restore_runtime_id_is_valid(&consumer.container_id)
                || !valid_restore_container_name(&consumer.container_name)
                || (!consumer.was_running
                    && consumer.state != ManagedBackupVolumeRestoreConsumerState::UnchangedStopped)
                || (consumer.was_running
                    && consumer.state == ManagedBackupVolumeRestoreConsumerState::UnchangedStopped)
            {
                bail!("managed backup volume restore consumer identity or state is invalid")
            }
            let runtime = match &consumer.runtime {
                ContainerRuntime::Docker => "docker",
                ContainerRuntime::Podman => "podman",
            };
            if !consumer_keys.insert((runtime, consumer.container_id.as_str())) {
                bail!("managed backup volume restore ledger repeats a consumer identity")
            }
        }
    }
    Ok(ledger)
}

pub(crate) fn write_managed_backup_volume_restore_ledger(
    ledger: &ManagedBackupVolumeRestoreLedger,
) -> Result<()> {
    if ledger.version != 1 || ledger.restores.len() > 4096 {
        bail!("managed backup volume restore ledger version or size is invalid")
    }
    write_root_owned_atomic(
        Path::new(MANAGED_BACKUP_VOLUME_RESTORES_FILE),
        &serde_json::to_vec(ledger)?,
        0o600,
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn grant_backup_restore_write_access(stage: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args([
            "-R",
            "-m",
            "u:homekhelper:rwX",
            "-m",
            "d:u:homekhelper:rwX",
            "--",
        ])
        .arg(stage)
        .status()
        .context("grant daemon access to the exact managed restore staging subvolume")?;
    if !status.success() {
        bail!("could not grant daemon access to managed restore staging subvolume")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn revoke_backup_restore_write_access(stage: &Path) -> Result<()> {
    let status = system_command("/usr/bin/setfacl")
        .args(["-R", "-b", "--"])
        .arg(stage)
        .status()
        .context("remove temporary daemon ACLs from app-volume restore staging")?;
    if !status.success() {
        bail!("could not remove temporary daemon ACLs from app-volume restore staging")
    }
    Ok(())
}
