//! Operations.

use super::*;

pub(crate) fn is_backup_version_name(value: &str) -> bool {
    value.len() == 20 && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Delete only completed, direct child version directories produced by this provider. A symbolic
/// link or unexpected file under a version name is a fail-closed error rather than a deletion.
pub(crate) fn apply_retention(destination: &Path, keep_versions: u32) -> Result<u64> {
    let destination = fs::canonicalize(destination).context("resolve backup destination")?;
    let mut versions = Vec::new();
    for entry in fs::read_dir(&destination)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_backup_version_name(&name) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("backup version path is not a regular directory")
        }
        let path = entry.path();
        let canonical = fs::canonicalize(&path).context("resolve backup version for retention")?;
        if canonical.parent() != Some(destination.as_path()) {
            bail!("backup retention target escapes destination")
        }
        // Verify every candidate before deleting anything. A structurally valid manifest can
        // still describe missing, changed, or corrupt payload files; pruning older versions in
        // that state could remove the only restorable copy while keeping a damaged newest one.
        verify_backup(&canonical)
            .with_context(|| format!("refuse retention of unverified backup version {name}"))?;
        versions.push((name, canonical));
    }
    versions.sort_by(|left, right| right.0.cmp(&left.0));
    let mut removed = 0;
    for (_, path) in versions.into_iter().skip(keep_versions as usize) {
        fs::remove_dir_all(&path).context("remove expired backup version")?;
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
pub(crate) fn run_local_backup(
    source_root: PathBuf,
    backup_root: PathBuf,
    job: BackupJob,
) -> Result<serde_json::Value> {
    run_local_backup_with_files(source_root, None, backup_root, job)
}

#[cfg(test)]
pub(crate) fn run_local_backup_with_files(
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    backup_root: PathBuf,
    job: BackupJob,
) -> Result<serde_json::Value> {
    let source = resolve_managed_source(
        &source_root,
        files_root.as_deref(),
        &job.source,
        "backup source",
    )?;
    run_local_backup_from_source(source, backup_root, job)
}

pub(crate) fn run_local_backup_from_source(
    source: PathBuf,
    backup_root: PathBuf,
    job: BackupJob,
) -> Result<serde_json::Value> {
    if !job.enabled {
        bail!("backup job is disabled")
    }
    let destination = destination_root(&backup_root, &job.destination)?;
    if source.starts_with(&destination) || destination.starts_with(&source) {
        bail!("backup source and destination must not contain one another")
    }
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?
        .as_nanos();
    let version = format!("{timestamp:020}");
    let staging = destination.join(format!(".{version}.staging"));
    let final_destination = destination.join(&version);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("backup destination is not a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&destination).context("create backup destination directory")?;
            if let Some(parent) = destination.parent() {
                sync_directory(parent).context("synchronize new backup destination entry")?;
            }
        }
        Err(error) => return Err(error).context("inspect backup destination directory"),
    }
    if fs::symlink_metadata(&final_destination).is_ok() || fs::symlink_metadata(&staging).is_ok() {
        bail!("backup version collision")
    }
    // Create the staging directory atomically so a dangling symlink planted at this path cannot
    // redirect the backup outside its configured destination.
    create_private_directory(&staging).context("create backup staging directory")?;
    let staged_files = (|| -> Result<u64> {
        let mut manifest_files = Vec::new();
        let files = copy_tree(&source, &staging, Path::new(""), &mut manifest_files, false)?;
        manifest_files.sort_by(|left, right| left.path.cmp(&right.path));
        let directories = manifest_directories(&staging)?;
        let manifest = BackupManifest {
            schema_version: BACKUP_MANIFEST_VERSION,
            files: manifest_files,
            directories: Some(directories),
        };
        let manifest_bytes = serialize_bounded_backup_manifest(&manifest)?;
        let manifest_path = staging.join(BACKUP_MANIFEST);
        let manifest_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&manifest_path)
            .context("create backup integrity manifest")?;
        let mut manifest_file = manifest_file;
        manifest_file
            .write_all(&manifest_bytes)
            .context("write backup integrity manifest")?;
        manifest_file
            .sync_all()
            .context("sync backup integrity manifest")?;
        sync_and_publish_backup_with(
            &staging,
            &final_destination,
            &mut |entry| {
                fs::File::open(entry)
                    .with_context(|| format!("open staged backup entry {}", entry.display()))?
                    .sync_all()
                    .with_context(|| format!("synchronize staged backup entry {}", entry.display()))
            },
            &mut sync_directory,
        )?;
        Ok(files)
    })();
    let files = match staged_files {
        Ok(files) => files,
        Err(error) => match cleanup_backup_staging(&destination, &staging) {
            Ok(()) => return Err(error),
            Err(cleanup_error) => {
                return Err(error.context(format!(
                    "backup staging cleanup failed; partial data remains at {}: {cleanup_error}",
                    staging.display()
                )));
            }
        },
    };
    let removed_versions = match job.keep_versions {
        Some(keep_versions) => apply_retention(&destination, keep_versions)?,
        None => 0,
    };
    Ok(serde_json::json!({
        "job_id": job.id,
        "version": version,
        "files": files,
        "removed_versions": removed_versions,
    }))
}

/// Remove only the direct, real staging directory created for this backup attempt. A replaced
/// symlink or path that has moved outside the managed destination is left untouched and reported.
pub(crate) fn cleanup_backup_staging(destination: &Path, staging: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(staging) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect failed backup staging directory"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("failed backup staging path is not a real directory")
    }
    let destination = fs::canonicalize(destination).context("resolve backup destination")?;
    let staging = fs::canonicalize(staging).context("resolve failed backup staging directory")?;
    if staging.parent() != Some(destination.as_path()) {
        bail!("failed backup staging directory escaped its managed destination")
    }
    fs::remove_dir_all(staging).context("remove failed backup staging directory")
}

#[cfg(test)]
pub(crate) fn restore_local_backup(
    source_root: PathBuf,
    backup_root: PathBuf,
    job: BackupJob,
    version: &str,
    destination: &str,
) -> Result<serde_json::Value> {
    restore_local_backup_with_files(source_root, None, backup_root, job, version, destination)
}

#[cfg(test)]
pub(crate) fn restore_local_backup_with_files(
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    backup_root: PathBuf,
    job: BackupJob,
    version: &str,
    destination: &str,
) -> Result<serde_json::Value> {
    restore_local_backup_with_authorized_resources(
        source_root,
        files_root,
        backup_root,
        job,
        version,
        destination,
        None,
    )
}

#[cfg(test)]
pub(crate) fn restore_local_backup_with_authorized_resources(
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    backup_root: PathBuf,
    job: BackupJob,
    version: &str,
    destination: &str,
    authorized_resources: Option<&[String]>,
) -> Result<serde_json::Value> {
    let prepared = prepare_local_backup_restore(
        source_root,
        files_root,
        backup_root,
        job,
        version,
        destination,
        authorized_resources,
    )?;
    publish_prepared_local_restore(prepared)
}

pub(crate) struct PreparedLocalRestore {
    pub(crate) parent: PathBuf,
    pub(crate) staging: PathBuf,
    pub(crate) target: PathBuf,
    pub(crate) restore_id: String,
    pub(crate) job_id: String,
    pub(crate) version: String,
    pub(crate) destination: String,
    pub(crate) files: u64,
}

pub(crate) fn prepare_local_backup_restore(
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    backup_root: PathBuf,
    job: BackupJob,
    version: &str,
    destination: &str,
    authorized_resources: Option<&[String]>,
) -> Result<PreparedLocalRestore> {
    let backup = backup_version_directory(&backup_root, &job, version)?;
    let manifest = verify_backup(&backup).context("verify backup before restore")?;
    let expected_directories = restore_manifest_directories(&backup, &manifest)?;
    if let Some(authorized_resources) = authorized_resources
        && restore_acl_resources_for_manifest(destination, &backup, &manifest)?
            != authorized_resources
    {
        bail!("backup manifest changed after file.write authorization")
    }
    let target = restore_target_with_files(&source_root, files_root.as_deref(), destination)?;
    let parent = target
        .parent()
        .context("restore destination has no parent")?;
    let restore_id = Uuid::new_v4().simple().to_string();
    let staging_name = restore_staging_name(&restore_id)?;
    let staging = parent.join(&staging_name);
    match fs::symlink_metadata(&staging) {
        Ok(_) => bail!("restore staging collision"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect restore staging path"),
    }
    let receipt = RestoreStagingReceipt {
        schema_version: RESTORE_STAGING_SCHEMA,
        restore_id: restore_id.clone(),
        job_id: job.id.clone(),
        version: version.to_owned(),
        destination: destination.to_owned(),
        staging_name,
        manifest_sha256: restore_manifest_digest(&manifest)?,
    };
    create_restore_staging_receipt(parent, &receipt)
        .with_context(|| format!("record recoverable restore attempt {restore_id}"))?;
    if let Err(error) = create_private_directory(&staging) {
        let _ = remove_restore_staging_receipt(parent, &restore_id);
        return Err(error).context("create private restore staging directory");
    }
    let staged_restore = (|| -> Result<PreparedLocalRestore> {
        let mut ignored_manifest = Vec::new();
        let files = copy_tree(
            &backup,
            &staging,
            Path::new(""),
            &mut ignored_manifest,
            true,
        )?;
        if manifest_directories(&staging)? != expected_directories {
            bail!("restore staging directories changed during backup copy")
        }
        verify_payload(&staging, &manifest).context("verify staged restore before publish")?;
        sync_regular_tree_with(&staging, &mut |entry| {
            fs::File::open(entry)
                .with_context(|| {
                    format!(
                        "open restored backup entry {} for synchronization",
                        entry.display()
                    )
                })?
                .sync_all()
                .with_context(|| format!("synchronize restored backup entry {}", entry.display()))
        })
        .context("synchronize verified restore staging before ACL recheck")?;
        Ok(PreparedLocalRestore {
            parent: parent.to_path_buf(),
            staging: staging.clone(),
            target: target.clone(),
            restore_id: restore_id.clone(),
            job_id: job.id.clone(),
            version: version.to_owned(),
            destination: destination.to_owned(),
            files,
        })
    })();
    match staged_restore {
        Ok(prepared) => Ok(prepared),
        Err(error) => cleanup_failed_local_restore(parent, &staging, &target, &restore_id, error),
    }
}

pub(crate) fn publish_prepared_local_restore(
    prepared: PreparedLocalRestore,
) -> Result<serde_json::Value> {
    if let Err(error) = publish_no_replace(&prepared.staging, &prepared.target)
        .context("publish restored backup without replacement")
    {
        return cleanup_failed_local_restore(
            &prepared.parent,
            &prepared.staging,
            &prepared.target,
            &prepared.restore_id,
            error,
        );
    }
    sync_directory(&prepared.parent).context(format!(
        "restore was published, but its parent could not be synchronized; ownership receipt {} retained",
        prepared.restore_id
    ))?;
    remove_restore_staging_receipt(&prepared.parent, &prepared.restore_id).context(format!(
        "restore was published, but ownership receipt {} could not be cleared",
        prepared.restore_id
    ))?;
    Ok(serde_json::json!({
        "job_id": prepared.job_id,
        "version": prepared.version,
        "destination": prepared.destination,
        "files": prepared.files,
        "restore_id": prepared.restore_id,
    }))
}

pub(crate) fn cleanup_failed_local_restore<T>(
    parent: &Path,
    staging: &Path,
    target: &Path,
    restore_id: &str,
    error: anyhow::Error,
) -> Result<T> {
    let staging_exists = match fs::symlink_metadata(staging) {
        Ok(_) => true,
        Err(metadata_error) if metadata_error.kind() == std::io::ErrorKind::NotFound => false,
        Err(metadata_error) => {
            return Err(error.context(format!(
                "inspect restore state after failure; ownership receipt {restore_id} retained: {metadata_error}"
            )));
        }
    };
    if staging_exists {
        cleanup_backup_staging(parent, staging).context(format!(
            "restore failed; ownership receipt {restore_id} retained because staging cleanup failed"
        ))?;
        remove_restore_staging_receipt(parent, restore_id).context(format!(
            "restore staging was removed but ownership receipt {restore_id} could not be cleared"
        ))?;
        return Err(error);
    }
    if fs::symlink_metadata(target).is_ok() {
        return Err(error.context(format!(
            "restore destination may already be published; ownership receipt {restore_id} retained for recovery"
        )));
    }
    Err(error.context(format!(
        "restore staging disappeared before publication; ownership receipt {restore_id} retained for inspection"
    )))
}

pub(crate) fn discard_prepared_local_restore(prepared: PreparedLocalRestore) -> Result<()> {
    cleanup_backup_staging(&prepared.parent, &prepared.staging).context(format!(
        "authorization was revoked; restore staging {} could not be removed",
        prepared.restore_id
    ))?;
    remove_restore_staging_receipt(&prepared.parent, &prepared.restore_id).context(format!(
        "restore staging was removed after authorization was revoked, but receipt {} could not be cleared",
        prepared.restore_id
    ))
}
