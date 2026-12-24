//! Staging.

use super::*;

pub(crate) fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn validate_relative_path(value: &str, label: &str) -> Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 512
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("{label} must be a portable relative path")
    }
    Ok(())
}

pub(crate) fn canonical_child(root: &Path, relative: &str, label: &str) -> Result<PathBuf> {
    validate_relative_path(relative, label)?;
    let root = fs::canonicalize(root).with_context(|| format!("resolve {label} root"))?;
    let child =
        fs::canonicalize(root.join(relative)).with_context(|| format!("resolve {label}"))?;
    if !child.starts_with(&root) {
        bail!("{label} escapes its managed root")
    }
    Ok(child)
}

pub(crate) fn resolve_managed_source(
    data_root: &Path,
    files_root: Option<&Path>,
    relative: &str,
    label: &str,
) -> Result<PathBuf> {
    if relative == "files" {
        bail!("a path below files/ is required")
    }
    if let Some(relative) = relative.strip_prefix("files/") {
        return canonical_child(
            files_root.context("managed files backup root is unavailable")?,
            relative,
            label,
        );
    }
    canonical_child(data_root, relative, label)
}

pub(crate) fn destination_root(root: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative, "backup destination")?;
    fs::create_dir_all(root).context("create managed backup root")?;
    let root = fs::canonicalize(root).context("resolve managed backup root")?;
    let destination = root.join(relative);
    if destination.exists() {
        let destination = fs::canonicalize(&destination).context("resolve backup destination")?;
        if !destination.starts_with(&root) {
            bail!("backup destination escapes its managed root")
        }
        return Ok(destination);
    }
    let parent = destination
        .parent()
        .context("backup destination has no parent")?;
    let parent = fs::canonicalize(parent).context("resolve backup destination parent")?;
    if !parent.starts_with(&root) {
        bail!("backup destination escapes its managed root")
    }
    Ok(destination)
}

pub(crate) fn backup_version_directory(
    backup_root: &Path,
    job: &BackupJob,
    version: &str,
) -> Result<PathBuf> {
    if !is_backup_version_name(version) {
        bail!("backup version id is invalid")
    }
    let destination = destination_root(backup_root, &job.destination)?;
    let version_path = destination.join(version);
    let metadata = fs::symlink_metadata(&version_path).context("inspect backup version")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("backup version is not a regular directory")
    }
    let canonical = fs::canonicalize(&version_path).context("resolve backup version")?;
    let destination = fs::canonicalize(&destination).context("resolve backup destination")?;
    if canonical.parent() != Some(destination.as_path()) {
        bail!("backup version escapes its managed destination")
    }
    Ok(canonical)
}

pub(crate) fn list_versions(backup_root: &Path, job: &BackupJob) -> Result<Vec<BackupVersion>> {
    let destination = destination_root(backup_root, &job.destination)?;
    let mut versions = Vec::new();
    for entry in fs::read_dir(destination)? {
        let entry = entry?;
        let version = entry.file_name().to_string_lossy().into_owned();
        if !is_backup_version_name(&version) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("backup version path is not a regular directory")
        }
        versions.push(BackupVersion { version });
    }
    versions.sort_by(|left, right| right.version.cmp(&left.version));
    Ok(versions)
}

pub(crate) fn list_backup_contents(
    backup_root: &Path,
    job: &BackupJob,
    version: &str,
    prefix: &str,
    offset: usize,
    limit: usize,
) -> Result<serde_json::Value> {
    if limit == 0 || limit > MAX_BACKUP_CONTENT_PAGE_SIZE {
        bail!("backup content page size is outside the allowed limit")
    }
    if !prefix.is_empty() {
        validate_manifest_relative_path(prefix, "backup content path")?;
    }
    let backup = backup_version_directory(backup_root, job, version)?;
    let manifest = read_backup_manifest(&backup)?;
    validate_backup_manifest(&manifest)?;

    let mut directories = manifest.directories.clone().unwrap_or_default();
    if directories.is_empty() && manifest.schema_version == LEGACY_BACKUP_MANIFEST_VERSION {
        // Legacy manifests did not record directories. Derive their names from the verified
        // relative file paths, without following links or exposing host filesystem paths.
        for file in &manifest.files {
            let mut parent = Path::new(&file.path).parent();
            while let Some(path) = parent {
                if path.as_os_str().is_empty() {
                    break;
                }
                directories.push(manifest_path_string(path)?);
                parent = path.parent();
            }
        }
        directories.sort();
        directories.dedup();
    }

    let prefix_with_slash = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    };
    let mut entries = BTreeMap::<String, BackupContentEntry>::new();
    for path in &directories {
        if !path.starts_with(&prefix_with_slash) || path == prefix {
            continue;
        }
        let remainder = &path[prefix_with_slash.len()..];
        let Some(name) = remainder.split('/').next().filter(|name| !name.is_empty()) else {
            continue;
        };
        let child_path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        entries
            .entry(child_path.clone())
            .or_insert(BackupContentEntry {
                path: child_path,
                kind: "directory".into(),
                size: None,
                mode: None,
            });
    }
    for file in &manifest.files {
        if !file.path.starts_with(&prefix_with_slash) {
            continue;
        }
        let remainder = &file.path[prefix_with_slash.len()..];
        if remainder.is_empty() || remainder.contains('/') {
            continue;
        }
        entries.insert(
            file.path.clone(),
            BackupContentEntry {
                path: file.path.clone(),
                kind: "file".into(),
                size: Some(file.size),
                mode: file.mode,
            },
        );
    }
    let total = entries.len();
    let page = entries
        .into_values()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();
    let page_len = page.len();
    let has_more = offset.saturating_add(page_len) < total;
    Ok(serde_json::json!({
        "job_id": job.id,
        "version": version,
        "prefix": prefix,
        "verified": false,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "next_offset": has_more.then_some(offset.saturating_add(page_len)),
        "entries": page,
    }))
}

pub(crate) fn list_staging_backups(
    backup_root: &Path,
    job: &BackupJob,
) -> Result<Vec<StagingBackup>> {
    let destination = destination_root(backup_root, &job.destination)?;
    let mut staging_backups = Vec::new();
    for entry in fs::read_dir(&destination).context("list backup staging directories")? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(version) = name
            .strip_prefix('.')
            .and_then(|name| name.strip_suffix(".staging"))
        else {
            continue;
        };
        if !is_backup_version_name(version) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("backup staging path is not a real directory")
        }
        let staging = fs::canonicalize(entry.path())?;
        if staging.parent() != Some(destination.as_path()) {
            bail!("backup staging directory escaped its managed destination")
        }
        staging_backups.push(StagingBackup {
            version: version.to_owned(),
            verified: verify_backup(&staging).is_ok(),
        });
    }
    staging_backups.sort_by(|left, right| right.version.cmp(&left.version));
    Ok(staging_backups)
}

pub(crate) fn recover_staging_backup(
    backup_root: &Path,
    job: &BackupJob,
    recovery: StagingBackupRecovery,
) -> Result<serde_json::Value> {
    if recovery.id != job.id || !is_backup_version_name(&recovery.version) {
        bail!("backup staging recovery identity is invalid")
    }
    let action = match recovery.action.as_str() {
        "publish" => "PUBLISH",
        "discard" => "DISCARD",
        _ => bail!("backup staging recovery action must be publish or discard"),
    };
    let expected_confirmation = format!(
        "RECOVER BACKUP {} VERSION {} ACTION {action}",
        job.id, recovery.version
    );
    if recovery.confirmation != expected_confirmation {
        bail!("backup staging recovery confirmation does not match the request")
    }

    let destination = destination_root(backup_root, &job.destination)?;
    let staging_path = destination.join(format!(".{}.staging", recovery.version));
    let metadata = fs::symlink_metadata(&staging_path)
        .context("inspect interrupted backup staging directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("interrupted backup staging path is not a real directory")
    }
    let staging = fs::canonicalize(&staging_path)?;
    if staging.parent() != Some(destination.as_path()) {
        bail!("interrupted backup staging directory escaped its managed destination")
    }

    match recovery.action.as_str() {
        "publish" => {
            verify_backup(&staging).context("verify interrupted backup before publication")?;
            let final_destination = destination.join(&recovery.version);
            match fs::symlink_metadata(&final_destination) {
                Ok(_) => bail!("completed backup version already exists"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("inspect completed backup version"),
            }
            publish_no_replace(&staging, &final_destination)?;
            sync_directory(&destination).context("sync recovered backup publication")?;
        }
        "discard" => {
            cleanup_backup_staging(&destination, &staging_path)?;
            sync_directory(&destination).context("sync interrupted backup cleanup")?;
        }
        _ => unreachable!("recovery action was validated above"),
    }
    Ok(serde_json::json!({"version": recovery.version, "action": recovery.action}))
}

/// Publish a verified staged directory atomically, without replacing any existing version.
pub(crate) fn publish_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let source = CString::new(source.as_os_str().as_bytes())
            .context("backup staging path contains a NUL byte")?;
        let destination = CString::new(destination.as_os_str().as_bytes())
            .context("backup version path contains a NUL byte")?;
        #[cfg(target_os = "linux")]
        let result = {
            // SAFETY: both C strings are NUL-terminated and remain alive for the call. The kernel
            // resolves the absolute paths and atomically refuses to replace the destination.
            unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    libc::AT_FDCWD,
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        };
        #[cfg(target_os = "macos")]
        let result = {
            // SAFETY: both C strings are NUL-terminated and remain alive for the call. RENAME_EXCL
            // makes APFS refuse to replace a destination created after our earlier check.
            unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) }
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = {
            let _ = (source, destination);
            bail!("atomic backup publication is unsupported on this platform")
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("publish recovered backup without replacement");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (source, destination);
        bail!("atomic backup publication is unsupported on this platform")
    }
}

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(path)
        .context("open backup directory for synchronization")?
        .sync_all()
        .context("synchronize backup directory")?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
pub(crate) fn sync_and_publish_restore_with(
    source: &Path,
    destination: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    sync_regular_tree_with(source, sync_entry)?;
    publish_no_replace(source, destination)
}

pub(crate) fn sync_and_publish_backup_with(
    staging: &Path,
    destination: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
    sync_parent: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    sync_regular_tree_with(staging, sync_entry)
        .context("synchronize complete backup staging tree")?;
    publish_no_replace(staging, destination)?;
    let parent = destination
        .parent()
        .context("backup version destination has no parent")?;
    sync_parent(parent).context("synchronize published backup version")
}

pub(crate) fn sync_regular_tree_with(
    path: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect backup tree for synchronization")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("backup synchronization root is not a real directory")
    }
    for entry in fs::read_dir(path).context("read backup tree for synchronization")? {
        let entry = entry.context("read backup tree entry for synchronization")?;
        let child = entry.path();
        let metadata =
            fs::symlink_metadata(&child).context("inspect backup entry for synchronization")?;
        if metadata.file_type().is_symlink() {
            bail!("backup synchronization tree contains a symbolic link")
        }
        if metadata.is_dir() {
            sync_regular_tree_with(&child, sync_entry)?;
        } else if metadata.is_file() {
            sync_entry(&child)?;
        } else {
            bail!("backup synchronization tree contains an unsupported entry")
        }
    }
    sync_entry(path).with_context(|| format!("synchronize backup directory {}", path.display()))
}

pub(crate) fn restore_target_with_files(
    data_root: &Path,
    files_root: Option<&Path>,
    relative: &str,
) -> Result<PathBuf> {
    let (parent, name) = restore_destination_parent_with_files(data_root, files_root, relative)?;
    let target = parent.join(name);
    match fs::symlink_metadata(&target) {
        Ok(_) => bail!("restore destination already exists; restore never overwrites source data"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect restore destination"),
    }
    Ok(target)
}

pub(crate) fn restore_destination_parent_with_files(
    data_root: &Path,
    files_root: Option<&Path>,
    relative: &str,
) -> Result<(PathBuf, PathBuf)> {
    validate_relative_path(relative, "restore destination")?;
    if relative == "files" {
        bail!("a restore destination below files/ is required")
    }
    let (root, relative) = if let Some(relative) = relative.strip_prefix("files/") {
        (
            files_root.context("managed files restore root is unavailable")?,
            relative,
        )
    } else {
        (data_root, relative)
    };
    let root = fs::canonicalize(root).context("resolve managed restore root")?;
    let relative = Path::new(relative);
    let target = root.join(relative);
    let parent = target
        .parent()
        .context("restore destination has no parent")?;
    let canonical_parent =
        fs::canonicalize(parent).context("resolve restore destination parent")?;
    if !canonical_parent.starts_with(&root) {
        bail!("restore destination escapes its managed source root")
    }
    let name = target
        .file_name()
        .context("restore destination has no filename")?;
    Ok((canonical_parent, PathBuf::from(name)))
}

pub(crate) fn restore_manifest_digest(manifest: &BackupManifest) -> Result<String> {
    let encoded = serde_json::to_vec(manifest).context("encode restore staging manifest")?;
    Ok(format!("{:x}", Sha256::digest(encoded)))
}

pub(crate) fn valid_restore_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn restore_receipt_path(parent: &Path, restore_id: &str) -> Result<PathBuf> {
    if !valid_restore_id(restore_id) {
        bail!("restore staging id is invalid")
    }
    Ok(parent.join(format!(
        "{RESTORE_STAGING_RECEIPT_PREFIX}{restore_id}{RESTORE_STAGING_RECEIPT_SUFFIX}"
    )))
}

pub(crate) fn restore_staging_name(restore_id: &str) -> Result<String> {
    if !valid_restore_id(restore_id) {
        bail!("restore staging id is invalid")
    }
    Ok(format!(
        "{RESTORE_STAGING_RECEIPT_PREFIX}{restore_id}.staging"
    ))
}

pub(crate) fn restore_staging_acl_resources(
    destination: &str,
    restore_id: &str,
) -> Result<Vec<String>> {
    if !valid_restore_id(restore_id) {
        bail!("restore staging id is invalid")
    }
    let relative_destination = destination.strip_prefix("files/").unwrap_or(destination);
    validate_acl_relative_path(relative_destination, "restore destination")?;
    let parent = Path::new(relative_destination)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let stage = PathBuf::from(restore_staging_name(restore_id)?);
    let receipt = PathBuf::from(format!(
        "{RESTORE_STAGING_RECEIPT_PREFIX}{restore_id}{RESTORE_STAGING_RECEIPT_SUFFIX}"
    ));
    let stage = parent.map_or(stage.clone(), |parent| parent.join(&stage));
    let receipt = parent.map_or(receipt.clone(), |parent| parent.join(&receipt));
    Ok(vec![
        format!("file:/{relative_destination}"),
        format!("file:/{}", manifest_path_string(&stage)?),
        format!("file:/{}", manifest_path_string(&receipt)?),
    ])
}

pub(crate) fn create_restore_staging_receipt(
    parent: &Path,
    receipt: &RestoreStagingReceipt,
) -> Result<PathBuf> {
    if receipt.schema_version != RESTORE_STAGING_SCHEMA
        || !valid_restore_id(&receipt.restore_id)
        || receipt.staging_name != restore_staging_name(&receipt.restore_id)?
    {
        bail!("restore staging ownership receipt is invalid")
    }
    let path = restore_receipt_path(parent, &receipt.restore_id)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options
        .open(&path)
        .context("create private restore staging ownership receipt")?;
    serde_json::to_writer(&mut file, receipt).context("write restore staging ownership receipt")?;
    file.sync_all()
        .context("synchronize restore staging ownership receipt")?;
    sync_directory(parent).context("synchronize restore staging receipt directory")?;
    Ok(path)
}

pub(crate) fn read_restore_staging_receipt(
    parent: &Path,
    restore_id: &str,
) -> Result<RestoreStagingReceipt> {
    let path = restore_receipt_path(parent, restore_id)?;
    let metadata = fs::symlink_metadata(&path).context("inspect restore ownership receipt")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_RESTORE_STAGING_RECEIPT_BYTES
    {
        bail!("restore ownership receipt is not a bounded regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("restore ownership receipt permissions are not private")
        }
    }
    let canonical_parent = fs::canonicalize(parent).context("resolve restore receipt parent")?;
    let canonical_receipt = fs::canonicalize(&path).context("resolve restore ownership receipt")?;
    if canonical_receipt.parent() != Some(canonical_parent.as_path()) {
        bail!("restore ownership receipt escaped its managed directory")
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(&path)
        .context("open restore ownership receipt")?;
    let opened = file.metadata().context("inspect opened restore receipt")?;
    if !opened.is_file() || opened.len() != metadata.len() {
        bail!("restore ownership receipt changed while opening")
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(MAX_RESTORE_STAGING_RECEIPT_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read restore ownership receipt")?;
    if bytes.len() as u64 > MAX_RESTORE_STAGING_RECEIPT_BYTES {
        bail!("restore ownership receipt exceeds its size limit")
    }
    let receipt: RestoreStagingReceipt =
        serde_json::from_slice(&bytes).context("decode restore ownership receipt")?;
    if receipt.schema_version != RESTORE_STAGING_SCHEMA
        || receipt.restore_id != restore_id
        || receipt.staging_name != restore_staging_name(restore_id)?
        || !is_backup_version_name(&receipt.version)
        || receipt.manifest_sha256.len() != 64
        || !receipt
            .manifest_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("restore ownership receipt contents are invalid")
    }
    Ok(receipt)
}

pub(crate) fn remove_restore_staging_receipt(parent: &Path, restore_id: &str) -> Result<()> {
    let path = restore_receipt_path(parent, restore_id)?;
    let metadata = fs::symlink_metadata(&path).context("inspect restore receipt before removal")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("restore ownership receipt changed to a non-file")
    }
    let canonical_parent = fs::canonicalize(parent).context("resolve restore receipt directory")?;
    let canonical_receipt = fs::canonicalize(&path).context("resolve receipt before removal")?;
    if canonical_receipt.parent() != Some(canonical_parent.as_path()) {
        bail!("restore ownership receipt moved outside its managed directory")
    }
    fs::remove_file(canonical_receipt).context("remove restore ownership receipt")?;
    sync_directory(&canonical_parent).context("synchronize restore receipt removal")
}

pub(crate) fn list_restore_staging(
    source_root: &Path,
    files_root: Option<&Path>,
    backup_root: &Path,
    job: &BackupJob,
    destination: &str,
) -> Result<Vec<RestoreStagingSummary>> {
    let (parent, target_name) =
        restore_destination_parent_with_files(source_root, files_root, destination)?;
    let mut summaries = Vec::new();
    for entry in fs::read_dir(&parent).context("list restore ownership receipts")? {
        let entry = entry.context("read restore ownership receipt entry")?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(restore_id) = name
            .strip_prefix(RESTORE_STAGING_RECEIPT_PREFIX)
            .and_then(|name| name.strip_suffix(RESTORE_STAGING_RECEIPT_SUFFIX))
        else {
            continue;
        };
        let receipt = read_restore_staging_receipt(&parent, restore_id)?;
        if receipt.job_id != job.id || receipt.destination != destination {
            continue;
        }
        let staging = parent.join(&receipt.staging_name);
        let staging_present = match fs::symlink_metadata(&staging) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("marked restore staging path is not a real directory")
                }
                let canonical = fs::canonicalize(&staging)
                    .context("resolve marked restore staging directory")?;
                if canonical.parent() != Some(parent.as_path()) {
                    bail!("marked restore staging directory escaped its destination")
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context("inspect marked restore staging directory"),
        };
        let backup_manifest = backup_version_directory(backup_root, job, &receipt.version)
            .and_then(|path| verify_backup(&path));
        let manifest_matches = backup_manifest.as_ref().is_ok_and(|manifest| {
            restore_manifest_digest(manifest).is_ok_and(|digest| digest == receipt.manifest_sha256)
        });
        let staging_verified = staging_present
            && manifest_matches
            && backup_manifest
                .as_ref()
                .is_ok_and(|manifest| verify_payload(&staging, manifest).is_ok());
        let target = parent.join(&target_name);
        let destination_present = match fs::symlink_metadata(&target) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context("inspect restore destination state"),
        };
        let destination_verified = destination_present
            && !staging_present
            && manifest_matches
            && backup_manifest
                .as_ref()
                .is_ok_and(|manifest| verify_payload(&target, manifest).is_ok());
        summaries.push(RestoreStagingSummary {
            restore_id: receipt.restore_id,
            version: receipt.version,
            destination: receipt.destination,
            staging_present,
            staging_verified,
            destination_present,
            destination_verified,
        });
    }
    summaries.sort_by(|left, right| left.restore_id.cmp(&right.restore_id));
    Ok(summaries)
}

pub(crate) fn recover_restore_staging(
    source_root: &Path,
    files_root: Option<&Path>,
    job: &BackupJob,
    recovery: &RestoreStagingRecovery,
) -> Result<serde_json::Value> {
    if recovery.id != job.id || !valid_restore_id(&recovery.restore_id) {
        bail!("restore staging recovery identity is invalid")
    }
    let expected_confirmation = format!(
        "DISCARD BACKUP RESTORE {} {} {}",
        job.id, recovery.restore_id, recovery.destination
    );
    if recovery.confirmation != expected_confirmation {
        bail!("restore staging recovery confirmation does not match the request")
    }
    let (parent, target_name) =
        restore_destination_parent_with_files(source_root, files_root, &recovery.destination)?;
    let receipt_path = restore_receipt_path(&parent, &recovery.restore_id)?;
    match fs::symlink_metadata(&receipt_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(serde_json::json!({
                "restore_id": recovery.restore_id,
                "already_clean": true,
                "destination_touched": false,
            }));
        }
        Err(error) => return Err(error).context("inspect restore ownership receipt"),
    }
    let receipt = read_restore_staging_receipt(&parent, &recovery.restore_id)?;
    if receipt.job_id != job.id || receipt.destination != recovery.destination {
        bail!("restore staging ownership receipt does not match the requested job and destination")
    }
    let staging = parent.join(&receipt.staging_name);
    let staging_present = match fs::symlink_metadata(&staging) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("marked restore staging path is not a real directory")
            }
            let canonical =
                fs::canonicalize(&staging).context("resolve marked restore staging directory")?;
            if canonical.parent() != Some(parent.as_path()) {
                bail!("marked restore staging directory escaped its destination")
            }
            cleanup_backup_staging(&parent, &canonical)?;
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("inspect marked restore staging path"),
    };
    let destination_present = match fs::symlink_metadata(parent.join(&target_name)) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("inspect restore destination after recovery"),
    };
    remove_restore_staging_receipt(&parent, &recovery.restore_id)?;
    Ok(serde_json::json!({
        "restore_id": recovery.restore_id,
        "staging_removed": staging_present,
        "destination_present": destination_present,
        "destination_touched": false,
    }))
}

pub(crate) fn restore_acl_resources(
    destination: &str,
    files: &[BackupManifestFile],
    directories: &[String],
) -> Result<Vec<String>> {
    let relative_destination = destination.strip_prefix("files/").unwrap_or(destination);
    validate_acl_relative_path(relative_destination, "restore destination")?;
    let destination_resource = format!("file:/{relative_destination}");
    let mut resources = Vec::with_capacity(files.len() + directories.len() + 1);
    resources.push(destination_resource.clone());
    for path in files
        .iter()
        .map(|file| file.path.as_str())
        .chain(directories.iter().map(String::as_str))
    {
        validate_acl_relative_path(path, "backup manifest path")?;
        let mut resource = destination_resource.clone();
        for component in path.split('/') {
            resource.push('/');
            resource.push_str(component);
            // A restore creates every parent directory as well as the file. Authorize each
            // concrete path so an explicit deny on a nested directory cannot be bypassed by
            // granting write access only to a descendant file.
            resources.push(resource.clone());
        }
    }
    resources.sort();
    resources.dedup();
    Ok(resources)
}

pub(crate) fn restore_acl_resources_for_manifest(
    destination: &str,
    backup: &Path,
    manifest: &BackupManifest,
) -> Result<Vec<String>> {
    let directories = restore_manifest_directories(backup, manifest)?;
    restore_acl_resources(destination, &manifest.files, &directories)
}

pub(crate) fn restore_manifest_directories(
    backup: &Path,
    manifest: &BackupManifest,
) -> Result<Vec<String>> {
    // Legacy manifests did not attest directory names. Inventory the actual version for ACL
    // preflight, then compare the staged copy against that snapshot before publication.
    match &manifest.directories {
        Some(directories) => Ok(directories.clone()),
        None => manifest_directories(backup),
    }
}

pub(crate) fn parse_volume_restore_target(
    destination: &str,
    runtime_override: Option<&serde_json::Value>,
    job: Option<&BackupJob>,
) -> Result<Option<AppVolumeRestoreTarget>> {
    let (identity, shared_scope) = if let Some(identity) = destination.strip_prefix("volume:") {
        (identity, None)
    } else if let Some(identity) = destination.strip_prefix("volume-shared:") {
        let scope = identity.split('/').nth(1).unwrap_or_default().to_owned();
        (identity, Some(scope))
    } else {
        return Ok(None);
    };
    let components = identity.split('/').collect::<Vec<_>>();
    if components.len() != 3
        || components
            .iter()
            .any(|component| !portable_identifier(component))
        || (components[0] != "default" && components[0].len() > 48)
    {
        bail!("volume restore destination must be volume:<root>/<container>/<volume>")
    }
    let runtime = if let Some(value) = runtime_override {
        serde_json::from_value(value.clone()).context("volume restore runtime is invalid")?
    } else {
        match job {
            Some(job) => match BackupSource::parse(&job.source)? {
                BackupSource::AppVolume(source) => source.quiesce_runtime.unwrap_or_default(),
                _ => Default::default(),
            },
            None => Default::default(),
        }
    };
    let target = AppVolumeRestoreTarget {
        runtime,
        storage_root_id: components[0].to_owned(),
        container: components[1].to_owned(),
        volume: components[2].to_owned(),
        shared_scope,
    };
    Ok(Some(target))
}

pub(crate) fn volume_restore_acl_resource(target: &AppVolumeRestoreTarget) -> String {
    format!(
        "storage:workload-volume/{}/{}",
        target.container, target.volume
    )
}

pub(crate) async fn abort_volume_restore_after_denial(
    manager: &dyn AppVolumeRestoreManager,
    target: &AppVolumeRestoreTarget,
    restore_id: &str,
    denial: anyhow::Error,
) -> anyhow::Error {
    match manager.abort(target, restore_id).await {
        Ok(()) => denial,
        Err(abort_error) => denial.context(format!(
            "restore staging lease {restore_id} needs helper recovery: {abort_error:#}"
        )),
    }
}

pub(crate) fn validate_acl_relative_path(value: &str, label: &str) -> Result<()> {
    validate_relative_path(value, label)?;
    if value.contains('\\')
        || value.bytes().any(|byte| byte.is_ascii_control())
        || value
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        bail!("{label} is not a normalized portable path")
    }
    Ok(())
}
