use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_backup_source::{
    AppVolumeRestoreManager, AppVolumeRestoreTarget, AppVolumeSnapshotManager, BackupSource,
    ManagedTreeSnapshotManager,
};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(unix)]
use std::{
    ffi::{CStr, CString},
    os::fd::{AsRawFd, FromRawFd},
};
use uuid::Uuid;

const BACKUP_JOBS_NAMESPACE: &str = "backup.jobs";
const BACKUP_MANIFEST: &str = ".homekhelper-manifest.json";
const LEGACY_BACKUP_MANIFEST_VERSION: u32 = 1;
const BACKUP_MANIFEST_VERSION: u32 = 2;
const MAX_BACKUP_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BACKUP_MANIFEST_FILES: usize = 100_000;
const MAX_BACKUP_TREE_DIRECTORIES: usize = 100_000;
const MAX_BACKUP_TREE_DEPTH: usize = 128;
const MAX_BACKUP_MANIFEST_DIRECTORIES: usize = 100_000;
const RESTORE_STAGING_RECEIPT_PREFIX: &str = ".homekhelper-restore-";
const RESTORE_STAGING_RECEIPT_SUFFIX: &str = ".owner.json";
const RESTORE_STAGING_SCHEMA: u32 = 1;
const MAX_RESTORE_STAGING_RECEIPT_BYTES: u64 = 16 * 1024;

fn manifest_path_string(path: &Path) -> Result<String> {
    path.components()
        .map(|component| match component {
            Component::Normal(value) => {
                let value = value.to_str().context("backup path is not valid UTF-8")?;
                if value.contains('\\') {
                    bail!("backup path contains a non-portable backslash")
                }
                Ok(value.to_owned())
            }
            _ => bail!("backup manifest path contains an invalid component"),
        })
        .collect::<Result<Vec<_>>>()
        .map(|components| components.join("/"))
}

/// A local versioned backup job. Future SMB/SFTP/S3 providers use their own plugins and consume
/// this stable job model instead of expanding the daemon with transport-specific logic.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BackupJob {
    pub id: String,
    pub name: String,
    /// Relative directory beneath the configured managed source root.
    pub source: String,
    /// Relative directory beneath the configured managed backup root.
    pub destination: String,
    pub enabled: bool,
    /// When set, retain this many newest HomeKhelper-generated versions. A missing value keeps
    /// every version, which is the non-destructive default for existing jobs.
    #[serde(default)]
    pub keep_versions: Option<u32>,
}

/// Metadata for one completed local version. The path is deliberately not exposed: callers use
/// the opaque version id and the provider keeps filesystem resolution inside managed roots.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BackupVersion {
    pub version: String,
}

/// A bounded, ACL-filtered view of one immediate child in a backup version.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct BackupContentEntry {
    path: String,
    kind: String,
    size: Option<u64>,
    mode: Option<u32>,
}

const MAX_BACKUP_CONTENT_PAGE_SIZE: usize = 100;

/// Content inventory for a completed backup. Paths are UTF-8, slash-separated paths relative to
/// the version root; SHA-256 detects accidental corruption before a restore is published.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct BackupManifest {
    schema_version: u32,
    files: Vec<BackupManifestFile>,
    /// Version 1 manifests did not inventory directories. `None` means legacy/unverified;
    /// version 2 manifests always serialize this field, including an empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directories: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct BackupManifestFile {
    path: String,
    size: u64,
    sha256: String,
    /// Missing in schema-v1 manifests written before permission preservation was added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<u32>,
}

pub struct BackupPlugin {
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    backup_root: PathBuf,
    state: RwLock<Option<StateStore>>,
    operation_active: Arc<AtomicBool>,
    snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>>,
    tree_snapshot_manager: Option<Arc<dyn ManagedTreeSnapshotManager>>,
    restore_manager: Option<Arc<dyn AppVolumeRestoreManager>>,
}

struct BackupOperationLease(Arc<AtomicBool>);

impl Drop for BackupOperationLease {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct StagingBackup {
    version: String,
    verified: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingBackupRecovery {
    id: String,
    version: String,
    action: String,
    confirmation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RestoreStagingReceipt {
    schema_version: u32,
    restore_id: String,
    job_id: String,
    version: String,
    destination: String,
    staging_name: String,
    manifest_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreStagingRecovery {
    id: String,
    restore_id: String,
    destination: String,
    confirmation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct RestoreStagingSummary {
    restore_id: String,
    version: String,
    destination: String,
    staging_present: bool,
    staging_verified: bool,
    destination_present: bool,
    destination_verified: bool,
}

impl BackupPlugin {
    pub fn new(source_root: impl Into<PathBuf>, backup_root: impl Into<PathBuf>) -> Self {
        Self {
            source_root: source_root.into(),
            files_root: None,
            backup_root: backup_root.into(),
            state: RwLock::new(None),
            operation_active: Arc::new(AtomicBool::new(false)),
            snapshot_manager: None,
            tree_snapshot_manager: None,
            restore_manager: None,
        }
    }

    /// Add the managed file-explorer root as an explicitly addressable backup source. Existing
    /// unprefixed jobs continue to use `source_root`; `files/<path>` selects this root.
    pub fn with_files_root(mut self, files_root: impl Into<PathBuf>) -> Self {
        self.files_root = Some(files_root.into());
        self
    }

    pub fn with_snapshot_manager(mut self, manager: Arc<dyn AppVolumeSnapshotManager>) -> Self {
        self.snapshot_manager = Some(manager);
        self
    }

    pub fn with_tree_snapshot_manager(
        mut self,
        manager: Arc<dyn ManagedTreeSnapshotManager>,
    ) -> Self {
        self.tree_snapshot_manager = Some(manager);
        self
    }

    pub fn with_restore_manager(mut self, manager: Arc<dyn AppVolumeRestoreManager>) -> Self {
        self.restore_manager = Some(manager);
        self
    }

    fn begin_data_operation(&self) -> Result<BackupOperationLease> {
        self.operation_active
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| anyhow!("another backup data operation is already running"))?;
        Ok(BackupOperationLease(Arc::clone(&self.operation_active)))
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("backup state lock is poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("backup plugin is not initialized"))
    }

    fn list(&self) -> Result<Vec<BackupJob>> {
        let mut jobs: Vec<BackupJob> = self
            .store()?
            .list(BACKUP_JOBS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        jobs.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(jobs)
    }

    fn validate(job: &BackupJob) -> Result<()> {
        if !portable_identifier(&job.id) {
            bail!("backup job id must be a portable identifier")
        }
        if job.name.trim().is_empty() || job.name.len() > 128 {
            bail!("backup job name must contain between 1 and 128 characters")
        }
        validate_relative_path(&job.source, "backup source")?;
        validate_relative_path(&job.destination, "backup destination")?;
        if job
            .keep_versions
            .is_some_and(|count| count == 0 || count > 3650)
        {
            bail!("backup retention must retain between 1 and 3650 versions")
        }
        Ok(())
    }

    fn job(&self, id: &str) -> Result<BackupJob> {
        if !portable_identifier(id) {
            bail!("backup job id is invalid")
        }
        self.store()?
            .get(BACKUP_JOBS_NAMESPACE, id)?
            .context("backup job does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_relative_path(value: &str, label: &str) -> Result<()> {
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

fn canonical_child(root: &Path, relative: &str, label: &str) -> Result<PathBuf> {
    validate_relative_path(relative, label)?;
    let root = fs::canonicalize(root).with_context(|| format!("resolve {label} root"))?;
    let child =
        fs::canonicalize(root.join(relative)).with_context(|| format!("resolve {label}"))?;
    if !child.starts_with(&root) {
        bail!("{label} escapes its managed root")
    }
    Ok(child)
}

fn resolve_managed_source(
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

fn destination_root(root: &Path, relative: &str) -> Result<PathBuf> {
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

fn backup_version_directory(backup_root: &Path, job: &BackupJob, version: &str) -> Result<PathBuf> {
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

fn list_versions(backup_root: &Path, job: &BackupJob) -> Result<Vec<BackupVersion>> {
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

fn list_backup_contents(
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

fn list_staging_backups(backup_root: &Path, job: &BackupJob) -> Result<Vec<StagingBackup>> {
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

fn recover_staging_backup(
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
fn publish_no_replace(source: &Path, destination: &Path) -> Result<()> {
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

fn sync_directory(path: &Path) -> Result<()> {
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
fn sync_and_publish_restore_with(
    source: &Path,
    destination: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    sync_regular_tree_with(source, sync_entry)?;
    publish_no_replace(source, destination)
}

fn sync_and_publish_backup_with(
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

fn sync_regular_tree_with(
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

fn restore_target_with_files(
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

fn restore_destination_parent_with_files(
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

fn restore_manifest_digest(manifest: &BackupManifest) -> Result<String> {
    let encoded = serde_json::to_vec(manifest).context("encode restore staging manifest")?;
    Ok(format!("{:x}", Sha256::digest(encoded)))
}

fn valid_restore_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn restore_receipt_path(parent: &Path, restore_id: &str) -> Result<PathBuf> {
    if !valid_restore_id(restore_id) {
        bail!("restore staging id is invalid")
    }
    Ok(parent.join(format!(
        "{RESTORE_STAGING_RECEIPT_PREFIX}{restore_id}{RESTORE_STAGING_RECEIPT_SUFFIX}"
    )))
}

fn restore_staging_name(restore_id: &str) -> Result<String> {
    if !valid_restore_id(restore_id) {
        bail!("restore staging id is invalid")
    }
    Ok(format!(
        "{RESTORE_STAGING_RECEIPT_PREFIX}{restore_id}.staging"
    ))
}

fn restore_staging_acl_resources(destination: &str, restore_id: &str) -> Result<Vec<String>> {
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

fn create_restore_staging_receipt(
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

fn read_restore_staging_receipt(parent: &Path, restore_id: &str) -> Result<RestoreStagingReceipt> {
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

fn remove_restore_staging_receipt(parent: &Path, restore_id: &str) -> Result<()> {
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

fn list_restore_staging(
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

fn recover_restore_staging(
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

fn restore_acl_resources(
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

fn restore_acl_resources_for_manifest(
    destination: &str,
    backup: &Path,
    manifest: &BackupManifest,
) -> Result<Vec<String>> {
    let directories = restore_manifest_directories(backup, manifest)?;
    restore_acl_resources(destination, &manifest.files, &directories)
}

fn restore_manifest_directories(backup: &Path, manifest: &BackupManifest) -> Result<Vec<String>> {
    // Legacy manifests did not attest directory names. Inventory the actual version for ACL
    // preflight, then compare the staged copy against that snapshot before publication.
    match &manifest.directories {
        Some(directories) => Ok(directories.clone()),
        None => manifest_directories(backup),
    }
}

fn parse_volume_restore_target(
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

fn volume_restore_acl_resource(target: &AppVolumeRestoreTarget) -> String {
    format!(
        "storage:workload-volume/{}/{}",
        target.container, target.volume
    )
}

async fn abort_volume_restore_after_denial(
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

fn validate_acl_relative_path(value: &str, label: &str) -> Result<()> {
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

fn copy_tree(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
) -> Result<u64> {
    copy_tree_with_limits(
        source,
        destination,
        relative,
        manifest,
        exclude_root_manifest,
        &mut 0,
        0,
        MAX_BACKUP_TREE_DIRECTORIES,
        MAX_BACKUP_TREE_DEPTH,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(unix)]
fn copy_tree_with_limits(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
) -> Result<u64> {
    copy_tree_with_limits_and_hook(
        source,
        destination,
        relative,
        manifest,
        exclude_root_manifest,
        directory_count,
        depth,
        max_directories,
        max_depth,
        &mut |_| Ok(()),
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn copy_tree_with_limits_and_hook(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
    after_directory_open: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<u64> {
    let source_directory = open_source_directory(source)?;
    copy_open_directory_with_limits(
        &source_directory,
        destination,
        relative,
        manifest,
        exclude_root_manifest,
        directory_count,
        depth,
        max_directories,
        max_depth,
        after_directory_open,
    )
}

#[cfg(unix)]
fn open_source_directory(path: &Path) -> Result<fs::File> {
    if !path.is_absolute() {
        bail!("backup source directory must be absolute")
    }
    // SAFETY: the NUL-terminated constant names the filesystem root; O_DIRECTORY prevents a
    // non-directory root and the returned descriptor is immediately owned by `File`.
    let fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open filesystem root for backup");
    }
    // SAFETY: `open` returned a new descriptor with no other owner.
    let mut directory = unsafe { fs::File::from_raw_fd(fd) };
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(name) => components.push(name),
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            _ => bail!("backup source directory contains a traversal component"),
        }
    }
    for (index, name) in components.iter().enumerate() {
        let name = CString::new(name.as_bytes()).context("backup directory name contains NUL")?;
        let is_final_component = index + 1 == components.len();
        let flags = backup_source_directory_open_flags(is_final_component);
        // SAFETY: `directory` is a pinned live directory descriptor and `name` is NUL terminated.
        // O_NOFOLLOW prevents a source-path component from redirecting traversal through a link.
        // On Linux, O_PATH on ancestors requires search permission without requiring permission
        // to enumerate a private managed-volume directory. The final directory is opened for
        // reading because fdopendir needs a readable descriptor.
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open backup source component without following symlinks");
        }
        // SAFETY: `openat` returned a new descriptor. Replacing the `File` closes the old parent
        // after the child descriptor has been opened relative to it.
        directory = unsafe { fs::File::from_raw_fd(fd) };
    }
    Ok(directory)
}

#[cfg(target_os = "linux")]
fn backup_source_directory_open_flags(is_final_component: bool) -> libc::c_int {
    let access = if is_final_component {
        libc::O_RDONLY
    } else {
        libc::O_PATH
    };
    access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
}

#[cfg(target_os = "macos")]
fn backup_source_directory_open_flags(is_final_component: bool) -> libc::c_int {
    let access = if is_final_component {
        libc::O_RDONLY
    } else {
        libc::O_SEARCH
    };
    access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn backup_source_directory_open_flags(_: bool) -> libc::c_int {
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
}

#[cfg(unix)]
struct BackupDirectoryStream(*mut libc::DIR);

#[cfg(unix)]
impl Drop for BackupDirectoryStream {
    fn drop(&mut self) {
        // SAFETY: this stream was created by fdopendir and is closed exactly once here.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(unix)]
fn backup_directory_names(directory: &fs::File) -> Result<Vec<CString>> {
    // SAFETY: duplicating an owned directory descriptor gives fdopendir an independent handle.
    let duplicate = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error()).context("duplicate backup directory handle");
    }
    // SAFETY: fdopendir takes ownership of `duplicate` on success.
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed and therefore did not take ownership of `duplicate`.
        unsafe { libc::close(duplicate) };
        return Err(error).context("enumerate pinned backup directory");
    }
    let stream = BackupDirectoryStream(stream);
    let mut names = Vec::new();
    loop {
        #[cfg(target_os = "linux")]
        // SAFETY: libc exposes the current thread's writable errno slot.
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(target_os = "macos")]
        // SAFETY: libc exposes the current thread's writable errno slot.
        unsafe {
            *libc::__error() = 0;
        }
        // SAFETY: `stream` owns a live directory stream used only by this loop.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            #[cfg(target_os = "linux")]
            // SAFETY: libc exposes the current thread's errno slot for reading.
            let errno = unsafe { *libc::__errno_location() };
            #[cfg(target_os = "macos")]
            // SAFETY: libc exposes the current thread's errno slot for reading.
            let errno = unsafe { *libc::__error() };
            if errno != 0 {
                return Err(std::io::Error::from_raw_os_error(errno))
                    .context("read pinned backup directory entry");
            }
            break;
        }
        // SAFETY: readdir returned a record with a NUL-terminated d_name, copied before next call.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        names.push(CString::new(name.to_bytes()).context("backup entry name contains NUL")?);
        if names.len() > MAX_BACKUP_MANIFEST_FILES + MAX_BACKUP_MANIFEST_DIRECTORIES {
            bail!("backup directory exceeds the bounded entry limit")
        }
    }
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

#[cfg(unix)]
fn metadata_at(parent: &fs::File, name: &CStr) -> Result<libc::stat> {
    // SAFETY: the parent is pinned, name is NUL terminated, and metadata is writable storage.
    let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid and AT_SYMLINK_NOFOLLOW classifies a link without traversing it.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut metadata,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("inspect pinned backup entry");
    }
    Ok(metadata)
}

#[cfg(unix)]
fn open_source_child_directory(parent: &fs::File, name: &CStr) -> Result<fs::File> {
    // SAFETY: parent is pinned and name is NUL terminated; O_NOFOLLOW prevents a raced symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("open backup child directory without following symlinks");
    }
    // SAFETY: openat returned a fresh descriptor with one owner.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn open_source_child_file(parent: &fs::File, name: &CStr) -> Result<fs::File> {
    // SAFETY: parent is pinned and name is NUL terminated; O_NOFOLLOW blocks a raced symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("open backup file relative to its pinned parent");
    }
    // SAFETY: openat returned a fresh descriptor with one owner.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn ensure_private_backup_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("backup staging destination must be a real directory")
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(path)
        }
        Err(error) => Err(error).context("inspect backup staging destination"),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn copy_open_directory_with_limits(
    source: &fs::File,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
    after_directory_open: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<u64> {
    after_directory_open(relative)?;
    ensure_private_backup_directory(destination)?;
    let mut files = 0_u64;
    for name in backup_directory_names(source)? {
        if exclude_root_manifest
            && relative.as_os_str().is_empty()
            && name.as_bytes() == BACKUP_MANIFEST.as_bytes()
        {
            continue;
        }
        let metadata = metadata_at(source, &name)?;
        let entry_name =
            std::str::from_utf8(name.to_bytes()).context("backup path is not valid UTF-8")?;
        let child_relative = relative.join(entry_name);
        let destination_path = destination.join(entry_name);
        if metadata.st_mode & libc::S_IFMT == libc::S_IFLNK {
            bail!("backup refuses symbolic links")
        }
        if metadata.st_mode & libc::S_IFMT == libc::S_IFDIR {
            if depth >= max_depth {
                bail!("backup tree exceeds the maximum directory depth of {max_depth}")
            }
            *directory_count = (*directory_count)
                .checked_add(1)
                .context("backup directory count overflow")?;
            if *directory_count > max_directories {
                bail!("backup tree exceeds the maximum of {max_directories} directories")
            }
            let child_directory = open_source_child_directory(source, &name)?;
            files += copy_open_directory_with_limits(
                &child_directory,
                &destination_path,
                &child_relative,
                manifest,
                exclude_root_manifest,
                directory_count,
                depth + 1,
                max_directories,
                max_depth,
                after_directory_open,
            )?;
        } else if metadata.st_mode & libc::S_IFMT == libc::S_IFREG {
            let relative_text = manifest_path_string(&child_relative)?;
            if relative_text == BACKUP_MANIFEST {
                bail!("backup source contains a reserved HomeKhelper manifest filename")
            }
            if manifest.len() >= MAX_BACKUP_MANIFEST_FILES {
                bail!("backup source exceeds the {MAX_BACKUP_MANIFEST_FILES}-file limit")
            }
            let source_file = open_source_child_file(source, &name)?;
            if !source_file.metadata()?.is_file() {
                bail!("backup source changed to a non-regular file")
            }
            manifest.push(copy_open_regular_file(
                source_file,
                &destination_path,
                relative_text,
            )?);
            files += 1;
        } else {
            bail!("backup refuses non-regular filesystem entries")
        }
    }
    Ok(files)
}

#[cfg(not(unix))]
fn copy_tree_with_limits(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
) -> Result<u64> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("backup source must be a non-symlink directory")
    }
    match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("backup staging destination must be a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(destination)?;
        }
        Err(error) => return Err(error).context("inspect backup staging directory"),
    }
    let mut files = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        if exclude_root_manifest
            && relative.as_os_str().is_empty()
            && entry.file_name() == BACKUP_MANIFEST
        {
            continue;
        }
        let metadata = fs::symlink_metadata(&source_path)?;
        if metadata.file_type().is_symlink() {
            bail!("backup refuses symbolic links")
        }
        if metadata.is_dir() {
            if depth >= max_depth {
                bail!("backup tree exceeds the maximum directory depth of {max_depth}")
            }
            *directory_count = (*directory_count)
                .checked_add(1)
                .context("backup directory count overflow")?;
            if *directory_count > max_directories {
                bail!("backup tree exceeds the maximum of {max_directories} directories")
            }
            files += copy_tree_with_limits(
                &source_path,
                &destination_path,
                &relative.join(entry.file_name()),
                manifest,
                exclude_root_manifest,
                directory_count,
                depth + 1,
                max_directories,
                max_depth,
            )?;
        } else if metadata.is_file() {
            let relative_path = relative.join(entry.file_name());
            let relative_text = manifest_path_string(&relative_path)?;
            if relative_text == BACKUP_MANIFEST {
                bail!("backup source contains a reserved HomeKhelper manifest filename")
            }
            if manifest.len() >= MAX_BACKUP_MANIFEST_FILES {
                bail!("backup source exceeds the {MAX_BACKUP_MANIFEST_FILES}-file limit")
            }
            manifest.push(copy_regular_file(
                &source_path,
                &destination_path,
                relative_text,
            )?);
            files += 1;
        } else {
            bail!("backup refuses non-regular filesystem entries")
        }
    }
    Ok(files)
}

fn create_private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("create private backup staging directory {}", path.display()))
}

/// Copy and hash one file through an opened handle. On Unix, `O_NOFOLLOW` closes the race between
/// the caller's `symlink_metadata` check and opening the source. Comparing the opened file's
/// metadata before and after the read catches ordinary concurrent writes; this is a per-file
/// stability check, not a substitute for a filesystem-wide point-in-time snapshot.
#[cfg(any(not(unix), test))]
fn copy_regular_file(
    source: &Path,
    destination: &Path,
    relative: String,
) -> Result<BackupManifestFile> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let source_file = options
        .open(source)
        .with_context(|| format!("open backup source file {}", source.display()))?;
    copy_open_regular_file(source_file, destination, relative)
}

fn copy_open_regular_file(
    mut source_file: fs::File,
    destination: &Path,
    relative: String,
) -> Result<BackupManifestFile> {
    let before = source_file
        .metadata()
        .context("inspect opened backup source")?;
    if !before.is_file() {
        bail!("backup source changed to a non-regular file")
    }
    let mode = backup_file_mode(&before)?;

    let mut destination_options = fs::OpenOptions::new();
    destination_options.write(true).create_new(true);
    #[cfg(unix)]
    destination_options.mode(0o600);
    let mut destination_file = destination_options
        .open(destination)
        .with_context(|| format!("create staged backup file {}", destination.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = source_file
            .read(&mut buffer)
            .context("read backup source file")?;
        if read == 0 {
            break;
        }
        destination_file
            .write_all(&buffer[..read])
            .context("write staged backup file")?;
        hasher.update(&buffer[..read]);
        size = size
            .checked_add(read as u64)
            .context("backup file size overflow")?;
    }

    let after = source_file
        .metadata()
        .context("recheck opened backup source")?;
    if !source_metadata_stable(&before, &after)? {
        bail!("backup source file changed while it was being copied")
    }
    destination_file
        .sync_all()
        .context("synchronize staged backup file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(destination, fs::Permissions::from_mode(mode))
            .context("preserve backup file mode")?;
    }

    Ok(BackupManifestFile {
        path: relative,
        size,
        sha256: format!("{:x}", hasher.finalize()),
        mode: Some(mode),
    })
}

#[cfg(unix)]
fn backup_file_mode(metadata: &fs::Metadata) -> Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn backup_file_mode(_: &fs::Metadata) -> Result<u32> {
    Ok(0o600)
}

fn source_metadata_stable(before: &fs::Metadata, after: &fs::Metadata) -> Result<bool> {
    if before.len() != after.len() || before.modified()? != after.modified()? {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mode() == after.mode()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec())
    }
    #[cfg(not(unix))]
    Ok(true)
}

fn manifest_files(root: &Path, relative: &Path, output: &mut Vec<String>) -> Result<()> {
    manifest_files_with_limits(
        root,
        relative,
        output,
        &mut 0,
        0,
        MAX_BACKUP_TREE_DIRECTORIES,
        MAX_BACKUP_TREE_DEPTH,
    )
}

#[allow(clippy::too_many_arguments)]
fn manifest_files_with_limits(
    root: &Path,
    relative: &Path,
    output: &mut Vec<String>,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("backup version contains a symbolic link")
        }
        if metadata.is_dir() {
            if depth >= max_depth {
                bail!("backup tree exceeds the maximum directory depth of {max_depth}")
            }
            *directory_count = (*directory_count)
                .checked_add(1)
                .context("backup directory count overflow")?;
            if *directory_count > max_directories {
                bail!("backup tree exceeds the maximum of {max_directories} directories")
            }
            manifest_files_with_limits(
                &path,
                &relative.join(name),
                output,
                directory_count,
                depth + 1,
                max_directories,
                max_depth,
            )?;
        } else if metadata.is_file() {
            let relative_path = relative.join(name);
            let text = manifest_path_string(&relative_path)?;
            if text != BACKUP_MANIFEST {
                if output.len() >= MAX_BACKUP_MANIFEST_FILES {
                    bail!("backup version exceeds the {MAX_BACKUP_MANIFEST_FILES}-file limit")
                }
                output.push(text);
            }
        } else {
            bail!("backup version contains a non-regular filesystem entry")
        }
    }
    Ok(())
}

fn manifest_directories(root: &Path) -> Result<Vec<String>> {
    fn collect(root: &Path, relative: &Path, output: &mut Vec<String>) -> Result<()> {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                bail!("backup version contains a symbolic link")
            }
            if !metadata.is_dir() {
                continue;
            }
            if output.len() >= MAX_BACKUP_MANIFEST_DIRECTORIES {
                bail!(
                    "backup version exceeds the {MAX_BACKUP_MANIFEST_DIRECTORIES}-directory limit"
                )
            }
            let child = relative.join(entry.file_name());
            output.push(manifest_path_string(&child)?);
            collect(&path, &child, output)?;
        }
        Ok(())
    }

    let mut directories = Vec::new();
    collect(root, Path::new(""), &mut directories)?;
    directories.sort();
    Ok(directories)
}

fn validate_manifest_relative_path(value: &str, label: &str) -> Result<()> {
    validate_relative_path(value, label)?;
    if manifest_path_string(Path::new(value))? != value {
        bail!("{label} is not a normalized portable path")
    }
    Ok(())
}

/// Verify a version's inventory and content hashes before exposing it or restoring any data.
fn verify_backup(backup: &Path) -> Result<BackupManifest> {
    let manifest = read_backup_manifest(backup)?;
    verify_payload(backup, &manifest)?;
    Ok(manifest)
}

fn read_backup_manifest(backup: &Path) -> Result<BackupManifest> {
    let manifest_path = backup.join(BACKUP_MANIFEST);
    let manifest_bytes = read_bounded_backup_manifest(&manifest_path)?;
    let manifest: BackupManifest =
        serde_json::from_slice(&manifest_bytes).context("parse backup integrity manifest")?;
    validate_backup_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_backup_manifest(manifest: &BackupManifest) -> Result<()> {
    if !matches!(
        manifest.schema_version,
        LEGACY_BACKUP_MANIFEST_VERSION | BACKUP_MANIFEST_VERSION
    ) {
        bail!("backup integrity manifest version is unsupported")
    }
    if manifest.schema_version == BACKUP_MANIFEST_VERSION && manifest.directories.is_none() {
        bail!("backup integrity manifest is missing its directory inventory")
    }
    if manifest.files.len() > MAX_BACKUP_MANIFEST_FILES {
        bail!("backup integrity manifest exceeds the file-count limit")
    }
    let mut expected = Vec::with_capacity(manifest.files.len());
    for file in &manifest.files {
        validate_manifest_relative_path(&file.path, "backup manifest path")?;
        if file.path == BACKUP_MANIFEST
            || file.sha256.len() != 64
            || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            || file.mode.is_some_and(|mode| mode & !0o777 != 0)
        {
            bail!("backup integrity manifest contains an invalid file entry")
        }
        expected.push(file.path.clone());
    }
    expected.sort();
    if expected.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("backup integrity manifest contains duplicate paths")
    }
    if let Some(directories) = &manifest.directories {
        if directories.len() > MAX_BACKUP_MANIFEST_DIRECTORIES {
            bail!("backup integrity manifest exceeds the directory-count limit")
        }
        let mut expected_directories = Vec::with_capacity(directories.len());
        for directory in directories {
            validate_manifest_relative_path(directory, "backup manifest directory")?;
            if directory == BACKUP_MANIFEST {
                bail!("backup integrity manifest contains a reserved directory entry")
            }
            expected_directories.push(directory.clone());
        }
        expected_directories.sort();
        if expected_directories
            .windows(2)
            .any(|pair| pair[0] == pair[1])
            || expected_directories
                .iter()
                .any(|directory| expected.binary_search(directory).is_ok())
        {
            bail!("backup integrity manifest contains duplicate or conflicting paths")
        }
    }
    Ok(())
}

fn read_bounded_backup_manifest(path: &Path) -> Result<Vec<u8>> {
    let before = fs::symlink_metadata(path)
        .context("backup integrity manifest is missing (legacy version is not verified)")?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() > MAX_BACKUP_MANIFEST_BYTES
    {
        bail!("backup integrity manifest is not a bounded regular file")
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options
        .open(path)
        .context("open backup integrity manifest")?;
    let opened = file
        .metadata()
        .context("inspect opened backup integrity manifest")?;
    if !opened.is_file() || opened.len() > MAX_BACKUP_MANIFEST_BYTES || opened.len() != before.len()
    {
        bail!("backup integrity manifest changed while opening")
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    (&mut file)
        .take(MAX_BACKUP_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read bounded backup integrity manifest")?;
    if bytes.len() as u64 > MAX_BACKUP_MANIFEST_BYTES {
        bail!("backup integrity manifest exceeds its size limit")
    }
    if file
        .metadata()
        .context("recheck opened backup integrity manifest")?
        .len()
        != opened.len()
    {
        bail!("backup integrity manifest changed while being read")
    }
    Ok(bytes)
}

struct BoundedManifestBuffer {
    bytes: Vec<u8>,
}

impl Write for BoundedManifestBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > MAX_BACKUP_MANIFEST_BYTES as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup integrity manifest exceeds its size limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_bounded_backup_manifest(manifest: &BackupManifest) -> Result<Vec<u8>> {
    let mut output = BoundedManifestBuffer { bytes: Vec::new() };
    serde_json::to_writer(&mut output, manifest)
        .context("serialize bounded backup integrity manifest")?;
    Ok(output.bytes)
}

fn verify_payload(root: &Path, manifest: &BackupManifest) -> Result<()> {
    let mut actual = Vec::new();
    manifest_files(root, Path::new(""), &mut actual)?;
    actual.sort();
    let mut expected: Vec<_> = manifest
        .files
        .iter()
        .map(|file| file.path.clone())
        .collect();
    expected.sort();
    if actual != expected {
        bail!("backup contents do not match the integrity manifest")
    }
    if let Some(expected_directories) = &manifest.directories {
        let actual_directories = manifest_directories(root)?;
        let mut expected_directories = expected_directories.clone();
        expected_directories.sort();
        if actual_directories != expected_directories {
            bail!("backup directories do not match the integrity manifest")
        }
    }
    for file in &manifest.files {
        validate_relative_path(&file.path, "backup manifest path")?;
        let path = root.join(&file.path);
        let metadata = fs::symlink_metadata(&path)?;
        let mode_matches = match file.mode {
            Some(expected_mode) => backup_file_mode(&metadata)? == expected_mode,
            None => true,
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != file.size
            || !mode_matches
        {
            bail!("backup file metadata does not match the integrity manifest")
        }
        let mut reader = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        if format!("{:x}", hasher.finalize()) != file.sha256 {
            bail!("backup file content does not match the integrity manifest")
        }
    }
    Ok(())
}

fn is_backup_version_name(value: &str) -> bool {
    value.len() == 20 && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Delete only completed, direct child version directories produced by this provider. A symbolic
/// link or unexpected file under a version name is a fail-closed error rather than a deletion.
fn apply_retention(destination: &Path, keep_versions: u32) -> Result<u64> {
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
fn run_local_backup(
    source_root: PathBuf,
    backup_root: PathBuf,
    job: BackupJob,
) -> Result<serde_json::Value> {
    run_local_backup_with_files(source_root, None, backup_root, job)
}

#[cfg(test)]
fn run_local_backup_with_files(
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

fn run_local_backup_from_source(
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
fn cleanup_backup_staging(destination: &Path, staging: &Path) -> Result<()> {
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
fn restore_local_backup(
    source_root: PathBuf,
    backup_root: PathBuf,
    job: BackupJob,
    version: &str,
    destination: &str,
) -> Result<serde_json::Value> {
    restore_local_backup_with_files(source_root, None, backup_root, job, version, destination)
}

#[cfg(test)]
fn restore_local_backup_with_files(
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
fn restore_local_backup_with_authorized_resources(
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

struct PreparedLocalRestore {
    parent: PathBuf,
    staging: PathBuf,
    target: PathBuf,
    restore_id: String,
    job_id: String,
    version: String,
    destination: String,
    files: u64,
}

fn prepare_local_backup_restore(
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

fn publish_prepared_local_restore(prepared: PreparedLocalRestore) -> Result<serde_json::Value> {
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

fn cleanup_failed_local_restore<T>(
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

fn discard_prepared_local_restore(prepared: PreparedLocalRestore) -> Result<()> {
    cleanup_backup_staging(&prepared.parent, &prepared.staging).context(format!(
        "authorization was revoked; restore staging {} could not be removed",
        prepared.restore_id
    ))?;
    remove_restore_staging_receipt(&prepared.parent, &prepared.restore_id).context(format!(
        "restore staging was removed after authorization was revoked, but receipt {} could not be cleared",
        prepared.restore_id
    ))
}

#[async_trait]
impl Plugin for BackupPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.core".into(),
            name: "Backups".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("backup state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/backups".into(),
            title: "Backups".into(),
            icon: "archive".into(),
        }]
    }

    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","jobs":self.list().map(|jobs| jobs.len()).unwrap_or(0)})
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let (source_description, source_example) = if self.snapshot_manager.is_some()
            && self.tree_snapshot_manager.is_some()
        {
            (
                "Persist a managed local backup job. Use snapshot-data/<path> or snapshot-files/<path> for a point-in-time Btrfs snapshot of the selected managed tree. Prefix files/<path> for a live file-explorer source. Use volumes/<root-id>/<container-id>/<volume-id> for a crash-consistent app-volume snapshot, or shared-volumes/<root-id>/<stack-id>/<volume-id> for a stack-shared volume snapshot. Graceful-stop volume forms stop one private-volume container before snapshotting. Snapshot requests fail when the required Btrfs helper is unavailable.",
                serde_json::json!({"id":"documents","name":"Documents","source":"volumes/default/media-server/config","destination":"documents","enabled":true,"keep_versions":7}),
            )
        } else if self.tree_snapshot_manager.is_some() {
            (
                "Persist a managed local backup job. Use snapshot-data/<path> or snapshot-files/<path> for a point-in-time Btrfs snapshot of the selected managed tree. Prefix files/<path> for a live file-explorer source. Snapshot requests fail when the required Btrfs helper is unavailable.",
                serde_json::json!({"id":"documents","name":"Documents","source":"snapshot-data/documents","destination":"documents","enabled":true,"keep_versions":7}),
            )
        } else if self.snapshot_manager.is_some() {
            (
                "Persist a managed local backup job. Prefix files/<path> to select the live file-explorer root. Use volumes/<root-id>/<container-id>/<volume-id> for a Btrfs app-volume snapshot; snapshot requests fail if the privileged Btrfs provider is unavailable.",
                serde_json::json!({"id":"documents","name":"Documents","source":"volumes/default/media-server/config","destination":"documents","enabled":true,"keep_versions":7}),
            )
        } else {
            (
                "Persist a managed local backup job. Prefix a source with files/ to select the file-explorer root; unprefixed paths use managed application data.",
                serde_json::json!({"id":"documents","name":"Documents","source":"files/documents","destination":"documents","enabled":true,"keep_versions":7}),
            )
        };
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List backup jobs".into(),
                description: "List local backup jobs.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Create or update backup job".into(),
                description: source_description.into(),
                kind: OperationKind::Command,
                capability: "backup.manage".into(),
                input_example: source_example,
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove backup job".into(),
                description: "Remove a backup job without deleting stored versions.".into(),
                kind: OperationKind::Command,
                capability: "backup.manage".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "run".into(),
                title: "Run backup".into(),
                description: "Create an immutable local backup version.".into(),
                kind: OperationKind::Command,
                capability: "backup.run".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "list_versions".into(),
                title: "List backup versions".into(),
                description: "List completed versions for a local backup job.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "list_staging".into(),
                title: "List interrupted backup attempts".into(),
                description: "Find staged versions left behind by an interrupted local backup and verify which ones are complete.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "recover_staging".into(),
                title: "Recover an interrupted backup".into(),
                description: "Publish a fully verified staged version or discard a partial staging directory after explicit confirmation.".into(),
                kind: OperationKind::Command,
                capability: "backup.manage".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","action":"publish","confirmation":"RECOVER BACKUP documents VERSION 00000000000000000001 ACTION PUBLISH"}),
            },
            PluginOperation {
                id: "verify".into(),
                title: "Verify backup version".into(),
                description: "Check the file inventory and SHA-256 hashes before restore.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001"}),
            },
            PluginOperation {
                id: "list_contents".into(),
                title: "Browse backup contents".into(),
                description: "Browse a bounded page of a backup inventory. File-backed sources are filtered through the central file.read ACL. This lists manifest names and metadata; run Verify before relying on content integrity.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","prefix":"photos","offset":0,"limit":50}),
            },
            PluginOperation {
                id: "restore".into(),
                title: "Restore backup".into(),
                description: "Restore one verified version into a managed directory or replace an app volume through a protected Btrfs transaction. Shared Compose volumes are restored only after all Docker and Podman consumers are identified and coordinated. Volume replacement requires its exact confirmation phrase.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","destination":"volume:default/jellyfin/config","runtime":"podman","confirmation":"RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME:default/jellyfin/config"}),
            },
            PluginOperation {
                id: "list_restore_staging".into(),
                title: "Inspect interrupted restores".into(),
                description: "List only restore attempts with a private HomeKhelper ownership receipt in this managed destination. Staging without a valid receipt is never listed or removed.".into(),
                kind: OperationKind::Query,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","destination":"files/restored-documents"}),
            },
            PluginOperation {
                id: "recover_restore_staging".into(),
                title: "Clean up an interrupted restore".into(),
                description: "After explicit confirmation, remove only the staging directory named by a valid HomeKhelper ownership receipt. It never deletes or changes the final destination; if publication already happened, only the stale receipt is removed.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","destination":"files/restored-documents","restore_id":"0123456789abcdef0123456789abcdef","confirmation":"DISCARD BACKUP RESTORE documents 0123456789abcdef0123456789abcdef files/restored-documents"}),
            },
            PluginOperation {
                id: "finalize_volume_restore".into(),
                title: "Finish a published volume restore".into(),
                description: "Remove the preserved original after a published restore. Use the restore ID returned if final cleanup was interrupted.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","destination":"volume:default/jellyfin/config","runtime":"podman","restore_id":"01234567-89ab-cdef-0123-456789abcdef"}),
            },
            PluginOperation {
                id: "list_volume_restore_recoveries".into(),
                title: "Inspect interrupted volume restores".into(),
                description: "Show pending volume restores that you are authorized to manage, including the state of each original Docker or Podman consumer.".into(),
                kind: OperationKind::Query,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "resume_volume_restore".into(),
                title: "Resume volume restore".into(),
                description: "Retry stopping or restarting the exact container identities recorded by an interrupted restore. The original volume remains retained until finalization.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"destination":"volume-shared:fast/media-stack/database","runtime":"podman","restore_id":"01234567-89ab-cdef-0123-456789abcdef"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.core".into()),
            "list_volume_restore_recoveries" | "resume_volume_restore" => {
                Ok("plugin:backup.core".into())
            }
            "upsert"
            | "remove"
            | "run"
            | "list_versions"
            | "list_staging"
            | "recover_staging"
            | "verify"
            | "list_contents"
            | "restore"
            | "list_restore_staging"
            | "recover_restore_staging"
            | "finalize_volume_restore" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("backup job id is required")?;
                Ok(format!("backup:{id}"))
            }
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let job: BackupJob = serde_json::from_value(input)?;
                Self::validate(&job)?;
                let _lease = self.begin_data_operation()?;
                self.store()?.put(
                    BACKUP_JOBS_NAMESPACE,
                    &job.id,
                    &serde_json::to_string(&job)?,
                )?;
                Ok(serde_json::to_value(job)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                if !portable_identifier(id) {
                    bail!("backup job id is invalid")
                }
                let _lease = self.begin_data_operation()?;
                self.store()?.delete(BACKUP_JOBS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let lease = self.begin_data_operation()?;
                let job = self.job(id)?;
                if !job.enabled {
                    bail!("backup job is disabled")
                }
                let prepared = BackupSource::prepare_with_tree_snapshot(
                    &job.source,
                    &self.source_root,
                    self.files_root.as_deref(),
                    self.snapshot_manager.clone(),
                    self.tree_snapshot_manager.clone(),
                )
                .await?;
                let backup_root = self.backup_root.clone();
                let source = match prepared.source() {
                    BackupSource::AppVolume(_) => Ok(prepared.path().to_path_buf()),
                    BackupSource::SnapshotData { relative }
                    | BackupSource::SnapshotFiles { relative } => relative
                        .to_str()
                        .context("snapshot backup source path is not UTF-8")
                        .and_then(|relative| {
                            resolve_managed_source(
                                prepared.path(),
                                None,
                                relative,
                                "snapshot backup source",
                            )
                        }),
                    _ => resolve_managed_source(
                        &self.source_root,
                        self.files_root.as_deref(),
                        &job.source,
                        "backup source",
                    ),
                };
                let operation = match source {
                    Ok(source) => {
                        let operation_lease = lease;
                        tokio::task::spawn_blocking(move || {
                            let _operation_lease = operation_lease;
                            run_local_backup_from_source(source, backup_root, job)
                        })
                        .await
                        .map_err(|_| anyhow!("backup worker terminated unexpectedly"))
                        .and_then(|result| result)
                    }
                    Err(error) => Err(error),
                };
                prepared.finish(operation).await
            }
            "list_versions" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let job = self.job(id)?;
                let _lease = self.begin_data_operation()?;
                Ok(serde_json::to_value(list_versions(
                    &self.backup_root,
                    &job,
                )?)?)
            }
            "list_staging" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let job = self.job(id)?;
                let lease = self.begin_data_operation()?;
                tokio::task::spawn_blocking({
                    let backup_root = self.backup_root.clone();
                    move || {
                        let _lease = lease;
                        Ok(serde_json::to_value(list_staging_backups(
                            &backup_root,
                            &job,
                        )?)?)
                    }
                })
                .await
                .map_err(|_| anyhow!("backup staging inventory worker terminated unexpectedly"))?
            }
            "recover_staging" => {
                let recovery: StagingBackupRecovery = serde_json::from_value(input)?;
                if !portable_identifier(&recovery.id) {
                    bail!("backup job id is invalid")
                }
                let job = self.job(&recovery.id)?;
                let lease = self.begin_data_operation()?;
                tokio::task::spawn_blocking({
                    let backup_root = self.backup_root.clone();
                    move || {
                        let _lease = lease;
                        recover_staging_backup(&backup_root, &job, recovery)
                    }
                })
                .await
                .map_err(|_| anyhow!("backup staging recovery worker terminated unexpectedly"))?
            }
            "verify" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let version = input
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .context("backup version is required")?
                    .to_owned();
                let job = self.job(id)?;
                let lease = self.begin_data_operation()?;
                tokio::task::spawn_blocking({
                    let backup_root = self.backup_root.clone();
                    move || {
                        let _lease = lease;
                        let backup = backup_version_directory(&backup_root, &job, &version)?;
                        let manifest = verify_backup(&backup)?;
                        Ok(serde_json::json!({
                            "job_id": job.id,
                            "version": version,
                            "verified": true,
                            "files": manifest.files.len(),
                        }))
                    }
                })
                .await
                .map_err(|_| anyhow!("backup verification worker terminated unexpectedly"))?
            }
            "restore" => bail!("backup restore requires an invocation authorization context"),
            "list_restore_staging" | "recover_restore_staging" | "finalize_volume_restore" => {
                bail!("restore staging recovery requires an invocation authorization context")
            }
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if !matches!(
            operation,
            "list_contents"
                | "restore"
                | "list_restore_staging"
                | "recover_restore_staging"
                | "finalize_volume_restore"
                | "list_volume_restore_recoveries"
                | "resume_volume_restore"
        ) {
            return self.invoke(operation, input).await;
        }
        if matches!(
            operation,
            "list_volume_restore_recoveries" | "resume_volume_restore"
        ) && !context.can("plugin:backup.core", "backup.restore").await?
        {
            bail!("backup.restore denied for volume-restore recovery")
        }
        if operation == "list_volume_restore_recoveries" {
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            let mut visible = Vec::new();
            for restore in manager.list_pending().await? {
                let resource = volume_restore_acl_resource(&restore.target);
                if context.can(&resource, "storage.manage").await? {
                    visible.push(restore);
                }
            }
            return Ok(serde_json::to_value(visible)?);
        }
        if operation == "resume_volume_restore" {
            let destination = input
                .get("destination")
                .and_then(serde_json::Value::as_str)
                .context("restore destination is required")?;
            let target = parse_volume_restore_target(destination, input.get("runtime"), None)?;
            let target = target.context("volume restore destination is required")?;
            if target.shared_scope.is_none() {
                bail!("only shared Compose-volume restores can be resumed")
            }
            let restore_id = input
                .get("restore_id")
                .and_then(serde_json::Value::as_str)
                .context("volume restore ID is required")?;
            if !context
                .can(&volume_restore_acl_resource(&target), "storage.manage")
                .await?
            {
                bail!("storage.manage denied while resuming volume restore")
            }
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            manager.resume(&target, restore_id).await?;
            return Ok(serde_json::json!({"restore_id": restore_id, "resumed": true}));
        }
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .context("backup job id is required")?;
        if operation == "list_contents" {
            let version = input
                .get("version")
                .and_then(serde_json::Value::as_str)
                .context("backup version is required")?
                .to_owned();
            let prefix = input
                .get("prefix")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let offset = input
                .get("offset")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let limit = input
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(50);
            if offset > (MAX_BACKUP_MANIFEST_FILES + MAX_BACKUP_MANIFEST_DIRECTORIES) as u64
                || limit == 0
                || limit > MAX_BACKUP_CONTENT_PAGE_SIZE as u64
            {
                bail!("backup content pagination is outside the allowed limits")
            }
            let job = self.job(id)?;
            let source_relative = job.source.strip_prefix("files/").map(str::to_owned);
            let lease = self.begin_data_operation()?;
            let backup_root = self.backup_root.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _lease = lease;
                list_backup_contents(
                    &backup_root,
                    &job,
                    &version,
                    &prefix,
                    offset as usize,
                    limit as usize,
                )
            })
            .await
            .map_err(|_| anyhow!("backup content inventory worker terminated unexpectedly"))??;
            let Some(source_relative) = source_relative else {
                return Ok(result);
            };
            if !context
                .can(&format!("file:/{source_relative}"), "file.read")
                .await?
            {
                bail!("backup content inventory is not authorized for its Files source")
            }
            let mut visible_entries = Vec::new();
            if let Some(entries) = result.get("entries").and_then(serde_json::Value::as_array) {
                for entry in entries {
                    let relative = entry
                        .get("path")
                        .and_then(serde_json::Value::as_str)
                        .context("backup content entry has no path")?;
                    validate_manifest_relative_path(relative, "backup content entry")?;
                    let mut resource = format!("file:/{source_relative}");
                    let mut allowed = true;
                    for component in Path::new(relative).components() {
                        let Component::Normal(name) = component else {
                            bail!("backup content entry is not a safe relative path")
                        };
                        resource.push('/');
                        resource
                            .push_str(name.to_str().context("backup content path is not UTF-8")?);
                        if !context.can(&resource, "file.read").await? {
                            allowed = false;
                            break;
                        }
                    }
                    if allowed {
                        visible_entries.push(entry.clone());
                    }
                }
            }
            let mut filtered = result;
            filtered["entries"] = serde_json::Value::Array(visible_entries);
            return Ok(filtered);
        }
        let version = if operation == "restore" {
            input
                .get("version")
                .and_then(serde_json::Value::as_str)
                .context("backup version is required")?
                .to_owned()
        } else {
            String::new()
        };
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .context("restore destination is required")?
            .to_owned();
        let job = self.job(id)?;
        if operation == "finalize_volume_restore" {
            let target =
                parse_volume_restore_target(&destination, input.get("runtime"), Some(&job))?
                    .context("volume restore destination is required")?;
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            let restore_id = input
                .get("restore_id")
                .and_then(serde_json::Value::as_str)
                .context("volume restore id is required")?
                .to_owned();
            let resource = volume_restore_acl_resource(&target);
            let backup_resource = format!("backup:{}", job.id);
            if !context
                .revalidate(&backup_resource, "backup.restore")
                .await?
            {
                bail!("backup.restore denied while finalizing app-volume restore")
            }
            if !context.revalidate(&resource, "storage.manage").await? {
                bail!("storage.manage denied while finalizing app-volume restore")
            }
            manager.finalize(&target, &restore_id).await?;
            return Ok(serde_json::json!({"restore_id": restore_id, "finalized": true}));
        }
        let _lease = self.begin_data_operation()?;
        let source_root = self.source_root.clone();
        let files_root = self.files_root.clone();
        let backup_root = self.backup_root.clone();
        if let Some(target) =
            parse_volume_restore_target(&destination, input.get("runtime"), Some(&job))?
        {
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            let resource = volume_restore_acl_resource(&target);
            let backup_resource = format!("backup:{}", job.id);
            if !context
                .revalidate(&backup_resource, "backup.restore")
                .await?
            {
                bail!("backup.restore denied for managed app-volume restore")
            }
            if !context.revalidate(&resource, "storage.manage").await? {
                bail!("storage.manage denied for managed app-volume restore")
            }
            let confirmation = input
                .get("confirmation")
                .and_then(serde_json::Value::as_str)
                .context("exact app-volume restore confirmation is required")?
                .to_owned();
            let destination_kind = if target.shared_scope.is_some() {
                "VOLUME-SHARED"
            } else {
                "VOLUME"
            };
            let expected_confirmation = format!(
                "RESTORE BACKUP {} VERSION {} TO {}:{}/{}/{}",
                job.id,
                version,
                destination_kind,
                target.storage_root_id,
                target.container,
                target.volume
            );
            if confirmation != expected_confirmation {
                bail!("app-volume restore confirmation does not match the target")
            }
            let verify_root = backup_root.clone();
            let verify_job = job.clone();
            let verify_version = version.clone();
            tokio::task::spawn_blocking(move || {
                let backup = backup_version_directory(&verify_root, &verify_job, &verify_version)?;
                let manifest = verify_backup(&backup)?;
                Ok::<usize, anyhow::Error>(manifest.files.len())
            })
            .await
            .map_err(|_| anyhow!("backup verification worker terminated unexpectedly"))??;

            // Authorization is checked before the privileged helper grants a writable staging
            // area. The helper returns only its own path, never a caller-supplied destination.
            let lease = manager.prepare(&target).await?;
            let stage_path = lease.staging_path.clone();
            let restore_root = backup_root.clone();
            let restore_job = job.clone();
            let restore_version = version.clone();
            let staged = tokio::task::spawn_blocking(move || -> Result<u64> {
                let backup =
                    backup_version_directory(&restore_root, &restore_job, &restore_version)?;
                let manifest =
                    verify_backup(&backup).context("verify backup before volume restore")?;
                let mut ignored_manifest = Vec::new();
                let count = copy_tree(
                    &backup,
                    &stage_path,
                    Path::new(""),
                    &mut ignored_manifest,
                    true,
                )?;
                verify_payload(&stage_path, &manifest)
                    .context("verify staged Btrfs restore before publication")?;
                sync_regular_tree_with(&stage_path, &mut |entry| {
                    fs::File::open(entry)
                        .with_context(|| format!("open staged restore entry {}", entry.display()))?
                        .sync_all()
                        .with_context(|| {
                            format!("synchronize staged restore entry {}", entry.display())
                        })
                })?;
                Ok(count)
            })
            .await;
            let staged = match staged {
                Ok(result) => result,
                Err(join_error) => {
                    let error = anyhow!(
                        "app-volume restore extraction worker terminated unexpectedly: {join_error}"
                    );
                    return match manager.abort(&target, &lease.restore_id).await {
                        Ok(()) => Err(error),
                        Err(abort_error) => Err(error).context(format!(
                            "restore staging lease {} needs helper recovery: {abort_error:#}",
                            lease.restore_id
                        )),
                    };
                }
            };
            let staged_files = match staged {
                Ok(files) => files,
                Err(error) => {
                    return match manager.abort(&target, &lease.restore_id).await {
                        Ok(()) => Err(error),
                        Err(abort_error) => Err(error).context(format!(
                            "restore staging lease {} needs helper recovery: {abort_error:#}",
                            lease.restore_id
                        )),
                    };
                }
            };
            for (permission_resource, action, denial_message) in [
                (
                    backup_resource.as_str(),
                    "backup.restore",
                    "backup.restore was revoked before app-volume restore publication",
                ),
                (
                    resource.as_str(),
                    "storage.manage",
                    "storage.manage was revoked before app-volume restore publication",
                ),
            ] {
                let revalidated = match context.revalidate(permission_resource, action).await {
                    Ok(allowed) => allowed,
                    Err(error) => {
                        return Err(abort_volume_restore_after_denial(
                            manager.as_ref(),
                            &target,
                            &lease.restore_id,
                            error,
                        )
                        .await);
                    }
                };
                if !revalidated {
                    return Err(abort_volume_restore_after_denial(
                        manager.as_ref(),
                        &target,
                        &lease.restore_id,
                        anyhow!(denial_message),
                    )
                    .await);
                }
            }
            if let Err(error) = manager
                .commit(&target, &lease.restore_id, &job.id, &version, &confirmation)
                .await
            {
                if target.shared_scope.is_some() {
                    return Err(error).context(format!(
                        "shared-volume restore {} remains recoverable; inspect and resume it with `list_volume_restore_recoveries` and `resume_volume_restore`",
                        lease.restore_id
                    ));
                }
                return match manager.abort(&target, &lease.restore_id).await {
                    Ok(()) => Err(error),
                    Err(abort_error) => Err(error).context(format!(
                        "restore publication failed and lease {} needs helper recovery: {abort_error:#}",
                        lease.restore_id
                    )),
                };
            }
            for (permission_resource, action, denial_message) in [
                (
                    backup_resource.as_str(),
                    "backup.restore",
                    "backup.restore was revoked after volume publication; the original is retained",
                ),
                (
                    resource.as_str(),
                    "storage.manage",
                    "storage.manage was revoked after volume publication; the original is retained",
                ),
            ] {
                let authorized = match context.revalidate(permission_resource, action).await {
                    Ok(authorized) => authorized,
                    Err(error) => {
                        return Err(error).context(format!(
                            "{denial_message}; restore ID {} remains recoverable",
                            lease.restore_id
                        ));
                    }
                };
                if !authorized {
                    bail!(
                        "{denial_message}; restore ID {} remains recoverable",
                        lease.restore_id
                    )
                }
            }
            manager.finalize(&target, &lease.restore_id).await.map_err(|error| {
                    error.context(format!(
                        "restore is published; original volume retained; retry finalize_volume_restore with restore_id {}",
                        lease.restore_id
                    ))
                })?;
            return Ok(serde_json::json!({
                "job_id": job.id,
                "version": version,
                "destination": destination,
                "verified": true,
                "files": staged_files,
                "restore_id": lease.restore_id,
                "published": true,
            }));
        }
        if operation == "list_restore_staging" {
            let parent_resource = restore_acl_resources(&destination, &[], &[])?;
            if !context.can(&parent_resource[0], "file.read").await? {
                bail!("restore staging inventory is not authorized for this destination")
            }
            let inventory_destination = destination.clone();
            let inventory = tokio::task::spawn_blocking(move || {
                list_restore_staging(
                    &source_root,
                    files_root.as_deref(),
                    &backup_root,
                    &job,
                    &inventory_destination,
                )
                .and_then(|staging| Ok(serde_json::to_value(staging)?))
            })
            .await
            .map_err(|_| anyhow!("restore staging inventory worker terminated unexpectedly"))??;
            if let Some(entries) = inventory.as_array() {
                for entry in entries {
                    let restore_id = entry
                        .get("restore_id")
                        .and_then(serde_json::Value::as_str)
                        .context("restore inventory entry has no id")?;
                    for resource in restore_staging_acl_resources(&destination, restore_id)?
                        .into_iter()
                        .skip(1)
                    {
                        if !context.can(&resource, "file.read").await? {
                            bail!("restore staging inventory is not authorized for this entry")
                        }
                    }
                }
            }
            return Ok(inventory);
        }
        if operation == "recover_restore_staging" {
            let restore_id = input
                .get("restore_id")
                .and_then(serde_json::Value::as_str)
                .context("restore staging id is required")?
                .to_owned();
            let confirmation = input
                .get("confirmation")
                .and_then(serde_json::Value::as_str)
                .context("restore staging confirmation is required")?
                .to_owned();
            for resource in restore_staging_acl_resources(&destination, &restore_id)? {
                if !context.can(&resource, "file.write").await? {
                    bail!("restore staging cleanup is not authorized for this destination")
                }
            }
            let recovery = RestoreStagingRecovery {
                id: id.to_owned(),
                restore_id,
                destination,
                confirmation,
            };
            return tokio::task::spawn_blocking(move || {
                recover_restore_staging(&source_root, files_root.as_deref(), &job, &recovery)
            })
            .await
            .map_err(|_| anyhow!("restore staging recovery worker terminated unexpectedly"))?;
        }
        let preflight_root = backup_root.clone();
        let preflight_source = source_root.clone();
        let preflight_files = files_root.clone();
        let preflight_job = job.clone();
        let preflight_version = version.clone();
        let preflight_destination = destination.clone();
        let resources = tokio::task::spawn_blocking(move || {
            let backup =
                backup_version_directory(&preflight_root, &preflight_job, &preflight_version)?;
            let manifest = verify_backup(&backup).context("verify backup before ACL checks")?;
            restore_target_with_files(
                &preflight_source,
                preflight_files.as_deref(),
                &preflight_destination,
            )?;
            restore_acl_resources_for_manifest(&preflight_destination, &backup, &manifest)
        })
        .await
        .map_err(|_| anyhow!("backup restore authorization worker terminated unexpectedly"))??;
        for resource in &resources {
            if !context.can(resource, "file.write").await? {
                bail!(
                    "backup restore is not authorized for its destination and every restored file"
                )
            }
        }
        let prepare_resources = resources.clone();
        let prepare_root = source_root.clone();
        let prepare_files = files_root.clone();
        let prepare_backup = backup_root.clone();
        let prepare_job = job.clone();
        let prepare_version = version.clone();
        let prepare_destination = destination.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_local_backup_restore(
                prepare_root,
                prepare_files,
                prepare_backup,
                prepare_job,
                &prepare_version,
                &prepare_destination,
                Some(&prepare_resources),
            )
        })
        .await
        .map_err(|_| anyhow!("backup restore staging worker terminated unexpectedly"))??;

        let backup_resource = format!("backup:{}", job.id);
        let mut authorization_error = match context
            .revalidate(&backup_resource, "backup.restore")
            .await
            .with_context(|| format!("revalidate backup restore permission for {backup_resource}"))
        {
            Ok(true) => None,
            Ok(false) => Some(anyhow!(
                "backup.restore permission was revoked before publication"
            )),
            Err(error) => Some(error),
        };
        for resource in &resources {
            if authorization_error.is_some() {
                break;
            }
            match context
                .revalidate(resource, "file.write")
                .await
                .with_context(|| format!("revalidate backup restore authorization for {resource}"))
            {
                Ok(true) => {}
                Ok(false) => {
                    authorization_error = Some(anyhow!(
                        "backup restore file.write permission was revoked before publication"
                    ));
                    break;
                }
                Err(error) => {
                    authorization_error = Some(error);
                    break;
                }
            }
        }
        if let Some(error) = authorization_error {
            let cleanup =
                tokio::task::spawn_blocking(move || discard_prepared_local_restore(prepared))
                    .await
                    .map_err(|_| {
                        anyhow!("backup restore cleanup worker terminated unexpectedly")
                    })?;
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(error.context(format!(
                    "backup restore authorization failed and staging cleanup also failed: {cleanup_error:#}"
                ))),
            };
        }

        tokio::task::spawn_blocking(move || publish_prepared_local_restore(prepared))
            .await
            .map_err(|_| anyhow!("backup restore publish worker terminated unexpectedly"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_auth::Subject;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext};
    use std::sync::atomic::AtomicUsize;

    struct FileWritePolicy {
        denied_resource: Option<String>,
    }

    struct RevokingFileWritePolicy {
        calls: AtomicUsize,
        allowed_calls: usize,
    }

    struct BackupContentReadPolicy {
        denied_file: String,
    }

    #[async_trait]
    impl InvocationAuthorizer for FileWritePolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(match action {
                "backup.restore" => true,
                "file.write" => self.denied_resource.as_deref() != Some(resource),
                _ => false,
            })
        }
    }

    #[async_trait]
    impl InvocationAuthorizer for RevokingFileWritePolicy {
        async fn can(&self, _: &str, action: &str) -> Result<bool> {
            match action {
                "backup.restore" => Ok(true),
                "file.write" => {
                    let call = self.calls.fetch_add(1, Ordering::SeqCst);
                    Ok(call < self.allowed_calls)
                }
                _ => Ok(false),
            }
        }
    }

    #[async_trait]
    impl InvocationAuthorizer for BackupContentReadPolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(match action {
                "backup.view" => resource == "backup:documents",
                "file.read" => resource != self.denied_file,
                _ => false,
            })
        }
    }

    fn file_write_context(denied_resource: Option<&str>) -> InvocationContext {
        InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(FileWritePolicy {
                denied_resource: denied_resource.map(str::to_owned),
            }),
        )
    }

    struct VolumeRestorePolicy {
        storage_manage_checks: AtomicUsize,
        storage_manage_checks_before_revocation: Option<usize>,
        backup_restore_checks: AtomicUsize,
        backup_restore_checks_before_revocation: Option<usize>,
    }

    #[async_trait]
    impl InvocationAuthorizer for VolumeRestorePolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            if resource == "backup:documents" && action == "backup.restore" {
                let check = self.backup_restore_checks.fetch_add(1, Ordering::AcqRel);
                return Ok(self
                    .backup_restore_checks_before_revocation
                    .is_none_or(|allowed_checks| check < allowed_checks));
            }
            if resource == "storage:workload-volume/media-stack/config"
                && action == "storage.manage"
            {
                let check = self.storage_manage_checks.fetch_add(1, Ordering::AcqRel);
                return Ok(self
                    .storage_manage_checks_before_revocation
                    .is_none_or(|allowed_checks| check < allowed_checks));
            }
            anyhow::bail!("unexpected app-volume restore ACL check")
        }
    }

    struct AllowVolumeRestorePolicy;

    #[async_trait]
    impl InvocationAuthorizer for AllowVolumeRestorePolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            if resource == "backup:documents" && action == "backup.restore" {
                return Ok(true);
            }
            anyhow::ensure!(
                resource == "storage:workload-volume/media-server/config"
                    && action == "storage.manage",
                "unexpected app-volume restore ACL check"
            );
            Ok(true)
        }
    }

    struct VolumeRecoveryPolicy {
        allow_storage_manage: bool,
    }

    #[async_trait]
    impl InvocationAuthorizer for VolumeRecoveryPolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            match (resource, action) {
                ("plugin:backup.core", "backup.restore") => Ok(true),
                ("storage:workload-volume/media-stack/database", "storage.manage") => {
                    Ok(self.allow_storage_manage)
                }
                _ => anyhow::bail!("unexpected volume recovery ACL check"),
            }
        }
    }

    struct VolumeRestoreFixture {
        path: PathBuf,
        calls: std::sync::Mutex<Vec<String>>,
        pending: Vec<homekhelper_backup_source::AppVolumeRestoreStatus>,
    }

    #[async_trait]
    impl AppVolumeRestoreManager for VolumeRestoreFixture {
        async fn prepare(
            &self,
            target: &AppVolumeRestoreTarget,
        ) -> Result<homekhelper_backup_source::AppVolumeRestoreLease> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("prepare:{}/{}", target.container, target.volume));
            create_private_directory(&self.path)?;
            Ok(homekhelper_backup_source::AppVolumeRestoreLease {
                restore_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
                staging_path: self.path.clone(),
            })
        }

        async fn commit(
            &self,
            _: &AppVolumeRestoreTarget,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<()> {
            self.calls.lock().unwrap().push("commit".into());
            Ok(())
        }

        async fn finalize(&self, _: &AppVolumeRestoreTarget, _: &str) -> Result<()> {
            self.calls.lock().unwrap().push("finalize".into());
            Ok(())
        }

        async fn abort(&self, _: &AppVolumeRestoreTarget, _: &str) -> Result<()> {
            self.calls.lock().unwrap().push("abort".into());
            fs::remove_dir_all(&self.path).context("remove test restore staging")?;
            Ok(())
        }

        async fn resume(&self, _: &AppVolumeRestoreTarget, _: &str) -> Result<()> {
            self.calls.lock().unwrap().push("resume".into());
            Ok(())
        }

        async fn list_pending(
            &self,
        ) -> Result<Vec<homekhelper_backup_source::AppVolumeRestoreStatus>> {
            Ok(self.pending.clone())
        }
    }

    struct SnapshotFixture {
        path: PathBuf,
        publication_root: PathBuf,
        released: AtomicUsize,
        published_at_release: std::sync::atomic::AtomicBool,
    }

    struct ManagedTreeSnapshotFixture {
        path: PathBuf,
        released: AtomicUsize,
    }

    #[async_trait]
    impl ManagedTreeSnapshotManager for ManagedTreeSnapshotFixture {
        async fn create(
            &self,
            root: homekhelper_backup_source::ManagedTreeRoot,
        ) -> Result<homekhelper_backup_source::BackupSnapshotLease> {
            let selected = match root {
                homekhelper_backup_source::ManagedTreeRoot::Data => "data",
                homekhelper_backup_source::ManagedTreeRoot::Files => "files",
            };
            fs::create_dir_all(&self.path)?;
            let read_only_path = self.path.join(selected);
            create_private_directory(&read_only_path)?;
            Ok(homekhelper_backup_source::BackupSnapshotLease {
                lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
                read_only_path,
            })
        }

        async fn release(&self, lease_id: &str) -> Result<()> {
            anyhow::ensure!(
                lease_id == "123e4567-e89b-42d3-a456-426614174000",
                "unexpected managed-tree snapshot lease id"
            );
            self.released.fetch_add(1, Ordering::AcqRel);
            fs::remove_dir_all(&self.path).context("remove test managed-tree snapshot lease")?;
            Ok(())
        }
    }

    #[async_trait]
    impl AppVolumeSnapshotManager for SnapshotFixture {
        async fn create(
            &self,
            _: &homekhelper_backup_source::AppVolumeSource,
        ) -> Result<homekhelper_backup_source::BackupSnapshotLease> {
            Ok(homekhelper_backup_source::BackupSnapshotLease {
                lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
                read_only_path: self.path.clone(),
            })
        }

        async fn release(&self, lease_id: &str) -> Result<()> {
            anyhow::ensure!(
                lease_id == "123e4567-e89b-42d3-a456-426614174000",
                "unexpected lease id"
            );
            let published = fs::read_dir(&self.publication_root)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(std::result::Result::ok)
                .any(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
                        && entry.path().join(BACKUP_MANIFEST).is_file()
                });
            self.published_at_release
                .store(published, Ordering::Release);
            self.released.fetch_add(1, Ordering::AcqRel);
            fs::remove_dir_all(&self.path).context("delete test snapshot lease")?;
            Ok(())
        }
    }

    fn job() -> BackupJob {
        BackupJob {
            id: "documents".into(),
            name: "Documents".into(),
            source: "documents".into(),
            destination: "documents".into(),
            enabled: true,
            keep_versions: None,
        }
    }

    #[tokio::test]
    async fn managed_tree_snapshot_is_released_when_source_resolution_fails() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-tree-snapshot-cleanup-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let backup_root = root.join("backups");
        fs::create_dir_all(&source_root)?;
        let lease_path = root
            .join("state-backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000");
        let manager = Arc::new(ManagedTreeSnapshotFixture {
            path: lease_path.clone(),
            released: AtomicUsize::new(0),
        });
        let plugin = BackupPlugin::new(&source_root, &backup_root)
            .with_tree_snapshot_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        let mut backup_job = job();
        backup_job.source = "snapshot-data/missing".into();
        plugin
            .invoke("upsert", serde_json::to_value(backup_job)?)
            .await?;

        let result = plugin
            .invoke("run", serde_json::json!({"id":"documents"}))
            .await;
        assert!(result.is_err());
        assert_eq!(manager.released.load(Ordering::Acquire), 1);
        assert!(!lease_path.exists());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn local_backup_manifest_reader_rejects_oversized_files_and_accepts_valid_data() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-bounded-manifest-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        let manifest = root.join(BACKUP_MANIFEST);
        fs::write(&manifest, br#"{"schema_version":1,"files":[]}"#).unwrap();
        assert_eq!(
            read_bounded_backup_manifest(&manifest).unwrap(),
            br#"{"schema_version":1,"files":[]}"#
        );

        fs::OpenOptions::new()
            .write(true)
            .open(&manifest)
            .unwrap()
            .set_len(MAX_BACKUP_MANIFEST_BYTES + 1)
            .unwrap();
        assert!(read_bounded_backup_manifest(&manifest).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_content_inventory_is_bounded_sorted_and_confined_to_prefixes() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-content-inventory-{}",
            Uuid::new_v4().simple()
        ));
        let version = "20261201090000000001";
        let backup = root.join("documents").join(version);
        fs::create_dir_all(backup.join("photos/vacation"))?;
        fs::write(backup.join("readme.txt"), b"hello")?;
        fs::write(backup.join("photos/vacation/photo.jpg"), b"photo")?;
        let manifest = BackupManifest {
            schema_version: BACKUP_MANIFEST_VERSION,
            files: vec![
                BackupManifestFile {
                    path: "photos/vacation/photo.jpg".into(),
                    size: 5,
                    sha256: "a".repeat(64),
                    mode: Some(0o644),
                },
                BackupManifestFile {
                    path: "readme.txt".into(),
                    size: 5,
                    sha256: "b".repeat(64),
                    mode: Some(0o600),
                },
            ],
            directories: Some(vec!["photos".into(), "photos/vacation".into()]),
        };
        fs::write(backup.join(BACKUP_MANIFEST), serde_json::to_vec(&manifest)?)?;
        let job = BackupJob {
            id: "documents".into(),
            name: "Documents".into(),
            source: "documents".into(),
            destination: "documents".into(),
            enabled: true,
            keep_versions: None,
        };

        let first = list_backup_contents(&root, &job, version, "", 0, 1)?;
        assert_eq!(first["entries"][0]["path"], "photos");
        assert_eq!(first["entries"][0]["kind"], "directory");
        assert_eq!(first["has_more"], true);
        assert_eq!(first["next_offset"], 1);

        let readme = list_backup_contents(&root, &job, version, "", 1, 50)?;
        assert_eq!(readme["entries"][0]["path"], "readme.txt");
        assert_eq!(readme["entries"][0]["size"], 5);
        assert_eq!(readme["verified"], false);

        let nested = list_backup_contents(&root, &job, version, "photos", 0, 50)?;
        assert_eq!(nested["entries"][0]["path"], "photos/vacation");
        assert_eq!(nested["entries"][0]["kind"], "directory");
        assert!(list_backup_contents(&root, &job, version, "../escape", 0, 50).is_err());
        assert!(list_backup_contents(&root, &job, version, "", 0, 101).is_err());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn backup_content_inventory_filters_files_through_central_read_acl() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-content-acl-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let files_root = root.join("files");
        let backup_root = root.join("backups");
        fs::create_dir_all(files_root.join("docs/nested"))?;
        fs::write(files_root.join("docs/nested/allowed.txt"), b"allowed")?;
        fs::write(files_root.join("docs/nested/secret.txt"), b"secret")?;
        let mut files_job = job();
        files_job.source = "files/docs".into();
        let result = run_local_backup_with_files(
            source_root.clone(),
            Some(files_root.clone()),
            backup_root.clone(),
            files_job.clone(),
        )?;
        let version = result["version"]
            .as_str()
            .context("backup version missing")?;
        let plugin = BackupPlugin::new(&source_root, &backup_root).with_files_root(&files_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke("upsert", serde_json::to_value(files_job)?)
            .await?;
        let context = InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(BackupContentReadPolicy {
                denied_file: "file:/docs/nested/secret.txt".into(),
            }),
        );

        let root_page = plugin
            .invoke_with_context(
                "list_contents",
                serde_json::json!({"id":"documents", "version":version}),
                context.clone(),
            )
            .await?;
        assert_eq!(root_page["entries"][0]["path"], "nested");
        let nested_page = plugin
            .invoke_with_context(
                "list_contents",
                serde_json::json!({"id":"documents", "version":version, "prefix":"nested"}),
                context,
            )
            .await?;
        assert_eq!(nested_page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(nested_page["entries"][0]["path"], "nested/allowed.txt");
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn backup_manifest_walk_enforces_directory_count_and_recursion_limits() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-manifest-tree-limits-{nonce}"));
        fs::create_dir_all(root.join("first")).unwrap();
        fs::create_dir(root.join("second")).unwrap();

        let mut entries = Vec::new();
        manifest_files_with_limits(&root, Path::new(""), &mut entries, &mut 0, 0, 2, 4).unwrap();
        assert!(entries.is_empty());
        let error =
            manifest_files_with_limits(&root, Path::new(""), &mut Vec::new(), &mut 0, 0, 1, 4)
                .unwrap_err();
        assert!(error.to_string().contains("maximum of 1 directories"));

        fs::remove_dir_all(&root).unwrap();
        fs::create_dir_all(root.join("one/two/three")).unwrap();
        let mut entries = Vec::new();
        manifest_files_with_limits(&root, Path::new(""), &mut entries, &mut 0, 0, 3, 3).unwrap();
        let error =
            manifest_files_with_limits(&root, Path::new(""), &mut Vec::new(), &mut 0, 0, 3, 2)
                .unwrap_err();
        assert!(error.to_string().contains("maximum directory depth of 2"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn schema_v1_backup_without_recorded_modes_remains_restorable() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-legacy-mode-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        let payload = b"legacy backup payload";
        fs::write(root.join("settings.ini"), payload).unwrap();
        let manifest = serde_json::json!({
            "schema_version": LEGACY_BACKUP_MANIFEST_VERSION,
            "files": [{
                "path": "settings.ini",
                "size": payload.len(),
                "sha256": format!("{:x}", Sha256::digest(payload)),
            }]
        });
        fs::write(
            root.join(BACKUP_MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let verified = verify_backup(&root).unwrap();
        assert_eq!(verified.files[0].mode, None);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn local_backup_manifest_reader_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-manifest-link-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        let outside = root.join("outside.json");
        let manifest = root.join(BACKUP_MANIFEST);
        fs::write(&outside, br#"{"schema_version":1,"files":[]}"#).unwrap();
        symlink(outside, &manifest).unwrap();
        assert!(read_bounded_backup_manifest(&manifest).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_acl_resources_cover_destination_intermediate_directories_and_files() {
        let files = vec![BackupManifestFile {
            path: "nested/deep/note.txt".into(),
            size: 4,
            sha256: "a".repeat(64),
            mode: Some(0o600),
        }];
        assert_eq!(
            restore_acl_resources(
                "files/restored",
                &files,
                &["nested".into(), "nested/deep".into()],
            )
            .unwrap(),
            vec![
                "file:/restored".to_owned(),
                "file:/restored/nested".to_owned(),
                "file:/restored/nested/deep".to_owned(),
                "file:/restored/nested/deep/note.txt".to_owned(),
            ]
        );
        assert!(restore_acl_resources("files/../escape", &files, &[]).is_err());
        let invalid_file = BackupManifestFile {
            path: "nested/../outside.txt".into(),
            size: 1,
            sha256: "b".repeat(64),
            mode: Some(0o600),
        };
        assert!(restore_acl_resources("restored", &[invalid_file], &[]).is_err());
    }

    #[test]
    fn direct_volume_restore_destinations_are_typed_and_stack_scoped() {
        let target = parse_volume_restore_target(
            "volume:fast-btrfs/media-server/config",
            Some(&serde_json::json!("podman")),
            Some(&job()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(target.storage_root_id, "fast-btrfs");
        assert_eq!(target.container, "media-server");
        assert_eq!(target.volume, "config");
        assert_eq!(target.shared_scope, None);
        assert_eq!(
            volume_restore_acl_resource(&target),
            "storage:workload-volume/media-server/config"
        );
        assert!(
            parse_volume_restore_target(
                "volume:fast-btrfs/../etc/passwd",
                Some(&serde_json::json!("podman")),
                Some(&job()),
            )
            .is_err()
        );
        let shared = parse_volume_restore_target(
            "volume-shared:fast-btrfs/media-stack/database",
            Some(&serde_json::json!("podman")),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(shared.container, "media-stack");
        assert_eq!(shared.shared_scope.as_deref(), Some("media-stack"));
        assert_eq!(
            volume_restore_acl_resource(&shared),
            "storage:workload-volume/media-stack/database"
        );
    }

    #[tokio::test]
    async fn plugin_restore_checks_destination_and_file_acls_before_publication() -> Result<()> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-restore-acl-{nonce}"));
        let source_root = root.join("data");
        let files_root = root.join("files");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents/nested"))?;
        fs::create_dir_all(&files_root)?;
        fs::write(source_root.join("documents/nested/note.txt"), b"safe")?;
        let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
        let version = result["version"]
            .as_str()
            .context("backup version missing")?;
        let plugin = BackupPlugin::new(&source_root, &backup_root).with_files_root(&files_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke("upsert", serde_json::to_value(job())?)
            .await?;

        assert!(
            plugin
                .invoke("restore", serde_json::json!({}))
                .await
                .is_err()
        );
        let denied_directory = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"files/denied-directory"
                }),
                file_write_context(Some("file:/denied-directory")),
            )
            .await;
        assert!(denied_directory.is_err());
        assert!(!files_root.join("denied-directory").exists());

        let denied_file = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"files/denied-file"
                }),
                file_write_context(Some("file:/denied-file/nested/note.txt")),
            )
            .await;
        assert!(denied_file.is_err());
        assert!(!files_root.join("denied-file").exists());

        let denied_nested_directory = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"files/denied-nested-directory"
                }),
                file_write_context(Some("file:/denied-nested-directory/nested")),
            )
            .await;
        assert!(denied_nested_directory.is_err());
        assert!(!files_root.join("denied-nested-directory").exists());

        let restored = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"files/restored"
                }),
                file_write_context(None),
            )
            .await?;
        assert_eq!(restored["files"], 1);
        let restore_id = restored["restore_id"].as_str().unwrap();
        assert!(!restore_receipt_path(&files_root, restore_id)?.exists());
        assert_eq!(
            fs::read(files_root.join("restored/nested/note.txt"))?,
            b"safe"
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn local_restore_cleans_staging_when_file_acl_is_revoked_before_publish() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-restore-acl-revocation-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let files_root = root.join("files");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents/nested"))?;
        fs::create_dir_all(&files_root)?;
        fs::write(source_root.join("documents/nested/note.txt"), b"safe")?;
        let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
        let version = result["version"]
            .as_str()
            .context("backup version missing")?;
        let plugin = BackupPlugin::new(&source_root, &backup_root).with_files_root(&files_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke("upsert", serde_json::to_value(job())?)
            .await?;
        let policy = Arc::new(RevokingFileWritePolicy {
            calls: AtomicUsize::new(0),
            // Destination, nested directory, and file checks pass during preflight. The first
            // publication recheck is denied after the restore has been staged and synchronized.
            allowed_calls: 3,
        });
        let error = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"files/revoked-restore"
                }),
                InvocationContext::new(Subject::bootstrap_admin(), policy.clone()),
            )
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("permission was revoked before publication"));
        assert_eq!(policy.calls.load(Ordering::SeqCst), 4);
        assert!(!files_root.join("revoked-restore").exists());
        assert!(fs::read_dir(&files_root)?.next().is_none());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn shared_docker_volume_restore_aborts_staging_when_acl_is_revoked_before_commit()
    -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-restore-acl-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let backup_root = root.join("backups");
        let stage = root.join("helper-staging");
        fs::create_dir_all(source_root.join("documents"))?;
        fs::write(source_root.join("documents/settings.ini"), b"volume data")?;
        let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
        let version = result["version"].as_str().unwrap();

        let manager = Arc::new(VolumeRestoreFixture {
            path: stage.clone(),
            calls: std::sync::Mutex::new(Vec::new()),
            pending: Vec::new(),
        });
        let plugin =
            BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke("upsert", serde_json::to_value(job())?)
            .await?;

        let confirmation = format!(
            "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-stack/config"
        );
        let context = InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(VolumeRestorePolicy {
                storage_manage_checks: AtomicUsize::new(0),
                storage_manage_checks_before_revocation: Some(1),
                backup_restore_checks: AtomicUsize::new(0),
                backup_restore_checks_before_revocation: None,
            }),
        );
        let result = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"volume-shared:fast-btrfs/media-stack/config",
                    "runtime":"docker",
                    "confirmation":confirmation,
                }),
                context,
            )
            .await;
        assert!(result.is_err());
        let calls = manager.calls.lock().unwrap().clone();
        assert_eq!(calls, ["prepare:media-stack/config", "abort"]);
        assert!(!calls.iter().any(|call| call == "commit"));
        assert!(!stage.exists());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn shared_docker_volume_restore_rechecks_backup_acl_before_publication() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-restore-backup-acl-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let backup_root = root.join("backups");
        let stage = root.join("helper-staging");
        fs::create_dir_all(source_root.join("documents"))?;
        fs::write(source_root.join("documents/settings.ini"), b"volume data")?;
        let backup = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
        let version = backup["version"].as_str().unwrap();
        let manager = Arc::new(VolumeRestoreFixture {
            path: stage.clone(),
            calls: std::sync::Mutex::new(Vec::new()),
            pending: Vec::new(),
        });
        let plugin =
            BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke("upsert", serde_json::to_value(job())?)
            .await?;
        let confirmation = format!(
            "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-stack/config"
        );
        let result = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"volume-shared:fast-btrfs/media-stack/config",
                    "runtime":"docker",
                    "confirmation":confirmation,
                }),
                InvocationContext::new(
                    Subject::bootstrap_admin(),
                    Arc::new(VolumeRestorePolicy {
                        storage_manage_checks: AtomicUsize::new(0),
                        storage_manage_checks_before_revocation: None,
                        backup_restore_checks: AtomicUsize::new(0),
                        backup_restore_checks_before_revocation: Some(1),
                    }),
                ),
            )
            .await;
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("backup.restore was revoked"));
        assert_eq!(
            manager.calls.lock().unwrap().as_slice(),
            ["prepare:media-stack/config", "abort"]
        );
        assert!(
            !stage.exists(),
            "only the helper-issued staging lease is removed"
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn shared_docker_restore_keeps_original_when_acl_is_revoked_before_finalize() -> Result<()>
    {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-restore-finalize-acl-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let backup_root = root.join("backups");
        let stage = root.join("helper-staging");
        fs::create_dir_all(source_root.join("documents"))?;
        fs::write(source_root.join("documents/settings.ini"), b"volume data")?;
        let backup = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
        let version = backup["version"].as_str().unwrap();
        let manager = Arc::new(VolumeRestoreFixture {
            path: stage.clone(),
            calls: std::sync::Mutex::new(Vec::new()),
            pending: Vec::new(),
        });
        let plugin =
            BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke("upsert", serde_json::to_value(job())?)
            .await?;
        let confirmation = format!(
            "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-stack/config"
        );
        let result = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"volume-shared:fast-btrfs/media-stack/config",
                    "runtime":"docker",
                    "confirmation":confirmation,
                }),
                InvocationContext::new(
                    Subject::bootstrap_admin(),
                    Arc::new(VolumeRestorePolicy {
                        storage_manage_checks: AtomicUsize::new(0),
                        storage_manage_checks_before_revocation: None,
                        backup_restore_checks: AtomicUsize::new(0),
                        backup_restore_checks_before_revocation: Some(2),
                    }),
                ),
            )
            .await;
        assert!(result.is_err());
        assert!(format!("{:#}", result.unwrap_err()).contains("original is retained"));
        let calls = manager.calls.lock().unwrap().clone();
        assert_eq!(calls, ["prepare:media-stack/config", "commit"]);
        assert!(!calls.iter().any(|call| call == "finalize"));
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn shared_compose_volume_restore_uses_recoverable_helper_transaction() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-shared-volume-restore-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let backup_root = root.join("backups");
        let stage = root.join("helper-staging");
        fs::create_dir_all(source_root.join("documents"))?;
        fs::write(source_root.join("documents/settings.ini"), b"shared data")?;
        let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
        let version = result["version"]
            .as_str()
            .context("backup version missing")?;

        let manager = Arc::new(VolumeRestoreFixture {
            path: stage.clone(),
            calls: std::sync::Mutex::new(Vec::new()),
            pending: Vec::new(),
        });
        let plugin =
            BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke("upsert", serde_json::to_value(job())?)
            .await?;

        let confirmation = format!(
            "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-server/config"
        );
        let result = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "destination":"volume-shared:fast-btrfs/media-server/config",
                    "runtime":"podman",
                    "confirmation":confirmation,
                }),
                InvocationContext::new(
                    Subject::bootstrap_admin(),
                    Arc::new(AllowVolumeRestorePolicy),
                ),
            )
            .await?;

        assert_eq!(result["files"], 1);
        assert_eq!(
            manager.calls.lock().unwrap().as_slice(),
            ["prepare:media-server/config", "commit", "finalize"]
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn volume_restore_recovery_listing_and_resume_are_acl_protected() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-volume-restore-recovery-acl-{}",
            Uuid::new_v4().simple()
        ));
        let target = AppVolumeRestoreTarget {
            runtime: serde_json::from_value(serde_json::json!("docker"))?,
            storage_root_id: "fast-btrfs".to_owned(),
            container: "media-stack".to_owned(),
            volume: "database".to_owned(),
            shared_scope: Some("media-stack".to_owned()),
        };
        let manager = Arc::new(VolumeRestoreFixture {
            path: root.join("staging"),
            calls: std::sync::Mutex::new(Vec::new()),
            pending: vec![homekhelper_backup_source::AppVolumeRestoreStatus {
                restore_id: "01234567-89ab-cdef-0123-456789abcdef".to_owned(),
                target: target.clone(),
                state: "restart_incomplete".to_owned(),
                consumers: vec![],
            }],
        });
        let plugin = BackupPlugin::new(root.join("data"), root.join("backups"))
            .with_restore_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        let denied = InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(VolumeRecoveryPolicy {
                allow_storage_manage: false,
            }),
        );
        let denied_listing = plugin
            .invoke_with_context(
                "list_volume_restore_recoveries",
                serde_json::json!({}),
                denied.clone(),
            )
            .await?;
        assert!(denied_listing.as_array().unwrap().is_empty());
        assert!(
            plugin
                .invoke_with_context(
                    "resume_volume_restore",
                    serde_json::json!({
                        "destination":"volume-shared:fast-btrfs/media-stack/database",
                        "restore_id":"01234567-89ab-cdef-0123-456789abcdef"
                    }),
                    denied,
                )
                .await
                .is_err()
        );
        assert!(manager.calls.lock().unwrap().is_empty());

        let allowed = InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(VolumeRecoveryPolicy {
                allow_storage_manage: true,
            }),
        );
        let listing = plugin
            .invoke_with_context(
                "list_volume_restore_recoveries",
                serde_json::json!({}),
                allowed.clone(),
            )
            .await?;
        assert_eq!(listing.as_array().unwrap().len(), 1);
        assert_eq!(listing[0]["state"], "restart_incomplete");
        plugin
            .invoke_with_context(
                "resume_volume_restore",
                serde_json::json!({
                    "destination":"volume-shared:fast-btrfs/media-stack/database",
                    "restore_id":"01234567-89ab-cdef-0123-456789abcdef"
                }),
                allowed,
            )
            .await?;
        assert_eq!(manager.calls.lock().unwrap().as_slice(), ["resume"]);
        fs::remove_dir_all(root).ok();
        Ok(())
    }

    #[test]
    fn restore_receipts_allow_explicit_cleanup_without_touching_unmarked_or_final_paths() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-restore-recovery-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("data");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents/nested")).unwrap();
        fs::write(
            source_root.join("documents/nested/note.txt"),
            b"restore receipt",
        )
        .unwrap();
        let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
        let version = created["version"].as_str().unwrap();
        let backup = backup_version_directory(&backup_root, &job(), version).unwrap();
        let manifest = verify_backup(&backup).unwrap();

        let restore_id = "0123456789abcdef0123456789abcdef";
        let stage_name = restore_staging_name(restore_id).unwrap();
        let stage = source_root.join(&stage_name);
        create_private_directory(&stage).unwrap();
        copy_tree(&backup, &stage, Path::new(""), &mut Vec::new(), true).unwrap();
        let receipt = RestoreStagingReceipt {
            schema_version: RESTORE_STAGING_SCHEMA,
            restore_id: restore_id.into(),
            job_id: job().id,
            version: version.into(),
            destination: "restored".into(),
            staging_name: stage_name,
            manifest_sha256: restore_manifest_digest(&manifest).unwrap(),
        };
        create_restore_staging_receipt(&source_root, &receipt).unwrap();
        let unmarked = source_root.join(".homekhelper-restore-unmarked.staging");
        fs::create_dir(&unmarked).unwrap();
        fs::write(unmarked.join("keep.txt"), b"never delete unmarked staging").unwrap();

        let inventory =
            list_restore_staging(&source_root, None, &backup_root, &job(), "restored").unwrap();
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].restore_id, restore_id);
        assert!(inventory[0].staging_present);
        assert!(inventory[0].staging_verified);
        assert!(!inventory[0].destination_present);

        let recovery = RestoreStagingRecovery {
            id: "documents".into(),
            restore_id: restore_id.into(),
            destination: "restored".into(),
            confirmation: format!("DISCARD BACKUP RESTORE documents {restore_id} restored"),
        };
        let result = recover_restore_staging(&source_root, None, &job(), &recovery).unwrap();
        assert_eq!(result["staging_removed"], true);
        assert_eq!(result["destination_touched"], false);
        assert!(!stage.exists());
        assert!(
            !restore_receipt_path(&source_root, restore_id)
                .unwrap()
                .exists()
        );
        assert!(!source_root.join("restored").exists());
        assert!(unmarked.join("keep.txt").is_file());
        assert_eq!(
            recover_restore_staging(&source_root, None, &job(), &recovery).unwrap()["already_clean"],
            true
        );
        assert!(unmarked.join("keep.txt").is_file());

        // Simulate a SIGKILL after atomic publication but before receipt removal. Recovery may
        // remove only the stale receipt; the final destination remains untouched.
        let published_id = "fedcba9876543210fedcba9876543210";
        let published_stage_name = restore_staging_name(published_id).unwrap();
        let published_receipt = RestoreStagingReceipt {
            schema_version: RESTORE_STAGING_SCHEMA,
            restore_id: published_id.into(),
            job_id: "documents".into(),
            version: version.into(),
            destination: "restored-published".into(),
            staging_name: published_stage_name,
            manifest_sha256: restore_manifest_digest(&manifest).unwrap(),
        };
        fs::create_dir(source_root.join("restored-published")).unwrap();
        copy_tree(
            &backup,
            &source_root.join("restored-published"),
            Path::new(""),
            &mut Vec::new(),
            true,
        )
        .unwrap();
        create_restore_staging_receipt(&source_root, &published_receipt).unwrap();
        let published_inventory = list_restore_staging(
            &source_root,
            None,
            &backup_root,
            &job(),
            "restored-published",
        )
        .unwrap();
        assert_eq!(published_inventory.len(), 1);
        assert!(!published_inventory[0].staging_present);
        assert!(published_inventory[0].destination_verified);
        let published_recovery = RestoreStagingRecovery {
            id: "documents".into(),
            restore_id: published_id.into(),
            destination: "restored-published".into(),
            confirmation: format!(
                "DISCARD BACKUP RESTORE documents {published_id} restored-published"
            ),
        };
        let published_result =
            recover_restore_staging(&source_root, None, &job(), &published_recovery).unwrap();
        assert_eq!(published_result["staging_removed"], false);
        assert_eq!(published_result["destination_present"], true);
        assert!(
            source_root
                .join("restored-published/nested/note.txt")
                .is_file()
        );
        assert!(
            !restore_receipt_path(&source_root, published_id)
                .unwrap()
                .exists()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_source_metadata_check_detects_a_concurrent_size_change() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-source-race-{nonce}"));
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source.txt");
        fs::write(&source, b"before").unwrap();
        let opened = fs::File::open(&source).unwrap();
        let before = opened.metadata().unwrap();
        fs::write(&source, b"longer concurrent content").unwrap();
        let after = opened.metadata().unwrap();

        assert!(!source_metadata_stable(&before, &after).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_tree_enforces_directory_count_and_recursion_limits() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-tree-limits-{nonce}"));
        let source = root.join("source");
        fs::create_dir_all(source.join("first")).unwrap();
        fs::create_dir(source.join("second")).unwrap();
        let destination = root.join("staging");
        let error = copy_tree_with_limits(
            &source,
            &destination,
            Path::new(""),
            &mut Vec::new(),
            false,
            &mut 0,
            0,
            1,
            8,
        )
        .unwrap_err();
        assert!(error.to_string().contains("maximum of 1 directories"));
        fs::remove_dir_all(&destination).unwrap();
        assert_eq!(
            copy_tree_with_limits(
                &source,
                &destination,
                Path::new(""),
                &mut Vec::new(),
                false,
                &mut 0,
                0,
                2,
                8,
            )
            .unwrap(),
            0
        );
        fs::remove_dir_all(root).unwrap();

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-tree-depth-{nonce}"));
        let source = root.join("source");
        fs::create_dir_all(source.join("one/two/three")).unwrap();
        let destination = root.join("staging-ok");
        assert_eq!(
            copy_tree_with_limits(
                &source,
                &destination,
                Path::new(""),
                &mut Vec::new(),
                false,
                &mut 0,
                0,
                3,
                3,
            )
            .unwrap(),
            0
        );
        let destination = root.join("staging-fail");
        let error = copy_tree_with_limits(
            &source,
            &destination,
            Path::new(""),
            &mut Vec::new(),
            false,
            &mut 0,
            0,
            8,
            2,
        )
        .unwrap_err();
        assert!(error.to_string().contains("maximum directory depth of 2"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn backup_tree_does_not_follow_directory_replaced_by_outside_symlink() {
        use std::os::unix::fs::symlink;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-dir-race-{nonce}"));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let source = root.join("source");
        let pinned_source = root.join("source-original");
        let outside = root.join("outside");
        let destination = root.join("staging");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(source.join("inside.txt"), b"inside managed root").unwrap();
        fs::write(outside.join("secret.txt"), b"outside managed root").unwrap();

        let mut swapped = false;
        let result = copy_tree_with_limits_and_hook(
            &source,
            &destination,
            Path::new(""),
            &mut Vec::new(),
            false,
            &mut 0,
            0,
            MAX_BACKUP_TREE_DIRECTORIES,
            MAX_BACKUP_TREE_DEPTH,
            &mut |relative| {
                if relative.as_os_str().is_empty() && !swapped {
                    // Simulate an attacker replacing the already-validated source directory
                    // immediately before enumeration. Traversal must continue through the
                    // directory descriptor opened before this exchange.
                    fs::rename(&source, &pinned_source)
                        .context("move pinned backup source during race test")?;
                    symlink(&outside, &source)
                        .context("replace backup source with outside symlink during race test")?;
                    swapped = true;
                }
                Ok(())
            },
        );

        assert!(
            result.is_ok(),
            "backup failed during safe source exchange: {result:?}"
        );
        assert!(swapped);
        assert_eq!(
            fs::read(destination.join("inside.txt")).unwrap(),
            b"inside managed root"
        );
        assert!(!destination.join("secret.txt").exists());

        fs::remove_file(&source).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn backup_tree_can_traverse_search_only_snapshot_ancestors() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-search-only-{nonce}"));
        let restricted_parent = root.join("containers");
        let source = restricted_parent.join(".homekhelper-backup-snapshots/lease");
        let destination = root.join("staging");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("marker.txt"), b"snapshot payload").unwrap();
        fs::set_permissions(&restricted_parent, fs::Permissions::from_mode(0o111)).unwrap();

        let mut manifest = Vec::new();
        let result = copy_tree_with_limits(
            &source,
            &destination,
            Path::new(""),
            &mut manifest,
            false,
            &mut 0,
            0,
            MAX_BACKUP_TREE_DIRECTORIES,
            MAX_BACKUP_TREE_DEPTH,
        );

        assert_eq!(result.unwrap(), 1);
        assert_eq!(
            fs::read(destination.join("marker.txt")).unwrap(),
            b"snapshot payload"
        );
        fs::set_permissions(&restricted_parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn backup_file_copy_does_not_follow_a_source_symlink() {
        use std::os::unix::fs::symlink;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-nofollow-{nonce}"));
        fs::create_dir_all(&root).unwrap();
        let actual = root.join("actual.txt");
        let link = root.join("link.txt");
        let destination = root.join("copy.txt");
        fs::write(&actual, b"external content").unwrap();
        symlink(&actual, &link).unwrap();

        assert!(copy_regular_file(&link, &destination, "copy.txt".into()).is_err());
        assert!(!destination.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn jobs_and_resources_reject_unsafe_identifiers_and_paths() {
        let mut invalid = job();
        invalid.source = "../etc".into();
        assert!(BackupPlugin::validate(&invalid).is_err());
        let plugin = BackupPlugin::new("source", "backups");
        assert_eq!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"documents"}))
                .unwrap(),
            "backup:documents"
        );
        assert!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"../documents"}))
                .is_err()
        );
        invalid = job();
        invalid.keep_versions = Some(0);
        assert!(BackupPlugin::validate(&invalid).is_err());
    }

    #[test]
    fn local_backup_creates_an_immutable_version_below_its_managed_root() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents/nested")).unwrap();
        fs::write(
            source_root.join("documents/nested/note.txt"),
            b"safe backup",
        )
        .unwrap();
        let result = run_local_backup(source_root, backup_root.clone(), job()).unwrap();
        let version = result["version"].as_str().unwrap();
        assert_eq!(result["files"], 1);
        let version_root = backup_root.join("documents").join(version);
        assert!(version_root.join(BACKUP_MANIFEST).is_file());
        assert_eq!(verify_backup(&version_root).unwrap().files.len(), 1);
        assert_eq!(
            fs::read(version_root.join("nested/note.txt")).unwrap(),
            b"safe backup"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_backup_can_select_and_restore_the_file_explorer_root() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-files-{nonce}"));
        let data_root = root.join("data");
        let files_root = root.join("files");
        let backup_root = data_root.join("backups");
        fs::create_dir_all(files_root.join("documents/nested")).unwrap();
        fs::write(
            files_root.join("documents/nested/note.txt"),
            b"explorer data",
        )
        .unwrap();
        fs::create_dir_all(files_root.join("restored")).unwrap();

        let mut file_job = job();
        file_job.source = "files/documents".into();
        let result = run_local_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            backup_root.clone(),
            file_job.clone(),
        )
        .unwrap();
        let version = result["version"].as_str().unwrap();
        let restored = restore_local_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            backup_root,
            file_job,
            version,
            "files/restored/documents",
        )
        .unwrap();

        assert_eq!(restored["files"], 1);
        assert_eq!(
            fs::read(files_root.join("restored/documents/nested/note.txt")).unwrap(),
            b"explorer data"
        );
        assert!(
            restore_target_with_files(&data_root, Some(&files_root), "files/../data/escape")
                .is_err()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn failed_backup_removes_only_its_staging_tree() {
        use std::os::unix::fs::symlink;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-failed-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        let source = source_root.join("documents");
        fs::create_dir_all(&source).unwrap();
        fs::write(source_root.join("outside.txt"), b"must remain untouched").unwrap();
        symlink(source_root.join("outside.txt"), source.join("external.txt")).unwrap();

        assert!(run_local_backup(source_root, backup_root.clone(), job()).is_err());
        let destination = backup_root.join("documents");
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
        assert_eq!(
            fs::read(root.join("source/outside.txt")).unwrap(),
            b"must remain untouched"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verified_interrupted_backup_can_be_published_without_replacing_a_version() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-recover-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents")).unwrap();
        fs::write(source_root.join("documents/note.txt"), b"recoverable").unwrap();
        let created = run_local_backup(source_root, backup_root.clone(), job()).unwrap();
        let version = created["version"].as_str().unwrap();
        let destination = backup_root.join("documents");
        let completed = destination.join(version);
        let staging = destination.join(format!(".{version}.staging"));
        fs::rename(&completed, &staging).unwrap();

        assert_eq!(
            list_staging_backups(&backup_root, &job()).unwrap(),
            vec![StagingBackup {
                version: version.to_owned(),
                verified: true,
            }]
        );
        fs::create_dir(&completed).unwrap();
        fs::write(completed.join("preserve.txt"), b"existing version").unwrap();
        assert!(publish_no_replace(&staging, &completed).is_err());
        assert!(staging.join("note.txt").is_file());
        let recovery = StagingBackupRecovery {
            id: "documents".into(),
            version: version.into(),
            action: "publish".into(),
            confirmation: format!("RECOVER BACKUP documents VERSION {version} ACTION PUBLISH"),
        };
        assert!(recover_staging_backup(&backup_root, &job(), recovery.clone()).is_err());
        assert!(staging.join("note.txt").is_file());
        assert_eq!(
            fs::read(completed.join("preserve.txt")).unwrap(),
            b"existing version"
        );

        fs::remove_dir_all(&completed).unwrap();
        let result = recover_staging_backup(&backup_root, &job(), recovery).unwrap();
        assert_eq!(result["action"], "publish");
        assert!(!staging.exists());
        assert_eq!(
            fs::read(completed.join("note.txt")).unwrap(),
            b"recoverable"
        );
        assert!(verify_backup(&completed).is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn incomplete_interrupted_backup_requires_confirmed_discard() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-partial-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(&source_root).unwrap();
        let destination = backup_root.join("documents");
        fs::create_dir_all(&destination).unwrap();
        let version = "00000000000000000001";
        let staging = destination.join(format!(".{version}.staging"));
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("partial.bin"), b"incomplete backup").unwrap();

        assert_eq!(
            list_staging_backups(&backup_root, &job()).unwrap(),
            vec![StagingBackup {
                version: version.into(),
                verified: false,
            }]
        );
        let publish = StagingBackupRecovery {
            id: "documents".into(),
            version: version.into(),
            action: "publish".into(),
            confirmation: format!("RECOVER BACKUP documents VERSION {version} ACTION PUBLISH"),
        };
        assert!(recover_staging_backup(&backup_root, &job(), publish).is_err());
        assert!(staging.join("partial.bin").is_file());

        let discard = StagingBackupRecovery {
            id: "documents".into(),
            version: version.into(),
            action: "discard".into(),
            confirmation: format!("RECOVER BACKUP documents VERSION {version} ACTION DISCARD"),
        };
        let mut unconfirmed = discard.clone();
        unconfirmed.confirmation.clear();
        assert!(recover_staging_backup(&backup_root, &job(), unconfirmed).is_err());
        assert!(staging.join("partial.bin").is_file());
        assert_eq!(
            recover_staging_backup(&backup_root, &job(), discard).unwrap()["action"],
            "discard"
        );
        assert!(!staging.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_data_operations_are_serialized() {
        let plugin = BackupPlugin::new("source", "backups");
        let first = plugin.begin_data_operation().unwrap();
        assert!(plugin.begin_data_operation().is_err());
        drop(first);
        assert!(plugin.begin_data_operation().is_ok());
    }

    #[tokio::test]
    async fn backup_job_mutations_cannot_orphan_an_in_flight_volume_backup() -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-job-mutation-{}",
            Uuid::new_v4().simple()
        ));
        let plugin = BackupPlugin::new(root.join("data"), root.join("backups"));
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        let original = job();
        plugin
            .invoke("upsert", serde_json::to_value(&original)?)
            .await?;

        // A run holds this lease across the app-volume snapshot, copy, publication, and snapshot
        // release. Configuration changes must fail fast until that unit completes.
        let active_volume_backup = plugin.begin_data_operation()?;
        let mut replacement = original.clone();
        replacement.source = "volumes/default/other-app/data".into();
        assert!(
            plugin
                .invoke("upsert", serde_json::to_value(&replacement)?)
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke("remove", serde_json::json!({"id": original.id}))
                .await
                .is_err()
        );
        assert_eq!(plugin.job("documents")?, original);

        drop(active_volume_backup);
        plugin
            .invoke("upsert", serde_json::to_value(&replacement)?)
            .await?;
        assert_eq!(plugin.job("documents")?, replacement);
        plugin
            .invoke("remove", serde_json::json!({"id":"documents"}))
            .await?;
        assert!(plugin.job("documents").is_err());
        Ok(())
    }

    #[tokio::test]
    async fn app_volume_lease_lives_until_local_version_is_published() -> Result<()> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-volume-{nonce}"));
        let snapshot = root
            .join(".homekhelper-backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000");
        let publication_root = root.join("backups/app-data");
        fs::create_dir_all(&snapshot)?;
        fs::write(snapshot.join("config.db"), b"snapshot contents")?;
        let manager = Arc::new(SnapshotFixture {
            path: snapshot.clone(),
            publication_root: publication_root.clone(),
            released: AtomicUsize::new(0),
            published_at_release: std::sync::atomic::AtomicBool::new(false),
        });
        let plugin = BackupPlugin::new(root.join("data"), root.join("backups"))
            .with_snapshot_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        let app_volume_job = BackupJob {
            source: "volumes/default/media/config".into(),
            destination: "app-data".into(),
            ..job()
        };
        plugin
            .invoke("upsert", serde_json::to_value(app_volume_job)?)
            .await?;

        let result = plugin
            .invoke("run", serde_json::json!({"id":"documents"}))
            .await?;

        assert!(result["version"].as_str().is_some());
        assert_eq!(manager.released.load(Ordering::Acquire), 1);
        assert!(manager.published_at_release.load(Ordering::Acquire));
        assert!(!snapshot.exists());
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_app_volume_copy_releases_lease_without_publishing_a_version() -> Result<()> {
        use std::os::unix::fs::symlink;

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-volume-failure-{nonce}"));
        let snapshot = root
            .join(".homekhelper-backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000");
        let publication_root = root.join("backups/app-data");
        fs::create_dir_all(&snapshot)?;
        symlink("/etc/passwd", snapshot.join("unsafe-link"))?;
        let manager = Arc::new(SnapshotFixture {
            path: snapshot.clone(),
            publication_root: publication_root.clone(),
            released: AtomicUsize::new(0),
            published_at_release: std::sync::atomic::AtomicBool::new(false),
        });
        let plugin = BackupPlugin::new(root.join("data"), root.join("backups"))
            .with_snapshot_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        plugin
            .invoke(
                "upsert",
                serde_json::to_value(BackupJob {
                    source: "volumes/default/media/config".into(),
                    destination: "app-data".into(),
                    ..job()
                })?,
            )
            .await?;

        assert!(
            plugin
                .invoke("run", serde_json::json!({"id":"documents"}))
                .await
                .is_err()
        );
        assert_eq!(manager.released.load(Ordering::Acquire), 1);
        assert!(!manager.published_at_release.load(Ordering::Acquire));
        assert!(!snapshot.exists());
        assert!(
            fs::read_dir(publication_root)
                .ok()
                .into_iter()
                .flatten()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .bytes()
                    .all(|byte| byte.is_ascii_digit()))
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn plugin_operations_list_and_recover_a_verified_interrupted_backup() -> Result<()> {
        use homekhelper_events::EventBus;

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-plugin-recovery-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents"))?;
        fs::write(source_root.join("documents/note.txt"), b"plugin recovery")?;
        let plugin = BackupPlugin::new(&source_root, &backup_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:")?,
            })
            .await?;
        let job = BackupJob {
            id: "documents".into(),
            name: "Documents".into(),
            source: "documents".into(),
            destination: "documents".into(),
            enabled: true,
            keep_versions: None,
        };
        plugin.invoke("upsert", serde_json::to_value(&job)?).await?;
        let created = plugin
            .invoke("run", serde_json::json!({"id":"documents"}))
            .await?;
        let version = created["version"]
            .as_str()
            .context("backup version missing")?;
        let destination = backup_root.join("documents");
        fs::rename(
            destination.join(version),
            destination.join(format!(".{version}.staging")),
        )?;

        let staging = plugin
            .invoke("list_staging", serde_json::json!({"id":"documents"}))
            .await?;
        assert_eq!(staging[0]["version"], version);
        assert_eq!(staging[0]["verified"], true);
        let recovered = plugin
            .invoke(
                "recover_staging",
                serde_json::json!({
                    "id":"documents",
                    "version":version,
                    "action":"publish",
                    "confirmation":format!("RECOVER BACKUP documents VERSION {version} ACTION PUBLISH")
                }),
            )
            .await?;
        assert_eq!(recovered["action"], "publish");
        let versions = plugin
            .invoke("list_versions", serde_json::json!({"id":"documents"}))
            .await?;
        assert_eq!(versions[0]["version"], version);
        assert_eq!(
            fs::read(destination.join(version).join("note.txt"))?,
            b"plugin recovery"
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn retention_removes_only_the_oldest_provider_versions() {
        fn create_empty_backup(path: &Path) {
            fs::create_dir_all(path).unwrap();
            fs::write(
                path.join(BACKUP_MANIFEST),
                br#"{"schema_version":1,"files":[]}"#,
            )
            .unwrap();
        }

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-retention-{nonce}"));
        create_empty_backup(&root.join("00000000000000000001"));
        create_empty_backup(&root.join("00000000000000000002"));
        create_empty_backup(&root.join("00000000000000000003"));
        fs::create_dir_all(root.join("manual-not-a-version")).unwrap();
        assert_eq!(apply_retention(&root, 2).unwrap(), 1);
        assert!(!root.join("00000000000000000001").exists());
        assert!(root.join("00000000000000000002").exists());
        assert!(root.join("00000000000000000003").exists());
        assert!(root.join("manual-not-a-version").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn retention_fails_closed_before_deleting_when_a_version_is_a_symlink() {
        use std::os::unix::fs::symlink;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("homekhelper-backup-retention-unsafe-{nonce}"));
        let external = root.join("external");
        fs::create_dir_all(&external).unwrap();
        fs::write(
            external.join("must-not-delete"),
            b"outside managed destination",
        )
        .unwrap();
        for version in ["00000000000000000001", "00000000000000000002"] {
            let path = root.join(version);
            fs::create_dir_all(&path).unwrap();
            fs::write(
                path.join(BACKUP_MANIFEST),
                br#"{"schema_version":1,"files":[]}"#,
            )
            .unwrap();
        }
        symlink(&external, root.join("00000000000000000003")).unwrap();

        assert!(apply_retention(&root, 1).is_err());
        assert!(root.join("00000000000000000001").exists());
        assert!(root.join("00000000000000000002").exists());
        assert!(external.join("must-not-delete").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retention_rejects_unverified_numeric_directories_before_deleting_versions() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("homekhelper-backup-retention-legacy-{nonce}"));
        for version in ["00000000000000000001", "00000000000000000002"] {
            let path = root.join(version);
            fs::create_dir_all(&path).unwrap();
            fs::write(
                path.join(BACKUP_MANIFEST),
                br#"{"schema_version":1,"files":[]}"#,
            )
            .unwrap();
        }
        fs::create_dir_all(root.join("00000000000000000000")).unwrap();

        assert!(apply_retention(&root, 1).is_err());
        for version in [
            "00000000000000000000",
            "00000000000000000001",
            "00000000000000000002",
        ] {
            assert!(root.join(version).exists());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retention_verifies_payload_hashes_before_deleting_any_version() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("homekhelper-backup-retention-corrupt-{nonce}"));
        let previous = root.join("00000000000000000001");
        let latest = root.join("00000000000000000002");
        fs::create_dir_all(&previous).unwrap();
        fs::create_dir_all(&latest).unwrap();

        let previous_payload = b"last known good backup";
        fs::write(previous.join("payload.txt"), previous_payload).unwrap();
        let previous_manifest = BackupManifest {
            schema_version: LEGACY_BACKUP_MANIFEST_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: previous_payload.len() as u64,
                sha256: format!("{:x}", Sha256::digest(previous_payload)),
                mode: None,
            }],
            directories: None,
        };
        fs::write(
            previous.join(BACKUP_MANIFEST),
            serde_json::to_vec(&previous_manifest).unwrap(),
        )
        .unwrap();

        let expected_latest_payload = b"new backup before corruption";
        fs::write(latest.join("payload.txt"), b"corrupt payload").unwrap();
        let latest_manifest = BackupManifest {
            schema_version: LEGACY_BACKUP_MANIFEST_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: expected_latest_payload.len() as u64,
                sha256: format!("{:x}", Sha256::digest(expected_latest_payload)),
                mode: None,
            }],
            directories: None,
        };
        fs::write(
            latest.join(BACKUP_MANIFEST),
            serde_json::to_vec(&latest_manifest).unwrap(),
        )
        .unwrap();

        let error = apply_retention(&root, 1).unwrap_err();
        assert!(error.to_string().contains("backup version"));
        assert!(previous.join("payload.txt").exists());
        assert!(latest.join("payload.txt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_publishes_a_version_only_to_a_new_managed_directory() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-restore-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents")).unwrap();
        fs::write(source_root.join("documents/note.txt"), b"before restore").unwrap();
        let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
        let version = created["version"].as_str().unwrap();
        fs::write(source_root.join("documents/note.txt"), b"changed source").unwrap();

        let restored = restore_local_backup(
            source_root.clone(),
            backup_root,
            job(),
            version,
            "restored-documents",
        )
        .unwrap();
        assert_eq!(restored["files"], 1);
        assert_eq!(
            fs::read(source_root.join("restored-documents/note.txt")).unwrap(),
            b"before restore"
        );
        assert_eq!(
            fs::read(source_root.join("documents/note.txt")).unwrap(),
            b"changed source"
        );
        assert!(
            restore_local_backup(
                source_root,
                root.join("backups"),
                job(),
                version,
                "restored-documents",
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_manifest_preserves_and_verifies_empty_directories() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-empty-directories-{}",
            Uuid::new_v4().simple()
        ));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents/empty/nested")).unwrap();

        let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
        let version = created["version"].as_str().unwrap();
        let backup = backup_version_directory(&backup_root, &job(), version).unwrap();
        let verified = verify_backup(&backup).unwrap();
        let expected_directories = vec!["empty".to_owned(), "empty/nested".to_owned()];
        assert_eq!(verified.directories.as_ref(), Some(&expected_directories));

        restore_local_backup(
            source_root.clone(),
            backup_root,
            job(),
            version,
            "restored-documents",
        )
        .unwrap();
        assert!(source_root.join("restored-documents/empty/nested").is_dir());

        fs::create_dir(backup.join("extra-empty")).unwrap();
        assert!(verify_backup(&backup).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn restore_refuses_dangling_symlinks_and_does_not_replace_empty_directories() {
        use std::os::unix::fs::symlink;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("homekhelper-backup-restore-no-clobber-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents")).unwrap();
        fs::write(source_root.join("documents/note.txt"), b"verified restore").unwrap();
        let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
        let version = created["version"].as_str().unwrap();

        let dangling_target = source_root.join("dangling-restore");
        symlink(root.join("outside-do-not-touch"), &dangling_target).unwrap();
        assert!(
            restore_local_backup(
                source_root.clone(),
                backup_root.clone(),
                job(),
                version,
                "dangling-restore",
            )
            .is_err()
        );
        assert!(
            fs::symlink_metadata(&dangling_target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!root.join("outside-do-not-touch").exists());

        fs::remove_file(&dangling_target).unwrap();
        let empty_target = source_root.join("empty-restore");
        fs::create_dir(&empty_target).unwrap();
        assert!(
            restore_local_backup(
                source_root.clone(),
                backup_root.clone(),
                job(),
                version,
                "empty-restore",
            )
            .is_err()
        );
        assert_eq!(fs::read_dir(&empty_target).unwrap().count(), 0);

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn restore_publication_atomically_refuses_an_empty_existing_directory() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("homekhelper-backup-rename-no-replace-{nonce}"));
        let staging = root.join("staging");
        let destination = root.join("destination");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("verified.txt"), b"must remain staged").unwrap();
        fs::create_dir(&destination).unwrap();

        assert!(publish_no_replace(&staging, &destination).is_err());
        assert_eq!(
            fs::read(staging.join("verified.txt")).unwrap(),
            b"must remain staged"
        );
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn restore_syncs_data_bottom_up_and_sync_failure_blocks_publication() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-restore-sync-{nonce}"));
        let deep = root.join("staging/nested/deep");
        fs::create_dir_all(&deep).unwrap();
        let staging = root.join("staging");
        let file = deep.join("settings.db");
        fs::write(&file, b"durable restore").unwrap();

        let mut synced = Vec::new();
        sync_regular_tree_with(&staging, &mut |path| {
            synced.push(path.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            synced,
            vec![
                file.clone(),
                deep.clone(),
                deep.parent().unwrap().to_path_buf(),
                staging.clone()
            ]
        );

        let destination = root.join("published");
        let mut attempted = Vec::new();
        let result = sync_and_publish_restore_with(&staging, &destination, &mut |path| {
            attempted.push(path.to_path_buf());
            if path == file {
                bail!("simulated restored-file sync failure")
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(attempted, vec![file]);
        assert!(!destination.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_syncs_staging_before_no_replace_publish_and_syncs_parent_afterward() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-publish-sync-{nonce}"));
        let nested = root.join("staging/nested");
        fs::create_dir_all(&nested).unwrap();
        let staging = root.join("staging");
        let file = nested.join("data.bin");
        let destination = root.join("published");
        fs::write(&file, b"durable backup").unwrap();

        let mut synced_entries = Vec::new();
        let mut synced_parents = Vec::new();
        sync_and_publish_backup_with(
            &staging,
            &destination,
            &mut |path| {
                synced_entries.push(path.to_path_buf());
                Ok(())
            },
            &mut |path| {
                synced_parents.push(path.to_path_buf());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            synced_entries,
            vec![file.clone(), nested.clone(), staging.clone()]
        );
        assert_eq!(synced_parents, vec![root.clone()]);
        assert!(!staging.exists());
        assert_eq!(
            fs::read(destination.join("nested/data.bin")).unwrap(),
            b"durable backup"
        );

        let collision_staging = root.join("collision-staging");
        let collision_destination = root.join("existing-version");
        fs::create_dir(&collision_staging).unwrap();
        fs::write(collision_staging.join("source"), b"staged").unwrap();
        fs::create_dir(&collision_destination).unwrap();
        fs::write(collision_destination.join("existing"), b"keep me").unwrap();
        assert!(publish_no_replace(&collision_staging, &collision_destination).is_err());
        assert!(collision_staging.join("source").is_file());
        assert_eq!(
            fs::read(collision_destination.join("existing")).unwrap(),
            b"keep me"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_sync_failure_before_publication_keeps_only_staging() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-sync-fail-{nonce}"));
        let staging = root.join("staging");
        let destination = root.join("published");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("data.bin"), b"not yet published").unwrap();

        let result = sync_and_publish_backup_with(
            &staging,
            &destination,
            &mut |_| bail!("simulated file sync failure"),
            &mut |_| Ok(()),
        );
        assert!(result.is_err());
        assert!(staging.join("data.bin").is_file());
        assert!(!destination.exists());

        let after_rename_staging = root.join("after-rename-staging");
        let after_rename_destination = root.join("after-rename-published");
        fs::create_dir(&after_rename_staging).unwrap();
        fs::write(
            after_rename_staging.join("data.bin"),
            b"published, sync uncertain",
        )
        .unwrap();
        let result = sync_and_publish_backup_with(
            &after_rename_staging,
            &after_rename_destination,
            &mut |_| Ok(()),
            &mut |_| bail!("simulated parent sync failure"),
        );
        assert!(result.is_err());
        assert!(!after_rename_staging.exists());
        assert_eq!(
            fs::read(after_rename_destination.join("data.bin")).unwrap(),
            b"published, sync uncertain"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_and_versions_reject_symlinked_or_unmanaged_backup_data() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!("homekhelper-backup-unsafe-{nonce}"));
            let source_root = root.join("source");
            let backup_root = root.join("backups");
            fs::create_dir_all(&source_root).unwrap();
            let destination = backup_root.join("documents");
            fs::create_dir_all(&destination).unwrap();
            symlink("/tmp", destination.join("00000000000000000001")).unwrap();
            assert!(list_versions(&backup_root, &job()).is_err());
            assert!(
                restore_local_backup(
                    source_root,
                    backup_root,
                    job(),
                    "00000000000000000001",
                    "restored",
                )
                .is_err()
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn verification_detects_modified_and_unmanifested_backup_files_before_restore() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-integrity-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents")).unwrap();
        fs::write(source_root.join("documents/note.txt"), b"trusted content").unwrap();
        let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
        let version = created["version"].as_str().unwrap();
        let version_root = backup_root.join("documents").join(version);

        fs::write(
            version_root.join("documents-do-not-exist.txt"),
            b"untracked",
        )
        .unwrap();
        assert!(verify_backup(&version_root).is_err());
        fs::remove_file(version_root.join("documents-do-not-exist.txt")).unwrap();
        fs::write(version_root.join("note.txt"), b"tampered content").unwrap();
        assert!(verify_backup(&version_root).is_err());
        assert!(
            restore_local_backup(source_root.clone(), backup_root, job(), version, "restored",)
                .is_err()
        );
        assert!(!source_root.join("restored").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_does_not_copy_the_integrity_manifest_as_user_data() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-manifest-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(source_root.join("documents")).unwrap();
        fs::write(source_root.join("documents/note.txt"), b"restore content").unwrap();
        let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
        let version = created["version"].as_str().unwrap();
        restore_local_backup(source_root.clone(), backup_root, job(), version, "restored").unwrap();
        assert!(source_root.join("restored/note.txt").is_file());
        assert!(!source_root.join("restored").join(BACKUP_MANIFEST).exists());
        fs::remove_dir_all(root).unwrap();
    }
}
