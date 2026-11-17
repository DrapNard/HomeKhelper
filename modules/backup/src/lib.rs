use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_backup_source::{AppVolumeSnapshotManager, BackupSource};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::{
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const BACKUP_JOBS_NAMESPACE: &str = "backup.jobs";
const BACKUP_MANIFEST: &str = ".homekhelper-manifest.json";
const BACKUP_MANIFEST_VERSION: u32 = 1;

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

/// Content inventory for a completed backup. Paths are UTF-8, slash-separated paths relative to
/// the version root; SHA-256 detects accidental corruption before a restore is published.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct BackupManifest {
    schema_version: u32,
    files: Vec<BackupManifestFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct BackupManifestFile {
    path: String,
    size: u64,
    sha256: String,
}

pub struct BackupPlugin {
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    backup_root: PathBuf,
    state: RwLock<Option<StateStore>>,
    operation_active: Arc<AtomicBool>,
    snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>>,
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

impl BackupPlugin {
    pub fn new(source_root: impl Into<PathBuf>, backup_root: impl Into<PathBuf>) -> Self {
        Self {
            source_root: source_root.into(),
            files_root: None,
            backup_root: backup_root.into(),
            state: RwLock::new(None),
            operation_active: Arc::new(AtomicBool::new(false)),
            snapshot_manager: None,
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

fn sync_and_publish_restore(source: &Path, destination: &Path) -> Result<()> {
    sync_and_publish_restore_with(source, destination, &mut |entry| {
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
}

fn sync_and_publish_restore_with(
    source: &Path,
    destination: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    sync_restore_tree_with(source, sync_entry)?;
    publish_no_replace(source, destination)
}

fn sync_restore_tree_with(
    path: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect restored backup tree for sync")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("restored backup synchronization root is not a real directory")
    }
    for entry in fs::read_dir(path).context("read restored backup tree for sync")? {
        let entry = entry.context("read restored backup tree entry")?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child).context("inspect restored backup entry")?;
        if metadata.file_type().is_symlink() {
            bail!("restored backup synchronization tree contains a symbolic link")
        }
        if metadata.is_dir() {
            sync_restore_tree_with(&child, sync_entry)?;
        } else if metadata.is_file() {
            sync_entry(&child)?;
        } else {
            bail!("restored backup synchronization tree contains an unsupported entry")
        }
    }
    sync_entry(path)
        .with_context(|| format!("synchronize restored backup directory {}", path.display()))
}

fn restore_target_with_files(
    data_root: &Path,
    files_root: Option<&Path>,
    relative: &str,
) -> Result<PathBuf> {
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
    let target = root.join(relative);
    match fs::symlink_metadata(&target) {
        Ok(_) => bail!("restore destination already exists; restore never overwrites source data"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect restore destination"),
    }
    let parent = target
        .parent()
        .context("restore destination has no parent")?;
    let canonical_parent =
        fs::canonicalize(parent).context("resolve restore destination parent")?;
    if !canonical_parent.starts_with(&root) {
        bail!("restore destination escapes its managed source root")
    }
    Ok(target)
}

fn restore_acl_resources(destination: &str, files: &[BackupManifestFile]) -> Result<Vec<String>> {
    let relative_destination = destination.strip_prefix("files/").unwrap_or(destination);
    validate_acl_relative_path(relative_destination, "restore destination")?;
    let destination_resource = format!("file:/{relative_destination}");
    let mut resources = Vec::with_capacity(files.len() + 1);
    resources.push(destination_resource.clone());
    for file in files {
        validate_acl_relative_path(&file.path, "backup manifest path")?;
        resources.push(format!("{destination_resource}/{}", file.path));
    }
    Ok(resources)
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
            files += copy_tree(
                &source_path,
                &destination_path,
                &relative.join(entry.file_name()),
                manifest,
                exclude_root_manifest,
            )?;
        } else if metadata.is_file() {
            let relative_path = relative.join(entry.file_name());
            let relative_text = manifest_path_string(&relative_path)?;
            if relative_text == BACKUP_MANIFEST {
                bail!("backup source contains a reserved HomeKhelper manifest filename")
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
fn copy_regular_file(
    source: &Path,
    destination: &Path,
    relative: String,
) -> Result<BackupManifestFile> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut source_file = options
        .open(source)
        .with_context(|| format!("open backup source file {}", source.display()))?;
    let before = source_file
        .metadata()
        .context("inspect opened backup source")?;
    if !before.is_file() {
        bail!("backup source changed to a non-regular file")
    }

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

    Ok(BackupManifestFile {
        path: relative,
        size,
        sha256: format!("{:x}", hasher.finalize()),
    })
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
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("backup version contains a symbolic link")
        }
        if metadata.is_dir() {
            manifest_files(&path, &relative.join(name), output)?;
        } else if metadata.is_file() {
            let relative_path = relative.join(name);
            let text = manifest_path_string(&relative_path)?;
            if text != BACKUP_MANIFEST {
                output.push(text);
            }
        } else {
            bail!("backup version contains a non-regular filesystem entry")
        }
    }
    Ok(())
}

/// Verify a version's inventory and content hashes before exposing it or restoring any data.
fn verify_backup(backup: &Path) -> Result<BackupManifest> {
    let manifest_path = backup.join(BACKUP_MANIFEST);
    let metadata = fs::symlink_metadata(&manifest_path)
        .context("backup integrity manifest is missing (legacy version is not verified)")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("backup integrity manifest is not a regular file")
    }
    let manifest: BackupManifest = serde_json::from_reader(
        fs::File::open(&manifest_path).context("open backup integrity manifest")?,
    )
    .context("parse backup integrity manifest")?;
    if manifest.schema_version != BACKUP_MANIFEST_VERSION {
        bail!("backup integrity manifest version is unsupported")
    }
    let mut expected = Vec::with_capacity(manifest.files.len());
    for file in &manifest.files {
        validate_relative_path(&file.path, "backup manifest path")?;
        if file.path == BACKUP_MANIFEST
            || file.sha256.len() != 64
            || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("backup integrity manifest contains an invalid file entry")
        }
        expected.push(file.path.clone());
    }
    expected.sort();
    if expected.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("backup integrity manifest contains duplicate paths")
    }
    verify_payload(backup, &manifest)?;
    Ok(manifest)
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
    for file in &manifest.files {
        validate_relative_path(&file.path, "backup manifest path")?;
        let path = root.join(&file.path);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != file.size {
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
        versions.push((name, entry.path()));
    }
    versions.sort_by(|left, right| right.0.cmp(&left.0));
    let mut removed = 0;
    for (_, path) in versions.into_iter().skip(keep_versions as usize) {
        let canonical = fs::canonicalize(&path).context("resolve backup version for retention")?;
        if canonical.parent() != Some(destination.as_path()) {
            bail!("backup retention target escapes destination")
        }
        fs::remove_dir_all(&canonical).context("remove expired backup version")?;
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
        let manifest = BackupManifest {
            schema_version: BACKUP_MANIFEST_VERSION,
            files: manifest_files,
        };
        let manifest_path = staging.join(BACKUP_MANIFEST);
        let manifest_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&manifest_path)
            .context("create backup integrity manifest")?;
        serde_json::to_writer(&manifest_file, &manifest)
            .context("write backup integrity manifest")?;
        manifest_file
            .sync_all()
            .context("sync backup integrity manifest")?;
        fs::rename(&staging, &final_destination).context("atomically publish backup version")?;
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

fn restore_local_backup_with_authorized_resources(
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    backup_root: PathBuf,
    job: BackupJob,
    version: &str,
    destination: &str,
    authorized_resources: Option<&[String]>,
) -> Result<serde_json::Value> {
    let backup = backup_version_directory(&backup_root, &job, version)?;
    let manifest = verify_backup(&backup).context("verify backup before restore")?;
    if let Some(authorized_resources) = authorized_resources
        && restore_acl_resources(destination, &manifest.files)? != authorized_resources
    {
        bail!("backup manifest changed after file.write authorization")
    }
    let target = restore_target_with_files(&source_root, files_root.as_deref(), destination)?;
    let parent = target
        .parent()
        .context("restore destination has no parent")?;
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .context("restore destination must have a valid filename")?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?
        .as_nanos();
    let staging = parent.join(format!(".{name}.homekhelper-restore-{nonce}.staging"));
    match fs::symlink_metadata(&staging) {
        Ok(_) => bail!("restore staging collision"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect restore staging path"),
    }
    create_private_directory(&staging).context("create private restore staging directory")?;
    let mut ignored_manifest = Vec::new();
    let files = match copy_tree(
        &backup,
        &staging,
        Path::new(""),
        &mut ignored_manifest,
        true,
    ) {
        Ok(files) => files,
        Err(error) => {
            let _ = cleanup_backup_staging(parent, &staging);
            return Err(error).context("stage backup restore");
        }
    };
    if let Err(error) = verify_payload(&staging, &manifest) {
        let _ = cleanup_backup_staging(parent, &staging);
        return Err(error).context("verify staged restore before publish");
    }
    if let Err(error) = sync_and_publish_restore(&staging, &target) {
        let _ = cleanup_backup_staging(parent, &staging);
        return Err(error).context("synchronize and publish restored backup without replacement");
    }
    sync_directory(parent).context(
        "restored backup was published, but its parent directory could not be synchronized",
    )?;
    Ok(serde_json::json!({
        "job_id": job.id,
        "version": version,
        "destination": destination,
        "files": files,
    }))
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
        let (source_description, source_example) = if self.snapshot_manager.is_some() {
            (
                "Persist a managed local backup job. Prefix a source with files/ to select the file-explorer root; use volumes/<root-id>/<container-id>/<volume-id> for a crash-consistent Btrfs snapshot, or volumes-graceful-docker/… and volumes-graceful-podman/… to stop the selected container gracefully during the snapshot; leave it unprefixed for managed application data.",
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
                id: "restore".into(),
                title: "Restore backup into a new directory".into(),
                description: "Restore one completed version into a new managed directory. Prefix the destination with files/ to restore into the file-explorer root. Existing source data is never overwritten.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","destination":"files/restored-documents"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.core".into()),
            "upsert" | "remove" | "run" | "list_versions" | "list_staging" | "recover_staging"
            | "verify" | "restore" => {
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
                self.store()?.delete(BACKUP_JOBS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let job = self.job(id)?;
                if !job.enabled {
                    bail!("backup job is disabled")
                }
                let lease = self.begin_data_operation()?;
                let prepared = BackupSource::prepare(
                    &job.source,
                    &self.source_root,
                    self.files_root.as_deref(),
                    self.snapshot_manager.clone(),
                )
                .await?;
                let app_volume = matches!(prepared.source(), BackupSource::AppVolume(_));
                let source = if app_volume {
                    prepared.path().to_path_buf()
                } else {
                    resolve_managed_source(
                        &self.source_root,
                        self.files_root.as_deref(),
                        &job.source,
                        "backup source",
                    )?
                };
                let backup_root = self.backup_root.clone();
                let operation_lease = lease;
                let operation = tokio::task::spawn_blocking(move || {
                    let _operation_lease = operation_lease;
                    run_local_backup_from_source(source, backup_root, job)
                })
                .await
                .map_err(|_| anyhow!("backup worker terminated unexpectedly"))
                .and_then(|result| result);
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
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation != "restore" {
            return self.invoke(operation, input).await;
        }
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .context("backup job id is required")?;
        let version = input
            .get("version")
            .and_then(serde_json::Value::as_str)
            .context("backup version is required")?
            .to_owned();
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .context("restore destination is required")?
            .to_owned();
        let job = self.job(id)?;
        let _lease = self.begin_data_operation()?;
        let source_root = self.source_root.clone();
        let files_root = self.files_root.clone();
        let backup_root = self.backup_root.clone();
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
            restore_acl_resources(&preflight_destination, &manifest.files)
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
        tokio::task::spawn_blocking(move || {
            restore_local_backup_with_authorized_resources(
                source_root,
                files_root,
                backup_root,
                job,
                &version,
                &destination,
                Some(&resources),
            )
        })
        .await
        .map_err(|_| anyhow!("backup restore worker terminated unexpectedly"))?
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

    #[async_trait]
    impl InvocationAuthorizer for FileWritePolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(action == "file.write" && self.denied_resource.as_deref() != Some(resource))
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

    struct SnapshotFixture {
        path: PathBuf,
        publication_root: PathBuf,
        released: AtomicUsize,
        published_at_release: std::sync::atomic::AtomicBool,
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

    #[test]
    fn restore_acl_resources_cover_destination_and_each_manifest_file() {
        let files = vec![BackupManifestFile {
            path: "nested/note.txt".into(),
            size: 4,
            sha256: "a".repeat(64),
        }];
        assert_eq!(
            restore_acl_resources("files/restored", &files).unwrap(),
            vec![
                "file:/restored".to_owned(),
                "file:/restored/nested/note.txt".to_owned(),
            ]
        );
        assert!(restore_acl_resources("files/../escape", &files).is_err());
        let invalid_file = BackupManifestFile {
            path: "nested/../outside.txt".into(),
            size: 1,
            sha256: "b".repeat(64),
        };
        assert!(restore_acl_resources("restored", &[invalid_file]).is_err());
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
        assert_eq!(
            fs::read(files_root.join("restored/nested/note.txt"))?,
            b"safe"
        );
        fs::remove_dir_all(root)?;
        Ok(())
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
    async fn app_volume_lease_lives_until_local_version_is_published() -> Result<()> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-volume-{nonce}"));
        let snapshot = root
            .join("backup-snapshots")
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
            .join("backup-snapshots")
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
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-retention-{nonce}"));
        fs::create_dir_all(root.join("00000000000000000001")).unwrap();
        fs::create_dir_all(root.join("00000000000000000002")).unwrap();
        fs::create_dir_all(root.join("00000000000000000003")).unwrap();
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
        fs::create_dir_all(root.join("00000000000000000001")).unwrap();
        fs::create_dir_all(root.join("00000000000000000002")).unwrap();
        symlink(&external, root.join("00000000000000000003")).unwrap();

        assert!(apply_retention(&root, 1).is_err());
        assert!(root.join("00000000000000000001").exists());
        assert!(root.join("00000000000000000002").exists());
        assert!(external.join("must-not-delete").exists());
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
        sync_restore_tree_with(&staging, &mut |path| {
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
