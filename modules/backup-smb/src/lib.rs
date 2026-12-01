//! A backup transport for pre-mounted SMB/CIFS destinations.
//!
//! This plugin deliberately does not mount shares, handle SMB passwords, or execute `mount`.
//! A separately-authorized storage/share provider must mount the CIFS share beneath the daemon's
//! configured mount root first. This keeps credentials and privileged host mutation outside an
//! ordinary backup invocation and makes an unavailable or incorrectly mounted share fail closed.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_backup_source::{AppVolumeSnapshotManager, BackupOperationGate, BackupSource};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const PLANS_NAMESPACE: &str = "backup.smb.plans";
const SMB_BACKUP_MANIFEST: &str = ".homekhelper-smb-manifest.json";
const SMB_BACKUP_MANIFEST_SCHEMA: u32 = 2;
const SMB_BACKUP_LEGACY_MANIFEST_SCHEMA: u32 = 1;
const SMB_BACKUP_MANIFEST_MAX_BYTES: u64 = 32 * 1024 * 1024;
const SMB_BACKUP_MAX_FILES: usize = 100_000;
const SMB_RESTORE_RECEIPT_MAX_BYTES: u64 = 4096;
static LAST_VERSION_NANOS: AtomicU64 = AtomicU64::new(0);

/// A versioned backup stored below an already mounted CIFS share.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SmbBackupPlan {
    pub id: String,
    pub name: String,
    /// A portable child directory of the plugin's fixed SMB mount root, never a host path.
    pub mount_id: String,
    pub source: String,
    pub destination: String,
    pub enabled: bool,
    #[serde(default)]
    pub keep_versions: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SmbBackupVersion {
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SmbBackupManifest {
    schema_version: u32,
    /// Source directory permissions. CIFS mount modes are not a reliable copy of the source mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_mode: Option<u32>,
    /// Relative paths and source modes for directories below the backed-up root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    directories: Vec<SmbBackupManifestDirectory>,
    files: Vec<SmbBackupManifestFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct SmbBackupManifestDirectory {
    path: String,
    mode: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct SmbBackupManifestFile {
    path: String,
    size: u64,
    sha256: String,
    /// Source permission bits (without setuid/setgid/sticky); absent in legacy manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SmbRestoreReceipt {
    schema_version: u32,
    restore_id: String,
    plan_id: String,
    version: String,
    destination: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SmbRestoreAttempt {
    restore_id: String,
    version: String,
    destination: String,
    staging_present: bool,
    destination_present: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SmbRestoreCleanup {
    id: String,
    destination: String,
    restore_id: String,
    confirmation: String,
}

/// Host-specific proof that a resolved directory is a CIFS/SMB mount point.
///
/// The trait is injected so the copy/retention boundaries are testable without a real share.
pub trait SmbMountInspector: Send + Sync {
    fn is_cifs_mount(&self, mount: &Path) -> Result<bool>;

    /// Identity of the currently mounted SMB filesystem. Implementations that can observe mount
    /// replacement should return a value that changes when the mount instance changes.
    fn mount_identity(&self, mount: &Path) -> Result<Option<String>> {
        Ok(self
            .is_cifs_mount(mount)?
            .then(|| "cifs-mounted".to_owned()))
    }
}

#[derive(Default)]
pub struct SystemSmbMountInspector;

impl SmbMountInspector for SystemSmbMountInspector {
    fn is_cifs_mount(&self, mount: &Path) -> Result<bool> {
        #[cfg(target_os = "linux")]
        {
            Ok(system_cifs_mount_identity(mount)?.is_some())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = mount;
            Ok(false)
        }
    }

    fn mount_identity(&self, mount: &Path) -> Result<Option<String>> {
        #[cfg(target_os = "linux")]
        {
            system_cifs_mount_identity(mount)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = mount;
            Ok(None)
        }
    }
}

#[cfg(target_os = "linux")]
fn system_cifs_mount_identity(mount: &Path) -> Result<Option<String>> {
    let canonical = fs::canonicalize(mount).context("resolve SMB mount")?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").context("read Linux mount table")?;
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let mut before_fields = before.split_whitespace();
        let Some(mount_id) = before_fields.next() else {
            continue;
        };
        let Some(parent_id) = before_fields.next() else {
            continue;
        };
        let Some(major_minor) = before_fields.next() else {
            continue;
        };
        let Some(filesystem_root) = before_fields.next() else {
            continue;
        };
        let Some(point) = before_fields.next() else {
            continue;
        };
        let mut after_fields = after.split_whitespace();
        let filesystem = after_fields.next().unwrap_or_default();
        let source = after_fields.next().unwrap_or_default();
        if !matches!(filesystem, "cifs" | "smb3") {
            continue;
        }
        if fs::canonicalize(unescape_mountinfo_path(point))
            .ok()
            .as_deref()
            == Some(canonical.as_path())
        {
            // The mount ID distinguishes unmount/remount at the same pathname. Include the
            // backing device and source too, so changes to the mounted share fail closed.
            return Ok(Some(format!(
                "{mount_id}:{parent_id}:{major_minor}:{filesystem_root}:{filesystem}:{source}"
            )));
        }
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo_path(value: &str) -> PathBuf {
    // mountinfo only escapes space, tab, newline and backslash using octal notation.
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let digits = &bytes[index + 1..index + 4];
            if digits.iter().all(u8::is_ascii_digit) {
                let number = (digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + digits[2] - b'0';
                output.push(number);
                index += 4;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    PathBuf::from(String::from_utf8_lossy(&output).into_owned())
}

pub struct BackupSmbPlugin {
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    mount_root: PathBuf,
    inspector: Arc<dyn SmbMountInspector>,
    state: RwLock<Option<StateStore>>,
    snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>>,
    operation_gate: BackupOperationGate,
}

impl BackupSmbPlugin {
    pub fn new(source_root: impl Into<PathBuf>, mount_root: impl Into<PathBuf>) -> Self {
        Self::with_mount_inspector(source_root, mount_root, Arc::new(SystemSmbMountInspector))
    }

    pub fn with_mount_inspector(
        source_root: impl Into<PathBuf>,
        mount_root: impl Into<PathBuf>,
        inspector: Arc<dyn SmbMountInspector>,
    ) -> Self {
        Self {
            source_root: source_root.into(),
            files_root: None,
            mount_root: mount_root.into(),
            inspector,
            state: RwLock::new(None),
            snapshot_manager: None,
            operation_gate: BackupOperationGate::default(),
        }
    }

    /// Expose the managed file-explorer root through the explicit `files/<path>` prefix.
    /// Unprefixed plan sources keep their existing managed-data meaning.
    pub fn with_files_root(mut self, files_root: impl Into<PathBuf>) -> Self {
        self.files_root = Some(files_root.into());
        self
    }

    pub fn with_snapshot_manager(mut self, manager: Arc<dyn AppVolumeSnapshotManager>) -> Self {
        self.snapshot_manager = Some(manager);
        self
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("SMB backup state lock is poisoned"))?
            .clone()
            .context("SMB backup plugin is not initialized")
    }

    fn list(&self) -> Result<Vec<SmbBackupPlan>> {
        let mut plans: Vec<SmbBackupPlan> = self
            .store()?
            .list(PLANS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        plans.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(plans)
    }

    fn plan(&self, id: &str) -> Result<SmbBackupPlan> {
        if !portable_identifier(id) {
            bail!("SMB backup plan id is invalid")
        }
        self.store()?
            .get(PLANS_NAMESPACE, id)?
            .context("SMB backup plan does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    async fn run(&self, id: &str) -> Result<serde_json::Value> {
        let _operation = self.operation_gate.enter()?;
        let plan = self.plan(id)?;
        if !plan.enabled {
            bail!("SMB backup plan is disabled")
        }
        let prepared = BackupSource::prepare(
            &plan.source,
            &self.source_root,
            self.files_root.as_deref(),
            self.snapshot_manager.clone(),
        )
        .await?;
        let app_volume = matches!(prepared.source(), BackupSource::AppVolume(_));
        let source = app_volume.then(|| prepared.path().to_path_buf());
        let source_root = self.source_root.clone();
        let files_root = self.files_root.clone();
        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        let operation = tokio::task::spawn_blocking(move || {
            run_smb_backup_from_source(source, source_root, files_root, mount_root, inspector, plan)
        })
        .await
        .map_err(|_| anyhow!("SMB backup worker terminated unexpectedly"))
        .and_then(|result| result);
        prepared.finish(operation).await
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

pub fn validate_plan(plan: &SmbBackupPlan) -> Result<()> {
    if !portable_identifier(&plan.id) || !portable_identifier(&plan.mount_id) {
        bail!("SMB backup ids must be portable identifiers")
    }
    if plan.name.trim().is_empty() || plan.name.len() > 128 {
        bail!("SMB backup plan name must contain between 1 and 128 characters")
    }
    validate_relative_path(&plan.source, "SMB backup source")?;
    validate_relative_path(&plan.destination, "SMB backup destination")?;
    if plan
        .keep_versions
        .is_some_and(|value| value == 0 || value > 3650)
    {
        bail!("SMB backup retention must retain between 1 and 3650 versions")
    }
    Ok(())
}

fn existing_directory_with_files(
    data_root: &Path,
    files_root: Option<&Path>,
    relative: &str,
    label: &str,
) -> Result<PathBuf> {
    validate_relative_path(relative, label)?;
    if relative == "files" || relative == "files/" {
        bail!("{label} must name a folder below files/")
    }
    let (root, relative) = if let Some(relative) = relative.strip_prefix("files/") {
        if !Path::new(relative)
            .components()
            .any(|component| matches!(component, Component::Normal(_)))
        {
            bail!("{label} must name a folder below files/")
        }
        (
            files_root.context("managed file-explorer source root is unavailable")?,
            relative,
        )
    } else {
        (data_root, relative)
    };
    let root = fs::canonicalize(root).with_context(|| format!("resolve {label} root"))?;
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path).with_context(|| format!("inspect {label}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("{label} must be a non-symlink directory")
    }
    let path = fs::canonicalize(path).with_context(|| format!("resolve {label}"))?;
    if !path.starts_with(&root) {
        bail!("{label} escapes its managed root")
    }
    Ok(path)
}

fn cifs_mount(
    root: &Path,
    mount_id: &str,
    inspector: &dyn SmbMountInspector,
) -> Result<(PathBuf, String)> {
    if !portable_identifier(mount_id) {
        bail!("SMB mount id is invalid")
    }
    let root = fs::canonicalize(root).context("resolve configured SMB mount root")?;
    let mount = root.join(mount_id);
    let metadata = fs::symlink_metadata(&mount).context("inspect SMB mount")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("SMB mount must be a non-symlink directory")
    }
    let mount = fs::canonicalize(mount).context("resolve SMB mount")?;
    if !mount.starts_with(&root) {
        bail!("SMB mount escapes configured mount root")
    }
    let identity = inspector
        .mount_identity(&mount)?
        .context("configured SMB destination is not an active CIFS mount")?;
    Ok((mount, identity))
}

fn verify_cifs_mount_identity(
    mount: &Path,
    expected: &str,
    inspector: &dyn SmbMountInspector,
) -> Result<()> {
    match inspector.mount_identity(mount)? {
        Some(actual) if actual == expected => Ok(()),
        Some(_) => bail!("SMB mount changed while the backup was running"),
        None => bail!("SMB mount disappeared while the backup was running"),
    }
}

/// An open directory handle whose Linux `/proc/self/fd` path remains bound to the opened mount
/// even if its original mountpoint is detached or covered by another filesystem.
struct PinnedDirectory {
    file: fs::File,
    #[cfg(not(target_os = "linux"))]
    fallback_path: PathBuf,
}

impl PinnedDirectory {
    fn open(path: &Path) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let file = options.open(path).with_context(|| {
            format!("open directory {} without following links", path.display())
        })?;
        if !file.metadata()?.is_dir() {
            bail!("pinned path is not a directory")
        }
        Ok(Self {
            file,
            #[cfg(not(target_os = "linux"))]
            fallback_path: path.to_path_buf(),
        })
    }

    fn path(&self) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            // Keep a final `.` so lstat-style checks observe the opened directory rather than
            // the `/proc/self/fd/N` magic link itself.
            PathBuf::from(format!("/proc/self/fd/{}/.", self.file.as_raw_fd()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.fallback_path.clone()
        }
    }

    fn try_clone(&self) -> Result<Self> {
        Ok(Self {
            file: self
                .file
                .try_clone()
                .context("duplicate pinned SMB directory")?,
            #[cfg(not(target_os = "linux"))]
            fallback_path: self.fallback_path.clone(),
        })
    }

    fn open_child(&self, name: &std::ffi::OsStr, create: bool) -> Result<Option<Self>> {
        if name.is_empty() || name == "." || name == ".." || name.to_string_lossy().contains('/') {
            bail!("pinned directory child name is invalid")
        }
        #[cfg(unix)]
        {
            use std::{
                ffi::CString,
                os::fd::{AsRawFd, FromRawFd},
                os::unix::ffi::OsStrExt,
            };

            #[cfg(not(target_os = "linux"))]
            let child_label = name.to_string_lossy().into_owned();
            let name = CString::new(name.as_bytes()).context("directory child contains NUL")?;
            // SAFETY: the parent descriptor is held open by `self`; `name` is a NUL-terminated
            // single path component, and the flags prevent symlink or non-directory traversal.
            let open_child = || unsafe {
                libc::openat(
                    self.file.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            let mut child_fd = open_child();
            if child_fd < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
            {
                if !create {
                    return Ok(None);
                }
                // SAFETY: the parent descriptor is held open by `self`, `name` is a single
                // NUL-terminated component, and mkdirat cannot traverse beyond that component.
                let created = unsafe { libc::mkdirat(self.file.as_raw_fd(), name.as_ptr(), 0o777) };
                if created != 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(error)
                            .context("create SMB destination directory relative to pinned mount");
                    }
                }
                child_fd = open_child();
            }
            if child_fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("open SMB directory relative to pinned mount");
            }
            // SAFETY: openat returned a new owned descriptor or a negative error value above.
            let file = unsafe { fs::File::from_raw_fd(child_fd) };
            if !file.metadata()?.is_dir() {
                bail!("SMB destination component is not a directory")
            }
            Ok(Some(Self {
                file,
                #[cfg(not(target_os = "linux"))]
                fallback_path: self.fallback_path.join(child_label),
            }))
        }
        #[cfg(not(unix))]
        {
            let path = self.fallback_path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    bail!("SMB destination component is not a real directory")
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => {
                    return Ok(None);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&path).context("create SMB destination directory")?;
                }
                Err(error) => return Err(error).context("inspect SMB destination component"),
            }
            Ok(Some(Self::open(&path)?))
        }
    }
}

fn pin_cifs_mount(
    mount: &Path,
    identity: &str,
    inspector: &dyn SmbMountInspector,
) -> Result<PinnedDirectory> {
    verify_cifs_mount_identity(mount, identity, inspector)?;
    let pinned = PinnedDirectory::open(mount)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = pinned.file.metadata()?;
        let named = fs::symlink_metadata(mount)?;
        if named.file_type().is_symlink()
            || !named.is_dir()
            || opened.dev() != named.dev()
            || opened.ino() != named.ino()
        {
            bail!("SMB mountpoint changed while its directory handle was opened")
        }
    }
    verify_cifs_mount_identity(mount, identity, inspector)?;
    Ok(pinned)
}

fn destination_directory(mount: &PinnedDirectory, relative: &str) -> Result<PinnedDirectory> {
    validate_relative_path(relative, "SMB backup destination")?;
    let mut destination = mount.try_clone()?;
    for component in Path::new(relative).components() {
        let Component::Normal(component) = component else {
            bail!("SMB backup destination must be a portable relative path")
        };
        destination = destination
            .open_child(component, true)?
            .context("SMB backup destination could not be created")?;
    }
    Ok(destination)
}

/// Resolve a destination for a read-only operation without creating remote directories.
fn existing_destination_directory(
    mount: &PinnedDirectory,
    relative: &str,
) -> Result<Option<PinnedDirectory>> {
    validate_relative_path(relative, "SMB backup destination")?;
    let mut destination = mount.try_clone()?;
    for component in Path::new(relative).components() {
        let Component::Normal(component) = component else {
            bail!("SMB backup destination must be a portable relative path")
        };
        let Some(child) = destination.open_child(component, false)? else {
            return Ok(None);
        };
        destination = child;
    }
    Ok(Some(destination))
}

fn manifest_relative_path(path: &Path) -> Result<String> {
    path.components()
        .map(|component| match component {
            Component::Normal(value) => {
                let value = value
                    .to_str()
                    .context("SMB backup path is not valid UTF-8")?;
                if value.contains('\\') {
                    bail!("SMB backup path contains a non-portable backslash")
                }
                Ok(value.to_owned())
            }
            _ => bail!("SMB backup manifest path contains an invalid component"),
        })
        .collect::<Result<Vec<_>>>()
        .map(|components| components.join("/"))
}

fn copy_tree(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<SmbBackupManifestFile>,
    directories: &mut Vec<SmbBackupManifestDirectory>,
    exclude_manifest: bool,
    mount_check: &dyn Fn() -> Result<()>,
) -> Result<(u64, u64)> {
    mount_check()?;
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("SMB backup source must be a non-symlink directory")
    }
    fs::create_dir(destination)?;
    let mut files = 0;
    let mut bytes = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source = entry.path();
        let target = destination.join(entry.file_name());
        let child_relative = relative.join(entry.file_name());
        if exclude_manifest
            && relative.as_os_str().is_empty()
            && entry.file_name() == SMB_BACKUP_MANIFEST
        {
            continue;
        }
        if !exclude_manifest
            && relative.as_os_str().is_empty()
            && entry.file_name() == SMB_BACKUP_MANIFEST
        {
            bail!("SMB backup source contains the reserved HomeKhelper manifest filename")
        }
        let metadata = fs::symlink_metadata(&source)?;
        if metadata.file_type().is_symlink() {
            bail!("SMB backup refuses symbolic links")
        }
        if metadata.is_dir() {
            directories.push(SmbBackupManifestDirectory {
                path: manifest_relative_path(&child_relative)?,
                mode: source_permission_mode(&metadata)?,
            });
            if directories.len() > SMB_BACKUP_MAX_FILES {
                bail!("SMB backup exceeds the directory-count limit")
            }
            let (child_files, child_bytes) = copy_tree(
                &source,
                &target,
                &child_relative,
                manifest,
                directories,
                exclude_manifest,
                mount_check,
            )?;
            files += child_files;
            bytes += child_bytes;
        } else if metadata.is_file() {
            let copied = copy_regular_file_with_mount_check(&source, &target, mount_check)?;
            bytes += copied.size;
            manifest.push(SmbBackupManifestFile {
                path: manifest_relative_path(&child_relative)?,
                size: copied.size,
                sha256: copied.sha256,
                mode: copied.mode,
            });
            files += 1;
            if manifest.len() > SMB_BACKUP_MAX_FILES {
                bail!("SMB backup exceeds the file-count limit")
            }
        } else {
            bail!("SMB backup source contains unsupported filesystem entry")
        }
    }
    Ok((files, bytes))
}

/// Copy one file through an opened source handle. `O_NOFOLLOW` closes the race between the
/// directory walk's `symlink_metadata` check and opening the file; the before/after metadata
/// comparison rejects ordinary concurrent modifications instead of publishing a mixed copy.
struct CopiedFile {
    size: u64,
    sha256: String,
    mode: Option<u32>,
}

#[cfg(test)]
fn copy_regular_file(source: &Path, destination: &Path) -> Result<CopiedFile> {
    copy_regular_file_with_mount_check(source, destination, &|| Ok(()))
}

fn copy_regular_file_with_mount_check(
    source: &Path,
    destination: &Path,
    mount_check: &dyn Fn() -> Result<()>,
) -> Result<CopiedFile> {
    mount_check()?;
    let mut source_options = fs::OpenOptions::new();
    source_options.read(true);
    #[cfg(unix)]
    source_options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut source_file = source_options
        .open(source)
        .with_context(|| format!("open SMB backup source file {}", source.display()))?;
    let before = source_file
        .metadata()
        .context("inspect opened SMB backup source")?;
    if !before.is_file() {
        bail!("SMB backup source changed to a non-regular file")
    }

    let mut destination_options = fs::OpenOptions::new();
    destination_options.write(true).create_new(true);
    #[cfg(unix)]
    destination_options.mode(0o600);
    let mut destination_file = destination_options
        .open(destination)
        .with_context(|| format!("create SMB backup file {}", destination.display()))?;
    let mut bytes = 0_u64;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        mount_check()?;
        let read = source_file
            .read(&mut buffer)
            .context("read SMB backup source file")?;
        if read == 0 {
            break;
        }
        destination_file
            .write_all(&buffer[..read])
            .context("write SMB backup destination file")?;
        hasher.update(&buffer[..read]);
        bytes = bytes
            .checked_add(read as u64)
            .context("SMB backup file size overflow")?;
    }

    let after = source_file
        .metadata()
        .context("recheck opened SMB backup source")?;
    if !source_metadata_stable(&before, &after)? {
        bail!("SMB backup source file changed while it was being copied")
    }
    mount_check()?;
    destination_file
        .sync_all()
        .context("synchronize SMB backup destination file")?;
    Ok(CopiedFile {
        size: bytes,
        sha256: format!("{:x}", hasher.finalize()),
        mode: source_permission_mode(&before)?,
    })
}

fn source_permission_mode(metadata: &fs::Metadata) -> Result<Option<u32>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(Some(metadata.permissions().mode() & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Ok(None)
    }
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
    {
        Ok(true)
    }
}

fn collect_payload(
    current: &Path,
    relative: &Path,
    output: &mut Vec<SmbBackupManifestFile>,
    directories: &mut Vec<String>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let child_relative = relative.join(entry.file_name());
        if relative.as_os_str().is_empty() && entry.file_name() == SMB_BACKUP_MANIFEST {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("SMB backup version contains a symbolic link")
        }
        if metadata.is_dir() {
            directories.push(manifest_relative_path(&child_relative)?);
            collect_payload(&path, &child_relative, output, directories)?;
        } else if metadata.is_file() {
            let copied = hash_regular_file(&path)?;
            output.push(SmbBackupManifestFile {
                path: manifest_relative_path(&child_relative)?,
                size: copied.size,
                sha256: copied.sha256,
                mode: None,
            });
            if output.len() > SMB_BACKUP_MAX_FILES {
                bail!("SMB backup version exceeds the file-count limit")
            }
        } else {
            bail!("SMB backup version contains an unsupported filesystem entry")
        }
    }
    Ok(())
}

fn hash_regular_file(path: &Path) -> Result<CopiedFile> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options
        .open(path)
        .with_context(|| format!("open SMB backup version file {}", path.display()))?;
    let before = file.metadata().context("inspect SMB backup version file")?;
    if !before.is_file() {
        bail!("SMB backup version contains a non-regular file")
    }
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .context("read SMB backup version file")?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size = size
            .checked_add(read as u64)
            .context("SMB backup version file size overflow")?;
    }
    let after = file.metadata().context("recheck SMB backup version file")?;
    if !source_metadata_stable(&before, &after)? {
        bail!("SMB backup version file changed while it was being read")
    }
    Ok(CopiedFile {
        size,
        sha256: format!("{:x}", hasher.finalize()),
        mode: source_permission_mode(&before)?,
    })
}

fn verify_smb_backup_version(version_root: &Path) -> Result<SmbBackupManifest> {
    let root_metadata = fs::symlink_metadata(version_root).context("inspect SMB backup version")?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        bail!("SMB backup version is not a real directory")
    }
    // Keep the caller's descriptor-backed path for every subsequent read. Canonicalizing a
    // `/proc/self/fd/N` path would turn it back into a pathname through the mountpoint and undo
    // the mount pin.
    let root = version_root.to_path_buf();
    let manifest_path = root.join(SMB_BACKUP_MANIFEST);
    let manifest_metadata =
        fs::symlink_metadata(&manifest_path).context("inspect SMB backup integrity manifest")?;
    if manifest_metadata.file_type().is_symlink()
        || !manifest_metadata.is_file()
        || manifest_metadata.len() > SMB_BACKUP_MANIFEST_MAX_BYTES
    {
        bail!("SMB backup integrity manifest is missing or invalid")
    }
    let manifest_bytes = read_bounded_smb_manifest(&manifest_path)?;
    let manifest: SmbBackupManifest =
        serde_json::from_slice(&manifest_bytes).context("parse SMB backup integrity manifest")?;
    if !matches!(
        manifest.schema_version,
        SMB_BACKUP_LEGACY_MANIFEST_SCHEMA | SMB_BACKUP_MANIFEST_SCHEMA
    ) || manifest.files.len() > SMB_BACKUP_MAX_FILES
        || manifest.directories.len() > SMB_BACKUP_MAX_FILES
        || manifest.root_mode.is_some_and(|mode| mode & !0o777 != 0)
    {
        bail!("SMB backup integrity manifest version or size is unsupported")
    }
    if manifest.schema_version == SMB_BACKUP_LEGACY_MANIFEST_SCHEMA
        && (manifest.root_mode.is_some() || !manifest.directories.is_empty())
    {
        bail!("legacy SMB backup manifest contains unsupported directory metadata")
    }
    for file in &manifest.files {
        if file.mode.is_some_and(|mode| mode & !0o777 != 0)
            || (manifest.schema_version == SMB_BACKUP_LEGACY_MANIFEST_SCHEMA && file.mode.is_some())
        {
            bail!("SMB backup integrity manifest contains invalid file permissions")
        }
    }
    let mut expected = manifest.files.clone();
    for file in &mut expected {
        // The destination mount can impose its own file mode. Use the captured source mode on
        // restore, while verifying this payload by path, length and digest.
        file.mode = None;
    }
    for file in &expected {
        let path = Path::new(&file.path);
        if file.path.is_empty()
            || file.path.contains('\\')
            || path.is_absolute()
            || path
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
            || file.sha256.len() != 64
            || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("SMB backup integrity manifest contains an invalid file entry")
        }
    }
    expected.sort();
    if expected.windows(2).any(|pair| pair[0].path == pair[1].path) {
        bail!("SMB backup integrity manifest contains duplicate paths")
    }
    let mut expected_directories = manifest.directories.clone();
    for directory in &expected_directories {
        let path = Path::new(&directory.path);
        if directory.path.is_empty()
            || directory.path.contains('\\')
            || path.is_absolute()
            || path
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
            || directory.mode.is_some_and(|mode| mode & !0o777 != 0)
        {
            bail!("SMB backup integrity manifest contains an invalid directory entry")
        }
    }
    expected_directories.sort();
    if expected_directories
        .windows(2)
        .any(|pair| pair[0].path == pair[1].path)
    {
        bail!("SMB backup integrity manifest contains duplicate directories")
    }
    let mut expected_directory_paths: Vec<String> = expected_directories
        .iter()
        .map(|directory| directory.path.clone())
        .collect();
    expected_directory_paths.sort();
    let mut actual = Vec::new();
    let mut actual_directories = Vec::new();
    collect_payload(&root, Path::new(""), &mut actual, &mut actual_directories)?;
    actual.sort();
    actual_directories.sort();
    if actual != expected {
        bail!("SMB backup integrity verification failed")
    }
    if manifest.schema_version == SMB_BACKUP_MANIFEST_SCHEMA
        && actual_directories != expected_directory_paths
    {
        bail!("SMB backup directory inventory verification failed")
    }
    Ok(manifest)
}

/// Read a manifest from a mounted share without trusting the length observed before `open`.
/// CIFS contents can change concurrently, so use `O_NOFOLLOW`, verify the opened file again,
/// and cap the actual read even if the remote file grows after its metadata check.
fn read_bounded_smb_manifest(path: &Path) -> Result<Vec<u8>> {
    let before = fs::symlink_metadata(path).context("inspect SMB backup integrity manifest")?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() > SMB_BACKUP_MANIFEST_MAX_BYTES
    {
        bail!("SMB backup integrity manifest is not a bounded regular file")
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options
        .open(path)
        .context("open SMB backup integrity manifest")?;
    let opened = file
        .metadata()
        .context("inspect opened SMB backup integrity manifest")?;
    if !opened.is_file()
        || opened.len() > SMB_BACKUP_MANIFEST_MAX_BYTES
        || opened.len() != before.len()
    {
        bail!("SMB backup integrity manifest changed while opening")
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    (&mut file)
        .take(SMB_BACKUP_MANIFEST_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read bounded SMB backup integrity manifest")?;
    if bytes.len() as u64 > SMB_BACKUP_MANIFEST_MAX_BYTES {
        bail!("SMB backup integrity manifest exceeds its size limit")
    }
    if file
        .metadata()
        .context("recheck opened SMB backup integrity manifest")?
        .len()
        != opened.len()
    {
        bail!("SMB backup integrity manifest changed while being read")
    }
    Ok(bytes)
}

fn write_smb_backup_manifest(root: &Path, manifest: &SmbBackupManifest) -> Result<()> {
    let bytes = serde_json::to_vec(manifest).context("serialize SMB backup integrity manifest")?;
    if bytes.len() as u64 > SMB_BACKUP_MANIFEST_MAX_BYTES {
        bail!("SMB backup integrity manifest exceeds its size limit")
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(root.join(SMB_BACKUP_MANIFEST))
        .context("create SMB backup integrity manifest")?;
    file.write_all(&bytes)
        .context("write SMB backup integrity manifest")?;
    file.sync_all()
        .context("synchronize SMB backup integrity manifest")?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(path)
        .context("open SMB directory for synchronization")?
        .sync_all()
        .context("synchronize SMB directory")?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn sync_directory_tree(path: &Path) -> Result<()> {
    sync_directory_tree_with(path, &mut sync_directory)
}

fn sync_directory_tree_with(
    path: &Path,
    sync_one: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect SMB directory tree for sync")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("SMB synchronization tree contains a non-directory root")
    }
    for entry in fs::read_dir(path).context("read SMB directory tree for sync")? {
        let entry = entry.context("read SMB directory tree entry")?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child).context("inspect SMB sync tree entry")?;
        if metadata.file_type().is_symlink() {
            bail!("SMB synchronization tree contains a symbolic link")
        }
        if metadata.is_dir() {
            sync_directory_tree_with(&child, sync_one)?;
        } else if !metadata.is_file() {
            bail!("SMB synchronization tree contains an unsupported filesystem entry")
        }
    }
    sync_one(path).with_context(|| format!("synchronize SMB directory {}", path.display()))
}

fn publish_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let source = CString::new(source.as_os_str().as_bytes())
            .context("SMB staging path contains a NUL byte")?;
        let destination = CString::new(destination.as_os_str().as_bytes())
            .context("SMB publication path contains a NUL byte")?;
        #[cfg(target_os = "linux")]
        // SAFETY: the paths are valid NUL-terminated strings kept alive through the call; the
        // kernel resolves the absolute paths and refuses to replace an existing destination.
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(target_os = "macos")]
        // SAFETY: the paths are valid NUL-terminated strings kept alive through the call;
        // RENAME_EXCL refuses to replace an existing destination.
        let result =
            unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = {
            let _ = (source, destination);
            bail!("atomic SMB publication is unsupported on this platform")
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("publish SMB data atomically without replacement");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (source, destination);
        bail!("atomic SMB publication is unsupported on this platform")
    }
}

fn cleanup_restore_staging(parent: &Path, staging: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(staging) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect failed SMB restore staging"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("failed SMB restore staging path is not a real directory")
    }
    let parent = fs::canonicalize(parent).context("resolve SMB restore parent")?;
    let staging = fs::canonicalize(staging).context("resolve failed SMB restore staging")?;
    if staging.parent() != Some(parent.as_path()) {
        bail!("failed SMB restore staging escaped its managed parent")
    }
    make_restore_staging_removable(&staging)?;
    fs::remove_dir_all(staging).context("remove failed SMB restore staging")
}

fn make_restore_staging_removable(directory: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(directory).context("inspect restore staging directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("restore staging contains a non-directory parent")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .context("make failed restore staging directory removable")?;
    }
    for entry in fs::read_dir(directory).context("read failed restore staging directory")? {
        let entry = entry.context("read failed restore staging entry")?;
        let child = entry.path();
        let child_metadata =
            fs::symlink_metadata(&child).context("inspect failed restore staging entry")?;
        if child_metadata.file_type().is_symlink() {
            continue;
        }
        if child_metadata.is_dir() {
            make_restore_staging_removable(&child)?;
        }
    }
    Ok(())
}

fn resolve_restore_target(files_root: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative, "SMB restore destination")?;
    let root = fs::canonicalize(files_root).context("resolve managed Files root")?;
    let target = root.join(relative);
    match fs::symlink_metadata(&target) {
        Ok(_) => bail!("SMB restore destination exists; overwrite is not supported"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect SMB restore destination"),
    }
    let parent = target
        .parent()
        .context("SMB restore destination has no parent")?;
    let parent = fs::canonicalize(parent).context("resolve SMB restore parent")?;
    if !parent.starts_with(&root) {
        bail!("SMB restore destination escapes the managed Files root")
    }
    Ok(target)
}

fn resolve_restore_target_pinned(
    files_root: &Path,
    relative: &str,
) -> Result<(PinnedDirectory, PathBuf)> {
    let (parent, target) = resolve_restore_parent_pinned(files_root, relative)?;
    match fs::symlink_metadata(&target) {
        Ok(_) => bail!("SMB restore destination exists; overwrite is not supported"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect SMB restore destination"),
    }
    Ok((parent, target))
}

fn resolve_restore_parent_pinned(
    files_root: &Path,
    relative: &str,
) -> Result<(PinnedDirectory, PathBuf)> {
    validate_relative_path(relative, "SMB restore destination")?;
    let root = fs::canonicalize(files_root).context("resolve managed Files root")?;
    let mut components = Path::new(relative)
        .components()
        .map(|component| match component {
            Component::Normal(component) => Ok(component.to_os_string()),
            _ => bail!("SMB restore destination must be a portable relative path"),
        })
        .collect::<Result<Vec<_>>>()?;
    let name = components
        .pop()
        .context("SMB restore destination has no final component")?;
    let mut parent = PinnedDirectory::open(&root)?;
    for component in components {
        parent = parent
            .open_child(&component, false)?
            .context("SMB restore parent directory does not exist")?;
    }

    // Build all subsequent paths from this open directory handle. This keeps staging and
    // publication attached to the validated parent if another process renames or replaces its
    // original name while the restore is in progress.
    let target = parent.path().join(name);
    Ok((parent, target))
}

fn smb_restore_names(
    parent: &Path,
    destination: &str,
    restore_id: &str,
) -> Result<(PathBuf, PathBuf)> {
    let relative = destination
        .strip_prefix("files/")
        .context("SMB restore destination must be below files/")?;
    validate_relative_path(relative, "SMB restore destination")?;
    let parsed = Uuid::parse_str(restore_id).context("SMB restore id is invalid")?;
    if parsed.to_string() != restore_id {
        bail!("SMB restore id is not canonical")
    }
    let name = Path::new(relative)
        .file_name()
        .and_then(|value| value.to_str())
        .context("SMB restore destination name is invalid")?;
    let stem = format!(".{name}.homekhelper-smb-restore-{restore_id}");
    Ok((
        parent.join(format!("{stem}.staging")),
        parent.join(format!("{stem}.receipt")),
    ))
}

fn validate_smb_restore_receipt(receipt: &SmbRestoreReceipt) -> Result<()> {
    if receipt.schema_version != 1
        || Uuid::parse_str(&receipt.restore_id)
            .map(|uuid| uuid.to_string() != receipt.restore_id)
            .unwrap_or(true)
        || !portable_identifier(&receipt.plan_id)
        || !is_version(&receipt.version)
    {
        bail!("SMB restore ownership receipt contains invalid identity data")
    }
    receipt
        .destination
        .strip_prefix("files/")
        .context("SMB restore ownership receipt destination is invalid")
        .and_then(|relative| validate_relative_path(relative, "SMB restore receipt destination"))
}

fn write_smb_restore_receipt(parent: &Path, receipt: &SmbRestoreReceipt) -> Result<PathBuf> {
    validate_smb_restore_receipt(receipt)?;
    let (_, path) = smb_restore_names(parent, &receipt.destination, &receipt.restore_id)?;
    let bytes = serde_json::to_vec(receipt)?;
    if bytes.len() as u64 > SMB_RESTORE_RECEIPT_MAX_BYTES {
        bail!("SMB restore ownership receipt exceeds its size limit")
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = options
        .open(&path)
        .context("create SMB restore ownership receipt")?;
    file.write_all(&bytes)?;
    file.sync_all().context("synchronize SMB restore receipt")?;
    sync_directory(parent).context("synchronize SMB restore receipt directory")?;
    Ok(path)
}

fn read_smb_restore_receipt(
    parent: &Path,
    destination: &str,
    restore_id: &str,
) -> Result<SmbRestoreReceipt> {
    let (_, path) = smb_restore_names(parent, destination, restore_id)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options
        .open(path)
        .context("open SMB restore ownership receipt")?;
    let metadata = file.metadata().context("inspect SMB restore receipt")?;
    if !metadata.is_file() || metadata.len() > SMB_RESTORE_RECEIPT_MAX_BYTES {
        bail!("SMB restore ownership receipt is not a bounded regular file")
    }
    #[cfg(unix)]
    let daemon_uid = {
        // SAFETY: `getuid` has no pointer arguments and reads the current process identity.
        unsafe { libc::getuid() }
    };
    #[cfg(unix)]
    if metadata.nlink() != 1 || metadata.uid() != daemon_uid || metadata.mode() & 0o077 != 0 {
        bail!("SMB restore ownership receipt is not private and daemon-owned")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(SMB_RESTORE_RECEIPT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > SMB_RESTORE_RECEIPT_MAX_BYTES {
        bail!("SMB restore ownership receipt exceeds its size limit")
    }
    let receipt: SmbRestoreReceipt =
        serde_json::from_slice(&bytes).context("decode SMB restore ownership receipt")?;
    validate_smb_restore_receipt(&receipt)?;
    if receipt.restore_id != restore_id || receipt.destination != destination {
        bail!("SMB restore receipt does not match the requested destination")
    }
    Ok(receipt)
}

fn list_smb_restore_attempts(
    files_root: &Path,
    plan_id: &str,
    destination: &str,
) -> Result<Vec<SmbRestoreAttempt>> {
    let relative = destination
        .strip_prefix("files/")
        .context("SMB restore destination must be below files/")?;
    let (parent, target) = resolve_restore_parent_pinned(files_root, relative)?;
    let parent_path = parent.path();
    let name = target
        .file_name()
        .and_then(|value| value.to_str())
        .context("SMB restore destination name is invalid")?;
    let prefix = format!(".{name}.homekhelper-smb-restore-");
    let mut attempts = Vec::new();
    for entry in fs::read_dir(&parent_path).context("list SMB restore receipts")? {
        let entry = entry?;
        let Some(entry_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(restore_id) = entry_name
            .strip_prefix(&prefix)
            .and_then(|name| name.strip_suffix(".receipt"))
        else {
            continue;
        };
        let receipt = read_smb_restore_receipt(&parent_path, destination, restore_id)?;
        if receipt.plan_id != plan_id {
            continue;
        }
        let (staging, _) = smb_restore_names(&parent_path, destination, restore_id)?;
        let staging_present = match fs::symlink_metadata(&staging) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => true,
            Ok(_) => bail!("owned SMB restore staging path is not a real directory"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context("inspect owned SMB restore staging"),
        };
        let destination_present = match fs::symlink_metadata(&target) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context("inspect SMB restore destination"),
        };
        attempts.push(SmbRestoreAttempt {
            restore_id: receipt.restore_id,
            version: receipt.version,
            destination: receipt.destination,
            staging_present,
            destination_present,
        });
    }
    attempts.sort_by(|left, right| left.restore_id.cmp(&right.restore_id));
    Ok(attempts)
}

fn discard_smb_restore_attempt(
    files_root: &Path,
    plan_id: &str,
    destination: &str,
    restore_id: &str,
    confirmation: &str,
) -> Result<()> {
    let relative = destination
        .strip_prefix("files/")
        .context("SMB restore destination must be below files/")?;
    let (parent, target) = resolve_restore_parent_pinned(files_root, relative)?;
    let parent_path = parent.path();
    let receipt = read_smb_restore_receipt(&parent_path, destination, restore_id)?;
    if receipt.plan_id != plan_id {
        bail!("SMB restore record belongs to another backup plan")
    }
    let expected = format!("DISCARD SMB RESTORE {plan_id} {restore_id} {destination}");
    if confirmation != expected {
        bail!("SMB restore cleanup confirmation does not match")
    }
    let (staging, receipt_path) = smb_restore_names(&parent_path, destination, restore_id)?;
    cleanup_restore_staging(&parent_path, &staging)?;
    fs::remove_file(&receipt_path).context("remove SMB restore ownership receipt")?;
    sync_directory(&parent_path).context("synchronize SMB restore cleanup")?;
    let _published_destination_is_preserved = target;
    Ok(())
}

fn version_directory(
    mount_root: &Path,
    inspector: &dyn SmbMountInspector,
    plan: &SmbBackupPlan,
    version: &str,
) -> Result<ResolvedSmbVersion> {
    if !is_version(version) {
        bail!("SMB backup version id is invalid")
    }
    let (mount_path, mount_identity) = cifs_mount(mount_root, &plan.mount_id, inspector)?;
    let mount_check = || verify_cifs_mount_identity(&mount_path, &mount_identity, inspector);
    mount_check()?;
    let mount = pin_cifs_mount(&mount_path, &mount_identity, inspector)?;
    let Some(destination) = existing_destination_directory(&mount, &plan.destination)? else {
        bail!("SMB backup destination does not exist")
    };
    let path = destination
        .open_child(std::ffi::OsStr::new(version), false)?
        .context("SMB backup version does not exist")?;
    mount_check()?;
    Ok(ResolvedSmbVersion {
        mount_path,
        mount_identity,
        path,
    })
}

struct ResolvedSmbVersion {
    mount_path: PathBuf,
    mount_identity: String,
    path: PinnedDirectory,
}

#[cfg(test)]
fn restore_smb_backup(
    mount_root: &Path,
    inspector: &dyn SmbMountInspector,
    plan: &SmbBackupPlan,
    version: &str,
    files_root: &Path,
    destination: &str,
) -> Result<serde_json::Value> {
    let prepared = prepare_smb_restore(
        mount_root,
        inspector,
        plan,
        version,
        files_root,
        destination,
    )?;
    publish_prepared_smb_restore(prepared, inspector)
}

struct PreparedSmbRestore {
    parent: PinnedDirectory,
    staging: PathBuf,
    receipt: PathBuf,
    target: PathBuf,
    mount_path: PathBuf,
    mount_identity: String,
    plan_id: String,
    version: String,
    destination: String,
    restore_id: String,
    files: u64,
    bytes: u64,
}

fn prepare_smb_restore(
    mount_root: &Path,
    inspector: &dyn SmbMountInspector,
    plan: &SmbBackupPlan,
    version: &str,
    files_root: &Path,
    destination: &str,
) -> Result<PreparedSmbRestore> {
    let relative = destination
        .strip_prefix("files/")
        .context("SMB restore destination must be below files/")?;
    validate_relative_path(relative, "SMB restore destination")?;
    let resolved_version = version_directory(mount_root, inspector, plan, version)?;
    let version_path = resolved_version.path.path();
    let mount_check = || {
        verify_cifs_mount_identity(
            &resolved_version.mount_path,
            &resolved_version.mount_identity,
            inspector,
        )
    };
    mount_check()?;
    let manifest =
        verify_smb_backup_version(&version_path).context("verify SMB backup before restore")?;
    mount_check()?;
    let (parent, target) = resolve_restore_target_pinned(files_root, relative)?;
    let parent_path = parent.path();
    let restore_id = Uuid::new_v4().to_string();
    let receipt = SmbRestoreReceipt {
        schema_version: 1,
        restore_id: restore_id.clone(),
        plan_id: plan.id.clone(),
        version: version.to_owned(),
        destination: destination.to_owned(),
    };
    let receipt_path = write_smb_restore_receipt(&parent_path, &receipt)?;
    let (staging, _) = smb_restore_names(&parent_path, destination, &restore_id)?;
    match fs::symlink_metadata(&staging) {
        Ok(_) => {
            let _ = fs::remove_file(&receipt_path);
            bail!("SMB restore staging collision")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            let _ = fs::remove_file(&receipt_path);
            return Err(error).context("inspect SMB restore staging");
        }
    }
    let staged = (|| {
        let (files, bytes) = copy_tree(
            &version_path,
            &staging,
            Path::new(""),
            &mut Vec::new(),
            &mut Vec::new(),
            true,
            &mount_check,
        )?;
        let mut staged_manifest = Vec::new();
        let mut staged_directories = Vec::new();
        collect_payload(
            &staging,
            Path::new(""),
            &mut staged_manifest,
            &mut staged_directories,
        )?;
        staged_manifest.sort();
        let mut expected = manifest.files.clone();
        for file in &mut expected {
            file.mode = None;
        }
        expected.sort();
        if staged_manifest != expected {
            bail!("SMB backup changed while it was being restored")
        }
        if manifest.schema_version == SMB_BACKUP_MANIFEST_SCHEMA {
            staged_directories.sort();
            let mut expected_directories: Vec<String> = manifest
                .directories
                .iter()
                .map(|directory| directory.path.clone())
                .collect();
            expected_directories.sort();
            if staged_directories != expected_directories {
                bail!("SMB backup directory inventory changed while it was being restored")
            }
        }
        sync_directory_tree(&staging).context("synchronize restored SMB data")?;
        apply_restore_modes(&staging, &manifest)?;
        mount_check()?;
        Ok(PreparedSmbRestore {
            parent,
            staging: staging.clone(),
            receipt: receipt_path.clone(),
            target: target.clone(),
            mount_path: resolved_version.mount_path.clone(),
            mount_identity: resolved_version.mount_identity.clone(),
            plan_id: plan.id.clone(),
            version: version.to_owned(),
            destination: destination.to_owned(),
            restore_id: restore_id.clone(),
            files,
            bytes,
        })
    })();
    match staged {
        Ok(prepared) => Ok(prepared),
        Err(error) => match cleanup_restore_staging(&parent_path, &staging)
            .and_then(|()| fs::remove_file(&receipt_path).map_err(Into::into))
        {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error.context(format!(
                "SMB restore failed; staging cleanup also failed at {}: {cleanup:#}",
                staging.display()
            ))),
        },
    }
}

fn discard_prepared_smb_restore(prepared: PreparedSmbRestore) -> Result<()> {
    let parent = prepared.parent.path();
    cleanup_restore_staging(&parent, &prepared.staging)?;
    fs::remove_file(&prepared.receipt).context("remove SMB restore ownership receipt")?;
    sync_directory(&parent).context("synchronize discarded SMB restore")
}

fn publish_prepared_smb_restore(
    prepared: PreparedSmbRestore,
    inspector: &dyn SmbMountInspector,
) -> Result<serde_json::Value> {
    let parent_path = prepared.parent.path();
    let publication: Result<serde_json::Value> = (|| {
        verify_cifs_mount_identity(&prepared.mount_path, &prepared.mount_identity, inspector)?;
        publish_no_replace(&prepared.staging, &prepared.target)
            .context("publish SMB restore atomically without replacement")?;
        sync_directory(&parent_path).context("synchronize SMB restore publication")?;
        if let Err(error) = fs::remove_file(&prepared.receipt)
            .map_err(anyhow::Error::from)
            .and_then(|()| sync_directory(&parent_path))
        {
            return Ok(serde_json::json!({
                "id": prepared.plan_id,
                "version": prepared.version,
                "destination": prepared.destination,
                "files_restored": prepared.files,
                "bytes_restored": prepared.bytes,
                "overwrite_policy": "never",
                "recovery_required": true,
                "restore_id": prepared.restore_id,
                "receipt_cleanup_error": error.to_string(),
            }));
        }
        Ok(serde_json::json!({
            "id": prepared.plan_id,
            "version": prepared.version,
            "destination": prepared.destination,
            "files_restored": prepared.files,
            "bytes_restored": prepared.bytes,
            "overwrite_policy": "never",
        }))
    })();
    match publication {
        Ok(result) => Ok(result),
        Err(error) => {
            if !prepared.staging.exists() && prepared.target.exists() {
                return Err(error.context(format!(
                    "SMB restore destination may already be published; recovery receipt {} retained",
                    prepared.restore_id
                )));
            }
            match cleanup_restore_staging(&parent_path, &prepared.staging)
                .and_then(|()| fs::remove_file(&prepared.receipt).map_err(Into::into))
            {
                Ok(()) => Err(error),
                Err(cleanup) => Err(error.context(format!(
                    "SMB restore failed; staging or receipt cleanup also failed at {}: {cleanup:#}",
                    prepared.staging.display()
                ))),
            }
        }
    }
}

fn apply_restore_modes(staging: &Path, manifest: &SmbBackupManifest) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        for file in &manifest.files {
            let Some(mode) = file.mode else {
                continue;
            };
            if mode & !0o777 != 0 {
                bail!("SMB backup contains invalid file permissions")
            }
            let file_path = staging.join(&file.path);
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&file_path)
                .context("open restored SMB file to apply permissions")?;
            file.set_permissions(fs::Permissions::from_mode(mode))
                .context("restore SMB backed-up file permissions")?;
            file.sync_all()
                .context("synchronize restored SMB file permissions")?;
        }

        let mut directories = manifest.directories.clone();
        directories.sort_by_key(|directory| {
            std::cmp::Reverse(Path::new(&directory.path).components().count())
        });
        for directory in directories {
            let Some(mode) = directory.mode else {
                continue;
            };
            if mode & !0o777 != 0 {
                bail!("SMB backup contains invalid directory permissions")
            }
            let directory_path = staging.join(directory.path);
            let directory = fs::File::open(&directory_path)
                .context("open restored SMB directory to apply permissions")?;
            directory
                .set_permissions(fs::Permissions::from_mode(mode))
                .context("restore SMB backed-up directory permissions")?;
            directory
                .sync_all()
                .context("synchronize restored SMB directory permissions")?;
        }
        if let Some(mode) = manifest.root_mode {
            if mode & !0o777 != 0 {
                bail!("SMB backup contains invalid root directory permissions")
            }
            let directory =
                fs::File::open(staging).context("open restored SMB root to apply permissions")?;
            directory
                .set_permissions(fs::Permissions::from_mode(mode))
                .context("restore SMB backed-up root permissions")?;
            directory
                .sync_all()
                .context("synchronize restored SMB root permissions")?;
        }
    }
    #[cfg(not(unix))]
    let _ = (staging, manifest);
    Ok(())
}

fn version_name() -> Result<String> {
    let timestamp: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_nanos()
        .try_into()
        .context("SMB backup version clock is out of range")?;
    let version = loop {
        let previous = LAST_VERSION_NANOS.load(Ordering::Relaxed);
        let Some(next) = previous.checked_add(1) else {
            bail!("SMB backup version counter is exhausted")
        };
        let candidate = timestamp.max(next);
        if LAST_VERSION_NANOS
            .compare_exchange_weak(previous, candidate, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            break candidate;
        }
    };
    Ok(format!("{version:020}"))
}

fn is_version(value: &str) -> bool {
    value.len() == 20 && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
fn apply_retention(destination: &Path, keep: u32) -> Result<u32> {
    let destination = PinnedDirectory::open(destination)?;
    apply_retention_with_mount_check(&destination, keep, &|| Ok(()))
}

fn apply_retention_with_mount_check(
    destination: &PinnedDirectory,
    keep: u32,
    mount_check: &dyn Fn() -> Result<()>,
) -> Result<u32> {
    mount_check()?;
    let destination_path = destination.path();
    let mut versions = Vec::new();
    for entry in fs::read_dir(&destination_path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_version(&name) {
            continue;
        }
        destination
            .open_child(&entry.file_name(), false)?
            .context("SMB backup version path is not a real directory")?;
        versions.push(name);
    }
    versions.sort();
    let remove_count = versions.len().saturating_sub(keep as usize);
    for name in versions.into_iter().take(remove_count) {
        mount_check()?;
        destination
            .open_child(std::ffi::OsStr::new(&name), false)?
            .context("SMB backup version disappeared before retention")?;
        fs::remove_dir_all(destination_path.join(&name))
            .context("remove expired SMB backup version")?;
    }
    Ok(remove_count as u32)
}

#[cfg(test)]
fn run_smb_backup(
    source_root: PathBuf,
    mount_root: PathBuf,
    inspector: Arc<dyn SmbMountInspector>,
    plan: SmbBackupPlan,
) -> Result<serde_json::Value> {
    run_smb_backup_with_files(source_root, None, mount_root, inspector, plan)
}

#[cfg(test)]
fn run_smb_backup_with_files(
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    mount_root: PathBuf,
    inspector: Arc<dyn SmbMountInspector>,
    plan: SmbBackupPlan,
) -> Result<serde_json::Value> {
    validate_plan(&plan)?;
    let source = existing_directory_with_files(
        &source_root,
        files_root.as_deref(),
        &plan.source,
        "SMB backup source",
    )?;
    run_smb_backup_from_source(
        Some(source),
        source_root,
        files_root,
        mount_root,
        inspector,
        plan,
    )
}

fn run_smb_backup_from_source(
    source: Option<PathBuf>,
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    mount_root: PathBuf,
    inspector: Arc<dyn SmbMountInspector>,
    plan: SmbBackupPlan,
) -> Result<serde_json::Value> {
    validate_plan(&plan)?;
    let source = match source {
        Some(source) => source,
        None => existing_directory_with_files(
            &source_root,
            files_root.as_deref(),
            &plan.source,
            "SMB backup source",
        )?,
    };
    let root_mode = source_permission_mode(
        &fs::symlink_metadata(&source).context("inspect SMB backup source root")?,
    )?;
    let (mount_path, mount_identity) = cifs_mount(&mount_root, &plan.mount_id, inspector.as_ref())?;
    let mount_check =
        || verify_cifs_mount_identity(&mount_path, &mount_identity, inspector.as_ref());
    mount_check()?;
    let pinned_mount = pin_cifs_mount(&mount_path, &mount_identity, inspector.as_ref())?;
    let destination_directory = destination_directory(&pinned_mount, &plan.destination)?;
    let destination = destination_directory.path();
    mount_check()?;
    let version = version_name()?;
    let staging = destination.join(format!(".homekhelper-{version}-{}", Uuid::new_v4()));
    let final_path = destination.join(&version);
    if staging.exists() || final_path.exists() {
        bail!("SMB backup version collision")
    }
    let mut manifest_files = Vec::new();
    let mut manifest_directories = Vec::new();
    let (files, bytes) = match copy_tree(
        &source,
        &staging,
        Path::new(""),
        &mut manifest_files,
        &mut manifest_directories,
        false,
        &mount_check,
    ) {
        Ok(report) => report,
        Err(error) => {
            // If the share was unmounted, the path may now resolve to its local mountpoint
            // directory. Leave the private staging tree for inspection instead of deleting
            // through a pathname whose filesystem identity changed.
            if mount_check().is_ok() {
                let _ = fs::remove_dir_all(&staging);
            }
            return Err(error).context("stage SMB backup");
        }
    };
    manifest_files.sort();
    manifest_directories.sort();
    let manifest = SmbBackupManifest {
        schema_version: SMB_BACKUP_MANIFEST_SCHEMA,
        root_mode,
        directories: manifest_directories,
        files: manifest_files,
    };
    // Payload and manifest files are individually synchronized. Sync nested directory entries
    // from the leaves up before the atomic rename, then sync the version parent before retention
    // may delete any older version.
    let staged = mount_check()
        .and_then(|()| write_smb_backup_manifest(&staging, &manifest))
        .and_then(|()| verify_smb_backup_version(&staging).map(|_| ()))
        .and_then(|()| sync_directory_tree(&staging))
        .and_then(|()| mount_check())
        .and_then(|()| publish_no_replace(&staging, &final_path));
    if let Err(error) = staged {
        if mount_check().is_ok() {
            let _ = fs::remove_dir_all(&staging);
        }
        return Err(error).context("verify and publish SMB backup version");
    }
    mount_check()?;
    if let Err(error) = sync_directory(&destination) {
        return Err(error).context(format!(
            "SMB version {version} was published, but its destination directory could not be synchronized; retention was skipped"
        ));
    }
    let removed_versions = match plan.keep_versions {
        Some(keep) => apply_retention_with_mount_check(&destination_directory, keep, &mount_check)?,
        None => 0,
    };
    Ok(serde_json::json!({
        "id": plan.id,
        "version": version,
        "files": files,
        "bytes": bytes,
        "removed_versions": removed_versions,
    }))
}

#[async_trait]
impl Plugin for BackupSmbPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.smb".into(),
            name: "SMB backups".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("SMB backup state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","plans":self.list().map(|plans| plans.len()).unwrap_or(0)})
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let (source_description, source_example) = if self.snapshot_manager.is_some() {
            (
                "Persist a plan. Prefix the source with files/ to select the file-explorer root; use volumes/<root-id>/<container-id>/<volume-id> for a crash-consistent Btrfs snapshot, or shared-volumes/<root-id>/<stack-id>/<volume-id> for a stack-shared volume snapshot. Shared volumes are crash-consistent only. The volumes-graceful-docker/… and volumes-graceful-podman/… forms stop one selected private-volume container gracefully. The destination mount must be provisioned separately beneath the configured SMB mount root.",
                serde_json::json!({"id":"nas-documents","name":"NAS Documents","mount_id":"nas","source":"volumes/default/media-server/config","destination":"homekhelper/documents","enabled":true,"keep_versions":7}),
            )
        } else {
            (
                "Persist a plan. Prefix the source with files/ to select the file-explorer root. The destination mount must be provisioned separately beneath the configured SMB mount root.",
                serde_json::json!({"id":"nas-documents","name":"NAS Documents","mount_id":"nas","source":"files/documents","destination":"homekhelper/documents","enabled":true,"keep_versions":7}),
            )
        };
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List SMB backup plans".into(),
                description: "List plans targeting pre-mounted CIFS shares.".into(),
                kind: OperationKind::Query,
                capability: "backup.smb.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Create or update SMB backup plan".into(),
                description: source_description.into(),
                kind: OperationKind::Command,
                capability: "backup.smb.manage".into(),
                input_example: source_example,
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove SMB backup plan".into(),
                description: "Remove a plan without deleting its remote versions.".into(),
                kind: OperationKind::Command,
                capability: "backup.smb.manage".into(),
                input_example: serde_json::json!({"id":"nas-documents"}),
            },
            PluginOperation {
                id: "run".into(),
                title: "Run SMB backup".into(),
                description: "Create a version on an active pre-mounted CIFS share.".into(),
                kind: OperationKind::Command,
                capability: "backup.smb.run".into(),
                input_example: serde_json::json!({"id":"nas-documents"}),
            },
            PluginOperation {
                id: "list_versions".into(),
                title: "List SMB backup versions".into(),
                description: "List provider-created remote versions without exposing host paths."
                    .into(),
                kind: OperationKind::Query,
                capability: "backup.smb.view".into(),
                input_example: serde_json::json!({"id":"nas-documents"}),
            },
            PluginOperation {
                id: "verify".into(),
                title: "Verify SMB backup version".into(),
                description: "Check the stored file inventory and SHA-256 hashes before restore."
                    .into(),
                kind: OperationKind::Query,
                capability: "backup.smb.view".into(),
                input_example: serde_json::json!({
                    "id":"nas-documents",
                    "version":"00000000000000000001"
                }),
            },
            PluginOperation {
                id: "restore".into(),
                title: "Restore SMB backup into Files".into(),
                description: "Verify a stored version and restore it below the managed Files root. Existing data is never overwritten; file.write permission is checked for the destination and every restored file.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({
                    "id":"nas-documents",
                    "version":"00000000000000000001",
                    "destination":"files/restored-documents"
                }),
            },
            PluginOperation {
                id: "list_restore_staging".into(),
                title: "Inspect interrupted SMB restores".into(),
                description: "List only SMB restore staging directories with a private HomeKhelper receipt for the selected Files destination. Published data is never removed.".into(),
                kind: OperationKind::Query,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"nas-documents","destination":"files/restored-documents"}),
            },
            PluginOperation {
                id: "discard_restore_staging".into(),
                title: "Clean up interrupted SMB restore".into(),
                description: "Remove only the receipt-owned SMB restore staging directory after exact confirmation. A published Files destination is never removed.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"nas-documents","destination":"files/restored-documents","restore_id":"01234567-89ab-cdef-0123-456789abcdef","confirmation":"DISCARD SMB RESTORE nas-documents 01234567-89ab-cdef-0123-456789abcdef files/restored-documents"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.smb".into()),
            "upsert"
            | "remove"
            | "run"
            | "list_versions"
            | "verify"
            | "restore"
            | "list_restore_staging"
            | "discard_restore_staging" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("SMB backup plan id is required")?;
                Ok(format!("backup.smb:{id}"))
            }
            _ => bail!("unknown SMB backup operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let plan: SmbBackupPlan = serde_json::from_value(input)?;
                validate_plan(&plan)?;
                self.store()?
                    .put(PLANS_NAMESPACE, &plan.id, &serde_json::to_string(&plan)?)?;
                Ok(serde_json::to_value(plan)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("SMB backup plan id is required")?;
                self.store()?.delete(PLANS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SMB backup plan id is required")?;
                self.run(id).await
            }
            "list_versions" => {
                let _operation = self.operation_gate.enter()?;
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SMB backup plan id is required")?;
                let plan = self.plan(id)?;
                let (mount_path, mount_identity) =
                    cifs_mount(&self.mount_root, &plan.mount_id, self.inspector.as_ref())?;
                let mount_check = || {
                    verify_cifs_mount_identity(
                        &mount_path,
                        &mount_identity,
                        self.inspector.as_ref(),
                    )
                };
                mount_check()?;
                let mount = pin_cifs_mount(&mount_path, &mount_identity, self.inspector.as_ref())?;
                let Some(destination) = existing_destination_directory(&mount, &plan.destination)?
                else {
                    return Ok(serde_json::json!([]));
                };
                let destination_path = destination.path();
                let mut versions = Vec::new();
                for entry in fs::read_dir(&destination_path)? {
                    mount_check()?;
                    let entry = entry?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if is_version(&name) {
                        destination
                            .open_child(&entry.file_name(), false)?
                            .context("SMB backup version path is not a real directory")?;
                        versions.push(SmbBackupVersion { version: name });
                    }
                }
                mount_check()?;
                versions.sort_by(|left, right| right.version.cmp(&left.version));
                Ok(serde_json::to_value(versions)?)
            }
            "verify" => {
                let _operation = self.operation_gate.enter()?;
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SMB backup plan id is required")?;
                let version = input
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .context("SMB backup version is required")?
                    .to_owned();
                let plan = self.plan(id)?;
                let mount_root = self.mount_root.clone();
                let inspector = self.inspector.clone();
                tokio::task::spawn_blocking(move || {
                    let resolved =
                        version_directory(&mount_root, inspector.as_ref(), &plan, &version)?;
                    let version_path = resolved.path.path();
                    let mount_check = || {
                        verify_cifs_mount_identity(
                            &resolved.mount_path,
                            &resolved.mount_identity,
                            inspector.as_ref(),
                        )
                    };
                    mount_check()?;
                    let manifest = verify_smb_backup_version(&version_path)?;
                    mount_check()?;
                    Ok(serde_json::json!({
                        "id": plan.id,
                        "version": version,
                        "verified": true,
                        "files": manifest.files.len(),
                    }))
                })
                .await
                .map_err(|_| anyhow!("SMB backup verification worker terminated unexpectedly"))?
            }
            "restore" | "list_restore_staging" | "discard_restore_staging" => {
                bail!("SMB restore operations require an invocation authorization context")
            }
            _ => bail!("unknown SMB backup operation {operation}"),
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
            "restore" | "list_restore_staging" | "discard_restore_staging"
        ) {
            return self.invoke(operation, input).await;
        }
        let _operation = self.operation_gate.enter()?;
        if operation == "list_restore_staging" {
            let id = input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .context("SMB backup plan id is required")?;
            let destination = input
                .get("destination")
                .and_then(serde_json::Value::as_str)
                .context("SMB restore destination is required")?;
            let relative = destination
                .strip_prefix("files/")
                .context("SMB restore destination must be below files/")?;
            validate_relative_path(relative, "SMB restore destination")?;
            let backup_resource = format!("backup.smb:{id}");
            if !context.can(&backup_resource, "backup.restore").await? {
                bail!("SMB backup restore is not authorized")
            }
            let file_resource = format!("file:/{relative}");
            if !context.can(&file_resource, "file.write").await? {
                bail!("SMB restore destination is not authorized")
            }
            let files_root = self
                .files_root
                .as_ref()
                .context("managed file-explorer restore root is unavailable")?
                .clone();
            let id = id.to_owned();
            let destination = destination.to_owned();
            let attempts = tokio::task::spawn_blocking(move || {
                list_smb_restore_attempts(&files_root, &id, &destination)
            })
            .await
            .map_err(|_| anyhow!("SMB restore inventory worker terminated unexpectedly"))??;
            return Ok(serde_json::to_value(attempts)?);
        }
        if operation == "discard_restore_staging" {
            let request: SmbRestoreCleanup = serde_json::from_value(input)?;
            let relative = request
                .destination
                .strip_prefix("files/")
                .context("SMB restore destination must be below files/")?;
            validate_relative_path(relative, "SMB restore destination")?;
            let backup_resource = format!("backup.smb:{}", request.id);
            let file_resource = format!("file:/{relative}");
            if !context.can(&backup_resource, "backup.restore").await?
                || !context.can(&file_resource, "file.write").await?
            {
                bail!("SMB restore cleanup is not authorized")
            }
            let files_root = self
                .files_root
                .as_ref()
                .context("managed file-explorer restore root is unavailable")?
                .clone();
            if !context
                .revalidate(&backup_resource, "backup.restore")
                .await?
                || !context.revalidate(&file_resource, "file.write").await?
            {
                bail!("SMB restore cleanup permission was revoked before publication")
            }
            let request_for_worker = request.clone();
            tokio::task::spawn_blocking(move || {
                discard_smb_restore_attempt(
                    &files_root,
                    &request_for_worker.id,
                    &request_for_worker.destination,
                    &request_for_worker.restore_id,
                    &request_for_worker.confirmation,
                )
            })
            .await
            .map_err(|_| anyhow!("SMB restore cleanup worker terminated unexpectedly"))??;
            return Ok(serde_json::json!({
                "discarded": true,
                "restore_id": request.restore_id,
                "destination_preserved": true,
            }));
        }
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .context("SMB backup plan id is required")?;
        let version = input
            .get("version")
            .and_then(serde_json::Value::as_str)
            .context("SMB backup version is required")?
            .to_owned();
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .context("SMB restore destination is required")?
            .to_owned();
        let relative = destination
            .strip_prefix("files/")
            .context("SMB restore destination must be below files/")?;
        validate_relative_path(relative, "SMB restore destination")?;
        let files_root = self
            .files_root
            .as_ref()
            .context("managed file-explorer restore root is unavailable")?
            .clone();
        let _target = resolve_restore_target(&files_root, relative)?;
        let target_relative = manifest_relative_path(Path::new(relative))?;
        let plan = self.plan(id)?;
        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        let version_for_check = version.clone();
        let plan_for_check = plan.clone();
        let manifest = tokio::task::spawn_blocking(move || -> Result<SmbBackupManifest> {
            let resolved = version_directory(
                &mount_root,
                inspector.as_ref(),
                &plan_for_check,
                &version_for_check,
            )?;
            let version_path = resolved.path.path();
            let mount_check = || {
                verify_cifs_mount_identity(
                    &resolved.mount_path,
                    &resolved.mount_identity,
                    inspector.as_ref(),
                )
            };
            mount_check()?;
            let manifest = verify_smb_backup_version(&version_path)?;
            mount_check()?;
            Ok(manifest)
        })
        .await
        .map_err(|_| anyhow!("SMB backup verification worker terminated unexpectedly"))??;
        let acl_resources =
            smb_restore_acl_resources(&target_relative, &manifest.directories, &manifest.files)?;
        for resource in &acl_resources {
            if !context.can(resource, "file.write").await? {
                bail!("SMB restore is not authorized for its destination, directories, and files")
            }
        }
        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        let files_root = files_root.clone();
        let prepare_inspector = inspector.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_smb_restore(
                &mount_root,
                prepare_inspector.as_ref(),
                &plan,
                &version,
                &files_root,
                &destination,
            )
        })
        .await
        .map_err(|_| anyhow!("SMB backup restore staging worker terminated unexpectedly"))??;

        let backup_resource = format!("backup.smb:{id}");
        let mut authorization_error = match context
            .revalidate(&backup_resource, "backup.restore")
            .await
            .with_context(|| {
                format!("revalidate SMB backup restore permission for {backup_resource}")
            }) {
            Ok(true) => None,
            Ok(false) => Some(anyhow!(
                "SMB backup.restore permission was revoked before publication"
            )),
            Err(error) => Some(error),
        };
        for resource in &acl_resources {
            if authorization_error.is_some() {
                break;
            }
            match context
                .revalidate(resource, "file.write")
                .await
                .with_context(|| format!("revalidate SMB restore authorization for {resource}"))
            {
                Ok(true) => {}
                Ok(false) => {
                    authorization_error = Some(anyhow!(
                        "SMB restore file.write permission was revoked before publication"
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
                tokio::task::spawn_blocking(move || discard_prepared_smb_restore(prepared))
                    .await
                    .map_err(|_| {
                        anyhow!("SMB backup restore cleanup worker terminated unexpectedly")
                    })?;
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(error.context(format!(
                    "SMB restore authorization failed and staging cleanup also failed: {cleanup_error:#}"
                ))),
            };
        }

        let publish_inspector = inspector.clone();
        let result = tokio::task::spawn_blocking(move || {
            publish_prepared_smb_restore(prepared, publish_inspector.as_ref())
        })
        .await
        .map_err(|_| anyhow!("SMB backup restore publish worker terminated unexpectedly"))??;
        Ok(result)
    }
}

fn smb_restore_acl_resources(
    destination: &str,
    directories: &[SmbBackupManifestDirectory],
    files: &[SmbBackupManifestFile],
) -> Result<Vec<String>> {
    let destination_resource = format!("file:/{destination}");
    let mut descendants = Vec::with_capacity((directories.len() + files.len()) * 2);
    for path in directories
        .iter()
        .map(|directory| directory.path.as_str())
        .chain(files.iter().map(|file| file.path.as_str()))
    {
        validate_relative_path(path, "SMB restore manifest path")?;
        if path.contains('\\')
            || path
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
        {
            bail!("SMB restore manifest path is not normalized")
        }
        let mut resource = destination_resource.clone();
        for component in path.split('/') {
            resource.push('/');
            resource.push_str(component);
            // Directory entries include empty folders that cannot be inferred from file paths.
            // Authorize their full path too, so restoring one cannot bypass an explicit deny.
            descendants.push(resource.clone());
        }
    }
    descendants.sort();
    descendants.dedup();
    let mut resources = Vec::with_capacity(descendants.len() + 1);
    resources.push(destination_resource);
    resources.extend(descendants);
    Ok(resources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::InvocationAuthorizer;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Mounted;
    impl SmbMountInspector for Mounted {
        fn is_cifs_mount(&self, _: &Path) -> Result<bool> {
            Ok(true)
        }
    }
    struct Unmounted;
    impl SmbMountInspector for Unmounted {
        fn is_cifs_mount(&self, _: &Path) -> Result<bool> {
            Ok(false)
        }
    }

    struct ReplacedAfterValidation(AtomicUsize);
    impl SmbMountInspector for ReplacedAfterValidation {
        fn is_cifs_mount(&self, _: &Path) -> Result<bool> {
            Ok(true)
        }

        fn mount_identity(&self, _: &Path) -> Result<Option<String>> {
            let identity = if self.0.fetch_add(1, Ordering::AcqRel) == 0 {
                "mount-before-replacement"
            } else {
                "mount-after-replacement"
            };
            Ok(Some(identity.to_owned()))
        }
    }

    struct RevokingSmbRestorePolicy {
        file_write_checks: AtomicUsize,
        allowed_file_write_checks: usize,
    }

    #[async_trait]
    impl InvocationAuthorizer for RevokingSmbRestorePolicy {
        async fn can(&self, _: &str, action: &str) -> Result<bool> {
            match action {
                "backup.restore" => Ok(true),
                "file.write" => {
                    let check = self.file_write_checks.fetch_add(1, Ordering::SeqCst);
                    Ok(check < self.allowed_file_write_checks)
                }
                _ => Ok(false),
            }
        }
    }

    struct AllowSmbRestorePolicy;

    #[async_trait]
    impl InvocationAuthorizer for AllowSmbRestorePolicy {
        async fn can(&self, _: &str, action: &str) -> Result<bool> {
            Ok(matches!(action, "backup.restore" | "file.write"))
        }
    }

    struct AppVolumeSnapshotFixture {
        path: PathBuf,
        publication_root: PathBuf,
        releases: AtomicUsize,
        published_at_release: AtomicBool,
    }

    #[async_trait]
    impl AppVolumeSnapshotManager for AppVolumeSnapshotFixture {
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
                    let name = entry.file_name().to_string_lossy().into_owned();
                    is_version(&name) && entry.path().join("config.db").is_file()
                });
            self.published_at_release
                .store(published, Ordering::Release);
            self.releases.fetch_add(1, Ordering::AcqRel);
            fs::remove_dir_all(&self.path).context("delete test snapshot lease")?;
            Ok(())
        }
    }

    fn plan() -> SmbBackupPlan {
        SmbBackupPlan {
            id: "nas-documents".into(),
            name: "NAS documents".into(),
            mount_id: "nas".into(),
            source: "documents".into(),
            destination: "homekhelper/documents".into(),
            enabled: true,
            keep_versions: Some(1),
        }
    }
    fn root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("homekhelper-smb-{label}-{}", Uuid::new_v4()))
    }

    #[test]
    fn smb_manifest_reader_rejects_oversized_files_and_reads_valid_manifests() {
        let root = root("bounded-manifest");
        fs::create_dir_all(&root).unwrap();
        let manifest = root.join(SMB_BACKUP_MANIFEST);
        fs::write(&manifest, br#"{"schema_version":1,"files":[]}"#).unwrap();
        assert_eq!(
            read_bounded_smb_manifest(&manifest).unwrap(),
            br#"{"schema_version":1,"files":[]}"#
        );

        let file = OpenOptions::new().write(true).open(&manifest).unwrap();
        file.set_len(SMB_BACKUP_MANIFEST_MAX_BYTES + 1).unwrap();
        assert!(read_bounded_smb_manifest(&manifest).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn smb_manifest_reader_rejects_symlink_replacement() {
        use std::os::unix::fs::symlink;

        let root = root("manifest-link");
        fs::create_dir_all(&root).unwrap();
        let outside = root.join("outside.json");
        let manifest = root.join(SMB_BACKUP_MANIFEST);
        fs::write(&outside, br#"{"schema_version":1,"files":[]}"#).unwrap();
        symlink(&outside, &manifest).unwrap();
        assert!(read_bounded_smb_manifest(&manifest).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn staged_tree_sync_is_bottom_up_and_a_failure_blocks_parent_publication() {
        let root = root("sync-tree");
        let nested = root.join("nested");
        let deep = nested.join("deep");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("payload.txt"), b"payload").unwrap();

        let mut synced = Vec::new();
        sync_directory_tree_with(&root, &mut |path| {
            synced.push(path.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert_eq!(synced, vec![deep.clone(), nested.clone(), root.clone()]);

        let mut attempted = Vec::new();
        let error = sync_directory_tree_with(&root, &mut |path| {
            attempted.push(path.to_path_buf());
            if path == deep.as_path() {
                bail!("simulated directory sync failure")
            }
            Ok(())
        })
        .unwrap_err();
        assert!(error.chain().any(|cause| {
            cause
                .to_string()
                .contains("simulated directory sync failure")
        }));
        assert_eq!(attempted, vec![deep]);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn staged_tree_sync_rejects_symlinks_without_following_them() {
        use std::os::unix::fs::symlink;

        let root = root("sync-tree-link");
        let outside = root.join("outside");
        let staging = root.join("staging");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir(&staging).unwrap();
        symlink(&outside, staging.join("escape")).unwrap();
        let mut synced = Vec::new();
        assert!(
            sync_directory_tree_with(&staging, &mut |path| {
                synced.push(path.to_path_buf());
                Ok(())
            })
            .is_err()
        );
        assert!(synced.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plan_and_resource_reject_host_paths() {
        let mut invalid = plan();
        invalid.mount_id = "../mnt".into();
        assert!(validate_plan(&invalid).is_err());
        invalid = plan();
        invalid.destination = "/etc".into();
        assert!(validate_plan(&invalid).is_err());
        let plugin = BackupSmbPlugin::new("source", "mounts");
        assert_eq!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"nas-documents"}))
                .unwrap(),
            "backup.smb:nas-documents"
        );
        assert!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"../nas"}))
                .is_err()
        );
    }

    #[test]
    fn restore_acl_resources_include_every_created_directory_and_file() {
        let directories = vec![
            SmbBackupManifestDirectory {
                path: "empty/nested".into(),
                mode: Some(0o750),
            },
            SmbBackupManifestDirectory {
                path: "photos".into(),
                mode: Some(0o750),
            },
        ];
        let files = vec![
            SmbBackupManifestFile {
                path: "photos/2026/a.jpg".into(),
                size: 12,
                sha256: "a".repeat(64),
                mode: None,
            },
            SmbBackupManifestFile {
                path: "photos/2026/b.jpg".into(),
                size: 16,
                sha256: "b".repeat(64),
                mode: None,
            },
        ];
        assert_eq!(
            smb_restore_acl_resources("restored", &directories, &files).unwrap(),
            vec![
                "file:/restored".to_owned(),
                "file:/restored/empty".to_owned(),
                "file:/restored/empty/nested".to_owned(),
                "file:/restored/photos".to_owned(),
                "file:/restored/photos/2026".to_owned(),
                "file:/restored/photos/2026/a.jpg".to_owned(),
                "file:/restored/photos/2026/b.jpg".to_owned(),
            ]
        );
        let invalid = vec![SmbBackupManifestFile {
            path: "photos/../escape".into(),
            size: 1,
            sha256: "c".repeat(64),
            mode: None,
        }];
        assert!(smb_restore_acl_resources("restored", &[], &invalid).is_err());
    }

    #[test]
    fn interrupted_smb_restore_cleanup_only_removes_receipted_staging() {
        let root = root("smb-restore-recovery");
        let files_root = root.join("files");
        fs::create_dir_all(&files_root).unwrap();
        let restore_id = "01234567-89ab-cdef-0123-456789abcdef";
        let destination = "files/restored";
        let receipt = SmbRestoreReceipt {
            schema_version: 1,
            restore_id: restore_id.into(),
            plan_id: "nas-documents".into(),
            version: "00000000000000000001".into(),
            destination: destination.into(),
        };
        let receipt_path = write_smb_restore_receipt(&files_root, &receipt).unwrap();
        let (staging, _) = smb_restore_names(&files_root, destination, restore_id).unwrap();
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("partial.txt"), b"partial data").unwrap();

        let attempts =
            list_smb_restore_attempts(&files_root, "nas-documents", destination).unwrap();
        assert_eq!(attempts.len(), 1);
        assert!(attempts[0].staging_present);
        assert!(!attempts[0].destination_present);

        let published = files_root.join("restored");
        fs::create_dir(&published).unwrap();
        fs::write(published.join("keep.txt"), b"published data").unwrap();
        discard_smb_restore_attempt(
            &files_root,
            "nas-documents",
            destination,
            restore_id,
            &format!("DISCARD SMB RESTORE nas-documents {restore_id} {destination}"),
        )
        .unwrap();

        assert!(!staging.exists());
        assert!(!receipt_path.exists());
        assert_eq!(
            fs::read(published.join("keep.txt")).unwrap(),
            b"published data"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn interrupted_smb_restore_cleanup_rejects_bad_confirmation_and_wrong_plan() {
        let root = root("smb-restore-recovery-refusal");
        let files_root = root.join("files");
        fs::create_dir_all(&files_root).unwrap();
        let restore_id = "01234567-89ab-cdef-0123-456789abcdef";
        let destination = "files/restored";
        let receipt = SmbRestoreReceipt {
            schema_version: 1,
            restore_id: restore_id.into(),
            plan_id: "nas-documents".into(),
            version: "00000000000000000001".into(),
            destination: destination.into(),
        };
        write_smb_restore_receipt(&files_root, &receipt).unwrap();
        let (staging, _) = smb_restore_names(&files_root, destination, restore_id).unwrap();
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("keep.txt"), b"unowned contents").unwrap();
        assert!(
            discard_smb_restore_attempt(
                &files_root,
                "nas-documents",
                destination,
                restore_id,
                "wrong confirmation"
            )
            .is_err()
        );
        assert_eq!(
            fs::read(staging.join("keep.txt")).unwrap(),
            b"unowned contents"
        );
        assert!(
            discard_smb_restore_attempt(
                &files_root,
                "different-plan",
                destination,
                restore_id,
                &format!("DISCARD SMB RESTORE different-plan {restore_id} {destination}"),
            )
            .is_err()
        );
        assert_eq!(
            fs::read(staging.join("keep.txt")).unwrap(),
            b"unowned contents"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restore_publication_stays_with_pinned_parent_after_path_replacement() {
        use std::os::unix::fs::symlink;

        let root = root("restore-pinned-parent");
        let files_root = root.join("files");
        let named_parent = files_root.join("restore");
        let detached_parent = files_root.join("restore-detached");
        let outside = root.join("outside");
        fs::create_dir_all(&named_parent).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let (parent, target) =
            resolve_restore_target_pinned(&files_root, "restore/recovered").unwrap();
        let parent_path = parent.path();
        let staging = parent_path.join(".recovered.staging");

        fs::rename(&named_parent, &detached_parent).unwrap();
        symlink(&outside, &named_parent).unwrap();
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("notes.txt"), b"restored safely").unwrap();
        publish_no_replace(&staging, &target).unwrap();
        sync_directory(&parent_path).unwrap();

        assert_eq!(
            fs::read(detached_parent.join("recovered/notes.txt")).unwrap(),
            b"restored safely"
        );
        assert!(!outside.join("recovered").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn version_names_are_unique_and_ordered_for_concurrent_runs() {
        let workers = 32;
        let barrier = Arc::new(std::sync::Barrier::new(workers));
        let versions = std::thread::scope(|scope| {
            let handles = (0..workers)
                .map(|_| {
                    let barrier = barrier.clone();
                    scope.spawn(move || {
                        barrier.wait();
                        version_name().unwrap()
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });

        let unique = versions.iter().collect::<std::collections::BTreeSet<_>>();
        assert_eq!(unique.len(), workers);
        assert!(versions.iter().all(|version| is_version(version)));
    }

    #[test]
    fn backup_requires_a_cifs_mount_and_publishes_only_after_copy() {
        let root = root("copy");
        let data_root = root.join("data");
        let files_root = root.join("files");
        fs::create_dir_all(files_root.join("documents/nested")).unwrap();
        fs::write(files_root.join("documents/nested/a.txt"), b"safe").unwrap();
        fs::create_dir_all(root.join("mounts/nas")).unwrap();
        let mut file_plan = plan();
        file_plan.source = "files/documents".into();
        let report = run_smb_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            root.join("mounts"),
            Arc::new(Mounted),
            file_plan.clone(),
        )
        .unwrap();
        let version = report["version"].as_str().unwrap();
        let resolved =
            version_directory(&root.join("mounts"), &Mounted, &file_plan, version).unwrap();
        let verified = verify_smb_backup_version(&resolved.path.path()).unwrap();
        assert_eq!(verified.files.len(), 1);
        assert_eq!(
            fs::read(
                root.join("mounts/nas/homekhelper/documents")
                    .join(version)
                    .join("nested/a.txt")
            )
            .unwrap(),
            b"safe"
        );
        assert_eq!(report["files"], 1);
        let mut empty_prefix_plan = file_plan.clone();
        empty_prefix_plan.source = "files/".into();
        assert!(
            run_smb_backup_with_files(
                data_root.clone(),
                Some(files_root.clone()),
                root.join("mounts"),
                Arc::new(Mounted),
                empty_prefix_plan,
            )
            .is_err()
        );
        assert!(
            run_smb_backup_with_files(
                data_root.clone(),
                Some(files_root.clone()),
                root.join("mounts"),
                Arc::new(Unmounted),
                file_plan.clone()
            )
            .is_err()
        );
        let mut root_prefix_plan = file_plan.clone();
        root_prefix_plan.source = "files/.".into();
        assert!(
            run_smb_backup_with_files(
                data_root.clone(),
                Some(files_root.clone()),
                root.join("mounts"),
                Arc::new(Mounted),
                root_prefix_plan,
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_and_restore_preserve_source_file_and_directory_modes() {
        use std::os::unix::fs::PermissionsExt;

        let root = root("restore-modes");
        let source_root = root.join("source");
        let source = source_root.join("documents/nested");
        let mount_root = root.join("mounts");
        let files_root = root.join("files");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(mount_root.join("nas")).unwrap();
        fs::create_dir_all(&files_root).unwrap();
        let executable = source.join("run.sh");
        fs::write(&executable, b"#!/bin/sh\\nexit 0\\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(
            source_root.join("documents/nested"),
            fs::Permissions::from_mode(0o710),
        )
        .unwrap();
        fs::set_permissions(
            source_root.join("documents"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();

        let backup_plan = plan();
        let backup = run_smb_backup(
            source_root,
            mount_root.clone(),
            Arc::new(Mounted),
            backup_plan.clone(),
        )
        .unwrap();
        let version = backup["version"].as_str().unwrap();
        let manifest_path = mount_root
            .join("nas")
            .join("homekhelper/documents")
            .join(version)
            .join(SMB_BACKUP_MANIFEST);
        let manifest: SmbBackupManifest =
            serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
        assert_eq!(manifest.schema_version, SMB_BACKUP_MANIFEST_SCHEMA);
        assert_eq!(manifest.root_mode, Some(0o750));
        assert_eq!(manifest.directories.len(), 1);
        assert_eq!(manifest.directories[0].path, "nested");
        assert_eq!(manifest.directories[0].mode, Some(0o710));
        assert_eq!(manifest.files[0].mode, Some(0o751));

        restore_smb_backup(
            &mount_root,
            &Mounted,
            &backup_plan,
            version,
            &files_root,
            "files/restored",
        )
        .unwrap();
        assert_eq!(
            fs::metadata(files_root.join("restored/nested/run.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o751
        );
        assert_eq!(
            fs::metadata(files_root.join("restored/nested"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o710
        );
        assert_eq!(
            fs::metadata(files_root.join("restored"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn smb_restore_rechecks_acl_after_staging_and_retry_never_replaces_data() {
        let root = root("restore-acl-recheck");
        let source_root = root.join("source");
        let source = source_root.join("documents/nested");
        let mount_root = root.join("mounts");
        let files_root = root.join("files");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(mount_root.join("nas")).unwrap();
        fs::create_dir_all(&files_root).unwrap();
        fs::write(source.join("note.txt"), b"verified SMB backup").unwrap();
        let plan = plan();
        let backup = run_smb_backup(
            source_root.clone(),
            mount_root.clone(),
            Arc::new(Mounted),
            plan.clone(),
        )
        .unwrap();
        let version = backup["version"].as_str().unwrap().to_owned();
        let state = StateStore::open(":memory:").unwrap();
        state
            .put(
                PLANS_NAMESPACE,
                &plan.id,
                &serde_json::to_string(&plan).unwrap(),
            )
            .unwrap();
        let plugin =
            BackupSmbPlugin::with_mount_inspector(&source_root, &mount_root, Arc::new(Mounted))
                .with_files_root(&files_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();

        let revoking = Arc::new(RevokingSmbRestorePolicy {
            file_write_checks: AtomicUsize::new(0),
            // Destination, nested directory, and file pass preflight. The next check is the
            // post-staging revalidation immediately before the atomic publish.
            allowed_file_write_checks: 3,
        });
        let denied = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":plan.id,
                    "version":version,
                    "destination":"files/restored"
                }),
                InvocationContext::new(
                    homekhelper_auth::Subject::bootstrap_admin(),
                    revoking.clone(),
                ),
            )
            .await
            .unwrap_err();
        assert!(format!("{denied:#}").contains("permission was revoked before publication"));
        assert_eq!(revoking.file_write_checks.load(Ordering::SeqCst), 4);
        assert!(!files_root.join("restored").exists());
        assert!(fs::read_dir(&files_root).unwrap().next().is_none());

        let allow = || {
            InvocationContext::new(
                homekhelper_auth::Subject::bootstrap_admin(),
                Arc::new(AllowSmbRestorePolicy),
            )
        };
        let restored = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":plan.id,
                    "version":version,
                    "destination":"files/restored"
                }),
                allow(),
            )
            .await
            .unwrap();
        assert_eq!(restored["files_restored"], 1);
        let restored_file = files_root.join("restored/nested/note.txt");
        fs::write(&restored_file, b"user data to preserve").unwrap();
        let duplicate = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":plan.id,
                    "version":version,
                    "destination":"files/restored"
                }),
                allow(),
            )
            .await;
        assert!(duplicate.is_err());
        assert_eq!(fs::read(&restored_file).unwrap(), b"user data to preserve");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_file_copy_opens_without_following_links_and_syncs_output() {
        use std::os::unix::{fs::PermissionsExt, fs::symlink};

        let root = root("file-copy");
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source.txt");
        let destination = root.join("staged.txt");
        fs::write(&source, b"consistent payload").unwrap();
        let copied = copy_regular_file(&source, &destination).unwrap();
        assert_eq!(copied.size, 18);
        assert_eq!(copied.sha256.len(), 64);
        assert_eq!(fs::read(&destination).unwrap(), b"consistent payload");
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let link = root.join("source-link.txt");
        symlink(&source, &link).unwrap();
        assert!(copy_regular_file(&link, &root.join("linked-copy.txt")).is_err());
        assert!(!root.join("linked-copy.txt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_source_and_retention_entries_fail_closed() {
        use std::os::unix::fs::symlink;
        let root = root("symlink");
        fs::create_dir_all(root.join("source/documents")).unwrap();
        fs::create_dir_all(root.join("mounts/nas/homekhelper/documents")).unwrap();
        symlink("/etc", root.join("source/documents/unsafe")).unwrap();
        assert!(
            run_smb_backup(
                root.join("source"),
                root.join("mounts"),
                Arc::new(Mounted),
                plan()
            )
            .is_err()
        );
        let destination = root.join("mounts/nas/homekhelper/documents");
        fs::create_dir(destination.join("00000000000000000001")).unwrap();
        symlink("/tmp", destination.join("00000000000000000002")).unwrap();
        assert!(apply_retention(&destination, 1).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_stops_before_writing_when_smb_mount_identity_changes() {
        let root = root("mount-replaced");
        fs::create_dir_all(root.join("source/documents")).unwrap();
        fs::write(root.join("source/documents/notes.txt"), b"private data").unwrap();
        fs::create_dir_all(root.join("mounts/nas")).unwrap();

        let error = run_smb_backup(
            root.join("source"),
            root.join("mounts"),
            Arc::new(ReplacedAfterValidation(AtomicUsize::new(0))),
            plan(),
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("SMB mount changed"));
        assert!(!root.join("mounts/nas/homekhelper/documents").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_directory_stays_on_opened_tree_when_its_path_is_replaced() {
        let root = root("pinned-directory-replacement");
        let mountpoint = root.join("mountpoint");
        let detached_tree = root.join("detached-tree");
        fs::create_dir_all(&mountpoint).unwrap();

        let pinned = PinnedDirectory::open(&mountpoint).unwrap();
        fs::rename(&mountpoint, &detached_tree).unwrap();
        fs::create_dir(&mountpoint).unwrap();
        fs::write(
            pinned.path().join("pinned.txt"),
            b"still on opened directory",
        )
        .unwrap();

        assert_eq!(
            fs::read(detached_tree.join("pinned.txt")).unwrap(),
            b"still on opened directory"
        );
        assert!(!mountpoint.join("pinned.txt").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn plans_are_persistent_and_remote_paths_are_hidden() {
        let root = root("state");
        fs::create_dir_all(root.join("source/documents")).unwrap();
        fs::create_dir_all(root.join("mounts/nas")).unwrap();
        let plugin = BackupSmbPlugin::with_mount_inspector(
            root.join("source"),
            root.join("mounts"),
            Arc::new(Mounted),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        let listed = plugin.invoke("list", serde_json::json!({})).await.unwrap();
        assert_eq!(listed[0]["mount_id"], "nas");
        assert!(listed[0].get("mount_path").is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn app_volume_lease_is_released_only_after_smb_version_publish() {
        let root = root("volume-source");
        let snapshot = root
            .join(".homekhelper-backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000");
        let publication_root = root.join("mounts/nas/homekhelper/documents");
        fs::create_dir_all(&snapshot).unwrap();
        fs::write(snapshot.join("config.db"), b"snapshot config").unwrap();
        fs::create_dir_all(root.join("mounts/nas")).unwrap();
        let manager = Arc::new(AppVolumeSnapshotFixture {
            path: snapshot.clone(),
            publication_root,
            releases: AtomicUsize::new(0),
            published_at_release: AtomicBool::new(false),
        });
        let plugin = BackupSmbPlugin::with_mount_inspector(
            root.join("source"),
            root.join("mounts"),
            Arc::new(Mounted),
        )
        .with_snapshot_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: homekhelper_events::EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        let mut app_volume_plan = plan();
        app_volume_plan.source = "volumes/default/media/config".into();
        plugin
            .invoke("upsert", serde_json::to_value(app_volume_plan).unwrap())
            .await
            .unwrap();

        let result = plugin
            .invoke("run", serde_json::json!({"id":"nas-documents"}))
            .await
            .unwrap();

        assert!(result["version"].as_str().is_some());
        assert_eq!(manager.releases.load(Ordering::Acquire), 1);
        assert!(manager.published_at_release.load(Ordering::Acquire));
        assert!(!snapshot.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
