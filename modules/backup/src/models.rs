//! Models.

use super::*;

pub(crate) const BACKUP_JOBS_NAMESPACE: &str = "backup.jobs";
pub(crate) const BACKUP_MANIFEST: &str = ".homekhelper-manifest.json";
pub(crate) const LEGACY_BACKUP_MANIFEST_VERSION: u32 = 1;
pub(crate) const BACKUP_MANIFEST_VERSION: u32 = 2;
pub(crate) const MAX_BACKUP_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const MAX_BACKUP_MANIFEST_FILES: usize = 100_000;
pub(crate) const MAX_BACKUP_TREE_DIRECTORIES: usize = 100_000;
pub(crate) const MAX_BACKUP_TREE_DEPTH: usize = 128;
pub(crate) const MAX_BACKUP_MANIFEST_DIRECTORIES: usize = 100_000;
pub(crate) const RESTORE_STAGING_RECEIPT_PREFIX: &str = ".homekhelper-restore-";
pub(crate) const RESTORE_STAGING_RECEIPT_SUFFIX: &str = ".owner.json";
pub(crate) const RESTORE_STAGING_SCHEMA: u32 = 1;
pub(crate) const MAX_RESTORE_STAGING_RECEIPT_BYTES: u64 = 16 * 1024;

pub(crate) fn manifest_path_string(path: &Path) -> Result<String> {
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
pub(crate) struct BackupContentEntry {
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) size: Option<u64>,
    pub(crate) mode: Option<u32>,
}

pub(crate) const MAX_BACKUP_CONTENT_PAGE_SIZE: usize = 100;

/// Content inventory for a completed backup. Paths are UTF-8, slash-separated paths relative to
/// the version root; SHA-256 detects accidental corruption before a restore is published.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct BackupManifest {
    pub(crate) schema_version: u32,
    pub(crate) files: Vec<BackupManifestFile>,
    /// Version 1 manifests did not inventory directories. `None` means legacy/unverified;
    /// version 2 manifests always serialize this field, including an empty list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) directories: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct BackupManifestFile {
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) sha256: String,
    /// Missing in schema-v1 manifests written before permission preservation was added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<u32>,
}

pub struct BackupPlugin {
    pub(crate) source_root: PathBuf,
    pub(crate) files_root: Option<PathBuf>,
    pub(crate) backup_root: PathBuf,
    pub(crate) state: RwLock<Option<StateStore>>,
    pub(crate) operation_active: Arc<AtomicBool>,
    pub(crate) snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>>,
    pub(crate) tree_snapshot_manager: Option<Arc<dyn ManagedTreeSnapshotManager>>,
    pub(crate) restore_manager: Option<Arc<dyn AppVolumeRestoreManager>>,
}

pub(crate) struct BackupOperationLease(pub(crate) Arc<AtomicBool>);

impl Drop for BackupOperationLease {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct StagingBackup {
    pub(crate) version: String,
    pub(crate) verified: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StagingBackupRecovery {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) action: String,
    pub(crate) confirmation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreStagingReceipt {
    pub(crate) schema_version: u32,
    pub(crate) restore_id: String,
    pub(crate) job_id: String,
    pub(crate) version: String,
    pub(crate) destination: String,
    pub(crate) staging_name: String,
    pub(crate) manifest_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreStagingRecovery {
    pub(crate) id: String,
    pub(crate) restore_id: String,
    pub(crate) destination: String,
    pub(crate) confirmation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct RestoreStagingSummary {
    pub(crate) restore_id: String,
    pub(crate) version: String,
    pub(crate) destination: String,
    pub(crate) staging_present: bool,
    pub(crate) staging_verified: bool,
    pub(crate) destination_present: bool,
    pub(crate) destination_verified: bool,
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

    pub(crate) fn begin_data_operation(&self) -> Result<BackupOperationLease> {
        self.operation_active
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| anyhow!("another backup data operation is already running"))?;
        Ok(BackupOperationLease(Arc::clone(&self.operation_active)))
    }

    pub(crate) fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("backup state lock is poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("backup plugin is not initialized"))
    }

    pub(crate) fn list(&self) -> Result<Vec<BackupJob>> {
        let mut jobs: Vec<BackupJob> = self
            .store()?
            .list(BACKUP_JOBS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        jobs.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(jobs)
    }

    pub(crate) fn validate(job: &BackupJob) -> Result<()> {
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

    pub(crate) fn job(&self, id: &str) -> Result<BackupJob> {
        if !portable_identifier(id) {
            bail!("backup job id is invalid")
        }
        self.store()?
            .get(BACKUP_JOBS_NAMESPACE, id)?
            .context("backup job does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }
}
