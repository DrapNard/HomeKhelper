use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Component, Path, PathBuf},
    sync::RwLock,
    time::{SystemTime, UNIX_EPOCH},
};

const BACKUP_JOBS_NAMESPACE: &str = "backup.jobs";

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

pub struct BackupPlugin {
    source_root: PathBuf,
    backup_root: PathBuf,
    state: RwLock<Option<StateStore>>,
}

impl BackupPlugin {
    pub fn new(source_root: impl Into<PathBuf>, backup_root: impl Into<PathBuf>) -> Self {
        Self {
            source_root: source_root.into(),
            backup_root: backup_root.into(),
            state: RwLock::new(None),
        }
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

/// Resolve a restore target below the managed source root. Restores never replace an existing
/// directory: callers must choose a new directory and can review it before any manual merge.
fn restore_target(source_root: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative, "restore destination")?;
    let root = fs::canonicalize(source_root).context("resolve managed source root")?;
    let target = root.join(relative);
    if target.exists() {
        bail!("restore destination already exists; restore never overwrites source data")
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

fn copy_tree(source: &Path, destination: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("backup source must be a non-symlink directory")
    }
    fs::create_dir_all(destination)?;
    let mut files = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&source_path)?;
        if metadata.file_type().is_symlink() {
            bail!("backup refuses symbolic links")
        }
        if metadata.is_dir() {
            files += copy_tree(&source_path, &destination_path)?;
        } else if metadata.is_file() {
            fs::copy(&source_path, &destination_path)?;
            files += 1;
        } else {
            bail!("backup refuses non-regular filesystem entries")
        }
    }
    Ok(files)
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

fn run_local_backup(
    source_root: PathBuf,
    backup_root: PathBuf,
    job: BackupJob,
) -> Result<serde_json::Value> {
    if !job.enabled {
        bail!("backup job is disabled")
    }
    let source = canonical_child(&source_root, &job.source, "backup source")?;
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
    if final_destination.exists() || staging.exists() {
        bail!("backup version collision")
    }
    let files = copy_tree(&source, &staging)?;
    fs::rename(&staging, &final_destination).context("atomically publish backup version")?;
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

fn restore_local_backup(
    source_root: PathBuf,
    backup_root: PathBuf,
    job: BackupJob,
    version: &str,
    destination: &str,
) -> Result<serde_json::Value> {
    let backup = backup_version_directory(&backup_root, &job, version)?;
    let target = restore_target(&source_root, destination)?;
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
    if staging.exists() {
        bail!("restore staging collision")
    }
    let files = match copy_tree(&backup, &staging) {
        Ok(files) => files,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error).context("stage backup restore");
        }
    };
    if let Err(error) = fs::rename(&staging, &target) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error).context("atomically publish restored backup");
    }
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
                description: "Persist a managed local backup job.".into(),
                kind: OperationKind::Command,
                capability: "backup.manage".into(),
                input_example: serde_json::json!({"id":"documents","name":"Documents","source":"documents","destination":"documents","enabled":true,"keep_versions":7}),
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
                id: "restore".into(),
                title: "Restore backup into a new directory".into(),
                description: "Restore one completed version into a new managed directory. Existing source data is never overwritten.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","destination":"restored/documents"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.core".into()),
            "upsert" | "remove" | "run" | "list_versions" | "restore" => {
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
                tokio::task::spawn_blocking({
                    let source_root = self.source_root.clone();
                    let backup_root = self.backup_root.clone();
                    move || run_local_backup(source_root, backup_root, job)
                })
                .await
                .map_err(|_| anyhow!("backup worker terminated unexpectedly"))?
            }
            "list_versions" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let job = self.job(id)?;
                Ok(serde_json::to_value(list_versions(
                    &self.backup_root,
                    &job,
                )?)?)
            }
            "restore" => {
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
                tokio::task::spawn_blocking({
                    let source_root = self.source_root.clone();
                    let backup_root = self.backup_root.clone();
                    move || {
                        restore_local_backup(source_root, backup_root, job, &version, &destination)
                    }
                })
                .await
                .map_err(|_| anyhow!("backup restore worker terminated unexpectedly"))?
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            fs::read(
                backup_root
                    .join("documents")
                    .join(version)
                    .join("nested/note.txt")
            )
            .unwrap(),
            b"safe backup"
        );
        fs::remove_dir_all(root).unwrap();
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
}
