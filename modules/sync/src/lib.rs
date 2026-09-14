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
};

const JOBS_NAMESPACE: &str = "sync.jobs";

/// A one-way local synchronization job. This provider deliberately never deletes destination
/// entries: turning synchronization into a destructive mirror needs an explicit future provider.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SyncJob {
    pub id: String,
    pub name: String,
    pub source: String,
    pub destination: String,
    pub enabled: bool,
}

pub struct SyncPlugin {
    source_root: PathBuf,
    destination_root: PathBuf,
    state: RwLock<Option<StateStore>>,
}

impl SyncPlugin {
    pub fn new(source_root: impl Into<PathBuf>, destination_root: impl Into<PathBuf>) -> Self {
        Self {
            source_root: source_root.into(),
            destination_root: destination_root.into(),
            state: RwLock::new(None),
        }
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("sync state lock is poisoned"))?
            .clone()
            .context("sync plugin is not initialized")
    }

    fn list(&self) -> Result<Vec<SyncJob>> {
        let mut jobs: Vec<SyncJob> = self
            .store()?
            .list(JOBS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        jobs.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(jobs)
    }

    fn job(&self, id: &str) -> Result<SyncJob> {
        if !portable_identifier(id) {
            bail!("sync job id is invalid")
        }
        self.store()?
            .get(JOBS_NAMESPACE, id)?
            .context("sync job does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    fn validate(job: &SyncJob) -> Result<()> {
        if !portable_identifier(&job.id) {
            bail!("sync job id must be a portable identifier")
        }
        if job.name.trim().is_empty() || job.name.len() > 128 {
            bail!("sync job name must contain between 1 and 128 characters")
        }
        validate_relative_path(&job.source, "sync source")?;
        validate_relative_path(&job.destination, "sync destination")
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

fn existing_child(root: &Path, relative: &str, label: &str) -> Result<PathBuf> {
    validate_relative_path(relative, label)?;
    let root = fs::canonicalize(root).with_context(|| format!("resolve {label} root"))?;
    let requested = root.join(relative);
    if fs::symlink_metadata(&requested)?.file_type().is_symlink() {
        bail!("{label} must not be a symbolic link")
    }
    let child = fs::canonicalize(&requested).with_context(|| format!("resolve {label}"))?;
    if !child.starts_with(&root) {
        bail!("{label} escapes its managed root")
    }
    Ok(child)
}

fn destination_child(root: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative, "sync destination")?;
    fs::create_dir_all(root).context("create managed sync root")?;
    let root = fs::canonicalize(root).context("resolve managed sync root")?;
    let child = root.join(relative);
    if child.exists() {
        if fs::symlink_metadata(&child)?.file_type().is_symlink() {
            bail!("sync destination must not be a symbolic link")
        }
        let canonical = fs::canonicalize(&child).context("resolve sync destination")?;
        if !canonical.starts_with(&root) {
            bail!("sync destination escapes its managed root")
        }
        return Ok(canonical);
    }
    let parent = child.parent().context("sync destination has no parent")?;
    let parent = fs::canonicalize(parent).context("resolve sync destination parent")?;
    if !parent.starts_with(&root) {
        bail!("sync destination escapes its managed root")
    }
    Ok(child)
}

fn copy_tree(source: &Path, destination: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("sync source must be a non-symlink directory")
    }
    fs::create_dir_all(destination)?;
    let mut files = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&source_path)?;
        if metadata.file_type().is_symlink() {
            bail!("sync refuses symbolic links")
        }
        if metadata.is_dir() {
            files += copy_tree(&source_path, &destination_path)?;
        } else if metadata.is_file() {
            fs::copy(&source_path, &destination_path)?;
            files += 1;
        } else {
            bail!("sync refuses non-regular filesystem entries")
        }
    }
    Ok(files)
}

fn run_sync(
    source_root: PathBuf,
    destination_root: PathBuf,
    job: SyncJob,
) -> Result<serde_json::Value> {
    if !job.enabled {
        bail!("sync job is disabled")
    }
    let source = existing_child(&source_root, &job.source, "sync source")?;
    let destination = destination_child(&destination_root, &job.destination)?;
    if source.starts_with(&destination) || destination.starts_with(&source) {
        bail!("sync source and destination must not contain one another")
    }
    let files = copy_tree(&source, &destination)?;
    Ok(serde_json::json!({"job_id": job.id, "files": files, "mode": "copy_only"}))
}

#[async_trait]
impl Plugin for SyncPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "sync.core".into(),
            name: "Synchronization".into(),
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
            .map_err(|_| anyhow!("sync state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/sync".into(),
            title: "Synchronization".into(),
            icon: "refresh".into(),
        }]
    }

    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy", "jobs": self.list().map(|jobs| jobs.len()).unwrap_or(0)})
    }

    fn operations(&self) -> Vec<PluginOperation> {
        [
            ("list", "List synchronization jobs", "List configured local synchronization jobs.", OperationKind::Query, "sync.view", serde_json::json!({})),
            ("upsert", "Create or update synchronization job", "Persist a managed, one-way copy-only synchronization job.", OperationKind::Command, "sync.manage", serde_json::json!({"id":"documents","name":"Documents","source":"documents","destination":"documents","enabled":true})),
            ("remove", "Remove synchronization job", "Remove a job without deleting destination data.", OperationKind::Command, "sync.manage", serde_json::json!({"id":"documents"})),
            ("run", "Run synchronization", "Copy regular files to the managed destination without pruning it.", OperationKind::Command, "sync.run", serde_json::json!({"id":"documents"})),
        ].into_iter().map(|(id, title, description, kind, capability, input_example)| PluginOperation { id: id.into(), title: title.into(), description: description.into(), kind, capability: capability.into(), input_example }).collect()
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:sync.core".into()),
            "upsert" | "remove" | "run" => input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .map(|id| format!("sync:{id}"))
                .context("sync job id is required"),
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let job: SyncJob = serde_json::from_value(input)?;
                Self::validate(&job)?;
                self.store()?
                    .put(JOBS_NAMESPACE, &job.id, &serde_json::to_string(&job)?)?;
                Ok(serde_json::to_value(job)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("sync job id is required")?;
                if !portable_identifier(id) {
                    bail!("sync job id is invalid")
                };
                self.store()?.delete(JOBS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("sync job id is required")?;
                let job = self.job(id)?;
                tokio::task::spawn_blocking({
                    let source_root = self.source_root.clone();
                    let destination_root = self.destination_root.clone();
                    move || run_sync(source_root, destination_root, job)
                })
                .await
                .map_err(|_| anyhow!("sync worker terminated unexpectedly"))?
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn job() -> SyncJob {
        SyncJob {
            id: "documents".into(),
            name: "Documents".into(),
            source: "documents".into(),
            destination: "documents".into(),
            enabled: true,
        }
    }

    #[test]
    fn job_validation_and_resources_reject_traversal() {
        let mut invalid = job();
        invalid.destination = "../outside".into();
        assert!(SyncPlugin::validate(&invalid).is_err());
        let plugin = SyncPlugin::new("source", "destination");
        assert_eq!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"documents"}))
                .unwrap(),
            "sync:documents"
        );
        assert!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"../documents"}))
                .is_err()
        );
    }

    #[test]
    fn sync_copies_only_and_never_prunes_destination_data() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-sync-{nonce}"));
        let source_root = root.join("source");
        let destination_root = root.join("destination");
        fs::create_dir_all(source_root.join("documents/nested")).unwrap();
        fs::create_dir_all(destination_root.join("documents")).unwrap();
        fs::write(source_root.join("documents/nested/note.txt"), b"safe sync").unwrap();
        fs::write(destination_root.join("documents/keep.txt"), b"keep").unwrap();
        let result = run_sync(source_root, destination_root.clone(), job()).unwrap();
        assert_eq!(result["files"], 1);
        assert_eq!(
            fs::read(destination_root.join("documents/nested/note.txt")).unwrap(),
            b"safe sync"
        );
        assert_eq!(
            fs::read(destination_root.join("documents/keep.txt")).unwrap(),
            b"keep"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sync_rejects_symlinked_source_escape() {
        use std::os::unix::fs::symlink;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-sync-link-{nonce}"));
        let source_root = root.join("source");
        let destination_root = root.join("destination");
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&destination_root).unwrap();
        symlink("/", source_root.join("documents")).unwrap();
        assert!(run_sync(source_root, destination_root, job()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sync_refuses_destination_symlinks_even_when_they_point_inside_the_root() {
        use std::os::unix::fs::symlink;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-sync-destination-link-{nonce}"));
        let source_root = root.join("source");
        let destination_root = root.join("destination");
        fs::create_dir_all(source_root.join("documents")).unwrap();
        fs::create_dir_all(destination_root.join("actual")).unwrap();
        fs::write(source_root.join("documents/note.txt"), b"safe sync").unwrap();
        symlink("actual", destination_root.join("documents")).unwrap();
        assert!(run_sync(source_root, destination_root, job()).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
