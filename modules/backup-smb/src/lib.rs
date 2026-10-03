//! A backup transport for pre-mounted SMB/CIFS destinations.
//!
//! This plugin deliberately does not mount shares, handle SMB passwords, or execute `mount`.
//! A separately-authorized storage/share provider must mount the CIFS share beneath the daemon's
//! configured mount root first. This keeps credentials and privileged host mutation outside an
//! ordinary backup invocation and makes an unavailable or incorrectly mounted share fail closed.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Component, Path, PathBuf},
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const PLANS_NAMESPACE: &str = "backup.smb.plans";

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

/// Host-specific proof that a resolved directory is a CIFS/SMB mount point.
///
/// The trait is injected so the copy/retention boundaries are testable without a real share.
pub trait SmbMountInspector: Send + Sync {
    fn is_cifs_mount(&self, mount: &Path) -> Result<bool>;
}

#[derive(Default)]
pub struct SystemSmbMountInspector;

impl SmbMountInspector for SystemSmbMountInspector {
    fn is_cifs_mount(&self, mount: &Path) -> Result<bool> {
        #[cfg(target_os = "linux")]
        {
            let canonical = fs::canonicalize(mount).context("resolve SMB mount")?;
            let mountinfo =
                fs::read_to_string("/proc/self/mountinfo").context("read Linux mount table")?;
            for line in mountinfo.lines() {
                let Some((before, after)) = line.split_once(" - ") else {
                    continue;
                };
                let mut before_fields = before.split_whitespace();
                let _id = before_fields.next();
                let _parent = before_fields.next();
                let _major_minor = before_fields.next();
                let _root = before_fields.next();
                let Some(point) = before_fields.next() else {
                    continue;
                };
                let filesystem = after.split_whitespace().next().unwrap_or_default();
                if !matches!(filesystem, "cifs" | "smb3") {
                    continue;
                }
                if fs::canonicalize(unescape_mountinfo_path(point))
                    .ok()
                    .as_deref()
                    == Some(canonical.as_path())
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = mount;
            Ok(false)
        }
    }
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
    mount_root: PathBuf,
    inspector: Arc<dyn SmbMountInspector>,
    state: RwLock<Option<StateStore>>,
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
            mount_root: mount_root.into(),
            inspector,
            state: RwLock::new(None),
        }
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
        let plan = self.plan(id)?;
        if !plan.enabled {
            bail!("SMB backup plan is disabled")
        }
        let source_root = self.source_root.clone();
        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        tokio::task::spawn_blocking(move || {
            run_smb_backup(source_root, mount_root, inspector, plan)
        })
        .await
        .map_err(|_| anyhow!("SMB backup worker terminated unexpectedly"))?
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

fn existing_directory(root: &Path, relative: &str, label: &str) -> Result<PathBuf> {
    validate_relative_path(relative, label)?;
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

fn cifs_mount(root: &Path, mount_id: &str, inspector: &dyn SmbMountInspector) -> Result<PathBuf> {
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
    if !inspector.is_cifs_mount(&mount)? {
        bail!("configured SMB destination is not an active CIFS mount")
    }
    Ok(mount)
}

fn destination_directory(mount: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative, "SMB backup destination")?;
    let mount = fs::canonicalize(mount).context("resolve SMB mount")?;
    let mut destination = mount.clone();
    for component in Path::new(relative).components() {
        let Component::Normal(component) = component else {
            bail!("SMB backup destination must be a portable relative path")
        };
        destination.push(component);
        if destination.exists() {
            let metadata = fs::symlink_metadata(&destination)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("SMB backup destination must be a non-symlink directory")
            }
            let canonical = fs::canonicalize(&destination)?;
            if !canonical.starts_with(&mount) {
                bail!("SMB backup destination escapes configured mount")
            }
        } else {
            // The immediate parent has already been inspected/canonicalized in the previous
            // iteration, so creation cannot traverse an unchecked destination component.
            fs::create_dir(&destination).context("create SMB backup destination")?;
        }
    }
    fs::canonicalize(destination).context("resolve SMB backup destination")
}

/// Resolve a destination for a read-only operation without creating remote directories.
fn existing_destination_directory(mount: &Path, relative: &str) -> Result<Option<PathBuf>> {
    validate_relative_path(relative, "SMB backup destination")?;
    let mount = fs::canonicalize(mount).context("resolve SMB mount")?;
    let destination = mount.join(relative);
    let metadata = match fs::symlink_metadata(&destination) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect SMB backup destination"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("SMB backup destination must be a non-symlink directory")
    }
    let destination = fs::canonicalize(destination).context("resolve SMB backup destination")?;
    if !destination.starts_with(&mount) {
        bail!("SMB backup destination escapes configured mount")
    }
    Ok(Some(destination))
}

fn copy_tree(source: &Path, destination: &Path) -> Result<(u64, u64)> {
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
        let metadata = fs::symlink_metadata(&source)?;
        if metadata.file_type().is_symlink() {
            bail!("SMB backup refuses symbolic links")
        }
        if metadata.is_dir() {
            let (child_files, child_bytes) = copy_tree(&source, &target)?;
            files += child_files;
            bytes += child_bytes;
        } else if metadata.is_file() {
            fs::copy(&source, &target)?;
            files += 1;
            bytes += metadata.len();
        } else {
            bail!("SMB backup source contains unsupported filesystem entry")
        }
    }
    Ok((files, bytes))
}

fn version_name() -> Result<String> {
    Ok(format!(
        "{:020}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis()
    ))
}

fn is_version(value: &str) -> bool {
    value.len() == 20 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn apply_retention(destination: &Path, keep: u32) -> Result<u32> {
    let mut versions = Vec::new();
    for entry in fs::read_dir(destination)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_version(&name) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("SMB backup version path is not a regular directory")
        }
        versions.push((name, entry.path()));
    }
    versions.sort_by(|left, right| left.0.cmp(&right.0));
    let remove_count = versions.len().saturating_sub(keep as usize);
    for (_, path) in versions.into_iter().take(remove_count) {
        fs::remove_dir_all(path).context("remove expired SMB backup version")?;
    }
    Ok(remove_count as u32)
}

fn run_smb_backup(
    source_root: PathBuf,
    mount_root: PathBuf,
    inspector: Arc<dyn SmbMountInspector>,
    plan: SmbBackupPlan,
) -> Result<serde_json::Value> {
    validate_plan(&plan)?;
    let source = existing_directory(&source_root, &plan.source, "SMB backup source")?;
    let mount = cifs_mount(&mount_root, &plan.mount_id, inspector.as_ref())?;
    let destination = destination_directory(&mount, &plan.destination)?;
    let destination = fs::canonicalize(destination)?;
    if !destination.starts_with(&mount) {
        bail!("SMB backup destination escapes configured mount")
    }
    let version = version_name()?;
    let staging = destination.join(format!(".homekhelper-{version}-{}", Uuid::new_v4()));
    let final_path = destination.join(&version);
    if staging.exists() || final_path.exists() {
        bail!("SMB backup version collision")
    }
    let (files, bytes) = match copy_tree(&source, &staging) {
        Ok(report) => report,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error).context("stage SMB backup");
        }
    };
    if let Err(error) = fs::rename(&staging, &final_path) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error).context("publish SMB backup version");
    }
    let removed_versions = match plan.keep_versions {
        Some(keep) => apply_retention(&destination, keep)?,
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
        vec![
            PluginOperation { id: "list".into(), title: "List SMB backup plans".into(), description: "List plans targeting pre-mounted CIFS shares.".into(), kind: OperationKind::Query, capability: "backup.smb.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "upsert".into(), title: "Create or update SMB backup plan".into(), description: "Persist a plan. The mount must be provisioned separately beneath the configured SMB mount root.".into(), kind: OperationKind::Command, capability: "backup.smb.manage".into(), input_example: serde_json::json!({"id":"nas-documents","name":"NAS Documents","mount_id":"nas","source":"documents","destination":"homekhelper/documents","enabled":true,"keep_versions":7}) },
            PluginOperation { id: "remove".into(), title: "Remove SMB backup plan".into(), description: "Remove a plan without deleting its remote versions.".into(), kind: OperationKind::Command, capability: "backup.smb.manage".into(), input_example: serde_json::json!({"id":"nas-documents"}) },
            PluginOperation { id: "run".into(), title: "Run SMB backup".into(), description: "Create a version on an active pre-mounted CIFS share.".into(), kind: OperationKind::Command, capability: "backup.smb.run".into(), input_example: serde_json::json!({"id":"nas-documents"}) },
            PluginOperation { id: "list_versions".into(), title: "List SMB backup versions".into(), description: "List provider-created remote versions without exposing host paths.".into(), kind: OperationKind::Query, capability: "backup.smb.view".into(), input_example: serde_json::json!({"id":"nas-documents"}) },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.smb".into()),
            "upsert" | "remove" | "run" | "list_versions" => {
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
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SMB backup plan id is required")?;
                let plan = self.plan(id)?;
                let mount = cifs_mount(&self.mount_root, &plan.mount_id, self.inspector.as_ref())?;
                let Some(destination) = existing_destination_directory(&mount, &plan.destination)?
                else {
                    return Ok(serde_json::json!([]));
                };
                let mut versions = Vec::new();
                for entry in fs::read_dir(destination)? {
                    let entry = entry?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if is_version(&name) {
                        let metadata = fs::symlink_metadata(entry.path())?;
                        if metadata.file_type().is_symlink() || !metadata.is_dir() {
                            bail!("SMB backup version path is not a regular directory")
                        }
                        versions.push(SmbBackupVersion { version: name });
                    }
                }
                versions.sort_by(|left, right| right.version.cmp(&left.version));
                Ok(serde_json::to_value(versions)?)
            }
            _ => bail!("unknown SMB backup operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;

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
    fn backup_requires_a_cifs_mount_and_publishes_only_after_copy() {
        let root = root("copy");
        fs::create_dir_all(root.join("source/documents/nested")).unwrap();
        fs::write(root.join("source/documents/nested/a.txt"), b"safe").unwrap();
        fs::create_dir_all(root.join("mounts/nas")).unwrap();
        let report = run_smb_backup(
            root.join("source"),
            root.join("mounts"),
            Arc::new(Mounted),
            plan(),
        )
        .unwrap();
        let version = report["version"].as_str().unwrap();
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
        assert!(
            run_smb_backup(
                root.join("source"),
                root.join("mounts"),
                Arc::new(Unmounted),
                plan()
            )
            .is_err()
        );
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
}
