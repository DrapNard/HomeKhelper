//! Optional, capability-injected SFTP backup transfers.
//!
//! The module never invokes `ssh` or `sftp`, and does not implement an SSH stack itself. A
//! trusted transport adapter must first verify the pinned host key and is only then given a
//! transient credential resolved from `SecretStore`. This keeps process arguments, SQLite and
//! persisted plans free of private keys and passwords.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::IpAddr,
    path::{Component, Path, PathBuf},
    sync::{Arc, RwLock},
};
use zeroize::Zeroizing;

const PLANS_NAMESPACE: &str = "backup.sftp.plans";
const SECRET_NAMESPACE: &str = "backup.sftp";
const DEFAULT_MAX_TRANSFER_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_TRANSFER_FILES: u64 = 100_000;

/// An SFTP destination. `credential_secret_key` is an opaque SecretStore reference, never a
/// password, private key, URI userinfo value, or arbitrary SSH option.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SftpBackupPlan {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Absolute path within the SFTP account's chroot; `..` is never accepted.
    pub remote_path: String,
    /// OpenSSH SHA-256 host-key fingerprint, pinned before any future connection.
    pub host_fingerprint: String,
    pub credential_secret_key: String,
    pub enabled: bool,
}

/// Network identity an SFTP adapter must verify before it can receive a credential or data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpEndpoint {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub remote_path: String,
    pub host_fingerprint: String,
}

/// Result recorded by a trusted SFTP adapter. It intentionally has no remote shell output.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SftpTransferReport {
    pub files: u64,
    pub bytes: u64,
}

/// A bounded, inspected source handed to a trusted SFTP adapter.
///
/// The credential has no `Debug`, `Serialize` or cloning implementation. It is zeroed when this
/// request is dropped and becomes available only after [`SftpTransferAdapter::verify_host_key`]
/// succeeds.
pub struct SftpTransferRequest {
    pub endpoint: SftpEndpoint,
    pub source: PathBuf,
    pub files: u64,
    pub bytes: u64,
    credential: Zeroizing<Vec<u8>>,
}

impl SftpTransferRequest {
    /// Borrow the credential only while authenticating an already-verified server.
    pub fn credential(&self) -> &[u8] {
        self.credential.as_slice()
    }
}

/// Privileged/trusted implementation boundary for the actual SFTP protocol.
///
/// Implementations must compare the presented OpenSSH SHA-256 fingerprint with `endpoint` and
/// fail closed before `upload` is called. Keeping this boundary injected prevents this optional
/// plugin from loading a permanent SSH runtime when no remote backup is configured.
#[async_trait]
pub trait SftpTransferAdapter: Send + Sync {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<()>;
    async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport>;
}

pub struct BackupSftpPlugin {
    state: RwLock<Option<StateStore>>,
    source_root: PathBuf,
    secrets: Option<Arc<dyn SecretStore>>,
    adapter: Option<Arc<dyn SftpTransferAdapter>>,
}

impl Default for BackupSftpPlugin {
    fn default() -> Self {
        Self {
            state: RwLock::new(None),
            source_root: PathBuf::from("data"),
            secrets: None,
            adapter: None,
        }
    }
}

impl BackupSftpPlugin {
    /// Enable transfer execution with a managed source root and a trusted, capability-injected
    /// adapter. Production deployments may omit this constructor, leaving plan management
    /// available while every transfer fails closed.
    pub fn with_secret_store_and_adapter(
        source_root: impl Into<PathBuf>,
        secrets: Arc<dyn SecretStore>,
        adapter: Arc<dyn SftpTransferAdapter>,
    ) -> Self {
        Self {
            state: RwLock::new(None),
            source_root: source_root.into(),
            secrets: Some(secrets),
            adapter: Some(adapter),
        }
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("SFTP backup state lock is poisoned"))?
            .clone()
            .context("SFTP backup plugin is not initialized")
    }

    fn list(&self) -> Result<Vec<SftpBackupPlan>> {
        let mut plans = self
            .store()?
            .list(PLANS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str::<SftpBackupPlan>(&value).map_err(Into::into))
            .collect::<Result<Vec<_>>>()?;
        plans.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(plans)
    }

    fn plan(&self, id: &str) -> Result<SftpBackupPlan> {
        if !portable_identifier(id) {
            bail!("SFTP backup plan id is invalid")
        }
        self.store()?
            .get(PLANS_NAMESPACE, id)?
            .context("SFTP backup plan does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    async fn run(&self, id: &str, source: &str, max_bytes: u64) -> Result<SftpTransferReport> {
        if !(1..=MAX_TRANSFER_BYTES).contains(&max_bytes) {
            bail!("SFTP transfer byte limit must be between 1 and {MAX_TRANSFER_BYTES}")
        }
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        if !plan.enabled {
            bail!("SFTP backup plan is disabled")
        }
        let inspected = tokio::task::spawn_blocking({
            let source_root = self.source_root.clone();
            let source = source.to_owned();
            move || inspect_managed_source(&source_root, &source, max_bytes)
        })
        .await
        .map_err(|_| anyhow!("SFTP source inspection worker terminated unexpectedly"))??;
        let endpoint = SftpEndpoint {
            host: plan.host,
            port: plan.port,
            username: plan.username,
            remote_path: plan.remote_path,
            host_fingerprint: plan.host_fingerprint,
        };
        let adapter = self
            .adapter
            .as_ref()
            .context("SFTP transfer adapter is unavailable")?;
        // This ordering is intentional: a host-key mismatch cannot cause SecretStore access.
        adapter.verify_host_key(&endpoint).await?;
        let credential = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?
            .get(SECRET_NAMESPACE, &plan.credential_secret_key)
            .await?
            .context("SFTP credential is not present in SecretStore")?;
        if credential.is_empty() || credential.len() > 64 * 1024 {
            bail!("SFTP credential has an invalid size")
        }
        adapter
            .upload(SftpTransferRequest {
                endpoint,
                source: inspected.path,
                files: inspected.files,
                bytes: inspected.bytes,
                credential: Zeroizing::new(credential),
            })
            .await
    }
}

struct InspectedSource {
    path: PathBuf,
    files: u64,
    bytes: u64,
}

fn validate_relative_source(value: &str) -> Result<()> {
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
        bail!("SFTP source must be a portable managed-root-relative path")
    }
    Ok(())
}

fn inspect_managed_source(root: &Path, source: &str, max_bytes: u64) -> Result<InspectedSource> {
    validate_relative_source(source)?;
    let root = fs::canonicalize(root).context("resolve SFTP managed source root")?;
    let path = root.join(source);
    let metadata = fs::symlink_metadata(&path).context("inspect SFTP source")?;
    if metadata.file_type().is_symlink() {
        bail!("SFTP source symlinks are not allowed")
    }
    let path = fs::canonicalize(path).context("resolve SFTP source")?;
    if !path.starts_with(&root) {
        bail!("SFTP source escapes its managed root")
    }
    let mut files = 0;
    let mut bytes = 0;
    inspect_entry(&path, &mut files, &mut bytes, max_bytes)?;
    Ok(InspectedSource { path, files, bytes })
}

fn inspect_entry(path: &Path, files: &mut u64, bytes: &mut u64, max_bytes: u64) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect SFTP source entry")?;
    if metadata.file_type().is_symlink() {
        bail!("SFTP source contains a symlink")
    }
    if metadata.is_file() {
        *files = files.checked_add(1).context("SFTP file count overflow")?;
        *bytes = bytes
            .checked_add(metadata.len())
            .context("SFTP byte count overflow")?;
        if *files > MAX_TRANSFER_FILES || *bytes > max_bytes {
            bail!("SFTP source exceeds its bounded transfer limit")
        }
        return Ok(());
    }
    if !metadata.is_dir() {
        bail!("SFTP source contains a non-regular filesystem entry")
    }
    for entry in fs::read_dir(path).context("read SFTP source directory")? {
        inspect_entry(&entry?.path(), files, bytes, max_bytes)?;
    }
    Ok(())
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_hostname(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_fingerprint(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("SHA256:") else {
        return false;
    };
    !encoded.is_empty()
        && encoded.len() <= 64
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

/// Validate an inert SFTP plan without resolving DNS, opening a socket, or reading a secret.
pub fn validate_plan(plan: &SftpBackupPlan) -> Result<()> {
    if !portable_identifier(&plan.id) {
        bail!("SFTP backup plan id must be a portable identifier")
    }
    if plan.name.trim().is_empty() || plan.name.len() > 128 {
        bail!("SFTP backup plan name must contain between 1 and 128 characters")
    }
    if !valid_hostname(&plan.host) {
        bail!("SFTP host must be a DNS name or IP address")
    }
    if plan.port == 0 || !valid_username(&plan.username) {
        bail!("SFTP port or username is invalid")
    }
    let remote = Path::new(&plan.remote_path);
    if plan.remote_path.len() > 512
        || !remote.is_absolute()
        || remote
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        bail!("SFTP remote path must be an absolute path without parent traversal")
    }
    if !valid_fingerprint(&plan.host_fingerprint) {
        bail!("SFTP host fingerprint must be a pinned OpenSSH SHA-256 fingerprint")
    }
    if !portable_identifier(&plan.credential_secret_key) {
        bail!("SFTP credential must be an opaque SecretStore key")
    }
    Ok(())
}

#[async_trait]
impl Plugin for BackupSftpPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.sftp".into(),
            name: "SFTP backup destinations".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("SFTP backup state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/backups/sftp".into(),
            title: "SFTP destinations".into(),
            icon: "server".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List SFTP backup destinations".into(),
                description: "List validated, pinned SFTP destination plans.".into(),
                kind: OperationKind::Query,
                capability: "backup.sftp.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "run".into(),
                title: "Run SFTP backup".into(),
                description: "Verify the pinned host key, then upload a bounded managed source through the configured SFTP adapter. Credentials stay transient in SecretStore.".into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.run".into(),
                input_example: serde_json::json!({"id":"offsite","source":"documents","max_bytes":8589934592_u64}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Create or update SFTP destination".into(),
                description: "Store a pinned SFTP plan. This does not connect or transfer data."
                    .into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.manage".into(),
                input_example: serde_json::json!({"id":"offsite","name":"Offsite","host":"backup.example.test","port":22,"username":"homekhelper","remote_path":"/backups/home","host_fingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","credential_secret_key":"backup.sftp.offsite.key","enabled":true}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove SFTP destination".into(),
                description: "Remove a saved SFTP plan without contacting the remote server."
                    .into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.manage".into(),
                input_example: serde_json::json!({"id":"offsite"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.sftp".into()),
            "upsert" | "remove" | "run" => input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .map(|id| format!("backup.sftp:{id}"))
                .context("SFTP backup plan id is required"),
            _ => bail!("unknown SFTP backup operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let plan: SftpBackupPlan = serde_json::from_value(input)?;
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
                    .context("SFTP backup plan id is required")?;
                self.store()?.delete(PLANS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP backup plan id is required")?;
                let source = input
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP managed source is required")?;
                let max_bytes = input
                    .get("max_bytes")
                    .map_or_else(
                        || Ok(DEFAULT_MAX_TRANSFER_BYTES),
                        |value| {
                            value
                                .as_u64()
                                .context("SFTP transfer byte limit must be an unsigned integer")
                        },
                    )
                    .context("SFTP transfer byte limit must be an unsigned integer")?;
                Ok(serde_json::to_value(
                    self.run(id, source, max_bytes).await?,
                )?)
            }
            _ => bail!("unknown SFTP backup operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::PluginContext;
    use homekhelper_secrets::SecretBackendKind;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSecrets(AtomicUsize);

    #[async_trait]
    impl SecretStore for CountingSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }
        async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Some(b"test-private-key".to_vec()))
        }
        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    struct RejectingAdapter;

    #[async_trait]
    impl SftpTransferAdapter for RejectingAdapter {
        async fn verify_host_key(&self, _: &SftpEndpoint) -> Result<()> {
            bail!("pinned host key did not match")
        }
        async fn upload(&self, _: SftpTransferRequest) -> Result<SftpTransferReport> {
            bail!("upload must not run after a failed host-key verification")
        }
    }

    fn plan() -> SftpBackupPlan {
        SftpBackupPlan {
            id: "offsite".into(),
            name: "Offsite".into(),
            host: "backup.example.test".into(),
            port: 22,
            username: "homekhelper".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            credential_secret_key: "backup.sftp.offsite.key".into(),
            enabled: true,
        }
    }

    #[test]
    fn plans_are_inert_but_validate_all_network_and_secret_boundaries() {
        assert!(validate_plan(&plan()).is_ok());
        for mutate in [
            |plan: &mut SftpBackupPlan| plan.host = "backup;rm".into(),
            |plan: &mut SftpBackupPlan| plan.username = "root user".into(),
            |plan: &mut SftpBackupPlan| plan.remote_path = "/backups/../etc".into(),
            |plan: &mut SftpBackupPlan| plan.host_fingerprint = "ssh-ed25519 arbitrary".into(),
            |plan: &mut SftpBackupPlan| plan.credential_secret_key = "private key contents".into(),
        ] {
            let mut invalid = plan();
            mutate(&mut invalid);
            assert!(validate_plan(&invalid).is_err());
        }
    }

    #[test]
    fn resources_require_portable_plan_ids() {
        let plugin = BackupSftpPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"offsite"}))
                .unwrap(),
            "backup.sftp:offsite"
        );
        assert!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"../offsite"}))
                .is_err()
        );
    }

    #[tokio::test]
    async fn host_key_failure_never_reads_the_sftp_secret() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-sftp-order-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("source")).unwrap();
        fs::write(root.join("source/file.txt"), b"content").unwrap();
        let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
        let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &root,
            secrets.clone(),
            Arc::new(RejectingAdapter),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .store()
            .unwrap()
            .put(
                PLANS_NAMESPACE,
                "offsite",
                &serde_json::to_string(&plan()).unwrap(),
            )
            .unwrap();
        assert!(plugin.run("offsite", "source", 1024).await.is_err());
        assert_eq!(secrets.0.load(Ordering::SeqCst), 0);
        fs::remove_dir_all(root).unwrap();
    }
}
