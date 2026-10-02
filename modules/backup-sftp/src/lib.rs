//! Optional, capability-injected SFTP backup transfers.
//!
//! The module uses a trusted, short-lived OpenSSH adapter when it is available. A transport
//! adapter must first verify the pinned host key and is only then given a transient credential
//! resolved from `SecretStore`. This keeps process arguments, SQLite and persisted plans free of
//! private keys and passwords.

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
    process::Command,
    sync::{Arc, RwLock},
    time::Duration,
};
use zeroize::Zeroizing;

const PLANS_NAMESPACE: &str = "backup.sftp.plans";
const SECRET_NAMESPACE: &str = "backup.sftp";
const DEFAULT_MAX_TRANSFER_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_TRANSFER_FILES: u64 = 100_000;
const OPENSSH_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const OPENSSH_OUTPUT_LIMIT: usize = 1024 * 1024;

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

/// A short-lived OpenSSH transport adapter.
///
/// It does not keep a client process, key, connection or worker alive at idle. Every transfer
/// scans the presented key, retains only the line matching the pinned fingerprint in a private
/// temporary `known_hosts`, and starts `sftp` with an empty SSH configuration. The secret is
/// written as a mode-0600 temporary identity file only for the child process and is removed on
/// every exit path.
pub struct OpenSshSftpAdapter {
    ssh_keyscan: PathBuf,
    ssh_keygen: PathBuf,
    sftp: PathBuf,
}

impl OpenSshSftpAdapter {
    pub fn system() -> Option<Self> {
        let adapter = Self {
            ssh_keyscan: PathBuf::from("/usr/bin/ssh-keyscan"),
            ssh_keygen: PathBuf::from("/usr/bin/ssh-keygen"),
            sftp: PathBuf::from("/usr/bin/sftp"),
        };
        (adapter.ssh_keyscan.is_file() && adapter.ssh_keygen.is_file() && adapter.sftp.is_file())
            .then_some(adapter)
    }

    fn matching_known_host(&self, endpoint: &SftpEndpoint) -> Result<String> {
        let scanned = bounded_command(
            Command::new(&self.ssh_keyscan)
                .arg("-T")
                .arg("10")
                .arg("-p")
                .arg(endpoint.port.to_string())
                .arg("-t")
                .arg("ed25519,ecdsa,rsa")
                .arg(&endpoint.host),
            "OpenSSH host-key scan",
        )?;
        for line in scanned.lines().filter(|line| !line.trim().is_empty()) {
            // `ssh-keyscan` emits a known_hosts line (`host key-type base64-key`), while
            // `ssh-keygen -lf -` accepts a public-key line (`key-type base64-key`). Passing the
            // former directly works with neither OpenSSH 9 nor 10 and made a pinned, real
            // server fail before authentication. Retain the original line only for
            // `known_hosts`; fingerprint its key material in the format ssh-keygen requires.
            let mut fields = line.split_ascii_whitespace();
            let (Some(_host), Some(key_type), Some(encoded_key), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let public_key = format!("{key_type} {encoded_key}\n");
            let fingerprint = bounded_command_with_input(
                Command::new(&self.ssh_keygen)
                    .arg("-lf")
                    .arg("-")
                    .arg("-E")
                    .arg("sha256"),
                public_key.as_bytes(),
                "OpenSSH host-key fingerprint",
            )?;
            if fingerprint
                .split_ascii_whitespace()
                .any(|part| part == endpoint.host_fingerprint)
            {
                return Ok(format!("{line}\n"));
            }
        }
        bail!("pinned SFTP host key did not match the presented server key")
    }
}

#[async_trait]
impl SftpTransferAdapter for OpenSshSftpAdapter {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<()> {
        let adapter = self.clone_for_worker();
        let endpoint = endpoint.clone();
        tokio::task::spawn_blocking(move || adapter.matching_known_host(&endpoint))
            .await
            .map_err(|_| anyhow!("SFTP host-key worker terminated unexpectedly"))??;
        Ok(())
    }

    async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
        let adapter = self.clone_for_worker();
        tokio::task::spawn_blocking(move || adapter.upload_blocking(request))
            .await
            .map_err(|_| anyhow!("SFTP transfer worker terminated unexpectedly"))?
    }
}

impl OpenSshSftpAdapter {
    fn clone_for_worker(&self) -> Self {
        Self {
            ssh_keyscan: self.ssh_keyscan.clone(),
            ssh_keygen: self.ssh_keygen.clone(),
            sftp: self.sftp.clone(),
        }
    }

    fn upload_blocking(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
        // Re-verify immediately before the authenticated connection. This avoids trusting a
        // stale scan between the first pre-secret check and the actual transfer.
        let known_host = self.matching_known_host(&request.endpoint)?;
        if request.credential().contains(&0) {
            bail!("SFTP private key contains a NUL byte")
        }
        let workspace = PrivateWorkspace::create()?;
        let known_hosts = workspace.path.join("known_hosts");
        let identity = workspace.path.join("identity");
        let batch = workspace.path.join("batch");
        write_private_file(&known_hosts, known_host.as_bytes())?;
        write_private_file(&identity, request.credential())?;
        let local = sftp_quote(&request.source)?;
        let remote = sftp_quote(Path::new(&request.endpoint.remote_path))?;
        write_private_file(&batch, format!("put -r -- {local} {remote}\n").as_bytes())?;
        let destination = format!("{}@{}", request.endpoint.username, request.endpoint.host);
        bounded_command(
            Command::new(&self.sftp)
                .arg("-F")
                .arg("/dev/null")
                .arg("-P")
                .arg(request.endpoint.port.to_string())
                .arg("-oBatchMode=yes")
                .arg("-oIdentitiesOnly=yes")
                .arg("-oPasswordAuthentication=no")
                .arg("-oKbdInteractiveAuthentication=no")
                .arg("-oStrictHostKeyChecking=yes")
                .arg(format!("-oUserKnownHostsFile={}", known_hosts.display()))
                .arg("-oGlobalKnownHostsFile=/dev/null")
                .arg("-i")
                .arg(identity)
                .arg("-b")
                .arg(batch)
                .arg("--")
                .arg(destination)
                .env_clear()
                .env("HOME", &workspace.path)
                .env("LANG", "C")
                .env("PATH", "/usr/bin:/bin"),
            "SFTP transfer",
        )?;
        Ok(SftpTransferReport {
            files: request.files,
            bytes: request.bytes,
        })
    }
}

struct PrivateWorkspace {
    path: PathBuf,
}

impl PrivateWorkspace {
    fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("homekhelper-sftp-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).context("create private SFTP workspace")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { path })
    }
}

impl Drop for PrivateWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    fs::write(path, contents).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn bounded_command(command: &mut Command, description: &str) -> Result<String> {
    let workspace = PrivateWorkspace::create()?;
    let stdout_path = workspace.path.join("stdout");
    let stderr_path = workspace.path.join("stderr");
    command
        .stdout(std::process::Stdio::from(fs::File::create(&stdout_path)?))
        .stderr(std::process::Stdio::from(fs::File::create(&stderr_path)?));
    let mut child = command
        .spawn()
        .with_context(|| format!("start {description}"))?;
    let status = wait_for_command(&mut child, description)?;
    let stdout = read_bounded_output(&stdout_path, description)?;
    let stderr = read_bounded_output(&stderr_path, description)?;
    if !status.success() {
        bail!(
            "{description} failed with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        )
    }
    String::from_utf8(stdout).context("OpenSSH emitted non-UTF-8 output")
}

fn bounded_command_with_input(
    command: &mut Command,
    input: &[u8],
    description: &str,
) -> Result<String> {
    use std::io::Write;
    let workspace = PrivateWorkspace::create()?;
    let stdout_path = workspace.path.join("stdout");
    let stderr_path = workspace.path.join("stderr");
    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::from(fs::File::create(&stdout_path)?))
        .stderr(std::process::Stdio::from(fs::File::create(&stderr_path)?))
        .spawn()
        .with_context(|| format!("start {description}"))?;
    child
        .stdin
        .take()
        .context("OpenSSH fingerprint stdin unavailable")?
        .write_all(input)?;
    let status = wait_for_command(&mut child, description)?;
    let stdout = read_bounded_output(&stdout_path, description)?;
    let stderr = read_bounded_output(&stderr_path, description)?;
    if !status.success() {
        bail!(
            "{description} failed with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        )
    }
    String::from_utf8(stdout).context("OpenSSH emitted non-UTF-8 output")
}

fn wait_for_command(
    child: &mut std::process::Child,
    description: &str,
) -> Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + OPENSSH_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{description} timed out")
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn read_bounded_output(path: &Path, description: &str) -> Result<Vec<u8>> {
    let size = fs::metadata(path)?.len();
    if size > OPENSSH_OUTPUT_LIMIT as u64 {
        bail!("{description} produced excessive output")
    }
    fs::read(path).with_context(|| format!("read {description} output"))
}

fn sftp_quote(path: &Path) -> Result<String> {
    let value = path.to_string_lossy();
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("SFTP path contains an unsupported control character")
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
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

    #[test]
    fn batch_paths_are_quoted_and_control_characters_are_rejected() {
        assert_eq!(
            sftp_quote(Path::new("/managed/a \"quoted\" file"))
                .expect("ordinary path must be representable"),
            "\"/managed/a \\\"quoted\\\" file\""
        );
        assert!(sftp_quote(Path::new("/managed/a\ncommand")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_workspace_is_not_group_or_world_accessible() {
        use std::os::unix::fs::PermissionsExt;

        let workspace = PrivateWorkspace::create().expect("private workspace");
        assert_eq!(
            fs::metadata(&workspace.path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn openssh_adapter_rechecks_the_pin_and_keeps_the_credential_out_of_arguments() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("homekhelper-sftp-tools-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let keyscan = root.join("ssh-keyscan");
        let keygen = root.join("ssh-keygen");
        let sftp = root.join("sftp");
        let marker = root.join("uploaded");
        write_executable(
            &keyscan,
            "#!/bin/sh\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
        );
        write_executable(
            &keygen,
            "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
        );
        write_executable(
            &sftp,
            &format!(
                "#!/bin/sh\nidentity=''\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -i) identity=$2; shift 2 ;;\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\ntest \"$(cat \"$identity\")\" = test-private-key\ngrep -F -- 'put -r --' \"$batch\" >/dev/null\nprintf uploaded > '{}'\n",
                marker.display()
            ),
        );
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file.txt"), b"content").unwrap();
        let adapter = OpenSshSftpAdapter {
            ssh_keyscan: keyscan,
            ssh_keygen: keygen,
            sftp,
        };
        let endpoint = SftpEndpoint {
            host: "backup.example.test".into(),
            port: 22,
            username: "backup".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        };
        adapter.verify_host_key(&endpoint).await.unwrap();
        let report = adapter
            .upload(SftpTransferRequest {
                endpoint,
                source,
                files: 1,
                bytes: 7,
                credential: Zeroizing::new(b"test-private-key".to_vec()),
            })
            .await
            .unwrap();
        assert_eq!(report, SftpTransferReport { files: 1, bytes: 7 });
        assert_eq!(fs::read_to_string(marker).unwrap(), "uploaded");
        fs::remove_dir_all(root).unwrap();

        fn write_executable(path: &Path, contents: &str) {
            fs::write(path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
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
