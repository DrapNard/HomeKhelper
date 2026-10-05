use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use homekhelper_api::{
    ApiState, ExternalPluginController, ExternalPluginStatus, GenerationArtifactFile,
    GenerationJobController, GenerationJobStatus, OidcApiConfiguration,
    OidcProviderApiConfiguration, PasskeyApiConfiguration, router,
};
use homekhelper_config::Config;
use homekhelper_core::Core;
#[cfg(target_os = "macos")]
use homekhelper_module_apple_container::AppleContainerPlugin;
use homekhelper_module_apps::AppsPlugin;
use homekhelper_module_archive::ArchivePlugin;
use homekhelper_module_audit::AuditPlugin;
use homekhelper_module_backup::BackupPlugin;
use homekhelper_module_backup_sftp::{BackupSftpPlugin, OpenSshSftpAdapter};
#[cfg(target_os = "linux")]
use homekhelper_module_backup_smb::BackupSmbPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_devices::DevicesPlugin;
use homekhelper_module_dns_core::DnsCorePlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_dns_dnsmasq::{DnsmasqPlugin, UnixSocketDnsmasqApplier, dnsmasq_available};
use homekhelper_module_dns_filter::DnsFilterPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_dns_unbound::{UnboundPlugin, UnixSocketUnboundApplier, unbound_available};
use homekhelper_module_docker::DockerPlugin;
use homekhelper_module_files::FilesPlugin;
use homekhelper_module_files_host::{HostFilesPlugin, UnixSocketHostFilesystemApplier};
#[cfg(target_os = "linux")]
use homekhelper_module_kvm::KvmPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_lvm::LvmPlugin;
#[cfg(target_os = "macos")]
use homekhelper_module_macos_virtualization::MacosVirtualizationPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_monitoring::MonitoringPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_network::NetworkPlugin;
use homekhelper_module_nodes::{HttpsNodeTransport, NodesPlugin};
use homekhelper_module_nodes_mesh::NodesMeshPlugin;
use homekhelper_module_nodes_primary_secondary::NodesPrimarySecondaryPlugin;
use homekhelper_module_notifications::NotificationsPlugin;
use homekhelper_module_openvpn::{OpenVpnPlugin, UnixSocketOpenVpnApplier};
use homekhelper_module_podman::PodmanPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_raid::RaidPlugin;
use homekhelper_module_reverse_proxy::ReverseProxyPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_reverse_proxy_caddy::{
    CaddyPlugin, UnixSocketCaddyApplier, caddy_available,
};
#[cfg(target_os = "linux")]
use homekhelper_module_reverse_proxy_traefik::{
    TraefikPlugin, UnixSocketTraefikApplier, traefik_available,
};
use homekhelper_module_shares::{SharesPlugin, UnixSocketShareApplier};
#[cfg(target_os = "linux")]
use homekhelper_module_smart::SmartPlugin;
use homekhelper_module_storage::StoragePlugin;
#[cfg(target_os = "macos")]
use homekhelper_module_storage_apfs::ApfsPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_storage_format::{StorageFormatPlugin, UnixSocketStorageFormatter};
use homekhelper_module_sync::SyncPlugin;
use homekhelper_module_system::{SystemPlugin, UnixSocketPowerController};
use homekhelper_module_tailnet_policy::TailnetPolicyPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_ups::UpsPlugin;
use homekhelper_module_vpn_core::VpnCorePlugin;
use homekhelper_module_vpn_dns::VpnDnsPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_wireguard::{UnixSocketWireGuardApplier, WireGuardPlugin};
#[cfg(target_os = "linux")]
use homekhelper_module_zfs::ZfsPlugin;
use homekhelper_oidc::{OidcService, ReqwestOidcHttpClient};
use homekhelper_oidc_provider::OidcProviderService;
use homekhelper_plugin_api::{Plugin, validate_plugin_package_version};
use homekhelper_plugin_runtime::{NativePluginLoader, TrustedDigestVerifier};
use homekhelper_privileged::{PrivilegedRequest, PrivilegedResponse};
use homekhelper_secrets::{SecretStore, platform_default};
use homekhelper_state::StateStore;
use homekhelper_wasm_runtime::{
    WasmCapabilities, WasmCapability, WasmLimits, WasmPlugin, WasmRuntime,
};
use homekhelper_webauthn::PasskeyService;
use sha2::Digest;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{error, info};

const GENERATION_ROOT: &str = "/var/lib/homekhelper-generations";
const EXTERNAL_PLUGIN_API_VERSION: u32 = 1;

/// Managed files must live beside the daemon state. A relative `data` directory may resolve to
/// `/data` under systemd, which is deliberately read-only for the unprivileged daemon.
fn managed_files_root(state_path: &Path) -> PathBuf {
    state_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join("files"))
        .unwrap_or_else(|| PathBuf::from("files"))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct UnsignedGenerationManifest {
    id: uuid::Uuid,
    format_version: u32,
    homekhelper_version: String,
    target_os: String,
    target_arch: String,
    source_digest: String,
    payload_sha256: BTreeMap<String, String>,
    signing_public_key: String,
}

#[derive(serde::Deserialize)]
struct GenerationManifest {
    #[serde(flatten)]
    unsigned: UnsignedGenerationManifest,
    signature: String,
}

struct VerifiedGeneration {
    directory: PathBuf,
    manifest: GenerationManifest,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum ExternalPluginKind {
    Native,
    Wasm,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalPluginManifest {
    format_version: u32,
    /// Stable generic manifest/host-operation API. Package releases and the native C ABI are
    /// versioned independently, so a plugin cannot accidentally load against a future host.
    #[serde(default = "default_external_plugin_api_version")]
    plugin_api_version: u32,
    id: String,
    name: String,
    version: String,
    kind: ExternalPluginKind,
    payload: PathBuf,
    #[serde(default)]
    export: Option<String>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    fuel: Option<u64>,
    #[serde(default)]
    max_memory_bytes: Option<usize>,
}

const fn default_external_plugin_api_version() -> u32 {
    EXTERNAL_PLUGIN_API_VERSION
}

const EXTERNAL_PLUGIN_STATE_NAMESPACE: &str = "external-plugin.enabled";

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        anyhow::bail!("invalid hexadecimal generation value")
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

/// Revalidate a selected immutable generation in the daemon as defense in depth. Absence of a
/// current pointer is the supported OS-package bootstrap state; a present pointer is never
/// trusted merely because systemd resolved it earlier.
fn verified_current_generation(root: &Path) -> Result<Option<VerifiedGeneration>> {
    let current = root.join("current");
    let current_metadata = match fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if current_metadata.file_type().is_symlink() || !current_metadata.is_file() {
        anyhow::bail!("generation current pointer is a symlink")
    }
    let id: uuid::Uuid = fs::read_to_string(&current)?.trim().parse()?;
    let directory = root.join(id.to_string());
    let directory_metadata = fs::symlink_metadata(&directory)?;
    if directory_metadata.file_type().is_symlink() || !directory_metadata.is_dir() {
        anyhow::bail!("selected generation is a symlink")
    }
    let manifest: GenerationManifest =
        serde_json::from_slice(&fs::read(directory.join("generation.json"))?)?;
    if manifest.unsigned.id != id
        || manifest.unsigned.format_version != 2
        || manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
    {
        anyhow::bail!("generation manifest is incompatible")
    }
    let trusted =
        decode_hex(fs::read_to_string(root.join("trusted-generation-public-key"))?.trim())?;
    let declared = decode_hex(&manifest.unsigned.signing_public_key)?;
    let trusted: [u8; 32] = trusted
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid trusted generation key"))?;
    if declared.as_slice() != trusted {
        anyhow::bail!("generation signer is not trusted")
    }
    let key = VerifyingKey::from_bytes(&trusted)?;
    let signature = Signature::from_slice(&decode_hex(&manifest.signature)?)?;
    key.verify(&serde_json::to_vec(&manifest.unsigned)?, &signature)?;
    for (relative, expected) in &manifest.unsigned.payload_sha256 {
        let path = Path::new(&relative);
        if path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            anyhow::bail!("unsafe generation payload path")
        }
        let metadata = fs::symlink_metadata(directory.join(path))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            anyhow::bail!("generation payload is not a regular file")
        }
        let actual = format!(
            "{:x}",
            sha2::Sha256::digest(fs::read(directory.join(path))?)
        );
        if actual != *expected {
            anyhow::bail!("generation payload hash mismatch")
        }
    }
    Ok(Some(VerifiedGeneration {
        directory,
        manifest,
    }))
}

fn validate_external_plugin_path(path: &Path) -> Result<()> {
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        anyhow::bail!("external plugin path is unsafe")
    }
    Ok(())
}

fn wasm_capabilities(names: &[String]) -> Result<WasmCapabilities> {
    let mut grants = Vec::with_capacity(names.len());
    for name in names {
        grants.push(match name.as_str() {
            "plugin.state" => WasmCapability::PluginState,
            "notifications" => WasmCapability::Notifications,
            _ => anyhow::bail!("unknown WASM capability {name}"),
        });
    }
    Ok(WasmCapabilities::new(grants))
}

fn generation_plugin_manifest_paths(generation: &VerifiedGeneration) -> Vec<String> {
    generation
        .manifest
        .unsigned
        .payload_sha256
        .keys()
        .filter(|path| {
            let path = Path::new(path);
            path.parent() == Some(Path::new("plugins"))
                && path
                    .extension()
                    .is_some_and(|extension| extension == "json")
        })
        .cloned()
        .collect()
}

fn external_plugin_is_enabled(core: &Core, id: &str) -> Result<bool> {
    match core
        .state
        .get(EXTERNAL_PLUGIN_STATE_NAMESPACE, id)?
        .as_deref()
    {
        None | Some("enabled") => Ok(true),
        Some("disabled") => Ok(false),
        Some(_) => anyhow::bail!("external plugin enabled state is invalid"),
    }
}

fn validate_external_plugin_metadata(manifest: &ExternalPluginManifest) -> Result<()> {
    if manifest.format_version != 1
        || manifest.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION
        || manifest.id.is_empty()
        || manifest.id.len() > 128
        || !manifest
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || manifest.name.is_empty()
        || manifest.name.len() > 128
        || manifest.version.len() > 64
    {
        anyhow::bail!("external plugin manifest metadata is invalid")
    }
    validate_plugin_package_version(&manifest.version)
        .context("external plugin package version is invalid")?;
    Ok(())
}

fn validate_generation_plugin_manifest(
    generation: &VerifiedGeneration,
    manifest: &ExternalPluginManifest,
) -> Result<()> {
    validate_external_plugin_metadata(manifest)?;
    validate_external_plugin_path(&manifest.payload)?;
    if !generation
        .manifest
        .unsigned
        .payload_sha256
        .contains_key(manifest.payload.to_string_lossy().as_ref())
    {
        anyhow::bail!("external plugin payload is not signed by its generation")
    }
    match manifest.kind {
        ExternalPluginKind::Native => {
            if manifest.export.is_some()
                || !manifest.capabilities.is_empty()
                || manifest.fuel.is_some()
                || manifest.max_memory_bytes.is_some()
            {
                anyhow::bail!("native plugin manifest contains WASM-only fields")
            }
        }
        ExternalPluginKind::Wasm => {
            let export = manifest.export.as_deref().unwrap_or_default();
            if export.is_empty() || export.len() > 128 {
                anyhow::bail!("WASM plugin has no valid export")
            }
            let mut limits = WasmLimits::default();
            if let Some(fuel) = manifest.fuel {
                limits.fuel = fuel;
            }
            if let Some(memory) = manifest.max_memory_bytes {
                limits.max_memory_bytes = memory;
            }
            wasm_capabilities(&manifest.capabilities)?;
            WasmRuntime::new(limits)?;
        }
    }
    Ok(())
}

async fn register_generation_plugin(
    core: &Arc<Core>,
    generation: &VerifiedGeneration,
    manifest_path: &str,
) -> Result<String> {
    let digests = generation
        .manifest
        .unsigned
        .payload_sha256
        .iter()
        .map(|(relative, digest)| {
            validate_external_plugin_path(Path::new(relative))?;
            Ok((
                fs::canonicalize(generation.directory.join(relative))?,
                digest.clone(),
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let manifest: ExternalPluginManifest =
        serde_json::from_slice(&fs::read(generation.directory.join(manifest_path))?)?;
    validate_generation_plugin_manifest(generation, &manifest)?;
    let payload = generation.directory.join(&manifest.payload);
    let id = manifest.id.clone();
    match manifest.kind {
        ExternalPluginKind::Native => {
            let plugin =
                NativePluginLoader::load(payload, &TrustedDigestVerifier::new(digests.clone()))?;
            if plugin.metadata().id != manifest.id
                || plugin.metadata().name != manifest.name
                || plugin.metadata().version != manifest.version
            {
                anyhow::bail!("native plugin descriptor does not match its signed manifest")
            }
            core.plugins.register(Arc::new(plugin)).await?;
        }
        ExternalPluginKind::Wasm => {
            let export = manifest.export.context("WASM plugin has no export")?;
            let mut limits = WasmLimits::default();
            if let Some(fuel) = manifest.fuel {
                limits.fuel = fuel;
            }
            if let Some(memory) = manifest.max_memory_bytes {
                limits.max_memory_bytes = memory;
            }
            let plugin = WasmPlugin::new(
                manifest.id,
                manifest.name,
                manifest.version,
                fs::read(payload)?,
                export,
                wasm_capabilities(&manifest.capabilities)?,
                limits,
            )?;
            core.plugins.register(Arc::new(plugin)).await?;
        }
    }
    Ok(id)
}

async fn register_generation_plugins(
    core: &Arc<Core>,
    generation: &VerifiedGeneration,
) -> Result<()> {
    for manifest_path in generation_plugin_manifest_paths(generation) {
        let manifest: ExternalPluginManifest =
            serde_json::from_slice(&fs::read(generation.directory.join(&manifest_path))?)?;
        validate_generation_plugin_manifest(generation, &manifest)?;
        if external_plugin_is_enabled(core, &manifest.id)? {
            register_generation_plugin(core, generation, &manifest_path).await?;
        }
    }
    Ok(())
}

struct GenerationPluginController {
    core: Arc<Core>,
    generation: Arc<VerifiedGeneration>,
    manifests: BTreeMap<String, ExternalPluginCatalogEntry>,
}

struct ExternalPluginCatalogEntry {
    manifest_path: String,
    name: String,
    version: String,
    kind: String,
}

impl GenerationPluginController {
    fn new(core: Arc<Core>, generation: Arc<VerifiedGeneration>) -> Result<Self> {
        let mut manifests = BTreeMap::new();
        for path in generation_plugin_manifest_paths(&generation) {
            let manifest: ExternalPluginManifest =
                serde_json::from_slice(&fs::read(generation.directory.join(&path))?)?;
            validate_generation_plugin_manifest(&generation, &manifest)?;
            let kind = match manifest.kind {
                ExternalPluginKind::Native => "native",
                ExternalPluginKind::Wasm => "wasm",
            };
            if manifests
                .insert(
                    manifest.id.clone(),
                    ExternalPluginCatalogEntry {
                        manifest_path: path,
                        name: manifest.name,
                        version: manifest.version,
                        kind: kind.into(),
                    },
                )
                .is_some()
            {
                anyhow::bail!(
                    "generation declares duplicate external plugin {}",
                    manifest.id
                )
            }
        }
        Ok(Self {
            core,
            generation,
            manifests,
        })
    }
}

#[async_trait::async_trait]
impl ExternalPluginController for GenerationPluginController {
    fn list(&self) -> Result<Vec<ExternalPluginStatus>> {
        self.manifests
            .iter()
            .map(|(id, entry)| {
                Ok(ExternalPluginStatus {
                    id: id.clone(),
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    kind: entry.kind.clone(),
                    enabled: external_plugin_is_enabled(&self.core, id)?,
                    loaded: self.core.plugins.get(id).is_some(),
                })
            })
            .collect()
    }

    fn contains(&self, id: &str) -> bool {
        self.manifests.contains_key(id)
    }

    async fn set_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let manifest_path = self
            .manifests
            .get(id)
            .map(|entry| entry.manifest_path.as_str())
            .context("not an external generation plugin")?;
        if enabled {
            if self.core.plugins.get(id).is_none() {
                register_generation_plugin(&self.core, &self.generation, manifest_path).await?;
            }
            self.core
                .state
                .put(EXTERNAL_PLUGIN_STATE_NAMESPACE, id, "enabled")?;
        } else {
            if self.core.plugins.get(id).is_some() {
                self.core.plugins.unregister(id).await?;
            }
            self.core
                .state
                .put(EXTERNAL_PLUGIN_STATE_NAMESPACE, id, "disabled")?;
        }
        Ok(())
    }
}

const GENERATION_JOB_FORMAT_VERSION: u32 = 1;
const MAX_GENERATION_JOB_FILES: usize = 4096;

#[derive(serde::Deserialize, serde::Serialize)]
struct GenerationJobFile {
    format_version: u32,
    activate: bool,
}

#[derive(serde::Deserialize)]
struct GenerationJobResultFile {
    generation_id: uuid::Uuid,
}

/// Daemon-side intake for signed-generation jobs. It stores only regular files below the daemon
/// state directory; the privileged worker later copies and verifies them again in root-owned
/// staging before installation.
struct UnixSocketGenerationJobController {
    inbox: PathBuf,
    results: PathBuf,
    socket: PathBuf,
}

impl UnixSocketGenerationJobController {
    fn new(state_path: &Path, socket: impl Into<PathBuf>) -> Self {
        let state_root = state_path.parent().unwrap_or_else(|| Path::new("."));
        Self {
            inbox: state_root.join("build-inbox"),
            // Completion receipts are non-authoritative status data. The privileged worker
            // writes them in the daemon-owned inbox after `corec` has verified the real,
            // root-owned generation store.
            results: state_root.join("build-inbox/build-results"),
            socket: socket.into(),
        }
    }

    fn job_path(&self, id: uuid::Uuid) -> PathBuf {
        self.inbox.join(format!("{id}.json"))
    }

    fn read_job(&self, id: uuid::Uuid) -> Result<GenerationJobFile> {
        let path = self.job_path(id);
        let metadata = fs::symlink_metadata(&path).context("inspect generation job")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            anyhow::bail!("generation job is not a regular file")
        }
        let job: GenerationJobFile = serde_json::from_slice(&fs::read(path)?)?;
        if job.format_version != GENERATION_JOB_FORMAT_VERSION {
            anyhow::bail!("unsupported generation job format")
        }
        Ok(job)
    }

    fn status(&self, id: uuid::Uuid, job: &GenerationJobFile) -> GenerationJobStatus {
        let result = self.results.join(format!("{id}.json"));
        if let Ok(bytes) = fs::read(&result)
            && let Ok(result) = serde_json::from_slice::<GenerationJobResultFile>(&bytes)
        {
            return GenerationJobStatus {
                id: id.to_string(),
                activate: job.activate,
                state: "completed".into(),
                generation_id: Some(result.generation_id.to_string()),
            };
        }
        let artifact = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        GenerationJobStatus {
            id: id.to_string(),
            activate: job.activate,
            state: if artifact.is_file() {
                "staged".into()
            } else {
                "draft".into()
            },
            generation_id: None,
        }
    }

    fn artifact_destination(&self, id: uuid::Uuid, path: &str) -> Result<PathBuf> {
        let relative = Path::new(path);
        if path.is_empty()
            || path.len() > 512
            || !relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        {
            anyhow::bail!("generation artifact path must be a bounded relative file path")
        }
        Ok(self
            .inbox
            .join(id.to_string())
            .join("generation")
            .join(relative))
    }

    async fn start_worker(&self, id: uuid::Uuid) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::RunGenerationJob { job_id: id })?;
        let socket = self.socket.clone();
        tokio::time::timeout(std::time::Duration::from_secs(120), async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .with_context(|| format!("connect privileged helper {}", socket.display()))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                anyhow::bail!("generation helper response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::GenerationJobStarted { job_id } if job_id == id => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    anyhow::bail!("generation worker rejected job: {message}")
                }
                _ => anyhow::bail!("generation helper returned unexpected response"),
            }
        })
        .await
        .context("generation deployment worker timed out")?
    }
}

#[async_trait::async_trait]
impl GenerationJobController for UnixSocketGenerationJobController {
    fn list(&self) -> Result<Vec<GenerationJobStatus>> {
        let mut jobs = Vec::new();
        if !self.inbox.exists() {
            return Ok(jobs);
        }
        for entry in fs::read_dir(&self.inbox)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let Ok(id) = uuid::Uuid::parse_str(stem) else {
                continue;
            };
            if let Ok(job) = self.read_job(id) {
                jobs.push(self.status(id, &job));
            }
        }
        jobs.sort_by(|left, right| right.id.cmp(&left.id));
        Ok(jobs)
    }

    async fn create(&self, activate: bool) -> Result<GenerationJobStatus> {
        fs::create_dir_all(&self.inbox)?;
        // The completion receipt is written by the root worker but read by this daemon. The
        // directory must therefore be created under the daemon identity before the worker runs.
        fs::create_dir_all(&self.results)?;
        #[cfg(unix)]
        fs::set_permissions(&self.results, fs::Permissions::from_mode(0o700))?;
        let id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate,
        };
        let job_path = self.job_path(id);
        fs::write(&job_path, serde_json::to_vec(&job)?)?;
        Ok(self.status(id, &job))
    }

    async fn stage(
        &self,
        raw_id: &str,
        files: Vec<GenerationArtifactFile>,
    ) -> Result<GenerationJobStatus> {
        let id = uuid::Uuid::parse_str(raw_id).context("invalid generation job id")?;
        let job = self.read_job(id)?;
        if files.is_empty() || files.len() > MAX_GENERATION_JOB_FILES {
            anyhow::bail!("invalid generation artifact file count")
        }
        let root = self.inbox.join(id.to_string()).join("generation");
        if root.exists() {
            anyhow::bail!("generation artifact is already staged")
        }
        fs::create_dir_all(&root)?;
        let result = (|| -> Result<()> {
            let mut paths = BTreeSet::new();
            for file in files {
                let destination = self.artifact_destination(id, &file.path)?;
                if !paths.insert(file.path) {
                    anyhow::bail!("generation artifact contains a duplicate path")
                }
                let parent = destination
                    .parent()
                    .context("generation artifact has no parent")?;
                fs::create_dir_all(parent)?;
                fs::write(destination, file.contents)?;
            }
            let manifest = root.join("generation.json");
            if !manifest.is_file() || fs::symlink_metadata(manifest)?.file_type().is_symlink() {
                anyhow::bail!("generation artifact must include a regular generation.json")
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&root);
        }
        result?;
        Ok(self.status(id, &job))
    }

    async fn start(&self, raw_id: &str) -> Result<GenerationJobStatus> {
        let id = uuid::Uuid::parse_str(raw_id).context("invalid generation job id")?;
        let job = self.read_job(id)?;
        if !self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json")
            .is_file()
        {
            anyhow::bail!("generation artifact is not staged")
        }
        self.start_worker(id).await?;
        Ok(self.status(id, &job))
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .with_max_level(tracing::Level::INFO)
        .init();
    let config = Config::from_environment()?;
    let managed_files_root = managed_files_root(&config.state_path);
    let generation = verified_current_generation(
        &std::env::var_os("HOMEKHELPER_GENERATION_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(GENERATION_ROOT)),
    )?;
    let state_store = StateStore::open(&config.state_path)?;
    let core = Arc::new(Core::new(state_store.clone()));
    let external_plugins = match generation {
        Some(generation) => Some(Arc::new(GenerationPluginController::new(
            Arc::clone(&core),
            Arc::new(generation),
        )?)),
        None => None,
    };
    let system_plugin: Arc<dyn Plugin> = if config.power_runtime {
        Arc::new(SystemPlugin::with_power_controller(
            core.platform.clone(),
            Arc::new(UnixSocketPowerController::new(
                config
                    .privileged_socket
                    .as_ref()
                    .expect("validated power socket"),
            )),
        ))
    } else {
        Arc::new(SystemPlugin::new(core.platform.clone()))
    };
    core.plugins.register(system_plugin).await?;
    core.plugins
        .register(Arc::new(AppsPlugin::default()))
        .await?;
    core.plugins
        .register(Arc::new(FilesPlugin::new(&managed_files_root)))
        .await?;
    core.plugins
        .register(Arc::new(ArchivePlugin::new(&managed_files_root)))
        .await?;
    core.plugins
        .register(Arc::new(NotificationsPlugin::default()))
        .await?;
    core.plugins
        .register(Arc::new(AuditPlugin::default()))
        .await?;
    // Both are desired-state cores only. Enabling either cannot create a listener, alter a
    // resolver, or contact a remote provider; those effects belong to explicit provider plugins.
    core.plugins
        .register(Arc::new(DnsCorePlugin::default()))
        .await?;
    core.plugins
        .register(Arc::new(DnsFilterPlugin::default()))
        .await?;
    #[cfg(target_os = "linux")]
    if config.dnsmasq_runtime {
        if dnsmasq_available() {
            core.plugins
                .register(Arc::new(DnsmasqPlugin::new(Arc::new(
                    UnixSocketDnsmasqApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated dnsmasq socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!("dnsmasq runtime was requested but /usr/sbin/dnsmasq is unavailable");
        }
    }
    #[cfg(target_os = "linux")]
    if config.unbound_runtime {
        if unbound_available() {
            core.plugins
                .register(Arc::new(UnboundPlugin::new(Arc::new(
                    UnixSocketUnboundApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated Unbound socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!(
                "Unbound runtime was requested but /usr/sbin/unbound-checkconf is unavailable"
            );
        }
    }
    core.plugins
        .register(Arc::new(ReverseProxyPlugin::default()))
        .await?;
    core.plugins.register(Arc::new(VpnCorePlugin)).await?;
    core.plugins
        .register(Arc::new(VpnDnsPlugin::default()))
        .await?;
    #[cfg(target_os = "linux")]
    if config.caddy_runtime {
        if caddy_available() {
            core.plugins
                .register(Arc::new(CaddyPlugin::new(Arc::new(
                    UnixSocketCaddyApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated Caddy socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!("Caddy runtime was requested but /usr/bin/caddy is unavailable");
        }
    }
    #[cfg(target_os = "linux")]
    if config.traefik_runtime {
        if traefik_available() {
            core.plugins
                .register(Arc::new(TraefikPlugin::new(Arc::new(
                    UnixSocketTraefikApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated Traefik socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!("Traefik runtime was requested but /usr/bin/traefik is unavailable");
        }
    }
    if config.nodes_enabled {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        core.plugins
            .register(Arc::new(NodesPlugin::with_secret_store_and_transport(
                Arc::from(platform_default(secrets_root)),
                Arc::new(HttpsNodeTransport::new_with_custom_ca(
                    config.nodes_transport_ca_certificate.as_deref(),
                )?),
            )))
            .await?;
        core.plugins
            .register(Arc::new(NodesMeshPlugin::default()))
            .await?;
        core.plugins
            .register(Arc::new(NodesPrimarySecondaryPlugin::default()))
            .await?;
    }
    #[cfg(target_os = "linux")]
    if config.wireguard_runtime && WireGuardPlugin::is_available() {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        core.plugins
            .register(Arc::new(WireGuardPlugin::with_secret_store_and_applier(
                Arc::from(platform_default(secrets_root)),
                Arc::new(UnixSocketWireGuardApplier::new(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated WireGuard socket"),
                )),
            )))
            .await?;
    }
    if let Some(socket) = config.openvpn_management_socket.as_ref() {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let openvpn: Arc<dyn Plugin> =
            if let Some(helper_socket) = config.privileged_socket.as_ref() {
                Arc::new(OpenVpnPlugin::with_secret_store_and_applier(
                    socket,
                    Arc::from(platform_default(secrets_root)),
                    Arc::new(UnixSocketOpenVpnApplier::new(helper_socket)),
                )?)
            } else {
                Arc::new(OpenVpnPlugin::new(socket)?)
            };
        core.plugins.register(openvpn).await?;
    }
    #[cfg(target_os = "linux")]
    if config.kvm_runtime && KvmPlugin::is_available() {
        core.plugins.register(Arc::new(KvmPlugin)).await?;
    }
    #[cfg(target_os = "macos")]
    if config.macos_virtualization_runtime && MacosVirtualizationPlugin::is_available() {
        core.plugins
            .register(Arc::new(MacosVirtualizationPlugin))
            .await?;
    }
    // Managed user data belongs beside the state database. A systemd unit has no writable
    // working directory, so relative `data/` paths would otherwise point outside its declared
    // writable state and make backup, sync and SFTP appear available while always failing.
    let managed_data_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("data");
    std::fs::create_dir_all(&managed_data_root).context("create managed data root")?;
    let backup_data_root = managed_data_root.join("backups");
    let sync_data_root = managed_data_root.join("sync");
    core.plugins
        .register(Arc::new(BackupPlugin::new(
            &managed_data_root,
            &backup_data_root,
        )))
        .await?;
    let sftp_secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let sftp: Arc<dyn Plugin> = match OpenSshSftpAdapter::system() {
        Some(adapter) => Arc::new(BackupSftpPlugin::with_secret_store_and_adapter(
            &managed_data_root,
            Arc::from(platform_default(sftp_secrets_root)),
            Arc::new(adapter),
        )),
        None => {
            tracing::warn!(
                "OpenSSH SFTP tools are unavailable; backup.sftp transfers will fail closed"
            );
            Arc::new(BackupSftpPlugin::default())
        }
    };
    core.plugins.register(sftp).await?;
    #[cfg(target_os = "linux")]
    core.plugins
        .register(Arc::new(BackupSmbPlugin::new(
            &managed_data_root,
            managed_data_root.join("smb-mounts"),
        )))
        .await?;
    core.plugins
        .register(Arc::new(SyncPlugin::new(
            &managed_data_root,
            &sync_data_root,
        )))
        .await?;
    core.plugins.register(Arc::new(StoragePlugin)).await?;
    #[cfg(target_os = "macos")]
    core.plugins
        .register(Arc::new(ApfsPlugin::new(config.privileged_socket.clone())))
        .await?;
    #[cfg(target_os = "linux")]
    if config.storage_format_runtime {
        core.plugins
            .register(Arc::new(StorageFormatPlugin::with_formatter(Arc::new(
                UnixSocketStorageFormatter::new(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated storage format socket"),
                ),
            ))))
            .await?;
    }
    #[cfg(target_os = "linux")]
    if !config.smart_devices.is_empty() && SmartPlugin::is_available() {
        core.plugins
            .register(Arc::new(SmartPlugin::new(config.smart_devices.clone())))
            .await?;
    }
    #[cfg(target_os = "linux")]
    core.plugins.register(Arc::new(MonitoringPlugin)).await?;
    #[cfg(target_os = "linux")]
    core.plugins.register(Arc::new(NetworkPlugin)).await?;
    #[cfg(target_os = "linux")]
    core.plugins.register(Arc::new(RaidPlugin)).await?;
    #[cfg(target_os = "linux")]
    core.plugins.register(Arc::new(DevicesPlugin)).await?;
    #[cfg(target_os = "linux")]
    if config.zfs_runtime && ZfsPlugin::is_available() {
        core.plugins.register(Arc::new(ZfsPlugin)).await?;
    }
    #[cfg(target_os = "linux")]
    if config.lvm_runtime && LvmPlugin::is_available() {
        core.plugins.register(Arc::new(LvmPlugin)).await?;
    }
    #[cfg(target_os = "linux")]
    if let Some(target) = config.ups_target.as_deref()
        && UpsPlugin::is_available()
    {
        core.plugins
            .register(Arc::new(UpsPlugin::new(target)?))
            .await?;
    }
    let shares: Arc<SharesPlugin> = match config.privileged_socket.as_ref() {
        Some(socket) => {
            let transport = Arc::new(UnixSocketShareApplier::new(socket));
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            Arc::new(SharesPlugin::with_share_and_samba_appliers(
                config.managed_share_root.clone(),
                transport.clone(),
                Arc::from(platform_default(secrets_root)),
                transport,
            ))
        }
        None => Arc::new(SharesPlugin::new(config.managed_share_root.clone())),
    };
    core.plugins.register(shares).await?;
    if config.host_files_runtime {
        let socket = config
            .privileged_socket
            .as_ref()
            .expect("validated host filesystem socket");
        core.plugins
            .register(Arc::new(HostFilesPlugin::with_applier(Arc::new(
                UnixSocketHostFilesystemApplier::new(socket),
            ))))
            .await?;
    }
    if config.docker_runtime {
        if DockerPlugin::is_available() {
            core.plugins
                .register(Arc::new(DockerPlugin::new(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated Docker socket"),
                )))
                .await?;
        } else {
            tracing::warn!("Docker runtime was requested but /usr/bin/docker is unavailable");
        }
    }
    if config.podman_runtime {
        if PodmanPlugin::is_available() {
            core.plugins
                .register(Arc::new(PodmanPlugin::new(
                    config.privileged_socket.clone().unwrap_or_default(),
                )))
                .await?;
        } else {
            tracing::warn!(
                "Podman runtime was requested but its reviewed executable is unavailable"
            );
        }
    }
    #[cfg(target_os = "macos")]
    if config.apple_container_runtime {
        if AppleContainerPlugin::is_available() {
            core.plugins
                .register(Arc::new(AppleContainerPlugin::with_apfs_helper(
                    config.privileged_socket.clone(),
                )))
                .await?;
        } else {
            tracing::warn!(
                "Apple Container runtime was requested but /usr/local/bin/container is unavailable"
            );
        }
    }
    if config.tailnet_policy {
        let tailnet = Arc::new(TailnetPolicyPlugin::with_status_command(
            config
                .tailnet_status_command
                .as_ref()
                .expect("validated Tailnet configuration includes a status command"),
        ));
        core.policy.register(tailnet.clone());
        core.plugins.register(tailnet).await?;
    }
    if let Some(controller) = external_plugins.as_ref() {
        register_generation_plugins(&core, &controller.generation).await?;
    }

    let mut api_state = ApiState::new(
        Arc::clone(&core),
        config.dev_bootstrap_auth,
        config.external_tls,
    )
    .with_trusted_proxy_ips(config.trusted_proxy_ips.clone());
    if let Some(controller) = external_plugins {
        api_state = api_state.with_external_plugins(controller);
    }
    if let Some(helper_socket) = config.privileged_socket.as_ref() {
        api_state = api_state.with_generation_jobs(Arc::new(
            UnixSocketGenerationJobController::new(&config.state_path, helper_socket),
        ));
    }
    if let Some(oidc) = config.oidc {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        let service = Arc::new(OidcService::new(state_store.clone(), secrets));
        let http = Arc::new(ReqwestOidcHttpClient::new_with_custom_ca(
            oidc.ca_certificate.as_deref(),
        )?);
        let provider = OidcService::discover_provider(
            http.as_ref(),
            oidc.provider_id,
            oidc.issuer,
            oidc.client_id,
            oidc.redirect_uri,
            oidc.client_secret_key,
        )
        .await?;
        api_state = api_state.with_oidc(OidcApiConfiguration {
            service,
            provider,
            http,
        });
    }
    // HomeKhelper as an OIDC provider is opt-in and separate from the optional external OIDC
    // relying-party configuration above. The issuer is non-secret, while the Ed25519 signing
    // key is generated lazily into SecretStore by the provider service.
    if let Some(oidc_provider) = config.oidc_provider {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        api_state = api_state.with_oidc_provider(OidcProviderApiConfiguration {
            service: Arc::new(OidcProviderService::new(
                &oidc_provider.issuer,
                state_store.clone(),
                secrets,
            )?),
        });
    }
    if let Some(webauthn) = config.webauthn {
        api_state = api_state.with_passkeys(PasskeyApiConfiguration {
            service: Arc::new(PasskeyService::new(
                state_store,
                &webauthn.rp_id,
                &webauthn.origin,
                &webauthn.rp_name,
            )?),
        });
    }
    let app = router(api_state);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    info!(address=%config.listen, "HomeKhelper daemon started");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    if let Err(error) = core.plugins.shutdown().await {
        error!(error = %error, "one or more plugins did not stop cleanly");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[cfg(target_os = "linux")]
    use std::process::Command;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn temporary_root() -> PathBuf {
        // Tests run concurrently. A clock value can collide across worker threads, which lets
        // one test remove another test's generation fixture while it is being assembled.
        std::env::temp_dir().join(format!(
            "homekhelper-daemon-generation-{}",
            uuid::Uuid::new_v4()
        ))
    }

    #[test]
    fn managed_files_root_stays_inside_the_state_directory() {
        assert_eq!(
            managed_files_root(Path::new("/var/lib/homekhelper/homekhelper.db")),
            PathBuf::from("/var/lib/homekhelper/files")
        );
        assert_eq!(
            managed_files_root(Path::new("homekhelper.db")),
            PathBuf::from("files")
        );
    }

    #[tokio::test]
    async fn generation_job_staging_is_confined_and_requires_a_manifest() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            "/run/homekhelper/privileged.sock",
        );
        let job = controller.create(false).await.unwrap();
        let staged = controller
            .stage(
                &job.id,
                vec![GenerationArtifactFile {
                    path: "generation.json".into(),
                    contents: br#"{"id":"00000000-0000-0000-0000-000000000001"}"#.to_vec(),
                }],
            )
            .await
            .unwrap();
        assert_eq!(staged.state, "staged");
        let receipt = root
            .join("build-inbox/build-results")
            .join(format!("{}.json", staged.id));
        fs::write(
            receipt,
            format!(
                r#"{{"job_id":"{}","generation_id":"00000000-0000-0000-0000-000000000002","activated":false}}"#,
                staged.id
            ),
        )
        .unwrap();
        let completed = controller
            .list()
            .unwrap()
            .into_iter()
            .find(|status| status.id == staged.id)
            .unwrap();
        assert_eq!(completed.state, "completed");
        assert_eq!(
            completed.generation_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000002")
        );
        let invalid = controller.create(false).await.unwrap();
        assert!(
            controller
                .stage(
                    &invalid.id,
                    vec![GenerationArtifactFile {
                        path: "../escape".into(),
                        contents: Vec::new(),
                    }],
                )
                .await
                .is_err()
        );
        let duplicate = controller.create(false).await.unwrap();
        assert!(
            controller
                .stage(
                    &duplicate.id,
                    vec![
                        GenerationArtifactFile {
                            path: "generation.json".into(),
                            contents: b"{}".to_vec(),
                        },
                        GenerationArtifactFile {
                            path: "generation.json".into(),
                            contents: b"{}".to_vec(),
                        },
                    ],
                )
                .await
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn daemon_refuses_a_symbolic_generation_pointer() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink("elsewhere", root.join("current")).unwrap();
        assert!(verified_current_generation(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn daemon_accepts_a_signed_generation_then_rejects_a_tampered_payload() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let payload = directory.join("bin/homekhelperd");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::write(&payload, b"known-good daemon payload").unwrap();

        let signing_key = SigningKey::from_bytes(&[42; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut payload_sha256 = BTreeMap::new();
        payload_sha256.insert(
            "bin/homekhelperd".to_owned(),
            format!("{:x}", sha2::Sha256::digest(fs::read(&payload).unwrap())),
        );
        let unsigned = UnsignedGenerationManifest {
            id,
            format_version: 2,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "test".to_owned(),
            payload_sha256,
            signing_public_key: hex(&public_key),
        };
        let signature = signing_key.sign(&serde_json::to_vec(&unsigned).unwrap());
        let manifest = serde_json::json!({
            "id": unsigned.id,
            "format_version": unsigned.format_version,
            "homekhelper_version": unsigned.homekhelper_version,
            "target_os": unsigned.target_os,
            "target_arch": unsigned.target_arch,
            "source_digest": unsigned.source_digest,
            "payload_sha256": unsigned.payload_sha256,
            "signing_public_key": unsigned.signing_public_key,
            "signature": hex(&signature.to_bytes()),
        });
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();
        fs::write(root.join("trusted-generation-public-key"), hex(&public_key)).unwrap();

        assert!(verified_current_generation(&root).is_ok());
        fs::write(&payload, b"tampered daemon payload").unwrap();
        assert!(verified_current_generation(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn daemon_registers_only_wasm_plugins_declared_by_a_signed_generation() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let plugin_directory = directory.join("plugins");
        let payload_directory = plugin_directory.join("payloads");
        fs::create_dir_all(&payload_directory).unwrap();
        let payload_path = payload_directory.join("example.wasm");
        fs::write(
            &payload_path,
            wat::parse_str(r#"(module (func (export "run")))"#).unwrap(),
        )
        .unwrap();
        let plugin_manifest_path = plugin_directory.join("example.wasm.json");
        fs::write(
            &plugin_manifest_path,
            serde_json::json!({
                "format_version": 1,
                "id": "example.wasm",
                "name": "Example WASM",
                "version": "1.0.0",
                "kind": "wasm",
                "payload": "plugins/payloads/example.wasm",
                "export": "run",
                "capabilities": [],
            })
            .to_string(),
        )
        .unwrap();
        let signing_key = SigningKey::from_bytes(&[13; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut payload_sha256 = BTreeMap::new();
        for relative in ["plugins/example.wasm.json", "plugins/payloads/example.wasm"] {
            payload_sha256.insert(
                relative.to_owned(),
                format!(
                    "{:x}",
                    sha2::Sha256::digest(fs::read(directory.join(relative)).unwrap())
                ),
            );
        }
        let unsigned = UnsignedGenerationManifest {
            id,
            format_version: 2,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "test".to_owned(),
            payload_sha256,
            signing_public_key: hex(&public_key),
        };
        let signature = signing_key.sign(&serde_json::to_vec(&unsigned).unwrap());
        let manifest = serde_json::json!({
            "id": unsigned.id,
            "format_version": unsigned.format_version,
            "homekhelper_version": unsigned.homekhelper_version,
            "target_os": unsigned.target_os,
            "target_arch": unsigned.target_arch,
            "source_digest": unsigned.source_digest,
            "payload_sha256": unsigned.payload_sha256,
            "signing_public_key": unsigned.signing_public_key,
            "signature": hex(&signature.to_bytes()),
        });
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();
        fs::write(root.join("trusted-generation-public-key"), hex(&public_key)).unwrap();

        let generation = verified_current_generation(&root).unwrap().unwrap();
        let core = Arc::new(Core::new(
            StateStore::open(root.join("homekhelper.db")).unwrap(),
        ));
        register_generation_plugins(&core, &generation)
            .await
            .unwrap();
        assert_eq!(core.plugins.list().len(), 1);
        assert_eq!(core.plugins.list()[0].id, "example.wasm");
        let plugin = core.plugins.get("example.wasm").unwrap();
        assert_eq!(
            plugin.invoke("run", serde_json::Value::Null).await.unwrap(),
            serde_json::json!({"status":"completed"})
        );
        let controller =
            GenerationPluginController::new(Arc::clone(&core), Arc::new(generation)).unwrap();
        controller.set_enabled("example.wasm", false).await.unwrap();
        assert!(core.plugins.get("example.wasm").is_none());
        register_generation_plugins(&core, &controller.generation)
            .await
            .unwrap();
        assert!(core.plugins.get("example.wasm").is_none());
        assert!(!controller.list().unwrap()[0].loaded);
        assert_eq!(
            core.state
                .get(EXTERNAL_PLUGIN_STATE_NAMESPACE, "example.wasm")
                .unwrap()
                .as_deref(),
            Some("disabled")
        );
        controller.set_enabled("example.wasm", true).await.unwrap();
        assert!(core.plugins.get("example.wasm").is_some());
        assert!(controller.list().unwrap()[0].loaded);
        core.state
            .put(
                EXTERNAL_PLUGIN_STATE_NAMESPACE,
                "example.wasm",
                "unexpected",
            )
            .unwrap();
        assert!(controller.list().is_err());
        core.plugins.shutdown().await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn daemon_registers_a_signed_native_c_abi_plugin() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let plugin_directory = directory.join("plugins");
        let payload_directory = plugin_directory.join("payloads");
        fs::create_dir_all(&payload_directory).unwrap();
        let source_path = payload_directory.join("native.c");
        let payload_path = payload_directory.join("example.native.so");
        fs::write(
            &source_path,
            r#"
                #include <stddef.h>
                #include <stdint.h>

                typedef struct { const uint8_t *ptr; size_t len; } AbiString;
                typedef int32_t (*LifecycleFn)(void);
                typedef struct { LifecycleFn init; LifecycleFn start; LifecycleFn stop; } Lifecycle;
                typedef struct {
                    uint32_t abi_version;
                    uint32_t struct_size;
                    AbiString id;
                    AbiString name;
                    AbiString version;
                    Lifecycle lifecycle;
                } Descriptor;

                static int32_t init(void) { return 0; }
                static int32_t start(void) { return 0; }
                static int32_t stop(void) { return 0; }
                static const uint8_t id[] = "example.native";
                static const uint8_t name[] = "Example Native";
                static const uint8_t version[] = "1.0.0";
                static Descriptor descriptor = {
                    1, sizeof(Descriptor),
                    { id, sizeof(id) - 1 },
                    { name, sizeof(name) - 1 },
                    { version, sizeof(version) - 1 },
                    { init, start, stop }
                };

                __attribute__((visibility("default")))
                const Descriptor *homekhelper_plugin_descriptor_v1(void) {
                    return &descriptor;
                }
            "#,
        )
        .unwrap();
        let compiler = Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&payload_path)
            .arg(&source_path)
            .output()
            .unwrap();
        assert!(
            compiler.status.success(),
            "compile native plugin fixture: {}",
            String::from_utf8_lossy(&compiler.stderr)
        );
        fs::remove_file(source_path).unwrap();
        let plugin_manifest_path = plugin_directory.join("example.native.json");
        fs::write(
            &plugin_manifest_path,
            serde_json::json!({
                "format_version": 1,
                "id": "example.native",
                "name": "Example Native",
                "version": "1.0.0",
                "kind": "native",
                "payload": "plugins/payloads/example.native.so",
            })
            .to_string(),
        )
        .unwrap();

        let signing_key = SigningKey::from_bytes(&[14; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut payload_sha256 = BTreeMap::new();
        for relative in [
            "plugins/example.native.json",
            "plugins/payloads/example.native.so",
        ] {
            payload_sha256.insert(
                relative.to_owned(),
                format!(
                    "{:x}",
                    sha2::Sha256::digest(fs::read(directory.join(relative)).unwrap())
                ),
            );
        }
        let unsigned = UnsignedGenerationManifest {
            id,
            format_version: 2,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "test".to_owned(),
            payload_sha256,
            signing_public_key: hex(&public_key),
        };
        let signature = signing_key.sign(&serde_json::to_vec(&unsigned).unwrap());
        let manifest = serde_json::json!({
            "id": unsigned.id,
            "format_version": unsigned.format_version,
            "homekhelper_version": unsigned.homekhelper_version,
            "target_os": unsigned.target_os,
            "target_arch": unsigned.target_arch,
            "source_digest": unsigned.source_digest,
            "payload_sha256": unsigned.payload_sha256,
            "signing_public_key": unsigned.signing_public_key,
            "signature": hex(&signature.to_bytes()),
        });
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();
        fs::write(root.join("trusted-generation-public-key"), hex(&public_key)).unwrap();

        let generation = verified_current_generation(&root).unwrap().unwrap();
        let core = Arc::new(Core::new(
            StateStore::open(root.join("homekhelper.db")).unwrap(),
        ));
        register_generation_plugins(&core, &generation)
            .await
            .unwrap();
        assert_eq!(core.plugins.list().len(), 1);
        assert_eq!(core.plugins.list()[0].id, "example.native");
        core.plugins.shutdown().await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
