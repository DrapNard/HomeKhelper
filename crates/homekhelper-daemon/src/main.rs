mod application_proxy;
mod compose_recovery;
mod external_exposure;
mod openvscode;
mod openvscode_gateway;
mod plugin_builder;
mod scheduler_dispatch;
mod ssh_terminal;

use anyhow::{Context, Result};
use application_proxy::NodeApplicationProxy;
use ed25519_dalek::VerifyingKey;
use external_exposure::CoreExternalExposureIntegration;
use homekhelper_api::{
    ApiState, CoreReleaseRefreshResult, ExternalPluginController, ExternalPluginStatus,
    GenerationArtifactFile, GenerationJobController, GenerationJobStatus, OidcApiConfiguration,
    OidcProviderApiConfiguration, OpenVsCodeApiController, PasskeyApiConfiguration,
    PluginCatalogSnapshot, router,
};
use homekhelper_auth::HostAccessPolicy;
#[cfg(target_os = "linux")]
use homekhelper_backup_source::unix_helper::{
    UnixSocketAppVolumeSnapshotManager, UnixSocketManagedTreeSnapshotManager,
};
use homekhelper_backup_source::{
    AppVolumeRestoreManager, AppVolumeSnapshotManager, ManagedTreeSnapshotManager,
};
use homekhelper_config::Config;
use homekhelper_core::Core;
#[cfg(target_os = "macos")]
use homekhelper_module_apple_container::AppleContainerPlugin;
use homekhelper_module_apps::AppsPlugin;
use homekhelper_module_archive::ArchivePlugin;
use homekhelper_module_audit::AuditPlugin;
use homekhelper_module_backup::BackupPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_backup_removable::BackupRemovablePlugin;
use homekhelper_module_backup_s3::BackupS3Plugin;
use homekhelper_module_backup_sftp::{BackupSftpPlugin, OpenSshSftpAdapter};
#[cfg(target_os = "linux")]
use homekhelper_module_backup_smb::BackupSmbPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_devices::DevicesPlugin;
use homekhelper_module_dns_cloudflare::{CloudflareConfig, CloudflareDnsPlugin};
use homekhelper_module_dns_core::DnsCorePlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_dns_dnsmasq::{DnsmasqPlugin, UnixSocketDnsmasqApplier, dnsmasq_available};
use homekhelper_module_dns_filter::DnsFilterPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_dns_unbound::{UnboundPlugin, UnixSocketUnboundApplier, unbound_available};
use homekhelper_module_docker::DockerPlugin;
use homekhelper_module_docker_hub::DockerHubStorePlugin;
#[cfg(feature = "docker-hub-test-endpoints")]
use homekhelper_module_docker_hub::HttpDockerHubApi;
use homekhelper_module_external_exposure::{
    ExternalExposurePlugin, FIREWALL_PROVIDER_KEY, FIREWALL_PROVIDER_NAMESPACE, FirewallProvider,
    FirewallProviderSelection, NatProvider, ReadOnlyFirewallProvider, ReadOnlyNatProvider,
    UnixSocketFirewallProvider,
};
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
use homekhelper_module_nat_pcp::{PcpConfig, PcpNatProvider};
#[cfg(target_os = "linux")]
use homekhelper_module_network::NetworkPlugin;
use homekhelper_module_nodes::consul_quorum::{
    ConsulMembershipRevision, ConsulPrimaryQuorumProvider, ConsulPrimaryQuorumSettings,
    ConsulQuorumConfig, ConsulQuorumKvClient,
};
use homekhelper_module_nodes::{HttpsNodeTransport, NodesPlugin, PrimaryAuthorityRegistry};
use homekhelper_module_nodes_mesh::NodesMeshPlugin;
use homekhelper_module_nodes_primary_secondary::NodesPrimarySecondaryPlugin;
use homekhelper_module_notifications::NotificationsPlugin;
use homekhelper_module_office_preview::OfficePreviewPlugin;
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
#[cfg(target_os = "linux")]
use homekhelper_module_storage_luks::{StorageLuksPlugin, UnixSocketLuksManager};
#[cfg(target_os = "linux")]
use homekhelper_module_storage_mount::{StorageMountPlugin, UnixSocketStorageMountManager};
use homekhelper_module_sync::SyncPlugin;
use homekhelper_module_system::{
    SystemPlugin, UnixSocketPodmanRuntimeController, UnixSocketPowerController,
    UnixSocketSystemPackageController,
};
use homekhelper_module_tailnet_policy::TailnetPolicyPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_ups::UpsPlugin;
use homekhelper_module_vpn_core::VpnCorePlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_vpn_dns::UnixSocketTailnetLinkDnsApplier;
use homekhelper_module_vpn_dns::VpnDnsPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_wireguard::{UnixSocketWireGuardApplier, WireGuardPlugin};
#[cfg(target_os = "linux")]
use homekhelper_module_zfs::ZfsPlugin;
use homekhelper_oidc::{OidcService, ReqwestOidcHttpClient};
use homekhelper_oidc_provider::OidcProviderService;
use homekhelper_plugin_api::{Plugin, UiContribution, validate_plugin_package_version};
use homekhelper_plugin_runtime::{
    NativePluginAdapter, NativePluginLoader, NativePluginOperationContract, TrustedDigestVerifier,
};
use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
use homekhelper_secrets::{SecretStore, platform_default};
use homekhelper_state::StateStore;
use homekhelper_wasm_runtime::{
    WasmCapabilities, WasmCapability, WasmLimits, WasmPlugin, WasmPluginOptions,
    WasmPluginResourceBinding, WasmRuntime, validate_wasm_resource_bindings,
};
use homekhelper_webauthn::PasskeyService;
use openvscode::{
    ManagedOpenVsCodeWorkspaceStore, OpenVsCodeSessions, UnixSocketOpenVsCodeProvider,
};
use openvscode_gateway::{OpenVsCodeGateway, OpenVsCodeGatewaySessions};
use plugin_builder::PluginBuilderClient;
use sha2::Digest;
use ssh_terminal::SshTerminalService;
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileTypeExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{error, info};

const GENERATION_ROOT: &str = "/var/lib/homekhelper-generations";
const EXTERNAL_PLUGIN_API_VERSION: u32 = 1;
const MINIMAL_PLUGIN_PROFILE: &[&str] = &["system.core", "apps.core", "files.core", "audit.core"];

#[cfg(target_os = "linux")]
fn debian_package_backend_available() -> bool {
    let Ok(release) = fs::read_to_string("/etc/os-release") else {
        return false;
    };
    let id = release
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .map(|value| value.trim().trim_matches('"').trim_matches('\''));
    id == Some("debian")
        && Path::new("/usr/bin/apt-get").is_file()
        && Path::new("/usr/bin/dpkg-query").is_file()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuiltinPluginProfile {
    Minimal,
    Max,
}

impl BuiltinPluginProfile {
    fn from_environment() -> Result<Self> {
        match std::env::var("HOMEKHELPER_PLUGIN_PROFILE")
            .unwrap_or_else(|_| "max".to_owned())
            .as_str()
        {
            "minimal" => Ok(Self::Minimal),
            "max" => Ok(Self::Max),
            other => anyhow::bail!(
                "HOMEKHELPER_PLUGIN_PROFILE must be either `minimal` or `max`, got {other:?}"
            ),
        }
    }

    fn apply(self, core: &Core) {
        if self == Self::Max {
            return;
        }
        core.plugins.set_builtin_plugin_allowlist(
            MINIMAL_PLUGIN_PROFILE
                .iter()
                .map(|plugin_id| (*plugin_id).to_owned()),
        );
        info!("selected minimal built-in plugin profile");
    }
}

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
    /// Retained to parse pre-v3 generations during a local upgrade. It is not a trust anchor.
    #[serde(default)]
    signing_public_key: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct GenerationManifest {
    #[serde(flatten)]
    unsigned: UnsignedGenerationManifest,
    /// Retained to parse pre-v3 generations during a local upgrade. Payload hashes are authoritative.
    #[serde(default)]
    signature: Option<String>,
}

#[derive(serde::Deserialize)]
struct GenerationIdentity {
    id: uuid::Uuid,
}

struct VerifiedGeneration {
    directory: PathBuf,
    manifest: GenerationManifest,
}

fn collect_generation_payload_hashes(
    root: &Path,
    current: &Path,
    payloads: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root)?;
        if relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            anyhow::bail!("unsafe generation payload path")
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            anyhow::bail!("generation payload tree contains a symbolic link")
        }
        if file_type.is_dir() {
            collect_generation_payload_hashes(root, &path, payloads)?;
        } else if file_type.is_file() {
            if relative == Path::new("generation.json") {
                continue;
            }
            let digest = format!("{:x}", sha2::Sha256::digest(fs::read(&path)?));
            if payloads
                .insert(relative.to_string_lossy().into_owned(), digest)
                .is_some()
            {
                anyhow::bail!("generation has a duplicate payload path")
            }
        } else {
            anyhow::bail!("generation contains a non-regular payload")
        }
    }
    Ok(())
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
    source_repository: Option<String>,
    #[serde(default)]
    source_commit: Option<String>,
    #[serde(default)]
    source_manifest_path: Option<String>,
    #[serde(default)]
    source_manifest_sha256: Option<String>,
    #[serde(default)]
    source_payload_path: Option<String>,
    #[serde(default)]
    source_payload_sha256: Option<String>,
    #[serde(default)]
    source_release_tag: Option<String>,
    #[serde(default)]
    source_release_asset: Option<String>,
    #[serde(default)]
    export: Option<String>,
    /// Optional flat WASM operation ABI version. Omitted values preserve the legacy v1 contract.
    #[serde(default)]
    invocation_abi_version: Option<u32>,
    #[serde(default)]
    input_schema: Option<serde_json::Value>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    fuel: Option<u64>,
    #[serde(default)]
    max_memory_bytes: Option<usize>,
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    /// Native operation metadata and resource bindings are part of this generation manifest
    /// manifest. The API resolves these fields before central authorization and only then invokes
    /// a V4 native callback with the bounded decision table.
    #[serde(default)]
    operations: Vec<NativePluginOperationContract>,
    /// Generation-bound resource ACL bindings resolved from WASM operation input before guest dispatch.
    #[serde(default)]
    authorization_requirements: Vec<WasmPluginResourceBinding>,
    /// Optional data-only workspace/page/widget declarations. These are part of the generation
    /// package manifest and are registered only while the package itself is enabled.
    #[serde(default)]
    ui: Vec<UiContribution>,
}

const MAX_EXTERNAL_PLUGIN_MANIFEST_BYTES: u64 = 1024 * 1024;

fn read_external_plugin_manifest(path: &Path) -> Result<ExternalPluginManifest> {
    let metadata = fs::symlink_metadata(path).context("inspect external plugin manifest")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_EXTERNAL_PLUGIN_MANIFEST_BYTES
    {
        anyhow::bail!("external plugin manifest is not a bounded regular file")
    }
    let bytes = fs::read(path).context("read external plugin manifest")?;
    serde_json::from_slice(&bytes).context("parse external plugin manifest")
}

const fn default_external_plugin_api_version() -> u32 {
    EXTERNAL_PLUGIN_API_VERSION
}

const EXTERNAL_PLUGIN_STATE_NAMESPACE: &str = "external-plugin.enabled";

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
    let legacy_v2 = manifest.unsigned.format_version == 2;
    if manifest.unsigned.id != id
        || !matches!(manifest.unsigned.format_version, 2 | 3)
        || manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
    {
        anyhow::bail!("generation manifest is incompatible")
    }
    if legacy_v2 && (manifest.unsigned.signing_public_key.is_none() || manifest.signature.is_none())
    {
        anyhow::bail!("legacy generation is missing its original integrity metadata")
    }
    if !legacy_v2
        && (manifest.unsigned.signing_public_key.is_some() || manifest.signature.is_some())
    {
        anyhow::bail!("v3 generation must not contain signature authority fields")
    }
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
    if manifest.unsigned.payload_sha256.is_empty() {
        anyhow::bail!("generation must contain payload files")
    }
    let mut actual_payloads = BTreeMap::new();
    collect_generation_payload_hashes(&directory, &directory, &mut actual_payloads)?;
    if actual_payloads != manifest.unsigned.payload_sha256 {
        anyhow::bail!("generation payload inventory does not match the hash manifest")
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
            "logging" => WasmCapability::Logging,
            _ => anyhow::bail!("unknown WASM capability {name}"),
        });
    }
    Ok(WasmCapabilities::new(grants))
}

fn generation_plugin_manifest_paths(generation: &VerifiedGeneration) -> Result<Vec<String>> {
    let paths = generation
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
        .collect::<Vec<_>>();
    let mut manifests = BTreeMap::<String, (String, ExternalPluginManifest)>::new();
    for path in paths {
        let manifest = read_external_plugin_manifest(&generation.directory.join(&path))?;
        validate_generation_plugin_manifest(generation, &manifest)?;
        let id = manifest.id.clone();
        if manifests.insert(id.clone(), (path, manifest)).is_some() {
            anyhow::bail!("generation declares duplicate external plugin {id}")
        }
    }
    let mut marks = BTreeMap::<String, u8>::new();
    let mut order = Vec::with_capacity(manifests.len());

    fn visit(
        id: &str,
        manifests: &BTreeMap<String, (String, ExternalPluginManifest)>,
        marks: &mut BTreeMap<String, u8>,
        order: &mut Vec<String>,
    ) -> Result<()> {
        match marks.get(id).copied().unwrap_or_default() {
            2 => return Ok(()),
            1 => anyhow::bail!("external plugin dependency cycle includes {id}"),
            _ => {}
        }
        marks.insert(id.to_owned(), 1);
        let manifest = &manifests[id].1;
        for (dependency, requirement) in &manifest.dependencies {
            let dependency_manifest = &manifests
                .get(dependency)
                .with_context(|| format!("plugin {id} requires missing plugin {dependency}"))?
                .1;
            let requirement = semver::VersionReq::parse(requirement)
                .with_context(|| format!("invalid version requirement for {dependency}"))?;
            let version = semver::Version::parse(&dependency_manifest.version)
                .context("dependency plugin version is invalid")?;
            if !requirement.matches(&version) {
                anyhow::bail!(
                    "plugin {id} requires {dependency} {requirement}, but generation provides {version}"
                )
            }
            visit(dependency, manifests, marks, order)?;
        }
        marks.insert(id.to_owned(), 2);
        order.push(id.to_owned());
        Ok(())
    }

    for id in manifests.keys() {
        visit(id, &manifests, &mut marks, &mut order)?;
    }
    Ok(order
        .into_iter()
        .map(|id| manifests[&id].0.clone())
        .collect())
}

/// Verify that a hash-only plugin-removal artifact is precisely the active immutable generation
/// with only the requested plugin manifest and payload removed.
fn validate_plugin_removal_generation(
    base: &VerifiedGeneration,
    plugin_id: &str,
    expected_generation_id: uuid::Uuid,
    staged_directory: &Path,
) -> Result<()> {
    let mut removed_paths = BTreeSet::new();
    for manifest_path in generation_plugin_manifest_paths(base)? {
        let manifest = read_external_plugin_manifest(&base.directory.join(&manifest_path))?;
        if manifest.id == plugin_id {
            removed_paths.insert(manifest_path);
            removed_paths.insert(manifest.payload.to_string_lossy().into_owned());
        }
    }
    if removed_paths.len() != 2 {
        anyhow::bail!("plugin removal target is not present exactly once in the base generation")
    }

    let manifest_path = staged_directory.join("generation.json");
    let metadata = fs::symlink_metadata(&manifest_path).context("inspect removal generation")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        anyhow::bail!("removal generation manifest is not a bounded regular file")
    }
    let candidate: GenerationManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let base_unsigned = &base.manifest.unsigned;
    if candidate.unsigned.id != expected_generation_id
        || candidate.unsigned.id == base_unsigned.id
        || candidate.unsigned.format_version != base_unsigned.format_version
        || candidate.unsigned.homekhelper_version != base_unsigned.homekhelper_version
        || candidate.unsigned.target_os != base_unsigned.target_os
        || candidate.unsigned.target_arch != base_unsigned.target_arch
        || candidate.unsigned.source_digest != base_unsigned.source_digest
    {
        anyhow::bail!("plugin removal generation does not match the active generation identity")
    }
    let mut expected_payloads = base_unsigned.payload_sha256.clone();
    for path in removed_paths {
        if expected_payloads.remove(&path).is_none() {
            anyhow::bail!("plugin removal target has a payload path absent from the manifest")
        }
    }
    if candidate.unsigned.payload_sha256 != expected_payloads {
        anyhow::bail!("plugin removal changed unrelated generation payloads")
    }
    for (relative, expected) in &candidate.unsigned.payload_sha256 {
        let relative_path = Path::new(relative);
        if relative_path.is_absolute()
            || relative_path
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
        {
            anyhow::bail!("plugin removal generation contains an unsafe payload path")
        }
        let path = staged_directory.join(relative_path);
        let metadata = fs::symlink_metadata(&path).context("inspect removal payload")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            anyhow::bail!("plugin removal payload is not a regular file")
        }
        let actual = format!("{:x}", sha2::Sha256::digest(fs::read(path)?));
        if actual != *expected {
            anyhow::bail!("plugin removal changed an unrelated generation payload")
        }
    }
    Ok(())
}

/// Validate the semantic contract of an install/update response before it is handed to the
/// privileged generation worker. The worker rechecks every payload digest; this check binds a
/// trusted builder response to the operation the administrator actually requested. In particular,
/// a validly authenticated response must not silently
/// omit another active plugin or satisfy a selector with a different package version.
fn validate_plugin_install_generation(
    base: Option<&VerifiedGeneration>,
    plugin_id: &str,
    version_requirement: &str,
    expected_generation_id: uuid::Uuid,
    staged_directory: &Path,
) -> Result<()> {
    if expected_generation_id.is_nil()
        || base.is_some_and(|base| base.manifest.unsigned.id == expected_generation_id)
    {
        anyhow::bail!("plugin install must produce a distinct non-nil generation ID")
    }
    let requirement = semver::VersionReq::parse(version_requirement)
        .context("plugin install version requirement is invalid")?;
    let manifest_path = staged_directory.join("generation.json");
    let metadata = fs::symlink_metadata(&manifest_path).context("inspect install generation")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        anyhow::bail!("install generation manifest is not a bounded regular file")
    }
    let manifest: GenerationManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    if manifest.unsigned.id != expected_generation_id
        || manifest.unsigned.format_version != 3
        || manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
        || manifest.signature.is_some()
        || manifest.unsigned.signing_public_key.is_some()
    {
        anyhow::bail!("install generation identity or target does not match the builder response")
    }

    let mut actual_payloads = BTreeMap::new();
    collect_generation_payload_hashes(staged_directory, staged_directory, &mut actual_payloads)?;
    if actual_payloads != manifest.unsigned.payload_sha256 {
        anyhow::bail!("plugin builder generation bytes do not match its v3 digest inventory")
    }

    // `generation_plugin_manifest_paths` also validates plugin metadata, dependency ranges,
    // payload membership, duplicate IDs, and the permitted WASM declaration surface. Payload-byte
    // verification happens again in homekhelper-buildd, which owns the generation root and is
    // deliberately outside daemon-writable state.
    let candidate = VerifiedGeneration {
        directory: staged_directory.to_path_buf(),
        manifest,
    };
    let candidate_paths = generation_plugin_manifest_paths(&candidate)?;
    let mut candidate_ids = BTreeSet::new();
    let mut existing_ids = BTreeSet::new();
    let mut candidate_plugins = BTreeMap::new();
    let mut selected_version = None;
    if let Some(base) = base {
        for path in generation_plugin_manifest_paths(base)? {
            let plugin = read_external_plugin_manifest(&base.directory.join(path))?;
            existing_ids.insert(plugin.id);
        }
    }
    for path in &candidate_paths {
        let plugin = read_external_plugin_manifest(&candidate.directory.join(path))?;
        if plugin.id == plugin_id {
            selected_version = Some(
                semver::Version::parse(&plugin.version)
                    .context("selected plugin version is invalid")?,
            );
        }
        candidate_plugins.insert(
            plugin.id.clone(),
            (plugin.version.clone(), plugin.dependencies.clone()),
        );
        candidate_ids.insert(plugin.id);
    }
    let dependency_closure = plugin_dependency_closure(plugin_id, &candidate_plugins)?;
    let allowed_plugin_ids = dependency_closure
        .iter()
        .cloned()
        .chain(std::iter::once(plugin_id.to_owned()))
        .collect::<BTreeSet<_>>();
    if candidate_ids
        .iter()
        .any(|id| !existing_ids.contains(id) && !allowed_plugin_ids.contains(id))
    {
        anyhow::bail!("plugin builder added an unrequested plugin to the generation")
    }
    let selected_version =
        selected_version.context("builder generation omitted the requested plugin")?;
    let selected_manifest_path = candidate_paths
        .iter()
        .find(|path| {
            read_external_plugin_manifest(&candidate.directory.join(path))
                .is_ok_and(|manifest| manifest.id == plugin_id)
        })
        .context("requested plugin manifest is missing")?;
    let selected_manifest =
        read_external_plugin_manifest(&candidate.directory.join(selected_manifest_path))?;
    let selected_payload_digest = candidate
        .manifest
        .unsigned
        .payload_sha256
        .get(&selected_manifest.payload.to_string_lossy().into_owned())
        .context("requested plugin payload is absent from the generation hash inventory")?;
    let is_sha256 = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if selected_manifest
        .source_repository
        .as_deref()
        .is_none_or(str::is_empty)
        || selected_manifest
            .source_manifest_path
            .as_deref()
            .is_none_or(str::is_empty)
        || selected_manifest
            .source_payload_path
            .as_deref()
            .is_none_or(str::is_empty)
        || selected_manifest
            .source_commit
            .as_deref()
            .is_none_or(|value| {
                value.len() != 40
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            })
        || selected_manifest
            .source_manifest_sha256
            .as_deref()
            .is_none_or(|value| !is_sha256(value))
        || selected_manifest
            .source_payload_sha256
            .as_deref()
            .is_none_or(|value| !is_sha256(value) || value != selected_payload_digest)
        || selected_manifest
            .source_release_tag
            .as_deref()
            .is_none_or(str::is_empty)
        || selected_manifest
            .source_release_asset
            .as_deref()
            .is_none_or(str::is_empty)
    {
        anyhow::bail!("requested plugin manifest lacks pinned GitHub release provenance")
    }
    if !requirement.matches(&selected_version) {
        anyhow::bail!(
            "builder generation selected plugin version {selected_version}, which does not satisfy {requirement}"
        )
    }

    if let Some(base) = base {
        let mut allowed_changed_paths = BTreeSet::new();
        for path in generation_plugin_manifest_paths(base)? {
            let plugin = read_external_plugin_manifest(&base.directory.join(&path))?;
            if allowed_plugin_ids.contains(&plugin.id) {
                allowed_changed_paths.insert(path);
                allowed_changed_paths.insert(plugin.payload.to_string_lossy().into_owned());
            } else if !candidate_ids.contains(&plugin.id) {
                anyhow::bail!(
                    "builder generation omitted active plugin {} while installing {plugin_id}",
                    plugin.id
                )
            }
        }
        allowed_changed_paths.insert(selected_manifest_path.clone());
        allowed_changed_paths.insert(selected_manifest.payload.to_string_lossy().into_owned());
        for path in &candidate_paths {
            let plugin = read_external_plugin_manifest(&candidate.directory.join(path))?;
            if dependency_closure.contains(&plugin.id) {
                allowed_changed_paths.insert(path.clone());
                allowed_changed_paths.insert(plugin.payload.to_string_lossy().into_owned());
            }
        }
        let base_hashes = &base.manifest.unsigned.payload_sha256;
        let candidate_hashes = &candidate.manifest.unsigned.payload_sha256;
        let all_paths = base_hashes
            .keys()
            .chain(candidate_hashes.keys())
            .collect::<BTreeSet<_>>();
        for path in all_paths {
            if !allowed_changed_paths.contains(path.as_str())
                && base_hashes.get(path) != candidate_hashes.get(path)
            {
                anyhow::bail!("plugin builder changed unrelated generation payload {path}")
            }
        }
    }
    Ok(())
}

fn plugin_dependency_closure(
    plugin_id: &str,
    plugins: &BTreeMap<String, (String, BTreeMap<String, String>)>,
) -> Result<BTreeSet<String>> {
    let mut pending = plugins
        .get(plugin_id)
        .context("requested plugin is missing from dependency resolution")?
        .1
        .iter()
        .map(|(id, requirement)| (id.clone(), requirement.clone()))
        .collect::<Vec<_>>();
    let mut closure = BTreeSet::new();
    while let Some((dependency_id, requirement)) = pending.pop() {
        let (version, dependencies) = plugins
            .get(&dependency_id)
            .with_context(|| format!("plugin dependency {dependency_id} is missing"))?;
        let version = semver::Version::parse(version)
            .with_context(|| format!("plugin dependency {dependency_id} has an invalid version"))?;
        let requirement = semver::VersionReq::parse(&requirement).with_context(|| {
            format!("plugin {plugin_id} has an invalid dependency range for {dependency_id}")
        })?;
        if !requirement.matches(&version) {
            anyhow::bail!("plugin dependency {dependency_id} does not satisfy {requirement}")
        }
        if closure.insert(dependency_id.clone()) {
            pending.extend(
                dependencies
                    .iter()
                    .map(|(id, requirement)| (id.clone(), requirement.clone())),
            );
        }
    }
    Ok(closure)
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
    validate_packaged_plugin_ui(manifest)?;
    Ok(())
}

fn validate_plugin_generation_provenance(
    generation: &VerifiedGeneration,
    manifest: &ExternalPluginManifest,
) -> Result<()> {
    let source_repository = manifest
        .source_repository
        .as_deref()
        .context("generation plugin has no GitHub source repository")?;
    let mut repository_parts = source_repository.split('/');
    let owner = repository_parts.next().unwrap_or_default();
    let repository = repository_parts.next().unwrap_or_default();
    if owner.is_empty()
        || repository.is_empty()
        || repository_parts.next().is_some()
        || ![owner, repository].iter().all(|part| {
            part.len() <= 100
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        anyhow::bail!("generation plugin GitHub repository is invalid")
    }

    let source_commit = manifest
        .source_commit
        .as_deref()
        .context("generation plugin has no pinned GitHub commit")?;
    if source_commit.len() != 40 || !source_commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("generation plugin GitHub commit is invalid")
    }

    let source_manifest_path = manifest
        .source_manifest_path
        .as_deref()
        .context("generation plugin has no source manifest path")?;
    let source_payload_path = manifest
        .source_payload_path
        .as_deref()
        .context("generation plugin has no source payload path")?;
    if source_manifest_path.is_empty() || source_payload_path.is_empty() {
        anyhow::bail!("generation plugin source paths cannot be empty")
    }
    let valid_source_path = |value: &str| {
        value.len() <= 1024
            && !value.starts_with('/')
            && !value.contains('\\')
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_')
            })
            && value
                .split('/')
                .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
    };
    if !valid_source_path(source_manifest_path)
        || !valid_source_path(source_payload_path)
        || source_manifest_path == source_payload_path
    {
        anyhow::bail!("generation plugin GitHub source paths are invalid")
    }

    let is_sha256 = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let source_manifest_digest = manifest
        .source_manifest_sha256
        .as_deref()
        .context("generation plugin has no pinned source manifest digest")?;
    let source_payload_digest = manifest
        .source_payload_sha256
        .as_deref()
        .context("generation plugin has no pinned source payload digest")?;
    if !is_sha256(source_manifest_digest) || !is_sha256(source_payload_digest) {
        anyhow::bail!("generation plugin source digest is invalid")
    }
    let generation_payload_digest = generation
        .manifest
        .unsigned
        .payload_sha256
        .get(&manifest.payload.to_string_lossy().into_owned())
        .context("generation plugin payload is absent from the generation hash inventory")?;
    if source_payload_digest != generation_payload_digest {
        anyhow::bail!("generation plugin payload digest differs from its GitHub release digest")
    }

    let release_tag = manifest
        .source_release_tag
        .as_deref()
        .context("generation plugin has no pinned GitHub release tag")?;
    let release_asset = manifest
        .source_release_asset
        .as_deref()
        .context("generation plugin has no pinned GitHub release asset")?;
    if release_tag.is_empty()
        || release_tag.len() > 128
        || !release_tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || release_asset.is_empty()
        || release_asset.len() > 255
        || release_asset.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
        })
    {
        anyhow::bail!("generation plugin GitHub release identity is invalid")
    }
    Ok(())
}

fn validate_packaged_plugin_ui(manifest: &ExternalPluginManifest) -> Result<()> {
    const MAX_UI_CONTRIBUTIONS: usize = 32;
    const MAX_UI_METADATA_BYTES: usize = 64 * 1024;
    if manifest.ui.len() > MAX_UI_CONTRIBUTIONS
        || serde_json::to_vec(&manifest.ui)?.len() > MAX_UI_METADATA_BYTES
    {
        anyhow::bail!("external plugin UI metadata exceeds its package limits")
    }
    if !manifest.ui.is_empty() && !matches!(&manifest.kind, ExternalPluginKind::Wasm) {
        anyhow::bail!("package-declared UI contributions currently require a WASM plugin")
    }
    for contribution in &manifest.ui {
        match contribution {
            UiContribution::Page { route, title, icon }
                if !valid_plugin_ui_text(route, 256)
                    || !valid_plugin_ui_text(title, 128)
                    || !valid_plugin_ui_text(icon, 64)
                    || !route.starts_with('/')
                    || route.starts_with("//") =>
            {
                anyhow::bail!("external plugin page contribution is invalid")
            }
            UiContribution::WorkspacePage {
                workspace_id,
                workspace_title,
                workspace_icon,
                route,
                title,
                icon,
            } if !portable_plugin_ui_id(workspace_id)
                || !valid_plugin_ui_text(workspace_title, 96)
                || !valid_plugin_ui_text(workspace_icon, 64)
                || !valid_plugin_ui_text(route, 256)
                || !route.starts_with('/')
                || route.starts_with("//")
                || !valid_plugin_ui_text(title, 128)
                || !valid_plugin_ui_text(icon, 64) =>
            {
                anyhow::bail!("external plugin workspace contribution is invalid")
            }
            UiContribution::Widget { id, title, kind }
                if !portable_plugin_ui_id(id)
                    || !valid_plugin_ui_text(title, 128)
                    || !portable_plugin_ui_id(kind) =>
            {
                anyhow::bail!("external plugin widget contribution is invalid")
            }
            _ => {}
        }
    }
    Ok(())
}

fn valid_plugin_ui_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn portable_plugin_ui_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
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
        anyhow::bail!("external plugin payload is not covered by its generation manifest")
    }
    if generation.manifest.unsigned.format_version >= 3 {
        validate_plugin_generation_provenance(generation, manifest)?;
    }
    match manifest.kind {
        ExternalPluginKind::Native => {
            if manifest.export.is_some()
                || manifest.invocation_abi_version.is_some()
                || manifest.input_schema.is_some()
                || !manifest.capabilities.is_empty()
                || manifest.fuel.is_some()
                || manifest.max_memory_bytes.is_some()
                || !manifest.ui.is_empty()
                || !manifest.authorization_requirements.is_empty()
            {
                anyhow::bail!("native plugin manifest contains WASM-only fields")
            }
        }
        ExternalPluginKind::Wasm => {
            if !manifest.operations.is_empty() {
                anyhow::bail!("native operation contracts are not valid for WASM plugins")
            }
            let export = manifest.export.as_deref().unwrap_or_default();
            if export.is_empty() || export.len() > 128 {
                anyhow::bail!("WASM plugin has no valid export")
            }
            if manifest
                .invocation_abi_version
                .is_some_and(|version| !matches!(version, 1..=3))
            {
                anyhow::bail!("WASM invocation ABI version is unsupported")
            }
            if !manifest.authorization_requirements.is_empty()
                && !matches!(manifest.invocation_abi_version.unwrap_or(1), 2 | 3)
            {
                anyhow::bail!(
                    "WASM resource authorization bindings require invocation ABI v2 or v3"
                )
            }
            if let Some(schema) = &manifest.input_schema {
                if !matches!(manifest.invocation_abi_version, Some(2 | 3)) {
                    anyhow::bail!("WASM input schema requires invocation ABI v2 or v3")
                }
                homekhelper_plugin_api::validate_operation_input_schema(schema)?;
            }
            let mut limits = WasmLimits::default();
            if let Some(fuel) = manifest.fuel {
                limits.fuel = fuel;
            }
            if let Some(memory) = manifest.max_memory_bytes {
                limits.max_memory_bytes = memory;
            }
            wasm_capabilities(&manifest.capabilities)?;
            validate_wasm_resource_bindings(&manifest.authorization_requirements)?;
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
    let manifest = read_external_plugin_manifest(&generation.directory.join(manifest_path))?;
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
                anyhow::bail!("native plugin descriptor does not match its generation manifest")
            }
            let plugin = Arc::new(plugin);
            if manifest.operations.is_empty() {
                core.plugins.register_external(plugin).await?;
            } else {
                let adapter = NativePluginAdapter::new(plugin, manifest.operations)?;
                core.plugins.register_external(Arc::new(adapter)).await?;
            }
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
            let module = fs::read(payload)?;
            let options = WasmPluginOptions {
                capabilities: wasm_capabilities(&manifest.capabilities)?,
                invocation_abi_version: manifest.invocation_abi_version.unwrap_or(1),
                limits,
            };
            let plugin = match manifest.input_schema {
                Some(schema) => WasmPlugin::new_with_input_schema(
                    manifest.id,
                    manifest.name,
                    manifest.version,
                    module,
                    export,
                    options,
                    schema,
                )?,
                None => WasmPlugin::new_with_options(
                    manifest.id,
                    manifest.name,
                    manifest.version,
                    module,
                    export,
                    options,
                )?,
            };
            let plugin = plugin
                .with_authorization_requirements(manifest.authorization_requirements)?
                .with_ui_contributions(manifest.ui)?;
            core.plugins.register_external(Arc::new(plugin)).await?;
        }
    }
    Ok(id)
}

async fn register_generation_plugins(
    core: &Arc<Core>,
    generation: &VerifiedGeneration,
) -> Result<()> {
    let mut loaded = std::collections::BTreeSet::new();
    for manifest_path in generation_plugin_manifest_paths(generation)? {
        let manifest = read_external_plugin_manifest(&generation.directory.join(&manifest_path))?;
        validate_generation_plugin_manifest(generation, &manifest)?;
        if external_plugin_is_enabled(core, &manifest.id)? {
            let unavailable = manifest
                .dependencies
                .keys()
                .filter(|dependency| !loaded.contains(*dependency))
                .cloned()
                .collect::<Vec<_>>();
            if !unavailable.is_empty() {
                tracing::warn!(
                    plugin = %manifest.id,
                    dependencies = ?unavailable,
                    "enabled external plugin was not loaded because a dependency is disabled"
                );
                continue;
            }
            register_generation_plugin(core, generation, &manifest_path).await?;
            loaded.insert(manifest.id);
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
    dependencies: BTreeMap<String, String>,
}

impl GenerationPluginController {
    fn new(core: Arc<Core>, generation: Arc<VerifiedGeneration>) -> Result<Self> {
        let mut manifests = BTreeMap::new();
        for path in generation_plugin_manifest_paths(&generation)? {
            let manifest = read_external_plugin_manifest(&generation.directory.join(&path))?;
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
                        dependencies: manifest.dependencies,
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

    async fn load_enabled_dependents(&self) {
        let paths = match generation_plugin_manifest_paths(&self.generation) {
            Ok(paths) => paths,
            Err(error) => {
                tracing::warn!(error = %error, "could not inspect plugin dependencies after enablement");
                return;
            }
        };
        for path in paths {
            let result = async {
                let manifest =
                    read_external_plugin_manifest(&self.generation.directory.join(&path))?;
                if self.core.plugins.get(&manifest.id).is_some()
                    || !external_plugin_is_enabled(&self.core, &manifest.id)?
                    || manifest
                        .dependencies
                        .keys()
                        .any(|dependency| self.core.plugins.get(dependency).is_none())
                {
                    return Ok::<(), anyhow::Error>(());
                }
                register_generation_plugin(&self.core, &self.generation, &path).await?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(plugin_manifest = %path, error = %error, "could not load an enabled dependent plugin");
            }
        }
    }
}

#[async_trait::async_trait]
impl ExternalPluginController for GenerationPluginController {
    fn list(&self) -> Result<Vec<ExternalPluginStatus>> {
        self.manifests
            .iter()
            .map(|(id, entry)| {
                let enabled = external_plugin_is_enabled(&self.core, id)?;
                let loaded = self.core.plugins.get(id).is_some();
                let mut enabled_dependents = Vec::new();
                for (dependent_id, dependent) in &self.manifests {
                    if dependent.dependencies.contains_key(id)
                        && external_plugin_is_enabled(&self.core, dependent_id)?
                    {
                        enabled_dependents.push(dependent_id.clone());
                    }
                }
                let mut dependencies_ready = true;
                for dependency in entry.dependencies.keys() {
                    dependencies_ready &= external_plugin_is_enabled(&self.core, dependency)?
                        && self.core.plugins.get(dependency).is_some();
                }
                Ok(ExternalPluginStatus {
                    id: id.clone(),
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    kind: entry.kind.clone(),
                    enabled,
                    loaded,
                    dependencies: entry.dependencies.keys().cloned().collect(),
                    enabled_dependents,
                    dependencies_ready,
                })
            })
            .collect()
    }

    fn contains(&self, id: &str) -> bool {
        self.manifests.contains_key(id)
    }

    async fn set_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let entry = self
            .manifests
            .get(id)
            .context("not an external generation plugin")?;
        let manifest_path = entry.manifest_path.as_str();
        if enabled {
            for dependency in entry.dependencies.keys() {
                if !external_plugin_is_enabled(&self.core, dependency)? {
                    anyhow::bail!("enable required plugin {dependency} before enabling {id}")
                }
                if self.core.plugins.get(dependency).is_none() {
                    anyhow::bail!(
                        "required plugin {dependency} is marked enabled but is not loaded"
                    )
                }
            }
        } else {
            for (dependent_id, dependent) in &self.manifests {
                if dependent.dependencies.contains_key(id)
                    && external_plugin_is_enabled(&self.core, dependent_id)?
                {
                    anyhow::bail!(
                        "cannot disable {id} while enabled plugin {dependent_id} depends on it"
                    )
                }
            }
        }
        if enabled {
            let was_loaded = self.core.plugins.get(id).is_some();
            if !was_loaded {
                register_generation_plugin(&self.core, &self.generation, manifest_path).await?;
            }
            if let Err(error) = self
                .core
                .state
                .put(EXTERNAL_PLUGIN_STATE_NAMESPACE, id, "enabled")
            {
                if !was_loaded && let Err(rollback_error) = self.core.plugins.unregister(id).await {
                    anyhow::bail!(
                        "could not persist plugin enable state ({error}); also failed to unload the plugin: {rollback_error}"
                    )
                }
                return Err(error).context("could not persist plugin enable state");
            }
            self.load_enabled_dependents().await;
        } else {
            let was_loaded = self.core.plugins.get(id).is_some();
            if was_loaded {
                self.core.plugins.unregister(id).await?;
            }
            if let Err(error) = self
                .core
                .state
                .put(EXTERNAL_PLUGIN_STATE_NAMESPACE, id, "disabled")
            {
                if was_loaded
                    && let Err(rollback_error) =
                        register_generation_plugin(&self.core, &self.generation, manifest_path)
                            .await
                {
                    anyhow::bail!(
                        "could not persist plugin disable state ({error}); also failed to reload the plugin: {rollback_error}"
                    )
                }
                return Err(error).context("could not persist plugin disable state");
            }
        }
        Ok(())
    }

    fn validate_removal(&self, id: &str) -> Result<()> {
        if !self.manifests.contains_key(id) {
            anyhow::bail!("plugin is not present in the active generation")
        }
        if let Some((dependent_id, _)) = self
            .manifests
            .iter()
            .find(|(_, dependent)| dependent.dependencies.contains_key(id))
        {
            anyhow::bail!("plugin {id} is required by installed plugin {dependent_id}")
        }
        Ok(())
    }
}

const GENERATION_JOB_FORMAT_VERSION: u32 = 1;
const MAX_GENERATION_JOB_FILES: usize = 4096;

#[cfg(target_os = "macos")]
fn default_build_results_directory() -> PathBuf {
    PathBuf::from("/Library/Application Support/HomeKhelper/build-results")
}
#[cfg(not(target_os = "macos"))]
fn default_build_results_directory() -> PathBuf {
    PathBuf::from("/var/lib/homekhelper-build-results")
}

#[cfg(unix)]
fn result_file_is_trusted(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (cfg!(test) || metadata.uid() == 0)
        && metadata.mode() & 0o022 == 0
        && metadata.mode() & 0o004 != 0
}

#[cfg(not(unix))]
fn result_file_is_trusted(_: &fs::Metadata) -> bool {
    false
}

#[derive(serde::Deserialize, serde::Serialize)]
struct GenerationJobFile {
    format_version: u32,
    activate: bool,
    #[serde(default)]
    core_release_tag: Option<String>,
    #[serde(default)]
    core_release_prepared: bool,
    #[serde(default)]
    plugin_operation: Option<String>,
    #[serde(default)]
    plugin_id: Option<String>,
    #[serde(default)]
    version_requirement: Option<String>,
    /// Exact generation bound into the trusted builder request for replay-safe retries.
    #[serde(default)]
    builder_base_generation_id: Option<uuid::Uuid>,
    #[serde(default)]
    builder_base_generation_pinned: bool,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    generation_id: Option<uuid::Uuid>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct GenerationJobResultFile {
    job_id: uuid::Uuid,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    generation_id: Option<uuid::Uuid>,
    #[serde(default)]
    message: Option<String>,
}

/// Daemon-side intake for generation jobs. It stores only regular files below the daemon
/// state directory; the privileged worker later copies and verifies them again in root-owned
/// staging before installation.
struct UnixSocketGenerationJobController {
    inbox: PathBuf,
    results: PathBuf,
    socket: PathBuf,
    base_generation_id: Option<uuid::Uuid>,
    base_generation: Option<Arc<VerifiedGeneration>>,
    plugin_builder: Option<PluginBuilderClient>,
    generation_mutation_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    install_locks: tokio::sync::Mutex<
        std::collections::HashMap<uuid::Uuid, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
}

impl UnixSocketGenerationJobController {
    fn new(state_path: &Path, socket: impl Into<PathBuf>) -> Self {
        let state_root = state_path.parent().unwrap_or_else(|| Path::new("."));
        let results = if cfg!(test) {
            state_root.join("build-results-fixture")
        } else {
            std::env::var_os("HOMEKHELPER_BUILD_RESULTS")
                .map(PathBuf::from)
                .unwrap_or_else(default_build_results_directory)
        };
        #[cfg(test)]
        let _ = fs::create_dir_all(&results);
        Self {
            inbox: state_root.join("build-inbox"),
            // This root-owned directory is outside daemon-writable state and generation payloads.
            // The daemon only reads worker receipts; the fixed worker is their sole writer.
            results,
            socket: socket.into(),
            base_generation_id: None,
            base_generation: None,
            plugin_builder: None,
            generation_mutation_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            install_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn with_active_generation(mut self, generation: Arc<VerifiedGeneration>) -> Self {
        self.base_generation_id = Some(generation.manifest.unsigned.id);
        self.base_generation = Some(generation);
        self
    }

    fn with_plugin_builder(mut self, builder: PluginBuilderClient) -> Self {
        self.plugin_builder = Some(builder);
        self
    }

    #[cfg(test)]
    async fn install_lock(&self, id: uuid::Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.install_locks.lock().await;
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&id).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(id, Arc::downgrade(&lock));
        lock
    }

    fn job_path(&self, id: uuid::Uuid) -> PathBuf {
        self.inbox.join(format!("{id}.json"))
    }

    /// Keep the worker inbox private even when the daemon inherits a permissive umask or
    /// encounters a directory created by an older daemon version. The worker independently
    /// enforces this boundary, so any path that creates or consumes inbox data must uphold it.
    fn ensure_private_inbox(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

            match fs::DirBuilder::new().mode(0o700).create(&self.inbox) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error).context("create private generation job inbox"),
            }

            // O_NOFOLLOW and O_DIRECTORY make validation apply to the object we actually
            // chmod, not to a symlink target that could be substituted between metadata calls.
            let directory = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&self.inbox)
                .context("open private generation job inbox without following symlinks")?;
            let metadata = directory.metadata()?;
            // SAFETY: geteuid has no pointer arguments or side effects and is safe to query here.
            let daemon_uid = unsafe { libc::geteuid() };
            if !metadata.is_dir() || metadata.uid() != daemon_uid {
                anyhow::bail!("generation job inbox must be a real directory owned by the daemon")
            }

            if metadata.mode() & 0o7777 != 0o700 {
                directory.set_permissions(fs::Permissions::from_mode(0o700))?;
            }

            let metadata = directory.metadata()?;
            let path_metadata =
                fs::symlink_metadata(&self.inbox).context("recheck generation job inbox path")?;
            if !metadata.is_dir()
                || metadata.uid() != daemon_uid
                || metadata.mode() & 0o7777 != 0o700
                || !path_metadata.is_dir()
                || path_metadata.file_type().is_symlink()
                || path_metadata.dev() != metadata.dev()
                || path_metadata.ino() != metadata.ino()
            {
                anyhow::bail!("generation job inbox must be a private real directory")
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            anyhow::bail!("generation job inbox requires Unix directory permission semantics")
        }
    }

    async fn start_generation_job(&self, id: uuid::Uuid) -> Result<GenerationJobStatus> {
        let job = self.read_job(id)?;
        let current_status = self.status(id, &job);
        if current_status.state == "completed" {
            return Ok(current_status);
        }
        let generation_id = if job.core_release_prepared {
            job.generation_id
                .context("prepared core release job has no candidate generation ID")?
        } else {
            if !self
                .inbox
                .join(id.to_string())
                .join("generation/generation.json")
                .is_file()
            {
                anyhow::bail!("generation artifact is not staged")
            }
            self.staged_generation_id(id)?
        };
        self.update_job(id, "installing", Some(generation_id), None)?;
        if let Err(error) = self.start_worker(id).await {
            self.update_job(
                id,
                "failed",
                Some(generation_id),
                Some(format!("Deployment failed; inspect homekhelper-buildd@{id}.service in the server journal.")),
            )?;
            return Err(error);
        }
        let job = self.update_job(id, "installing", Some(generation_id), None)?;
        Ok(self.status(id, &job))
    }

    fn read_job(&self, id: uuid::Uuid) -> Result<GenerationJobFile> {
        self.ensure_private_inbox()?;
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
        if let Some(result) = self.read_result(id).filter(|result| {
            result.state.as_deref() == Some("failed") || result.generation_id == job.generation_id
        }) {
            let generation_id = result
                .generation_id
                .or(job.generation_id)
                .map(|id| id.to_string());
            if result.state.as_deref() == Some("failed") {
                return GenerationJobStatus {
                    id: id.to_string(),
                    activate: job.activate,
                    core_release_tag: job.core_release_tag.clone(),
                    state: "failed".into(),
                    generation_id,
                    message: result.message.or_else(|| {
                        Some("Deployment failed; inspect the server journal for details.".into())
                    }),
                    plugin_id: job.plugin_id.clone(),
                    version_requirement: job.version_requirement.clone(),
                    plugin_operation: job.plugin_operation.clone(),
                };
            }
            if generation_id.is_some()
                && result
                    .state
                    .as_deref()
                    .is_none_or(|state| state == "completed")
            {
                return GenerationJobStatus {
                    id: id.to_string(),
                    activate: job.activate,
                    core_release_tag: job.core_release_tag.clone(),
                    state: "completed".into(),
                    generation_id,
                    message: None,
                    plugin_id: job.plugin_id.clone(),
                    version_requirement: job.version_requirement.clone(),
                    plugin_operation: job.plugin_operation.clone(),
                };
            }
        }
        let artifact = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        GenerationJobStatus {
            id: id.to_string(),
            activate: job.activate,
            core_release_tag: job.core_release_tag.clone(),
            state: if let Some(state) = &job.state {
                state.clone()
            } else if artifact.is_file() {
                "staged".into()
            } else {
                "draft".into()
            },
            generation_id: job.generation_id.map(|id| id.to_string()),
            message: job.message.clone(),
            plugin_id: job.plugin_id.clone(),
            version_requirement: job.version_requirement.clone(),
            plugin_operation: job
                .plugin_operation
                .clone()
                .or_else(|| job.plugin_id.as_ref().map(|_| "install".into())),
        }
    }

    fn read_result(&self, id: uuid::Uuid) -> Option<GenerationJobResultFile> {
        let path = self.results.join(format!("{id}.json"));
        self.valid_result_directory().ok()?;
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > 4096
            || !result_file_is_trusted(&metadata)
        {
            return None;
        }
        let result: GenerationJobResultFile = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        (result.job_id == id).then_some(result)
    }

    fn valid_result_directory(&self) -> Result<()> {
        let metadata = fs::symlink_metadata(&self.results)
            .context("inspect root-owned generation result directory")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            anyhow::bail!("generation result directory must be a real directory")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (!cfg!(test) && metadata.uid() != 0)
                || metadata.mode() & 0o022 != 0
                || (!cfg!(test) && metadata.mode() & 0o005 != 0o005)
            {
                anyhow::bail!(
                    "generation result directory must be root-owned and not writable by group or others"
                )
            }
        }
        Ok(())
    }

    fn persist_job(&self, id: uuid::Uuid, job: &GenerationJobFile) -> Result<()> {
        self.ensure_private_inbox()?;
        let path = self.job_path(id);
        let temporary = self
            .inbox
            .join(format!(".{id}.{}.tmp", uuid::Uuid::new_v4()));
        let bytes = serde_json::to_vec(job)?;
        let result = (|| -> Result<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temporary)?
            };
            #[cfg(not(unix))]
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
                let metadata = file.metadata()?;
                if !metadata.is_file()
                    // SAFETY: geteuid has no pointer arguments or side effects.
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o7777 != 0o600
                {
                    anyhow::bail!("generation job file must be a private regular file")
                }
            }
            file.sync_all()?;
            fs::rename(&temporary, &path)?;
            fs::File::open(&self.inbox)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    fn update_job(
        &self,
        id: uuid::Uuid,
        state: &str,
        generation_id: Option<uuid::Uuid>,
        message: Option<String>,
    ) -> Result<GenerationJobFile> {
        let mut job = self.read_job(id)?;
        job.state = Some(state.to_owned());
        job.generation_id = generation_id;
        job.message = message;
        self.persist_job(id, &job)?;
        Ok(job)
    }

    fn staged_generation_id(&self, id: uuid::Uuid) -> Result<uuid::Uuid> {
        let manifest = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        let metadata = fs::symlink_metadata(&manifest).context("inspect staged generation")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024
        {
            anyhow::bail!("staged generation manifest is not a bounded regular file")
        }
        let manifest: GenerationIdentity = serde_json::from_slice(&fs::read(manifest)?)?;
        Ok(manifest.id)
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

    async fn refresh_core_release(&self, tag: &str) -> Result<CoreReleaseRefreshResult> {
        let request = serde_json::to_vec(&PrivilegedRequest::RefreshCoreRelease {
            tag: tag.to_owned(),
        })?;
        let socket = self.socket.clone();
        tokio::time::timeout(std::time::Duration::from_secs(115), async move {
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
                anyhow::bail!("core release helper response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::CoreReleaseRefreshed {
                    tag: actual,
                    target,
                } if actual == tag => Ok(CoreReleaseRefreshResult {
                    tag: actual,
                    target,
                    state: "snapshot_refreshed".into(),
                }),
                PrivilegedResponse::Rejected { message } => {
                    anyhow::bail!("core release verification was rejected: {message}")
                }
                _ => anyhow::bail!("core release helper returned unexpected response"),
            }
        })
        .await
        .context("core release verification timed out")?
    }

    async fn prepare_core_release_worker(
        &self,
        job_id: uuid::Uuid,
        tag: &str,
    ) -> Result<uuid::Uuid> {
        let request = serde_json::to_vec(&PrivilegedRequest::PrepareCoreRelease {
            job_id,
            tag: tag.to_owned(),
        })?;
        let socket = self.socket.clone();
        tokio::time::timeout(std::time::Duration::from_secs(9 * 60), async move {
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
                anyhow::bail!("core release preparation response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::CoreReleaseCandidatePrepared {
                    job_id: actual_job,
                    generation_id,
                } if actual_job == job_id => Ok(generation_id),
                PrivilegedResponse::Rejected { message } => {
                    anyhow::bail!("core release preparation was rejected: {message}")
                }
                _ => anyhow::bail!("core release helper returned unexpected response"),
            }
        })
        .await
        .context("core release candidate preparation timed out")?
    }
}

#[async_trait::async_trait]
impl GenerationJobController for UnixSocketGenerationJobController {
    fn list(&self) -> Result<Vec<GenerationJobStatus>> {
        let mut jobs = Vec::new();
        match fs::symlink_metadata(&self.inbox) {
            Ok(_) => self.ensure_private_inbox()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(jobs),
            Err(error) => return Err(error).context("inspect generation job inbox"),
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

    async fn refresh_core_release(&self, tag: &str) -> Result<CoreReleaseRefreshResult> {
        UnixSocketGenerationJobController::refresh_core_release(self, tag).await
    }

    async fn prepare_core_release(
        &self,
        raw_job_id: &str,
        tag: &str,
    ) -> Result<GenerationJobStatus> {
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_job_id).context("invalid core release job ID")?;
        let version = tag.strip_prefix('v').unwrap_or_default();
        if tag.len() > 128 || version.contains('+') || semver::Version::parse(version).is_err() {
            anyhow::bail!("core release tag must be a semantic version without build metadata")
        }
        self.valid_result_directory()?;
        self.ensure_private_inbox()?;
        let mut job = self.read_job(id)?;
        if job.plugin_operation.is_some() {
            anyhow::bail!("core release preparation cannot reuse a plugin generation job")
        }
        if let Some(existing_tag) = job.core_release_tag.as_deref()
            && existing_tag != tag
        {
            anyhow::bail!("core release job is already bound to another tag")
        }
        if job.core_release_prepared {
            return Ok(self.status(id, &job));
        }
        if matches!(job.state.as_deref(), Some("installing" | "completed")) {
            anyhow::bail!("core release job has already entered deployment")
        }

        let job_directory = self.inbox.join(id.to_string());
        match fs::create_dir(&job_directory) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&job_directory, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("create core release job directory"),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::symlink_metadata(&job_directory)?;
            // SAFETY: `geteuid` has no pointer arguments and reads the current process identity.
            let daemon_uid = unsafe { libc::geteuid() };
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != daemon_uid
                || metadata.mode() & 0o7777 != 0o700
            {
                anyhow::bail!("core release job directory must be a private daemon-owned directory")
            }
        }

        job.core_release_tag = Some(tag.to_owned());
        job.state = Some("preparing".into());
        job.message = None;
        self.persist_job(id, &job)?;
        match self.prepare_core_release_worker(id, tag).await {
            Ok(generation_id) => {
                job.core_release_prepared = true;
                job.generation_id = Some(generation_id);
                job.state = Some("staged".into());
                job.message = None;
                self.persist_job(id, &job)?;
                Ok(self.status(id, &job))
            }
            Err(error) => {
                job.state = Some("failed".into());
                job.message = Some(
                    "Core release candidate preparation failed; retry the same job or inspect the server journal.".into(),
                );
                self.persist_job(id, &job)?;
                Err(error)
            }
        }
    }

    fn plugin_builder_configured(&self) -> bool {
        self.plugin_builder.is_some()
    }

    async fn plugin_catalog(&self) -> Result<PluginCatalogSnapshot> {
        self.plugin_builder
            .as_ref()
            .context("verified plugin builder is not configured")?
            .catalog_snapshot()
            .await
    }

    async fn install_plugin(
        &self,
        raw_job_id: &str,
        plugin_id: &str,
        version_requirement: &str,
    ) -> Result<GenerationJobStatus> {
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_job_id).context("invalid plugin installation job ID")?;
        self.valid_result_directory()?;
        self.ensure_private_inbox()?;
        let requirement = semver::VersionReq::parse(version_requirement)
            .context("invalid plugin version requirement")?
            .to_string();
        let base_id = self
            .base_generation_id
            .context("plugin installation requires an active base generation")?;
        let job_path = self.job_path(id);
        let mut job = if job_path.exists() {
            let job = self.read_job(id)?;
            if job.plugin_operation.as_deref() != Some("install")
                || job.plugin_id.as_deref() != Some(plugin_id)
                || job.version_requirement.as_deref() != Some(requirement.as_str())
            {
                anyhow::bail!("job ID is already bound to another plugin operation")
            }
            job
        } else {
            let job = GenerationJobFile {
                format_version: GENERATION_JOB_FORMAT_VERSION,
                activate: true,
                core_release_tag: None,
                core_release_prepared: false,
                plugin_operation: Some("install".into()),
                plugin_id: Some(plugin_id.to_owned()),
                version_requirement: Some(requirement.clone()),
                builder_base_generation_id: Some(base_id),
                builder_base_generation_pinned: true,
                state: Some("building".into()),
                generation_id: None,
                message: None,
            };
            self.persist_job(id, &job)?;
            job
        };
        if job.builder_base_generation_id != Some(base_id) {
            anyhow::bail!("plugin install job is bound to a stale base generation")
        }
        let current_status = self.status(id, &job);
        if matches!(current_status.state.as_str(), "completed" | "installing") {
            return Ok(current_status);
        }
        let builder = self
            .plugin_builder
            .as_ref()
            .context("verified local plugin builder is not configured")?;
        let staged = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        if !staged.is_file() {
            job.state = Some("building".into());
            job.message = None;
            self.persist_job(id, &job)?;
            let base_generation = self
                .base_generation
                .as_deref()
                .context("active base generation is unavailable")?;
            if base_generation.manifest.unsigned.id != base_id {
                anyhow::bail!("active base generation differs from the plugin install request")
            }
            let (generation_id, files) = match builder
                .install(
                    plugin_id,
                    &requirement,
                    Some(base_id),
                    Some(&base_generation.directory),
                    id,
                )
                .await
            {
                Ok(result) => result,
                Err(error) => {
                    self.update_job(
                        id,
                        "failed",
                        None,
                        Some("GitHub-verified plugin build failed; retry the job or inspect the server log.".into()),
                    )?;
                    return Err(error);
                }
            };
            if job
                .generation_id
                .is_some_and(|previous| previous != generation_id)
            {
                anyhow::bail!("retry returned a different generation for the same plugin job")
            }
            job.generation_id = Some(generation_id);
            job.state = Some("staging".into());
            self.persist_job(id, &job)?;
            self.stage(raw_job_id, files).await?;
        }
        let generation_id = self.staged_generation_id(id)?;
        if job
            .generation_id
            .is_some_and(|expected| expected != generation_id)
        {
            anyhow::bail!("staged plugin generation differs from its builder response")
        }
        job.generation_id = Some(generation_id);
        let staged_directory = self.inbox.join(id.to_string()).join("generation");
        validate_plugin_install_generation(
            self.base_generation.as_deref(),
            plugin_id,
            &requirement,
            generation_id,
            &staged_directory,
        )
        .context("verify plugin candidate preserves the base and requested plugin")?;
        job.state = Some("staged".into());
        self.persist_job(id, &job)?;
        self.start_generation_job(id).await
    }

    async fn remove_plugin(
        &self,
        raw_job_id: &str,
        plugin_id: &str,
    ) -> Result<GenerationJobStatus> {
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_job_id).context("invalid plugin removal job ID")?;
        self.valid_result_directory()?;
        self.ensure_private_inbox()?;
        let base_id = self
            .base_generation_id
            .context("plugin removal requires an active base generation")?;
        let job_path = self.job_path(id);
        let mut job = if job_path.exists() {
            let job = self.read_job(id)?;
            if job.plugin_operation.as_deref() != Some("remove")
                || job.plugin_id.as_deref() != Some(plugin_id)
            {
                anyhow::bail!("job ID is already bound to another plugin operation")
            }
            job
        } else {
            let job = GenerationJobFile {
                format_version: GENERATION_JOB_FORMAT_VERSION,
                activate: true,
                core_release_tag: None,
                core_release_prepared: false,
                plugin_operation: Some("remove".into()),
                plugin_id: Some(plugin_id.to_owned()),
                version_requirement: None,
                builder_base_generation_id: Some(base_id),
                builder_base_generation_pinned: true,
                state: Some("building".into()),
                generation_id: None,
                message: None,
            };
            self.persist_job(id, &job)?;
            job
        };
        if job.builder_base_generation_id != Some(base_id) {
            anyhow::bail!("plugin removal job is bound to a stale base generation")
        }
        let current_status = self.status(id, &job);
        if matches!(current_status.state.as_str(), "completed" | "installing") {
            return Ok(current_status);
        }
        let builder = self
            .plugin_builder
            .as_ref()
            .context("verified local plugin builder is not configured")?;
        let staged = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        if !staged.is_file() {
            job.state = Some("building".into());
            job.message = None;
            self.persist_job(id, &job)?;
            let (generation_id, files) = builder.remove(plugin_id, base_id, id).await?;
            if job
                .generation_id
                .is_some_and(|previous| previous != generation_id)
            {
                anyhow::bail!("retry returned a different generation for the same removal job")
            }
            job.generation_id = Some(generation_id);
            job.state = Some("staging".into());
            self.persist_job(id, &job)?;
            self.stage(raw_job_id, files).await?;
        }
        let generation_id = self.staged_generation_id(id)?;
        if job
            .generation_id
            .is_some_and(|expected| expected != generation_id)
        {
            anyhow::bail!("staged removal generation differs from its builder response")
        }
        job.generation_id = Some(generation_id);
        let staged_directory = self.inbox.join(id.to_string()).join("generation");
        validate_plugin_removal_generation(
            self.base_generation
                .as_deref()
                .context("active base generation is unavailable")?,
            plugin_id,
            generation_id,
            &staged_directory,
        )?;
        job.state = Some("staged".into());
        self.persist_job(id, &job)?;
        self.start_generation_job(id).await
    }

    async fn create(&self, activate: bool) -> Result<GenerationJobStatus> {
        self.ensure_private_inbox()?;
        self.valid_result_directory()?;
        let id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate,
            core_release_tag: None,
            core_release_prepared: false,
            plugin_operation: None,
            plugin_id: None,
            version_requirement: None,
            builder_base_generation_id: None,
            builder_base_generation_pinned: false,
            state: None,
            generation_id: None,
            message: None,
        };
        self.persist_job(id, &job)?;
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
                if !paths.insert(file.path.clone()) {
                    anyhow::bail!("generation artifact contains a duplicate path")
                }
                let parent = destination
                    .parent()
                    .context("generation artifact has no parent")?;
                fs::create_dir_all(parent)?;
                write_staged_generation_artifact(&destination, &file.path, &file.contents)?;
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
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_id).context("invalid generation job id")?;
        self.start_generation_job(id).await
    }
}

/// Generation manifests bind file paths and contents by SHA-256, not host filesystem metadata. Apply a
/// narrow, deterministic permission policy while staging: only the fixed runtime daemon entry
/// may be executable; every other payload is regular data. This preserves the daemon execute bit
/// through the builder's JSON/base64 transport without allowing arbitrary plugin payloads to
/// become host executables.
#[cfg(unix)]
fn write_staged_generation_artifact(
    destination: &Path,
    relative_path: &str,
    contents: &[u8],
) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mode = if relative_path == "bin/homekhelperd" {
        0o755
    } else {
        0o644
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(destination)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::set_permissions(destination, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn write_staged_generation_artifact(
    _destination: &Path,
    _relative_path: &str,
    _contents: &[u8],
) -> Result<()> {
    anyhow::bail!("generation staging requires Unix file permissions")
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

fn optional_utf8_environment(name: &str) -> Result<Option<String>> {
    std::env::var_os(name)
        .map(|value| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{name} must be valid UTF-8"))
        })
        .transpose()
}

const MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
fn read_consul_membership_anchor(path: &Path) -> Result<ConsulMembershipRevision> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open Consul membership trust anchor {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES {
        anyhow::bail!("Consul membership trust anchor must be a bounded regular file")
    }
    // SAFETY: geteuid has no preconditions and only reads the process credentials.
    let daemon_uid = unsafe { libc::geteuid() };
    if metadata.uid() != 0 && metadata.uid() != daemon_uid {
        anyhow::bail!("Consul membership trust anchor must be owned by root or the daemon user")
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        anyhow::bail!("Consul membership trust anchor cannot be group or world writable")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES {
        anyhow::bail!("Consul membership trust anchor exceeds its size limit")
    }
    serde_json::from_slice(&bytes).context("decode signed Consul membership trust anchor")
}

#[cfg(not(unix))]
fn read_consul_membership_anchor(path: &Path) -> Result<ConsulMembershipRevision> {
    use std::io::Read;

    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES
    {
        anyhow::bail!("Consul membership trust anchor must be a bounded regular file")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    fs::File::open(path)?
        .take(MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES {
        anyhow::bail!("Consul membership trust anchor exceeds its size limit")
    }
    serde_json::from_slice(&bytes).context("decode signed Consul membership trust anchor")
}

fn decode_consul_public_key(value: &str) -> Result<VerifyingKey> {
    if value.len() != 64 || !value.is_ascii() {
        anyhow::bail!("Consul authority public key must be 32-byte hexadecimal")
    }
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .context("decode Consul authority public key")?;
    }
    VerifyingKey::from_bytes(&bytes).context("parse Consul authority public key")
}

fn cloudflare_dns_configuration_from_environment() -> Result<Option<CloudflareConfig>> {
    let zone_id = optional_utf8_environment("HOMEKHELPER_DNS_CLOUDFLARE_ZONE_ID")?;
    let zone_name = optional_utf8_environment("HOMEKHELPER_DNS_CLOUDFLARE_ZONE_NAME")?;
    let token_secret_key = optional_utf8_environment("HOMEKHELPER_DNS_CLOUDFLARE_TOKEN_KEY")?;
    match (zone_id, zone_name, token_secret_key) {
        (None, None, None) => Ok(None),
        (Some(zone_id), Some(zone_name), Some(token_secret_key)) => Ok(Some(CloudflareConfig {
            zone_id,
            zone_name,
            token_secret_key,
        })),
        _ => anyhow::bail!(
            "Cloudflare DNS requires HOMEKHELPER_DNS_CLOUDFLARE_ZONE_ID, HOMEKHELPER_DNS_CLOUDFLARE_ZONE_NAME, and HOMEKHELPER_DNS_CLOUDFLARE_TOKEN_KEY together"
        ),
    }
}

fn external_firewall_provider_from_environment() -> Result<Option<&'static str>> {
    match std::env::var("HOMEKHELPER_EXTERNAL_FIREWALL") {
        Ok(provider) if provider == "iptables" => Ok(Some("iptables")),
        Ok(provider) if provider == "nftables" => Ok(Some("nftables")),
        Ok(_) => {
            anyhow::bail!("HOMEKHELPER_EXTERNAL_FIREWALL supports only `iptables` or `nftables`")
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).context("read external firewall provider setting"),
    }
}

fn external_nat_provider_from_environment(
    state: StateStore,
) -> Result<(Arc<dyn NatProvider>, bool)> {
    match std::env::var("HOMEKHELPER_EXTERNAL_NAT") {
        Ok(provider) if provider == "pcp" => {
            #[cfg(target_os = "linux")]
            {
                let config = PcpConfig::from_environment()?;
                Ok((Arc::new(PcpNatProvider::new(config, state)), true))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = state;
                anyhow::bail!("the PCP router NAT provider is currently available only on Linux")
            }
        }
        Ok(_) => anyhow::bail!(
            "HOMEKHELPER_EXTERNAL_NAT supports only the explicit value `pcp`; omit it for manual router configuration"
        ),
        Err(std::env::VarError::NotPresent) => Ok((Arc::new(ReadOnlyNatProvider), false)),
        Err(error) => Err(error).context("read external NAT provider setting"),
    }
}

fn external_public_dns_provider_from_environment() -> Result<Option<String>> {
    match std::env::var("HOMEKHELPER_EXTERNAL_DNS_PROVIDER") {
        Ok(provider)
            if provider.starts_with("dns.")
                && provider.len() <= 96
                && provider.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                }) =>
        {
            Ok(Some(provider))
        }
        Ok(_) => anyhow::bail!(
            "HOMEKHELPER_EXTERNAL_DNS_PROVIDER must name an explicitly installed dns.* provider"
        ),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).context("read external public DNS provider setting"),
    }
}

fn docker_hub_store_should_register(
    docker_runtime_available: bool,
    podman_runtime_available: bool,
) -> bool {
    docker_runtime_available || podman_runtime_available
}

fn docker_hub_store_from_environment() -> Result<DockerHubStorePlugin> {
    #[cfg(feature = "docker-hub-test-endpoints")]
    if let Some(base) = std::env::var_os("HOMEKHELPER_DOCKER_HUB_TEST_BASE_URL") {
        let base = base
            .into_string()
            .map_err(|_| anyhow::anyhow!("Docker Hub test endpoint is not valid UTF-8"))?;
        let base = url::Url::parse(&base).context("parse Docker Hub test endpoint")?;
        return Ok(DockerHubStorePlugin::new(
            HttpDockerHubApi::with_loopback_test_base(base)?,
        ));
    }

    #[cfg(not(feature = "docker-hub-test-endpoints"))]
    if std::env::var_os("HOMEKHELPER_DOCKER_HUB_TEST_BASE_URL").is_some() {
        anyhow::bail!(
            "HOMEKHELPER_DOCKER_HUB_TEST_BASE_URL requires a daemon built with docker-hub-test-endpoints"
        );
    }

    Ok(DockerHubStorePlugin::default())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .with_max_level(tracing::Level::INFO)
        .init();
    let config = Config::from_environment()?;
    let plugin_profile = BuiltinPluginProfile::from_environment()?;
    let host_access_policy = HostAccessPolicy::from_environment()?;
    let managed_files_root = managed_files_root(&config.state_path);
    let generation = verified_current_generation(
        &std::env::var_os("HOMEKHELPER_GENERATION_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(GENERATION_ROOT)),
    )?;
    let state_store = StateStore::open(&config.state_path)?;
    let core = Arc::new(Core::new(state_store.clone()));
    plugin_profile.apply(&core);
    scheduler_dispatch::recover_abandoned(&core)?;
    let external_plugins = match generation {
        Some(generation) => Some(Arc::new(GenerationPluginController::new(
            Arc::clone(&core),
            Arc::new(generation),
        )?)),
        None => None,
    };
    let mut system_plugin = if config.power_runtime {
        SystemPlugin::with_power_controller(
            core.platform.clone(),
            Arc::new(UnixSocketPowerController::new(
                config
                    .privileged_socket
                    .as_ref()
                    .expect("validated power socket"),
            )),
        )
    } else {
        SystemPlugin::new(core.platform.clone())
    };
    #[cfg(target_os = "linux")]
    if let Some(helper_socket) = config.privileged_socket.as_ref() {
        system_plugin =
            system_plugin.with_podman_controller(Arc::new(UnixSocketPodmanRuntimeController::new(
                helper_socket,
                config.podman_runtime,
                PodmanPlugin::is_available(),
            )));
        if debian_package_backend_available() {
            system_plugin = system_plugin.with_package_controller(Arc::new(
                UnixSocketSystemPackageController::new(helper_socket),
            ));
        }
    }
    let system_plugin: Arc<dyn Plugin> = Arc::new(system_plugin);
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
        .register(Arc::new(OfficePreviewPlugin::new(&managed_files_root)))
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
    let cloudflare_config = cloudflare_dns_configuration_from_environment()?;
    let secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
    core.plugins
        .register(Arc::new(CloudflareDnsPlugin::new_with_initial_config(
            cloudflare_config,
            secrets,
        )?))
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
    let (nat_provider, nat_enabled) = external_nat_provider_from_environment(state_store.clone())?;
    let integration_nat_provider = nat_provider.clone();
    let public_dns_provider = external_public_dns_provider_from_environment()?;
    let external_firewall_provider = external_firewall_provider_from_environment()?;
    let firewall_selection = if let Some(provider) = external_firewall_provider {
        Some(FirewallProviderSelection::parse(provider)?)
    } else {
        state_store
            .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)?
            .map(|provider| FirewallProviderSelection::parse(&provider))
            .transpose()?
    };
    let firewall_provider: Arc<dyn FirewallProvider> = {
        #[cfg(target_os = "linux")]
        {
            if let Some(socket) = config.privileged_socket.clone() {
                Arc::new(UnixSocketFirewallProvider::new_configurable(
                    socket,
                    firewall_selection,
                    external_firewall_provider.is_some(),
                ))
            } else {
                if external_firewall_provider.is_some() {
                    return Err(anyhow::anyhow!(
                        "external firewall provider requires the privileged helper socket"
                    ));
                }
                if firewall_selection.is_some() {
                    tracing::warn!(
                        "saved external firewall provider is unavailable without the privileged helper socket"
                    );
                }
                Arc::new(ReadOnlyFirewallProvider)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if external_firewall_provider.is_some() {
                anyhow::bail!("external host firewall providers are available only on Linux")
            }
            Arc::new(ReadOnlyFirewallProvider)
        }
    };
    let external_exposure =
        ExternalExposurePlugin::with_firewall(nat_provider, firewall_provider.clone());
    core.plugins
        .register(Arc::new(external_exposure.with_integration(Arc::new(
            CoreExternalExposureIntegration::with_public_dns_provider(
                core.clone(),
                integration_nat_provider,
                firewall_provider,
                nat_enabled,
                public_dns_provider,
            ),
        ))))
        .await?;
    core.plugins.register(Arc::new(VpnCorePlugin)).await?;
    let vpn_dns_secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let vpn_dns_secrets: Arc<dyn SecretStore> = Arc::from(platform_default(vpn_dns_secrets_root));
    #[cfg(target_os = "linux")]
    let vpn_dns = if let Some(socket) = config.privileged_socket.as_ref() {
        VpnDnsPlugin::with_secret_store_and_tailnet_link_applier(
            vpn_dns_secrets,
            Arc::new(UnixSocketTailnetLinkDnsApplier::new(socket)),
        )
    } else {
        VpnDnsPlugin::with_secret_store(vpn_dns_secrets)
    };
    #[cfg(not(target_os = "linux"))]
    let vpn_dns = VpnDnsPlugin::with_secret_store(vpn_dns_secrets);
    core.plugins.register(Arc::new(vpn_dns)).await?;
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
        let primary_authority = Arc::new(PrimaryAuthorityRegistry::default());
        primary_authority.install_policy_guard(core.policy.as_ref())?;
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let nodes_secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        register_configured_consul_observer(
            &config,
            core.state.clone(),
            Arc::clone(&nodes_secrets),
            &primary_authority,
        )?;
        core.plugins
            .register(Arc::new(
                NodesPlugin::with_secret_store_and_transport(
                    nodes_secrets,
                    Arc::new(HttpsNodeTransport::new_with_custom_ca(
                        config.nodes_transport_ca_certificate.as_deref(),
                    )?),
                )
                .with_primary_authority_registry(Arc::clone(&primary_authority)),
            ))
            .await?;
        core.plugins
            .register(Arc::new(NodesMeshPlugin::default()))
            .await?;
        core.plugins
            .register(Arc::new(
                NodesPrimarySecondaryPlugin::with_authority_registry(primary_authority),
            ))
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
    #[cfg(target_os = "linux")]
    let app_volume_snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>> = if config
        .backup_app_volume_snapshots
    {
        use std::os::unix::fs::FileTypeExt;
        match config.privileged_socket.as_ref() {
            Some(socket)
                if std::fs::symlink_metadata(socket)
                    .is_ok_and(|metadata| metadata.file_type().is_socket()) =>
            {
                Some(Arc::new(UnixSocketAppVolumeSnapshotManager::new(
                    socket.clone(),
                )))
            }
            _ => {
                tracing::warn!(
                    "app-volume backups are disabled because the configured privileged helper socket is unavailable"
                );
                None
            }
        }
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let managed_tree_snapshot_manager: Option<Arc<dyn ManagedTreeSnapshotManager>> =
        match config.privileged_socket.as_ref() {
            Some(socket)
                if managed_data_root == std::path::Path::new("/var/lib/homekhelper/data")
                    && managed_files_root == std::path::Path::new("/var/lib/homekhelper/files")
                    && std::fs::symlink_metadata(socket)
                        .is_ok_and(|metadata| metadata.file_type().is_socket()) =>
            {
                Some(Arc::new(UnixSocketManagedTreeSnapshotManager::new(
                    socket.clone(),
                )))
            }
            _ => None,
        };
    #[cfg(not(target_os = "linux"))]
    let managed_tree_snapshot_manager: Option<Arc<dyn ManagedTreeSnapshotManager>> = None;
    #[cfg(not(target_os = "linux"))]
    let app_volume_snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>> = None;

    #[cfg(target_os = "linux")]
    let app_volume_restore_manager: Option<Arc<dyn AppVolumeRestoreManager>> =
        if config.backup_app_volume_snapshots {
            use std::os::unix::fs::FileTypeExt;
            match config.privileged_socket.as_ref() {
                Some(socket)
                    if std::fs::symlink_metadata(socket)
                        .is_ok_and(|metadata| metadata.file_type().is_socket()) =>
                {
                    Some(Arc::new(UnixSocketAppVolumeSnapshotManager::new(
                        socket.clone(),
                    )))
                }
                _ => None,
            }
        } else {
            None
        };
    #[cfg(not(target_os = "linux"))]
    let app_volume_restore_manager: Option<Arc<dyn AppVolumeRestoreManager>> = None;

    let mut backup = BackupPlugin::new(&managed_data_root, &backup_data_root)
        .with_files_root(&managed_files_root);
    if let Some(manager) = managed_tree_snapshot_manager {
        backup = backup.with_tree_snapshot_manager(manager);
    }
    if let Some(manager) = app_volume_snapshot_manager.clone() {
        backup = backup.with_snapshot_manager(manager);
    }
    if let Some(manager) = app_volume_restore_manager {
        backup = backup.with_restore_manager(manager);
    }
    core.plugins.register(Arc::new(backup)).await?;
    let sftp_secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let sftp: Arc<dyn Plugin> = match OpenSshSftpAdapter::system() {
        Some(adapter) => {
            let mut plugin = BackupSftpPlugin::with_secret_store_and_adapter(
                &managed_data_root,
                Arc::from(platform_default(sftp_secrets_root)),
                Arc::new(adapter),
            )
            .with_files_root(&managed_files_root);
            if let Some(manager) = app_volume_snapshot_manager.clone() {
                plugin = plugin.with_snapshot_manager(manager);
            }
            Arc::new(plugin)
        }
        None => {
            tracing::warn!(
                "OpenSSH SFTP tools are unavailable; backup.sftp transfers will fail closed"
            );
            Arc::new(BackupSftpPlugin::default())
        }
    };
    core.plugins.register(sftp).await?;
    let s3_secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let s3_ca_certificate =
        std::env::var_os("HOMEKHELPER_S3_CA_CERTIFICATE").map(std::path::PathBuf::from);
    let mut s3 = BackupS3Plugin::with_secret_store_and_ca(
        &managed_data_root,
        Arc::from(platform_default(s3_secrets_root)),
        s3_ca_certificate.as_deref(),
    )?
    .with_files_root(&managed_files_root);
    if let Some(manager) = app_volume_snapshot_manager.clone() {
        s3 = s3.with_snapshot_manager(manager);
    }
    core.plugins.register(Arc::new(s3)).await?;
    #[cfg(target_os = "linux")]
    {
        let mut smb =
            BackupSmbPlugin::new(&managed_data_root, managed_data_root.join("smb-mounts"))
                .with_files_root(&managed_files_root);
        if let Some(manager) = app_volume_snapshot_manager.clone() {
            smb = smb.with_snapshot_manager(manager);
        }
        core.plugins.register(Arc::new(smb)).await?;
    }
    #[cfg(target_os = "linux")]
    {
        let mut removable =
            BackupRemovablePlugin::new(&managed_data_root, "/mnt/homekhelper/storage")
                .with_files_root(&managed_files_root);
        if let Some(manager) = app_volume_snapshot_manager.clone() {
            removable = removable.with_snapshot_manager(manager);
        }
        core.plugins.register(Arc::new(removable)).await?;
    }
    core.plugins
        .register(Arc::new(SyncPlugin::new(
            &managed_data_root,
            &sync_data_root,
        )))
        .await?;
    core.plugins
        .register(Arc::new(StoragePlugin::with_helper_socket(
            config.privileged_socket.clone(),
        )))
        .await?;
    #[cfg(target_os = "linux")]
    if let Some(socket) = config.privileged_socket.as_ref() {
        core.plugins
            .register(Arc::new(StorageMountPlugin::new(Arc::new(
                UnixSocketStorageMountManager::new(socket.clone()),
            ))))
            .await?;
    }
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
    if config.storage_luks_runtime {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        core.plugins
            .register(Arc::new(StorageLuksPlugin::new(
                secrets,
                Arc::new(UnixSocketLuksManager::new(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated LUKS helper socket"),
                )),
            )))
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
    core.plugins
        .register(Arc::new(RaidPlugin::new(config.privileged_socket.clone())))
        .await?;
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
    let docker_runtime_available = config.docker_runtime && DockerPlugin::is_available();
    if config.docker_runtime {
        if docker_runtime_available {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            core.plugins
                .register(Arc::new(DockerPlugin::with_secret_store(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated Docker socket"),
                    Arc::from(platform_default(secrets_root)),
                )))
                .await?;
        } else {
            tracing::warn!("Docker runtime was requested but /usr/bin/docker is unavailable");
        }
    }
    let podman_runtime_available = config.podman_runtime && PodmanPlugin::is_available();
    if config.podman_runtime {
        if podman_runtime_available {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            core.plugins
                .register(Arc::new(PodmanPlugin::with_secret_store(
                    config.privileged_socket.clone().unwrap_or_default(),
                    Arc::from(platform_default(secrets_root)),
                )))
                .await?;
        } else {
            tracing::warn!(
                "Podman runtime was requested but its reviewed executable is unavailable"
            );
        }
    }
    if docker_hub_store_should_register(docker_runtime_available, podman_runtime_available) {
        core.plugins
            .register(Arc::new(docker_hub_store_from_environment()?))
            .await?;
    }
    #[cfg(target_os = "macos")]
    if config.apple_container_runtime {
        if AppleContainerPlugin::is_available() {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            core.plugins
                .register(Arc::new(
                    AppleContainerPlugin::with_apfs_helper(config.privileged_socket.clone())
                        .with_secret_store(Arc::from(platform_default(secrets_root))),
                ))
                .await?;
        } else {
            tracing::warn!(
                "Apple Container runtime was requested but /usr/local/bin/container is unavailable"
            );
        }
    }
    if config.tailnet_policy {
        let mut tailnet = config
            .tailnet_status_command
            .as_ref()
            .map(|path| TailnetPolicyPlugin::with_status_command(path.clone()))
            .unwrap_or_default();
        if (docker_runtime_available || podman_runtime_available)
            && let Some(socket) = config.privileged_socket.clone()
        {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            tailnet = tailnet.with_container_provisioning(
                socket,
                Arc::from(platform_default(secrets_root)),
                Arc::new(homekhelper_module_docker_hub::HttpDockerHubApi::new()?),
            );
        }
        let tailnet = Arc::new(tailnet);
        core.policy.register(tailnet.clone());
        core.plugins.register(tailnet).await?;
    }
    // Load independently installed community plugins after built-in registrations. The profile
    // allowlist does not apply to their separately validated generation packages.
    if let Some(controller) = external_plugins.as_ref() {
        register_generation_plugins(&core, &controller.generation).await?;
    }

    let active_generation = external_plugins
        .as_ref()
        .map(|controller| Arc::clone(&controller.generation));
    // Remote plugin builds stay disabled until generated artifacts can be independently verified.
    let openvscode_sessions = if config.openvscode_runtime {
        let settings = config
            .openvscode
            .as_ref()
            .expect("validated OpenVSCode settings");
        let helper_socket = config
            .privileged_socket
            .as_ref()
            .expect("validated OpenVSCode helper socket");
        let runtime = if config.podman_runtime {
            ContainerRuntime::Podman
        } else {
            ContainerRuntime::Docker
        };
        let workspaces = Arc::new(ManagedOpenVsCodeWorkspaceStore::new(
            managed_files_root.clone(),
        ));
        let provider = Arc::new(UnixSocketOpenVsCodeProvider::for_workspace_store(
            helper_socket,
            runtime,
            &workspaces,
        ));
        Some(Arc::new(OpenVsCodeSessions::new(
            provider,
            workspaces,
            settings.image.clone(),
            settings.origin_suffix.clone(),
            settings.public_port,
        )?))
    } else {
        None
    };
    let mut api_state = ApiState::new(
        Arc::clone(&core),
        config.dev_bootstrap_auth,
        config.external_tls,
    )
    .with_trusted_proxy_ips(config.trusted_proxy_ips.clone())
    .with_host_access_policy(host_access_policy)
    .with_persisted_host_access_policy()?;
    if let Some(sessions) = openvscode_sessions.as_ref() {
        let controller: Arc<dyn OpenVsCodeApiController> = sessions.clone();
        api_state = api_state.with_openvscode(controller);
    }
    #[cfg(target_os = "linux")]
    {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let ssh_secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        if let Some(controller) = SshTerminalService::new(state_store.clone(), ssh_secrets) {
            api_state = api_state.with_ssh_terminal(Arc::new(controller));
        }
    }
    if let Some(controller) = external_plugins {
        api_state = api_state.with_external_plugins(controller);
    }
    if config.nodes_enabled {
        api_state = api_state.with_application_proxy(Arc::new(NodeApplicationProxy::new(
            Arc::clone(&core),
            config.nodes_transport_ca_certificate.as_deref(),
        )?));
    }
    let plugin_builder = match (
        config.plugin_builder_url.as_deref(),
        config.plugin_builder_catalog_url.as_deref(),
        config.plugin_builder_token_file.as_deref(),
    ) {
        (Some(endpoint), Some(catalog_url), Some(token_file)) => Some(PluginBuilderClient::new(
            endpoint,
            catalog_url,
            token_file,
            config.plugin_builder_ca_certificate.as_deref(),
        )?),
        _ => None,
    };
    if let Some(helper_socket) = config.privileged_socket.as_ref() {
        let mut controller =
            UnixSocketGenerationJobController::new(&config.state_path, helper_socket);
        if let Some(builder) = plugin_builder {
            controller = controller.with_plugin_builder(builder);
        }
        if let Some(generation) = active_generation {
            controller = controller.with_active_generation(generation);
        }
        api_state = api_state.with_generation_jobs(Arc::new(controller));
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
    let gateway = if let (Some(sessions), Some(settings)) =
        (openvscode_sessions.as_ref(), config.openvscode.as_ref())
    {
        let gateway_sessions: Arc<dyn OpenVsCodeGatewaySessions> = sessions.clone();
        let gateway = OpenVsCodeGateway::new(
            settings.origin_suffix.clone(),
            settings.public_port,
            gateway_sessions,
        )?;
        let listener = tokio::net::TcpListener::bind(settings.gateway_listen).await?;
        Some((listener, gateway, settings.gateway_listen))
    } else {
        None
    };
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let scheduler_core = Arc::clone(&core);
    let scheduler_dispatch_task = tokio::spawn(async move {
        if let Err(error) = scheduler_dispatch::run(scheduler_core).await {
            error!(error = %error, "scheduled-operation dispatcher stopped");
        }
    });
    let compose_recovery_core = Arc::clone(&core);
    let compose_recovery_task = tokio::spawn(async move {
        if let Err(error) = compose_recovery::recover_pending(compose_recovery_core).await {
            error!(error = %error, "durable Compose recovery failed");
        }
    });
    let openvscode_reaper = openvscode_sessions
        .as_ref()
        .map(OpenVsCodeSessions::spawn_expiry_reaper);
    let gateway_task = gateway.map(|(gateway_listener, gateway, gateway_address)| {
        info!(address=%gateway_address, "OpenVSCode isolated-origin gateway started");
        tokio::spawn(async move {
            if let Err(error) = axum::serve(gateway_listener, gateway.router()).await {
                error!(error = %error, "OpenVSCode gateway stopped unexpectedly");
            }
        })
    });
    info!(address=%config.listen, "HomeKhelper daemon started");
    let server_result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;
    if let Some(task) = gateway_task {
        task.abort();
        let _ = task.await;
    }
    scheduler_dispatch_task.abort();
    let _ = scheduler_dispatch_task.await;
    compose_recovery_task.abort();
    let _ = compose_recovery_task.await;
    if let Some(sessions) = openvscode_sessions.as_ref()
        && let Err(error) = sessions.shutdown_all().await
    {
        error!(error = %error, "OpenVSCode graceful-shutdown cleanup failed");
    }
    if let Some(reaper) = openvscode_reaper {
        reaper.abort();
        let _ = reaper.await;
    }
    if let Err(error) = core.plugins.shutdown().await {
        error!(error = %error, "one or more plugins did not stop cleanly");
    }
    server_result?;
    Ok(())
}

/// Register only a read-only Consul observer from the current daemon configuration.
///
/// The configuration contains no private quorum key, activation provider, or cross-host fence
/// grant, so it must never register Consul as an enforcing authority provider. Keeping this in a
/// small function makes the runtime selection explicit and testable.
fn register_configured_consul_observer(
    config: &Config,
    state: homekhelper_state::StateStore,
    secrets: Arc<dyn SecretStore>,
    registry: &PrimaryAuthorityRegistry,
) -> Result<bool> {
    let Some(consul) = config.nodes_consul_quorum.as_ref() else {
        return Ok(false);
    };
    if !config.nodes_enabled {
        anyhow::bail!("Consul quorum observation requires nodes.core to be enabled")
    }

    let membership_anchor = read_consul_membership_anchor(&consul.membership_anchor_file)?;
    let authority_verifying_key = decode_consul_public_key(&consul.authority_public_key)?;
    let client = Arc::new(ConsulQuorumKvClient::new(
        ConsulQuorumConfig {
            api_origin: consul.api_origin.clone(),
            key_prefix: consul.key_prefix.clone(),
            bearer_secret_key: consul.bearer_secret_key.clone(),
        },
        secrets,
    )?);
    let observer = ConsulPrimaryQuorumProvider::new_observer(
        client,
        state,
        ConsulPrimaryQuorumSettings {
            cluster_id: consul.cluster_id.clone(),
            local_node_id: consul.local_node_id.clone(),
            trusted_membership_public_key: consul.trusted_membership_public_key.clone(),
            membership_anchor,
            initial_authority_epoch: consul.initial_authority_epoch,
        },
        authority_verifying_key,
    )?;
    registry.register_quorum_observer(Arc::new(observer))?;
    Ok(true)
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

    #[test]
    fn docker_hub_store_is_available_for_either_supported_container_runtime() {
        assert!(docker_hub_store_should_register(true, false));
        assert!(docker_hub_store_should_register(false, true));
        assert!(docker_hub_store_should_register(true, true));
        assert!(!docker_hub_store_should_register(false, false));
    }

    fn temporary_root() -> PathBuf {
        // Tests run concurrently. A clock value can collide across worker threads, which lets
        // one test remove another test's generation fixture while it is being assembled.
        std::env::temp_dir().join(format!(
            "homekhelper-daemon-generation-{}",
            uuid::Uuid::new_v4()
        ))
    }

    #[cfg(unix)]
    #[test]
    fn generation_job_inbox_is_created_private_and_repairs_old_permissions() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            "/run/homekhelper/privileged.sock",
        );

        controller.ensure_private_inbox().unwrap();
        let metadata = fs::symlink_metadata(&controller.inbox).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.mode() & 0o7777, 0o700);

        fs::set_permissions(&controller.inbox, fs::Permissions::from_mode(0o755)).unwrap();
        controller.ensure_private_inbox().unwrap();
        assert_eq!(
            fs::symlink_metadata(&controller.inbox).unwrap().mode() & 0o7777,
            0o700
        );

        let job_id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate: false,
            core_release_tag: None,
            core_release_prepared: false,
            plugin_operation: None,
            plugin_id: None,
            version_requirement: None,
            builder_base_generation_id: None,
            builder_base_generation_pinned: false,
            state: None,
            generation_id: None,
            message: None,
        };
        controller.persist_job(job_id, &job).unwrap();
        let metadata = fs::symlink_metadata(controller.job_path(job_id)).unwrap();
        assert!(metadata.is_file());
        // SAFETY: geteuid has no pointer arguments or side effects.
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn generation_job_inbox_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let target = root.join("other-directory");
        fs::create_dir(&target).unwrap();
        let controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            "/run/homekhelper/privileged.sock",
        );
        symlink(&target, &controller.inbox).unwrap();

        assert!(controller.ensure_private_inbox().is_err());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_generation_job_inbox_initialization_is_safe() {
        use std::os::unix::fs::MetadataExt;

        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let state_path = root.join("homekhelper.db");
        let workers = (0..8)
            .map(|_| {
                let state_path = state_path.clone();
                std::thread::spawn(move || {
                    UnixSocketGenerationJobController::new(
                        &state_path,
                        "/run/homekhelper/privileged.sock",
                    )
                    .ensure_private_inbox()
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            worker.join().unwrap().unwrap();
        }
        let inbox = root.join("build-inbox");
        let metadata = fs::symlink_metadata(&inbox).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        fs::remove_dir_all(root).unwrap();
    }

    fn generation_with_plugins(
        plugins: &[(&str, &str, serde_json::Value)],
    ) -> (PathBuf, VerifiedGeneration) {
        let root = temporary_root();
        fs::create_dir_all(root.join("plugins")).unwrap();
        let mut payloads = BTreeMap::new();
        for (id, version, dependencies) in plugins {
            let manifest_path = format!("plugins/{id}.json");
            let payload_path = format!("plugins/payloads/{id}.wasm");
            let manifest = serde_json::json!({
                "format_version": 1,
                "plugin_api_version": EXTERNAL_PLUGIN_API_VERSION,
                "id": id,
                "name": id,
                "version": version,
                "kind": "wasm",
                "payload": payload_path,
                "export": "run",
                "dependencies": dependencies,
            });
            fs::write(
                root.join(&manifest_path),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
            payloads.insert(manifest_path, "00".into());
            payloads.insert(payload_path, "00".into());
        }
        let generation = VerifiedGeneration {
            directory: root.clone(),
            manifest: GenerationManifest {
                unsigned: UnsignedGenerationManifest {
                    id: uuid::Uuid::new_v4(),
                    format_version: 2,
                    homekhelper_version: "test".into(),
                    target_os: std::env::consts::OS.into(),
                    target_arch: std::env::consts::ARCH.into(),
                    source_digest: String::new(),
                    payload_sha256: payloads,
                    signing_public_key: Some(String::new()),
                },
                signature: Some(String::new()),
            },
        };
        (root, generation)
    }

    struct NoopSecretStore;

    #[async_trait::async_trait]
    impl SecretStore for NoopSecretStore {
        fn kind(&self) -> homekhelper_secrets::SecretBackendKind {
            homekhelper_secrets::SecretBackendKind::Unavailable
        }

        async fn put(&self, _namespace: &str, _key: &str, _secret: &[u8]) -> Result<()> {
            anyhow::bail!("test SecretStore is read-only")
        }

        async fn get(&self, _namespace: &str, _key: &str) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }

        async fn delete(&self, _namespace: &str, _key: &str) -> Result<()> {
            anyhow::bail!("test SecretStore is read-only")
        }
    }

    #[test]
    fn consul_quorum_registration_selects_only_an_observer_after_explicit_setup() {
        use homekhelper_module_nodes::consul_quorum::{
            ConsulMembershipMember, ConsulMembershipRevision,
        };

        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let primary = SigningKey::from_bytes(&[141; 32]);
        let secondary = SigningKey::from_bytes(&[142; 32]);
        let primary_public_key = hex(&primary.verifying_key().to_bytes());
        let anchor = ConsulMembershipRevision::sign(
            "cluster-a".into(),
            "node-a".into(),
            1,
            vec![
                ConsulMembershipMember {
                    node_id: "node-a".into(),
                    identity_public_key: primary_public_key.clone(),
                },
                ConsulMembershipMember {
                    node_id: "node-b".into(),
                    identity_public_key: hex(&secondary.verifying_key().to_bytes()),
                },
            ],
            &primary,
        )
        .unwrap();
        let anchor_path = root.join("membership.json");
        fs::write(&anchor_path, serde_json::to_vec(&anchor).unwrap()).unwrap();
        let config = Config {
            nodes_enabled: true,
            nodes_consul_quorum: Some(homekhelper_config::NodesConsulQuorumSettings {
                api_origin: "https://consul.example.test:8501".into(),
                key_prefix: "homekhelper/authority/v1".into(),
                bearer_secret_key: "consul-token".into(),
                cluster_id: "cluster-a".into(),
                local_node_id: "node-a".into(),
                authority_public_key: primary_public_key.clone(),
                trusted_membership_public_key: primary_public_key,
                membership_anchor_file: anchor_path,
                initial_authority_epoch: 1,
            }),
            ..Default::default()
        };
        let registry = PrimaryAuthorityRegistry::default();
        let secrets: Arc<dyn SecretStore> = Arc::new(NoopSecretStore);
        let state = || homekhelper_state::StateStore::open(":memory:").unwrap();

        assert!(
            !register_configured_consul_observer(
                &Config::default(),
                state(),
                Arc::clone(&secrets),
                &registry,
            )
            .unwrap()
        );
        let absent = registry.readiness().unwrap();
        assert_eq!(absent.quorum_observer_id, None);
        assert_eq!(absent.quorum_provider_id, None);
        assert!(!absent.transfer_supported);

        assert!(
            register_configured_consul_observer(&config, state(), Arc::clone(&secrets), &registry,)
                .unwrap()
        );
        let configured = registry.readiness().unwrap();
        assert_eq!(
            configured.quorum_observer_id.as_deref(),
            Some("quorum.consul")
        );
        assert_eq!(configured.quorum_provider_id, None);
        assert_eq!(configured.fencing_provider_id, None);
        assert_eq!(configured.activation_provider_id, None);
        assert!(!configured.mutation_guard_ready);
        assert!(!configured.transfer_supported);

        let mut invalid = config;
        invalid.nodes_enabled = false;
        let untouched = PrimaryAuthorityRegistry::default();
        assert!(
            register_configured_consul_observer(&invalid, state(), secrets, &untouched,).is_err()
        );
        assert_eq!(untouched.readiness().unwrap().quorum_observer_id, None);
        fs::remove_dir_all(root).unwrap();
    }

    fn generation_fixture(
        directory: &Path,
        generation_id: uuid::Uuid,
        signing_key: &SigningKey,
        plugins: &[(&str, &str)],
    ) -> VerifiedGeneration {
        generation_fixture_with_dependencies(
            directory,
            generation_id,
            signing_key,
            plugins,
            &BTreeMap::new(),
        )
    }

    fn generation_fixture_with_dependencies(
        directory: &Path,
        generation_id: uuid::Uuid,
        _signing_key: &SigningKey,
        plugins: &[(&str, &str)],
        dependencies: &BTreeMap<String, BTreeMap<String, String>>,
    ) -> VerifiedGeneration {
        fs::create_dir_all(directory.join("plugins/payloads")).unwrap();
        let mut payload_sha256 = BTreeMap::new();
        for (id, payload) in plugins {
            let manifest_path = format!("plugins/{id}.json");
            let payload_path = format!("plugins/payloads/{id}.wasm");
            let payload_digest = format!("{:x}", sha2::Sha256::digest(payload.as_bytes()));
            let plugin_manifest = serde_json::json!({
                "format_version": 1,
                "plugin_api_version": EXTERNAL_PLUGIN_API_VERSION,
                "id": id,
                "name": id,
                "version": "1.0.0",
                "kind": "wasm",
                "payload": payload_path,
                "export": "run",
                "source_repository": "example/plugins",
                "source_commit": "0123456789abcdef0123456789abcdef01234567",
                "source_manifest_path": "plugin.json",
                "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "source_payload_path": "plugin.wasm",
                "source_payload_sha256": payload_digest,
                "source_release_tag": "v1.0.0",
                "source_release_asset": "plugin.wasm",
                "dependencies": dependencies.get(*id).cloned().unwrap_or_default(),
            });
            let manifest_bytes = serde_json::to_vec(&plugin_manifest).unwrap();
            fs::write(directory.join(&manifest_path), &manifest_bytes).unwrap();
            fs::write(directory.join(&payload_path), payload.as_bytes()).unwrap();
            payload_sha256.insert(
                manifest_path,
                format!("{:x}", sha2::Sha256::digest(&manifest_bytes)),
            );
            payload_sha256.insert(
                payload_path,
                format!("{:x}", sha2::Sha256::digest(payload.as_bytes())),
            );
        }
        let unsigned = UnsignedGenerationManifest {
            id: generation_id,
            format_version: 3,
            homekhelper_version: "test".into(),
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
            source_digest: "test-source-digest".into(),
            payload_sha256,
            signing_public_key: None,
        };
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&serde_json::json!({
                "id": unsigned.id,
                "format_version": unsigned.format_version,
                "homekhelper_version": unsigned.homekhelper_version,
                "target_os": unsigned.target_os,
                "target_arch": unsigned.target_arch,
                "source_digest": unsigned.source_digest,
                "payload_sha256": unsigned.payload_sha256,
            }))
            .unwrap(),
        )
        .unwrap();
        VerifiedGeneration {
            directory: directory.into(),
            manifest: GenerationManifest {
                unsigned,
                signature: None,
            },
        }
    }

    #[test]
    fn generation_plugins_validate_dependency_ranges_and_order() {
        let (root, generation) = generation_with_plugins(&[
            ("consumer", "1.0.0", serde_json::json!({"provider": "^2.0"})),
            ("provider", "2.1.0", serde_json::json!({})),
        ]);
        assert_eq!(
            generation_plugin_manifest_paths(&generation).unwrap(),
            vec!["plugins/provider.json", "plugins/consumer.json"]
        );
        fs::remove_dir_all(root).unwrap();

        let (root, generation) = generation_with_plugins(&[
            ("consumer", "1.0.0", serde_json::json!({"provider": "^3.0"})),
            ("provider", "2.1.0", serde_json::json!({})),
        ]);
        assert!(generation_plugin_manifest_paths(&generation).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plugin_removal_generation_preserves_all_unrelated_payloads() {
        let root = temporary_root();
        let signing_key = SigningKey::from_bytes(&[41; 32]);
        let base = generation_fixture(
            &root.join("base"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.notify", "notify-wasm"),
                ("example.files", "files-wasm"),
            ],
        );
        let candidate = generation_fixture(
            &root.join("candidate"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[("example.files", "files-wasm")],
        );
        assert!(
            validate_plugin_removal_generation(
                &base,
                "example.notify",
                candidate.manifest.unsigned.id,
                &candidate.directory,
            )
            .is_ok()
        );

        let changed_candidate = generation_fixture(
            &root.join("changed"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[("example.files", "changed-files-wasm")],
        );
        assert!(
            validate_plugin_removal_generation(
                &base,
                "example.notify",
                changed_candidate.manifest.unsigned.id,
                &changed_candidate.directory,
            )
            .is_err()
        );

        let unremoved_candidate = generation_fixture(
            &root.join("unremoved"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.notify", "notify-wasm"),
                ("example.files", "files-wasm"),
            ],
        );
        assert!(
            validate_plugin_removal_generation(
                &base,
                "example.notify",
                unremoved_candidate.manifest.unsigned.id,
                &unremoved_candidate.directory,
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plugin_install_generation_binds_selector_and_preserves_active_plugins() {
        let root = temporary_root();
        let signing_key = SigningKey::from_bytes(&[42; 32]);
        let base = generation_fixture(
            &root.join("base"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.notify", "notify-v1"),
                ("example.files", "files-v1"),
            ],
        );
        let candidate = generation_fixture(
            &root.join("candidate"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.notify", "notify-v2"),
                ("example.files", "files-v1"),
            ],
        );
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                candidate.manifest.unsigned.id,
                &candidate.directory,
            )
            .is_ok()
        );

        let tampered_candidate = generation_fixture(
            &root.join("tampered-candidate"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.notify", "notify-v2"),
                ("example.files", "files-v1"),
            ],
        );
        fs::write(
            tampered_candidate
                .directory
                .join("plugins/payloads/example.notify.wasm"),
            b"bytes that are not in the v3 generation inventory",
        )
        .unwrap();
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                tampered_candidate.manifest.unsigned.id,
                &tampered_candidate.directory,
            )
            .is_err()
        );

        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                base.manifest.unsigned.id,
                &candidate.directory,
            )
            .is_err()
        );
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                uuid::Uuid::nil(),
                &candidate.directory,
            )
            .is_err()
        );

        let missing_requested = generation_fixture(
            &root.join("missing-requested"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[("example.files", "files-v1")],
        );
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                missing_requested.manifest.unsigned.id,
                &missing_requested.directory,
            )
            .is_err()
        );

        let missing_active = generation_fixture(
            &root.join("missing-active"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[("example.notify", "notify-v2")],
        );
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                missing_active.manifest.unsigned.id,
                &missing_active.directory,
            )
            .is_err()
        );

        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^2",
                candidate.manifest.unsigned.id,
                &candidate.directory,
            )
            .is_err()
        );

        let unexpected_plugin = generation_fixture(
            &root.join("unexpected-plugin"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.notify", "notify-v2"),
                ("example.files", "files-v1"),
                ("example.injected", "injected-v1"),
            ],
        );
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                unexpected_plugin.manifest.unsigned.id,
                &unexpected_plugin.directory,
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn hash_only_plugin_generations_require_github_release_digest_provenance() {
        let root = temporary_root();
        let signing_key = SigningKey::from_bytes(&[44; 32]);
        let mut generation = generation_fixture(
            &root.join("generation"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[("example.plugin", "release payload")],
        );
        assert!(generation_plugin_manifest_paths(&generation).is_ok());

        let manifest_path = generation.directory.join("plugins/example.plugin.json");
        let mut plugin_manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        plugin_manifest
            .as_object_mut()
            .unwrap()
            .remove("source_payload_sha256");
        let manifest_bytes = serde_json::to_vec(&plugin_manifest).unwrap();
        fs::write(&manifest_path, &manifest_bytes).unwrap();
        generation.manifest.unsigned.payload_sha256.insert(
            "plugins/example.plugin.json".into(),
            format!("{:x}", sha2::Sha256::digest(&manifest_bytes)),
        );
        assert!(generation_plugin_manifest_paths(&generation).is_err());

        plugin_manifest["source_payload_sha256"] = serde_json::Value::String("b".repeat(64));
        let manifest_bytes = serde_json::to_vec(&plugin_manifest).unwrap();
        fs::write(&manifest_path, &manifest_bytes).unwrap();
        generation.manifest.unsigned.payload_sha256.insert(
            "plugins/example.plugin.json".into(),
            format!("{:x}", sha2::Sha256::digest(&manifest_bytes)),
        );
        assert!(generation_plugin_manifest_paths(&generation).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plugin_install_allows_only_the_verified_transitive_dependency_closure() {
        let root = temporary_root();
        let signing_key = SigningKey::from_bytes(&[43; 32]);
        let base = generation_fixture(
            &root.join("base"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[("example.files", "files-v1")],
        );
        let dependencies = BTreeMap::from([
            (
                "example.notify".to_owned(),
                BTreeMap::from([("example.provider".to_owned(), "^1".to_owned())]),
            ),
            (
                "example.provider".to_owned(),
                BTreeMap::from([("example.transitive".to_owned(), "^1".to_owned())]),
            ),
        ]);
        let candidate = generation_fixture_with_dependencies(
            &root.join("candidate"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.files", "files-v1"),
                ("example.notify", "notify-v1"),
                ("example.provider", "provider-v1"),
                ("example.transitive", "transitive-v1"),
            ],
            &dependencies,
        );
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                candidate.manifest.unsigned.id,
                &candidate.directory,
            )
            .is_ok()
        );

        let injected = generation_fixture_with_dependencies(
            &root.join("injected"),
            uuid::Uuid::new_v4(),
            &signing_key,
            &[
                ("example.files", "files-v1"),
                ("example.notify", "notify-v1"),
                ("example.provider", "provider-v1"),
                ("example.transitive", "transitive-v1"),
                ("example.injected", "injected-v1"),
            ],
            &dependencies,
        );
        assert!(
            validate_plugin_install_generation(
                Some(&base),
                "example.notify",
                "^1",
                injected.manifest.unsigned.id,
                &injected.directory,
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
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
                vec![
                    GenerationArtifactFile {
                        path: "generation.json".into(),
                        contents: br#"{"id":"00000000-0000-0000-0000-000000000001"}"#.to_vec(),
                    },
                    GenerationArtifactFile {
                        path: "bin/homekhelperd".into(),
                        contents: b"test daemon".to_vec(),
                    },
                    GenerationArtifactFile {
                        path: "plugins/example.wasm".into(),
                        contents: b"test module".to_vec(),
                    },
                ],
            )
            .await
            .unwrap();
        assert_eq!(staged.state, "staged");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            let generation = controller.inbox.join(&staged.id).join("generation");
            assert_eq!(
                fs::metadata(generation.join("bin/homekhelperd"))
                    .unwrap()
                    .mode()
                    & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(generation.join("plugins/example.wasm"))
                    .unwrap()
                    .mode()
                    & 0o777,
                0o644
            );
        }
        let job_id = staged.id.parse::<uuid::Uuid>().unwrap();
        let expected_generation_id =
            uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let mut staged_job = controller.read_job(job_id).unwrap();
        staged_job.generation_id = Some(expected_generation_id);
        staged_job.state = Some("installing".into());
        controller.persist_job(job_id, &staged_job).unwrap();
        let receipt = root
            .join("build-results-fixture")
            .join(format!("{}.json", staged.id));
        fs::write(
            &receipt,
            format!(
                r#"{{"job_id":"{}","state":"completed","generation_id":"00000000-0000-0000-0000-000000000002"}}"#,
                staged.id
            ),
        )
        .unwrap();
        let pending = controller
            .list()
            .unwrap()
            .into_iter()
            .find(|status| status.id == staged.id)
            .unwrap();
        assert_eq!(pending.state, "installing");
        assert_eq!(
            pending.generation_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000001")
        );
        fs::write(
            &receipt,
            format!(
                r#"{{"job_id":"{}","state":"completed","generation_id":"{}"}}"#,
                staged.id, expected_generation_id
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
            Some("00000000-0000-0000-0000-000000000001")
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

    #[tokio::test]
    async fn duplicate_plugin_install_requests_share_a_per_job_lock() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let controller = Arc::new(UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            root.join("unused.sock"),
        ));
        let id = uuid::Uuid::new_v4();
        let first_lock = controller.install_lock(id).await;
        let second_lock = controller.install_lock(id).await;
        assert!(Arc::ptr_eq(&first_lock, &second_lock));

        let guard = first_lock.lock().await;
        let (started, completed) = tokio::sync::oneshot::channel();
        let waiting_lock = Arc::clone(&second_lock);
        let task = tokio::spawn(async move {
            let _guard = waiting_lock.lock().await;
            let _ = started.send(());
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), completed)
                .await
                .is_err()
        );
        drop(guard);
        task.await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn generation_mutations_share_a_global_lock() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let controller = Arc::new(UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            root.join("unused.sock"),
        ));
        let guard = controller.generation_mutation_lock.lock().await;
        let (started, completed) = tokio::sync::oneshot::channel();
        let controller_for_task = Arc::clone(&controller);
        let task = tokio::spawn(async move {
            let _guard = controller_for_task.generation_mutation_lock.lock().await;
            let _ = started.send(());
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), completed)
                .await
                .is_err()
        );
        drop(guard);
        task.await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn retrying_interrupted_generation_restarts_same_job_id() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let socket = root.join("privileged.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let controller =
            UnixSocketGenerationJobController::new(&root.join("homekhelper.db"), socket);
        fs::create_dir_all(&controller.inbox).unwrap();
        let id = uuid::Uuid::new_v4();
        let generation_id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate: true,
            core_release_tag: None,
            core_release_prepared: false,
            plugin_operation: None,
            plugin_id: None,
            version_requirement: None,
            builder_base_generation_id: None,
            builder_base_generation_pinned: false,
            state: Some("installing".into()),
            generation_id: Some(generation_id),
            message: None,
        };
        controller.persist_job(id, &job).unwrap();
        let staged_directory = controller.inbox.join(id.to_string()).join("generation");
        fs::create_dir_all(&staged_directory).unwrap();
        fs::write(
            staged_directory.join("generation.json"),
            serde_json::to_vec(&serde_json::json!({ "id": generation_id })).unwrap(),
        )
        .unwrap();

        let worker = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(request, PrivilegedRequest::RunGenerationJob { job_id: id });
            let response =
                serde_json::to_vec(&PrivilegedResponse::GenerationJobStarted { job_id: id })
                    .unwrap();
            stream.write_all(&response).await.unwrap();
        });

        let status = controller.start_generation_job(id).await.unwrap();
        assert_eq!(status.state, "installing");
        worker.await.unwrap();
        assert!(controller.job_path(id).is_file());
        assert_eq!(
            controller.list().unwrap().len(),
            1,
            "retry must reuse the existing job"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn root_pinned_core_release_stages_without_starting_or_activating_job() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let socket = root.join("privileged.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let controller =
            UnixSocketGenerationJobController::new(&root.join("homekhelper.db"), socket);
        let job = controller.create(false).await.unwrap();
        let job_id = uuid::Uuid::parse_str(&job.id).unwrap();
        let generation_id = uuid::Uuid::new_v4();

        let worker = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                request,
                PrivilegedRequest::PrepareCoreRelease {
                    job_id,
                    tag: "v1.2.3".into(),
                }
            );
            let response = serde_json::to_vec(&PrivilegedResponse::CoreReleaseCandidatePrepared {
                job_id,
                generation_id,
            })
            .unwrap();
            stream.write_all(&response).await.unwrap();
        });

        let staged = controller
            .prepare_core_release(&job.id, "v1.2.3")
            .await
            .unwrap();
        assert_eq!(staged.state, "staged");
        let expected_generation_id = generation_id.to_string();
        assert_eq!(
            staged.generation_id.as_deref(),
            Some(expected_generation_id.as_str())
        );
        assert!(
            !staged.activate,
            "preparation never changes the activation choice"
        );
        let persisted = controller.read_job(job_id).unwrap();
        assert!(persisted.core_release_prepared);
        assert_eq!(persisted.core_release_tag.as_deref(), Some("v1.2.3"));
        assert_eq!(persisted.state.as_deref(), Some("staged"));
        worker.await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn plugin_install_metadata_is_durable_and_bound_to_its_job_id() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let base_generation_id = uuid::Uuid::new_v4();
        let mut controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            root.join("unused.sock"),
        );
        controller.base_generation_id = Some(base_generation_id);
        fs::create_dir_all(&controller.inbox).unwrap();
        let id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate: true,
            core_release_tag: None,
            core_release_prepared: false,
            plugin_operation: Some("install".into()),
            plugin_id: Some("example.notify".into()),
            version_requirement: Some("^1.2.0".into()),
            builder_base_generation_id: Some(base_generation_id),
            builder_base_generation_pinned: true,
            state: Some("building".into()),
            generation_id: None,
            message: None,
        };
        controller.persist_job(id, &job).unwrap();
        let recovered = controller.read_job(id).unwrap();
        let status = controller.status(id, &recovered);
        assert_eq!(status.id, id.to_string());
        assert_eq!(status.plugin_id.as_deref(), Some("example.notify"));
        assert_eq!(status.version_requirement.as_deref(), Some("^1.2.0"));
        assert_eq!(status.state, "building");
        assert_eq!(
            recovered.builder_base_generation_id,
            Some(base_generation_id)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn plugin_install_retry_rejects_a_stale_base_generation() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let old_base = uuid::Uuid::new_v4();
        let current_base = uuid::Uuid::new_v4();
        let mut controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            root.join("unused.sock"),
        );
        controller.base_generation_id = Some(current_base);
        fs::create_dir_all(&controller.inbox).unwrap();
        fs::create_dir_all(&controller.results).unwrap();
        let id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate: true,
            core_release_tag: None,
            core_release_prepared: false,
            plugin_operation: Some("install".into()),
            plugin_id: Some("example.notify".into()),
            version_requirement: Some("^1.2.0".into()),
            builder_base_generation_id: Some(old_base),
            builder_base_generation_pinned: true,
            state: Some("failed".into()),
            generation_id: None,
            message: None,
        };
        controller.persist_job(id, &job).unwrap();

        let error = match controller
            .install_plugin(&id.to_string(), "example.notify", "^1.2.0")
            .await
        {
            Ok(_) => panic!("stale base generation must reject a plugin install retry"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("stale base generation"));
        let recovered = controller.read_job(id).unwrap();
        assert_eq!(recovered.builder_base_generation_id, Some(old_base));
        assert_eq!(recovered.state.as_deref(), Some("failed"));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn failed_generation_worker_is_reported_in_job_status() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            root.join("missing-privileged.sock"),
        );
        let job = controller.create(false).await.unwrap();
        let generation_id = uuid::Uuid::new_v4();
        controller
            .stage(
                &job.id,
                vec![GenerationArtifactFile {
                    path: "generation.json".into(),
                    contents: serde_json::to_vec(&serde_json::json!({ "id": generation_id }))
                        .unwrap(),
                }],
            )
            .await
            .unwrap();

        assert!(controller.start(&job.id).await.is_err());
        let failed = controller
            .list()
            .unwrap()
            .into_iter()
            .find(|status| status.id == job.id)
            .unwrap();
        assert_eq!(failed.state, "failed");
        let generation_id = generation_id.to_string();
        assert_eq!(
            failed.generation_id.as_deref(),
            Some(generation_id.as_str())
        );
        assert!(failed.message.unwrap().contains("server journal"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_worker_receipt_without_generation_id_updates_the_durable_job_status() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            root.join("unused.sock"),
        );
        fs::create_dir_all(&controller.inbox).unwrap();
        fs::create_dir_all(&controller.results).unwrap();
        let id = uuid::Uuid::new_v4();
        let generation_id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate: false,
            core_release_tag: None,
            core_release_prepared: false,
            plugin_operation: None,
            plugin_id: None,
            version_requirement: None,
            builder_base_generation_id: None,
            builder_base_generation_pinned: false,
            state: Some("installing".into()),
            generation_id: Some(generation_id),
            message: None,
        };
        controller.persist_job(id, &job).unwrap();
        fs::write(
            controller.results.join(format!("{id}.json")),
            serde_json::to_vec(&GenerationJobResultFile {
                job_id: id,
                state: Some("failed".into()),
                generation_id: None,
                message: Some("Deployment failed; inspect the server journal.".into()),
            })
            .unwrap(),
        )
        .unwrap();

        let status = controller.status(id, &job);
        assert_eq!(status.state, "failed");
        let generation_id = generation_id.to_string();
        assert_eq!(
            status.generation_id.as_deref(),
            Some(generation_id.as_str())
        );
        assert!(status.message.unwrap().contains("server journal"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn generation_status_reader_ignores_a_symlink_without_following_it() {
        use std::os::unix::fs::symlink;

        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        let controller = UnixSocketGenerationJobController::new(
            &root.join("homekhelper.db"),
            root.join("unused.sock"),
        );
        let job = controller.create(false).await.unwrap();
        let id = uuid::Uuid::parse_str(&job.id).unwrap();
        let protected_file = root.join("protected.txt");
        fs::write(&protected_file, "leave this intact").unwrap();
        symlink(
            &protected_file,
            controller.results.join(format!("{id}.json")),
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(protected_file).unwrap(),
            "leave this intact"
        );
        assert_eq!(controller.list().unwrap()[0].state, "draft");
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
    fn daemon_accepts_a_hash_only_generation_then_rejects_a_tampered_payload() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let payload = directory.join("bin/homekhelperd");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::write(&payload, b"known-good daemon payload").unwrap();

        let mut payload_sha256 = BTreeMap::new();
        payload_sha256.insert(
            "bin/homekhelperd".to_owned(),
            format!("{:x}", sha2::Sha256::digest(fs::read(&payload).unwrap())),
        );
        let unsigned = UnsignedGenerationManifest {
            id,
            format_version: 3,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "test".to_owned(),
            payload_sha256,
            signing_public_key: None,
        };
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&GenerationManifest {
                unsigned,
                signature: None,
            })
            .unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();

        assert!(verified_current_generation(&root).is_ok());
        fs::write(&payload, b"tampered daemon payload").unwrap();
        assert!(verified_current_generation(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn daemon_registers_only_wasm_plugins_declared_by_the_generation_manifest() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let plugin_directory = directory.join("plugins");
        let payload_directory = plugin_directory.join("payloads");
        fs::create_dir_all(&payload_directory).unwrap();
        let payload_path = payload_directory.join("example.wasm");
        let dependency_payload_path = payload_directory.join("provider.wasm");
        fs::write(
            &payload_path,
            wat::parse_str(
                r#"(module
                    (import "homekhelper" "can"
                        (func $can (param i32 i32 i32 i32) (result i32)))
                    (memory (export "memory") 1)
                    (data (i32.const 0) "app:media")
                    (data (i32.const 32) "app.view")
                    (data (i32.const 64) "true")
                    (data (i32.const 80) "false")
                    (func (export "alloc") (param i32) (result i32) i32.const 128)
                    (func (export "run") (param i32 i32) (result i64)
                        i32.const 0 i32.const 9 i32.const 32 i32.const 8 call $can
                        i32.const 1 i32.eq
                        if (result i64)
                            i64.const 17179869248
                        else
                            i64.const 21474836560
                        end))"#,
            )
            .unwrap(),
        )
        .unwrap();
        fs::write(
            &dependency_payload_path,
            wat::parse_str(r#"(module (func (export "run")))"#).unwrap(),
        )
        .unwrap();
        let payload_digest =
            |path: &Path| format!("{:x}", sha2::Sha256::digest(fs::read(path).unwrap()));
        let example_payload_digest = payload_digest(&payload_path);
        let provider_payload_digest = payload_digest(&dependency_payload_path);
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
                "source_repository": "example-owner/example-plugin",
                "source_commit": "0123456789abcdef0123456789abcdef01234567",
                "source_manifest_path": "plugin.json",
                "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "source_payload_path": "example.wasm",
                "source_payload_sha256": example_payload_digest,
                "source_release_tag": "v1.0.0",
                "source_release_asset": "example.wasm",
                "export": "run",
                "invocation_abi_version": 2,
                "capabilities": [],
                "dependencies": {"provider.wasm": "^1.0.0"},
                "authorization_requirements": [{
                    "json_pointer": "/target",
                    "resource_prefix": "app:",
                    "action": "app.view"
                }],
                "ui": [{
                    "type": "workspace_page",
                    "workspace_id": "connectivity",
                    "workspace_title": "Connectivity",
                    "workspace_icon": "network",
                    "route": "/plugins/example.wasm",
                    "title": "Example panel",
                    "icon": "plug"
                }],
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            plugin_directory.join("provider.wasm.json"),
            serde_json::json!({
                "format_version": 1,
                "id": "provider.wasm",
                "name": "Provider WASM",
                "version": "1.0.0",
                "kind": "wasm",
                "payload": "plugins/payloads/provider.wasm",
                "source_repository": "example-owner/example-plugin",
                "source_commit": "0123456789abcdef0123456789abcdef01234567",
                "source_manifest_path": "provider.json",
                "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "source_payload_path": "provider.wasm",
                "source_payload_sha256": provider_payload_digest,
                "source_release_tag": "v1.0.0",
                "source_release_asset": "provider.wasm",
                "export": "run",
                "capabilities": [],
            })
            .to_string(),
        )
        .unwrap();
        let mut payload_sha256 = BTreeMap::new();
        for relative in [
            "plugins/example.wasm.json",
            "plugins/payloads/example.wasm",
            "plugins/provider.wasm.json",
            "plugins/payloads/provider.wasm",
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
            format_version: 3,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "test".to_owned(),
            payload_sha256,
            signing_public_key: None,
        };
        let manifest = serde_json::json!({
            "id": unsigned.id,
            "format_version": unsigned.format_version,
            "homekhelper_version": unsigned.homekhelper_version,
            "target_os": unsigned.target_os,
            "target_arch": unsigned.target_arch,
            "source_digest": unsigned.source_digest,
            "payload_sha256": unsigned.payload_sha256,
        });
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();

        let generation = verified_current_generation(&root).unwrap().unwrap();
        let core = Arc::new(Core::new(
            StateStore::open(root.join("homekhelper.db")).unwrap(),
        ));
        register_generation_plugins(&core, &generation)
            .await
            .unwrap();
        assert_eq!(core.plugins.list().len(), 2);
        assert!(core.plugins.get("provider.wasm").is_some());
        assert!(core.plugins.get("example.wasm").is_some());
        assert!(core.plugins.ui_contributions().iter().any(|(plugin, item)| {
            plugin == "example.wasm"
                && matches!(item, UiContribution::WorkspacePage { title, .. } if title == "Example panel")
        }));
        let plugin = core.plugins.get("example.wasm").unwrap();
        let input = serde_json::json!({
            "payload":"round trip through generation manifest",
            "target":"media"
        });
        let requirements = plugin
            .authorization_requirements("run", &input)
            .await
            .unwrap();
        assert_eq!(requirements.len(), 1);
        assert_eq!(requirements[0].resource, "app:media");
        assert_eq!(requirements[0].action, "app.view");
        let mut subject = homekhelper_auth::Subject::bootstrap_admin();
        subject.username = "alice".into();
        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "wasm-target-allow".into(),
                priority: 10,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "app:media".into(),
                action: "app.view".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "wasm-target-deny".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "app:media".into(),
                action: "app.view".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        let invocation_context = || {
            homekhelper_plugin_api::InvocationContext::new(
                subject.clone(),
                homekhelper_api::core_invocation_authorizer(core.clone(), subject.clone()),
            )
        };
        assert_eq!(
            plugin
                .invoke_with_context("run", input.clone(), invocation_context())
                .await
                .unwrap(),
            serde_json::json!(false),
            "the hash-verified WASM guest must receive the central author's deny decision"
        );
        core.policy.remove_rule("wasm-target-deny").unwrap();
        assert_eq!(
            plugin
                .invoke_with_context("run", input.clone(), invocation_context())
                .await
                .unwrap(),
            serde_json::json!(true),
            "the same hash-verified WASM guest must receive the central author's allow decision"
        );
        let controller =
            GenerationPluginController::new(Arc::clone(&core), Arc::new(generation)).unwrap();
        let statuses = controller.list().unwrap();
        let example_status = statuses
            .iter()
            .find(|status| status.id == "example.wasm")
            .unwrap();
        assert_eq!(example_status.dependencies, ["provider.wasm"]);
        assert!(example_status.dependencies_ready);
        assert!(example_status.enabled_dependents.is_empty());
        let provider_status = statuses
            .iter()
            .find(|status| status.id == "provider.wasm")
            .unwrap();
        assert_eq!(provider_status.enabled_dependents, ["example.wasm"]);
        assert!(
            controller
                .set_enabled("provider.wasm", false)
                .await
                .is_err()
        );
        controller.set_enabled("example.wasm", false).await.unwrap();
        assert!(core.plugins.get("example.wasm").is_none());
        assert!(
            core.plugins
                .ui_contributions()
                .iter()
                .all(|(plugin, _)| plugin != "example.wasm")
        );
        assert!(core.plugins.get("provider.wasm").is_some());
        core.plugins.unregister("provider.wasm").await.unwrap();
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
        assert!(core.plugins.ui_contributions().iter().any(|(plugin, item)| {
            plugin == "example.wasm"
                && matches!(item, UiContribution::WorkspacePage { title, .. } if title == "Example panel")
        }));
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
    async fn daemon_registers_a_hash_verified_native_v3_c_abi_plugin() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let plugin_directory = directory.join("plugins");
        let payload_directory = plugin_directory.join("payloads");
        fs::create_dir_all(&payload_directory).unwrap();
        let payload_path = payload_directory.join("example.native.so");
        let source_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../homekhelper-plugin-runtime/examples/native_echo_v3.c");
        let include_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
        let compiler = Command::new("cc")
            .arg("-I")
            .arg(include_path)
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
        let payload_digest = format!(
            "{:x}",
            sha2::Sha256::digest(fs::read(&payload_path).unwrap())
        );
        let plugin_manifest_path = plugin_directory.join("example.native.json");
        fs::write(
            &plugin_manifest_path,
            serde_json::json!({
                "format_version": 1,
                "id": "example.native-v3-echo",
                "name": "Native V3 Echo",
                "version": "1.0.0",
                "kind": "native",
                "payload": "plugins/payloads/example.native.so",
                "source_repository": "example-owner/example-plugin",
                "source_commit": "0123456789abcdef0123456789abcdef01234567",
                "source_manifest_path": "plugin.json",
                "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "source_payload_path": "plugin.so",
                "source_payload_sha256": payload_digest,
                "source_release_tag": "v1.0.0",
                "source_release_asset": "plugin.so",
            })
            .to_string(),
        )
        .unwrap();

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
            format_version: 3,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "test".to_owned(),
            payload_sha256,
            signing_public_key: None,
        };
        let manifest = serde_json::json!({
            "id": unsigned.id,
            "format_version": unsigned.format_version,
            "homekhelper_version": unsigned.homekhelper_version,
            "target_os": unsigned.target_os,
            "target_arch": unsigned.target_arch,
            "source_digest": unsigned.source_digest,
            "payload_sha256": unsigned.payload_sha256,
        });
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();

        let generation = verified_current_generation(&root).unwrap().unwrap();
        let core = Arc::new(Core::new(
            StateStore::open(root.join("homekhelper.db")).unwrap(),
        ));
        register_generation_plugins(&core, &generation)
            .await
            .unwrap();
        assert_eq!(core.plugins.list().len(), 1);
        assert_eq!(core.plugins.list()[0].id, "example.native-v3-echo");
        core.plugins.shutdown().await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run with tools/native_rust_v4_signed_daemon_test.sh to build the cdylib first"]
    async fn daemon_loads_standalone_native_rust_v4_from_signed_generation() {
        let native_library = PathBuf::from(
            std::env::var_os("HOMEKHELPER_NATIVE_RUST_V4_EXAMPLE")
                .expect("test script supplies the built Rust V4 cdylib"),
        );
        let metadata = fs::symlink_metadata(&native_library).unwrap();
        assert!(metadata.is_file() && !metadata.file_type().is_symlink());

        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let plugin_directory = directory.join("plugins");
        let payload_directory = plugin_directory.join("payloads");
        fs::create_dir_all(&payload_directory).unwrap();
        let payload_path = payload_directory.join("native-rust-v4.so");
        fs::copy(&native_library, &payload_path).unwrap();

        let mut plugin_manifest: serde_json::Value =
            serde_json::from_str(include_str!("../../../examples/native-rust-v4/plugin.json"))
                .unwrap();
        plugin_manifest["payload"] =
            serde_json::Value::String("plugins/payloads/native-rust-v4.so".to_owned());
        let plugin_manifest_path = plugin_directory.join("native-rust-v4.json");
        fs::write(
            &plugin_manifest_path,
            serde_json::to_vec(&plugin_manifest).unwrap(),
        )
        .unwrap();

        let signing_key = SigningKey::from_bytes(&[31; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let payload_sha256 = BTreeMap::from([
            (
                "plugins/native-rust-v4.json".to_owned(),
                format!(
                    "{:x}",
                    sha2::Sha256::digest(fs::read(&plugin_manifest_path).unwrap())
                ),
            ),
            (
                "plugins/payloads/native-rust-v4.so".to_owned(),
                format!(
                    "{:x}",
                    sha2::Sha256::digest(fs::read(&payload_path).unwrap())
                ),
            ),
        ]);
        let unsigned = UnsignedGenerationManifest {
            id,
            format_version: 2,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "native-rust-v4-example-test".to_owned(),
            payload_sha256,
            signing_public_key: Some(hex(&public_key)),
        };
        let signature = signing_key.sign(&serde_json::to_vec(&unsigned).unwrap());
        let generation_manifest = serde_json::json!({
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
            serde_json::to_vec(&generation_manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();

        let generation = verified_current_generation(&root).unwrap().unwrap();
        let core = Arc::new(Core::new(
            StateStore::open(root.join("homekhelper.db")).unwrap(),
        ));
        register_generation_plugins(&core, &generation)
            .await
            .unwrap();
        let plugin_id = "example.native-rust-v4-echo";
        let plugin = core.plugins.get(plugin_id).unwrap();
        assert_eq!(plugin.metadata().name, "Rust V4 Echo");
        assert_eq!(plugin.operations().len(), 1);

        let mut subject = homekhelper_auth::Subject::bootstrap_admin();
        subject.username = "native-rust-v4-integration".to_owned();
        let resource = format!("plugin:{plugin_id}");
        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "native-rust-v4-integration-allow".to_owned(),
                priority: 10,
                subject: homekhelper_core::AclSubject::User(subject.username.clone()),
                resource: resource.clone(),
                action: "app.open".to_owned(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let policy = core
            .policy
            .evaluate(
                &subject,
                &homekhelper_core::PolicyRequest {
                    resource: resource.clone(),
                    action: "app.open".to_owned(),
                    context: BTreeMap::new(),
                },
            )
            .await;
        assert!(policy.allowed);
        let context = homekhelper_plugin_api::InvocationContext::new(
            subject.clone(),
            homekhelper_api::core_invocation_authorizer(core.clone(), subject),
        )
        .with_authorized_decisions([homekhelper_plugin_api::InvocationAuthorizationDecision {
            resource,
            action: "app.open".to_owned(),
            allowed: policy.allowed,
        }])
        .unwrap();
        assert_eq!(
            plugin
                .invoke_with_context("echo", serde_json::json!({"message":"signed"}), context)
                .await
                .unwrap(),
            serde_json::json!({"message":"signed"})
        );

        core.plugins.shutdown().await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn signed_native_v4_manifest_routes_nested_resource_through_central_acl() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let plugin_directory = directory.join("plugins");
        let payload_directory = plugin_directory.join("payloads");
        fs::create_dir_all(&payload_directory).unwrap();
        let payload_path = payload_directory.join("policy.so");
        let source_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../homekhelper-plugin-runtime/examples/native_echo_v4.c");
        let include_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
        let compiler = Command::new("cc")
            .arg("-I")
            .arg(include_path)
            .args(["-shared", "-fPIC", "-o"])
            .arg(&payload_path)
            .arg(&source_path)
            .output()
            .unwrap();
        assert!(
            compiler.status.success(),
            "compile native V4 policy fixture: {}",
            String::from_utf8_lossy(&compiler.stderr)
        );

        let plugin_manifest_path = plugin_directory.join("example.native-v4.json");
        let plugin_manifest = serde_json::json!({
            "format_version": 1,
            "id": "example.native-v4-policy",
            "name": "Native V4 Policy",
            "version": "1.0.0",
            "kind": "native",
            "payload": "plugins/payloads/policy.so",
            "operations": [{
                "operation": {
                    "id": "check",
                    "title": "Check target access",
                    "description": "Check a generation-bound resource binding through central policy.",
                    "kind": "query",
                    "capability": "app.open",
                    "input_example": {"resource":"worker", "target":"private"}
                },
                "primary_resource": {
                    "json_pointer":"/resource",
                    "resource_prefix":"app:",
                    "action":"app.open"
                },
                "authorization_requirements": [{
                    "json_pointer":"/target",
                    "resource_prefix":"file:/",
                    "action":"file.read"
                }]
            }, {
                "operation": {
                    "id": "check-log",
                    "title": "Check optional log access",
                    "description": "Receive logging only when separately authorized.",
                    "kind": "query",
                    "capability": "app.open",
                    "input_example": {"resource":"worker", "target":"private"}
                },
                "host_capabilities": ["log"],
                "primary_resource": {
                    "json_pointer":"/resource",
                    "resource_prefix":"app:",
                    "action":"app.open"
                },
                "authorization_requirements": [{
                    "json_pointer":"/target",
                    "resource_prefix":"file:/",
                    "action":"file.read"
                }]
            }]
        });
        fs::write(
            &plugin_manifest_path,
            serde_json::to_vec(&plugin_manifest).unwrap(),
        )
        .unwrap();

        let signing_key = SigningKey::from_bytes(&[15; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut payload_sha256 = BTreeMap::new();
        for relative in [
            "plugins/example.native-v4.json",
            "plugins/payloads/policy.so",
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
            signing_public_key: Some(hex(&public_key)),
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

        let generation = verified_current_generation(&root).unwrap().unwrap();
        let core = Arc::new(Core::new(
            StateStore::open(root.join("homekhelper.db")).unwrap(),
        ));
        register_generation_plugins(&core, &generation)
            .await
            .unwrap();
        let plugin = core.plugins.get("example.native-v4-policy").unwrap();
        assert_eq!(plugin.operations().len(), 2);
        let input = serde_json::json!({"resource":"worker", "target":"private"});
        assert_eq!(
            plugin.operation_resource("check", &input).unwrap(),
            "app:worker"
        );
        let requirements = plugin
            .authorization_requirements("check", &input)
            .await
            .unwrap();
        assert_eq!(requirements.len(), 1);
        assert_eq!(requirements[0].resource, "file:/private");

        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "native-v4-primary-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "app:worker".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "native-v4-target-deny".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "file:/private".into(),
                action: "file.read".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        let subject = homekhelper_auth::Subject {
            id: uuid::Uuid::new_v4(),
            username: "alice".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        let primary = core
            .policy
            .evaluate(
                &subject,
                &homekhelper_core::PolicyRequest {
                    resource: "app:worker".into(),
                    action: "app.open".into(),
                    context: BTreeMap::new(),
                },
            )
            .await;
        let nested = core
            .policy
            .evaluate(
                &subject,
                &homekhelper_core::PolicyRequest {
                    resource: requirements[0].resource.clone(),
                    action: requirements[0].action.clone(),
                    context: BTreeMap::new(),
                },
            )
            .await;
        assert!(primary.allowed, "primary ACL should allow the operation");
        assert!(
            !nested.allowed,
            "nested resource ACL must deny before invoke"
        );

        // Exercise the entire signed-generation -> native adapter -> central authorizer path.
        // Operation permissions have already been checked above; the adapter must still ask the
        // central authorizer before exposing any optional host callback to the native plugin.
        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "native-v4-target-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "file:/private".into(),
                action: "file.read".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let decisions = [
            homekhelper_plugin_api::InvocationAuthorizationDecision {
                resource: "app:worker".into(),
                action: "app.open".into(),
                allowed: true,
            },
            homekhelper_plugin_api::InvocationAuthorizationDecision {
                resource: "file:/private".into(),
                action: "file.read".into(),
                allowed: true,
            },
        ];
        let invocation_context = || {
            homekhelper_plugin_api::InvocationContext::new(
                subject.clone(),
                homekhelper_api::core_invocation_authorizer(core.clone(), subject.clone()),
            )
            .with_authorized_decisions(decisions.clone())
            .unwrap()
        };
        let plugin = core.plugins.get("example.native-v4-policy").unwrap();
        let input = serde_json::json!({"resource":"worker", "target":"private"});
        assert_eq!(
            plugin
                .invoke_with_context("check", input.clone(), invocation_context())
                .await
                .unwrap(),
            serde_json::json!({"allowed":true,"missing":false})
        );
        assert_eq!(
            plugin
                .invoke_with_context("check-log", input.clone(), invocation_context())
                .await
                .unwrap(),
            serde_json::json!({"allowed":true,"missing":false,"logged":false}),
            "a signed host capability is a request, not an ACL grant"
        );
        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "native-v4-log-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "plugin:example.native-v4-policy".into(),
                action: "plugin.host.log".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        assert_eq!(
            plugin
                .invoke_with_context("check-log", input, invocation_context())
                .await
                .unwrap(),
            serde_json::json!({"allowed":true,"missing":false,"logged":true})
        );
        core.plugins.shutdown().await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
