use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::RwLock,
};

const APPS_NAMESPACE: &str = "apps";
const CATALOG_NAMESPACE: &str = "apps.catalog";
const STACKS_NAMESPACE: &str = "apps.stacks";
pub const APP_MANIFEST_VERSION: u32 = 1;
pub const APP_PACKAGE_FORMAT_VERSION: u32 = 1;
pub const APP_STACK_MANIFEST_VERSION: u32 = 1;
const MAX_DEPLOYMENT_PORTS: usize = 16;
const MAX_DEPLOYMENT_VOLUMES: usize = 32;
const MAX_DEPLOYMENT_NETWORKS: usize = 16;
const MAX_DEPLOYMENT_SECRETS: usize = 32;
const MAX_REQUESTED_CAPABILITIES: usize = 32;
const MAX_PRIVILEGED_ACCESS_REQUESTS: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub id: String,
    pub name: String,
    pub url: String,
    pub embed_url: Option<String>,
    pub icon: Option<String>,
    pub enabled: bool,
}

/// A named set of applications that share one runtime and an isolated application network.
/// Stack persistence is runtime-neutral; Docker, Podman, and Apple Container providers decide
/// which lifecycle features they can actually materialize.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AppStack {
    pub manifest_version: u32,
    pub id: String,
    pub name: String,
    pub runtime: AppStackRuntime,
    pub app_ids: Vec<String>,
    pub network: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppStackRuntime {
    Docker,
    Podman,
    AppleContainer,
}

/// Metadata-only catalog record. A catalog entry is not an installed application and may never
/// grant HomeKhelper plugin capabilities. Runtime providers consume this versioned contract later.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppCatalogEntry {
    pub manifest_version: u32,
    pub id: String,
    pub name: String,
    pub runtime: String,
    pub description: String,
    /// Optional immutable workload source. Catalog-only entries remain supported so an
    /// administrator can maintain launchers independently of a runtime provider.
    #[serde(default)]
    pub package: Option<AppPackage>,
}

/// A portable, reviewed catalog bundle.  Bundles are deliberately local input: fetching a
/// catalogue URL in the daemon would turn an administrative metadata action into an unbounded
/// network dependency.  A UI or `homectl` caller can download and verify a bundle using its own
/// trust policy, then submits this bounded document for an atomic import.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogImport {
    pub manifest_version: u32,
    pub entries: Vec<AppCatalogEntry>,
}

pub const APP_CATALOG_IMPORT_VERSION: u32 = 1;
const MAX_CATALOG_IMPORT_ENTRIES: usize = 256;

/// Versioned runtime payload metadata. It is not an instruction to execute a command: a matching
/// runtime provider must later consume this declared package through its own typed contract.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AppPackage {
    pub format_version: u32,
    /// OCI image reference pinned to a SHA-256 digest, never a mutable tag.
    pub image: String,
    /// Declarative, provider-neutral workload configuration. This intentionally is not a raw
    /// Compose document: a runtime provider maps these bounded fields to Docker or Podman.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<ContainerDeployment>,
}

/// Declarative workload details accepted by the HomeKhelper app CLI and catalog. The format is
/// deliberately narrow so it cannot become an arbitrary runtime-command escape hatch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ContainerDeployment {
    #[serde(default)]
    pub ports: Vec<PublishedPort>,
    #[serde(default)]
    pub volumes: Vec<ManagedVolume>,
    #[serde(default)]
    pub networks: Vec<AppNetwork>,
    #[serde(default)]
    pub secret_environment: Vec<SecretEnvironment>,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
    /// Requests that cross the ordinary workload isolation boundary. They are visible to an
    /// administrator before deployment and require a fresh browser elevation; this is never an
    /// implicit property of an OCI image.
    #[serde(default)]
    pub privileged_access: Vec<PrivilegedContainerAccess>,
    #[serde(default)]
    pub launcher: Option<AppLauncher>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PublishedPort {
    /// `None` keeps a port private to the selected application network.
    #[serde(default)]
    pub host_port: Option<u16>,
    pub container_port: u16,
    pub protocol: TransportProtocol,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ManagedVolume {
    pub name: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    /// Identifier of an administrator-registered storage root. This is deliberately an ID, not
    /// a path: runtime providers resolve it through the privileged helper's root-owned registry.
    /// Omitting it selects the helper's `default` root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_root: Option<String>,
    /// Requested only for a managed Btrfs subvolume. A provider must reject it when the storage
    /// root is not Btrfs; it must never silently apply a host-wide compression setting.
    #[serde(default)]
    pub btrfs_compression: Option<BtrfsCompression>,
    /// Dedicated macOS volume allocation. The container must already be enrolled by an
    /// administrator in the privileged provider; host paths cannot appear in this intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apfs: Option<ApfsVolumeAllocation>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApfsVolumeAllocation {
    pub id: uuid::Uuid,
    pub container: uuid::Uuid,
    pub quota_bytes: u64,
    #[serde(default)]
    pub reserve_bytes: u64,
}

impl ApfsVolumeAllocation {
    fn validate(&self) -> Result<()> {
        if self.id.is_nil()
            || self.container.is_nil()
            || self.quota_bytes < 1024 * 1024
            || self.reserve_bytes > self.quota_bytes
        {
            bail!("APFS volume identity, quota, or reserve is invalid")
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BtrfsCompression {
    Zstd,
    Lzo,
    Zlib,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AppNetwork {
    pub name: String,
    pub exposure: NetworkExposure,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkExposure {
    Internal,
    Lan,
    Tailnet,
    External,
}

/// High-risk runtime access that must be approved through the same fresh-password flow used for
/// other protected host actions. Arbitrary host paths and arbitrary Linux capabilities are not
/// representable here on purpose.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedContainerAccess {
    ContainerRuntimeSocket,
    HostNetwork,
    HostPidNamespace,
    ManagedDeviceAccess,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SecretEnvironment {
    pub environment: String,
    /// An opaque SecretStore key, never a secret value.
    pub secret_ref: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AppLauncher {
    pub container_port: u16,
    #[serde(default = "default_launcher_path")]
    pub path: String,
}

/// A deliberately constrained Compose import. It is an input format, not a pass-through to a
/// Docker or Podman CLI: unsupported Compose keys are rejected before a runtime sees them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComposeImport {
    pub services: Vec<ComposeService>,
    pub networks: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComposeService {
    pub id: String,
    pub image: String,
    pub container_name: Option<String>,
    pub networks: Vec<String>,
    pub ports: Vec<PublishedPort>,
    pub volumes: Vec<ManagedVolume>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeDocument {
    #[serde(default)]
    version: Option<serde_json::Value>,
    services: BTreeMap<String, ComposeServiceInput>,
    #[serde(default)]
    networks: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    volumes: BTreeMap<String, Option<ComposeManagedVolumeDefinition>>,
}

/// The only Compose extension understood for named managed volumes. It is intentionally placed
/// on the top-level `volumes` object so every service using a volume receives the same reviewed
/// policy, while the importer still never accepts host bind mounts or runtime-specific options.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeManagedVolumeDefinition {
    #[serde(default, rename = "x-homekhelper")]
    homekhelper: Option<ComposeManagedVolumeOptions>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeManagedVolumeOptions {
    #[serde(default)]
    storage_root: Option<String>,
    #[serde(default)]
    btrfs_compression: Option<BtrfsCompression>,
    #[serde(default)]
    apfs: Option<ApfsVolumeAllocation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeServiceInput {
    image: String,
    #[serde(default)]
    container_name: Option<String>,
    #[serde(default)]
    networks: Vec<String>,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    volumes: Vec<String>,
}

/// Parse services, numeric TCP ports, named networks, and declared managed volumes from a safe
/// Compose subset. Host bind mounts, environment literals, command overrides, privileged mode,
/// and extension keys are intentionally not accepted; they need typed HomeKhelper equivalents.
pub fn parse_compose_subset(document: &str) -> Result<ComposeImport> {
    if document.len() > 1024 * 1024 {
        return Err(anyhow!("Compose document must contain at most 1 MiB"));
    }
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 32,
            max_events: 32_768,
            max_nodes: 16_384,
            max_total_scalar_bytes: 1024 * 1024,
            max_aliases: 128,
            max_anchors: 128,
            max_documents: 1,
        },
    };
    let parsed: ComposeDocument = serde_saphyr::from_str_with_options(document, options)
        .map_err(|error| anyhow!("Compose document is not in the supported subset: {error}"))?;
    let _ = parsed.version;
    if parsed.services.is_empty()
        || parsed.services.len() > 64
        || parsed.networks.len() > 32
        || parsed.volumes.len() > MAX_DEPLOYMENT_VOLUMES
    {
        return Err(anyhow!(
            "Compose document exceeds supported service or network limits"
        ));
    }
    let declared_networks: BTreeSet<_> = parsed.networks.keys().cloned().collect();
    if declared_networks
        .iter()
        .any(|name| !portable_identifier(name))
    {
        return Err(anyhow!("Compose network name is invalid"));
    }
    let declared_volumes: BTreeSet<_> = parsed.volumes.keys().cloned().collect();
    if declared_volumes
        .iter()
        .any(|name| !portable_identifier(name))
    {
        return Err(anyhow!("Compose managed volume name is invalid"));
    }
    let mut services = Vec::with_capacity(parsed.services.len());
    for (id, service) in parsed.services {
        if !portable_identifier(&id)
            || service
                .container_name
                .as_deref()
                .is_some_and(|name| !portable_identifier(name))
        {
            return Err(anyhow!("Compose service identifier is invalid"));
        }
        validate_app_package(&AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: service.image.clone(),
            deployment: None,
        })?;
        if service.networks.len() > MAX_DEPLOYMENT_NETWORKS
            || service
                .networks
                .iter()
                .any(|network| !declared_networks.contains(network))
            || service.networks.iter().collect::<BTreeSet<_>>().len() != service.networks.len()
        {
            return Err(anyhow!("Compose service network assignment is invalid"));
        }
        let mut ports = Vec::with_capacity(service.ports.len());
        for port in service.ports {
            ports.push(parse_compose_port(&port)?);
        }
        if ports.len() > MAX_DEPLOYMENT_PORTS {
            return Err(anyhow!("Compose service has too many ports"));
        }
        let mut volumes = Vec::with_capacity(service.volumes.len());
        for volume in service.volumes {
            let mut volume = parse_compose_managed_volume(&volume)?;
            if !declared_volumes.contains(&volume.name) {
                return Err(anyhow!(
                    "Compose service references an undeclared managed volume"
                ));
            }
            let definition = parsed
                .volumes
                .get(&volume.name)
                .expect("declared Compose volume was checked above")
                .as_ref()
                .and_then(|definition| definition.homekhelper.as_ref());
            if let Some(definition) = definition {
                if definition
                    .storage_root
                    .as_deref()
                    .is_some_and(|root| !portable_identifier(root))
                {
                    return Err(anyhow!("Compose managed volume storage root is invalid"));
                }
                volume.storage_root = definition.storage_root.clone();
                volume.btrfs_compression = definition.btrfs_compression.clone();
                volume.apfs = definition.apfs.clone();
                if let Some(apfs) = &volume.apfs {
                    apfs.validate()?;
                    if volume.storage_root.is_some() || volume.btrfs_compression.is_some() {
                        bail!("APFS volume allocation cannot also select Btrfs or a storage root")
                    }
                }
            }
            volumes.push(volume);
        }
        if volumes.len() > MAX_DEPLOYMENT_VOLUMES
            || volumes
                .iter()
                .map(|volume| &volume.name)
                .collect::<BTreeSet<_>>()
                .len()
                != volumes.len()
        {
            return Err(anyhow!("Compose service managed volumes are invalid"));
        }
        services.push(ComposeService {
            id,
            image: service.image,
            container_name: service.container_name,
            networks: service.networks,
            ports,
            volumes,
        });
    }
    Ok(ComposeImport {
        services,
        networks: declared_networks.into_iter().collect(),
    })
}

fn parse_compose_port(value: &str) -> Result<PublishedPort> {
    let (host_port, container_port) = value
        .split_once(':')
        .ok_or_else(|| anyhow!("Compose port must use host:container numeric syntax"))?;
    if host_port.contains(':') || container_port.contains('/') {
        return Err(anyhow!(
            "Compose ports support numeric TCP host:container only"
        ));
    }
    let host_port = host_port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("Compose host port is invalid"))?;
    let container_port = container_port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("Compose container port is invalid"))?;
    Ok(PublishedPort {
        host_port: Some(host_port),
        container_port,
        protocol: TransportProtocol::Tcp,
    })
}

fn parse_compose_managed_volume(value: &str) -> Result<ManagedVolume> {
    let (mapping, read_only) = value
        .strip_suffix(":ro")
        .map_or((value, false), |mapping| (mapping, true));
    let (name, mount_path) = mapping
        .split_once(':')
        .ok_or_else(|| anyhow!("Compose managed volume must use NAME:/container/path[:ro]"))?;
    if !portable_identifier(name) || !valid_container_path(mount_path) {
        return Err(anyhow!("Compose managed volume is invalid"));
    }
    Ok(ManagedVolume {
        name: name.into(),
        mount_path: mount_path.into(),
        read_only,
        storage_root: None,
        btrfs_compression: None,
        apfs: None,
    })
}

fn default_launcher_path() -> String {
    "/".into()
}

/// Compose is imported as catalog metadata only. Every runtime below consumes the same bounded,
/// provider-neutral deployment fields; platform-specific materialization happens later.
fn supported_compose_runtime(runtime: &str) -> bool {
    matches!(runtime, "docker" | "podman" | "apple_container")
}

/// Convert one constrained Compose project into catalog records without ever forwarding the
/// document to a runtime. Compose's implicit project namespace matters here: allowing imported
/// `backend` or `default` network names through unchanged could join an unrelated application
/// stack. Every materialized network is therefore namespaced by the reviewed import prefix.
///
/// Managed container volumes are deliberately per-workload today (which is what lets the
/// storage provider create an isolated Btrfs subvolume). A named Compose volume shared by two
/// services cannot be represented honestly by that contract, so reject it rather than creating
/// two silently divergent data directories.
fn compose_catalog_entries(
    runtime: &str,
    prefix: &str,
    document: &str,
) -> Result<Vec<AppCatalogEntry>> {
    let imported = parse_compose_subset(document)?;
    let mut volume_owners = BTreeMap::new();
    for service in &imported.services {
        for volume in &service.volumes {
            if let Some(owner) = volume_owners.insert(volume.name.as_str(), service.id.as_str()) {
                bail!(
                    "Compose managed volume {} is shared by services {owner} and {}; shared volumes are not supported by the managed-volume provider",
                    volume.name,
                    service.id,
                );
            }
        }
    }

    imported
        .services
        .into_iter()
        .map(|service| {
            let networks = if service.networks.is_empty() {
                vec![compose_project_network(prefix, "default")?]
            } else {
                service
                    .networks
                    .into_iter()
                    .map(|network| compose_project_network(prefix, &network))
                    .collect::<Result<Vec<_>>>()?
            };
            let entry = AppCatalogEntry {
                manifest_version: APP_MANIFEST_VERSION,
                id: format!("{prefix}-{}", service.id),
                name: service.container_name.unwrap_or(service.id),
                runtime: runtime.into(),
                description: format!("Imported Compose service in {prefix}"),
                package: Some(AppPackage {
                    format_version: APP_PACKAGE_FORMAT_VERSION,
                    image: service.image,
                    deployment: Some(ContainerDeployment {
                        ports: service.ports,
                        volumes: service.volumes,
                        networks: networks
                            .into_iter()
                            .map(|name| AppNetwork {
                                name,
                                exposure: NetworkExposure::Internal,
                            })
                            .collect(),
                        secret_environment: Vec::new(),
                        requested_capabilities: Vec::new(),
                        privileged_access: Vec::new(),
                        launcher: None,
                    }),
                }),
            };
            AppsPlugin::validate_catalog(&entry)?;
            Ok(entry)
        })
        .collect()
}

fn compose_project_network(prefix: &str, network: &str) -> Result<String> {
    let name = format!("{prefix}-{network}");
    if !portable_identifier(&name) {
        bail!("Compose project network name is too long or invalid")
    }
    Ok(name)
}

#[derive(Default)]
pub struct AppsPlugin {
    state: RwLock<Option<StateStore>>,
}

impl AppsPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow!("plugin not initialized"))
    }
    fn list(&self) -> Result<Vec<App>> {
        let mut apps: Vec<App> = self
            .store()?
            .list(APPS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        apps.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(apps)
    }
    fn validate(app: &App) -> Result<()> {
        if !portable_identifier(&app.id) {
            return Err(anyhow!("app id must be a portable identifier"));
        }
        if app.name.trim().is_empty() || app.name.len() > 128 {
            return Err(anyhow!(
                "app name must contain between 1 and 128 characters"
            ));
        }
        validate_url(&app.url)?;
        if let Some(embed_url) = &app.embed_url {
            validate_url(embed_url)?;
        }
        Ok(())
    }
    fn catalog(&self) -> Result<Vec<AppCatalogEntry>> {
        let mut entries: Vec<AppCatalogEntry> = self
            .store()?
            .list(CATALOG_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        entries.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(entries)
    }

    /// Persist an imported Compose project as one all-or-nothing catalog transition.
    ///
    /// Compose import is deliberately an *import*, not a catalogue update mechanism. Refusing an
    /// existing ID avoids silently replacing a reviewed immutable workload definition merely
    /// because another project happened to use the same prefix. The SQLite transaction means a
    /// collision or storage error cannot leave only part of a multi-service project available.
    fn insert_compose_catalog_entries(&self, entries: &[AppCatalogEntry]) -> Result<()> {
        self.insert_catalog_entries_if_absent(entries, "Compose import")
    }

    /// Insert a reviewed catalog bundle as one all-or-nothing transition. Existing identifiers
    /// are never overwritten: replacing a pinned image is an explicit `upsert_catalog` action
    /// which remains separately auditable.
    fn insert_catalog_entries_if_absent(
        &self,
        entries: &[AppCatalogEntry],
        source: &str,
    ) -> Result<()> {
        let serialized = entries
            .iter()
            .map(|entry| Ok((entry.id.as_str(), serde_json::to_string(entry)?)))
            .collect::<Result<Vec<_>>>()?;
        self.store()?.transaction(|transaction| {
            for (id, value) in &serialized {
                let inserted = transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
                    (CATALOG_NAMESPACE, *id, value),
                )?;
                if inserted != 1 {
                    bail!(
                        "{source} conflicts with existing catalog entry {id}; choose a different identifier or remove it explicitly"
                    );
                }
            }
            Ok(())
        })
    }

    fn import_catalog(&self, bundle: CatalogImport) -> Result<Vec<AppCatalogEntry>> {
        if bundle.manifest_version != APP_CATALOG_IMPORT_VERSION
            || bundle.entries.is_empty()
            || bundle.entries.len() > MAX_CATALOG_IMPORT_ENTRIES
        {
            bail!("catalog import manifest is incompatible or has an invalid entry count")
        }
        let mut ids = BTreeSet::new();
        for entry in &bundle.entries {
            Self::validate_catalog(entry)?;
            if !ids.insert(entry.id.as_str()) {
                bail!("catalog import contains duplicate entry {}", entry.id);
            }
        }
        self.insert_catalog_entries_if_absent(&bundle.entries, "Catalog import")?;
        Ok(bundle.entries)
    }
    fn stacks(&self) -> Result<Vec<AppStack>> {
        let mut stacks: Vec<AppStack> = self
            .store()?
            .list(STACKS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        stacks.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(stacks)
    }

    /// Reject metadata removal that would leave a persisted stack pointing at a missing member.
    /// Runtime teardown is deliberately owned by Docker/Podman providers; `apps.core` only
    /// protects its own declarative graph. Callers must remove or amend the stack first, then
    /// remove the launcher/catalog record after the workload has been stopped and removed.
    fn ensure_not_referenced_by_stack(&self, app_id: &str) -> Result<()> {
        if let Some(stack) = self
            .stacks()?
            .into_iter()
            .find(|stack| stack.app_ids.iter().any(|member| member == app_id))
        {
            bail!(
                "application {app_id} is still referenced by stack {}; remove or update that stack first",
                stack.id
            );
        }
        Ok(())
    }

    /// A reviewed catalog package remains the source of truth for an installed launcher. Do not
    /// permit its removal while the launcher exists: otherwise a later stack operation would
    /// lose the digest-pinned runtime declaration needed to validate the workload.
    fn ensure_catalog_is_not_installed_or_stacked(&self, app_id: &str) -> Result<()> {
        if self.list()?.iter().any(|app| app.id == app_id) {
            bail!("catalog entry {app_id} is installed; remove the workload and launcher first");
        }
        self.ensure_not_referenced_by_stack(app_id)
    }
    fn validate_catalog(entry: &AppCatalogEntry) -> Result<()> {
        if entry.manifest_version != APP_MANIFEST_VERSION || !portable_identifier(&entry.id) {
            return Err(anyhow!(
                "app catalog manifest is incompatible or has an invalid id"
            ));
        }
        if entry.name.trim().is_empty()
            || entry.name.len() > 128
            || entry.description.len() > 2048
            || !matches!(
                entry.runtime.as_str(),
                "docker" | "podman" | "apple_container" | "native" | "system_service" | "vm"
            )
        {
            return Err(anyhow!("app catalog entry has invalid metadata"));
        }
        if let Some(package) = &entry.package {
            if !matches!(
                entry.runtime.as_str(),
                "docker" | "podman" | "apple_container"
            ) {
                return Err(anyhow!(
                    "only container runtime catalog entries may declare an image package"
                ));
            }
            validate_app_package(package)?;
            if entry.runtime != "apple_container"
                && package.deployment.as_ref().is_some_and(|deployment| {
                    deployment
                        .volumes
                        .iter()
                        .any(|volume| volume.apfs.is_some())
                })
            {
                bail!("explicit APFS allocations currently require the Apple Container runtime")
            }
        }
        Ok(())
    }
    fn validate_stack(stack: &AppStack) -> Result<()> {
        if stack.manifest_version != APP_STACK_MANIFEST_VERSION
            || !portable_identifier(&stack.id)
            || !portable_identifier(&stack.network)
            || stack.name.trim().is_empty()
            || stack.name.len() > 128
            || stack.app_ids.is_empty()
            || stack.app_ids.len() > 64
            || stack.app_ids.iter().any(|id| !portable_identifier(id))
            || stack.app_ids.iter().collect::<BTreeSet<_>>().len() != stack.app_ids.len()
        {
            return Err(anyhow!("application stack has invalid metadata"));
        }
        Ok(())
    }

    fn validate_stack_members(
        stack: &AppStack,
        apps: &[App],
        catalog: &[AppCatalogEntry],
    ) -> Result<()> {
        let runtime = match stack.runtime {
            AppStackRuntime::Docker => "docker",
            AppStackRuntime::Podman => "podman",
            AppStackRuntime::AppleContainer => "apple_container",
        };
        if stack.app_ids.iter().any(|id| {
            let Some(entry) = catalog.iter().find(|entry| {
                entry.id == *id && entry.runtime == runtime && entry.package.is_some()
            }) else {
                return true;
            };
            !apps.iter().any(|app| app.id == *id)
                || matches!(stack.runtime, AppStackRuntime::AppleContainer)
                    && !entry
                        .package
                        .as_ref()
                        .and_then(|package| package.deployment.as_ref())
                        .is_some_and(|deployment| {
                            deployment
                                .networks
                                .iter()
                                .any(|network| network.name == stack.network)
                        })
        }) {
            return Err(anyhow!(
                "every stack workload must be deployed and have a catalog package for the selected runtime; Apple Container workloads must declare the stack network before creation"
            ));
        }
        Ok(())
    }
}

fn validate_app_package(package: &AppPackage) -> Result<()> {
    if package.format_version != APP_PACKAGE_FORMAT_VERSION {
        return Err(anyhow!("app package format is incompatible"));
    }
    let Some((repository, digest)) = package.image.split_once("@sha256:") else {
        return Err(anyhow!(
            "app package image must be pinned to a SHA-256 digest"
        ));
    };
    if repository.is_empty()
        || repository.len() > 512
        || repository.contains("..")
        || repository.starts_with('/')
        || repository.ends_with('/')
        || !repository.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(anyhow!("app package image reference is invalid"));
    }
    if let Some(deployment) = &package.deployment {
        validate_container_deployment(deployment)?;
    }
    Ok(())
}

fn validate_container_deployment(deployment: &ContainerDeployment) -> Result<()> {
    if deployment.ports.len() > MAX_DEPLOYMENT_PORTS
        || deployment.volumes.len() > MAX_DEPLOYMENT_VOLUMES
        || deployment.networks.len() > MAX_DEPLOYMENT_NETWORKS
        || deployment.secret_environment.len() > MAX_DEPLOYMENT_SECRETS
        || deployment.requested_capabilities.len() > MAX_REQUESTED_CAPABILITIES
        || deployment.privileged_access.len() > MAX_PRIVILEGED_ACCESS_REQUESTS
    {
        return Err(anyhow!("container deployment exceeds a manifest limit"));
    }

    let mut published_ports = BTreeSet::new();
    for port in &deployment.ports {
        if port.container_port == 0 || port.host_port == Some(0) {
            return Err(anyhow!("container ports must be between 1 and 65535"));
        }
        if let Some(host_port) = port.host_port
            && !published_ports.insert((host_port, &port.protocol))
        {
            return Err(anyhow!(
                "a host port may only be published once per protocol"
            ));
        }
    }

    let mut volume_names = BTreeSet::new();
    let mut apfs_ids = BTreeSet::new();
    for volume in &deployment.volumes {
        if let Some(apfs) = &volume.apfs {
            apfs.validate()?;
            if !apfs_ids.insert(apfs.id)
                || volume.storage_root.is_some()
                || volume.btrfs_compression.is_some()
            {
                bail!("APFS allocations must be unique and cannot select Btrfs or a storage root")
            }
        }
        if !portable_identifier(&volume.name)
            || !volume_names.insert(&volume.name)
            || !valid_container_path(&volume.mount_path)
            || volume
                .storage_root
                .as_deref()
                .is_some_and(|root| !portable_identifier(root))
        {
            return Err(anyhow!(
                "managed volume has an invalid name, storage root, or mount path"
            ));
        }
    }

    let mut network_names = BTreeSet::new();
    for network in &deployment.networks {
        if !portable_identifier(&network.name) || !network_names.insert(&network.name) {
            return Err(anyhow!(
                "application network names must be unique identifiers"
            ));
        }
    }

    let mut environment_names = BTreeSet::new();
    for secret in &deployment.secret_environment {
        if !valid_environment_name(&secret.environment)
            || !portable_identifier(&secret.secret_ref)
            || !environment_names.insert(&secret.environment)
        {
            return Err(anyhow!("secret environment mappings are invalid"));
        }
    }

    if deployment
        .requested_capabilities
        .iter()
        .any(|capability| !valid_capability(capability))
    {
        return Err(anyhow!("requested application capability is invalid"));
    }
    if deployment
        .requested_capabilities
        .iter()
        .collect::<BTreeSet<_>>()
        .len()
        != deployment.requested_capabilities.len()
    {
        return Err(anyhow!("requested application capabilities must be unique"));
    }
    if deployment
        .privileged_access
        .iter()
        .collect::<BTreeSet<_>>()
        .len()
        != deployment.privileged_access.len()
    {
        return Err(anyhow!(
            "privileged container access requests must be unique"
        ));
    }

    if let Some(launcher) = &deployment.launcher
        && (launcher.container_port == 0 || !valid_launcher_path(&launcher.path))
    {
        return Err(anyhow!("application launcher is invalid"));
    }
    Ok(())
}

/// Whether deploying this package must prompt for fresh administrator confirmation. Runtime
/// providers must also enforce this server-side; this helper only lets UIs present a precise
/// warning before they submit a deployment request.
pub fn package_requires_administrator_elevation(package: &AppPackage) -> bool {
    package
        .deployment
        .as_ref()
        .is_some_and(|deployment| !deployment.privileged_access.is_empty())
}

fn valid_container_path(value: &str) -> bool {
    value.len() > 1
        && value.len() <= 512
        && value.starts_with('/')
        && !value.contains('\0')
        && !value.split('/').any(|segment| segment == "..")
        && !matches!(
            value,
            "/proc" | "/proc/" | "/sys" | "/sys/" | "/dev" | "/dev/"
        )
}

fn valid_environment_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_uppercase() || (index > 0 && byte.is_ascii_digit())
        })
}

fn valid_capability(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

fn valid_launcher_path(value: &str) -> bool {
    value.len() <= 512
        && value.starts_with('/')
        && !value.contains('\0')
        && !value.split('/').any(|segment| segment == "..")
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_url(value: &str) -> Result<()> {
    let parsed = url::Url::parse(value).map_err(|_| anyhow!("app URL is invalid"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(anyhow!(
            "app URLs must be absolute http or https URLs without credentials"
        ));
    }
    Ok(())
}

#[async_trait]
impl Plugin for AppsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "apps.core".into(),
            name: "Apps".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }
    async fn init(&self, ctx: PluginContext) -> Result<()> {
        *self.state.write().unwrap() = Some(ctx.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![
            UiContribution::Page {
                route: "/apps".into(),
                title: "Apps".into(),
                icon: "grid".into(),
            },
            UiContribution::Widget {
                id: "apps".into(),
                title: "Applications".into(),
                kind: "apps".into(),
            },
        ]
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","apps":self.list().map(|x|x.len()).unwrap_or(0)})
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List applications".into(),
                description: "List configured applications.".into(),
                kind: OperationKind::Query,
                // Listing enters the Apps workspace, while each result is subsequently filtered
                // against its own `app:<id> / app.view` rule in `invoke_with_context`.  Keeping
                // these two boundaries distinct lets an administrator grant access to one app
                // without accidentally exposing every configured launcher.
                capability: "plugin.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "list_catalog".into(),
                title: "List application catalog".into(),
                description:
                    "List versioned application metadata; entries are not installed workloads."
                        .into(),
                kind: OperationKind::Query,
                capability: "app.catalog.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert_catalog".into(),
                title: "Add or update catalog entry".into(),
                description:
                    "Persist a versioned application catalog record without installing it.".into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"id":"jellyfin","name":"Jellyfin","runtime":"docker","description":"Media server","package":{"format_version":1,"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}),
            },
            PluginOperation {
                id: "import_catalog".into(),
                title: "Import reviewed catalog bundle".into(),
                description: "Atomically import a bounded local catalog bundle. Existing entries are never replaced.".into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"entries":[{"manifest_version":1,"id":"jellyfin","name":"Jellyfin","runtime":"docker","description":"Media server","package":{"format_version":1,"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}]}),
            },
            PluginOperation {
                id: "remove_catalog".into(),
                title: "Remove application catalog entry".into(),
                description: "Remove catalog metadata without changing any installed workload."
                    .into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "list_stacks".into(),
                title: "List application stacks".into(),
                description: "List persisted Docker, Podman, or Apple Container stack metadata."
                    .into(),
                kind: OperationKind::Query,
                capability: "app.stack.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert_stack".into(),
                title: "Add or update application stack".into(),
                description: "Persist a runtime-neutral application stack definition.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"id":"media","name":"Media","runtime":"docker","app_ids":["jellyfin"],"network":"media-private","enabled":true}),
            },
            PluginOperation {
                id: "remove_stack".into(),
                title: "Remove application stack metadata".into(),
                description: "Remove a stack definition without changing its workloads.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"media"}),
            },
            PluginOperation {
                id: "validate_compose".into(),
                title: "Validate Compose import".into(),
                description: "Validate a restricted Compose YAML document without invoking a container runtime.".into(),
                kind: OperationKind::Command,
                capability: "app.compose.import".into(),
                input_example: serde_json::json!({"document":"services:\n  web:\n    image: registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "import_compose".into(),
                title: "Import Compose catalog entries".into(),
                description: "Convert a restricted Compose document into versioned Docker, Podman, or Apple Container catalog entries without deploying workloads.".into(),
                kind: OperationKind::Command,
                capability: "app.compose.import".into(),
                input_example: serde_json::json!({"runtime":"docker","prefix":"media","document":"services:\n  web:\n    image: registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Add or update application".into(),
                description: "Persist an application launcher entry.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","name":"Jellyfin","url":"https://media.example","embed_url":null,"icon":null,"enabled":true}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove application".into(),
                description: "Remove an application entry.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "list_catalog" | "list_stacks" => Ok("plugin:apps.core".into()),
            "validate_compose" | "import_compose" => Ok("plugin:apps.core".into()),
            "import_catalog" => Ok("plugin:apps.core".into()),
            "upsert" | "remove" | "upsert_catalog" | "remove_catalog" | "upsert_stack"
            | "remove_stack" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                Ok(format!("app:{id}"))
            }
            _ => Err(anyhow!("unknown operation {operation}")),
        }
    }
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation != "list" {
            return self.invoke(operation, input).await;
        }
        let mut visible = Vec::new();
        for app in self.list()? {
            if !app.enabled {
                continue;
            }
            if context.can(&format!("app:{}", app.id), "app.view").await? {
                visible.push(app);
            }
        }
        Ok(serde_json::to_value(visible)?)
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let app: App = serde_json::from_value(input)?;
                Self::validate(&app)?;
                self.store()?
                    .put(APPS_NAMESPACE, &app.id, &serde_json::to_string(&app)?)?;
                Ok(serde_json::to_value(app)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                self.ensure_not_referenced_by_stack(id)?;
                self.store()?.delete(APPS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "list_catalog" => Ok(serde_json::to_value(self.catalog()?)?),
            "upsert_catalog" => {
                let entry: AppCatalogEntry = serde_json::from_value(input)?;
                Self::validate_catalog(&entry)?;
                self.store()?.put(
                    CATALOG_NAMESPACE,
                    &entry.id,
                    &serde_json::to_string(&entry)?,
                )?;
                Ok(serde_json::to_value(entry)?)
            }
            "import_catalog" => {
                let bundle: CatalogImport = serde_json::from_value(input)?;
                Ok(serde_json::to_value(self.import_catalog(bundle)?)?)
            }
            "remove_catalog" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("catalog id is required"))?;
                self.ensure_catalog_is_not_installed_or_stacked(id)?;
                self.store()?.delete(CATALOG_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "list_stacks" => Ok(serde_json::to_value(self.stacks()?)?),
            "upsert_stack" => {
                let stack: AppStack = serde_json::from_value(input)?;
                Self::validate_stack(&stack)?;
                Self::validate_stack_members(&stack, &self.list()?, &self.catalog()?)?;
                self.store()?
                    .put(STACKS_NAMESPACE, &stack.id, &serde_json::to_string(&stack)?)?;
                Ok(serde_json::to_value(stack)?)
            }
            "remove_stack" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("stack id is required"))?;
                self.store()?.delete(STACKS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "validate_compose" => {
                let document = input
                    .get("document")
                    .and_then(serde_json::Value::as_str)
                    .filter(|document| !document.is_empty() && document.len() <= 256 * 1024)
                    .ok_or_else(|| anyhow!("Compose document must contain at most 256 KiB"))?;
                Ok(serde_json::to_value(parse_compose_subset(document)?)?)
            }
            "import_compose" => {
                let document = input
                    .get("document")
                    .and_then(serde_json::Value::as_str)
                    .filter(|document| !document.is_empty() && document.len() <= 256 * 1024)
                    .ok_or_else(|| anyhow!("Compose document must contain at most 256 KiB"))?;
                let runtime = input
                    .get("runtime")
                    .and_then(serde_json::Value::as_str)
                    .filter(|runtime| supported_compose_runtime(runtime))
                    .ok_or_else(|| {
                        anyhow!(
                            "Compose imports require docker, podman, or apple_container runtime"
                        )
                    })?;
                let prefix = input
                    .get("prefix")
                    .and_then(serde_json::Value::as_str)
                    .filter(|prefix| portable_identifier(prefix))
                    .ok_or_else(|| anyhow!("Compose import prefix is required"))?;
                let entries = compose_catalog_entries(runtime, prefix, document)?;
                self.insert_compose_catalog_entries(&entries)?;
                Ok(serde_json::to_value(entries)?)
            }
            _ => Err(anyhow!("unknown operation {operation}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(url: &str) -> App {
        App {
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            url: url.into(),
            embed_url: None,
            icon: None,
            enabled: true,
        }
    }

    #[test]
    fn launcher_urls_must_use_safe_web_schemes() {
        for url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://media.example path",
            "https://?missing-host",
            "https://alice:password@media.example",
        ] {
            assert!(
                AppsPlugin::validate(&app(url)).is_err(),
                "{url} must be rejected"
            );
        }
        assert!(AppsPlugin::validate(&app("https://media.example")).is_ok());
        assert!(AppsPlugin::validate(&app("http://127.0.0.1:8096")).is_ok());
    }

    #[test]
    fn launcher_ids_must_not_contain_path_components() {
        let mut invalid = app("https://media.example");
        invalid.id = "../jellyfin".into();
        assert!(AppsPlugin::validate(&invalid).is_err());
    }

    #[test]
    fn mutations_target_the_individual_application_resource() {
        let plugin = AppsPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"jellyfin"}))
                .unwrap(),
            "app:jellyfin"
        );
        assert!(
            plugin
                .operation_resource("remove", &serde_json::json!({"id":"../unsafe"}))
                .is_err()
        );
    }

    #[test]
    fn catalog_schema_is_versioned_and_rejects_unknown_runtimes() {
        let valid = AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            runtime: "docker".into(),
            description: "Media server".into(),
            package: None,
        };
        assert!(AppsPlugin::validate_catalog(&valid).is_ok());
        let mut incompatible = valid.clone();
        incompatible.manifest_version += 1;
        assert!(AppsPlugin::validate_catalog(&incompatible).is_err());
        incompatible.manifest_version = APP_MANIFEST_VERSION;
        incompatible.runtime = "shell".into();
        assert!(AppsPlugin::validate_catalog(&incompatible).is_err());
    }

    #[test]
    fn container_catalog_packages_require_immutable_digest_references() {
        let package = AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
            deployment: None,
        };
        assert!(validate_app_package(&package).is_ok());
        let mut mutable = package.clone();
        mutable.image = "registry.example/jellyfin:latest".into();
        assert!(validate_app_package(&mutable).is_err());
        let mut incompatible = package;
        incompatible.format_version += 1;
        assert!(validate_app_package(&incompatible).is_err());
    }

    #[test]
    fn deployment_is_declarative_and_rejects_unsafe_mounts_or_secret_values() {
        let package = AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/app@sha256:{}", "b".repeat(64)),
            deployment: Some(ContainerDeployment {
                ports: vec![PublishedPort {
                    host_port: Some(8080),
                    container_port: 8080,
                    protocol: TransportProtocol::Tcp,
                }],
                volumes: vec![ManagedVolume {
                    name: "app-data".into(),
                    mount_path: "/var/lib/app".into(),
                    read_only: false,
                    storage_root: Some("fast-btrfs".into()),
                    btrfs_compression: Some(BtrfsCompression::Zstd),
                    apfs: None,
                }],
                networks: vec![AppNetwork {
                    name: "private".into(),
                    exposure: NetworkExposure::Internal,
                }],
                secret_environment: vec![SecretEnvironment {
                    environment: "DATABASE_PASSWORD".into(),
                    secret_ref: "app-db-password".into(),
                }],
                requested_capabilities: vec!["files.read".into()],
                privileged_access: vec![PrivilegedContainerAccess::ManagedDeviceAccess],
                launcher: Some(AppLauncher {
                    container_port: 8080,
                    path: "/".into(),
                }),
            }),
        };
        assert!(validate_app_package(&package).is_ok());
        assert!(package_requires_administrator_elevation(&package));

        let mut unsafe_package = package.clone();
        unsafe_package.deployment.as_mut().unwrap().volumes[0].mount_path = "/proc".into();
        assert!(validate_app_package(&unsafe_package).is_err());

        unsafe_package = package;
        unsafe_package
            .deployment
            .as_mut()
            .unwrap()
            .secret_environment[0]
            .environment = "password=plaintext".into();
        assert!(validate_app_package(&unsafe_package).is_err());
    }

    #[test]
    fn ordinary_deployments_do_not_require_administrator_elevation() {
        let package = AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/app@sha256:{}", "c".repeat(64)),
            deployment: Some(ContainerDeployment {
                ports: Vec::new(),
                volumes: Vec::new(),
                networks: Vec::new(),
                secret_environment: Vec::new(),
                requested_capabilities: Vec::new(),
                privileged_access: Vec::new(),
                launcher: None,
            }),
        };
        assert!(validate_app_package(&package).is_ok());
        assert!(!package_requires_administrator_elevation(&package));
    }

    #[test]
    fn catalog_removal_uses_the_catalog_capability_and_individual_resource() {
        let plugin = AppsPlugin::default();
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "remove_catalog")
            .expect("catalog removal operation");
        assert_eq!(operation.capability, "app.catalog.manage");
        assert_eq!(
            plugin
                .operation_resource("remove_catalog", &serde_json::json!({"id":"jellyfin"}))
                .unwrap(),
            "app:jellyfin"
        );
        assert!(
            plugin
                .operation_resource("remove_catalog", &serde_json::json!({"id":"../unsafe"}))
                .is_err()
        );
    }

    #[test]
    fn installed_or_stacked_catalog_metadata_cannot_be_removed() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let app = App {
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            url: "https://media.example".into(),
            embed_url: None,
            icon: None,
            enabled: true,
        };
        store
            .put(
                APPS_NAMESPACE,
                &app.id,
                &serde_json::to_string(&app).unwrap(),
            )
            .unwrap();
        assert!(
            plugin
                .ensure_catalog_is_not_installed_or_stacked("jellyfin")
                .is_err()
        );

        store.delete(APPS_NAMESPACE, "jellyfin").unwrap();
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["jellyfin".into()],
            network: "media-private".into(),
            enabled: true,
        };
        store
            .put(
                STACKS_NAMESPACE,
                &stack.id,
                &serde_json::to_string(&stack).unwrap(),
            )
            .unwrap();
        assert!(
            plugin
                .ensure_catalog_is_not_installed_or_stacked("jellyfin")
                .is_err()
        );
        assert!(plugin.ensure_not_referenced_by_stack("jellyfin").is_err());
        assert!(
            plugin
                .ensure_catalog_is_not_installed_or_stacked("unrelated")
                .is_ok()
        );
    }

    #[test]
    fn stacks_are_versioned_runtime_neutral_and_require_unique_applications() {
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Podman,
            app_ids: vec!["jellyfin".into(), "prowlarr".into()],
            network: "media-private".into(),
            enabled: true,
        };
        assert!(AppsPlugin::validate_stack(&stack).is_ok());
        let mut duplicate = stack.clone();
        duplicate.app_ids.push("jellyfin".into());
        assert!(AppsPlugin::validate_stack(&duplicate).is_err());
        let mut invalid_network = stack;
        invalid_network.network = "../host".into();
        assert!(AppsPlugin::validate_stack(&invalid_network).is_err());
    }

    #[test]
    fn stacks_cannot_assign_a_workload_to_the_wrong_runtime() {
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["jellyfin".into()],
            network: "media-private".into(),
            enabled: true,
        };
        let catalog = vec![AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            runtime: "podman".into(),
            description: "Media".into(),
            package: Some(AppPackage {
                format_version: APP_PACKAGE_FORMAT_VERSION,
                image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
                deployment: None,
            }),
        }];
        assert!(AppsPlugin::validate_stack_members(&stack, &[], &catalog).is_err());
    }

    #[test]
    fn apple_stacks_require_workloads_created_on_the_declared_network() {
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::AppleContainer,
            app_ids: vec!["jellyfin".into()],
            network: "media-private".into(),
            enabled: true,
        };
        let app = App {
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            url: "https://media.example".into(),
            embed_url: None,
            icon: None,
            enabled: true,
        };
        let mut entry = AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            runtime: "apple_container".into(),
            description: "Media".into(),
            package: Some(AppPackage {
                format_version: APP_PACKAGE_FORMAT_VERSION,
                image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
                deployment: Some(ContainerDeployment {
                    ports: Vec::new(),
                    volumes: Vec::new(),
                    networks: Vec::new(),
                    secret_environment: Vec::new(),
                    requested_capabilities: Vec::new(),
                    privileged_access: Vec::new(),
                    launcher: None,
                }),
            }),
        };
        assert!(
            AppsPlugin::validate_stack_members(
                &stack,
                std::slice::from_ref(&app),
                std::slice::from_ref(&entry),
            )
            .is_err()
        );
        entry
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .networks
            .push(AppNetwork {
                name: "media-private".into(),
                exposure: NetworkExposure::Internal,
            });
        assert!(AppsPlugin::validate_stack_members(&stack, &[app], &[entry]).is_ok());
    }

    #[test]
    fn compose_parser_rejects_ambiguous_and_resource_amplifying_documents() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let duplicate =
            format!("services:\n  web:\n    image: {image}\n    image: alpine:latest\n");
        assert!(parse_compose_subset(&duplicate).is_err());
        let oversized = " ".repeat(1024 * 1024 + 1);
        assert!(parse_compose_subset(&oversized).is_err());
        let nested = format!(
            "services:\n  web:\n    image: {image}\nnetworks:\n  private: {}0{}\n",
            "[".repeat(64),
            "]".repeat(64)
        );
        assert!(parse_compose_subset(&nested).is_err());
        let multiple = format!("services:\n  web:\n    image: {image}\n---\nservices: {{}}\n");
        assert!(parse_compose_subset(&multiple).is_err());
    }

    #[test]
    fn compose_subset_rejects_privileged_escape_hatches() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let valid = format!(
            "services:\n  web:\n    image: {image}\n    networks: [private]\n    ports: [\"8080:80\"]\nnetworks:\n  private: {{}}\n"
        );
        let import = parse_compose_subset(&valid).unwrap();
        assert_eq!(import.services[0].ports[0].container_port, 80);
        assert_eq!(import.networks, vec!["private"]);

        let managed_volume = format!(
            "services:\n  web:\n    image: {image}\n    volumes: [\"app-data:/var/lib/web:ro\"]\nvolumes:\n  app-data: {{}}\n"
        );
        let import = parse_compose_subset(&managed_volume).unwrap();
        assert_eq!(import.services[0].volumes[0].name, "app-data");
        assert!(import.services[0].volumes[0].read_only);
        let undeclared = managed_volume.replace("volumes:\n  app-data: {}\n", "");
        assert!(parse_compose_subset(&undeclared).is_err());

        let unsafe_document =
            format!("services:\n  web:\n    image: {image}\n    privileged: true\n");
        assert!(parse_compose_subset(&unsafe_document).is_err());
        assert!(parse_compose_subset("services:\n  web:\n    image: alpine:latest\n").is_err());
    }

    #[test]
    fn compose_apfs_allocation_is_typed_and_preserves_quota_without_btrfs_fallback() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let document = format!(
            "services:\n  web:\n    image: {image}\n    volumes: [data:/data]\nvolumes:\n  data:\n    x-homekhelper:\n      apfs:\n        id: 00000000-0000-0000-0000-000000000001\n        container: 00000000-0000-0000-0000-000000000003\n        quota_bytes: 1048576\n        reserve_bytes: 0\n"
        );
        let entries = compose_catalog_entries("apple_container", "test", &document).unwrap();
        let allocation = entries[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .volumes[0]
            .apfs
            .as_ref()
            .unwrap();
        assert_eq!(allocation.quota_bytes, 1048576);
        assert!(compose_catalog_entries("docker", "test", &document).is_err());
        assert!(
            compose_catalog_entries(
                "apple_container",
                "test",
                &document.replace("quota_bytes: 1048576", "quota_bytes: 100")
            )
            .is_err()
        );
        assert!(
            compose_catalog_entries(
                "apple_container",
                "test",
                &document.replace("      apfs:", "      btrfs_compression: zstd\n      apfs:")
            )
            .is_err()
        );
    }

    #[test]
    fn compose_volume_policy_uses_only_registered_root_identifiers() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let document = format!(
            "services:\n  web:\n    image: {image}\n    volumes: [app-data:/var/lib/web]\nvolumes:\n  app-data:\n    x-homekhelper:\n      storage_root: fast-btrfs\n      btrfs_compression: zstd\n"
        );
        let imported = parse_compose_subset(&document).unwrap();
        let volume = &imported.services[0].volumes[0];
        assert_eq!(volume.storage_root.as_deref(), Some("fast-btrfs"));
        assert_eq!(volume.btrfs_compression, Some(BtrfsCompression::Zstd));

        let unsafe_root = document.replace("fast-btrfs", "/srv/unsafe");
        assert!(parse_compose_subset(&unsafe_root).is_err());
        let unknown_key = document.replace("btrfs_compression: zstd", "host_path: /srv");
        assert!(parse_compose_subset(&unknown_key).is_err());
    }

    #[test]
    fn compose_catalog_entries_namespace_networks_and_reject_shared_volumes() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let isolated = format!(
            "services:\n  web:\n    image: {image}\n  worker:\n    image: {image}\n    networks: [private]\nnetworks:\n  private: {{}}\n"
        );
        let entries = compose_catalog_entries("docker", "media", &isolated).unwrap();
        let web_networks = &entries[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .networks;
        assert_eq!(web_networks[0].name, "media-default");
        let worker_networks = &entries[1]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .networks;
        assert_eq!(worker_networks[0].name, "media-private");

        let shared_volume = format!(
            "services:\n  web:\n    image: {image}\n    volumes: [data:/data]\n  worker:\n    image: {image}\n    volumes: [data:/data]\nvolumes:\n  data: {{}}\n"
        );
        assert!(compose_catalog_entries("docker", "media", &shared_volume).is_err());
    }

    #[test]
    fn compose_catalog_import_supports_each_typed_container_runtime() {
        assert!(supported_compose_runtime("docker"));
        assert!(supported_compose_runtime("podman"));
        assert!(supported_compose_runtime("apple_container"));
        assert!(!supported_compose_runtime("native"));
        assert!(!supported_compose_runtime("shell"));
    }

    #[test]
    fn compose_validation_is_an_explicit_import_capability() {
        let operation = AppsPlugin::default()
            .operations()
            .into_iter()
            .find(|operation| operation.id == "validate_compose")
            .unwrap();
        assert_eq!(operation.capability, "app.compose.import");
    }

    #[test]
    fn app_listing_requires_workspace_visibility_before_per_app_filtering() {
        let operation = AppsPlugin::default()
            .operations()
            .into_iter()
            .find(|operation| operation.id == "list")
            .unwrap();
        assert_eq!(operation.capability, "plugin.view");
        assert_eq!(
            AppsPlugin::default()
                .operation_resource("list", &serde_json::json!({}))
                .unwrap(),
            "plugin:apps.core"
        );
    }

    #[test]
    fn compose_import_is_an_explicit_catalog_mutation() {
        let operation = AppsPlugin::default()
            .operations()
            .into_iter()
            .find(|operation| operation.id == "import_compose")
            .unwrap();
        assert_eq!(operation.capability, "app.compose.import");
        assert_eq!(
            AppsPlugin::default()
                .operation_resource("import_compose", &serde_json::json!({}))
                .unwrap(),
            "plugin:apps.core"
        );
    }

    #[test]
    fn compose_catalog_import_is_atomic_and_never_replaces_an_existing_entry() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let entry = |id: &str| AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: id.into(),
            name: id.into(),
            runtime: "docker".into(),
            description: "Imported test service".into(),
            package: Some(AppPackage {
                format_version: APP_PACKAGE_FORMAT_VERSION,
                image: format!("registry.example/{id}@sha256:{}", "a".repeat(64)),
                deployment: None,
            }),
        };

        plugin
            .insert_compose_catalog_entries(&[entry("project-web"), entry("project-db")])
            .unwrap();
        assert_eq!(store.list(CATALOG_NAMESPACE).unwrap().len(), 2);

        let preserved = store
            .get(CATALOG_NAMESPACE, "project-web")
            .unwrap()
            .unwrap();
        assert!(
            plugin
                .insert_compose_catalog_entries(&[entry("project-api"), entry("project-web")])
                .is_err()
        );
        assert_eq!(
            store
                .get(CATALOG_NAMESPACE, "project-web")
                .unwrap()
                .unwrap(),
            preserved
        );
        assert!(
            store
                .get(CATALOG_NAMESPACE, "project-api")
                .unwrap()
                .is_none()
        );
        assert_eq!(store.list(CATALOG_NAMESPACE).unwrap().len(), 2);
    }

    #[test]
    fn reviewed_catalog_import_is_atomic_and_never_overwrites() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store)),
        };
        let entry = |id: &str| AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: id.into(),
            name: id.into(),
            runtime: "docker".into(),
            description: "Reviewed catalog entry".into(),
            package: Some(AppPackage {
                format_version: APP_PACKAGE_FORMAT_VERSION,
                image: format!("registry.example/{id}@sha256:{}", "b".repeat(64)),
                deployment: None,
            }),
        };
        plugin
            .import_catalog(CatalogImport {
                manifest_version: APP_CATALOG_IMPORT_VERSION,
                entries: vec![entry("media"), entry("photos")],
            })
            .unwrap();
        assert_eq!(plugin.catalog().unwrap().len(), 2);

        let collision = plugin.import_catalog(CatalogImport {
            manifest_version: APP_CATALOG_IMPORT_VERSION,
            entries: vec![entry("media"), entry("music")],
        });
        assert!(collision.is_err());
        let ids = plugin
            .catalog()
            .unwrap()
            .into_iter()
            .map(|entry| entry.id)
            .collect::<BTreeSet<_>>();
        assert_eq!(ids, BTreeSet::from(["media".into(), "photos".into()]));
    }

    #[test]
    fn catalog_import_rejects_duplicate_or_unversioned_bundles() {
        let entry = AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: "docker".into(),
            description: "Reviewed catalog entry".into(),
            package: None,
        };
        let plugin = AppsPlugin {
            state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
        };
        assert!(
            plugin
                .import_catalog(CatalogImport {
                    manifest_version: APP_CATALOG_IMPORT_VERSION + 1,
                    entries: vec![entry.clone()],
                })
                .is_err()
        );
        assert!(
            plugin
                .import_catalog(CatalogImport {
                    manifest_version: APP_CATALOG_IMPORT_VERSION,
                    entries: vec![entry.clone(), entry],
                })
                .is_err()
        );
    }
}
