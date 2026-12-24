//! Compose types.

use super::*;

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
#[serde(deny_unknown_fields)]
pub struct ContainerDeployment {
    /// Optional runtime-facing container name. The stable catalog/workload id remains the
    /// HomeKhelper identity used for storage and authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_name: Option<String>,
    /// Optional argv override passed directly to the container runtime, never through a shell.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default)]
    pub ports: Vec<PublishedPort>,
    #[serde(default)]
    pub volumes: Vec<ManagedVolume>,
    #[serde(default)]
    pub networks: Vec<AppNetwork>,
    /// Workloads that must be started first. This is ordering metadata only; it never grants
    /// access to the dependency's network, data, or authorization resources.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Typed readiness semantics for `depends_on`. Older packages without this field retain the
    /// historical `service_started` ordering behavior.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_conditions: Vec<WorkloadDependency>,
    #[serde(default)]
    pub secret_environment: Vec<SecretEnvironment>,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
    /// Requests that cross the ordinary workload isolation boundary. They are visible to an
    /// administrator before deployment and require a fresh browser elevation; this is never an
    /// implicit property of an OCI image.
    #[serde(default)]
    pub privileged_access: Vec<PrivilegedContainerAccess>,
    /// Explicit device nodes requested by this workload. Read-only is the default; the runtime
    /// never receives a broad `/dev` bind mount from this declaration.
    #[serde(default)]
    pub devices: Vec<ManagedContainerDevice>,
    #[serde(default)]
    pub launcher: Option<AppLauncher>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct ManagedContainerDevice {
    pub host_path: String,
    #[serde(default = "default_device_read_only")]
    pub read_only: bool,
}

pub(crate) fn default_device_read_only() -> bool {
    true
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
    /// Stable stack identity for a named Compose volume intentionally shared by services.
    /// This is assigned by the importer and is never a host path. Ordinary app volumes omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_scope: Option<String>,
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
    /// Optional numeric owner for a newly created host-managed directory. This is useful for
    /// non-root container images; it is never resolved as a host username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_gid: Option<u32>,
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
    pub(crate) fn validate(&self) -> Result<()> {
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
#[serde(deny_unknown_fields)]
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
    pub description: Option<String>,
    pub container_name: Option<String>,
    pub networks: Vec<String>,
    pub depends_on: Vec<String>,
    pub dependency_conditions: Vec<WorkloadDependency>,
    pub ports: Vec<PublishedPort>,
    pub volumes: Vec<ManagedVolume>,
    pub devices: Vec<ManagedContainerDevice>,
    pub secret_environment: Vec<SecretEnvironment>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DependencyCondition {
    #[default]
    ServiceStarted,
    ServiceHealthy,
    ServiceCompletedSuccessfully,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkloadDependency {
    pub service: String,
    #[serde(default)]
    pub condition: DependencyCondition,
}

/// Compose accepts both short list dependencies and long condition mappings. The app runtime
/// currently guarantees only dependency startup ordering; it does not expose health or exit
/// status across every supported provider. Preserve the syntax here so unsupported guarantees
/// can be rejected with a useful error instead of silently degrading to ordering.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
pub(crate) enum ComposeDependsOnInput {
    #[default]
    Empty,
    Short(Vec<String>),
    Long(BTreeMap<String, ComposeDependencyInput>),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeDependencyInput {
    pub(crate) condition: DependencyCondition,
}

impl ComposeDependsOnInput {
    pub(crate) fn service_names(&self) -> Result<Vec<String>> {
        match self {
            Self::Empty => Ok(Vec::new()),
            Self::Short(names) => Ok(names.clone()),
            Self::Long(dependencies) => Ok(dependencies.keys().cloned().collect()),
        }
    }

    pub(crate) fn conditions(&self) -> Vec<WorkloadDependency> {
        match self {
            Self::Empty => Vec::new(),
            Self::Short(names) => names
                .iter()
                .map(|service| WorkloadDependency {
                    service: service.clone(),
                    condition: DependencyCondition::ServiceStarted,
                })
                .collect(),
            Self::Long(dependencies) => dependencies
                .iter()
                .map(|(service, dependency)| WorkloadDependency {
                    service: service.clone(),
                    condition: dependency.condition.clone(),
                })
                .collect(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeDocument {
    #[serde(default)]
    pub(crate) version: Option<serde_json::Value>,
    /// Compose v2 project label. HomeKhelper still requires an explicit identifier prefix at
    /// import time, but accepts this standard field so otherwise valid Compose files are not
    /// rejected solely for declaring their project name.
    #[serde(default)]
    pub(crate) name: Option<String>,
    pub(crate) services: BTreeMap<String, ComposeServiceInput>,
    #[serde(default)]
    pub(crate) networks: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub(crate) volumes: BTreeMap<String, Option<ComposeManagedVolumeDefinition>>,
}

/// The only Compose extension understood for named managed volumes. It is intentionally placed
/// on the top-level `volumes` object so every service using a volume receives the same reviewed
/// policy, while the importer still never accepts host bind mounts or runtime-specific options.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeManagedVolumeDefinition {
    #[serde(default, rename = "x-homekhelper")]
    pub(crate) homekhelper: Option<ComposeManagedVolumeOptions>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeManagedVolumeOptions {
    #[serde(default)]
    pub(crate) shared_scope: Option<String>,
    #[serde(default)]
    pub(crate) storage_root: Option<String>,
    #[serde(default)]
    pub(crate) btrfs_compression: Option<BtrfsCompression>,
    #[serde(default)]
    pub(crate) owner_uid: Option<u32>,
    #[serde(default)]
    pub(crate) owner_gid: Option<u32>,
    #[serde(default)]
    pub(crate) apfs: Option<ApfsVolumeAllocation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeServiceInput {
    pub(crate) image: String,
    /// Runtime-native restart policies are deliberately not forwarded. Docker/Podman may start
    /// containers before HomeKhelper validates managed storage mounts or central ACLs.
    #[serde(default)]
    pub(crate) restart: Option<String>,
    #[serde(default)]
    pub(crate) container_name: Option<String>,
    #[serde(default)]
    pub(crate) networks: ComposeServiceNetworksInput,
    #[serde(default)]
    pub(crate) depends_on: ComposeDependsOnInput,
    #[serde(default)]
    pub(crate) ports: Vec<String>,
    #[serde(default)]
    pub(crate) expose: Vec<String>,
    #[serde(default)]
    pub(crate) volumes: Vec<String>,
    #[serde(default, rename = "x-homekhelper")]
    pub(crate) homekhelper: Option<ComposeServiceOptions>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
pub(crate) enum ComposeServiceNetworksInput {
    #[default]
    Empty,
    Names(Vec<String>),
    /// Compose also permits a mapping from network name to per-service options. The importer
    /// accepts only empty/null options: aliases and static addresses are not represented by the
    /// provider-neutral workload contract and must not be silently dropped.
    Options(BTreeMap<String, serde_json::Value>),
}

impl ComposeServiceNetworksInput {
    pub(crate) fn names(self) -> Result<Vec<String>> {
        match self {
            Self::Empty => Ok(Vec::new()),
            Self::Names(names) => Ok(names),
            Self::Options(options) => {
                if options.values().any(|value| {
                    !value.is_null() && !value.as_object().is_some_and(serde_json::Map::is_empty)
                }) {
                    bail!("Compose per-service network options are unsupported")
                }
                Ok(options.into_keys().collect())
            }
        }
    }
}

/// HomeKhelper-specific Compose fields contain secret references and explicit device requests.
/// Secret bytes are created and managed independently by SecretStore and are never accepted in a
/// Compose document. Device requests require fresh administrator confirmation at deployment.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeServiceOptions {
    /// Human-readable app description copied into the HomeKhelper catalog. It is text only and is
    /// rendered with textContent by the browser shell.
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) secret_environment: BTreeMap<String, String>,
    /// Explicit host device nodes. Each entry becomes a one-use administrator-approved device
    /// grant at deployment time; broad `/dev` mounts and native Compose device syntax are not
    /// accepted.
    #[serde(default)]
    pub(crate) devices: Vec<ManagedContainerDevice>,
}
