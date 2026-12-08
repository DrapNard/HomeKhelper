use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Digest as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::RwLock,
};

const APPS_NAMESPACE: &str = "apps";
const CATALOG_NAMESPACE: &str = "apps.catalog";
const STACKS_NAMESPACE: &str = "apps.stacks";
const COMPOSE_MIGRATIONS_NAMESPACE: &str = "apps.compose_migrations";
const VOLUME_RETIREMENTS_NAMESPACE: &str = "apps.volume_retirements";
const COMPOSE_MIGRATION_VERSION: u32 = 2;
const COMPOSE_MIGRATION_CLEANUP_VERSION: u32 = 3;
const MAX_COMPOSE_MIGRATION_RECORD_BYTES: usize = 512 * 1024;
pub const APP_MANIFEST_VERSION: u32 = 1;
pub const APP_PACKAGE_FORMAT_VERSION: u32 = 1;
pub const APP_STACK_MANIFEST_VERSION: u32 = 1;
const MAX_DEPLOYMENT_PORTS: usize = 16;
const MAX_DEPLOYMENT_VOLUMES: usize = 32;
const MAX_DEPLOYMENT_NETWORKS: usize = 16;
const MAX_STACK_NETWORKS: usize = 32;
const MAX_DEPLOYMENT_SECRETS: usize = 32;
const MAX_DEPLOYMENT_DEPENDENCIES: usize = 64;
const MAX_DEPLOYMENT_COMMAND_ARGS: usize = 128;
const MAX_DEPLOYMENT_COMMAND_BYTES: usize = 64 * 1024;
const MAX_REQUESTED_CAPABILITIES: usize = 32;
const MAX_PRIVILEGED_ACCESS_REQUESTS: usize = 8;

fn compose_migration_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn compose_migration_transition_allowed(
    current: ComposeMigrationPhase,
    next: ComposeMigrationPhase,
) -> bool {
    matches!(
        (current, next),
        (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Preparing
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Staging
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Applying
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Recovering
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::Staging
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::Applying
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::Recovering
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::Applying
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::Committed
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::Superseded
        ) | (
            ComposeMigrationPhase::Recovering,
            ComposeMigrationPhase::Recovering
        ) | (
            ComposeMigrationPhase::Recovering,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Recovering,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::NeedsAttention,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::NeedsAttention,
            ComposeMigrationPhase::RolledBack
        )
    )
}

fn serialize_compose_migration(journal: &ComposeMigrationJournal) -> Result<String> {
    if let Some(review_state) = &journal.review_state {
        validate_compose_migration_review_state(review_state, &journal.stack_id, &journal.runtime)?;
    }
    let serialized = serde_json::to_string(journal)?;
    if serialized.len() > MAX_COMPOSE_MIGRATION_RECORD_BYTES {
        bail!("Compose migration recovery journal exceeds its size limit")
    }
    Ok(serialized)
}

#[cfg(test)]
fn validate_compose_migration_resume(
    resume: &ComposeMigrationResume,
    stack_id: &str,
    runtime: &str,
) -> Result<()> {
    if resume.entries.is_empty()
        || resume.entries.len() > MAX_CATALOG_IMPORT_ENTRIES
        || !resume.removal_confirmation.is_empty()
            && resume.removal_confirmation != format!("REMOVE COMPOSE WORKLOADS {stack_id}")
    {
        bail!("saved Compose resume intent has an invalid workload set")
    }
    let mut ids = BTreeSet::new();
    for entry in &resume.entries {
        AppsPlugin::validate_catalog(entry)?;
        if entry.runtime != runtime
            || !entry.id.starts_with(&format!("{stack_id}-"))
            || !ids.insert(entry.id.as_str())
        {
            bail!("saved Compose entries do not match their stack and runtime")
        }
    }
    if resume.launcher_urls.len() > 256 || resume.display_names.len() > 256 {
        bail!("saved Compose resume intent exceeds its item limit")
    }
    for (id, url) in &resume.launcher_urls {
        if !portable_identifier(id) || url.len() > 2048 {
            bail!("saved Compose launcher URL is invalid")
        }
        validate_url(url)?;
    }
    for (id, name) in &resume.display_names {
        if !ids.contains(id.as_str()) || name.trim().is_empty() || name.len() > 128 {
            bail!("saved Compose application display name is invalid")
        }
    }
    let mut removals = BTreeSet::new();
    if resume.selected_removals.iter().any(|id| {
        !portable_identifier(id)
            || !id.starts_with(&format!("{stack_id}-"))
            || !removals.insert(id.as_str())
    }) {
        bail!("saved Compose removal selection is invalid")
    }
    Ok(())
}

fn validate_compose_migration_recovery(recovery: &ComposeMigrationRecovery) -> Result<()> {
    const MAX_BACKUPS: usize = 128;
    const MAX_COPIES: usize = 256;
    const MAX_CONSUMERS: usize = 256;
    if recovery.private_backups.len() > MAX_BACKUPS
        || recovery.private_copy_attempts.len() > MAX_COPIES
        || recovery.private_copy_receipts.len() > MAX_COPIES
        || recovery.shared_copy_attempts.len() > MAX_COPIES
        || recovery.shared_copy_receipts.len() > MAX_COPIES
        || recovery.stopped_consumers.len() > MAX_CONSUMERS
    {
        bail!("Compose migration recovery journal exceeds its item limit")
    }
    for backup in &recovery.private_backups {
        if !portable_identifier(&backup.id)
            || !portable_identifier(&backup.backup_id)
            || backup
                .runtime_name
                .as_deref()
                .is_some_and(|name| !portable_identifier(name))
            || backup.runtime_id.is_empty()
            || backup.runtime_id.len() > 256
            || backup.runtime_id.chars().any(char::is_control)
        {
            bail!("Compose migration contains an invalid runtime backup identity")
        }
    }
    for consumer in &recovery.stopped_consumers {
        if !portable_identifier(&consumer.id)
            || consumer
                .runtime_name
                .as_deref()
                .is_some_and(|name| !portable_identifier(name))
            || consumer.runtime_id.is_empty()
            || consumer.runtime_id.len() > 256
            || consumer.runtime_id.chars().any(char::is_control)
        {
            bail!("Compose migration contains an invalid stopped-consumer identity")
        }
    }
    for copy in recovery
        .private_copy_attempts
        .iter()
        .chain(&recovery.shared_copy_attempts)
    {
        if !matches!(copy.runtime.as_str(), "docker" | "podman")
            || !portable_identifier(&copy.container)
            || !portable_identifier(&copy.volume)
            || copy.source_root.is_empty()
            || copy.source_root.len() > 128
            || copy.target_root.is_empty()
            || copy.target_root.len() > 128
            || copy.confirmation.len() > 512
            || copy
                .shared_scope
                .as_ref()
                .is_some_and(|scope| !portable_identifier(scope))
            || copy
                .stopped_container
                .as_ref()
                .is_some_and(|id| !portable_identifier(id))
        {
            bail!("Compose migration contains an invalid managed-volume copy intent")
        }
    }
    if recovery
        .private_copy_receipts
        .iter()
        .chain(&recovery.shared_copy_receipts)
        .any(|receipt| !receipt.is_object())
    {
        bail!("Compose migration contains an invalid storage receipt")
    }
    Ok(())
}

fn validate_compose_migration_review_state(
    review_state: &ComposeMigrationReviewState,
    stack_id: &str,
    runtime: &str,
) -> Result<()> {
    const MAX_PROXY_ITEMS: usize = 512;
    let stacks = [
        review_state.base_stack.as_ref(),
        review_state.target_stack.as_ref(),
    ];
    for stack in stacks.into_iter().flatten() {
        AppsPlugin::validate_stack(stack)?;
        if stack.id != stack_id || format!("{:?}", stack.runtime).to_lowercase() != runtime {
            bail!("Compose review state contains a stack from another transaction")
        }
    }
    if review_state.catalog_entries_before.len() > MAX_CATALOG_IMPORT_ENTRIES
        || review_state.catalog_entries_after.len() > MAX_CATALOG_IMPORT_ENTRIES
    {
        bail!("Compose review state exceeds its workload item limit")
    }
    for entries in [
        &review_state.catalog_entries_before,
        &review_state.catalog_entries_after,
    ] {
        let mut catalog_ids = BTreeSet::new();
        for entry in entries {
            AppsPlugin::validate_catalog(entry)?;
            if entry.runtime != runtime
                || !entry.id.starts_with(&format!("{stack_id}-"))
                || !catalog_ids.insert(entry.id.as_str())
            {
                bail!("Compose review state contains a workload from another transaction")
            }
        }
    }
    let proxy_items = review_state
        .proxy_routes_before
        .iter()
        .chain(&review_state.proxy_routes_after)
        .chain(&review_state.proxy_exposures_before)
        .chain(&review_state.proxy_exposures_after);
    let item_count = review_state.proxy_routes_before.len()
        + review_state.proxy_routes_after.len()
        + review_state.proxy_exposures_before.len()
        + review_state.proxy_exposures_after.len();
    if item_count > MAX_PROXY_ITEMS {
        bail!("Compose review state exceeds its proxy item limit")
    }
    for item in proxy_items {
        let Some(object) = item.as_object() else {
            bail!("Compose review state contains a malformed proxy item")
        };
        let Some(id) = object.get("id").and_then(serde_json::Value::as_str) else {
            bail!("Compose review state contains a proxy item without an identifier")
        };
        if !portable_identifier(id) || object.len() > 16 {
            bail!("Compose review state contains an invalid proxy identifier")
        }
    }
    Ok(())
}

fn validate_append_only_compose_items<T: PartialEq>(
    previous: &[T],
    next: &[T],
    label: &str,
) -> Result<()> {
    if next.len() < previous.len() || next.get(..previous.len()) != Some(previous) {
        bail!("Compose migration checkpoint cannot remove or reorder saved {label}")
    }
    Ok(())
}

fn validate_monotone_compose_recovery(
    previous: &ComposeMigrationRecovery,
    next: &ComposeMigrationRecovery,
    cleanup_pending: bool,
    rollback_completed: bool,
) -> Result<()> {
    if rollback_completed && next.private_backups.iter().any(|backup| backup.renamed) {
        bail!("a rolled-back Compose migration cannot retain renamed workload backups")
    }
    let backup_by_id: BTreeMap<_, _> = next
        .private_backups
        .iter()
        .map(|backup| (backup.id.as_str(), backup))
        .collect();
    for old in &previous.private_backups {
        let Some(new) = backup_by_id.get(old.id.as_str()) else {
            bail!("Compose migration checkpoint cannot remove a saved runtime backup")
        };
        if old.backup_id != new.backup_id
            || old.runtime_id != new.runtime_id
            || old.runtime_name != new.runtime_name
            || old.was_running != new.was_running
            || (old.stopped && !new.stopped)
            || (!old.renamed && new.renamed && cleanup_pending)
            || (old.renamed && !new.renamed && !cleanup_pending && !rollback_completed)
        {
            bail!("Compose migration checkpoint cannot change a saved runtime identity")
        }
    }
    validate_append_only_compose_items(
        &previous.private_copy_attempts,
        &next.private_copy_attempts,
        "private copy intents",
    )?;
    validate_append_only_compose_items(
        &previous.private_copy_receipts,
        &next.private_copy_receipts,
        "private copy receipts",
    )?;
    validate_append_only_compose_items(
        &previous.shared_copy_attempts,
        &next.shared_copy_attempts,
        "shared copy intents",
    )?;
    validate_append_only_compose_items(
        &previous.shared_copy_receipts,
        &next.shared_copy_receipts,
        "shared copy receipts",
    )?;
    let stopped_by_id: BTreeMap<_, _> = next
        .stopped_consumers
        .iter()
        .map(|consumer| (consumer.id.as_str(), consumer))
        .collect();
    for old in &previous.stopped_consumers {
        if stopped_by_id.get(old.id.as_str()).copied() != Some(old) {
            bail!(
                "Compose migration checkpoint cannot remove or change a stopped-consumer identity"
            )
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub id: String,
    pub name: String,
    pub url: String,
    pub embed_url: Option<String>,
    pub icon: Option<String>,
    pub enabled: bool,
}

/// A named set of applications managed as one runtime unit with one or more isolated application
/// networks. Stack persistence is runtime-neutral; providers decide which lifecycle features they
/// can actually materialize.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AppStack {
    pub manifest_version: u32,
    pub id: String,
    pub name: String,
    pub runtime: AppStackRuntime,
    pub app_ids: Vec<String>,
    /// Runtime networks owned by this stack. Older persisted records use a singular `network`
    /// field; deserialization accepts and normalizes that format for migration.
    #[serde(
        default,
        alias = "network",
        deserialize_with = "deserialize_stack_networks"
    )]
    pub networks: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StackNetworksInput {
    Single(String),
    Multiple(Vec<String>),
}

fn deserialize_stack_networks<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match StackNetworksInput::deserialize(deserializer)? {
        StackNetworksInput::Single(network) => vec![network],
        StackNetworksInput::Multiple(networks) => networks,
    })
}

/// Durable progress for a browser-orchestrated Compose volume migration. This is deliberately a
/// recovery journal, not a second Compose orchestration engine: it stores write-ahead identities
/// and storage receipts so a subsequent UI session can safely compensate staging work.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationJournal {
    version: u32,
    id: uuid::Uuid,
    stack_id: String,
    runtime: String,
    phase: ComposeMigrationPhase,
    revision: u64,
    created_at: u64,
    updated_at: u64,
    #[serde(default)]
    initiated_by: Option<uuid::Uuid>,
    recovery: ComposeMigrationRecovery,
    #[serde(default)]
    parent_id: Option<uuid::Uuid>,
    #[serde(default)]
    resume: Option<ComposeMigrationResume>,
    /// Immutable snapshots make interrupted stack/proxy sagas inspectable without replaying them.
    #[serde(default)]
    review_state: Option<ComposeMigrationReviewState>,
    #[serde(default)]
    resolution: Option<ComposeMigrationResolution>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationReviewState {
    base_stack: Option<AppStack>,
    target_stack: Option<AppStack>,
    #[serde(default)]
    catalog_entries_before: Vec<AppCatalogEntry>,
    #[serde(default)]
    catalog_entries_after: Vec<AppCatalogEntry>,
    #[serde(default)]
    proxy_routes_before: Vec<serde_json::Value>,
    #[serde(default)]
    proxy_routes_after: Vec<serde_json::Value>,
    #[serde(default)]
    proxy_exposures_before: Vec<serde_json::Value>,
    #[serde(default)]
    proxy_exposures_after: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationResolution {
    reviewed_by: uuid::Uuid,
    reviewed_at: u64,
    note: String,
    operator_acknowledged_uncertainty: bool,
    rollback_performed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationResume {
    entries: Vec<AppCatalogEntry>,
    launcher_urls: BTreeMap<String, String>,
    display_names: BTreeMap<String, String>,
    selected_removals: Vec<String>,
    removal_confirmation: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ComposeMigrationPhase {
    Preparing,
    Staging,
    Applying,
    Recovering,
    Committed,
    RolledBack,
    NeedsAttention,
    Superseded,
    Reviewed,
}

impl ComposeMigrationPhase {
    fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::RolledBack | Self::Superseded | Self::Reviewed
        )
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationRecovery {
    #[serde(default)]
    private_backups: Vec<ComposeMigrationBackup>,
    #[serde(default)]
    private_copy_attempts: Vec<ComposeMigrationCopy>,
    #[serde(default)]
    private_copy_receipts: Vec<serde_json::Value>,
    #[serde(default)]
    shared_copy_attempts: Vec<ComposeMigrationCopy>,
    #[serde(default)]
    shared_copy_receipts: Vec<serde_json::Value>,
    #[serde(default)]
    stopped_consumers: Vec<ComposeMigrationStoppedConsumer>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationBackup {
    id: String,
    backup_id: String,
    runtime_id: String,
    /// Runtime-facing name; absent in legacy checkpoints where it matched `id`.
    #[serde(default)]
    runtime_name: Option<String>,
    was_running: bool,
    #[serde(default)]
    stopped: bool,
    #[serde(default)]
    renamed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationStoppedConsumer {
    id: String,
    runtime_id: String,
    /// Runtime-facing name; absent in legacy checkpoints where it matched `id`.
    #[serde(default)]
    runtime_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeMigrationCopy {
    runtime: String,
    container: String,
    volume: String,
    source_root: String,
    target_root: String,
    confirmation: String,
    #[serde(default)]
    shared_scope: Option<String>,
    #[serde(default)]
    stopped_container: Option<String>,
    #[serde(default)]
    compression: Option<String>,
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

fn default_device_read_only() -> bool {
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
enum ComposeDependsOnInput {
    #[default]
    Empty,
    Short(Vec<String>),
    Long(BTreeMap<String, ComposeDependencyInput>),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeDependencyInput {
    condition: DependencyCondition,
}

impl ComposeDependsOnInput {
    fn service_names(&self) -> Result<Vec<String>> {
        match self {
            Self::Empty => Ok(Vec::new()),
            Self::Short(names) => Ok(names.clone()),
            Self::Long(dependencies) => Ok(dependencies.keys().cloned().collect()),
        }
    }

    fn conditions(&self) -> Vec<WorkloadDependency> {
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
struct ComposeDocument {
    #[serde(default)]
    version: Option<serde_json::Value>,
    /// Compose v2 project label. HomeKhelper still requires an explicit identifier prefix at
    /// import time, but accepts this standard field so otherwise valid Compose files are not
    /// rejected solely for declaring their project name.
    #[serde(default)]
    name: Option<String>,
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
    shared_scope: Option<String>,
    #[serde(default)]
    storage_root: Option<String>,
    #[serde(default)]
    btrfs_compression: Option<BtrfsCompression>,
    #[serde(default)]
    owner_uid: Option<u32>,
    #[serde(default)]
    owner_gid: Option<u32>,
    #[serde(default)]
    apfs: Option<ApfsVolumeAllocation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComposeServiceInput {
    image: String,
    /// Runtime-native restart policies are deliberately not forwarded. Docker/Podman may start
    /// containers before HomeKhelper validates managed storage mounts or central ACLs.
    #[serde(default)]
    restart: Option<String>,
    #[serde(default)]
    container_name: Option<String>,
    #[serde(default)]
    networks: ComposeServiceNetworksInput,
    #[serde(default)]
    depends_on: ComposeDependsOnInput,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    expose: Vec<String>,
    #[serde(default)]
    volumes: Vec<String>,
    #[serde(default, rename = "x-homekhelper")]
    homekhelper: Option<ComposeServiceOptions>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
enum ComposeServiceNetworksInput {
    #[default]
    Empty,
    Names(Vec<String>),
    /// Compose also permits a mapping from network name to per-service options. The importer
    /// accepts only empty/null options: aliases and static addresses are not represented by the
    /// provider-neutral workload contract and must not be silently dropped.
    Options(BTreeMap<String, serde_json::Value>),
}

impl ComposeServiceNetworksInput {
    fn names(self) -> Result<Vec<String>> {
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
struct ComposeServiceOptions {
    /// Human-readable app description copied into the HomeKhelper catalog. It is text only and is
    /// rendered with textContent by the browser shell.
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    secret_environment: BTreeMap<String, String>,
    /// Explicit host device nodes. Each entry becomes a one-use administrator-approved device
    /// grant at deployment time; broad `/dev` mounts and native Compose device syntax are not
    /// accepted.
    #[serde(default)]
    devices: Vec<ManagedContainerDevice>,
}

/// Parse services, numeric ports, declared service dependencies, named networks, and managed volumes from a safe
/// Compose subset. Host bind mounts, environment literals, command overrides, explicit container
/// names, privileged mode, and native Compose device syntax are intentionally not accepted. The
/// `x-homekhelper` extension exposes a narrow typed contract for managed volumes, secret
/// references, and explicitly elevated device nodes.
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
    if parsed.name.as_deref().is_some_and(|name| {
        name.is_empty()
            || name.len() > 63
            || !name.as_bytes()[0].is_ascii_lowercase() && !name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    }) {
        bail!(
            "Compose project name must start with a lowercase letter or digit and contain only lowercase letters, digits, underscores, or hyphens"
        );
    }
    if parsed.services.is_empty()
        || parsed.services.len() > 64
        || parsed.networks.len() > 32
        || parsed.volumes.len() > MAX_DEPLOYMENT_VOLUMES
    {
        return Err(anyhow!(
            "Compose document exceeds supported service or network limits"
        ));
    }
    if parsed
        .networks
        .values()
        .any(|configuration| !compose_network_declaration_is_empty(configuration))
    {
        bail!(
            "Compose network declarations must be empty; runtime-specific network options are unsupported"
        );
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
    let mut used_volumes = BTreeSet::new();
    let service_ids: BTreeSet<_> = parsed.services.keys().cloned().collect();
    let mut dependency_graph = BTreeMap::new();
    for (service_id, service) in &parsed.services {
        let dependencies = service.depends_on.service_names()?;
        if dependencies.len() > MAX_DEPLOYMENT_DEPENDENCIES
            || dependencies
                .iter()
                .any(|dependency| dependency == service_id || !service_ids.contains(dependency))
            || dependencies.iter().collect::<BTreeSet<_>>().len() != dependencies.len()
        {
            bail!("Compose service dependency is missing, duplicated, or self-referential");
        }
        dependency_graph.insert(service_id.clone(), dependencies);
    }
    validate_dependency_graph(&dependency_graph)?;
    let mut services = Vec::with_capacity(parsed.services.len());
    for (id, service) in parsed.services {
        if service
            .restart
            .as_deref()
            .is_some_and(|policy| policy != "no")
        {
            bail!(
                "Compose restart policy {:?} is unsupported: runtime auto-restart could start a workload before HomeKhelper validates its managed storage mounts and central ACL; use HomeKhelper to start the workload",
                service.restart.as_deref().expect("checked above")
            )
        }
        if !portable_identifier(&id)
            || compose_runtime_name(service.container_name.as_deref()).is_err()
        {
            return Err(anyhow!("Compose service identifier is invalid"));
        }
        validate_app_package(&AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: service.image.clone(),
            deployment: None,
        })?;
        let service_networks = service.networks.names()?;
        if service_networks.len() > MAX_DEPLOYMENT_NETWORKS
            || service_networks
                .iter()
                .any(|network| !declared_networks.contains(network))
            || service_networks.iter().collect::<BTreeSet<_>>().len() != service_networks.len()
        {
            return Err(anyhow!("Compose service network assignment is invalid"));
        }
        let mut ports = Vec::with_capacity(service.ports.len() + service.expose.len());
        for port in service.ports {
            ports.push(parse_compose_port(&port, false)?);
        }
        for port in service.expose {
            ports.push(parse_compose_port(&port, true)?);
        }
        if ports.len() > MAX_DEPLOYMENT_PORTS {
            return Err(anyhow!("Compose service has too many ports"));
        }
        let mut volumes = Vec::with_capacity(service.volumes.len());
        let mut mount_paths = BTreeSet::new();
        for volume in service.volumes {
            let mut volume = parse_compose_managed_volume(&volume)?;
            if !mount_paths.insert(volume.mount_path.clone()) {
                bail!("Compose service maps multiple managed volumes to one container path")
            }
            if !declared_volumes.contains(&volume.name) {
                return Err(anyhow!(
                    "Compose service references an undeclared managed volume"
                ));
            }
            used_volumes.insert(volume.name.clone());
            let definition = parsed
                .volumes
                .get(&volume.name)
                .expect("declared Compose volume was checked above")
                .as_ref()
                .and_then(|definition| definition.homekhelper.as_ref());
            if let Some(definition) = definition {
                if definition.owner_uid.is_some() != definition.owner_gid.is_some() {
                    bail!(
                        "Compose managed volume owner_uid and owner_gid must be specified together"
                    )
                }
                if definition
                    .storage_root
                    .as_deref()
                    .is_some_and(|root| !portable_identifier(root))
                {
                    return Err(anyhow!("Compose managed volume storage root is invalid"));
                }
                volume.storage_root = definition.storage_root.clone();
                volume.shared_scope = definition.shared_scope.clone();
                volume.btrfs_compression = definition.btrfs_compression.clone();
                volume.owner_uid = definition.owner_uid;
                volume.owner_gid = definition.owner_gid;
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
        let homekhelper_options = service.homekhelper.unwrap_or_default();
        if homekhelper_options
            .description
            .as_ref()
            .is_some_and(|description| description.trim().is_empty() || description.len() > 2048)
        {
            bail!("Compose service description must contain 1 to 2048 bytes")
        }
        let devices = homekhelper_options.devices;
        validate_compose_devices(&devices)?;
        let secret_environment = homekhelper_options
            .secret_environment
            .into_iter()
            .map(|(environment, secret_ref)| {
                if !valid_environment_name(&environment) || !portable_identifier(&secret_ref) {
                    bail!("Compose secret environment mapping is invalid")
                }
                Ok(SecretEnvironment {
                    environment,
                    secret_ref,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if secret_environment.len() > MAX_DEPLOYMENT_SECRETS {
            bail!("Compose service has too many secret environment mappings")
        }
        services.push(ComposeService {
            id,
            image: service.image,
            description: homekhelper_options.description,
            container_name: service.container_name,
            networks: service_networks,
            depends_on: service.depends_on.service_names()?,
            dependency_conditions: service.depends_on.conditions(),
            ports,
            volumes,
            devices,
            secret_environment,
        });
    }
    if declared_volumes
        .iter()
        .any(|volume| !used_volumes.contains(volume))
    {
        bail!(
            "Compose declares an unused named volume; its managed storage policy would not be attached to a workload"
        );
    }
    Ok(ComposeImport {
        services,
        networks: declared_networks.into_iter().collect(),
    })
}

fn compose_network_declaration_is_empty(configuration: &serde_json::Value) -> bool {
    configuration.is_null()
        || configuration
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
}

fn validate_compose_devices(devices: &[ManagedContainerDevice]) -> Result<()> {
    if devices.len() > 16 {
        bail!("Compose service requests too many device nodes")
    }
    let mut paths = BTreeSet::new();
    for device in devices {
        let path = device.host_path.as_str();
        let Some(relative) = path.strip_prefix("/dev/") else {
            bail!("Compose device paths must be exact paths below /dev")
        };
        if path.len() > 256
            || relative
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !path.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')
            })
            || !paths.insert(path)
        {
            bail!("Compose device declaration is invalid or duplicated")
        }
    }
    Ok(())
}

fn validate_dependency_graph(graph: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let mut remaining: BTreeSet<_> = graph.keys().cloned().collect();
    let mut completed = BTreeSet::new();
    while !remaining.is_empty() {
        let next = remaining
            .iter()
            .find(|service| {
                graph.get(*service).is_some_and(|dependencies| {
                    dependencies.iter().all(|id| completed.contains(id))
                })
            })
            .cloned();
        let Some(next) = next else {
            bail!("Compose service dependencies contain a cycle");
        };
        remaining.remove(&next);
        completed.insert(next);
    }
    Ok(())
}

fn parse_compose_port(value: &str, allow_private: bool) -> Result<PublishedPort> {
    let (mapping, protocol) = match value.rsplit_once('/') {
        Some((mapping, "tcp")) => (mapping, TransportProtocol::Tcp),
        Some((mapping, "udp")) => (mapping, TransportProtocol::Udp),
        Some(_) => bail!("Compose port protocol must be tcp or udp"),
        None => (value, TransportProtocol::Tcp),
    };
    if mapping.contains('/') {
        bail!("Compose port mapping is invalid")
    }
    let (host_port, container_port) = match mapping.split_once(':') {
        Some((host_port, container_port)) => {
            if allow_private || host_port.contains(':') {
                bail!("Compose ports support numeric host:container mappings only")
            }
            let host_port = host_port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| anyhow!("Compose host port is invalid"))?;
            (Some(host_port), container_port)
        }
        None if allow_private => (None, mapping),
        None => bail!(
            "Compose published ports must use host:container syntax; use expose for private ports"
        ),
    };
    let container_port = container_port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("Compose container port is invalid"))?;
    Ok(PublishedPort {
        host_port,
        container_port,
        protocol,
    })
}

fn parse_compose_managed_volume(value: &str) -> Result<ManagedVolume> {
    let mut fields = value.split(':');
    let name = fields
        .next()
        .ok_or_else(|| anyhow!("Compose managed volume must use NAME:/container/path[:ro|rw]"))?;
    let mount_path = fields
        .next()
        .ok_or_else(|| anyhow!("Compose managed volume must use NAME:/container/path[:ro|rw]"))?;
    let read_only = match fields.next() {
        None | Some("rw") => false,
        Some("ro") => true,
        Some(_) => bail!("Compose managed volume mode must be ro or rw"),
    };
    if fields.next().is_some() {
        bail!("Compose managed volume has unsupported mount options");
    }
    if !portable_identifier(name) || !valid_container_path(mount_path) {
        return Err(anyhow!("Compose managed volume is invalid"));
    }
    Ok(ManagedVolume {
        name: name.into(),
        mount_path: mount_path.into(),
        shared_scope: None,
        read_only,
        storage_root: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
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
/// Managed volumes are per-workload unless Compose explicitly reuses one named volume across
/// services. Shared declarations receive one stack-scoped identity, so every service mounts the
/// same managed directory and Btrfs subvolume.
fn compose_catalog_entries(
    runtime: &str,
    prefix: &str,
    document: &str,
) -> Result<Vec<AppCatalogEntry>> {
    let imported = parse_compose_subset(document)?;
    let mut runtime_names = BTreeSet::new();
    for service in &imported.services {
        let runtime_name = compose_runtime_name(service.container_name.as_deref())?;
        if runtime == "apple_container" && runtime_name.is_some() {
            bail!("Compose container_name is not supported by the Apple Container adapter")
        }
        let effective_name = runtime_name.unwrap_or_else(|| format!("{prefix}-{}", service.id));
        if !runtime_names.insert(effective_name.clone()) {
            bail!("Compose services resolve to duplicate runtime container name {effective_name}")
        }
    }
    let mut volume_owners = BTreeMap::new();
    let mut shared_volumes = BTreeSet::<String>::new();
    for service in &imported.services {
        for volume in &service.volumes {
            if let Some(owner) = volume_owners.insert(volume.name.as_str(), service.id.as_str())
                && owner != service.id
            {
                shared_volumes.insert(volume.name.clone());
            }
        }
    }
    if runtime == "apple_container" && !shared_volumes.is_empty() {
        bail!("shared Compose named volumes are currently available only for Docker and Podman")
    }

    imported
        .services
        .into_iter()
        .map(|mut service| {
            if runtime == "apple_container" && !service.devices.is_empty() {
                bail!("Compose device passthrough requires Docker or Podman")
            }
            for volume in &mut service.volumes {
                if shared_volumes.contains(&volume.name) {
                    if volume
                        .shared_scope
                        .as_deref()
                        .is_some_and(|scope| scope != prefix)
                    {
                        bail!("Compose shared volume scope must match its stack identifier")
                    }
                    volume.shared_scope = Some(prefix.to_owned());
                } else if volume
                    .shared_scope
                    .as_deref()
                    .is_some_and(|scope| scope != prefix)
                {
                    bail!("Compose shared volume scope must match its stack identifier")
                }
            }
            let networks = if service.networks.is_empty() {
                vec![compose_project_network(prefix, "default")?]
            } else {
                service
                    .networks
                    .into_iter()
                    .map(|network| compose_project_network(prefix, &network))
                    .collect::<Result<Vec<_>>>()?
            };
            let requires_device_access = !service.devices.is_empty();
            let runtime_name = compose_runtime_name(service.container_name.as_deref())?;
            let entry = AppCatalogEntry {
                manifest_version: APP_MANIFEST_VERSION,
                id: format!("{prefix}-{}", service.id),
                name: service.id,
                runtime: runtime.into(),
                description: service
                    .description
                    .unwrap_or_else(|| format!("Imported Compose service in {prefix}")),
                package: Some(AppPackage {
                    format_version: APP_PACKAGE_FORMAT_VERSION,
                    image: service.image,
                    deployment: Some(ContainerDeployment {
                        runtime_name,
                        command: Vec::new(),
                        ports: service.ports,
                        volumes: service.volumes,
                        networks: networks
                            .into_iter()
                            .map(|name| AppNetwork {
                                name,
                                exposure: NetworkExposure::Internal,
                            })
                            .collect(),
                        depends_on: service
                            .depends_on
                            .iter()
                            .map(|dependency| format!("{prefix}-{dependency}"))
                            .collect(),
                        dependency_conditions: service
                            .dependency_conditions
                            .iter()
                            .map(|dependency| WorkloadDependency {
                                service: format!("{prefix}-{}", dependency.service),
                                condition: dependency.condition.clone(),
                            })
                            .collect(),
                        secret_environment: service.secret_environment,
                        requested_capabilities: Vec::new(),
                        privileged_access: if requires_device_access {
                            vec![PrivilegedContainerAccess::ManagedDeviceAccess]
                        } else {
                            Vec::new()
                        },
                        devices: service.devices,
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

    fn begin_compose_migration(&self, input: serde_json::Value) -> Result<serde_json::Value> {
        self.begin_compose_migration_for(input, None)
    }

    fn begin_compose_migration_for(
        &self,
        input: serde_json::Value,
        initiated_by: Option<uuid::Uuid>,
    ) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            stack_id: String,
            runtime: String,
            #[serde(default)]
            resume_of: Option<uuid::Uuid>,
            #[serde(default)]
            document: Option<String>,
            #[serde(default)]
            launcher_urls: BTreeMap<String, String>,
            #[serde(default)]
            display_names: BTreeMap<String, String>,
            #[serde(default)]
            selected_removals: Vec<String>,
            #[serde(default)]
            removal_confirmation: String,
            #[serde(default)]
            has_proxy_configurations: bool,
            /// Legacy informational hint. This value never authorizes replay: all interrupted
            /// Compose operations that include a document require manual review.
            #[serde(default)]
            has_runtime_mutations: Option<bool>,
            /// When supplied by the Compose UI, atomically compare the stack read in preflight
            /// with the live row before opening the write-ahead journal.
            #[serde(default)]
            expected_stack_checked: bool,
            #[serde(default)]
            expected_stack: Option<AppStack>,
            #[serde(default)]
            review_state: Option<ComposeMigrationReviewState>,
        }
        let request: Request = serde_json::from_value(input)?;
        if !portable_identifier(&request.stack_id)
            || !matches!(request.runtime.as_str(), "docker" | "podman")
        {
            bail!("Compose migration requires a valid stack and Docker or Podman runtime")
        }
        if let Some(existing) = self
            .stacks()?
            .into_iter()
            .find(|stack| stack.id == request.stack_id)
            && format!("{:?}", existing.runtime).to_lowercase() != request.runtime
        {
            bail!("Compose migration runtime does not match its persisted stack")
        }
        let resume = if let Some(parent_id) = request.resume_of {
            if request.document.is_some()
                || !request.launcher_urls.is_empty()
                || !request.display_names.is_empty()
                || !request.selected_removals.is_empty()
                || !request.removal_confirmation.is_empty()
                || request.has_proxy_configurations
                || request.has_runtime_mutations.is_some()
                || request.expected_stack_checked
                || request.expected_stack.is_some()
                || request.review_state.is_some()
            {
                bail!("a Compose retry must reuse its server-stored target intent")
            }
            let parent_value = self
                .store()?
                .get(COMPOSE_MIGRATIONS_NAMESPACE, &parent_id.to_string())?
                .ok_or_else(|| anyhow!("Compose transaction being resumed is unavailable"))?;
            let parent: ComposeMigrationJournal = serde_json::from_str(&parent_value)?;
            if parent.phase != ComposeMigrationPhase::Applying
                || parent.stack_id != request.stack_id
                || parent.runtime != request.runtime
            {
                bail!("Compose transaction is no longer eligible for explicit resume")
            }
            bail!("automatic Compose replay is disabled; review the interrupted operation manually")
        } else if let Some(document) = request.document.as_deref() {
            if document.is_empty() || document.len() > 256 * 1024 {
                bail!("Compose resume input must be between 1 byte and 256 KiB")
            }
            // Compose changes can replace runtime objects and affect launcher/proxy state. The
            // journal's review snapshots originate in the client request, so they cannot prove
            // that replay is safe after a crash. Validate the document now, but keep recovery
            // manual until the server owns and authenticates every before/after snapshot.
            let _validated_entries =
                compose_catalog_entries(&request.runtime, &request.stack_id, document)?;
            None
        } else {
            None
        };
        if request.expected_stack_checked {
            if request
                .expected_stack
                .as_ref()
                .is_some_and(|stack| stack.id != request.stack_id)
            {
                bail!("Compose expected stack does not match its transaction identifier")
            }
            if let Some(review_state) = &request.review_state {
                validate_compose_migration_review_state(
                    review_state,
                    &request.stack_id,
                    &request.runtime,
                )?;
                if review_state.base_stack != request.expected_stack {
                    bail!("Compose review state does not match the expected stack snapshot")
                }
            }
        } else if request.expected_stack.is_some() || request.review_state.is_some() {
            bail!("Compose recovery snapshots require an expected stack check")
        }
        let now = compose_migration_now();
        let journal = ComposeMigrationJournal {
            version: COMPOSE_MIGRATION_VERSION,
            id: uuid::Uuid::new_v4(),
            stack_id: request.stack_id,
            runtime: request.runtime,
            phase: ComposeMigrationPhase::Preparing,
            revision: 0,
            created_at: now,
            updated_at: now,
            initiated_by,
            recovery: ComposeMigrationRecovery::default(),
            parent_id: request.resume_of,
            resume,
            review_state: request.review_state,
            resolution: None,
        };
        let serialized = serialize_compose_migration(&journal)?;
        self.store()?.transaction(|transaction| {
            if request.expected_stack_checked {
                let stored: Option<String> = transaction
                    .query_row(
                        "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                        (STACKS_NAMESPACE, &journal.stack_id),
                        |row| row.get(0),
                    )
                    .optional()?;
                let current = stored
                    .as_deref()
                    .map(serde_json::from_str::<AppStack>)
                    .transpose()?;
                if current != request.expected_stack {
                    bail!("Compose stack changed since preflight; preview and apply it again")
                }
            }
            // Bound journal growth without deleting recoverable work. Only completed records
            // older than 30 days are eligible; needs_attention is retained until an operator
            // explicitly resolves it.
            let completed = {
                let mut statement =
                    transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
                statement
                    .query_map([COMPOSE_MIGRATIONS_NAMESPACE], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let active: Vec<ComposeMigrationJournal> = completed
                .iter()
                .map(|(_, value)| serde_json::from_str(value).map_err(Into::into))
                .collect::<Result<_>>()?;
            if let Some(parent_id) = journal.parent_id {
                let parent = active
                    .iter()
                    .find(|record| record.id == parent_id)
                    .ok_or_else(|| anyhow!("Compose transaction being resumed is unavailable"))?;
                if parent.phase != ComposeMigrationPhase::Applying
                    || parent.stack_id != journal.stack_id
                    || parent.runtime != journal.runtime
                    || parent.resume != journal.resume
                {
                    bail!("Compose transaction is no longer eligible for explicit resume")
                }
                if active.iter().any(|record| {
                    record.parent_id == Some(parent_id) && !record.phase.is_terminal()
                }) {
                    bail!("Compose transaction already has an active resume attempt")
                }
            } else if active
                .iter()
                .any(|record| record.stack_id == journal.stack_id && !record.phase.is_terminal())
            {
                bail!("this stack already has an unfinished Compose transaction")
            }
            for (key, value) in completed {
                let old: ComposeMigrationJournal = serde_json::from_str(&value)?;
                if matches!(
                    old.phase,
                    ComposeMigrationPhase::Committed
                        | ComposeMigrationPhase::RolledBack
                        | ComposeMigrationPhase::Superseded
                        | ComposeMigrationPhase::Reviewed
                ) && now.saturating_sub(old.updated_at) > 30 * 24 * 60 * 60
                {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (COMPOSE_MIGRATIONS_NAMESPACE, key),
                    )?;
                }
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    COMPOSE_MIGRATIONS_NAMESPACE,
                    journal.id.to_string(),
                    serialized,
                ),
            )?;
            Ok(())
        })?;
        Ok(serde_json::to_value(journal)?)
    }

    fn checkpoint_compose_migration(&self, input: serde_json::Value) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            id: uuid::Uuid,
            expected_revision: u64,
            phase: ComposeMigrationPhase,
            recovery: ComposeMigrationRecovery,
            /// A transient checkpoint intent. Persisted journals keep the existing `applying`
            /// phase and schema; version 3 identifies the retryable post-verification cleanup.
            #[serde(default)]
            cleanup_pending: bool,
        }
        let request: Request = serde_json::from_value(input)?;
        validate_compose_migration_recovery(&request.recovery)?;
        let store = self.store()?;
        let journal = store.transaction(|transaction| {
            let key = request.id.to_string();
            let current: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (COMPOSE_MIGRATIONS_NAMESPACE, &key),
                    |row| row.get(0),
                )
                .map_err(|error| anyhow!("Compose migration journal is unavailable: {error}"))?;
            let mut journal: ComposeMigrationJournal = serde_json::from_str(&current)?;
            if journal.revision != request.expected_revision {
                bail!(
                    "Compose migration journal changed concurrently (expected revision {}, current {})",
                    request.expected_revision,
                    journal.revision
                )
            }
            if journal.phase.is_terminal() || !compose_migration_transition_allowed(journal.phase, request.phase) {
                bail!("Compose migration journal phase transition is invalid")
            }
            if request.cleanup_pending
                && (journal.phase != ComposeMigrationPhase::Applying
                    || request.phase != ComposeMigrationPhase::Applying
                    || request.recovery.private_backups.is_empty()
                    || request
                        .recovery
                        .private_backups
                        .iter()
                        .any(|backup| !backup.stopped))
            {
                bail!("Compose cleanup checkpoint requires an applying transaction with stopped rollback workloads")
            }
            validate_monotone_compose_recovery(
                &journal.recovery,
                &request.recovery,
                request.cleanup_pending,
                request.phase == ComposeMigrationPhase::RolledBack,
            )?;
            journal.phase = request.phase;
            if request.cleanup_pending {
                // Keep the phase and JSON shape readable by older generations. A downgrade sees
                // a known `applying` journal and can safely request operator review.
                journal.version = journal.version.max(COMPOSE_MIGRATION_CLEANUP_VERSION);
            }
            journal.revision = journal
                .revision
                .checked_add(1)
                .ok_or_else(|| anyhow!("Compose migration journal revision overflow"))?;
            journal.updated_at = compose_migration_now();
            journal.recovery = request.recovery;
            let serialized = serialize_compose_migration(&journal)?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (COMPOSE_MIGRATIONS_NAMESPACE, key, serialized),
            )?;
            if request.phase == ComposeMigrationPhase::Committed
                && let Some(mut parent_id) = journal.parent_id
            {
                // A completed retry supersedes every interrupted ancestor atomically.
                loop {
                    let parent_key = parent_id.to_string();
                    let parent_value: Option<String> = transaction
                        .query_row(
                            "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                            (COMPOSE_MIGRATIONS_NAMESPACE, &parent_key),
                            |row| row.get(0),
                        )
                        .optional()?;
                    let Some(parent_value) = parent_value else {
                        break;
                    };
                    let mut parent: ComposeMigrationJournal =
                        serde_json::from_str(&parent_value)?;
                    if parent.phase != ComposeMigrationPhase::Applying {
                        break;
                    }
                    let next_parent = parent.parent_id;
                    parent.phase = ComposeMigrationPhase::Superseded;
                    parent.revision = parent.revision.saturating_add(1);
                    parent.updated_at = compose_migration_now();
                    transaction.execute(
                        "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                        (
                            COMPOSE_MIGRATIONS_NAMESPACE,
                            parent_key,
                            serialize_compose_migration(&parent)?,
                        ),
                    )?;
                    let Some(next_parent) = next_parent else {
                        break;
                    };
                    parent_id = next_parent;
                }
            }
            Ok(journal)
        })?;
        Ok(serde_json::to_value(journal)?)
    }

    fn resolve_compose_migration_review(
        &self,
        input: serde_json::Value,
        reviewed_by: uuid::Uuid,
    ) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            id: uuid::Uuid,
            expected_revision: u64,
            confirmation: String,
            note: String,
        }
        let request: Request = serde_json::from_value(input)?;
        let note = request.note.trim();
        if !(16..=512).contains(&note.len()) || note.chars().any(char::is_control) {
            bail!("manual Compose review note must contain 16 to 512 printable characters")
        }
        let store = self.store()?;
        let journal = store.transaction(|transaction| {
            let key = request.id.to_string();
            let current: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (COMPOSE_MIGRATIONS_NAMESPACE, &key),
                    |row| row.get(0),
                )
                .map_err(|error| anyhow!("Compose migration journal is unavailable: {error}"))?;
            let mut journal: ComposeMigrationJournal = serde_json::from_str(&current)?;
            if journal.revision != request.expected_revision {
                bail!(
                    "Compose migration journal changed concurrently (expected revision {}, current {})",
                    request.expected_revision,
                    journal.revision
                )
            }
            if journal.phase != ComposeMigrationPhase::Applying {
                bail!("only an applying journal can be closed after manual review")
            }
            let expected = format!("ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION {}", journal.stack_id);
            if request.confirmation != expected {
                bail!("manual review confirmation does not match the Compose stack")
            }
            journal.phase = ComposeMigrationPhase::Reviewed;
            journal.revision = journal
                .revision
                .checked_add(1)
                .ok_or_else(|| anyhow!("Compose migration journal revision overflow"))?;
            journal.updated_at = compose_migration_now();
            journal.resolution = Some(ComposeMigrationResolution {
                reviewed_by,
                reviewed_at: journal.updated_at,
                note: note.to_owned(),
                operator_acknowledged_uncertainty: true,
                rollback_performed: false,
            });
            let serialized = serialize_compose_migration(&journal)?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (COMPOSE_MIGRATIONS_NAMESPACE, key, serialized),
            )?;
            Ok(journal)
        })?;
        Ok(serde_json::to_value(journal)?)
    }

    fn list_compose_migrations(&self) -> Result<Vec<ComposeMigrationJournal>> {
        let mut records = self
            .store()?
            .list(COMPOSE_MIGRATIONS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| {
                serde_json::from_str::<ComposeMigrationJournal>(&value).map_err(Into::into)
            })
            .collect::<Result<Vec<_>>>()?;
        records.retain(|record| {
            !record.phase.is_terminal() || record.phase == ComposeMigrationPhase::Reviewed
        });
        let active_children: BTreeSet<_> = records
            .iter()
            .filter(|record| !record.phase.is_terminal())
            .filter_map(|record| record.parent_id)
            .collect();
        records.retain(|record| !active_children.contains(&record.id));
        records.sort_by_key(|record| record.created_at);
        Ok(records)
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
        if let Some(icon) = &app.icon {
            if icon.contains("://") {
                validate_url(icon)?;
            } else if icon.is_empty() || icon.len() > 8 || icon.chars().any(char::is_control) {
                bail!("app icon must be a short label or an HTTP(S) favicon URL")
            }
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

    /// Return volume IDs whose storage policy is new or changed in this catalog definition.
    /// These declarations determine which managed root/subvolume will receive workload data,
    /// so catalog authorization alone must not let a caller redirect or reconfigure it.
    fn changed_managed_volume_storage_policies(
        &self,
        next: &AppCatalogEntry,
    ) -> Result<Vec<(String, String)>> {
        let previous = self
            .catalog()?
            .into_iter()
            .find(|entry| entry.id == next.id);
        let previous_volumes: BTreeMap<_, _> = previous
            .as_ref()
            .and_then(|entry| entry.package.as_ref())
            .and_then(|package| package.deployment.as_ref())
            .map(|deployment| {
                deployment
                    .volumes
                    .iter()
                    .map(|volume| (volume.name.as_str(), volume))
                    .collect()
            })
            .unwrap_or_default();
        let next_volumes = next
            .package
            .as_ref()
            .and_then(|package| package.deployment.as_ref())
            .map(|deployment| deployment.volumes.as_slice())
            .unwrap_or_default();

        Ok(next_volumes
            .iter()
            .filter(|volume| {
                previous_volumes
                    .get(volume.name.as_str())
                    .is_none_or(|previous| {
                        previous.storage_root.as_deref().unwrap_or("default")
                            != volume.storage_root.as_deref().unwrap_or("default")
                            || previous.btrfs_compression != volume.btrfs_compression
                            || previous.owner_uid != volume.owner_uid
                            || previous.owner_gid != volume.owner_gid
                            || previous.apfs != volume.apfs
                    })
            })
            .map(|volume| {
                (
                    volume
                        .shared_scope
                        .clone()
                        .unwrap_or_else(|| next.id.clone()),
                    volume.name.clone(),
                )
            })
            .collect())
    }

    async fn authorize_managed_volume_storage_changes(
        &self,
        next: &AppCatalogEntry,
        context: &InvocationContext,
    ) -> Result<()> {
        for (scope, volume) in self.changed_managed_volume_storage_policies(next)? {
            let resource = format!("storage:workload-volume/{scope}/{volume}");
            if !context.can(&resource, "storage.manage").await? {
                bail!(
                    "storage.manage denied for managed workload volume {}/{}",
                    next.id,
                    volume
                )
            }
        }
        Ok(())
    }

    fn upsert_catalog_entry(&self, entry: AppCatalogEntry) -> Result<serde_json::Value> {
        Self::validate_catalog(&entry)?;
        let serialized = serde_json::to_string(&entry)?;
        self.store()?.transaction(|transaction| {
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            let mut catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;

            if let Some(previous) = catalog.iter().find(|current| current.id == entry.id) {
                let previous_volumes = previous
                    .package
                    .as_ref()
                    .and_then(|package| package.deployment.as_ref())
                    .map(|deployment| &deployment.volumes);
                let next_volumes = entry
                    .package
                    .as_ref()
                    .and_then(|package| package.deployment.as_ref())
                    .map(|deployment| &deployment.volumes);
                if let Some(previous_volumes) = previous_volumes {
                    for previous_volume in previous_volumes {
                        if !next_volumes.is_some_and(|volumes| {
                            volumes
                                .iter()
                                .any(|volume| {
                                    volume.name == previous_volume.name
                                        && volume.shared_scope == previous_volume.shared_scope
                                })
                        }) {
                            bail!(
                                "managed volume {} is still declared by app {}; use the helper-receipted retirement flow before removing its data declaration",
                                previous_volume.name,
                                entry.id
                            )
                        }
                    }
                }
            }

            if let Some(current) = catalog.iter_mut().find(|current| current.id == entry.id) {
                *current = entry.clone();
            } else {
                catalog.push(entry.clone());
            }
            for stack in stacks
                .iter()
                .filter(|stack| stack.app_ids.iter().any(|id| id == &entry.id))
            {
                Self::validate_stack_members(stack, &apps, &catalog)?;
            }

            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (CATALOG_NAMESPACE, &entry.id, &serialized),
            )?;
            Ok(())
        })?;
        Ok(serde_json::to_value(entry)?)
    }

    /// Internal final stage for the API-owned helper purge saga. This operation is intentionally
    /// absent from the public operation table and is rejected by `invoke_with_context`; the API
    /// calls it only after central ACL, step-up, and helper-receipt verification.
    fn commit_catalog_volume_retirement(
        &self,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            request_id: uuid::Uuid,
            actor_id: uuid::Uuid,
            app_id: String,
            volume_name: String,
            expected_revision: String,
            expected_entry: AppCatalogEntry,
            updated_entry: AppCatalogEntry,
            helper_receipt: serde_json::Value,
        }
        let request: Request = serde_json::from_value(input)?;
        if request.request_id.is_nil()
            || request.actor_id.is_nil()
            || !portable_identifier(&request.app_id)
            || !portable_identifier(&request.volume_name)
            || request.expected_entry.id != request.app_id
            || request.updated_entry.id != request.app_id
            || request.expected_revision.len() != 64
            || !request
                .expected_revision
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("managed-volume retirement identity is invalid")
        }
        Self::validate_catalog(&request.expected_entry)?;
        Self::validate_catalog(&request.updated_entry)?;
        let previous_volumes = request
            .expected_entry
            .package
            .as_ref()
            .and_then(|package| package.deployment.as_ref())
            .map(|deployment| &deployment.volumes)
            .context("catalog entry has no managed-volume declaration")?;
        let removed = previous_volumes
            .iter()
            .find(|volume| volume.name == request.volume_name)
            .context("target managed volume was not declared by this app")?;
        let mut expected_updated = request.expected_entry.clone();
        let Some(deployment) = expected_updated
            .package
            .as_mut()
            .and_then(|package| package.deployment.as_mut())
        else {
            bail!("catalog entry has no managed-volume declaration")
        };
        deployment
            .volumes
            .retain(|volume| volume.name != request.volume_name);
        if expected_updated != request.updated_entry {
            bail!("retirement may remove exactly the selected volume declaration")
        }
        let receipt = &request.helper_receipt;
        let receipt_volumes = receipt
            .get("volumes")
            .and_then(serde_json::Value::as_array)
            .context("helper purge receipt has no volume evidence")?;
        let state = receipt_volumes
            .first()
            .and_then(|volume| volume["state"].as_str());
        let identity_valid = match state {
            Some("already_absent") => true,
            Some("removed") => {
                receipt_volumes[0]["device"]
                    .as_u64()
                    .is_some_and(|value| value > 0)
                    && receipt_volumes[0]["inode"]
                        .as_u64()
                        .is_some_and(|value| value > 0)
                    && receipt_volumes[0]["subvolume_uuid"]
                        .as_str()
                        .is_none_or(|value| {
                            uuid::Uuid::parse_str(value)
                                .is_ok_and(|parsed| parsed.to_string() == value)
                        })
            }
            _ => false,
        };
        let evidence_matches = receipt_volumes.len() == 1
            && identity_valid
            && receipt["complete"] == serde_json::Value::Bool(true)
            && receipt["request_id"] == serde_json::Value::String(request.request_id.to_string())
            && receipt["container"] == serde_json::Value::String(request.app_id.clone())
            && receipt["runtime"]
                == serde_json::Value::String(request.expected_entry.runtime.clone())
            && receipt["receipt_id"]
                .as_str()
                .and_then(|id| uuid::Uuid::parse_str(id).ok())
                .is_some_and(|id| !id.is_nil())
            && receipt_volumes[0]["name"] == request.volume_name
            && receipt_volumes[0]["mount_path"] == removed.mount_path
            && receipt_volumes[0]["storage_root"] == serde_json::to_value(&removed.storage_root)?
            && receipt_volumes[0]["shared_scope"] == serde_json::to_value(&removed.shared_scope)?
            && matches!(state, Some("removed" | "already_absent"));
        if !evidence_matches {
            bail!("helper purge receipt does not match the selected catalog volume")
        }

        let serialized_updated = serde_json::to_string(&request.updated_entry)?;
        let journal = serde_json::json!({
            "request_id": request.request_id,
            "actor_id": request.actor_id,
            "app_id": request.app_id,
            "volume_name": request.volume_name,
            "expected_revision": request.expected_revision,
            "expected_entry": request.expected_entry,
            "updated_entry": request.updated_entry,
            "helper_receipt": request.helper_receipt,
            "phase": "catalog_updated"
        });
        let serialized_journal = serde_json::to_string(&journal)?;
        self.store()?.transaction(|transaction| {
            let existing_journal: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (VOLUME_RETIREMENTS_NAMESPACE, request.request_id.to_string()),
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(existing) = existing_journal {
                let existing: serde_json::Value = serde_json::from_str(&existing)?;
                if existing != journal {
                    bail!("managed-volume retirement request ID is already bound to different data")
                }
                return Ok(());
            }
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            if apps.iter().any(|app| app.id == request.app_id) {
                bail!("remove the workload before retiring its managed-volume declaration")
            }
            let current: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, &request.app_id),
                    |row| row.get(0),
                )
                .optional()?;
            let current = current.context("app catalog entry disappeared before retirement")?;
            let current_entry: AppCatalogEntry = serde_json::from_str(&current)?;
            if current_entry != request.updated_entry {
                let canonical_current = serde_json::to_value(&current_entry)?;
                let current_revision = hex::encode(sha2::Sha256::digest(serde_json::to_vec(
                    &canonical_current,
                )?));
                if current_revision != request.expected_revision
                    || current_entry != request.expected_entry
                {
                    bail!("app catalog changed while the volume retirement was in progress")
                }
                transaction.execute(
                    "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, &request.app_id, serialized_updated),
                )?;
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    VOLUME_RETIREMENTS_NAMESPACE,
                    request.request_id.to_string(),
                    serialized_journal,
                ),
            )?;
            Ok(())
        })?;
        Ok(journal)
    }

    /// Persist an imported Compose project as one all-or-nothing catalog transition.
    ///
    /// Compose import is deliberately an *import*, not a catalogue update mechanism. Repeating
    /// an identical import is safe after a lost API response, while a different definition under
    /// an existing ID is still rejected. The SQLite transaction means a collision or storage
    /// error cannot leave only part of a multi-service project available.
    fn insert_compose_catalog_entries(&self, entries: &[AppCatalogEntry]) -> Result<()> {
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
                if inserted == 1 {
                    continue;
                }
                let current: String = transaction.query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, *id),
                    |row| row.get(0),
                )?;
                let current: AppCatalogEntry = serde_json::from_str(&current)
                    .map_err(|error| anyhow!("existing Compose catalog entry {id} is invalid: {error}"))?;
                let requested: AppCatalogEntry = serde_json::from_str(value)?;
                if current != requested {
                    bail!(
                        "Compose import conflicts with existing catalog entry {id}; choose a different identifier or remove it explicitly"
                    );
                }
            }
            Ok(())
        })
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
        // Migrate persisted single-network records lazily on the first stack read. The old
        // stack-level network may not include secondary Compose networks, so reconstruct the
        // complete set from the still-authoritative workload catalog before writing new format.
        let mut stacks = self.store()?.transaction(|transaction| {
            let catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([STACKS_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
            let mut stacks = Vec::with_capacity(rows.len());
            for (key, value) in rows {
                let mut stack: AppStack = serde_json::from_str(&value).map_err(|error| {
                    anyhow!("stored application stack {key} is invalid: {error}")
                })?;
                if key != stack.id {
                    bail!("stored application stack key does not match its identifier")
                }
                let mut networks: BTreeSet<String> = stack.networks.into_iter().collect();
                for entry in catalog
                    .iter()
                    .filter(|entry| stack.app_ids.contains(&entry.id))
                {
                    if let Some(deployment) = entry
                        .package
                        .as_ref()
                        .and_then(|package| package.deployment.as_ref())
                    {
                        networks.extend(
                            deployment
                                .networks
                                .iter()
                                .map(|network| network.name.clone()),
                        );
                    }
                }
                stack.networks = networks.into_iter().collect();
                Self::validate_stack(&stack)?;
                let normalized = serde_json::to_string(&stack)?;
                if normalized != value {
                    transaction.execute(
                        "UPDATE kv SET value=?1 WHERE namespace=?2 AND key=?3",
                        (&normalized, STACKS_NAMESPACE, &key),
                    )?;
                }
                stacks.push(stack);
            }
            Ok(stacks)
        })?;
        stacks.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(stacks)
    }

    /// Validate stack references and persist the metadata in one SQLite transaction.
    ///
    /// Reading launchers/catalog entries before the write allowed a concurrent workload
    /// retirement to remove a member after validation but before the stack was saved. Loading
    /// both namespaces while holding the state transaction lock makes the reference check and
    /// write one coherent transition.
    fn upsert_stack(&self, stack: &AppStack) -> Result<()> {
        Self::validate_stack(stack)?;
        let serialized = serde_json::to_string(stack)?;
        self.store()?.transaction(|transaction| {
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            let catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;
            if let Some((app_id, owning_stack)) = stacks
                .iter()
                .filter(|existing| existing.id != stack.id)
                .find_map(|existing| {
                    stack
                        .app_ids
                        .iter()
                        .find(|app_id| existing.app_ids.contains(app_id))
                        .map(|app_id| (app_id, &existing.id))
                })
            {
                bail!(
                    "application {app_id} is already managed by stack {owning_stack}; a workload can belong to only one stack"
                )
            }
            Self::validate_stack_members(stack, &apps, &catalog)?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (STACKS_NAMESPACE, &stack.id, &serialized),
            )?;
            Ok(())
        })
    }

    /// Delete a launcher only if no stack references it, checking and deleting under the same
    /// state transaction as `upsert_stack`. A separate preflight followed by `delete` lets a
    /// concurrent stack write commit between the check and removal.
    fn remove_unstacked_launcher(&self, app_id: &str) -> Result<()> {
        if !portable_identifier(app_id) {
            bail!("application id is invalid")
        }
        self.store()?.transaction(|transaction| {
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;
            if let Some(stack) = stacks
                .iter()
                .find(|stack| stack.app_ids.iter().any(|member| member == app_id))
            {
                bail!(
                    "application {app_id} is still referenced by stack {}; remove or update that stack first",
                    stack.id
                )
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (APPS_NAMESPACE, app_id),
            )?;
            Ok(())
        })
    }

    /// Remove catalog data only while it is both uninstalled and unreferenced by every stack.
    /// The checks share the write transaction with deletion to preserve stack referential
    /// integrity when a Compose import/update races catalog cleanup.
    fn remove_uninstalled_catalog_entry(&self, app_id: &str) -> Result<()> {
        if !portable_identifier(app_id) {
            bail!("catalog id is invalid")
        }
        self.store()?.transaction(|transaction| {
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            if apps.iter().any(|app| app.id == app_id) {
                bail!("catalog entry {app_id} is installed; remove the workload and launcher first")
            }
            let current: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, app_id),
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(current) = current {
                let entry: AppCatalogEntry = serde_json::from_str(&current)?;
                let has_managed_volumes = entry
                    .package
                    .as_ref()
                    .and_then(|package| package.deployment.as_ref())
                    .is_some_and(|deployment| !deployment.volumes.is_empty());
                if has_managed_volumes {
                    bail!("catalog entry {app_id} still declares managed volumes; retire each volume before removing the entry")
                }
            }
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;
            if let Some(stack) = stacks
                .iter()
                .find(|stack| stack.app_ids.iter().any(|member| member == app_id))
            {
                bail!(
                    "application {app_id} is still referenced by stack {}; remove or update that stack first",
                    stack.id
                )
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (CATALOG_NAMESPACE, app_id),
            )?;
            Ok(())
        })
    }

    /// Atomically detach one already-stopped/removed runtime workload from every persisted stack
    /// and remove its launcher record. Runtime and optional volume teardown are performed by the
    /// selected provider before this metadata-only transaction.
    fn retire_workload_metadata(&self, app_id: &str) -> Result<serde_json::Value> {
        if !portable_identifier(app_id) {
            bail!("application id is invalid")
        }
        self.store()?.transaction(|transaction| {
            let app_exists: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM kv WHERE namespace=?1 AND key=?2",
                (APPS_NAMESPACE, app_id),
                |row| row.get(0),
            )?;
            let stack_rows = {
                let mut statement = transaction
                    .prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
                let rows = statement.query_map([STACKS_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let mut updated_stack_ids = Vec::new();
            let mut removed_stack_ids = Vec::new();
            for (stack_id, serialized) in stack_rows {
                let mut stack: AppStack = serde_json::from_str(&serialized).map_err(|error| {
                    anyhow!("stored application stack {stack_id} is invalid: {error}")
                })?;
                if !stack.app_ids.iter().any(|member| member == app_id) {
                    continue;
                }
                stack.app_ids.retain(|member| member != app_id);
                if stack.app_ids.is_empty() {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (STACKS_NAMESPACE, &stack_id),
                    )?;
                    removed_stack_ids.push(stack_id);
                } else {
                    let mut networks: BTreeSet<String> = stack.networks.into_iter().collect();
                    for entry in catalog
                        .iter()
                        .filter(|entry| stack.app_ids.contains(&entry.id))
                    {
                        if let Some(deployment) = entry
                            .package
                            .as_ref()
                            .and_then(|package| package.deployment.as_ref())
                        {
                            networks.extend(
                                deployment
                                    .networks
                                    .iter()
                                    .map(|network| network.name.clone()),
                            );
                        }
                    }
                    stack.networks = networks.into_iter().collect();
                    Self::validate_stack(&stack)?;
                    transaction.execute(
                        "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                        (STACKS_NAMESPACE, &stack_id, serde_json::to_string(&stack)?),
                    )?;
                    updated_stack_ids.push(stack_id);
                }
            }
            if app_exists != 0 {
                let deleted = transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (APPS_NAMESPACE, app_id),
                )?;
                if deleted != 1 {
                    bail!("application metadata changed during workload retirement")
                }
            }
            Ok(serde_json::json!({
                "removed": app_id,
                "already_removed": app_exists == 0,
                "updated_stack_ids": updated_stack_ids,
                "removed_stack_ids": removed_stack_ids
            }))
        })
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
            if package
                .deployment
                .as_ref()
                .is_some_and(|deployment| deployment.depends_on.iter().any(|id| id == &entry.id))
            {
                bail!("an application cannot depend on itself");
            }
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
            if entry.runtime == "apple_container"
                && package.deployment.as_ref().is_some_and(|deployment| {
                    deployment
                        .volumes
                        .iter()
                        .any(|volume| volume.owner_uid.is_some() || volume.owner_gid.is_some())
                })
            {
                bail!("numeric host volume ownership is currently supported by Docker and Podman")
            }
        }
        Ok(())
    }
    fn validate_stack(stack: &AppStack) -> Result<()> {
        if stack.manifest_version != APP_STACK_MANIFEST_VERSION
            || !portable_identifier(&stack.id)
            || stack.networks.is_empty()
            || stack.networks.len() > MAX_STACK_NETWORKS
            || stack
                .networks
                .iter()
                .any(|network| !portable_identifier(network))
            || stack.networks.iter().collect::<BTreeSet<_>>().len() != stack.networks.len()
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
                            deployment.networks.iter().any(|network| {
                                stack
                                    .networks
                                    .iter()
                                    .any(|stack_network| stack_network == &network.name)
                            })
                        })
        }) {
            return Err(anyhow!(
                "every stack workload must be deployed and have a catalog package for the selected runtime; Apple Container workloads must declare the stack network before creation"
            ));
        }

        let members: BTreeSet<_> = stack.app_ids.iter().map(String::as_str).collect();
        let mut shared_volumes = BTreeMap::<&str, &ManagedVolume>::new();
        for id in &stack.app_ids {
            let Some(entry) = catalog.iter().find(|entry| entry.id == *id) else {
                continue;
            };
            let volumes = entry
                .package
                .as_ref()
                .and_then(|package| package.deployment.as_ref())
                .map(|deployment| deployment.volumes.as_slice())
                .unwrap_or_default();
            for volume in volumes {
                let Some(scope) = volume.shared_scope.as_deref() else {
                    continue;
                };
                if scope != stack.id {
                    bail!("shared volume scope must match its owning stack identifier")
                }
                if let Some(previous) = shared_volumes.insert(volume.name.as_str(), volume)
                    && (previous.storage_root != volume.storage_root
                        || previous.btrfs_compression != volume.btrfs_compression
                        || previous.owner_uid != volume.owner_uid
                        || previous.owner_gid != volume.owner_gid)
                {
                    bail!(
                        "shared volume {} has conflicting storage policies",
                        volume.name
                    )
                }
            }
        }
        for entry in catalog {
            if members.contains(entry.id.as_str()) {
                continue;
            }
            let volumes = entry
                .package
                .as_ref()
                .and_then(|package| package.deployment.as_ref())
                .map(|deployment| deployment.volumes.as_slice())
                .unwrap_or_default();
            if volumes.iter().any(|volume| {
                volume
                    .shared_scope
                    .as_deref()
                    .is_some_and(|scope| scope == stack.id)
            }) {
                bail!("shared stack volumes cannot be referenced outside their owning stack")
            }
        }
        let mut dependency_graph = BTreeMap::new();
        for id in &stack.app_ids {
            let entry = catalog
                .iter()
                .find(|entry| entry.id == *id && entry.runtime == runtime)
                .ok_or_else(|| {
                    anyhow!("application stack member {id} has no runtime catalog entry")
                })?;
            let dependencies = entry
                .package
                .as_ref()
                .and_then(|package| package.deployment.as_ref())
                .map(|deployment| deployment.depends_on.clone())
                .unwrap_or_default();
            if let Some(dependency) = dependencies
                .iter()
                .find(|dependency| !members.contains(dependency.as_str()))
            {
                bail!(
                    "application stack member {id} depends on {dependency}, which is not part of stack {}",
                    stack.id
                )
            }
            dependency_graph.insert(id.clone(), dependencies);
        }
        validate_dependency_graph(&dependency_graph)
            .map_err(|_| anyhow!("application stack workload dependencies contain a cycle"))?;
        Ok(())
    }
}

fn read_transaction_namespace<T>(
    transaction: &rusqlite::Transaction<'_>,
    namespace: &str,
) -> Result<Vec<T>>
where
    T: DeserializeOwned,
{
    let mut statement =
        transaction.prepare("SELECT value FROM kv WHERE namespace=?1 ORDER BY key")?;
    let rows = statement.query_map([namespace], |row| row.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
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
        || deployment.depends_on.len() > MAX_DEPLOYMENT_DEPENDENCIES
        || deployment.dependency_conditions.len() > MAX_DEPLOYMENT_DEPENDENCIES
        || deployment.requested_capabilities.len() > MAX_REQUESTED_CAPABILITIES
        || deployment.privileged_access.len() > MAX_PRIVILEGED_ACCESS_REQUESTS
        || deployment.devices.len() > 16
        || deployment.command.len() > MAX_DEPLOYMENT_COMMAND_ARGS
    {
        return Err(anyhow!("container deployment exceeds a manifest limit"));
    }
    let mut command_bytes = 0usize;
    for argument in &deployment.command {
        if argument.is_empty() || argument.contains('\0') || argument.len() > 4096 {
            bail!("container command argument is invalid");
        }
        command_bytes = command_bytes
            .checked_add(argument.len())
            .context("container command size overflows")?;
        if command_bytes > MAX_DEPLOYMENT_COMMAND_BYTES {
            bail!("container command exceeds its manifest limit");
        }
    }
    if deployment
        .runtime_name
        .as_deref()
        .is_some_and(|name| compose_runtime_name(Some(name)).is_err())
    {
        bail!("container runtime name is invalid")
    }
    if deployment
        .depends_on
        .iter()
        .any(|id| !portable_identifier(id))
        || deployment.depends_on.iter().collect::<BTreeSet<_>>().len()
            != deployment.depends_on.len()
    {
        bail!("container deployment dependencies are invalid");
    }
    let mut conditional_dependencies = BTreeSet::new();
    if deployment.dependency_conditions.iter().any(|dependency| {
        !portable_identifier(&dependency.service)
            || !deployment.depends_on.contains(&dependency.service)
            || !conditional_dependencies.insert(&dependency.service)
    }) {
        bail!("container deployment dependency conditions are invalid");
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
    let mut volume_mount_paths = BTreeSet::new();
    let mut apfs_ids = BTreeSet::new();
    for volume in &deployment.volumes {
        if let Some(apfs) = &volume.apfs {
            apfs.validate()?;
            if !apfs_ids.insert(apfs.id)
                || volume.storage_root.is_some()
                || volume.btrfs_compression.is_some()
                || volume.owner_uid.is_some()
                || volume.owner_gid.is_some()
            {
                bail!("APFS allocations must be unique and cannot select Btrfs or a storage root")
            }
        }
        if volume.owner_uid.is_some() != volume.owner_gid.is_some() {
            bail!("managed volume owner_uid and owner_gid must be specified together")
        }
        if volume
            .shared_scope
            .as_deref()
            .is_some_and(|scope| !portable_identifier(scope))
            || (volume.shared_scope.is_some() && volume.apfs.is_some())
        {
            bail!("shared managed volume scope is invalid for this storage provider")
        }
        if !portable_identifier(&volume.name)
            || !volume_names.insert(&volume.name)
            || !valid_container_path(&volume.mount_path)
            || !volume_mount_paths.insert(&volume.mount_path)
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

    let mut device_paths = BTreeSet::new();
    for device in &deployment.devices {
        let path = device.host_path.as_str();
        let relative = path.strip_prefix("/dev/");
        if relative.is_none()
            || path.len() > 256
            || relative
                .unwrap()
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !path.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')
            })
            || !device_paths.insert(path)
        {
            return Err(anyhow!("container device declaration is invalid"));
        }
    }
    if !deployment.devices.is_empty()
        && !deployment
            .privileged_access
            .contains(&PrivilegedContainerAccess::ManagedDeviceAccess)
    {
        return Err(anyhow!(
            "container devices require the managed_device_access declaration"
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
        && !value.contains("//")
        && !value.ends_with('/')
        && !value
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
        && !matches!(value, "/proc" | "/sys" | "/dev")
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

fn compose_runtime_name(value: Option<&str>) -> Result<Option<String>> {
    value
        .map(|name| {
            // Docker and Podman runtime names must begin with an ASCII letter or digit. The
            // broader portable identifier helper is also used for HomeKhelper catalog IDs,
            // where leading punctuation is harmless, but accepting it here only defers a
            // predictable runtime rejection until after an import has been saved.
            if !name.is_empty()
                && name.len() <= 96
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                Ok(name.to_owned())
            } else {
                bail!("Compose runtime container name is invalid")
            }
        })
        .transpose()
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
                id: "list_managed".into(),
                title: "List manageable applications".into(),
                description: "List applications the caller may administer, including disabled launchers. The operation requires app.manage on the Apps administration resource and independently filters every result through app:<id> / app.manage.".into(),
                kind: OperationKind::Query,
                capability: "app.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "resolve_open".into(),
                title: "Resolve an application launcher".into(),
                description: "Return the configured URL for an app only after its app.open policy allows this user.".into(),
                kind: OperationKind::Query,
                capability: "app.open".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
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
                id: "list_compose_migrations".into(),
                title: "List interrupted Compose operations".into(),
                description: "List active Compose recovery journals and recently reviewed records for stacks the caller may manage. Applying operations with runtime replacements or proxy changes are kept for manual review instead of unsafe automatic replay.".into(),
                kind: OperationKind::Query,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "resolve_compose_migration_review".into(),
                title: "Close an unreplayable Compose review".into(),
                description: "After inspecting the live stack, record an administrator's explicit acknowledgement that an applying migration is uncertain and no rollback was performed. This does not change workloads or storage.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"00000000-0000-4000-8000-000000000000","expected_revision":7,"confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION media","note":"Reviewed live runtime, catalog, volumes, and proxy state; no rollback was performed."}),
            },
            PluginOperation {
                id: "begin_compose_migration".into(),
                title: "Begin durable Compose operation journal".into(),
                description: "Persist stack, workload, and proxy snapshots before Compose changes. Interrupted apply operations are never replayed automatically and require manual review.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"stack_id":"media","runtime":"podman","expected_stack_checked":true,"expected_stack":null,"has_runtime_mutations":true}),
            },
            PluginOperation {
                id: "checkpoint_compose_migration".into(),
                title: "Checkpoint Compose migration journal".into(),
                description: "Compare-and-swap the durable phase and compensation data before or after each external mutation.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"00000000-0000-4000-8000-000000000000","expected_revision":0,"phase":"staging","recovery":{}}),
            },
            PluginOperation {
                id: "preflight_stack".into(),
                title: "Check stack reconciliation access".into(),
                description: "Authorize a stack metadata update without changing its memberships.".into(),
                kind: OperationKind::Query,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"media"}),
            },
            PluginOperation {
                id: "upsert_stack".into(),
                title: "Add or update application stack".into(),
                description: "Persist a runtime-neutral application stack definition.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"id":"media","name":"Media","runtime":"docker","app_ids":["jellyfin"],"networks":["media-private"],"enabled":true}),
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
                id: "plan_compose".into(),
                title: "Plan Compose workload reconciliation".into(),
                description: "Parse a bounded Compose document into typed workload definitions without changing the catalog or runtime.".into(),
                kind: OperationKind::Query,
                capability: "app.compose.import".into(),
                input_example: serde_json::json!({"runtime":"docker","prefix":"media","document":"services:\n  web:\n    image: registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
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
                id: "preflight_workload".into(),
                title: "Check workload management access".into(),
                description: "Authorize a workload lifecycle plan without changing runtime or app state.".into(),
                kind: OperationKind::Query,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"media-web"}),
            },
            PluginOperation {
                id: "preflight_catalog".into(),
                title: "Check catalog management access".into(),
                description: "Authorize a workload catalog update without changing catalog state.".into(),
                kind: OperationKind::Query,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"id":"media-web"}),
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
            PluginOperation {
                id: "retire_workload".into(),
                title: "Remove workload from its stack".into(),
                description: "After the runtime workload is removed and any optional managed-data purge completes, atomically remove its launcher and update every stack that references it. The operation is safe to retry after a lost response.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "list_catalog" | "list_stacks" | "list_compose_migrations" => {
                Ok("plugin:apps.core".into())
            }
            "list_managed" => Ok("plugin:apps.core".into()),
            "resolve_open" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                Ok(format!("app:{id}"))
            }
            "validate_compose" | "plan_compose" | "import_compose" => Ok("plugin:apps.core".into()),
            "preflight_workload" | "preflight_catalog" | "preflight_stack" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                Ok(format!("app:{id}"))
            }
            "import_catalog" => Ok("plugin:apps.core".into()),
            "begin_compose_migration" => {
                let id = input
                    .get("stack_id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("stack id is required"))?;
                Ok(format!("app:{id}"))
            }
            "checkpoint_compose_migration" => {
                let id: uuid::Uuid = serde_json::from_value(
                    input
                        .get("id")
                        .cloned()
                        .ok_or_else(|| anyhow!("migration id is required"))?,
                )?;
                let journal = self
                    .store()?
                    .get(COMPOSE_MIGRATIONS_NAMESPACE, &id.to_string())?
                    .ok_or_else(|| anyhow!("Compose migration journal is unavailable"))?;
                let journal: ComposeMigrationJournal = serde_json::from_str(&journal)?;
                Ok(format!("app:{}", journal.stack_id))
            }
            "resolve_compose_migration_review" => {
                let id: uuid::Uuid = serde_json::from_value(
                    input
                        .get("id")
                        .cloned()
                        .ok_or_else(|| anyhow!("migration id is required"))?,
                )?;
                let journal = self
                    .store()?
                    .get(COMPOSE_MIGRATIONS_NAMESPACE, &id.to_string())?
                    .ok_or_else(|| anyhow!("Compose migration journal is unavailable"))?;
                let journal: ComposeMigrationJournal = serde_json::from_str(&journal)?;
                Ok(format!("app:{}", journal.stack_id))
            }
            "upsert" | "remove" | "retire_workload" | "upsert_catalog" | "remove_catalog"
            | "upsert_stack" | "remove_stack" => {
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
        if operation == "commit_catalog_volume_retirement" {
            bail!("catalog-volume retirement commit is an internal API operation")
        }
        if operation == "begin_compose_migration" {
            return self.begin_compose_migration_for(input, Some(context.subject.id));
        }
        if operation == "resolve_compose_migration_review" {
            return self.resolve_compose_migration_review(input, context.subject.id);
        }
        if operation == "list_stacks" {
            if input != serde_json::json!({}) {
                bail!("list_stacks does not accept input")
            }
            let mut visible = Vec::new();
            for stack in self.stacks()? {
                if context
                    .can(&format!("app:{}", stack.id), "app.stack.view")
                    .await?
                {
                    visible.push(stack);
                }
            }
            return Ok(serde_json::to_value(visible)?);
        }
        if operation == "list_compose_migrations" {
            if input != serde_json::json!({}) {
                bail!("list_compose_migrations does not accept input")
            }
            let mut visible = Vec::new();
            for journal in self.list_compose_migrations()? {
                if context
                    .can(&format!("app:{}", journal.stack_id), "app.stack.manage")
                    .await?
                {
                    visible.push(journal);
                }
            }
            return Ok(serde_json::to_value(visible)?);
        }
        if operation == "list_managed" {
            if input != serde_json::json!({}) {
                bail!("list_managed does not accept input")
            }
            let mut manageable = Vec::new();
            for app in self.list()? {
                if context
                    .can(&format!("app:{}", app.id), "app.manage")
                    .await?
                {
                    manageable.push(app);
                }
            }
            return Ok(serde_json::to_value(manageable)?);
        }
        if operation == "upsert_catalog" {
            let entry: AppCatalogEntry = serde_json::from_value(input)?;
            self.authorize_managed_volume_storage_changes(&entry, &context)
                .await?;
            return self.upsert_catalog_entry(entry);
        } else if operation == "import_catalog" {
            let bundle: CatalogImport = serde_json::from_value(input)?;
            for entry in &bundle.entries {
                self.authorize_managed_volume_storage_changes(entry, &context)
                    .await?;
            }
            return Ok(serde_json::to_value(self.import_catalog(bundle)?)?);
        }
        if operation == "resolve_open" {
            let id = input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .ok_or_else(|| anyhow!("app id is required"))?;
            let app = self
                .list()?
                .into_iter()
                .find(|app| app.id == id && app.enabled)
                .ok_or_else(|| anyhow!("application is unavailable"))?;
            if !context.can(&format!("app:{}", app.id), "app.open").await? {
                bail!("app.open denied for this application")
            }
            return Ok(serde_json::to_value(app)?);
        }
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
            "list_managed" => {
                bail!("list_managed requires an authorized invocation context")
            }
            "list_compose_migrations" => {
                bail!("list_compose_migrations requires an authorized invocation context")
            }
            "resolve_compose_migration_review" => {
                bail!("resolve_compose_migration_review requires an authorized invocation context")
            }
            "begin_compose_migration" => self.begin_compose_migration(input),
            "checkpoint_compose_migration" => self.checkpoint_compose_migration(input),
            "preflight_workload" | "preflight_catalog" | "preflight_stack" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                if input.as_object().is_some_and(|object| object.len() != 1) {
                    bail!("app preflight accepts only an id")
                }
                Ok(serde_json::json!({"authorized":true,"id":id}))
            }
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
                self.remove_unstacked_launcher(id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "retire_workload" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                self.retire_workload_metadata(id)
            }
            "list_catalog" => Ok(serde_json::to_value(self.catalog()?)?),
            "upsert_catalog" => {
                let entry: AppCatalogEntry = serde_json::from_value(input)?;
                if !self
                    .changed_managed_volume_storage_policies(&entry)?
                    .is_empty()
                {
                    bail!(
                        "managed volume storage policy changes require an authorized invocation context"
                    )
                }
                self.upsert_catalog_entry(entry)
            }
            "commit_catalog_volume_retirement" => self.commit_catalog_volume_retirement(input),
            "import_catalog" => {
                let bundle: CatalogImport = serde_json::from_value(input)?;
                for entry in &bundle.entries {
                    if !self
                        .changed_managed_volume_storage_policies(entry)?
                        .is_empty()
                    {
                        bail!(
                            "managed volume storage policy changes require an authorized invocation context"
                        )
                    }
                }
                Ok(serde_json::to_value(self.import_catalog(bundle)?)?)
            }
            "remove_catalog" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("catalog id is required"))?;
                self.remove_uninstalled_catalog_entry(id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            // Trusted in-process callers use this raw view for safety validation. HTTP and
            // plugin requests go through `invoke_with_context`, which filters per stack.
            "list_stacks" => Ok(serde_json::to_value(self.stacks()?)?),
            "upsert_stack" => {
                let stack: AppStack = serde_json::from_value(input)?;
                self.upsert_stack(&stack)?;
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
            "validate_compose" | "plan_compose" => {
                let document = input
                    .get("document")
                    .and_then(serde_json::Value::as_str)
                    .filter(|document| !document.is_empty() && document.len() <= 256 * 1024)
                    .ok_or_else(|| anyhow!("Compose document must contain at most 256 KiB"))?;
                if operation == "validate_compose" {
                    Ok(serde_json::to_value(parse_compose_subset(document)?)?)
                } else {
                    let runtime = input
                        .get("runtime")
                        .and_then(serde_json::Value::as_str)
                        .filter(|runtime| matches!(*runtime, "docker" | "podman"))
                        .ok_or_else(|| {
                            anyhow!("Compose reconciliation requires docker or podman")
                        })?;
                    let prefix = input
                        .get("prefix")
                        .and_then(serde_json::Value::as_str)
                        .filter(|prefix| portable_identifier(prefix))
                        .ok_or_else(|| anyhow!("Compose import prefix is required"))?;
                    let entries = compose_catalog_entries(runtime, prefix, document)?;
                    Ok(serde_json::to_value(entries)?)
                }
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

    #[test]
    fn compose_migration_runtime_names_round_trip_and_legacy_checkpoints_default() {
        let legacy: ComposeMigrationRecovery = serde_json::from_value(serde_json::json!({
            "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","was_running":true}],
            "stopped_consumers":[{"id":"media-db","runtime_id":"runtime-db"}]
        }))
        .unwrap();
        assert_eq!(legacy.private_backups[0].runtime_name, None);
        assert_eq!(legacy.stopped_consumers[0].runtime_name, None);
        validate_compose_migration_recovery(&legacy).unwrap();

        let recovery: ComposeMigrationRecovery = serde_json::from_value(serde_json::json!({
            "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","runtime_name":"public-web","was_running":true}],
            "stopped_consumers":[{"id":"media-db","runtime_id":"runtime-db","runtime_name":"database"}]
        }))
        .unwrap();
        validate_compose_migration_recovery(&recovery).unwrap();
        let encoded = serde_json::to_value(&recovery).unwrap();
        let decoded: ComposeMigrationRecovery = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, recovery);

        let invalid: ComposeMigrationRecovery = serde_json::from_value(serde_json::json!({
            "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","runtime_name":"../public-web","was_running":true}]
        }))
        .unwrap();
        assert!(validate_compose_migration_recovery(&invalid).is_err());
    }

    #[test]
    fn compose_migration_journal_rejects_stale_and_non_monotone_checkpoints() {
        let plugin = AppsPlugin {
            state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
        };
        let begun = plugin
            .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"podman"}))
            .unwrap();
        let id = begun["id"].as_str().unwrap();
        let recovery = serde_json::json!({
            "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","runtime_name":"public-web","was_running":true,"stopped":true,"renamed":true}],
            "private_copy_attempts":[{"runtime":"podman","container":"media-web","volume":"config","source_root":"default","target_root":"fast","confirmation":"COPY MANAGED VOLUME media-web/config FROM default TO fast"}],
            "private_copy_receipts":[],
            "shared_copy_attempts":[],
            "shared_copy_receipts":[],
            "stopped_consumers":[{"id":"media-db","runtime_id":"runtime-db","runtime_name":"db-service"}]
        });
        let updated = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":0,"phase":"staging","recovery":recovery
            }))
            .unwrap();
        assert_eq!(updated["revision"], 1);
        assert!(
            plugin
                .store()
                .unwrap()
                .get(COMPOSE_MIGRATIONS_NAMESPACE, id)
                .unwrap()
                .is_some()
        );

        let stale = plugin.checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":0,"phase":"staging","recovery":recovery
        }));
        assert!(
            stale
                .unwrap_err()
                .to_string()
                .contains("changed concurrently")
        );

        let mut dropped = recovery.clone();
        dropped["private_backups"] = serde_json::json!([]);
        let dropped = plugin.checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":1,"phase":"staging","recovery":dropped
        }));
        assert!(dropped.unwrap_err().to_string().contains("cannot remove"));

        let mut changed_identity = recovery.clone();
        changed_identity["private_backups"][0]["runtime_id"] = serde_json::json!("other-runtime");
        let changed_identity = plugin.checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":1,"phase":"staging","recovery":changed_identity
        }));
        assert!(
            changed_identity
                .unwrap_err()
                .to_string()
                .contains("identity")
        );

        let mut changed_runtime_name = recovery.clone();
        changed_runtime_name["private_backups"][0]["runtime_name"] = serde_json::json!("other-web");
        let changed_runtime_name = plugin.checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":1,"phase":"staging","recovery":changed_runtime_name
        }));
        assert!(
            changed_runtime_name
                .unwrap_err()
                .to_string()
                .contains("identity")
        );

        let applying = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":1,"phase":"applying","recovery":recovery
            }))
            .unwrap();
        assert_eq!(applying["phase"], "applying");

        let mut cleanup_recovery = recovery.clone();
        cleanup_recovery["private_backups"][0]["renamed"] = serde_json::json!(false);
        let cleanup_pending = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":2,"phase":"applying","cleanup_pending":true,"recovery":cleanup_recovery
            }))
            .unwrap();
        assert_eq!(cleanup_pending["phase"], "applying");
        assert_eq!(
            cleanup_pending["version"],
            COMPOSE_MIGRATION_CLEANUP_VERSION
        );
        assert_eq!(
            cleanup_pending["recovery"]["private_backups"][0]["renamed"],
            false
        );

        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        #[allow(dead_code)]
        enum PreviousPhase {
            Preparing,
            Staging,
            Applying,
            Recovering,
            Committed,
            RolledBack,
            NeedsAttention,
            Superseded,
            Reviewed,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PreviousBackup {
            id: String,
            backup_id: String,
            runtime_id: String,
            was_running: bool,
            #[serde(default)]
            stopped: bool,
            #[serde(default)]
            renamed: bool,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PreviousRecovery {
            #[serde(default)]
            private_backups: Vec<PreviousBackup>,
            #[serde(default)]
            private_copy_attempts: Vec<serde_json::Value>,
            #[serde(default)]
            private_copy_receipts: Vec<serde_json::Value>,
            #[serde(default)]
            shared_copy_attempts: Vec<serde_json::Value>,
            #[serde(default)]
            shared_copy_receipts: Vec<serde_json::Value>,
            #[serde(default)]
            stopped_consumers: Vec<serde_json::Value>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PreviousJournalSchema {
            version: u32,
            id: uuid::Uuid,
            stack_id: String,
            runtime: String,
            phase: PreviousPhase,
            revision: u64,
            created_at: u64,
            updated_at: u64,
            #[serde(default)]
            initiated_by: Option<uuid::Uuid>,
            recovery: PreviousRecovery,
            #[serde(default)]
            parent_id: Option<uuid::Uuid>,
            #[serde(default)]
            resume: Option<serde_json::Value>,
            #[serde(default)]
            review_state: Option<serde_json::Value>,
            #[serde(default)]
            resolution: Option<serde_json::Value>,
        }
        let mut previous_schema_fixture = cleanup_pending.clone();
        previous_schema_fixture["recovery"]["private_backups"][0]
            .as_object_mut()
            .unwrap()
            .remove("runtime_name");
        previous_schema_fixture["recovery"]["stopped_consumers"][0]
            .as_object_mut()
            .unwrap()
            .remove("runtime_name");
        let previous_reader: PreviousJournalSchema =
            serde_json::from_value(previous_schema_fixture).unwrap();
        assert_eq!(previous_reader.version, COMPOSE_MIGRATION_CLEANUP_VERSION);
        assert!(matches!(previous_reader.phase, PreviousPhase::Applying));
        assert!(!previous_reader.recovery.private_backups[0].renamed);
        let _known_old_fields = (
            previous_reader.id,
            previous_reader.stack_id,
            previous_reader.runtime,
            previous_reader.revision,
            previous_reader.created_at,
            previous_reader.updated_at,
            previous_reader.initiated_by,
            previous_reader.parent_id,
            previous_reader.resume,
            previous_reader.review_state,
            previous_reader.resolution,
            previous_reader.recovery.private_backups[0].id.clone(),
            previous_reader.recovery.private_backups[0]
                .backup_id
                .clone(),
            previous_reader.recovery.private_backups[0]
                .runtime_id
                .clone(),
            previous_reader.recovery.private_backups[0].was_running,
            previous_reader.recovery.private_backups[0].stopped,
            previous_reader.recovery.private_copy_attempts.len(),
            previous_reader.recovery.private_copy_receipts.len(),
            previous_reader.recovery.shared_copy_attempts.len(),
            previous_reader.recovery.shared_copy_receipts.len(),
            previous_reader.recovery.stopped_consumers.len(),
        );

        let reintroduced_backup = plugin.checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":3,"phase":"applying","cleanup_pending":true,"recovery":recovery
        }));
        assert!(
            reintroduced_backup
                .unwrap_err()
                .to_string()
                .contains("identity")
        );

        let committed = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":3,"phase":"committed","recovery":cleanup_pending["recovery"]
            }))
            .unwrap();
        assert_eq!(committed["phase"], "committed");

        let regression = plugin.checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":4,"phase":"staging","recovery":recovery
        }));
        assert!(
            regression
                .unwrap_err()
                .to_string()
                .contains("phase transition")
        );
    }

    #[test]
    fn compose_migration_journal_never_replays_client_supplied_compose_targets() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let document = format!(
            "# COMMENT_SECRET_DO_NOT_PERSIST\nservices:\n  web:\n    image: example.invalid/web@sha256:{}\n",
            "a".repeat(64)
        );
        let safe_stack = AppStack {
            manifest_version: 1,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["media-web".into()],
            networks: vec!["media-default".into()],
            enabled: true,
        };
        let safe_entries = compose_catalog_entries("docker", "media", &document).unwrap();
        store
            .put(
                STACKS_NAMESPACE,
                &safe_stack.id,
                &serde_json::to_string(&safe_stack).unwrap(),
            )
            .unwrap();
        let begun = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"media",
                "runtime":"docker",
                "document":document,
                "has_proxy_configurations":false,
                "has_runtime_mutations":false,
                "expected_stack_checked":true,
                "expected_stack":safe_stack.clone(),
                "review_state":{
                    "base_stack":safe_stack.clone(),
                    "target_stack":safe_stack,
                    "catalog_entries_before":safe_entries.clone(),
                    "catalog_entries_after":safe_entries,
                    "proxy_routes_before":[],
                    "proxy_routes_after":[],
                    "proxy_exposures_before":[],
                    "proxy_exposures_after":[]
                }
            }))
            .unwrap();
        let id = begun["id"].as_str().unwrap();
        let stored = plugin
            .store()
            .unwrap()
            .get(COMPOSE_MIGRATIONS_NAMESPACE, id)
            .unwrap()
            .unwrap();
        assert!(!stored.contains("COMMENT_SECRET_DO_NOT_PERSIST"));
        assert!(!stored.contains("\"document\""));
        assert!(begun["resume"].is_null());

        let replacement = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"media-update",
                "runtime":"docker",
                "document":format!(
                    "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                    "c".repeat(64)
                ),
                "has_proxy_configurations":false,
                "has_runtime_mutations":true
            }))
            .unwrap();
        assert!(replacement["resume"].is_null());

        let falsified_document = format!(
            "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
            "d".repeat(64)
        );
        let falsified_entries =
            compose_catalog_entries("docker", "media-falsified", &falsified_document).unwrap();
        let falsified_target_stack = AppStack {
            manifest_version: 1,
            id: "media-falsified".into(),
            name: "Media falsified".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["media-falsified-web".into()],
            networks: vec!["media-falsified-default".into()],
            enabled: true,
        };
        let falsified = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"media-falsified",
                "runtime":"docker",
                "document":falsified_document,
                "has_proxy_configurations":false,
                "has_runtime_mutations":false,
                "expected_stack_checked":true,
                "expected_stack":null,
                "review_state":{
                    "base_stack":null,
                    "target_stack":falsified_target_stack,
                    "catalog_entries_before":[],
                    "catalog_entries_after":falsified_entries,
                    "proxy_routes_before":[],
                    "proxy_routes_after":[],
                    "proxy_exposures_before":[],
                    "proxy_exposures_after":[]
                }
            }))
            .unwrap();
        assert!(
            falsified["resume"].is_null(),
            "client-supplied snapshots cannot authorize automatic runtime replay"
        );

        let stack_change_id = "media-stack-change";
        let stack_change_entries =
            compose_catalog_entries("docker", stack_change_id, &falsified_document).unwrap();
        let base_stack = AppStack {
            manifest_version: 1,
            id: stack_change_id.into(),
            name: "Media stack".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec![format!("{stack_change_id}-web")],
            networks: vec![format!("{stack_change_id}-default")],
            enabled: true,
        };
        let target_stack = AppStack {
            name: "Disabled media stack".into(),
            enabled: false,
            ..base_stack.clone()
        };
        store
            .put(
                STACKS_NAMESPACE,
                &base_stack.id,
                &serde_json::to_string(&base_stack).unwrap(),
            )
            .unwrap();
        let stack_changed = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":stack_change_id,
                "runtime":"docker",
                "document":falsified_document,
                "has_proxy_configurations":false,
                "has_runtime_mutations":false,
                "expected_stack_checked":true,
                "expected_stack":base_stack.clone(),
                "review_state":{
                    "base_stack":base_stack,
                    "target_stack":target_stack,
                    "catalog_entries_before":stack_change_entries.clone(),
                    "catalog_entries_after":stack_change_entries,
                    "proxy_routes_before":[],
                    "proxy_routes_after":[],
                    "proxy_exposures_before":[],
                    "proxy_exposures_after":[]
                }
            }))
            .unwrap();
        assert!(
            stack_changed["resume"].is_null(),
            "a client-provided stack snapshot cannot authorize automatic replay"
        );

        let proxy_parent = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"media-proxy",
                "runtime":"docker",
                "document":format!(
                    "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                    "b".repeat(64)
                ),
                "has_proxy_configurations":true,
                "has_runtime_mutations":false
            }))
            .unwrap();
        let proxy_id = proxy_parent["id"].as_str().unwrap();
        plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":proxy_id,
                "expected_revision":0,
                "phase":"applying",
                "recovery":{}
            }))
            .unwrap();
        let retry = plugin.begin_compose_migration(serde_json::json!({
            "stack_id":"media-proxy",
            "runtime":"docker",
            "resume_of":proxy_id
        }));
        assert!(
            retry
                .unwrap_err()
                .to_string()
                .contains("automatic Compose replay is disabled")
        );

        let entries = compose_catalog_entries(
            "docker",
            "media",
            &format!(
                "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                "c".repeat(64)
            ),
        )
        .unwrap();
        let invalid_removal = ComposeMigrationResume {
            entries,
            launcher_urls: BTreeMap::new(),
            display_names: BTreeMap::new(),
            selected_removals: vec!["unrelated-app".into()],
            removal_confirmation: "".into(),
        };
        assert!(validate_compose_migration_resume(&invalid_removal, "media", "docker").is_err());

        let fabricated = plugin.begin_compose_migration(serde_json::json!({
            "stack_id":"media-other",
            "runtime":"docker",
            "plan":{"actions":[]}
        }));
        assert!(
            fabricated.is_err(),
            "client-supplied plans must be rejected"
        );
    }

    #[test]
    fn compose_write_ahead_journal_binds_stack_snapshot_and_proxy_recovery_state() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let base_stack = AppStack {
            manifest_version: 1,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Podman,
            app_ids: vec!["media-web".into()],
            networks: vec!["media-default".into()],
            enabled: true,
        };
        let target_stack = AppStack {
            name: "Updated media".into(),
            ..base_stack.clone()
        };
        store
            .put(
                STACKS_NAMESPACE,
                &base_stack.id,
                &serde_json::to_string(&base_stack).unwrap(),
            )
            .unwrap();
        let before = serde_json::json!({
            "id":"media-web-vpn",
            "app_id":"media-web",
            "provider_id":"vpn.reverse-proxy.caddy",
            "hostname":"media.home.test",
            "bind_address":"100.64.0.2",
            "upstream_port":8080,
            "mode":"vpn_only"
        });
        let after = serde_json::json!({
            "id":"media-web-vpn",
            "app_id":"media-web",
            "provider_id":"vpn.reverse-proxy.caddy",
            "hostname":"media.home.test",
            "bind_address":"100.64.0.2",
            "upstream_port":8181,
            "mode":"vpn_only"
        });
        let begun = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"media",
                "runtime":"podman",
                "expected_stack_checked":true,
                "expected_stack":base_stack,
                "review_state":{
                    "base_stack":base_stack,
                    "target_stack":target_stack,
                    "proxy_routes_before":[before],
                    "proxy_routes_after":[after],
                    "proxy_exposures_before":[],
                    "proxy_exposures_after":[]
                },
                "has_proxy_configurations":true
            }))
            .unwrap();
        assert_eq!(begun["revision"], 0);
        assert_eq!(begun["stack_id"], "media");
        assert_eq!(
            begun["review_state"]["proxy_routes_before"][0]["upstream_port"],
            8080
        );
        assert_eq!(
            begun["review_state"]["proxy_routes_after"][0]["upstream_port"],
            8181
        );

        let restarted_plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let journals = restarted_plugin.list_compose_migrations().unwrap();
        assert_eq!(journals[0].id.to_string(), begun["id"].as_str().unwrap());
        assert_eq!(
            journals[0].review_state.as_ref().unwrap().target_stack,
            Some(target_stack)
        );

        let changed_stack = AppStack {
            name: "Changed by another writer".into(),
            ..base_stack.clone()
        };
        store
            .put(
                STACKS_NAMESPACE,
                &changed_stack.id,
                &serde_json::to_string(&changed_stack).unwrap(),
            )
            .unwrap();
        let stale = restarted_plugin.begin_compose_migration(serde_json::json!({
            "stack_id":"media",
            "runtime":"podman",
            "expected_stack_checked":true,
            "expected_stack":base_stack,
            "has_proxy_configurations":true
        }));
        assert!(
            stale
                .unwrap_err()
                .to_string()
                .contains("changed since preflight")
        );
        assert_eq!(restarted_plugin.list_compose_migrations().unwrap().len(), 1);
    }

    #[test]
    fn compose_volume_migration_journal_survives_database_reopen() {
        let database = std::env::temp_dir().join(format!(
            "homekhelper-compose-recovery-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let migration_id;
        {
            let store = StateStore::open(&database).unwrap();
            let plugin = AppsPlugin {
                state: RwLock::new(Some(store)),
            };
            let begun = plugin
                .begin_compose_migration(serde_json::json!({
                    "stack_id":"media",
                    "runtime":"podman"
                }))
                .unwrap();
            migration_id = begun["id"].as_str().unwrap().to_owned();
            let recovery = serde_json::json!({
                "private_backups":[{
                    "id":"media-web",
                    "backup_id":"hk-rb-123456789012345678901234",
                    "runtime_id":"runtime-123",
                    "was_running":true,
                    "stopped":true,
                    "renamed":true
                }],
                "private_copy_attempts":[{
                    "runtime":"podman",
                    "container":"media-web",
                    "volume":"config",
                    "source_root":"default",
                    "target_root":"fast",
                    "confirmation":"COPY MANAGED VOLUME media-web/config FROM default TO fast"
                }],
                "private_copy_receipts":[],
                "shared_copy_attempts":[],
                "shared_copy_receipts":[],
                "stopped_consumers":[{
                    "id":"media-db",
                    "runtime_id":"runtime-db"
                }]
            });
            plugin
                .checkpoint_compose_migration(serde_json::json!({
                    "id":migration_id,
                    "expected_revision":0,
                    "phase":"staging",
                    "recovery":recovery
                }))
                .unwrap();
        }

        {
            let store = StateStore::open(&database).unwrap();
            let plugin = AppsPlugin {
                state: RwLock::new(Some(store)),
            };
            let journals = plugin.list_compose_migrations().unwrap();
            assert_eq!(journals.len(), 1);
            assert_eq!(journals[0].id.to_string(), migration_id);
            assert_eq!(journals[0].phase, ComposeMigrationPhase::Staging);
            assert_eq!(journals[0].revision, 1);
            assert_eq!(journals[0].recovery.private_backups.len(), 1);
            assert_eq!(
                journals[0].recovery.private_backups[0].runtime_id,
                "runtime-123"
            );
            assert_eq!(journals[0].recovery.private_copy_attempts.len(), 1);
            assert_eq!(
                journals[0].recovery.private_copy_attempts[0].target_root,
                "fast"
            );
            assert_eq!(
                journals[0].recovery.stopped_consumers[0].runtime_id,
                "runtime-db"
            );

            let duplicate = plugin.begin_compose_migration(serde_json::json!({
                "stack_id":"media",
                "runtime":"podman"
            }));
            assert!(duplicate.unwrap_err().to_string().contains("unfinished"));
        }

        for suffix in ["", "-wal", "-shm"] {
            let mut path = database.as_os_str().to_owned();
            path.push(suffix);
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn compose_migration_attention_is_retained_until_rollback_is_confirmed() {
        let plugin = AppsPlugin {
            state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
        };
        let begun = plugin
            .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"docker"}))
            .unwrap();
        let id = begun["id"].as_str().unwrap();
        let attention = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":0,"phase":"needs_attention","recovery":{}
            }))
            .unwrap();
        assert_eq!(attention["phase"], "needs_attention");
        assert_eq!(plugin.list_compose_migrations().unwrap().len(), 1);
        plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":1,"phase":"rolled_back","recovery":{}
            }))
            .unwrap();
        assert!(plugin.list_compose_migrations().unwrap().is_empty());
    }

    #[test]
    fn rollback_checkpoint_can_restore_original_workload_names() {
        let plugin = AppsPlugin {
            state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
        };
        let begun = plugin
            .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"podman"}))
            .unwrap();
        let id = begun["id"].as_str().unwrap();
        let recovery = serde_json::json!({
            "private_backups":[{
                "id":"media-web",
                "backup_id":"hk-rb-123456789012345678901234",
                "runtime_id":"original-runtime-id",
                "was_running":true,
                "stopped":true,
                "renamed":true
            }]
        });
        let staged = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,
                "expected_revision":0,
                "phase":"staging",
                "recovery":recovery.clone()
            }))
            .unwrap();

        let mut restored = recovery.clone();
        restored["private_backups"][0]["renamed"] = serde_json::json!(false);
        let rolled_back = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,
                "expected_revision":staged["revision"],
                "phase":"rolled_back",
                "recovery":restored
            }))
            .unwrap();

        assert_eq!(rolled_back["phase"], "rolled_back");
        assert_eq!(
            rolled_back["recovery"]["private_backups"][0]["renamed"],
            false
        );
        assert!(plugin.list_compose_migrations().unwrap().is_empty());

        let unfinished = AppsPlugin {
            state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
        };
        let begun = unfinished
            .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"podman"}))
            .unwrap();
        let rejected = unfinished.checkpoint_compose_migration(serde_json::json!({
            "id":begun["id"],
            "expected_revision":0,
            "phase":"rolled_back",
            "recovery":recovery
        }));
        assert!(
            rejected
                .unwrap_err()
                .to_string()
                .contains("cannot retain renamed workload backups")
        );
    }

    #[test]
    fn applying_compose_migrations_can_be_closed_only_after_manual_review() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let uncertain = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"proxy-stack",
                "runtime":"podman",
                "has_proxy_configurations":true,
                "document":format!(
                    "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                    "a".repeat(64)
                )
            }))
            .unwrap();
        let uncertain_id = uncertain["id"].as_str().unwrap();
        plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":uncertain_id,"expected_revision":0,"phase":"applying","recovery":{}
            }))
            .unwrap();
        let reviewed_by = uuid::Uuid::new_v4();
        let confirmation = "ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION proxy-stack";
        let short_note = plugin.resolve_compose_migration_review(
            serde_json::json!({
                "id":uncertain_id,
                "expected_revision":1,
                "confirmation":confirmation,
                "note":"Checked"
            }),
            reviewed_by,
        );
        assert!(short_note.is_err());
        let missing_note = plugin.resolve_compose_migration_review(
            serde_json::json!({
                "id":uncertain_id,
                "expected_revision":1,
                "confirmation":confirmation
            }),
            reviewed_by,
        );
        assert!(missing_note.is_err());
        let wrong_confirmation = plugin.resolve_compose_migration_review(
            serde_json::json!({
                "id":uncertain_id,
                "expected_revision":1,
                "confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION other-stack",
                "note":"Inspected the workloads, volumes, and proxy state manually."
            }),
            reviewed_by,
        );
        assert!(wrong_confirmation.is_err());
        let stale = plugin.resolve_compose_migration_review(
            serde_json::json!({
                "id":uncertain_id,
                "expected_revision":0,
                "confirmation":confirmation,
                "note":"Inspected the workloads, volumes, and proxy state manually."
            }),
            reviewed_by,
        );
        assert!(
            stale
                .unwrap_err()
                .to_string()
                .contains("changed concurrently")
        );

        let reviewed = plugin
            .resolve_compose_migration_review(
                serde_json::json!({
                    "id":uncertain_id,
                    "expected_revision":1,
                    "confirmation":confirmation,
                    "note":"Inspected the workloads, volumes, and proxy state manually."
                }),
                reviewed_by,
            )
            .unwrap();
        assert_eq!(reviewed["phase"], "reviewed");
        assert_eq!(
            reviewed["resolution"]["reviewed_by"],
            reviewed_by.to_string()
        );
        assert_eq!(
            reviewed["resolution"]["note"],
            "Inspected the workloads, volumes, and proxy state manually."
        );
        assert!(reviewed["resolution"]["reviewed_at"].as_u64().is_some());
        assert_eq!(
            reviewed["resolution"]["operator_acknowledged_uncertainty"],
            true
        );
        assert_eq!(reviewed["resolution"]["rollback_performed"], false);
        assert_eq!(plugin.list_compose_migrations().unwrap().len(), 1);
        let reviewed_again = plugin.resolve_compose_migration_review(
            serde_json::json!({
                "id":uncertain_id,
                "expected_revision":reviewed["revision"],
                "confirmation":confirmation,
                "note":"Inspected the workloads, volumes, and proxy state manually."
            }),
            reviewed_by,
        );
        assert!(
            reviewed_again
                .unwrap_err()
                .to_string()
                .contains("only an applying journal"),
            "manual review is terminal and cannot re-open or replay the migration"
        );
        let retained_review = plugin.list_compose_migrations().unwrap();
        assert_eq!(retained_review.len(), 1);
        assert_eq!(retained_review[0].phase, ComposeMigrationPhase::Reviewed);
        assert_eq!(retained_review[0].revision, reviewed["revision"]);
        assert!(
            plugin
                .begin_compose_migration(serde_json::json!({
                    "stack_id":"proxy-stack","runtime":"podman"
                }))
                .is_ok()
        );

        let replayable_document = format!(
            "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
            "b".repeat(64)
        );
        let replayable_entries =
            compose_catalog_entries("podman", "replayable-stack", &replayable_document).unwrap();
        let replayable_stack = AppStack {
            manifest_version: 1,
            id: "replayable-stack".into(),
            name: "Replayable stack".into(),
            runtime: AppStackRuntime::Podman,
            app_ids: vec!["replayable-stack-web".into()],
            networks: vec!["replayable-stack-default".into()],
            enabled: true,
        };
        store
            .put(
                STACKS_NAMESPACE,
                &replayable_stack.id,
                &serde_json::to_string(&replayable_stack).unwrap(),
            )
            .unwrap();
        let manual_review = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"replayable-stack",
                "runtime":"podman",
                "document":replayable_document,
                "has_proxy_configurations":false,
                "has_runtime_mutations":false,
                "expected_stack_checked":true,
                "expected_stack":replayable_stack.clone(),
                "review_state":{
                    "base_stack":replayable_stack.clone(),
                    "target_stack":replayable_stack,
                    "catalog_entries_before":replayable_entries.clone(),
                    "catalog_entries_after":replayable_entries,
                    "proxy_routes_before":[],
                    "proxy_routes_after":[],
                    "proxy_exposures_before":[],
                    "proxy_exposures_after":[]
                }
            }))
            .unwrap();
        assert!(
            manual_review["resume"].is_null(),
            "even matching client snapshots cannot authorize a saved runtime target"
        );
        plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":manual_review["id"],"expected_revision":0,"phase":"applying","recovery":{}
            }))
            .unwrap();
        let journal_id = manual_review["id"].as_str().unwrap();
        let mut legacy_journal: ComposeMigrationJournal = serde_json::from_str(
            &store
                .get(COMPOSE_MIGRATIONS_NAMESPACE, journal_id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        legacy_journal.version = 1;
        legacy_journal.resume = Some(ComposeMigrationResume {
            entries: compose_catalog_entries(
                "podman",
                "replayable-stack",
                &format!(
                    "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                    "b".repeat(64)
                ),
            )
            .unwrap(),
            launcher_urls: BTreeMap::new(),
            display_names: BTreeMap::new(),
            selected_removals: Vec::new(),
            removal_confirmation: String::new(),
        });
        store
            .put(
                COMPOSE_MIGRATIONS_NAMESPACE,
                journal_id,
                &serde_json::to_string(&legacy_journal).unwrap(),
            )
            .unwrap();
        assert_eq!(
            plugin
                .resolve_compose_migration_review(
                    serde_json::json!({
                        "id":manual_review["id"],
                        "expected_revision":1,
                        "confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION replayable-stack",
                        "note":"Inspected the workloads, volumes, and proxy state manually."
                    }),
                    reviewed_by,
                )
                .unwrap()["phase"],
            "reviewed"
        );

        let not_applying = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"preparing-stack","runtime":"podman"
            }))
            .unwrap();
        assert!(
            plugin
                .resolve_compose_migration_review(
                    serde_json::json!({
                        "id":not_applying["id"],
                        "expected_revision":0,
                        "confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION preparing-stack",
                        "note":"Inspected the workloads, volumes, and proxy state manually."
                    }),
                    reviewed_by,
                )
                .unwrap_err()
                .to_string()
                .contains("only an applying journal")
        );
    }

    #[test]
    fn interrupted_compose_migrations_can_be_claimed_and_recovered_by_the_initiator() {
        let plugin = AppsPlugin {
            state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
        };
        let owner = uuid::Uuid::new_v4();
        let begun = plugin
            .begin_compose_migration_for(
                serde_json::json!({"stack_id":"media","runtime":"podman"}),
                Some(owner),
            )
            .unwrap();
        let id = begun["id"].as_str().unwrap();
        assert_eq!(begun["initiated_by"], owner.to_string());

        let staged = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":0,"phase":"staging","recovery":{}
            }))
            .unwrap();
        let claimed = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":1,"phase":"recovering","recovery":{}
            }))
            .unwrap();
        assert_eq!(claimed["phase"], "recovering");
        assert_eq!(claimed["revision"], 2);
        assert!(
            plugin
                .checkpoint_compose_migration(serde_json::json!({
                    "id":id,"expected_revision":1,"phase":"recovering","recovery":{}
                }))
                .is_err()
        );
        let recovered = plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":2,"phase":"rolled_back","recovery":{}
            }))
            .unwrap();
        assert_eq!(recovered["phase"], "rolled_back");
        assert!(plugin.list_compose_migrations().unwrap().is_empty());
        assert_eq!(staged["initiated_by"], owner.to_string());
    }

    #[test]
    fn compose_migration_retention_only_prunes_old_terminal_records() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let old_completed = ComposeMigrationJournal {
            version: COMPOSE_MIGRATION_VERSION,
            id: uuid::Uuid::new_v4(),
            stack_id: "media".into(),
            runtime: "docker".into(),
            phase: ComposeMigrationPhase::Committed,
            revision: 3,
            created_at: 1,
            updated_at: 1,
            initiated_by: None,
            recovery: ComposeMigrationRecovery::default(),
            parent_id: None,
            resume: None,
            review_state: None,
            resolution: None,
        };
        let old_attention = ComposeMigrationJournal {
            id: uuid::Uuid::new_v4(),
            stack_id: "other-media".into(),
            phase: ComposeMigrationPhase::NeedsAttention,
            ..old_completed.clone()
        };
        store
            .put(
                COMPOSE_MIGRATIONS_NAMESPACE,
                &old_completed.id.to_string(),
                &serialize_compose_migration(&old_completed).unwrap(),
            )
            .unwrap();
        store
            .put(
                COMPOSE_MIGRATIONS_NAMESPACE,
                &old_attention.id.to_string(),
                &serialize_compose_migration(&old_attention).unwrap(),
            )
            .unwrap();

        plugin
            .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"docker"}))
            .unwrap();

        assert!(
            store
                .get(COMPOSE_MIGRATIONS_NAMESPACE, &old_completed.id.to_string())
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(COMPOSE_MIGRATIONS_NAMESPACE, &old_attention.id.to_string())
                .unwrap()
                .is_some()
        );
    }
    use homekhelper_auth::Subject;
    use homekhelper_plugin_api::InvocationAuthorizer;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
        let mut future = Box::pin(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("AppsPlugin test future unexpectedly yielded"),
        }
    }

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

    struct VolumeStorageAuthorizer(bool);

    #[async_trait]
    impl InvocationAuthorizer for VolumeStorageAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(self.0
                && resource == "storage:workload-volume/jellyfin/config"
                && action == "storage.manage")
        }
    }

    fn catalog_entry_with_volumes(volumes: Vec<ManagedVolume>) -> AppCatalogEntry {
        AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            runtime: "docker".into(),
            description: "Media server".into(),
            package: Some(AppPackage {
                format_version: APP_PACKAGE_FORMAT_VERSION,
                image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
                deployment: Some(ContainerDeployment {
                    runtime_name: None,
                    command: Vec::new(),
                    ports: Vec::new(),
                    volumes,
                    networks: Vec::new(),
                    depends_on: Vec::new(),
                    dependency_conditions: Vec::new(),
                    secret_environment: Vec::new(),
                    requested_capabilities: Vec::new(),
                    privileged_access: Vec::new(),
                    devices: Vec::new(),
                    launcher: None,
                }),
            }),
        }
    }

    fn volume_storage_context(allow: bool) -> InvocationContext {
        InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(VolumeStorageAuthorizer(allow)),
        )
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
    fn deployment_runtime_name_is_typed_serialized_and_kept_separate_from_catalog_name() {
        let package = AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/web@sha256:{}", "d".repeat(64)),
            deployment: Some(ContainerDeployment {
                runtime_name: Some("public-web".into()),
                command: Vec::new(),
                ports: Vec::new(),
                volumes: Vec::new(),
                networks: Vec::new(),
                depends_on: Vec::new(),
                dependency_conditions: Vec::new(),
                secret_environment: Vec::new(),
                requested_capabilities: Vec::new(),
                privileged_access: Vec::new(),
                devices: Vec::new(),
                launcher: None,
            }),
        };
        validate_app_package(&package).unwrap();
        let encoded = serde_json::to_value(&package).unwrap();
        assert_eq!(encoded["deployment"]["runtime_name"], "public-web");

        for invalid_name in ["../public-web", "-web", "_web", ".web"] {
            let mut invalid = package.clone();
            invalid.deployment.as_mut().unwrap().runtime_name = Some(invalid_name.into());
            assert!(
                validate_app_package(&invalid).is_err(),
                "invalid runtime name {invalid_name:?} must fail package validation"
            );
        }

        for valid_name in ["web-1", "web_name", "web.name", "1web"] {
            let mut valid = package.clone();
            valid.deployment.as_mut().unwrap().runtime_name = Some(valid_name.into());
            assert!(
                validate_app_package(&valid).is_ok(),
                "valid runtime name {valid_name:?} should be accepted"
            );
        }
    }

    #[test]
    fn deployment_is_declarative_and_rejects_unsafe_mounts_or_secret_values() {
        let package = AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/app@sha256:{}", "b".repeat(64)),
            deployment: Some(ContainerDeployment {
                runtime_name: None,
                command: Vec::new(),
                ports: vec![PublishedPort {
                    host_port: Some(8080),
                    container_port: 8080,
                    protocol: TransportProtocol::Tcp,
                }],
                volumes: vec![ManagedVolume {
                    name: "app-data".into(),
                    mount_path: "/var/lib/app".into(),
                    shared_scope: None,
                    read_only: false,
                    storage_root: Some("fast-btrfs".into()),
                    btrfs_compression: Some(BtrfsCompression::Zstd),
                    owner_uid: None,
                    owner_gid: None,
                    apfs: None,
                }],
                networks: vec![AppNetwork {
                    name: "private".into(),
                    exposure: NetworkExposure::Internal,
                }],
                depends_on: Vec::new(),
                dependency_conditions: Vec::new(),
                secret_environment: vec![SecretEnvironment {
                    environment: "DATABASE_PASSWORD".into(),
                    secret_ref: "app-db-password".into(),
                }],
                requested_capabilities: vec!["files.read".into()],
                privileged_access: vec![PrivilegedContainerAccess::ManagedDeviceAccess],
                devices: vec![ManagedContainerDevice {
                    host_path: "/dev/dri/renderD128".into(),
                    read_only: true,
                }],
                launcher: Some(AppLauncher {
                    container_port: 8080,
                    path: "/".into(),
                }),
            }),
        };
        assert!(validate_app_package(&package).is_ok());
        assert!(package_requires_administrator_elevation(&package));
        let persisted =
            serde_json::from_str::<AppPackage>(&serde_json::to_string(&package).unwrap()).unwrap();
        assert_eq!(
            persisted, package,
            "device declarations must survive workload recipe updates/recreates"
        );

        let mut unsafe_package = package.clone();
        unsafe_package.deployment.as_mut().unwrap().volumes[0].mount_path = "/proc".into();
        assert!(validate_app_package(&unsafe_package).is_err());

        let mut colliding_volumes = package.clone();
        colliding_volumes
            .deployment
            .as_mut()
            .unwrap()
            .volumes
            .push(ManagedVolume {
                name: "app-state".into(),
                mount_path: "/var/lib/app".into(),
                shared_scope: None,
                read_only: false,
                storage_root: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
                apfs: None,
            });
        assert!(validate_app_package(&colliding_volumes).is_err());
        assert!(!valid_container_path("/var/lib/app/"));
        assert!(!valid_container_path("/var/./lib/app"));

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
                runtime_name: None,
                command: Vec::new(),
                ports: Vec::new(),
                volumes: Vec::new(),
                networks: Vec::new(),
                depends_on: Vec::new(),
                dependency_conditions: Vec::new(),
                secret_environment: Vec::new(),
                requested_capabilities: Vec::new(),
                privileged_access: Vec::new(),
                devices: Vec::new(),
                launcher: None,
            }),
        };
        assert!(validate_app_package(&package).is_ok());
        assert!(!package_requires_administrator_elevation(&package));
    }

    #[test]
    fn device_declarations_default_to_read_only_and_require_explicit_access_marker() {
        let device: ManagedContainerDevice =
            serde_json::from_str(r#"{"host_path":"/dev/dri/renderD128"}"#).unwrap();
        assert!(device.read_only);
        let mut deployment = ContainerDeployment {
            runtime_name: None,
            command: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            networks: Vec::new(),
            depends_on: Vec::new(),
            dependency_conditions: Vec::new(),
            secret_environment: Vec::new(),
            requested_capabilities: Vec::new(),
            privileged_access: Vec::new(),
            devices: vec![device],
            launcher: None,
        };
        assert!(validate_container_deployment(&deployment).is_err());
        deployment
            .privileged_access
            .push(PrivilegedContainerAccess::ManagedDeviceAccess);
        assert!(validate_container_deployment(&deployment).is_ok());
        deployment.devices[0].host_path = "/dev/../etc/passwd".into();
        assert!(validate_container_deployment(&deployment).is_err());
    }

    #[test]
    fn dependency_conditions_must_match_declared_dependencies() {
        let mut deployment = ContainerDeployment {
            runtime_name: None,
            command: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            networks: Vec::new(),
            depends_on: vec!["database".into()],
            dependency_conditions: vec![WorkloadDependency {
                service: "database".into(),
                condition: DependencyCondition::ServiceHealthy,
            }],
            secret_environment: Vec::new(),
            requested_capabilities: Vec::new(),
            privileged_access: Vec::new(),
            devices: Vec::new(),
            launcher: None,
        };
        assert!(validate_container_deployment(&deployment).is_ok());
        deployment.dependency_conditions[0].service = "other".into();
        assert!(validate_container_deployment(&deployment).is_err());
        deployment.dependency_conditions[0].service = "database".into();
        deployment
            .dependency_conditions
            .push(deployment.dependency_conditions[0].clone());
        assert!(validate_container_deployment(&deployment).is_err());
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
    fn installed_catalog_updates_cannot_drop_managed_volume_declarations() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let app = app("https://media.example");
        store
            .put(
                APPS_NAMESPACE,
                &app.id,
                &serde_json::to_string(&app).unwrap(),
            )
            .unwrap();
        let entry = |volumes| AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            runtime: "docker".into(),
            description: "Media server".into(),
            package: Some(AppPackage {
                format_version: APP_PACKAGE_FORMAT_VERSION,
                image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
                deployment: Some(ContainerDeployment {
                    runtime_name: None,
                    command: Vec::new(),
                    ports: Vec::new(),
                    volumes,
                    networks: Vec::new(),
                    depends_on: Vec::new(),
                    dependency_conditions: Vec::new(),
                    secret_environment: Vec::new(),
                    requested_capabilities: Vec::new(),
                    privileged_access: Vec::new(),
                    devices: Vec::new(),
                    launcher: None,
                }),
            }),
        };
        let data_volume = ManagedVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            shared_scope: None,
            read_only: false,
            storage_root: Some("archive-ssd".into()),
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            apfs: None,
        };
        let original = entry(vec![data_volume.clone()]);
        store
            .put(
                CATALOG_NAMESPACE,
                &original.id,
                &serde_json::to_string(&original).unwrap(),
            )
            .unwrap();

        let removed = entry(Vec::new());
        let error = plugin.upsert_catalog_entry(removed).unwrap_err();
        assert!(error.to_string().contains("config"));
        assert_eq!(plugin.catalog().unwrap(), vec![original]);

        let changed_mount = entry(vec![ManagedVolume {
            mount_path: "/etc/jellyfin".into(),
            ..data_volume
        }]);
        assert!(plugin.upsert_catalog_entry(changed_mount).is_ok());
    }

    #[test]
    fn uninstalled_catalog_volume_removal_still_requires_receipted_retirement() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let original = catalog_entry_with_volumes(vec![ManagedVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            shared_scope: None,
            read_only: false,
            storage_root: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            apfs: None,
        }]);
        store
            .put(
                CATALOG_NAMESPACE,
                &original.id,
                &serde_json::to_string(&original).unwrap(),
            )
            .unwrap();
        let mut removed = original.clone();
        removed
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .volumes
            .clear();
        assert!(plugin.upsert_catalog_entry(removed).is_err());
        assert!(
            plugin
                .remove_uninstalled_catalog_entry(&original.id)
                .is_err()
        );
        assert_eq!(plugin.catalog().unwrap(), vec![original]);
    }

    #[test]
    fn managed_volume_retirement_commit_is_receipt_bound_atomic_and_idempotent() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let old = catalog_entry_with_volumes(vec![ManagedVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            shared_scope: None,
            read_only: false,
            storage_root: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            apfs: None,
        }]);
        store
            .put(
                CATALOG_NAMESPACE,
                &old.id,
                &serde_json::to_string(&old).unwrap(),
            )
            .unwrap();
        let revision = hex::encode(sha2::Sha256::digest(
            serde_json::to_vec(&serde_json::to_value(&old).unwrap()).unwrap(),
        ));
        let mut updated = old.clone();
        updated
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .volumes
            .clear();
        let request_id = uuid::Uuid::new_v4();
        let input = serde_json::json!({
            "request_id":request_id,
            "actor_id":uuid::Uuid::new_v4(),
            "app_id":old.id,
            "volume_name":"config",
            "expected_revision":revision,
            "expected_entry":old,
            "updated_entry":updated,
            "helper_receipt":{
                "request_id":request_id,
                "receipt_id":uuid::Uuid::new_v4(),
                "runtime":"docker",
                "container":"jellyfin",
                "complete":true,
                "volumes":[{
                    "name":"config","mount_path":"/config","shared_scope":null,
                    "storage_root":null,"subvolume_uuid":null,"device":1,"inode":2,
                    "state":"removed"
                }]
            }
        });
        let first = plugin
            .commit_catalog_volume_retirement(input.clone())
            .unwrap();
        let replay = plugin
            .commit_catalog_volume_retirement(input.clone())
            .unwrap();
        assert_eq!(first, replay);
        let concurrent_request_id = uuid::Uuid::new_v4();
        let mut concurrent = input;
        concurrent["request_id"] = serde_json::json!(concurrent_request_id);
        concurrent["actor_id"] = serde_json::json!(uuid::Uuid::new_v4());
        concurrent["helper_receipt"]["request_id"] = serde_json::json!(concurrent_request_id);
        concurrent["helper_receipt"]["receipt_id"] = serde_json::json!(uuid::Uuid::new_v4());
        concurrent["helper_receipt"]["volumes"][0]["state"] = serde_json::json!("already_absent");
        plugin.commit_catalog_volume_retirement(concurrent).unwrap();
        assert!(
            store
                .get(
                    VOLUME_RETIREMENTS_NAMESPACE,
                    &concurrent_request_id.to_string()
                )
                .unwrap()
                .is_some()
        );
        assert!(
            plugin.catalog().unwrap()[0]
                .package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .volumes
                .is_empty()
        );
        assert!(
            store
                .get(VOLUME_RETIREMENTS_NAMESPACE, &request_id.to_string())
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn managed_volume_retirement_rejects_uninstalled_check_and_forged_receipt() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let old = catalog_entry_with_volumes(vec![ManagedVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            shared_scope: None,
            read_only: false,
            storage_root: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            apfs: None,
        }]);
        store
            .put(
                CATALOG_NAMESPACE,
                &old.id,
                &serde_json::to_string(&old).unwrap(),
            )
            .unwrap();
        let request_id = uuid::Uuid::new_v4();
        let mut updated = old.clone();
        updated
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .volumes
            .clear();
        let receipt = serde_json::json!({
            "request_id":request_id,"receipt_id":uuid::Uuid::new_v4(),"runtime":"docker",
            "container":"jellyfin","complete":true,"volumes":[{
                "name":"wrong","mount_path":"/config","shared_scope":null,
                "storage_root":null,"state":"removed"
            }]
        });
        let request = serde_json::json!({
            "request_id":request_id,"actor_id":uuid::Uuid::new_v4(),"app_id":old.id,
            "volume_name":"config",
            "expected_revision":hex::encode(sha2::Sha256::digest(serde_json::to_vec(&serde_json::to_value(&old).unwrap()).unwrap())),
            "expected_entry":old,"updated_entry":updated,"helper_receipt":receipt
        });
        assert!(plugin.commit_catalog_volume_retirement(request).is_err());
        assert_eq!(
            plugin.catalog().unwrap()[0]
                .package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .volumes
                .len(),
            1
        );

        let installed = app("https://media.example");
        store
            .put(
                APPS_NAMESPACE,
                &installed.id,
                &serde_json::to_string(&installed).unwrap(),
            )
            .unwrap();
        let valid = serde_json::json!({
            "request_id":uuid::Uuid::new_v4(),"actor_id":uuid::Uuid::new_v4(),"app_id":"jellyfin",
            "volume_name":"config","expected_revision":"0".repeat(64),
            "expected_entry":plugin.catalog().unwrap()[0],"updated_entry":updated,
            "helper_receipt":{
                "request_id":request_id,"receipt_id":uuid::Uuid::new_v4(),"runtime":"docker",
                "container":"jellyfin","complete":true,"volumes":[{
                    "name":"config","mount_path":"/config","shared_scope":null,
                    "storage_root":null,"state":"removed"
                }]
            }
        });
        assert!(plugin.commit_catalog_volume_retirement(valid).is_err());
        assert_eq!(
            plugin.catalog().unwrap()[0]
                .package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .volumes
                .len(),
            1
        );
    }

    #[test]
    fn catalog_volume_creation_and_storage_policy_changes_require_per_volume_storage_acl() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let initial = catalog_entry_with_volumes(vec![ManagedVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            shared_scope: None,
            read_only: false,
            storage_root: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            apfs: None,
        }]);
        let initial_json = serde_json::to_value(&initial).unwrap();
        let denied_creation = ready(plugin.invoke_with_context(
            "upsert_catalog",
            initial_json.clone(),
            volume_storage_context(false),
        ))
        .unwrap_err();
        assert!(
            denied_creation
                .to_string()
                .contains("storage.manage denied")
        );
        assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_none());
        ready(plugin.invoke_with_context(
            "upsert_catalog",
            initial_json,
            volume_storage_context(true),
        ))
        .unwrap();

        let initial_volume = initial
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .volumes[0]
            .clone();
        let owner_update = catalog_entry_with_volumes(vec![ManagedVolume {
            owner_uid: Some(1000),
            owner_gid: Some(1000),
            ..initial_volume.clone()
        }]);
        assert_eq!(
            plugin
                .changed_managed_volume_storage_policies(&owner_update)
                .unwrap(),
            vec![("jellyfin".into(), "config".into())]
        );
        let updated = catalog_entry_with_volumes(vec![ManagedVolume {
            storage_root: Some("archive-ssd".into()),
            btrfs_compression: Some(BtrfsCompression::Zstd),
            owner_uid: None,
            owner_gid: None,
            ..initial_volume
        }]);
        let updated_json = serde_json::to_value(&updated).unwrap();
        let denied_update = ready(plugin.invoke_with_context(
            "upsert_catalog",
            updated_json.clone(),
            volume_storage_context(false),
        ))
        .unwrap_err();
        assert!(denied_update.to_string().contains("storage.manage denied"));
        assert_eq!(plugin.catalog().unwrap(), vec![initial]);
        ready(plugin.invoke_with_context(
            "upsert_catalog",
            updated_json,
            volume_storage_context(true),
        ))
        .unwrap();
        assert_eq!(plugin.catalog().unwrap(), vec![updated]);
    }

    #[test]
    fn apfs_volume_allocation_changes_require_per_volume_storage_acl() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let entry = |apfs| {
            let mut entry = catalog_entry_with_volumes(vec![ManagedVolume {
                name: "config".into(),
                mount_path: "/config".into(),
                shared_scope: None,
                read_only: false,
                storage_root: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
                apfs,
            }]);
            entry.runtime = "apple_container".into();
            entry
        };
        let initial = entry(None);
        ready(plugin.invoke_with_context(
            "upsert_catalog",
            serde_json::to_value(&initial).unwrap(),
            volume_storage_context(true),
        ))
        .unwrap();

        let allocation = ApfsVolumeAllocation {
            id: uuid::Uuid::from_u128(1),
            container: uuid::Uuid::from_u128(2),
            quota_bytes: 1024 * 1024,
            reserve_bytes: 0,
        };
        let added = entry(Some(allocation.clone()));
        assert_eq!(
            plugin
                .changed_managed_volume_storage_policies(&added)
                .unwrap(),
            vec![("jellyfin".into(), "config".into())]
        );
        let denied = ready(plugin.invoke_with_context(
            "upsert_catalog",
            serde_json::to_value(&added).unwrap(),
            volume_storage_context(false),
        ))
        .unwrap_err();
        assert!(denied.to_string().contains("storage.manage denied"));
        assert_eq!(plugin.catalog().unwrap(), vec![initial]);
        ready(plugin.invoke_with_context(
            "upsert_catalog",
            serde_json::to_value(&added).unwrap(),
            volume_storage_context(true),
        ))
        .unwrap();

        let resized = entry(Some(ApfsVolumeAllocation {
            quota_bytes: 2 * 1024 * 1024,
            ..allocation
        }));
        let denied_resize = ready(plugin.invoke_with_context(
            "upsert_catalog",
            serde_json::to_value(&resized).unwrap(),
            volume_storage_context(false),
        ))
        .unwrap_err();
        assert!(denied_resize.to_string().contains("storage.manage denied"));
        assert_eq!(plugin.catalog().unwrap(), vec![added]);
    }

    #[test]
    fn launcher_and_catalog_removal_preserve_stack_references_atomically() {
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
        let catalog = catalog_entry_with_volumes(Vec::new());
        store
            .put(
                APPS_NAMESPACE,
                &app.id,
                &serde_json::to_string(&app).unwrap(),
            )
            .unwrap();
        store
            .put(
                CATALOG_NAMESPACE,
                &catalog.id,
                &serde_json::to_string(&catalog).unwrap(),
            )
            .unwrap();
        assert!(
            ready(plugin.invoke("remove_catalog", serde_json::json!({"id":"jellyfin"}))).is_err(),
            "catalog removal must refuse an installed launcher"
        );
        assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_some());

        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["jellyfin".into()],
            networks: vec!["media-private".into()],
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
            ready(plugin.invoke("remove", serde_json::json!({"id":"jellyfin"}))).is_err(),
            "launcher removal must refuse a stack reference"
        );
        assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_some());
        assert!(
            ready(plugin.invoke("remove_catalog", serde_json::json!({"id":"jellyfin"}))).is_err()
        );
        assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_some());

        store.delete(STACKS_NAMESPACE, "media").unwrap();
        ready(plugin.invoke("remove", serde_json::json!({"id":"jellyfin"}))).unwrap();
        ready(plugin.invoke("remove_catalog", serde_json::json!({"id":"jellyfin"}))).unwrap();
        assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_none());
        assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_none());
    }

    #[test]
    fn stacks_are_versioned_runtime_neutral_and_require_unique_applications() {
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Podman,
            app_ids: vec!["jellyfin".into(), "prowlarr".into()],
            networks: vec!["media-private".into()],
            enabled: true,
        };
        assert!(AppsPlugin::validate_stack(&stack).is_ok());
        let mut duplicate = stack.clone();
        duplicate.app_ids.push("jellyfin".into());
        assert!(AppsPlugin::validate_stack(&duplicate).is_err());
        let mut invalid_network = stack;
        invalid_network.networks[0] = "../host".into();
        assert!(AppsPlugin::validate_stack(&invalid_network).is_err());
    }

    #[test]
    fn workload_cannot_be_assigned_to_multiple_stacks() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let launcher = app("https://media.example");
        let catalog = catalog_entry_with_volumes(Vec::new());
        store
            .put(
                APPS_NAMESPACE,
                &launcher.id,
                &serde_json::to_string(&launcher).unwrap(),
            )
            .unwrap();
        store
            .put(
                CATALOG_NAMESPACE,
                &catalog.id,
                &serde_json::to_string(&catalog).unwrap(),
            )
            .unwrap();

        let stack = |id: &str| AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: id.into(),
            name: id.into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["jellyfin".into()],
            networks: vec![format!("{id}-private")],
            enabled: true,
        };
        let first = stack("media");
        ready(plugin.invoke("upsert_stack", serde_json::to_value(&first).unwrap())).unwrap();

        let duplicate = stack("media-copy");
        let error = ready(plugin.invoke("upsert_stack", serde_json::to_value(&duplicate).unwrap()))
            .unwrap_err();
        assert!(error.to_string().contains("already managed by stack media"));
        assert_eq!(plugin.stacks().unwrap(), vec![first]);
    }

    #[test]
    fn legacy_single_network_stack_is_migrated_and_expanded_from_compose_members() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let mut entry = catalog_entry_with_volumes(Vec::new());
        entry
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .networks = vec![
            AppNetwork {
                name: "media-private".into(),
                exposure: NetworkExposure::Internal,
            },
            AppNetwork {
                name: "media-database".into(),
                exposure: NetworkExposure::Internal,
            },
        ];
        store
            .put(
                CATALOG_NAMESPACE,
                &entry.id,
                &serde_json::to_string(&entry).unwrap(),
            )
            .unwrap();
        store
            .put(
                STACKS_NAMESPACE,
                "jellyfin",
                &serde_json::json!({
                    "manifest_version": APP_STACK_MANIFEST_VERSION,
                    "id": "jellyfin",
                    "name": "Jellyfin",
                    "runtime": "docker",
                    "app_ids": ["jellyfin"],
                    "network": "media-private",
                    "enabled": true
                })
                .to_string(),
            )
            .unwrap();

        let stacks = plugin.stacks().unwrap();
        assert_eq!(stacks[0].networks, ["media-database", "media-private"]);
        let persisted = store.get(STACKS_NAMESPACE, "jellyfin").unwrap().unwrap();
        let persisted: serde_json::Value = serde_json::from_str(&persisted).unwrap();
        assert_eq!(
            persisted["networks"],
            serde_json::json!(["media-database", "media-private"])
        );
        assert!(persisted.get("network").is_none());
    }

    #[test]
    fn stack_membership_validation_and_write_share_one_state_transaction() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let app = app("https://media.example");
        let catalog = catalog_entry_with_volumes(Vec::new());
        store
            .put(
                APPS_NAMESPACE,
                &app.id,
                &serde_json::to_string(&app).unwrap(),
            )
            .unwrap();
        store
            .put(
                CATALOG_NAMESPACE,
                &catalog.id,
                &serde_json::to_string(&catalog).unwrap(),
            )
            .unwrap();
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["jellyfin".into()],
            networks: vec!["media-private".into()],
            enabled: true,
        };

        ready(plugin.invoke("upsert_stack", serde_json::to_value(&stack).unwrap())).unwrap();
        assert_eq!(
            store.get(STACKS_NAMESPACE, "media").unwrap().unwrap(),
            serde_json::to_string(&stack).unwrap(),
        );

        plugin.retire_workload_metadata("jellyfin").unwrap();
        let mut stale_stack = stack;
        stale_stack.name = "Stale media".into();
        assert!(
            ready(plugin.invoke("upsert_stack", serde_json::to_value(stale_stack).unwrap()))
                .is_err()
        );
        assert!(
            store.get(STACKS_NAMESPACE, "media").unwrap().is_none(),
            "a failed stale-membership write does not resurrect a stack after workload retirement"
        );
    }

    #[test]
    fn stack_membership_requires_closed_acyclic_workload_dependencies() {
        let workload = |id: &str, dependencies: Vec<&str>| {
            let mut entry = catalog_entry_with_volumes(Vec::new());
            entry.id = id.into();
            entry.name = id.into();
            entry
                .package
                .as_mut()
                .unwrap()
                .deployment
                .as_mut()
                .unwrap()
                .depends_on = dependencies.into_iter().map(str::to_owned).collect();
            entry
        };
        let application = |id: &str| App {
            id: id.into(),
            name: id.into(),
            url: format!("https://{id}.example"),
            embed_url: None,
            icon: None,
            enabled: true,
        };
        let mut stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media-stack".into(),
            name: "Media stack".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["web".into()],
            networks: vec!["media-private".into()],
            enabled: true,
        };
        let web = workload("web", vec!["database"]);
        let database = workload("database", Vec::new());

        assert!(
            AppsPlugin::validate_stack_members(
                &stack,
                &[application("web")],
                std::slice::from_ref(&web),
            )
            .is_err(),
            "a stack cannot silently omit a declared dependency"
        );

        stack.app_ids.push("database".into());
        assert!(
            AppsPlugin::validate_stack_members(
                &stack,
                &[application("web"), application("database")],
                &[web.clone(), database.clone()],
            )
            .is_ok()
        );

        let mut cyclic_database = database;
        cyclic_database
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .depends_on
            .push("web".into());
        assert!(
            AppsPlugin::validate_stack_members(
                &stack,
                &[application("web"), application("database")],
                &[web, cyclic_database],
            )
            .is_err(),
            "persisted workload dependencies must be acyclic"
        );
    }

    #[test]
    fn installed_stack_catalog_update_cannot_break_dependency_graph() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let application = |id: &str| App {
            id: id.into(),
            name: id.into(),
            url: format!("https://{id}.example"),
            embed_url: None,
            icon: None,
            enabled: true,
        };
        let mut web = catalog_entry_with_volumes(Vec::new());
        web.id = "web".into();
        web.name = "Web".into();
        web.package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .depends_on
            .push("database".into());
        let mut database = catalog_entry_with_volumes(Vec::new());
        database.id = "database".into();
        database.name = "Database".into();
        for app in [application("web"), application("database")] {
            store
                .put(
                    APPS_NAMESPACE,
                    &app.id,
                    &serde_json::to_string(&app).unwrap(),
                )
                .unwrap();
        }
        for entry in [web.clone(), database] {
            store
                .put(
                    CATALOG_NAMESPACE,
                    &entry.id,
                    &serde_json::to_string(&entry).unwrap(),
                )
                .unwrap();
        }
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "web-stack".into(),
            name: "Web stack".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["web".into(), "database".into()],
            networks: vec!["web-private".into()],
            enabled: true,
        };
        ready(plugin.invoke("upsert_stack", serde_json::to_value(&stack).unwrap())).unwrap();

        let mut invalid_update = web.clone();
        invalid_update
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .depends_on = vec!["external-database".into()];
        assert!(
            ready(plugin.invoke(
                "upsert_catalog",
                serde_json::to_value(invalid_update).unwrap()
            ))
            .is_err()
        );
        let persisted: AppCatalogEntry =
            serde_json::from_str(&store.get(CATALOG_NAMESPACE, "web").unwrap().unwrap()).unwrap();
        assert_eq!(
            persisted.package.unwrap().deployment.unwrap().depends_on,
            vec!["database"]
        );
    }

    #[test]
    fn workload_retirement_atomically_updates_stacks_and_is_retry_safe() {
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
        let stack = |id: &str, app_ids: Vec<&str>| AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: id.into(),
            name: id.into(),
            runtime: AppStackRuntime::Docker,
            app_ids: app_ids.into_iter().map(str::to_owned).collect(),
            networks: vec![format!("{id}-private")],
            enabled: true,
        };
        let shared = stack("media", vec!["jellyfin", "navidrome"]);
        let single = stack("single", vec!["jellyfin"]);
        for value in [&shared, &single] {
            store
                .put(
                    STACKS_NAMESPACE,
                    &value.id,
                    &serde_json::to_string(value).unwrap(),
                )
                .unwrap();
        }

        let result = plugin.retire_workload_metadata("jellyfin").unwrap();
        assert_eq!(result["removed"], "jellyfin");
        assert_eq!(result["already_removed"], false);
        assert_eq!(result["updated_stack_ids"], serde_json::json!(["media"]));
        assert_eq!(result["removed_stack_ids"], serde_json::json!(["single"]));
        assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_none());
        let updated: AppStack =
            serde_json::from_str(&store.get(STACKS_NAMESPACE, "media").unwrap().unwrap()).unwrap();
        assert_eq!(updated.app_ids, ["navidrome"]);
        assert!(store.get(STACKS_NAMESPACE, "single").unwrap().is_none());

        let retry = plugin.retire_workload_metadata("jellyfin").unwrap();
        assert_eq!(retry["already_removed"], true);
        assert!(retry["updated_stack_ids"].as_array().unwrap().is_empty());
        assert!(retry["removed_stack_ids"].as_array().unwrap().is_empty());
    }

    #[test]
    fn workload_retirement_repairs_a_missing_launcher_referenced_by_stacks() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["orphan-app".into(), "jellyfin".into()],
            networks: vec!["media-private".into()],
            enabled: true,
        };
        store
            .put(
                STACKS_NAMESPACE,
                &stack.id,
                &serde_json::to_string(&stack).unwrap(),
            )
            .unwrap();

        let result = plugin.retire_workload_metadata("orphan-app").unwrap();
        assert_eq!(result["already_removed"], true);
        assert_eq!(result["updated_stack_ids"], serde_json::json!(["media"]));
        assert_eq!(result["removed_stack_ids"], serde_json::json!([]));
        let remaining: AppStack =
            serde_json::from_str(&store.get(STACKS_NAMESPACE, "media").unwrap().unwrap()).unwrap();
        assert_eq!(remaining.app_ids, ["jellyfin"]);

        let retry = plugin.retire_workload_metadata("orphan-app").unwrap();
        assert!(retry["updated_stack_ids"].as_array().unwrap().is_empty());
        assert_eq!(
            serde_json::from_str::<AppStack>(
                &store.get(STACKS_NAMESPACE, "media").unwrap().unwrap()
            )
            .unwrap(),
            remaining,
            "retrying stale membership cleanup does not mutate the repaired stack"
        );
    }

    #[test]
    fn workload_retirement_rolls_back_if_any_referenced_stack_is_corrupt() {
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
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "a-media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["jellyfin".into(), "navidrome".into()],
            networks: vec!["media-private".into()],
            enabled: true,
        };
        store
            .put(
                STACKS_NAMESPACE,
                &stack.id,
                &serde_json::to_string(&stack).unwrap(),
            )
            .unwrap();
        store
            .put(STACKS_NAMESPACE, "z-corrupt", "not-json")
            .unwrap();

        assert!(plugin.retire_workload_metadata("jellyfin").is_err());
        assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_some());
        let unchanged: AppStack =
            serde_json::from_str(&store.get(STACKS_NAMESPACE, "a-media").unwrap().unwrap())
                .unwrap();
        assert_eq!(unchanged, stack);
    }

    #[test]
    fn workload_retirement_uses_the_application_resource_and_manage_capability() {
        let plugin = AppsPlugin::default();
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "retire_workload")
            .expect("workload retirement operation");
        assert_eq!(operation.capability, "app.manage");
        assert_eq!(
            plugin
                .operation_resource("retire_workload", &serde_json::json!({"id":"jellyfin"}))
                .unwrap(),
            "app:jellyfin"
        );
        assert!(
            plugin
                .operation_resource("retire_workload", &serde_json::json!({"id":"../unsafe"}))
                .is_err()
        );
    }

    #[test]
    fn stacks_cannot_assign_a_workload_to_the_wrong_runtime() {
        let stack = AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: "media".into(),
            name: "Media".into(),
            runtime: AppStackRuntime::Docker,
            app_ids: vec!["jellyfin".into()],
            networks: vec!["media-private".into()],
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
            networks: vec!["media-private".into()],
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
                    runtime_name: None,
                    command: Vec::new(),
                    ports: Vec::new(),
                    volumes: Vec::new(),
                    networks: Vec::new(),
                    depends_on: Vec::new(),
                    dependency_conditions: Vec::new(),
                    secret_environment: Vec::new(),
                    requested_capabilities: Vec::new(),
                    privileged_access: Vec::new(),
                    devices: Vec::new(),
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
    fn compose_parser_accepts_standard_project_name_without_using_it_as_runtime_identity() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let document = format!("name: family-media\nservices:\n  web:\n    image: {image}\n");
        assert!(parse_compose_subset(&document).is_ok());

        let invalid = document.replace("family-media", "../family-media");
        assert!(
            parse_compose_subset(&invalid)
                .unwrap_err()
                .to_string()
                .contains("Compose project name")
        );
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

        let named_container = valid.replace("  web:\n", "  web:\n    container_name: custom-web\n");
        assert_eq!(
            parse_compose_subset(&named_container).unwrap().services[0]
                .container_name
                .as_deref(),
            Some("custom-web")
        );

        let mapped_network = format!(
            "services:\n  web:\n    image: {image}\n    networks:\n      private: {{}}\n  worker:\n    image: {image}\n    networks:\n      private: null\nnetworks:\n  private: {{}}\n"
        );
        let import = parse_compose_subset(&mapped_network).unwrap();
        assert_eq!(import.services[0].networks, vec!["private"]);
        assert_eq!(import.services[1].networks, vec!["private"]);

        let unsupported_network_option = mapped_network.replace(
            "      private: {}\n  worker:",
            "      private: { aliases: [web] }\n  worker:",
        );
        assert!(
            parse_compose_subset(&unsupported_network_option)
                .unwrap_err()
                .to_string()
                .contains("per-service network options are unsupported")
        );

        let dependent = format!(
            "services:\n  web:\n    image: {image}\n    depends_on: [db]\n  db:\n    image: {image}\n"
        );
        let import = parse_compose_subset(&dependent).unwrap();
        assert_eq!(import.services[1].id, "web");
        assert_eq!(import.services[1].depends_on, vec!["db"]);
        let conditional = dependent.replace(
            "depends_on: [db]",
            "depends_on:\n      db:\n        condition: service_started",
        );
        let import = parse_compose_subset(&conditional).unwrap();
        assert_eq!(import.services[1].depends_on, vec!["db"]);
        assert_eq!(
            import.services[1].dependency_conditions[0].condition,
            DependencyCondition::ServiceStarted
        );
        for (condition, expected) in [
            ("service_healthy", DependencyCondition::ServiceHealthy),
            (
                "service_completed_successfully",
                DependencyCondition::ServiceCompletedSuccessfully,
            ),
        ] {
            let conditional = dependent.replace(
                "depends_on: [db]",
                &format!("depends_on:\n      db:\n        condition: {condition}"),
            );
            let import = parse_compose_subset(&conditional).unwrap();
            assert_eq!(import.services[1].depends_on, vec!["db"]);
            assert_eq!(
                import.services[1].dependency_conditions[0].condition,
                expected
            );
        }
        let missing_condition = dependent.replace("depends_on: [db]", "depends_on:\n      db: {}");
        assert!(parse_compose_subset(&missing_condition).is_err());
        assert!(parse_compose_subset(&dependent.replace("[db]", "[missing]")).is_err());
        assert!(
            parse_compose_subset(&dependent.replace("depends_on: [db]", "depends_on: [db, web]"))
                .is_err()
        );
        assert!(
            parse_compose_subset(&dependent.replace("depends_on: [db]", "depends_on: [db, db]"))
                .is_err()
        );
        assert!(
            parse_compose_subset(&dependent.replace(
                "  db:\n    image:",
                "  db:\n    depends_on: [web]\n    image:"
            ))
            .is_err()
        );

        let managed_volume = format!(
            "services:\n  web:\n    image: {image}\n    volumes: [\"app-data:/var/lib/web:ro\"]\nvolumes:\n  app-data: {{}}\n"
        );
        let import = parse_compose_subset(&managed_volume).unwrap();
        assert_eq!(import.services[0].volumes[0].name, "app-data");
        assert!(import.services[0].volumes[0].read_only);
        let read_write = managed_volume.replace(":ro", ":rw");
        assert!(!parse_compose_subset(&read_write).unwrap().services[0].volumes[0].read_only);
        for unsupported_mode in [":z", ":Z", ":cached", ":ro:Z"] {
            let unsupported = managed_volume.replace(":ro", unsupported_mode);
            assert!(
                parse_compose_subset(&unsupported).is_err(),
                "unsupported mount mode {unsupported_mode} must not become part of the container path"
            );
        }
        let undeclared = managed_volume.replace("volumes:\n  app-data: {}\n", "");
        assert!(parse_compose_subset(&undeclared).is_err());
        let unused = managed_volume
            .replace("    volumes: [\"app-data:/var/lib/web:ro\"]\n", "")
            .replace(
                "app-data: {}",
                "app-data:\n    x-homekhelper:\n      btrfs_compression: zstd",
            );
        assert!(
            parse_compose_subset(&unused)
                .unwrap_err()
                .to_string()
                .contains("unused named volume")
        );
        let colliding_volumes = format!(
            "services:\n  web:\n    image: {image}\n    volumes: [\"config:/var/lib/web\", \"state:/var/lib/web\"]\nvolumes:\n  config: {{}}\n  state: {{}}\n"
        );
        assert!(parse_compose_subset(&colliding_volumes).is_err());

        let unsafe_document =
            format!("services:\n  web:\n    image: {image}\n    privileged: true\n");
        assert!(parse_compose_subset(&unsafe_document).is_err());
        let external_network = valid.replace("private: {}", "private: { external: true }");
        assert!(parse_compose_subset(&external_network).is_err());
        let custom_driver = valid.replace("private: {}", "private: { driver: bridge }");
        assert!(parse_compose_subset(&custom_driver).is_err());
        assert!(parse_compose_subset("services:\n  web:\n    image: alpine:latest\n").is_err());
    }

    #[test]
    fn compose_restart_policy_refuses_runtime_autostart_that_bypasses_storage_and_acl_checks() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let base = format!("services:\n  web:\n    image: {image}\n");

        assert!(parse_compose_subset(&base).is_ok());
        assert!(parse_compose_subset(&base.replace("image:", "restart: no\n    image:")).is_ok());
        assert!(
            parse_compose_subset(&base.replace("image:", "restart: \"no\"\n    image:")).is_ok(),
            "explicit Compose no policy is safe because it does not start workloads outside HomeKhelper"
        );
        assert!(
            serde_json::from_value::<ContainerDeployment>(serde_json::json!({
                "restart_policy": "always"
            }))
            .is_err(),
            "the persisted workload contract must not accept a runtime-native restart policy"
        );

        for policy in ["always", "unless-stopped", "on-failure", "on-failure:3"] {
            let document = base.replace("image:", &format!("restart: {policy}\n    image:"));
            let error = parse_compose_subset(&document).unwrap_err().to_string();
            assert!(
                error.contains("Compose restart policy")
                    && error.contains("managed storage mounts")
                    && error.contains("central ACL"),
                "policy {policy:?} did not receive the targeted safe-start refusal: {error}"
            );
        }
    }

    #[test]
    fn compose_homekhelper_description_is_preserved_and_bounded() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let document = format!(
            "services:\n  media:\n    image: {image}\n    x-homekhelper:\n      description: Family media server\n"
        );

        let parsed = parse_compose_subset(&document).unwrap();
        assert_eq!(
            parsed.services[0].description.as_deref(),
            Some("Family media server")
        );

        let entries = compose_catalog_entries("podman", "family", &document).unwrap();
        assert_eq!(entries[0].description, "Family media server");

        let invalid = format!(
            "services:\n  media:\n    image: {image}\n    x-homekhelper:\n      description: {}\n",
            "x".repeat(2049)
        );
        assert!(
            parse_compose_subset(&invalid)
                .unwrap_err()
                .to_string()
                .contains("description must contain 1 to 2048 bytes")
        );
    }

    #[test]
    fn compose_device_extension_is_typed_and_requires_a_fresh_admin_grant() {
        let image = format!("registry.example/media@sha256:{}", "a".repeat(64));
        let document = format!(
            "services:\n  media:\n    image: {image}\n    x-homekhelper:\n      devices:\n        - host_path: /dev/dri/renderD128\n"
        );
        let parsed = parse_compose_subset(&document).unwrap();
        assert_eq!(parsed.services[0].devices.len(), 1);
        assert_eq!(
            parsed.services[0].devices[0].host_path,
            "/dev/dri/renderD128"
        );
        assert!(parsed.services[0].devices[0].read_only);

        let entries = compose_catalog_entries("docker", "media-stack", &document).unwrap();
        let package = entries[0].package.as_ref().unwrap();
        assert!(package_requires_administrator_elevation(package));
        let deployment = package.deployment.as_ref().unwrap();
        assert!(
            deployment
                .privileged_access
                .contains(&PrivilegedContainerAccess::ManagedDeviceAccess)
        );
        assert_eq!(deployment.devices, parsed.services[0].devices);
        let podman_entries = compose_catalog_entries("podman", "media-podman", &document).unwrap();
        assert_eq!(
            podman_entries[0]
                .package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .devices,
            parsed.services[0].devices
        );
        assert!(compose_catalog_entries("apple_container", "media-macos", &document).is_err());

        let writable = document.replace(
            "host_path: /dev/dri/renderD128",
            "host_path: /dev/dri/renderD128\n          read_only: false",
        );
        let writable = parse_compose_subset(&writable).unwrap();
        assert!(!writable.services[0].devices[0].read_only);

        let native_compose_device = document.replace(
            "    x-homekhelper:\n      devices:\n        - host_path: /dev/dri/renderD128\n",
            "    devices: [\"/dev/dri/renderD128:/dev/dri/renderD128\"]\n",
        );
        assert!(parse_compose_subset(&native_compose_device).is_err());
        for unsafe_path in ["/dev", "/dev/../etc/passwd", "/dev/dri//renderD128"] {
            let invalid = document.replace("/dev/dri/renderD128", unsafe_path);
            assert!(
                parse_compose_subset(&invalid).is_err(),
                "accepted {unsafe_path}"
            );
        }
    }

    #[test]
    fn compose_ports_preserve_private_ports_and_udp_protocol() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let document = format!(
            "services:\n  dns:\n    image: {image}\n    ports: [\"8053:53/udp\", \"8080:80\"]\n    expose: [\"53/udp\", \"8053\"]\n"
        );
        let import = parse_compose_subset(&document).unwrap();
        assert_eq!(
            import.services[0].ports,
            vec![
                PublishedPort {
                    host_port: Some(8053),
                    container_port: 53,
                    protocol: TransportProtocol::Udp,
                },
                PublishedPort {
                    host_port: Some(8080),
                    container_port: 80,
                    protocol: TransportProtocol::Tcp,
                },
                PublishedPort {
                    host_port: None,
                    container_port: 53,
                    protocol: TransportProtocol::Udp,
                },
                PublishedPort {
                    host_port: None,
                    container_port: 8053,
                    protocol: TransportProtocol::Tcp,
                },
            ]
        );

        for unsupported in ["80/sctp", "127.0.0.1:8080:80", "80", "0:80", "8080:0"] {
            let invalid =
                format!("services:\n  web:\n    image: {image}\n    ports: [\"{unsupported}\"]\n");
            assert!(
                parse_compose_subset(&invalid).is_err(),
                "accepted {unsupported}"
            );
        }
        assert!(parse_compose_port("53:53/udp", true).is_err());
    }

    #[test]
    fn compose_secret_environment_imports_only_secret_store_references() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let document = format!(
            "services:\n  web:\n    image: {image}\n    x-homekhelper:\n      secret_environment:\n        DATABASE_PASSWORD: database-password\n"
        );
        let entries = compose_catalog_entries("docker", "private", &document).unwrap();
        let deployment = entries[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap();
        assert_eq!(
            deployment.secret_environment,
            vec![SecretEnvironment {
                environment: "DATABASE_PASSWORD".into(),
                secret_ref: "database-password".into(),
            }]
        );

        let plaintext = document.replace(
            "    x-homekhelper:\n      secret_environment:\n        DATABASE_PASSWORD: database-password\n",
            "    environment:\n      DATABASE_PASSWORD: plaintext-secret\n",
        );
        assert!(parse_compose_subset(&plaintext).is_err());

        let unsafe_reference = document.replace("database-password", "../database-password");
        assert!(parse_compose_subset(&unsafe_reference).is_err());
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
            "services:\n  web:\n    image: {image}\n    volumes: [app-data:/var/lib/web]\nvolumes:\n  app-data:\n    x-homekhelper:\n      storage_root: fast-btrfs\n      btrfs_compression: zstd\n      owner_uid: 1000\n      owner_gid: 1000\n"
        );
        let imported = parse_compose_subset(&document).unwrap();
        let volume = &imported.services[0].volumes[0];
        assert_eq!(volume.storage_root.as_deref(), Some("fast-btrfs"));
        assert_eq!(volume.btrfs_compression, Some(BtrfsCompression::Zstd));
        assert_eq!(volume.owner_uid, Some(1000));
        assert_eq!(volume.owner_gid, Some(1000));

        let incomplete_owner = document.replace("      owner_gid: 1000\n", "");
        assert!(parse_compose_subset(&incomplete_owner).is_err());

        let unsafe_root = document.replace("fast-btrfs", "/srv/unsafe");
        assert!(parse_compose_subset(&unsafe_root).is_err());
        let unknown_key = document.replace("btrfs_compression: zstd", "host_path: /srv");
        assert!(parse_compose_subset(&unknown_key).is_err());
    }

    #[test]
    fn compose_catalog_entries_namespace_networks_and_share_named_volumes_by_stack() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let dependencies = format!(
            "services:\n  web:\n    image: {image}\n    depends_on: [db]\n  db:\n    image: {image}\n"
        );
        let dependency_entries = compose_catalog_entries("docker", "media", &dependencies).unwrap();
        let web = dependency_entries
            .iter()
            .find(|entry| entry.id == "media-web")
            .unwrap();
        assert_eq!(
            web.package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .depends_on,
            vec!["media-db"]
        );
        let conditional = dependencies.replace(
            "depends_on: [db]",
            "depends_on:\n      db:\n        condition: service_healthy",
        );
        let conditional_entries = compose_catalog_entries("docker", "media", &conditional).unwrap();
        let conditional_web = conditional_entries
            .iter()
            .find(|entry| entry.id == "media-web")
            .unwrap();
        assert_eq!(
            conditional_web
                .package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .dependency_conditions[0]
                .service,
            "media-db"
        );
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
        let shared = compose_catalog_entries("docker", "media", &shared_volume).unwrap();
        for entry in shared {
            assert_eq!(
                entry.package.unwrap().deployment.unwrap().volumes[0]
                    .shared_scope
                    .as_deref(),
                Some("media")
            );
        }
        assert!(compose_catalog_entries("apple_container", "media", &shared_volume).is_err());

        let mismatched_scope = shared_volume.replace(
            "volumes:\n  data: {}",
            "volumes:\n  data:\n    x-homekhelper:\n      shared_scope: other-stack",
        );
        assert!(compose_catalog_entries("podman", "media", &mismatched_scope).is_err());
    }

    #[test]
    fn compose_runtime_names_are_separate_unique_and_legacy_compatible() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let document = format!(
            "services:\n  web:\n    image: {image}\n    container_name: public-web\n  worker:\n    image: {image}\n"
        );

        for runtime in ["docker", "podman"] {
            let entries = compose_catalog_entries(runtime, "media", &document).unwrap();
            let web = entries
                .iter()
                .find(|entry| entry.id == "media-web")
                .unwrap();
            let worker = entries
                .iter()
                .find(|entry| entry.id == "media-worker")
                .unwrap();
            assert_eq!(
                web.name, "web",
                "runtime alias must not replace display name"
            );
            assert_eq!(
                web.package
                    .as_ref()
                    .unwrap()
                    .deployment
                    .as_ref()
                    .unwrap()
                    .runtime_name
                    .as_deref(),
                Some("public-web")
            );
            assert_eq!(worker.name, "worker");
            assert_eq!(
                worker
                    .package
                    .as_ref()
                    .unwrap()
                    .deployment
                    .as_ref()
                    .unwrap()
                    .runtime_name,
                None
            );
        }

        let duplicate_aliases = document.replace("public-web", "media-worker");
        let error = compose_catalog_entries("docker", "media", &duplicate_aliases)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("duplicate runtime container name media-worker"),
            "{error}"
        );

        let duplicate_explicit_alias = format!(
            "services:\n  web:\n    image: {image}\n    container_name: same-name\n  worker:\n    image: {image}\n    container_name: same-name\n"
        );
        let error = compose_catalog_entries("podman", "media", &duplicate_explicit_alias)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("duplicate runtime container name same-name"),
            "{error}"
        );

        let legacy = format!("services:\n  web:\n    image: {image}\n");
        let legacy_entries = compose_catalog_entries("docker", "legacy", &legacy).unwrap();
        assert_eq!(legacy_entries[0].name, "web");
        assert_eq!(
            legacy_entries[0]
                .package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .runtime_name,
            None
        );

        let apple_error = compose_catalog_entries("apple_container", "media", &document)
            .unwrap_err()
            .to_string();
        assert!(
            apple_error.contains("container_name is not supported by the Apple Container adapter")
        );
        assert!(compose_catalog_entries("apple_container", "legacy", &legacy).is_ok());

        for invalid_name in ["-web", "_web", ".web"] {
            let invalid = legacy.replace(
                "  web:\n",
                &format!("  web:\n    container_name: {invalid_name}\n"),
            );
            assert!(
                parse_compose_subset(&invalid).is_err(),
                "runtime-invalid container name {invalid_name:?} must fail during import"
            );
        }

        for valid_name in ["web-1", "web_name", "web.name", "1web"] {
            let valid = legacy.replace(
                "  web:\n",
                &format!("  web:\n    container_name: {valid_name}\n"),
            );
            assert!(
                parse_compose_subset(&valid).is_ok(),
                "portable runtime container name {valid_name:?} should be accepted"
            );
        }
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
    fn compose_plan_is_a_read_only_query_and_preflights_are_app_scoped() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "plan_compose")
            .expect("Compose plan operation");
        assert!(matches!(operation.kind, OperationKind::Query));
        assert_eq!(operation.capability, "app.compose.import");
        assert_eq!(
            plugin
                .operation_resource("plan_compose", &serde_json::json!({"runtime":"docker"}))
                .unwrap(),
            "plugin:apps.core"
        );
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let planned = ready(plugin.invoke(
            "plan_compose",
            serde_json::json!({
                "runtime":"docker",
                "prefix":"demo",
                "document":format!("services:\n  web:\n    image: {image}\n")
            }),
        ))
        .unwrap();
        assert_eq!(planned.as_array().unwrap().len(), 1);
        assert!(store.list(CATALOG_NAMESPACE).unwrap().is_empty());

        for operation in ["preflight_workload", "preflight_catalog", "preflight_stack"] {
            assert_eq!(
                plugin
                    .operation_resource(operation, &serde_json::json!({"id":"demo-web"}))
                    .unwrap(),
                "app:demo-web"
            );
            assert!(
                plugin
                    .operation_resource(operation, &serde_json::json!({"id":"../outside"}))
                    .is_err()
            );
        }
        assert!(store.list(CATALOG_NAMESPACE).unwrap().is_empty());
    }

    #[test]
    fn opening_one_launcher_is_an_app_scoped_app_open_operation() {
        let plugin = AppsPlugin::default();
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "resolve_open")
            .unwrap();
        assert_eq!(operation.capability, "app.open");
        assert_eq!(
            plugin
                .operation_resource("resolve_open", &serde_json::json!({"id":"jellyfin"}))
                .unwrap(),
            "app:jellyfin"
        );
        assert!(
            plugin
                .operation_resource("resolve_open", &serde_json::json!({"id":"../outside"}))
                .is_err()
        );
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

    struct ManagedAppsAuthorizer;

    #[async_trait]
    impl InvocationAuthorizer for ManagedAppsAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(action == "app.manage" && resource == "app:disabled-app")
        }
    }

    struct VisibleStackAuthorizer;

    #[async_trait]
    impl InvocationAuthorizer for VisibleStackAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(action == "app.stack.view" && resource == "app:visible-stack")
        }
    }

    #[test]
    fn stack_listing_is_context_only_and_per_stack_authorized() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let stack = |id: &str| AppStack {
            manifest_version: APP_STACK_MANIFEST_VERSION,
            id: id.into(),
            name: format!("{id} stack"),
            runtime: AppStackRuntime::Podman,
            app_ids: vec![format!("{id}-app")],
            networks: vec![format!("{id}-network")],
            enabled: true,
        };
        let visible = stack("visible-stack");
        let hidden = stack("hidden-stack");
        for stack in [&visible, &hidden] {
            store
                .put(
                    STACKS_NAMESPACE,
                    &stack.id,
                    &serde_json::to_string(stack).unwrap(),
                )
                .unwrap();
        }

        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "list_stacks")
            .unwrap();
        assert_eq!(operation.capability, "app.stack.view");

        let listed = ready(plugin.invoke_with_context(
            "list_stacks",
            serde_json::json!({}),
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(VisibleStackAuthorizer)),
        ))
        .unwrap();
        assert_eq!(listed, serde_json::json!([visible]));
    }

    #[test]
    fn managed_app_listing_is_context_only_and_per_app_authorized() {
        let store = StateStore::open(":memory:").unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store.clone())),
        };
        let disabled = App {
            id: "disabled-app".into(),
            name: "Disabled app".into(),
            url: "https://disabled.example".into(),
            embed_url: None,
            icon: None,
            enabled: false,
        };
        let hidden = App {
            id: "hidden-app".into(),
            name: "Hidden app".into(),
            url: "https://hidden.example".into(),
            embed_url: None,
            icon: None,
            enabled: true,
        };
        for app in [&disabled, &hidden] {
            store
                .put(
                    APPS_NAMESPACE,
                    &app.id,
                    &serde_json::to_string(app).unwrap(),
                )
                .unwrap();
        }

        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "list_managed")
            .unwrap();
        assert_eq!(operation.capability, "app.manage");
        assert_eq!(
            plugin
                .operation_resource("list_managed", &serde_json::json!({}))
                .unwrap(),
            "plugin:apps.core"
        );
        assert!(ready(plugin.invoke("list_managed", serde_json::json!({}))).is_err());

        let listed = ready(plugin.invoke_with_context(
            "list_managed",
            serde_json::json!({}),
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(ManagedAppsAuthorizer)),
        ))
        .unwrap();
        assert_eq!(listed, serde_json::json!([disabled]));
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
    fn compose_catalog_import_is_idempotent_but_never_replaces_a_different_entry() {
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

        plugin
            .insert_compose_catalog_entries(&[entry("project-web"), entry("project-db")])
            .unwrap();
        assert_eq!(store.list(CATALOG_NAMESPACE).unwrap().len(), 2);

        let preserved = store
            .get(CATALOG_NAMESPACE, "project-web")
            .unwrap()
            .unwrap();
        let mut conflicting_entry = entry("project-web");
        conflicting_entry.description = "Different reviewed definition".into();
        assert!(
            plugin
                .insert_compose_catalog_entries(&[entry("project-api"), conflicting_entry,])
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
