//! Models.

use super::*;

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
pub(crate) enum StackNetworksInput {
    Single(String),
    Multiple(Vec<String>),
}

pub(crate) fn deserialize_stack_networks<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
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
pub(crate) struct ComposeMigrationJournal {
    pub(crate) version: u32,
    pub(crate) id: uuid::Uuid,
    pub(crate) stack_id: String,
    pub(crate) runtime: String,
    pub(crate) phase: ComposeMigrationPhase,
    pub(crate) revision: u64,
    pub(crate) created_at: u64,
    pub(crate) updated_at: u64,
    #[serde(default)]
    pub(crate) initiated_by: Option<uuid::Uuid>,
    pub(crate) recovery: ComposeMigrationRecovery,
    #[serde(default)]
    pub(crate) parent_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub(crate) resume: Option<ComposeMigrationResume>,
    /// Immutable snapshots make interrupted stack/proxy sagas inspectable without replaying them.
    #[serde(default)]
    pub(crate) review_state: Option<ComposeMigrationReviewState>,
    #[serde(default)]
    pub(crate) resolution: Option<ComposeMigrationResolution>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeMigrationReviewState {
    pub(crate) base_stack: Option<AppStack>,
    pub(crate) target_stack: Option<AppStack>,
    #[serde(default)]
    pub(crate) catalog_entries_before: Vec<AppCatalogEntry>,
    #[serde(default)]
    pub(crate) catalog_entries_after: Vec<AppCatalogEntry>,
    #[serde(default)]
    pub(crate) proxy_routes_before: Vec<serde_json::Value>,
    #[serde(default)]
    pub(crate) proxy_routes_after: Vec<serde_json::Value>,
    #[serde(default)]
    pub(crate) proxy_exposures_before: Vec<serde_json::Value>,
    #[serde(default)]
    pub(crate) proxy_exposures_after: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeMigrationResolution {
    pub(crate) reviewed_by: uuid::Uuid,
    pub(crate) reviewed_at: u64,
    pub(crate) note: String,
    pub(crate) operator_acknowledged_uncertainty: bool,
    pub(crate) rollback_performed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeMigrationResume {
    pub(crate) entries: Vec<AppCatalogEntry>,
    pub(crate) launcher_urls: BTreeMap<String, String>,
    pub(crate) display_names: BTreeMap<String, String>,
    pub(crate) selected_removals: Vec<String>,
    pub(crate) removal_confirmation: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ComposeMigrationPhase {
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
    pub(crate) fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::RolledBack | Self::Superseded | Self::Reviewed
        )
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeMigrationRecovery {
    #[serde(default)]
    pub(crate) private_backups: Vec<ComposeMigrationBackup>,
    #[serde(default)]
    pub(crate) private_copy_attempts: Vec<ComposeMigrationCopy>,
    #[serde(default)]
    pub(crate) private_copy_receipts: Vec<serde_json::Value>,
    #[serde(default)]
    pub(crate) shared_copy_attempts: Vec<ComposeMigrationCopy>,
    #[serde(default)]
    pub(crate) shared_copy_receipts: Vec<serde_json::Value>,
    #[serde(default)]
    pub(crate) stopped_consumers: Vec<ComposeMigrationStoppedConsumer>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeMigrationBackup {
    pub(crate) id: String,
    pub(crate) backup_id: String,
    pub(crate) runtime_id: String,
    /// Runtime-facing name; absent in legacy checkpoints where it matched `id`.
    #[serde(default)]
    pub(crate) runtime_name: Option<String>,
    pub(crate) was_running: bool,
    #[serde(default)]
    pub(crate) stopped: bool,
    #[serde(default)]
    pub(crate) renamed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeMigrationStoppedConsumer {
    pub(crate) id: String,
    pub(crate) runtime_id: String,
    /// Runtime-facing name; absent in legacy checkpoints where it matched `id`.
    #[serde(default)]
    pub(crate) runtime_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeMigrationCopy {
    pub(crate) runtime: String,
    pub(crate) container: String,
    pub(crate) volume: String,
    pub(crate) source_root: String,
    pub(crate) target_root: String,
    pub(crate) confirmation: String,
    #[serde(default)]
    pub(crate) shared_scope: Option<String>,
    #[serde(default)]
    pub(crate) stopped_container: Option<String>,
    #[serde(default)]
    pub(crate) compression: Option<String>,
}

pub(crate) fn default_enabled() -> bool {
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
pub(crate) const MAX_CATALOG_IMPORT_ENTRIES: usize = 256;
