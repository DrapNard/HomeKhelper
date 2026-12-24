//! Registry types.

use super::*;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnsignedGenerationManifest {
    pub(crate) id: Uuid,
    pub(crate) format_version: u32,
    pub(crate) homekhelper_version: String,
    pub(crate) target_os: String,
    pub(crate) target_arch: String,
    pub(crate) source_digest: String,
    pub(crate) payload_sha256: BTreeMap<String, String>,
    /// Present only on legacy v2 generations. New generations are unsigned and hash-verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) signing_public_key: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GenerationManifest {
    #[serde(flatten)]
    pub(crate) unsigned: UnsignedGenerationManifest,
    /// Present only on legacy v2 generations. Never treated as an authority for imported data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) signature: Option<String>,
}

pub(crate) const REGISTRY_FORMAT_VERSION: u32 = 3;
pub(crate) const MAX_REGISTRY_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_REGISTRY_PACKAGES: usize = 10_000;
pub(crate) const MAX_PLUGIN_MANIFEST_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_PLUGIN_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_PLUGIN_CLOSURE_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_CORE_RELEASE_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_CORE_RELEASE_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
pub(crate) const MAX_CORE_RELEASE_ARCHIVE_ENTRIES: usize = 100_000;
pub(crate) const MAX_CORE_RELEASE_LONG_NAME_BYTES: u64 = 4096;
pub(crate) const MAX_CORE_RELEASE_PAYLOADS: usize = 4096;
pub(crate) const HOMEKHELPER_RELEASE_REPOSITORY: &str = "DrapNard/HomeKhelper";
pub(crate) const MAX_PLUGIN_CLOSURE_PACKAGES: usize = 256;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PluginRegistryUnsigned {
    pub(crate) format_version: u32,
    pub(crate) generated_at_unix: u64,
    pub(crate) expires_at_unix: u64,
    pub(crate) packages: Vec<PluginRegistryPackage>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PluginRegistryPackage {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) manifest_path: String,
    pub(crate) manifest_sha256: String,
    pub(crate) payload_path: String,
    pub(crate) payload_sha256: String,
    pub(crate) payload_size_bytes: u64,
    pub(crate) source_repository: String,
    pub(crate) source_commit: String,
    pub(crate) source_manifest_path: String,
    pub(crate) source_manifest_sha256: String,
    pub(crate) source_payload_path: String,
    pub(crate) source_release_tag: String,
    pub(crate) source_release_asset: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ExternalPluginKind {
    Native,
    Wasm,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalPluginSource {
    pub(crate) format_version: u32,
    /// Version of the stable generic plugin manifest/host-operation contract. This is separate
    /// from the package's release version and the native C ABI version.
    #[serde(default = "default_external_plugin_api_version")]
    pub(crate) plugin_api_version: u32,
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) kind: ExternalPluginKind,
    /// Relative to this source manifest, never an arbitrary generation directory path.
    pub(crate) payload: PathBuf,
    /// Canonical public GitHub repository, in `owner/repository` form.
    pub(crate) source_repository: String,
    /// Full immutable Git commit SHA. Branches and tags are never accepted as provenance.
    pub(crate) source_commit: String,
    /// Source tree paths at `source_commit`, independent from the registry's staged paths.
    pub(crate) source_manifest_path: String,
    pub(crate) source_payload_path: String,
    /// Exact public GitHub release containing the executable plugin payload.
    pub(crate) source_release_tag: String,
    /// Asset whose GitHub API digest must match the executable payload bytes.
    pub(crate) source_release_asset: String,
    /// Filled by the catalog publisher from GitHub's immutable source files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_payload_sha256: Option<String>,
    #[serde(default)]
    pub(crate) export: Option<String>,
    /// Flat guest operation ABI; omission selects the backwards-compatible no-input v1 ABI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) invocation_abi_version: Option<u32>,
    /// Closed JSON Schema used by core WASM ABI v2 or component WIT ABI v3. The daemon validates
    /// request JSON against this generation-hash-bound declaration before it reaches the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) input_schema: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) capabilities: Vec<String>,
    #[serde(default)]
    pub(crate) fuel: Option<u64>,
    #[serde(default)]
    pub(crate) max_memory_bytes: Option<usize>,
    /// Resource ACL bindings resolved from WASM operation input before guest dispatch. The
    /// generation payload inventory binds this declaration to the installed plugin bytes.
    #[serde(default)]
    pub(crate) authorization_requirements: Vec<WasmPluginResourceBinding>,
    /// Native ABI V4 operation contracts, covered by the generation payload inventory.
    #[serde(default)]
    pub(crate) operations: Vec<NativePluginOperationContract>,
    /// Required plugin package versions, keyed by plugin id and expressed as SemVer ranges.
    #[serde(default)]
    pub(crate) dependencies: BTreeMap<String, String>,
    /// Signed, data-only UI contributions installed and activated with this package.
    #[serde(default)]
    pub(crate) ui: Vec<UiContribution>,
}

pub(crate) const fn default_external_plugin_api_version() -> u32 {
    EXTERNAL_PLUGIN_API_VERSION
}

pub(crate) const MIGRATION_FORMAT_VERSION: u32 = 1;
pub(crate) const MIGRATION_NAMESPACE: &str = "generation.migrations";

/// A deliberately small, data-only migration format.  Generation activation runs with the
/// privileges necessary to stop and restart the service, so accepting arbitrary SQL or a shell
/// script here would turn a provenance-checked package update into a broad privileged-command interface.
/// These operations are enough to evolve HomeKhelper's namespaced state without creating that
/// escape hatch.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StateMigration {
    pub(crate) format_version: u32,
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) operations: Vec<StateMigrationOperation>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum StateMigrationOperation {
    SetIfAbsent {
        namespace: String,
        key: String,
        value: String,
    },
    Rename {
        from_namespace: String,
        from_key: String,
        to_namespace: String,
        to_key: String,
    },
    Delete {
        namespace: String,
        key: String,
    },
}
