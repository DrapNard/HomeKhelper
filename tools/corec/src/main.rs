use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use homekhelper_plugin_api::{UiContribution, validate_plugin_package_version};
use homekhelper_snapshotfs::{BtrfsSnapshotFs, Snapshot, SnapshotFs};
use homekhelper_state::StateStore;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    future::Future,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::{Component, Path, PathBuf},
    pin::Pin,
    process::Command as ProcessCommand,
    time::Duration,
};
use url::{Host, Url};
use uuid::Uuid;

mod builder_server;
mod schema_bindings;
#[cfg(test)]
mod source_digest;
mod wit_bindings;

const GENERATION_FORMAT_VERSION: u32 = 2;
const TRUSTED_PUBLIC_KEY_FILE: &str = "trusted-generation-public-key";
const EXTERNAL_PLUGIN_API_VERSION: u32 = 1;

#[derive(Parser)]
#[command(name = "corec", about = "HomeKhelper generation builder")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate bounded, no_std-friendly Rust input types from a JSON Schema object.
    SchemaRust {
        #[arg(
            long,
            required_unless_present = "manifest",
            conflicts_with = "manifest"
        )]
        schema: Option<PathBuf>,
        /// Read the `input_schema` embedded in an external plugin manifest.
        #[arg(long, required_unless_present = "schema", conflicts_with = "schema")]
        manifest: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Generate no_std Rust types and a closed input schema from a WIT record used by the flat JSON ABI.
    WitRust {
        #[arg(long)]
        wit: PathBuf,
        /// WIT record name (for example `operation-input`).
        #[arg(long)]
        record: String,
        #[arg(long)]
        rust_output: PathBuf,
        #[arg(long)]
        schema_output: PathBuf,
    },
    Build {
        #[arg(long, default_value = "dist")]
        output: PathBuf,
        /// Prebuilt daemon payload produced by a controlled local or remote builder. The file is
        /// copied into the signed generation; absent this uses target/release/homekhelperd.
        #[arg(long)]
        daemon: Option<PathBuf>,
        /// A 32-byte raw or 64-character hexadecimal Ed25519 private key.
        #[arg(long)]
        signing_key: PathBuf,
        /// A declarative external-plugin source manifest. Each manifest and its selected payload
        /// are copied into, and therefore authenticated by, the resulting generation.
        #[arg(long = "plugin")]
        plugins: Vec<PathBuf>,
        /// A declarative KV-state migration. Migration documents are copied into the signed
        /// generation and can only perform the bounded operations defined by corec.
        #[arg(long = "migration")]
        migrations: Vec<PathBuf>,
        /// Derive the generation identifier from its signed inputs so identical payloads and
        /// signing keys produce byte-identical manifests. The default keeps unique generation IDs.
        #[arg(long)]
        reproducible: bool,
    },
    /// Fetch one plugin package from a signed HTTPS registry snapshot. The fetched manifest and
    /// payload are digest-verified and can then be passed to `corec build --plugin`.
    RegistryFetch {
        #[arg(long)]
        index_url: String,
        /// A 32-byte raw or 64-character hexadecimal Ed25519 public key trusted for this
        /// registry. Repeat during an operator-managed rotation to trust both old and new keys.
        #[arg(long = "trusted-public-key", action = clap::ArgAction::Append, required = true)]
        trusted_public_keys: Vec<PathBuf>,
        #[arg(long)]
        plugin: String,
        /// SemVer requirement; defaults to the latest stable version in the signed index.
        #[arg(long, default_value = "*")]
        version: String,
        #[arg(long)]
        output: PathBuf,
        /// Permit HTTP only for an explicit localhost/loopback registry used in tests.
        #[arg(long)]
        allow_insecure_loopback: bool,
    },
    /// Fetch a requested plugin and its complete dependency closure from one signed snapshot.
    RegistryFetchClosure {
        #[arg(long)]
        index_url: String,
        #[arg(long = "trusted-public-key", action = clap::ArgAction::Append, required = true)]
        trusted_public_keys: Vec<PathBuf>,
        #[arg(long)]
        plugin: String,
        #[arg(long, default_value = "*")]
        version: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        allow_insecure_loopback: bool,
    },
    /// Build a portable local directory containing a signed plugin registry snapshot.
    RegistryPublish {
        /// Declarative plugin manifests; each manifest and payload becomes one registry package.
        #[arg(long = "plugin", required = true)]
        plugins: Vec<PathBuf>,
        /// Ed25519 private key used to sign the snapshot. Keep this key offline and out of the
        /// published output directory.
        #[arg(long)]
        signing_key: PathBuf,
        /// New output directory; existing paths are never replaced.
        #[arg(long)]
        output: PathBuf,
        /// Snapshot validity in seconds (1 second to 90 days).
        #[arg(long, default_value_t = 86_400)]
        expires_in_secs: u64,
    },
    /// Serve the documented, signed plugin-builder protocol behind a local HTTPS proxy.
    BuilderServe {
        #[arg(
            long,
            env = "HOMEKHELPER_BUILDER_BIND",
            default_value = "127.0.0.1:9444"
        )]
        bind: std::net::SocketAddr,
        #[arg(long, env = "HOMEKHELPER_BUILDER_BASE_CACHE")]
        base_cache: PathBuf,
        #[arg(long, env = "HOMEKHELPER_BUILDER_STATE_DIRECTORY")]
        state_directory: PathBuf,
        #[arg(long, env = "HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE")]
        auth_token_file: PathBuf,
        #[arg(long, env = "HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID")]
        bootstrap_base_generation_id: Option<Uuid>,
        #[arg(long, env = "HOMEKHELPER_BUILDER_REGISTRY_URL")]
        registry_url: String,
        /// Additional PEM trust anchor for a private HTTPS registry. The default WebPKI roots
        /// remain enabled and hostname validation is never disabled.
        #[arg(long, env = "HOMEKHELPER_BUILDER_REGISTRY_CA_CERTIFICATE")]
        registry_ca_certificate: Option<PathBuf>,
        #[arg(long = "registry-public-key", env = "HOMEKHELPER_BUILDER_REGISTRY_PUBLIC_KEYS", value_delimiter = ',', required = true, action = clap::ArgAction::Append)]
        registry_public_keys: Vec<PathBuf>,
        #[arg(long, env = "HOMEKHELPER_BUILDER_GENERATION_SIGNING_KEY")]
        generation_signing_key: PathBuf,
        #[arg(long, env = "HOMEKHELPER_BUILDER_RESPONSE_SIGNING_KEY")]
        response_signing_key: PathBuf,
    },
    /// Create one Ed25519 response-signing key pair. Existing paths are never replaced.
    BuilderKeygen {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Derive the public key corresponding to one existing Ed25519 generation key.
    BuilderPublicKey {
        #[arg(long)]
        private_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Import one exact, signed base generation into the remote builder's local cache.
    BuilderImportBase {
        generation: PathBuf,
        #[arg(long)]
        base_cache: PathBuf,
        #[arg(long)]
        trusted_public_key: PathBuf,
    },
    Inspect {
        generation: PathBuf,
    },
    /// Verify signatures, payload digests, and target compatibility without installing anything.
    Verify {
        generation: PathBuf,
        #[arg(long)]
        trusted_public_key: PathBuf,
    },
    Install {
        generation: PathBuf,
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        /// A 32-byte raw or 64-character hexadecimal Ed25519 public key trusted for generations.
        #[arg(long)]
        trusted_public_key: PathBuf,
    },
    Activate {
        id: Uuid,
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        /// Acknowledge that this command switches pointers only. Production activation must use
        /// the transactional deployment supervisor with SnapshotFS and a health gate.
        #[arg(long)]
        unsafe_pointer_switch: bool,
    },
    /// Activate a signed generation through the Linux systemd supervisor with a Btrfs state
    /// snapshot, offline migration guard, restart, health gate, and automatic rollback.
    ActivateSystemd {
        id: Uuid,
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        #[arg(long, default_value = "/var/lib/homekhelper")]
        state_subvolume: PathBuf,
        /// SQLite state database affected by declarative generation migrations. Defaults to the
        /// daemon state database inside `state_subvolume`.
        #[arg(long)]
        state_db: Option<PathBuf>,
        #[arg(long, default_value = "/var/lib")]
        managed_parent: PathBuf,
        #[arg(long, default_value = "homekhelper-snapshots")]
        snapshot_dir: PathBuf,
        #[arg(long, default_value = "homekhelperd.service")]
        unit: String,
        #[arg(long, default_value = "http://127.0.0.1:9080/api/v1/health")]
        health_url: String,
        /// Health endpoint used after a failed activation has restored the prior generation.
        /// This is independent from `health_url` so an intentionally failed candidate probe
        /// cannot make a healthy recovered daemon look unavailable.
        #[arg(long, default_value = "http://127.0.0.1:9080/api/v1/health")]
        recovery_health_url: String,
    },
    /// Activate a signed generation through the macOS launchd supervisor. Managed SQLite state
    /// is copied to a private rollback directory before migrations; this is deliberately not an
    /// APFS snapshot claim, because the public APFS interface does not expose a scoped managed
    /// volume rollback primitive yet.
    ActivateLaunchd {
        id: Uuid,
        #[arg(
            long,
            default_value = "/Library/Application Support/HomeKhelper/generations"
        )]
        root: PathBuf,
        #[arg(
            long,
            default_value = "/Library/Application Support/HomeKhelper/state/homekhelper.db"
        )]
        state_db: PathBuf,
        #[arg(long, default_value = "/Library/Application Support/HomeKhelper/state")]
        state_directory: PathBuf,
        #[arg(long, default_value = "org.homekhelper.daemon")]
        label: String,
        #[arg(
            long,
            default_value = "/Library/LaunchDaemons/org.homekhelper.daemon.plist"
        )]
        plist: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:9080/api/v1/health")]
        health_url: String,
        /// Health endpoint used after a failed activation has restored the prior generation.
        #[arg(long, default_value = "http://127.0.0.1:9080/api/v1/health")]
        recovery_health_url: String,
    },
    Rollback {
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        /// Acknowledge that this command switches pointers only. Production rollback must use
        /// the transactional deployment supervisor.
        #[arg(long)]
        unsafe_pointer_switch: bool,
    },
    List {
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct UnsignedGenerationManifest {
    id: Uuid,
    format_version: u32,
    homekhelper_version: String,
    target_os: String,
    target_arch: String,
    source_digest: String,
    payload_sha256: BTreeMap<String, String>,
    signing_public_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct GenerationManifest {
    #[serde(flatten)]
    unsigned: UnsignedGenerationManifest,
    signature: String,
}

const REGISTRY_FORMAT_VERSION: u32 = 1;
const MAX_REGISTRY_BYTES: usize = 4 * 1024 * 1024;
const MAX_REGISTRY_PACKAGES: usize = 10_000;
const MAX_PLUGIN_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_PLUGIN_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PLUGIN_CLOSURE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PLUGIN_CLOSURE_PACKAGES: usize = 256;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginRegistryUnsigned {
    format_version: u32,
    generated_at_unix: u64,
    expires_at_unix: u64,
    packages: Vec<PluginRegistryPackage>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPluginRegistry {
    #[serde(flatten)]
    unsigned: PluginRegistryUnsigned,
    signature: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginRegistryPackage {
    id: String,
    version: String,
    manifest_path: String,
    manifest_sha256: String,
    payload_path: String,
    payload_sha256: String,
    payload_size_bytes: u64,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum ExternalPluginKind {
    Native,
    Wasm,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExternalPluginSource {
    format_version: u32,
    /// Version of the stable generic plugin manifest/host-operation contract. This is separate
    /// from the package's release version and the native C ABI version.
    #[serde(default = "default_external_plugin_api_version")]
    plugin_api_version: u32,
    id: String,
    name: String,
    version: String,
    kind: ExternalPluginKind,
    /// Relative to this source manifest, never an arbitrary generation directory path.
    payload: PathBuf,
    #[serde(default)]
    export: Option<String>,
    /// Flat guest operation ABI; omission selects the backwards-compatible no-input v1 ABI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invocation_abi_version: Option<u32>,
    /// Closed JSON Schema used by core WASM ABI v2 or component WIT ABI v3. The daemon validates
    /// request JSON against this signed declaration before it reaches the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_schema: Option<serde_json::Value>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    fuel: Option<u64>,
    #[serde(default)]
    max_memory_bytes: Option<usize>,
    /// Required plugin package versions, keyed by plugin id and expressed as SemVer ranges.
    #[serde(default)]
    dependencies: BTreeMap<String, String>,
    /// Signed, data-only UI contributions installed and activated with this package.
    #[serde(default)]
    ui: Vec<UiContribution>,
}

const fn default_external_plugin_api_version() -> u32 {
    EXTERNAL_PLUGIN_API_VERSION
}

const MIGRATION_FORMAT_VERSION: u32 = 1;
const MIGRATION_NAMESPACE: &str = "generation.migrations";

/// A deliberately small, data-only migration format.  Generation activation runs with the
/// privileges necessary to stop and restart the service, so accepting arbitrary SQL or a shell
/// script here would turn a signed package update into a broad privileged-command interface.
/// These operations are enough to evolve HomeKhelper's namespaced state without creating that
/// escape hatch.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StateMigration {
    format_version: u32,
    id: String,
    #[serde(default)]
    operations: Vec<StateMigrationOperation>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum StateMigrationOperation {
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

fn valid_migration_component(value: &str, label: &str) -> Result<()> {
    if value.is_empty() || value.len() > 256 || value.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("migration {label} must be non-empty, bounded, and contain no control characters")
    }
    Ok(())
}

fn validate_state_migration(migration: &StateMigration) -> Result<()> {
    if migration.format_version != MIGRATION_FORMAT_VERSION {
        bail!("unsupported state migration format")
    }
    valid_migration_component(&migration.id, "id")?;
    if migration.operations.is_empty() || migration.operations.len() > 256 {
        bail!("migration must contain between one and 256 operations")
    }
    for operation in &migration.operations {
        match operation {
            StateMigrationOperation::SetIfAbsent {
                namespace,
                key,
                value,
            } => {
                valid_migration_component(namespace, "namespace")?;
                valid_migration_component(key, "key")?;
                if value.len() > 65_536 || value.bytes().any(|byte| byte == 0) {
                    bail!("migration value is invalid")
                }
            }
            StateMigrationOperation::Rename {
                from_namespace,
                from_key,
                to_namespace,
                to_key,
            } => {
                for (value, label) in [
                    (from_namespace, "source namespace"),
                    (from_key, "source key"),
                    (to_namespace, "destination namespace"),
                    (to_key, "destination key"),
                ] {
                    valid_migration_component(value, label)?;
                }
                if from_namespace == to_namespace && from_key == to_key {
                    bail!("migration rename source and destination must differ")
                }
            }
            StateMigrationOperation::Delete { namespace, key } => {
                valid_migration_component(namespace, "namespace")?;
                valid_migration_component(key, "key")?;
            }
        }
    }
    Ok(())
}

fn safe_migration_source(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect migration {}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("migration source must be a regular non-symbolic-link file")
    }
    let migration: StateMigration =
        serde_json::from_slice(&fs::read(path)?).context("parse declarative state migration")?;
    validate_state_migration(&migration)?;
    Ok(())
}

fn validate_plugin_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("external plugin id is not portable")
    }
    Ok(())
}

fn safe_plugin_payload(source_manifest: &Path, relative: &Path) -> Result<PathBuf> {
    if relative.is_absolute()
        || relative
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::RootDir))
    {
        bail!("external plugin payload must be a relative non-traversing path")
    }
    let path = source_manifest
        .parent()
        .context("external plugin manifest has no parent")?
        .join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("external plugin payload must be a regular file")
    }
    Ok(path)
}

fn registry_now_unix() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

fn validate_registry_path(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 1024
        || value.starts_with('/')
        || value.contains('\\')
        || value.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_'))
        })
        || value
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        bail!("registry package paths must be portable relative paths")
    }
    Ok(())
}

fn validate_registry_index(registry: &PluginRegistryUnsigned, now_unix: u64) -> Result<()> {
    if registry.format_version != REGISTRY_FORMAT_VERSION
        || registry.packages.is_empty()
        || registry.packages.len() > MAX_REGISTRY_PACKAGES
        || registry.generated_at_unix > now_unix.saturating_add(300)
        || registry.expires_at_unix <= now_unix
        || registry.expires_at_unix <= registry.generated_at_unix
        || registry
            .expires_at_unix
            .saturating_sub(registry.generated_at_unix)
            > 90 * 24 * 60 * 60
    {
        bail!("signed plugin registry metadata is invalid or expired")
    }
    let mut identities = std::collections::BTreeSet::new();
    for package in &registry.packages {
        validate_plugin_id(&package.id)?;
        validate_plugin_package_version(&package.version)
            .context("registry package version is invalid")?;
        validate_registry_path(&package.manifest_path)?;
        validate_registry_path(&package.payload_path)?;
        if !identities.insert((package.id.as_str(), package.version.as_str()))
            || !valid_digest(&package.manifest_sha256)
            || !valid_digest(&package.payload_sha256)
            || !(1..=MAX_PLUGIN_PAYLOAD_BYTES).contains(&package.payload_size_bytes)
        {
            bail!("registry package metadata is duplicated or invalid")
        }
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_signed_plugin_registry(
    bytes: &[u8],
    trusted: &[VerifyingKey],
    now_unix: u64,
) -> Result<PluginRegistryUnsigned> {
    if trusted.is_empty() {
        bail!("at least one locally trusted registry key is required")
    }
    if bytes.len() > MAX_REGISTRY_BYTES {
        bail!("signed plugin registry exceeds its size limit")
    }
    let signed: SignedPluginRegistry =
        serde_json::from_slice(bytes).context("parse signed plugin registry")?;
    let signature = Signature::from_slice(&decode_hex(&signed.signature)?)
        .context("invalid plugin registry signature")?;
    let signed_bytes = serde_json::to_vec(&signed.unsigned)?;
    if !trusted
        .iter()
        .any(|key| key.verify(&signed_bytes, &signature).is_ok())
    {
        bail!("plugin registry signature does not match any locally trusted key")
    }
    validate_registry_index(&signed.unsigned, now_unix)?;
    Ok(signed.unsigned)
}

fn validate_registry_url(value: &str, allow_insecure_loopback: bool) -> Result<Url> {
    let url = Url::parse(value).context("parse plugin registry URL")?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("plugin registry URL must be HTTPS without userinfo, query, or fragment")
    }
    if url.scheme() == "http"
        && (!allow_insecure_loopback
            || !url.host().is_some_and(|host| match host {
                Host::Ipv4(address) => address.is_loopback(),
                Host::Ipv6(address) => address.is_loopback(),
                Host::Domain(name) => name.eq_ignore_ascii_case("localhost"),
            }))
    {
        bail!("plugin registries require HTTPS; HTTP is allowed only for explicit loopback tests")
    }
    Ok(url)
}

fn load_registry_ca_certificate(path: &Path) -> Result<reqwest::Certificate> {
    if !path.is_absolute() {
        bail!("private registry CA certificate path must be absolute")
    }
    let metadata = fs::symlink_metadata(path).context("inspect private registry CA certificate")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
        || metadata.len() > 1024 * 1024
    {
        bail!("private registry CA certificate must be a bounded regular PEM file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
            bail!("private registry CA certificate must be root-owned and not group/world-writable")
        }
    }
    reqwest::Certificate::from_pem(&fs::read(path)?)
        .context("parse private registry CA certificate PEM")
}

fn registry_resource_url(index_url: &Url, relative_path: &str) -> Result<Url> {
    validate_registry_path(relative_path)?;
    let path = index_url.path();
    let parent = path
        .rsplit_once('/')
        .map(|(parent, _)| format!("{parent}/"))
        .unwrap_or_else(|| "/".into());
    let mut base = index_url.clone();
    base.set_path(&parent);
    let resource = base.join(relative_path)?;
    if resource.origin() != index_url.origin()
        || resource.query().is_some()
        || resource.fragment().is_some()
        || !resource.username().is_empty()
        || resource.password().is_some()
    {
        bail!("registry package URL escaped the signed registry origin")
    }
    Ok(resource)
}

async fn response_bytes_bounded(response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if !response.status().is_success() {
        bail!(
            "registry request returned non-success status {}",
            response.status()
        )
    }
    let mut response = response;
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        bail!("registry response exceeds its size limit")
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            bail!("registry response exceeds its size limit")
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn fetch_plugin_payload(
    response: reqwest::Response,
    path: &Path,
    package: &PluginRegistryPackage,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    if !response.status().is_success() {
        bail!(
            "registry payload request returned non-success status {}",
            response.status()
        )
    }
    let mut response = response;
    if response
        .content_length()
        .is_some_and(|length| length != package.payload_size_bytes)
    {
        bail!("registry plugin payload length does not match its signed index")
    }
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .context("create staged plugin payload")?;
    let mut digest = Sha256::new();
    let mut size = 0u64;
    while let Some(chunk) = response.chunk().await? {
        size = size
            .checked_add(chunk.len() as u64)
            .context("plugin payload size overflow")?;
        if size > package.payload_size_bytes || size > MAX_PLUGIN_PAYLOAD_BYTES {
            bail!("registry plugin payload exceeds its signed size limit")
        }
        digest.update(&chunk);
        file.write_all(&chunk).await?;
    }
    file.sync_all().await?;
    if size != package.payload_size_bytes || hex(&digest.finalize()) != package.payload_sha256 {
        bail!("registry plugin payload digest or size does not match its signed index")
    }
    Ok(())
}

fn publish_directory_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
        let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())?;
        // SAFETY: both path buffers are NUL-terminated and live through the syscall. The
        // RENAME_NOREPLACE flag makes publication atomic and refuses to replace an existing path.
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error()).context("publish fetched plugin package");
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
        let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())?;
        // SAFETY: both C strings remain alive for the call; RENAME_EXCL prevents replacement.
        let result =
            unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) };
        if result != 0 {
            return Err(std::io::Error::last_os_error()).context("publish fetched plugin package");
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    bail!("atomic no-replace package publication is unsupported on this platform")
}

fn sync_package_tree_directories(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            bail!("staged plugin package contains a symbolic link")
        }
        if file_type.is_dir() {
            sync_package_tree_directories(&entry.path())?;
        }
    }
    sync_directory(root)
}

async fn fetch_registry_package(
    index_url: &str,
    trusted_key_paths: &[PathBuf],
    plugin_id: &str,
    version_requirement: &str,
    output: &Path,
    allow_insecure_loopback: bool,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let index_url = validate_registry_url(index_url, allow_insecure_loopback)?;
    let requirement = semver::VersionReq::parse(version_requirement)
        .context("parse plugin version requirement")?;
    if trusted_key_paths.is_empty() {
        bail!("at least one locally trusted registry key is required")
    }
    let trusted = trusted_key_paths
        .iter()
        .map(|path| verifying_key(path))
        .collect::<Result<Vec<_>>>()?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("build signed plugin registry client")?;
    let registry_bytes = response_bytes_bounded(
        client.get(index_url.clone()).send().await?,
        MAX_REGISTRY_BYTES,
    )
    .await?;
    let registry = verify_signed_plugin_registry(&registry_bytes, &trusted, registry_now_unix()?)?;
    let selected = registry
        .packages
        .iter()
        .filter(|package| package.id == plugin_id)
        .filter_map(|package| {
            semver::Version::parse(&package.version)
                .ok()
                .filter(|version| requirement.matches(version))
                .map(|version| (package, version))
        })
        .max_by(|left, right| left.1.cmp(&right.1))
        .map(|(package, _)| package)
        .with_context(|| format!("registry has no {plugin_id} package matching {requirement}"))?;
    let manifest_url = registry_resource_url(&index_url, &selected.manifest_path)?;
    let payload_url = registry_resource_url(&index_url, &selected.payload_path)?;
    let manifest_bytes = response_bytes_bounded(
        client.get(manifest_url).send().await?,
        MAX_PLUGIN_MANIFEST_BYTES,
    )
    .await?;
    if hex(&Sha256::digest(&manifest_bytes)) != selected.manifest_sha256 {
        bail!("registry plugin manifest digest does not match its signed index")
    }
    let source: ExternalPluginSource =
        serde_json::from_slice(&manifest_bytes).context("parse fetched plugin manifest")?;
    if source.format_version != 1
        || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION
        || source.id != selected.id
        || source.version != selected.version
        || source.payload.to_string_lossy() != selected.payload_path
    {
        bail!("fetched plugin manifest does not match its signed registry entry")
    }
    validate_plugin_id(&source.id)?;
    validate_plugin_package_version(&source.version)?;
    validate_registry_path(&selected.payload_path)?;

    let output_name = output
        .file_name()
        .context("package output needs a directory name")?;
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent).context("resolve plugin package output parent")?;
    let destination = parent.join(output_name);
    if fs::symlink_metadata(&destination).is_ok() {
        bail!("plugin package output already exists; refusing to overwrite it")
    }
    let staging = parent.join(format!(".corec-package-{}", Uuid::new_v4().simple()));
    fs::create_dir(&staging).context("create private plugin package staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
    }
    let result = async {
        let manifest_path = staging.join("plugin.json");
        let payload_path = staging.join(&source.payload);
        if !payload_path.starts_with(&staging) {
            bail!("fetched plugin payload escapes its staging directory")
        }
        if let Some(payload_parent) = payload_path.parent() {
            fs::create_dir_all(payload_parent)?;
        }
        let mut manifest_file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&manifest_path)
            .await?;
        manifest_file.write_all(&manifest_bytes).await?;
        manifest_file.sync_all().await?;
        let payload_response = client.get(payload_url).send().await?;
        fetch_plugin_payload(payload_response, &payload_path, selected).await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Err(error) = sync_package_tree_directories(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.context("sync fetched plugin package before publication"));
    }
    if let Err(error) = publish_directory_no_replace(&staging, &destination) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    sync_directory(&parent).context("sync plugin package publication directory")?;
    println!(
        "fetched signed plugin {} {} into {}",
        selected.id,
        selected.version,
        destination.display()
    );
    Ok(())
}

#[derive(Clone)]
struct ResolvedRegistryPlugin {
    package: PluginRegistryPackage,
    source: ExternalPluginSource,
    manifest_bytes: Vec<u8>,
}

fn validate_plugin_dependency_graph(
    plugins: &BTreeMap<String, ExternalPluginSource>,
) -> Result<()> {
    for (plugin_id, source) in plugins {
        if source.id.as_str() != plugin_id {
            bail!("resolved plugin map contains a mismatched identity")
        }
        for (dependency, range) in &source.dependencies {
            let Some(dependency_source) = plugins.get(dependency) else {
                bail!("resolved plugin {plugin_id} is missing dependency {dependency}")
            };
            let requirement = semver::VersionReq::parse(range)
                .with_context(|| format!("invalid version requirement for {dependency}"))?;
            let version = semver::Version::parse(&dependency_source.version)
                .context("resolved dependency has an invalid version")?;
            if !requirement.matches(&version) {
                bail!(
                    "resolved dependency conflict: {plugin_id} requires {dependency} {requirement}, but closure contains {version}"
                )
            }
        }
    }

    fn visit(
        plugin_id: &str,
        plugins: &BTreeMap<String, ExternalPluginSource>,
        marks: &mut BTreeMap<String, u8>,
    ) -> Result<()> {
        match marks.get(plugin_id).copied().unwrap_or_default() {
            2 => return Ok(()),
            1 => bail!("plugin dependency cycle includes {plugin_id}"),
            _ => {}
        }
        marks.insert(plugin_id.to_owned(), 1);
        for dependency in plugins[plugin_id].dependencies.keys() {
            visit(dependency, plugins, marks)?;
        }
        marks.insert(plugin_id.to_owned(), 2);
        Ok(())
    }

    let mut marks = BTreeMap::new();
    for plugin_id in plugins.keys() {
        visit(plugin_id, plugins, &mut marks)?;
    }
    Ok(())
}

/// A recoverable solver condition. A malformed manifest, failed digest, or failed registry
/// request must never be treated as a reason to silently downgrade; only an incompatible version
/// bound or a dependency cycle may cause the resolver to try the next signed candidate.
#[derive(Debug)]
struct RegistryDependencyConflict(String);

impl std::fmt::Display for RegistryDependencyConflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for RegistryDependencyConflict {}

fn registry_dependency_conflict(message: impl Into<String>) -> anyhow::Error {
    RegistryDependencyConflict(message.into()).into()
}

fn resolve_registry_dependency<'a>(
    client: &'a reqwest::Client,
    index_url: &'a Url,
    registry: &'a PluginRegistryUnsigned,
    plugin_id: String,
    requirement: semver::VersionReq,
    selected: &'a mut BTreeMap<String, ResolvedRegistryPlugin>,
    visiting: &'a mut std::collections::BTreeSet<String>,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        if visiting.contains(&plugin_id) {
            return Err(registry_dependency_conflict(format!(
                "plugin dependency cycle includes {plugin_id}"
            )));
        }
        if let Some(existing) = selected.get(&plugin_id) {
            let version = semver::Version::parse(&existing.package.version)?;
            if !requirement.matches(&version) {
                return Err(registry_dependency_conflict(format!(
                    "plugin dependency conflict: selected {} {} does not satisfy {requirement}",
                    plugin_id, version
                )));
            }
            return Ok(());
        }
        if selected.len() >= MAX_PLUGIN_CLOSURE_PACKAGES {
            return Err(registry_dependency_conflict(
                "plugin dependency closure exceeds its package limit",
            ));
        }

        let mut candidates = registry
            .packages
            .iter()
            .filter(|package| package.id == plugin_id)
            .filter_map(|package| {
                semver::Version::parse(&package.version)
                    .ok()
                    .filter(|version| requirement.matches(version))
                    .map(|version| (package, version))
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|left, right| right.1.cmp(&left.1));
        let Some((_, version)) = candidates.first().cloned() else {
            return Err(registry_dependency_conflict(format!(
                "signed registry has no {plugin_id} package matching {requirement}"
            )));
        };
        if candidates
            .get(1)
            .is_some_and(|candidate| candidate.1.cmp(&version).is_eq())
        {
            bail!("signed registry has ambiguous equal-precedence versions for {plugin_id}")
        }
        let mut last_conflict = None;
        for (package, _) in candidates {
            // Keep snapshots small: package sources can be 1 MiB each, while package identities
            // and the active recursion stack are bounded to 256 entries. A failed attempt only
            // ever appends selections, so retaining this identity set precisely restores state.
            let selected_before = selected.keys().cloned().collect::<BTreeSet<_>>();
            let visiting_before = visiting.clone();
            let attempt = async {
                let manifest_url = registry_resource_url(index_url, &package.manifest_path)?;
                let manifest_bytes = response_bytes_bounded(
                    client.get(manifest_url).send().await?,
                    MAX_PLUGIN_MANIFEST_BYTES,
                )
                .await?;
                if hex(&Sha256::digest(&manifest_bytes)) != package.manifest_sha256 {
                    bail!("registry plugin manifest digest does not match its signed index")
                }
                let source: ExternalPluginSource = serde_json::from_slice(&manifest_bytes)
                    .context("parse dependency plugin manifest")?;
                if source.format_version != 1
                    || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION
                    || source.id != package.id
                    || source.version != package.version
                    || source.payload.to_string_lossy() != package.payload_path
                {
                    bail!("dependency plugin manifest does not match its signed registry entry")
                }
                validate_publish_source(&source)?;
                validate_registry_path(&package.payload_path)?;
                if source.dependencies.len() > registry.packages.len() {
                    bail!("plugin dependency closure exceeds the signed registry package limit")
                }

                let dependencies = source
                    .dependencies
                    .iter()
                    .map(|(dependency, range)| {
                        Ok((
                            dependency.clone(),
                            semver::VersionReq::parse(range).with_context(|| {
                                format!("invalid version requirement for {dependency}")
                            })?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                selected.insert(
                    plugin_id.clone(),
                    ResolvedRegistryPlugin {
                        package: package.clone(),
                        source,
                        manifest_bytes,
                    },
                );
                visiting.insert(plugin_id.clone());
                for (dependency, requirement) in dependencies {
                    resolve_registry_dependency(
                        client,
                        index_url,
                        registry,
                        dependency,
                        requirement,
                        selected,
                        visiting,
                    )
                    .await?;
                }
                visiting.remove(&plugin_id);
                Ok::<(), anyhow::Error>(())
            }
            .await;
            match attempt {
                Ok(()) => return Ok(()),
                Err(error) if error.downcast_ref::<RegistryDependencyConflict>().is_some() => {
                    selected.retain(|id, _| selected_before.contains(id));
                    *visiting = visiting_before;
                    last_conflict = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_conflict.expect("at least one matching registry candidate was attempted"))
    })
}

async fn fetch_registry_closure(
    index_url: &str,
    trusted_key_paths: &[PathBuf],
    plugin_id: &str,
    version_requirement: &str,
    output: &Path,
    allow_insecure_loopback: bool,
    registry_ca_certificate: Option<&Path>,
) -> Result<()> {
    let index_url = validate_registry_url(index_url, allow_insecure_loopback)?;
    validate_plugin_id(plugin_id)?;
    let requirement = semver::VersionReq::parse(version_requirement)
        .context("parse plugin version requirement")?;
    if trusted_key_paths.is_empty() {
        bail!("at least one locally trusted registry key is required")
    }
    let trusted = trusted_key_paths
        .iter()
        .map(|path| verifying_key(path))
        .collect::<Result<Vec<_>>>()?;
    let mut client_builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = registry_ca_certificate {
        client_builder = client_builder.add_root_certificate(load_registry_ca_certificate(path)?);
    }
    let client = client_builder
        .build()
        .context("build signed plugin registry client")?;
    let registry_bytes = response_bytes_bounded(
        client.get(index_url.clone()).send().await?,
        MAX_REGISTRY_BYTES,
    )
    .await?;
    let registry = verify_signed_plugin_registry(&registry_bytes, &trusted, registry_now_unix()?)?;
    let mut selected = BTreeMap::new();
    resolve_registry_dependency(
        &client,
        &index_url,
        &registry,
        plugin_id.to_owned(),
        requirement,
        &mut selected,
        &mut std::collections::BTreeSet::new(),
    )
    .await?;
    let resolved_sources = selected
        .iter()
        .map(|(plugin_id, resolved)| (plugin_id.clone(), resolved.source.clone()))
        .collect::<BTreeMap<_, _>>();
    validate_plugin_dependency_graph(&resolved_sources)?;
    let total_payload_bytes = selected.values().try_fold(0_u64, |total, resolved| {
        total
            .checked_add(resolved.package.payload_size_bytes)
            .context("plugin closure payload size overflow")
    })?;
    if total_payload_bytes > MAX_PLUGIN_CLOSURE_BYTES {
        bail!("plugin dependency closure exceeds its aggregate payload size limit")
    }

    let output_name = output
        .file_name()
        .context("plugin closure output needs a directory name")?;
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = fs::canonicalize(parent).context("resolve plugin closure output parent")?;
    let destination = parent.join(output_name);
    if fs::symlink_metadata(&destination).is_ok() {
        bail!("plugin closure output already exists; refusing to overwrite it")
    }
    let staging = parent.join(format!(".corec-closure-{}", Uuid::new_v4().simple()));
    fs::create_dir(&staging).context("create private plugin closure staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
    }
    let result = async {
        for resolved in selected.values() {
            if hex(&Sha256::digest(&resolved.manifest_bytes)) != resolved.package.manifest_sha256 {
                bail!("resolved plugin manifest no longer matches the signed index")
            }
            let package_dir = staging
                .join(&resolved.package.id)
                .join(&resolved.package.version);
            fs::create_dir_all(&package_dir)?;
            let manifest_path = package_dir.join("plugin.json");
            let payload_path = package_dir.join("payload");
            let payload_url = registry_resource_url(&index_url, &resolved.package.payload_path)?;
            let payload_response = client.get(payload_url).send().await?;
            fetch_plugin_payload(payload_response, &payload_path, &resolved.package).await?;

            let mut source = resolved.source.clone();
            source.payload = PathBuf::from("payload");
            let packaged_manifest = serde_json::to_vec_pretty(&source)?;
            let mut manifest_file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&manifest_path)
                .await?;
            use tokio::io::AsyncWriteExt;
            manifest_file.write_all(&packaged_manifest).await?;
            manifest_file.sync_all().await?;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Err(error) = sync_package_tree_directories(&staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.context("sync fetched plugin closure before publication"));
    }
    if let Err(error) = publish_directory_no_replace(&staging, &destination) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    sync_directory(&parent).context("sync plugin closure publication directory")?;
    println!(
        "fetched {} plugin packages including dependency closure for {} into {}",
        selected.len(),
        plugin_id,
        destination.display()
    );
    for resolved in selected.values() {
        println!(
            "  {} {} -> {}/{}/{}/plugin.json",
            resolved.package.id,
            resolved.package.version,
            destination.display(),
            resolved.package.id,
            resolved.package.version
        );
    }
    Ok(())
}

fn digest_file(path: &Path, maximum_size: u64) -> Result<(u64, String)> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut digest = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        size = size
            .checked_add(count as u64)
            .context("plugin payload size overflow")?;
        if size > maximum_size {
            bail!("plugin payload exceeds the registry size limit")
        }
        digest.update(&buffer[..count]);
    }
    Ok((size, hex(&digest.finalize())))
}

fn validate_publish_source(source: &ExternalPluginSource) -> Result<()> {
    if source.format_version != 1 || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION {
        bail!("unsupported external plugin manifest format")
    }
    validate_plugin_id(&source.id)?;
    if source.name.is_empty() || source.name.len() > 128 || source.version.len() > 64 {
        bail!("external plugin name or version is invalid")
    }
    validate_plugin_package_version(&source.version)
        .context("external plugin package version is invalid")?;
    if source.dependencies.len() > MAX_REGISTRY_PACKAGES {
        bail!("external plugin declares too many dependencies")
    }
    validate_package_ui(source)?;
    for (dependency, requirement) in &source.dependencies {
        validate_plugin_id(dependency)?;
        if dependency == &source.id {
            bail!("external plugin cannot depend on itself")
        }
        semver::VersionReq::parse(requirement)
            .with_context(|| format!("invalid version requirement for dependency {dependency}"))?;
    }
    match source.kind {
        ExternalPluginKind::Native => {
            if source.export.is_some()
                || source.invocation_abi_version.is_some()
                || source.input_schema.is_some()
                || !source.capabilities.is_empty()
                || source.fuel.is_some()
                || source.max_memory_bytes.is_some()
            {
                bail!("native plugin manifests cannot declare WASM fields")
            }
        }
        ExternalPluginKind::Wasm => {
            let export = source.export.as_deref().unwrap_or_default();
            if export.is_empty() || export.len() > 128 {
                bail!("WASM plugin manifest requires a bounded export name")
            }
            if source.fuel == Some(0) || source.max_memory_bytes == Some(0) {
                bail!("WASM plugin limits must be positive")
            }
            if source
                .invocation_abi_version
                .is_some_and(|version| !matches!(version, 1..=3))
            {
                bail!("WASM invocation ABI version is unsupported")
            }
            if source.invocation_abi_version == Some(3) && export != "run-ui" {
                bail!("WASM invocation ABI v3 requires the typed `run-ui` export")
            }
            if let Some(schema) = &source.input_schema {
                if !matches!(source.invocation_abi_version, Some(2 | 3)) {
                    bail!("WASM input schemas require invocation ABI v2 or v3")
                }
                homekhelper_plugin_api::validate_operation_input_schema(schema)
                    .context("invalid WASM operation input schema")?;
            }
        }
    }
    Ok(())
}

fn validate_package_ui(source: &ExternalPluginSource) -> Result<()> {
    if source.ui.len() > 32 || serde_json::to_vec(&source.ui)?.len() > 64 * 1024 {
        bail!("external plugin UI metadata exceeds its package limits")
    }
    if !source.ui.is_empty() && source.kind != ExternalPluginKind::Wasm {
        bail!("package-declared UI contributions currently require a WASM plugin")
    }
    for item in &source.ui {
        match item {
            UiContribution::Page { route, title, icon }
                if !valid_ui_text(route, 256)
                    || !route.starts_with('/')
                    || route.starts_with("//")
                    || !valid_ui_text(title, 128)
                    || !valid_ui_text(icon, 64) =>
            {
                bail!("plugin page contribution is invalid")
            }
            UiContribution::WorkspacePage {
                workspace_id,
                workspace_title,
                workspace_icon,
                route,
                title,
                icon,
            } if !portable_ui_id(workspace_id)
                || !valid_ui_text(workspace_title, 96)
                || !valid_ui_text(workspace_icon, 64)
                || !valid_ui_text(route, 256)
                || !route.starts_with('/')
                || route.starts_with("//")
                || !valid_ui_text(title, 128)
                || !valid_ui_text(icon, 64) =>
            {
                bail!("plugin workspace contribution is invalid")
            }
            UiContribution::Widget { id, title, kind }
                if !portable_ui_id(id) || !valid_ui_text(title, 128) || !portable_ui_id(kind) =>
            {
                bail!("plugin widget contribution is invalid")
            }
            _ => {}
        }
    }
    Ok(())
}

fn valid_ui_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn portable_ui_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_wasm_payload_abi(source: &ExternalPluginSource, payload: &Path) -> Result<()> {
    if source.kind != ExternalPluginKind::Wasm || source.invocation_abi_version != Some(3) {
        return Ok(());
    }
    if source.export.as_deref() != Some("run-ui") {
        bail!("WASM invocation ABI v3 requires the typed `run-ui` export")
    }
    let mut file = fs::File::open(payload)?;
    let mut header = [0; 8];
    file.read_exact(&mut header)
        .context("read typed component-model plugin header")?;
    if &header != b"\0asm\x0d\0\x01\0" {
        bail!("WASM invocation ABI v3 requires a component-model payload")
    }
    Ok(())
}

fn set_registry_tree_permissions(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            bail!("registry output cannot contain symbolic links")
        }
        if file_type.is_dir() {
            set_registry_tree_permissions(&entry.path())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o755))?;
            }
        } else if file_type.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o644))?;
            }
        } else {
            bail!("registry output must contain only regular files and directories")
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn publish_plugin_registry(
    plugin_manifests: &[PathBuf],
    key: &SigningKey,
    output: &Path,
    expires_in_secs: u64,
) -> Result<()> {
    const MAX_SNAPSHOT_TTL_SECS: u64 = 90 * 24 * 60 * 60;
    if plugin_manifests.is_empty() || plugin_manifests.len() > MAX_REGISTRY_PACKAGES {
        bail!("registry publish requires between 1 and {MAX_REGISTRY_PACKAGES} plugins")
    }
    if !(1..=MAX_SNAPSHOT_TTL_SECS).contains(&expires_in_secs) {
        bail!("registry snapshot validity must be between 1 second and 90 days")
    }

    let mut packages = BTreeMap::new();
    for manifest_path in plugin_manifests {
        let metadata = fs::symlink_metadata(manifest_path)
            .with_context(|| format!("inspect plugin manifest {}", manifest_path.display()))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() == 0 {
            bail!("plugin manifest must be a non-empty regular file")
        }
        if metadata.len() > MAX_PLUGIN_MANIFEST_BYTES as u64 {
            bail!("plugin manifest exceeds its size limit")
        }
        let mut source: ExternalPluginSource = serde_json::from_slice(&fs::read(manifest_path)?)
            .context("parse plugin manifest for registry publishing")?;
        validate_publish_source(&source)?;
        let payload_source = safe_plugin_payload(manifest_path, &source.payload)?;
        validate_wasm_payload_abi(&source, &payload_source)?;
        let (payload_size_bytes, payload_sha256) =
            digest_file(&payload_source, MAX_PLUGIN_PAYLOAD_BYTES)?;
        if payload_size_bytes == 0 {
            bail!("registry plugin payload cannot be empty")
        }
        let package_root = format!("packages/{}/{}/", source.id, source.version);
        let payload_path = format!("{package_root}payload");
        let manifest_path = format!("{package_root}plugin.json");
        if packages.contains_key(&(source.id.clone(), source.version.clone())) {
            bail!(
                "duplicate registry package {} {}",
                source.id,
                source.version
            )
        }
        source.payload = PathBuf::from(&payload_path);
        let manifest_bytes = serde_json::to_vec_pretty(&source)?;
        if manifest_bytes.len() > MAX_PLUGIN_MANIFEST_BYTES {
            bail!("published plugin manifest exceeds its size limit")
        }
        let package = PluginRegistryPackage {
            id: source.id.clone(),
            version: source.version.clone(),
            manifest_sha256: hex(&Sha256::digest(&manifest_bytes)),
            payload_sha256,
            payload_size_bytes,
            manifest_path,
            payload_path,
        };
        packages.insert(
            (source.id.clone(), source.version.clone()),
            (package, manifest_bytes, payload_source),
        );
    }

    let generated_at_unix = registry_now_unix()?;
    let unsigned = PluginRegistryUnsigned {
        format_version: REGISTRY_FORMAT_VERSION,
        generated_at_unix,
        expires_at_unix: generated_at_unix
            .checked_add(expires_in_secs)
            .context("registry expiry overflow")?,
        packages: packages
            .values()
            .map(|(package, _, _)| package.clone())
            .collect(),
    };
    validate_registry_index(&unsigned, generated_at_unix)?;
    let signature = key.sign(&serde_json::to_vec(&unsigned)?);
    let signed = SignedPluginRegistry {
        unsigned,
        signature: hex(&signature.to_bytes()),
    };
    let index_bytes = serde_json::to_vec_pretty(&signed)?;
    if index_bytes.len() > MAX_REGISTRY_BYTES {
        bail!("published registry index exceeds its size limit")
    }

    let output_name = output
        .file_name()
        .context("registry output needs a directory name")?;
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let parent = fs::canonicalize(parent).context("resolve registry output parent")?;
    let destination = parent.join(output_name);
    if fs::symlink_metadata(&destination).is_ok() {
        bail!("registry output already exists; refusing to overwrite it")
    }
    let staging = parent.join(format!(".corec-registry-{}", Uuid::new_v4().simple()));
    fs::create_dir(&staging).context("create private registry staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
    }
    let result = (|| -> Result<()> {
        for (_, (package, manifest_bytes, payload_source)) in packages {
            let manifest_path = staging.join(&package.manifest_path);
            let payload_path = staging.join(&package.payload_path);
            fs::create_dir_all(
                manifest_path
                    .parent()
                    .context("registry package path has no parent")?,
            )?;
            let mut manifest_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&manifest_path)?;
            manifest_file.write_all(&manifest_bytes)?;
            manifest_file.sync_all()?;
            copy_regular_payload(&payload_source, &payload_path)?;
            let (published_size, published_digest) =
                digest_file(&payload_path, MAX_PLUGIN_PAYLOAD_BYTES)?;
            if published_size != package.payload_size_bytes
                || published_digest != package.payload_sha256
            {
                bail!("plugin payload changed while publishing the registry")
            }
        }
        let mut index_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(staging.join("index.json"))?;
        index_file.write_all(&index_bytes)?;
        index_file.sync_all()?;
        sync_package_tree_directories(&staging)?;
        set_registry_tree_permissions(&staging)?;
        sync_package_tree_directories(&staging)?;
        publish_directory_no_replace(&staging, &destination)?;
        sync_directory(&parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    println!(
        "published signed plugin registry to {}",
        destination.display()
    );
    Ok(())
}

fn source_digest() -> Result<String> {
    Ok(env!("HOMEKHELPER_SOURCE_DIGEST").to_owned())
}

#[cfg(test)]
fn source_tree_digest(root: &Path) -> Result<String> {
    Ok(source_digest::source_tree_snapshot(root)?.0)
}

fn manifest(dir: &Path) -> Result<GenerationManifest> {
    Ok(serde_json::from_slice(&fs::read(
        dir.join("generation.json"),
    )?)?)
}

fn pointer(root: &Path, name: &str) -> PathBuf {
    root.join(name)
}

fn read_pointer(root: &Path, name: &str) -> Result<Option<Uuid>> {
    let path = pointer(root, name);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        bail!("generation pointer {name} must not be a symbolic link")
    }
    Ok(Some(fs::read_to_string(path)?.trim().parse()?))
}

fn write_atomic(path: &Path, value: &[u8]) -> Result<()> {
    let parent = path.parent().context("output path has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .context("output filename")?
            .to_string_lossy(),
        Uuid::new_v4(),
    ));
    let write_result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        use std::io::Write;
        file.write_all(value)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_pointer(root: &Path, name: &str, id: Uuid) -> Result<()> {
    write_protected_metadata(&pointer(root, name), id.to_string().as_bytes())
}

fn write_protected_metadata(path: &Path, value: &[u8]) -> Result<()> {
    write_atomic(path, value)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // These UUID pointers and public trust keys contain no secrets. The
        // unprivileged daemon must read them to verify its selected generation.
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        bail!("hex value has an odd length")
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .context("hex was not UTF-8")
                .and_then(|pair| u8::from_str_radix(pair, 16).context("invalid hexadecimal key"))
        })
        .collect()
}

fn read_key(path: &Path, expected_len: usize) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("read key {}", path.display()))?;
    let trimmed = std::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .unwrap_or_default();
    let key = if trimmed.len() == expected_len * 2 {
        decode_hex(trimmed)?
    } else {
        bytes
    };
    if key.len() != expected_len {
        bail!(
            "key {} must be {expected_len} raw bytes or {} hexadecimal characters",
            path.display(),
            expected_len * 2
        )
    }
    Ok(key)
}

fn signing_key(path: &Path) -> Result<SigningKey> {
    let bytes: [u8; 32] = read_key(path, 32)?.try_into().expect("length checked");
    Ok(SigningKey::from_bytes(&bytes))
}

fn generate_builder_keypair(private_path: &Path, public_path: &Path) -> Result<()> {
    if !private_path.is_absolute() || !public_path.is_absolute() || private_path == public_path {
        bail!("builder key output paths must be distinct absolute paths")
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let mut secret = [0_u8; 32];
        fs::File::open("/dev/urandom")?.read_exact(&mut secret)?;
        let signing_key = SigningKey::from_bytes(&secret);
        let public_bytes = signing_key.verifying_key().to_bytes();
        let mut private_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(private_path)
            .with_context(|| format!("create private builder key {}", private_path.display()))?;
        if let Err(error) = private_file
            .write_all(&secret)
            .and_then(|()| private_file.sync_all())
        {
            let _ = fs::remove_file(private_path);
            secret.fill(0);
            return Err(error).context("write private builder key");
        }
        drop(private_file);

        let public_result = (|| -> Result<()> {
            let mut public_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(public_path)
                .with_context(|| format!("create public builder key {}", public_path.display()))?;
            public_file.write_all(&public_bytes)?;
            public_file.sync_all()?;
            if let Some(parent) = public_path.parent() {
                fs::File::open(parent)?.sync_all()?;
            }
            Ok(())
        })();
        secret.fill(0);
        if let Err(error) = public_result {
            let _ = fs::remove_file(private_path);
            return Err(error).context("write public builder key");
        }
        if let Some(parent) = private_path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        bail!("builder response key generation is available on Linux only")
    }
}

fn write_builder_public_key(private_path: &Path, output: &Path) -> Result<()> {
    if !private_path.is_absolute() || !output.is_absolute() || private_path == output {
        bail!("builder private and public key paths must be distinct absolute paths")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let public_bytes = signing_key(private_path)?.verifying_key().to_bytes();
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(output)
            .with_context(|| format!("create builder public key {}", output.display()))?;
        if let Err(error) = file.write_all(&public_bytes).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(output);
            return Err(error).context("write builder public key");
        }
        if let Some(parent) = output.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        bail!("builder public key export is available on Unix only")
    }
}

fn verifying_key(path: &Path) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = read_key(path, 32)?.try_into().expect("length checked");
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key")
}

fn safe_relative(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("unsafe generation payload path {}", path.display())
    }
    Ok(())
}

fn collect_payloads(
    root: &Path,
    current: &Path,
    entries: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let relative = entry.path().strip_prefix(root)?.to_owned();
        safe_relative(&relative)?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            bail!(
                "generation payloads cannot contain symlinks: {}",
                relative.display()
            )
        }
        if file_type.is_dir() {
            collect_payloads(root, &entry.path(), entries)?;
        } else if file_type.is_file() {
            if relative == Path::new("generation.json") {
                continue;
            }
            entries.insert(
                relative.to_string_lossy().into_owned(),
                hex(&Sha256::digest(fs::read(entry.path())?)),
            );
        } else {
            bail!(
                "generation payload is not a regular file: {}",
                relative.display()
            )
        }
    }
    Ok(())
}

fn payload_hashes(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    collect_payloads(root, root, &mut entries)?;
    Ok(entries)
}

fn require_payloads(payloads: &BTreeMap<String, String>) -> Result<()> {
    if payloads.is_empty() {
        bail!("a generation must contain at least one payload file")
    }
    Ok(())
}

fn signed_bytes(unsigned: &UnsignedGenerationManifest) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(unsigned)?)
}

fn verify_generation(dir: &Path, trusted: &VerifyingKey) -> Result<GenerationManifest> {
    let manifest = manifest(dir)?;
    if manifest.unsigned.format_version != GENERATION_FORMAT_VERSION {
        bail!("unsupported generation format")
    }
    let declared_key = decode_hex(&manifest.unsigned.signing_public_key)?;
    if declared_key.as_slice() != trusted.as_bytes() {
        bail!("generation signer is not the trusted public key")
    }
    let signature = Signature::from_slice(&decode_hex(&manifest.signature)?)
        .context("invalid generation signature")?;
    trusted
        .verify(&signed_bytes(&manifest.unsigned)?, &signature)
        .context("generation signature verification failed")?;
    let actual = payload_hashes(dir)?;
    require_payloads(&actual)?;
    if actual != manifest.unsigned.payload_sha256 {
        bail!("generation payload hashes do not match the signed manifest")
    }
    Ok(manifest)
}

fn verify_platform_compatibility(manifest: &GenerationManifest) -> Result<()> {
    if manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
    {
        bail!(
            "generation targets {}/{} but this host is {}/{}",
            manifest.unsigned.target_os,
            manifest.unsigned.target_arch,
            std::env::consts::OS,
            std::env::consts::ARCH,
        )
    }
    Ok(())
}

/// Validate a received artifact before it reaches the generation root. This has no filesystem
/// mutation beyond reads, so CI and remote builders can use the same acceptance rule as install.
fn verify_artifact(generation: &Path, trusted: &VerifyingKey) -> Result<Uuid> {
    let manifest = verify_generation(generation, trusted)?;
    verify_platform_compatibility(&manifest)?;
    Ok(manifest.unsigned.id)
}

fn trusted_key_path(root: &Path) -> PathBuf {
    root.join(TRUSTED_PUBLIC_KEY_FILE)
}

/// The generation root owns the trust anchor and all pointer files. It must not be writable by
/// another local account: signatures protect execution integrity, but a writable root would still
/// permit pointer replacement, staged-install denial of service, or races during activation.
/// Payloads contain executables and public UI assets, never secrets, so the daemon account needs
/// read/search access in order for systemd to execute a selected immutable generation.
fn ensure_private_generation_root(root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() {
        bail!("generation root cannot be empty")
    }
    let created = match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("generation root must not be a symbolic link")
        }
        Ok(metadata) if !metadata.is_dir() => bail!("generation root must be a directory"),
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
            true
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("generation root changed while being prepared")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if created {
            fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        } else {
            let mode = metadata.permissions().mode();
            if mode & 0o022 != 0 {
                bail!("generation root must not be writable by group or others")
            }
            if mode & 0o055 != 0o055 {
                bail!("generation root must be readable and searchable by the daemon account")
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = created;
    }
    Ok(())
}

fn stored_trusted_key(root: &Path) -> Result<VerifyingKey> {
    verifying_key(&trusted_key_path(root))
}

fn persist_trusted_key(root: &Path, key: &VerifyingKey) -> Result<()> {
    write_protected_metadata(&trusted_key_path(root), hex(key.as_bytes()).as_bytes())
}

/// A pointer is executable state, not merely history. Re-verify every generation it references
/// before retaining or restoring it so a corrupted previous pointer cannot become a rollback
/// target after an otherwise valid update.
fn verify_installed_generation(root: &Path, id: Uuid, trusted: &VerifyingKey) -> Result<()> {
    let dir = root.join(id.to_string());
    if !dir.is_dir() {
        bail!("generation {id} is not installed")
    }
    let manifest = verify_generation(&dir, trusted)?;
    verify_platform_compatibility(&manifest)
}

fn activate(root: &Path, id: Uuid) -> Result<()> {
    ensure_private_generation_root(root)?;
    let trusted = stored_trusted_key(root)?;
    verify_installed_generation(root, id, &trusted)?;
    if let Some(current) = read_pointer(root, "current")? {
        verify_installed_generation(root, current, &trusted)?;
        write_pointer(root, "previous", current)?;
    }
    write_pointer(root, "current", id)
}

fn require_unsafe_pointer_switch(acknowledged: bool, environment_enabled: bool) -> Result<()> {
    if !acknowledged || !environment_enabled {
        bail!(
            "pointer-only generation switching has no snapshot, migration, restart, or health gate; use the transactional deployment supervisor (recovery only requires --unsafe-pointer-switch and HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH=1)"
        )
    }
    Ok(())
}

/// Platform integration point for a complete generation switch. Implementations own the actual
/// managed-state snapshot, migration runner, and service manager; corec owns only the verified,
/// durable generation pointer transaction. Keeping this boundary explicit prevents the builder
/// from pretending that a pointer-only switch is a healthy deployment.
pub trait ActivationHooks {
    type Snapshot;

    fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>>;
    fn run_migrations(&mut self, generation: Uuid) -> Result<()>;
    fn restart(&mut self, generation: Option<Uuid>) -> Result<()>;
    fn health_check(&mut self, generation: Uuid) -> Result<()>;
    /// Verify that the recovered daemon is actually serving before activation reports rollback.
    /// A fallback package has no generation UUID; platform hooks may still override this method
    /// to health-check it directly.
    fn recovery_health_check(&mut self, generation: Option<Uuid>) -> Result<()> {
        if let Some(generation) = generation {
            self.health_check(generation)?;
        }
        Ok(())
    }
    fn restore_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()>;
    /// Release a snapshot that is no longer required after a healthy activation. Implementations
    /// may retain it when cleanup fails, but must never discard it before the health gate.
    fn commit_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()>;
}

fn remove_pointer(root: &Path, name: &str) -> Result<()> {
    let path = pointer(root, name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("generation pointer {name} must not be a symbolic link")
        }
        Ok(_) => {
            fs::remove_file(path)?;
            sync_directory(root)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn restore_pointers(root: &Path, current: Option<Uuid>, previous: Option<Uuid>) -> Result<()> {
    match current {
        Some(id) => write_pointer(root, "current", id)?,
        None => remove_pointer(root, "current")?,
    }
    match previous {
        Some(id) => write_pointer(root, "previous", id)?,
        None => remove_pointer(root, "previous")?,
    }
    Ok(())
}

/// Activate only after the generation has been verified, migrations have succeeded, and the
/// replacement service answers its health check. Any post-snapshot failure restores pointers,
/// restores managed state where supported, and restarts the previous generation.
pub fn activate_transactionally<H: ActivationHooks>(
    root: &Path,
    id: Uuid,
    hooks: &mut H,
) -> Result<()> {
    ensure_private_generation_root(root)?;
    let trusted = stored_trusted_key(root)?;
    verify_installed_generation(root, id, &trusted)?;

    let old_current = read_pointer(root, "current")?;
    let old_previous = read_pointer(root, "previous")?;
    for pointed_generation in old_current.into_iter().chain(old_previous) {
        verify_installed_generation(root, pointed_generation, &trusted)?;
    }
    let snapshot = match hooks.snapshot(old_current) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            // Snapshot hooks are allowed to stop the service first so SQLite/WAL state is
            // coherent. A failure at that point must not leave the existing generation down.
            match hooks.restart(old_current) {
                Ok(()) => return Err(error.context("could not create activation snapshot")),
                Err(restart_error) => {
                    return Err(error.context(format!(
                        "could not create activation snapshot; could not restart existing generation: {restart_error:#}"
                    )));
                }
            }
        }
    };

    let result = (|| -> Result<()> {
        // A migration mutates the managed state, so it belongs inside the transaction. Keeping
        // it here ensures a failed migration takes the same snapshot-restoration path as a
        // failed restart or health check.
        hooks.run_migrations(id)?;
        if let Some(current) = old_current {
            write_pointer(root, "previous", current)?;
        } else {
            remove_pointer(root, "previous")?;
        }
        write_pointer(root, "current", id)?;
        hooks.restart(Some(id))?;
        hooks.health_check(id)
    })();
    if result.is_ok() {
        if let Some(snapshot) = snapshot
            && let Err(error) = hooks.commit_snapshot(snapshot)
        {
            eprintln!(
                "warning: generation activated but its completed snapshot could not be pruned: {error:#}"
            );
        }
        return Ok(());
    }

    let activation_error = result.expect_err("success returned early");
    let rollback = (|| -> Result<()> {
        restore_pointers(root, old_current, old_previous)?;
        if let Some(snapshot) = snapshot {
            hooks.restore_snapshot(snapshot)?;
        }
        hooks.restart(old_current)?;
        hooks.recovery_health_check(old_current)
    })();
    match rollback {
        Ok(()) => Err(activation_error.context("generation activation failed and was rolled back")),
        Err(rollback_error) => Err(activation_error.context(format!(
            "generation activation failed; rollback also failed: {rollback_error:#}"
        ))),
    }
}

fn migration_documents(generation_dir: &Path) -> Result<Vec<StateMigration>> {
    let directory = generation_dir.join("migrations");
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("generation migrations must be a regular directory")
    }

    let mut paths = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    let mut ids = std::collections::BTreeSet::new();
    let mut migrations = Vec::with_capacity(paths.len());
    for path in paths {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("generation migration must be a regular file")
        }
        let migration: StateMigration = serde_json::from_slice(&fs::read(&path)?)
            .with_context(|| format!("parse migration {}", path.display()))?;
        validate_state_migration(&migration)?;
        if !ids.insert(migration.id.clone()) {
            bail!(
                "generation declares duplicate migration id {}",
                migration.id
            )
        }
        migrations.push(migration);
    }
    Ok(migrations)
}

fn run_state_migrations(
    state: &StateStore,
    generation: Uuid,
    migrations: &[StateMigration],
) -> Result<()> {
    state.transaction(|transaction| {
        for migration in migrations {
            let recorded: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (MIGRATION_NAMESPACE, migration.id.as_str()),
                    |row| row.get(0),
                )
                .optional()?;
            if recorded.is_some() {
                continue;
            }
            for operation in &migration.operations {
                match operation {
                    StateMigrationOperation::SetIfAbsent {
                        namespace,
                        key,
                        value,
                    } => {
                        transaction.execute(
                            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) \
                             ON CONFLICT(namespace,key) DO NOTHING",
                            (namespace, key, value),
                        )?;
                    }
                    StateMigrationOperation::Delete { namespace, key } => {
                        transaction.execute(
                            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                            (namespace, key),
                        )?;
                    }
                    StateMigrationOperation::Rename {
                        from_namespace,
                        from_key,
                        to_namespace,
                        to_key,
                    } => {
                        let value: Option<String> = transaction
                            .query_row(
                                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                                (from_namespace, from_key),
                                |row| row.get(0),
                            )
                            .optional()?;
                        let value = value.context("migration rename source is absent")?;
                        let destination_exists: Option<i64> = transaction
                            .query_row(
                                "SELECT 1 FROM kv WHERE namespace=?1 AND key=?2",
                                (to_namespace, to_key),
                                |row| row.get(0),
                            )
                            .optional()?;
                        if destination_exists.is_some() {
                            bail!("migration rename destination already exists")
                        }
                        transaction.execute(
                            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                            (to_namespace, to_key, value),
                        )?;
                        transaction.execute(
                            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                            (from_namespace, from_key),
                        )?;
                    }
                }
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    MIGRATION_NAMESPACE,
                    migration.id.as_str(),
                    generation.to_string(),
                ),
            )?;
        }
        Ok(())
    })
}

/// Linux deployment hooks. The command deliberately has no arbitrary command or URL execution
/// surface: only HomeKhelper's service unit and a loopback health endpoint are accepted.
struct SystemdActivationHooks {
    generation_root: PathBuf,
    state_subvolume: PathBuf,
    state_db: PathBuf,
    snapshots: BtrfsSnapshotFs,
    unit: String,
    health_url: Url,
    recovery_health_url: Url,
}

struct HealthEndpointConfig {
    candidate: String,
    recovery: String,
}

/// Generation health probes must never be redirected to an arbitrary host. Both the candidate
/// and recovery probes use this exact boundary; they may differ only in the loopback port so a
/// deliberately failed candidate probe cannot mask a successful rollback.
fn loopback_health_url(value: &str) -> Result<Url> {
    let health_url = Url::parse(value).context("invalid health URL")?;
    let loopback_host = match health_url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(_)) | None => false,
    };
    if health_url.scheme() != "http"
        || !loopback_host
        || health_url.path() != "/api/v1/health"
        || health_url.query().is_some()
        || health_url.fragment().is_some()
        || health_url.username() != ""
        || health_url.password().is_some()
    {
        bail!("generation health URL must be a plain loopback /api/v1/health HTTP URL")
    }
    Ok(health_url)
}

impl SystemdActivationHooks {
    #[cfg(target_os = "linux")]
    fn new(
        generation_root: PathBuf,
        state_subvolume: PathBuf,
        state_db: Option<PathBuf>,
        managed_parent: PathBuf,
        snapshot_dir: PathBuf,
        unit: String,
        health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        if unit != "homekhelperd.service" {
            bail!("only homekhelperd.service may be controlled by corec")
        }
        let health_url = loopback_health_url(&health_endpoints.candidate)?;
        let recovery_health_url = loopback_health_url(&health_endpoints.recovery)?;
        Ok(Self {
            generation_root,
            state_db: state_db.unwrap_or_else(|| state_subvolume.join("homekhelper.db")),
            state_subvolume,
            snapshots: BtrfsSnapshotFs::new(managed_parent, snapshot_dir)?,
            unit,
            health_url,
            recovery_health_url,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn new(
        _generation_root: PathBuf,
        _state_subvolume: PathBuf,
        _state_db: Option<PathBuf>,
        _managed_parent: PathBuf,
        _snapshot_dir: PathBuf,
        _unit: String,
        _health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        bail!("systemd generation activation is only available on Linux")
    }

    fn systemctl(&self, action: &str) -> Result<()> {
        if !matches!(action, "start" | "stop" | "restart") {
            bail!("invalid fixed systemd action")
        }
        let output = ProcessCommand::new("systemctl")
            .args([action, self.unit.as_str()])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
            .context("execute systemctl")?;
        if !output.status.success() {
            bail!(
                "systemctl {action} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
        }
        Ok(())
    }

    fn snapshot_name(generation: Option<Uuid>) -> String {
        let prefix = generation
            .map(|id| format!("before-generation-{id}"))
            .unwrap_or_else(|| "before-first-generation".into());
        format!("{prefix}-{}", Uuid::new_v4())
    }

    fn health_once(&self, health_url: &Url) -> Result<()> {
        let host = health_url.host_str().context("health URL host")?;
        let port = health_url
            .port_or_known_default()
            .context("health URL port")?;
        let address = (host, port)
            .to_socket_addrs()?
            .find(|address| address.ip().is_loopback())
            .context("health URL did not resolve to loopback")?;
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(
            format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                health_url.path(),
                host
            )
            .as_bytes(),
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        if !response.starts_with("HTTP/1.1 200 ") && !response.starts_with("HTTP/1.0 200 ") {
            bail!("generation health endpoint did not return HTTP 200")
        }
        Ok(())
    }

    fn wait_for_health(&self, health_url: &Url) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut last_error = None;
        while std::time::Instant::now() < deadline {
            match self.health_once(health_url) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("health check timed out")))
    }
}

impl ActivationHooks for SystemdActivationHooks {
    type Snapshot = Snapshot;

    fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
        self.systemctl("stop")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime
            .block_on(
                self.snapshots
                    .create(&self.state_subvolume, &Self::snapshot_name(current)),
            )
            .map(Some)
    }

    fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
        let migrations = migration_documents(&self.generation_root.join(generation.to_string()))?;
        if migrations.is_empty() {
            return Ok(());
        }
        let state = StateStore::open(&self.state_db)
            .context("open managed state for declarative generation migration")?;
        run_state_migrations(&state, generation, &migrations)?;
        drop(state);
        // Activation is root-owned but the running daemon is not. SQLite can be first created
        // by a declarative migration, so restore the managed subvolume owner's access before
        // systemd starts the selected generation.
        for path in [
            self.state_db.clone(),
            PathBuf::from(format!("{}-wal", self.state_db.display())),
            PathBuf::from(format!("{}-shm", self.state_db.display())),
        ] {
            if path.exists() {
                let output = ProcessCommand::new("chown")
                    .arg("--reference")
                    .arg(&self.state_subvolume)
                    .arg(&path)
                    .output()
                    .context("restore managed state ownership after migration")?;
                if !output.status.success() {
                    bail!(
                        "could not restore managed state ownership: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )
                }
            }
        }
        Ok(())
    }

    fn restart(&mut self, _: Option<Uuid>) -> Result<()> {
        self.systemctl("start")
    }

    fn health_check(&mut self, _: Uuid) -> Result<()> {
        self.wait_for_health(&self.health_url)
    }

    fn recovery_health_check(&mut self, _: Option<Uuid>) -> Result<()> {
        self.wait_for_health(&self.recovery_health_url)
    }

    fn restore_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
        // The replacement daemon may have passed `systemctl start` but failed the health gate.
        // Its SQLite handles must be closed before the Btrfs subvolume is atomically replaced;
        // otherwise a still-running process could write into an unlinked former subvolume.
        self.systemctl("stop")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(self.snapshots.restore(&self.state_subvolume, &snapshot))?;
        runtime.block_on(self.snapshots.delete(&self.state_subvolume, &snapshot))
    }

    fn commit_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(self.snapshots.delete(&self.state_subvolume, &snapshot))
    }
}

/// macOS deployment hooks.  APFS volume snapshots are intentionally not used here: the public
/// command-line surface cannot create a snapshot scoped to just HomeKhelper state.  A private,
/// byte-for-byte SQLite backup still gives generation migrations an atomic rollback boundary.
struct LaunchdActivationHooks {
    generation_root: PathBuf,
    state_db: PathBuf,
    state_directory: PathBuf,
    label: String,
    plist: PathBuf,
    runtime_link: PathBuf,
    health_url: Url,
    recovery_health_url: Url,
    working_state: Option<StateBackup>,
}

struct StateBackup {
    directory: PathBuf,
    state_directory: fs::File,
    files: Vec<BackedUpStateFile>,
}

struct BackedUpStateFile {
    name: std::ffi::OsString,
    uid: u32,
    gid: u32,
    mode: u32,
}

#[cfg(unix)]
fn open_state_entry(
    directory: &fs::File,
    name: &std::ffi::OsStr,
    create: bool,
) -> Result<fs::File> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    let name = std::ffi::CString::new(name.as_bytes())?;
    let flags = if create {
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL
    } else {
        libc::O_RDONLY | libc::O_NONBLOCK
    };
    // SAFETY: the borrowed directory descriptor remains live and name is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a new descriptor and this File becomes its sole owner.
    let file = unsafe { fs::File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() {
        bail!("managed state entry must be a regular file");
    }
    Ok(file)
}

#[cfg(unix)]
fn open_state_directory(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}

#[cfg(unix)]
fn backup_state(
    state_directory: &Path,
    state_db: &Path,
    backup_parent: &Path,
) -> Result<StateBackup> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if state_db.parent() != Some(state_directory) {
        bail!("state database must be a direct child of the managed state directory");
    }
    let state = open_state_directory(state_directory)?;
    let parent = fs::symlink_metadata(backup_parent)?;
    // SAFETY: geteuid has no pointer arguments or memory preconditions.
    let caller_uid = unsafe { libc::geteuid() };
    if !parent.is_dir()
        || parent.file_type().is_symlink()
        || parent.mode() & 0o022 != 0
        || parent.uid() != caller_uid
    {
        bail!("backup parent must be a protected directory");
    }
    let directory = backup_parent.join(format!(".state-backup-{}", Uuid::new_v4()));
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let backup = open_state_directory(&directory)?;
    let mut files = Vec::new();
    let result = (|| -> Result<()> {
        for path in state_file_paths(state_db) {
            let name = path.file_name().context("state file name")?;
            let mut source = match open_state_entry(&state, name, false) {
                Ok(file) => file,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let metadata = source.metadata()?;
            if metadata.nlink() != 1 {
                bail!("managed state files must not have hard links");
            }
            let mut destination = open_state_entry(&backup, name, true)?;
            std::io::copy(&mut source, &mut destination)?;
            destination.sync_all()?;
            files.push(BackedUpStateFile {
                name: name.to_owned(),
                uid: metadata.uid(),
                gid: metadata.gid(),
                mode: metadata.mode() & 0o777,
            });
        }
        backup.sync_all()?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&directory);
        return Err(error);
    }
    Ok(StateBackup {
        directory,
        state_directory: state,
        files,
    })
}

fn state_file_paths(state_db: &Path) -> [PathBuf; 3] {
    [
        state_db.to_owned(),
        PathBuf::from(format!("{}-wal", state_db.display())),
        PathBuf::from(format!("{}-shm", state_db.display())),
    ]
}

#[cfg(unix)]
fn restore_state(snapshot: &StateBackup, state_db: &Path) -> Result<()> {
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
    let backup = open_state_directory(&snapshot.directory)?;
    // Clear every SQLite sidecar, including those created only by the failed generation.
    for path in state_file_paths(state_db) {
        let name = std::ffi::CString::new(path.file_name().context("state file name")?.as_bytes())?;
        // SAFETY: the pinned directory descriptor is live; unlinkat never follows the entry.
        if unsafe { libc::unlinkat(snapshot.state_directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
    }
    for file in &snapshot.files {
        let mut source = open_state_entry(&backup, &file.name, false)?;
        let mut destination = open_state_entry(&snapshot.state_directory, &file.name, true)?;
        std::io::copy(&mut source, &mut destination)?;
        // SAFETY: destination owns its live descriptor; UID/GID/mode came from the original fd.
        if unsafe { libc::fchown(destination.as_raw_fd(), file.uid, file.gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: same live descriptor; restoring only ordinary permission bits.
        if unsafe { libc::fchmod(destination.as_raw_fd(), file.mode as libc::mode_t) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        destination.sync_all()?;
    }
    snapshot.state_directory.sync_all()?;
    Ok(())
}

impl LaunchdActivationHooks {
    #[cfg(target_os = "macos")]
    fn new(
        generation_root: PathBuf,
        state_db: PathBuf,
        state_directory: PathBuf,
        label: String,
        plist: PathBuf,
        health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        validate_launchd_activation_config(&label, &plist, &health_endpoints.candidate)?;
        let recovery_health_url = loopback_health_url(&health_endpoints.recovery)?;
        let state_directory = fs::canonicalize(state_directory)
            .context("canonicalize managed launchd state directory")?;
        if !state_db.starts_with(&state_directory) {
            bail!("launchd state database must be inside the managed state directory")
        }
        Ok(Self {
            generation_root,
            state_db,
            state_directory,
            auth_token_file,
            bootstrap_base_generation_id,
            label,
            plist,
            runtime_link: PathBuf::from("/Library/Application Support/HomeKhelper/current-daemon"),
            health_url: loopback_health_url(&health_endpoints.candidate)?,
            recovery_health_url,
            working_state: None,
        })
    }

    #[cfg(not(target_os = "macos"))]
    fn new(
        _generation_root: PathBuf,
        _state_db: PathBuf,
        _state_directory: PathBuf,
        _label: String,
        _plist: PathBuf,
        _health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        bail!("launchd generation activation is only available on macOS")
    }

    fn launchctl(&self, arguments: &[&str], required: bool) -> Result<()> {
        let output = ProcessCommand::new("/bin/launchctl")
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .output()
            .context("execute launchctl")?;
        if required && !output.status.success() {
            bail!(
                "launchctl {} failed: {}",
                arguments.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )
        }
        Ok(())
    }

    fn service_target(&self) -> String {
        format!("system/{}", self.label)
    }

    fn stop_service(&self, required: bool) -> Result<()> {
        let target = self.service_target();
        self.launchctl(&["bootout", &target], required)?;
        self.wait_for_service_exit()
    }

    /// `launchctl bootout` acknowledges the request before the former daemon has
    /// necessarily released its TCP listener.  Starting the recovered generation
    /// immediately can therefore make it lose the bind race and leave launchd to
    /// retry only after this activation command has already returned.
    fn wait_for_service_exit(&self) -> Result<()> {
        let target = self.service_target();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let output = ProcessCommand::new("/bin/launchctl")
                .args(["print", &target])
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .output()
                .context("inspect launchd service during stop")?;
            if !output.status.success() {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                bail!("launchd service did not exit after bootout")
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn resolve_generation(&self, generation: Option<Uuid>) -> Result<()> {
        // Invoke the fixed root-owned one-shot resolver synchronously. launchd may
        // throttle repeated kickstarts, leaving a stale link during rollback.
        let status = ProcessCommand::new("/usr/local/libexec/homekhelper-generation-resolver")
            .env_clear()
            .arg("--generation-root")
            .arg(&self.generation_root)
            .arg("--runtime-link")
            .arg(&self.runtime_link)
            .arg("--fallback-daemon")
            .arg("/usr/local/libexec/homekhelperd")
            .status()
            .context("execute fixed generation resolver")?;
        if !status.success() {
            bail!("generation resolver verification failed");
        }
        let expected = generation.map_or_else(
            || PathBuf::from("/usr/local/libexec/homekhelperd"),
            |id| {
                self.generation_root
                    .join(id.to_string())
                    .join("bin/homekhelperd")
            },
        );
        if fs::read_link(&self.runtime_link)? == expected {
            return Ok(());
        }
        bail!("launchd generation resolver did not select the expected daemon")
    }

    fn start_service(&self, generation: Option<Uuid>) -> Result<()> {
        self.resolve_generation(generation)?;
        // A completed `bootout` makes this deterministic; bootstrap only accepts the reviewed
        // system plist and never receives a caller-provided service path.
        self.stop_service(false)?;
        self.launchctl(
            &[
                "bootstrap",
                "system",
                self.plist.to_str().context("launchd plist")?,
            ],
            true,
        )?;
        // `bootstrap` validates and registers the reviewed plist, but a rapid
        // rollback can leave its RunAtLoad launch deferred. This fixed kickstart
        // targets only HomeKhelper's reviewed label and makes every generation
        // switch wait for an actual newly spawned daemon.
        let target = self.service_target();
        self.launchctl(&["kickstart", "-k", &target], true)?;
        Ok(())
    }

    fn health_once(&self, health_url: &Url) -> Result<()> {
        let host = health_url.host_str().context("health URL host")?;
        let port = health_url
            .port_or_known_default()
            .context("health URL port")?;
        let address = (host, port)
            .to_socket_addrs()?
            .find(|address| address.ip().is_loopback())
            .context("health URL did not resolve to loopback")?;
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(
            format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                health_url.path(),
                host
            )
            .as_bytes(),
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        if !response.starts_with("HTTP/1.1 200 ") && !response.starts_with("HTTP/1.0 200 ") {
            bail!("generation health endpoint did not return HTTP 200")
        }
        Ok(())
    }

    fn wait_for_health(&self, health_url: &Url) -> Result<()> {
        // `bootstrap system` returns once launchd has accepted the plist, not once the daemon
        // has bound its listener. Keep activation bounded, but give both candidate and recovery
        // services a realistic window to become observable.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut last_error = None;
        while std::time::Instant::now() < deadline {
            match self.health_once(health_url) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("health check timed out")))
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn validate_launchd_activation_config(label: &str, plist: &Path, health_url: &str) -> Result<()> {
    if label != "org.homekhelper.daemon" {
        bail!("only org.homekhelper.daemon may be controlled by corec")
    }
    if plist != Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist") {
        bail!("launchd generation activation plist is fixed")
    }
    loopback_health_url(health_url)?;
    Ok(())
}

impl ActivationHooks for LaunchdActivationHooks {
    type Snapshot = StateBackup;

    fn snapshot(&mut self, _: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
        self.stop_service(true)?;
        #[cfg(unix)]
        {
            let snapshot =
                backup_state(&self.state_directory, &self.state_db, &self.generation_root)?;
            match backup_state(&self.state_directory, &self.state_db, &self.generation_root) {
                Ok(working) => self.working_state = Some(working),
                Err(error) => {
                    let _ = fs::remove_dir_all(snapshot.directory);
                    return Err(error);
                }
            }
            Ok(Some(snapshot))
        }
        #[cfg(not(unix))]
        bail!("launchd state backup requires Unix")
    }

    fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
        let migrations = migration_documents(&self.generation_root.join(generation.to_string()))?;
        if migrations.is_empty() {
            return Ok(());
        }
        let working = self
            .working_state
            .as_mut()
            .context("activation state backup missing")?;
        let working_db = working
            .directory
            .join(self.state_db.file_name().context("state file name")?);
        let state = StateStore::open(&working_db)
            .context("open managed state for declarative generation migration")?;
        run_state_migrations(&state, generation, &migrations)?;
        drop(state);
        let database = working
            .files
            .iter()
            .find(|file| file.name == self.state_db.file_name().unwrap())
            .context("managed database backup missing")?;
        let (uid, gid, mode) = (database.uid, database.gid, database.mode);
        working.files.clear();
        for path in state_file_paths(&working_db) {
            if path.try_exists()? {
                working.files.push(BackedUpStateFile {
                    name: path.file_name().context("state file name")?.to_owned(),
                    uid,
                    gid,
                    mode,
                });
            }
        }
        #[cfg(unix)]
        restore_state(working, &self.state_db)?;
        Ok(())
    }

    fn restart(&mut self, generation: Option<Uuid>) -> Result<()> {
        self.start_service(generation)
    }

    fn health_check(&mut self, _: Uuid) -> Result<()> {
        self.wait_for_health(&self.health_url)
    }

    fn recovery_health_check(&mut self, _: Option<Uuid>) -> Result<()> {
        if self.wait_for_health(&self.recovery_health_url).is_ok() {
            return Ok(());
        }

        // Some launchd versions defer a RunAtLoad restart after a rapid
        // bootout/bootstrap rollback. The recovered daemon is already selected
        // by the fixed resolver and its state has been restored at this point, so
        // a fixed kickstart is safe and makes the recovery outcome deterministic.
        let target = self.service_target();
        self.launchctl(&["kickstart", "-k", &target], true)?;
        self.wait_for_health(&self.recovery_health_url)
    }

    fn restore_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
        self.stop_service(false)?;
        if let Some(working) = self.working_state.take() {
            fs::remove_dir_all(working.directory)?;
        }
        #[cfg(unix)]
        restore_state(&snapshot, &self.state_db)?;
        #[cfg(not(unix))]
        bail!("launchd state restore requires Unix");
        fs::remove_dir_all(snapshot.directory).context("remove restored launchd state backup")
    }

    fn commit_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
        if let Some(working) = self.working_state.take() {
            fs::remove_dir_all(working.directory)?;
        }
        fs::remove_dir_all(snapshot.directory).context("remove completed launchd state backup")
    }
}

fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let destination = dst.join(entry.file_name());
        if file_type.is_symlink() {
            bail!(
                "generation payloads cannot contain symlinks: {}",
                entry.path().display()
            )
        }
        if file_type.is_dir() {
            copy_dir(&entry.path(), &destination)?;
        } else if file_type.is_file() {
            copy_regular_payload(&entry.path(), &destination)?;
        } else {
            bail!(
                "generation payload is not a regular file: {}",
                entry.path().display()
            )
        }
    }
    Ok(())
}

/// Stream bytes into a new inode instead of copying ownership or ACL metadata.
/// macOS copyfile otherwise preserves a builder account's ability to modify a
/// copied generation even after an installer clears its write permission bits.
fn copy_regular_payload(source: &Path, destination: &Path) -> Result<()> {
    let mut source_options = fs::OpenOptions::new();
    source_options.read(true);
    let mut destination_options = fs::OpenOptions::new();
    destination_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        source_options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        destination_options
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600);
    }
    let mut input = source_options.open(source)?;
    let metadata = input.metadata()?;
    if !metadata.is_file() {
        bail!("generation source must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            bail!("generation source must not have hard links");
        }
    }
    let mut output = destination_options.open(destination)?;
    std::io::copy(&mut input, &mut output)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        output.set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o777))?;
    }
    output.sync_all()?;
    Ok(())
}

/// Generation payloads are installed read-only. The generation root is separately private, but
/// clearing write bits prevents a daemon account from silently mutating a selected artifact when
/// the installation command was run under a more permissive umask.
fn harden_generation_payload(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        bail!(
            "generation payloads cannot contain symlinks: {}",
            path.display()
        )
    }
    #[cfg(unix)]
    {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        let entry = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        // SAFETY: entry owns its live descriptor; geteuid/getegid take no arguments.
        // macOS copyfile may preserve source ownership, allowing that account to
        // chmod a supposedly immutable payload unless installation takes ownership.
        if unsafe { libc::fchown(entry.as_raw_fd(), libc::geteuid(), libc::getegid()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            harden_generation_payload(&entry?.path())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o555))?;
            // Persist both the children and the final read-only mode before the
            // staging directory can be renamed into the live generation root.
            // Syncing only the generation root after rename does not make nested
            // directory entries durable across a sudden power loss.
            sync_directory(path)?;
        }
    } else if metadata.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let executable = metadata.permissions().mode() & 0o111 != 0;
            let mode = if executable { 0o555 } else { 0o444 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
            // The mode change is part of the immutable-generation boundary and
            // must reach stable storage before activation can point at the file.
            fs::File::open(path)?.sync_all()?;
        }
    } else {
        bail!(
            "generation payload is not a regular file: {}",
            path.display()
        )
    }
    Ok(())
}

/// Assemble the daemon, web shell, and explicitly declared external plugin payloads. A signed
/// generation must never represent an arbitrary caller-prepared directory by accident.
fn assemble_generation(
    output: &Path,
    daemon: Option<&Path>,
    plugins: &[PathBuf],
    migrations: &[PathBuf],
) -> Result<()> {
    assemble_generation_from(
        daemon.unwrap_or_else(|| Path::new("target/release/homekhelperd")),
        Path::new("web"),
        output,
        plugins,
        migrations,
    )
}

fn assemble_generation_from(
    daemon: &Path,
    web_assets: &Path,
    output: &Path,
    plugins: &[PathBuf],
    migrations: &[PathBuf],
) -> Result<()> {
    if output.exists() && fs::read_dir(output)?.next().transpose()?.is_some() {
        bail!(
            "generation output {} must be empty to prevent stale payloads",
            output.display()
        )
    }
    let daemon_metadata = fs::symlink_metadata(daemon)
        .with_context(|| format!("inspect release daemon {}", daemon.display()))?;
    if !daemon_metadata.is_file() || daemon_metadata.file_type().is_symlink() {
        bail!("release daemon must be a regular file; run cargo build --release -p homekhelperd")
    }
    let web_metadata = fs::symlink_metadata(web_assets)
        .with_context(|| format!("inspect web assets {}", web_assets.display()))?;
    if !web_metadata.is_dir() || web_metadata.file_type().is_symlink() {
        bail!("web assets must be a regular directory")
    }
    fs::create_dir_all(output)?;
    let bin = output.join("bin");
    fs::create_dir(&bin)?;
    fs::copy(daemon, bin.join("homekhelperd"))?;
    copy_dir(web_assets, &output.join("web"))?;

    let plugin_dir = output.join("plugins");
    let payload_dir = plugin_dir.join("payloads");
    let mut sources = Vec::with_capacity(plugins.len());
    let mut ids = std::collections::BTreeSet::new();
    for source_path in plugins {
        let source: ExternalPluginSource = serde_json::from_slice(&fs::read(source_path)?)?;
        if source.format_version != 1 || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION {
            bail!("unsupported external plugin manifest format")
        }
        validate_plugin_id(&source.id)?;
        if !ids.insert(source.id.clone()) {
            bail!("external plugin {} was provided more than once", source.id)
        }
        if source.name.is_empty() || source.name.len() > 128 || source.version.len() > 64 {
            bail!("external plugin name or version is invalid")
        }
        validate_plugin_package_version(&source.version)
            .context("external plugin package version is invalid")?;
        match source.kind {
            ExternalPluginKind::Native => {
                if source.export.is_some()
                    || source.invocation_abi_version.is_some()
                    || source.input_schema.is_some()
                    || !source.capabilities.is_empty()
                    || source.fuel.is_some()
                    || source.max_memory_bytes.is_some()
                {
                    bail!("native plugin manifests cannot declare WASM fields")
                }
            }
            ExternalPluginKind::Wasm => {
                let export = source.export.as_deref().unwrap_or_default();
                if export.is_empty() || export.len() > 128 {
                    bail!("WASM plugin manifest requires a bounded export name")
                }
                if source.fuel == Some(0) || source.max_memory_bytes == Some(0) {
                    bail!("WASM plugin limits must be positive")
                }
                if source
                    .invocation_abi_version
                    .is_some_and(|version| !matches!(version, 1..=3))
                {
                    bail!("WASM invocation ABI version is unsupported")
                }
                if let Some(schema) = &source.input_schema {
                    if !matches!(source.invocation_abi_version, Some(2 | 3)) {
                        bail!("WASM input schemas require invocation ABI v2 or v3")
                    }
                    homekhelper_plugin_api::validate_operation_input_schema(schema)
                        .context("invalid WASM operation input schema")?;
                }
            }
        }
        sources.push((source_path.clone(), source));
    }
    let order = resolve_external_plugin_dependencies(&sources)?;
    for index in order {
        let (source_path, source) = &sources[index];
        let payload = safe_plugin_payload(source_path, &source.payload)?;
        validate_wasm_payload_abi(source, &payload)?;
        fs::create_dir_all(&payload_dir)?;
        let extension = payload
            .extension()
            .and_then(|extension| extension.to_str())
            .filter(|extension| !extension.is_empty())
            .unwrap_or("bin");
        let payload_name = format!("{}.{}", source.id, extension);
        let bundled_payload = payload_dir.join(&payload_name);
        fs::copy(payload, &bundled_payload)?;
        let bundled = ExternalPluginSource {
            payload: PathBuf::from(format!("plugins/payloads/{payload_name}")),
            ..source.clone()
        };
        write_atomic(
            &plugin_dir.join(format!("{}.json", bundled.id)),
            &serde_json::to_vec_pretty(&bundled)?,
        )?;
    }
    if !migrations.is_empty() {
        let migration_dir = output.join("migrations");
        fs::create_dir(&migration_dir)?;
        let mut ids = std::collections::BTreeSet::new();
        for source in migrations {
            safe_migration_source(source)?;
            let migration: StateMigration = serde_json::from_slice(&fs::read(source)?)?;
            if !ids.insert(migration.id) {
                bail!("a migration id was provided more than once")
            }
            let name = source
                .file_name()
                .context("migration source has no filename")?;
            let destination = migration_dir.join(name);
            if destination.exists() {
                bail!("migration filenames must be unique")
            }
            fs::copy(source, destination)?;
        }
    }
    Ok(())
}

fn resolve_external_plugin_dependencies(
    sources: &[(PathBuf, ExternalPluginSource)],
) -> Result<Vec<usize>> {
    let mut by_id = BTreeMap::new();
    for (index, (_, source)) in sources.iter().enumerate() {
        if by_id.insert(source.id.as_str(), index).is_some() {
            bail!(
                "generation contains duplicate external plugin id {}",
                source.id
            )
        }
    }
    let mut marks = vec![0_u8; sources.len()];
    let mut order = Vec::with_capacity(sources.len());

    fn visit(
        index: usize,
        sources: &[(PathBuf, ExternalPluginSource)],
        by_id: &BTreeMap<&str, usize>,
        marks: &mut [u8],
        order: &mut Vec<usize>,
    ) -> Result<()> {
        match marks[index] {
            2 => return Ok(()),
            1 => bail!(
                "external plugin dependency cycle includes {}",
                sources[index].1.id
            ),
            _ => {}
        }
        marks[index] = 1;
        let source = &sources[index].1;
        for (dependency, requirement) in &source.dependencies {
            validate_plugin_id(dependency).context("external plugin dependency id is invalid")?;
            if dependency == &source.id {
                bail!("external plugin {} cannot depend on itself", source.id)
            }
            let requirement = semver::VersionReq::parse(requirement)
                .with_context(|| format!("invalid version requirement for {dependency}"))?;
            let dependency_index = *by_id.get(dependency.as_str()).with_context(|| {
                format!(
                    "external plugin {} requires missing plugin {dependency}",
                    source.id
                )
            })?;
            let dependency_version =
                semver::Version::parse(&sources[dependency_index].1.version)
                    .context("external plugin dependency has an invalid version")?;
            if !requirement.matches(&dependency_version) {
                bail!(
                    "external plugin {} requires {dependency} {requirement}, but generation provides {dependency_version}",
                    source.id
                )
            }
            visit(dependency_index, sources, by_id, marks, order)?;
        }
        marks[index] = 2;
        order.push(index);
        Ok(())
    }

    // Root visitation order is independent of the manifest's array order. Dependencies already
    // use BTreeMap key order, so the resulting topological order is reproducible for identical
    // plugin sets even when a registry or caller serializes them differently.
    let mut roots = (0..sources.len()).collect::<Vec<_>>();
    roots.sort_by(|left, right| sources[*left].1.id.cmp(&sources[*right].1.id));
    for index in roots {
        visit(index, sources, &by_id, &mut marks, &mut order)?;
    }
    Ok(order)
}

fn install_generation(root: &Path, generation: &Path, trusted: &VerifyingKey) -> Result<Uuid> {
    let manifest = verify_generation(generation, trusted)?;
    verify_platform_compatibility(&manifest)?;
    ensure_private_generation_root(root)?;
    let trust_path = trusted_key_path(root);
    if trust_path.exists() && stored_trusted_key(root)?.as_bytes() != trusted.as_bytes() {
        bail!("generation root already has a different trusted public key")
    }
    let destination = root.join(manifest.unsigned.id.to_string());
    if destination.exists() {
        let metadata =
            fs::symlink_metadata(&destination).context("inspect already installed generation")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("already installed generation is not a real directory")
        }
        // A crash after the immutable directory rename but before the trust anchor was written
        // leaves a valid artifact that older corec versions could never recover. Re-verify and
        // harden it before completing the missing metadata write; never accept an arbitrary
        // pre-existing directory merely because its name is a generation UUID.
        verify_generation(&destination, trusted)?;
        harden_generation_payload(&destination)?;
        verify_generation(&destination, trusted)?;
        persist_trusted_key(root, trusted)?;
        sync_directory(root)?;
        return Ok(manifest.unsigned.id);
    }
    let staging = root.join(format!(".{}.installing", manifest.unsigned.id));
    if staging.exists() {
        let metadata = fs::symlink_metadata(&staging)
            .context("inspect interrupted generation installation staging path")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("generation installation staging path is not a real directory")
        }
        fs::remove_dir_all(&staging)
            .context("remove interrupted generation installation staging path")?;
        sync_directory(root)?;
    }
    let result = (|| -> Result<()> {
        copy_dir(generation, &staging)?;
        verify_generation(&staging, trusted)?;
        harden_generation_payload(&staging)?;
        verify_generation(&staging, trusted)?;
        fs::rename(&staging, &destination)?;
        sync_directory(root)?;
        persist_trusted_key(root, trusted)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    Ok(manifest.unsigned.id)
}

fn deterministic_generation_id(
    version: &str,
    target_os: &str,
    target_arch: &str,
    source_digest: &str,
    payload_sha256: &BTreeMap<String, String>,
    signing_public_key: &str,
) -> Result<Uuid> {
    // UUIDv8 is reserved for application-defined layouts. Hashing an explicit tuple avoids
    // depending on JSON map ordering or filesystem traversal order when producing the ID.
    let identity = serde_json::to_vec(&(
        version,
        target_os,
        target_arch,
        source_digest,
        payload_sha256,
        signing_public_key,
    ))?;
    let digest = Sha256::digest(identity);
    let mut bytes: [u8; 16] = digest[..16]
        .try_into()
        .map_err(|_| anyhow::anyhow!("generation identity digest has an invalid length"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(bytes))
}

fn build(output: &Path, key: &SigningKey, reproducible: bool) -> Result<Uuid> {
    fs::create_dir_all(output)?;
    let payload_sha256 = payload_hashes(output)?;
    require_payloads(&payload_sha256)?;
    let homekhelper_version = env!("CARGO_PKG_VERSION").to_owned();
    let target_os = std::env::consts::OS.to_owned();
    let target_arch = std::env::consts::ARCH.to_owned();
    let source_digest = source_digest()?;
    let signing_public_key = hex(key.verifying_key().as_bytes());
    let id = if reproducible {
        deterministic_generation_id(
            &homekhelper_version,
            &target_os,
            &target_arch,
            &source_digest,
            &payload_sha256,
            &signing_public_key,
        )?
    } else {
        Uuid::new_v4()
    };
    let unsigned = UnsignedGenerationManifest {
        id,
        format_version: GENERATION_FORMAT_VERSION,
        homekhelper_version,
        target_os,
        target_arch,
        source_digest,
        payload_sha256,
        signing_public_key,
    };
    let signature = key.sign(&signed_bytes(&unsigned)?);
    let manifest = GenerationManifest {
        unsigned,
        signature: hex(&signature.to_bytes()),
    };
    write_atomic(
        &output.join("generation.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(manifest.unsigned.id)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::SchemaRust {
            schema,
            manifest,
            output,
        } => {
            let schema = if let Some(schema) = schema {
                let bytes = fs::read(&schema)
                    .with_context(|| format!("read JSON Schema {}", schema.display()))?;
                serde_json::from_slice(&bytes).context("parse JSON Schema")?
            } else {
                let manifest = manifest.context("provide --schema or --manifest")?;
                let bytes = fs::read(&manifest)
                    .with_context(|| format!("read plugin manifest {}", manifest.display()))?;
                let value: serde_json::Value =
                    serde_json::from_slice(&bytes).context("parse plugin manifest")?;
                value
                    .get("input_schema")
                    .cloned()
                    .context("plugin manifest has no input_schema")?
            };
            let generated = schema_bindings::generate_rust_value(&schema)?;
            schema_bindings::write_new_file(&output, generated.as_bytes())?;
            println!("generated Rust plugin input types at {}", output.display());
        }
        Command::WitRust {
            wit,
            record,
            rust_output,
            schema_output,
        } => {
            let source = fs::read_to_string(&wit)
                .with_context(|| format!("read WIT source {}", wit.display()))?;
            let (rust, schema) = wit_bindings::generate_record(&source, &record)?;
            wit_bindings::write_new_pair(&rust_output, rust.as_bytes(), &schema_output, &schema)?;
            println!(
                "generated WIT Rust bindings at {} and JSON Schema at {}",
                rust_output.display(),
                schema_output.display()
            );
        }
        Command::Build {
            output,
            daemon,
            signing_key: key_path,
            plugins,
            migrations,
            reproducible,
        } => {
            assemble_generation(&output, daemon.as_deref(), &plugins, &migrations)?;
            let id = build(&output, &signing_key(&key_path)?, reproducible)?;
            println!("created signed generation {id}")
        }
        Command::RegistryFetch {
            index_url,
            trusted_public_keys,
            plugin,
            version,
            output,
            allow_insecure_loopback,
        } => {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(fetch_registry_package(
                    &index_url,
                    &trusted_public_keys,
                    &plugin,
                    &version,
                    &output,
                    allow_insecure_loopback,
                ))?;
        }
        Command::RegistryFetchClosure {
            index_url,
            trusted_public_keys,
            plugin,
            version,
            output,
            allow_insecure_loopback,
        } => {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(fetch_registry_closure(
                    &index_url,
                    &trusted_public_keys,
                    &plugin,
                    &version,
                    &output,
                    allow_insecure_loopback,
                    None,
                ))?;
        }
        Command::RegistryPublish {
            plugins,
            signing_key: key_path,
            output,
            expires_in_secs,
        } => {
            publish_plugin_registry(&plugins, &signing_key(&key_path)?, &output, expires_in_secs)?;
        }
        Command::BuilderServe {
            bind,
            base_cache,
            state_directory,
            auth_token_file,
            bootstrap_base_generation_id,
            registry_url,
            registry_ca_certificate,
            registry_public_keys,
            generation_signing_key,
            response_signing_key,
        } => {
            builder_server::serve(builder_server::BuilderConfig {
                bind,
                base_cache,
                state_directory,
                auth_token_file,
                bootstrap_base_generation_id,
                registry_url,
                registry_ca_certificate,
                registry_public_keys,
                generation_signing_key,
                response_signing_key,
            })?;
        }
        Command::BuilderKeygen {
            private_key,
            public_key,
        } => {
            generate_builder_keypair(&private_key, &public_key)?;
            println!("created Ed25519 builder key pair");
        }
        Command::BuilderPublicKey {
            private_key,
            output,
        } => {
            write_builder_public_key(&private_key, &output)?;
            println!("created Ed25519 public key");
        }
        Command::BuilderImportBase {
            generation,
            base_cache,
            trusted_public_key,
        } => {
            let trusted = verifying_key(&trusted_public_key)?;
            let generation_id = verify_artifact(&generation, &trusted)?;
            builder_server::import_base(&generation, &base_cache, generation_id, &trusted)?;
            println!("imported verified base generation {generation_id}");
        }
        Command::Inspect { generation } => println!("{}", fs::read_to_string(generation)?),
        Command::Verify {
            generation,
            trusted_public_key,
        } => {
            let id = verify_artifact(&generation, &verifying_key(&trusted_public_key)?)?;
            println!("verified {id}");
        }
        Command::Install {
            generation,
            root,
            trusted_public_key,
        } => {
            let trusted = verifying_key(&trusted_public_key)?;
            let id = install_generation(&root, &generation, &trusted)?;
            println!("installed {id}")
        }
        Command::Activate {
            id,
            root,
            unsafe_pointer_switch,
        } => {
            require_unsafe_pointer_switch(
                unsafe_pointer_switch,
                std::env::var("HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH").as_deref() == Ok("1"),
            )?;
            activate(&root, id)?;
            println!("pointer-switched to {id}")
        }
        Command::ActivateSystemd {
            id,
            root,
            state_subvolume,
            state_db,
            managed_parent,
            snapshot_dir,
            unit,
            health_url,
            recovery_health_url,
        } => {
            #[cfg(unix)]
            // SAFETY: `geteuid` has no pointer arguments or memory safety preconditions.
            if unsafe { libc::geteuid() } != 0 {
                bail!("systemd generation activation must run as root")
            }
            let mut hooks = SystemdActivationHooks::new(
                root.clone(),
                state_subvolume,
                state_db,
                managed_parent,
                snapshot_dir,
                unit,
                HealthEndpointConfig {
                    candidate: health_url,
                    recovery: recovery_health_url,
                },
            )?;
            activate_transactionally(&root, id, &mut hooks)?;
            println!("activated {id} through the systemd generation supervisor")
        }
        Command::ActivateLaunchd {
            id,
            root,
            state_db,
            state_directory,
            label,
            plist,
            health_url,
            recovery_health_url,
        } => {
            #[cfg(unix)]
            // SAFETY: `geteuid` has no pointer arguments or memory safety preconditions.
            if unsafe { libc::geteuid() } != 0 {
                bail!("launchd generation activation must run as root")
            }
            let mut hooks = LaunchdActivationHooks::new(
                root.clone(),
                state_db,
                state_directory,
                label,
                plist,
                HealthEndpointConfig {
                    candidate: health_url,
                    recovery: recovery_health_url,
                },
            )?;
            activate_transactionally(&root, id, &mut hooks)?;
            println!("activated {id} through the launchd generation supervisor")
        }
        Command::Rollback {
            root,
            unsafe_pointer_switch,
        } => {
            require_unsafe_pointer_switch(
                unsafe_pointer_switch,
                std::env::var("HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH").as_deref() == Ok("1"),
            )?;
            let previous = read_pointer(&root, "previous")?.context("no previous generation")?;
            activate(&root, previous)?;
            println!("pointer-switched back to {previous}")
        }
        Command::List { root } => {
            println!("current: {:?}", read_pointer(&root, "current")?);
            println!("previous: {:?}", read_pointer(&root, "previous")?);
            if root.exists() {
                for entry in fs::read_dir(root)? {
                    let entry = entry?;
                    if entry.path().is_dir() && entry.path().join("generation.json").exists() {
                        println!("{}", entry.file_name().to_string_lossy())
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn plugin_source(
        id: &str,
        version: &str,
        dependencies: &[(&str, &str)],
    ) -> ExternalPluginSource {
        ExternalPluginSource {
            format_version: 1,
            plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
            id: id.into(),
            name: id.into(),
            version: version.into(),
            kind: ExternalPluginKind::Wasm,
            payload: PathBuf::from("plugin.wasm"),
            export: Some("run".into()),
            invocation_abi_version: None,
            input_schema: None,
            capabilities: vec![],
            fuel: None,
            max_memory_bytes: None,
            dependencies: dependencies
                .iter()
                .map(|(id, requirement)| ((*id).into(), (*requirement).into()))
                .collect(),
            ui: Vec::new(),
        }
    }

    #[test]
    fn registry_publish_creates_signed_deterministic_package_tree_without_overwrite() {
        let root = temp_dir("plugin-registry-publish");
        let source_dir = root.join("source");
        fs::create_dir_all(&source_dir).unwrap();
        let payload = b"\0asm\x01\0\0\0";
        fs::write(source_dir.join("plugin.wasm"), payload).unwrap();
        let manifest = plugin_source("demo.plugin", "1.2.3", &[]);
        let manifest_path = source_dir.join("plugin.json");
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let signing = SigningKey::from_bytes(&[17; 32]);
        let output = root.join("published");
        publish_plugin_registry(&[manifest_path], &signing, &output, 3600).unwrap();

        let index_bytes = fs::read(output.join("index.json")).unwrap();
        let registry = verify_signed_plugin_registry(
            &index_bytes,
            &[signing.verifying_key()],
            registry_now_unix().unwrap(),
        )
        .unwrap();
        assert_eq!(registry.packages.len(), 1);
        let package = &registry.packages[0];
        assert_eq!(package.id, "demo.plugin");
        assert_eq!(package.version, "1.2.3");
        let manifest_bytes = fs::read(output.join(&package.manifest_path)).unwrap();
        assert_eq!(
            hex(&Sha256::digest(&manifest_bytes)),
            package.manifest_sha256
        );
        let published_manifest: ExternalPluginSource =
            serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(
            published_manifest.payload.to_string_lossy(),
            package.payload_path
        );
        assert_eq!(
            fs::read(output.join(&package.payload_path)).unwrap(),
            payload
        );
        assert_eq!(
            digest_file(
                &output.join(&package.payload_path),
                MAX_PLUGIN_PAYLOAD_BYTES
            )
            .unwrap(),
            (package.payload_size_bytes, package.payload_sha256.clone())
        );

        assert!(
            publish_plugin_registry(&[source_dir.join("plugin.json")], &signing, &output, 3600)
                .is_err()
        );
        assert_eq!(fs::read(output.join("index.json")).unwrap(), index_bytes);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plugin_manifests_select_only_supported_wasm_invocation_abis() {
        let mut manifest = plugin_source("demo.plugin", "1.2.3", &[]);
        assert!(validate_publish_source(&manifest).is_ok());
        manifest.invocation_abi_version = Some(2);
        assert!(validate_publish_source(&manifest).is_ok());
        manifest.input_schema = Some(serde_json::json!({
            "title": "Plugin Request",
            "type": "object",
            "additionalProperties": false,
            "required": ["name"],
            "properties": {"name": {"type": "string"}}
        }));
        assert!(validate_publish_source(&manifest).is_ok());
        manifest.invocation_abi_version = Some(3);
        manifest.export = Some("run-ui".into());
        assert!(validate_publish_source(&manifest).is_ok());
        manifest.invocation_abi_version = Some(4);
        assert!(validate_publish_source(&manifest).is_err());
        manifest.kind = ExternalPluginKind::Native;
        manifest.invocation_abi_version = None;
        assert!(validate_publish_source(&manifest).is_err());
    }

    #[test]
    fn package_ui_is_bounded_data_and_rejects_unsafe_routes() {
        assert!(
            serde_json::from_value::<UiContribution>(serde_json::json!({
                "type": "page",
                "route": "/plugins/demo",
                "title": "Demo",
                "icon": "plug",
                "html": "<script>bad()</script>"
            }))
            .is_err()
        );

        let mut manifest = plugin_source("demo.plugin", "1.2.3", &[]);
        manifest.ui.push(UiContribution::WorkspacePage {
            workspace_id: "connectivity".into(),
            workspace_title: "Connectivity".into(),
            workspace_icon: "network".into(),
            route: "/plugins/demo.plugin".into(),
            title: "Demo panel".into(),
            icon: "plug".into(),
        });
        assert!(validate_publish_source(&manifest).is_ok());

        if let UiContribution::WorkspacePage { route, .. } = &mut manifest.ui[0] {
            *route = "//example.invalid/script".into();
        }
        assert!(validate_publish_source(&manifest).is_err());

        manifest.ui.clear();
        manifest.ui.resize_with(33, || UiContribution::Widget {
            id: "small".into(),
            title: "Small".into(),
            kind: "status".into(),
        });
        assert!(validate_publish_source(&manifest).is_err());
    }

    #[test]
    fn typed_component_abi_requires_its_wit_export_and_component_payload() {
        let root = temp_dir("typed-component-abi");
        fs::create_dir_all(&root).unwrap();
        let payload = root.join("plugin.wasm");
        let mut manifest = plugin_source("typed.ui", "1.0.0", &[]);
        manifest.invocation_abi_version = Some(3);
        manifest.export = Some("run-ui".into());

        fs::write(&payload, b"\0asm\x0d\0\x01\0component").unwrap();
        assert!(validate_wasm_payload_abi(&manifest, &payload).is_ok());

        fs::write(&payload, b"\0asm\x01\0\0\0module").unwrap();
        assert!(validate_wasm_payload_abi(&manifest, &payload).is_err());

        manifest.export = Some("run".into());
        assert!(validate_wasm_payload_abi(&manifest, &payload).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registry_publish_rejects_symlink_payload_and_invalid_expiry() {
        let root = temp_dir("plugin-registry-publish-invalid");
        let source_dir = root.join("source");
        fs::create_dir_all(&source_dir).unwrap();
        let manifest = ExternalPluginSource {
            payload: PathBuf::from("payload-link"),
            ..plugin_source("demo.plugin", "1.2.3", &[])
        };
        let manifest_path = source_dir.join("plugin.json");
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(source_dir.join("real.wasm"), b"\0asm\x01\0\0\0").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("real.wasm", source_dir.join("payload-link")).unwrap();

        let signing = SigningKey::from_bytes(&[18; 32]);
        let output = root.join("published");
        assert!(
            publish_plugin_registry(
                std::slice::from_ref(&manifest_path),
                &signing,
                &output,
                3600
            )
            .is_err()
        );
        #[cfg(unix)]
        {
            fs::remove_file(source_dir.join("payload-link")).unwrap();
            fs::write(source_dir.join("payload-link"), b"\0asm\x01\0\0\0").unwrap();
        }
        assert!(publish_plugin_registry(&[manifest_path], &signing, &output, 0).is_err());
        assert!(!output.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn signed_registry_fetch_verifies_index_manifest_and_payload_before_publish() {
        let root = temp_dir("plugin-registry-fetch");
        let source_dir = root.join("source");
        fs::create_dir_all(&source_dir).unwrap();
        let payload = b"\0asm\x01\0\0\0".to_vec();
        fs::write(source_dir.join("plugin.wasm"), &payload).unwrap();
        let source_manifest = source_dir.join("plugin.json");
        fs::write(
            &source_manifest,
            serde_json::to_vec(&plugin_source("demo.plugin", "1.2.3", &[])).unwrap(),
        )
        .unwrap();
        let signing = SigningKey::from_bytes(&[7; 32]);
        let registry_root = root.join("registry");
        publish_plugin_registry(
            std::slice::from_ref(&source_manifest),
            &signing,
            &registry_root,
            600,
        )
        .unwrap();
        let index_bytes = fs::read(registry_root.join("index.json")).unwrap();
        let signed: SignedPluginRegistry = serde_json::from_slice(&index_bytes).unwrap();
        let package = signed.unsigned.packages[0].clone();
        let manifest_bytes = fs::read(registry_root.join(&package.manifest_path)).unwrap();
        let payload = fs::read(registry_root.join(&package.payload_path)).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let responses = BTreeMap::from([
            ("/registry/index.json".to_owned(), index_bytes),
            (
                format!("/registry/{}", package.manifest_path),
                manifest_bytes,
            ),
            (
                format!("/registry/{}", package.payload_path),
                payload.clone(),
            ),
        ]);
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut socket, peer) = listener.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert!(count > 0, "HTTP request ended before its headers");
                    request.extend_from_slice(&chunk[..count]);
                    assert!(request.len() <= 8192, "test HTTP headers exceeded bound");
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned();
                let path = line.split_ascii_whitespace().nth(1).unwrap();
                let body = responses
                    .get(path)
                    .unwrap_or_else(|| panic!("unexpected path {path}"));
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(headers.as_bytes()).await.unwrap();
                socket.write_all(body).await.unwrap();
            }
        });

        let trusted_key = root.join("registry.pub");
        fs::write(&trusted_key, signing.verifying_key().as_bytes()).unwrap();
        let previous_key = root.join("previous-registry.pub");
        fs::write(
            &previous_key,
            SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes(),
        )
        .unwrap();
        let output = root.join("fetched-plugin");
        fetch_registry_package(
            &format!("http://{address}/registry/index.json"),
            &[previous_key, trusted_key],
            "demo.plugin",
            "^1.0.0",
            &output,
            true,
        )
        .await
        .unwrap();
        server.await.unwrap();

        let fetched: ExternalPluginSource =
            serde_json::from_slice(&fs::read(output.join("plugin.json")).unwrap()).unwrap();
        assert_eq!(fetched.id, "demo.plugin");
        assert_eq!(fetched.version, "1.2.3");
        assert_eq!(
            fs::read(output.join(&package.payload_path)).unwrap(),
            payload
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&output).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn signed_registry_fetch_closure_backtracks_across_sibling_constraints() {
        let root = temp_dir("plugin-registry-closure");
        let app_dir = root.join("app-source");
        let consumer_dir = root.join("consumer-source");
        let library_dir = root.join("library-source");
        let old_library_dir = root.join("old-library-source");
        let runtime_dir = root.join("runtime-source");
        let old_runtime_dir = root.join("old-runtime-source");
        let app_payload = b"\0asm\x01\0\0\0 app";
        let consumer_payload = b"\0asm\x01\0\0\0 consumer";
        let library_payload = b"\0asm\x01\0\0\0 library";
        let old_library_payload = b"\0asm\x01\0\0\0 old library";
        let runtime_payload = b"\0asm\x01\0\0\0 runtime";
        let old_runtime_payload = b"\0asm\x01\0\0\0 old runtime";
        let write_package = |directory: &Path,
                             id: &str,
                             version: &str,
                             dependencies: &[(&str, &str)],
                             payload: &[u8]| {
            fs::create_dir_all(directory).unwrap();
            fs::write(directory.join("plugin.wasm"), payload).unwrap();
            let manifest = directory.join("plugin.json");
            fs::write(
                &manifest,
                serde_json::to_vec(&plugin_source(id, version, dependencies)).unwrap(),
            )
            .unwrap();
            manifest
        };
        let app_manifest = write_package(
            &app_dir,
            "demo.app",
            "2.1.0",
            &[("demo.consumer", "^1.0"), ("demo.library", "*")],
            app_payload,
        );
        let consumer_manifest = write_package(
            &consumer_dir,
            "demo.consumer",
            "1.0.0",
            &[("demo.runtime", "^2.0")],
            consumer_payload,
        );
        let old_library_manifest = write_package(
            &old_library_dir,
            "demo.library",
            "1.1.0",
            &[("demo.runtime", "^2.0")],
            old_library_payload,
        );
        let library_manifest = write_package(
            &library_dir,
            "demo.library",
            "1.4.2",
            &[("demo.runtime", "^3.0")],
            library_payload,
        );
        let runtime_manifest =
            write_package(&runtime_dir, "demo.runtime", "3.2.0", &[], runtime_payload);
        let old_runtime_manifest = write_package(
            &old_runtime_dir,
            "demo.runtime",
            "2.4.0",
            &[],
            old_runtime_payload,
        );
        let signing = SigningKey::from_bytes(&[27; 32]);
        let registry_root = root.join("signed-registry");
        publish_plugin_registry(
            &[
                app_manifest,
                consumer_manifest,
                old_library_manifest,
                library_manifest,
                runtime_manifest,
                old_runtime_manifest,
            ],
            &signing,
            &registry_root,
            600,
        )
        .unwrap();
        let index_bytes = fs::read(registry_root.join("index.json")).unwrap();
        let signed: SignedPluginRegistry = serde_json::from_slice(&index_bytes).unwrap();
        let mut responses = BTreeMap::from([("/registry/index.json".to_owned(), index_bytes)]);
        for package in &signed.unsigned.packages {
            responses.insert(
                format!("/registry/{}", package.manifest_path),
                fs::read(registry_root.join(&package.manifest_path)).unwrap(),
            );
            responses.insert(
                format!("/registry/{}", package.payload_path),
                fs::read(registry_root.join(&package.payload_path)).unwrap(),
            );
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // One signed index, five manifest reads (including the rejected higher library),
            // then four selected payloads. This proves the resolver backtracks across sibling
            // dependency constraints instead of failing after greedily selecting library 1.4.
            for _ in 0..10 {
                let (mut socket, peer) = listener.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert!(count > 0, "HTTP request ended before its headers");
                    request.extend_from_slice(&chunk[..count]);
                    assert!(request.len() <= 8192, "test HTTP headers exceeded bound");
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned();
                let path = line.split_ascii_whitespace().nth(1).unwrap();
                let body = responses
                    .get(path)
                    .unwrap_or_else(|| panic!("unexpected path {path}"));
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(headers.as_bytes()).await.unwrap();
                socket.write_all(body).await.unwrap();
            }
        });

        let trusted_key = root.join("registry.pub");
        fs::write(&trusted_key, signing.verifying_key().as_bytes()).unwrap();
        let output = root.join("fetched-closure");
        fetch_registry_closure(
            &format!("http://{address}/registry/index.json"),
            &[trusted_key],
            "demo.app",
            "^2.0",
            &output,
            true,
            None,
        )
        .await
        .unwrap();
        server.await.unwrap();

        let fetched_app_path = output.join("demo.app/2.1.0/plugin.json");
        let fetched_consumer_path = output.join("demo.consumer/1.0.0/plugin.json");
        let fetched_library_path = output.join("demo.library/1.1.0/plugin.json");
        let fetched_runtime_path = output.join("demo.runtime/2.4.0/plugin.json");
        let fetched_app: ExternalPluginSource =
            serde_json::from_slice(&fs::read(&fetched_app_path).unwrap()).unwrap();
        let fetched_consumer: ExternalPluginSource =
            serde_json::from_slice(&fs::read(&fetched_consumer_path).unwrap()).unwrap();
        let fetched_library: ExternalPluginSource =
            serde_json::from_slice(&fs::read(&fetched_library_path).unwrap()).unwrap();
        let fetched_runtime: ExternalPluginSource =
            serde_json::from_slice(&fs::read(&fetched_runtime_path).unwrap()).unwrap();
        assert_eq!(fetched_app.dependencies.get("demo.library").unwrap(), "*");
        assert_eq!(
            fetched_consumer.dependencies.get("demo.runtime").unwrap(),
            "^2.0"
        );
        assert_eq!(
            fetched_library.dependencies.get("demo.runtime").unwrap(),
            "^2.0"
        );
        assert_eq!(fetched_app.payload, PathBuf::from("payload"));
        assert_eq!(fetched_library.payload, PathBuf::from("payload"));
        assert_eq!(fetched_runtime.payload, PathBuf::from("payload"));
        assert_eq!(
            fs::read(output.join("demo.app/2.1.0/payload")).unwrap(),
            app_payload
        );
        assert_eq!(
            fs::read(output.join("demo.consumer/1.0.0/payload")).unwrap(),
            consumer_payload
        );
        assert_eq!(
            fs::read(output.join("demo.library/1.1.0/payload")).unwrap(),
            old_library_payload
        );
        assert_eq!(
            fs::read(output.join("demo.runtime/2.4.0/payload")).unwrap(),
            old_runtime_payload
        );
        assert!(!output.join("demo.library/1.4.2").exists());
        assert!(!output.join("demo.runtime/3.2.0").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registry_validation_rejects_expired_snapshots_and_unsafe_urls_or_paths() {
        let now = 10_000;
        let package = PluginRegistryPackage {
            id: "example.plugin".into(),
            version: "1.0.0".into(),
            manifest_path: "plugins/example.json".into(),
            manifest_sha256: "a".repeat(64),
            payload_path: "plugins/example.wasm".into(),
            payload_sha256: "b".repeat(64),
            payload_size_bytes: 8,
        };
        let registry = PluginRegistryUnsigned {
            format_version: REGISTRY_FORMAT_VERSION,
            generated_at_unix: now - 60,
            expires_at_unix: now - 1,
            packages: vec![package],
        };
        assert!(validate_registry_index(&registry, now).is_err());
        assert!(validate_registry_path("../escape").is_err());
        assert!(validate_registry_path("plugins/%2e%2e/escape").is_err());
        assert!(validate_registry_url("http://registry.example/index.json", true).is_err());
        assert!(validate_registry_url("http://127.0.0.1:9000/index.json", false).is_err());
        assert!(validate_registry_url("http://127.0.0.1:9000/index.json", true).is_ok());
    }

    #[test]
    fn registry_fetch_cli_accepts_overlapping_operator_trust_keys() {
        let cli = Cli::try_parse_from([
            "corec",
            "registry-fetch",
            "--index-url",
            "https://plugins.example.test/index.json",
            "--trusted-public-key",
            "registry-old.pub",
            "--trusted-public-key",
            "registry-new.pub",
            "--plugin",
            "demo.plugin",
            "--output",
            "package",
        ])
        .unwrap();
        let Command::RegistryFetch {
            trusted_public_keys,
            ..
        } = cli.command
        else {
            panic!("expected registry-fetch command")
        };
        assert_eq!(
            trusted_public_keys,
            [
                PathBuf::from("registry-old.pub"),
                PathBuf::from("registry-new.pub")
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn builder_keygen_creates_private_key_and_a_matching_public_key_without_overwrite() {
        use std::os::unix::fs::MetadataExt;

        let root = temp_dir("builder-keygen");
        fs::create_dir_all(&root).unwrap();
        let private = root.join("response.key");
        let public = root.join("response.pub");
        generate_builder_keypair(&private, &public).unwrap();

        let private_metadata = fs::metadata(&private).unwrap();
        assert_eq!(private_metadata.mode() & 0o777, 0o600);
        let private_bytes: [u8; 32] = fs::read(&private).unwrap().try_into().unwrap();
        let expected_public = SigningKey::from_bytes(&private_bytes)
            .verifying_key()
            .to_bytes();
        assert_eq!(fs::read(&public).unwrap(), expected_public);
        assert!(generate_builder_keypair(&private, &public).is_err());
        assert_eq!(fs::read(&public).unwrap(), expected_public);

        let exported = root.join("generation.pub");
        write_builder_public_key(&private, &exported).unwrap();
        assert_eq!(fs::read(exported).unwrap(), expected_public);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn registry_fetch_closure_cli_accepts_overlapping_trust_keys() {
        let cli = Cli::try_parse_from([
            "corec",
            "registry-fetch-closure",
            "--index-url",
            "https://plugins.example.test/index.json",
            "--trusted-public-key",
            "registry-old.pub",
            "--trusted-public-key",
            "registry-new.pub",
            "--plugin",
            "demo.app",
            "--version",
            "^2.0",
            "--output",
            "closure",
        ])
        .unwrap();
        let Command::RegistryFetchClosure {
            trusted_public_keys,
            plugin,
            version,
            ..
        } = cli.command
        else {
            panic!("expected registry-fetch-closure command")
        };
        assert_eq!(trusted_public_keys.len(), 2);
        assert_eq!(plugin, "demo.app");
        assert_eq!(version, "^2.0");
    }

    #[test]
    fn builder_cli_is_explicitly_configured_and_exposes_base_import() {
        let cli = Cli::try_parse_from([
            "corec",
            "builder-serve",
            "--bind",
            "127.0.0.1:9444",
            "--base-cache",
            "/var/cache/homekhelper-builder/bases",
            "--state-directory",
            "/var/lib/homekhelper-builder",
            "--auth-token-file",
            "/etc/homekhelper-builder/auth.token",
            "--registry-url",
            "https://registry.example.test/index.json",
            "--registry-public-key",
            "/etc/homekhelper-builder/registry.pub",
            "--generation-signing-key",
            "/etc/homekhelper-builder/generation.key",
            "--response-signing-key",
            "/etc/homekhelper-builder/response.key",
        ])
        .unwrap();
        let Command::BuilderServe {
            bind,
            base_cache,
            registry_public_keys,
            ..
        } = cli.command
        else {
            panic!("expected builder-serve command")
        };
        assert_eq!(bind, "127.0.0.1:9444".parse().unwrap());
        assert_eq!(
            base_cache,
            PathBuf::from("/var/cache/homekhelper-builder/bases")
        );
        assert_eq!(
            registry_public_keys,
            [PathBuf::from("/etc/homekhelper-builder/registry.pub")]
        );

        let import = Cli::try_parse_from([
            "corec",
            "builder-import-base",
            "generation",
            "--base-cache",
            "/var/cache/homekhelper-builder/bases",
            "--trusted-public-key",
            "generation.pub",
        ])
        .unwrap();
        assert!(matches!(import.command, Command::BuilderImportBase { .. }));
    }

    #[test]
    fn registry_signature_authenticates_package_digests_and_expiry() {
        let now = registry_now_unix().unwrap();
        let signing = SigningKey::from_bytes(&[9; 32]);
        let package = PluginRegistryPackage {
            id: "example.plugin".into(),
            version: "1.0.0".into(),
            manifest_path: "plugins/example.json".into(),
            manifest_sha256: "a".repeat(64),
            payload_path: "plugins/example.wasm".into(),
            payload_sha256: "b".repeat(64),
            payload_size_bytes: 8,
        };
        let unsigned = PluginRegistryUnsigned {
            format_version: REGISTRY_FORMAT_VERSION,
            generated_at_unix: now,
            expires_at_unix: now + 600,
            packages: vec![package],
        };
        let signature = hex(&signing
            .sign(&serde_json::to_vec(&unsigned).unwrap())
            .to_bytes());
        let signed = SignedPluginRegistry {
            unsigned: unsigned.clone(),
            signature,
        };
        let trusted = [signing.verifying_key()];
        let signed_bytes = serde_json::to_vec(&signed).unwrap();
        assert!(verify_signed_plugin_registry(&signed_bytes, &trusted, now).is_ok());

        let mut altered = signed;
        altered.unsigned.packages[0].payload_sha256 = "c".repeat(64);
        assert!(
            verify_signed_plugin_registry(&serde_json::to_vec(&altered).unwrap(), &trusted, now)
                .is_err()
        );
        let revoked_key = [SigningKey::from_bytes(&[10; 32]).verifying_key()];
        assert!(
            verify_signed_plugin_registry(&signed_bytes, &revoked_key, now).is_err(),
            "an old signing key must stop authenticating the registry once removed from trust"
        );
    }

    #[test]
    fn plugin_dependency_resolution_checks_versions_cycles_and_load_order() {
        let sources = vec![
            (
                PathBuf::from("consumer.json"),
                plugin_source("consumer", "1.0.0", &[("provider", "^2.0")]),
            ),
            (
                PathBuf::from("provider.json"),
                plugin_source("provider", "2.3.0", &[]),
            ),
        ];
        assert_eq!(
            resolve_external_plugin_dependencies(&sources).unwrap(),
            vec![1, 0]
        );

        let independent = vec![
            (
                PathBuf::from("zeta.json"),
                plugin_source("zeta", "1.0.0", &[]),
            ),
            (
                PathBuf::from("alpha.json"),
                plugin_source("alpha", "1.0.0", &[]),
            ),
        ];
        let order = resolve_external_plugin_dependencies(&independent)
            .unwrap()
            .into_iter()
            .map(|index| independent[index].1.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(order, vec!["alpha", "zeta"]);

        let reversed = independent.iter().cloned().rev().collect::<Vec<_>>();
        let reversed_order = resolve_external_plugin_dependencies(&reversed)
            .unwrap()
            .into_iter()
            .map(|index| reversed[index].1.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(reversed_order, order);

        let duplicate = vec![
            (
                PathBuf::from("first.json"),
                plugin_source("duplicate", "1.0.0", &[]),
            ),
            (
                PathBuf::from("second.json"),
                plugin_source("duplicate", "2.0.0", &[]),
            ),
        ];
        assert!(resolve_external_plugin_dependencies(&duplicate).is_err());

        let missing = vec![(
            PathBuf::from("consumer.json"),
            plugin_source("consumer", "1.0.0", &[("missing", "^1")]),
        )];
        assert!(resolve_external_plugin_dependencies(&missing).is_err());

        let incompatible = vec![
            (
                PathBuf::from("consumer.json"),
                plugin_source("consumer", "1.0.0", &[("provider", "^3.0")]),
            ),
            (
                PathBuf::from("provider.json"),
                plugin_source("provider", "2.3.0", &[]),
            ),
        ];
        assert!(resolve_external_plugin_dependencies(&incompatible).is_err());

        let cyclic = vec![
            (
                PathBuf::from("a.json"),
                plugin_source("a", "1.0.0", &[("b", "*")]),
            ),
            (
                PathBuf::from("b.json"),
                plugin_source("b", "1.0.0", &[("a", "*")]),
            ),
        ];
        assert!(resolve_external_plugin_dependencies(&cyclic).is_err());
    }

    #[test]
    fn registry_closure_graph_rejects_missing_conflicting_and_cyclic_dependencies() {
        let missing = BTreeMap::from([(
            "demo.app".to_owned(),
            plugin_source("demo.app", "1.0.0", &[("demo.lib", "^1.0")]),
        )]);
        assert!(validate_plugin_dependency_graph(&missing).is_err());

        let conflict = BTreeMap::from([
            (
                "demo.app".to_owned(),
                plugin_source("demo.app", "1.0.0", &[("demo.lib", "^2.0")]),
            ),
            (
                "demo.lib".to_owned(),
                plugin_source("demo.lib", "1.0.0", &[]),
            ),
        ]);
        assert!(validate_plugin_dependency_graph(&conflict).is_err());

        let cycle = BTreeMap::from([
            (
                "demo.app".to_owned(),
                plugin_source("demo.app", "1.0.0", &[("demo.lib", "^1.0")]),
            ),
            (
                "demo.lib".to_owned(),
                plugin_source("demo.lib", "1.0.0", &[("demo.app", "^1.0")]),
            ),
        ]);
        assert!(validate_plugin_dependency_graph(&cycle).is_err());
    }

    #[test]
    fn generation_health_urls_are_loopback_only() {
        assert!(loopback_health_url("http://127.0.0.1:9080/api/v1/health").is_ok());
        assert!(loopback_health_url("http://[::1]:9080/api/v1/health").is_ok());
        assert!(loopback_health_url("https://127.0.0.1/api/v1/health").is_err());
        assert!(loopback_health_url("http://localhost/api/v1/health").is_err());
        assert!(loopback_health_url("http://127.0.0.1/api/v1/other").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn generation_copy_creates_owned_inode_and_rejects_link_sources() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let directory = temp_dir("new-inode");
        fs::create_dir(&directory).unwrap();
        let source = directory.join("source");
        let destination = directory.join("destination");
        fs::write(&source, b"payload").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: geteuid takes no arguments. A root test deliberately simulates a builder UID.
        let caller = unsafe { libc::geteuid() };
        if caller == 0 {
            std::os::unix::fs::chown(&source, Some(1), None).unwrap();
        }
        copy_regular_payload(&source, &destination).unwrap();
        let copied = fs::metadata(&destination).unwrap();
        assert_eq!(copied.uid(), caller);
        assert_ne!(copied.ino(), fs::metadata(&source).unwrap().ino());
        assert_eq!(copied.mode() & 0o777, 0o755);
        assert_eq!(fs::read(&destination).unwrap(), b"payload");
        assert!(copy_regular_payload(&source, &destination).is_err());
        let link = directory.join("link");
        symlink(&source, &link).unwrap();
        assert!(copy_regular_payload(&link, &directory.join("symbolic-copy")).is_err());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&source, &link).unwrap();
        assert!(copy_regular_payload(&source, &directory.join("hard-copy")).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_state_backup_restores_owner_mode_and_removes_new_sidecars() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let parent = temp_dir("backup-state");
        let state = parent.join("state");
        let generations = parent.join("generations");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir(&generations).unwrap();
        fs::set_permissions(&generations, fs::Permissions::from_mode(0o700)).unwrap();
        let db = state.join("state.db");
        fs::write(&db, b"original").unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o640)).unwrap();
        let original = fs::metadata(&db).unwrap();
        let backup = backup_state(&state, &db, &generations).unwrap();
        assert_eq!(
            fs::metadata(&backup.directory).unwrap().mode() & 0o777,
            0o700
        );
        fs::write(&db, b"changed").unwrap();
        fs::write(state.join("state.db-wal"), b"new-wal").unwrap();
        fs::write(state.join("state.db-shm"), b"new-shm").unwrap();
        restore_state(&backup, &db).unwrap();
        assert_eq!(fs::read(&db).unwrap(), b"original");
        let restored = fs::metadata(&db).unwrap();
        assert_eq!(
            (restored.uid(), restored.gid(), restored.mode() & 0o777),
            (original.uid(), original.gid(), 0o640)
        );
        assert!(!state.join("state.db-wal").exists());
        assert!(!state.join("state.db-shm").exists());
        fs::remove_dir_all(parent).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_refuses_symbolic_database_and_hard_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let parent = temp_dir("backup-symlink");
        let state = parent.join("state");
        let generations = parent.join("generations");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir(&generations).unwrap();
        fs::set_permissions(&generations, fs::Permissions::from_mode(0o700)).unwrap();
        let secret = parent.join("secret");
        fs::write(&secret, b"secret").unwrap();
        let db = state.join("state.db");
        symlink(&secret, &db).unwrap();
        assert!(backup_state(&state, &db, &generations).is_err());
        fs::remove_file(&db).unwrap();
        fs::hard_link(&secret, &db).unwrap();
        assert!(backup_state(&state, &db, &generations).is_err());
        assert_eq!(fs::read_dir(&generations).unwrap().count(), 0);
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn launchd_activation_accepts_only_the_reviewed_service_boundary() {
        assert!(
            validate_launchd_activation_config(
                "org.homekhelper.daemon",
                Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist"),
                "http://127.0.0.1:9080/api/v1/health",
            )
            .is_ok()
        );
        assert!(
            validate_launchd_activation_config(
                "other.service",
                Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist"),
                "http://127.0.0.1:9080/api/v1/health",
            )
            .is_err()
        );
        assert!(
            validate_launchd_activation_config(
                "org.homekhelper.daemon",
                Path::new("/tmp/unreviewed.plist"),
                "http://127.0.0.1:9080/api/v1/health",
            )
            .is_err()
        );
        assert!(
            validate_launchd_activation_config(
                "org.homekhelper.daemon",
                Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist"),
                "https://example.invalid/api/v1/health",
            )
            .is_err()
        );
    }

    #[test]
    fn pointer_only_activation_requires_an_explicit_acknowledgement() {
        assert!(require_unsafe_pointer_switch(false, true).is_err());
        assert!(require_unsafe_pointer_switch(true, false).is_err());
        assert!(require_unsafe_pointer_switch(true, true).is_ok());
    }

    #[derive(Default)]
    struct TestActivationHooks {
        events: Vec<String>,
        fail_snapshot: bool,
        fail_migrations: bool,
        fail_health: bool,
        fail_recovery_health: bool,
    }

    impl ActivationHooks for TestActivationHooks {
        type Snapshot = &'static str;

        fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
            self.events.push(format!("snapshot:{current:?}"));
            if self.fail_snapshot {
                bail!("snapshot failed")
            }
            Ok(Some("managed-state"))
        }

        fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
            self.events.push(format!("migrate:{generation}"));
            if self.fail_migrations {
                bail!("migration failed")
            }
            Ok(())
        }

        fn restart(&mut self, generation: Option<Uuid>) -> Result<()> {
            self.events.push(format!("restart:{generation:?}"));
            Ok(())
        }

        fn health_check(&mut self, generation: Uuid) -> Result<()> {
            self.events.push(format!("health:{generation}"));
            if self.fail_health {
                bail!("health check failed")
            }
            Ok(())
        }

        fn recovery_health_check(&mut self, generation: Option<Uuid>) -> Result<()> {
            self.events.push(format!("recovery-health:{generation:?}"));
            if self.fail_recovery_health {
                bail!("recovery health check failed")
            }
            Ok(())
        }

        fn restore_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
            self.events.push(format!("restore:{snapshot}"));
            Ok(())
        }

        fn commit_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
            self.events.push(format!("commit:{snapshot}"));
            Ok(())
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("homekhelper-corec-{label}-{nonce}"))
    }

    #[test]
    fn source_digest_is_path_aware_stable_and_ignores_generated_output() {
        let first = temp_dir("source-digest-first");
        let second = temp_dir("source-digest-second");
        fs::create_dir_all(first.join("crates/core/src")).unwrap();
        fs::create_dir_all(first.join("modules/apps/src")).unwrap();
        fs::create_dir_all(first.join("tools/__pycache__")).unwrap();
        fs::write(first.join("Cargo.toml"), b"workspace = true").unwrap();
        fs::write(first.join("crates/core/src/lib.rs"), b"pub fn core() {}\n").unwrap();
        fs::write(first.join("modules/apps/src/lib.rs"), b"pub fn apps() {}\n").unwrap();
        fs::write(
            first.join("tools/__pycache__/generated.pyc"),
            b"first bytecode",
        )
        .unwrap();

        fs::create_dir_all(first.join("target/debug")).unwrap();
        fs::write(first.join("target/debug/generated"), b"first build").unwrap();
        fs::write(first.join(".env"), b"local-secret=first").unwrap();
        let initial = source_tree_digest(&first).unwrap();
        fs::write(first.join("target/debug/generated"), b"second build").unwrap();
        fs::write(first.join(".env"), b"local-secret=second").unwrap();
        fs::write(
            first.join("tools/__pycache__/generated.pyc"),
            b"second bytecode",
        )
        .unwrap();
        assert_eq!(initial, source_tree_digest(&first).unwrap());

        fs::create_dir_all(second.join("modules/apps/src")).unwrap();
        fs::create_dir_all(second.join("crates/core/src")).unwrap();
        fs::write(
            second.join("modules/apps/src/lib.rs"),
            b"pub fn apps() {}\n",
        )
        .unwrap();
        fs::write(second.join("Cargo.toml"), b"workspace = true").unwrap();
        fs::write(second.join("crates/core/src/lib.rs"), b"pub fn core() {}\n").unwrap();
        assert_eq!(initial, source_tree_digest(&second).unwrap());

        fs::write(
            second.join("crates/core/src/lib.rs"),
            b"pub fn changed() {}\n",
        )
        .unwrap();
        assert_ne!(initial, source_tree_digest(&second).unwrap());
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
    }

    #[test]
    fn generation_source_identity_is_embedded_as_a_sha256_digest() {
        assert!(valid_digest(&source_digest().unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn source_digest_refuses_symlinks_that_escape_the_tree() {
        let root = temp_dir("source-digest-symlink");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("source.rs"), b"source").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.join("external.rs")).unwrap();
        assert!(source_tree_digest(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn source_digest_rejects_non_utf8_paths_inside_included_source_directories() {
        use std::os::unix::ffi::OsStringExt;

        let root = temp_dir("source-digest-non-utf8");
        fs::create_dir_all(root.join("crates/core")).unwrap();
        fs::write(root.join("Cargo.toml"), b"workspace = true").unwrap();
        let invalid_name = std::ffi::OsString::from_vec(vec![b's', b'r', b'c', 0xff]);
        fs::write(root.join("crates/core").join(invalid_name), b"source").unwrap();
        assert!(source_tree_digest(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    fn remove_generation_tree(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        if let Ok(metadata) = fs::symlink_metadata(path) {
            if metadata.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    remove_generation_tree(&entry.unwrap().path());
                }
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            } else {
                fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
    }

    fn remove_install_root(path: &Path) {
        if !path.exists() {
            return;
        }
        #[cfg(unix)]
        remove_generation_tree(path);
        fs::remove_dir_all(path).unwrap();
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn migration(id: &str, operations: Vec<StateMigrationOperation>) -> StateMigration {
        StateMigration {
            format_version: MIGRATION_FORMAT_VERSION,
            id: id.into(),
            operations,
        }
    }

    #[test]
    fn declarative_migrations_apply_once_and_preserve_unrelated_state() {
        let state = StateStore::open(":memory:").unwrap();
        state.put("old", "name", "value").unwrap();
        state.put("unrelated", "key", "keep").unwrap();
        let generation = Uuid::new_v4();
        let migrations = vec![
            migration(
                "2026-rename-old-name",
                vec![StateMigrationOperation::Rename {
                    from_namespace: "old".into(),
                    from_key: "name".into(),
                    to_namespace: "new".into(),
                    to_key: "name".into(),
                }],
            ),
            migration(
                "2026-default-setting",
                vec![StateMigrationOperation::SetIfAbsent {
                    namespace: "settings".into(),
                    key: "mode".into(),
                    value: "safe".into(),
                }],
            ),
        ];
        run_state_migrations(&state, generation, &migrations).unwrap();
        assert!(state.get("old", "name").unwrap().is_none());
        assert_eq!(state.get("new", "name").unwrap().as_deref(), Some("value"));
        assert_eq!(
            state.get("settings", "mode").unwrap().as_deref(),
            Some("safe")
        );
        assert_eq!(
            state.get("unrelated", "key").unwrap().as_deref(),
            Some("keep")
        );

        state.put("settings", "mode", "operator-choice").unwrap();
        run_state_migrations(&state, Uuid::new_v4(), &migrations).unwrap();
        assert_eq!(
            state.get("settings", "mode").unwrap().as_deref(),
            Some("operator-choice")
        );
        assert_eq!(state.list(MIGRATION_NAMESPACE).unwrap().len(), 2);
    }

    #[test]
    fn declarative_migration_failure_rolls_back_the_entire_generation_batch() {
        let state = StateStore::open(":memory:").unwrap();
        state.put("source", "present", "value").unwrap();
        let migrations = vec![
            migration(
                "2026-write-then-fail",
                vec![StateMigrationOperation::SetIfAbsent {
                    namespace: "settings".into(),
                    key: "new".into(),
                    value: "would-be-rolled-back".into(),
                }],
            ),
            migration(
                "2026-missing-source",
                vec![StateMigrationOperation::Rename {
                    from_namespace: "source".into(),
                    from_key: "missing".into(),
                    to_namespace: "destination".into(),
                    to_key: "name".into(),
                }],
            ),
        ];
        assert!(run_state_migrations(&state, Uuid::new_v4(), &migrations).is_err());
        assert!(state.get("settings", "new").unwrap().is_none());
        assert_eq!(
            state.get("source", "present").unwrap().as_deref(),
            Some("value")
        );
        assert!(state.list(MIGRATION_NAMESPACE).unwrap().is_empty());
    }

    #[test]
    fn migration_validation_refuses_empty_or_unbounded_programs() {
        assert!(validate_state_migration(&migration("empty", vec![])).is_err());
        let invalid = migration(
            "invalid",
            vec![StateMigrationOperation::SetIfAbsent {
                namespace: "ok".into(),
                key: "key".into(),
                value: "\0".into(),
            }],
        );
        assert!(validate_state_migration(&invalid).is_err());
    }

    fn rewrite_manifest(
        root: &Path,
        key: &SigningKey,
        mutate: impl FnOnce(&mut GenerationManifest),
    ) {
        let mut generation = manifest(root).unwrap();
        mutate(&mut generation);
        generation.signature = hex(&key
            .sign(&signed_bytes(&generation.unsigned).unwrap())
            .to_bytes());
        fs::write(
            root.join("generation.json"),
            serde_json::to_vec(&generation).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn signed_generation_verifies_and_detects_payload_tampering() {
        let root = temp_dir("signature");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("daemon"), b"first payload").unwrap();
        build(&root, &key(), false).unwrap();
        verify_generation(&root, &key().verifying_key()).unwrap();
        fs::write(root.join("daemon"), b"tampered payload").unwrap();
        assert!(verify_generation(&root, &key().verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reproducible_builds_produce_identical_signed_manifests() {
        let first = temp_dir("reproducible-first");
        let second = temp_dir("reproducible-second");
        let changed = temp_dir("reproducible-changed");
        for directory in [&first, &second] {
            fs::create_dir_all(directory).unwrap();
            fs::write(directory.join("daemon"), b"identical daemon payload").unwrap();
        }
        fs::create_dir_all(&changed).unwrap();
        fs::write(changed.join("daemon"), b"different daemon payload").unwrap();

        let signing_key = key();
        let first_id = build(&first, &signing_key, true).unwrap();
        let second_id = build(&second, &signing_key, true).unwrap();
        let changed_id = build(&changed, &signing_key, true).unwrap();

        assert_eq!(first_id, second_id);
        assert_ne!(first_id, changed_id);
        assert_eq!(
            fs::read(first.join("generation.json")).unwrap(),
            fs::read(second.join("generation.json")).unwrap()
        );
        verify_generation(&first, &signing_key.verifying_key()).unwrap();
        verify_generation(&second, &signing_key.verifying_key()).unwrap();
        verify_generation(&changed, &signing_key.verifying_key()).unwrap();

        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        fs::remove_dir_all(changed).unwrap();
    }

    #[test]
    fn empty_generation_cannot_be_built_or_verified() {
        let root = temp_dir("empty");
        fs::create_dir_all(&root).unwrap();
        assert!(build(&root, &key(), false).is_err());

        fs::write(root.join("payload"), b"payload").unwrap();
        build(&root, &key(), false).unwrap();
        rewrite_manifest(&root, &key(), |generation| {
            generation.unsigned.payload_sha256.clear();
        });
        fs::remove_file(root.join("payload")).unwrap();
        assert!(verify_generation(&root, &key().verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn assembly_bundles_release_daemon_and_web_assets_without_stale_files() {
        let root = temp_dir("assembly");
        fs::create_dir_all(&root).unwrap();
        let daemon = root.join("daemon-source");
        let web = root.join("web-source");
        let output = root.join("output");
        fs::write(&daemon, b"daemon").unwrap();
        fs::create_dir_all(web.join("nested")).unwrap();
        fs::write(web.join("app.js"), b"web app").unwrap();
        fs::write(web.join("nested/style.css"), b"web css").unwrap();
        assemble_generation_from(&daemon, &web, &output, &[], &[]).unwrap();
        assert_eq!(
            fs::read(output.join("bin/homekhelperd")).unwrap(),
            b"daemon"
        );
        assert_eq!(fs::read(output.join("web/app.js")).unwrap(), b"web app");
        assert_eq!(
            fs::read(output.join("web/nested/style.css")).unwrap(),
            b"web css"
        );
        assert!(assemble_generation_from(&daemon, &web, &output, &[], &[]).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn assembly_bundles_validated_declarative_migrations_into_the_signed_payload() {
        let root = temp_dir("migration-assembly");
        let daemon = root.join("daemon-source");
        let web = root.join("web-source");
        let output = root.join("output");
        let source = root.join("001-default.json");
        fs::create_dir_all(&web).unwrap();
        fs::write(&daemon, b"daemon").unwrap();
        fs::write(web.join("app.js"), b"web app").unwrap();
        fs::write(
            &source,
            serde_json::to_vec(&migration(
                "2026-add-default",
                vec![StateMigrationOperation::SetIfAbsent {
                    namespace: "settings".into(),
                    key: "default".into(),
                    value: "enabled".into(),
                }],
            ))
            .unwrap(),
        )
        .unwrap();

        assemble_generation_from(&daemon, &web, &output, &[], &[source]).unwrap();
        build(&output, &key(), false).unwrap();
        verify_generation(&output, &key().verifying_key()).unwrap();
        assert!(output.join("migrations/001-default.json").is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn assembly_bundles_declared_wasm_input_schema_and_payloads() {
        let root = temp_dir("wasm-plugin-assembly");
        let daemon = root.join("daemon-source");
        let web = root.join("web-source");
        let output = root.join("output");
        let plugin_source = root.join("plugin-source");
        fs::create_dir_all(&web).unwrap();
        fs::create_dir_all(&plugin_source).unwrap();
        fs::write(&daemon, b"daemon").unwrap();
        fs::write(web.join("app.js"), b"web app").unwrap();
        fs::write(plugin_source.join("example.wasm"), b"\0asm\x01\0\0\0").unwrap();
        let source_manifest = plugin_source.join("example.json");
        fs::write(
            &source_manifest,
            serde_json::to_vec(&ExternalPluginSource {
                format_version: 1,
                plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
                id: "example.wasm".into(),
                name: "Example WASM".into(),
                version: "1.0.0".into(),
                kind: ExternalPluginKind::Wasm,
                payload: PathBuf::from("example.wasm"),
                export: Some("run".into()),
                invocation_abi_version: Some(2),
                input_schema: Some(serde_json::json!({
                    "title": "Example Input",
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["enabled"],
                    "properties": {"enabled": {"type": "boolean"}}
                })),
                capabilities: vec![],
                fuel: Some(123),
                max_memory_bytes: Some(65_536),
                dependencies: BTreeMap::new(),
                ui: vec![UiContribution::WorkspacePage {
                    workspace_id: "connectivity".into(),
                    workspace_title: "Connectivity".into(),
                    workspace_icon: "network".into(),
                    route: "/plugins/example.wasm".into(),
                    title: "Example panel".into(),
                    icon: "plug".into(),
                }],
            })
            .unwrap(),
        )
        .unwrap();

        assemble_generation_from(&daemon, &web, &output, &[source_manifest], &[]).unwrap();
        build(&output, &key(), false).unwrap();
        verify_generation(&output, &key().verifying_key()).unwrap();
        assert_eq!(
            fs::read(output.join("plugins/payloads/example.wasm.wasm")).unwrap(),
            b"\0asm\x01\0\0\0"
        );
        let bundled: ExternalPluginSource =
            serde_json::from_slice(&fs::read(output.join("plugins/example.wasm.json")).unwrap())
                .unwrap();
        assert_eq!(bundled.plugin_api_version, EXTERNAL_PLUGIN_API_VERSION);
        assert_eq!(bundled.invocation_abi_version, Some(2));
        assert_eq!(
            bundled.input_schema.as_ref().unwrap()["properties"]["enabled"]["type"],
            "boolean"
        );
        assert_eq!(bundled.ui.len(), 1);
        assert!(matches!(
            &bundled.ui[0],
            UiContribution::WorkspacePage { title, .. } if title == "Example panel"
        ));
        assert_eq!(
            bundled.payload,
            PathBuf::from("plugins/payloads/example.wasm.wasm")
        );
        let escaping_manifest = plugin_source.join("escaping.json");
        fs::write(
            &escaping_manifest,
            serde_json::to_vec(&ExternalPluginSource {
                format_version: 1,
                plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
                id: "escaping.wasm".into(),
                name: "Escaping WASM".into(),
                version: "1.0.0".into(),
                kind: ExternalPluginKind::Wasm,
                payload: PathBuf::from("../daemon-source"),
                export: Some("run".into()),
                invocation_abi_version: None,
                input_schema: None,
                capabilities: vec![],
                fuel: None,
                max_memory_bytes: None,
                dependencies: BTreeMap::new(),
                ui: Vec::new(),
            })
            .unwrap(),
        )
        .unwrap();

        let incompatible_manifest = plugin_source.join("incompatible.json");
        let mut incompatible = bundled.clone();
        incompatible.id = "incompatible.wasm".into();
        incompatible.plugin_api_version = EXTERNAL_PLUGIN_API_VERSION + 1;
        incompatible.payload = PathBuf::from("example.wasm");
        fs::write(
            &incompatible_manifest,
            serde_json::to_vec(&incompatible).unwrap(),
        )
        .unwrap();
        assert!(
            assemble_generation_from(
                &daemon,
                &web,
                &root.join("incompatible"),
                &[incompatible_manifest],
                &[],
            )
            .is_err()
        );
        let invalid_version_manifest = plugin_source.join("invalid-version.json");
        let mut invalid_version = bundled.clone();
        invalid_version.id = "invalid-version.wasm".into();
        invalid_version.version = "not-semver".into();
        invalid_version.payload = PathBuf::from("example.wasm");
        fs::write(
            &invalid_version_manifest,
            serde_json::to_vec(&invalid_version).unwrap(),
        )
        .unwrap();
        assert!(
            assemble_generation_from(
                &daemon,
                &web,
                &root.join("invalid-version"),
                &[invalid_version_manifest],
                &[],
            )
            .is_err()
        );
        assert!(
            assemble_generation_from(
                &daemon,
                &web,
                &root.join("escaping-output"),
                &[escaping_manifest],
                &[],
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn signed_generation_rejects_an_untrusted_signer() {
        let root = temp_dir("untrusted");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("payload"), b"payload").unwrap();
        build(&root, &key(), false).unwrap();
        let other = SigningKey::from_bytes(&[8; 32]);
        assert!(verify_generation(&root, &other.verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn artifact_verification_is_read_only_and_detects_tampering() {
        let root = temp_dir("verify-artifact");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("payload"), b"payload").unwrap();
        let id = build(&root, &key(), false).unwrap();
        assert_eq!(verify_artifact(&root, &key().verifying_key()).unwrap(), id);
        fs::write(root.join("payload"), b"tampered").unwrap();
        assert!(verify_artifact(&root, &key().verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn payload_collection_rejects_symlinks_when_supported() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let root = temp_dir("symlink");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("payload"), b"payload").unwrap();
            symlink(root.join("payload"), root.join("link")).unwrap();
            assert!(payload_hashes(&root).is_err());
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn install_and_activation_refuse_a_signed_foreign_platform_generation() {
        let source = temp_dir("foreign-source");
        let install_root = temp_dir("foreign-install");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        let id = build(&source, &key(), false).unwrap();
        rewrite_manifest(&source, &key(), |generation| {
            generation.unsigned.target_os = "unsupported-test-os".into();
        });
        assert!(install_generation(&install_root, &source, &key().verifying_key()).is_err());
        assert!(!install_root.join(id.to_string()).exists());
        assert!(!install_root.join(format!(".{id}.installing")).exists());
        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[cfg(unix)]
    #[test]
    fn installation_refuses_a_generation_root_writable_by_group_or_others() {
        use std::os::unix::fs::PermissionsExt;

        let source = temp_dir("unsafe-root-source");
        let install_root = temp_dir("unsafe-root-install");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&install_root).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        build(&source, &key(), false).unwrap();
        fs::set_permissions(&install_root, fs::Permissions::from_mode(0o777)).unwrap();

        assert!(install_generation(&install_root, &source, &key().verifying_key()).is_err());

        fs::set_permissions(&install_root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[cfg(unix)]
    #[test]
    fn installation_makes_payloads_and_generation_pointers_read_only() {
        use std::os::unix::fs::PermissionsExt;

        let source = temp_dir("readonly-source");
        let install_root = temp_dir("readonly-install");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("payload"), b"payload").unwrap();
        fs::write(source.join("nested/asset"), b"asset").unwrap();
        fs::set_permissions(source.join("payload"), fs::Permissions::from_mode(0o755)).unwrap();
        let id = build(&source, &key(), false).unwrap();
        install_generation(&install_root, &source, &key().verifying_key()).unwrap();

        let installed = install_root.join(id.to_string());
        for path in [
            installed.join("payload"),
            installed.join("nested/asset"),
            installed.join("generation.json"),
        ] {
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o222, 0);
        }
        assert_eq!(
            fs::metadata(installed.join("payload"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0o111
        );
        activate(&install_root, id).unwrap();
        for path in [
            install_root.join("current"),
            install_root.join("trusted-generation-public-key"),
        ] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }

        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn installation_recovers_after_interrupted_metadata_or_staging_steps() {
        let source = temp_dir("recover-install-source");
        let install_root = temp_dir("recover-install-root");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        let id = build(&source, &key(), false).unwrap();

        // This is the durable state of a power loss after the generation directory was renamed
        // but before its trust anchor was published.
        install_generation(&install_root, &source, &key().verifying_key()).unwrap();
        fs::remove_file(trusted_key_path(&install_root)).unwrap();
        assert_eq!(
            install_generation(&install_root, &source, &key().verifying_key()).unwrap(),
            id
        );
        assert_eq!(
            stored_trusted_key(&install_root).unwrap().as_bytes(),
            key().verifying_key().as_bytes()
        );

        let second_root = temp_dir("recover-staging-root");
        fs::create_dir_all(&second_root).unwrap();
        let stale = second_root.join(format!(".{id}.installing"));
        fs::create_dir(&stale).unwrap();
        fs::write(stale.join("partial"), b"partial").unwrap();
        assert_eq!(
            install_generation(&second_root, &source, &key().verifying_key()).unwrap(),
            id
        );
        assert!(!stale.exists());
        assert!(second_root.join(id.to_string()).is_dir());

        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
        remove_install_root(&second_root);
    }

    #[test]
    fn activation_records_previous_generation_only_after_verification() {
        let first = temp_dir("activation-first");
        let second = temp_dir("activation-second");
        let install_root = temp_dir("activation-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key(), false).unwrap();
        let second_id = build(&second, &key(), false).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();
        activate(&install_root, second_id).unwrap();
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(second_id)
        );
        assert_eq!(
            read_pointer(&install_root, "previous").unwrap(),
            Some(first_id)
        );
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn activation_refuses_to_retain_a_tampered_current_generation() {
        let first = temp_dir("tampered-current-first");
        let second = temp_dir("tampered-current-second");
        let install_root = temp_dir("tampered-current-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key(), false).unwrap();
        let second_id = build(&second, &key(), false).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();

        let installed_payload = install_root.join(first_id.to_string()).join("daemon");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&installed_payload, fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::write(installed_payload, b"tampered").unwrap();
        assert!(activate(&install_root, second_id).is_err());
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(first_id)
        );
        assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);

        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_rolls_back_pointers_state_and_service_on_failed_health() {
        let first = temp_dir("transactional-first");
        let second = temp_dir("transactional-second");
        let install_root = temp_dir("transactional-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key(), false).unwrap();
        let second_id = build(&second, &key(), false).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();

        let mut hooks = TestActivationHooks {
            fail_health: true,
            ..Default::default()
        };
        let error = activate_transactionally(&install_root, second_id, &mut hooks)
            .expect_err("the deliberately unhealthy candidate must roll back");
        assert!(format!("{error:#}").contains("was rolled back"));
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(first_id)
        );
        assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
        assert_eq!(
            hooks.events,
            vec![
                format!("snapshot:Some({first_id})"),
                format!("migrate:{second_id}"),
                format!("restart:Some({second_id})"),
                format!("health:{second_id}"),
                "restore:managed-state".into(),
                format!("restart:Some({first_id})"),
                format!("recovery-health:Some({first_id})"),
            ]
        );
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_reports_a_failed_recovery_health_gate() {
        let first = temp_dir("transactional-recovery-first");
        let second = temp_dir("transactional-recovery-second");
        let install_root = temp_dir("transactional-recovery-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key(), false).unwrap();
        let second_id = build(&second, &key(), false).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();

        let mut hooks = TestActivationHooks {
            fail_health: true,
            fail_recovery_health: true,
            ..Default::default()
        };
        let error = activate_transactionally(&install_root, second_id, &mut hooks)
            .expect_err("a recovered daemon must still pass its own health gate");
        assert!(format!("{error:#}").contains("rollback also failed"));
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(first_id)
        );
        assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
        assert!(
            hooks
                .events
                .contains(&format!("recovery-health:Some({first_id})"))
        );

        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_commits_only_after_a_healthy_restart() {
        let first = temp_dir("transactional-success-first");
        let second = temp_dir("transactional-success-second");
        let install_root = temp_dir("transactional-success-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key(), false).unwrap();
        let second_id = build(&second, &key(), false).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();

        let mut hooks = TestActivationHooks::default();
        activate_transactionally(&install_root, second_id, &mut hooks).unwrap();
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(second_id)
        );
        assert_eq!(
            read_pointer(&install_root, "previous").unwrap(),
            Some(first_id)
        );
        assert_eq!(
            hooks.events,
            vec![
                format!("snapshot:Some({first_id})"),
                format!("migrate:{second_id}"),
                format!("restart:Some({second_id})"),
                format!("health:{second_id}"),
                "commit:managed-state".into(),
            ]
        );
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_does_not_switch_pointers_when_migration_fails() {
        let source = temp_dir("transactional-migration-source");
        let install_root = temp_dir("transactional-migration-root");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        let id = build(&source, &key(), false).unwrap();
        install_generation(&install_root, &source, &key().verifying_key()).unwrap();

        let mut hooks = TestActivationHooks {
            fail_migrations: true,
            ..Default::default()
        };
        assert!(activate_transactionally(&install_root, id, &mut hooks).is_err());
        assert_eq!(read_pointer(&install_root, "current").unwrap(), None);
        assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
        assert_eq!(
            hooks.events,
            vec![
                "snapshot:None".into(),
                format!("migrate:{id}"),
                "restore:managed-state".into(),
                "restart:None".into(),
                "recovery-health:None".into(),
            ]
        );
        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_restarts_the_existing_generation_when_snapshot_fails() {
        let source = temp_dir("transactional-snapshot-source");
        let install_root = temp_dir("transactional-snapshot-root");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        let id = build(&source, &key(), false).unwrap();
        install_generation(&install_root, &source, &key().verifying_key()).unwrap();
        activate(&install_root, id).unwrap();

        let mut hooks = TestActivationHooks {
            fail_snapshot: true,
            ..Default::default()
        };
        assert!(activate_transactionally(&install_root, id, &mut hooks).is_err());
        assert_eq!(
            hooks.events,
            vec![
                format!("snapshot:Some({id})"),
                format!("restart:Some({id})")
            ]
        );
        assert_eq!(read_pointer(&install_root, "current").unwrap(), Some(id));

        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_generation_pointers_are_rejected() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("pointer-symlink");
        fs::create_dir_all(&root).unwrap();
        symlink("missing", root.join("current")).unwrap();
        assert!(read_pointer(&root, "current").is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
