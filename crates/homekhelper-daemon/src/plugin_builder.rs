use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use homekhelper_api::GenerationArtifactFile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;
use uuid::Uuid;

const MAX_BUILDER_RESPONSE_BYTES: usize = 90 * 1024 * 1024;
const MAX_GENERATION_FILES: usize = 4096;
const MAX_GENERATION_BYTES: usize = 64 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 512;
const PLUGIN_BUILD_PROTOCOL_VERSION: u32 = 3;
const PLUGIN_REMOVAL_PROTOCOL_VERSION: u32 = 4;
const PLUGIN_REMOVAL_OPERATION: &str = "remove_plugin";
const TRUST_FILE_FORMAT_VERSION: u32 = 1;
const MAX_TRUSTED_BUILDER_KEYS: usize = 16;
const MAX_TRUST_FILE_BYTES: usize = 64 * 1024;
const BUILDER_TOKEN_BYTES: usize = 43;
const PINNED_RUST_TOOLCHAIN_CONFIG: &str = include_str!("../../../rust-toolchain.toml");
#[cfg(test)]
const TEST_BUILDER_TOKEN: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";

fn load_builder_token(path: &Path) -> Result<Arc<str>> {
    if !path.is_absolute() {
        bail!("plugin builder token file path must be absolute")
    }
    let metadata = fs::symlink_metadata(path).context("inspect plugin builder token file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != uid
            || metadata.mode() & 0o077 != 0
        {
            bail!("plugin builder token must be a private service-owned regular file")
        }
    }
    #[cfg(not(unix))]
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("plugin builder token must be a regular file")
    }
    if metadata.len() > 64 {
        bail!("plugin builder token file exceeds its size limit")
    }
    let bytes = fs::read(path).context("read private plugin builder token")?;
    let token_bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    validate_builder_token(token_bytes)?;
    let token = std::str::from_utf8(token_bytes).context("plugin builder token must be ASCII")?;
    Ok(Arc::from(token))
}

fn validate_builder_token(token: &[u8]) -> Result<()> {
    if token.len() != BUILDER_TOKEN_BYTES
        || !token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("plugin builder token must be a 43-character base64url credential")
    }
    Ok(())
}

#[derive(Clone)]
pub struct PluginBuilderClient {
    endpoint: Url,
    trust_store: PluginBuilderTrustStore,
    client: reqwest::Client,
    bearer_token: Arc<str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PluginBuilderTrustedKeyStatus {
    pub label: String,
    pub fingerprint: String,
    pub active: bool,
    pub added_at_unix_seconds: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPluginBuilderTrust {
    format_version: u32,
    keys: Vec<PersistedPluginBuilderTrustKey>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPluginBuilderTrustKey {
    label: String,
    fingerprint: String,
    public_key_base64: String,
    active: bool,
    added_at_unix_seconds: u64,
}

#[derive(Clone)]
struct PluginBuilderTrustKey {
    persisted: PersistedPluginBuilderTrustKey,
    verifying_key: VerifyingKey,
}

#[derive(Clone)]
struct PluginBuilderTrustStore {
    path: Option<PathBuf>,
    keys: Arc<RwLock<Vec<PluginBuilderTrustKey>>>,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct PluginBuildRequest<'a> {
    format_version: u32,
    request_id: Uuid,
    plugin_id: &'a str,
    version_requirement: &'a str,
    base_generation_id: Option<Uuid>,
    target_os: &'static str,
    target_arch: &'static str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PluginBuildResponse {
    format_version: u32,
    request_id: Uuid,
    plugin_id: String,
    version_requirement: String,
    base_generation_id: Option<Uuid>,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    artifact_sha256: String,
    attestation: BuilderAttestation,
    attestation_signature: String,
    files: Vec<EncodedGenerationFile>,
    signature: String,
}

/// Versioned builder request for removing one plugin from an exact immutable base generation.
/// This is intentionally separate from install/update v3 so an older builder cannot mistake a
/// removal request for an operation it supports.
#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct PluginRemovalRequest<'a> {
    format_version: u32,
    operation: &'static str,
    request_id: Uuid,
    plugin_id: &'a str,
    base_generation_id: Uuid,
    target_os: &'static str,
    target_arch: &'static str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PluginRemovalResponse {
    format_version: u32,
    operation: String,
    request_id: Uuid,
    plugin_id: String,
    base_generation_id: Uuid,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    artifact_sha256: String,
    attestation: BuilderAttestation,
    attestation_signature: String,
    files: Vec<EncodedGenerationFile>,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EncodedGenerationFile {
    path: String,
    data_base64: String,
}

#[derive(Serialize)]
struct UnsignedPluginBuildResponse<'a> {
    format_version: u32,
    request_id: Uuid,
    plugin_id: &'a str,
    version_requirement: &'a str,
    base_generation_id: Option<Uuid>,
    target_os: &'a str,
    target_arch: &'a str,
    generation_id: Uuid,
    artifact_sha256: &'a str,
    attestation_sha256: &'a str,
}

#[derive(Serialize)]
struct UnsignedPluginRemovalResponse<'a> {
    format_version: u32,
    operation: &'static str,
    request_id: Uuid,
    plugin_id: &'a str,
    base_generation_id: Uuid,
    target_os: &'a str,
    target_arch: &'a str,
    generation_id: Uuid,
    artifact_sha256: &'a str,
    attestation_sha256: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuilderToolchainIdentity {
    rust_toolchain: String,
    rustc: String,
    cargo: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuilderInputIdentity {
    cargo_lock_sha256: String,
    rust_toolchain_sha256: String,
    builder_host: String,
    build_profile: String,
    corec_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuilderAttestation {
    format_version: u32,
    source_digest: String,
    inputs: BuilderInputIdentity,
    toolchain: BuilderToolchainIdentity,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    output_sha256: BTreeMap<String, String>,
}

impl PluginBuilderClient {
    pub fn new_with_trust_store(
        endpoint: &str,
        public_key_path: &Path,
        token_file: &Path,
        ca_certificate: Option<&Path>,
        trust_store_path: &Path,
    ) -> Result<Self> {
        let trusted_key = load_public_key(public_key_path)?;
        let bearer_token = load_builder_token(token_file)?;
        let trust_store = PluginBuilderTrustStore::load_or_seed(trust_store_path, trusted_key)?;
        Self::with_trust_store(endpoint, trust_store, bearer_token, ca_certificate)
    }

    #[cfg(test)]
    fn with_trusted_key(
        endpoint: &str,
        trusted_key: VerifyingKey,
        ca_certificate: Option<&Path>,
    ) -> Result<Self> {
        Self::with_trust_store(
            endpoint,
            PluginBuilderTrustStore::in_memory(trusted_key),
            Arc::from(TEST_BUILDER_TOKEN),
            ca_certificate,
        )
    }

    fn with_trust_store(
        endpoint: &str,
        trust_store: PluginBuilderTrustStore,
        bearer_token: Arc<str>,
        ca_certificate: Option<&Path>,
    ) -> Result<Self> {
        let endpoint = Url::parse(endpoint).context("parse configured plugin builder URL")?;
        if endpoint.scheme() != "https"
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            bail!("configured plugin builder must be HTTPS without credentials, query, or fragment")
        }
        let mut client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300));
        if let Some(path) = ca_certificate {
            let pem = fs::read(path).context("read configured plugin builder CA certificate")?;
            client = client.add_root_certificate(
                reqwest::Certificate::from_pem(&pem)
                    .context("parse configured plugin builder CA certificate")?,
            );
        }
        Ok(Self {
            endpoint,
            trust_store,
            bearer_token,
            client: client
                .build()
                .context("build plugin builder HTTPS client")?,
        })
    }

    pub fn trust_status(&self) -> Result<Vec<PluginBuilderTrustedKeyStatus>> {
        self.trust_store.status()
    }

    pub fn add_trusted_key(
        &self,
        label: &str,
        public_key_base64: &str,
        fingerprint_confirmation: &str,
    ) -> Result<PluginBuilderTrustedKeyStatus> {
        self.trust_store
            .add(label, public_key_base64, fingerprint_confirmation)
    }

    pub fn revoke_trusted_key(&self, fingerprint: &str) -> Result<PluginBuilderTrustedKeyStatus> {
        self.trust_store.revoke(fingerprint)
    }

    /// Build or recover one durable daemon job. Reusing its request ID lets a remote builder
    /// deduplicate retries after a daemon restart or a lost HTTPS response.
    pub async fn build_generation_with_request_id(
        &self,
        plugin_id: &str,
        version_requirement: &str,
        base_generation_id: Option<Uuid>,
        request_id: Uuid,
    ) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
        validate_plugin_id(plugin_id)?;
        if request_id.is_nil() {
            bail!("plugin builder request ID must not be nil")
        }
        let requirement = semver::VersionReq::parse(version_requirement)
            .context("plugin version requirement is invalid")?;
        let normalized_requirement = requirement.to_string();
        let request = PluginBuildRequest {
            format_version: PLUGIN_BUILD_PROTOCOL_VERSION,
            request_id,
            plugin_id,
            version_requirement: &normalized_requirement,
            base_generation_id,
            target_os: std::env::consts::OS,
            target_arch: std::env::consts::ARCH,
        };
        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(self.bearer_token.as_ref())
            .json(&request)
            .send()
            .await
            .context("request signed plugin generation from configured builder")?;
        if !response.status().is_success() {
            bail!(
                "configured plugin builder returned HTTP {}",
                response.status()
            )
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_BUILDER_RESPONSE_BYTES as u64)
        {
            bail!("configured plugin builder response exceeds the size limit")
        }
        let mut response_body = Vec::with_capacity(
            response
                .content_length()
                .unwrap_or_default()
                .min(MAX_BUILDER_RESPONSE_BYTES as u64) as usize,
        );
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .context("read configured plugin builder response")?
        {
            if response_body.len().saturating_add(chunk.len()) > MAX_BUILDER_RESPONSE_BYTES {
                bail!("configured plugin builder response exceeds the size limit")
            }
            response_body.extend_from_slice(&chunk);
        }
        let response: PluginBuildResponse = serde_json::from_slice(&response_body)
            .context("parse signed plugin builder response")?;
        let trusted_keys = self.trust_store.active_keys()?;
        #[cfg(test)]
        let primary_key = trusted_keys
            .first()
            .context("plugin builder has no active trusted response keys")?;
        verify_build_response_with_keys(
            response,
            BuildResponseExpectation {
                request_id,
                plugin_id,
                version_requirement: &normalized_requirement,
                base_generation_id,
                target_os: std::env::consts::OS,
                target_arch: std::env::consts::ARCH,
                #[cfg(test)]
                trusted_key: primary_key,
            },
            &trusted_keys,
        )
    }

    /// Remove a plugin for one durable daemon job. The persisted job UUID is the idempotency key
    /// across retries; the signed v4 response must bind that same key and exact base generation.
    pub async fn remove_plugin_with_request_id(
        &self,
        plugin_id: &str,
        base_generation_id: Uuid,
        request_id: Uuid,
    ) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
        validate_plugin_id(plugin_id)?;
        if base_generation_id.is_nil() {
            bail!("plugin removal requires a non-nil exact base generation ID")
        }
        if request_id.is_nil() {
            bail!("plugin builder request ID must not be nil")
        }
        let request = PluginRemovalRequest {
            format_version: PLUGIN_REMOVAL_PROTOCOL_VERSION,
            operation: PLUGIN_REMOVAL_OPERATION,
            request_id,
            plugin_id,
            base_generation_id,
            target_os: std::env::consts::OS,
            target_arch: std::env::consts::ARCH,
        };
        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(self.bearer_token.as_ref())
            .json(&request)
            .send()
            .await
            .context("request signed plugin-removal generation from configured builder")?;
        if !response.status().is_success() {
            bail!(
                "configured plugin builder returned HTTP {} for the versioned removal protocol",
                response.status()
            )
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_BUILDER_RESPONSE_BYTES as u64)
        {
            bail!("plugin-removal builder response exceeds the size limit")
        }
        let mut response_body = Vec::with_capacity(
            response
                .content_length()
                .unwrap_or_default()
                .min(MAX_BUILDER_RESPONSE_BYTES as u64) as usize,
        );
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .context("read plugin-removal builder response")?
        {
            if response_body.len().saturating_add(chunk.len()) > MAX_BUILDER_RESPONSE_BYTES {
                bail!("plugin-removal builder response exceeds the size limit")
            }
            response_body.extend_from_slice(&chunk);
        }
        let response: PluginRemovalResponse = serde_json::from_slice(&response_body)
            .context("parse signed plugin-removal builder response")?;
        let trusted_keys = self.trust_store.active_keys()?;
        #[cfg(test)]
        let primary_key = trusted_keys
            .first()
            .context("plugin builder has no active trusted response keys")?;
        verify_removal_response_with_keys(
            response,
            PluginRemovalExpectation {
                request_id,
                plugin_id,
                base_generation_id,
                target_os: std::env::consts::OS,
                target_arch: std::env::consts::ARCH,
                #[cfg(test)]
                trusted_key: primary_key,
            },
            &trusted_keys,
        )
    }
}

impl PluginBuilderTrustStore {
    #[cfg(test)]
    fn in_memory(key: VerifyingKey) -> Self {
        let record = trusted_key_record("config-pinned", key);
        Self {
            path: None,
            keys: Arc::new(RwLock::new(vec![record])),
        }
    }

    fn load_or_seed(path: &Path, initial_key: VerifyingKey) -> Result<Self> {
        if !path.is_absolute() {
            bail!("plugin builder trust store path must be absolute")
        }
        let keys = if path.exists() {
            load_trust_records(path)?
        } else {
            let keys = vec![trusted_key_record("config-pinned", initial_key)];
            persist_trust_records(path, &keys)?;
            keys
        };
        if keys.is_empty() || !keys.iter().any(|key| key.persisted.active) {
            bail!("plugin builder trust store must contain an active public key")
        }
        if keys.len() > MAX_TRUSTED_BUILDER_KEYS {
            bail!("plugin builder trust store exceeds its key count limit")
        }
        Ok(Self {
            path: Some(path.to_path_buf()),
            keys: Arc::new(RwLock::new(keys)),
        })
    }

    fn status(&self) -> Result<Vec<PluginBuilderTrustedKeyStatus>> {
        Ok(self
            .keys
            .read()
            .map_err(|_| anyhow::anyhow!("plugin builder trust store lock is poisoned"))?
            .iter()
            .map(|key| PluginBuilderTrustedKeyStatus {
                label: key.persisted.label.clone(),
                fingerprint: key.persisted.fingerprint.clone(),
                active: key.persisted.active,
                added_at_unix_seconds: key.persisted.added_at_unix_seconds,
            })
            .collect())
    }

    fn active_keys(&self) -> Result<Vec<VerifyingKey>> {
        Ok(self
            .keys
            .read()
            .map_err(|_| anyhow::anyhow!("plugin builder trust store lock is poisoned"))?
            .iter()
            .filter(|key| key.persisted.active)
            .map(|key| key.verifying_key)
            .collect())
    }

    fn add(
        &self,
        label: &str,
        public_key_base64: &str,
        fingerprint_confirmation: &str,
    ) -> Result<PluginBuilderTrustedKeyStatus> {
        let label = label.trim();
        if label.is_empty()
            || label.len() > 64
            || label.chars().any(char::is_control)
            || public_key_base64.is_empty()
            || public_key_base64.len() > 128
            || public_key_base64.trim() != public_key_base64
        {
            bail!("plugin builder key label or public key encoding is invalid")
        }
        let key_bytes = BASE64
            .decode(public_key_base64)
            .context("decode public Ed25519 key")?;
        let key_bytes: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .context("public Ed25519 key must be exactly 32 bytes")?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).context("public Ed25519 key is invalid")?;
        let fingerprint = fingerprint(&key_bytes);
        if fingerprint_confirmation != fingerprint {
            bail!("public key fingerprint confirmation does not match")
        }
        let record = PluginBuilderTrustKey {
            persisted: PersistedPluginBuilderTrustKey {
                label: label.to_owned(),
                fingerprint: fingerprint.clone(),
                public_key_base64: BASE64.encode(key_bytes),
                active: true,
                added_at_unix_seconds: unix_time_seconds()?,
            },
            verifying_key,
        };
        let mut keys = self
            .keys
            .write()
            .map_err(|_| anyhow::anyhow!("plugin builder trust store lock is poisoned"))?;
        if keys.len() >= MAX_TRUSTED_BUILDER_KEYS {
            bail!("plugin builder trust store has reached its key limit")
        }
        if keys
            .iter()
            .any(|existing| existing.persisted.fingerprint == fingerprint)
        {
            bail!("this public key fingerprint is already present")
        }
        let mut next = keys.clone();
        next.push(record.clone());
        self.persist(&next)?;
        *keys = next;
        Ok(PluginBuilderTrustedKeyStatus {
            label: record.persisted.label,
            fingerprint: record.persisted.fingerprint,
            active: true,
            added_at_unix_seconds: record.persisted.added_at_unix_seconds,
        })
    }

    fn revoke(&self, fingerprint: &str) -> Result<PluginBuilderTrustedKeyStatus> {
        if fingerprint.len() != 64
            || !fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            bail!("plugin builder key fingerprint is invalid")
        }
        let mut keys = self
            .keys
            .write()
            .map_err(|_| anyhow::anyhow!("plugin builder trust store lock is poisoned"))?;
        let Some(index) = keys
            .iter()
            .position(|key| key.persisted.fingerprint == fingerprint)
        else {
            bail!("plugin builder key fingerprint was not found")
        };
        if !keys[index].persisted.active {
            bail!("plugin builder key is already revoked")
        }
        if keys.iter().filter(|key| key.persisted.active).count() <= 1 {
            bail!("cannot revoke the last active plugin builder trust key")
        }
        let mut next = keys.clone();
        next[index].persisted.active = false;
        self.persist(&next)?;
        *keys = next;
        let record = &keys[index].persisted;
        Ok(PluginBuilderTrustedKeyStatus {
            label: record.label.clone(),
            fingerprint: record.fingerprint.clone(),
            active: false,
            added_at_unix_seconds: record.added_at_unix_seconds,
        })
    }

    fn persist(&self, keys: &[PluginBuilderTrustKey]) -> Result<()> {
        if let Some(path) = &self.path {
            persist_trust_records(path, keys)?;
        }
        Ok(())
    }
}

fn trusted_key_record(label: &str, key: VerifyingKey) -> PluginBuilderTrustKey {
    let bytes = key.to_bytes();
    PluginBuilderTrustKey {
        persisted: PersistedPluginBuilderTrustKey {
            label: label.to_owned(),
            fingerprint: fingerprint(&bytes),
            public_key_base64: BASE64.encode(bytes),
            active: true,
            added_at_unix_seconds: unix_time_seconds().unwrap_or_default(),
        },
        verifying_key: key,
    }
}

fn fingerprint(public_key: &[u8; 32]) -> String {
    hex(&Sha256::digest(public_key))
}

fn unix_time_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

fn load_trust_records(path: &Path) -> Result<Vec<PluginBuilderTrustKey>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let metadata = fs::symlink_metadata(path).context("inspect plugin builder trust store")?;
    let parent = path
        .parent()
        .context("plugin builder trust store has no parent directory")?;
    let parent_metadata =
        fs::symlink_metadata(parent).context("inspect plugin builder trust directory")?;
    if !metadata.file_type().is_file()
        || !parent_metadata.file_type().is_dir()
        || metadata.uid() != parent_metadata.uid()
        || metadata.mode() & 0o077 != 0
        || parent_metadata.mode() & 0o022 != 0
        || metadata.len() > MAX_TRUST_FILE_BYTES as u64
    {
        bail!("plugin builder trust store has unsafe ownership, permissions, or size")
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open plugin builder trust store without following symlinks")?;
    let opened_metadata = file.metadata()?;
    if !opened_metadata.is_file()
        || opened_metadata.dev() != metadata.dev()
        || opened_metadata.ino() != metadata.ino()
        || opened_metadata.uid() != metadata.uid()
        || opened_metadata.mode() & 0o077 != 0
    {
        bail!("plugin builder trust store changed while opening")
    }
    let mut bytes = Vec::with_capacity(opened_metadata.len() as usize);
    file.take((MAX_TRUST_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TRUST_FILE_BYTES {
        bail!("plugin builder trust store exceeds its size limit")
    }
    let persisted: PersistedPluginBuilderTrust =
        serde_json::from_slice(&bytes).context("parse plugin builder trust store")?;
    if persisted.format_version != TRUST_FILE_FORMAT_VERSION
        || persisted.keys.is_empty()
        || persisted.keys.len() > MAX_TRUSTED_BUILDER_KEYS
    {
        bail!("plugin builder trust store format or key count is invalid")
    }
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(persisted.keys.len());
    for key in persisted.keys {
        validate_trust_label(&key.label)?;
        let bytes = BASE64
            .decode(&key.public_key_base64)
            .context("decode public key in plugin builder trust store")?;
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .context("stored builder public key must be exactly 32 bytes")?;
        let actual_fingerprint = fingerprint(&bytes);
        if key.fingerprint != actual_fingerprint || !seen.insert(actual_fingerprint.clone()) {
            bail!("plugin builder trust store has an invalid or duplicate fingerprint")
        }
        let verifying_key = VerifyingKey::from_bytes(&bytes)
            .context("stored plugin builder public key is invalid")?;
        keys.push(PluginBuilderTrustKey {
            persisted: key,
            verifying_key,
        });
    }
    if !keys.iter().any(|key| key.persisted.active) {
        bail!("plugin builder trust store has no active key")
    }
    Ok(keys)
}

fn persist_trust_records(path: &Path, keys: &[PluginBuilderTrustKey]) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = path
        .parent()
        .context("plugin builder trust store has no parent directory")?;
    let parent_metadata =
        fs::symlink_metadata(parent).context("inspect plugin builder trust directory")?;
    if !parent_metadata.file_type().is_dir() || parent_metadata.mode() & 0o022 != 0 {
        bail!("plugin builder trust directory must be a non-writable real directory")
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file()
                || metadata.uid() != parent_metadata.uid()
                || metadata.mode() & 0o077 != 0
            {
                bail!("plugin builder trust store has unsafe ownership or permissions")
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect plugin builder trust store"),
    }
    let persisted = PersistedPluginBuilderTrust {
        format_version: TRUST_FILE_FORMAT_VERSION,
        keys: keys.iter().map(|key| key.persisted.clone()).collect(),
    };
    let bytes = serde_json::to_vec_pretty(&persisted)?;
    if bytes.len() > MAX_TRUST_FILE_BYTES {
        bail!("plugin builder trust store exceeds its size limit")
    }
    let temporary = parent.join(format!(".plugin-builder-trust-{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)
            .context("create temporary plugin builder trust store")?;
        file.write_all(&bytes)
            .context("write plugin builder trust store")?;
        file.sync_all().context("sync plugin builder trust store")?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
        fs::rename(&temporary, path).context("publish plugin builder trust store")?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn validate_trust_label(label: &str) -> Result<()> {
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        bail!("plugin builder key label is invalid")
    }
    Ok(())
}

#[derive(Deserialize)]
struct GenerationAttestationIdentity {
    id: Uuid,
    target_os: String,
    target_arch: String,
    source_digest: String,
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn verify_builder_attestation(
    attestation: &BuilderAttestation,
    signature_hex: &str,
    manifest: &GenerationAttestationIdentity,
    files: &[GenerationArtifactFile],
    trusted_keys: &[VerifyingKey],
) -> Result<String> {
    if attestation.format_version != 2
        || attestation.source_digest != manifest.source_digest
        || attestation.source_digest != env!("HOMEKHELPER_SOURCE_DIGEST")
        || attestation.generation_id != manifest.id
        || attestation.target_os != manifest.target_os
        || attestation.target_arch != manifest.target_arch
        || attestation.output_sha256.len() != files.len()
        || !valid_sha256(&attestation.source_digest)
    {
        bail!("builder attestation does not match its generation")
    }
    for identity in [
        &attestation.toolchain.rust_toolchain,
        &attestation.toolchain.rustc,
        &attestation.toolchain.cargo,
    ] {
        if identity.is_empty() || identity.len() > 1024 || identity.chars().any(char::is_control) {
            bail!("builder attestation toolchain identity is invalid")
        }
    }
    let pinned_toolchain = PINNED_RUST_TOOLCHAIN_CONFIG
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if attestation.toolchain.rust_toolchain != pinned_toolchain {
        bail!("builder attestation does not match the pinned Rust toolchain configuration")
    }
    let pinned_lock_sha256 = hex(&Sha256::digest(include_bytes!("../../../Cargo.lock")));
    let pinned_toolchain_sha256 = hex(&Sha256::digest(include_bytes!(
        "../../../rust-toolchain.toml"
    )));
    if attestation.inputs.cargo_lock_sha256 != pinned_lock_sha256
        || attestation.inputs.rust_toolchain_sha256 != pinned_toolchain_sha256
        || !valid_sha256(&attestation.inputs.corec_sha256)
    {
        bail!("builder attestation does not match the pinned lockfile and toolchain inputs")
    }
    for identity in [
        &attestation.inputs.builder_host,
        &attestation.inputs.build_profile,
    ] {
        if identity.is_empty()
            || identity.len() > 128
            || !identity
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            bail!("builder attestation input identity is invalid")
        }
    }
    let pinned_channel = PINNED_RUST_TOOLCHAIN_CONFIG
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name.trim() == "channel").then(|| value.trim().trim_matches('"'))
        })
        .context("pinned Rust toolchain configuration has no channel")?;
    if pinned_channel.starts_with("1.")
        && (!attestation
            .toolchain
            .rustc
            .starts_with(&format!("rustc {pinned_channel} "))
            || !attestation
                .toolchain
                .cargo
                .starts_with(&format!("cargo {pinned_channel} ")))
    {
        bail!("builder toolchain versions do not match the pinned channel")
    }
    let mut output_sha256 = BTreeMap::new();
    for file in files {
        output_sha256.insert(file.path.clone(), hex(&Sha256::digest(&file.contents)));
    }
    if output_sha256 != attestation.output_sha256
        || attestation
            .output_sha256
            .values()
            .any(|digest| !valid_sha256(digest))
    {
        bail!("builder attestation output digests do not match the returned files")
    }
    let attestation_bytes = serde_json::to_vec(attestation)?;
    let signature_bytes =
        decode_hex::<64>(signature_hex).context("builder attestation signature is invalid")?;
    let signature = Signature::from_bytes(&signature_bytes);
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|key| key.verify(&attestation_bytes, &signature).is_ok())
    {
        bail!("builder attestation signature is not trusted")
    }
    Ok(hex(&Sha256::digest(attestation_bytes)))
}

struct BuildResponseExpectation<'a> {
    request_id: Uuid,
    plugin_id: &'a str,
    version_requirement: &'a str,
    base_generation_id: Option<Uuid>,
    target_os: &'a str,
    target_arch: &'a str,
    #[cfg(test)]
    trusted_key: &'a VerifyingKey,
}

#[cfg(test)]
fn verify_build_response(
    response: PluginBuildResponse,
    expected: BuildResponseExpectation<'_>,
) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
    let trusted_key = expected.trusted_key;
    verify_build_response_with_keys(response, expected, std::slice::from_ref(trusted_key))
}

fn verify_build_response_with_keys(
    response: PluginBuildResponse,
    expected: BuildResponseExpectation<'_>,
    trusted_keys: &[VerifyingKey],
) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
    if response.format_version != PLUGIN_BUILD_PROTOCOL_VERSION
        || response.request_id != expected.request_id
        || response.plugin_id != expected.plugin_id
        || response.version_requirement != expected.version_requirement
        || response.base_generation_id != expected.base_generation_id
        || response.target_os != expected.target_os
        || response.target_arch != expected.target_arch
    {
        bail!("plugin builder response does not match the submitted request")
    }
    if response.generation_id.is_nil()
        || response.base_generation_id == Some(response.generation_id)
    {
        bail!("plugin builder must return a distinct non-nil generation ID")
    }
    let files = decode_generation_files(response.files)?;
    let manifest_bytes = files
        .iter()
        .find(|file| file.path == "generation.json")
        .map(|file| file.contents.as_slice())
        .context("plugin builder generation manifest is missing")?;
    let manifest: GenerationAttestationIdentity =
        serde_json::from_slice(manifest_bytes).context("parse builder generation manifest")?;
    if manifest.id != response.generation_id
        || manifest.target_os != response.target_os
        || manifest.target_arch != response.target_arch
        || !valid_sha256(&manifest.source_digest)
    {
        bail!("plugin builder response does not match its generation manifest")
    }
    let attestation_sha256 = verify_builder_attestation(
        &response.attestation,
        &response.attestation_signature,
        &manifest,
        &files,
        trusted_keys,
    )?;
    let digest = generation_bundle_digest(&files)?;
    if hex(&digest) != response.artifact_sha256 {
        bail!("plugin builder generation artifact digest does not match")
    }
    let unsigned = UnsignedPluginBuildResponse {
        format_version: response.format_version,
        request_id: response.request_id,
        plugin_id: &response.plugin_id,
        version_requirement: &response.version_requirement,
        base_generation_id: response.base_generation_id,
        target_os: &response.target_os,
        target_arch: &response.target_arch,
        generation_id: response.generation_id,
        artifact_sha256: &response.artifact_sha256,
        attestation_sha256: &attestation_sha256,
    };
    let signature_bytes = decode_hex::<64>(&response.signature)
        .context("plugin builder response signature is invalid")?;
    let unsigned = serde_json::to_vec(&unsigned)?;
    let signature = Signature::from_bytes(&signature_bytes);
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|key| key.verify(&unsigned, &signature).is_ok())
    {
        bail!("plugin builder response signature is not trusted")
    }
    Ok((response.generation_id, files))
}

struct PluginRemovalExpectation<'a> {
    request_id: Uuid,
    plugin_id: &'a str,
    base_generation_id: Uuid,
    target_os: &'a str,
    target_arch: &'a str,
    #[cfg(test)]
    trusted_key: &'a VerifyingKey,
}

#[cfg(test)]
fn verify_removal_response(
    response: PluginRemovalResponse,
    expected: PluginRemovalExpectation<'_>,
) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
    let trusted_key = expected.trusted_key;
    verify_removal_response_with_keys(response, expected, std::slice::from_ref(trusted_key))
}

fn verify_removal_response_with_keys(
    response: PluginRemovalResponse,
    expected: PluginRemovalExpectation<'_>,
    trusted_keys: &[VerifyingKey],
) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
    if response.format_version != PLUGIN_REMOVAL_PROTOCOL_VERSION
        || response.operation != PLUGIN_REMOVAL_OPERATION
        || response.request_id != expected.request_id
        || response.plugin_id != expected.plugin_id
        || response.base_generation_id != expected.base_generation_id
        || response.target_os != expected.target_os
        || response.target_arch != expected.target_arch
    {
        bail!("plugin-removal builder response does not match the submitted request")
    }
    if response.generation_id.is_nil() || response.generation_id == expected.base_generation_id {
        bail!("plugin-removal builder must return a distinct non-nil generation ID")
    }
    let files = decode_generation_files(response.files)?;
    let manifest_bytes = files
        .iter()
        .find(|file| file.path == "generation.json")
        .map(|file| file.contents.as_slice())
        .context("plugin-removal generation manifest is missing")?;
    let manifest: GenerationAttestationIdentity = serde_json::from_slice(manifest_bytes)
        .context("parse plugin-removal generation manifest")?;
    if manifest.id != response.generation_id
        || manifest.target_os != response.target_os
        || manifest.target_arch != response.target_arch
        || !valid_sha256(&manifest.source_digest)
    {
        bail!("plugin-removal response does not match its generation manifest")
    }
    let attestation_sha256 = verify_builder_attestation(
        &response.attestation,
        &response.attestation_signature,
        &manifest,
        &files,
        trusted_keys,
    )?;
    let digest = generation_bundle_digest(&files)?;
    if hex(&digest) != response.artifact_sha256 {
        bail!("plugin-removal generation artifact digest does not match")
    }
    let unsigned = UnsignedPluginRemovalResponse {
        format_version: response.format_version,
        operation: PLUGIN_REMOVAL_OPERATION,
        request_id: response.request_id,
        plugin_id: &response.plugin_id,
        base_generation_id: response.base_generation_id,
        target_os: &response.target_os,
        target_arch: &response.target_arch,
        generation_id: response.generation_id,
        artifact_sha256: &response.artifact_sha256,
        attestation_sha256: &attestation_sha256,
    };
    let signature_bytes = decode_hex::<64>(&response.signature)
        .context("plugin-removal builder signature is invalid")?;
    let unsigned = serde_json::to_vec(&unsigned)?;
    let signature = Signature::from_bytes(&signature_bytes);
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|key| key.verify(&unsigned, &signature).is_ok())
    {
        bail!("plugin-removal builder signature is not trusted")
    }
    Ok((response.generation_id, files))
}

fn decode_generation_files(
    files: Vec<EncodedGenerationFile>,
) -> Result<Vec<GenerationArtifactFile>> {
    if files.is_empty() || files.len() > MAX_GENERATION_FILES {
        bail!("plugin builder returned an invalid generation file count")
    }
    let mut total = 0usize;
    let mut paths = BTreeSet::new();
    let mut decoded = Vec::with_capacity(files.len());
    for file in files {
        validate_artifact_path(&file.path)?;
        if !paths.insert(file.path.clone()) {
            bail!("plugin builder generation contains a duplicate path")
        }
        let contents = BASE64
            .decode(file.data_base64)
            .context("plugin builder generation file is not base64")?;
        total = total
            .checked_add(contents.len())
            .context("plugin builder generation size overflow")?;
        if total > MAX_GENERATION_BYTES {
            bail!("plugin builder generation exceeds the size limit")
        }
        decoded.push(GenerationArtifactFile {
            path: file.path,
            contents,
        });
    }
    if !decoded.iter().any(|file| file.path == "generation.json") {
        bail!("plugin builder generation does not contain generation.json")
    }
    Ok(decoded)
}

fn validate_artifact_path(path: &str) -> Result<()> {
    let relative = Path::new(path);
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || relative.components().next().is_none()
        || !relative
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        bail!("plugin builder returned an unsafe generation path")
    }
    Ok(())
}

fn generation_bundle_digest(files: &[GenerationArtifactFile]) -> Result<[u8; 32]> {
    let mut sorted = files.iter().collect::<Vec<_>>();
    sorted.sort_by(|left, right| left.path.cmp(&right.path));
    let mut hasher = Sha256::new();
    let mut previous: Option<&str> = None;
    for file in sorted {
        validate_artifact_path(&file.path)?;
        if previous == Some(file.path.as_str()) {
            bail!("plugin builder generation contains a duplicate path")
        }
        previous = Some(&file.path);
        hasher.update((file.path.len() as u64).to_be_bytes());
        hasher.update(file.path.as_bytes());
        hasher.update((file.contents.len() as u64).to_be_bytes());
        hasher.update(&file.contents);
    }
    Ok(hasher.finalize().into())
}

fn validate_plugin_id(plugin_id: &str) -> Result<()> {
    if plugin_id.is_empty()
        || plugin_id.len() > 128
        || !plugin_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("plugin identifier is invalid")
    }
    Ok(())
}

fn load_public_key(path: &Path) -> Result<VerifyingKey> {
    let bytes = read_trusted_key_file(path)?;
    let bytes = if bytes.len() == 32 {
        bytes
    } else {
        let value = std::str::from_utf8(&bytes)
            .context("plugin builder public key must be raw 32-byte or hexadecimal text")?
            .trim();
        decode_hex::<32>(value)
            .context("plugin builder public key must be raw 32-byte or hexadecimal text")?
            .to_vec()
    };
    let public_key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("plugin builder public key must be exactly 32 bytes")?;
    VerifyingKey::from_bytes(&public_key).context("plugin builder public key is invalid")
}

#[cfg(unix)]
fn read_trusted_key_file(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if !path.is_absolute() {
        bail!("plugin builder public key path must be absolute")
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open locally pinned plugin builder public key")?;
    let metadata = file
        .metadata()
        .context("inspect locally pinned plugin builder public key")?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        bail!(
            "plugin builder public key must be a root-owned regular file not writable by group or others"
        )
    }
    if metadata.len() > 256 {
        bail!("plugin builder public key file exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(257)
        .read_to_end(&mut bytes)
        .context("read locally pinned plugin builder public key")?;
    if bytes.len() > 256 {
        bail!("plugin builder public key file exceeds its size limit")
    }
    Ok(bytes)
}

#[cfg(not(unix))]
fn read_trusted_key_file(_: &Path) -> Result<Vec<u8>> {
    bail!("plugin builder trust pins require a Unix permission model")
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        bail!("hexadecimal value has an invalid length")
    }
    let mut decoded = [0u8; N];
    for (index, output) in decoded.iter_mut().enumerate() {
        let byte = &value[index * 2..index * 2 + 2];
        *output = u8::from_str_radix(byte, 16).context("hexadecimal value is malformed")?;
    }
    Ok(decoded)
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_manifest(generation_id: Uuid) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": generation_id,
            "target_os": std::env::consts::OS,
            "target_arch": std::env::consts::ARCH,
            "source_digest": env!("HOMEKHELPER_SOURCE_DIGEST"),
        }))
        .unwrap()
    }

    fn test_attestation(
        files: &[GenerationArtifactFile],
        generation_id: Uuid,
    ) -> BuilderAttestation {
        BuilderAttestation {
            format_version: 2,
            source_digest: env!("HOMEKHELPER_SOURCE_DIGEST").into(),
            inputs: BuilderInputIdentity {
                cargo_lock_sha256: hex(&Sha256::digest(include_bytes!("../../../Cargo.lock"))),
                rust_toolchain_sha256: hex(&Sha256::digest(include_bytes!(
                    "../../../rust-toolchain.toml"
                ))),
                builder_host: env!("HOMEKHELPER_BUILDER_HOST").into(),
                build_profile: env!("HOMEKHELPER_BUILD_PROFILE").into(),
                corec_sha256: "c".repeat(64),
            },
            toolchain: BuilderToolchainIdentity {
                rust_toolchain: PINNED_RUST_TOOLCHAIN_CONFIG
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
                rustc: "rustc 1.97.1 (test build)".into(),
                cargo: "cargo 1.97.1 (test build)".into(),
            },
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
            generation_id,
            output_sha256: files
                .iter()
                .map(|file| (file.path.clone(), hex(&Sha256::digest(&file.contents))))
                .collect(),
        }
    }

    fn sign_test_attestation(
        attestation: &BuilderAttestation,
        signing_key: &SigningKey,
    ) -> (String, String) {
        let bytes = serde_json::to_vec(attestation).unwrap();
        (
            hex(&Sha256::digest(&bytes)),
            hex(&signing_key.sign(&bytes).to_bytes()),
        )
    }

    fn signed_response() -> (PluginBuildResponse, SigningKey, Uuid) {
        signed_response_with_ids(Uuid::new_v4(), Some(Uuid::new_v4()))
    }

    fn signed_response_with_ids(
        generation_id: Uuid,
        base_generation_id: Option<Uuid>,
    ) -> (PluginBuildResponse, SigningKey, Uuid) {
        let signing_key = SigningKey::from_bytes(&[7; 32]);
        let request_id = Uuid::new_v4();
        let files = vec![GenerationArtifactFile {
            path: "generation.json".into(),
            contents: test_manifest(generation_id),
        }];
        let artifact_sha256 = hex(&generation_bundle_digest(&files).unwrap());
        let attestation = test_attestation(&files, generation_id);
        let (attestation_sha256, attestation_signature) =
            sign_test_attestation(&attestation, &signing_key);
        let unsigned = UnsignedPluginBuildResponse {
            format_version: PLUGIN_BUILD_PROTOCOL_VERSION,
            request_id,
            plugin_id: "example.notify",
            version_requirement: "^1.2.0",
            base_generation_id,
            target_os: std::env::consts::OS,
            target_arch: std::env::consts::ARCH,
            generation_id,
            artifact_sha256: &artifact_sha256,
            attestation_sha256: &attestation_sha256,
        };
        let signature = hex(&signing_key
            .sign(&serde_json::to_vec(&unsigned).unwrap())
            .to_bytes());
        let response = PluginBuildResponse {
            format_version: PLUGIN_BUILD_PROTOCOL_VERSION,
            request_id,
            plugin_id: "example.notify".into(),
            version_requirement: "^1.2.0".into(),
            base_generation_id,
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
            generation_id,
            artifact_sha256,
            attestation,
            attestation_signature,
            files: files
                .into_iter()
                .map(|file| EncodedGenerationFile {
                    path: file.path,
                    data_base64: BASE64.encode(file.contents),
                })
                .collect(),
            signature,
        };
        (response, signing_key, request_id)
    }

    fn signed_removal_response() -> (PluginRemovalResponse, SigningKey, Uuid, Uuid) {
        let signing_key = SigningKey::from_bytes(&[17; 32]);
        let request_id = Uuid::new_v4();
        let base_generation_id = Uuid::new_v4();
        let generation_id = Uuid::new_v4();
        let files = vec![GenerationArtifactFile {
            path: "generation.json".into(),
            contents: test_manifest(generation_id),
        }];
        let artifact_sha256 = hex(&generation_bundle_digest(&files).unwrap());
        let attestation = test_attestation(&files, generation_id);
        let (attestation_sha256, attestation_signature) =
            sign_test_attestation(&attestation, &signing_key);
        let unsigned = UnsignedPluginRemovalResponse {
            format_version: PLUGIN_REMOVAL_PROTOCOL_VERSION,
            operation: PLUGIN_REMOVAL_OPERATION,
            request_id,
            plugin_id: "example.notify",
            base_generation_id,
            target_os: std::env::consts::OS,
            target_arch: std::env::consts::ARCH,
            generation_id,
            artifact_sha256: &artifact_sha256,
            attestation_sha256: &attestation_sha256,
        };
        let signature = hex(&signing_key
            .sign(&serde_json::to_vec(&unsigned).unwrap())
            .to_bytes());
        let response = PluginRemovalResponse {
            format_version: PLUGIN_REMOVAL_PROTOCOL_VERSION,
            operation: PLUGIN_REMOVAL_OPERATION.into(),
            request_id,
            plugin_id: "example.notify".into(),
            base_generation_id,
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
            generation_id,
            artifact_sha256,
            attestation,
            attestation_signature,
            files: files
                .into_iter()
                .map(|file| EncodedGenerationFile {
                    path: file.path,
                    data_base64: BASE64.encode(file.contents),
                })
                .collect(),
            signature,
        };
        (response, signing_key, request_id, base_generation_id)
    }

    #[test]
    fn plugin_removal_request_is_versioned_and_binds_exact_base_and_target() {
        let request_id = Uuid::new_v4();
        let base_generation_id = Uuid::new_v4();
        let request = PluginRemovalRequest {
            format_version: PLUGIN_REMOVAL_PROTOCOL_VERSION,
            operation: PLUGIN_REMOVAL_OPERATION,
            request_id,
            plugin_id: "example.notify",
            base_generation_id,
            target_os: std::env::consts::OS,
            target_arch: std::env::consts::ARCH,
        };
        let serialized = serde_json::to_value(request).unwrap();
        assert_eq!(
            serialized["format_version"],
            PLUGIN_REMOVAL_PROTOCOL_VERSION
        );
        assert_eq!(serialized["operation"], PLUGIN_REMOVAL_OPERATION);
        assert_eq!(serialized["request_id"], request_id.to_string());
        assert_eq!(serialized["plugin_id"], "example.notify");
        assert_eq!(
            serialized["base_generation_id"],
            base_generation_id.to_string()
        );
        assert_eq!(serialized["target_os"], std::env::consts::OS);
        assert_eq!(serialized["target_arch"], std::env::consts::ARCH);
        assert!(serialized.get("version_requirement").is_none());
    }

    #[test]
    fn plugin_removal_response_binds_request_operation_base_and_target() {
        let (response, key, request_id, base_generation_id) = signed_removal_response();
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        let (generation_id, files) = verify_removal_response(
            response,
            PluginRemovalExpectation {
                request_id,
                plugin_id: "example.notify",
                base_generation_id,
                target_os: &target_os,
                target_arch: &target_arch,
                trusted_key: &key.verifying_key(),
            },
        )
        .unwrap();
        assert_ne!(generation_id, base_generation_id);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "generation.json");

        let (response, key, request_id, _base_generation_id) = signed_removal_response();
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        assert!(
            verify_removal_response(
                response,
                PluginRemovalExpectation {
                    request_id,
                    plugin_id: "example.notify",
                    base_generation_id: Uuid::new_v4(),
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &key.verifying_key(),
                },
            )
            .is_err()
        );

        let (response, key, _, base_generation_id) = signed_removal_response();
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        assert!(
            verify_removal_response(
                response,
                PluginRemovalExpectation {
                    request_id: Uuid::new_v4(),
                    plugin_id: "example.notify",
                    base_generation_id,
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &key.verifying_key(),
                },
            )
            .is_err()
        );

        let (mut response, key, request_id, base_generation_id) = signed_removal_response();
        response.operation = "install_plugin".into();
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        assert!(
            verify_removal_response(
                response,
                PluginRemovalExpectation {
                    request_id,
                    plugin_id: "example.notify",
                    base_generation_id,
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &key.verifying_key(),
                },
            )
            .is_err()
        );
    }

    #[test]
    fn plugin_removal_response_rejects_digest_and_signature_mismatch() {
        let (mut response, key, request_id, base_generation_id) = signed_removal_response();
        response.files[0].data_base64 = BASE64.encode(b"changed artifact");
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        assert!(
            verify_removal_response(
                response,
                PluginRemovalExpectation {
                    request_id,
                    plugin_id: "example.notify",
                    base_generation_id,
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &key.verifying_key(),
                },
            )
            .is_err()
        );

        let (response, _, request_id, base_generation_id) = signed_removal_response();
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        let untrusted = SigningKey::from_bytes(&[18; 32]);
        assert!(
            verify_removal_response(
                response,
                PluginRemovalExpectation {
                    request_id,
                    plugin_id: "example.notify",
                    base_generation_id,
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &untrusted.verifying_key(),
                },
            )
            .is_err()
        );
    }

    #[test]
    fn builder_envelope_binds_the_selector_and_generation_file_digest() {
        let (response, key, request_id) = signed_response();
        let base_generation_id = response.base_generation_id;
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        let (generation_id, files) = verify_build_response(
            response,
            BuildResponseExpectation {
                request_id,
                plugin_id: "example.notify",
                version_requirement: "^1.2.0",
                base_generation_id,
                target_os: &target_os,
                target_arch: &target_arch,
                trusted_key: &key.verifying_key(),
            },
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "generation.json");
        assert!(!generation_id.is_nil());
    }

    #[test]
    fn builder_install_response_rejects_nil_or_reused_generation_ids() {
        let base_generation_id = Uuid::new_v4();
        for generation_id in [Uuid::nil(), base_generation_id] {
            let (response, key, request_id) =
                signed_response_with_ids(generation_id, Some(base_generation_id));
            let target_os = response.target_os.clone();
            let target_arch = response.target_arch.clone();
            let result = verify_build_response(
                response,
                BuildResponseExpectation {
                    request_id,
                    plugin_id: "example.notify",
                    version_requirement: "^1.2.0",
                    base_generation_id: Some(base_generation_id),
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &key.verifying_key(),
                },
            );
            assert!(
                result.is_err(),
                "accepted install generation ID {generation_id}"
            );
        }
    }

    #[test]
    fn builder_attestation_rejects_output_digest_and_unpinned_toolchain() {
        let (response, signing_key, _) = signed_response();
        let files = decode_generation_files(response.files).unwrap();
        let manifest: GenerationAttestationIdentity =
            serde_json::from_slice(&files[0].contents).unwrap();
        let mut attestation = response.attestation;
        let trusted_key = signing_key.verifying_key();
        attestation
            .output_sha256
            .insert("generation.json".into(), "b".repeat(64));
        let (_, signature) = sign_test_attestation(&attestation, &signing_key);
        assert!(
            verify_builder_attestation(
                &attestation,
                &signature,
                &manifest,
                &files,
                std::slice::from_ref(&trusted_key),
            )
            .is_err()
        );

        let (response, signing_key, _) = signed_response();
        let files = decode_generation_files(response.files).unwrap();
        let manifest: GenerationAttestationIdentity =
            serde_json::from_slice(&files[0].contents).unwrap();
        let mut attestation = response.attestation;
        attestation.source_digest = "b".repeat(64);
        let (_, signature) = sign_test_attestation(&attestation, &signing_key);
        let trusted_key = signing_key.verifying_key();
        assert!(
            verify_builder_attestation(
                &attestation,
                &signature,
                &manifest,
                &files,
                std::slice::from_ref(&trusted_key),
            )
            .is_err()
        );

        let (response, signing_key, _) = signed_response();
        let files = decode_generation_files(response.files).unwrap();
        let manifest: GenerationAttestationIdentity =
            serde_json::from_slice(&files[0].contents).unwrap();
        let mut attestation = response.attestation;
        attestation.toolchain.rustc = "rustc 1.96.0 (untrusted)".into();
        let (_, signature) = sign_test_attestation(&attestation, &signing_key);
        let trusted_key = signing_key.verifying_key();
        assert!(
            verify_builder_attestation(
                &attestation,
                &signature,
                &manifest,
                &files,
                std::slice::from_ref(&trusted_key),
            )
            .is_err()
        );

        let (response, signing_key, _) = signed_response();
        let files = decode_generation_files(response.files).unwrap();
        let manifest: GenerationAttestationIdentity =
            serde_json::from_slice(&files[0].contents).unwrap();
        let mut attestation = response.attestation;
        attestation.inputs.cargo_lock_sha256 = "d".repeat(64);
        let (_, signature) = sign_test_attestation(&attestation, &signing_key);
        let trusted_key = signing_key.verifying_key();
        assert!(
            verify_builder_attestation(
                &attestation,
                &signature,
                &manifest,
                &files,
                std::slice::from_ref(&trusted_key),
            )
            .is_err()
        );
    }

    #[test]
    fn builder_envelope_rejects_wrong_selector_signature_and_tampered_files() {
        let (response, key, request_id) = signed_response();
        let base_generation_id = response.base_generation_id;
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        assert!(
            verify_build_response(
                response,
                BuildResponseExpectation {
                    request_id,
                    plugin_id: "example.other",
                    version_requirement: "^1.2.0",
                    base_generation_id,
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &key.verifying_key(),
                },
            )
            .is_err()
        );

        let (mut response, key, request_id) = signed_response();
        response.files[0].data_base64 = BASE64.encode(b"tampered");
        let base_generation_id = response.base_generation_id;
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        assert!(
            verify_build_response(
                response,
                BuildResponseExpectation {
                    request_id,
                    plugin_id: "example.notify",
                    version_requirement: "^1.2.0",
                    base_generation_id,
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &key.verifying_key(),
                },
            )
            .is_err()
        );

        let (response, _, request_id) = signed_response();
        let base_generation_id = response.base_generation_id;
        let target_os = response.target_os.clone();
        let target_arch = response.target_arch.clone();
        let untrusted = SigningKey::from_bytes(&[8; 32]);
        assert!(
            verify_build_response(
                response,
                BuildResponseExpectation {
                    request_id,
                    plugin_id: "example.notify",
                    version_requirement: "^1.2.0",
                    base_generation_id,
                    target_os: &target_os,
                    target_arch: &target_arch,
                    trusted_key: &untrusted.verifying_key(),
                },
            )
            .is_err()
        );
    }

    #[test]
    fn builder_artifact_paths_and_duplicate_files_are_rejected() {
        let traversal = vec![GenerationArtifactFile {
            path: "../generation.json".into(),
            contents: b"{}".to_vec(),
        }];
        assert!(generation_bundle_digest(&traversal).is_err());

        let duplicate = vec![
            GenerationArtifactFile {
                path: "generation.json".into(),
                contents: b"one".to_vec(),
            },
            GenerationArtifactFile {
                path: "generation.json".into(),
                contents: b"two".to_vec(),
            },
        ];
        assert!(generation_bundle_digest(&duplicate).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn builder_key_loader_refuses_symbolic_link_pins() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("homekhelper-builder-key-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("target.pub");
        let link = root.join("pinned.pub");
        fs::write(&target, [3u8; 32]).unwrap();
        symlink(&target, &link).unwrap();
        assert!(read_trusted_key_file(&link).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn builder_token_loader_requires_private_fixed_format_credentials() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root =
            std::env::temp_dir().join(format!("homekhelper-builder-token-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let token_path = root.join("token");
        fs::write(&token_path, format!("{TEST_BUILDER_TOKEN}\n")).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_builder_token(&token_path).unwrap().as_ref(),
            TEST_BUILDER_TOKEN
        );

        fs::write(&token_path, "short\n").unwrap();
        assert!(load_builder_token(&token_path).is_err());
        fs::write(&token_path, TEST_BUILDER_TOKEN).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_builder_token(&token_path).is_err());
        let link = root.join("token-link");
        symlink(&token_path, &link).unwrap();
        assert!(load_builder_token(&link).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn configured_https_client_verifies_the_signed_loopback_builder_fixture() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;

        // reqwest and tokio-rustls can enable different Rustls crypto
        // providers through workspace feature unification. Select the
        // provider explicitly so the test does not depend on feature order.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let root = std::env::temp_dir().join(format!("homekhelper-builder-tls-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let certificate_pem = root.join("builder-ca.pem");
        let certificate_der = root.join("builder-cert.der");
        let private_key_pem = root.join("builder-key.pem");
        let private_key_der = root.join("builder-key.der");
        let generated = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
            ])
            .arg(&private_key_pem)
            .arg("-out")
            .arg(&certificate_pem)
            .status();
        assert!(
            generated.unwrap().success(),
            "openssl is required for the TLS fixture"
        );
        assert!(
            std::process::Command::new("openssl")
                .args(["x509", "-in"])
                .arg(&certificate_pem)
                .args(["-outform", "DER", "-out"])
                .arg(&certificate_der)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("openssl")
                .args(["pkcs8", "-topk8", "-nocrypt", "-in"])
                .arg(&private_key_pem)
                .args(["-outform", "DER", "-out"])
                .arg(&private_key_der)
                .status()
                .unwrap()
                .success()
        );

        let signing_key = SigningKey::from_bytes(&[9; 32]);
        let trusted_key = signing_key.verifying_key();
        let certificate =
            rustls::pki_types::CertificateDer::from(fs::read(&certificate_der).unwrap());
        let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(fs::read(&private_key_der).unwrap()),
        );
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let base_generation_id = Uuid::new_v4();
        let build_request_id = Uuid::from_u128(0x11112222333344445555666677778888);
        let fixture_acceptor = acceptor.clone();
        let fixture = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = fixture_acceptor.accept(socket).await.unwrap();
            let mut received = Vec::new();
            let mut expected_body_end = None;
            loop {
                let mut chunk = [0u8; 4096];
                let count = socket.read(&mut chunk).await.unwrap();
                assert_ne!(count, 0, "builder client closed before sending its request");
                received.extend_from_slice(&chunk[..count]);
                if expected_body_end.is_none()
                    && let Some(header_end) =
                        received.windows(4).position(|part| part == b"\r\n\r\n")
                {
                    let headers = String::from_utf8_lossy(&received[..header_end]);
                    assert!(headers.lines().any(|line| {
                        line.split_once(':').is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("authorization")
                                && value.trim() == format!("Bearer {TEST_BUILDER_TOKEN}")
                        })
                    }));
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap();
                    expected_body_end = Some(header_end + 4 + content_length);
                }
                if expected_body_end.is_some_and(|end| received.len() >= end) {
                    break;
                }
            }
            let header_end = received
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .unwrap();
            let request: serde_json::Value =
                serde_json::from_slice(&received[header_end + 4..]).unwrap();
            assert_eq!(request["format_version"], PLUGIN_BUILD_PROTOCOL_VERSION);
            let request_id = Uuid::parse_str(request["request_id"].as_str().unwrap()).unwrap();
            assert_eq!(request_id, build_request_id);
            assert_eq!(request["plugin_id"], "example.notify");
            assert_eq!(request["version_requirement"], "^1.2.0");
            assert_eq!(
                request["base_generation_id"],
                base_generation_id.to_string()
            );
            assert_eq!(request["target_os"], std::env::consts::OS);
            assert_eq!(request["target_arch"], std::env::consts::ARCH);

            let generation_id = Uuid::new_v4();
            let files = vec![GenerationArtifactFile {
                path: "generation.json".into(),
                contents: test_manifest(generation_id),
            }];
            let artifact_sha256 = hex(&generation_bundle_digest(&files).unwrap());
            let attestation = test_attestation(&files, generation_id);
            let (attestation_sha256, attestation_signature) =
                sign_test_attestation(&attestation, &signing_key);
            let unsigned = UnsignedPluginBuildResponse {
                format_version: PLUGIN_BUILD_PROTOCOL_VERSION,
                request_id,
                plugin_id: "example.notify",
                version_requirement: "^1.2.0",
                base_generation_id: Some(base_generation_id),
                target_os: std::env::consts::OS,
                target_arch: std::env::consts::ARCH,
                generation_id,
                artifact_sha256: &artifact_sha256,
                attestation_sha256: &attestation_sha256,
            };
            let signature = hex(&signing_key
                .sign(&serde_json::to_vec(&unsigned).unwrap())
                .to_bytes());
            let response = PluginBuildResponse {
                format_version: PLUGIN_BUILD_PROTOCOL_VERSION,
                request_id,
                plugin_id: "example.notify".into(),
                version_requirement: "^1.2.0".into(),
                base_generation_id: Some(base_generation_id),
                target_os: std::env::consts::OS.into(),
                target_arch: std::env::consts::ARCH.into(),
                generation_id,
                artifact_sha256,
                attestation,
                attestation_signature,
                files: files
                    .into_iter()
                    .map(|file| EncodedGenerationFile {
                        path: file.path,
                        data_base64: BASE64.encode(file.contents),
                    })
                    .collect(),
                signature,
            };
            let body = serde_json::to_vec(&response).unwrap();
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(headers.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
        });

        let client = PluginBuilderClient::with_trusted_key(
            &format!("https://{address}/api/v1/plugins/build"),
            trusted_key,
            Some(&certificate_pem),
        )
        .unwrap();
        let (generation_id, files) = client
            .build_generation_with_request_id(
                "example.notify",
                "^1.2.0",
                Some(base_generation_id),
                build_request_id,
            )
            .await
            .unwrap();
        fixture.await.unwrap();
        assert_eq!(files[0].path, "generation.json");
        let manifest: serde_json::Value = serde_json::from_slice(&files[0].contents).unwrap();
        assert_eq!(manifest["id"], generation_id.to_string());

        let removal_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let removal_address = removal_listener.local_addr().unwrap();
        let removal_request_id = Uuid::from_u128(0x9999aaaabbbbccccddddeeeeffff0001);
        let removal_acceptor = acceptor.clone();
        let removal_fixture = tokio::spawn(async move {
            let (socket, _) = removal_listener.accept().await.unwrap();
            let mut socket = removal_acceptor.accept(socket).await.unwrap();
            let mut received = Vec::new();
            let mut expected_body_end = None;
            loop {
                let mut chunk = [0u8; 4096];
                let count = socket.read(&mut chunk).await.unwrap();
                assert_ne!(
                    count, 0,
                    "builder client closed before sending removal request"
                );
                received.extend_from_slice(&chunk[..count]);
                if expected_body_end.is_none()
                    && let Some(header_end) =
                        received.windows(4).position(|part| part == b"\r\n\r\n")
                {
                    let headers = String::from_utf8_lossy(&received[..header_end]);
                    assert!(headers.lines().any(|line| {
                        line.split_once(':').is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("authorization")
                                && value.trim() == format!("Bearer {TEST_BUILDER_TOKEN}")
                        })
                    }));
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap();
                    expected_body_end = Some(header_end + 4 + content_length);
                }
                if expected_body_end.is_some_and(|end| received.len() >= end) {
                    break;
                }
            }
            let header_end = received
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .unwrap();
            let request: serde_json::Value =
                serde_json::from_slice(&received[header_end + 4..]).unwrap();
            let request_id = Uuid::parse_str(request["request_id"].as_str().unwrap()).unwrap();
            assert_eq!(request_id, removal_request_id);
            assert_eq!(request["format_version"], PLUGIN_REMOVAL_PROTOCOL_VERSION);
            assert_eq!(request["operation"], PLUGIN_REMOVAL_OPERATION);
            assert_eq!(request["plugin_id"], "example.notify");
            assert_eq!(
                request["base_generation_id"],
                base_generation_id.to_string()
            );
            assert_eq!(request["target_os"], std::env::consts::OS);
            assert_eq!(request["target_arch"], std::env::consts::ARCH);

            let generation_id = Uuid::new_v4();
            let files = vec![GenerationArtifactFile {
                path: "generation.json".into(),
                contents: test_manifest(generation_id),
            }];
            let artifact_sha256 = hex(&generation_bundle_digest(&files).unwrap());
            let removal_signing_key = SigningKey::from_bytes(&[9; 32]);
            let attestation = test_attestation(&files, generation_id);
            let (attestation_sha256, attestation_signature) =
                sign_test_attestation(&attestation, &removal_signing_key);
            let unsigned = UnsignedPluginRemovalResponse {
                format_version: PLUGIN_REMOVAL_PROTOCOL_VERSION,
                operation: PLUGIN_REMOVAL_OPERATION,
                request_id,
                plugin_id: "example.notify",
                base_generation_id,
                target_os: std::env::consts::OS,
                target_arch: std::env::consts::ARCH,
                generation_id,
                artifact_sha256: &artifact_sha256,
                attestation_sha256: &attestation_sha256,
            };
            let signature = hex(&removal_signing_key
                .sign(&serde_json::to_vec(&unsigned).unwrap())
                .to_bytes());
            let response = PluginRemovalResponse {
                format_version: PLUGIN_REMOVAL_PROTOCOL_VERSION,
                operation: PLUGIN_REMOVAL_OPERATION.into(),
                request_id,
                plugin_id: "example.notify".into(),
                base_generation_id,
                target_os: std::env::consts::OS.into(),
                target_arch: std::env::consts::ARCH.into(),
                generation_id,
                artifact_sha256,
                attestation,
                attestation_signature,
                files: files
                    .into_iter()
                    .map(|file| EncodedGenerationFile {
                        path: file.path,
                        data_base64: BASE64.encode(file.contents),
                    })
                    .collect(),
                signature,
            };
            let body = serde_json::to_vec(&response).unwrap();
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(headers.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
        });

        let removal_client = PluginBuilderClient::with_trusted_key(
            &format!("https://{removal_address}/api/v1/plugins/build"),
            trusted_key,
            Some(&certificate_pem),
        )
        .unwrap();
        let (removed_generation_id, removal_files) = removal_client
            .remove_plugin_with_request_id("example.notify", base_generation_id, removal_request_id)
            .await
            .unwrap();
        removal_fixture.await.unwrap();
        assert_ne!(removed_generation_id, base_generation_id);
        assert_eq!(removal_files.len(), 1);
        let removal_manifest: serde_json::Value =
            serde_json::from_slice(&removal_files[0].contents).unwrap();
        assert_eq!(removal_manifest["id"], removed_generation_id.to_string());

        let rejection_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rejection_address = rejection_listener.local_addr().unwrap();
        let rejection_acceptor = acceptor.clone();
        let rejection_fixture = tokio::spawn(async move {
            let (socket, _) = rejection_listener.accept().await.unwrap();
            let _ = rejection_acceptor.accept(socket).await;
        });
        let untrusted_ca_client = PluginBuilderClient::with_trusted_key(
            &format!("https://{rejection_address}/api/v1/plugins/build"),
            trusted_key,
            None,
        )
        .unwrap();
        assert!(
            untrusted_ca_client
                .build_generation_with_request_id(
                    "example.notify",
                    "^1.2.0",
                    Some(base_generation_id),
                    Uuid::new_v4(),
                )
                .await
                .is_err()
        );
        rejection_fixture.await.unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn builder_job_request_ids_must_be_non_nil() {
        let client = PluginBuilderClient::with_trusted_key(
            "https://127.0.0.1:9/api/v1/plugins/build",
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            None,
        )
        .unwrap();

        let build_error = client
            .build_generation_with_request_id(
                "example.notify",
                "^1.2.0",
                Some(Uuid::new_v4()),
                Uuid::nil(),
            )
            .await
            .err()
            .expect("nil request ID must be rejected");
        assert!(
            build_error
                .to_string()
                .contains("request ID must not be nil")
        );

        let removal_error = client
            .remove_plugin_with_request_id("example.notify", Uuid::new_v4(), Uuid::nil())
            .await
            .err()
            .expect("nil request ID must be rejected");
        assert!(
            removal_error
                .to_string()
                .contains("request ID must not be nil")
        );
    }

    #[test]
    fn persisted_trust_store_supports_overlap_rotation_and_rejects_last_key_revocation() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-builder-trust-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = root.join("plugin-builder-trust.json");
        let initial_signer = SigningKey::from_bytes(&[11; 32]);
        let rotated_signer = SigningKey::from_bytes(&[12; 32]);
        let replacement_config_key = SigningKey::from_bytes(&[13; 32]);
        let initial_fingerprint = fingerprint(&initial_signer.verifying_key().to_bytes());
        let rotated_bytes = rotated_signer.verifying_key().to_bytes();
        let rotated_public = BASE64.encode(rotated_bytes);
        let rotated_fingerprint = fingerprint(&rotated_bytes);

        let store =
            PluginBuilderTrustStore::load_or_seed(&path, initial_signer.verifying_key()).unwrap();
        assert!(
            store
                .add("rotated", &rotated_public, &"00".repeat(32))
                .is_err()
        );
        store
            .add("rotated", &rotated_public, &rotated_fingerprint)
            .unwrap();
        assert_eq!(store.active_keys().unwrap().len(), 2);
        assert!(
            store
                .status()
                .unwrap()
                .iter()
                .any(|key| { key.fingerprint == initial_fingerprint && key.active })
        );

        let revoked = store.revoke(&initial_fingerprint).unwrap();
        assert!(!revoked.active);
        assert_eq!(store.active_keys().unwrap().len(), 1);
        assert!(store.revoke(&rotated_fingerprint).is_err());
        drop(store);

        // Once the ring exists, it is the durable authority; a changed bootstrap file cannot
        // silently replace the active key set or reactivate a revoked key.
        let reloaded =
            PluginBuilderTrustStore::load_or_seed(&path, replacement_config_key.verifying_key())
                .unwrap();
        let statuses = reloaded.status().unwrap();
        assert_eq!(statuses.len(), 2);
        assert!(
            statuses
                .iter()
                .any(|key| { key.fingerprint == initial_fingerprint && !key.active })
        );
        assert!(
            statuses
                .iter()
                .any(|key| { key.fingerprint == rotated_fingerprint && key.active })
        );
        assert_eq!(reloaded.active_keys().unwrap().len(), 1);

        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains(&rotated_public));
        assert!(!contents.contains(&BASE64.encode(rotated_signer.to_bytes())));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::metadata(&path).unwrap();
            assert_eq!(metadata.mode() & 0o777, 0o600);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
