use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use homekhelper_api::GenerationArtifactFile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::Arc,
    time::Duration,
};
use url::Url;
use uuid::Uuid;

const INSTALL_PROTOCOL_VERSION: u32 = 3;
const REMOVE_PROTOCOL_VERSION: u32 = 4;
const RESPONSE_LIMIT: usize = 90 * 1024 * 1024;
const MAX_FILES: usize = 4096;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const TOKEN_LENGTH: usize = 43;

#[derive(Clone)]
pub(super) struct PluginBuilderClient {
    endpoint: Url,
    bearer_token: Arc<str>,
    client: reqwest::Client,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct InstallRequest<'a> {
    format_version: u32,
    request_id: Uuid,
    plugin_id: &'a str,
    version_requirement: &'a str,
    base_generation_id: Option<Uuid>,
    target_os: &'static str,
    target_arch: &'static str,
    /// Empty means the local builder resolves the configured GitHub catalog itself. Its
    /// package and release bytes are independently verified again by corec before install.
    catalog_sha256: &'static str,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RemoveRequest<'a> {
    format_version: u32,
    operation: &'static str,
    request_id: Uuid,
    plugin_id: &'a str,
    base_generation_id: Uuid,
    target_os: &'static str,
    target_arch: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallResponse {
    format_version: u32,
    request_id: Uuid,
    plugin_id: String,
    version_requirement: String,
    base_generation_id: Option<Uuid>,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    artifact_sha256: String,
    attestation_sha256: String,
    attestation: BuilderAttestation,
    files: Vec<EncodedFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveResponse {
    format_version: u32,
    operation: String,
    request_id: Uuid,
    plugin_id: String,
    base_generation_id: Uuid,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    artifact_sha256: String,
    attestation_sha256: String,
    attestation: BuilderAttestation,
    files: Vec<EncodedFile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EncodedFile {
    path: String,
    data_base64: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuilderAttestation {
    format_version: u32,
    source_digest: String,
    catalog_sha256: Option<String>,
    inputs: BuilderInputIdentity,
    toolchain: BuilderToolchainIdentity,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    output_sha256: BTreeMap<String, String>,
    plugin_sources: Vec<PluginSourceAttestation>,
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
struct BuilderToolchainIdentity {
    rust_toolchain: String,
    rustc: String,
    cargo: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PluginSourceAttestation {
    id: String,
    version: String,
    source_repository: String,
    source_commit: String,
    source_manifest_path: String,
    source_manifest_sha256: String,
    source_payload_path: String,
    source_payload_sha256: String,
    generation_payload_path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationManifest {
    id: Uuid,
    format_version: u32,
    homekhelper_version: String,
    target_os: String,
    target_arch: String,
    source_digest: String,
    payload_sha256: BTreeMap<String, String>,
}

impl PluginBuilderClient {
    pub fn new(endpoint: &str, token_file: &Path, ca_certificate: Option<&Path>) -> Result<Self> {
        let token = read_private_token(token_file)?;
        let endpoint = Url::parse(endpoint).context("parse local plugin builder endpoint")?;
        if !matches!(endpoint.scheme(), "http" | "https")
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            bail!("plugin builder endpoint must be a plain HTTP(S) URL without credentials")
        }
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300));
        if let Some(path) = ca_certificate {
            let cert = fs::read(path).context("read plugin builder CA certificate")?;
            builder = builder.add_root_certificate(
                reqwest::Certificate::from_pem(&cert).context("parse plugin builder CA")?,
            );
        }
        Ok(Self {
            endpoint,
            bearer_token: Arc::from(token),
            client: builder
                .build()
                .context("create plugin builder HTTP client")?,
        })
    }

    pub async fn install(
        &self,
        plugin_id: &str,
        version_requirement: &str,
        base_generation_id: Option<Uuid>,
        request_id: Uuid,
    ) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
        let requirement = semver::VersionReq::parse(version_requirement)
            .context("parse plugin version requirement")?;
        let normalized_requirement = requirement.to_string();
        let request = InstallRequest {
            format_version: INSTALL_PROTOCOL_VERSION,
            request_id,
            plugin_id,
            version_requirement: &normalized_requirement,
            base_generation_id,
            target_os: std::env::consts::OS,
            target_arch: std::env::consts::ARCH,
            catalog_sha256: "",
        };
        let response: InstallResponse = self.post(&request).await?;
        if response.format_version != INSTALL_PROTOCOL_VERSION
            || response.request_id != request_id
            || response.plugin_id != plugin_id
            || response.version_requirement != normalized_requirement
            || response.base_generation_id != base_generation_id
            || response.target_os != request.target_os
            || response.target_arch != request.target_arch
        {
            bail!("local builder response is not bound to the plugin install request")
        }
        let files = decode_files(response.files)?;
        verify_response_artifact(
            response.generation_id,
            &response.artifact_sha256,
            &response.attestation_sha256,
            &response.attestation,
            &files,
            &response.target_os,
            &response.target_arch,
            response.base_generation_id,
        )?;
        Ok((response.generation_id, files))
    }

    pub async fn remove(
        &self,
        plugin_id: &str,
        base_generation_id: Uuid,
        request_id: Uuid,
    ) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
        let request = RemoveRequest {
            format_version: REMOVE_PROTOCOL_VERSION,
            operation: "remove_plugin",
            request_id,
            plugin_id,
            base_generation_id,
            target_os: std::env::consts::OS,
            target_arch: std::env::consts::ARCH,
        };
        let response: RemoveResponse = self.post(&request).await?;
        if response.format_version != REMOVE_PROTOCOL_VERSION
            || response.operation != "remove_plugin"
            || response.request_id != request_id
            || response.plugin_id != plugin_id
            || response.base_generation_id != base_generation_id
            || response.target_os != request.target_os
            || response.target_arch != request.target_arch
        {
            bail!("local builder response is not bound to the plugin removal request")
        }
        let files = decode_files(response.files)?;
        verify_response_artifact(
            response.generation_id,
            &response.artifact_sha256,
            &response.attestation_sha256,
            &response.attestation,
            &files,
            &response.target_os,
            &response.target_arch,
            Some(response.base_generation_id),
        )?;
        Ok((response.generation_id, files))
    }

    async fn post<T: Serialize, R: for<'de> Deserialize<'de>>(&self, request: &T) -> Result<R> {
        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(self.bearer_token.as_ref())
            .json(request)
            .send()
            .await
            .context("request generation from local builder")?;
        if !response.status().is_success() {
            bail!("plugin builder returned HTTP {}", response.status())
        }
        if response
            .content_length()
            .is_some_and(|length| length > RESPONSE_LIMIT as u64)
        {
            bail!("plugin builder response exceeds its size limit")
        }
        let bytes = response
            .bytes()
            .await
            .context("read local builder response")?;
        if bytes.len() > RESPONSE_LIMIT {
            bail!("plugin builder response exceeds its size limit")
        }
        serde_json::from_slice(&bytes).context("parse local builder response")
    }
}

fn read_private_token(path: &Path) -> Result<String> {
    if !path.is_absolute() {
        bail!("plugin builder token path must be absolute")
    }
    let metadata = fs::symlink_metadata(path).context("inspect plugin builder token")?;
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
            bail!("plugin builder token must be a private daemon-owned regular file")
        }
    }
    #[cfg(not(unix))]
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("plugin builder token must be a regular file")
    }
    if metadata.len() > 64 {
        bail!("plugin builder token exceeds its size limit")
    }
    let bytes = fs::read(path)?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if bytes.len() != TOKEN_LENGTH
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("plugin builder token must be a 43-character base64url credential")
    }
    Ok(std::str::from_utf8(bytes)?.to_owned())
}

fn decode_files(files: Vec<EncodedFile>) -> Result<Vec<GenerationArtifactFile>> {
    if files.is_empty() || files.len() > MAX_FILES {
        bail!("plugin builder returned an invalid file count")
    }
    let mut total = 0usize;
    let mut paths = BTreeSet::new();
    let mut output = Vec::with_capacity(files.len());
    for file in files {
        validate_path(&file.path)?;
        if !paths.insert(file.path.clone()) {
            bail!("plugin builder returned duplicate paths")
        }
        let contents = BASE64.decode(file.data_base64)?;
        total = total
            .checked_add(contents.len())
            .context("builder artifact size overflow")?;
        if total > MAX_TOTAL_BYTES {
            bail!("plugin builder artifact exceeds its size limit")
        }
        output.push(GenerationArtifactFile {
            path: file.path,
            contents,
        });
    }
    Ok(output)
}

fn validate_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 512
        || Path::new(path).is_absolute()
        || Path::new(path)
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("plugin builder returned an unsafe artifact path")
    }
    Ok(())
}

fn verify_response_artifact(
    generation_id: Uuid,
    artifact_sha256: &str,
    attestation_sha256: &str,
    attestation: &BuilderAttestation,
    files: &[GenerationArtifactFile],
    target_os: &str,
    target_arch: &str,
    base_generation_id: Option<Uuid>,
) -> Result<()> {
    if generation_id.is_nil()
        || base_generation_id == Some(generation_id)
        || attestation.format_version != 2
        || attestation.generation_id != generation_id
        || attestation.target_os != target_os
        || attestation.target_arch != target_arch
        || attestation.source_digest != env!("HOMEKHELPER_SOURCE_DIGEST")
        || !valid_digest(&attestation.source_digest)
    {
        bail!("plugin builder attestation does not match the generation")
    }
    let generation_file = files
        .iter()
        .find(|file| file.path == "generation.json")
        .context("plugin builder omitted generation.json")?;
    let manifest: GenerationManifest = serde_json::from_slice(&generation_file.contents)
        .context("parse plugin generation manifest")?;
    if manifest.id != generation_id
        || manifest.format_version != 3
        || manifest.target_os != target_os
        || manifest.target_arch != target_arch
        || manifest.homekhelper_version.is_empty()
        || manifest.source_digest != attestation.source_digest
    {
        bail!("plugin generation manifest does not match the builder response")
    }
    let mut output_hashes = BTreeMap::new();
    for file in files {
        output_hashes.insert(file.path.clone(), sha256(&file.contents));
    }
    let mut payload_hashes = output_hashes.clone();
    payload_hashes.remove("generation.json");
    if payload_hashes != manifest.payload_sha256 || output_hashes != attestation.output_sha256 {
        bail!("plugin generation payload digest map is inconsistent")
    }
    let attestation_hash = sha256(&serde_json::to_vec(attestation)?);
    if !valid_digest(artifact_sha256)
        || !valid_digest(attestation_sha256)
        || attestation_hash != attestation_sha256
        || bundle_digest(files) != artifact_sha256
    {
        bail!("plugin builder artifact or attestation digest does not match")
    }
    Ok(())
}

fn bundle_digest(files: &[GenerationArtifactFile]) -> String {
    let mut ordered = files.iter().collect::<Vec<_>>();
    ordered.sort_by(|left, right| left.path.cmp(&right.path));
    let mut hasher = Sha256::new();
    for file in ordered {
        hasher.update((file.path.len() as u64).to_be_bytes());
        hasher.update(file.path.as_bytes());
        hasher.update((file.contents.len() as u64).to_be_bytes());
        hasher.update(&file.contents);
    }
    format!("{:x}", hasher.finalize())
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
