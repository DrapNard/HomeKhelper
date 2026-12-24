use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use homekhelper_api::{GenerationArtifactFile, PluginCatalogPackageSummary, PluginCatalogSnapshot};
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
const MAX_GITHUB_METADATA_BYTES: usize = 4 * 1024 * 1024;
const MAX_PLUGIN_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_PLUGIN_RELEASE_BYTES: usize = 64 * 1024 * 1024;
const TOKEN_LENGTH: usize = 43;

#[derive(Clone)]
pub(super) struct PluginBuilderClient {
    endpoint: Url,
    catalog_url: Url,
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
    /// SHA-256 of the immutable client-pinned catalog fetched before this request.
    catalog_sha256: &'a str,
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

#[derive(Deserialize, Serialize)]
struct ExternalPluginSource {
    format_version: u32,
    id: String,
    version: String,
    payload: String,
    source_repository: String,
    source_commit: String,
    source_manifest_path: String,
    source_manifest_sha256: Option<String>,
    source_payload_path: String,
    source_payload_sha256: Option<String>,
    source_release_tag: String,
    source_release_asset: String,
}

#[derive(Deserialize)]
struct GithubReleaseMetadata {
    tag_name: String,
    assets: Vec<GithubReleaseAssetMetadata>,
}

#[derive(Deserialize)]
struct GithubReleaseAssetMetadata {
    name: String,
    digest: Option<String>,
    size: u64,
    browser_download_url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginCatalog {
    format_version: u32,
    generated_at_unix: u64,
    expires_at_unix: u64,
    packages: Vec<PluginCatalogPackage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginCatalogPackage {
    id: String,
    version: String,
    manifest_path: String,
    manifest_sha256: String,
    payload_path: String,
    payload_sha256: String,
    payload_size_bytes: u64,
    source_repository: String,
    source_commit: String,
    source_manifest_path: String,
    source_manifest_sha256: String,
    source_payload_path: String,
    source_release_tag: String,
    source_release_asset: String,
}

struct VerifiedPluginCatalog {
    sha256: String,
    catalog: PluginCatalog,
}

fn summarize_verified_plugin_catalog(verified: VerifiedPluginCatalog) -> PluginCatalogSnapshot {
    let catalog = verified.catalog;
    PluginCatalogSnapshot {
        sha256: verified.sha256,
        generated_at_unix: catalog.generated_at_unix,
        expires_at_unix: catalog.expires_at_unix,
        packages: catalog
            .packages
            .into_iter()
            .map(|package| PluginCatalogPackageSummary {
                id: package.id,
                version: package.version,
                payload_sha256: package.payload_sha256,
                payload_size_bytes: package.payload_size_bytes,
                source_repository: package.source_repository,
                source_commit: package.source_commit,
                source_release_tag: package.source_release_tag,
                source_release_asset: package.source_release_asset,
            })
            .collect(),
    }
}

struct BasePluginSnapshot {
    manifest_path: String,
    payload_path: String,
    manifest: Vec<u8>,
    payload: Vec<u8>,
}

#[derive(Deserialize)]
struct BaseGenerationManifest {
    id: Uuid,
    format_version: u32,
    target_os: String,
    target_arch: String,
    payload_sha256: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct BasePluginIdentity {
    id: String,
    payload: String,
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
    pub fn new(
        endpoint: &str,
        catalog_url: &str,
        token_file: &Path,
        ca_certificate: Option<&Path>,
    ) -> Result<Self> {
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
        let catalog_url = Url::parse(catalog_url).context("parse pinned plugin catalog URL")?;
        validate_plugin_catalog_url(&catalog_url)?;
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
            catalog_url,
            bearer_token: Arc::from(token),
            client: builder
                .build()
                .context("create plugin builder HTTP client")?,
        })
    }

    pub async fn catalog_snapshot(&self) -> Result<PluginCatalogSnapshot> {
        let verified = fetch_plugin_catalog(&self.client, &self.catalog_url).await?;
        Ok(summarize_verified_plugin_catalog(verified))
    }

    pub async fn install(
        &self,
        plugin_id: &str,
        version_requirement: &str,
        base_generation_id: Option<Uuid>,
        base_generation_directory: Option<&Path>,
        request_id: Uuid,
    ) -> Result<(Uuid, Vec<GenerationArtifactFile>)> {
        let catalog = fetch_plugin_catalog(&self.client, &self.catalog_url).await?;
        let base_plugins = match (base_generation_id, base_generation_directory) {
            (Some(base_id), Some(directory)) => load_base_plugin_snapshots(directory, base_id)?,
            (None, None) => BTreeMap::new(),
            _ => bail!("plugin builder base generation identity and directory must be paired"),
        };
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
            catalog_sha256: &catalog.sha256,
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
        verify_response_artifact(ArtifactVerification {
            generation_id: response.generation_id,
            artifact_sha256: &response.artifact_sha256,
            attestation_sha256: &response.attestation_sha256,
            attestation: &response.attestation,
            files: &files,
            target_os: &response.target_os,
            target_arch: &response.target_arch,
            base_generation_id: response.base_generation_id,
        })?;
        ensure_attested_catalog_digest(
            response.attestation.catalog_sha256.as_deref(),
            &catalog.sha256,
        )?;
        verify_github_release_provenance(
            &response.attestation,
            &files,
            &catalog.catalog,
            &self.client,
            &self.catalog_url,
            &base_plugins,
        )
        .await?;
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
        verify_response_artifact(ArtifactVerification {
            generation_id: response.generation_id,
            artifact_sha256: &response.artifact_sha256,
            attestation_sha256: &response.attestation_sha256,
            attestation: &response.attestation,
            files: &files,
            target_os: &response.target_os,
            target_arch: &response.target_arch,
            base_generation_id: Some(response.base_generation_id),
        })?;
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

struct ArtifactVerification<'a> {
    generation_id: Uuid,
    artifact_sha256: &'a str,
    attestation_sha256: &'a str,
    attestation: &'a BuilderAttestation,
    files: &'a [GenerationArtifactFile],
    target_os: &'a str,
    target_arch: &'a str,
    base_generation_id: Option<Uuid>,
}

fn verify_response_artifact(artifact: ArtifactVerification<'_>) -> Result<()> {
    let ArtifactVerification {
        generation_id,
        artifact_sha256,
        attestation_sha256,
        attestation,
        files,
        target_os,
        target_arch,
        base_generation_id,
    } = artifact;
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

fn validate_plugin_catalog_url(url: &Url) -> Result<()> {
    if url.scheme() != "https"
        || url.host_str() != Some("raw.githubusercontent.com")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.path().is_ascii()
        || !url
            .path()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.'))
    {
        bail!("plugin catalog URL must be HTTPS raw.githubusercontent.com content")
    }
    let components = url
        .path()
        .trim_start_matches('/')
        .split('/')
        .collect::<Vec<_>>();
    let valid_owner_or_repository = |component: &str| {
        !component.is_empty()
            && component.len() <= 100
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if components.len() < 4
        || !valid_owner_or_repository(components[0])
        || !valid_owner_or_repository(components[1])
        || components[2].len() != 40
        || !components[2].bytes().all(|byte| byte.is_ascii_hexdigit())
        || components[3..]
            .iter()
            .any(|component| component.is_empty() || matches!(*component, "." | ".."))
    {
        bail!("plugin catalog URL must pin an immutable full GitHub commit SHA")
    }
    Ok(())
}

async fn fetch_plugin_catalog(
    client: &reqwest::Client,
    url: &Url,
) -> Result<VerifiedPluginCatalog> {
    validate_plugin_catalog_url(url)?;
    let response = client
        .get(url.clone())
        .send()
        .await
        .context("fetch client-pinned GitHub plugin catalog")?;
    if response.url() != url || !response.status().is_success() {
        bail!("plugin catalog response did not come from its exact pinned URL")
    }
    let bytes = bounded_response_bytes(response, MAX_GITHUB_METADATA_BYTES).await?;
    let catalog: PluginCatalog =
        serde_json::from_slice(&bytes).context("parse client-pinned plugin catalog")?;
    validate_plugin_catalog(&catalog)?;
    Ok(VerifiedPluginCatalog {
        sha256: sha256(&bytes),
        catalog,
    })
}

fn validate_plugin_catalog(catalog: &PluginCatalog) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    if catalog.format_version != 3
        || catalog.packages.is_empty()
        || catalog.packages.len() > 10_000
        || catalog.generated_at_unix > now.saturating_add(300)
        || catalog.expires_at_unix <= now
        || catalog.expires_at_unix <= catalog.generated_at_unix
        || catalog
            .expires_at_unix
            .saturating_sub(catalog.generated_at_unix)
            > 90 * 24 * 60 * 60
    {
        bail!("client-pinned plugin catalog is invalid or expired")
    }
    let mut identities = BTreeSet::new();
    for package in &catalog.packages {
        if package.id.is_empty()
            || package.id.len() > 128
            || !package
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || semver::Version::parse(&package.version).is_err()
            || !identities.insert((package.id.as_str(), package.version.as_str()))
            || !valid_digest(&package.manifest_sha256)
            || !valid_digest(&package.payload_sha256)
            || !valid_digest(&package.source_manifest_sha256)
            || package.payload_size_bytes == 0
            || package.payload_size_bytes > MAX_PLUGIN_RELEASE_BYTES as u64
        {
            bail!("client-pinned plugin catalog contains an invalid package identity or digest")
        }
        validate_catalog_path(&package.manifest_path)?;
        validate_catalog_path(&package.payload_path)?;
        validate_github_repository(&package.source_repository)?;
        if package.source_commit.len() != 40
            || !package
                .source_commit
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("client-pinned plugin catalog has an invalid source commit")
        }
        validate_github_path(&package.source_manifest_path)?;
        validate_github_path(&package.source_payload_path)?;
        if package.source_manifest_path == package.source_payload_path {
            bail!("catalog source manifest and payload paths must be different")
        }
        if package.source_release_tag.is_empty()
            || package.source_release_tag.len() > 128
            || !package
                .source_release_tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || package.source_release_asset.is_empty()
            || package.source_release_asset.len() > 255
            || !package.source_release_asset.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+')
            })
        {
            bail!("client-pinned plugin catalog has an invalid GitHub Release identity")
        }
    }
    Ok(())
}

fn ensure_attested_catalog_digest(
    attested_digest: Option<&str>,
    expected_digest: &str,
) -> Result<()> {
    if attested_digest != Some(expected_digest) || !valid_digest(expected_digest) {
        bail!("plugin builder resolved a different catalog than the client-pinned catalog")
    }
    Ok(())
}

fn validate_catalog_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 1024
        || path.starts_with('/')
        || path.contains('\\')
        || path.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_'))
        })
        || path
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        bail!("plugin catalog contains an invalid relative path")
    }
    Ok(())
}

async fn fetch_catalog_package_manifest(
    client: &reqwest::Client,
    catalog_url: &Url,
    package: &PluginCatalogPackage,
) -> Result<Vec<u8>> {
    let parent = catalog_url
        .path()
        .rsplit_once('/')
        .map(|(parent, _)| format!("{parent}/"))
        .context("pinned catalog URL must identify a file")?;
    let mut base = catalog_url.clone();
    base.set_path(&parent);
    let package_url = base.join(&package.manifest_path)?;
    if package_url.scheme() != "https"
        || package_url.host_str() != Some("raw.githubusercontent.com")
        || package_url.origin() != catalog_url.origin()
        || package_url.query().is_some()
        || package_url.fragment().is_some()
    {
        bail!("plugin catalog package manifest escaped its pinned GitHub origin")
    }
    let response = client
        .get(package_url.clone())
        .send()
        .await
        .context("fetch package manifest from pinned catalog commit")?;
    if response.url() != &package_url || !response.status().is_success() {
        bail!("package manifest response did not come from the pinned catalog commit")
    }
    let bytes = bounded_response_bytes(response, MAX_PLUGIN_MANIFEST_BYTES).await?;
    if sha256(&bytes) != package.manifest_sha256 {
        bail!("plugin catalog package manifest digest does not match the pinned catalog")
    }
    Ok(bytes)
}

async fn verify_github_release_provenance(
    attestation: &BuilderAttestation,
    files: &[GenerationArtifactFile],
    catalog: &PluginCatalog,
    catalog_client: &reqwest::Client,
    catalog_url: &Url,
    base_plugins: &BTreeMap<String, BasePluginSnapshot>,
) -> Result<()> {
    let github = reqwest::Client::builder()
        .user_agent(concat!("HomeKhelper/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("create GitHub provenance client")?;
    let mut manifests = files
        .iter()
        .filter(|file| {
            file.path.starts_with("plugins/")
                && file.path.ends_with(".json")
                && !file.path.starts_with("plugins/payloads/")
        })
        .collect::<Vec<_>>();
    manifests.sort_by(|left, right| left.path.cmp(&right.path));
    if manifests.is_empty() || manifests.len() != attestation.plugin_sources.len() {
        bail!("plugin builder provenance does not cover every installed plugin manifest")
    }

    let mut seen_ids = BTreeSet::new();
    for manifest_file in manifests {
        if manifest_file.contents.is_empty()
            || manifest_file.contents.len() > MAX_PLUGIN_MANIFEST_BYTES
        {
            bail!("external plugin manifest is empty or exceeds its size limit")
        }
        let source: ExternalPluginSource = serde_json::from_slice(&manifest_file.contents)
            .context("parse external plugin source manifest")?;
        validate_plugin_source(&source)?;
        if manifest_file.path != format!("plugins/{}.json", source.id)
            || !seen_ids.insert(source.id.clone())
        {
            bail!("external plugin manifest path or identity is invalid")
        }
        let expected_manifest_digest = source
            .source_manifest_sha256
            .as_deref()
            .context("plugin does not pin its GitHub source manifest digest")?;
        let expected_payload_digest = source
            .source_payload_sha256
            .as_deref()
            .context("plugin does not pin its GitHub source payload digest")?;
        if !valid_digest(expected_manifest_digest) || !valid_digest(expected_payload_digest) {
            bail!("external plugin source contains an invalid GitHub SHA-256 digest")
        }
        let payload = files
            .iter()
            .find(|file| file.path == source.payload)
            .context("external plugin manifest references a missing payload")?;
        if sha256(&payload.contents) != expected_payload_digest {
            bail!("external plugin payload differs from its pinned GitHub source digest")
        }
        if base_plugins.get(&source.id).is_some_and(|base| {
            is_exact_base_plugin(
                base,
                &manifest_file.path,
                &manifest_file.contents,
                &source.payload,
                &payload.contents,
            )
        }) {
            verify_plugin_attestation_source(
                attestation,
                &source,
                expected_manifest_digest,
                expected_payload_digest,
            )?;
            continue;
        }
        let package = catalog_package_for_source(catalog, &source, &payload.contents)?;
        let package_manifest_bytes =
            fetch_catalog_package_manifest(catalog_client, catalog_url, package).await?;
        let package_manifest: ExternalPluginSource =
            serde_json::from_slice(&package_manifest_bytes)
                .context("parse package manifest from pinned catalog commit")?;
        validate_catalog_package_manifest(&package_manifest, &source, package)?;
        verify_plugin_attestation_source(
            attestation,
            &source,
            expected_manifest_digest,
            expected_payload_digest,
        )?;

        let source_manifest_bytes = fetch_github_source_file(
            &github,
            &source.source_repository,
            &source.source_commit,
            &source.source_manifest_path,
            MAX_PLUGIN_MANIFEST_BYTES,
        )
        .await?;
        if sha256(&source_manifest_bytes) != expected_manifest_digest {
            bail!("GitHub plugin source manifest differs from its pinned SHA-256 digest")
        }
        let source_manifest: ExternalPluginSource = serde_json::from_slice(&source_manifest_bytes)
            .context("parse pinned GitHub plugin source manifest")?;
        if source_manifest.format_version != source.format_version
            || source_manifest.id != source.id
            || source_manifest.version != source.version
            || source_manifest.payload != source.source_payload_path
            || source_manifest.source_repository != source.source_repository
            || source_manifest.source_commit != source.source_commit
            || source_manifest.source_manifest_path != source.source_manifest_path
            || source_manifest.source_payload_path != source.source_payload_path
            || source_manifest.source_release_tag != source.source_release_tag
            || source_manifest.source_release_asset != source.source_release_asset
        {
            bail!("GitHub plugin manifest does not match its generation provenance")
        }
        let source_payload = fetch_github_source_file(
            &github,
            &source.source_repository,
            &source.source_commit,
            &source.source_payload_path,
            MAX_PLUGIN_RELEASE_BYTES,
        )
        .await?;
        if source_payload != payload.contents {
            bail!("generation plugin payload differs from the pinned GitHub commit")
        }
        verify_github_release_asset(&github, &source, expected_payload_digest, &payload.contents)
            .await
            .with_context(|| format!("verify GitHub Release asset for plugin {}", source.id))?;
    }
    Ok(())
}

fn verify_plugin_attestation_source(
    attestation: &BuilderAttestation,
    source: &ExternalPluginSource,
    manifest_digest: &str,
    payload_digest: &str,
) -> Result<()> {
    let source_identity = attestation
        .plugin_sources
        .iter()
        .find(|candidate| candidate.id == source.id)
        .context("builder attestation omitted a plugin source")?;
    if source_identity.version != source.version
        || source_identity.source_repository != source.source_repository
        || source_identity.source_commit != source.source_commit
        || source_identity.source_manifest_path != source.source_manifest_path
        || source_identity.source_manifest_sha256 != manifest_digest
        || source_identity.source_payload_path != source.source_payload_path
        || source_identity.source_payload_sha256 != payload_digest
        || source_identity.generation_payload_path != source.payload
    {
        bail!("plugin source attestation does not match the generation manifest")
    }
    Ok(())
}

fn load_base_plugin_snapshots(
    base_directory: &Path,
    expected_base_id: Uuid,
) -> Result<BTreeMap<String, BasePluginSnapshot>> {
    let manifest_path = base_directory.join("generation.json");
    let metadata = fs::symlink_metadata(&manifest_path).context("inspect active base manifest")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        bail!("active base generation manifest is not a bounded regular file")
    }
    let base_manifest: BaseGenerationManifest = serde_json::from_slice(&fs::read(&manifest_path)?)
        .context("parse active base generation manifest")?;
    if base_manifest.id != expected_base_id
        || !matches!(base_manifest.format_version, 2 | 3)
        || base_manifest.target_os != std::env::consts::OS
        || base_manifest.target_arch != std::env::consts::ARCH
    {
        bail!("active base generation identity or target does not match plugin install")
    }

    let mut snapshots = BTreeMap::new();
    let mut total_bytes = 0usize;
    for (manifest_path, expected_manifest_digest) in &base_manifest.payload_sha256 {
        if !manifest_path.starts_with("plugins/")
            || manifest_path.starts_with("plugins/payloads/")
            || !manifest_path.ends_with(".json")
        {
            continue;
        }
        validate_path(manifest_path)?;
        let manifest = read_hashed_base_file(
            base_directory,
            manifest_path,
            expected_manifest_digest,
            MAX_PLUGIN_MANIFEST_BYTES,
        )?;
        let identity: BasePluginIdentity =
            serde_json::from_slice(&manifest).context("parse active base plugin identity")?;
        if identity.id.is_empty()
            || identity.id.len() > 128
            || !identity
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || *manifest_path != format!("plugins/{}.json", identity.id)
        {
            bail!("active base plugin manifest path or identity is invalid")
        }
        validate_path(&identity.payload)?;
        let expected_payload_digest = base_manifest
            .payload_sha256
            .get(&identity.payload)
            .context("active base plugin payload is absent from generation hashes")?;
        let payload = read_hashed_base_file(
            base_directory,
            &identity.payload,
            expected_payload_digest,
            MAX_PLUGIN_RELEASE_BYTES,
        )?;
        total_bytes = total_bytes
            .checked_add(manifest.len())
            .and_then(|total| total.checked_add(payload.len()))
            .context("active base plugin snapshot size overflow")?;
        if total_bytes > MAX_TOTAL_BYTES {
            bail!("active base plugin snapshot exceeds its total size limit")
        }
        let snapshot = BasePluginSnapshot {
            manifest_path: manifest_path.clone(),
            payload_path: identity.payload,
            manifest,
            payload,
        };
        if snapshots.insert(identity.id, snapshot).is_some() {
            bail!("active base generation contains duplicate plugin IDs")
        }
    }
    Ok(snapshots)
}

fn read_hashed_base_file(
    base_directory: &Path,
    relative_path: &str,
    expected_digest: &str,
    maximum_size: usize,
) -> Result<Vec<u8>> {
    validate_path(relative_path)?;
    if !valid_digest(expected_digest) {
        bail!("active base generation contains an invalid payload digest")
    }
    let path = base_directory.join(relative_path);
    let metadata = fs::symlink_metadata(&path).context("inspect active base plugin file")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > maximum_size as u64
    {
        bail!("active base plugin file is not a bounded regular file")
    }
    let contents = fs::read(&path).context("read active base plugin file")?;
    if sha256(&contents) != expected_digest {
        bail!("active base plugin file does not match its generation hash")
    }
    Ok(contents)
}

fn is_exact_base_plugin(
    base: &BasePluginSnapshot,
    manifest_path: &str,
    manifest: &[u8],
    payload_path: &str,
    payload: &[u8],
) -> bool {
    base.manifest_path == manifest_path
        && base.payload_path == payload_path
        && base.manifest == manifest
        && base.payload == payload
}

fn catalog_package_for_source<'a>(
    catalog: &'a PluginCatalog,
    source: &ExternalPluginSource,
    payload: &[u8],
) -> Result<&'a PluginCatalogPackage> {
    let package = catalog
        .packages
        .iter()
        .find(|package| package.id == source.id && package.version == source.version)
        .context("candidate plugin is absent from the client-pinned catalog")?;
    let manifest_digest = source
        .source_manifest_sha256
        .as_deref()
        .context("candidate plugin does not pin its source manifest digest")?;
    let payload_digest = source
        .source_payload_sha256
        .as_deref()
        .context("candidate plugin does not pin its source payload digest")?;
    if package.source_repository != source.source_repository
        || package.source_commit != source.source_commit
        || package.source_manifest_path != source.source_manifest_path
        || package.source_manifest_sha256 != manifest_digest
        || package.source_payload_path != source.source_payload_path
        || package.payload_sha256 != payload_digest
        || package.source_release_tag != source.source_release_tag
        || package.source_release_asset != source.source_release_asset
        || package.payload_size_bytes != payload.len() as u64
        || sha256(payload) != package.payload_sha256
    {
        bail!("candidate plugin source tuple differs from the client-pinned catalog entry")
    }
    Ok(package)
}

fn validate_catalog_package_manifest(
    package_manifest: &ExternalPluginSource,
    generation_source: &ExternalPluginSource,
    package: &PluginCatalogPackage,
) -> Result<()> {
    if package_manifest.format_version != generation_source.format_version
        || package_manifest.id != generation_source.id
        || package_manifest.version != generation_source.version
        || package_manifest.payload != package.payload_path
        || package_manifest.source_repository != generation_source.source_repository
        || package_manifest.source_commit != generation_source.source_commit
        || package_manifest.source_manifest_path != generation_source.source_manifest_path
        || package_manifest.source_manifest_sha256.as_deref()
            != Some(package.source_manifest_sha256.as_str())
        || package_manifest.source_payload_path != generation_source.source_payload_path
        || package_manifest.source_payload_sha256.as_deref()
            != Some(package.payload_sha256.as_str())
        || package_manifest.source_release_tag != generation_source.source_release_tag
        || package_manifest.source_release_asset != generation_source.source_release_asset
    {
        bail!("candidate plugin does not match the exact pinned catalog package manifest")
    }
    Ok(())
}

fn validate_plugin_source(source: &ExternalPluginSource) -> Result<()> {
    if source.format_version != 1
        || source.id.is_empty()
        || source.id.len() > 128
        || !source
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || source.version.is_empty()
        || source.version.len() > 128
        || semver::Version::parse(&source.version).is_err()
    {
        bail!("external plugin manifest identity is invalid")
    }
    validate_github_repository(&source.source_repository)?;
    if source.source_commit.len() != 40
        || !source
            .source_commit
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("plugin source commit must be a full GitHub commit SHA")
    }
    validate_github_path(&source.source_manifest_path)?;
    validate_github_path(&source.source_payload_path)?;
    if source.source_manifest_path == source.source_payload_path {
        bail!("plugin source manifest and payload paths must be different")
    }
    if source.source_release_tag.is_empty()
        || source.source_release_tag.len() > 128
        || !source
            .source_release_tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || source.source_release_asset.is_empty()
        || source.source_release_asset.len() > 255
        || !source
            .source_release_asset
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
    {
        bail!("plugin GitHub release identity is invalid")
    }
    validate_path(&source.payload)?;
    Ok(())
}

fn validate_github_repository(repository: &str) -> Result<()> {
    let mut components = repository.split('/');
    let valid_component = |component: &str| {
        !component.is_empty()
            && component.len() <= 100
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if !components.next().is_some_and(valid_component)
        || !components.next().is_some_and(valid_component)
        || components.next().is_some()
    {
        bail!("plugin source repository must be a GitHub owner/repository pair")
    }
    Ok(())
}

fn validate_github_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 512
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.'))
        || path.starts_with('/')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("plugin GitHub source path is invalid")
    }
    Ok(())
}

async fn fetch_github_source_file(
    client: &reqwest::Client,
    repository: &str,
    commit: &str,
    path: &str,
    maximum_size: usize,
) -> Result<Vec<u8>> {
    validate_github_repository(repository)?;
    validate_github_path(path)?;
    let url = format!("https://raw.githubusercontent.com/{repository}/{commit}/{path}");
    let response = client
        .get(&url)
        .send()
        .await
        .context("fetch pinned GitHub plugin source file")?;
    if response.url().scheme() != "https"
        || response.url().host_str() != Some("raw.githubusercontent.com")
        || !response.status().is_success()
    {
        bail!("pinned plugin source is not served from raw.githubusercontent.com over HTTPS")
    }
    bounded_response_bytes(response, maximum_size).await
}

async fn verify_github_release_asset(
    client: &reqwest::Client,
    source: &ExternalPluginSource,
    expected_digest: &str,
    generation_payload: &[u8],
) -> Result<()> {
    validate_github_repository(&source.source_repository)?;
    let metadata_url = format!(
        "https://api.github.com/repos/{}/releases/tags/{}",
        source.source_repository, source.source_release_tag
    );
    let response = client
        .get(metadata_url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .context("query GitHub Release asset digest")?;
    if response.url().scheme() != "https"
        || response.url().host_str() != Some("api.github.com")
        || !response.status().is_success()
    {
        bail!("GitHub Release metadata request failed")
    }
    let metadata: GithubReleaseMetadata =
        serde_json::from_slice(&bounded_response_bytes(response, MAX_GITHUB_METADATA_BYTES).await?)
            .context("parse GitHub Release metadata")?;
    let (download_url, asset_size) = github_release_asset_metadata(
        source,
        &metadata,
        expected_digest,
        generation_payload.len() as u64,
    )?;
    let download_client = reqwest::Client::builder()
        .user_agent(concat!("HomeKhelper/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many GitHub release redirects");
            }
            let url = attempt.url();
            let host = url.host_str().unwrap_or_default();
            if url.scheme() == "https"
                && (host == "github.com" || host.ends_with(".githubusercontent.com"))
            {
                attempt.follow()
            } else {
                attempt.error("GitHub release redirect left approved HTTPS hosts")
            }
        }))
        .build()
        .context("create GitHub release asset client")?;
    let response = download_client
        .get(download_url)
        .send()
        .await
        .context("download GitHub Release asset")?;
    let final_host = response.url().host_str().unwrap_or_default();
    if response.url().scheme() != "https"
        || !(final_host == "github.com" || final_host.ends_with(".githubusercontent.com"))
        || !response.status().is_success()
    {
        bail!("GitHub Release asset download redirected outside allowed HTTPS hosts")
    }
    let downloaded = bounded_response_bytes(response, MAX_PLUGIN_RELEASE_BYTES).await?;
    if downloaded.len() as u64 != asset_size
        || sha256(&downloaded) != expected_digest
        || downloaded != generation_payload
    {
        bail!("downloaded GitHub Release asset differs from the verified plugin payload")
    }
    Ok(())
}

fn github_release_asset_metadata(
    source: &ExternalPluginSource,
    metadata: &GithubReleaseMetadata,
    expected_digest: &str,
    expected_size: u64,
) -> Result<(Url, u64)> {
    let mut matching_assets = metadata
        .assets
        .iter()
        .filter(|asset| asset.name == source.source_release_asset);
    let asset = matching_assets
        .next()
        .context("GitHub Release is missing the pinned plugin asset")?;
    if matching_assets.next().is_some() {
        bail!("GitHub Release contains duplicate assets with the pinned name")
    }
    let digest = asset
        .digest
        .as_deref()
        .and_then(|value| value.strip_prefix("sha256:"))
        .context("GitHub Release API did not publish the SHA-256 asset digest")?;
    if metadata.tag_name != source.source_release_tag
        || digest != expected_digest
        || !valid_digest(digest)
        || asset.size == 0
        || asset.size > MAX_PLUGIN_RELEASE_BYTES as u64
        || asset.size != expected_size
    {
        bail!("GitHub Release asset digest, tag, or size does not match the plugin manifest")
    }
    let expected_download_path = format!(
        "/{}/releases/download/{}/{}",
        source.source_repository, source.source_release_tag, source.source_release_asset
    );
    let download_url =
        Url::parse(&asset.browser_download_url).context("parse GitHub Release asset URL")?;
    if download_url.scheme() != "https"
        || download_url.host_str() != Some("github.com")
        || download_url.path() != expected_download_path
        || !download_url.username().is_empty()
        || download_url.password().is_some()
        || download_url.query().is_some()
        || download_url.fragment().is_some()
    {
        bail!("GitHub Release asset URL is not the canonical public download URL")
    }
    Ok((download_url, asset.size))
}

async fn bounded_response_bytes(
    mut response: reqwest::Response,
    maximum_size: usize,
) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum_size as u64)
    {
        bail!("GitHub response exceeds its size limit")
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.context("read GitHub response")? {
        let new_len = bytes
            .len()
            .checked_add(chunk.len())
            .context("GitHub response size overflow")?;
        if new_len > maximum_size {
            bail!("GitHub response exceeds its size limit")
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source_fixture() -> ExternalPluginSource {
        ExternalPluginSource {
            format_version: 1,
            id: "example.notify".into(),
            version: "1.2.3".into(),
            payload: "plugins/payloads/example-notify.wasm".into(),
            source_repository: "example-owner/example-plugin".into(),
            source_commit: "a".repeat(40),
            source_manifest_path: "plugin.json".into(),
            source_manifest_sha256: Some("b".repeat(64)),
            source_payload_path: "plugin.wasm".into(),
            source_payload_sha256: Some("c".repeat(64)),
            source_release_tag: "v1.2.3".into(),
            source_release_asset: "plugin.wasm".into(),
        }
    }

    #[test]
    fn github_release_digest_requires_pinned_tag_asset_size_and_canonical_url() {
        let source = source_fixture();
        let release = GithubReleaseMetadata {
            tag_name: "v1.2.3".into(),
            assets: vec![GithubReleaseAssetMetadata {
                name: "plugin.wasm".into(),
                digest: Some(format!("sha256:{}", "c".repeat(64))),
                size: 12,
                browser_download_url:
                    "https://github.com/example-owner/example-plugin/releases/download/v1.2.3/plugin.wasm"
                        .into(),
            }],
        };
        let (url, size) =
            github_release_asset_metadata(&source, &release, &"c".repeat(64), 12).unwrap();
        assert_eq!(url.host_str(), Some("github.com"));
        assert_eq!(size, 12);

        assert!(github_release_asset_metadata(&source, &release, &"d".repeat(64), 12).is_err());
        assert!(github_release_asset_metadata(&source, &release, &"c".repeat(64), 11).is_err());

        let mut tampered = release;
        tampered.assets[0].browser_download_url = "https://attacker.example/plugin.wasm".into();
        assert!(github_release_asset_metadata(&source, &tampered, &"c".repeat(64), 12).is_err());
    }

    #[test]
    fn github_plugin_provenance_rejects_non_github_or_traversal_identity() {
        let mut source = source_fixture();
        assert!(validate_plugin_source(&source).is_ok());
        source.source_repository = "attacker.example/plugin/extra".into();
        assert!(validate_plugin_source(&source).is_err());

        let mut source = source_fixture();
        source.source_payload_path = "../../outside.wasm".into();
        assert!(validate_plugin_source(&source).is_err());

        let mut source = source_fixture();
        source.source_release_asset = "../../outside.wasm".into();
        assert!(validate_plugin_source(&source).is_err());
    }

    #[test]
    fn client_pinned_catalog_accepts_semver_release_tags() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let catalog = PluginCatalog {
            format_version: 3,
            generated_at_unix: now,
            expires_at_unix: now + 60,
            packages: vec![PluginCatalogPackage {
                id: "example.notify".into(),
                version: "1.2.3".into(),
                manifest_path: "packages/example.notify/1.2.3/manifest.json".into(),
                manifest_sha256: "a".repeat(64),
                payload_path: "packages/example.notify/1.2.3/payload".into(),
                payload_sha256: "b".repeat(64),
                payload_size_bytes: 12,
                source_repository: "example-owner/example-plugin".into(),
                source_commit: "c".repeat(40),
                source_manifest_path: "plugin.json".into(),
                source_manifest_sha256: "d".repeat(64),
                source_payload_path: "plugin.wasm".into(),
                source_release_tag: "v1.2.3".into(),
                source_release_asset: "plugin.wasm".into(),
            }],
        };

        assert!(validate_plugin_catalog(&catalog).is_ok());
    }

    #[test]
    fn admin_catalog_summary_contains_only_verified_release_metadata() {
        let verified = VerifiedPluginCatalog {
            sha256: "e".repeat(64),
            catalog: PluginCatalog {
                format_version: 3,
                generated_at_unix: 100,
                expires_at_unix: 200,
                packages: vec![PluginCatalogPackage {
                    id: "example.notify".into(),
                    version: "1.2.3".into(),
                    manifest_path: "packages/example.notify/1.2.3/plugin.json".into(),
                    manifest_sha256: "a".repeat(64),
                    payload_path: "packages/example.notify/1.2.3/payload".into(),
                    payload_sha256: "b".repeat(64),
                    payload_size_bytes: 4096,
                    source_repository: "example-owner/example-plugin".into(),
                    source_commit: "c".repeat(40),
                    source_manifest_path: "plugin.json".into(),
                    source_manifest_sha256: "d".repeat(64),
                    source_payload_path: "plugin.wasm".into(),
                    source_release_tag: "v1.2.3".into(),
                    source_release_asset: "plugin.wasm".into(),
                }],
            },
        };

        let summary = summarize_verified_plugin_catalog(verified);
        assert_eq!(summary.sha256, "e".repeat(64));
        assert_eq!(summary.generated_at_unix, 100);
        assert_eq!(summary.expires_at_unix, 200);
        assert_eq!(summary.packages.len(), 1);
        assert_eq!(summary.packages[0].id, "example.notify");
        assert_eq!(summary.packages[0].payload_sha256, "b".repeat(64));
        assert_eq!(
            summary.packages[0].source_repository,
            "example-owner/example-plugin"
        );
        assert_eq!(summary.packages[0].source_commit, "c".repeat(40));
        let encoded = serde_json::to_value(summary).unwrap();
        let package = &encoded["packages"][0];
        assert!(package.get("manifest_path").is_none());
        assert!(package.get("payload_path").is_none());
    }

    #[test]
    fn unchanged_plugin_requires_exact_manifest_and_payload_bytes() {
        let source = source_fixture();
        let manifest = serde_json::to_vec(&source).unwrap();
        let payload = b"verified plugin bytes".to_vec();
        let base = BasePluginSnapshot {
            manifest_path: format!("plugins/{}.json", source.id),
            payload_path: source.payload.clone(),
            manifest: manifest.clone(),
            payload: payload.clone(),
        };

        assert!(is_exact_base_plugin(
            &base,
            &format!("plugins/{}.json", source.id),
            &manifest,
            &source.payload,
            &payload,
        ));
        assert!(!is_exact_base_plugin(
            &base,
            &format!("plugins/{}.json", source.id),
            b"different manifest bytes",
            &source.payload,
            &payload,
        ));
        assert!(!is_exact_base_plugin(
            &base,
            &format!("plugins/{}.json", source.id),
            &manifest,
            &source.payload,
            b"different payload bytes",
        ));
        assert!(!is_exact_base_plugin(
            &base,
            "plugins/other.plugin.json",
            &manifest,
            &source.payload,
            &payload,
        ));
    }

    #[test]
    fn example_plugin_catalog_fixture_validates() {
        let mut catalog: PluginCatalog = serde_json::from_str(include_str!(
            "../../../examples/plugin-catalog.example.json"
        ))
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        catalog.generated_at_unix = now;
        catalog.expires_at_unix = now + 3600;
        validate_plugin_catalog(&catalog).unwrap();
        assert_eq!(catalog.packages.len(), 3);
        assert_eq!(catalog.packages[0].id, "example.native-rust-v4-echo");
        assert_eq!(catalog.packages[1].id, "example.wasm-rust-v2-notes");
        assert_eq!(catalog.packages[2].id, "example.wasm-component-v3-ui");
    }
}
