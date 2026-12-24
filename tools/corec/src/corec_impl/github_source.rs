//! Github source.

use super::*;

#[derive(Deserialize)]
pub(crate) struct GithubRepositoryMetadata {
    pub(crate) private: bool,
}

#[derive(Deserialize)]
pub(crate) struct GithubCommitMetadata {
    pub(crate) sha: String,
}

pub(crate) fn github_source_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("HomeKhelper/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("build GitHub source provenance client")
}

pub(crate) fn github_source_url(repository: &str, commit: &str, path: &str) -> Result<Url> {
    validate_github_repository(repository)?;
    validate_github_commit(commit)?;
    validate_registry_path(path)?;
    let url = Url::parse(&format!(
        "https://raw.githubusercontent.com/{repository}/{commit}/{path}"
    ))?;
    if url.host_str() != Some("raw.githubusercontent.com") {
        bail!("GitHub raw source URL must stay on the canonical GitHub content host")
    }
    Ok(url)
}

pub(crate) async fn verify_public_github_commit(
    client: &reqwest::Client,
    repository: &str,
    commit: &str,
) -> Result<()> {
    validate_github_repository(repository)?;
    validate_github_commit(commit)?;
    let repository_metadata: GithubRepositoryMetadata = serde_json::from_slice(
        &response_bytes_bounded(
            client
                .get(format!("https://api.github.com/repos/{repository}"))
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .send()
                .await
                .context("query GitHub repository visibility")?,
            1024 * 1024,
        )
        .await?,
    )
    .context("parse GitHub repository visibility")?;
    if repository_metadata.private {
        bail!("plugin source repository must be public on GitHub")
    }
    let commit_metadata: GithubCommitMetadata = serde_json::from_slice(
        &response_bytes_bounded(
            client
                .get(format!(
                    "https://api.github.com/repos/{repository}/commits/{commit}"
                ))
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .send()
                .await
                .context("query immutable GitHub commit identity")?,
            1024 * 1024,
        )
        .await?,
    )
    .context("parse GitHub commit identity")?;
    if !commit_metadata.sha.eq_ignore_ascii_case(commit) {
        bail!("GitHub returned a different commit than the pinned plugin source")
    }
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct GithubReleaseMetadata {
    pub(crate) tag_name: String,
    pub(crate) assets: Vec<GithubReleaseAssetMetadata>,
}

#[derive(Deserialize)]
pub(crate) struct GithubReleaseAssetMetadata {
    pub(crate) name: String,
    pub(crate) digest: Option<String>,
    pub(crate) size: u64,
    pub(crate) browser_download_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CorePayloadReleaseManifest {
    pub(crate) format_version: u32,
    pub(crate) repository: String,
    pub(crate) tag: String,
    pub(crate) version: String,
    pub(crate) target: String,
    pub(crate) commit: String,
    pub(crate) payload_sha256: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RootCoreReleaseSnapshot {
    pub(crate) format_version: u32,
    pub(crate) repository: String,
    pub(crate) asset_name: String,
    pub(crate) asset_sha256: String,
    pub(crate) manifest: CorePayloadReleaseManifest,
}

pub(crate) fn validate_core_payload_manifest(
    manifest: &CorePayloadReleaseManifest,
    expected_repository: &str,
    expected_tag: &str,
    expected_target: &str,
) -> Result<()> {
    validate_github_repository(expected_repository)?;
    validate_github_release_tag(expected_tag)?;
    if manifest.format_version != 1
        || manifest.repository != expected_repository
        || manifest.tag != expected_tag
        || manifest.target != expected_target
        || !matches!(expected_target, "linux-x86_64" | "linux-aarch64")
        || manifest.version.is_empty()
        || manifest.version.len() > 96
        || expected_tag.strip_prefix('v') != Some(manifest.version.as_str())
        || !matches!(manifest.commit.len(), 40 | 64)
        || !manifest.commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        || manifest.payload_sha256.is_empty()
        || manifest.payload_sha256.len() > MAX_CORE_RELEASE_PAYLOADS
    {
        bail!("GitHub core payload manifest has an invalid release identity or payload set")
    }
    if !manifest.payload_sha256.contains_key("bin/homekhelperd") {
        bail!("core payload manifest omits bin/homekhelperd")
    }
    for (path, digest) in &manifest.payload_sha256 {
        let safe_web_path = path
            .strip_prefix("web/")
            .is_some_and(|relative| !relative.is_empty() && safe_relative_payload_path(relative));
        if (path != "bin/homekhelperd" && !safe_web_path) || !valid_digest(digest) {
            bail!("core payload manifest contains an unsupported path or digest")
        }
    }
    Ok(())
}

pub(crate) fn safe_relative_payload_path(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && !value.contains('\\')
        && value.split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._@+-".contains(&byte))
        })
}

pub(crate) fn github_release_asset_metadata(
    release: &GithubReleaseMetadata,
    repository: &str,
    expected_tag: &str,
    expected_asset: &str,
    expected_sha256: &str,
) -> Result<(Url, u64)> {
    validate_github_repository(repository)?;
    validate_github_release_tag(expected_tag)?;
    validate_github_release_asset_name(expected_asset)?;
    if !valid_digest(expected_sha256) || release.tag_name != expected_tag {
        bail!("GitHub release identity or expected payload digest is invalid")
    }
    let mut assets = release
        .assets
        .iter()
        .filter(|asset| asset.name == expected_asset);
    let asset = assets
        .next()
        .context("GitHub release is missing the pinned plugin asset")?;
    if assets.next().is_some() {
        bail!("GitHub release contains duplicate assets with the pinned name")
    }
    let api_digest = asset
        .digest
        .as_deref()
        .and_then(|value| value.strip_prefix("sha256:"))
        .context("GitHub release API did not publish a SHA-256 asset digest")?;
    if !valid_digest(api_digest) || api_digest != expected_sha256 {
        bail!("GitHub release asset digest does not match the pinned plugin payload")
    }
    let download = Url::parse(&asset.browser_download_url)
        .context("parse GitHub release asset download URL")?;
    let expected_path = format!("/{repository}/releases/download/{expected_tag}/{expected_asset}");
    if download.scheme() != "https"
        || download.host_str() != Some("github.com")
        || download.path() != expected_path
        || !download.username().is_empty()
        || download.password().is_some()
        || download.query().is_some()
        || download.fragment().is_some()
    {
        bail!("GitHub release asset URL is not a canonical HTTPS download")
    }
    Ok((download, asset.size))
}

pub(crate) async fn fetch_github_release_asset(
    client: &reqwest::Client,
    repository: &str,
    release_tag: &str,
    asset_name: &str,
    expected_sha256: &str,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    validate_github_repository(repository)?;
    validate_github_release_tag(release_tag)?;
    validate_github_release_asset_name(asset_name)?;
    let response = client
        .get(format!(
            "https://api.github.com/repos/{repository}/releases/tags/{release_tag}"
        ))
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .context("query GitHub release asset metadata")?;
    let release: GithubReleaseMetadata =
        serde_json::from_slice(&response_bytes_bounded(response, 4 * 1024 * 1024).await?)
            .context("parse GitHub release asset metadata")?;
    let (download_url, asset_size) = github_release_asset_metadata(
        &release,
        repository,
        release_tag,
        asset_name,
        expected_sha256,
    )?;
    if asset_size == 0 || asset_size > max_bytes as u64 {
        bail!("GitHub release plugin asset exceeds its size limit")
    }
    let download_client = reqwest::Client::builder()
        .user_agent(concat!("HomeKhelper/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            let host = url.host_str().unwrap_or_default();
            let github_https_host = url.scheme() == "https"
                && (host == "github.com"
                    || host == "githubusercontent.com"
                    || host.ends_with(".githubusercontent.com"));
            if github_https_host && url.username().is_empty() && url.password().is_none() {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()?;
    let response = download_client
        .get(download_url)
        .send()
        .await
        .context("download GitHub release plugin asset")?;
    let final_host = response.url().host_str().unwrap_or_default();
    if !response.url().scheme().eq("https")
        || !(final_host == "github.com" || final_host.ends_with(".githubusercontent.com"))
    {
        bail!("GitHub release asset redirected outside GitHub's HTTPS asset hosts")
    }
    let bytes = response_bytes_bounded(response, max_bytes).await?;
    if bytes.len() as u64 != asset_size || hex(&Sha256::digest(&bytes)) != expected_sha256 {
        bail!("downloaded plugin asset does not match GitHub's published SHA-256 digest")
    }
    Ok(bytes)
}

pub(crate) async fn fetch_github_source_file(
    client: &reqwest::Client,
    repository: &str,
    commit: &str,
    path: &str,
    expected_sha256: &str,
    limit: usize,
) -> Result<Vec<u8>> {
    if !valid_digest(expected_sha256) {
        bail!("GitHub source file hash is invalid")
    }
    let bytes = response_bytes_bounded(
        client
            .get(github_source_url(repository, commit, path)?)
            .send()
            .await
            .with_context(|| format!("fetch GitHub source file {repository}@{commit}:{path}"))?,
        limit,
    )
    .await?;
    if hex(&Sha256::digest(&bytes)) != expected_sha256 {
        bail!("GitHub source file does not match the catalog SHA-256")
    }
    Ok(bytes)
}

pub(crate) async fn verify_github_plugin_source(
    client: &reqwest::Client,
    package: &PluginRegistryPackage,
    manifest_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<()> {
    verify_public_github_commit(client, &package.source_repository, &package.source_commit).await?;
    let source_manifest = fetch_github_source_file(
        client,
        &package.source_repository,
        &package.source_commit,
        &package.source_manifest_path,
        &package.source_manifest_sha256,
        MAX_PLUGIN_MANIFEST_BYTES,
    )
    .await?;
    let source: ExternalPluginSource = serde_json::from_slice(&source_manifest)
        .context("parse source manifest from the pinned GitHub commit")?;
    if source.id != package.id
        || source.version != package.version
        || source.source_repository != package.source_repository
        || !source
            .source_commit
            .eq_ignore_ascii_case(&package.source_commit)
        || source.source_manifest_path != package.source_manifest_path
        || source.source_payload_path != package.source_payload_path
        || source.source_release_tag != package.source_release_tag
        || source.source_release_asset != package.source_release_asset
        || source.source_manifest_sha256.as_deref() != Some(package.source_manifest_sha256.as_str())
        || source.source_payload_sha256.as_deref() != Some(package.payload_sha256.as_str())
        || source.payload.to_string_lossy() != package.source_payload_path
    {
        bail!("GitHub source manifest does not match the catalog package identity")
    }
    let mut expected_packaged_source = source.clone();
    expected_packaged_source.payload = PathBuf::from(&package.payload_path);
    expected_packaged_source.source_manifest_sha256 = Some(package.source_manifest_sha256.clone());
    expected_packaged_source.source_payload_sha256 = Some(package.payload_sha256.clone());
    let expected_manifest = serde_json::to_value(expected_packaged_source)?;
    let packaged_manifest: serde_json::Value =
        serde_json::from_slice(manifest_bytes).context("parse catalog plugin manifest")?;
    if packaged_manifest != expected_manifest {
        bail!("catalog plugin manifest differs from the exact GitHub source manifest")
    }
    let github_payload = fetch_github_source_file(
        client,
        &package.source_repository,
        &package.source_commit,
        &package.source_payload_path,
        &package.payload_sha256,
        usize::try_from(MAX_PLUGIN_PAYLOAD_BYTES).unwrap_or(usize::MAX),
    )
    .await?;
    let release_payload = fetch_github_release_asset(
        client,
        &package.source_repository,
        &package.source_release_tag,
        &package.source_release_asset,
        &package.payload_sha256,
        usize::try_from(MAX_PLUGIN_PAYLOAD_BYTES).unwrap_or(usize::MAX),
    )
    .await?;
    if hex(&Sha256::digest(manifest_bytes)) != package.manifest_sha256
        || hex(&Sha256::digest(payload_bytes)) != package.payload_sha256
        || payload_bytes != github_payload
        || payload_bytes != release_payload
    {
        bail!("registry plugin files do not match the pinned GitHub source and release asset")
    }
    Ok(())
}

pub(crate) async fn fetch_plugin_payload(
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
        bail!("registry plugin payload length does not match its hash-pinned catalog")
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
        bail!("registry plugin payload digest or size does not match its hash-pinned catalog")
    }
    Ok(())
}

pub(crate) fn publish_directory_no_replace(source: &Path, destination: &Path) -> Result<()> {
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

pub(crate) fn sync_package_tree_directories(root: &Path) -> Result<()> {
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

pub(crate) async fn fetch_registry_package(
    index_url: &str,
    plugin_id: &str,
    version_requirement: &str,
    output: &Path,
    allow_insecure_loopback: bool,
    registry_ca_certificate: Option<&Path>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let index_url = validate_registry_url(index_url, allow_insecure_loopback)?;
    let requirement = semver::VersionReq::parse(version_requirement)
        .context("parse plugin version requirement")?;
    let mut client_builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = registry_ca_certificate {
        client_builder =
            client_builder.add_root_certificate(load_local_registry_ca_certificate(path)?);
    }
    let client = client_builder
        .build()
        .context("build HTTPS plugin catalog client")?;
    let registry_bytes = response_bytes_bounded(
        client.get(index_url.clone()).send().await?,
        MAX_REGISTRY_BYTES,
    )
    .await?;
    let registry = verify_plugin_catalog(&registry_bytes, registry_now_unix()?)?;
    let selected = select_registry_package(&registry.packages, plugin_id, &requirement)
        .with_context(|| format!("registry has no {plugin_id} package matching {requirement}"))?;
    let manifest_url = registry_resource_url(&index_url, &selected.manifest_path)?;
    let payload_url = registry_resource_url(&index_url, &selected.payload_path)?;
    let manifest_bytes = response_bytes_bounded(
        client.get(manifest_url).send().await?,
        MAX_PLUGIN_MANIFEST_BYTES,
    )
    .await?;
    if hex(&Sha256::digest(&manifest_bytes)) != selected.manifest_sha256 {
        bail!("registry plugin manifest digest does not match its catalog")
    }
    let source: ExternalPluginSource =
        serde_json::from_slice(&manifest_bytes).context("parse fetched plugin manifest")?;
    if source.format_version != 1
        || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION
        || source.id != selected.id
        || source.version != selected.version
        || source.payload.to_string_lossy() != selected.payload_path
        || source.source_repository != selected.source_repository
        || !source
            .source_commit
            .eq_ignore_ascii_case(&selected.source_commit)
        || source.source_manifest_path != selected.source_manifest_path
        || source.source_payload_path != selected.source_payload_path
        || source.source_manifest_sha256.as_deref()
            != Some(selected.source_manifest_sha256.as_str())
        || source.source_payload_sha256.as_deref() != Some(selected.payload_sha256.as_str())
    {
        bail!("fetched plugin manifest does not match its hash-pinned catalog entry")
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
        let payload_bytes = fs::read(&payload_path).context("read staged plugin payload")?;
        verify_github_plugin_source(&client, selected, &manifest_bytes, &payload_bytes).await?;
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
        "fetched GitHub-verified plugin {} {} into {}",
        selected.id,
        selected.version,
        destination.display()
    );
    Ok(())
}

#[derive(Clone)]
pub(crate) struct ResolvedRegistryPlugin {
    pub(crate) package: PluginRegistryPackage,
    pub(crate) source: ExternalPluginSource,
    pub(crate) manifest_bytes: Vec<u8>,
}

pub(crate) fn validate_plugin_dependency_graph(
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
/// bound or a dependency cycle may cause the resolver to try the next digest-verified candidate.
#[derive(Debug)]
pub(crate) struct RegistryDependencyConflict(pub(crate) String);

impl std::fmt::Display for RegistryDependencyConflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for RegistryDependencyConflict {}

pub(crate) fn registry_dependency_conflict(message: impl Into<String>) -> anyhow::Error {
    RegistryDependencyConflict(message.into()).into()
}

pub(crate) fn resolve_registry_dependency<'a>(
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
                "plugin catalog has no {plugin_id} package matching {requirement}"
            )));
        };
        if candidates
            .get(1)
            .is_some_and(|candidate| candidate.1.cmp(&version).is_eq())
        {
            bail!("plugin catalog has ambiguous equal-precedence versions for {plugin_id}")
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
                    bail!("registry plugin manifest digest does not match its hash-pinned catalog")
                }
                let source: ExternalPluginSource = serde_json::from_slice(&manifest_bytes)
                    .context("parse dependency plugin manifest")?;
                if source.format_version != 1
                    || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION
                    || source.id != package.id
                    || source.version != package.version
                    || source.payload.to_string_lossy() != package.payload_path
                    || source.source_repository != package.source_repository
                    || !source
                        .source_commit
                        .eq_ignore_ascii_case(&package.source_commit)
                    || source.source_manifest_path != package.source_manifest_path
                    || source.source_payload_path != package.source_payload_path
                    || source.source_manifest_sha256.as_deref()
                        != Some(package.source_manifest_sha256.as_str())
                    || source.source_payload_sha256.as_deref()
                        != Some(package.payload_sha256.as_str())
                {
                    bail!("dependency plugin manifest does not match its GitHub catalog entry")
                }
                validate_publish_source(&source)?;
                validate_registry_path(&package.payload_path)?;
                if source.dependencies.len() > registry.packages.len() {
                    bail!("plugin dependency closure exceeds the registry package limit")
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

pub(crate) async fn fetch_registry_closure(
    index_url: &str,
    plugin_id: &str,
    version_requirement: &str,
    output: &Path,
    allow_insecure_loopback: bool,
    registry_ca_certificate: Option<&Path>,
) -> Result<String> {
    let index_url = validate_registry_url(index_url, allow_insecure_loopback)?;
    validate_plugin_id(plugin_id)?;
    let requirement = semver::VersionReq::parse(version_requirement)
        .context("parse plugin version requirement")?;
    let mut client_builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = registry_ca_certificate {
        client_builder =
            client_builder.add_root_certificate(load_local_registry_ca_certificate(path)?);
    }
    let client = client_builder
        .build()
        .context("build HTTPS plugin catalog client")?;
    let registry_bytes = response_bytes_bounded(
        client.get(index_url.clone()).send().await?,
        MAX_REGISTRY_BYTES,
    )
    .await?;
    let catalog_sha256 = hex(&Sha256::digest(&registry_bytes));
    let registry = verify_plugin_catalog(&registry_bytes, registry_now_unix()?)?;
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
                bail!("resolved plugin manifest no longer matches the catalog")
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
            let payload_bytes = fs::read(&payload_path).context("read staged closure payload")?;
            verify_github_plugin_source(
                &client,
                &resolved.package,
                &resolved.manifest_bytes,
                &payload_bytes,
            )
            .await?;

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
        "fetched {} GitHub-verified plugin packages including dependency closure for {} into {}",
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
    Ok(catalog_sha256)
}
