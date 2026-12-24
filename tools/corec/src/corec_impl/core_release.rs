//! Core release.

use super::*;

pub(crate) fn digest_file(path: &Path, maximum_size: u64) -> Result<(u64, String)> {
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

pub(crate) async fn verify_generation_plugin_releases(generation: &Path) -> Result<()> {
    verify_generation_contents(generation, false).context("verify generation payload hashes")?;
    let plugins_root = generation.join("plugins");
    let metadata = fs::symlink_metadata(&plugins_root).context("inspect generation plugins")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("generation plugins path must be a real directory")
    }
    let mut manifests = fs::read_dir(&plugins_root)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    manifests.sort();
    let client = github_source_client()?;
    let mut verified = 0usize;
    for manifest_path in manifests {
        if manifest_path
            .extension()
            .and_then(|extension| extension.to_str())
            != Some("json")
        {
            continue;
        }
        let manifest_metadata = fs::symlink_metadata(&manifest_path)?;
        if !manifest_metadata.is_file()
            || manifest_metadata.file_type().is_symlink()
            || manifest_metadata.len() == 0
            || manifest_metadata.len() > MAX_PLUGIN_MANIFEST_BYTES as u64
        {
            bail!("generation plugin manifest is not a bounded regular file")
        }
        let manifest_bytes = fs::read(&manifest_path)?;
        let source: ExternalPluginSource = serde_json::from_slice(&manifest_bytes)
            .context("parse installed plugin source provenance")?;
        validate_publish_source(&source)?;
        let payload_path = safe_plugin_payload(&manifest_path, &source.payload)?;
        let payload_bytes = fs::read(&payload_path).context("read generation plugin payload")?;
        let (payload_size_bytes, payload_sha256) =
            digest_file(&payload_path, MAX_PLUGIN_PAYLOAD_BYTES)?;
        let source_manifest_sha256 = source
            .source_manifest_sha256
            .clone()
            .context("plugin does not pin the source manifest SHA-256")?;
        let source_payload_sha256 = source
            .source_payload_sha256
            .clone()
            .context("plugin does not pin the source payload SHA-256")?;
        if payload_sha256 != source_payload_sha256 {
            bail!("plugin generation payload differs from its pinned source payload SHA-256")
        }
        let package = PluginRegistryPackage {
            id: source.id.clone(),
            version: source.version.clone(),
            manifest_path: format!("plugins/{}.json", source.id),
            manifest_sha256: hex(&Sha256::digest(&manifest_bytes)),
            payload_path: source.payload.to_string_lossy().into_owned(),
            payload_sha256: payload_sha256.clone(),
            payload_size_bytes,
            source_repository: source.source_repository.clone(),
            source_commit: source.source_commit.clone(),
            source_manifest_path: source.source_manifest_path.clone(),
            source_manifest_sha256,
            source_payload_path: source.source_payload_path.clone(),
            source_release_tag: source.source_release_tag.clone(),
            source_release_asset: source.source_release_asset.clone(),
        };
        verify_github_plugin_source(&client, &package, &manifest_bytes, &payload_bytes)
            .await
            .with_context(|| {
                format!("verify GitHub release provenance for plugin {}", source.id)
            })?;
        verified += 1;
    }
    if verified == 0 {
        bail!("generation contains no plugin manifests to verify")
    }
    Ok(())
}

pub(crate) fn generation_has_plugin_manifests(generation: &Path) -> Result<bool> {
    let plugin_root = generation.join("plugins");
    let metadata = match fs::symlink_metadata(&plugin_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("generation plugins path must be a real directory")
    }
    for entry in fs::read_dir(plugin_root)? {
        let entry = entry?;
        let metadata = entry.file_type()?;
        if metadata.is_symlink() {
            bail!("generation plugin directory cannot contain symbolic links")
        }
        if metadata.is_file()
            && entry
                .path()
                .extension()
                .and_then(|extension| extension.to_str())
                == Some("json")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone)]
pub(crate) struct PluginGenerationSnapshot {
    pub(crate) manifest_path: String,
    pub(crate) payload_path: String,
    pub(crate) manifest_bytes: Vec<u8>,
    pub(crate) payload_bytes: Vec<u8>,
}

pub(crate) async fn fetch_and_verify_plugin_catalog_snapshot(
    index_url: &str,
    output: &Path,
) -> Result<()> {
    let index_url = validate_registry_url(index_url, false)?;
    if output.parent().is_none() || !output.is_absolute() {
        bail!("plugin catalog snapshot output must be an absolute path")
    }
    let client = github_source_client()?;
    let response = client
        .get(index_url.clone())
        .send()
        .await
        .context("fetch immutable plugin catalog for root snapshot")?;
    if response.url() != &index_url || !response.status().is_success() {
        bail!("plugin catalog snapshot must come from its exact pinned GitHub URL")
    }
    let bytes = response_bytes_bounded(response, MAX_REGISTRY_BYTES).await?;
    let catalog = verify_plugin_catalog(&bytes, registry_now_unix()?)?;
    verify_catalog_sources_and_release_metadata(&client, &catalog).await?;

    let parent = output.parent().context("catalog snapshot has no parent")?;
    let parent_metadata =
        fs::symlink_metadata(parent).context("inspect catalog snapshot directory")?;
    if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
        bail!("catalog snapshot parent must be a real directory")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if parent_metadata.uid() != 0 || parent_metadata.mode() & 0o022 != 0 {
            bail!("catalog snapshot directory must be root-owned and not group/world writable")
        }
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(output)
        .context("create new root catalog snapshot")?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    sync_directory(parent)?;
    Ok(())
}

pub(crate) async fn verify_catalog_sources_and_release_metadata(
    client: &reqwest::Client,
    catalog: &PluginRegistryUnsigned,
) -> Result<()> {
    for package in &catalog.packages {
        verify_public_github_commit(client, &package.source_repository, &package.source_commit)
            .await
            .with_context(|| {
                format!(
                    "verify GitHub source commit for {} {}",
                    package.id, package.version
                )
            })?;
        let source_bytes = fetch_github_source_file(
            client,
            &package.source_repository,
            &package.source_commit,
            &package.source_manifest_path,
            &package.source_manifest_sha256,
            MAX_PLUGIN_MANIFEST_BYTES,
        )
        .await?;
        let source: ExternalPluginSource = serde_json::from_slice(&source_bytes)
            .context("parse source manifest from pinned GitHub commit")?;
        validate_publish_source(&source)?;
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
            || source
                .source_manifest_sha256
                .as_deref()
                .is_some_and(|digest| digest != package.source_manifest_sha256)
            || source
                .source_payload_sha256
                .as_deref()
                .is_some_and(|digest| digest != package.payload_sha256)
        {
            bail!(
                "catalog package {} {} does not match its pinned GitHub source manifest",
                package.id,
                package.version
            )
        }
        // Tie the catalog payload digest to the exact source file at the immutable GitHub commit
        // as well as to the Release API asset digest checked below.
        fetch_github_source_file(
            client,
            &package.source_repository,
            &package.source_commit,
            &package.source_payload_path,
            &package.payload_sha256,
            usize::try_from(MAX_PLUGIN_PAYLOAD_BYTES).unwrap_or(usize::MAX),
        )
        .await
        .with_context(|| {
            format!(
                "verify source payload for {} {} at its pinned GitHub commit",
                package.id, package.version
            )
        })?;
        let mut packaged_source = source;
        packaged_source.payload = PathBuf::from(&package.payload_path);
        packaged_source.source_manifest_sha256 = Some(package.source_manifest_sha256.clone());
        packaged_source.source_payload_sha256 = Some(package.payload_sha256.clone());
        let packaged_manifest = serde_json::to_vec_pretty(&packaged_source)?;
        if hex(&Sha256::digest(&packaged_manifest)) != package.manifest_sha256 {
            bail!("catalog package manifest digest does not match its verified source metadata")
        }

        let response = client
            .get(format!(
                "https://api.github.com/repos/{}/releases/tags/{}",
                package.source_repository, package.source_release_tag
            ))
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .context("query GitHub Release metadata while pinning plugin catalog")?;
        let release: GithubReleaseMetadata =
            serde_json::from_slice(&response_bytes_bounded(response, 4 * 1024 * 1024).await?)
                .context("parse GitHub Release metadata while pinning plugin catalog")?;
        let (_, asset_size) = github_release_asset_metadata(
            &release,
            &package.source_repository,
            &package.source_release_tag,
            &package.source_release_asset,
            &package.payload_sha256,
        )?;
        if asset_size != package.payload_size_bytes {
            bail!("GitHub Release asset size differs from the pinned catalog package")
        }
    }
    Ok(())
}

pub(crate) fn verify_generation_plugins_against_catalog_snapshot(
    generation: &Path,
    snapshot_path: &Path,
    catalog_url: &str,
    expected_catalog_sha256: &str,
    base_generation_root: &Path,
    base_generation_id: Uuid,
) -> Result<()> {
    validate_registry_url(catalog_url, false)?;
    if !valid_digest(expected_catalog_sha256) {
        bail!("root-pinned plugin catalog SHA-256 is invalid")
    }
    let snapshot_metadata = fs::symlink_metadata(snapshot_path)
        .context("inspect root-owned plugin catalog snapshot")?;
    if !snapshot_path.is_absolute()
        || !snapshot_metadata.is_file()
        || snapshot_metadata.file_type().is_symlink()
        || snapshot_metadata.len() == 0
        || snapshot_metadata.len() > MAX_REGISTRY_BYTES as u64
    {
        bail!("root-owned plugin catalog snapshot is not a bounded regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if snapshot_metadata.uid() != 0 || snapshot_metadata.mode() & 0o077 != 0 {
            bail!("plugin catalog snapshot must be root-owned and private")
        }
    }
    let snapshot_bytes =
        fs::read(snapshot_path).context("read root-owned plugin catalog snapshot")?;
    if hex(&Sha256::digest(&snapshot_bytes)) != expected_catalog_sha256 {
        bail!("root-owned plugin catalog snapshot differs from its configured SHA-256 pin")
    }
    let catalog = verify_plugin_catalog(&snapshot_bytes, registry_now_unix()?)?;
    let base_path = base_generation_root.join(base_generation_id.to_string());
    verify_generation_for_runtime(base_generation_root, &base_path)
        .context("verify active base generation for plugin provenance")?;
    let base_manifest = verify_generation_contents(&base_path, true)?;
    let base_plugins = generation_plugin_snapshots(&base_path, &base_manifest)?;
    let candidate_id = verify_artifact(generation)
        .context("verify candidate generation hashes before plugin provenance")?;
    let candidate_manifest = verify_generation_contents(generation, false)?;
    if candidate_manifest.unsigned.id != candidate_id {
        bail!("candidate generation identity changed during plugin provenance verification")
    }
    let candidate_plugins = generation_plugin_snapshots(generation, &candidate_manifest)?;
    if candidate_plugins.is_empty() {
        bail!("plugin generation contains no external plugin manifests")
    }
    let base_core_payloads = base_manifest
        .unsigned
        .payload_sha256
        .iter()
        .filter(|(path, _)| !path.starts_with("plugins/"))
        .collect::<BTreeMap<_, _>>();
    let candidate_core_payloads = candidate_manifest
        .unsigned
        .payload_sha256
        .iter()
        .filter(|(path, _)| !path.starts_with("plugins/"))
        .collect::<BTreeMap<_, _>>();
    if base_core_payloads != candidate_core_payloads {
        bail!("plugin install candidate changed non-plugin generation payloads")
    }
    if base_plugins
        .keys()
        .any(|plugin_id| !candidate_plugins.contains_key(plugin_id))
    {
        bail!("plugin install candidate removed an unrelated plugin")
    }
    for (plugin_id, candidate) in &candidate_plugins {
        if base_plugins
            .get(plugin_id)
            .is_some_and(|base| is_exact_plugin_snapshot(base, candidate))
        {
            continue;
        }
        verify_plugin_snapshot_against_catalog(candidate, &catalog)?;
    }
    Ok(())
}

pub(crate) fn verify_generation_has_no_core_changes(generation: &Path, root: &Path) -> Result<()> {
    let candidate_id = verify_artifact(generation)?;
    let candidate = verify_generation_contents(generation, false)?;
    if candidate.unsigned.id != candidate_id {
        bail!("candidate generation identity changed during no-change verification")
    }
    let current_id = read_pointer(root, "current")?.context("no active generation is available")?;
    let current_path = root.join(current_id.to_string());
    verify_generation_for_runtime(root, &current_path)
        .context("verify active generation for non-plugin deployment")?;
    let current = verify_generation_contents(&current_path, true)?;
    if candidate.unsigned.payload_sha256 != current.unsigned.payload_sha256 {
        bail!(
            "core update installation is disabled until a root-pinned GitHub release verifier exists"
        )
    }
    Ok(())
}

pub(crate) async fn fetch_core_release_snapshot(
    repository: &str,
    tag: &str,
    target: &str,
) -> Result<RootCoreReleaseSnapshot> {
    if repository != HOMEKHELPER_RELEASE_REPOSITORY {
        bail!("core updates are pinned to the HomeKhelper GitHub repository")
    }
    validate_github_repository(repository)?;
    validate_github_release_tag(tag)?;
    if !matches!(target, "linux-x86_64" | "linux-aarch64") {
        bail!("unsupported Linux release target")
    }
    let version = tag
        .strip_prefix('v')
        .context("release tag must start with v")?;
    let asset_name = format!("homekhelper-v{version}-{target}-core-payloads.json");
    validate_github_release_asset_name(&asset_name)?;

    let client = github_source_client()?;
    let api_url = format!("https://api.github.com/repos/{repository}/releases/tags/{tag}");
    let response = client
        .get(api_url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .context("fetch HomeKhelper GitHub Release metadata")?;
    if !response.status().is_success() {
        bail!("GitHub Release API did not return a successful response")
    }
    let release: GithubReleaseMetadata =
        serde_json::from_slice(&response_bytes_bounded(response, 4 * 1024 * 1024).await?)
            .context("parse HomeKhelper GitHub Release metadata")?;
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == asset_name)
        .context("GitHub Release is missing its core payload manifest asset")?;
    let asset_sha256 = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .context("GitHub Release API did not publish the core manifest SHA-256")?
        .to_owned();
    if !valid_digest(&asset_sha256) {
        bail!("GitHub core payload manifest has a malformed Release SHA-256")
    }
    let manifest_bytes = fetch_github_release_asset(
        &client,
        repository,
        tag,
        &asset_name,
        &asset_sha256,
        MAX_CORE_RELEASE_MANIFEST_BYTES,
    )
    .await?;
    let manifest: CorePayloadReleaseManifest =
        serde_json::from_slice(&manifest_bytes).context("parse GitHub core payload manifest")?;
    validate_core_payload_manifest(&manifest, repository, tag, target)?;
    if serde_json::to_vec(&manifest)? != manifest_bytes {
        bail!("GitHub core payload manifest is not in its canonical byte representation")
    }
    if asset.size != manifest_bytes.len() as u64 {
        bail!("GitHub core payload manifest size differs from Release API metadata")
    }
    Ok(RootCoreReleaseSnapshot {
        format_version: 1,
        repository: repository.to_owned(),
        asset_name,
        asset_sha256,
        manifest,
    })
}

pub(crate) struct BoundedAssetDigest {
    pub(crate) expected_size: u64,
    pub(crate) expected_sha256: String,
    pub(crate) limit: u64,
    pub(crate) copied: u64,
    pub(crate) hasher: Sha256,
}

impl BoundedAssetDigest {
    pub(crate) fn new(expected_size: u64, expected_sha256: &str, limit: u64) -> Result<Self> {
        if expected_size == 0 || expected_size > limit || !valid_digest(expected_sha256) {
            bail!("GitHub release asset has invalid size or SHA-256 metadata")
        }
        Ok(Self {
            expected_size,
            expected_sha256: expected_sha256.to_owned(),
            limit,
            copied: 0,
            hasher: Sha256::new(),
        })
    }

    pub(crate) fn update(&mut self, chunk: &[u8]) -> Result<()> {
        self.copied = self.copied.saturating_add(chunk.len() as u64);
        if self.copied > self.expected_size || self.copied > self.limit {
            bail!("downloaded GitHub release asset exceeds its advertised size")
        }
        self.hasher.update(chunk);
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.copied != self.expected_size || hex(&self.hasher.finalize()) != self.expected_sha256
        {
            bail!("downloaded GitHub release asset does not match its API size and SHA-256")
        }
        Ok(())
    }
}

pub(crate) async fn download_core_release_archive(
    tag: &str,
    target: &str,
    snapshot: &RootCoreReleaseSnapshot,
    destination: &Path,
) -> Result<()> {
    let release = &snapshot.manifest;
    if snapshot.repository != HOMEKHELPER_RELEASE_REPOSITORY
        || release.tag != tag
        || release.target != target
        || !matches!(target, "linux-x86_64" | "linux-aarch64")
    {
        bail!("requested archive identity differs from the root-pinned core release")
    }
    let asset_name = format!("homekhelper-{tag}-{target}.tar");
    validate_github_release_asset_name(&asset_name)?;
    let client = github_source_client()?;
    let api_url = format!(
        "https://api.github.com/repos/{HOMEKHELPER_RELEASE_REPOSITORY}/releases/tags/{tag}"
    );
    let response = client
        .get(api_url)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .context("fetch HomeKhelper GitHub release archive metadata")?;
    let release_metadata: GithubReleaseMetadata =
        serde_json::from_slice(&response_bytes_bounded(response, 4 * 1024 * 1024).await?)
            .context("parse HomeKhelper GitHub release archive metadata")?;
    if release_metadata.tag_name != tag {
        bail!("GitHub returned a different core release tag")
    }
    let mut matching_assets = release_metadata
        .assets
        .iter()
        .filter(|asset| asset.name == asset_name);
    let asset = matching_assets
        .next()
        .context("GitHub release is missing the target archive")?;
    if matching_assets.next().is_some() {
        bail!("GitHub release contains duplicate target archives")
    }
    let api_digest = asset
        .digest
        .as_deref()
        .and_then(|value| value.strip_prefix("sha256:"))
        .context("GitHub Release API did not publish the archive SHA-256")?;
    let (download_url, asset_size) = github_release_asset_metadata(
        &release_metadata,
        HOMEKHELPER_RELEASE_REPOSITORY,
        tag,
        &asset_name,
        api_digest,
    )?;
    if asset_size == 0 || asset_size > MAX_CORE_RELEASE_ARCHIVE_BYTES {
        bail!("GitHub core release archive exceeds its configured size limit")
    }

    let download_client = reqwest::Client::builder()
        .user_agent(concat!("HomeKhelper/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(180))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            let host = url.host_str().unwrap_or_default();
            let allowed = url.scheme() == "https"
                && (host == "github.com"
                    || host == "githubusercontent.com"
                    || host.ends_with(".githubusercontent.com"));
            if allowed && url.username().is_empty() && url.password().is_none() {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()
        .context("build bounded GitHub release asset client")?;
    let response = download_client
        .get(download_url)
        .send()
        .await
        .context("download HomeKhelper GitHub release archive")?;
    let final_host = response.url().host_str().unwrap_or_default();
    if !response.url().scheme().eq("https")
        || !(final_host == "github.com" || final_host.ends_with(".githubusercontent.com"))
    {
        bail!("GitHub release archive redirected outside HTTPS GitHub asset hosts")
    }
    if response
        .content_length()
        .is_some_and(|length| length != asset_size)
    {
        bail!("GitHub release archive Content-Length differs from its API metadata")
    }

    let mut digest =
        BoundedAssetDigest::new(asset_size, api_digest, MAX_CORE_RELEASE_ARCHIVE_BYTES)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options
        .open(destination)
        .context("create private core release archive staging file")?;
    let transfer = async {
        let mut response = response;
        while let Some(chunk) = response.chunk().await? {
            digest.update(&chunk)?;
            output.write_all(&chunk)?;
        }
        output.sync_all()?;
        digest.finish()?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    if transfer.is_err() {
        let _ = fs::remove_file(destination);
    }
    transfer.context("verify and store downloaded HomeKhelper release archive")
}

pub(crate) struct PrivateTemporaryDirectory(pub(crate) PathBuf);

impl PrivateTemporaryDirectory {
    pub(crate) fn create() -> Result<Self> {
        let path =
            std::env::temp_dir().join(format!("homekhelper-core-release-{}", Uuid::new_v4()));
        fs::create_dir(&path).context("create private core release workspace")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self(path))
    }
}

impl Drop for PrivateTemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn tar_octal(field: &[u8], label: &str) -> Result<u64> {
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        bail!("GNU tar base-256 {label} fields are unsupported")
    }
    let text = std::str::from_utf8(field).with_context(|| format!("invalid tar {label}"))?;
    let text = text.trim_matches(|character| character == '\0' || character == ' ');
    if text.is_empty() {
        return Ok(0);
    }
    if !text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
        bail!("tar {label} is not octal")
    }
    u64::from_str_radix(text, 8).with_context(|| format!("parse tar {label}"))
}

pub(crate) fn tar_text_field(bytes: &[u8]) -> Result<&str> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).context("tar path is not UTF-8")
}

pub(crate) fn tar_header_path(header: &[u8; 512]) -> Result<String> {
    let name = tar_text_field(&header[..100])?;
    let prefix = if &header[257..263] == b"ustar\0" {
        tar_text_field(&header[345..500])?
    } else {
        ""
    };
    if name.is_empty() {
        bail!("tar entry has an empty name")
    }
    Ok(if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    })
}

pub(crate) fn validate_release_archive_path(
    path: &str,
    package_name: &str,
) -> Result<(PathBuf, bool)> {
    let normalized = path.strip_suffix('/').unwrap_or(path);
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.contains('\\')
        || normalized.split('/').any(|component| {
            component.is_empty()
                || matches!(component, "." | "..")
                || !component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._@+-".contains(&byte))
        })
        || !(normalized == package_name || normalized.starts_with(&format!("{package_name}/")))
    {
        bail!("release archive contains a path outside its normalized package root")
    }
    Ok((PathBuf::from(normalized), path.ends_with('/')))
}

pub(crate) fn extract_verified_core_release_archive(
    archive_path: &Path,
    extraction_root: &Path,
    package_name: &str,
) -> Result<PathBuf> {
    let metadata =
        fs::symlink_metadata(archive_path).context("inspect verified release archive")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
        || metadata.len() > MAX_CORE_RELEASE_ARCHIVE_BYTES
        || metadata.len() % 512 != 0
    {
        bail!("verified release archive is not a bounded regular tar file")
    }
    let root_metadata = fs::symlink_metadata(extraction_root)
        .context("inspect private release extraction directory")?;
    if !root_metadata.is_dir() || root_metadata.file_type().is_symlink() {
        bail!("release extraction root must be a real private directory")
    }
    let mut reader = File::open(archive_path)?;
    let mut extracted_bytes = 0u64;
    let mut entry_count = 0usize;
    let mut seen = BTreeSet::new();
    let mut pending_long_name: Option<String> = None;
    loop {
        let mut header = [0u8; 512];
        reader.read_exact(&mut header).context("read tar header")?;
        if header.iter().all(|byte| *byte == 0) {
            let mut end = [0u8; 512];
            reader.read_exact(&mut end).context("read tar end marker")?;
            if end.iter().any(|byte| *byte != 0) || pending_long_name.is_some() {
                bail!("release tar has an invalid end marker")
            }
            let mut trailing = [0u8; 8192];
            loop {
                let count = reader.read(&mut trailing)?;
                if count == 0 {
                    break;
                }
                if trailing[..count].iter().any(|byte| *byte != 0) {
                    bail!("release tar has non-zero data after its end marker")
                }
            }
            break;
        }

        let expected_checksum = tar_octal(&header[148..156], "header checksum")?;
        let calculated_checksum = header
            .iter()
            .enumerate()
            .map(|(index, byte)| {
                if (148..156).contains(&index) {
                    b' ' as u64
                } else {
                    u64::from(*byte)
                }
            })
            .sum::<u64>();
        if expected_checksum != calculated_checksum {
            bail!("release tar header checksum is invalid")
        }
        let size = tar_octal(&header[124..136], "entry size")?;
        let kind = header[156];
        if kind == b'L' {
            if pending_long_name.is_some() || size == 0 || size > MAX_CORE_RELEASE_LONG_NAME_BYTES {
                bail!("release tar has an invalid GNU long-name entry")
            }
            let mut value = vec![0u8; size as usize];
            reader.read_exact(&mut value)?;
            let padding = (512 - size % 512) % 512;
            let mut padding_bytes = vec![0u8; padding as usize];
            reader.read_exact(&mut padding_bytes)?;
            if padding_bytes.iter().any(|byte| *byte != 0) {
                bail!("GNU long-name padding is invalid")
            }
            if value.last() != Some(&0) || value[..value.len() - 1].contains(&0) {
                bail!("GNU long-name payload is malformed")
            }
            pending_long_name = Some(
                std::str::from_utf8(&value[..value.len() - 1])
                    .context("GNU long-name path is not UTF-8")?
                    .to_owned(),
            );
            continue;
        }

        entry_count += 1;
        if entry_count > MAX_CORE_RELEASE_ARCHIVE_ENTRIES {
            bail!("release tar has too many entries")
        }
        let path_text = match pending_long_name.take() {
            Some(path) => path,
            None => tar_header_path(&header)?,
        };
        let (relative, trailing_slash) = validate_release_archive_path(&path_text, package_name)?;
        let typeflag = kind;
        let is_directory = typeflag == b'5' || (typeflag == 0 && trailing_slash);
        if !(typeflag == 0 || typeflag == b'0' || typeflag == b'5') {
            bail!("release tar contains a link, device, sparse file, or unsupported entry type")
        }
        if trailing_slash && typeflag != b'5' {
            bail!("release tar regular-file path must not end with a slash")
        }
        if is_directory && size != 0 {
            bail!("release tar directory entry unexpectedly contains data")
        }
        if !seen.insert(relative.clone()) {
            bail!("release tar contains a duplicate path")
        }
        let destination = extraction_root.join(&relative);
        let parent = destination.parent().context("tar entry has no parent")?;
        fs::create_dir_all(parent)?;
        let parent_metadata = fs::symlink_metadata(parent)?;
        if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
            bail!("release tar parent path is not a real directory")
        }
        if is_directory {
            match fs::create_dir(&destination) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(&destination)?;
                    if !metadata.is_dir() || metadata.file_type().is_symlink() {
                        bail!("release tar directory conflicts with a non-directory path")
                    }
                }
                Err(error) => return Err(error.into()),
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
            }
        } else {
            extracted_bytes = extracted_bytes.saturating_add(size);
            if extracted_bytes > MAX_CORE_RELEASE_ARCHIVE_BYTES {
                bail!("release tar extracted payload exceeds its size limit")
            }
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut output = options.open(&destination)?;
            let mut remaining = size;
            let mut buffer = [0u8; 64 * 1024];
            while remaining > 0 {
                let read_size = usize::try_from(remaining.min(buffer.len() as u64))?;
                reader.read_exact(&mut buffer[..read_size])?;
                output.write_all(&buffer[..read_size])?;
                remaining -= read_size as u64;
            }
            output.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let executable = tar_octal(&header[100..108], "mode")? & 0o111 != 0;
                let mode = if executable { 0o755 } else { 0o644 };
                fs::set_permissions(&destination, fs::Permissions::from_mode(mode))?;
            }
            let padding = (512 - size % 512) % 512;
            let mut padding_bytes = vec![0u8; padding as usize];
            reader.read_exact(&mut padding_bytes)?;
            if padding_bytes.iter().any(|byte| *byte != 0) {
                bail!("release tar file padding is invalid")
            }
        }
    }
    if !seen.contains(Path::new(package_name)) {
        bail!("release tar does not contain its declared package root")
    }
    let package = extraction_root.join(package_name);
    let package_metadata = fs::symlink_metadata(&package)?;
    if !package_metadata.is_dir() || package_metadata.file_type().is_symlink() {
        bail!("release tar package root is not a real directory")
    }
    Ok(package)
}

pub(crate) fn release_package_metadata(
    package: &Path,
) -> Result<(CorePayloadReleaseManifest, PathBuf)> {
    let metadata =
        fs::symlink_metadata(package).context("inspect verified core release package")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("core release package must be a real extracted directory")
    }
    let core_manifest_path = regular_release_package_file(package, Path::new("CORE-PAYLOADS.json"))
        .context("core release package is missing CORE-PAYLOADS.json")?;
    let manifest_bytes = fs::read(&core_manifest_path)?;
    if manifest_bytes.len() > MAX_CORE_RELEASE_MANIFEST_BYTES {
        bail!("core release payload manifest exceeds its size limit")
    }
    let manifest: CorePayloadReleaseManifest = serde_json::from_slice(&manifest_bytes)?;
    validate_core_payload_manifest(
        &manifest,
        HOMEKHELPER_RELEASE_REPOSITORY,
        &manifest.tag,
        &manifest.target,
    )?;
    if serde_json::to_vec(&manifest)? != manifest_bytes {
        bail!("core release payload manifest is not canonical")
    }

    let metadata_path = regular_release_package_file(package, Path::new("RELEASE-METADATA.txt"))
        .context("core release package is missing release metadata")?;
    let expected = format!(
        "format homekhelper-release-package-v1\nversion {}\ntarget {}\ncommit {}\ntag {}",
        manifest.version, manifest.target, manifest.commit, manifest.tag
    );
    if fs::read(&metadata_path)? != expected.as_bytes() {
        bail!("core release package metadata does not match its payload manifest")
    }

    let package_name = format!("homekhelper-{}-{}", manifest.version, manifest.target);
    if package.file_name().and_then(|name| name.to_str()) != Some(package_name.as_str()) {
        bail!("core release package directory does not match its pinned identity")
    }
    let artifacts = package.join("artifacts");
    let artifacts_metadata = fs::symlink_metadata(&artifacts)
        .context("core release package is missing its artifacts directory")?;
    if !artifacts_metadata.is_dir() || artifacts_metadata.file_type().is_symlink() {
        bail!("core release artifacts path must be a real directory")
    }
    let daemon = regular_release_package_file(package, Path::new("artifacts/homekhelperd"))?;
    Ok((manifest, daemon))
}

pub(crate) fn regular_release_package_file(root: &Path, relative: &Path) -> Result<PathBuf> {
    safe_relative(relative)?;
    let components = relative.components().collect::<Vec<_>>();
    let mut path = root.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            bail!("release package payload path is not a normalized relative path")
        };
        path.push(name);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect release package path {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            bail!("release package payload paths may not contain symbolic links")
        }
        let last = index + 1 == components.len();
        if last && !metadata.is_file() {
            bail!("release package payload is not a regular file")
        }
        if !last && !metadata.is_dir() {
            bail!("release package payload parent is not a real directory")
        }
    }
    Ok(path)
}

pub(crate) fn verify_core_release_package_payloads(
    package: &Path,
    release: &CorePayloadReleaseManifest,
) -> Result<()> {
    let (package_manifest, daemon) = release_package_metadata(package)?;
    if package_manifest.repository != release.repository
        || package_manifest.tag != release.tag
        || package_manifest.version != release.version
        || package_manifest.target != release.target
        || package_manifest.commit != release.commit
        || package_manifest.payload_sha256 != release.payload_sha256
    {
        bail!("extracted core release package differs from the root-pinned release manifest")
    }
    for (relative, expected) in &release.payload_sha256 {
        let payload = if relative == "bin/homekhelperd" {
            daemon.clone()
        } else {
            regular_release_package_file(package, Path::new(relative))?
        };
        let actual = hex(&Sha256::digest(fs::read(&payload)?));
        if &actual != expected {
            bail!("core release payload digest mismatch: {relative}")
        }
    }
    let web = package.join("web");
    let web_metadata = fs::symlink_metadata(&web).context("core release web payload is missing")?;
    if !web_metadata.is_dir() || web_metadata.file_type().is_symlink() {
        bail!("core release web payload must be a real directory")
    }
    let web_payloads = release
        .payload_sha256
        .keys()
        .filter(|path| path.starts_with("web/"))
        .count();
    if web_payloads == 0 {
        bail!("root-pinned core release has no web assets")
    }
    Ok(())
}

pub(crate) fn prepare_core_release_candidate(
    tag: &str,
    target: &str,
    package: &Path,
    root: &Path,
    snapshot_path: &Path,
    output: &Path,
) -> Result<Uuid> {
    let snapshot = load_root_core_release_snapshot(snapshot_path)?;
    let release = &snapshot.manifest;
    if release.tag != tag || release.target != target {
        bail!("requested core release identity differs from the root-pinned snapshot")
    }
    if !output.is_absolute() || output.exists() || output.parent().is_none() {
        bail!("core release candidate output must be a new absolute directory path")
    }
    let parent = output.parent().context("candidate output has no parent")?;
    let parent_metadata =
        fs::symlink_metadata(parent).context("inspect core release candidate output parent")?;
    if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
        bail!("core release candidate output parent must be a real directory")
    }
    let current_id = read_pointer(root, "current")?.context("no active generation is available")?;
    let current_path = root.join(current_id.to_string());
    verify_generation_for_runtime(root, &current_path)
        .context("verify current generation before core update")?;
    let current = verify_generation_contents(&current_path, true)?;
    let current_os = match release.target.as_str() {
        "linux-x86_64" | "linux-aarch64" => "linux",
        _ => bail!("unsupported target in root-pinned core release"),
    };
    let current_arch = match release.target.as_str() {
        "linux-x86_64" => "x86_64",
        "linux-aarch64" => "aarch64",
        _ => bail!("unsupported target in root-pinned core release"),
    };
    if current.unsigned.target_os != current_os || current.unsigned.target_arch != current_arch {
        bail!("root-pinned core release target differs from the active generation")
    }
    verify_core_release_package_payloads(package, release)?;

    let result = (|| -> Result<Uuid> {
        copy_dir(&current_path, output).context("copy active generation payloads")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(output, fs::Permissions::from_mode(0o700))?;
        }
        let bin = output.join("bin");
        let bin_metadata =
            fs::symlink_metadata(&bin).context("active generation has no bin directory")?;
        if !bin_metadata.is_dir() || bin_metadata.file_type().is_symlink() {
            bail!("active generation bin path is not a real directory")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o700))?;
        }
        let old_daemon = bin.join("homekhelperd");
        fs::remove_file(&old_daemon).context("remove copied daemon from candidate")?;
        copy_regular_payload(&package.join("artifacts/homekhelperd"), &old_daemon)?;

        let web = output.join("web");
        let web_metadata =
            fs::symlink_metadata(&web).context("active generation has no web directory")?;
        if !web_metadata.is_dir() || web_metadata.file_type().is_symlink() {
            bail!("active generation web path is not a real directory")
        }
        fs::remove_dir_all(&web).context("replace copied web assets")?;
        copy_dir(&package.join("web"), &web).context("copy verified release web assets")?;
        fs::remove_file(output.join("generation.json"))?;

        let payload_sha256 = payload_hashes(output)?;
        let mut expected = current
            .unsigned
            .payload_sha256
            .iter()
            .filter(|(path, _)| !is_core_release_payload(path))
            .map(|(path, digest)| (path.clone(), digest.clone()))
            .collect::<BTreeMap<_, _>>();
        for (path, digest) in &release.payload_sha256 {
            if expected.insert(path.clone(), digest.clone()).is_some() {
                bail!("core release payload collides with retained plugin or migration data")
            }
        }
        if payload_sha256 != expected {
            bail!("prepared generation does not exactly preserve plugins and match core release")
        }
        let source_digest = hex(&Sha256::digest(serde_json::to_vec(release)?));
        let unsigned = UnsignedGenerationManifest {
            id: Uuid::new_v4(),
            format_version: GENERATION_FORMAT_VERSION,
            homekhelper_version: release.version.clone(),
            target_os: current_os.to_owned(),
            target_arch: current_arch.to_owned(),
            source_digest,
            payload_sha256,
            signing_public_key: None,
        };
        let generation_id = unsigned.id;
        let generation = GenerationManifest {
            unsigned,
            signature: None,
        };
        write_atomic(
            &output.join("generation.json"),
            &serde_json::to_vec_pretty(&generation)?,
        )?;
        verify_generation_against_core_release(output, root, snapshot_path)?;
        Ok(generation_id)
    })();
    if result.is_err() && output.exists() {
        let _ = fs::remove_dir_all(output);
    }
    result
}

pub(crate) async fn prepare_core_release_from_github(
    tag: &str,
    target: &str,
    root: &Path,
    snapshot_path: &Path,
    output: &Path,
) -> Result<Uuid> {
    let snapshot = load_root_core_release_snapshot(snapshot_path)?;
    if snapshot.manifest.tag != tag || snapshot.manifest.target != target {
        bail!("requested core release differs from the root-pinned snapshot")
    }
    let temporary = PrivateTemporaryDirectory::create()?;
    let archive_path = temporary.0.join("release.tar");
    download_core_release_archive(tag, target, &snapshot, &archive_path).await?;
    let package_name = format!("homekhelper-{}-{target}", snapshot.manifest.version);
    let extraction = temporary.0.join("extracted");
    fs::create_dir(&extraction)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&extraction, fs::Permissions::from_mode(0o700))?;
    }
    let package = extract_verified_core_release_archive(&archive_path, &extraction, &package_name)?;
    prepare_core_release_candidate(tag, target, &package, root, snapshot_path, output)
}

pub(crate) fn write_root_core_release_snapshot(
    snapshot: &RootCoreReleaseSnapshot,
    output: &Path,
) -> Result<()> {
    if !output.is_absolute() || output.parent().is_none() {
        bail!("core release snapshot path must be absolute")
    }
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no memory safety preconditions.
        if unsafe { libc::geteuid() } != 0 {
            bail!("refreshing a core release snapshot requires root")
        }
    }
    let parent = output
        .parent()
        .context("core release snapshot has no parent")?;
    let parent_metadata =
        fs::symlink_metadata(parent).context("inspect core release snapshot directory")?;
    if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
        bail!("core release snapshot parent must be a real directory")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if parent_metadata.uid() != 0 || parent_metadata.mode() & 0o022 != 0 {
            bail!("core release snapshot directory must be root-owned and not group/world writable")
        }
    }
    let encoded = serde_json::to_vec_pretty(snapshot)?;
    if let Ok(existing) = fs::symlink_metadata(output) {
        if !existing.is_file() || existing.file_type().is_symlink() {
            bail!("existing core release snapshot must be a regular file")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if existing.uid() != 0 || existing.mode() & 0o077 != 0 {
                bail!("existing core release snapshot must be root-owned and private")
            }
        }
    }
    let temporary = parent.join(format!(".core-release-{}.tmp", Uuid::new_v4()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temporary)
            .context("create root-owned core release snapshot staging file")?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        fs::rename(&temporary, output).context("atomically publish core release snapshot")?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result?;
    Ok(())
}

pub(crate) fn load_root_core_release_snapshot(path: &Path) -> Result<RootCoreReleaseSnapshot> {
    let metadata =
        fs::symlink_metadata(path).context("inspect root-pinned core release snapshot")?;
    if !path.is_absolute()
        || !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
        || metadata.len() > MAX_CORE_RELEASE_MANIFEST_BYTES as u64 * 2
    {
        bail!("root-pinned core release snapshot is not a bounded regular file")
    }
    #[cfg(all(unix, not(test)))]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
            bail!("core release snapshot must be root-owned and private")
        }
    }
    let bytes = fs::read(path).context("read root-pinned core release snapshot")?;
    let snapshot: RootCoreReleaseSnapshot =
        serde_json::from_slice(&bytes).context("parse root-pinned core release snapshot")?;
    let manifest_bytes = serde_json::to_vec(&snapshot.manifest)?;
    if snapshot.format_version != 1
        || snapshot.repository != HOMEKHELPER_RELEASE_REPOSITORY
        || !valid_digest(&snapshot.asset_sha256)
        || hex(&Sha256::digest(&manifest_bytes)) != snapshot.asset_sha256
    {
        bail!("root-pinned core release snapshot does not match the GitHub asset digest")
    }
    validate_core_payload_manifest(
        &snapshot.manifest,
        &snapshot.repository,
        &snapshot.manifest.tag,
        &snapshot.manifest.target,
    )?;
    let expected_asset = format!(
        "homekhelper-{}-{}-core-payloads.json",
        snapshot.manifest.tag, snapshot.manifest.target
    );
    if snapshot.asset_name != expected_asset {
        bail!("root-pinned core release snapshot asset identity is inconsistent")
    }
    Ok(snapshot)
}

pub(crate) fn is_core_release_payload(path: &str) -> bool {
    path == "bin/homekhelperd" || path.starts_with("web/")
}

pub(crate) fn verify_generation_against_core_release(
    generation: &Path,
    root: &Path,
    snapshot_path: &Path,
) -> Result<()> {
    let candidate_id = verify_artifact(generation)?;
    let candidate_manifest = verify_generation_contents(generation, false)?;
    if candidate_manifest.unsigned.id != candidate_id {
        bail!("candidate generation identity changed during core release verification")
    }
    let current_id = read_pointer(root, "current")?.context("no active generation is available")?;
    let current_path = root.join(current_id.to_string());
    verify_generation_for_runtime(root, &current_path)
        .context("verify active base generation for core release update")?;
    let current_manifest = verify_generation_contents(&current_path, true)?;
    if candidate_manifest.unsigned.payload_sha256 == current_manifest.unsigned.payload_sha256 {
        return Ok(());
    }

    let snapshot = load_root_core_release_snapshot(snapshot_path)?;
    let release = &snapshot.manifest;
    let (release_os, release_arch) = match release.target.as_str() {
        "linux-x86_64" => ("linux", "x86_64"),
        "linux-aarch64" => ("linux", "aarch64"),
        _ => bail!("root-pinned core release target is unsupported"),
    };
    if candidate_manifest.unsigned.target_os != release_os
        || candidate_manifest.unsigned.target_arch != release_arch
        || candidate_manifest.unsigned.homekhelper_version != release.version
    {
        bail!("candidate generation platform or version differs from the pinned core release")
    }
    let mut expected = current_manifest
        .unsigned
        .payload_sha256
        .into_iter()
        .filter(|(path, _)| !is_core_release_payload(path))
        .collect::<BTreeMap<_, _>>();
    for (path, digest) in &release.payload_sha256 {
        if expected.insert(path.clone(), digest.clone()).is_some() {
            bail!("core release payload collides with an unrelated active generation payload")
        }
    }
    if candidate_manifest.unsigned.payload_sha256 != expected {
        bail!("candidate generation does not exactly match the root-pinned GitHub core release")
    }
    Ok(())
}

pub(crate) fn verify_plugin_removal_candidate(
    generation: &Path,
    root: &Path,
    plugin_id: &str,
    base_generation_id: Uuid,
) -> Result<()> {
    validate_plugin_id(plugin_id)?;
    let candidate_id = verify_artifact(generation)?;
    let candidate_manifest = verify_generation_contents(generation, false)?;
    if candidate_manifest.unsigned.id != candidate_id {
        bail!("candidate generation identity changed during plugin removal verification")
    }
    let base_path = root.join(base_generation_id.to_string());
    verify_generation_for_runtime(root, &base_path)
        .context("verify active base generation for plugin removal")?;
    let base_manifest = verify_generation_contents(&base_path, true)?;
    let base_plugins = generation_plugin_snapshots(&base_path, &base_manifest)?;
    let removed = base_plugins
        .get(plugin_id)
        .context("requested plugin is absent from the active base generation")?;
    let candidate_plugins = generation_plugin_snapshots(generation, &candidate_manifest)?;
    if candidate_plugins.contains_key(plugin_id) {
        bail!("plugin removal candidate retained the requested plugin")
    }
    if base_plugins
        .keys()
        .filter(|id| id.as_str() != plugin_id)
        .any(|id| {
            !candidate_plugins
                .get(id)
                .is_some_and(|candidate| is_exact_plugin_snapshot(&base_plugins[id], candidate))
        })
        || candidate_plugins
            .keys()
            .any(|id| !base_plugins.contains_key(id))
    {
        bail!("plugin removal candidate changed an unrelated plugin")
    }
    let manifest_relative = Path::new(&removed.manifest_path);
    let payload_relative = manifest_relative
        .parent()
        .context("plugin manifest has no parent")?
        .join(&removed.payload_path)
        .to_string_lossy()
        .into_owned();
    let mut expected = base_manifest.unsigned.payload_sha256.clone();
    if expected.remove(&removed.manifest_path).is_none()
        || expected.remove(&payload_relative).is_none()
        || expected != candidate_manifest.unsigned.payload_sha256
    {
        bail!("plugin removal candidate changed payloads beyond the requested plugin")
    }
    Ok(())
}

pub(crate) fn generation_plugin_snapshots(
    generation: &Path,
    manifest: &GenerationManifest,
) -> Result<BTreeMap<String, PluginGenerationSnapshot>> {
    let mut snapshots = BTreeMap::new();
    for relative in manifest.unsigned.payload_sha256.keys() {
        if !relative.starts_with("plugins/")
            || !relative.ends_with(".json")
            || relative.starts_with("plugins/payloads/")
        {
            continue;
        }
        let manifest_path = generation.join(relative);
        let metadata = fs::symlink_metadata(&manifest_path).context("inspect plugin manifest")?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() == 0
            || metadata.len() > MAX_PLUGIN_MANIFEST_BYTES as u64
        {
            bail!("plugin manifest is not a bounded regular file")
        }
        let manifest_bytes = fs::read(&manifest_path)?;
        let source: ExternalPluginSource =
            serde_json::from_slice(&manifest_bytes).context("parse plugin generation manifest")?;
        validate_publish_source(&source)?;
        let expected_manifest_path = format!("plugins/{}.json", source.id);
        if relative != &expected_manifest_path {
            bail!("plugin manifest path does not match its declared identity")
        }
        let payload_path = safe_plugin_payload(&manifest_path, &source.payload)?;
        let payload_metadata = fs::symlink_metadata(&payload_path)?;
        if !payload_metadata.is_file() || payload_metadata.file_type().is_symlink() {
            bail!("plugin payload is not a regular file")
        }
        let (payload_size, payload_sha256) = digest_file(&payload_path, MAX_PLUGIN_PAYLOAD_BYTES)?;
        if source.source_payload_sha256.as_deref() != Some(payload_sha256.as_str())
            || source
                .source_manifest_sha256
                .as_deref()
                .is_none_or(|digest| !valid_digest(digest))
        {
            bail!("plugin manifest source hashes do not match its payload")
        }
        let payload_bytes = fs::read(&payload_path)?;
        if payload_bytes.len() as u64 != payload_size {
            bail!("plugin payload changed while the provenance snapshot was read")
        }
        let snapshot = PluginGenerationSnapshot {
            manifest_path: relative.clone(),
            payload_path: source.payload.to_string_lossy().into_owned(),
            manifest_bytes,
            payload_bytes,
        };
        if snapshots.insert(source.id.clone(), snapshot).is_some() {
            bail!("generation contains duplicate external plugin identities")
        }
    }
    Ok(snapshots)
}

pub(crate) fn is_exact_plugin_snapshot(
    base: &PluginGenerationSnapshot,
    candidate: &PluginGenerationSnapshot,
) -> bool {
    base.manifest_path == candidate.manifest_path
        && base.payload_path == candidate.payload_path
        && base.manifest_bytes == candidate.manifest_bytes
        && base.payload_bytes == candidate.payload_bytes
}

pub(crate) fn verify_plugin_snapshot_against_catalog(
    candidate: &PluginGenerationSnapshot,
    catalog: &PluginRegistryUnsigned,
) -> Result<()> {
    let source: ExternalPluginSource = serde_json::from_slice(&candidate.manifest_bytes)?;
    let package = catalog
        .packages
        .iter()
        .find(|package| package.id == source.id && package.version == source.version)
        .context("new or changed plugin is absent from the root-pinned catalog")?;
    if package.source_repository != source.source_repository
        || !package
            .source_commit
            .eq_ignore_ascii_case(&source.source_commit)
        || package.source_manifest_path != source.source_manifest_path
        || source.source_manifest_sha256.as_deref() != Some(package.source_manifest_sha256.as_str())
        || package.source_payload_path != source.source_payload_path
        || source.source_payload_sha256.as_deref() != Some(package.payload_sha256.as_str())
        || package.source_release_tag != source.source_release_tag
        || package.source_release_asset != source.source_release_asset
        || package.payload_size_bytes != candidate.payload_bytes.len() as u64
        || package.payload_sha256 != hex(&Sha256::digest(&candidate.payload_bytes))
    {
        bail!("new or changed plugin differs from its root-pinned GitHub catalog package")
    }
    let mut packaged_source = source;
    packaged_source.payload = PathBuf::from(&package.payload_path);
    let packaged_manifest = serde_json::to_vec_pretty(&packaged_source)?;
    if hex(&Sha256::digest(&packaged_manifest)) != package.manifest_sha256 {
        bail!("new or changed plugin manifest differs from the root-pinned catalog manifest")
    }
    Ok(())
}
