//! Registry validate.

use super::*;

pub(crate) fn valid_migration_component(value: &str, label: &str) -> Result<()> {
    if value.is_empty() || value.len() > 256 || value.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("migration {label} must be non-empty, bounded, and contain no control characters")
    }
    Ok(())
}

pub(crate) fn validate_state_migration(migration: &StateMigration) -> Result<()> {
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

pub(crate) fn safe_migration_source(path: &Path) -> Result<()> {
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

pub(crate) fn validate_plugin_id(id: &str) -> Result<()> {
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

pub(crate) fn safe_plugin_payload(source_manifest: &Path, relative: &Path) -> Result<PathBuf> {
    if relative.is_absolute()
        || relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("external plugin payload must be a relative non-traversing path")
    }
    let source_root = source_manifest
        .parent()
        .context("external plugin manifest has no parent")?
        .canonicalize()
        .context("resolve external plugin source directory")?;
    let mut path = source_root.clone();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            unreachable!("relative payload components were validated above")
        };
        path.push(name);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect external plugin payload {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            bail!("external plugin payload path cannot contain symbolic links")
        }
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() {
        bail!("external plugin payload must be a regular file")
    }
    let canonical_path = fs::canonicalize(&path).context("resolve external plugin payload")?;
    if !canonical_path.starts_with(&source_root) {
        bail!("external plugin payload escaped its source directory")
    }
    Ok(canonical_path)
}

pub(crate) fn registry_now_unix() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

pub(crate) fn validate_registry_path(value: &str) -> Result<()> {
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

pub(crate) fn validate_registry_index(
    registry: &PluginRegistryUnsigned,
    now_unix: u64,
) -> Result<()> {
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
        bail!("plugin catalog metadata is invalid or expired")
    }
    let mut identities = std::collections::BTreeSet::new();
    for package in &registry.packages {
        validate_plugin_id(&package.id)?;
        validate_plugin_package_version(&package.version)
            .context("registry package version is invalid")?;
        validate_registry_path(&package.manifest_path)?;
        validate_registry_path(&package.payload_path)?;
        validate_github_repository(&package.source_repository)?;
        validate_github_commit(&package.source_commit)?;
        validate_registry_path(&package.source_manifest_path)?;
        validate_registry_path(&package.source_payload_path)?;
        validate_github_release_tag(&package.source_release_tag)?;
        validate_github_release_asset_name(&package.source_release_asset)?;
        if !identities.insert((package.id.as_str(), package.version.as_str()))
            || !valid_digest(&package.manifest_sha256)
            || !valid_digest(&package.payload_sha256)
            || !valid_digest(&package.source_manifest_sha256)
            || !(1..=MAX_PLUGIN_PAYLOAD_BYTES).contains(&package.payload_size_bytes)
        {
            bail!("registry package metadata is duplicated or invalid")
        }
    }
    Ok(())
}

pub(crate) fn validate_github_repository(value: &str) -> Result<()> {
    let mut parts = value.split('/');
    let owner = parts.next().unwrap_or_default();
    let repository = parts.next().unwrap_or_default();
    let valid_component = |component: &str| {
        !component.is_empty()
            && component.len() <= 100
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if parts.next().is_some() || !valid_component(owner) || !valid_component(repository) {
        bail!("plugin source repository must be a canonical GitHub owner/repository")
    }
    Ok(())
}

pub(crate) fn validate_github_commit(value: &str) -> Result<()> {
    if value.len() != 40 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("plugin source commit must be a full 40-character Git commit SHA")
    }
    Ok(())
}

pub(crate) fn validate_github_release_tag(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("plugin release tag must be a bounded simple GitHub release tag")
    }
    Ok(())
}

pub(crate) fn validate_github_release_asset_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        bail!("plugin release asset name is invalid")
    }
    Ok(())
}

pub(crate) fn select_registry_package<'a>(
    packages: &'a [PluginRegistryPackage],
    plugin_id: &str,
    requirement: &semver::VersionReq,
) -> Result<&'a PluginRegistryPackage> {
    let mut candidates = packages
        .iter()
        .filter(|package| package.id == plugin_id)
        .filter_map(|package| {
            semver::Version::parse(&package.version)
                .ok()
                .filter(|version| requirement.matches(version))
                .map(|version| (package, version))
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| right.1.cmp_precedence(&left.1));
    let (selected, selected_version) = candidates
        .first()
        .context("registry has no package matching the requested plugin and version")?;
    if candidates
        .get(1)
        .is_some_and(|(_, version)| version.cmp_precedence(selected_version).is_eq())
    {
        bail!("plugin catalog has ambiguous equal-precedence versions for {plugin_id}")
    }
    Ok(selected)
}

pub(crate) fn validate_registry_dependency_availability(
    plugins: &BTreeMap<(String, String), ExternalPluginSource>,
) -> Result<()> {
    type Requirements = BTreeMap<String, Vec<semver::VersionReq>>;

    fn append_requirements(
        source: &ExternalPluginSource,
        requirements: &mut Requirements,
    ) -> Result<()> {
        for (dependency_id, version_requirement) in &source.dependencies {
            requirements.entry(dependency_id.clone()).or_default().push(
                semver::VersionReq::parse(version_requirement)
                    .with_context(|| format!("invalid version requirement for {dependency_id}"))?,
            );
        }
        Ok(())
    }

    fn resolve(
        registry: &BTreeMap<(String, String), ExternalPluginSource>,
        selected: &BTreeMap<String, String>,
        requirements: &Requirements,
        remaining_steps: &mut usize,
    ) -> Result<bool> {
        if *remaining_steps == 0 {
            bail!("registry dependency resolution exceeds its validation work limit")
        }
        *remaining_steps -= 1;

        for (plugin_id, version) in selected {
            let version = semver::Version::parse(version)?;
            if requirements
                .get(plugin_id)
                .is_some_and(|bounds| bounds.iter().any(|bound| !bound.matches(&version)))
            {
                return Ok(false);
            }
        }

        let mut next_plugin = None::<(String, Vec<(semver::Version, String)>)>;
        for (plugin_id, bounds) in requirements {
            if selected.contains_key(plugin_id) {
                continue;
            }
            let mut candidates = registry
                .keys()
                .filter(|(candidate_id, _)| candidate_id == plugin_id)
                .filter_map(|(_, candidate_version)| {
                    let version = semver::Version::parse(candidate_version).ok()?;
                    bounds
                        .iter()
                        .all(|bound| bound.matches(&version))
                        .then(|| (version, candidate_version.clone()))
                })
                .collect::<Vec<_>>();
            candidates.sort_by(|left, right| right.0.cmp(&left.0));
            if candidates.is_empty() {
                return Ok(false);
            }
            if candidates
                .get(1)
                .is_some_and(|candidate| candidate.0.cmp(&candidates[0].0).is_eq())
            {
                // Match registry fetch behavior: equal-precedence versions are ambiguous and
                // cannot be selected as a deterministic dependency.
                return Ok(false);
            }
            if next_plugin
                .as_ref()
                .is_none_or(|(_, best)| candidates.len() < best.len())
            {
                next_plugin = Some((plugin_id.clone(), candidates));
            }
        }

        let Some((plugin_id, candidates)) = next_plugin else {
            let resolved = selected
                .iter()
                .map(|(plugin_id, version)| {
                    registry
                        .get(&(plugin_id.clone(), version.clone()))
                        .cloned()
                        .map(|source| (plugin_id.clone(), source))
                        .with_context(|| {
                            format!("resolved registry package {plugin_id} {version} disappeared")
                        })
                })
                .collect::<Result<BTreeMap<_, _>>>()?;
            return Ok(validate_plugin_dependency_graph(&resolved).is_ok());
        };

        for (_, version) in candidates {
            if *remaining_steps == 0 {
                bail!("registry dependency resolution exceeds its validation work limit")
            }
            *remaining_steps -= 1;
            let source = registry
                .get(&(plugin_id.clone(), version.clone()))
                .context("selected registry package disappeared")?;
            let mut next_selected = selected.clone();
            next_selected.insert(plugin_id.clone(), version);
            let mut next_requirements = requirements.clone();
            append_requirements(source, &mut next_requirements)?;
            if resolve(
                registry,
                &next_selected,
                &next_requirements,
                remaining_steps,
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    for ((plugin_id, version), source) in plugins {
        let selected = BTreeMap::from([(plugin_id.clone(), version.clone())]);
        let mut requirements = Requirements::new();
        append_requirements(source, &mut requirements)?;
        let mut remaining_steps = 16_384;
        if !resolve(plugins, &selected, &requirements, &mut remaining_steps)? {
            bail!(
                "registry snapshot has no globally coherent dependency resolution for {plugin_id} {version}"
            )
        }
    }
    Ok(())
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn verify_plugin_catalog(bytes: &[u8], now_unix: u64) -> Result<PluginRegistryUnsigned> {
    if bytes.len() > MAX_REGISTRY_BYTES {
        bail!("plugin catalog exceeds its size limit")
    }
    let catalog: PluginRegistryUnsigned =
        serde_json::from_slice(bytes).context("parse GitHub-provenance plugin catalog")?;
    validate_registry_index(&catalog, now_unix)?;
    Ok(catalog)
}

pub(crate) fn validate_registry_url(value: &str, allow_insecure_loopback: bool) -> Result<Url> {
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
    if url.scheme() == "https" {
        if url.host_str() != Some("raw.githubusercontent.com") {
            bail!("production plugin catalogs must be served from immutable GitHub raw content")
        }
        let path = url
            .path()
            .trim_start_matches('/')
            .split('/')
            .collect::<Vec<_>>();
        if path.len() < 4 || validate_github_commit(path[2]).is_err() {
            bail!("GitHub plugin catalog URL must pin an immutable full commit SHA")
        }
    }
    Ok(url)
}

pub(crate) fn load_registry_ca_certificate(path: &Path) -> Result<reqwest::Certificate> {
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

pub(crate) fn load_local_registry_ca_certificate(path: &Path) -> Result<reqwest::Certificate> {
    let metadata = fs::symlink_metadata(path).context("inspect registry CA certificate")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() == 0
        || metadata.len() > 1024 * 1024
    {
        bail!("registry CA certificate must be a bounded regular PEM file")
    }
    reqwest::Certificate::from_pem(&fs::read(path)?).context("parse registry CA certificate PEM")
}

pub(crate) fn registry_resource_url(index_url: &Url, relative_path: &str) -> Result<Url> {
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
        bail!("registry package URL escaped the pinned catalog origin")
    }
    Ok(resource)
}

pub(crate) async fn response_bytes_bounded(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>> {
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
