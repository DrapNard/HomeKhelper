//! Generation plugins.

use super::*;

pub(crate) const GENERATION_ROOT: &str = "/var/lib/homekhelper-generations";
pub(crate) const EXTERNAL_PLUGIN_API_VERSION: u32 = 1;
pub(crate) const MINIMAL_PLUGIN_PROFILE: &[&str] =
    &["system.core", "apps.core", "files.core", "audit.core"];

#[cfg(target_os = "linux")]
pub(crate) fn debian_package_backend_available() -> bool {
    let Ok(release) = fs::read_to_string("/etc/os-release") else {
        return false;
    };
    let id = release
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .map(|value| value.trim().trim_matches('"').trim_matches('\''));
    id == Some("debian")
        && Path::new("/usr/bin/apt-get").is_file()
        && Path::new("/usr/bin/dpkg-query").is_file()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BuiltinPluginProfile {
    Minimal,
    Max,
}

impl BuiltinPluginProfile {
    pub(crate) fn from_environment() -> Result<Self> {
        match std::env::var("HOMEKHELPER_PLUGIN_PROFILE")
            .unwrap_or_else(|_| "max".to_owned())
            .as_str()
        {
            "minimal" => Ok(Self::Minimal),
            "max" => Ok(Self::Max),
            other => anyhow::bail!(
                "HOMEKHELPER_PLUGIN_PROFILE must be either `minimal` or `max`, got {other:?}"
            ),
        }
    }

    pub(crate) fn apply(self, core: &Core) {
        if self == Self::Max {
            return;
        }
        core.plugins.set_builtin_plugin_allowlist(
            MINIMAL_PLUGIN_PROFILE
                .iter()
                .map(|plugin_id| (*plugin_id).to_owned()),
        );
        info!("selected minimal built-in plugin profile");
    }
}

/// Managed files must live beside the daemon state. A relative `data` directory may resolve to
/// `/data` under systemd, which is deliberately read-only for the unprivileged daemon.
pub(crate) fn managed_files_root(state_path: &Path) -> PathBuf {
    state_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join("files"))
        .unwrap_or_else(|| PathBuf::from("files"))
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct UnsignedGenerationManifest {
    pub(crate) id: uuid::Uuid,
    pub(crate) format_version: u32,
    pub(crate) homekhelper_version: String,
    pub(crate) target_os: String,
    pub(crate) target_arch: String,
    pub(crate) source_digest: String,
    pub(crate) payload_sha256: BTreeMap<String, String>,
    /// Retained to parse pre-v3 generations during a local upgrade. It is not a trust anchor.
    #[serde(default)]
    pub(crate) signing_public_key: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct GenerationManifest {
    #[serde(flatten)]
    pub(crate) unsigned: UnsignedGenerationManifest,
    /// Retained to parse pre-v3 generations during a local upgrade. Payload hashes are authoritative.
    #[serde(default)]
    pub(crate) signature: Option<String>,
}

#[derive(serde::Deserialize)]
pub(crate) struct GenerationIdentity {
    pub(crate) id: uuid::Uuid,
}

pub(crate) struct VerifiedGeneration {
    pub(crate) directory: PathBuf,
    pub(crate) manifest: GenerationManifest,
}

pub(crate) fn collect_generation_payload_hashes(
    root: &Path,
    current: &Path,
    payloads: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root)?;
        if relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            anyhow::bail!("unsafe generation payload path")
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            anyhow::bail!("generation payload tree contains a symbolic link")
        }
        if file_type.is_dir() {
            collect_generation_payload_hashes(root, &path, payloads)?;
        } else if file_type.is_file() {
            if relative == Path::new("generation.json") {
                continue;
            }
            let digest = format!("{:x}", sha2::Sha256::digest(fs::read(&path)?));
            if payloads
                .insert(relative.to_string_lossy().into_owned(), digest)
                .is_some()
            {
                anyhow::bail!("generation has a duplicate payload path")
            }
        } else {
            anyhow::bail!("generation contains a non-regular payload")
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ExternalPluginKind {
    Native,
    Wasm,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalPluginManifest {
    pub(crate) format_version: u32,
    /// Stable generic manifest/host-operation API. Package releases and the native C ABI are
    /// versioned independently, so a plugin cannot accidentally load against a future host.
    #[serde(default = "default_external_plugin_api_version")]
    pub(crate) plugin_api_version: u32,
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) kind: ExternalPluginKind,
    pub(crate) payload: PathBuf,
    #[serde(default)]
    pub(crate) source_repository: Option<String>,
    #[serde(default)]
    pub(crate) source_commit: Option<String>,
    #[serde(default)]
    pub(crate) source_manifest_path: Option<String>,
    #[serde(default)]
    pub(crate) source_manifest_sha256: Option<String>,
    #[serde(default)]
    pub(crate) source_payload_path: Option<String>,
    #[serde(default)]
    pub(crate) source_payload_sha256: Option<String>,
    #[serde(default)]
    pub(crate) source_release_tag: Option<String>,
    #[serde(default)]
    pub(crate) source_release_asset: Option<String>,
    #[serde(default)]
    pub(crate) export: Option<String>,
    /// Optional flat WASM operation ABI version. Omitted values preserve the legacy v1 contract.
    #[serde(default)]
    pub(crate) invocation_abi_version: Option<u32>,
    #[serde(default)]
    pub(crate) input_schema: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) capabilities: Vec<String>,
    #[serde(default)]
    pub(crate) fuel: Option<u64>,
    #[serde(default)]
    pub(crate) max_memory_bytes: Option<usize>,
    #[serde(default)]
    pub(crate) dependencies: BTreeMap<String, String>,
    /// Native operation metadata and resource bindings are part of this generation manifest
    /// manifest. The API resolves these fields before central authorization and only then invokes
    /// a V4 native callback with the bounded decision table.
    #[serde(default)]
    pub(crate) operations: Vec<NativePluginOperationContract>,
    /// Generation-bound resource ACL bindings resolved from WASM operation input before guest dispatch.
    #[serde(default)]
    pub(crate) authorization_requirements: Vec<WasmPluginResourceBinding>,
    /// Optional data-only workspace/page/widget declarations. These are part of the generation
    /// package manifest and are registered only while the package itself is enabled.
    #[serde(default)]
    pub(crate) ui: Vec<UiContribution>,
}

pub(crate) const MAX_EXTERNAL_PLUGIN_MANIFEST_BYTES: u64 = 1024 * 1024;

pub(crate) fn read_external_plugin_manifest(path: &Path) -> Result<ExternalPluginManifest> {
    let metadata = fs::symlink_metadata(path).context("inspect external plugin manifest")?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_EXTERNAL_PLUGIN_MANIFEST_BYTES
    {
        anyhow::bail!("external plugin manifest is not a bounded regular file")
    }
    let bytes = fs::read(path).context("read external plugin manifest")?;
    serde_json::from_slice(&bytes).context("parse external plugin manifest")
}

pub(crate) const fn default_external_plugin_api_version() -> u32 {
    EXTERNAL_PLUGIN_API_VERSION
}

pub(crate) const EXTERNAL_PLUGIN_STATE_NAMESPACE: &str = "external-plugin.enabled";

/// Revalidate a selected immutable generation in the daemon as defense in depth. Absence of a
/// current pointer is the supported OS-package bootstrap state; a present pointer is never
/// trusted merely because systemd resolved it earlier.
pub(crate) fn verified_current_generation(root: &Path) -> Result<Option<VerifiedGeneration>> {
    let current = root.join("current");
    let current_metadata = match fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if current_metadata.file_type().is_symlink() || !current_metadata.is_file() {
        anyhow::bail!("generation current pointer is a symlink")
    }
    let id: uuid::Uuid = fs::read_to_string(&current)?.trim().parse()?;
    let directory = root.join(id.to_string());
    let directory_metadata = fs::symlink_metadata(&directory)?;
    if directory_metadata.file_type().is_symlink() || !directory_metadata.is_dir() {
        anyhow::bail!("selected generation is a symlink")
    }
    let manifest: GenerationManifest =
        serde_json::from_slice(&fs::read(directory.join("generation.json"))?)?;
    let legacy_v2 = manifest.unsigned.format_version == 2;
    if manifest.unsigned.id != id
        || !matches!(manifest.unsigned.format_version, 2 | 3)
        || manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
    {
        anyhow::bail!("generation manifest is incompatible")
    }
    if legacy_v2 && (manifest.unsigned.signing_public_key.is_none() || manifest.signature.is_none())
    {
        anyhow::bail!("legacy generation is missing its original integrity metadata")
    }
    if !legacy_v2
        && (manifest.unsigned.signing_public_key.is_some() || manifest.signature.is_some())
    {
        anyhow::bail!("v3 generation must not contain signature authority fields")
    }
    for (relative, expected) in &manifest.unsigned.payload_sha256 {
        let path = Path::new(&relative);
        if path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            anyhow::bail!("unsafe generation payload path")
        }
        let metadata = fs::symlink_metadata(directory.join(path))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            anyhow::bail!("generation payload is not a regular file")
        }
        let actual = format!(
            "{:x}",
            sha2::Sha256::digest(fs::read(directory.join(path))?)
        );
        if actual != *expected {
            anyhow::bail!("generation payload hash mismatch")
        }
    }
    if manifest.unsigned.payload_sha256.is_empty() {
        anyhow::bail!("generation must contain payload files")
    }
    let mut actual_payloads = BTreeMap::new();
    collect_generation_payload_hashes(&directory, &directory, &mut actual_payloads)?;
    if actual_payloads != manifest.unsigned.payload_sha256 {
        anyhow::bail!("generation payload inventory does not match the hash manifest")
    }
    Ok(Some(VerifiedGeneration {
        directory,
        manifest,
    }))
}

pub(crate) fn validate_external_plugin_path(path: &Path) -> Result<()> {
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        anyhow::bail!("external plugin path is unsafe")
    }
    Ok(())
}

pub(crate) fn wasm_capabilities(names: &[String]) -> Result<WasmCapabilities> {
    let mut grants = Vec::with_capacity(names.len());
    for name in names {
        grants.push(match name.as_str() {
            "plugin.state" => WasmCapability::PluginState,
            "notifications" => WasmCapability::Notifications,
            "logging" => WasmCapability::Logging,
            _ => anyhow::bail!("unknown WASM capability {name}"),
        });
    }
    Ok(WasmCapabilities::new(grants))
}

pub(crate) fn generation_plugin_manifest_paths(
    generation: &VerifiedGeneration,
) -> Result<Vec<String>> {
    let paths = generation
        .manifest
        .unsigned
        .payload_sha256
        .keys()
        .filter(|path| {
            let path = Path::new(path);
            path.parent() == Some(Path::new("plugins"))
                && path
                    .extension()
                    .is_some_and(|extension| extension == "json")
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut manifests = BTreeMap::<String, (String, ExternalPluginManifest)>::new();
    for path in paths {
        let manifest = read_external_plugin_manifest(&generation.directory.join(&path))?;
        validate_generation_plugin_manifest(generation, &manifest)?;
        let id = manifest.id.clone();
        if manifests.insert(id.clone(), (path, manifest)).is_some() {
            anyhow::bail!("generation declares duplicate external plugin {id}")
        }
    }
    let mut marks = BTreeMap::<String, u8>::new();
    let mut order = Vec::with_capacity(manifests.len());

    fn visit(
        id: &str,
        manifests: &BTreeMap<String, (String, ExternalPluginManifest)>,
        marks: &mut BTreeMap<String, u8>,
        order: &mut Vec<String>,
    ) -> Result<()> {
        match marks.get(id).copied().unwrap_or_default() {
            2 => return Ok(()),
            1 => anyhow::bail!("external plugin dependency cycle includes {id}"),
            _ => {}
        }
        marks.insert(id.to_owned(), 1);
        let manifest = &manifests[id].1;
        for (dependency, requirement) in &manifest.dependencies {
            let dependency_manifest = &manifests
                .get(dependency)
                .with_context(|| format!("plugin {id} requires missing plugin {dependency}"))?
                .1;
            let requirement = semver::VersionReq::parse(requirement)
                .with_context(|| format!("invalid version requirement for {dependency}"))?;
            let version = semver::Version::parse(&dependency_manifest.version)
                .context("dependency plugin version is invalid")?;
            if !requirement.matches(&version) {
                anyhow::bail!(
                    "plugin {id} requires {dependency} {requirement}, but generation provides {version}"
                )
            }
            visit(dependency, manifests, marks, order)?;
        }
        marks.insert(id.to_owned(), 2);
        order.push(id.to_owned());
        Ok(())
    }

    for id in manifests.keys() {
        visit(id, &manifests, &mut marks, &mut order)?;
    }
    Ok(order
        .into_iter()
        .map(|id| manifests[&id].0.clone())
        .collect())
}

/// Verify that a hash-only plugin-removal artifact is precisely the active immutable generation
/// with only the requested plugin manifest and payload removed.
pub(crate) fn validate_plugin_removal_generation(
    base: &VerifiedGeneration,
    plugin_id: &str,
    expected_generation_id: uuid::Uuid,
    staged_directory: &Path,
) -> Result<()> {
    let mut removed_paths = BTreeSet::new();
    for manifest_path in generation_plugin_manifest_paths(base)? {
        let manifest = read_external_plugin_manifest(&base.directory.join(&manifest_path))?;
        if manifest.id == plugin_id {
            removed_paths.insert(manifest_path);
            removed_paths.insert(manifest.payload.to_string_lossy().into_owned());
        }
    }
    if removed_paths.len() != 2 {
        anyhow::bail!("plugin removal target is not present exactly once in the base generation")
    }

    let manifest_path = staged_directory.join("generation.json");
    let metadata = fs::symlink_metadata(&manifest_path).context("inspect removal generation")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        anyhow::bail!("removal generation manifest is not a bounded regular file")
    }
    let candidate: GenerationManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let base_unsigned = &base.manifest.unsigned;
    if candidate.unsigned.id != expected_generation_id
        || candidate.unsigned.id == base_unsigned.id
        || candidate.unsigned.format_version != base_unsigned.format_version
        || candidate.unsigned.homekhelper_version != base_unsigned.homekhelper_version
        || candidate.unsigned.target_os != base_unsigned.target_os
        || candidate.unsigned.target_arch != base_unsigned.target_arch
        || candidate.unsigned.source_digest != base_unsigned.source_digest
    {
        anyhow::bail!("plugin removal generation does not match the active generation identity")
    }
    let mut expected_payloads = base_unsigned.payload_sha256.clone();
    for path in removed_paths {
        if expected_payloads.remove(&path).is_none() {
            anyhow::bail!("plugin removal target has a payload path absent from the manifest")
        }
    }
    if candidate.unsigned.payload_sha256 != expected_payloads {
        anyhow::bail!("plugin removal changed unrelated generation payloads")
    }
    for (relative, expected) in &candidate.unsigned.payload_sha256 {
        let relative_path = Path::new(relative);
        if relative_path.is_absolute()
            || relative_path
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
        {
            anyhow::bail!("plugin removal generation contains an unsafe payload path")
        }
        let path = staged_directory.join(relative_path);
        let metadata = fs::symlink_metadata(&path).context("inspect removal payload")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            anyhow::bail!("plugin removal payload is not a regular file")
        }
        let actual = format!("{:x}", sha2::Sha256::digest(fs::read(path)?));
        if actual != *expected {
            anyhow::bail!("plugin removal changed an unrelated generation payload")
        }
    }
    Ok(())
}

/// Validate the semantic contract of an install/update response before it is handed to the
/// privileged generation worker. The worker rechecks every payload digest; this check binds a
/// trusted builder response to the operation the administrator actually requested. In particular,
/// a validly authenticated response must not silently
/// omit another active plugin or satisfy a selector with a different package version.
pub(crate) fn validate_plugin_install_generation(
    base: Option<&VerifiedGeneration>,
    plugin_id: &str,
    version_requirement: &str,
    expected_generation_id: uuid::Uuid,
    staged_directory: &Path,
) -> Result<()> {
    if expected_generation_id.is_nil()
        || base.is_some_and(|base| base.manifest.unsigned.id == expected_generation_id)
    {
        anyhow::bail!("plugin install must produce a distinct non-nil generation ID")
    }
    let requirement = semver::VersionReq::parse(version_requirement)
        .context("plugin install version requirement is invalid")?;
    let manifest_path = staged_directory.join("generation.json");
    let metadata = fs::symlink_metadata(&manifest_path).context("inspect install generation")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024 {
        anyhow::bail!("install generation manifest is not a bounded regular file")
    }
    let manifest: GenerationManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    if manifest.unsigned.id != expected_generation_id
        || manifest.unsigned.format_version != 3
        || manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
        || manifest.signature.is_some()
        || manifest.unsigned.signing_public_key.is_some()
    {
        anyhow::bail!("install generation identity or target does not match the builder response")
    }

    let mut actual_payloads = BTreeMap::new();
    collect_generation_payload_hashes(staged_directory, staged_directory, &mut actual_payloads)?;
    if actual_payloads != manifest.unsigned.payload_sha256 {
        anyhow::bail!("plugin builder generation bytes do not match its v3 digest inventory")
    }

    // `generation_plugin_manifest_paths` also validates plugin metadata, dependency ranges,
    // payload membership, duplicate IDs, and the permitted WASM declaration surface. Payload-byte
    // verification happens again in homekhelper-buildd, which owns the generation root and is
    // deliberately outside daemon-writable state.
    let candidate = VerifiedGeneration {
        directory: staged_directory.to_path_buf(),
        manifest,
    };
    let candidate_paths = generation_plugin_manifest_paths(&candidate)?;
    let mut candidate_ids = BTreeSet::new();
    let mut existing_ids = BTreeSet::new();
    let mut candidate_plugins = BTreeMap::new();
    let mut selected_version = None;
    if let Some(base) = base {
        for path in generation_plugin_manifest_paths(base)? {
            let plugin = read_external_plugin_manifest(&base.directory.join(path))?;
            existing_ids.insert(plugin.id);
        }
    }
    for path in &candidate_paths {
        let plugin = read_external_plugin_manifest(&candidate.directory.join(path))?;
        if plugin.id == plugin_id {
            selected_version = Some(
                semver::Version::parse(&plugin.version)
                    .context("selected plugin version is invalid")?,
            );
        }
        candidate_plugins.insert(
            plugin.id.clone(),
            (plugin.version.clone(), plugin.dependencies.clone()),
        );
        candidate_ids.insert(plugin.id);
    }
    let dependency_closure = plugin_dependency_closure(plugin_id, &candidate_plugins)?;
    let allowed_plugin_ids = dependency_closure
        .iter()
        .cloned()
        .chain(std::iter::once(plugin_id.to_owned()))
        .collect::<BTreeSet<_>>();
    if candidate_ids
        .iter()
        .any(|id| !existing_ids.contains(id) && !allowed_plugin_ids.contains(id))
    {
        anyhow::bail!("plugin builder added an unrequested plugin to the generation")
    }
    let selected_version =
        selected_version.context("builder generation omitted the requested plugin")?;
    let selected_manifest_path = candidate_paths
        .iter()
        .find(|path| {
            read_external_plugin_manifest(&candidate.directory.join(path))
                .is_ok_and(|manifest| manifest.id == plugin_id)
        })
        .context("requested plugin manifest is missing")?;
    let selected_manifest =
        read_external_plugin_manifest(&candidate.directory.join(selected_manifest_path))?;
    let selected_payload_digest = candidate
        .manifest
        .unsigned
        .payload_sha256
        .get(&selected_manifest.payload.to_string_lossy().into_owned())
        .context("requested plugin payload is absent from the generation hash inventory")?;
    let is_sha256 = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if selected_manifest
        .source_repository
        .as_deref()
        .is_none_or(str::is_empty)
        || selected_manifest
            .source_manifest_path
            .as_deref()
            .is_none_or(str::is_empty)
        || selected_manifest
            .source_payload_path
            .as_deref()
            .is_none_or(str::is_empty)
        || selected_manifest
            .source_commit
            .as_deref()
            .is_none_or(|value| {
                value.len() != 40
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            })
        || selected_manifest
            .source_manifest_sha256
            .as_deref()
            .is_none_or(|value| !is_sha256(value))
        || selected_manifest
            .source_payload_sha256
            .as_deref()
            .is_none_or(|value| !is_sha256(value) || value != selected_payload_digest)
        || selected_manifest
            .source_release_tag
            .as_deref()
            .is_none_or(str::is_empty)
        || selected_manifest
            .source_release_asset
            .as_deref()
            .is_none_or(str::is_empty)
    {
        anyhow::bail!("requested plugin manifest lacks pinned GitHub release provenance")
    }
    if !requirement.matches(&selected_version) {
        anyhow::bail!(
            "builder generation selected plugin version {selected_version}, which does not satisfy {requirement}"
        )
    }

    if let Some(base) = base {
        let mut allowed_changed_paths = BTreeSet::new();
        for path in generation_plugin_manifest_paths(base)? {
            let plugin = read_external_plugin_manifest(&base.directory.join(&path))?;
            if allowed_plugin_ids.contains(&plugin.id) {
                allowed_changed_paths.insert(path);
                allowed_changed_paths.insert(plugin.payload.to_string_lossy().into_owned());
            } else if !candidate_ids.contains(&plugin.id) {
                anyhow::bail!(
                    "builder generation omitted active plugin {} while installing {plugin_id}",
                    plugin.id
                )
            }
        }
        allowed_changed_paths.insert(selected_manifest_path.clone());
        allowed_changed_paths.insert(selected_manifest.payload.to_string_lossy().into_owned());
        for path in &candidate_paths {
            let plugin = read_external_plugin_manifest(&candidate.directory.join(path))?;
            if dependency_closure.contains(&plugin.id) {
                allowed_changed_paths.insert(path.clone());
                allowed_changed_paths.insert(plugin.payload.to_string_lossy().into_owned());
            }
        }
        let base_hashes = &base.manifest.unsigned.payload_sha256;
        let candidate_hashes = &candidate.manifest.unsigned.payload_sha256;
        let all_paths = base_hashes
            .keys()
            .chain(candidate_hashes.keys())
            .collect::<BTreeSet<_>>();
        for path in all_paths {
            if !allowed_changed_paths.contains(path.as_str())
                && base_hashes.get(path) != candidate_hashes.get(path)
            {
                anyhow::bail!("plugin builder changed unrelated generation payload {path}")
            }
        }
    }
    Ok(())
}

pub(crate) fn plugin_dependency_closure(
    plugin_id: &str,
    plugins: &BTreeMap<String, (String, BTreeMap<String, String>)>,
) -> Result<BTreeSet<String>> {
    let mut pending = plugins
        .get(plugin_id)
        .context("requested plugin is missing from dependency resolution")?
        .1
        .iter()
        .map(|(id, requirement)| (id.clone(), requirement.clone()))
        .collect::<Vec<_>>();
    let mut closure = BTreeSet::new();
    while let Some((dependency_id, requirement)) = pending.pop() {
        let (version, dependencies) = plugins
            .get(&dependency_id)
            .with_context(|| format!("plugin dependency {dependency_id} is missing"))?;
        let version = semver::Version::parse(version)
            .with_context(|| format!("plugin dependency {dependency_id} has an invalid version"))?;
        let requirement = semver::VersionReq::parse(&requirement).with_context(|| {
            format!("plugin {plugin_id} has an invalid dependency range for {dependency_id}")
        })?;
        if !requirement.matches(&version) {
            anyhow::bail!("plugin dependency {dependency_id} does not satisfy {requirement}")
        }
        if closure.insert(dependency_id.clone()) {
            pending.extend(
                dependencies
                    .iter()
                    .map(|(id, requirement)| (id.clone(), requirement.clone())),
            );
        }
    }
    Ok(closure)
}

pub(crate) fn external_plugin_is_enabled(core: &Core, id: &str) -> Result<bool> {
    match core
        .state
        .get(EXTERNAL_PLUGIN_STATE_NAMESPACE, id)?
        .as_deref()
    {
        None | Some("enabled") => Ok(true),
        Some("disabled") => Ok(false),
        Some(_) => anyhow::bail!("external plugin enabled state is invalid"),
    }
}

pub(crate) fn validate_external_plugin_metadata(manifest: &ExternalPluginManifest) -> Result<()> {
    if manifest.format_version != 1
        || manifest.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION
        || manifest.id.is_empty()
        || manifest.id.len() > 128
        || !manifest
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || manifest.name.is_empty()
        || manifest.name.len() > 128
        || manifest.version.len() > 64
    {
        anyhow::bail!("external plugin manifest metadata is invalid")
    }
    validate_plugin_package_version(&manifest.version)
        .context("external plugin package version is invalid")?;
    validate_packaged_plugin_ui(manifest)?;
    Ok(())
}

pub(crate) fn validate_plugin_generation_provenance(
    generation: &VerifiedGeneration,
    manifest: &ExternalPluginManifest,
) -> Result<()> {
    let source_repository = manifest
        .source_repository
        .as_deref()
        .context("generation plugin has no GitHub source repository")?;
    let mut repository_parts = source_repository.split('/');
    let owner = repository_parts.next().unwrap_or_default();
    let repository = repository_parts.next().unwrap_or_default();
    if owner.is_empty()
        || repository.is_empty()
        || repository_parts.next().is_some()
        || ![owner, repository].iter().all(|part| {
            part.len() <= 100
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        anyhow::bail!("generation plugin GitHub repository is invalid")
    }

    let source_commit = manifest
        .source_commit
        .as_deref()
        .context("generation plugin has no pinned GitHub commit")?;
    if source_commit.len() != 40 || !source_commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!("generation plugin GitHub commit is invalid")
    }

    let source_manifest_path = manifest
        .source_manifest_path
        .as_deref()
        .context("generation plugin has no source manifest path")?;
    let source_payload_path = manifest
        .source_payload_path
        .as_deref()
        .context("generation plugin has no source payload path")?;
    if source_manifest_path.is_empty() || source_payload_path.is_empty() {
        anyhow::bail!("generation plugin source paths cannot be empty")
    }
    let valid_source_path = |value: &str| {
        value.len() <= 1024
            && !value.starts_with('/')
            && !value.contains('\\')
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_')
            })
            && value
                .split('/')
                .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
    };
    if !valid_source_path(source_manifest_path)
        || !valid_source_path(source_payload_path)
        || source_manifest_path == source_payload_path
    {
        anyhow::bail!("generation plugin GitHub source paths are invalid")
    }

    let is_sha256 = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let source_manifest_digest = manifest
        .source_manifest_sha256
        .as_deref()
        .context("generation plugin has no pinned source manifest digest")?;
    let source_payload_digest = manifest
        .source_payload_sha256
        .as_deref()
        .context("generation plugin has no pinned source payload digest")?;
    if !is_sha256(source_manifest_digest) || !is_sha256(source_payload_digest) {
        anyhow::bail!("generation plugin source digest is invalid")
    }
    let generation_payload_digest = generation
        .manifest
        .unsigned
        .payload_sha256
        .get(&manifest.payload.to_string_lossy().into_owned())
        .context("generation plugin payload is absent from the generation hash inventory")?;
    if source_payload_digest != generation_payload_digest {
        anyhow::bail!("generation plugin payload digest differs from its GitHub release digest")
    }

    let release_tag = manifest
        .source_release_tag
        .as_deref()
        .context("generation plugin has no pinned GitHub release tag")?;
    let release_asset = manifest
        .source_release_asset
        .as_deref()
        .context("generation plugin has no pinned GitHub release asset")?;
    if release_tag.is_empty()
        || release_tag.len() > 128
        || !release_tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || release_asset.is_empty()
        || release_asset.len() > 255
        || release_asset.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
        })
    {
        anyhow::bail!("generation plugin GitHub release identity is invalid")
    }
    Ok(())
}

pub(crate) fn validate_packaged_plugin_ui(manifest: &ExternalPluginManifest) -> Result<()> {
    const MAX_UI_CONTRIBUTIONS: usize = 32;
    const MAX_UI_METADATA_BYTES: usize = 64 * 1024;
    if manifest.ui.len() > MAX_UI_CONTRIBUTIONS
        || serde_json::to_vec(&manifest.ui)?.len() > MAX_UI_METADATA_BYTES
    {
        anyhow::bail!("external plugin UI metadata exceeds its package limits")
    }
    if !manifest.ui.is_empty() && !matches!(&manifest.kind, ExternalPluginKind::Wasm) {
        anyhow::bail!("package-declared UI contributions currently require a WASM plugin")
    }
    for contribution in &manifest.ui {
        match contribution {
            UiContribution::Page { route, title, icon }
                if !valid_plugin_ui_text(route, 256)
                    || !valid_plugin_ui_text(title, 128)
                    || !valid_plugin_ui_text(icon, 64)
                    || !route.starts_with('/')
                    || route.starts_with("//") =>
            {
                anyhow::bail!("external plugin page contribution is invalid")
            }
            UiContribution::WorkspacePage {
                workspace_id,
                workspace_title,
                workspace_icon,
                route,
                title,
                icon,
            } if !portable_plugin_ui_id(workspace_id)
                || !valid_plugin_ui_text(workspace_title, 96)
                || !valid_plugin_ui_text(workspace_icon, 64)
                || !valid_plugin_ui_text(route, 256)
                || !route.starts_with('/')
                || route.starts_with("//")
                || !valid_plugin_ui_text(title, 128)
                || !valid_plugin_ui_text(icon, 64) =>
            {
                anyhow::bail!("external plugin workspace contribution is invalid")
            }
            UiContribution::Widget { id, title, kind }
                if !portable_plugin_ui_id(id)
                    || !valid_plugin_ui_text(title, 128)
                    || !portable_plugin_ui_id(kind) =>
            {
                anyhow::bail!("external plugin widget contribution is invalid")
            }
            UiContribution::FilePlace {
                id,
                title,
                icon,
                operation,
            } if !portable_plugin_ui_id(id)
                || !valid_plugin_ui_text(title, 128)
                || !valid_plugin_ui_text(icon, 64)
                || !portable_plugin_ui_id(operation) =>
            {
                anyhow::bail!("external plugin file place contribution is invalid")
            }
            UiContribution::DirectoryUserExtension {
                id,
                title,
                description,
                operation,
            } if !portable_plugin_ui_id(id)
                || !valid_plugin_ui_text(title, 128)
                || !valid_plugin_ui_text(description, 256)
                || !portable_plugin_ui_id(operation) =>
            {
                anyhow::bail!("external plugin directory user extension contribution is invalid")
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn valid_plugin_ui_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

pub(crate) fn portable_plugin_ui_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn validate_generation_plugin_manifest(
    generation: &VerifiedGeneration,
    manifest: &ExternalPluginManifest,
) -> Result<()> {
    validate_external_plugin_metadata(manifest)?;
    validate_external_plugin_path(&manifest.payload)?;
    if !generation
        .manifest
        .unsigned
        .payload_sha256
        .contains_key(manifest.payload.to_string_lossy().as_ref())
    {
        anyhow::bail!("external plugin payload is not covered by its generation manifest")
    }
    if generation.manifest.unsigned.format_version >= 3 {
        validate_plugin_generation_provenance(generation, manifest)?;
    }
    match manifest.kind {
        ExternalPluginKind::Native => {
            if manifest.export.is_some()
                || manifest.invocation_abi_version.is_some()
                || manifest.input_schema.is_some()
                || !manifest.capabilities.is_empty()
                || manifest.fuel.is_some()
                || manifest.max_memory_bytes.is_some()
                || !manifest.ui.is_empty()
                || !manifest.authorization_requirements.is_empty()
            {
                anyhow::bail!("native plugin manifest contains WASM-only fields")
            }
        }
        ExternalPluginKind::Wasm => {
            if !manifest.operations.is_empty() {
                anyhow::bail!("native operation contracts are not valid for WASM plugins")
            }
            let export = manifest.export.as_deref().unwrap_or_default();
            if export.is_empty() || export.len() > 128 {
                anyhow::bail!("WASM plugin has no valid export")
            }
            if manifest
                .invocation_abi_version
                .is_some_and(|version| !matches!(version, 1..=3))
            {
                anyhow::bail!("WASM invocation ABI version is unsupported")
            }
            if !manifest.authorization_requirements.is_empty()
                && !matches!(manifest.invocation_abi_version.unwrap_or(1), 2 | 3)
            {
                anyhow::bail!(
                    "WASM resource authorization bindings require invocation ABI v2 or v3"
                )
            }
            if let Some(schema) = &manifest.input_schema {
                if !matches!(manifest.invocation_abi_version, Some(2 | 3)) {
                    anyhow::bail!("WASM input schema requires invocation ABI v2 or v3")
                }
                homekhelper_plugin_api::validate_operation_input_schema(schema)?;
            }
            let mut limits = WasmLimits::default();
            if let Some(fuel) = manifest.fuel {
                limits.fuel = fuel;
            }
            if let Some(memory) = manifest.max_memory_bytes {
                limits.max_memory_bytes = memory;
            }
            wasm_capabilities(&manifest.capabilities)?;
            validate_wasm_resource_bindings(&manifest.authorization_requirements)?;
            WasmRuntime::new(limits)?;
        }
    }
    Ok(())
}

pub(crate) async fn register_generation_plugin(
    core: &Arc<Core>,
    generation: &VerifiedGeneration,
    manifest_path: &str,
) -> Result<String> {
    let digests = generation
        .manifest
        .unsigned
        .payload_sha256
        .iter()
        .map(|(relative, digest)| {
            validate_external_plugin_path(Path::new(relative))?;
            Ok((
                fs::canonicalize(generation.directory.join(relative))?,
                digest.clone(),
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let manifest = read_external_plugin_manifest(&generation.directory.join(manifest_path))?;
    validate_generation_plugin_manifest(generation, &manifest)?;
    let payload = generation.directory.join(&manifest.payload);
    let id = manifest.id.clone();
    match manifest.kind {
        ExternalPluginKind::Native => {
            let plugin =
                NativePluginLoader::load(payload, &TrustedDigestVerifier::new(digests.clone()))?;
            if plugin.metadata().id != manifest.id
                || plugin.metadata().name != manifest.name
                || plugin.metadata().version != manifest.version
            {
                anyhow::bail!("native plugin descriptor does not match its generation manifest")
            }
            let plugin = Arc::new(plugin);
            if manifest.operations.is_empty() {
                core.plugins.register_external(plugin).await?;
            } else {
                let adapter = NativePluginAdapter::new(plugin, manifest.operations)?;
                core.plugins.register_external(Arc::new(adapter)).await?;
            }
        }
        ExternalPluginKind::Wasm => {
            let export = manifest.export.context("WASM plugin has no export")?;
            let mut limits = WasmLimits::default();
            if let Some(fuel) = manifest.fuel {
                limits.fuel = fuel;
            }
            if let Some(memory) = manifest.max_memory_bytes {
                limits.max_memory_bytes = memory;
            }
            let module = fs::read(payload)?;
            let options = WasmPluginOptions {
                capabilities: wasm_capabilities(&manifest.capabilities)?,
                invocation_abi_version: manifest.invocation_abi_version.unwrap_or(1),
                limits,
            };
            let plugin = match manifest.input_schema {
                Some(schema) => WasmPlugin::new_with_input_schema(
                    manifest.id,
                    manifest.name,
                    manifest.version,
                    module,
                    export,
                    options,
                    schema,
                )?,
                None => WasmPlugin::new_with_options(
                    manifest.id,
                    manifest.name,
                    manifest.version,
                    module,
                    export,
                    options,
                )?,
            };
            let plugin = plugin
                .with_authorization_requirements(manifest.authorization_requirements)?
                .with_ui_contributions(manifest.ui)?;
            core.plugins.register_external(Arc::new(plugin)).await?;
        }
    }
    Ok(id)
}

pub(crate) async fn register_generation_plugins(
    core: &Arc<Core>,
    generation: &VerifiedGeneration,
) -> Result<()> {
    let mut loaded = std::collections::BTreeSet::new();
    for manifest_path in generation_plugin_manifest_paths(generation)? {
        let manifest = read_external_plugin_manifest(&generation.directory.join(&manifest_path))?;
        validate_generation_plugin_manifest(generation, &manifest)?;
        if external_plugin_is_enabled(core, &manifest.id)? {
            let unavailable = manifest
                .dependencies
                .keys()
                .filter(|dependency| !loaded.contains(*dependency))
                .cloned()
                .collect::<Vec<_>>();
            if !unavailable.is_empty() {
                tracing::warn!(
                    plugin = %manifest.id,
                    dependencies = ?unavailable,
                    "enabled external plugin was not loaded because a dependency is disabled"
                );
                continue;
            }
            register_generation_plugin(core, generation, &manifest_path).await?;
            loaded.insert(manifest.id);
        }
    }
    Ok(())
}

pub(crate) struct GenerationPluginController {
    pub(crate) core: Arc<Core>,
    pub(crate) generation: Arc<VerifiedGeneration>,
    pub(crate) manifests: BTreeMap<String, ExternalPluginCatalogEntry>,
}

pub(crate) struct ExternalPluginCatalogEntry {
    pub(crate) manifest_path: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) kind: String,
    pub(crate) dependencies: BTreeMap<String, String>,
}

impl GenerationPluginController {
    pub(crate) fn new(core: Arc<Core>, generation: Arc<VerifiedGeneration>) -> Result<Self> {
        let mut manifests = BTreeMap::new();
        for path in generation_plugin_manifest_paths(&generation)? {
            let manifest = read_external_plugin_manifest(&generation.directory.join(&path))?;
            validate_generation_plugin_manifest(&generation, &manifest)?;
            let kind = match manifest.kind {
                ExternalPluginKind::Native => "native",
                ExternalPluginKind::Wasm => "wasm",
            };
            if manifests
                .insert(
                    manifest.id.clone(),
                    ExternalPluginCatalogEntry {
                        manifest_path: path,
                        name: manifest.name,
                        version: manifest.version,
                        kind: kind.into(),
                        dependencies: manifest.dependencies,
                    },
                )
                .is_some()
            {
                anyhow::bail!(
                    "generation declares duplicate external plugin {}",
                    manifest.id
                )
            }
        }
        Ok(Self {
            core,
            generation,
            manifests,
        })
    }

    pub(crate) async fn load_enabled_dependents(&self) {
        let paths = match generation_plugin_manifest_paths(&self.generation) {
            Ok(paths) => paths,
            Err(error) => {
                tracing::warn!(error = %error, "could not inspect plugin dependencies after enablement");
                return;
            }
        };
        for path in paths {
            let result = async {
                let manifest =
                    read_external_plugin_manifest(&self.generation.directory.join(&path))?;
                if self.core.plugins.get(&manifest.id).is_some()
                    || !external_plugin_is_enabled(&self.core, &manifest.id)?
                    || manifest
                        .dependencies
                        .keys()
                        .any(|dependency| self.core.plugins.get(dependency).is_none())
                {
                    return Ok::<(), anyhow::Error>(());
                }
                register_generation_plugin(&self.core, &self.generation, &path).await?;
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(plugin_manifest = %path, error = %error, "could not load an enabled dependent plugin");
            }
        }
    }
}

#[async_trait::async_trait]
impl ExternalPluginController for GenerationPluginController {
    fn list(&self) -> Result<Vec<ExternalPluginStatus>> {
        self.manifests
            .iter()
            .map(|(id, entry)| {
                let enabled = external_plugin_is_enabled(&self.core, id)?;
                let loaded = self.core.plugins.get(id).is_some();
                let mut enabled_dependents = Vec::new();
                for (dependent_id, dependent) in &self.manifests {
                    if dependent.dependencies.contains_key(id)
                        && external_plugin_is_enabled(&self.core, dependent_id)?
                    {
                        enabled_dependents.push(dependent_id.clone());
                    }
                }
                let mut dependencies_ready = true;
                for dependency in entry.dependencies.keys() {
                    dependencies_ready &= external_plugin_is_enabled(&self.core, dependency)?
                        && self.core.plugins.get(dependency).is_some();
                }
                Ok(ExternalPluginStatus {
                    id: id.clone(),
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    kind: entry.kind.clone(),
                    enabled,
                    loaded,
                    dependencies: entry.dependencies.keys().cloned().collect(),
                    enabled_dependents,
                    dependencies_ready,
                })
            })
            .collect()
    }

    fn contains(&self, id: &str) -> bool {
        self.manifests.contains_key(id)
    }

    async fn set_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let entry = self
            .manifests
            .get(id)
            .context("not an external generation plugin")?;
        let manifest_path = entry.manifest_path.as_str();
        if enabled {
            for dependency in entry.dependencies.keys() {
                if !external_plugin_is_enabled(&self.core, dependency)? {
                    anyhow::bail!("enable required plugin {dependency} before enabling {id}")
                }
                if self.core.plugins.get(dependency).is_none() {
                    anyhow::bail!(
                        "required plugin {dependency} is marked enabled but is not loaded"
                    )
                }
            }
        } else {
            for (dependent_id, dependent) in &self.manifests {
                if dependent.dependencies.contains_key(id)
                    && external_plugin_is_enabled(&self.core, dependent_id)?
                {
                    anyhow::bail!(
                        "cannot disable {id} while enabled plugin {dependent_id} depends on it"
                    )
                }
            }
        }
        if enabled {
            let was_loaded = self.core.plugins.get(id).is_some();
            if !was_loaded {
                register_generation_plugin(&self.core, &self.generation, manifest_path).await?;
            }
            if let Err(error) = self
                .core
                .state
                .put(EXTERNAL_PLUGIN_STATE_NAMESPACE, id, "enabled")
            {
                if !was_loaded && let Err(rollback_error) = self.core.plugins.unregister(id).await {
                    anyhow::bail!(
                        "could not persist plugin enable state ({error}); also failed to unload the plugin: {rollback_error}"
                    )
                }
                return Err(error).context("could not persist plugin enable state");
            }
            self.load_enabled_dependents().await;
        } else {
            let was_loaded = self.core.plugins.get(id).is_some();
            if was_loaded {
                self.core.plugins.unregister(id).await?;
            }
            if let Err(error) = self
                .core
                .state
                .put(EXTERNAL_PLUGIN_STATE_NAMESPACE, id, "disabled")
            {
                if was_loaded
                    && let Err(rollback_error) =
                        register_generation_plugin(&self.core, &self.generation, manifest_path)
                            .await
                {
                    anyhow::bail!(
                        "could not persist plugin disable state ({error}); also failed to reload the plugin: {rollback_error}"
                    )
                }
                return Err(error).context("could not persist plugin disable state");
            }
        }
        Ok(())
    }

    fn validate_removal(&self, id: &str) -> Result<()> {
        if !self.manifests.contains_key(id) {
            anyhow::bail!("plugin is not present in the active generation")
        }
        if let Some((dependent_id, _)) = self
            .manifests
            .iter()
            .find(|(_, dependent)| dependent.dependencies.contains_key(id))
        {
            anyhow::bail!("plugin {id} is required by installed plugin {dependent_id}")
        }
        Ok(())
    }
}
