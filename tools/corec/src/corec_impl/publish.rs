//! Publish.

use super::*;

pub(crate) fn validate_publish_source(source: &ExternalPluginSource) -> Result<()> {
    if source.format_version != 1 || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION {
        bail!("unsupported external plugin manifest format")
    }
    validate_plugin_id(&source.id)?;
    if source.name.is_empty() || source.name.len() > 128 || source.version.len() > 64 {
        bail!("external plugin name or version is invalid")
    }
    validate_plugin_package_version(&source.version)
        .context("external plugin package version is invalid")?;
    validate_github_repository(&source.source_repository)?;
    validate_github_commit(&source.source_commit)?;
    validate_registry_path(&source.source_manifest_path)?;
    validate_registry_path(&source.source_payload_path)?;
    validate_github_release_tag(&source.source_release_tag)?;
    validate_github_release_asset_name(&source.source_release_asset)?;
    if source.payload.as_os_str().is_empty()
        || source.source_manifest_path == source.source_payload_path
    {
        bail!("external plugin GitHub source paths are invalid")
    }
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
                || !source.authorization_requirements.is_empty()
            {
                bail!("native plugin manifests cannot declare WASM fields")
            }
            if !source.operations.is_empty() {
                validate_native_plugin_operation_contracts(&source.operations)?;
            }
        }
        ExternalPluginKind::Wasm => {
            if !source.operations.is_empty() {
                bail!("native operation contracts are not valid for WASM plugins")
            }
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
            if !source.authorization_requirements.is_empty()
                && !matches!(source.invocation_abi_version, Some(2 | 3))
            {
                bail!("WASM resource authorization bindings require invocation ABI v2 or v3")
            }
            validate_wasm_resource_bindings(&source.authorization_requirements)?;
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

pub(crate) fn validate_package_ui(source: &ExternalPluginSource) -> Result<()> {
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

pub(crate) fn valid_ui_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

pub(crate) fn portable_ui_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn validate_wasm_payload_abi(
    source: &ExternalPluginSource,
    payload: &Path,
) -> Result<()> {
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

pub(crate) fn set_registry_tree_permissions(root: &Path) -> Result<()> {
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

pub(crate) fn publish_plugin_registry(
    plugin_manifests: &[PathBuf],
    output: &Path,
    expires_in_secs: u64,
) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(publish_plugin_registry_async(
            plugin_manifests,
            output,
            expires_in_secs,
        ))
}

pub(crate) async fn publish_plugin_registry_async(
    plugin_manifests: &[PathBuf],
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
    let mut dependency_sources = BTreeMap::new();
    let github = github_source_client()?;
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
        verify_public_github_commit(&github, &source.source_repository, &source.source_commit)
            .await?;
        let source_manifest_bytes = response_bytes_bounded(
            github
                .get(github_source_url(
                    &source.source_repository,
                    &source.source_commit,
                    &source.source_manifest_path,
                )?)
                .send()
                .await
                .context("fetch plugin source manifest from GitHub")?,
            MAX_PLUGIN_MANIFEST_BYTES,
        )
        .await?;
        let github_manifest: ExternalPluginSource = serde_json::from_slice(&source_manifest_bytes)
            .context("parse plugin source manifest from GitHub")?;
        if serde_json::to_value(&github_manifest)? != serde_json::to_value(&source)? {
            bail!("local plugin manifest differs from the exact pinned GitHub source manifest")
        }
        let payload_source = safe_plugin_payload(manifest_path, &source.payload)?;
        validate_wasm_payload_abi(&source, &payload_source)?;
        let (payload_size_bytes, payload_sha256) =
            digest_file(&payload_source, MAX_PLUGIN_PAYLOAD_BYTES)?;
        if payload_size_bytes == 0 {
            bail!("registry plugin payload cannot be empty")
        }
        let github_payload = fetch_github_source_file(
            &github,
            &source.source_repository,
            &source.source_commit,
            &source.source_payload_path,
            &payload_sha256,
            usize::try_from(MAX_PLUGIN_PAYLOAD_BYTES).unwrap_or(usize::MAX),
        )
        .await?;
        if fs::read(&payload_source)? != github_payload {
            bail!("local plugin payload differs from the exact pinned GitHub source file")
        }
        let released_payload = fetch_github_release_asset(
            &github,
            &source.source_repository,
            &source.source_release_tag,
            &source.source_release_asset,
            &payload_sha256,
            usize::try_from(MAX_PLUGIN_PAYLOAD_BYTES).unwrap_or(usize::MAX),
        )
        .await?;
        if fs::read(&payload_source)? != released_payload {
            bail!(
                "local plugin payload differs from the GitHub release asset whose API digest was checked"
            )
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
        source.source_manifest_sha256 = Some(hex(&Sha256::digest(&source_manifest_bytes)));
        source.source_payload_sha256 = Some(payload_sha256.clone());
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
            source_repository: source.source_repository.clone(),
            source_commit: source.source_commit.clone(),
            source_manifest_path: source.source_manifest_path.clone(),
            source_manifest_sha256: hex(&Sha256::digest(&source_manifest_bytes)),
            source_payload_path: source.source_payload_path.clone(),
            source_release_tag: source.source_release_tag.clone(),
            source_release_asset: source.source_release_asset.clone(),
        };
        dependency_sources.insert((source.id.clone(), source.version.clone()), source.clone());
        packages.insert(
            (source.id.clone(), source.version.clone()),
            (package, manifest_bytes, payload_source),
        );
    }

    validate_registry_dependency_availability(&dependency_sources)?;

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
    let index_bytes = serde_json::to_vec_pretty(&unsigned)?;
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
        "published unsigned GitHub-provenance plugin catalog to {}",
        destination.display()
    );
    Ok(())
}
