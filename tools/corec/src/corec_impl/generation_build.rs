//! Generation build.

use super::*;

pub(crate) fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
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
pub(crate) fn copy_regular_payload(source: &Path, destination: &Path) -> Result<()> {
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
pub(crate) fn harden_generation_payload(path: &Path) -> Result<()> {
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

/// Assemble the daemon, web shell, and explicitly declared external plugin payloads. A v3
/// generation binds every included plugin manifest and payload into its hash inventory.
pub(crate) fn assemble_generation(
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

/// Discover manifests in `registry-fetch-closure` output trees. The tree format is deliberately
/// fixed (`<plugin-id>/<semver>/plugin.json`) so a local install cannot silently omit a dependency
/// or consume manifests from an unrelated directory. Payload paths are verified before the
/// regular generation assembly repeats its own confinement checks.
pub(crate) fn discover_plugin_closure_manifests(closures: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut manifests = Vec::new();
    for closure in closures {
        let package_count_before = manifests.len();
        let metadata = fs::symlink_metadata(closure)
            .with_context(|| format!("inspect plugin closure {}", closure.display()))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("plugin closure root must be a regular directory")
        }

        let mut plugin_directories = fs::read_dir(closure)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        plugin_directories.sort();
        for plugin_directory in plugin_directories {
            let plugin_metadata = fs::symlink_metadata(&plugin_directory)?;
            if !plugin_metadata.is_dir() || plugin_metadata.file_type().is_symlink() {
                bail!("plugin closure contains a non-directory package entry")
            }
            let plugin_id = plugin_directory
                .file_name()
                .and_then(|name| name.to_str())
                .context("plugin closure contains a non-UTF-8 plugin ID")?;
            validate_plugin_id(plugin_id)?;

            let mut version_directories = fs::read_dir(&plugin_directory)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()?;
            version_directories.sort();
            if version_directories.is_empty() {
                bail!("plugin closure package has no version directory")
            }
            for version_directory in version_directories {
                let version_metadata = fs::symlink_metadata(&version_directory)?;
                if !version_metadata.is_dir() || version_metadata.file_type().is_symlink() {
                    bail!("plugin closure contains a non-directory version entry")
                }
                let version = version_directory
                    .file_name()
                    .and_then(|name| name.to_str())
                    .context("plugin closure contains a non-UTF-8 package version")?;
                validate_plugin_package_version(version)
                    .context("plugin closure directory has an invalid package version")?;

                let manifest_path = version_directory.join("plugin.json");
                let manifest_metadata = fs::symlink_metadata(&manifest_path)
                    .context("plugin closure version has no plugin.json manifest")?;
                if !manifest_metadata.is_file() || manifest_metadata.file_type().is_symlink() {
                    bail!("plugin closure manifest must be a regular non-symbolic-link file")
                }
                let source: ExternalPluginSource =
                    serde_json::from_slice(&fs::read(&manifest_path)?)
                        .context("parse plugin closure manifest")?;
                if source.id != plugin_id || source.version != version {
                    bail!("plugin closure manifest identity does not match its directory")
                }
                safe_plugin_payload(&manifest_path, &source.payload)
                    .context("verify plugin closure payload confinement")?;
                manifests.push(manifest_path);
                if manifests.len() > MAX_PLUGIN_CLOSURE_PACKAGES {
                    bail!("plugin closure exceeds its package limit")
                }
            }
        }
        if manifests.len() == package_count_before {
            bail!("plugin closure contains no packages")
        }
    }
    Ok(manifests)
}

pub(crate) fn assemble_generation_from(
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
        copy_regular_payload(&payload, &bundled_payload)?;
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

pub(crate) fn resolve_external_plugin_dependencies(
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

pub(crate) fn install_generation(root: &Path, generation: &Path) -> Result<Uuid> {
    let _lock = GenerationRootLock::acquire(root, GENERATION_INSTALL_LOCK)?;
    install_generation_locked(root, generation)
}

pub(crate) fn install_generation_locked(root: &Path, generation: &Path) -> Result<Uuid> {
    let manifest = verify_generation_contents(generation, false)?;
    verify_platform_compatibility(&manifest)?;
    ensure_private_generation_root(root)?;
    let destination = root.join(manifest.unsigned.id.to_string());
    if destination.exists() {
        let metadata =
            fs::symlink_metadata(&destination).context("inspect already installed generation")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("already installed generation is not a real directory")
        }
        // A crash after the immutable directory rename leaves a valid artifact that can be
        // recovered by re-checking its manifest and payload hashes.
        verify_generation_contents(&destination, true)?;
        harden_generation_payload(&destination)?;
        verify_generation_contents(&destination, true)?;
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
        verify_generation_contents(&staging, false)?;
        harden_generation_payload(&staging)?;
        verify_generation_contents(&staging, false)?;
        fs::rename(&staging, &destination)?;
        sync_directory(root)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    Ok(manifest.unsigned.id)
}

pub(crate) fn deterministic_generation_id(
    version: &str,
    target_os: &str,
    target_arch: &str,
    source_digest: &str,
    payload_sha256: &BTreeMap<String, String>,
) -> Result<Uuid> {
    // UUIDv8 is reserved for application-defined layouts. Hashing an explicit tuple avoids
    // depending on JSON map ordering or filesystem traversal order when producing the ID.
    let identity = serde_json::to_vec(&(
        version,
        target_os,
        target_arch,
        source_digest,
        payload_sha256,
    ))?;
    let digest = Sha256::digest(identity);
    let mut bytes: [u8; 16] = digest[..16]
        .try_into()
        .map_err(|_| anyhow::anyhow!("generation identity digest has an invalid length"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(bytes))
}

pub(crate) fn build_hash_only(output: &Path, reproducible: bool) -> Result<Uuid> {
    fs::create_dir_all(output)?;
    let payload_sha256 = payload_hashes(output)?;
    require_payloads(&payload_sha256)?;
    let homekhelper_version = env!("CARGO_PKG_VERSION").to_owned();
    let target_os = std::env::consts::OS.to_owned();
    let target_arch = std::env::consts::ARCH.to_owned();
    let source_digest = source_digest()?;
    let id = if reproducible {
        deterministic_generation_id(
            &homekhelper_version,
            &target_os,
            &target_arch,
            &source_digest,
            &payload_sha256,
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
        signing_public_key: None,
    };
    let manifest = GenerationManifest {
        unsigned,
        signature: None,
    };
    write_atomic(
        &output.join("generation.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(manifest.unsigned.id)
}

#[cfg(test)]
pub(crate) fn build(
    output: &Path,
    _legacy_generation_key: &SigningKey,
    reproducible: bool,
) -> Result<Uuid> {
    build_hash_only(output, reproducible)
}
