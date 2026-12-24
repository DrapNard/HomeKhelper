//! Manifest io.

use super::*;

pub(crate) fn source_digest() -> Result<String> {
    Ok(env!("HOMEKHELPER_SOURCE_DIGEST").to_owned())
}

#[cfg(test)]
pub(crate) fn source_tree_digest(root: &Path) -> Result<String> {
    Ok(source_digest::source_tree_snapshot(root)?.0)
}

pub(crate) fn manifest(dir: &Path) -> Result<GenerationManifest> {
    Ok(serde_json::from_slice(&fs::read(
        dir.join("generation.json"),
    )?)?)
}

pub(crate) fn pointer(root: &Path, name: &str) -> PathBuf {
    root.join(name)
}

pub(crate) fn read_pointer(root: &Path, name: &str) -> Result<Option<Uuid>> {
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

pub(crate) fn write_atomic(path: &Path, value: &[u8]) -> Result<()> {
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

pub(crate) fn sync_directory(path: &Path) -> Result<()> {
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

pub(crate) fn write_pointer(root: &Path, name: &str, id: Uuid) -> Result<()> {
    write_protected_metadata(&pointer(root, name), id.to_string().as_bytes())
}

pub(crate) fn write_protected_metadata(path: &Path, value: &[u8]) -> Result<()> {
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

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
pub(crate) fn decode_hex(value: &str) -> Result<Vec<u8>> {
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

#[cfg(test)]
pub(crate) fn read_key(path: &Path, expected_len: usize) -> Result<Vec<u8>> {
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

#[cfg(test)]
pub(crate) fn signing_key(path: &Path) -> Result<SigningKey> {
    let bytes: [u8; 32] = read_key(path, 32)?.try_into().expect("length checked");
    Ok(SigningKey::from_bytes(&bytes))
}

#[cfg(test)]
pub(crate) fn generate_builder_keypair(private_path: &Path, public_path: &Path) -> Result<()> {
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

#[cfg(test)]
pub(crate) fn write_builder_public_key(private_path: &Path, output: &Path) -> Result<()> {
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

pub(crate) fn safe_relative(path: &Path) -> Result<()> {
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

pub(crate) fn collect_payloads(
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

pub(crate) fn payload_hashes(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    collect_payloads(root, root, &mut entries)?;
    Ok(entries)
}

pub(crate) fn require_payloads(payloads: &BTreeMap<String, String>) -> Result<()> {
    if payloads.is_empty() {
        bail!("a generation must contain at least one payload file")
    }
    Ok(())
}

pub(crate) fn verify_generation_contents(
    dir: &Path,
    allow_local_legacy_v2: bool,
) -> Result<GenerationManifest> {
    let manifest = manifest(dir)?;
    let legacy_v2 = manifest.unsigned.format_version == 2;
    if manifest.unsigned.format_version != GENERATION_FORMAT_VERSION
        && !(legacy_v2 && allow_local_legacy_v2)
    {
        bail!("unsupported generation format")
    }
    if legacy_v2 && (manifest.signature.is_none() || manifest.unsigned.signing_public_key.is_none())
    {
        bail!("legacy generation is missing its original integrity metadata")
    }
    if !legacy_v2
        && (manifest.signature.is_some() || manifest.unsigned.signing_public_key.is_some())
    {
        bail!("new generation format must not contain signature authority fields")
    }
    let actual = payload_hashes(dir)?;
    require_payloads(&actual)?;
    if actual != manifest.unsigned.payload_sha256 {
        bail!("generation payload hashes do not match the manifest")
    }
    Ok(manifest)
}

pub(crate) fn verify_platform_compatibility(manifest: &GenerationManifest) -> Result<()> {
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
pub(crate) fn verify_artifact(generation: &Path) -> Result<Uuid> {
    let manifest = verify_generation_contents(generation, false)?;
    verify_platform_compatibility(&manifest)?;
    Ok(manifest.unsigned.id)
}

pub(crate) fn verify_generation_for_runtime(root: &Path, generation: &Path) -> Result<Uuid> {
    ensure_private_generation_root(root)?;
    if generation.parent() != Some(root) {
        bail!("installed generation must be a direct child of its managed root")
    }
    let metadata = fs::symlink_metadata(generation)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("installed generation must be a real managed directory")
    }
    let manifest = verify_generation_contents(generation, true)?;
    verify_platform_compatibility(&manifest)?;
    Ok(manifest.unsigned.id)
}
