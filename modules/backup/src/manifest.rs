//! Manifest.

use super::*;

pub(crate) fn manifest_files(root: &Path, relative: &Path, output: &mut Vec<String>) -> Result<()> {
    manifest_files_with_limits(
        root,
        relative,
        output,
        &mut 0,
        0,
        MAX_BACKUP_TREE_DIRECTORIES,
        MAX_BACKUP_TREE_DEPTH,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn manifest_files_with_limits(
    root: &Path,
    relative: &Path,
    output: &mut Vec<String>,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("backup version contains a symbolic link")
        }
        if metadata.is_dir() {
            if depth >= max_depth {
                bail!("backup tree exceeds the maximum directory depth of {max_depth}")
            }
            *directory_count = (*directory_count)
                .checked_add(1)
                .context("backup directory count overflow")?;
            if *directory_count > max_directories {
                bail!("backup tree exceeds the maximum of {max_directories} directories")
            }
            manifest_files_with_limits(
                &path,
                &relative.join(name),
                output,
                directory_count,
                depth + 1,
                max_directories,
                max_depth,
            )?;
        } else if metadata.is_file() {
            let relative_path = relative.join(name);
            let text = manifest_path_string(&relative_path)?;
            if text != BACKUP_MANIFEST {
                if output.len() >= MAX_BACKUP_MANIFEST_FILES {
                    bail!("backup version exceeds the {MAX_BACKUP_MANIFEST_FILES}-file limit")
                }
                output.push(text);
            }
        } else {
            bail!("backup version contains a non-regular filesystem entry")
        }
    }
    Ok(())
}

pub(crate) fn manifest_directories(root: &Path) -> Result<Vec<String>> {
    fn collect(root: &Path, relative: &Path, output: &mut Vec<String>) -> Result<()> {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                bail!("backup version contains a symbolic link")
            }
            if !metadata.is_dir() {
                continue;
            }
            if output.len() >= MAX_BACKUP_MANIFEST_DIRECTORIES {
                bail!(
                    "backup version exceeds the {MAX_BACKUP_MANIFEST_DIRECTORIES}-directory limit"
                )
            }
            let child = relative.join(entry.file_name());
            output.push(manifest_path_string(&child)?);
            collect(&path, &child, output)?;
        }
        Ok(())
    }

    let mut directories = Vec::new();
    collect(root, Path::new(""), &mut directories)?;
    directories.sort();
    Ok(directories)
}

pub(crate) fn validate_manifest_relative_path(value: &str, label: &str) -> Result<()> {
    validate_relative_path(value, label)?;
    if manifest_path_string(Path::new(value))? != value {
        bail!("{label} is not a normalized portable path")
    }
    Ok(())
}

/// Verify a version's inventory and content hashes before exposing it or restoring any data.
pub(crate) fn verify_backup(backup: &Path) -> Result<BackupManifest> {
    let manifest = read_backup_manifest(backup)?;
    verify_payload(backup, &manifest)?;
    Ok(manifest)
}

pub(crate) fn read_backup_manifest(backup: &Path) -> Result<BackupManifest> {
    let manifest_path = backup.join(BACKUP_MANIFEST);
    let manifest_bytes = read_bounded_backup_manifest(&manifest_path)?;
    let manifest: BackupManifest =
        serde_json::from_slice(&manifest_bytes).context("parse backup integrity manifest")?;
    validate_backup_manifest(&manifest)?;
    Ok(manifest)
}

pub(crate) fn validate_backup_manifest(manifest: &BackupManifest) -> Result<()> {
    if !matches!(
        manifest.schema_version,
        LEGACY_BACKUP_MANIFEST_VERSION | BACKUP_MANIFEST_VERSION
    ) {
        bail!("backup integrity manifest version is unsupported")
    }
    if manifest.schema_version == BACKUP_MANIFEST_VERSION && manifest.directories.is_none() {
        bail!("backup integrity manifest is missing its directory inventory")
    }
    if manifest.files.len() > MAX_BACKUP_MANIFEST_FILES {
        bail!("backup integrity manifest exceeds the file-count limit")
    }
    let mut expected = Vec::with_capacity(manifest.files.len());
    for file in &manifest.files {
        validate_manifest_relative_path(&file.path, "backup manifest path")?;
        if file.path == BACKUP_MANIFEST
            || file.sha256.len() != 64
            || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            || file.mode.is_some_and(|mode| mode & !0o777 != 0)
        {
            bail!("backup integrity manifest contains an invalid file entry")
        }
        expected.push(file.path.clone());
    }
    expected.sort();
    if expected.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("backup integrity manifest contains duplicate paths")
    }
    if let Some(directories) = &manifest.directories {
        if directories.len() > MAX_BACKUP_MANIFEST_DIRECTORIES {
            bail!("backup integrity manifest exceeds the directory-count limit")
        }
        let mut expected_directories = Vec::with_capacity(directories.len());
        for directory in directories {
            validate_manifest_relative_path(directory, "backup manifest directory")?;
            if directory == BACKUP_MANIFEST {
                bail!("backup integrity manifest contains a reserved directory entry")
            }
            expected_directories.push(directory.clone());
        }
        expected_directories.sort();
        if expected_directories
            .windows(2)
            .any(|pair| pair[0] == pair[1])
            || expected_directories
                .iter()
                .any(|directory| expected.binary_search(directory).is_ok())
        {
            bail!("backup integrity manifest contains duplicate or conflicting paths")
        }
    }
    Ok(())
}

pub(crate) fn read_bounded_backup_manifest(path: &Path) -> Result<Vec<u8>> {
    let before = fs::symlink_metadata(path)
        .context("backup integrity manifest is missing (legacy version is not verified)")?;
    if before.file_type().is_symlink()
        || !before.is_file()
        || before.len() > MAX_BACKUP_MANIFEST_BYTES
    {
        bail!("backup integrity manifest is not a bounded regular file")
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options
        .open(path)
        .context("open backup integrity manifest")?;
    let opened = file
        .metadata()
        .context("inspect opened backup integrity manifest")?;
    if !opened.is_file() || opened.len() > MAX_BACKUP_MANIFEST_BYTES || opened.len() != before.len()
    {
        bail!("backup integrity manifest changed while opening")
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    (&mut file)
        .take(MAX_BACKUP_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read bounded backup integrity manifest")?;
    if bytes.len() as u64 > MAX_BACKUP_MANIFEST_BYTES {
        bail!("backup integrity manifest exceeds its size limit")
    }
    if file
        .metadata()
        .context("recheck opened backup integrity manifest")?
        .len()
        != opened.len()
    {
        bail!("backup integrity manifest changed while being read")
    }
    Ok(bytes)
}

pub(crate) struct BoundedManifestBuffer {
    pub(crate) bytes: Vec<u8>,
}

impl Write for BoundedManifestBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > MAX_BACKUP_MANIFEST_BYTES as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup integrity manifest exceeds its size limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn serialize_bounded_backup_manifest(manifest: &BackupManifest) -> Result<Vec<u8>> {
    let mut output = BoundedManifestBuffer { bytes: Vec::new() };
    serde_json::to_writer(&mut output, manifest)
        .context("serialize bounded backup integrity manifest")?;
    Ok(output.bytes)
}

pub(crate) fn verify_payload(root: &Path, manifest: &BackupManifest) -> Result<()> {
    let mut actual = Vec::new();
    manifest_files(root, Path::new(""), &mut actual)?;
    actual.sort();
    let mut expected: Vec<_> = manifest
        .files
        .iter()
        .map(|file| file.path.clone())
        .collect();
    expected.sort();
    if actual != expected {
        bail!("backup contents do not match the integrity manifest")
    }
    if let Some(expected_directories) = &manifest.directories {
        let actual_directories = manifest_directories(root)?;
        let mut expected_directories = expected_directories.clone();
        expected_directories.sort();
        if actual_directories != expected_directories {
            bail!("backup directories do not match the integrity manifest")
        }
    }
    for file in &manifest.files {
        validate_relative_path(&file.path, "backup manifest path")?;
        let path = root.join(&file.path);
        let metadata = fs::symlink_metadata(&path)?;
        let mode_matches = match file.mode {
            Some(expected_mode) => backup_file_mode(&metadata)? == expected_mode,
            None => true,
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != file.size
            || !mode_matches
        {
            bail!("backup file metadata does not match the integrity manifest")
        }
        let mut reader = fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        if format!("{:x}", hasher.finalize()) != file.sha256 {
            bail!("backup file content does not match the integrity manifest")
        }
    }
    Ok(())
}
