use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const MAX_SOURCE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const SOURCE_ROOT_DIRECTORIES: &[&str] = &[
    ".cargo",
    ".github",
    "crates",
    "data",
    "modules",
    "packaging",
    "tools",
    "web",
];
const SOURCE_ROOT_FILES: &[&str] = &[
    ".editorconfig",
    "Cargo.lock",
    "Cargo.toml",
    "Makefile",
    "package-lock.json",
    "package.json",
    "rust-toolchain.toml",
    "rustfmt.toml",
];

/// Hash a stable, path-aware snapshot of the source tree used to build a generation.
///
/// Generated output, VCS metadata and local frontend dependency trees are excluded. Relative
/// UTF-8 paths are sorted before hashing so filesystem enumeration order cannot affect the
/// digest. Symlinks and special files are rejected: silently following either could make the
/// recorded source digest depend on files outside the reviewed workspace.
pub fn source_tree_snapshot(root: &Path) -> Result<(String, Vec<PathBuf>)> {
    let root = root.canonicalize().context("resolve source tree root")?;
    let mut files = BTreeMap::new();
    let mut watched_paths = Vec::new();
    collect_source_files(&root, &root, &mut files, &mut watched_paths)?;
    if files.is_empty() {
        bail!("source tree contains no regular files")
    }

    let mut digest = Sha256::new();
    for (relative, path) in files {
        let bytes = read_source_file_beneath(&root, path.strip_prefix(&root)?)
            .with_context(|| format!("read source file {relative}"))?;
        digest.update((relative.len() as u64).to_be_bytes());
        digest.update(relative.as_bytes());
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
    }
    watched_paths.sort();
    watched_paths.dedup();
    Ok((hex::encode(digest.finalize()), watched_paths))
}

#[cfg(any(test, not(unix)))]
fn read_source_file(path: &Path) -> Result<Vec<u8>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let file = options.open(path).with_context(|| {
        format!(
            "open source file without following links: {}",
            path.display()
        )
    })?;
    read_bounded_source_file(file)
}

/// Open a workspace member relative to pinned directory descriptors. The final component and
/// every parent component reject symlinks, so replacing an ancestor after discovery cannot make
/// the digest read outside the canonical workspace.
fn read_source_file_beneath(root: &Path, relative: &Path) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::{
            ffi::CString,
            os::fd::{AsRawFd, FromRawFd},
            os::unix::fs::MetadataExt,
        };

        let root = open_directory(root, None)?;
        let root_device = root.metadata()?.dev();
        let components = relative
            .components()
            .map(|component| match component {
                std::path::Component::Normal(name) => name
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("source path is not portable UTF-8")),
                _ => Err(anyhow::anyhow!(
                    "source path is not normalized relative path"
                )),
            })
            .collect::<Result<Vec<_>>>()?;
        if components.is_empty() {
            bail!("source path is empty")
        }

        let mut parent = root;
        for component in &components[..components.len() - 1] {
            parent = open_directory(Path::new(component), Some(parent.as_raw_fd()))?;
            if parent.metadata()?.dev() != root_device {
                bail!("source path crosses a filesystem boundary")
            }
        }

        let name = CString::new(components[components.len() - 1].as_bytes())?;
        // SAFETY: `parent` is an open directory descriptor and `name` is a NUL-terminated
        // single path component. O_NOFOLLOW prevents following a final symlink.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open source file beneath pinned workspace directories");
        }
        // SAFETY: `fd` is a fresh descriptor returned by openat and ownership is transferred.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        if file.metadata()?.dev() != root_device {
            bail!("source file crosses a filesystem boundary")
        }
        read_bounded_source_file(file)
    }
    #[cfg(not(unix))]
    {
        let path = root.join(relative);
        if !path.starts_with(root) {
            bail!("source path escapes the workspace")
        }
        read_source_file(&path)
    }
}

#[cfg(unix)]
fn open_directory(path: &Path, relative_to: Option<std::os::fd::RawFd>) -> Result<fs::File> {
    use std::{ffi::CString, os::fd::FromRawFd, os::unix::ffi::OsStrExt};

    let path = CString::new(path.as_os_str().as_bytes())?;
    let fd = if let Some(parent) = relative_to {
        // SAFETY: `parent` is a live directory descriptor and `path` is one component from a
        // validated relative path. O_NOFOLLOW and O_DIRECTORY reject links and non-directories.
        unsafe {
            libc::openat(
                parent,
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_DIRECTORY,
            )
        }
    } else {
        // SAFETY: `path` is NUL-terminated and points to the canonical workspace root.
        unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_DIRECTORY,
            )
        }
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open pinned source directory");
    }
    // SAFETY: `fd` is a fresh descriptor returned by open/openat and ownership is transferred.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn read_bounded_source_file(file: fs::File) -> Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("source entry is not a regular file")
    }
    if metadata.len() > MAX_SOURCE_FILE_BYTES {
        bail!("source file exceeds the digest size limit")
    }

    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_SOURCE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SOURCE_FILE_BYTES {
        bail!("source file exceeds the digest size limit")
    }
    if bytes.len() as u64 != metadata.len() {
        bail!("source file changed size while its digest was being computed")
    }
    Ok(bytes)
}

fn collect_source_files(
    root: &Path,
    current: &Path,
    files: &mut BTreeMap<String, PathBuf>,
    watched_paths: &mut Vec<PathBuf>,
) -> Result<()> {
    watched_paths.push(current.to_owned());
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            if current == root {
                continue;
            }
            bail!("source path is not portable UTF-8: {}", path.display())
        };
        if current == root {
            let included = if file_type.is_dir() {
                SOURCE_ROOT_DIRECTORIES.contains(&name)
            } else if file_type.is_file() {
                SOURCE_ROOT_FILES.contains(&name)
            } else {
                false
            };
            if !included {
                continue;
            }
        } else if file_type.is_dir()
            && matches!(
                name,
                ".git"
                    | ".sergactrl"
                    | ".pytest_cache"
                    | ".mypy_cache"
                    | ".ruff_cache"
                    | "__pycache__"
                    | "coverage"
                    | "dist"
                    | "node_modules"
                    | "target"
            )
        {
            continue;
        }
        if file_type.is_symlink() {
            bail!("source tree cannot contain symlinks: {}", path.display())
        }
        if file_type.is_dir() {
            collect_source_files(root, &path, files, watched_paths)?;
        } else if file_type.is_file() {
            if matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("pyc" | "pyo")
            ) || name == ".DS_Store"
            {
                continue;
            }
            let relative = path.strip_prefix(root)?.to_str().with_context(|| {
                format!("source path is not portable UTF-8: {}", path.display())
            })?;
            let relative = relative.replace(std::path::MAIN_SEPARATOR, "/");
            watched_paths.push(path.clone());
            files.insert(relative, path);
        } else {
            bail!("source tree contains a special file: {}", path.display())
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_directory(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock is after the Unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("homekhelper-source-digest-{label}-{nonce}"))
    }

    #[cfg(unix)]
    #[test]
    fn source_file_open_refuses_a_symlink_even_when_called_directly() {
        use std::os::unix::fs::symlink;

        let root = temporary_directory("nofollow");
        fs::create_dir(&root).unwrap();
        let payload = root.join("payload");
        let link = root.join("link");
        fs::write(&payload, b"payload").unwrap();
        symlink(&payload, &link).unwrap();

        assert!(read_source_file(&link).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn source_file_open_refuses_a_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;

        let root = temporary_directory("parent-nofollow");
        let outside = temporary_directory("parent-outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("source.rs"), b"outside workspace").unwrap();
        symlink(&outside, root.join("linked-parent")).unwrap();

        assert!(read_source_file_beneath(&root, Path::new("linked-parent/source.rs")).is_err());

        fs::remove_file(root.join("linked-parent")).unwrap();
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn source_file_open_rejects_non_normalized_paths() {
        let root = temporary_directory("boundary");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("source.rs"), b"workspace source").unwrap();

        assert_eq!(
            read_source_file_beneath(&root, Path::new("source.rs")).unwrap(),
            b"workspace source"
        );
        assert!(read_source_file_beneath(&root, Path::new("../source.rs")).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_file_open_hashes_only_regular_file_bytes() {
        let root = temporary_directory("regular");
        fs::create_dir(&root).unwrap();
        let source = root.join("source.rs");
        fs::write(&source, b"stable source").unwrap();

        assert_eq!(read_source_file(&source).unwrap(), b"stable source");

        fs::remove_dir_all(root).unwrap();
    }
}
