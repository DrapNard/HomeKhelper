//! Tree copy.

use super::*;

pub(crate) fn copy_tree(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
) -> Result<u64> {
    copy_tree_with_limits(
        source,
        destination,
        relative,
        manifest,
        exclude_root_manifest,
        &mut 0,
        0,
        MAX_BACKUP_TREE_DIRECTORIES,
        MAX_BACKUP_TREE_DEPTH,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(unix)]
pub(crate) fn copy_tree_with_limits(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
) -> Result<u64> {
    copy_tree_with_limits_and_hook(
        source,
        destination,
        relative,
        manifest,
        exclude_root_manifest,
        directory_count,
        depth,
        max_directories,
        max_depth,
        &mut |_| Ok(()),
    )
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn copy_tree_with_limits_and_hook(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
    after_directory_open: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<u64> {
    let source_directory = open_source_directory(source)?;
    copy_open_directory_with_limits(
        &source_directory,
        destination,
        relative,
        manifest,
        exclude_root_manifest,
        directory_count,
        depth,
        max_directories,
        max_depth,
        after_directory_open,
    )
}

#[cfg(unix)]
pub(crate) fn open_source_directory(path: &Path) -> Result<fs::File> {
    if !path.is_absolute() {
        bail!("backup source directory must be absolute")
    }
    // SAFETY: the NUL-terminated constant names the filesystem root; O_DIRECTORY prevents a
    // non-directory root and the returned descriptor is immediately owned by `File`.
    let fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("open filesystem root for backup");
    }
    // SAFETY: `open` returned a new descriptor with no other owner.
    let mut directory = unsafe { fs::File::from_raw_fd(fd) };
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(name) => components.push(name),
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            _ => bail!("backup source directory contains a traversal component"),
        }
    }
    for (index, name) in components.iter().enumerate() {
        let name = CString::new(name.as_bytes()).context("backup directory name contains NUL")?;
        let is_final_component = index + 1 == components.len();
        let flags = backup_source_directory_open_flags(is_final_component);
        // SAFETY: `directory` is a pinned live directory descriptor and `name` is NUL terminated.
        // O_NOFOLLOW prevents a source-path component from redirecting traversal through a link.
        // On Linux, O_PATH on ancestors requires search permission without requiring permission
        // to enumerate a private managed-volume directory. The final directory is opened for
        // reading because fdopendir needs a readable descriptor.
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open backup source component without following symlinks");
        }
        // SAFETY: `openat` returned a new descriptor. Replacing the `File` closes the old parent
        // after the child descriptor has been opened relative to it.
        directory = unsafe { fs::File::from_raw_fd(fd) };
    }
    Ok(directory)
}

#[cfg(target_os = "linux")]
pub(crate) fn backup_source_directory_open_flags(is_final_component: bool) -> libc::c_int {
    let access = if is_final_component {
        libc::O_RDONLY
    } else {
        libc::O_PATH
    };
    access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
}

#[cfg(target_os = "macos")]
pub(crate) fn backup_source_directory_open_flags(is_final_component: bool) -> libc::c_int {
    let access = if is_final_component {
        libc::O_RDONLY
    } else {
        libc::O_SEARCH
    };
    access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn backup_source_directory_open_flags(_: bool) -> libc::c_int {
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
}

#[cfg(unix)]
pub(crate) struct BackupDirectoryStream(pub(crate) *mut libc::DIR);

#[cfg(unix)]
impl Drop for BackupDirectoryStream {
    fn drop(&mut self) {
        // SAFETY: this stream was created by fdopendir and is closed exactly once here.
        unsafe { libc::closedir(self.0) };
    }
}

#[cfg(unix)]
pub(crate) fn backup_directory_names(directory: &fs::File) -> Result<Vec<CString>> {
    // SAFETY: duplicating an owned directory descriptor gives fdopendir an independent handle.
    let duplicate = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error()).context("duplicate backup directory handle");
    }
    // SAFETY: fdopendir takes ownership of `duplicate` on success.
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed and therefore did not take ownership of `duplicate`.
        unsafe { libc::close(duplicate) };
        return Err(error).context("enumerate pinned backup directory");
    }
    let stream = BackupDirectoryStream(stream);
    let mut names = Vec::new();
    loop {
        #[cfg(target_os = "linux")]
        // SAFETY: libc exposes the current thread's writable errno slot.
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(target_os = "macos")]
        // SAFETY: libc exposes the current thread's writable errno slot.
        unsafe {
            *libc::__error() = 0;
        }
        // SAFETY: `stream` owns a live directory stream used only by this loop.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            #[cfg(target_os = "linux")]
            // SAFETY: libc exposes the current thread's errno slot for reading.
            let errno = unsafe { *libc::__errno_location() };
            #[cfg(target_os = "macos")]
            // SAFETY: libc exposes the current thread's errno slot for reading.
            let errno = unsafe { *libc::__error() };
            if errno != 0 {
                return Err(std::io::Error::from_raw_os_error(errno))
                    .context("read pinned backup directory entry");
            }
            break;
        }
        // SAFETY: readdir returned a record with a NUL-terminated d_name, copied before next call.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        names.push(CString::new(name.to_bytes()).context("backup entry name contains NUL")?);
        if names.len() > MAX_BACKUP_MANIFEST_FILES + MAX_BACKUP_MANIFEST_DIRECTORIES {
            bail!("backup directory exceeds the bounded entry limit")
        }
    }
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

#[cfg(unix)]
pub(crate) fn metadata_at(parent: &fs::File, name: &CStr) -> Result<libc::stat> {
    // SAFETY: the parent is pinned, name is NUL terminated, and metadata is writable storage.
    let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid and AT_SYMLINK_NOFOLLOW classifies a link without traversing it.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut metadata,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("inspect pinned backup entry");
    }
    Ok(metadata)
}

#[cfg(unix)]
pub(crate) fn open_source_child_directory(parent: &fs::File, name: &CStr) -> Result<fs::File> {
    // SAFETY: parent is pinned and name is NUL terminated; O_NOFOLLOW prevents a raced symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("open backup child directory without following symlinks");
    }
    // SAFETY: openat returned a fresh descriptor with one owner.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn open_source_child_file(parent: &fs::File, name: &CStr) -> Result<fs::File> {
    // SAFETY: parent is pinned and name is NUL terminated; O_NOFOLLOW blocks a raced symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("open backup file relative to its pinned parent");
    }
    // SAFETY: openat returned a fresh descriptor with one owner.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn ensure_private_backup_directory(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("backup staging destination must be a real directory")
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(path)
        }
        Err(error) => Err(error).context("inspect backup staging destination"),
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn copy_open_directory_with_limits(
    source: &fs::File,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
    after_directory_open: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<u64> {
    after_directory_open(relative)?;
    ensure_private_backup_directory(destination)?;
    let mut files = 0_u64;
    for name in backup_directory_names(source)? {
        if exclude_root_manifest
            && relative.as_os_str().is_empty()
            && name.as_bytes() == BACKUP_MANIFEST.as_bytes()
        {
            continue;
        }
        let metadata = metadata_at(source, &name)?;
        let entry_name =
            std::str::from_utf8(name.to_bytes()).context("backup path is not valid UTF-8")?;
        let child_relative = relative.join(entry_name);
        let destination_path = destination.join(entry_name);
        if metadata.st_mode & libc::S_IFMT == libc::S_IFLNK {
            bail!("backup refuses symbolic links")
        }
        if metadata.st_mode & libc::S_IFMT == libc::S_IFDIR {
            if depth >= max_depth {
                bail!("backup tree exceeds the maximum directory depth of {max_depth}")
            }
            *directory_count = (*directory_count)
                .checked_add(1)
                .context("backup directory count overflow")?;
            if *directory_count > max_directories {
                bail!("backup tree exceeds the maximum of {max_directories} directories")
            }
            let child_directory = open_source_child_directory(source, &name)?;
            files += copy_open_directory_with_limits(
                &child_directory,
                &destination_path,
                &child_relative,
                manifest,
                exclude_root_manifest,
                directory_count,
                depth + 1,
                max_directories,
                max_depth,
                after_directory_open,
            )?;
        } else if metadata.st_mode & libc::S_IFMT == libc::S_IFREG {
            let relative_text = manifest_path_string(&child_relative)?;
            if relative_text == BACKUP_MANIFEST {
                bail!("backup source contains a reserved HomeKhelper manifest filename")
            }
            if manifest.len() >= MAX_BACKUP_MANIFEST_FILES {
                bail!("backup source exceeds the {MAX_BACKUP_MANIFEST_FILES}-file limit")
            }
            let source_file = open_source_child_file(source, &name)?;
            if !source_file.metadata()?.is_file() {
                bail!("backup source changed to a non-regular file")
            }
            manifest.push(copy_open_regular_file(
                source_file,
                &destination_path,
                relative_text,
            )?);
            files += 1;
        } else {
            bail!("backup refuses non-regular filesystem entries")
        }
    }
    Ok(files)
}

#[cfg(not(unix))]
pub(crate) fn copy_tree_with_limits(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    directory_count: &mut usize,
    depth: usize,
    max_directories: usize,
    max_depth: usize,
) -> Result<u64> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("backup source must be a non-symlink directory")
    }
    match fs::symlink_metadata(destination) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("backup staging destination must be a real directory")
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(destination)?;
        }
        Err(error) => return Err(error).context("inspect backup staging directory"),
    }
    let mut files = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        if exclude_root_manifest
            && relative.as_os_str().is_empty()
            && entry.file_name() == BACKUP_MANIFEST
        {
            continue;
        }
        let metadata = fs::symlink_metadata(&source_path)?;
        if metadata.file_type().is_symlink() {
            bail!("backup refuses symbolic links")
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
            files += copy_tree_with_limits(
                &source_path,
                &destination_path,
                &relative.join(entry.file_name()),
                manifest,
                exclude_root_manifest,
                directory_count,
                depth + 1,
                max_directories,
                max_depth,
            )?;
        } else if metadata.is_file() {
            let relative_path = relative.join(entry.file_name());
            let relative_text = manifest_path_string(&relative_path)?;
            if relative_text == BACKUP_MANIFEST {
                bail!("backup source contains a reserved HomeKhelper manifest filename")
            }
            if manifest.len() >= MAX_BACKUP_MANIFEST_FILES {
                bail!("backup source exceeds the {MAX_BACKUP_MANIFEST_FILES}-file limit")
            }
            manifest.push(copy_regular_file(
                &source_path,
                &destination_path,
                relative_text,
            )?);
            files += 1;
        } else {
            bail!("backup refuses non-regular filesystem entries")
        }
    }
    Ok(files)
}

pub(crate) fn create_private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("create private backup staging directory {}", path.display()))
}

/// Copy and hash one file through an opened handle. On Unix, `O_NOFOLLOW` closes the race between
/// the caller's `symlink_metadata` check and opening the source. Comparing the opened file's
/// metadata before and after the read catches ordinary concurrent writes; this is a per-file
/// stability check, not a substitute for a filesystem-wide point-in-time snapshot.
#[cfg(any(not(unix), test))]
pub(crate) fn copy_regular_file(
    source: &Path,
    destination: &Path,
    relative: String,
) -> Result<BackupManifestFile> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let source_file = options
        .open(source)
        .with_context(|| format!("open backup source file {}", source.display()))?;
    copy_open_regular_file(source_file, destination, relative)
}

pub(crate) fn copy_open_regular_file(
    mut source_file: fs::File,
    destination: &Path,
    relative: String,
) -> Result<BackupManifestFile> {
    let before = source_file
        .metadata()
        .context("inspect opened backup source")?;
    if !before.is_file() {
        bail!("backup source changed to a non-regular file")
    }
    let mode = backup_file_mode(&before)?;

    let mut destination_options = fs::OpenOptions::new();
    destination_options.write(true).create_new(true);
    #[cfg(unix)]
    destination_options.mode(0o600);
    let mut destination_file = destination_options
        .open(destination)
        .with_context(|| format!("create staged backup file {}", destination.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = source_file
            .read(&mut buffer)
            .context("read backup source file")?;
        if read == 0 {
            break;
        }
        destination_file
            .write_all(&buffer[..read])
            .context("write staged backup file")?;
        hasher.update(&buffer[..read]);
        size = size
            .checked_add(read as u64)
            .context("backup file size overflow")?;
    }

    let after = source_file
        .metadata()
        .context("recheck opened backup source")?;
    if !source_metadata_stable(&before, &after)? {
        bail!("backup source file changed while it was being copied")
    }
    destination_file
        .sync_all()
        .context("synchronize staged backup file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(destination, fs::Permissions::from_mode(mode))
            .context("preserve backup file mode")?;
    }

    Ok(BackupManifestFile {
        path: relative,
        size,
        sha256: format!("{:x}", hasher.finalize()),
        mode: Some(mode),
    })
}

#[cfg(unix)]
pub(crate) fn backup_file_mode(metadata: &fs::Metadata) -> Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
pub(crate) fn backup_file_mode(_: &fs::Metadata) -> Result<u32> {
    Ok(0o600)
}

pub(crate) fn source_metadata_stable(before: &fs::Metadata, after: &fs::Metadata) -> Result<bool> {
    if before.len() != after.len() || before.modified()? != after.modified()? {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mode() == after.mode()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec())
    }
    #[cfg(not(unix))]
    Ok(true)
}
