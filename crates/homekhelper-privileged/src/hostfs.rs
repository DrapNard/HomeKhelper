//! Portable, descriptor-based Unix host filesystem operations. Every path component is opened
//! with O_NOFOLLOW. ACL resource paths therefore cannot redirect through symlinks, and replacing
//! a parent path after traversal cannot redirect a write away from the pinned directory.
use crate::{
    HostFilesystemArchiveRequest, HostFilesystemEntry, HostFilesystemEntryKind,
    MAX_HOST_ARCHIVE_BYTES, MAX_HOST_ARCHIVE_ENTRIES, MAX_HOST_DIRECTORY_ENTRIES,
    MAX_HOST_TEXT_READ_BYTES, MAX_HOST_TEXT_WRITE_BYTES,
};
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

fn open_directory(path: &Path) -> Result<File> {
    crate::validate_host_directory_path(path)?;
    // SAFETY: the NUL-terminated constant names the filesystem root; flags require a directory
    // and prohibit following a symlink. A successful descriptor is immediately owned by File.
    let fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fd is newly allocated by open and has not been given to any other owner.
    let mut directory = unsafe { File::from_raw_fd(fd) };
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        let name = CString::new(name.as_bytes()).context("host directory contains a NUL byte")?;
        // SAFETY: directory owns a valid open directory descriptor and name is NUL terminated.
        // Each next component is opened relative to that descriptor and cannot follow links.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: openat returned a new descriptor; assigning drops only the old directory FD.
        directory = unsafe { File::from_raw_fd(fd) };
        reject_pseudofilesystem(&directory)?;
    }
    Ok(directory)
}

fn reject_pseudofilesystem(directory: &File) -> Result<()> {
    // SAFETY: all-zero statfs is valid writable storage; fstatfs fills it from our owned FD.
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor remains open and info points to correctly sized writable storage.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), &mut info) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    #[cfg(target_os = "linux")]
    if matches!(info.f_type as u64, 0x9fa0 | 0x62656572 | 0x1cd1) {
        // Kernel-defined procfs, sysfs and devpts magic values, including bind-mount aliases.
        bail!("kernel pseudo-filesystems are outside host filesystem access")
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: macOS statfs f_fstypename is a kernel-provided NUL-terminated fixed array.
        let kind = unsafe { CStr::from_ptr(info.f_fstypename.as_ptr()) };
        if kind.to_bytes() == b"devfs" {
            bail!("device filesystems are outside host filesystem access")
        }
    }
    Ok(())
}

struct DirectoryStream(*mut libc::DIR);
impl Drop for DirectoryStream {
    fn drop(&mut self) {
        // SAFETY: this stream was created by fdopendir, has one owner, and is closed once.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn errno_pointer() -> *mut libc::c_int {
    #[cfg(target_os = "linux")]
    // SAFETY: libc returns the errno slot for the current thread.
    return unsafe { libc::__errno_location() };
    #[cfg(target_os = "macos")]
    // SAFETY: libc returns the errno slot for the current thread.
    return unsafe { libc::__error() };
}

pub fn list(path: &Path) -> Result<Vec<HostFilesystemEntry>> {
    let directory = open_directory(path)?;
    // SAFETY: directory is a live FD. F_DUPFD_CLOEXEC creates a distinct descriptor owned below.
    let copied = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if copied < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: copied is an open directory FD. fdopendir takes ownership only when it succeeds.
    let stream = unsafe { libc::fdopendir(copied) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so copied still has no other owner.
        unsafe {
            libc::close(copied);
        }
        return Err(error.into());
    }
    let stream = DirectoryStream(stream);
    let mut entries = Vec::new();
    while entries.len() < MAX_HOST_DIRECTORY_ENTRIES {
        // SAFETY: errno_pointer returns writable thread-local storage; readdir receives our
        // owned live stream. The returned entry is copied before the next readdir call.
        unsafe {
            *errno_pointer() = 0;
        }
        // SAFETY: `stream.0` is owned by `DirectoryStream` for this entire loop; no concurrent
        // call uses it, and the returned pointer is consumed before another `readdir` call.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error.into());
            }
            break;
        }
        // SAFETY: a successful readdir returns an entry containing a NUL-terminated d_name.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let name_text = name.to_str().context("host filename is not UTF-8")?;
        // SAFETY: stat is valid writable storage; fstatat uses a pinned parent FD and a copied
        // NUL-terminated name. AT_SYMLINK_NOFOLLOW inspects links without following targets.
        let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `directory` is a pinned live directory FD, `name` is NUL-terminated from
        // `readdir`, and `metadata` is valid writable storage for the duration of the call.
        if unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                &mut metadata,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            return Err(error.into());
        }
        let kind = match metadata.st_mode & libc::S_IFMT {
            libc::S_IFDIR => HostFilesystemEntryKind::Directory,
            libc::S_IFREG => HostFilesystemEntryKind::File,
            libc::S_IFLNK => HostFilesystemEntryKind::Symlink,
            _ => HostFilesystemEntryKind::Other,
        };
        entries.push(HostFilesystemEntry {
            name: name_text.into(),
            path: path.join(name_text),
            kind,
        });
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(entries)
}

fn open_write_target(parent: &File, name: &CStr) -> Result<Option<(File, std::fs::Metadata)>> {
    // SAFETY: parent is pinned and name is NUL terminated. O_NOFOLLOW rejects a final symlink;
    // O_NONBLOCK prevents a FIFO replacement from blocking before its type can be checked.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error.into());
    }
    // SAFETY: openat returned a new descriptor with exactly one owner.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() || metadata.nlink() != 1 {
        bail!("host writes require a regular file with exactly one link")
    }
    Ok(Some((file, metadata)))
}

fn ensure_target_unchanged(parent: &File, name: &CStr, original: &std::fs::Metadata) -> Result<()> {
    // SAFETY: parent is a pinned directory FD and name is a NUL-terminated basename. The
    // no-follow stat checks the directory entry itself immediately before atomic replacement.
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstatat fills the correctly sized output struct and never follows the final link.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut current,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    use std::os::unix::fs::MetadataExt;
    if current.st_mode & libc::S_IFMT != libc::S_IFREG
        || current.st_nlink != 1
        || current.st_dev as u64 != original.dev()
        || current.st_ino as u64 != original.ino()
        || current.st_uid != original.uid()
        || current.st_gid != original.gid()
        || current.st_mode as u32 != original.mode()
        || current.st_size as u64 != original.len()
    {
        bail!("host write target changed or became linked during the write")
    }
    Ok(())
}

fn unlink_staging_if_owned(parent: &File, name: &CStr, device: u64, inode: u64) {
    // SAFETY: `parent` pins the directory and `name` is this invocation's generated basename.
    // Check the inode before unlinking so a concurrent replacement of the temp name is untouched.
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstatat writes to valid storage and does not follow the final path component.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut current,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
        && current.st_dev as u64 == device
        && current.st_ino as u64 == inode
    {
        // SAFETY: the preceding no-follow stat verified the generated entry still names our
        // staging inode; unlinkat removes only that entry within the pinned directory.
        unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) };
    }
}

fn write_at_with(
    parent: &File,
    name: &CStr,
    content: &str,
    write_content: impl FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
) -> Result<usize> {
    use std::os::unix::fs::MetadataExt;

    let original = open_write_target(parent, name)?;
    let temp_name = CString::new(format!(
        ".homekhelper-host-write-{}.tmp",
        uuid::Uuid::new_v4()
    ))?;
    // Stage in the destination directory so publication stays on one filesystem. The unique
    // name and O_EXCL/O_NOFOLLOW avoid opening an attacker-created link at the temporary path.
    // SAFETY: parent is pinned, temp_name is generated and NUL-terminated, and creation is
    // exclusive; mode 0600 prevents readers from observing staged text before publication.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            temp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a new staging descriptor with exactly one owner.
    let mut staged = unsafe { File::from_raw_fd(fd) };
    let mut staged_identity = None;
    let result = (|| {
        let staged_metadata = staged.metadata()?;
        let staged_device = staged_metadata.dev();
        let staged_inode = staged_metadata.ino();
        staged_identity = Some((staged_device, staged_inode));
        if let Some((_, metadata)) = &original {
            let staged_before = staged.metadata()?;
            if staged_before.uid() != metadata.uid() || staged_before.gid() != metadata.gid() {
                // SAFETY: staged is an owned writable regular-file descriptor and IDs are copied
                // from the already verified original target.
                if unsafe { libc::fchown(staged.as_raw_fd(), metadata.uid(), metadata.gid()) } != 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
        }
        write_content(&mut staged, content.as_bytes())?;
        if let Some((_, metadata)) = &original {
            // Apply mode after writing because writes can clear set-ID bits. Ownership is set
            // before writing because chown can also clear those bits.
            // SAFETY: staged is our writable file descriptor and the mode came from a regular file.
            if unsafe { libc::fchmod(staged.as_raw_fd(), metadata.mode() as libc::mode_t & 0o7777) }
                != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        // Persist both staged content and the preserved ownership/mode before publishing it.
        staged.sync_all()?;
        let staged_now = staged.metadata()?;
        if staged_now.dev() != staged_device || staged_now.ino() != staged_inode {
            bail!("host write staging file changed before publication")
        }
        // Confirm that the generated directory entry still names our open staging inode.
        // SAFETY: parent and temp_name are valid for a no-follow fstatat lookup.
        let mut temp_entry: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstatat writes the entry metadata to valid storage without following links.
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                temp_name.as_ptr(),
                &mut temp_entry,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || temp_entry.st_dev as u64 != staged_device
            || temp_entry.st_ino as u64 != staged_inode
            || temp_entry.st_mode & libc::S_IFMT != libc::S_IFREG
            || temp_entry.st_nlink != 1
        {
            bail!("host write staging entry changed before publication")
        }

        if let Some((_, original_metadata)) = &original {
            ensure_target_unchanged(parent, name, original_metadata)?;
            // SAFETY: both names are basenames in the same pinned directory. renameat atomically
            // swaps the fully written staging inode into place without following either name.
            if unsafe {
                libc::renameat(
                    parent.as_raw_fd(),
                    temp_name.as_ptr(),
                    parent.as_raw_fd(),
                    name.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        } else {
            // linkat is an atomic no-replace publication for a new file. If another entry
            // appeared while staging, including a symlink or hardlink, it remains untouched.
            // SAFETY: both names are validated/generated basenames in the same pinned directory.
            if unsafe {
                libc::linkat(
                    parent.as_raw_fd(),
                    temp_name.as_ptr(),
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    0,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: the generated staging basename is relative to the pinned parent directory.
            if unsafe { libc::unlinkat(parent.as_raw_fd(), temp_name.as_ptr(), 0) } != 0 {
                // The new destination is our staged inode and no prior target existed. Roll back
                // only if the path still identifies that inode; leave any concurrent replacement.
                let error = std::io::Error::last_os_error();
                unlink_staging_if_owned(parent, name, staged_device, staged_inode);
                return Err(error.into());
            }
        }
        parent.sync_all()?;
        Ok(content.len())
    })();
    if result.is_err()
        && let Some((staged_device, staged_inode)) = staged_identity
    {
        unlink_staging_if_owned(parent, &temp_name, staged_device, staged_inode);
    }
    result
}

fn write_at(parent: &File, name: &CStr, content: &str) -> Result<usize> {
    write_at_with(parent, name, content, |file, bytes| file.write_all(bytes))
}

/// Read a single bounded UTF-8 regular file through a pinned parent directory descriptor.
/// Neither parent components nor the final path component may be symlinks.
pub fn read_text(path: &Path) -> Result<String> {
    crate::validate_host_file_path(path)?;
    let parent = open_directory(path.parent().context("host file has no parent directory")?)?;
    let name = CString::new(
        path.file_name()
            .context("host file has no name")?
            .as_bytes(),
    )
    .context("host filename contains a NUL byte")?;
    // O_NONBLOCK prevents a hostile FIFO replacement from hanging the privileged helper. The
    // opened descriptor is then checked with fstat before any content is read.
    // SAFETY: parent is a pinned directory descriptor and name is NUL terminated. O_NOFOLLOW
    // rejects a symlink in the final component; ownership transfers to File on success.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a newly allocated descriptor with one owner.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("host text reads require a regular file")
    }
    if metadata.len() > MAX_HOST_TEXT_READ_BYTES as u64 {
        bail!("host text file exceeds its read limit")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((MAX_HOST_TEXT_READ_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_HOST_TEXT_READ_BYTES {
        bail!("host text file exceeds its read limit")
    }
    String::from_utf8(bytes).context("host text file is not valid UTF-8")
}

pub fn write_text(path: &Path, content: &str) -> Result<usize> {
    crate::validate_host_file_path(path)?;
    if content.len() > MAX_HOST_TEXT_WRITE_BYTES {
        bail!("host text content exceeds its limit")
    }
    let parent = open_directory(path.parent().context("host file has no parent directory")?)?;
    let name = CString::new(
        path.file_name()
            .context("host file has no name")?
            .as_bytes(),
    )
    .context("host filename contains a NUL byte")?;
    write_at(&parent, &name, content)
}

enum ArchiveEntry {
    Directory(String),
    File {
        name: String,
        file: File,
        size: u64,
        device: u64,
        inode: u64,
        modified: i64,
        changed: i64,
    },
}

fn duplicate_names(directory: &File) -> Result<Vec<CString>> {
    // SAFETY: duplicating an owned live directory FD returns a new descriptor for fdopendir.
    let copied = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if copied < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fdopendir takes ownership on success; on failure the copied FD remains ours.
    let stream = unsafe { libc::fdopendir(copied) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed and therefore did not consume `copied`.
        unsafe { libc::close(copied) };
        return Err(error.into());
    }
    let stream = DirectoryStream(stream);
    let mut names = Vec::new();
    loop {
        // SAFETY: errno is thread local and readdir consumes the owned live stream.
        unsafe { *errno_pointer() = 0 };
        // SAFETY: the stream is alive and exclusively used by this loop.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error.into());
            }
            break;
        }
        // SAFETY: readdir returned an entry with a NUL-terminated d_name.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        names.push(CString::new(name.to_bytes())?);
        if names.len() > MAX_HOST_ARCHIVE_ENTRIES {
            bail!("host archive exceeds its entry limit")
        }
    }
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    Ok(names)
}

fn open_child_directory(parent: &File, name: &CStr) -> Result<File> {
    // SAFETY: the name is NUL-terminated, parent is a live pinned directory, and O_NOFOLLOW
    // prevents an attacker from redirecting traversal through a symlink.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat produced a new uniquely owned descriptor.
    let directory = unsafe { File::from_raw_fd(fd) };
    reject_pseudofilesystem(&directory)?;
    Ok(directory)
}

fn collect_directory(
    directory: &File,
    archive_prefix: &str,
    entries: &mut Vec<ArchiveEntry>,
    names: &mut BTreeSet<String>,
    total_size: &mut u64,
) -> Result<()> {
    for name in duplicate_names(directory)? {
        // Archive paths are UTF-8; reject other host names rather than lossy aliasing them.
        let name_text = std::str::from_utf8(name.as_bytes())?;
        validate_zip_component(name_text)?;
        let archive_name = format!("{archive_prefix}/{name_text}");
        // SAFETY: directory is pinned and name is a copied NUL-terminated entry name. lstat-style
        // inspection prevents following links before opening the entry itself.
        let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: both descriptor and output metadata are valid for this call.
        if unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                &mut metadata,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        match metadata.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                if entries.len() >= MAX_HOST_ARCHIVE_ENTRIES {
                    bail!("host archive exceeds its entry limit")
                }
                register_archive_name(names, format!("{archive_name}/"))?;
                entries.push(ArchiveEntry::Directory(format!("{archive_name}/")));
                let child = open_child_directory(directory, &name)?;
                collect_directory(&child, &archive_name, entries, names, total_size)?;
            }
            libc::S_IFREG => {
                if entries.len() >= MAX_HOST_ARCHIVE_ENTRIES {
                    bail!("host archive exceeds its entry limit")
                }
                // SAFETY: this open is relative to a pinned directory and refuses symlinks and
                // special device behavior. The resulting descriptor pins the exact file inode.
                let fd = unsafe {
                    libc::openat(
                        directory.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                // SAFETY: openat returned a new descriptor with unique ownership.
                let file = unsafe { File::from_raw_fd(fd) };
                let file_metadata = file.metadata()?;
                use std::os::unix::fs::MetadataExt;
                if !file_metadata.is_file() || file_metadata.nlink() != 1 {
                    bail!("host archives require regular files with exactly one link")
                }
                *total_size = total_size
                    .checked_add(file_metadata.len())
                    .context("host archive size overflow")?;
                if *total_size > MAX_HOST_ARCHIVE_BYTES {
                    bail!("host archive input exceeds its byte limit")
                }
                register_archive_name(names, archive_name.clone())?;
                entries.push(ArchiveEntry::File {
                    name: archive_name,
                    file,
                    size: file_metadata.len(),
                    device: file_metadata.dev(),
                    inode: file_metadata.ino(),
                    modified: file_metadata.mtime(),
                    changed: file_metadata.ctime(),
                });
            }
            _ => bail!("host archives refuse symbolic links and special files"),
        }
    }
    Ok(())
}

fn collect_input(
    root: &File,
    relative: &Path,
    entries: &mut Vec<ArchiveEntry>,
    names: &mut BTreeSet<String>,
    total_size: &mut u64,
) -> Result<()> {
    let components = relative
        .components()
        .map(|component| match component {
            Component::Normal(name) => CString::new(name.as_bytes()).map_err(anyhow::Error::from),
            _ => bail!("host archive path component is invalid"),
        })
        .collect::<Result<Vec<_>>>()?;
    let (name, parents) = components
        .split_last()
        .context("host archive input path is empty")?;
    let mut parent = root.try_clone()?;
    for component in parents {
        parent = open_child_directory(&parent, component)?;
    }
    // SAFETY: parent FD pins the traversal and name is a safe, NUL-terminated child component.
    let mut metadata: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid parent FD and output metadata, no symlink following.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut metadata,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    let archive_components = relative
        .components()
        .map(|component| match component {
            Component::Normal(part) => {
                let name = part.to_str().context("host archive name is not UTF-8")?;
                validate_zip_component(name)?;
                Ok(name)
            }
            _ => bail!("host archive path component is invalid"),
        })
        .collect::<Result<Vec<_>>>()?;
    let archive_name = archive_components.join("/");
    match metadata.st_mode & libc::S_IFMT {
        libc::S_IFDIR => {
            if entries.len() >= MAX_HOST_ARCHIVE_ENTRIES {
                bail!("host archive exceeds its entry limit")
            }
            register_archive_name(names, format!("{archive_name}/"))?;
            entries.push(ArchiveEntry::Directory(format!("{archive_name}/")));
            let directory = open_child_directory(&parent, name)?;
            collect_directory(&directory, &archive_name, entries, names, total_size)
        }
        libc::S_IFREG => {
            // SAFETY: `parent` is an owned directory FD and `name` is one validated child
            // component. `O_NOFOLLOW` refuses a final symlink, and the returned FD is checked
            // with `fstat` before it is read.
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: `fd` is the newly opened descriptor above and ownership is transferred
            // exactly once to `File`.
            let file = unsafe { File::from_raw_fd(fd) };
            let file_metadata = file.metadata()?;
            use std::os::unix::fs::MetadataExt;
            if !file_metadata.is_file() || file_metadata.nlink() != 1 {
                bail!("host archives require regular files with exactly one link")
            }
            *total_size = total_size
                .checked_add(file_metadata.len())
                .context("host archive size overflow")?;
            if *total_size > MAX_HOST_ARCHIVE_BYTES {
                bail!("host archive input exceeds its byte limit")
            }
            if entries.len() >= MAX_HOST_ARCHIVE_ENTRIES {
                bail!("host archive exceeds its entry limit")
            }
            register_archive_name(names, archive_name.clone())?;
            entries.push(ArchiveEntry::File {
                name: archive_name,
                file,
                size: file_metadata.len(),
                device: file_metadata.dev(),
                inode: file_metadata.ino(),
                modified: file_metadata.mtime(),
                changed: file_metadata.ctime(),
            });
            Ok(())
        }
        _ => bail!("host archives refuse symbolic links and special files"),
    }
}

fn validate_zip_component(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\\')
        || name.contains(':')
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.chars().any(char::is_control)
    {
        bail!("host filename cannot be represented safely in a portable ZIP path")
    }
    Ok(())
}

fn register_archive_name(names: &mut BTreeSet<String>, name: String) -> Result<()> {
    if !names.insert(name) {
        bail!("host archive inputs overlap and produce duplicate ZIP paths")
    }
    Ok(())
}

fn destination_parent(root: &File, path: &Path) -> Result<(File, CString)> {
    let components = path
        .components()
        .map(|component| match component {
            Component::Normal(name) => CString::new(name.as_bytes()).map_err(anyhow::Error::from),
            _ => bail!("host archive destination component is invalid"),
        })
        .collect::<Result<Vec<_>>>()?;
    let (name, parents) = components
        .split_last()
        .context("host archive destination is empty")?;
    let mut parent = root.try_clone()?;
    for component in parents {
        parent = open_child_directory(&parent, component)?;
    }
    Ok((parent, name.clone()))
}

pub fn create_archive(request: &HostFilesystemArchiveRequest) -> Result<(usize, u64)> {
    request.validate()?;
    let root = open_directory(&request.root)?;
    let (parent, destination) = destination_parent(&root, &request.destination)?;
    // Refuse an existing destination before potentially expensive source traversal. The final
    // linkat remains the authoritative atomic no-replace check against races.
    // SAFETY: `libc::stat` is a C output struct whose fields are initialized by `fstatat`.
    let mut existing: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `parent` remains open, `destination` is a validated NUL-free basename, and
    // `existing` points to writable storage for the C stat result.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            destination.as_ptr(),
            &mut existing,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        bail!("host archive destination already exists")
    }
    let error = std::io::Error::last_os_error();
    if error.kind() != std::io::ErrorKind::NotFound {
        return Err(error.into());
    }
    let mut entries = Vec::new();
    let mut names = BTreeSet::new();
    let mut total_size = 0u64;
    for input in &request.entries {
        collect_input(&root, input, &mut entries, &mut names, &mut total_size)?;
        if entries.len() > MAX_HOST_ARCHIVE_ENTRIES {
            bail!("host archive exceeds its entry limit")
        }
    }
    if entries.is_empty() {
        bail!("host archive has no entries")
    }
    let temp_name = CString::new(format!(".homekhelper-archive-{}.tmp", uuid::Uuid::new_v4()))?;
    // Stage only after pinning all archive inputs, so a destination nested in an archived source
    // directory cannot become part of its own archive.
    // SAFETY: `parent` is a live directory FD, `temp_name` is generated and NUL-free, and
    // `O_EXCL | O_NOFOLLOW` prevents replacing or following an existing entry.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            temp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `fd` is the newly created staging file descriptor and is transferred once.
    let staged = unsafe { File::from_raw_fd(fd) };
    let mut published = false;
    let result = (|| {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let mut archive = ZipWriter::new(staged);
        let mut bytes_written = 0u64;
        for entry in entries.iter_mut() {
            match entry {
                ArchiveEntry::Directory(name) => archive.add_directory(name.as_str(), options)?,
                ArchiveEntry::File {
                    name,
                    file,
                    size,
                    device,
                    inode,
                    modified,
                    changed,
                } => {
                    archive.start_file(name.as_str(), options)?;
                    let count = std::io::copy(&mut file.take(*size + 1), &mut archive)?;
                    if count != *size {
                        bail!("host archive source changed size while being read")
                    }
                    bytes_written = bytes_written
                        .checked_add(count)
                        .context("host archive size overflow")?;
                    use std::os::unix::fs::MetadataExt;
                    let after = file.metadata()?;
                    if after.dev() != *device
                        || after.ino() != *inode
                        || after.len() != *size
                        || after.mtime() != *modified
                        || after.ctime() != *changed
                    {
                        bail!("host archive source changed while being read")
                    }
                }
            }
        }
        let file = archive.finish()?;
        file.sync_all()?;
        // linkat is an atomic no-replace publication within one filesystem. It fails if the
        // destination exists, so archive creation never overwrites a file or follows a link.
        // SAFETY: both FDs refer to the pinned destination directory and both names are
        // validated NUL-free basenames. `linkat` creates a link and does not follow either name.
        if unsafe {
            libc::linkat(
                parent.as_raw_fd(),
                temp_name.as_ptr(),
                parent.as_raw_fd(),
                destination.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        published = true;
        // SAFETY: the staging name was generated by this invocation in the pinned parent.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), temp_name.as_ptr(), 0) } != 0 {
            // SAFETY: `destination` is the name this invocation just published in the pinned
            // parent; unlinking it rolls back only this archive after staging cleanup failed.
            unsafe { libc::unlinkat(parent.as_raw_fd(), destination.as_ptr(), 0) };
            published = false;
            bail!("archive staging cleanup failed; published archive was rolled back")
        }
        parent.sync_all()?;
        Ok((entries.len(), bytes_written))
    })();
    if result.is_err() {
        // SAFETY: parent FD and temp name are pinned/owned; unlinking this generated name cannot
        // affect any path outside the destination directory.
        unsafe { libc::unlinkat(parent.as_raw_fd(), temp_name.as_ptr(), 0) };
        if published {
            // SAFETY: `published` is set only after this invocation linked `destination` into
            // the pinned parent, so cleanup removes only the archive created by this call.
            unsafe { libc::unlinkat(parent.as_raw_fd(), destination.as_ptr(), 0) };
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt, symlink},
        path::PathBuf,
    };
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("homekhelper-hostfs-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn writes_and_lists_only_real_paths() {
        let fixture = Fixture::new();
        write_text(&fixture.0.join("file"), "hello").unwrap();
        assert_eq!(fs::read_to_string(fixture.0.join("file")).unwrap(), "hello");
        assert_eq!(
            list(&fixture.0).unwrap()[0].kind,
            HostFilesystemEntryKind::File
        );
        assert!(write_text(&fixture.0.join("../outside"), "bad").is_err());
        for path in [
            "/dev",
            "/proc",
            "/sys",
            "/run",
            "/var/run",
            "/private/var/run",
            "/System/Volumes/Data/private/var/run",
        ] {
            assert!(list(Path::new(path)).is_err());
            assert!(write_text(&Path::new(path).join("item"), "bad").is_err());
        }
    }
    #[test]
    fn failed_partial_staging_write_preserves_existing_file_and_success_keeps_metadata() {
        let fixture = Fixture::new();
        let target = fixture.0.join("important.txt");
        fs::write(&target, "original contents must survive").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fs::metadata(&target).unwrap();
        let parent = open_directory(&fixture.0).unwrap();

        let failed = write_at_with(
            &parent,
            c"important.txt",
            "replacement contents",
            |staged, bytes| {
                staged.write_all(&bytes[..4])?;
                Err(std::io::Error::other(
                    "injected failure after partial staging write",
                ))
            },
        );
        assert!(failed.is_err());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "original contents must survive"
        );
        assert_eq!(fs::metadata(&target).unwrap().ino(), before.ino());
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            before.mode() & 0o7777
        );
        assert_eq!(fs::metadata(&target).unwrap().uid(), before.uid());
        assert_eq!(fs::metadata(&target).unwrap().gid(), before.gid());
        assert_eq!(
            fs::read_dir(&fixture.0).unwrap().count(),
            1,
            "failed staging file was removed"
        );

        write_text(&target, "complete replacement").unwrap();
        let after = fs::metadata(&target).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "complete replacement");
        assert_eq!(after.permissions().mode() & 0o7777, before.mode() & 0o7777);
        assert_eq!(after.uid(), before.uid());
        assert_eq!(after.gid(), before.gid());
        assert_eq!(after.nlink(), 1);
    }
    #[test]
    fn reads_only_bounded_utf8_regular_files_without_following_symlinks() {
        let fixture = Fixture::new();
        let text = fixture.0.join("note.txt");
        fs::write(&text, "héllo\n").unwrap();
        assert_eq!(read_text(&text).unwrap(), "héllo\n");

        let link = fixture.0.join("link.txt");
        symlink(&text, &link).unwrap();
        assert!(read_text(&link).is_err());
        assert!(read_text(&fixture.0).is_err());
        assert!(read_text(&text.join("child")).is_err());

        let invalid_utf8 = fixture.0.join("invalid.txt");
        fs::write(&invalid_utf8, [0xff, 0xfe]).unwrap();
        assert!(read_text(&invalid_utf8).is_err());

        let too_large = fixture.0.join("large.txt");
        let file = fs::File::create(&too_large).unwrap();
        file.set_len((MAX_HOST_TEXT_READ_BYTES + 1) as u64).unwrap();
        assert!(read_text(&too_large).is_err());

        let fifo = fixture.0.join("pipe");
        let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is NUL terminated and points to a path within the temporary fixture.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(read_text(&fifo).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_data_alias_cannot_bypass_canonical_resource_rules() {
        assert!(list(Path::new("/System/Volumes/Data/Users")).is_err());
        assert!(write_text(Path::new("/System/Volumes/Data/private/tmp/denied"), "bad").is_err());
        let fixture = Fixture::new();
        assert!(fixture.0.starts_with("/private"));
        assert!(write_text(&fixture.0.join("allowed"), "canonical").is_ok());
    }
    #[test]
    fn rejects_final_and_parent_symlinks_and_hardlinks_without_truncation() {
        let fixture = Fixture::new();
        let target = fixture.0.join("target");
        fs::write(&target, "protected").unwrap();
        let link = fixture.0.join("link");
        symlink(&target, &link).unwrap();
        assert!(write_text(&link, "bad").is_err());
        let alias = fixture.0.join("alias");
        fs::hard_link(&target, &alias).unwrap();
        assert!(write_text(&alias, "bad").is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "protected");
        let directory = fixture.0.join("directory");
        fs::create_dir(&directory).unwrap();
        let directory_link = fixture.0.join("directory-link");
        symlink(&directory, &directory_link).unwrap();
        assert!(list(&directory_link).is_err());
        assert!(write_text(&directory_link.join("escape"), "bad").is_err());
        assert!(!directory.join("escape").exists());
    }
    #[test]
    fn creates_zip_from_pinned_regular_files_without_overwriting() {
        let fixture = Fixture::new();
        let source = fixture.0.join("docs");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("note.txt"), "archive content").unwrap();
        fs::write(fixture.0.join("top.txt"), "top").unwrap();
        let request = HostFilesystemArchiveRequest {
            root: fixture.0.clone(),
            entries: vec![PathBuf::from("docs"), PathBuf::from("top.txt")],
            destination: PathBuf::from("docs/bundle.zip"),
        };
        let (entries, bytes) = create_archive(&request).unwrap();
        assert_eq!(entries, 3);
        assert_eq!(bytes, 18);
        let archive_file = File::open(fixture.0.join("docs/bundle.zip")).unwrap();
        let mut archive = zip::ZipArchive::new(archive_file).unwrap();
        assert!(archive.by_name("docs/").unwrap().is_dir());
        let mut note = archive.by_name("docs/note.txt").unwrap();
        let mut contents = String::new();
        note.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "archive content");
        drop(note);
        assert!(archive.by_name("docs/bundle.zip").is_err());
        assert!(archive.by_name("../escape").is_err());
        assert!(
            create_archive(&request).is_err(),
            "existing destination must be preserved"
        );
        assert!(fixture.0.join("docs/bundle.zip").is_file());
        assert!(fs::read_dir(fixture.0.join("docs")).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
    }

    #[test]
    fn archive_refuses_symlinks_and_special_files_without_publishing() {
        let fixture = Fixture::new();
        let target = fixture.0.join("target.txt");
        fs::write(&target, "safe").unwrap();
        symlink(&target, fixture.0.join("link.txt")).unwrap();
        let request = HostFilesystemArchiveRequest {
            root: fixture.0.clone(),
            entries: vec![PathBuf::from("link.txt")],
            destination: PathBuf::from("bundle.zip"),
        };
        assert!(create_archive(&request).is_err());
        assert!(!fixture.0.join("bundle.zip").exists());
        assert!(fs::read_dir(&fixture.0).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
    }

    #[test]
    fn archive_rejects_overlapping_inputs_and_portable_path_aliases_before_staging() {
        let fixture = Fixture::new();
        let docs = fixture.0.join("docs");
        fs::create_dir(&docs).unwrap();
        fs::write(docs.join("note.txt"), "one").unwrap();
        let overlapping = HostFilesystemArchiveRequest {
            root: fixture.0.clone(),
            entries: vec![PathBuf::from("docs"), PathBuf::from("docs/note.txt")],
            destination: PathBuf::from("bundle.zip"),
        };
        assert!(create_archive(&overlapping).is_err());
        assert!(!fixture.0.join("bundle.zip").exists());
        assert!(
            HostFilesystemArchiveRequest {
                root: fixture.0.clone(),
                entries: vec![PathBuf::from(r"docs\note.txt")],
                destination: PathBuf::from("bundle.zip"),
            }
            .validate()
            .is_err()
        );
        assert!(fs::read_dir(&fixture.0).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
    }
    #[test]
    fn directory_replacement_cannot_redirect_a_pinned_write() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("parent");
        fs::create_dir(&parent).unwrap();
        let outside = fixture.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let pinned = open_directory(&parent).unwrap();
        let moved = fixture.0.join("moved");
        fs::rename(&parent, &moved).unwrap();
        symlink(&outside, &parent).unwrap();
        write_at(&pinned, c"file", "pinned").unwrap();
        assert_eq!(fs::read_to_string(moved.join("file")).unwrap(), "pinned");
        assert!(!outside.join("file").exists());
    }
    #[test]
    fn refuses_directory_targets_and_oversized_content() {
        let fixture = Fixture::new();
        let dir = fixture.0.join("dir");
        fs::create_dir(&dir).unwrap();
        assert!(write_text(&dir, "bad").is_err());
        assert!(
            write_text(
                &fixture.0.join("large"),
                &"x".repeat(MAX_HOST_TEXT_WRITE_BYTES + 1)
            )
            .is_err()
        );
        assert!(!fixture.0.join("large").exists());
    }
}
