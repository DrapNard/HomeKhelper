//! Portable, descriptor-based Unix host filesystem operations. Every path component is opened
//! with O_NOFOLLOW. ACL resource paths therefore cannot redirect through symlinks, and replacing
//! a parent path after traversal cannot redirect a write away from the pinned directory.
use crate::{
    HostFilesystemEntry, HostFilesystemEntryKind, MAX_HOST_DIRECTORY_ENTRIES,
    MAX_HOST_TEXT_WRITE_BYTES,
};
use anyhow::{Context, Result, bail};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path},
};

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

fn write_at(parent: &File, name: &CStr, content: &str) -> Result<usize> {
    // SAFETY: parent is a pinned directory; name is NUL terminated. Opening never follows
    // symlinks and deliberately omits O_TRUNC until regular-file and hardlink checks succeed.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the new descriptor has exactly one owner from here onward.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    use std::os::unix::fs::MetadataExt;
    if !metadata.is_file() || metadata.nlink() != 1 {
        bail!("host writes require a regular file with exactly one link")
    }
    file.set_len(0)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(content.len())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};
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
