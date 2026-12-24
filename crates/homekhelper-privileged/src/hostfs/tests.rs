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
