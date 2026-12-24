use super::*;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

fn plugin() -> (FilesPlugin, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-files-{}-{}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
    ));
    (FilesPlugin::new(&root), root)
}

#[tokio::test]
async fn rejects_path_traversal_and_absolute_paths() {
    let (plugin, root) = plugin();
    for path in ["../escape", "/etc/passwd", "nested/../../escape"] {
        assert!(
            plugin
                .invoke("write_text", serde_json::json!({"path":path,"content":"x"}))
                .await
                .is_err()
        );
    }
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn write_read_and_remove_stay_under_the_managed_root() {
    let (plugin, root) = plugin();
    plugin
        .invoke(
            "write_text",
            serde_json::json!({"path":"notes/hello.txt","content":"hello"}),
        )
        .await
        .unwrap();
    assert_eq!(
        plugin
            .invoke("read_text", serde_json::json!({"path":"notes/hello.txt"}))
            .await
            .unwrap()["content"],
        "hello"
    );
    plugin
        .invoke("remove", serde_json::json!({"path":"notes/hello.txt"}))
        .await
        .unwrap();
    assert!(!root.join("notes/hello.txt").exists());
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn binary_transfer_is_bounded_and_stays_under_managed_root() {
    let (plugin, root) = plugin();
    plugin
        .invoke(
            "write_binary",
            serde_json::json!({"path":"uploads/data.bin", "base64":"AAEC/w=="}),
        )
        .await
        .unwrap();
    assert_eq!(
        plugin
            .invoke(
                "read_binary",
                serde_json::json!({"path":"uploads/data.bin"})
            )
            .await
            .unwrap()["base64"],
        "AAEC/w=="
    );
    let chunk = plugin
        .invoke(
            "read_chunk",
            serde_json::json!({"path":"uploads/data.bin","offset":2,"limit":2}),
        )
        .await
        .unwrap();
    assert_eq!(chunk["base64"], "Av8=");
    assert_eq!(chunk["size"], 4);
    assert_eq!(chunk["next_offset"], 4);
    assert!(
        plugin
            .invoke(
                "read_chunk",
                serde_json::json!({"path":"uploads/data.bin","offset":5,"limit":2}),
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke(
                "write_binary",
                serde_json::json!({"path":"../outside.bin", "base64":"AA=="}),
            )
            .await
            .is_err()
    );
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn rejects_unknown_operations_and_missing_content() {
    let (plugin, root) = plugin();
    assert!(
        plugin
            .invoke("unknown", serde_json::json!({}))
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke("write_text", serde_json::json!({"path":"a"}))
            .await
            .is_err()
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn authorization_resource_cannot_escape_the_managed_root() {
    assert_eq!(FilesPlugin::resource_path("").unwrap(), "file:/");
    assert!(FilesPlugin::resource_path("notes/./hello.txt").is_err());
    assert!(FilesPlugin::resource_path("notes//hello.txt").is_err());
    assert!(FilesPlugin::resource_path("../outside").is_err());
    assert!(FilesPlugin::resource_path("/etc/passwd").is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn managed_paths_refuse_internal_symlink_aliases() {
    use std::os::unix::fs::symlink;
    let (plugin, root) = plugin();
    fs::create_dir_all(root.join("private")).unwrap();
    fs::write(root.join("private/secret.txt"), b"secret").unwrap();
    symlink(root.join("private"), root.join("shortcut")).unwrap();

    assert!(
        plugin
            .invoke(
                "read_text",
                serde_json::json!({"path":"shortcut/secret.txt"})
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke(
                "write_text",
                serde_json::json!({"path":"shortcut/other.txt","content":"x"})
            )
            .await
            .is_err()
    );
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[tokio::test]
async fn directory_listing_does_not_follow_symlinks_or_list_special_files() {
    use std::os::unix::fs::symlink;

    let (plugin, root) = plugin();
    let external = root.with_extension("outside");
    fs::create_dir_all(&root).unwrap();
    fs::write(&external, vec![b'x'; 4096]).unwrap();
    symlink(&external, root.join("outside-link")).unwrap();
    fs::write(root.join("visible.txt"), b"visible").unwrap();

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::{ffi::OsStrExt, fs::FileTypeExt};
        let fifo = root.join("outside-fifo");
        let fifo_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo_path` is a valid NUL-terminated path and mkfifo does not retain it.
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
        assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
    }

    let entries = plugin
        .invoke("list", serde_json::json!({"path":""}))
        .await
        .unwrap();
    let entries = entries.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "visible.txt");
    assert_eq!(entries[0]["bytes"], 7);

    fs::remove_file(external).unwrap();
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn rename_stays_managed_and_never_overwrites_an_existing_file() {
    let (plugin, root) = plugin();
    plugin
        .invoke(
            "write_text",
            serde_json::json!({"path":"notes/first.txt","content":"first"}),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "rename",
            serde_json::json!({"path":"notes/first.txt","destination":"notes/second.txt"}),
        )
        .await
        .unwrap();
    assert_eq!(
        plugin
            .invoke("read_text", serde_json::json!({"path":"notes/second.txt"}))
            .await
            .unwrap()["content"],
        "first"
    );
    plugin
        .invoke(
            "write_text",
            serde_json::json!({"path":"notes/existing.txt","content":"existing"}),
        )
        .await
        .unwrap();
    assert!(
        plugin
            .invoke(
                "rename",
                serde_json::json!({"path":"notes/second.txt","destination":"notes/existing.txt"}),
            )
            .await
            .is_err()
    );
    assert!(
        rename_no_replace(
            &root.join("notes/second.txt"),
            &root.join("notes/existing.txt")
        )
        .is_err()
    );
    assert_eq!(fs::read(root.join("notes/second.txt")).unwrap(), b"first");
    assert_eq!(
        fs::read(root.join("notes/existing.txt")).unwrap(),
        b"existing"
    );
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn rename_requires_write_authority_for_its_destination() {
    let (plugin, root) = plugin();
    fs::create_dir_all(root.join("private")).unwrap();
    fs::write(root.join("private/existing.txt"), b"existing destination").unwrap();

    for destination in ["private/new.txt", "private/existing.txt"] {
        let requirements = plugin
            .authorization_requirements(
                "rename",
                &serde_json::json!({"path":"public/report.txt","destination":destination}),
            )
            .await
            .unwrap();

        assert_eq!(requirements.len(), 1);
        assert_eq!(requirements[0].resource, format!("file:/{destination}"));
        assert_eq!(requirements[0].action, "files.write");
    }
    assert!(
        plugin
            .authorization_requirements("rename", &serde_json::json!({"path":"public/report.txt"}))
            .await
            .is_err()
    );
    assert!(plugin
        .authorization_requirements(
            "rename",
            &serde_json::json!({"path":"public/report.txt","destination":"../private/report.txt"}),
        )
        .await
        .is_err());

    let _ = fs::remove_dir_all(root);
}
