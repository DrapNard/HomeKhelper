//! Opt-in integration coverage against a disposable Btrfs filesystem.
//!
//! This is skipped unless both environment variables are set.  The supplied
//! root is mutated, so CI and developers must provide a dedicated subvolume,
//! never a managed host path.

use homekhelper_snapshotfs::{BtrfsSnapshotFs, SnapshotFs};
use std::{env, fs, path::PathBuf, process::Command};

fn btrfs(arguments: &[&str]) {
    let output = Command::new("btrfs").args(arguments).output().unwrap();
    assert!(
        output.status.success(),
        "btrfs {:?} failed: {}",
        arguments,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn creates_restores_and_deletes_a_real_btrfs_subvolume_snapshot() {
    if env::var("HOMEKHELPER_RUN_BTRFS_INTEGRATION").as_deref() != Ok("1") {
        return;
    }
    let root = PathBuf::from(
        env::var("HOMEKHELPER_BTRFS_TEST_ROOT")
            .expect("set HOMEKHELPER_BTRFS_TEST_ROOT to a disposable Btrfs subvolume"),
    );
    let root = fs::canonicalize(root).expect("canonical disposable Btrfs root");
    let source = root.join("integration-source");
    assert!(
        !source.exists(),
        "the disposable Btrfs test root must not already contain integration-source"
    );

    btrfs(&["subvolume", "create", source.to_str().unwrap()]);
    fs::write(source.join("before-snapshot.txt"), "preserved data").unwrap();

    let backend = BtrfsSnapshotFs::new(&root, "snapshots").unwrap();
    backend.verify_managed_path(&source).await.unwrap();
    let snapshot = backend.create(&source, "before-update").await.unwrap();
    assert!(snapshot.readonly);
    assert_eq!(
        fs::read_to_string(snapshot.native_path.join("before-snapshot.txt")).unwrap(),
        "preserved data"
    );
    let property = Command::new("btrfs")
        .args([
            "property",
            "get",
            "-ts",
            snapshot.native_path.to_str().unwrap(),
            "ro",
        ])
        .output()
        .unwrap();
    assert!(property.status.success());
    assert!(String::from_utf8_lossy(&property.stdout).contains("ro=true"));

    fs::write(source.join("before-snapshot.txt"), "mutated data").unwrap();
    fs::write(source.join("after-snapshot.txt"), "must disappear").unwrap();
    backend.restore(&source, &snapshot).await.unwrap();
    assert_eq!(
        fs::read_to_string(source.join("before-snapshot.txt")).unwrap(),
        "preserved data"
    );
    assert!(!source.join("after-snapshot.txt").exists());

    backend.delete(&source, &snapshot).await.unwrap();
    assert!(!snapshot.native_path.exists());
    btrfs(&["subvolume", "delete", source.to_str().unwrap()]);
    fs::remove_dir(root.join("snapshots")).unwrap();
}
