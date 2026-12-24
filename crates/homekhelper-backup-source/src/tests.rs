use super::*;
use std::sync::{Arc, Mutex};

#[test]
fn operation_gate_rejects_overlap_and_reopens_after_drop() {
    let gate = BackupOperationGate::default();
    let lease = gate.enter().unwrap();
    assert!(gate.enter().is_err());
    drop(lease);
    assert!(gate.enter().is_ok());
}

struct MockSnapshotManager {
    calls: Mutex<Vec<String>>,
    release_result: bool,
    snapshot_path: PathBuf,
}

struct MockManagedTreeSnapshotManager {
    calls: Mutex<Vec<String>>,
    snapshot_path: PathBuf,
}

#[async_trait]
impl ManagedTreeSnapshotManager for MockManagedTreeSnapshotManager {
    async fn create(&self, root: ManagedTreeRoot) -> Result<BackupSnapshotLease> {
        self.calls.lock().unwrap().push(format!("create:{root:?}"));
        Ok(BackupSnapshotLease {
            lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
            read_only_path: self.snapshot_path.clone(),
        })
    }

    async fn release(&self, lease_id: &str) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("release:{lease_id}"));
        Ok(())
    }
}

#[async_trait]
impl AppVolumeSnapshotManager for MockSnapshotManager {
    async fn create(&self, source: &AppVolumeSource) -> Result<BackupSnapshotLease> {
        self.calls.lock().unwrap().push(format!(
            "create:{}/{}/{}",
            source.storage_root_id, source.app_id, source.volume_id
        ));
        Ok(BackupSnapshotLease {
            lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
            read_only_path: self.snapshot_path.clone(),
        })
    }

    async fn release(&self, lease_id: &str) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("release:{lease_id}"));
        if self.release_result {
            Ok(())
        } else {
            bail!("injected release failure")
        }
    }
}

fn test_snapshot_path() -> (PathBuf, PathBuf) {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-snapshot-source-{}-{unique}",
        std::process::id()
    ));
    let snapshot = root
        .join(".homekhelper-backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000");
    std::fs::create_dir_all(&snapshot).unwrap();
    (root, snapshot)
}

#[test]
fn parses_existing_and_managed_volume_sources_without_ambiguity() {
    assert_eq!(
        BackupSource::parse("documents/notes").unwrap(),
        BackupSource::Data {
            relative: PathBuf::from("documents/notes")
        }
    );
    assert_eq!(
        BackupSource::parse("files/documents").unwrap(),
        BackupSource::Files {
            relative: PathBuf::from("documents")
        }
    );
    assert_eq!(
        BackupSource::parse("snapshot-data/documents/notes").unwrap(),
        BackupSource::SnapshotData {
            relative: PathBuf::from("documents/notes")
        }
    );
    assert_eq!(
        BackupSource::parse("snapshot-files/photos").unwrap(),
        BackupSource::SnapshotFiles {
            relative: PathBuf::from("photos")
        }
    );
    assert_eq!(
        BackupSource::parse("volumes/default/media/config").unwrap(),
        BackupSource::AppVolume(AppVolumeSource {
            storage_root_id: "default".into(),
            shared_scope: None,
            app_id: "media".into(),
            volume_id: "config".into(),
            quiesce_runtime: None,
        })
    );
    assert_eq!(
        BackupSource::parse("volumes-graceful-podman/fast/media/data").unwrap(),
        BackupSource::AppVolume(AppVolumeSource {
            storage_root_id: "fast".into(),
            shared_scope: None,
            app_id: "media".into(),
            volume_id: "data".into(),
            quiesce_runtime: Some(homekhelper_privileged::ContainerRuntime::Podman),
        })
    );
    assert_eq!(
        BackupSource::parse("shared-volumes/fast/media-stack/assets").unwrap(),
        BackupSource::AppVolume(AppVolumeSource {
            storage_root_id: "fast".into(),
            shared_scope: Some("media-stack".into()),
            app_id: "media-stack".into(),
            volume_id: "assets".into(),
            quiesce_runtime: None,
        })
    );
}

#[tokio::test]
async fn tree_snapshot_sources_fail_closed_without_helper_and_release_after_use() {
    let ordinary = BackupSource::prepare("snapshot-data/documents", Path::new("/data"), None, None)
        .await
        .err()
        .unwrap();
    assert!(
        ordinary
            .to_string()
            .contains("require the privileged Btrfs snapshot provider")
    );

    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-tree-snapshot-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let snapshot = root
        .join("state-backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000")
        .join("data");
    std::fs::create_dir_all(&snapshot).unwrap();
    let manager = Arc::new(MockManagedTreeSnapshotManager {
        calls: Mutex::new(Vec::new()),
        snapshot_path: snapshot,
    });
    let prepared = BackupSource::prepare_with_tree_snapshot(
        "snapshot-data/documents",
        Path::new("/data"),
        None,
        None,
        Some(manager.clone()),
    )
    .await
    .unwrap();
    assert_eq!(prepared.path(), manager.snapshot_path);
    prepared.finish(Ok(())).await.unwrap();
    assert_eq!(
        manager.calls.lock().unwrap().as_slice(),
        [
            "create:Data",
            "release:123e4567-e89b-42d3-a456-426614174000"
        ]
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn tree_snapshot_sources_reject_parent_traversal() {
    for value in ["snapshot-data/../secrets", "snapshot-files/../../etc"] {
        assert!(BackupSource::parse(value).is_err());
    }
}

#[test]
fn rejects_ambiguous_or_unsafe_app_volume_sources() {
    for value in [
        "volumes/fast/app",
        "volumes/fast/app/data/extra",
        "volumes-graceful-docker/fast/app",
        "volumes-graceful-podman/fast/app/data/extra",
        "volumes-graceful-unknown/fast/app/data",
        "shared-volumes/fast/stack",
        "shared-volumes/fast/stack/data/extra",
        "shared-volumes/fast/../data",
        "shared-volumes-graceful-podman/fast/stack/data",
        "volumes/../app/data",
        "volumes/fast//data",
        "volumes/fast/app/..",
        "volumes/fast/app\\data",
        "files/",
        "../etc/passwd",
        "/etc/passwd",
    ] {
        assert!(BackupSource::parse(value).is_err(), "accepted {value}");
    }
}

#[tokio::test]
async fn volume_source_fails_closed_without_snapshot_capability() {
    assert!(
        BackupSource::prepare(
            "volumes/default/media/config",
            Path::new("/data"),
            None,
            None
        )
        .await
        .is_err()
    );
    assert_eq!(
        BackupSource::prepare(
            "files/docs",
            Path::new("/data"),
            Some(Path::new("/files")),
            None
        )
        .await
        .unwrap()
        .path(),
        Path::new("/files/docs")
    );
}

#[tokio::test]
async fn invalid_helper_snapshot_path_is_released_before_failure() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-snapshot-invalid-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let invalid_path = root.join("backup-snapshots/wrong-name");
    std::fs::create_dir_all(&invalid_path).unwrap();
    let manager = Arc::new(MockSnapshotManager {
        calls: Mutex::new(Vec::new()),
        release_result: true,
        snapshot_path: invalid_path,
    });
    assert!(
        BackupSource::prepare(
            "volumes/default/media/config",
            Path::new("/data"),
            None,
            Some(manager.clone()),
        )
        .await
        .is_err()
    );
    assert!(
        manager
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .starts_with("release:")
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn lease_cleanup_runs_after_success_and_failure_and_reports_publication_state() {
    let (snapshot_root, snapshot_path) = test_snapshot_path();
    let manager = Arc::new(MockSnapshotManager {
        calls: Mutex::new(Vec::new()),
        release_result: true,
        snapshot_path,
    });
    let prepared = BackupSource::prepare(
        "volumes/default/media/config",
        Path::new("/data"),
        None,
        Some(manager.clone()),
    )
    .await
    .unwrap();
    assert_eq!(prepared.path(), manager.snapshot_path.as_path());
    assert_eq!(prepared.finish(Ok(17)).await.unwrap(), 17);
    assert_eq!(
        manager.calls.lock().unwrap().as_slice(),
        [
            "create:default/media/config",
            "release:123e4567-e89b-42d3-a456-426614174000"
        ]
    );
    std::fs::remove_dir_all(snapshot_root).unwrap();

    let (snapshot_root, snapshot_path) = test_snapshot_path();
    let failing = Arc::new(MockSnapshotManager {
        calls: Mutex::new(Vec::new()),
        release_result: false,
        snapshot_path,
    });
    let prepared = BackupSource::prepare(
        "volumes/default/media/config",
        Path::new("/data"),
        None,
        Some(failing.clone()),
    )
    .await
    .unwrap();
    let error = prepared
        .finish(Ok("published"))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("backup version was published"));
    assert!(error.contains("123e4567-e89b-42d3-a456-426614174000"));
    assert_eq!(failing.calls.lock().unwrap().len(), 2);
    std::fs::remove_dir_all(snapshot_root).unwrap();

    let (snapshot_root, snapshot_path) = test_snapshot_path();
    let failed_operation = Arc::new(MockSnapshotManager {
        calls: Mutex::new(Vec::new()),
        release_result: false,
        snapshot_path,
    });
    let prepared = BackupSource::prepare(
        "volumes/default/media/config",
        Path::new("/data"),
        None,
        Some(failed_operation.clone()),
    )
    .await
    .unwrap();
    let error = prepared
        .finish::<()>(Err(anyhow::anyhow!("injected publication failure")))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("injected publication failure"));
    assert!(error.contains("cleanup also failed"));
    assert_eq!(failed_operation.calls.lock().unwrap().len(), 2);
    std::fs::remove_dir_all(snapshot_root).unwrap();

    let (snapshot_root, snapshot_path) = test_snapshot_path();
    let operation_failed = Arc::new(MockSnapshotManager {
        calls: Mutex::new(Vec::new()),
        release_result: true,
        snapshot_path,
    });
    let prepared = BackupSource::prepare(
        "volumes/default/media/config",
        Path::new("/data"),
        None,
        Some(operation_failed.clone()),
    )
    .await
    .unwrap();
    let error = prepared
        .finish::<()>(Err(anyhow::anyhow!("injected transfer failure")))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("injected transfer failure"));
    assert_eq!(operation_failed.calls.lock().unwrap().len(), 2);
    std::fs::remove_dir_all(snapshot_root).unwrap();
}

#[tokio::test]
async fn registered_volume_snapshot_uses_its_dedicated_snapshot_directory() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-snapshot-registered-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let snapshot = root
        .join("backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000");
    std::fs::create_dir_all(&snapshot).unwrap();
    let manager = Arc::new(MockSnapshotManager {
        calls: Mutex::new(Vec::new()),
        release_result: true,
        snapshot_path: snapshot,
    });

    let prepared = BackupSource::prepare(
        "volumes/fast/media/config",
        Path::new("/data"),
        None,
        Some(manager.clone()),
    )
    .await
    .unwrap();
    assert_eq!(prepared.path(), manager.snapshot_path.as_path());
    prepared.finish(Ok(())).await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
