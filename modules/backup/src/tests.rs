use super::*;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext};
use std::sync::atomic::AtomicUsize;

struct FileWritePolicy {
    denied_resource: Option<String>,
}

struct RevokingFileWritePolicy {
    calls: AtomicUsize,
    allowed_calls: usize,
}

struct BackupContentReadPolicy {
    denied_file: String,
}

#[async_trait]
impl InvocationAuthorizer for FileWritePolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(match action {
            "backup.restore" => true,
            "file.write" => self.denied_resource.as_deref() != Some(resource),
            _ => false,
        })
    }
}

#[async_trait]
impl InvocationAuthorizer for RevokingFileWritePolicy {
    async fn can(&self, _: &str, action: &str) -> Result<bool> {
        match action {
            "backup.restore" => Ok(true),
            "file.write" => {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(call < self.allowed_calls)
            }
            _ => Ok(false),
        }
    }
}

#[async_trait]
impl InvocationAuthorizer for BackupContentReadPolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(match action {
            "backup.view" => resource == "backup:documents",
            "file.read" => resource != self.denied_file,
            _ => false,
        })
    }
}

fn file_write_context(denied_resource: Option<&str>) -> InvocationContext {
    InvocationContext::new(
        Subject::bootstrap_admin(),
        Arc::new(FileWritePolicy {
            denied_resource: denied_resource.map(str::to_owned),
        }),
    )
}

struct VolumeRestorePolicy {
    storage_manage_checks: AtomicUsize,
    storage_manage_checks_before_revocation: Option<usize>,
    backup_restore_checks: AtomicUsize,
    backup_restore_checks_before_revocation: Option<usize>,
}

#[async_trait]
impl InvocationAuthorizer for VolumeRestorePolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        if resource == "backup:documents" && action == "backup.restore" {
            let check = self.backup_restore_checks.fetch_add(1, Ordering::AcqRel);
            return Ok(self
                .backup_restore_checks_before_revocation
                .is_none_or(|allowed_checks| check < allowed_checks));
        }
        if resource == "storage:workload-volume/media-stack/config" && action == "storage.manage" {
            let check = self.storage_manage_checks.fetch_add(1, Ordering::AcqRel);
            return Ok(self
                .storage_manage_checks_before_revocation
                .is_none_or(|allowed_checks| check < allowed_checks));
        }
        anyhow::bail!("unexpected app-volume restore ACL check")
    }
}

struct AllowVolumeRestorePolicy;

#[async_trait]
impl InvocationAuthorizer for AllowVolumeRestorePolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        if resource == "backup:documents" && action == "backup.restore" {
            return Ok(true);
        }
        anyhow::ensure!(
            resource == "storage:workload-volume/media-server/config" && action == "storage.manage",
            "unexpected app-volume restore ACL check"
        );
        Ok(true)
    }
}

struct VolumeRecoveryPolicy {
    allow_storage_manage: bool,
}

#[async_trait]
impl InvocationAuthorizer for VolumeRecoveryPolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        match (resource, action) {
            ("plugin:backup.core", "backup.restore") => Ok(true),
            ("storage:workload-volume/media-stack/database", "storage.manage") => {
                Ok(self.allow_storage_manage)
            }
            _ => anyhow::bail!("unexpected volume recovery ACL check"),
        }
    }
}

struct VolumeRestoreFixture {
    path: PathBuf,
    calls: std::sync::Mutex<Vec<String>>,
    pending: Vec<homekhelper_backup_source::AppVolumeRestoreStatus>,
}

#[async_trait]
impl AppVolumeRestoreManager for VolumeRestoreFixture {
    async fn prepare(
        &self,
        target: &AppVolumeRestoreTarget,
    ) -> Result<homekhelper_backup_source::AppVolumeRestoreLease> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("prepare:{}/{}", target.container, target.volume));
        create_private_directory(&self.path)?;
        Ok(homekhelper_backup_source::AppVolumeRestoreLease {
            restore_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            staging_path: self.path.clone(),
        })
    }

    async fn commit(
        &self,
        _: &AppVolumeRestoreTarget,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<()> {
        self.calls.lock().unwrap().push("commit".into());
        Ok(())
    }

    async fn finalize(&self, _: &AppVolumeRestoreTarget, _: &str) -> Result<()> {
        self.calls.lock().unwrap().push("finalize".into());
        Ok(())
    }

    async fn abort(&self, _: &AppVolumeRestoreTarget, _: &str) -> Result<()> {
        self.calls.lock().unwrap().push("abort".into());
        fs::remove_dir_all(&self.path).context("remove test restore staging")?;
        Ok(())
    }

    async fn resume(&self, _: &AppVolumeRestoreTarget, _: &str) -> Result<()> {
        self.calls.lock().unwrap().push("resume".into());
        Ok(())
    }

    async fn list_pending(&self) -> Result<Vec<homekhelper_backup_source::AppVolumeRestoreStatus>> {
        Ok(self.pending.clone())
    }
}

struct SnapshotFixture {
    path: PathBuf,
    publication_root: PathBuf,
    released: AtomicUsize,
    published_at_release: std::sync::atomic::AtomicBool,
}

struct ManagedTreeSnapshotFixture {
    path: PathBuf,
    released: AtomicUsize,
}

#[async_trait]
impl ManagedTreeSnapshotManager for ManagedTreeSnapshotFixture {
    async fn create(
        &self,
        root: homekhelper_backup_source::ManagedTreeRoot,
    ) -> Result<homekhelper_backup_source::BackupSnapshotLease> {
        let selected = match root {
            homekhelper_backup_source::ManagedTreeRoot::Data => "data",
            homekhelper_backup_source::ManagedTreeRoot::Files => "files",
        };
        fs::create_dir_all(&self.path)?;
        let read_only_path = self.path.join(selected);
        create_private_directory(&read_only_path)?;
        Ok(homekhelper_backup_source::BackupSnapshotLease {
            lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
            read_only_path,
        })
    }

    async fn release(&self, lease_id: &str) -> Result<()> {
        anyhow::ensure!(
            lease_id == "123e4567-e89b-42d3-a456-426614174000",
            "unexpected managed-tree snapshot lease id"
        );
        self.released.fetch_add(1, Ordering::AcqRel);
        fs::remove_dir_all(&self.path).context("remove test managed-tree snapshot lease")?;
        Ok(())
    }
}

#[async_trait]
impl AppVolumeSnapshotManager for SnapshotFixture {
    async fn create(
        &self,
        _: &homekhelper_backup_source::AppVolumeSource,
    ) -> Result<homekhelper_backup_source::BackupSnapshotLease> {
        Ok(homekhelper_backup_source::BackupSnapshotLease {
            lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
            read_only_path: self.path.clone(),
        })
    }

    async fn release(&self, lease_id: &str) -> Result<()> {
        anyhow::ensure!(
            lease_id == "123e4567-e89b-42d3-a456-426614174000",
            "unexpected lease id"
        );
        let published = fs::read_dir(&self.publication_root)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(std::result::Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_digit()))
                    && entry.path().join(BACKUP_MANIFEST).is_file()
            });
        self.published_at_release
            .store(published, Ordering::Release);
        self.released.fetch_add(1, Ordering::AcqRel);
        fs::remove_dir_all(&self.path).context("delete test snapshot lease")?;
        Ok(())
    }
}

fn job() -> BackupJob {
    BackupJob {
        id: "documents".into(),
        name: "Documents".into(),
        source: "documents".into(),
        destination: "documents".into(),
        enabled: true,
        keep_versions: None,
    }
}

#[tokio::test]
async fn managed_tree_snapshot_is_released_when_source_resolution_fails() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-tree-snapshot-cleanup-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let backup_root = root.join("backups");
    fs::create_dir_all(&source_root)?;
    let lease_path = root
        .join("state-backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000");
    let manager = Arc::new(ManagedTreeSnapshotFixture {
        path: lease_path.clone(),
        released: AtomicUsize::new(0),
    });
    let plugin =
        BackupPlugin::new(&source_root, &backup_root).with_tree_snapshot_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    let mut backup_job = job();
    backup_job.source = "snapshot-data/missing".into();
    plugin
        .invoke("upsert", serde_json::to_value(backup_job)?)
        .await?;

    let result = plugin
        .invoke("run", serde_json::json!({"id":"documents"}))
        .await;
    assert!(result.is_err());
    assert_eq!(manager.released.load(Ordering::Acquire), 1);
    assert!(!lease_path.exists());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn local_backup_manifest_reader_rejects_oversized_files_and_accepts_valid_data() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-bounded-manifest-{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&root).unwrap();
    let manifest = root.join(BACKUP_MANIFEST);
    fs::write(&manifest, br#"{"schema_version":1,"files":[]}"#).unwrap();
    assert_eq!(
        read_bounded_backup_manifest(&manifest).unwrap(),
        br#"{"schema_version":1,"files":[]}"#
    );

    fs::OpenOptions::new()
        .write(true)
        .open(&manifest)
        .unwrap()
        .set_len(MAX_BACKUP_MANIFEST_BYTES + 1)
        .unwrap();
    assert!(read_bounded_backup_manifest(&manifest).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_content_inventory_is_bounded_sorted_and_confined_to_prefixes() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-content-inventory-{}",
        Uuid::new_v4().simple()
    ));
    let version = "20261201090000000001";
    let backup = root.join("documents").join(version);
    fs::create_dir_all(backup.join("photos/vacation"))?;
    fs::write(backup.join("readme.txt"), b"hello")?;
    fs::write(backup.join("photos/vacation/photo.jpg"), b"photo")?;
    let manifest = BackupManifest {
        schema_version: BACKUP_MANIFEST_VERSION,
        files: vec![
            BackupManifestFile {
                path: "photos/vacation/photo.jpg".into(),
                size: 5,
                sha256: "a".repeat(64),
                mode: Some(0o644),
            },
            BackupManifestFile {
                path: "readme.txt".into(),
                size: 5,
                sha256: "b".repeat(64),
                mode: Some(0o600),
            },
        ],
        directories: Some(vec!["photos".into(), "photos/vacation".into()]),
    };
    fs::write(backup.join(BACKUP_MANIFEST), serde_json::to_vec(&manifest)?)?;
    let job = BackupJob {
        id: "documents".into(),
        name: "Documents".into(),
        source: "documents".into(),
        destination: "documents".into(),
        enabled: true,
        keep_versions: None,
    };

    let first = list_backup_contents(&root, &job, version, "", 0, 1)?;
    assert_eq!(first["entries"][0]["path"], "photos");
    assert_eq!(first["entries"][0]["kind"], "directory");
    assert_eq!(first["has_more"], true);
    assert_eq!(first["next_offset"], 1);

    let readme = list_backup_contents(&root, &job, version, "", 1, 50)?;
    assert_eq!(readme["entries"][0]["path"], "readme.txt");
    assert_eq!(readme["entries"][0]["size"], 5);
    assert_eq!(readme["verified"], false);

    let nested = list_backup_contents(&root, &job, version, "photos", 0, 50)?;
    assert_eq!(nested["entries"][0]["path"], "photos/vacation");
    assert_eq!(nested["entries"][0]["kind"], "directory");
    assert!(list_backup_contents(&root, &job, version, "../escape", 0, 50).is_err());
    assert!(list_backup_contents(&root, &job, version, "", 0, 101).is_err());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn backup_content_inventory_filters_files_through_central_read_acl() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-content-acl-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let files_root = root.join("files");
    let backup_root = root.join("backups");
    fs::create_dir_all(files_root.join("docs/nested"))?;
    fs::write(files_root.join("docs/nested/allowed.txt"), b"allowed")?;
    fs::write(files_root.join("docs/nested/secret.txt"), b"secret")?;
    let mut files_job = job();
    files_job.source = "files/docs".into();
    let result = run_local_backup_with_files(
        source_root.clone(),
        Some(files_root.clone()),
        backup_root.clone(),
        files_job.clone(),
    )?;
    let version = result["version"]
        .as_str()
        .context("backup version missing")?;
    let plugin = BackupPlugin::new(&source_root, &backup_root).with_files_root(&files_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke("upsert", serde_json::to_value(files_job)?)
        .await?;
    let context = InvocationContext::new(
        Subject::bootstrap_admin(),
        Arc::new(BackupContentReadPolicy {
            denied_file: "file:/docs/nested/secret.txt".into(),
        }),
    );

    let root_page = plugin
        .invoke_with_context(
            "list_contents",
            serde_json::json!({"id":"documents", "version":version}),
            context.clone(),
        )
        .await?;
    assert_eq!(root_page["entries"][0]["path"], "nested");
    let nested_page = plugin
        .invoke_with_context(
            "list_contents",
            serde_json::json!({"id":"documents", "version":version, "prefix":"nested"}),
            context,
        )
        .await?;
    assert_eq!(nested_page["entries"].as_array().unwrap().len(), 1);
    assert_eq!(nested_page["entries"][0]["path"], "nested/allowed.txt");
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn backup_manifest_walk_enforces_directory_count_and_recursion_limits() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-manifest-tree-limits-{nonce}"));
    fs::create_dir_all(root.join("first")).unwrap();
    fs::create_dir(root.join("second")).unwrap();

    let mut entries = Vec::new();
    manifest_files_with_limits(&root, Path::new(""), &mut entries, &mut 0, 0, 2, 4).unwrap();
    assert!(entries.is_empty());
    let error = manifest_files_with_limits(&root, Path::new(""), &mut Vec::new(), &mut 0, 0, 1, 4)
        .unwrap_err();
    assert!(error.to_string().contains("maximum of 1 directories"));

    fs::remove_dir_all(&root).unwrap();
    fs::create_dir_all(root.join("one/two/three")).unwrap();
    let mut entries = Vec::new();
    manifest_files_with_limits(&root, Path::new(""), &mut entries, &mut 0, 0, 3, 3).unwrap();
    let error = manifest_files_with_limits(&root, Path::new(""), &mut Vec::new(), &mut 0, 0, 3, 2)
        .unwrap_err();
    assert!(error.to_string().contains("maximum directory depth of 2"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn schema_v1_backup_without_recorded_modes_remains_restorable() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-legacy-mode-{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&root).unwrap();
    let payload = b"legacy backup payload";
    fs::write(root.join("settings.ini"), payload).unwrap();
    let manifest = serde_json::json!({
        "schema_version": LEGACY_BACKUP_MANIFEST_VERSION,
        "files": [{
            "path": "settings.ini",
            "size": payload.len(),
            "sha256": format!("{:x}", Sha256::digest(payload)),
        }]
    });
    fs::write(
        root.join(BACKUP_MANIFEST),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let verified = verify_backup(&root).unwrap();
    assert_eq!(verified.files[0].mode, None);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn local_backup_manifest_reader_rejects_symlinks() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-manifest-link-{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&root).unwrap();
    let outside = root.join("outside.json");
    let manifest = root.join(BACKUP_MANIFEST);
    fs::write(&outside, br#"{"schema_version":1,"files":[]}"#).unwrap();
    symlink(outside, &manifest).unwrap();
    assert!(read_bounded_backup_manifest(&manifest).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_acl_resources_cover_destination_intermediate_directories_and_files() {
    let files = vec![BackupManifestFile {
        path: "nested/deep/note.txt".into(),
        size: 4,
        sha256: "a".repeat(64),
        mode: Some(0o600),
    }];
    assert_eq!(
        restore_acl_resources(
            "files/restored",
            &files,
            &["nested".into(), "nested/deep".into()],
        )
        .unwrap(),
        vec![
            "file:/restored".to_owned(),
            "file:/restored/nested".to_owned(),
            "file:/restored/nested/deep".to_owned(),
            "file:/restored/nested/deep/note.txt".to_owned(),
        ]
    );
    assert!(restore_acl_resources("files/../escape", &files, &[]).is_err());
    let invalid_file = BackupManifestFile {
        path: "nested/../outside.txt".into(),
        size: 1,
        sha256: "b".repeat(64),
        mode: Some(0o600),
    };
    assert!(restore_acl_resources("restored", &[invalid_file], &[]).is_err());
}

#[test]
fn direct_volume_restore_destinations_are_typed_and_stack_scoped() {
    let target = parse_volume_restore_target(
        "volume:fast-btrfs/media-server/config",
        Some(&serde_json::json!("podman")),
        Some(&job()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(target.storage_root_id, "fast-btrfs");
    assert_eq!(target.container, "media-server");
    assert_eq!(target.volume, "config");
    assert_eq!(target.shared_scope, None);
    assert_eq!(
        volume_restore_acl_resource(&target),
        "storage:workload-volume/media-server/config"
    );
    assert!(
        parse_volume_restore_target(
            "volume:fast-btrfs/../etc/passwd",
            Some(&serde_json::json!("podman")),
            Some(&job()),
        )
        .is_err()
    );
    let shared = parse_volume_restore_target(
        "volume-shared:fast-btrfs/media-stack/database",
        Some(&serde_json::json!("podman")),
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(shared.container, "media-stack");
    assert_eq!(shared.shared_scope.as_deref(), Some("media-stack"));
    assert_eq!(
        volume_restore_acl_resource(&shared),
        "storage:workload-volume/media-stack/database"
    );
}

#[tokio::test]
async fn plugin_restore_checks_destination_and_file_acls_before_publication() -> Result<()> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-restore-acl-{nonce}"));
    let source_root = root.join("data");
    let files_root = root.join("files");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents/nested"))?;
    fs::create_dir_all(&files_root)?;
    fs::write(source_root.join("documents/nested/note.txt"), b"safe")?;
    let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
    let version = result["version"]
        .as_str()
        .context("backup version missing")?;
    let plugin = BackupPlugin::new(&source_root, &backup_root).with_files_root(&files_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke("upsert", serde_json::to_value(job())?)
        .await?;

    assert!(
        plugin
            .invoke("restore", serde_json::json!({}))
            .await
            .is_err()
    );
    let denied_directory = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"files/denied-directory"
            }),
            file_write_context(Some("file:/denied-directory")),
        )
        .await;
    assert!(denied_directory.is_err());
    assert!(!files_root.join("denied-directory").exists());

    let denied_file = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"files/denied-file"
            }),
            file_write_context(Some("file:/denied-file/nested/note.txt")),
        )
        .await;
    assert!(denied_file.is_err());
    assert!(!files_root.join("denied-file").exists());

    let denied_nested_directory = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"files/denied-nested-directory"
            }),
            file_write_context(Some("file:/denied-nested-directory/nested")),
        )
        .await;
    assert!(denied_nested_directory.is_err());
    assert!(!files_root.join("denied-nested-directory").exists());

    let restored = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"files/restored"
            }),
            file_write_context(None),
        )
        .await?;
    assert_eq!(restored["files"], 1);
    let restore_id = restored["restore_id"].as_str().unwrap();
    assert!(!restore_receipt_path(&files_root, restore_id)?.exists());
    assert_eq!(
        fs::read(files_root.join("restored/nested/note.txt"))?,
        b"safe"
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn local_restore_cleans_staging_when_file_acl_is_revoked_before_publish() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-restore-acl-revocation-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let files_root = root.join("files");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents/nested"))?;
    fs::create_dir_all(&files_root)?;
    fs::write(source_root.join("documents/nested/note.txt"), b"safe")?;
    let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
    let version = result["version"]
        .as_str()
        .context("backup version missing")?;
    let plugin = BackupPlugin::new(&source_root, &backup_root).with_files_root(&files_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke("upsert", serde_json::to_value(job())?)
        .await?;
    let policy = Arc::new(RevokingFileWritePolicy {
        calls: AtomicUsize::new(0),
        // Destination, nested directory, and file checks pass during preflight. The first
        // publication recheck is denied after the restore has been staged and synchronized.
        allowed_calls: 3,
    });
    let error = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"files/revoked-restore"
            }),
            InvocationContext::new(Subject::bootstrap_admin(), policy.clone()),
        )
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("permission was revoked before publication"));
    assert_eq!(policy.calls.load(Ordering::SeqCst), 4);
    assert!(!files_root.join("revoked-restore").exists());
    assert!(fs::read_dir(&files_root)?.next().is_none());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn shared_docker_volume_restore_aborts_staging_when_acl_is_revoked_before_commit()
-> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-restore-acl-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let backup_root = root.join("backups");
    let stage = root.join("helper-staging");
    fs::create_dir_all(source_root.join("documents"))?;
    fs::write(source_root.join("documents/settings.ini"), b"volume data")?;
    let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
    let version = result["version"].as_str().unwrap();

    let manager = Arc::new(VolumeRestoreFixture {
        path: stage.clone(),
        calls: std::sync::Mutex::new(Vec::new()),
        pending: Vec::new(),
    });
    let plugin =
        BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke("upsert", serde_json::to_value(job())?)
        .await?;

    let confirmation = format!(
        "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-stack/config"
    );
    let context = InvocationContext::new(
        Subject::bootstrap_admin(),
        Arc::new(VolumeRestorePolicy {
            storage_manage_checks: AtomicUsize::new(0),
            storage_manage_checks_before_revocation: Some(1),
            backup_restore_checks: AtomicUsize::new(0),
            backup_restore_checks_before_revocation: None,
        }),
    );
    let result = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"volume-shared:fast-btrfs/media-stack/config",
                "runtime":"docker",
                "confirmation":confirmation,
            }),
            context,
        )
        .await;
    assert!(result.is_err());
    let calls = manager.calls.lock().unwrap().clone();
    assert_eq!(calls, ["prepare:media-stack/config", "abort"]);
    assert!(!calls.iter().any(|call| call == "commit"));
    assert!(!stage.exists());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn shared_docker_volume_restore_rechecks_backup_acl_before_publication() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-restore-backup-acl-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let backup_root = root.join("backups");
    let stage = root.join("helper-staging");
    fs::create_dir_all(source_root.join("documents"))?;
    fs::write(source_root.join("documents/settings.ini"), b"volume data")?;
    let backup = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
    let version = backup["version"].as_str().unwrap();
    let manager = Arc::new(VolumeRestoreFixture {
        path: stage.clone(),
        calls: std::sync::Mutex::new(Vec::new()),
        pending: Vec::new(),
    });
    let plugin =
        BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke("upsert", serde_json::to_value(job())?)
        .await?;
    let confirmation = format!(
        "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-stack/config"
    );
    let result = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"volume-shared:fast-btrfs/media-stack/config",
                "runtime":"docker",
                "confirmation":confirmation,
            }),
            InvocationContext::new(
                Subject::bootstrap_admin(),
                Arc::new(VolumeRestorePolicy {
                    storage_manage_checks: AtomicUsize::new(0),
                    storage_manage_checks_before_revocation: None,
                    backup_restore_checks: AtomicUsize::new(0),
                    backup_restore_checks_before_revocation: Some(1),
                }),
            ),
        )
        .await;
    assert!(result.is_err());
    assert!(format!("{:#}", result.unwrap_err()).contains("backup.restore was revoked"));
    assert_eq!(
        manager.calls.lock().unwrap().as_slice(),
        ["prepare:media-stack/config", "abort"]
    );
    assert!(
        !stage.exists(),
        "only the helper-issued staging lease is removed"
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn shared_docker_restore_keeps_original_when_acl_is_revoked_before_finalize() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-restore-finalize-acl-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let backup_root = root.join("backups");
    let stage = root.join("helper-staging");
    fs::create_dir_all(source_root.join("documents"))?;
    fs::write(source_root.join("documents/settings.ini"), b"volume data")?;
    let backup = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
    let version = backup["version"].as_str().unwrap();
    let manager = Arc::new(VolumeRestoreFixture {
        path: stage.clone(),
        calls: std::sync::Mutex::new(Vec::new()),
        pending: Vec::new(),
    });
    let plugin =
        BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke("upsert", serde_json::to_value(job())?)
        .await?;
    let confirmation = format!(
        "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-stack/config"
    );
    let result = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"volume-shared:fast-btrfs/media-stack/config",
                "runtime":"docker",
                "confirmation":confirmation,
            }),
            InvocationContext::new(
                Subject::bootstrap_admin(),
                Arc::new(VolumeRestorePolicy {
                    storage_manage_checks: AtomicUsize::new(0),
                    storage_manage_checks_before_revocation: None,
                    backup_restore_checks: AtomicUsize::new(0),
                    backup_restore_checks_before_revocation: Some(2),
                }),
            ),
        )
        .await;
    assert!(result.is_err());
    assert!(format!("{:#}", result.unwrap_err()).contains("original is retained"));
    let calls = manager.calls.lock().unwrap().clone();
    assert_eq!(calls, ["prepare:media-stack/config", "commit"]);
    assert!(!calls.iter().any(|call| call == "finalize"));
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn shared_compose_volume_restore_uses_recoverable_helper_transaction() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-shared-volume-restore-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let backup_root = root.join("backups");
    let stage = root.join("helper-staging");
    fs::create_dir_all(source_root.join("documents"))?;
    fs::write(source_root.join("documents/settings.ini"), b"shared data")?;
    let result = run_local_backup(source_root.clone(), backup_root.clone(), job())?;
    let version = result["version"]
        .as_str()
        .context("backup version missing")?;

    let manager = Arc::new(VolumeRestoreFixture {
        path: stage.clone(),
        calls: std::sync::Mutex::new(Vec::new()),
        pending: Vec::new(),
    });
    let plugin =
        BackupPlugin::new(&source_root, &backup_root).with_restore_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke("upsert", serde_json::to_value(job())?)
        .await?;

    let confirmation = format!(
        "RESTORE BACKUP documents VERSION {version} TO VOLUME-SHARED:fast-btrfs/media-server/config"
    );
    let result = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "destination":"volume-shared:fast-btrfs/media-server/config",
                "runtime":"podman",
                "confirmation":confirmation,
            }),
            InvocationContext::new(
                Subject::bootstrap_admin(),
                Arc::new(AllowVolumeRestorePolicy),
            ),
        )
        .await?;

    assert_eq!(result["files"], 1);
    assert_eq!(
        manager.calls.lock().unwrap().as_slice(),
        ["prepare:media-server/config", "commit", "finalize"]
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn volume_restore_recovery_listing_and_resume_are_acl_protected() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-restore-recovery-acl-{}",
        Uuid::new_v4().simple()
    ));
    let target = AppVolumeRestoreTarget {
        runtime: serde_json::from_value(serde_json::json!("docker"))?,
        storage_root_id: "fast-btrfs".to_owned(),
        container: "media-stack".to_owned(),
        volume: "database".to_owned(),
        shared_scope: Some("media-stack".to_owned()),
    };
    let manager = Arc::new(VolumeRestoreFixture {
        path: root.join("staging"),
        calls: std::sync::Mutex::new(Vec::new()),
        pending: vec![homekhelper_backup_source::AppVolumeRestoreStatus {
            restore_id: "01234567-89ab-cdef-0123-456789abcdef".to_owned(),
            target: target.clone(),
            state: "restart_incomplete".to_owned(),
            consumers: vec![],
        }],
    });
    let plugin = BackupPlugin::new(root.join("data"), root.join("backups"))
        .with_restore_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    let denied = InvocationContext::new(
        Subject::bootstrap_admin(),
        Arc::new(VolumeRecoveryPolicy {
            allow_storage_manage: false,
        }),
    );
    let denied_listing = plugin
        .invoke_with_context(
            "list_volume_restore_recoveries",
            serde_json::json!({}),
            denied.clone(),
        )
        .await?;
    assert!(denied_listing.as_array().unwrap().is_empty());
    assert!(
        plugin
            .invoke_with_context(
                "resume_volume_restore",
                serde_json::json!({
                    "destination":"volume-shared:fast-btrfs/media-stack/database",
                    "restore_id":"01234567-89ab-cdef-0123-456789abcdef"
                }),
                denied,
            )
            .await
            .is_err()
    );
    assert!(manager.calls.lock().unwrap().is_empty());

    let allowed = InvocationContext::new(
        Subject::bootstrap_admin(),
        Arc::new(VolumeRecoveryPolicy {
            allow_storage_manage: true,
        }),
    );
    let listing = plugin
        .invoke_with_context(
            "list_volume_restore_recoveries",
            serde_json::json!({}),
            allowed.clone(),
        )
        .await?;
    assert_eq!(listing.as_array().unwrap().len(), 1);
    assert_eq!(listing[0]["state"], "restart_incomplete");
    plugin
        .invoke_with_context(
            "resume_volume_restore",
            serde_json::json!({
                "destination":"volume-shared:fast-btrfs/media-stack/database",
                "restore_id":"01234567-89ab-cdef-0123-456789abcdef"
            }),
            allowed,
        )
        .await?;
    assert_eq!(manager.calls.lock().unwrap().as_slice(), ["resume"]);
    fs::remove_dir_all(root).ok();
    Ok(())
}

#[test]
fn restore_receipts_allow_explicit_cleanup_without_touching_unmarked_or_final_paths() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-restore-recovery-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("data");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents/nested")).unwrap();
    fs::write(
        source_root.join("documents/nested/note.txt"),
        b"restore receipt",
    )
    .unwrap();
    let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
    let version = created["version"].as_str().unwrap();
    let backup = backup_version_directory(&backup_root, &job(), version).unwrap();
    let manifest = verify_backup(&backup).unwrap();

    let restore_id = "0123456789abcdef0123456789abcdef";
    let stage_name = restore_staging_name(restore_id).unwrap();
    let stage = source_root.join(&stage_name);
    create_private_directory(&stage).unwrap();
    copy_tree(&backup, &stage, Path::new(""), &mut Vec::new(), true).unwrap();
    let receipt = RestoreStagingReceipt {
        schema_version: RESTORE_STAGING_SCHEMA,
        restore_id: restore_id.into(),
        job_id: job().id,
        version: version.into(),
        destination: "restored".into(),
        staging_name: stage_name,
        manifest_sha256: restore_manifest_digest(&manifest).unwrap(),
    };
    create_restore_staging_receipt(&source_root, &receipt).unwrap();
    let unmarked = source_root.join(".homekhelper-restore-unmarked.staging");
    fs::create_dir(&unmarked).unwrap();
    fs::write(unmarked.join("keep.txt"), b"never delete unmarked staging").unwrap();

    let inventory =
        list_restore_staging(&source_root, None, &backup_root, &job(), "restored").unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].restore_id, restore_id);
    assert!(inventory[0].staging_present);
    assert!(inventory[0].staging_verified);
    assert!(!inventory[0].destination_present);

    let recovery = RestoreStagingRecovery {
        id: "documents".into(),
        restore_id: restore_id.into(),
        destination: "restored".into(),
        confirmation: format!("DISCARD BACKUP RESTORE documents {restore_id} restored"),
    };
    let result = recover_restore_staging(&source_root, None, &job(), &recovery).unwrap();
    assert_eq!(result["staging_removed"], true);
    assert_eq!(result["destination_touched"], false);
    assert!(!stage.exists());
    assert!(
        !restore_receipt_path(&source_root, restore_id)
            .unwrap()
            .exists()
    );
    assert!(!source_root.join("restored").exists());
    assert!(unmarked.join("keep.txt").is_file());
    assert_eq!(
        recover_restore_staging(&source_root, None, &job(), &recovery).unwrap()["already_clean"],
        true
    );
    assert!(unmarked.join("keep.txt").is_file());

    // Simulate a SIGKILL after atomic publication but before receipt removal. Recovery may
    // remove only the stale receipt; the final destination remains untouched.
    let published_id = "fedcba9876543210fedcba9876543210";
    let published_stage_name = restore_staging_name(published_id).unwrap();
    let published_receipt = RestoreStagingReceipt {
        schema_version: RESTORE_STAGING_SCHEMA,
        restore_id: published_id.into(),
        job_id: "documents".into(),
        version: version.into(),
        destination: "restored-published".into(),
        staging_name: published_stage_name,
        manifest_sha256: restore_manifest_digest(&manifest).unwrap(),
    };
    fs::create_dir(source_root.join("restored-published")).unwrap();
    copy_tree(
        &backup,
        &source_root.join("restored-published"),
        Path::new(""),
        &mut Vec::new(),
        true,
    )
    .unwrap();
    create_restore_staging_receipt(&source_root, &published_receipt).unwrap();
    let published_inventory = list_restore_staging(
        &source_root,
        None,
        &backup_root,
        &job(),
        "restored-published",
    )
    .unwrap();
    assert_eq!(published_inventory.len(), 1);
    assert!(!published_inventory[0].staging_present);
    assert!(published_inventory[0].destination_verified);
    let published_recovery = RestoreStagingRecovery {
        id: "documents".into(),
        restore_id: published_id.into(),
        destination: "restored-published".into(),
        confirmation: format!("DISCARD BACKUP RESTORE documents {published_id} restored-published"),
    };
    let published_result =
        recover_restore_staging(&source_root, None, &job(), &published_recovery).unwrap();
    assert_eq!(published_result["staging_removed"], false);
    assert_eq!(published_result["destination_present"], true);
    assert!(
        source_root
            .join("restored-published/nested/note.txt")
            .is_file()
    );
    assert!(
        !restore_receipt_path(&source_root, published_id)
            .unwrap()
            .exists()
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_source_metadata_check_detects_a_concurrent_size_change() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-source-race-{nonce}"));
    fs::create_dir_all(&root).unwrap();
    let source = root.join("source.txt");
    fs::write(&source, b"before").unwrap();
    let opened = fs::File::open(&source).unwrap();
    let before = opened.metadata().unwrap();
    fs::write(&source, b"longer concurrent content").unwrap();
    let after = opened.metadata().unwrap();

    assert!(!source_metadata_stable(&before, &after).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_tree_enforces_directory_count_and_recursion_limits() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-tree-limits-{nonce}"));
    let source = root.join("source");
    fs::create_dir_all(source.join("first")).unwrap();
    fs::create_dir(source.join("second")).unwrap();
    let destination = root.join("staging");
    let error = copy_tree_with_limits(
        &source,
        &destination,
        Path::new(""),
        &mut Vec::new(),
        false,
        &mut 0,
        0,
        1,
        8,
    )
    .unwrap_err();
    assert!(error.to_string().contains("maximum of 1 directories"));
    fs::remove_dir_all(&destination).unwrap();
    assert_eq!(
        copy_tree_with_limits(
            &source,
            &destination,
            Path::new(""),
            &mut Vec::new(),
            false,
            &mut 0,
            0,
            2,
            8,
        )
        .unwrap(),
        0
    );
    fs::remove_dir_all(root).unwrap();

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-tree-depth-{nonce}"));
    let source = root.join("source");
    fs::create_dir_all(source.join("one/two/three")).unwrap();
    let destination = root.join("staging-ok");
    assert_eq!(
        copy_tree_with_limits(
            &source,
            &destination,
            Path::new(""),
            &mut Vec::new(),
            false,
            &mut 0,
            0,
            3,
            3,
        )
        .unwrap(),
        0
    );
    let destination = root.join("staging-fail");
    let error = copy_tree_with_limits(
        &source,
        &destination,
        Path::new(""),
        &mut Vec::new(),
        false,
        &mut 0,
        0,
        8,
        2,
    )
    .unwrap_err();
    assert!(error.to_string().contains("maximum directory depth of 2"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[cfg(unix)]
fn backup_tree_does_not_follow_directory_replaced_by_outside_symlink() {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-dir-race-{nonce}"));
    fs::create_dir_all(&root).unwrap();
    let root = fs::canonicalize(root).unwrap();
    let source = root.join("source");
    let pinned_source = root.join("source-original");
    let outside = root.join("outside");
    let destination = root.join("staging");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(source.join("inside.txt"), b"inside managed root").unwrap();
    fs::write(outside.join("secret.txt"), b"outside managed root").unwrap();

    let mut swapped = false;
    let result = copy_tree_with_limits_and_hook(
        &source,
        &destination,
        Path::new(""),
        &mut Vec::new(),
        false,
        &mut 0,
        0,
        MAX_BACKUP_TREE_DIRECTORIES,
        MAX_BACKUP_TREE_DEPTH,
        &mut |relative| {
            if relative.as_os_str().is_empty() && !swapped {
                // Simulate an attacker replacing the already-validated source directory
                // immediately before enumeration. Traversal must continue through the
                // directory descriptor opened before this exchange.
                fs::rename(&source, &pinned_source)
                    .context("move pinned backup source during race test")?;
                symlink(&outside, &source)
                    .context("replace backup source with outside symlink during race test")?;
                swapped = true;
            }
            Ok(())
        },
    );

    assert!(
        result.is_ok(),
        "backup failed during safe source exchange: {result:?}"
    );
    assert!(swapped);
    assert_eq!(
        fs::read(destination.join("inside.txt")).unwrap(),
        b"inside managed root"
    );
    assert!(!destination.join("secret.txt").exists());

    fs::remove_file(&source).unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn backup_tree_can_traverse_search_only_snapshot_ancestors() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-search-only-{nonce}"));
    let restricted_parent = root.join("containers");
    let source = restricted_parent.join(".homekhelper-backup-snapshots/lease");
    let destination = root.join("staging");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("marker.txt"), b"snapshot payload").unwrap();
    fs::set_permissions(&restricted_parent, fs::Permissions::from_mode(0o111)).unwrap();

    let mut manifest = Vec::new();
    let result = copy_tree_with_limits(
        &source,
        &destination,
        Path::new(""),
        &mut manifest,
        false,
        &mut 0,
        0,
        MAX_BACKUP_TREE_DIRECTORIES,
        MAX_BACKUP_TREE_DEPTH,
    );

    assert_eq!(result.unwrap(), 1);
    assert_eq!(
        fs::read(destination.join("marker.txt")).unwrap(),
        b"snapshot payload"
    );
    fs::set_permissions(&restricted_parent, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[cfg(unix)]
fn backup_file_copy_does_not_follow_a_source_symlink() {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-nofollow-{nonce}"));
    fs::create_dir_all(&root).unwrap();
    let actual = root.join("actual.txt");
    let link = root.join("link.txt");
    let destination = root.join("copy.txt");
    fs::write(&actual, b"external content").unwrap();
    symlink(&actual, &link).unwrap();

    assert!(copy_regular_file(&link, &destination, "copy.txt".into()).is_err());
    assert!(!destination.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn jobs_and_resources_reject_unsafe_identifiers_and_paths() {
    let mut invalid = job();
    invalid.source = "../etc".into();
    assert!(BackupPlugin::validate(&invalid).is_err());
    let plugin = BackupPlugin::new("source", "backups");
    assert_eq!(
        plugin
            .operation_resource("run", &serde_json::json!({"id":"documents"}))
            .unwrap(),
        "backup:documents"
    );
    assert!(
        plugin
            .operation_resource("run", &serde_json::json!({"id":"../documents"}))
            .is_err()
    );
    invalid = job();
    invalid.keep_versions = Some(0);
    assert!(BackupPlugin::validate(&invalid).is_err());
}

#[test]
fn local_backup_creates_an_immutable_version_below_its_managed_root() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents/nested")).unwrap();
    fs::write(
        source_root.join("documents/nested/note.txt"),
        b"safe backup",
    )
    .unwrap();
    let result = run_local_backup(source_root, backup_root.clone(), job()).unwrap();
    let version = result["version"].as_str().unwrap();
    assert_eq!(result["files"], 1);
    let version_root = backup_root.join("documents").join(version);
    assert!(version_root.join(BACKUP_MANIFEST).is_file());
    assert_eq!(verify_backup(&version_root).unwrap().files.len(), 1);
    assert_eq!(
        fs::read(version_root.join("nested/note.txt")).unwrap(),
        b"safe backup"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn local_backup_can_select_and_restore_the_file_explorer_root() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-files-{nonce}"));
    let data_root = root.join("data");
    let files_root = root.join("files");
    let backup_root = data_root.join("backups");
    fs::create_dir_all(files_root.join("documents/nested")).unwrap();
    fs::write(
        files_root.join("documents/nested/note.txt"),
        b"explorer data",
    )
    .unwrap();
    fs::create_dir_all(files_root.join("restored")).unwrap();

    let mut file_job = job();
    file_job.source = "files/documents".into();
    let result = run_local_backup_with_files(
        data_root.clone(),
        Some(files_root.clone()),
        backup_root.clone(),
        file_job.clone(),
    )
    .unwrap();
    let version = result["version"].as_str().unwrap();
    let restored = restore_local_backup_with_files(
        data_root.clone(),
        Some(files_root.clone()),
        backup_root,
        file_job,
        version,
        "files/restored/documents",
    )
    .unwrap();

    assert_eq!(restored["files"], 1);
    assert_eq!(
        fs::read(files_root.join("restored/documents/nested/note.txt")).unwrap(),
        b"explorer data"
    );
    assert!(
        restore_target_with_files(&data_root, Some(&files_root), "files/../data/escape").is_err()
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
#[cfg(unix)]
fn failed_backup_removes_only_its_staging_tree() {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-failed-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    let source = source_root.join("documents");
    fs::create_dir_all(&source).unwrap();
    fs::write(source_root.join("outside.txt"), b"must remain untouched").unwrap();
    symlink(source_root.join("outside.txt"), source.join("external.txt")).unwrap();

    assert!(run_local_backup(source_root, backup_root.clone(), job()).is_err());
    let destination = backup_root.join("documents");
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
    assert_eq!(
        fs::read(root.join("source/outside.txt")).unwrap(),
        b"must remain untouched"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn verified_interrupted_backup_can_be_published_without_replacing_a_version() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-recover-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents")).unwrap();
    fs::write(source_root.join("documents/note.txt"), b"recoverable").unwrap();
    let created = run_local_backup(source_root, backup_root.clone(), job()).unwrap();
    let version = created["version"].as_str().unwrap();
    let destination = backup_root.join("documents");
    let completed = destination.join(version);
    let staging = destination.join(format!(".{version}.staging"));
    fs::rename(&completed, &staging).unwrap();

    assert_eq!(
        list_staging_backups(&backup_root, &job()).unwrap(),
        vec![StagingBackup {
            version: version.to_owned(),
            verified: true,
        }]
    );
    fs::create_dir(&completed).unwrap();
    fs::write(completed.join("preserve.txt"), b"existing version").unwrap();
    assert!(publish_no_replace(&staging, &completed).is_err());
    assert!(staging.join("note.txt").is_file());
    let recovery = StagingBackupRecovery {
        id: "documents".into(),
        version: version.into(),
        action: "publish".into(),
        confirmation: format!("RECOVER BACKUP documents VERSION {version} ACTION PUBLISH"),
    };
    assert!(recover_staging_backup(&backup_root, &job(), recovery.clone()).is_err());
    assert!(staging.join("note.txt").is_file());
    assert_eq!(
        fs::read(completed.join("preserve.txt")).unwrap(),
        b"existing version"
    );

    fs::remove_dir_all(&completed).unwrap();
    let result = recover_staging_backup(&backup_root, &job(), recovery).unwrap();
    assert_eq!(result["action"], "publish");
    assert!(!staging.exists());
    assert_eq!(
        fs::read(completed.join("note.txt")).unwrap(),
        b"recoverable"
    );
    assert!(verify_backup(&completed).is_ok());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn incomplete_interrupted_backup_requires_confirmed_discard() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-partial-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(&source_root).unwrap();
    let destination = backup_root.join("documents");
    fs::create_dir_all(&destination).unwrap();
    let version = "00000000000000000001";
    let staging = destination.join(format!(".{version}.staging"));
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("partial.bin"), b"incomplete backup").unwrap();

    assert_eq!(
        list_staging_backups(&backup_root, &job()).unwrap(),
        vec![StagingBackup {
            version: version.into(),
            verified: false,
        }]
    );
    let publish = StagingBackupRecovery {
        id: "documents".into(),
        version: version.into(),
        action: "publish".into(),
        confirmation: format!("RECOVER BACKUP documents VERSION {version} ACTION PUBLISH"),
    };
    assert!(recover_staging_backup(&backup_root, &job(), publish).is_err());
    assert!(staging.join("partial.bin").is_file());

    let discard = StagingBackupRecovery {
        id: "documents".into(),
        version: version.into(),
        action: "discard".into(),
        confirmation: format!("RECOVER BACKUP documents VERSION {version} ACTION DISCARD"),
    };
    let mut unconfirmed = discard.clone();
    unconfirmed.confirmation.clear();
    assert!(recover_staging_backup(&backup_root, &job(), unconfirmed).is_err());
    assert!(staging.join("partial.bin").is_file());
    assert_eq!(
        recover_staging_backup(&backup_root, &job(), discard).unwrap()["action"],
        "discard"
    );
    assert!(!staging.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_data_operations_are_serialized() {
    let plugin = BackupPlugin::new("source", "backups");
    let first = plugin.begin_data_operation().unwrap();
    assert!(plugin.begin_data_operation().is_err());
    drop(first);
    assert!(plugin.begin_data_operation().is_ok());
}

#[tokio::test]
async fn backup_job_mutations_cannot_orphan_an_in_flight_volume_backup() -> Result<()> {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-job-mutation-{}",
        Uuid::new_v4().simple()
    ));
    let plugin = BackupPlugin::new(root.join("data"), root.join("backups"));
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    let original = job();
    plugin
        .invoke("upsert", serde_json::to_value(&original)?)
        .await?;

    // A run holds this lease across the app-volume snapshot, copy, publication, and snapshot
    // release. Configuration changes must fail fast until that unit completes.
    let active_volume_backup = plugin.begin_data_operation()?;
    let mut replacement = original.clone();
    replacement.source = "volumes/default/other-app/data".into();
    assert!(
        plugin
            .invoke("upsert", serde_json::to_value(&replacement)?)
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke("remove", serde_json::json!({"id": original.id}))
            .await
            .is_err()
    );
    assert_eq!(plugin.job("documents")?, original);

    drop(active_volume_backup);
    plugin
        .invoke("upsert", serde_json::to_value(&replacement)?)
        .await?;
    assert_eq!(plugin.job("documents")?, replacement);
    plugin
        .invoke("remove", serde_json::json!({"id":"documents"}))
        .await?;
    assert!(plugin.job("documents").is_err());
    Ok(())
}

#[tokio::test]
async fn app_volume_lease_lives_until_local_version_is_published() -> Result<()> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-volume-{nonce}"));
    let snapshot = root
        .join(".homekhelper-backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000");
    let publication_root = root.join("backups/app-data");
    fs::create_dir_all(&snapshot)?;
    fs::write(snapshot.join("config.db"), b"snapshot contents")?;
    let manager = Arc::new(SnapshotFixture {
        path: snapshot.clone(),
        publication_root: publication_root.clone(),
        released: AtomicUsize::new(0),
        published_at_release: std::sync::atomic::AtomicBool::new(false),
    });
    let plugin = BackupPlugin::new(root.join("data"), root.join("backups"))
        .with_snapshot_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    let app_volume_job = BackupJob {
        source: "volumes/default/media/config".into(),
        destination: "app-data".into(),
        ..job()
    };
    plugin
        .invoke("upsert", serde_json::to_value(app_volume_job)?)
        .await?;

    let result = plugin
        .invoke("run", serde_json::json!({"id":"documents"}))
        .await?;

    assert!(result["version"].as_str().is_some());
    assert_eq!(manager.released.load(Ordering::Acquire), 1);
    assert!(manager.published_at_release.load(Ordering::Acquire));
    assert!(!snapshot.exists());
    fs::remove_dir_all(root)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn failed_app_volume_copy_releases_lease_without_publishing_a_version() -> Result<()> {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-volume-failure-{nonce}"));
    let snapshot = root
        .join(".homekhelper-backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000");
    let publication_root = root.join("backups/app-data");
    fs::create_dir_all(&snapshot)?;
    symlink("/etc/passwd", snapshot.join("unsafe-link"))?;
    let manager = Arc::new(SnapshotFixture {
        path: snapshot.clone(),
        publication_root: publication_root.clone(),
        released: AtomicUsize::new(0),
        published_at_release: std::sync::atomic::AtomicBool::new(false),
    });
    let plugin = BackupPlugin::new(root.join("data"), root.join("backups"))
        .with_snapshot_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    plugin
        .invoke(
            "upsert",
            serde_json::to_value(BackupJob {
                source: "volumes/default/media/config".into(),
                destination: "app-data".into(),
                ..job()
            })?,
        )
        .await?;

    assert!(
        plugin
            .invoke("run", serde_json::json!({"id":"documents"}))
            .await
            .is_err()
    );
    assert_eq!(manager.released.load(Ordering::Acquire), 1);
    assert!(!manager.published_at_release.load(Ordering::Acquire));
    assert!(!snapshot.exists());
    assert!(
        fs::read_dir(publication_root)
            .ok()
            .into_iter()
            .flatten()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|byte| byte.is_ascii_digit()))
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn plugin_operations_list_and_recover_a_verified_interrupted_backup() -> Result<()> {
    use homekhelper_events::EventBus;

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-plugin-recovery-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents"))?;
    fs::write(source_root.join("documents/note.txt"), b"plugin recovery")?;
    let plugin = BackupPlugin::new(&source_root, &backup_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:")?,
        })
        .await?;
    let job = BackupJob {
        id: "documents".into(),
        name: "Documents".into(),
        source: "documents".into(),
        destination: "documents".into(),
        enabled: true,
        keep_versions: None,
    };
    plugin.invoke("upsert", serde_json::to_value(&job)?).await?;
    let created = plugin
        .invoke("run", serde_json::json!({"id":"documents"}))
        .await?;
    let version = created["version"]
        .as_str()
        .context("backup version missing")?;
    let destination = backup_root.join("documents");
    fs::rename(
        destination.join(version),
        destination.join(format!(".{version}.staging")),
    )?;

    let staging = plugin
        .invoke("list_staging", serde_json::json!({"id":"documents"}))
        .await?;
    assert_eq!(staging[0]["version"], version);
    assert_eq!(staging[0]["verified"], true);
    let recovered = plugin
        .invoke(
            "recover_staging",
            serde_json::json!({
                "id":"documents",
                "version":version,
                "action":"publish",
                "confirmation":format!("RECOVER BACKUP documents VERSION {version} ACTION PUBLISH")
            }),
        )
        .await?;
    assert_eq!(recovered["action"], "publish");
    let versions = plugin
        .invoke("list_versions", serde_json::json!({"id":"documents"}))
        .await?;
    assert_eq!(versions[0]["version"], version);
    assert_eq!(
        fs::read(destination.join(version).join("note.txt"))?,
        b"plugin recovery"
    );
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn retention_removes_only_the_oldest_provider_versions() {
    fn create_empty_backup(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::write(
            path.join(BACKUP_MANIFEST),
            br#"{"schema_version":1,"files":[]}"#,
        )
        .unwrap();
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-retention-{nonce}"));
    create_empty_backup(&root.join("00000000000000000001"));
    create_empty_backup(&root.join("00000000000000000002"));
    create_empty_backup(&root.join("00000000000000000003"));
    fs::create_dir_all(root.join("manual-not-a-version")).unwrap();
    assert_eq!(apply_retention(&root, 2).unwrap(), 1);
    assert!(!root.join("00000000000000000001").exists());
    assert!(root.join("00000000000000000002").exists());
    assert!(root.join("00000000000000000003").exists());
    assert!(root.join("manual-not-a-version").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[cfg(unix)]
fn retention_fails_closed_before_deleting_when_a_version_is_a_symlink() {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-retention-unsafe-{nonce}"));
    let external = root.join("external");
    fs::create_dir_all(&external).unwrap();
    fs::write(
        external.join("must-not-delete"),
        b"outside managed destination",
    )
    .unwrap();
    for version in ["00000000000000000001", "00000000000000000002"] {
        let path = root.join(version);
        fs::create_dir_all(&path).unwrap();
        fs::write(
            path.join(BACKUP_MANIFEST),
            br#"{"schema_version":1,"files":[]}"#,
        )
        .unwrap();
    }
    symlink(&external, root.join("00000000000000000003")).unwrap();

    assert!(apply_retention(&root, 1).is_err());
    assert!(root.join("00000000000000000001").exists());
    assert!(root.join("00000000000000000002").exists());
    assert!(external.join("must-not-delete").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retention_rejects_unverified_numeric_directories_before_deleting_versions() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-retention-legacy-{nonce}"));
    for version in ["00000000000000000001", "00000000000000000002"] {
        let path = root.join(version);
        fs::create_dir_all(&path).unwrap();
        fs::write(
            path.join(BACKUP_MANIFEST),
            br#"{"schema_version":1,"files":[]}"#,
        )
        .unwrap();
    }
    fs::create_dir_all(root.join("00000000000000000000")).unwrap();

    assert!(apply_retention(&root, 1).is_err());
    for version in [
        "00000000000000000000",
        "00000000000000000001",
        "00000000000000000002",
    ] {
        assert!(root.join(version).exists());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retention_verifies_payload_hashes_before_deleting_any_version() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-retention-corrupt-{nonce}"));
    let previous = root.join("00000000000000000001");
    let latest = root.join("00000000000000000002");
    fs::create_dir_all(&previous).unwrap();
    fs::create_dir_all(&latest).unwrap();

    let previous_payload = b"last known good backup";
    fs::write(previous.join("payload.txt"), previous_payload).unwrap();
    let previous_manifest = BackupManifest {
        schema_version: LEGACY_BACKUP_MANIFEST_VERSION,
        files: vec![BackupManifestFile {
            path: "payload.txt".into(),
            size: previous_payload.len() as u64,
            sha256: format!("{:x}", Sha256::digest(previous_payload)),
            mode: None,
        }],
        directories: None,
    };
    fs::write(
        previous.join(BACKUP_MANIFEST),
        serde_json::to_vec(&previous_manifest).unwrap(),
    )
    .unwrap();

    let expected_latest_payload = b"new backup before corruption";
    fs::write(latest.join("payload.txt"), b"corrupt payload").unwrap();
    let latest_manifest = BackupManifest {
        schema_version: LEGACY_BACKUP_MANIFEST_VERSION,
        files: vec![BackupManifestFile {
            path: "payload.txt".into(),
            size: expected_latest_payload.len() as u64,
            sha256: format!("{:x}", Sha256::digest(expected_latest_payload)),
            mode: None,
        }],
        directories: None,
    };
    fs::write(
        latest.join(BACKUP_MANIFEST),
        serde_json::to_vec(&latest_manifest).unwrap(),
    )
    .unwrap();

    let error = apply_retention(&root, 1).unwrap_err();
    assert!(error.to_string().contains("backup version"));
    assert!(previous.join("payload.txt").exists());
    assert!(latest.join("payload.txt").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_publishes_a_version_only_to_a_new_managed_directory() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-restore-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents")).unwrap();
    fs::write(source_root.join("documents/note.txt"), b"before restore").unwrap();
    let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
    let version = created["version"].as_str().unwrap();
    fs::write(source_root.join("documents/note.txt"), b"changed source").unwrap();

    let restored = restore_local_backup(
        source_root.clone(),
        backup_root,
        job(),
        version,
        "restored-documents",
    )
    .unwrap();
    assert_eq!(restored["files"], 1);
    assert_eq!(
        fs::read(source_root.join("restored-documents/note.txt")).unwrap(),
        b"before restore"
    );
    assert_eq!(
        fs::read(source_root.join("documents/note.txt")).unwrap(),
        b"changed source"
    );
    assert!(
        restore_local_backup(
            source_root,
            root.join("backups"),
            job(),
            version,
            "restored-documents",
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_manifest_preserves_and_verifies_empty_directories() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-backup-empty-directories-{}",
        Uuid::new_v4().simple()
    ));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents/empty/nested")).unwrap();

    let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
    let version = created["version"].as_str().unwrap();
    let backup = backup_version_directory(&backup_root, &job(), version).unwrap();
    let verified = verify_backup(&backup).unwrap();
    let expected_directories = vec!["empty".to_owned(), "empty/nested".to_owned()];
    assert_eq!(verified.directories.as_ref(), Some(&expected_directories));

    restore_local_backup(
        source_root.clone(),
        backup_root,
        job(),
        version,
        "restored-documents",
    )
    .unwrap();
    assert!(source_root.join("restored-documents/empty/nested").is_dir());

    fs::create_dir(backup.join("extra-empty")).unwrap();
    assert!(verify_backup(&backup).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn restore_refuses_dangling_symlinks_and_does_not_replace_empty_directories() {
    use std::os::unix::fs::symlink;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-restore-no-clobber-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents")).unwrap();
    fs::write(source_root.join("documents/note.txt"), b"verified restore").unwrap();
    let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
    let version = created["version"].as_str().unwrap();

    let dangling_target = source_root.join("dangling-restore");
    symlink(root.join("outside-do-not-touch"), &dangling_target).unwrap();
    assert!(
        restore_local_backup(
            source_root.clone(),
            backup_root.clone(),
            job(),
            version,
            "dangling-restore",
        )
        .is_err()
    );
    assert!(
        fs::symlink_metadata(&dangling_target)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!root.join("outside-do-not-touch").exists());

    fs::remove_file(&dangling_target).unwrap();
    let empty_target = source_root.join("empty-restore");
    fs::create_dir(&empty_target).unwrap();
    assert!(
        restore_local_backup(
            source_root.clone(),
            backup_root.clone(),
            job(),
            version,
            "empty-restore",
        )
        .is_err()
    );
    assert_eq!(fs::read_dir(&empty_target).unwrap().count(), 0);

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn restore_publication_atomically_refuses_an_empty_existing_directory() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-rename-no-replace-{nonce}"));
    let staging = root.join("staging");
    let destination = root.join("destination");
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("verified.txt"), b"must remain staged").unwrap();
    fs::create_dir(&destination).unwrap();

    assert!(publish_no_replace(&staging, &destination).is_err());
    assert_eq!(
        fs::read(staging.join("verified.txt")).unwrap(),
        b"must remain staged"
    );
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn restore_syncs_data_bottom_up_and_sync_failure_blocks_publication() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-restore-sync-{nonce}"));
    let deep = root.join("staging/nested/deep");
    fs::create_dir_all(&deep).unwrap();
    let staging = root.join("staging");
    let file = deep.join("settings.db");
    fs::write(&file, b"durable restore").unwrap();

    let mut synced = Vec::new();
    sync_regular_tree_with(&staging, &mut |path| {
        synced.push(path.to_path_buf());
        Ok(())
    })
    .unwrap();
    assert_eq!(
        synced,
        vec![
            file.clone(),
            deep.clone(),
            deep.parent().unwrap().to_path_buf(),
            staging.clone()
        ]
    );

    let destination = root.join("published");
    let mut attempted = Vec::new();
    let result = sync_and_publish_restore_with(&staging, &destination, &mut |path| {
        attempted.push(path.to_path_buf());
        if path == file {
            bail!("simulated restored-file sync failure")
        }
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(attempted, vec![file]);
    assert!(!destination.exists());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn backup_syncs_staging_before_no_replace_publish_and_syncs_parent_afterward() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-publish-sync-{nonce}"));
    let nested = root.join("staging/nested");
    fs::create_dir_all(&nested).unwrap();
    let staging = root.join("staging");
    let file = nested.join("data.bin");
    let destination = root.join("published");
    fs::write(&file, b"durable backup").unwrap();

    let mut synced_entries = Vec::new();
    let mut synced_parents = Vec::new();
    sync_and_publish_backup_with(
        &staging,
        &destination,
        &mut |path| {
            synced_entries.push(path.to_path_buf());
            Ok(())
        },
        &mut |path| {
            synced_parents.push(path.to_path_buf());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        synced_entries,
        vec![file.clone(), nested.clone(), staging.clone()]
    );
    assert_eq!(synced_parents, vec![root.clone()]);
    assert!(!staging.exists());
    assert_eq!(
        fs::read(destination.join("nested/data.bin")).unwrap(),
        b"durable backup"
    );

    let collision_staging = root.join("collision-staging");
    let collision_destination = root.join("existing-version");
    fs::create_dir(&collision_staging).unwrap();
    fs::write(collision_staging.join("source"), b"staged").unwrap();
    fs::create_dir(&collision_destination).unwrap();
    fs::write(collision_destination.join("existing"), b"keep me").unwrap();
    assert!(publish_no_replace(&collision_staging, &collision_destination).is_err());
    assert!(collision_staging.join("source").is_file());
    assert_eq!(
        fs::read(collision_destination.join("existing")).unwrap(),
        b"keep me"
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn backup_sync_failure_before_publication_keeps_only_staging() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-sync-fail-{nonce}"));
    let staging = root.join("staging");
    let destination = root.join("published");
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("data.bin"), b"not yet published").unwrap();

    let result = sync_and_publish_backup_with(
        &staging,
        &destination,
        &mut |_| bail!("simulated file sync failure"),
        &mut |_| Ok(()),
    );
    assert!(result.is_err());
    assert!(staging.join("data.bin").is_file());
    assert!(!destination.exists());

    let after_rename_staging = root.join("after-rename-staging");
    let after_rename_destination = root.join("after-rename-published");
    fs::create_dir(&after_rename_staging).unwrap();
    fs::write(
        after_rename_staging.join("data.bin"),
        b"published, sync uncertain",
    )
    .unwrap();
    let result = sync_and_publish_backup_with(
        &after_rename_staging,
        &after_rename_destination,
        &mut |_| Ok(()),
        &mut |_| bail!("simulated parent sync failure"),
    );
    assert!(result.is_err());
    assert!(!after_rename_staging.exists());
    assert_eq!(
        fs::read(after_rename_destination.join("data.bin")).unwrap(),
        b"published, sync uncertain"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_and_versions_reject_symlinked_or_unmanaged_backup_data() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-backup-unsafe-{nonce}"));
        let source_root = root.join("source");
        let backup_root = root.join("backups");
        fs::create_dir_all(&source_root).unwrap();
        let destination = backup_root.join("documents");
        fs::create_dir_all(&destination).unwrap();
        symlink("/tmp", destination.join("00000000000000000001")).unwrap();
        assert!(list_versions(&backup_root, &job()).is_err());
        assert!(
            restore_local_backup(
                source_root,
                backup_root,
                job(),
                "00000000000000000001",
                "restored",
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn verification_detects_modified_and_unmanifested_backup_files_before_restore() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-integrity-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents")).unwrap();
    fs::write(source_root.join("documents/note.txt"), b"trusted content").unwrap();
    let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
    let version = created["version"].as_str().unwrap();
    let version_root = backup_root.join("documents").join(version);

    fs::write(
        version_root.join("documents-do-not-exist.txt"),
        b"untracked",
    )
    .unwrap();
    assert!(verify_backup(&version_root).is_err());
    fs::remove_file(version_root.join("documents-do-not-exist.txt")).unwrap();
    fs::write(version_root.join("note.txt"), b"tampered content").unwrap();
    assert!(verify_backup(&version_root).is_err());
    assert!(
        restore_local_backup(source_root.clone(), backup_root, job(), version, "restored",)
            .is_err()
    );
    assert!(!source_root.join("restored").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn restore_does_not_copy_the_integrity_manifest_as_user_data() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-backup-manifest-{nonce}"));
    let source_root = root.join("source");
    let backup_root = root.join("backups");
    fs::create_dir_all(source_root.join("documents")).unwrap();
    fs::write(source_root.join("documents/note.txt"), b"restore content").unwrap();
    let created = run_local_backup(source_root.clone(), backup_root.clone(), job()).unwrap();
    let version = created["version"].as_str().unwrap();
    restore_local_backup(source_root.clone(), backup_root, job(), version, "restored").unwrap();
    assert!(source_root.join("restored/note.txt").is_file());
    assert!(!source_root.join("restored").join(BACKUP_MANIFEST).exists());
    fs::remove_dir_all(root).unwrap();
}
