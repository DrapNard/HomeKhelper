use super::*;
use homekhelper_events::EventBus;
use homekhelper_plugin_api::InvocationAuthorizer;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Mounted;
impl SmbMountInspector for Mounted {
    fn is_cifs_mount(&self, _: &Path) -> Result<bool> {
        Ok(true)
    }
}
struct Unmounted;
impl SmbMountInspector for Unmounted {
    fn is_cifs_mount(&self, _: &Path) -> Result<bool> {
        Ok(false)
    }
}

struct ReplacedAfterValidation(AtomicUsize);
impl SmbMountInspector for ReplacedAfterValidation {
    fn is_cifs_mount(&self, _: &Path) -> Result<bool> {
        Ok(true)
    }

    fn mount_identity(&self, _: &Path) -> Result<Option<String>> {
        let identity = if self.0.fetch_add(1, Ordering::AcqRel) == 0 {
            "mount-before-replacement"
        } else {
            "mount-after-replacement"
        };
        Ok(Some(identity.to_owned()))
    }
}

struct RevokingSmbRestorePolicy {
    file_write_checks: AtomicUsize,
    allowed_file_write_checks: usize,
}

#[async_trait]
impl InvocationAuthorizer for RevokingSmbRestorePolicy {
    async fn can(&self, _: &str, action: &str) -> Result<bool> {
        match action {
            "backup.restore" => Ok(true),
            "file.write" => {
                let check = self.file_write_checks.fetch_add(1, Ordering::SeqCst);
                Ok(check < self.allowed_file_write_checks)
            }
            _ => Ok(false),
        }
    }
}

struct AllowSmbRestorePolicy;

#[async_trait]
impl InvocationAuthorizer for AllowSmbRestorePolicy {
    async fn can(&self, _: &str, action: &str) -> Result<bool> {
        Ok(matches!(action, "backup.restore" | "file.write"))
    }
}

struct AppVolumeSnapshotFixture {
    path: PathBuf,
    publication_root: PathBuf,
    releases: AtomicUsize,
    published_at_release: AtomicBool,
}

#[async_trait]
impl AppVolumeSnapshotManager for AppVolumeSnapshotFixture {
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
                let name = entry.file_name().to_string_lossy().into_owned();
                is_version(&name) && entry.path().join("config.db").is_file()
            });
        self.published_at_release
            .store(published, Ordering::Release);
        self.releases.fetch_add(1, Ordering::AcqRel);
        fs::remove_dir_all(&self.path).context("delete test snapshot lease")?;
        Ok(())
    }
}

fn plan() -> SmbBackupPlan {
    SmbBackupPlan {
        id: "nas-documents".into(),
        name: "NAS documents".into(),
        mount_id: "nas".into(),
        source: "documents".into(),
        destination: "homekhelper/documents".into(),
        enabled: true,
        keep_versions: Some(1),
    }
}
fn root(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("homekhelper-smb-{label}-{}", Uuid::new_v4()))
}

#[test]
fn smb_manifest_reader_rejects_oversized_files_and_reads_valid_manifests() {
    let root = root("bounded-manifest");
    fs::create_dir_all(&root).unwrap();
    let manifest = root.join(SMB_BACKUP_MANIFEST);
    fs::write(&manifest, br#"{"schema_version":1,"files":[]}"#).unwrap();
    assert_eq!(
        read_bounded_smb_manifest(&manifest).unwrap(),
        br#"{"schema_version":1,"files":[]}"#
    );

    let file = OpenOptions::new().write(true).open(&manifest).unwrap();
    file.set_len(SMB_BACKUP_MANIFEST_MAX_BYTES + 1).unwrap();
    assert!(read_bounded_smb_manifest(&manifest).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn smb_manifest_reader_rejects_symlink_replacement() {
    use std::os::unix::fs::symlink;

    let root = root("manifest-link");
    fs::create_dir_all(&root).unwrap();
    let outside = root.join("outside.json");
    let manifest = root.join(SMB_BACKUP_MANIFEST);
    fs::write(&outside, br#"{"schema_version":1,"files":[]}"#).unwrap();
    symlink(&outside, &manifest).unwrap();
    assert!(read_bounded_smb_manifest(&manifest).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn staged_tree_sync_is_bottom_up_and_a_failure_blocks_parent_publication() {
    let root = root("sync-tree");
    let nested = root.join("nested");
    let deep = nested.join("deep");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("payload.txt"), b"payload").unwrap();

    let mut synced = Vec::new();
    sync_directory_tree_with(&root, &mut |path| {
        synced.push(path.to_path_buf());
        Ok(())
    })
    .unwrap();
    assert_eq!(synced, vec![deep.clone(), nested.clone(), root.clone()]);

    let mut attempted = Vec::new();
    let error = sync_directory_tree_with(&root, &mut |path| {
        attempted.push(path.to_path_buf());
        if path == deep.as_path() {
            bail!("simulated directory sync failure")
        }
        Ok(())
    })
    .unwrap_err();
    assert!(error.chain().any(|cause| {
        cause
            .to_string()
            .contains("simulated directory sync failure")
    }));
    assert_eq!(attempted, vec![deep]);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn staged_tree_sync_rejects_symlinks_without_following_them() {
    use std::os::unix::fs::symlink;

    let root = root("sync-tree-link");
    let outside = root.join("outside");
    let staging = root.join("staging");
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir(&staging).unwrap();
    symlink(&outside, staging.join("escape")).unwrap();
    let mut synced = Vec::new();
    assert!(
        sync_directory_tree_with(&staging, &mut |path| {
            synced.push(path.to_path_buf());
            Ok(())
        })
        .is_err()
    );
    assert!(synced.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn plan_and_resource_reject_host_paths() {
    let mut invalid = plan();
    invalid.mount_id = "../mnt".into();
    assert!(validate_plan(&invalid).is_err());
    invalid = plan();
    invalid.destination = "/etc".into();
    assert!(validate_plan(&invalid).is_err());
    let plugin = BackupSmbPlugin::new("source", "mounts");
    assert_eq!(
        plugin
            .operation_resource("run", &serde_json::json!({"id":"nas-documents"}))
            .unwrap(),
        "backup.smb:nas-documents"
    );
    assert!(
        plugin
            .operation_resource("run", &serde_json::json!({"id":"../nas"}))
            .is_err()
    );
}

#[test]
fn restore_acl_resources_include_every_created_directory_and_file() {
    let directories = vec![
        SmbBackupManifestDirectory {
            path: "empty/nested".into(),
            mode: Some(0o750),
        },
        SmbBackupManifestDirectory {
            path: "photos".into(),
            mode: Some(0o750),
        },
    ];
    let files = vec![
        SmbBackupManifestFile {
            path: "photos/2026/a.jpg".into(),
            size: 12,
            sha256: "a".repeat(64),
            mode: None,
        },
        SmbBackupManifestFile {
            path: "photos/2026/b.jpg".into(),
            size: 16,
            sha256: "b".repeat(64),
            mode: None,
        },
    ];
    assert_eq!(
        smb_restore_acl_resources("restored", &directories, &files).unwrap(),
        vec![
            "file:/restored".to_owned(),
            "file:/restored/empty".to_owned(),
            "file:/restored/empty/nested".to_owned(),
            "file:/restored/photos".to_owned(),
            "file:/restored/photos/2026".to_owned(),
            "file:/restored/photos/2026/a.jpg".to_owned(),
            "file:/restored/photos/2026/b.jpg".to_owned(),
        ]
    );
    let invalid = vec![SmbBackupManifestFile {
        path: "photos/../escape".into(),
        size: 1,
        sha256: "c".repeat(64),
        mode: None,
    }];
    assert!(smb_restore_acl_resources("restored", &[], &invalid).is_err());
}

#[test]
fn interrupted_smb_restore_cleanup_only_removes_receipted_staging() {
    let root = root("smb-restore-recovery");
    let files_root = root.join("files");
    fs::create_dir_all(&files_root).unwrap();
    let restore_id = "01234567-89ab-cdef-0123-456789abcdef";
    let destination = "files/restored";
    let receipt = SmbRestoreReceipt {
        schema_version: 1,
        restore_id: restore_id.into(),
        plan_id: "nas-documents".into(),
        version: "00000000000000000001".into(),
        destination: destination.into(),
    };
    let receipt_path = write_smb_restore_receipt(&files_root, &receipt).unwrap();
    let (staging, _) = smb_restore_names(&files_root, destination, restore_id).unwrap();
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("partial.txt"), b"partial data").unwrap();

    let attempts = list_smb_restore_attempts(&files_root, "nas-documents", destination).unwrap();
    assert_eq!(attempts.len(), 1);
    assert!(attempts[0].staging_present);
    assert!(!attempts[0].destination_present);

    let published = files_root.join("restored");
    fs::create_dir(&published).unwrap();
    fs::write(published.join("keep.txt"), b"published data").unwrap();
    discard_smb_restore_attempt(
        &files_root,
        "nas-documents",
        destination,
        restore_id,
        &format!("DISCARD SMB RESTORE nas-documents {restore_id} {destination}"),
    )
    .unwrap();

    assert!(!staging.exists());
    assert!(!receipt_path.exists());
    assert_eq!(
        fs::read(published.join("keep.txt")).unwrap(),
        b"published data"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn interrupted_smb_restore_cleanup_rejects_bad_confirmation_and_wrong_plan() {
    let root = root("smb-restore-recovery-refusal");
    let files_root = root.join("files");
    fs::create_dir_all(&files_root).unwrap();
    let restore_id = "01234567-89ab-cdef-0123-456789abcdef";
    let destination = "files/restored";
    let receipt = SmbRestoreReceipt {
        schema_version: 1,
        restore_id: restore_id.into(),
        plan_id: "nas-documents".into(),
        version: "00000000000000000001".into(),
        destination: destination.into(),
    };
    write_smb_restore_receipt(&files_root, &receipt).unwrap();
    let (staging, _) = smb_restore_names(&files_root, destination, restore_id).unwrap();
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("keep.txt"), b"unowned contents").unwrap();
    assert!(
        discard_smb_restore_attempt(
            &files_root,
            "nas-documents",
            destination,
            restore_id,
            "wrong confirmation"
        )
        .is_err()
    );
    assert_eq!(
        fs::read(staging.join("keep.txt")).unwrap(),
        b"unowned contents"
    );
    assert!(
        discard_smb_restore_attempt(
            &files_root,
            "different-plan",
            destination,
            restore_id,
            &format!("DISCARD SMB RESTORE different-plan {restore_id} {destination}"),
        )
        .is_err()
    );
    assert_eq!(
        fs::read(staging.join("keep.txt")).unwrap(),
        b"unowned contents"
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn restore_publication_stays_with_pinned_parent_after_path_replacement() {
    use std::os::unix::fs::symlink;

    let root = root("restore-pinned-parent");
    let files_root = root.join("files");
    let named_parent = files_root.join("restore");
    let detached_parent = files_root.join("restore-detached");
    let outside = root.join("outside");
    fs::create_dir_all(&named_parent).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let (parent, target) = resolve_restore_target_pinned(&files_root, "restore/recovered").unwrap();
    let parent_path = parent.path();
    let staging = parent_path.join(".recovered.staging");

    fs::rename(&named_parent, &detached_parent).unwrap();
    symlink(&outside, &named_parent).unwrap();
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("notes.txt"), b"restored safely").unwrap();
    publish_no_replace(&staging, &target).unwrap();
    sync_directory(&parent_path).unwrap();

    assert_eq!(
        fs::read(detached_parent.join("recovered/notes.txt")).unwrap(),
        b"restored safely"
    );
    assert!(!outside.join("recovered").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn version_names_are_unique_and_ordered_for_concurrent_runs() {
    let workers = 32;
    let barrier = Arc::new(std::sync::Barrier::new(workers));
    let versions = std::thread::scope(|scope| {
        let handles = (0..workers)
            .map(|_| {
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    version_name().unwrap()
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });

    let unique = versions.iter().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(unique.len(), workers);
    assert!(versions.iter().all(|version| is_version(version)));
}

#[test]
fn backup_requires_a_cifs_mount_and_publishes_only_after_copy() {
    let root = root("copy");
    let data_root = root.join("data");
    let files_root = root.join("files");
    fs::create_dir_all(files_root.join("documents/nested")).unwrap();
    fs::write(files_root.join("documents/nested/a.txt"), b"safe").unwrap();
    fs::create_dir_all(root.join("mounts/nas")).unwrap();
    let mut file_plan = plan();
    file_plan.source = "files/documents".into();
    let report = run_smb_backup_with_files(
        data_root.clone(),
        Some(files_root.clone()),
        root.join("mounts"),
        Arc::new(Mounted),
        file_plan.clone(),
    )
    .unwrap();
    let version = report["version"].as_str().unwrap();
    let resolved = version_directory(&root.join("mounts"), &Mounted, &file_plan, version).unwrap();
    let verified = verify_smb_backup_version(&resolved.path.path()).unwrap();
    assert_eq!(verified.files.len(), 1);
    assert_eq!(
        fs::read(
            root.join("mounts/nas/homekhelper/documents")
                .join(version)
                .join("nested/a.txt")
        )
        .unwrap(),
        b"safe"
    );
    assert_eq!(report["files"], 1);
    let mut empty_prefix_plan = file_plan.clone();
    empty_prefix_plan.source = "files/".into();
    assert!(
        run_smb_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            root.join("mounts"),
            Arc::new(Mounted),
            empty_prefix_plan,
        )
        .is_err()
    );
    assert!(
        run_smb_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            root.join("mounts"),
            Arc::new(Unmounted),
            file_plan.clone()
        )
        .is_err()
    );
    let mut root_prefix_plan = file_plan.clone();
    root_prefix_plan.source = "files/.".into();
    assert!(
        run_smb_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            root.join("mounts"),
            Arc::new(Mounted),
            root_prefix_plan,
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn backup_and_restore_preserve_source_file_and_directory_modes() {
    use std::os::unix::fs::PermissionsExt;

    let root = root("restore-modes");
    let source_root = root.join("source");
    let source = source_root.join("documents/nested");
    let mount_root = root.join("mounts");
    let files_root = root.join("files");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(mount_root.join("nas")).unwrap();
    fs::create_dir_all(&files_root).unwrap();
    let executable = source.join("run.sh");
    fs::write(&executable, b"#!/bin/sh\\nexit 0\\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o751)).unwrap();
    fs::set_permissions(
        source_root.join("documents/nested"),
        fs::Permissions::from_mode(0o710),
    )
    .unwrap();
    fs::set_permissions(
        source_root.join("documents"),
        fs::Permissions::from_mode(0o750),
    )
    .unwrap();

    let backup_plan = plan();
    let backup = run_smb_backup(
        source_root,
        mount_root.clone(),
        Arc::new(Mounted),
        backup_plan.clone(),
    )
    .unwrap();
    let version = backup["version"].as_str().unwrap();
    let manifest_path = mount_root
        .join("nas")
        .join("homekhelper/documents")
        .join(version)
        .join(SMB_BACKUP_MANIFEST);
    let manifest: SmbBackupManifest =
        serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
    assert_eq!(manifest.schema_version, SMB_BACKUP_MANIFEST_SCHEMA);
    assert_eq!(manifest.root_mode, Some(0o750));
    assert_eq!(manifest.directories.len(), 1);
    assert_eq!(manifest.directories[0].path, "nested");
    assert_eq!(manifest.directories[0].mode, Some(0o710));
    assert_eq!(manifest.files[0].mode, Some(0o751));

    restore_smb_backup(
        &mount_root,
        &Mounted,
        &backup_plan,
        version,
        &files_root,
        "files/restored",
    )
    .unwrap();
    assert_eq!(
        fs::metadata(files_root.join("restored/nested/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o751
    );
    assert_eq!(
        fs::metadata(files_root.join("restored/nested"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o710
    );
    assert_eq!(
        fs::metadata(files_root.join("restored"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn smb_restore_rechecks_acl_after_staging_and_retry_never_replaces_data() {
    let root = root("restore-acl-recheck");
    let source_root = root.join("source");
    let source = source_root.join("documents/nested");
    let mount_root = root.join("mounts");
    let files_root = root.join("files");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(mount_root.join("nas")).unwrap();
    fs::create_dir_all(&files_root).unwrap();
    fs::write(source.join("note.txt"), b"verified SMB backup").unwrap();
    let plan = plan();
    let backup = run_smb_backup(
        source_root.clone(),
        mount_root.clone(),
        Arc::new(Mounted),
        plan.clone(),
    )
    .unwrap();
    let version = backup["version"].as_str().unwrap().to_owned();
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            PLANS_NAMESPACE,
            &plan.id,
            &serde_json::to_string(&plan).unwrap(),
        )
        .unwrap();
    let plugin =
        BackupSmbPlugin::with_mount_inspector(&source_root, &mount_root, Arc::new(Mounted))
            .with_files_root(&files_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();

    let revoking = Arc::new(RevokingSmbRestorePolicy {
        file_write_checks: AtomicUsize::new(0),
        // Destination, nested directory, and file pass preflight. The next check is the
        // post-staging revalidation immediately before the atomic publish.
        allowed_file_write_checks: 3,
    });
    let denied = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":plan.id,
                "version":version,
                "destination":"files/restored"
            }),
            InvocationContext::new(
                homekhelper_auth::Subject::bootstrap_admin(),
                revoking.clone(),
            ),
        )
        .await
        .unwrap_err();
    assert!(format!("{denied:#}").contains("permission was revoked before publication"));
    assert_eq!(revoking.file_write_checks.load(Ordering::SeqCst), 4);
    assert!(!files_root.join("restored").exists());
    assert!(fs::read_dir(&files_root).unwrap().next().is_none());

    let allow = || {
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(AllowSmbRestorePolicy),
        )
    };
    let restored = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":plan.id,
                "version":version,
                "destination":"files/restored"
            }),
            allow(),
        )
        .await
        .unwrap();
    assert_eq!(restored["files_restored"], 1);
    let restored_file = files_root.join("restored/nested/note.txt");
    fs::write(&restored_file, b"user data to preserve").unwrap();
    let duplicate = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":plan.id,
                "version":version,
                "destination":"files/restored"
            }),
            allow(),
        )
        .await;
    assert!(duplicate.is_err());
    assert_eq!(fs::read(&restored_file).unwrap(), b"user data to preserve");
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn backup_file_copy_opens_without_following_links_and_syncs_output() {
    use std::os::unix::{fs::PermissionsExt, fs::symlink};

    let root = root("file-copy");
    fs::create_dir_all(&root).unwrap();
    let source = root.join("source.txt");
    let destination = root.join("staged.txt");
    fs::write(&source, b"consistent payload").unwrap();
    let copied = copy_regular_file(&source, &destination).unwrap();
    assert_eq!(copied.size, 18);
    assert_eq!(copied.sha256.len(), 64);
    assert_eq!(fs::read(&destination).unwrap(), b"consistent payload");
    assert_eq!(
        fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let link = root.join("source-link.txt");
    symlink(&source, &link).unwrap();
    assert!(copy_regular_file(&link, &root.join("linked-copy.txt")).is_err());
    assert!(!root.join("linked-copy.txt").exists());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn symlink_source_and_retention_entries_fail_closed() {
    use std::os::unix::fs::symlink;
    let root = root("symlink");
    fs::create_dir_all(root.join("source/documents")).unwrap();
    fs::create_dir_all(root.join("mounts/nas/homekhelper/documents")).unwrap();
    symlink("/etc", root.join("source/documents/unsafe")).unwrap();
    assert!(
        run_smb_backup(
            root.join("source"),
            root.join("mounts"),
            Arc::new(Mounted),
            plan()
        )
        .is_err()
    );
    let destination = root.join("mounts/nas/homekhelper/documents");
    fs::create_dir(destination.join("00000000000000000001")).unwrap();
    symlink("/tmp", destination.join("00000000000000000002")).unwrap();
    assert!(apply_retention(&destination, 1).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retention_with_mount_check_fails_closed_before_removing_versions() {
    let root = root("retention-mount-check");
    let destination = root.join("mounts/nas/homekhelper/documents");
    for version in [
        "00000000000000000001",
        "00000000000000000002",
        "00000000000000000003",
    ] {
        fs::create_dir_all(destination.join(version)).unwrap();
    }
    let pinned = PinnedDirectory::open(&destination).unwrap();
    let checks = AtomicUsize::new(0);
    let error = apply_retention_with_mount_check(&pinned, 1, &|| {
        if checks.fetch_add(1, Ordering::SeqCst) >= 1 {
            anyhow::bail!("SMB mount changed before retention delete");
        }
        Ok(())
    })
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("SMB mount changed before retention delete")
    );
    assert!(destination.join("00000000000000000001").is_dir());
    assert!(destination.join("00000000000000000002").is_dir());
    assert!(destination.join("00000000000000000003").is_dir());

    let removed = apply_retention_with_mount_check(&pinned, 1, &|| Ok(())).unwrap();
    assert_eq!(removed, 2);
    assert!(!destination.join("00000000000000000001").exists());
    assert!(!destination.join("00000000000000000002").exists());
    assert!(destination.join("00000000000000000003").is_dir());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_stops_before_writing_when_smb_mount_identity_changes() {
    let root = root("mount-replaced");
    fs::create_dir_all(root.join("source/documents")).unwrap();
    fs::write(root.join("source/documents/notes.txt"), b"private data").unwrap();
    fs::create_dir_all(root.join("mounts/nas")).unwrap();

    let error = run_smb_backup(
        root.join("source"),
        root.join("mounts"),
        Arc::new(ReplacedAfterValidation(AtomicUsize::new(0))),
        plan(),
    )
    .unwrap_err();

    assert!(format!("{error:#}").contains("SMB mount changed"));
    assert!(!root.join("mounts/nas/homekhelper/documents").exists());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn pinned_directory_stays_on_opened_tree_when_its_path_is_replaced() {
    let root = root("pinned-directory-replacement");
    let mountpoint = root.join("mountpoint");
    let detached_tree = root.join("detached-tree");
    fs::create_dir_all(&mountpoint).unwrap();

    let pinned = PinnedDirectory::open(&mountpoint).unwrap();
    fs::rename(&mountpoint, &detached_tree).unwrap();
    fs::create_dir(&mountpoint).unwrap();
    fs::write(
        pinned.path().join("pinned.txt"),
        b"still on opened directory",
    )
    .unwrap();

    assert_eq!(
        fs::read(detached_tree.join("pinned.txt")).unwrap(),
        b"still on opened directory"
    );
    assert!(!mountpoint.join("pinned.txt").exists());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn plans_are_persistent_and_remote_paths_are_hidden() {
    let root = root("state");
    fs::create_dir_all(root.join("source/documents")).unwrap();
    fs::create_dir_all(root.join("mounts/nas")).unwrap();
    let plugin = BackupSmbPlugin::with_mount_inspector(
        root.join("source"),
        root.join("mounts"),
        Arc::new(Mounted),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(plan()).unwrap())
        .await
        .unwrap();
    let listed = plugin.invoke("list", serde_json::json!({})).await.unwrap();
    assert_eq!(listed[0]["mount_id"], "nas");
    assert!(listed[0].get("mount_path").is_none());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn app_volume_lease_is_released_only_after_smb_version_publish() {
    let root = root("volume-source");
    let snapshot = root
        .join(".homekhelper-backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000");
    let publication_root = root.join("mounts/nas/homekhelper/documents");
    fs::create_dir_all(&snapshot).unwrap();
    fs::write(snapshot.join("config.db"), b"snapshot config").unwrap();
    fs::create_dir_all(root.join("mounts/nas")).unwrap();
    let manager = Arc::new(AppVolumeSnapshotFixture {
        path: snapshot.clone(),
        publication_root,
        releases: AtomicUsize::new(0),
        published_at_release: AtomicBool::new(false),
    });
    let plugin = BackupSmbPlugin::with_mount_inspector(
        root.join("source"),
        root.join("mounts"),
        Arc::new(Mounted),
    )
    .with_snapshot_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: homekhelper_events::EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let mut app_volume_plan = plan();
    app_volume_plan.source = "volumes/default/media/config".into();
    plugin
        .invoke("upsert", serde_json::to_value(app_volume_plan).unwrap())
        .await
        .unwrap();

    let result = plugin
        .invoke("run", serde_json::json!({"id":"nas-documents"}))
        .await
        .unwrap();

    assert!(result["version"].as_str().is_some());
    assert_eq!(manager.releases.load(Ordering::Acquire), 1);
    assert!(manager.published_at_release.load(Ordering::Acquire));
    assert!(!snapshot.exists());
    fs::remove_dir_all(root).unwrap();
}
