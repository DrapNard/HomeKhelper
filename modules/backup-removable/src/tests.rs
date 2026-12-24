use super::*;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[cfg(target_os = "linux")]
#[test]
fn block_hotplug_events_are_filtered_and_refresh_is_path_free() {
    assert!(is_block_uevent(
        b"add@/devices/pci0000:00/usb1/block/sdb\0ACTION=add\0SUBSYSTEM=block\0"
    ));
    assert!(is_block_uevent(
        b"remove@/devices/pci0000:00/usb1/block/sdb\0ACTION=remove\0SUBSYSTEM=block\0"
    ));
    assert!(!is_block_uevent(
        b"add@/devices/virtual/net/lo\0ACTION=add\0SUBSYSTEM=net\0"
    ));
    assert!(!is_block_uevent(
        b"move@/devices/block/sdb\0ACTION=move\0SUBSYSTEM=block\0"
    ));

    let events = EventBus::default();
    let mut receiver = events.subscribe();
    assert!(!publish_block_uevent_refresh(
        b"add@/devices/virtual/net/lo\0ACTION=add\0SUBSYSTEM=net\0",
        &events,
    ));
    assert!(receiver.try_recv().is_err());
    assert!(publish_block_uevent_refresh(
        b"remove@/devices/pci0000:00/usb1/block/sdb\0ACTION=remove\0SUBSYSTEM=block\0",
        &events,
    ));
    let event = receiver.try_recv().unwrap();
    assert_eq!(event.topic, "backup.removable.media.changed");
    assert_eq!(event.source, "backup.removable");
    assert_eq!(event.payload, serde_json::json!({"state":"changed"}));
    assert!(!event.payload.to_string().contains("/devices"));
    assert_eq!(uevent_retry_delay(0), Duration::from_secs(1));
    assert_eq!(uevent_retry_delay(1), Duration::from_secs(2));
    assert_eq!(uevent_retry_delay(5), Duration::from_secs(32));
    assert_eq!(uevent_retry_delay(6), Duration::from_secs(60));
    assert_eq!(uevent_retry_delay(u32::MAX), Duration::from_secs(60));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_mount_changes_forward_a_path_free_removable_refresh() {
    let events = EventBus::new(8);
    let mut observer = events.subscribe();
    let task = tokio::spawn(removable_storage_mount_events(events.clone()));
    tokio::time::timeout(Duration::from_secs(1), async {
        while events.subscriber_count() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("mount-change listener should subscribe without hardware access");

    events.publish(Event::new(
        STORAGE_MOUNT_CHANGED_TOPIC,
        "storage.mount",
        serde_json::json!({"state":"changed", "mount_path":"/host/private"}),
    ));

    let mut refresh = None;
    tokio::time::timeout(Duration::from_secs(1), async {
        while refresh.is_none() {
            let event = observer.recv().await.unwrap();
            if event.topic == "backup.removable.media.changed" {
                refresh = Some(event);
            }
        }
    })
    .await
    .expect("mount change should produce a removable-media refresh");

    let refresh = refresh.unwrap();
    assert_eq!(refresh.source, "backup.removable");
    assert_eq!(refresh.payload, serde_json::json!({"state":"changed"}));
    assert!(!refresh.payload.to_string().contains("/host/private"));
    task.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn plugin_start_and_stop_manage_mount_event_listener_lifecycle() {
    let events = EventBus::new(8);
    let mut observer = events.subscribe();
    let plugin = BackupRemovablePlugin::new("/tmp/homekhelper-removable-source", "/tmp");
    plugin
        .init(PluginContext {
            events: events.clone(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();

    plugin.start().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while events.subscriber_count() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("plugin start should subscribe to managed-mount events");

    events.publish(Event::new(
        STORAGE_MOUNT_CHANGED_TOPIC,
        "storage.mount",
        serde_json::json!({"mount_path":"/private/mount"}),
    ));
    let mut refresh = None;
    tokio::time::timeout(Duration::from_secs(1), async {
        while refresh.is_none() {
            let event = observer.recv().await.unwrap();
            if event.topic == "backup.removable.media.changed" {
                refresh = Some(event);
            }
        }
    })
    .await
    .expect("plugin listener should forward a removable-media refresh");
    let refresh = refresh.unwrap();
    assert_eq!(refresh.payload, serde_json::json!({"state":"changed"}));
    assert!(!refresh.payload.to_string().contains("/private/mount"));

    plugin.stop().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while events.subscriber_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("plugin stop should release its event listener");

    plugin.start().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while events.subscriber_count() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("plugin start should recreate its event listener after restart");
    plugin.stop().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while events.subscriber_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("plugin stop should release the restarted event listener");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn lagged_mount_event_listener_requests_inventory_refresh() {
    let events = EventBus::new(4);
    let mut observer = events.subscribe();
    let task = tokio::spawn(removable_storage_mount_events(events.clone()));
    tokio::time::timeout(Duration::from_secs(1), async {
        while events.subscriber_count() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("mount-change listener should subscribe before the bounded burst");

    // Publish synchronously so the listener cannot drain the small ring between sends.
    for sequence in 0..8 {
        events.publish(Event::new(
            "unrelated.event",
            "test",
            serde_json::json!({"sequence":sequence}),
        ));
    }

    let mut refresh = None;
    tokio::time::timeout(Duration::from_secs(1), async {
        while refresh.is_none() {
            match observer.recv().await {
                Ok(event) if event.topic == "backup.removable.media.changed" => {
                    refresh = Some(event);
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("event bus closed before removable inventory refresh")
                }
            }
        }
    })
    .await
    .expect("a lagged listener should request a bounded inventory resynchronization");

    let refresh = refresh.unwrap();
    assert_eq!(refresh.source, "backup.removable");
    assert_eq!(refresh.payload, serde_json::json!({"state":"changed"}));
    task.abort();
    let _ = task.await;
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_backup_recovery_only_matches_old_provider_staging() {
    let uuid = Uuid::new_v4();
    let staging = format!(".homekhelper-00000000000000000001-{uuid}");
    assert!(is_removable_staging_name(&staging));
    assert!(!is_removable_staging_name("00000000000000000001"));
    assert!(!is_removable_staging_name(
        ".homekhelper-00000000000000000001-not-a-uuid"
    ));
    assert!(!is_removable_staging_name(&format!(
        ".homekhelper-00000000000000000001-{}-extra",
        uuid.hyphenated()
    )));

    let now = SystemTime::now();
    let threshold = now.checked_sub(STALE_STAGING_AGE).unwrap();
    let recent = now.checked_sub(Duration::from_secs(1)).unwrap();
    let future = now + Duration::from_secs(1);
    assert!(staging_entry_is_stale(threshold, now));
    assert!(!staging_entry_is_stale(recent, now));
    assert!(!staging_entry_is_stale(future, now));
}

struct FileWritePolicy {
    denied_resource: Option<String>,
}

struct StorageViewPolicy {
    allowed_mount_id: Option<String>,
}

#[async_trait]
impl InvocationAuthorizer for StorageViewPolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(match action {
            "backup.removable.view" => true,
            "storage.view" => self
                .allowed_mount_id
                .as_deref()
                .is_some_and(|mount_id| resource == format!("storage:volume:{mount_id}")),
            _ => false,
        })
    }
}

fn storage_view_context(allowed_mount_id: Option<&str>) -> InvocationContext {
    InvocationContext::new(
        Subject::bootstrap_admin(),
        Arc::new(StorageViewPolicy {
            allowed_mount_id: allowed_mount_id.map(str::to_owned),
        }),
    )
}

#[async_trait]
impl InvocationAuthorizer for FileWritePolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(match action {
            "storage.view" => true,
            "file.write" => self.denied_resource.as_deref() != Some(resource),
            _ => false,
        })
    }
}

struct RevokingFileWritePolicy {
    calls: AtomicUsize,
    allowed_calls: usize,
}

#[async_trait]
impl InvocationAuthorizer for RevokingFileWritePolicy {
    async fn can(&self, _: &str, action: &str) -> Result<bool> {
        if action == "storage.view" {
            return Ok(true);
        }
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(action == "file.write" && call < self.allowed_calls)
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

struct Mounted;
impl RemovableMountInspector for Mounted {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
        Ok(Some(test_mount_identity(mount)?))
    }
}

struct NamedRemovableMounts;

impl RemovableMountInspector for NamedRemovableMounts {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
        match mount.file_name().and_then(|name| name.to_str()) {
            Some("usb1" | "usb2") => Ok(Some(test_mount_identity(mount)?)),
            _ => Ok(None),
        }
    }
}

#[tokio::test]
async fn removable_mount_picker_and_plans_obey_storage_view_acl() {
    let root = root("authorized-removable-mounts");
    let source_root = root.join("source");
    let mount_root = root.join("mounts");
    fs::create_dir_all(&source_root).unwrap();
    fs::create_dir_all(mount_root.join("usb1")).unwrap();
    fs::create_dir_all(mount_root.join("usb2")).unwrap();
    fs::create_dir_all(mount_root.join("not-removable")).unwrap();

    let plugin = BackupRemovablePlugin::with_mount_inspector(
        source_root,
        mount_root.clone(),
        Arc::new(NamedRemovableMounts),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();

    let picker = plugin
        .invoke_with_context(
            "available_mounts",
            serde_json::json!({}),
            storage_view_context(Some("usb2")),
        )
        .await
        .unwrap();
    assert_eq!(picker, serde_json::json!([{ "id": "usb2" }]));
    assert!(!picker.to_string().contains(mount_root.to_str().unwrap()));
    let non_removable = plugin
        .invoke_with_context(
            "available_mounts",
            serde_json::json!({}),
            storage_view_context(Some("not-removable")),
        )
        .await
        .unwrap();
    assert_eq!(non_removable, serde_json::json!([]));

    let mut denied_plan = plan();
    denied_plan.mount_id = "usb1".into();
    let denied = plugin
        .invoke_with_context(
            "upsert",
            serde_json::to_value(&denied_plan).unwrap(),
            storage_view_context(Some("usb2")),
        )
        .await;
    assert!(denied.is_err());
    assert!(plugin.plan(&denied_plan.id).is_err());

    let mut allowed_plan = denied_plan.clone();
    allowed_plan.mount_id = "usb2".into();
    plugin
        .invoke_with_context(
            "upsert",
            serde_json::to_value(&allowed_plan).unwrap(),
            storage_view_context(Some("usb2")),
        )
        .await
        .unwrap();
    let visible = plugin
        .invoke_with_context(
            "list",
            serde_json::json!({}),
            storage_view_context(Some("usb2")),
        )
        .await
        .unwrap();
    assert_eq!(visible.as_array().unwrap().len(), 1);
    assert_eq!(visible[0]["mount_id"], "usb2");

    let hidden = plugin
        .invoke_with_context("list", serde_json::json!({}), storage_view_context(None))
        .await
        .unwrap();
    assert_eq!(hidden, serde_json::json!([]));
    fs::remove_dir_all(root).unwrap();
}

fn test_mount_identity(mount: &Path) -> Result<RemovableMountIdentity> {
    #[cfg(target_os = "linux")]
    {
        Ok(statx_removable_mount_identity(mount)?.1)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = mount;
        Ok(RemovableMountIdentity {
            unique_mount_id: 77,
            device_major_minor: "8:1".into(),
        })
    }
}
struct Unmounted;
impl RemovableMountInspector for Unmounted {
    fn removable_mount_identity(&self, _: &Path) -> Result<Option<RemovableMountIdentity>> {
        Ok(None)
    }
}

struct HotplugMountInspector(AtomicBool);
impl RemovableMountInspector for HotplugMountInspector {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
        self.0
            .load(Ordering::Acquire)
            .then(|| test_mount_identity(mount))
            .transpose()
    }
}

struct RemoveAfterMountChecks(AtomicUsize);
impl RemovableMountInspector for RemoveAfterMountChecks {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
        if self.0.fetch_add(1, Ordering::AcqRel) == 0 {
            Ok(Some(test_mount_identity(mount)?))
        } else {
            Ok(None)
        }
    }
}

struct ReplaceWithSameDeviceNumber(AtomicUsize);
impl RemovableMountInspector for ReplaceWithSameDeviceNumber {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
        let mut identity = test_mount_identity(mount)?;
        if self.0.fetch_add(1, Ordering::AcqRel) > 0 {
            identity.unique_mount_id = identity.unique_mount_id.saturating_add(1);
        }
        Ok(Some(RemovableMountIdentity {
            unique_mount_id: identity.unique_mount_id,
            device_major_minor: identity.device_major_minor,
        }))
    }
}

struct ReplaceAfterRestoreStaging(AtomicUsize);
impl RemovableMountInspector for ReplaceAfterRestoreStaging {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
        let mut identity = test_mount_identity(mount)?;
        if self.0.fetch_add(1, Ordering::SeqCst) >= 2 {
            identity.unique_mount_id = identity.unique_mount_id.saturating_add(1);
        }
        Ok(Some(identity))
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

fn plan() -> RemovableBackupPlan {
    RemovableBackupPlan {
        id: "usb-documents".into(),
        name: "USB documents".into(),
        mount_id: "usb1".into(),
        source: "documents".into(),
        destination: "homekhelper/documents".into(),
        enabled: true,
        keep_versions: Some(1),
    }
}
fn root(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("homekhelper-removable-{label}-{}", Uuid::new_v4()))
}

#[test]
fn staged_directory_sync_is_bottom_up_and_a_failure_stops_publication_work() {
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
            bail!("simulated removable-media sync failure")
        }
        Ok(())
    })
    .unwrap_err();
    assert!(error.chain().any(|cause| {
        cause
            .to_string()
            .contains("simulated removable-media sync failure")
    }));
    assert_eq!(attempted, vec![deep]);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[cfg(unix)]
#[test]
fn system_mount_inspection_requires_removable_sysfs_device() {
    use std::os::unix::fs::symlink;

    let root = root("sysfs");
    let mount = root.join("mount root/usb1");
    let sys = root.join("sys");
    let device = sys.join("devices/pci0000:00/usb1/block/sda/sda1");
    fs::create_dir_all(&mount).unwrap();
    fs::create_dir_all(&device).unwrap();
    fs::create_dir_all(device.parent().unwrap()).unwrap();
    fs::write(device.parent().unwrap().join("removable"), "1\n").unwrap();
    let dev_block = sys.join("dev/block");
    fs::create_dir_all(&dev_block).unwrap();
    let (current_mount_id, current_identity) = statx_removable_mount_identity(&mount).unwrap();
    symlink(
        &device,
        dev_block.join(&current_identity.device_major_minor),
    )
    .unwrap();
    let escaped_mount = mount.display().to_string().replace(' ', "\\040");
    let mountinfo = format!(
        "{current_mount_id} 1 {} / {escaped_mount} rw - ext4 /dev/sda1 rw\n",
        current_identity.device_major_minor
    );

    let identity = removable_mount_identity_from(&mount, &mountinfo, &dev_block, &sys)
        .unwrap()
        .unwrap();
    assert_eq!(
        identity.device_major_minor,
        current_identity.device_major_minor
    );
    assert_ne!(identity.unique_mount_id, 0);
    fs::write(device.parent().unwrap().join("removable"), "0\n").unwrap();
    assert!(!is_removable_mount_from(&mount, &mountinfo, &dev_block, &sys).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[cfg(unix)]
#[test]
fn removable_mount_inspection_follows_dm_crypt_backing_devices() {
    use std::os::unix::fs::symlink;

    let root = root("dm-removable");
    let mount = root.join("mount/usb-crypt");
    let sys = root.join("sys");
    let dm = sys.join("devices/virtual/block/dm-0");
    let usb_partition = sys.join("devices/pci0000:00/usb1/block/sda/sda1");
    let fixed_partition = sys.join("devices/pci0000:01/block/nvme0n1/nvme0n1p1");
    fs::create_dir_all(&mount).unwrap();
    fs::create_dir_all(dm.join("slaves")).unwrap();
    fs::create_dir_all(&usb_partition).unwrap();
    fs::create_dir_all(&fixed_partition).unwrap();
    fs::write(usb_partition.parent().unwrap().join("removable"), "1\n").unwrap();
    fs::write(fixed_partition.parent().unwrap().join("removable"), "0\n").unwrap();
    symlink(&usb_partition, dm.join("slaves/sda1")).unwrap();
    let dev_block = sys.join("dev/block");
    fs::create_dir_all(&dev_block).unwrap();
    let (current_mount_id, current_identity) = statx_removable_mount_identity(&mount).unwrap();
    symlink(&dm, dev_block.join(&current_identity.device_major_minor)).unwrap();
    let mountinfo = format!(
        "{current_mount_id} 1 {} / {} rw - ext4 /dev/mapper/backup rw\n",
        current_identity.device_major_minor,
        mount.display(),
    );

    assert!(is_removable_mount_from(&mount, &mountinfo, &dev_block, &sys).unwrap());

    // A mapper combining removable and fixed backing devices must fail closed.
    symlink(&fixed_partition, dm.join("slaves/nvme0n1p1")).unwrap();
    assert!(!is_removable_mount_from(&mount, &mountinfo, &dev_block, &sys).unwrap());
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
    let plugin = BackupRemovablePlugin::new("source", "mounts");
    assert_eq!(
        plugin
            .operation_resource("run", &serde_json::json!({"id":"usb-documents"}))
            .unwrap(),
        "backup.removable:usb-documents"
    );
    assert!(
        plugin
            .operation_resource("run", &serde_json::json!({"id":"../usb"}))
            .is_err()
    );
}

#[test]
fn missing_mount_error_includes_path_and_os_cause() {
    let root = root("missing-mount");
    let mount_root = root.join("mounts");
    fs::create_dir_all(&mount_root).unwrap();
    let error = removable_mount(&mount_root, "usb-missing", &Unmounted).unwrap_err();
    let message = error.to_string();
    assert!(message.contains(mount_root.join("usb-missing").to_str().unwrap()));
    assert!(message.contains("kind: NotFound"), "{message}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_requires_a_removable_mount_and_publishes_only_after_copy() {
    let root = root("copy");
    let data_root = root.join("data");
    let files_root = root.join("files");
    fs::create_dir_all(files_root.join("documents/nested")).unwrap();
    fs::write(files_root.join("documents/nested/a.txt"), b"safe").unwrap();
    fs::create_dir_all(root.join("mounts/usb1")).unwrap();
    let mut file_plan = plan();
    file_plan.source = "files/documents".into();
    let report = run_removable_backup_with_files(
        data_root.clone(),
        Some(files_root.clone()),
        root.join("mounts"),
        Arc::new(Mounted),
        file_plan.clone(),
    )
    .unwrap();
    let version = report["version"].as_str().unwrap();
    assert_eq!(
        fs::read(
            root.join("mounts/usb1/homekhelper/documents")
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
        run_removable_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            root.join("mounts"),
            Arc::new(Mounted),
            empty_prefix_plan,
        )
        .is_err()
    );
    assert!(
        run_removable_backup_with_files(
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
        run_removable_backup_with_files(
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
fn symlink_source_and_retention_entries_fail_closed() {
    use std::os::unix::fs::symlink;
    let root = root("symlink");
    fs::create_dir_all(root.join("source/documents")).unwrap();
    fs::create_dir_all(root.join("mounts/usb1/homekhelper/documents")).unwrap();
    symlink("/etc", root.join("source/documents/unsafe")).unwrap();
    assert!(
        run_removable_backup(
            root.join("source"),
            root.join("mounts"),
            Arc::new(Mounted),
            plan()
        )
        .is_err()
    );
    let destination = root.join("mounts/usb1/homekhelper/documents");
    fs::create_dir(destination.join("00000000000000000001")).unwrap();
    symlink("/tmp", destination.join("00000000000000000002")).unwrap();
    assert!(apply_retention(&destination, 1).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retention_rechecks_mount_after_version_verification_before_deleting() {
    let root = root("retention-mount-swap");
    let destination = root.join("destination");
    fs::create_dir_all(&destination).unwrap();
    for number in 1..=3 {
        let version_root = destination.join(format!("{number:020}"));
        fs::create_dir(&version_root).unwrap();
        let payload = format!("backup version {number}").into_bytes();
        fs::write(version_root.join("payload.txt"), &payload).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: payload.len() as u64,
                sha256: format!("{:x}", Sha256::digest(&payload)),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    }

    let mut mount_checks = 0;
    let error = apply_retention_with_mount_check(&destination, 1, None, || {
        mount_checks += 1;
        bail!("simulated removable mount replacement")
    })
    .unwrap_err();

    assert!(format!("{error:#}").contains("mount changed before retention deletion"));
    assert_eq!(mount_checks, 1);
    for number in 1..=3 {
        assert!(destination.join(format!("{number:020}")).is_dir());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retention_deletes_relative_to_pinned_directory_if_path_is_replaced() {
    let root = root("retention-pinned-directory");
    let destination = root.join("destination");
    let original_volume = root.join("original-volume");
    fs::create_dir_all(&destination).unwrap();
    for number in 1..=3 {
        let version_root = destination.join(format!("{number:020}"));
        fs::create_dir(&version_root).unwrap();
        let payload = format!("backup version {number}").into_bytes();
        fs::write(version_root.join("payload.txt"), &payload).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: payload.len() as u64,
                sha256: format!("{:x}", Sha256::digest(&payload)),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    }

    let mut replaced = false;
    let removed = apply_retention_with_mount_check(&destination, 1, None, || {
        if !replaced {
            // Simulate the mountpoint being replaced after the pathname check but before
            // unlinkat. The open directory descriptor must keep deletion on the old tree.
            fs::rename(&destination, &original_volume)?;
            fs::create_dir(&destination)?;
            fs::create_dir(destination.join("00000000000000000001"))?;
            fs::write(
                destination.join("00000000000000000001/untouched"),
                b"replacement volume",
            )?;
            replaced = true;
        }
        Ok(())
    })
    .unwrap();

    assert_eq!(removed, 2);
    assert!(!original_volume.join("00000000000000000001").exists());
    assert!(!original_volume.join("00000000000000000002").exists());
    assert!(original_volume.join("00000000000000000003").is_dir());
    assert_eq!(
        fs::read(destination.join("00000000000000000001/untouched")).unwrap(),
        b"replacement volume"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_hot_unplug_during_copy_never_publishes_or_deletes_by_mountpoint_path() {
    let root = root("hot-unplug-during-copy");
    let source = root.join("source/documents");
    let destination = root.join("mounts/usb1/homekhelper/documents");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&destination).unwrap();
    fs::write(source.join("payload.txt"), b"copy me").unwrap();
    fs::write(destination.join("preexisting.txt"), b"leave this intact").unwrap();
    let inspector = Arc::new(RemoveAfterMountChecks(AtomicUsize::new(0)));

    let result = run_removable_backup(
        root.join("source"),
        root.join("mounts"),
        inspector.clone(),
        plan(),
    );

    assert!(result.is_err());
    assert!(inspector.0.load(Ordering::Acquire) >= 2);
    assert_eq!(
        fs::read(destination.join("preexisting.txt")).unwrap(),
        b"leave this intact"
    );
    assert!(
        fs::read_dir(&destination)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .all(|entry| !is_version(&entry.file_name().to_string_lossy()))
    );
    // The mount disappeared, so the provider deliberately leaves any partial staging tree
    // alone rather than deleting through a path that may now resolve to another filesystem.
    assert!(
        fs::read_dir(&destination)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with(".homekhelper-"))
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn pinned_backup_destination_writes_to_original_media_after_mountpoint_replacement() {
    let root = root("pinned-backup-destination");
    let mount = root.join("mounts/usb1");
    let replaced_media = root.join("removed-media");
    fs::create_dir_all(&mount).unwrap();
    let identity = test_mount_identity(&mount).unwrap();
    let pinned_mount = RetentionDirectory::open(&mount, Some(&identity)).unwrap();
    let pinned_destination =
        destination_directory_on_pinned_mount(&pinned_mount, "homekhelper/documents", &identity)
            .unwrap();

    // Model unmounting the removable device and exposing a different directory at its old
    // mountpoint. Writes through the retained destination handle must stay on the old tree.
    fs::rename(&mount, &replaced_media).unwrap();
    fs::create_dir(&mount).unwrap();
    let staging = pinned_destination.path().join(".homekhelper-staging");
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("payload.txt"), b"pinned media").unwrap();

    assert_eq!(
        fs::read(replaced_media.join("homekhelper/documents/.homekhelper-staging/payload.txt"))
            .unwrap(),
        b"pinned media"
    );
    assert!(fs::read_dir(&mount).unwrap().next().is_none());
    drop(pinned_destination);
    drop(pinned_mount);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_rejects_replacement_mount_with_reused_device_number() {
    let root = root("replaced-mount-during-copy");
    let source = root.join("source/documents");
    let destination = root.join("mounts/usb1/homekhelper/documents");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&destination).unwrap();
    fs::write(source.join("payload.txt"), b"copy me").unwrap();
    fs::write(destination.join("preexisting.txt"), b"leave this intact").unwrap();
    let inspector = Arc::new(ReplaceWithSameDeviceNumber(AtomicUsize::new(0)));

    let error = run_removable_backup(
        root.join("source"),
        root.join("mounts"),
        inspector.clone(),
        plan(),
    )
    .unwrap_err();

    assert!(format!("{error:#}").contains("identity changed"));
    assert!(inspector.0.load(Ordering::Acquire) >= 2);
    assert_eq!(
        fs::read(destination.join("preexisting.txt")).unwrap(),
        b"leave this intact"
    );
    let entries = fs::read_dir(&destination)
        .unwrap()
        .filter_map(std::result::Result::ok)
        .collect::<Vec<_>>();
    assert!(
        entries
            .iter()
            .all(|entry| !is_version(&entry.file_name().to_string_lossy()))
    );
    assert!(entries.iter().any(|entry| {
        entry
            .file_name()
            .to_string_lossy()
            .starts_with(".homekhelper-")
    }));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn removable_backup_manifest_detects_changed_missing_and_unlisted_files() {
    let root = root("integrity");
    let source_root = root.join("source");
    let files_root = root.join("files");
    let mount_root = root.join("mounts");
    let source = source_root.join("documents/nested");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&files_root).unwrap();
    fs::write(source.join("notes.txt"), b"verified removable backup").unwrap();
    fs::create_dir_all(mount_root.join("usb1")).unwrap();
    let plugin = BackupRemovablePlugin::with_mount_inspector(
        source_root.clone(),
        mount_root.clone(),
        Arc::new(Mounted),
    )
    .with_files_root(files_root.clone());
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
    let result = plugin
        .invoke("run", serde_json::json!({"id":"usb-documents"}))
        .await
        .unwrap();
    let version = result["version"].as_str().unwrap();
    let version_root = mount_root.join("usb1/homekhelper/documents").join(version);
    let manifest = verify_backup_version(&version_root).unwrap();
    assert_eq!(manifest.files.len(), 1);
    assert_eq!(manifest.files[0].path, "nested/notes.txt");
    assert_eq!(
        manifest.files[0].size,
        b"verified removable backup".len() as u64
    );
    let verified = plugin
        .invoke(
            "verify",
            serde_json::json!({"id":"usb-documents","version":version}),
        )
        .await
        .unwrap();
    assert_eq!(verified["files_verified"], 1);
    assert_eq!(
        verified["bytes_verified"],
        b"verified removable backup".len()
    );

    assert!(
        plugin
            .invoke("restore", serde_json::json!({}))
            .await
            .is_err()
    );
    let denied_restore = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"usb-documents",
                "version":version,
                "destination":"files/denied-restore",
            }),
            file_write_context(Some("file:/denied-restore/nested/notes.txt")),
        )
        .await;
    assert!(denied_restore.is_err());
    assert!(!files_root.join("denied-restore").exists());

    let denied_nested_directory = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"usb-documents",
                "version":version,
                "destination":"files/denied-restore-directory",
            }),
            file_write_context(Some("file:/denied-restore-directory/nested")),
        )
        .await;
    assert!(denied_nested_directory.is_err());
    assert!(!files_root.join("denied-restore-directory").exists());

    let restored = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"usb-documents",
                "version":version,
                "destination":"files/restored-documents",
                "overwrite":false,
            }),
            file_write_context(None),
        )
        .await
        .unwrap();
    assert_eq!(restored["overwrite_policy"], "never");
    assert_eq!(restored["files_restored"], 1);
    assert_eq!(
        restored["bytes_restored"],
        b"verified removable backup".len()
    );
    assert_eq!(
        fs::read(files_root.join("restored-documents/nested/notes.txt")).unwrap(),
        b"verified removable backup"
    );
    assert!(
        plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":version,
                    "destination":"files/restored-documents",
                    "overwrite":false,
                }),
                file_write_context(None),
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":version,
                    "destination":"would-overwrite",
                    "overwrite":true,
                }),
                file_write_context(None),
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":version,
                    "destination":"files/../outside",
                }),
                file_write_context(None),
            )
            .await
            .is_err()
    );

    let backed_up_file = version_root.join("nested/notes.txt");
    fs::write(&backed_up_file, b"tampered").unwrap();
    assert!(verify_backup_version(&version_root).is_err());
    assert!(
        plugin
            .invoke(
                "verify",
                serde_json::json!({"id":"usb-documents","version":version}),
            )
            .await
            .is_err()
    );
    let tampered_restore_error = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"usb-documents",
                "version":version,
                "destination":"files/restore-tampered",
            }),
            file_write_context(None),
        )
        .await
        .unwrap_err();
    let tampered_restore_chain = format!("{tampered_restore_error:#}");
    assert!(
        tampered_restore_chain
            .contains("removable-media backup file size does not match its manifest"),
        "{tampered_restore_chain}"
    );
    assert!(!files_root.join("restore-tampered").exists());
    assert!(fs::read_dir(&files_root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("homekhelper-removable-restore")
    }));
    fs::write(&backed_up_file, b"verified removable backup").unwrap();
    fs::remove_file(&backed_up_file).unwrap();
    assert!(verify_backup_version(&version_root).is_err());
    fs::write(&backed_up_file, b"verified removable backup").unwrap();
    fs::write(version_root.join("unlisted.txt"), b"extra").unwrap();
    assert!(verify_backup_version(&version_root).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn removable_restore_rejects_symlinked_managed_parent_and_traversal() {
    use std::os::unix::fs::symlink;

    let root = root("restore-path");
    let managed = root.join("managed");
    let outside = root.join("outside");
    fs::create_dir_all(&managed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, managed.join("redirect")).unwrap();

    assert!(resolve_restore_target(&managed, None, "redirect/escape").is_err());
    assert!(resolve_restore_target(&managed, None, "../outside/escape").is_err());
    assert!(resolve_restore_target(&managed, None, "/tmp/escape").is_err());
    assert!(!outside.join("escape").exists());

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn failed_removable_restore_stage_is_rolled_back_after_source_changes() {
    use std::os::unix::fs::symlink;

    let root = root("restore-rollback");
    let version_root = root.join("usb/version");
    let managed_root = root.join("managed");
    let payload = version_root.join("nested/notes.txt");
    fs::create_dir_all(payload.parent().unwrap()).unwrap();
    fs::create_dir_all(&managed_root).unwrap();
    fs::write(&payload, b"stable bytes").unwrap();
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        files: vec![BackupManifestFile {
            path: "nested/notes.txt".into(),
            size: b"stable bytes".len() as u64,
            sha256: format!("{:x}", Sha256::digest(b"stable bytes")),
        }],
    };
    fs::write(
        version_root.join(MANIFEST_NAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let verified = verify_backup_version(&version_root).unwrap();

    fs::remove_file(&payload).unwrap();
    symlink(root.join("outside-file"), &payload).unwrap();
    let staging = managed_root.join(".restore.homekhelper-removable-restore-test.staging");
    let target = managed_root.join("restore");
    assert!(stage_restore_version(&version_root, &staging, &verified).is_err());
    assert!(!staging.exists());
    assert!(!target.exists());

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn removable_restore_refuses_special_files_in_a_version() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    let root = root("restore-special");
    let version_root = root.join("usb/version");
    fs::create_dir_all(&version_root).unwrap();
    let fifo = version_root.join("pipe");
    let fifo_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `fifo_path` is a live, NUL-terminated absolute path for this call. The FIFO is
    // created only inside this test's temporary directory and is never opened.
    assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        files: Vec::new(),
    };
    fs::write(
        version_root.join(MANIFEST_NAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    assert!(verify_backup_version(&version_root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn plans_are_persistent_and_mount_paths_are_hidden() {
    let root = root("state");
    fs::create_dir_all(root.join("source/documents")).unwrap();
    fs::create_dir_all(root.join("mounts/usb1")).unwrap();
    let plugin = BackupRemovablePlugin::with_mount_inspector(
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
    let listed = plugin
        .invoke_with_context(
            "list",
            serde_json::json!({}),
            storage_view_context(Some("usb1")),
        )
        .await
        .unwrap();
    assert_eq!(listed[0]["mount_id"], "usb1");
    assert!(listed[0].get("mount_path").is_none());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn removable_backup_listing_tracks_hotplug_without_dropping_plans() {
    let root = root("hotplug-listing");
    fs::create_dir_all(root.join("source/documents")).unwrap();
    fs::create_dir_all(root.join("mounts/usb1")).unwrap();
    let inspector = Arc::new(HotplugMountInspector(AtomicBool::new(true)));
    let plugin = BackupRemovablePlugin::with_mount_inspector(
        root.join("source"),
        root.join("mounts"),
        inspector.clone(),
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

    let online = plugin
        .invoke_with_context(
            "list",
            serde_json::json!({}),
            storage_view_context(Some("usb1")),
        )
        .await
        .unwrap();
    assert_eq!(online[0]["mount_available"], true);
    assert_eq!(online[0]["id"], "usb-documents");

    inspector.0.store(false, Ordering::Release);
    let unplugged = plugin
        .invoke_with_context(
            "list",
            serde_json::json!({}),
            storage_view_context(Some("usb1")),
        )
        .await
        .unwrap();
    assert_eq!(unplugged[0]["mount_available"], false);
    assert_eq!(unplugged[0]["id"], "usb-documents");
    assert!(!unplugged.to_string().contains("/mounts/usb1"));

    inspector.0.store(true, Ordering::Release);
    let reconnected = plugin
        .invoke_with_context(
            "list",
            serde_json::json!({}),
            storage_view_context(Some("usb1")),
        )
        .await
        .unwrap();
    assert_eq!(reconnected[0]["mount_available"], true);
    assert_eq!(reconnected[0]["id"], "usb-documents");
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn removable_version_operations_refuse_a_disconnected_mount() {
    let root = root("hotplug-operations-offline");
    fs::create_dir_all(root.join("source/documents")).unwrap();
    fs::create_dir_all(root.join("mounts/usb1/homekhelper/documents")).unwrap();
    let plugin = BackupRemovablePlugin::with_mount_inspector(
        root.join("source"),
        root.join("mounts"),
        Arc::new(HotplugMountInspector(AtomicBool::new(false))),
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

    for (operation, input) in [
        ("list_versions", serde_json::json!({"id":"usb-documents"})),
        (
            "verify",
            serde_json::json!({"id":"usb-documents","version":"00000000000000000001"}),
        ),
    ] {
        let error = plugin.invoke(operation, input).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not an active removable filesystem mount"),
            "{operation} returned an unclear offline error: {error:#}"
        );
    }
    assert!(
        fs::read_dir(root.join("mounts/usb1/homekhelper/documents"))
            .unwrap()
            .next()
            .is_none()
    );
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn removable_version_readers_refuse_a_mount_replaced_during_inspection() {
    for operation in ["list_versions", "verify"] {
        let root = root(&format!("version-reader-mount-swap-{operation}"));
        let source_root = root.join("source");
        let mount_root = root.join("mounts");
        let plan = plan();
        let version_root = mount_root
            .join(&plan.mount_id)
            .join(&plan.destination)
            .join("00000000000000000001");
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(&version_root).unwrap();
        fs::write(version_root.join("payload.txt"), b"version payload").unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: b"version payload".len() as u64,
                sha256: format!("{:x}", Sha256::digest(b"version payload")),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            source_root,
            mount_root,
            Arc::new(ReplaceWithSameDeviceNumber(AtomicUsize::new(0))),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan).unwrap())
            .await
            .unwrap();

        let input = if operation == "list_versions" {
            serde_json::json!({"id":"usb-documents"})
        } else {
            serde_json::json!({
                "id":"usb-documents",
                "version":"00000000000000000001"
            })
        };
        let error = plugin.invoke(operation, input).await.unwrap_err();

        assert!(
            format!("{error:#}").contains("identity changed")
                || format!("{error:#}").contains("replaced mount"),
            "{operation} did not report a replaced removable mount: {error:#}"
        );
        fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test]
async fn restore_refuses_replacement_media_after_acl_preflight() {
    let root = root("restore-replaced-media");
    let data_root = root.join("managed");
    let mount_root = root.join("mounts");
    let destination = mount_root.join("usb1/homekhelper/documents");
    let version_root = destination.join("00000000000000000001");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&version_root).unwrap();
    fs::write(
        version_root.join("payload.txt"),
        b"verified restore payload",
    )
    .unwrap();
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        files: vec![BackupManifestFile {
            path: "payload.txt".into(),
            size: b"verified restore payload".len() as u64,
            sha256: format!("{:x}", Sha256::digest(b"verified restore payload")),
        }],
    };
    fs::write(
        version_root.join(MANIFEST_NAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let plugin = BackupRemovablePlugin::with_mount_inspector(
        data_root.clone(),
        mount_root,
        Arc::new(ReplaceWithSameDeviceNumber(AtomicUsize::new(0))),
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

    let error = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"usb-documents",
                "version":"00000000000000000001",
                "destination":"restored-copy",
                "overwrite":false
            }),
            file_write_context(None),
        )
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("mount identity changed"));
    assert!(!data_root.join("restored-copy").exists());
    assert!(fs::read_dir(&data_root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("homekhelper-removable-restore")
    }));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn restore_rechecks_acl_after_staging_and_cleans_up_on_revocation() {
    let root = root("restore-acl-revoked");
    let data_root = root.join("managed");
    let mount_root = root.join("mounts");
    let version_root = mount_root.join("usb1/homekhelper/documents/00000000000000000001");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&version_root).unwrap();
    let content = b"verified restore payload";
    fs::write(version_root.join("payload.txt"), content).unwrap();
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        files: vec![BackupManifestFile {
            path: "payload.txt".into(),
            size: content.len() as u64,
            sha256: format!("{:x}", Sha256::digest(content)),
        }],
    };
    fs::write(
        version_root.join(MANIFEST_NAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let plugin = BackupRemovablePlugin::with_mount_inspector(
        data_root.clone(),
        mount_root,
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

    let policy = Arc::new(RevokingFileWritePolicy {
        // Simulate the invocation's original ACL preflight having consumed two policy
        // evaluations. The cached grants below must not survive the post-stage revalidation.
        calls: AtomicUsize::new(2),
        allowed_calls: 2,
    });
    let authorized = restore_acl_resources("restored-copy", &manifest.files).unwrap();
    let context = InvocationContext::new(Subject::bootstrap_admin(), policy.clone())
        .with_authorized_decisions(authorized.into_iter().map(|resource| {
            homekhelper_plugin_api::InvocationAuthorizationDecision {
                resource,
                action: "file.write".into(),
                allowed: true,
            }
        }))
        .unwrap();
    let error = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"usb-documents",
                "version":"00000000000000000001",
                "destination":"restored-copy",
                "overwrite":false
            }),
            context,
        )
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("authorization was revoked"));
    assert_eq!(policy.calls.load(Ordering::SeqCst), 3);
    assert!(!data_root.join("restored-copy").exists());
    assert!(fs::read_dir(&data_root).unwrap().next().is_none());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn restore_refuses_mount_replacement_after_staging_and_cleans_up() {
    let root = root("restore-replaced-after-stage");
    let data_root = root.join("managed");
    let mount_root = root.join("mounts");
    let version_root = mount_root.join("usb1/homekhelper/documents/00000000000000000001");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&version_root).unwrap();
    let content = b"verified restore payload";
    fs::write(version_root.join("payload.txt"), content).unwrap();
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        files: vec![BackupManifestFile {
            path: "payload.txt".into(),
            size: content.len() as u64,
            sha256: format!("{:x}", Sha256::digest(content)),
        }],
    };
    fs::write(
        version_root.join(MANIFEST_NAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let plugin = BackupRemovablePlugin::with_mount_inspector(
        data_root.clone(),
        mount_root,
        Arc::new(ReplaceAfterRestoreStaging(AtomicUsize::new(0))),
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

    let error = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id":"usb-documents",
                "version":"00000000000000000001",
                "destination":"restored-copy",
                "overwrite":false
            }),
            file_write_context(None),
        )
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("mount identity changed"));
    assert!(!data_root.join("restored-copy").exists());
    assert!(fs::read_dir(&data_root).unwrap().next().is_none());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_restore_publish_removes_staging_without_replacing_destination() {
    let root = root("restore-publish-collision");
    let data_root = root.join("managed");
    let version_root = root.join("version");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&version_root).unwrap();
    let content = b"verified restore payload";
    fs::write(version_root.join("payload.txt"), content).unwrap();
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        files: vec![BackupManifestFile {
            path: "payload.txt".into(),
            size: content.len() as u64,
            sha256: format!("{:x}", Sha256::digest(content)),
        }],
    };
    fs::write(
        version_root.join(MANIFEST_NAME),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let resources = vec![
        "file:/restored-copy".to_owned(),
        "file:/restored-copy/payload.txt".to_owned(),
    ];
    let prepared =
        prepare_restore_version(&version_root, &data_root, None, "restored-copy", &resources)
            .unwrap();
    let staging = prepared.staging_guard.staging.clone();
    let target = data_root.join("restored-copy");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("preserve.txt"), b"keep existing content").unwrap();

    let error = publish_prepared_restore(prepared).unwrap_err();

    assert!(format!("{error:#}").contains("without replacing existing data"));
    assert!(!staging.exists());
    assert_eq!(
        fs::read(target.join("preserve.txt")).unwrap(),
        b"keep existing content"
    );
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn app_volume_lease_is_released_only_after_removable_version_publish() {
    let root = root("volume-source");
    let snapshot = root
        .join(".homekhelper-backup-snapshots")
        .join("123e4567-e89b-42d3-a456-426614174000");
    let publication_root = root.join("mounts/usb1/homekhelper/documents");
    fs::create_dir_all(&snapshot).unwrap();
    fs::write(snapshot.join("config.db"), b"snapshot config").unwrap();
    fs::create_dir_all(root.join("mounts/usb1")).unwrap();
    let manager = Arc::new(AppVolumeSnapshotFixture {
        path: snapshot.clone(),
        publication_root,
        releases: AtomicUsize::new(0),
        published_at_release: AtomicBool::new(false),
    });
    let plugin = BackupRemovablePlugin::with_mount_inspector(
        root.join("source"),
        root.join("mounts"),
        Arc::new(Mounted),
    )
    .with_snapshot_manager(manager.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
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
        .invoke("run", serde_json::json!({"id":"usb-documents"}))
        .await
        .unwrap();

    assert!(result["version"].as_str().is_some());
    assert_eq!(manager.releases.load(Ordering::Acquire), 1);
    assert!(manager.published_at_release.load(Ordering::Acquire));
    assert!(!snapshot.exists());
    fs::remove_dir_all(root).unwrap();
}
