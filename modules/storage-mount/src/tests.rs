use super::*;
use std::sync::Mutex;

struct MockManager(Mutex<Vec<String>>);

#[async_trait]
impl StorageMountManager for MockManager {
    async fn mount(&self, command: StorageMountCommand) -> Result<PathBuf> {
        self.0.lock().unwrap().push(format!("mount:{}", command.id));
        Ok(PathBuf::from(format!(
            "/mnt/homekhelper/storage/{}",
            command.id
        )))
    }

    async fn unmount(&self, command: StorageUnmountCommand) -> Result<bool> {
        self.0
            .lock()
            .unwrap()
            .push(format!("unmount:{}", command.id));
        Ok(false)
    }

    async fn recover(&self, command: StorageMountRecoveryCommand) -> Result<(PathBuf, bool)> {
        self.0
            .lock()
            .unwrap()
            .push(format!("recover:{}", command.id));
        Ok((
            PathBuf::from(format!("/mnt/homekhelper/storage/{}", command.id)),
            false,
        ))
    }

    async fn list(&self) -> Result<Vec<ManagedStorageMount>> {
        Ok(Vec::new())
    }

    async fn inspect_btrfs(&self, id: String) -> Result<BtrfsMountDiagnostics> {
        self.0.lock().unwrap().push(format!("inspect:{id}"));
        Ok(BtrfsMountDiagnostics {
            id,
            filesystem_uuid: "test-uuid".into(),
            mount_path: PathBuf::from("/mnt/homekhelper/storage/test"),
            filesystem_usage: "usage".into(),
            device_stats: "stats".into(),
            subvolumes: "subvolumes".into(),
        })
    }
}

#[tokio::test]
async fn resource_scopes_mount_unmount_and_recovery_to_the_selected_volume() {
    let plugin = StorageMountPlugin::new(Arc::new(MockManager(Mutex::new(Vec::new()))));
    let mount = serde_json::json!({
        "id":"media-disk",
        "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
        "filesystem":"btrfs"
    });
    assert_eq!(
        plugin.operation_resource("mount", &mount).unwrap(),
        "storage:volume:media-disk"
    );
    assert_eq!(
        plugin
            .operation_resource("unmount", &serde_json::json!({"id":"media-disk"}))
            .unwrap(),
        "storage:volume:media-disk"
    );
    assert_eq!(
        plugin
            .operation_resource("recover", &serde_json::json!({"id":"media-disk"}))
            .unwrap(),
        "storage:volume:media-disk"
    );
    assert_eq!(
        plugin
            .operation_resource("inspect_btrfs", &serde_json::json!({"id":"media-disk"}))
            .unwrap(),
        "storage:volume:media-disk"
    );
    assert!(
        plugin
            .operation_resource(
                "inspect_btrfs",
                &serde_json::json!({"id":"media-disk","path":"/"})
            )
            .is_err()
    );
    assert_eq!(
        plugin
            .operation_resource("list", &serde_json::json!({}))
            .unwrap(),
        "storage:mounts"
    );
    assert!(
        plugin
            .operation_resource(
                "mount",
                &serde_json::json!({
                    "id":"../media",
                    "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
                    "filesystem":"btrfs"
                })
            )
            .is_err()
    );
    assert!(
        plugin
            .operation_resource("list", &serde_json::json!({"path":"/"}))
            .is_err()
    );
    assert!(
        plugin
            .operation_resource(
                "unmount",
                &serde_json::json!({"id":"media-disk","path":"/"})
            )
            .is_err()
    );
}

#[tokio::test]
async fn btrfs_inspection_returns_only_helper_diagnostics_for_the_selected_volume() {
    let manager = Arc::new(MockManager(Mutex::new(Vec::new())));
    let plugin = StorageMountPlugin::new(manager.clone());
    let result = plugin
        .invoke("inspect_btrfs", serde_json::json!({"id":"media-disk"}))
        .await
        .unwrap();
    assert_eq!(result["id"], "media-disk");
    assert_eq!(result["filesystem_usage"], "usage");
    assert_eq!(
        manager.0.lock().unwrap().as_slice(),
        &["inspect:media-disk"]
    );
}

#[tokio::test]
async fn mount_response_uses_only_the_helper_returned_managed_path() {
    let manager = Arc::new(MockManager(Mutex::new(Vec::new())));
    let plugin = StorageMountPlugin::new(manager.clone());
    let result = plugin
        .invoke(
            "mount",
            serde_json::json!({
                "id":"media-disk",
                "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
                "filesystem":"ext4"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["mount_path"], "/mnt/homekhelper/storage/media-disk");
    let calls = manager.0.lock().unwrap();
    assert_eq!(calls.as_slice(), ["mount:media-disk"]);
}

#[tokio::test]
async fn successful_mount_lifecycle_publishes_path_free_refresh_events() {
    let events = EventBus::default();
    let mut receiver = events.subscribe();
    let plugin = StorageMountPlugin::new(Arc::new(MockManager(Mutex::new(Vec::new()))));
    *plugin.events.write().unwrap() = Some(events);

    let mount = serde_json::json!({
        "id":"media-disk",
        "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
        "filesystem":"btrfs"
    });
    plugin.invoke("mount", mount).await.unwrap();
    plugin
        .invoke("unmount", serde_json::json!({"id":"media-disk"}))
        .await
        .unwrap();
    plugin
        .invoke("recover", serde_json::json!({"id":"media-disk"}))
        .await
        .unwrap();

    for _ in 0..3 {
        let event = receiver.try_recv().unwrap();
        assert_eq!(event.topic, STORAGE_MOUNT_CHANGED_TOPIC);
        assert_eq!(event.source, "storage.mount");
        assert_eq!(event.payload, serde_json::json!({"state":"changed"}));
        assert!(!event.payload.to_string().contains("media-disk"));
        assert!(!event.payload.to_string().contains("/mnt/"));
    }
    assert!(receiver.try_recv().is_err());
}

#[tokio::test]
async fn failed_mount_does_not_publish_refresh_event() {
    struct FailingManager;
    #[async_trait]
    impl StorageMountManager for FailingManager {
        async fn mount(&self, _: StorageMountCommand) -> Result<PathBuf> {
            bail!("simulated mount failure")
        }

        async fn unmount(&self, _: StorageUnmountCommand) -> Result<bool> {
            bail!("not used")
        }

        async fn recover(&self, _: StorageMountRecoveryCommand) -> Result<(PathBuf, bool)> {
            bail!("not used")
        }

        async fn list(&self) -> Result<Vec<ManagedStorageMount>> {
            Ok(Vec::new())
        }
    }

    let events = EventBus::default();
    let mut receiver = events.subscribe();
    let plugin = StorageMountPlugin::new(Arc::new(FailingManager));
    *plugin.events.write().unwrap() = Some(events);
    let result = plugin
        .invoke(
            "mount",
            serde_json::json!({
                "id":"media-disk",
                "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
                "filesystem":"btrfs"
            }),
        )
        .await;

    assert!(result.is_err());
    assert!(receiver.try_recv().is_err());
}

#[tokio::test]
async fn list_operation_requires_authorization_context() {
    let plugin = StorageMountPlugin::new(Arc::new(MockManager(Mutex::new(Vec::new()))));
    assert!(plugin.invoke("list", serde_json::json!({})).await.is_err());
}

#[tokio::test]
async fn mount_inventory_filters_volume_ids_and_paths_by_acl() {
    use homekhelper_auth::Subject;
    use homekhelper_plugin_api::{
        InvocationAuthorizationDecision, InvocationAuthorizer, InvocationContext,
    };

    struct DenyAll;
    #[async_trait]
    impl InvocationAuthorizer for DenyAll {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(false)
        }
    }

    struct InventoryManager;
    #[async_trait]
    impl StorageMountManager for InventoryManager {
        async fn mount(&self, _: StorageMountCommand) -> Result<PathBuf> {
            bail!("not used")
        }

        async fn unmount(&self, _: StorageUnmountCommand) -> Result<bool> {
            bail!("not used")
        }

        async fn recover(&self, _: StorageMountRecoveryCommand) -> Result<(PathBuf, bool)> {
            bail!("not used")
        }

        async fn list(&self) -> Result<Vec<ManagedStorageMount>> {
            Ok(vec![
                ManagedStorageMount {
                    id: "family".into(),
                    filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
                    filesystem: homekhelper_privileged::ManagedStorageFilesystem::Btrfs,
                    mount_path: "/mnt/homekhelper/storage/family".into(),
                    mounted: true,
                },
                ManagedStorageMount {
                    id: "private".into(),
                    filesystem_uuid: "abcdef12-abcd-90ef-1234-567890abcdef".into(),
                    filesystem: homekhelper_privileged::ManagedStorageFilesystem::Ext4,
                    mount_path: "/mnt/homekhelper/storage/private".into(),
                    mounted: false,
                },
            ])
        }
    }

    let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyAll))
        .with_authorized_decisions([
            InvocationAuthorizationDecision {
                resource: "storage:volume:family".into(),
                action: "storage.view".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "storage:volume:private".into(),
                action: "storage.view".into(),
                allowed: false,
            },
        ])
        .unwrap();
    let plugin = StorageMountPlugin::new(Arc::new(InventoryManager));
    let visible = plugin
        .invoke_with_context("list", serde_json::json!({}), context)
        .await
        .unwrap();

    assert_eq!(visible.as_array().unwrap().len(), 1);
    assert_eq!(visible[0]["id"], "family");
    assert_eq!(visible[0]["mount_path"], "/mnt/homekhelper/storage/family");
    assert_eq!(
        visible[0]["filesystem_uuid"],
        "12345678-abcd-90ef-1234-567890abcdef"
    );
}

#[tokio::test]
async fn explicit_recovery_only_selects_a_registered_opaque_id() {
    let manager = Arc::new(MockManager(Mutex::new(Vec::new())));
    let plugin = StorageMountPlugin::new(manager.clone());
    let result = plugin
        .invoke("recover", serde_json::json!({"id":"media-disk"}))
        .await
        .unwrap();
    assert_eq!(
        result,
        serde_json::json!({
            "id":"media-disk",
            "mount_path":"/mnt/homekhelper/storage/media-disk",
            "mounted":true,
            "already_mounted":false
        })
    );
    assert_eq!(manager.0.lock().unwrap().as_slice(), ["recover:media-disk"]);
    assert!(
        StorageMountPlugin::recovery_command(&serde_json::json!({
            "id":"media-disk",
            "mount_path":"/tmp"
        }))
        .is_err()
    );
}
