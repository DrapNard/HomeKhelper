//! Optional Linux mount provider. It accepts stable filesystem UUIDs and opaque volume ids;
//! source paths, mountpoints and options are exclusively derived by the privileged helper.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_events::{Event, EventBus, STORAGE_MOUNT_CHANGED_TOPIC};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_privileged::{
    BtrfsMountDiagnostics, ManagedStorageMount, PrivilegedRequest, PrivilegedResponse,
    StorageMountCommand, StorageMountRecoveryCommand, StorageUnmountCommand,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_TIMEOUT: Duration = Duration::from_secs(65);

#[async_trait]
pub trait StorageMountManager: Send + Sync {
    async fn mount(&self, command: StorageMountCommand) -> Result<PathBuf>;
    async fn unmount(&self, command: StorageUnmountCommand) -> Result<bool>;
    async fn recover(&self, command: StorageMountRecoveryCommand) -> Result<(PathBuf, bool)>;
    async fn list(&self) -> Result<Vec<ManagedStorageMount>>;
    async fn inspect_btrfs(&self, _: String) -> Result<BtrfsMountDiagnostics> {
        bail!("Btrfs diagnostics are unavailable")
    }
}

pub struct UnixSocketStorageMountManager {
    socket: PathBuf,
}

impl UnixSocketStorageMountManager {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn request(&self, request: PrivilegedRequest) -> Result<PrivilegedResponse> {
        let bytes = serde_json::to_vec(&request)?;
        if bytes.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("storage mount request exceeds the helper limit")
        }
        tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .context("connect to privileged storage mount helper")?;
            stream.write_all(&bytes).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("storage mount helper response exceeds its limit")
            }
            let response: PrivilegedResponse = serde_json::from_slice(&response)
                .context("decode privileged storage mount response")?;
            if let PrivilegedResponse::Rejected { message } = &response {
                bail!("privileged storage mount request rejected: {message}")
            }
            Ok(response)
        })
        .await
        .context("storage mount helper timed out")?
    }
}

#[async_trait]
impl StorageMountManager for UnixSocketStorageMountManager {
    async fn mount(&self, command: StorageMountCommand) -> Result<PathBuf> {
        match self
            .request(PrivilegedRequest::MountStorage { command })
            .await?
        {
            PrivilegedResponse::StorageMounted { mount_path, .. } => Ok(mount_path),
            _ => bail!("privileged helper returned an unexpected mount response"),
        }
    }

    async fn unmount(&self, command: StorageUnmountCommand) -> Result<bool> {
        match self
            .request(PrivilegedRequest::UnmountStorage { command })
            .await?
        {
            PrivilegedResponse::StorageUnmounted {
                already_unmounted, ..
            } => Ok(already_unmounted),
            _ => bail!("privileged helper returned an unexpected unmount response"),
        }
    }

    async fn recover(&self, command: StorageMountRecoveryCommand) -> Result<(PathBuf, bool)> {
        match self
            .request(PrivilegedRequest::RecoverStorageMount { command })
            .await?
        {
            PrivilegedResponse::StorageMountRecovered {
                mount_path,
                already_mounted,
                ..
            } => Ok((mount_path, already_mounted)),
            _ => bail!("privileged helper returned an unexpected recovery response"),
        }
    }

    async fn list(&self) -> Result<Vec<ManagedStorageMount>> {
        match self.request(PrivilegedRequest::ListStorageMounts).await? {
            PrivilegedResponse::StorageMounts { mounts } => Ok(mounts),
            _ => bail!("privileged helper returned an unexpected storage inventory response"),
        }
    }

    async fn inspect_btrfs(&self, id: String) -> Result<BtrfsMountDiagnostics> {
        match self
            .request(PrivilegedRequest::InspectBtrfsMount { id })
            .await?
        {
            PrivilegedResponse::BtrfsMountDiagnostics { diagnostics } => Ok(diagnostics),
            _ => bail!("privileged helper returned an unexpected Btrfs diagnostics response"),
        }
    }
}

pub struct StorageMountPlugin {
    manager: Arc<dyn StorageMountManager>,
    events: std::sync::RwLock<Option<EventBus>>,
}

impl StorageMountPlugin {
    pub fn new(manager: Arc<dyn StorageMountManager>) -> Self {
        Self {
            manager,
            events: std::sync::RwLock::new(None),
        }
    }

    fn publish_mount_change(&self) {
        let Ok(events) = self.events.read() else {
            return;
        };
        if let Some(events) = events.as_ref() {
            // Do not expose volume identifiers or host paths. Clients must re-query through
            // their ACL-filtered list operation after receiving this invalidation event.
            events.publish(Event::new(
                STORAGE_MOUNT_CHANGED_TOPIC,
                "storage.mount",
                serde_json::json!({"state":"changed"}),
            ));
        }
    }

    fn mount_command(input: &serde_json::Value) -> Result<StorageMountCommand> {
        if !input.is_object()
            || input.as_object().is_some_and(|object| {
                object.len() != 3
                    || !object.contains_key("id")
                    || !object.contains_key("filesystem_uuid")
                    || !object.contains_key("filesystem")
            })
        {
            bail!("mount requires only id, filesystem_uuid, and filesystem")
        }
        let command: StorageMountCommand = serde_json::from_value(input.clone())?;
        command.validate()?;
        Ok(command)
    }

    fn unmount_command(input: &serde_json::Value) -> Result<StorageUnmountCommand> {
        if !input.is_object()
            || input
                .as_object()
                .is_some_and(|object| object.len() != 1 || !object.contains_key("id"))
        {
            bail!("unmount requires only id")
        }
        let command: StorageUnmountCommand = serde_json::from_value(input.clone())?;
        command.validate()?;
        Ok(command)
    }

    fn recovery_command(input: &serde_json::Value) -> Result<StorageMountRecoveryCommand> {
        if !input.is_object()
            || input
                .as_object()
                .is_some_and(|object| object.len() != 1 || !object.contains_key("id"))
        {
            bail!("recover requires only id")
        }
        let command: StorageMountRecoveryCommand = serde_json::from_value(input.clone())?;
        command.validate()?;
        Ok(command)
    }
}

#[async_trait]
impl Plugin for StorageMountPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.mount".into(),
            name: "Storage mounts".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .events
            .write()
            .map_err(|_| anyhow::anyhow!("storage mount event lock is poisoned"))? =
            Some(context.events);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/mounts".into(),
            title: "Storage volumes".into(),
            icon: "drive".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List managed storage volumes".into(),
                description: "Show registered HomeKhelper mountpoints and their verified live state.".into(),
                kind: OperationKind::Query,
                capability: "storage.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "mount".into(),
                title: "Mount storage volume".into(),
                description: "Mount an existing Btrfs, ext4, or NTFS3 filesystem by its UUID under HomeKhelper's managed mount directory. Mount options are restricted by the server.".into(),
                kind: OperationKind::Command,
                capability: "storage.manage".into(),
                input_example: serde_json::json!({
                    "id":"media-disk",
                    "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
                    "filesystem":"btrfs"
                }),
            },
            PluginOperation {
                id: "unmount".into(),
                title: "Unmount HomeKhelper volume".into(),
                description: "Unmount only a volume recorded as mounted by HomeKhelper. Active workload roots and non-empty volume usage are refused.".into(),
                kind: OperationKind::Command,
                capability: "storage.manage".into(),
                input_example: serde_json::json!({"id":"media-disk"}),
            },
            PluginOperation {
                id: "recover".into(),
                title: "Restore registered storage volume".into(),
                description: "Explicitly remount a previously registered volume after restart. HomeKhelper rechecks its UUID, device identity, filesystem, fixed target, systemd metadata, and safe mount options; occupied or changed targets are refused.".into(),
                kind: OperationKind::Command,
                capability: "storage.manage".into(),
                input_example: serde_json::json!({"id":"media-disk"}),
            },
            PluginOperation {
                id: "inspect_btrfs".into(),
                title: "Inspect Btrfs volume".into(),
                description: "Collect read-only usage, device error counters, and subvolume inventory for a mounted, registered Btrfs volume. This reports evidence only and never repairs or mounts a filesystem.".into(),
                kind: OperationKind::Query,
                capability: "storage.view".into(),
                input_example: serde_json::json!({"id":"media-disk"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        let id = match operation {
            "list" => {
                if !input.is_object() || input.as_object().is_some_and(|object| !object.is_empty())
                {
                    bail!("list requires an empty object")
                }
                return Ok("storage:mounts".into());
            }
            "mount" => Self::mount_command(input)?.id,
            "unmount" => Self::unmount_command(input)?.id,
            "recover" => Self::recovery_command(input)?.id,
            "inspect_btrfs" => storage_mount_id(input)?,
            _ => bail!("unknown storage mount operation"),
        };
        Ok(format!("storage:volume:{id}"))
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        if operation != "list" {
            return self.invoke(operation, input).await;
        }

        let mounts = self.manager.list().await?;
        Ok(serde_json::to_value(
            filter_visible_mounts(mounts, &context).await?,
        )?)
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => {
                if !input.is_object() || input.as_object().is_some_and(|object| !object.is_empty())
                {
                    bail!("list requires an empty object")
                }
                bail!("storage mount inventory requires an invocation authorization context")
            }
            "mount" => {
                let command = Self::mount_command(&input)?;
                let id = command.id.clone();
                let filesystem = command.filesystem.systemd_type();
                let mount_path = self.manager.mount(command).await?;
                self.publish_mount_change();
                Ok(serde_json::json!({
                    "id": id,
                    "filesystem": filesystem,
                    "mount_path": mount_path,
                    "mounted": true
                }))
            }
            "unmount" => {
                let command = Self::unmount_command(&input)?;
                let id = command.id.clone();
                let already_unmounted = self.manager.unmount(command).await?;
                self.publish_mount_change();
                Ok(serde_json::json!({
                    "id": id,
                    "unmounted": true,
                    "already_unmounted": already_unmounted
                }))
            }
            "recover" => {
                let command = Self::recovery_command(&input)?;
                let id = command.id.clone();
                let (mount_path, already_mounted) = self.manager.recover(command).await?;
                self.publish_mount_change();
                Ok(serde_json::json!({
                    "id": id,
                    "mount_path": mount_path,
                    "mounted": true,
                    "already_mounted": already_mounted
                }))
            }
            "inspect_btrfs" => {
                let id = storage_mount_id(&input)?;
                Ok(serde_json::to_value(self.manager.inspect_btrfs(id).await?)?)
            }
            _ => bail!("unknown storage mount operation"),
        }
    }
}

fn storage_mount_id(input: &serde_json::Value) -> Result<String> {
    if !input.is_object()
        || input
            .as_object()
            .is_some_and(|object| object.len() != 1 || !object.contains_key("id"))
    {
        bail!("operation requires only id")
    }
    let id = input["id"]
        .as_str()
        .context("storage mount id must be a string")?;
    homekhelper_privileged::validate_storage_mount_id(id)?;
    Ok(id.to_owned())
}

async fn filter_visible_mounts(
    mounts: Vec<ManagedStorageMount>,
    context: &InvocationContext,
) -> Result<Vec<ManagedStorageMount>> {
    let mut visible = Vec::with_capacity(mounts.len());
    for mount in mounts {
        let resource = format!("storage:volume:{}", mount.id);
        if context.can(&resource, "storage.view").await? {
            visible.push(mount);
        }
    }
    Ok(visible)
}

#[cfg(test)]
mod tests {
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
}
