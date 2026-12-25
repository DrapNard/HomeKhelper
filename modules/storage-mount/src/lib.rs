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
        vec![
            UiContribution::Page {
                route: "/storage/mounts".into(),
                title: "Storage volumes".into(),
                icon: "drive".into(),
            },
            UiContribution::FilePlace {
                id: "storage.mounts".into(),
                title: "Mounted volumes".into(),
                icon: "storage".into(),
                operation: "list".into(),
            },
        ]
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
mod tests;
