//! Optional APFS provider. Live inventory and typed helper mutations are requested on demand;
//! no resident diskutil process or background polling is needed.
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{
    ApfsVolumeCommand, ManagedApfsVolume, PrivilegedRequest, PrivilegedResponse,
};
use serde::Serialize;
use std::{path::PathBuf, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ApfsVolume {
    pub uuid: Uuid,
    pub device: String,
    pub name: String,
    pub mount_path: Option<String>,
    pub roles: Vec<String>,
    pub used_bytes: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ApfsContainer {
    pub uuid: Uuid,
    pub device: String,
    pub capacity_bytes: u64,
    pub free_bytes: u64,
    pub volumes: Vec<ApfsVolume>,
}

pub fn parse_inventory(value: &serde_json::Value) -> Result<Vec<ApfsContainer>> {
    fn text(value: &serde_json::Value, key: &str) -> Result<String> {
        value[key]
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("APFS inventory field {key} is missing"))
    }
    fn number(value: &serde_json::Value, key: &str) -> Result<u64> {
        value[key]
            .as_u64()
            .with_context(|| format!("APFS inventory field {key} is missing"))
    }
    let containers = value["Containers"]
        .as_array()
        .context("APFS container list is missing")?;
    let mut result = Vec::new();
    for container in containers {
        let mut volumes = Vec::new();
        for volume in container["Volumes"]
            .as_array()
            .context("APFS volume list is missing")?
        {
            let roles = volume["Roles"]
                .as_array()
                .context("APFS roles are missing")?
                .iter()
                .map(|role| {
                    role.as_str()
                        .map(str::to_owned)
                        .context("APFS role is invalid")
                })
                .collect::<Result<Vec<_>>>()?;
            volumes.push(ApfsVolume {
                uuid: Uuid::parse_str(&text(volume, "APFSVolumeUUID")?)?,
                device: text(volume, "DeviceIdentifier")?,
                name: text(volume, "Name")?,
                mount_path: volume["MountPoint"].as_str().map(str::to_owned),
                roles,
                used_bytes: number(volume, "CapacityInUse")?,
            });
        }
        result.push(ApfsContainer {
            uuid: Uuid::parse_str(&text(container, "APFSContainerUUID")?)?,
            device: text(container, "ContainerReference")?,
            capacity_bytes: number(container, "CapacityCeiling")?,
            free_bytes: number(container, "CapacityFree")?,
            volumes,
        });
    }
    Ok(result)
}

pub struct ApfsPlugin {
    socket: Option<PathBuf>,
}

impl ApfsPlugin {
    pub fn new(socket: Option<PathBuf>) -> Self {
        Self { socket }
    }

    async fn manage(&self, command: ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
        command.validate()?;
        let socket = self
            .socket
            .as_ref()
            .context("APFS management requires the privileged helper")?;
        tokio::time::timeout(Duration::from_secs(40), async {
            let mut stream = tokio::net::UnixStream::connect(socket).await?;
            stream
                .write_all(&serde_json::to_vec(&PrivilegedRequest::ManageApfsVolume {
                    command,
                })?)
                .await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("APFS helper response exceeds its bound")
            }
            match serde_json::from_slice(&response)? {
                PrivilegedResponse::ApfsVolumeManaged { volume } => Ok(volume),
                PrivilegedResponse::Rejected { message } => {
                    bail!("APFS management rejected: {message}")
                }
                _ => bail!("unexpected APFS helper response"),
            }
        })
        .await
        .context("APFS privileged helper timed out")?
    }
}

fn parse_command(operation: &str, input: &serde_json::Value) -> Result<ApfsVolumeCommand> {
    if !matches!(operation, "create" | "mount" | "unmount" | "delete") {
        bail!("unknown APFS operation")
    }
    let mut input = input
        .as_object()
        .cloned()
        .context("APFS input must be an object")?;
    if input.contains_key("action") {
        bail!("APFS action is selected by the operation")
    }
    input.insert("action".into(), operation.into());
    let command: ApfsVolumeCommand = serde_json::from_value(input.into())?;
    command.validate()?;
    Ok(command)
}

#[async_trait]
impl Plugin for ApfsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.apfs".into(),
            name: "APFS storage".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/apfs".into(),
            title: "APFS".into(),
            icon: "drive".into(),
        }]
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"available","capabilities":{"managed_volumes":self.socket.is_some(),"quota":true,"reservation":true,"subvolumes":false,"snapshot_mutations":false,"workload_data_migration":false}})
    }
    fn operations(&self) -> Vec<PluginOperation> {
        let mut operations = vec![PluginOperation {
            id: "list".into(),
            title: "APFS containers and volumes".into(),
            description: "Discover live APFS volumes, roles and shared capacity.".into(),
            kind: OperationKind::Query,
            capability: "storage.view".into(),
            input_example: serde_json::json!({}),
        }];
        if self.socket.is_some() {
            for (id, title, example) in [
                (
                    "create",
                    "Create dedicated workload volume",
                    serde_json::json!({"id":Uuid::nil(),"container":Uuid::nil(),"quota_bytes":1073741824u64,"reserve_bytes":0}),
                ),
                (
                    "mount",
                    "Mount workload volume",
                    serde_json::json!({"id":Uuid::nil()}),
                ),
                (
                    "unmount",
                    "Unmount workload volume",
                    serde_json::json!({"id":Uuid::nil()}),
                ),
                (
                    "delete",
                    "Delete workload volume",
                    serde_json::json!({"id":Uuid::nil(),"confirmation":"delete-apfs:<id>"}),
                ),
            ] {
                operations.push(PluginOperation { id: id.into(), title: title.into(), description: "Only enrolled containers and UUID-verified role-less managed volumes are eligible.".into(),
                    kind: OperationKind::Command, capability: "storage.manage".into(), input_example: example });
            }
        }
        operations
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list" && input == &serde_json::json!({}) {
            return Ok("plugin:storage.apfs".into());
        }
        if self.socket.is_none() {
            bail!("APFS management requires the privileged helper")
        }
        let command = parse_command(operation, input)?;
        Ok(format!("storage:apfs/{}", command.id()))
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        if operation == "list" {
            #[cfg(target_os = "macos")]
            {
                return tokio::task::spawn_blocking(|| {
                    let value = homekhelper_module_storage::apfs_inventory_json()?;
                    Ok(serde_json::to_value(parse_inventory(&value)?)?)
                })
                .await?;
            }
            #[cfg(not(target_os = "macos"))]
            bail!("APFS inventory requires macOS");
        }
        Ok(serde_json::to_value(
            self.manage(parse_command(operation, &input)?).await?,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn parses_live_capacity_and_protected_roles() {
        let container = Uuid::new_v4();
        let volume = Uuid::new_v4();
        let result = parse_inventory(&json!({"Containers":[{"APFSContainerUUID":container,"ContainerReference":"disk3","CapacityCeiling":1000,"CapacityFree":600,
            "Volumes":[{"APFSVolumeUUID":volume,"DeviceIdentifier":"disk3s1","Name":"Macintosh HD","CapacityInUse":400,"MountPoint":"/","Roles":["System"]}]}]})).unwrap();
        assert_eq!(result[0].free_bytes, 600);
        assert_eq!(result[0].volumes[0].roles, ["System"]);
        assert!(parse_inventory(&json!({"Containers":[{}]})).is_err());
    }
    #[test]
    fn rejects_unknown_fields_nil_identity_and_action_override() {
        let id = Uuid::new_v4();
        assert!(parse_command("mount", &json!({"id":id})).is_ok());
        assert!(parse_command("mount", &json!({"id":Uuid::nil()})).is_err());
        assert!(parse_command("mount", &json!({"id":id,"path":"/"})).is_err());
        assert!(parse_command("mount", &json!({"id":id,"action":"delete"})).is_err());
    }

    #[test]
    fn apfs_reports_workload_migration_unsupported_and_does_not_expose_copy_operations() {
        use homekhelper_plugin_api::Plugin;

        let plugin = ApfsPlugin::new(None);
        assert_eq!(
            plugin.status()["capabilities"]["workload_data_migration"],
            false
        );
        assert!(plugin
            .operations()
            .iter()
            .all(|operation| !operation.id.contains("migrat") && !operation.id.contains("copy")));
        assert!(
            plugin
                .operation_resource("copy_managed_volume", &json!({"source":"a","target":"b"}))
                .is_err()
        );
    }
}
