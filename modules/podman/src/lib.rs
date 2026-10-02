use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{
    ContainerAction, ContainerDevice, ContainerPort, ContainerRuntime, ContainerVolume,
    PrivilegedRequest, PrivilegedResponse,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_TIMEOUT: Duration = Duration::from_secs(20);
const PODMAN_BINARY: &str = "/usr/bin/podman";

/// Optional Linux Podman adapter. The daemon has no direct access to the Podman socket or CLI;
/// all lifecycle calls remain constrained by the privileged helper's typed request protocol.
pub struct PodmanPlugin {
    socket: PathBuf,
}

impl PodmanPlugin {
    pub fn is_available() -> bool {
        runtime_is_available_at(Path::new(PODMAN_BINARY))
    }

    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    // This mirrors the fixed typed helper schema exactly. Keep these fields separate rather than
    // accepting an argv-like blob; the lint exception is intentionally local to this boundary.
    #[allow(clippy::too_many_arguments)]
    async fn call(
        &self,
        action: ContainerAction,
        id: Option<String>,
        image: Option<String>,
        devices: Vec<ContainerDevice>,
        ports: Vec<ContainerPort>,
        volumes: Vec<ContainerVolume>,
        network: Option<String>,
    ) -> Result<serde_json::Value> {
        self.call_with_confirmation(action, id, image, devices, ports, volumes, network, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_with_confirmation(
        &self,
        action: ContainerAction,
        id: Option<String>,
        image: Option<String>,
        devices: Vec<ContainerDevice>,
        ports: Vec<ContainerPort>,
        volumes: Vec<ContainerVolume>,
        network: Option<String>,
        confirmation: Option<String>,
    ) -> Result<serde_json::Value> {
        let request = serde_json::to_vec(&PrivilegedRequest::Container {
            runtime: ContainerRuntime::Podman,
            action,
            id,
            image,
            devices,
            ports,
            volumes,
            network,
            confirmation,
        })?;
        let response = tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket).await?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut bytes = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .await?;
            if bytes.len() > homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES {
                bail!("privileged container response exceeds its limit")
            }
            Ok::<_, anyhow::Error>(serde_json::from_slice::<PrivilegedResponse>(&bytes)?)
        })
        .await
        .map_err(|_| anyhow!("privileged container helper timed out"))??;
        match response {
            PrivilegedResponse::Containers { output } => Ok(serde_json::json!({"output": output})),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged container request rejected: {message}")
            }
            _ => bail!("unexpected privileged container response"),
        }
    }
}

fn runtime_is_available_at(path: &Path) -> bool {
    path.is_file()
}

fn container_id(input: &serde_json::Value) -> Result<&str> {
    input
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        })
        .ok_or_else(|| anyhow!("container id is required"))
}

#[async_trait]
impl Plugin for PodmanPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "containers.podman".into(),
            name: "Podman".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/containers/podman".into(),
            title: "Podman containers".into(),
            icon: "box".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        [
            (
                "pull_image",
                "Pull immutable image",
                "Download one SHA-256-pinned OCI image before creating a Podman workload.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "create",
                "Create pre-pulled container",
                "Create from an already-present immutable image digest without pulling it.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "list",
                "List containers",
                "List Podman containers on demand.",
                OperationKind::Query,
                "containers.view",
            ),
            (
                "list_networks",
                "List networks",
                "List Podman networks on demand without inspecting containers.",
                OperationKind::Query,
                "containers.network.view",
            ),
            (
                "logs",
                "Read container logs",
                "Read the latest bounded Podman logs for one container.",
                OperationKind::Query,
                "containers.logs.view",
            ),
            (
                "ensure_network",
                "Create isolated network",
                "Create one named Podman network for an application stack.",
                OperationKind::Command,
                "containers.network.manage",
            ),
            (
                "remove_network",
                "Remove isolated network",
                "Remove one named Podman network after its stack is removed.",
                OperationKind::Command,
                "containers.network.manage",
            ),
            (
                "connect_network",
                "Attach container to network",
                "Attach one Podman container to one existing named network.",
                OperationKind::Command,
                "containers.network.manage",
            ),
            (
                "disconnect_network",
                "Detach container from network",
                "Detach one Podman container from one existing named network.",
                OperationKind::Command,
                "containers.network.manage",
            ),
            (
                "start",
                "Start container",
                "Start one Podman container.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "stop",
                "Stop container",
                "Stop one Podman container.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "restart",
                "Restart container",
                "Restart one Podman container.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "remove",
                "Remove container",
                "Remove one Podman container by validated identifier.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "purge_managed_volumes",
                "Permanently delete managed data",
                "Permanently delete helper-managed volumes only after the Podman container has been removed. This cannot be undone.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "set_managed_volume_compression",
                "Set managed volume compression",
                "Set Btrfs compression on retained Podman data before recreating its removed workload. This requires explicit confirmation and never creates a volume.",
                OperationKind::Command,
                "containers.manage",
            ),
        ]
        .into_iter()
        .map(
            |(id, title, description, kind, capability)| PluginOperation {
                id: id.into(),
                title: title.into(),
                description: description.into(),
                kind,
                capability: capability.into(),
                input_example: if matches!(id, "list" | "list_networks") {
                    serde_json::json!({})
                } else if id == "pull_image" {
                    serde_json::json!({"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
                } else if id == "create" {
                    serde_json::json!({"id":"jellyfin","image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ports":[{"host_port":8096,"container_port":8096,"protocol":"tcp"}]})
                } else if matches!(id, "ensure_network" | "remove_network" | "logs") {
                    serde_json::json!({"id": "media-private"})
                } else if id == "purge_managed_volumes" {
                    serde_json::json!({"id":"jellyfin","confirmation":"PURGE MANAGED VOLUMES jellyfin"})
                } else if id == "set_managed_volume_compression" {
                    serde_json::json!({"id":"jellyfin","volumes":[{"name":"config","mount_path":"/config","btrfs_compression":"zstd"}],"confirmation":"SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"})
                } else if matches!(id, "connect_network" | "disconnect_network") {
                    serde_json::json!({"id":"jellyfin","network":"media-private"})
                } else {
                    serde_json::json!({"id": "jellyfin"})
                },
            },
        )
        .collect()
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "list_networks" | "pull_image" => Ok("plugin:containers.podman".into()),
            "logs"
            | "create"
            | "start"
            | "stop"
            | "restart"
            | "remove"
            | "purge_managed_volumes"
            | "set_managed_volume_compression"
            | "connect_network"
            | "disconnect_network" => Ok(format!("container:{}", container_id(input)?)),
            "ensure_network" | "remove_network" => {
                Ok(format!("container-network:{}", container_id(input)?))
            }
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let id = input
            .get("id")
            .and_then(|value| value.as_str())
            .map(str::to_owned);
        let image = input
            .get("image")
            .and_then(|value| value.as_str())
            .map(str::to_owned);
        let devices = input
            .get("devices")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        let ports = input
            .get("ports")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        let volumes = input
            .get("volumes")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        let network = input
            .get("network")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let confirmation = input
            .get("confirmation")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        match operation {
            "list" => {
                self.call(
                    ContainerAction::List,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "list_networks" => {
                self.call(
                    ContainerAction::NetworkList,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "pull_image" => {
                self.call(
                    ContainerAction::PullImage,
                    None,
                    image,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "create" => {
                self.call(
                    ContainerAction::Create,
                    id,
                    image,
                    devices,
                    ports,
                    volumes,
                    network,
                )
                .await
            }
            "logs" => {
                self.call(
                    ContainerAction::Logs,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "ensure_network" => {
                self.call(
                    ContainerAction::NetworkCreate,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "remove_network" => {
                self.call(
                    ContainerAction::NetworkRemove,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "connect_network" => {
                self.call(
                    ContainerAction::NetworkConnect,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    network,
                )
                .await
            }
            "disconnect_network" => {
                self.call(
                    ContainerAction::NetworkDisconnect,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    network,
                )
                .await
            }
            "start" => {
                self.call(
                    ContainerAction::Start,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "stop" => {
                self.call(
                    ContainerAction::Stop,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "restart" => {
                self.call(
                    ContainerAction::Restart,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "remove" => {
                self.call(
                    ContainerAction::Remove,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "purge_managed_volumes" => {
                self.call_with_confirmation(
                    ContainerAction::PurgeManagedVolumes,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    confirmation,
                )
                .await
            }
            "set_managed_volume_compression" => {
                self.call_with_confirmation(
                    ContainerAction::SetManagedVolumeCompression,
                    id,
                    None,
                    Vec::new(),
                    Vec::new(),
                    volumes,
                    None,
                    confirmation,
                )
                .await
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resources_are_scoped_to_safe_container_identifiers() {
        let plugin = PodmanPlugin::new("/run/homekhelper/helper.sock");
        assert_eq!(
            plugin
                .operation_resource("restart", &serde_json::json!({"id": "media-server"}))
                .unwrap(),
            "container:media-server"
        );
        assert_eq!(
            plugin
                .operation_resource(
                    "purge_managed_volumes",
                    &serde_json::json!({"id": "media-server"}),
                )
                .unwrap(),
            "container:media-server"
        );
        assert!(
            plugin
                .operation_resource("start", &serde_json::json!({"id": "bad; id"}))
                .is_err()
        );
    }

    #[test]
    fn missing_runtime_is_not_available() {
        assert!(!runtime_is_available_at(Path::new(
            "/not-a-homekhelper-runtime/podman"
        )));
    }
}
