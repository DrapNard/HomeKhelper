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

// Docker lifecycle requests deliberately allow a ten-second graceful stop. Leave transport
// headroom for process start-up and Unix-socket scheduling so a valid restart cannot race the
// client-side timeout.
const HELPER_TIMEOUT: Duration = Duration::from_secs(20);
const DOCKER_BINARY: &str = "/usr/bin/docker";

pub struct DockerPlugin {
    socket: PathBuf,
}
impl DockerPlugin {
    /// The privileged helper uses this fixed path too. Checking it before registration keeps a
    /// requested-but-uninstalled runtime out of plugin discovery and the web shell.
    pub fn is_available() -> bool {
        runtime_is_available_at(Path::new(DOCKER_BINARY))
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
            runtime: ContainerRuntime::Docker,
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
            PrivilegedResponse::Containers { output } => Ok(serde_json::json!({"output":output})),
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
impl Plugin for DockerPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "containers.docker".into(),
            name: "Docker".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/containers".into(),
            title: "Containers".into(),
            icon: "box".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List containers".into(),
                description: "List Docker containers on demand.".into(),
                kind: OperationKind::Query,
                capability: "containers.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "list_networks".into(),
                title: "List networks".into(),
                description: "List Docker networks on demand without inspecting containers."
                    .into(),
                kind: OperationKind::Query,
                capability: "containers.network.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "logs".into(),
                title: "Read container logs".into(),
                description: "Read the latest bounded Docker logs for one container.".into(),
                kind: OperationKind::Query,
                capability: "containers.logs.view".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "pull_image".into(),
                title: "Pull immutable image".into(),
                description:
                    "Download one SHA-256-pinned OCI image before creating a Docker workload."
                        .into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "create".into(),
                title: "Create pre-pulled container".into(),
                description: "Create a container from an already-present immutable image digest; this operation does not pull images."
                    .into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ports":[{"host_port":8096,"container_port":8096,"protocol":"tcp"}]}),
            },
            PluginOperation {
                id: "ensure_network".into(),
                title: "Create isolated network".into(),
                description: "Create one named Docker network for an application stack.".into(),
                kind: OperationKind::Command,
                capability: "containers.network.manage".into(),
                input_example: serde_json::json!({"id":"media-private"}),
            },
            PluginOperation {
                id: "remove_network".into(),
                title: "Remove isolated network".into(),
                description: "Remove one named Docker network after its stack is removed.".into(),
                kind: OperationKind::Command,
                capability: "containers.network.manage".into(),
                input_example: serde_json::json!({"id":"media-private"}),
            },
            PluginOperation {
                id: "connect_network".into(),
                title: "Attach container to network".into(),
                description: "Attach one Docker container to one existing named network.".into(),
                kind: OperationKind::Command,
                capability: "containers.network.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","network":"media-private"}),
            },
            PluginOperation {
                id: "disconnect_network".into(),
                title: "Detach container from network".into(),
                description: "Detach one Docker container from one existing named network.".into(),
                kind: OperationKind::Command,
                capability: "containers.network.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","network":"media-private"}),
            },
            PluginOperation {
                id: "start".into(),
                title: "Start container".into(),
                description: "Start one Docker container.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "stop".into(),
                title: "Stop container".into(),
                description: "Stop one Docker container.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "restart".into(),
                title: "Restart container".into(),
                description: "Restart one Docker container.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove container".into(),
                description: "Remove one Docker container by validated identifier.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "purge_managed_volumes".into(),
                title: "Permanently delete managed data".into(),
                description: "Permanently delete helper-managed volumes only after the Docker container has been removed. This cannot be undone."
                    .into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","confirmation":"PURGE MANAGED VOLUMES jellyfin"}),
            },
            PluginOperation {
                id: "set_managed_volume_compression".into(),
                title: "Set managed volume compression".into(),
                description: "Set Btrfs compression on retained Docker data before recreating its removed workload. Requires an explicit confirmation and never creates a volume.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","volumes":[{"name":"config","mount_path":"/config","btrfs_compression":"zstd"}],"confirmation":"SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "list_networks" | "pull_image" => Ok("plugin:containers.docker".into()),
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
        let id = input.get("id").and_then(|v| v.as_str()).map(str::to_owned);
        let image = input
            .get("image")
            .and_then(|v| v.as_str())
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
    fn operation_resources_are_scoped_to_safe_container_identifiers() {
        let plugin = DockerPlugin::new("/run/homekhelper/helper.sock");

        assert_eq!(
            plugin
                .operation_resource("restart", &serde_json::json!({"id": "jellyfin-1"}))
                .unwrap(),
            "container:jellyfin-1"
        );
        assert_eq!(
            plugin
                .operation_resource(
                    "purge_managed_volumes",
                    &serde_json::json!({"id": "jellyfin-1"}),
                )
                .unwrap(),
            "container:jellyfin-1"
        );
        assert!(
            plugin
                .operation_resource("start", &serde_json::json!({"id": "web; shutdown"}))
                .is_err()
        );
    }

    #[test]
    fn unavailable_runtime_is_not_considered_installed() {
        assert!(!runtime_is_available_at(Path::new(
            "/definitely-not-a-homekhelper-runtime/docker"
        )));
    }
}
