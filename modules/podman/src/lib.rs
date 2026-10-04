use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{ContainerAction, ContainerDevice, ContainerPort, ContainerVolume};
#[cfg(not(target_os = "macos"))]
use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
#[cfg(target_os = "macos")]
use std::{ffi::OsString, process::Stdio};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
#[cfg(not(target_os = "macos"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "macos")]
use tokio::process::Command;

const HELPER_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(not(target_os = "macos"))]
const PODMAN_BINARY: &str = "/usr/bin/podman";
#[cfg(target_os = "macos")]
const MACOS_PODMAN_BINARY: &str = "/opt/homebrew/bin/podman";
#[cfg(target_os = "macos")]
const MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Optional Podman adapter. Linux lifecycle calls use the root-owned typed helper. On macOS,
/// Podman is a user-scoped client for a managed Linux VM, so the plugin invokes only a fixed,
/// validated command vocabulary as the daemon user; it never tries to turn Darwin paths or
/// devices into VM device grants.
pub struct PodmanPlugin {
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    socket: PathBuf,
}

impl PodmanPlugin {
    pub fn is_available() -> bool {
        runtime_is_available_at(Path::new(podman_binary()))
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
        #[cfg(target_os = "macos")]
        {
            call_macos_podman(
                action,
                id,
                image,
                devices,
                ports,
                volumes,
                network,
                confirmation,
            )
            .await
        }
        #[cfg(not(target_os = "macos"))]
        {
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
                PrivilegedResponse::Containers { output } => {
                    Ok(serde_json::json!({"output": output}))
                }
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged container request rejected: {message}")
                }
                _ => bail!("unexpected privileged container response"),
            }
        }
    }
}

fn podman_binary() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        MACOS_PODMAN_BINARY
    }
    #[cfg(not(target_os = "macos"))]
    {
        PODMAN_BINARY
    }
}

#[cfg(target_os = "macos")]
fn macos_home() -> Result<OsString> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not configured"))?;
    if !Path::new(&home).is_absolute() {
        bail!("HOME must be an absolute path")
    }
    Ok(home)
}

#[cfg(target_os = "macos")]
async fn run_macos_podman(arguments: Vec<String>) -> Result<serde_json::Value> {
    let home = macos_home()?;
    let output = tokio::time::timeout(HELPER_TIMEOUT, async {
        let mut command = Command::new(podman_binary());
        command
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LANG", "C")
            .env("HOME", home)
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn()?;
        Ok::<_, anyhow::Error>(child.wait_with_output().await?)
    })
    .await
    .map_err(|_| anyhow!("Podman command timed out"))??;
    if output.stdout.len() > MAX_OUTPUT_BYTES || output.stderr.len() > 1024 {
        bail!("Podman command output exceeds its limit")
    }
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            bail!("Podman command failed")
        }
        bail!(
            "Podman command failed: {}",
            detail.chars().take(1024).collect::<String>()
        )
    }
    let output =
        String::from_utf8(output.stdout).map_err(|_| anyhow!("Podman output is not UTF-8"))?;
    Ok(serde_json::json!({"output": output}))
}

#[cfg(target_os = "macos")]
fn valid_image(value: &str) -> bool {
    let Some((repository, digest)) = value.split_once("@sha256:") else {
        return false;
    };
    !repository.is_empty()
        && repository.len() <= 512
        && !repository.contains("..")
        && repository.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
        && digest.len() == 64
        && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "macos")]
fn valid_mount_path(value: &str) -> bool {
    value.starts_with('/')
        && value != "/"
        && value.len() <= 512
        && !value.contains("//")
        && !value.split('/').any(|component| component == "..")
}

#[cfg(target_os = "macos")]
fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(target_os = "macos")]
fn validated_id(value: Option<String>) -> Result<String> {
    value
        .filter(|value| valid_name(value))
        .ok_or_else(|| anyhow!("container id is required"))
}

#[cfg(target_os = "macos")]
fn macos_volume_name(container: &str, volume: &ContainerVolume) -> Result<String> {
    if !valid_name(&volume.name)
        || !valid_mount_path(&volume.mount_path)
        || volume.storage_root.is_some()
    {
        bail!("managed volume is invalid")
    }
    if volume.btrfs_compression.is_some() {
        bail!("Btrfs compression is unsupported for Podman on macOS")
    }
    let name = format!("hk-{container}-{}", volume.name);
    if name.len() > 128 {
        bail!("managed Podman volume name is too long")
    }
    Ok(name)
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
async fn call_macos_podman(
    action: ContainerAction,
    id: Option<String>,
    image: Option<String>,
    devices: Vec<ContainerDevice>,
    ports: Vec<ContainerPort>,
    volumes: Vec<ContainerVolume>,
    network: Option<String>,
    confirmation: Option<String>,
) -> Result<serde_json::Value> {
    let args = match action {
        ContainerAction::List => vec![
            "ps".into(),
            "--all".into(),
            "--format".into(),
            "json".into(),
        ],
        ContainerAction::NetworkList => vec![
            "network".into(),
            "ls".into(),
            "--format".into(),
            "json".into(),
        ],
        ContainerAction::PullImage => {
            let image = image
                .filter(|value| valid_image(value))
                .ok_or_else(|| anyhow!("image must be an immutable SHA-256 OCI reference"))?;
            vec!["pull".into(), image]
        }
        ContainerAction::Create => {
            let id = validated_id(id)?;
            let image = image
                .filter(|value| valid_image(value))
                .ok_or_else(|| anyhow!("image must be an immutable SHA-256 OCI reference"))?;
            if !devices.is_empty() {
                bail!("Darwin host devices cannot be granted to a Podman VM")
            }
            if ports.len() > 16 {
                bail!("too many published ports")
            }
            let mut args = vec![
                "create".into(),
                "--pull".into(),
                "never".into(),
                "--name".into(),
                id.clone(),
            ];
            if let Some(network) = network {
                if !valid_name(&network) {
                    bail!("container network is invalid")
                };
                args.extend(["--network".into(), network]);
            }
            for port in ports {
                if port.host_port == 0 || port.container_port == 0 {
                    bail!("published port is invalid")
                }
                let protocol = match port.protocol {
                    homekhelper_privileged::ContainerPortProtocol::Tcp => "",
                    homekhelper_privileged::ContainerPortProtocol::Udp => "/udp",
                };
                args.extend([
                    "--publish".into(),
                    format!("{}:{}{protocol}", port.host_port, port.container_port),
                ]);
            }
            for volume in volumes {
                let name = macos_volume_name(&id, &volume)?;
                // Podman-owned volumes reside inside its VM. The daemon never accepts a Darwin
                // source path, preserving the same no-arbitrary-host-bind contract as Linux.
                args.extend([
                    "--mount".into(),
                    format!(
                        "type=volume,source={name},target={}{}",
                        volume.mount_path,
                        if volume.read_only { ",readonly" } else { "" }
                    ),
                ]);
            }
            args.push(image);
            args
        }
        ContainerAction::Logs => vec![
            "logs".into(),
            "--tail".into(),
            "200".into(),
            validated_id(id)?,
        ],
        ContainerAction::NetworkCreate => {
            vec!["network".into(), "create".into(), validated_id(id)?]
        }
        ContainerAction::NetworkRemove => vec!["network".into(), "rm".into(), validated_id(id)?],
        ContainerAction::NetworkConnect | ContainerAction::NetworkDisconnect => {
            let network = network
                .filter(|value| valid_name(value))
                .ok_or_else(|| anyhow!("container network is required"))?;
            vec![
                "network".into(),
                if matches!(action, ContainerAction::NetworkConnect) {
                    "connect".into()
                } else {
                    "disconnect".into()
                },
                network,
                validated_id(id)?,
            ]
        }
        ContainerAction::Start => vec!["start".into(), validated_id(id)?],
        ContainerAction::Stop => vec![
            "stop".into(),
            "--time".into(),
            "10".into(),
            validated_id(id)?,
        ],
        ContainerAction::Restart => vec![
            "restart".into(),
            "--time".into(),
            "10".into(),
            validated_id(id)?,
        ],
        ContainerAction::Remove => vec!["rm".into(), validated_id(id)?],
        ContainerAction::PurgeManagedVolumes => {
            let _ = confirmation;
            // Podman's volume API on macOS is backed by its Linux VM. A safe purge needs the
            // APFS volume broker to prove ownership first; never substitute broad `volume prune`.
            bail!("purging Podman volumes on macOS requires the APFS volume broker")
        }
        ContainerAction::SetManagedVolumeCompression => {
            bail!("Btrfs compression is unsupported for Podman on macOS")
        }
    };
    run_macos_podman(args).await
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
            platforms: vec!["linux".into(), "macos".into()],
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
