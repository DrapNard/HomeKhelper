use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_apps::SecretEnvironment;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    ContainerAction, ContainerDevice, ContainerEnvironment, ContainerPort, ContainerVolume,
};
#[cfg(not(target_os = "macos"))]
use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
use homekhelper_secrets::SecretStore;
#[cfg(target_os = "macos")]
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::{ffi::OsString, process::Stdio};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
#[cfg(not(target_os = "macos"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "macos")]
use tokio::process::Command;

#[cfg(target_os = "macos")]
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
    secrets: Option<Arc<dyn SecretStore>>,
}

impl PodmanPlugin {
    pub fn is_available() -> bool {
        runtime_is_available_at(Path::new(podman_binary()))
    }

    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            secrets: None,
        }
    }

    pub fn with_secret_store(socket: impl Into<PathBuf>, secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            socket: socket.into(),
            secrets: Some(secrets),
        }
    }

    #[cfg(not(target_os = "macos"))]
    async fn purge_managed_volumes_with_receipt(
        &self,
        request_id: uuid::Uuid,
        container: &str,
        volumes: Vec<ContainerVolume>,
        confirmation: &str,
    ) -> Result<serde_json::Value> {
        let request = serde_json::to_vec(&PrivilegedRequest::PurgeManagedVolumes {
            runtime: ContainerRuntime::Podman,
            request_id,
            container: container.to_owned(),
            volumes,
            confirmation: confirmation.to_owned(),
        })?;
        let response = tokio::time::timeout(
            homekhelper_privileged::container_action_timeout(&ContainerAction::PurgeManagedVolumes),
            async {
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
            },
        )
        .await
        .map_err(|_| anyhow!("privileged container helper timed out"))??;
        match response {
            PrivilegedResponse::ManagedVolumesPurged { receipt } => {
                Ok(serde_json::json!({"receipt":receipt}))
            }
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged managed-volume purge rejected: {message}")
            }
            _ => bail!("unexpected privileged managed-volume purge response"),
        }
    }

    #[cfg(not(target_os = "macos"))]
    async fn acknowledge_managed_volume_purge(
        &self,
        request_id: uuid::Uuid,
        receipt_id: uuid::Uuid,
    ) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::AcknowledgeManagedVolumePurge {
            request_id,
            receipt_id,
        })?;
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket).await?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut bytes = Vec::new();
            stream.take(4097).read_to_end(&mut bytes).await?;
            if bytes.len() > 4096 {
                bail!("privileged acknowledgement response exceeds its limit")
            }
            Ok::<_, anyhow::Error>(serde_json::from_slice::<PrivilegedResponse>(&bytes)?)
        })
        .await
        .map_err(|_| anyhow!("privileged container helper timed out"))??;
        match response {
            PrivilegedResponse::ManagedVolumePurgeAcknowledged {
                request_id: acknowledged,
            } if acknowledged == request_id => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged purge acknowledgement rejected: {message}")
            }
            _ => bail!("unexpected privileged purge acknowledgement response"),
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
        self.call_with_environment(
            action,
            id,
            None,
            image,
            devices,
            ports,
            volumes,
            Vec::new(),
            Vec::new(),
            network,
            confirmation,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_with_environment(
        &self,
        action: ContainerAction,
        id: Option<String>,
        new_id: Option<String>,
        image: Option<String>,
        devices: Vec<ContainerDevice>,
        ports: Vec<ContainerPort>,
        volumes: Vec<ContainerVolume>,
        environment: Vec<ContainerEnvironment>,
        command: Vec<String>,
        network: Option<String>,
        confirmation: Option<String>,
        expected_runtime_id: Option<String>,
        expected_runtime_state: Option<homekhelper_privileged::ContainerRuntimeState>,
    ) -> Result<serde_json::Value> {
        let runtime_name = if matches!(
            &action,
            ContainerAction::NetworkCreate | ContainerAction::NetworkRemove
        ) {
            None
        } else {
            id.clone()
        };
        self.call_with_runtime_name(
            action,
            id,
            runtime_name,
            new_id,
            image,
            devices,
            ports,
            volumes,
            environment,
            command,
            network,
            confirmation,
            expected_runtime_id,
            expected_runtime_state,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_with_runtime_name(
        &self,
        action: ContainerAction,
        id: Option<String>,
        runtime_name: Option<String>,
        new_id: Option<String>,
        image: Option<String>,
        devices: Vec<ContainerDevice>,
        ports: Vec<ContainerPort>,
        volumes: Vec<ContainerVolume>,
        environment: Vec<ContainerEnvironment>,
        command: Vec<String>,
        network: Option<String>,
        confirmation: Option<String>,
        expected_runtime_id: Option<String>,
        expected_runtime_state: Option<homekhelper_privileged::ContainerRuntimeState>,
    ) -> Result<serde_json::Value> {
        #[cfg(target_os = "macos")]
        if expected_runtime_id.is_some() || expected_runtime_state.is_some() {
            bail!("runtime-identity guarded Compose mutations are unavailable for macOS Podman")
        }
        if runtime_name
            .as_deref()
            .is_some_and(|name| !valid_container_name(name))
        {
            bail!("runtime container name is invalid")
        }
        validate_container_environment(&environment, matches!(action, ContainerAction::Create))?;
        #[cfg(target_os = "macos")]
        {
            if runtime_name
                .as_deref()
                .is_some_and(|name| Some(name) != id.as_deref())
            {
                bail!("custom runtime names are unavailable for macOS Podman")
            }
            call_macos_podman(
                action,
                id,
                new_id,
                image,
                devices,
                ports,
                volumes,
                environment,
                command,
                network,
                confirmation,
            )
            .await
        }
        #[cfg(not(target_os = "macos"))]
        {
            let timeout = homekhelper_privileged::container_client_timeout(&action);
            let request = serde_json::to_vec(&PrivilegedRequest::Container {
                runtime: ContainerRuntime::Podman,
                action,
                runtime_name,
                id,
                new_id,
                image,
                devices,
                ports,
                volumes,
                environment,
                seed_files: Vec::new(),
                tmpfs_mounts: Vec::new(),
                command,
                network,
                confirmation,
                expected_runtime_id,
                expected_runtime_state,
            })?;
            let response = tokio::time::timeout(timeout, async {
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

    async fn call_runtime(
        &self,
        action: ContainerAction,
        workload_id: Option<String>,
        runtime_name: Option<String>,
    ) -> Result<serde_json::Value> {
        self.call_with_runtime_name(
            action,
            workload_id,
            runtime_name,
            None,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            None,
            None,
            None,
        )
        .await
    }

    async fn call_runtime_with_confirmation(
        &self,
        action: ContainerAction,
        workload_id: Option<String>,
        runtime_name: Option<String>,
        volumes: Vec<ContainerVolume>,
        confirmation: Option<String>,
    ) -> Result<serde_json::Value> {
        self.call_with_runtime_name(
            action,
            workload_id,
            runtime_name,
            None,
            None,
            Vec::new(),
            Vec::new(),
            volumes,
            Vec::new(),
            Vec::new(),
            None,
            confirmation,
            None,
            None,
        )
        .await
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
async fn run_macos_podman(
    arguments: Vec<String>,
    environment: &[ContainerEnvironment],
) -> Result<serde_json::Value> {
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
        for variable in environment {
            command.env(&variable.name, &variable.value);
        }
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
    new_id: Option<String>,
    image: Option<String>,
    devices: Vec<ContainerDevice>,
    ports: Vec<ContainerPort>,
    volumes: Vec<ContainerVolume>,
    environment: Vec<ContainerEnvironment>,
    command: Vec<String>,
    network: Option<String>,
    confirmation: Option<String>,
) -> Result<serde_json::Value> {
    let args = match action {
        ContainerAction::List => vec![
            "ps".into(),
            "--all".into(),
            "--no-trunc".into(),
            "--format".into(),
            "json".into(),
        ],
        ContainerAction::NetworkList => vec![
            "network".into(),
            "ls".into(),
            "--format".into(),
            "json".into(),
        ],
        ContainerAction::ImageList => vec![
            "images".into(),
            "--digests".into(),
            "--no-trunc".into(),
            "--format".into(),
            "json".into(),
        ],
        ContainerAction::ImageRemove => {
            let id = validated_id(id)?;
            let expected = format!("REMOVE IMAGE sha256:{id}");
            if confirmation.as_deref() != Some(expected.as_str()) || id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!("image removal requires the full image ID and exact confirmation")
            }
            vec!["image".into(), "rm".into(), format!("sha256:{id}")]
        }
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
                args.extend(["--publish".into(), port.publish_argument()]);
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
            for variable in &environment {
                args.extend(["--env".into(), variable.name.clone()]);
            }
            args.push(image);
            args.extend(command);
            args
        }
        ContainerAction::Logs => vec![
            "logs".into(),
            "--tail".into(),
            "200".into(),
            validated_id(id)?,
        ],
        ContainerAction::Inspect => vec![
            "inspect".into(),
            "--format".into(),
            r#"{"state":{{json .State.Status}},"exit_code":{{.State.ExitCode}},"has_healthcheck":{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}{{if eq (index .Config.Healthcheck.Test 0) "NONE"}}false{{else}}true{{end}}{{else}}false{{end}}{{else}}false{{end}},"health_status":{{if .State.Healthcheck}}{{json .State.Healthcheck.Status}}{{else}}null{{end}}}"#.into(),
            validated_id(id)?,
        ],
        ContainerAction::Stats => vec![
            "stats".into(),
            "--no-stream".into(),
            "--format".into(),
            "json".into(),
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
        ContainerAction::Rename => {
            let _ = (id, new_id);
            bail!("transactional container rename is unsupported for Podman on macOS")
        }
        ContainerAction::PurgeManagedVolumes => {
            let _ = confirmation;
            // Podman's volume API on macOS is backed by its Linux VM. A safe purge needs the
            // APFS volume broker to prove ownership first; never substitute broad `volume prune`.
            bail!("purging Podman volumes on macOS requires the APFS volume broker")
        }
        ContainerAction::SetManagedVolumeCompression => {
            bail!("Btrfs compression is unsupported for Podman on macOS")
        }
        ContainerAction::RecompressManagedVolume => {
            bail!("Btrfs recompression is unsupported for Podman on macOS")
        }
    };
    run_macos_podman(args, &environment).await
}

fn validate_container_environment(
    environment: &[ContainerEnvironment],
    allowed: bool,
) -> Result<()> {
    if !allowed && !environment.is_empty() {
        bail!("container environment values are only valid when creating a container")
    }
    if environment.len() > homekhelper_privileged::MAX_CONTAINER_ENVIRONMENT_VARIABLES {
        bail!("too many container environment variables")
    }
    let mut names = std::collections::BTreeSet::new();
    let mut total = 0usize;
    for variable in environment {
        let mut bytes = variable.name.bytes();
        if variable.name.len() > 128
            || !matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
            || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || !names.insert(variable.name.as_str())
            || variable.value.contains('\0')
        {
            bail!("container environment variable is invalid")
        }
        total = total
            .saturating_add(variable.name.len())
            .saturating_add(variable.value.len());
        if total > homekhelper_privileged::MAX_CONTAINER_ENVIRONMENT_BYTES {
            bail!("container environment values exceed their size limit")
        }
    }
    Ok(())
}

fn runtime_is_available_at(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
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

fn valid_container_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn parse_runtime_name(input: &serde_json::Value, operation: &str) -> Result<Option<String>> {
    let Some(value) = input.get("runtime_name") else {
        return Ok(None);
    };
    let allowed = matches!(
        operation,
        "create"
            | "preflight_create"
            | "logs"
            | "inspect"
            | "start"
            | "stop"
            | "restart"
            | "remove"
            | "rename"
            | "connect_network"
            | "disconnect_network"
            | "purge_managed_volumes"
            | "set_managed_volume_compression"
            | "recompress_managed_volume"
    );
    if !allowed {
        bail!("runtime_name is not valid for this container operation")
    }
    let name = value
        .as_str()
        .filter(|name| valid_container_name(name))
        .ok_or_else(|| anyhow!("runtime container name is invalid"))?;
    Ok(Some(name.to_owned()))
}

fn validate_container_create_fields(input: &serde_json::Value) -> Result<()> {
    let object = input
        .as_object()
        .ok_or_else(|| anyhow!("container create input must be an object"))?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "id" | "runtime_name"
                | "image"
                | "devices"
                | "ports"
                | "volumes"
                | "command"
                | "network"
                | "secret_environment"
        )
    }) {
        bail!("container create input contains unsupported fields")
    }
    if let Some(name) = input.get("runtime_name")
        && !name.as_str().is_some_and(valid_container_name)
    {
        bail!("runtime container name is invalid")
    }
    Ok(())
}

fn managed_volume_resources(operation: &str, input: &serde_json::Value) -> Result<Vec<String>> {
    if !matches!(
        operation,
        "create"
            | "preflight_create"
            | "purge_managed_volumes"
            | "set_managed_volume_compression"
            | "recompress_managed_volume"
    ) {
        return Ok(Vec::new());
    }
    let volumes: Vec<ContainerVolume> = input
        .get("volumes")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    if volumes.is_empty() {
        return Ok(Vec::new());
    }
    let id = container_id(input)?;
    volumes
        .into_iter()
        .map(|volume| {
            if volume.name.is_empty()
                || volume.name.len() > 128
                || !volume
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                bail!("managed volume identifier is invalid")
            }
            let scope = volume.shared_scope.as_deref().unwrap_or(id);
            if scope.is_empty()
                || scope == "."
                || scope == ".."
                || scope.len() > 128
                || !scope
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                bail!("managed shared-volume scope is invalid")
            }
            Ok(format!("storage:workload-volume/{scope}/{}", volume.name))
        })
        .collect()
}

async fn authorize_managed_volume_resources(
    operation: &str,
    input: &serde_json::Value,
    context: &InvocationContext,
) -> Result<()> {
    for resource in managed_volume_resources(operation, input)? {
        if !context.can(&resource, "storage.manage").await? {
            bail!("storage.manage denied for managed workload volume")
        }
    }
    Ok(())
}

async fn revalidate_container_side_effect(
    plugin: &PodmanPlugin,
    operation: &str,
    input: &serde_json::Value,
    context: &InvocationContext,
) -> Result<()> {
    let Some(declaration) = plugin
        .operations()
        .into_iter()
        .find(|declaration| declaration.id == operation)
    else {
        bail!("container operation is not declared")
    };
    if !matches!(declaration.kind, OperationKind::Command) {
        return Ok(());
    }
    let resource = plugin.operation_resource(operation, input)?;
    if !context
        .revalidate(&resource, &declaration.capability)
        .await?
    {
        bail!("container operation authorization was revoked before helper dispatch")
    }
    for volume_resource in managed_volume_resources(operation, input)? {
        if !context
            .revalidate(&volume_resource, "storage.manage")
            .await?
        {
            bail!("managed volume authorization was revoked before helper dispatch")
        }
    }
    for reference in parse_secret_environment(input)? {
        let secret_resource = format!("secret:apps/{}", reference.secret_ref);
        if !context.revalidate(&secret_resource, "secret.use").await? {
            bail!("container secret authorization was revoked before helper dispatch")
        }
    }
    Ok(())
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
                "preflight_list",
                "Check container inventory access",
                "Authorize reading Podman workload state without contacting Podman.",
                OperationKind::Query,
                "containers.view",
            ),
            (
                "preflight_create",
                "Check container update access",
                "Authorize a typed container replacement without contacting Podman.",
                OperationKind::Query,
                "containers.manage",
            ),
            (
                "preflight_pull",
                "Check image pull access",
                "Authorize an immutable image pull without contacting Podman.",
                OperationKind::Query,
                "containers.manage",
            ),
            (
                "preflight_network",
                "Check network management access",
                "Authorize a network creation without contacting Podman.",
                OperationKind::Query,
                "containers.network.manage",
            ),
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
                "Create from an already-present immutable image digest without pulling it. Optional command is a bounded argv array passed after the image without a shell.",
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
                "list_images",
                "List local images",
                "Show locally available Podman images and their digests.",
                OperationKind::Query,
                "containers.images.view",
            ),
            (
                "remove_image",
                "Remove unused image",
                "Remove one local image by full ID. Podman refuses removal while a container references it; managed volumes are unaffected.",
                OperationKind::Command,
                "containers.images.manage",
            ),
            (
                "stats",
                "Read container resource usage",
                "Return one on-demand CPU and memory sample without background polling.",
                OperationKind::Query,
                "containers.stats.view",
            ),
            (
                "logs",
                "Read container logs",
                "Read the latest bounded Podman logs for one container.",
                OperationKind::Query,
                "containers.logs.view",
            ),
            (
                "inspect",
                "Inspect workload readiness",
                "Read only bounded state, health, and exit fields used by Compose dependency conditions.",
                OperationKind::Query,
                "containers.view",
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
                "rename",
                "Rename container",
                "Rename one Podman container without recreating its writable layer.",
                OperationKind::Command,
                "containers.manage",
            ),
            (
                "purge_managed_volumes",
                "Permanently delete managed data",
                "Permanently delete helper-managed volumes only after the Podman container has been removed. This cannot be undone; use a stable request ID so retries recover the same helper receipt.",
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
            (
                "recompress_managed_volume",
                "Recompress existing volume data",
                "Recompress existing files in one Btrfs volume after removing its container. This may break reflink/shared-extent savings and increase disk use; exact confirmation is required and an interrupted operation is safe to retry.",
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
                input_example: if matches!(id, "list" | "list_networks" | "list_images") {
                    serde_json::json!({})
                } else if id == "pull_image" {
                    serde_json::json!({"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
                } else if id == "preflight_list" {
                    serde_json::json!({})
                } else if id == "preflight_pull" {
                    serde_json::json!({"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
                } else if id == "preflight_create" {
                    serde_json::json!({"id":"jellyfin","image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
                } else if id == "preflight_network" {
                    serde_json::json!({"id":"media-private"})
                } else if id == "create" {
                    serde_json::json!({"id":"jellyfin","image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","command":["/usr/bin/jellyfin"],"ports":[{"host_port":8096,"container_port":8096,"protocol":"tcp"}]})
                } else if id == "remove_image" {
                    serde_json::json!({"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirmation":"REMOVE IMAGE sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
                } else if matches!(id, "ensure_network" | "remove_network" | "logs" | "inspect" | "stats") {
                    serde_json::json!({"id": "media-private"})
                } else if id == "purge_managed_volumes" {
                    serde_json::json!({"id":"jellyfin","request_id":"00000000-0000-4000-8000-000000000001","volumes":[{"name":"config","mount_path":"/config","storage_root":"default"}],"confirmation":"PURGE MANAGED VOLUMES jellyfin"})
                } else if id == "set_managed_volume_compression" {
                    serde_json::json!({"id":"jellyfin","volumes":[{"name":"config","mount_path":"/config","btrfs_compression":"zstd"}],"confirmation":"SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"})
                } else if id == "recompress_managed_volume" {
                    serde_json::json!({"id":"jellyfin","volumes":[{"name":"config","mount_path":"/config","btrfs_compression":"zstd"}],"confirmation":"RECOMPRESS MANAGED VOLUME jellyfin/config zstd"})
                } else if id == "rename" {
                    serde_json::json!({"id":"jellyfin","new_id":"hk-rb-transaction"})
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
            "list" | "list_networks" | "list_images" | "pull_image" | "preflight_list"
            | "preflight_pull" => Ok("plugin:containers.podman".into()),
            "remove_image" => Ok(format!("container-image:sha256:{}", container_id(input)?)),
            "logs"
            | "inspect"
            | "stats"
            | "preflight_create"
            | "create"
            | "start"
            | "stop"
            | "restart"
            | "remove"
            | "rename"
            | "purge_managed_volumes"
            | "set_managed_volume_compression"
            | "recompress_managed_volume"
            | "connect_network"
            | "disconnect_network" => Ok(format!("container:{}", container_id(input)?)),
            "ensure_network" | "remove_network" | "preflight_network" => {
                Ok(format!("container-network:{}", container_id(input)?))
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation == "acknowledge_managed_volume_purge" {
            #[cfg(target_os = "macos")]
            {
                bail!("managed-volume purge receipts are unavailable for macOS Podman")
            }
            #[cfg(not(target_os = "macos"))]
            {
                let request_id: uuid::Uuid = serde_json::from_value(
                    input
                        .get("request_id")
                        .cloned()
                        .ok_or_else(|| anyhow!("request id is required"))?,
                )?;
                let receipt_id: uuid::Uuid = serde_json::from_value(
                    input
                        .get("receipt_id")
                        .cloned()
                        .ok_or_else(|| anyhow!("receipt id is required"))?,
                )?;
                self.acknowledge_managed_volume_purge(request_id, receipt_id)
                    .await?;
                return Ok(serde_json::json!({"acknowledged":request_id}));
            }
        }
        if !managed_volume_resources(operation, &input)?.is_empty() {
            bail!("managed volume operations require an authorized invocation context")
        }
        let references = parse_secret_environment(&input)?;
        if !references.is_empty() {
            bail!("container secret references require an authorized invocation context")
        }
        self.invoke_with_environment(operation, input, Vec::new())
            .await
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        authorize_managed_volume_resources(operation, &input, &context).await?;
        let references = parse_secret_environment(&input)?;
        if references.is_empty() {
            // Even without secret reads, the preflight decision may be stale by the time
            // this plugin reaches the privileged helper.
            revalidate_container_side_effect(self, operation, &input, &context).await?;
            return self
                .invoke_with_environment(operation, input, Vec::new())
                .await;
        }
        if !matches!(operation, "create" | "preflight_create") {
            bail!("secret environment is only valid when creating a container")
        }
        let store = self
            .secrets
            .as_ref()
            .ok_or_else(|| anyhow!("container SecretStore is unavailable"))?;
        let mut environment = Vec::with_capacity(references.len());
        for reference in references {
            let resource = format!("secret:apps/{}", reference.secret_ref);
            if !context.can(&resource, "secret.use").await? {
                bail!("not authorized to use a container secret")
            }
            let secret = store
                .get("apps", &reference.secret_ref)
                .await?
                .ok_or_else(|| anyhow!("container secret reference was not found"))?;
            let value = String::from_utf8(secret)
                .map_err(|_| anyhow!("container secret is not valid UTF-8"))?;
            if value.contains('\0') {
                bail!("container secret contains an invalid null byte")
            }
            environment.push(ContainerEnvironment {
                name: reference.environment,
                value,
            });
        }
        // SecretStore and policy lookups above may await. Re-evaluate every permission after
        // those awaits so a revoked lease or ACL cannot authorize a later helper mutation.
        revalidate_container_side_effect(self, operation, &input, &context).await?;
        self.invoke_with_environment(operation, input, environment)
            .await
    }
}

impl PodmanPlugin {
    async fn invoke_with_environment(
        &self,
        operation: &str,
        input: serde_json::Value,
        environment: Vec<ContainerEnvironment>,
    ) -> Result<serde_json::Value> {
        if matches!(operation, "create" | "preflight_create") {
            validate_container_create_fields(&input)?;
        }
        if operation == "preflight_list" {
            if input != serde_json::json!({}) {
                bail!("container inventory preflight accepts no fields")
            }
            return Ok(serde_json::json!({"authorized":true}));
        }
        if operation == "preflight_pull" {
            let image = input
                .get("image")
                .and_then(serde_json::Value::as_str)
                .filter(|image| valid_image(image))
                .ok_or_else(|| anyhow!("image must be an immutable SHA-256 OCI reference"))?;
            if input.as_object().is_some_and(|object| object.len() != 1) {
                bail!("image pull preflight accepts only image")
            }
            return Ok(serde_json::json!({"authorized":true,"image":image}));
        }
        if operation == "preflight_network" {
            let id = container_id(&input)?;
            if input.as_object().is_some_and(|object| object.len() != 1) {
                bail!("network preflight accepts only id")
            }
            return Ok(serde_json::json!({"authorized":true,"id":id}));
        }
        let runtime_name = parse_runtime_name(&input, operation)?;
        let id = input
            .get("id")
            .and_then(|value| value.as_str())
            .map(str::to_owned);
        if operation == "inspect"
            && input.as_object().is_none_or(|object| {
                !object.contains_key("id")
                    || object
                        .keys()
                        .any(|key| !matches!(key.as_str(), "id" | "runtime_name"))
            })
        {
            bail!("container inspection accepts only id")
        }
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
        let command: Vec<String> = input
            .get("command")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        homekhelper_privileged::validate_container_command(
            &command,
            matches!(operation, "create" | "preflight_create"),
        )?;
        let network = input
            .get("network")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let new_id = input
            .get("new_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        if operation == "preflight_create" {
            let id = id
                .as_deref()
                .filter(|id| container_id(&serde_json::json!({"id":id})).is_ok())
                .ok_or_else(|| anyhow!("container id is required"))?;
            let image = image
                .as_deref()
                .filter(|image| valid_image(image))
                .ok_or_else(|| anyhow!("image must be an immutable SHA-256 OCI reference"))?;
            validate_container_environment(&environment, true)?;
            return Ok(
                serde_json::json!({"authorized":true,"id":id,"runtime_name":runtime_name,"image":image}),
            );
        }
        let confirmation = input
            .get("confirmation")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let expected_runtime_id = match input.get("expected_runtime_id") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or_else(|| anyhow!("expected runtime identity must be a string"))?
                    .to_owned(),
            ),
        };
        let expected_runtime_state = match input.get("expected_runtime_state") {
            None => None,
            Some(value) => Some(
                match value
                    .as_str()
                    .ok_or_else(|| anyhow!("expected runtime state must be a string"))?
                {
                    "running" => homekhelper_privileged::ContainerRuntimeState::Running,
                    "stopped" => homekhelper_privileged::ContainerRuntimeState::Stopped,
                    _ => bail!("expected runtime state must be running or stopped"),
                },
            ),
        };
        if expected_runtime_state.is_some() {
            if !matches!(operation, "start" | "stop" | "remove" | "rename") {
                bail!(
                    "expected runtime state is only valid for Compose start, stop, remove, or rename"
                )
            }
            if expected_runtime_id.is_none() {
                bail!("expected runtime state requires an expected runtime identity")
            }
        }
        if let Some(expected_runtime_id) = expected_runtime_id.as_deref() {
            if !matches!(
                operation,
                "start" | "stop" | "remove" | "rename" | "connect_network" | "disconnect_network"
            ) {
                bail!(
                    "expected runtime identity is only valid for Compose lifecycle or network attachment operations"
                )
            }
            homekhelper_privileged::validate_expected_container_runtime_id(expected_runtime_id)?;
        }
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
            "list_images" => {
                self.call(
                    ContainerAction::ImageList,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
            }
            "remove_image" => {
                let id = container_id(&input)?.to_owned();
                let expected = format!("REMOVE IMAGE sha256:{id}");
                if confirmation.as_deref() != Some(expected.as_str()) {
                    bail!("image removal confirmation does not match the requested image")
                }
                self.call_with_confirmation(
                    ContainerAction::ImageRemove,
                    Some(id),
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    confirmation,
                )
                .await
            }
            "stats" => {
                self.call_runtime(ContainerAction::Stats, id, runtime_name)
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
                self.call_with_runtime_name(
                    ContainerAction::Create,
                    id,
                    runtime_name,
                    None,
                    image,
                    devices,
                    ports,
                    volumes,
                    environment,
                    command,
                    network,
                    None,
                    None,
                    None,
                )
                .await
            }
            "rename" => {
                if input.as_object().is_none_or(|object| {
                    object.keys().any(|key| {
                        !matches!(
                            key.as_str(),
                            "id" | "runtime_name"
                                | "new_id"
                                | "expected_runtime_id"
                                | "expected_runtime_state"
                        )
                    })
                }) {
                    bail!(
                        "container rename accepts only id, runtime_name, new_id, and optional runtime identity/state expectations"
                    )
                }
                let id = id.ok_or_else(|| anyhow!("container id is required"))?;
                let new_id = new_id.ok_or_else(|| anyhow!("new container id is required"))?;
                container_id(&serde_json::json!({"id":id}))?;
                container_id(&serde_json::json!({"id":new_id}))?;
                if id == new_id {
                    bail!("container rename target must differ from its current id")
                }
                self.call_with_runtime_name(
                    ContainerAction::Rename,
                    Some(id),
                    runtime_name,
                    Some(new_id),
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                    expected_runtime_id,
                    expected_runtime_state,
                )
                .await
            }
            "logs" => {
                self.call_runtime(ContainerAction::Logs, id, runtime_name)
                    .await
            }
            "inspect" => {
                self.call_runtime(ContainerAction::Inspect, id, runtime_name)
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
                self.call_with_runtime_name(
                    ContainerAction::NetworkConnect,
                    id,
                    runtime_name,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    network,
                    None,
                    expected_runtime_id,
                    None,
                )
                .await
            }
            "disconnect_network" => {
                self.call_with_runtime_name(
                    ContainerAction::NetworkDisconnect,
                    id,
                    runtime_name,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    network,
                    None,
                    expected_runtime_id,
                    None,
                )
                .await
            }
            "start" => {
                self.call_with_runtime_name(
                    ContainerAction::Start,
                    id,
                    runtime_name,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                    expected_runtime_id,
                    expected_runtime_state,
                )
                .await
            }
            "stop" => {
                self.call_with_runtime_name(
                    ContainerAction::Stop,
                    id,
                    runtime_name,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                    expected_runtime_id,
                    expected_runtime_state,
                )
                .await
            }
            "restart" => {
                self.call_runtime(ContainerAction::Restart, id, runtime_name)
                    .await
            }
            "remove" => {
                self.call_with_runtime_name(
                    ContainerAction::Remove,
                    id,
                    runtime_name,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                    expected_runtime_id,
                    expected_runtime_state,
                )
                .await
            }
            "purge_managed_volumes" => {
                let request_id: uuid::Uuid = serde_json::from_value(
                    input
                        .get("request_id")
                        .cloned()
                        .ok_or_else(|| anyhow!("durable purge request_id is required"))?,
                )?;
                if runtime_name
                    .as_deref()
                    .is_some_and(|name| Some(name) != id.as_deref())
                {
                    bail!(
                        "receipted managed-volume retirement does not support a custom runtime name"
                    )
                }
                #[cfg(target_os = "macos")]
                {
                    bail!(
                        "helper-receipted managed-volume retirement is unavailable on macOS Podman"
                    )
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let container = id
                        .as_deref()
                        .ok_or_else(|| anyhow!("container id is required"))?;
                    let confirmation = confirmation
                        .as_deref()
                        .ok_or_else(|| anyhow!("purge confirmation is required"))?;
                    self.purge_managed_volumes_with_receipt(
                        request_id,
                        container,
                        volumes,
                        confirmation,
                    )
                    .await
                }
            }
            "set_managed_volume_compression" => {
                self.call_runtime_with_confirmation(
                    ContainerAction::SetManagedVolumeCompression,
                    id,
                    runtime_name,
                    volumes,
                    confirmation,
                )
                .await
            }
            "recompress_managed_volume" => {
                self.call_runtime_with_confirmation(
                    ContainerAction::RecompressManagedVolume,
                    id,
                    runtime_name,
                    volumes,
                    confirmation,
                )
                .await
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
}

fn parse_secret_environment(input: &serde_json::Value) -> Result<Vec<SecretEnvironment>> {
    let references: Vec<SecretEnvironment> = input
        .get("secret_environment")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map(|references| references.unwrap_or_default())
        .map_err(|_| anyhow!("container secret references are invalid"))?;
    let mut names = std::collections::BTreeSet::new();
    if references.len() > homekhelper_privileged::MAX_CONTAINER_ENVIRONMENT_VARIABLES
        || references.iter().any(|reference| {
            let mut bytes = reference.environment.bytes();
            !matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
                || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || reference.environment.len() > 128
                || reference.secret_ref.is_empty()
                || reference.secret_ref.len() > 128
                || !reference
                    .secret_ref
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
                || !names.insert(reference.environment.as_str())
        })
    {
        bail!("container secret references are invalid")
    }
    Ok(references)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn create_rejects_unmodeled_runtime_options_before_helper_dispatch() {
        let plugin = PodmanPlugin::new("/nonexistent/podman-helper.sock");
        for operation in ["create", "preflight_create"] {
            let error = plugin
                .invoke(
                    operation,
                    serde_json::json!({
                        "id":"media-app",
                        "image":"registry.example/demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "privileged":true
                    }),
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("unsupported fields"));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn compose_mutations_forward_expected_runtime_identity_and_state() {
        use homekhelper_privileged::{
            ContainerRuntime, ContainerRuntimeState, PrivilegedRequest, PrivilegedResponse,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let runtime_id = "b".repeat(64);
        for operation in [
            "start",
            "stop",
            "remove",
            "rename",
            "connect_network",
            "disconnect_network",
        ] {
            let expected_name = if matches!(operation, "start" | "rename") {
                Some("public-web")
            } else {
                None
            };
            let expected_state = match operation {
                "start" => Some(ContainerRuntimeState::Stopped),
                "stop" | "remove" | "rename" => Some(ContainerRuntimeState::Running),
                _ => None,
            };
            let socket = std::env::temp_dir().join(format!(
                "hk-podman-identity-{}-{}-{operation}.sock",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let listener = UnixListener::bind(&socket).unwrap();
            let expected_id = runtime_id.clone();
            let helper = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await.unwrap();
                let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
                let request_debug = format!("{request:?}");
                assert!(
                    matches!(
                            request,
                            PrivilegedRequest::Container {
                                runtime: ContainerRuntime::Podman,
                            runtime_name,
                                expected_runtime_id: Some(id),
                                expected_runtime_state,
                                ..
                    } if runtime_name.as_deref() == expected_name && id == expected_id && expected_runtime_state == expected_state
                        ),
                    "unexpected helper request for {operation}: {request_debug}"
                );
                stream
                    .write_all(
                        &serde_json::to_vec(&PrivilegedResponse::Containers {
                            output: String::new(),
                        })
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            });
            let plugin = PodmanPlugin::new(&socket);
            plugin
                .invoke(
                    operation,
                    match operation {
                        "start" => serde_json::json!({
                            "id":"media-app",
                            "runtime_name":"public-web",
                            "expected_runtime_id":runtime_id,
                            "expected_runtime_state":"stopped"
                        }),
                        "rename" => serde_json::json!({
                            "id":"media-app",
                            "runtime_name":"public-web",
                            "new_id":"media-app-old",
                            "expected_runtime_id":runtime_id,
                            "expected_runtime_state":"running"
                        }),
                        "connect_network" | "disconnect_network" => serde_json::json!({
                            "id":"media-app",
                            "network":"media-secondary",
                            "expected_runtime_id":runtime_id
                        }),
                        _ => serde_json::json!({
                            "id":"media-app",
                            "expected_runtime_id":runtime_id,
                            "expected_runtime_state":if operation == "start" { "stopped" } else { "running" }
                        }),
                    },
                )
                .await
                .unwrap();
            helper.await.unwrap();
            std::fs::remove_file(socket).unwrap();
        }
    }

    #[tokio::test]
    async fn compose_runtime_state_guards_reject_malformed_or_unscoped_values() {
        let plugin = PodmanPlugin::new("/no-such-socket");
        for (operation, input) in [
            (
                "stop",
                serde_json::json!({"id":"media-app","expected_runtime_state":17}),
            ),
            (
                "stop",
                serde_json::json!({"id":"media-app","expected_runtime_state":"restarting"}),
            ),
            (
                "stop",
                serde_json::json!({"id":"media-app","expected_runtime_state":"running"}),
            ),
            (
                "list",
                serde_json::json!({"expected_runtime_id":"b".repeat(64),"expected_runtime_state":"running"}),
            ),
            (
                "connect_network",
                serde_json::json!({"id":"media-app","network":"media-private","expected_runtime_id":"short"}),
            ),
        ] {
            assert!(plugin.invoke(operation, input).await.is_err());
        }
    }

    #[test]
    fn guarded_network_attachment_keeps_the_logical_acl_resource() {
        let plugin = PodmanPlugin::new("/no-such-socket");
        assert_eq!(
            plugin
                .operation_resource(
                    "connect_network",
                    &serde_json::json!({
                        "id":"media-app",
                        "network":"media-secondary",
                        "expected_runtime_id":"b".repeat(64)
                    }),
                )
                .unwrap(),
            "container:media-app"
        );
    }

    #[test]
    fn existing_volume_recompression_is_explicit_and_scoped_to_the_container() {
        let plugin = PodmanPlugin::new("/run/homekhelper/privileged.sock");
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "recompress_managed_volume")
            .expect("recompression operation is declared");
        assert!(operation.description.contains("reflink/shared-extent"));
        assert_eq!(
            operation.input_example["confirmation"],
            "RECOMPRESS MANAGED VOLUME jellyfin/config zstd"
        );
        assert_eq!(
            plugin
                .operation_resource("recompress_managed_volume", &operation.input_example)
                .unwrap(),
            "container:jellyfin"
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn pull_and_create_wait_for_a_delayed_privileged_helper_reply() {
        use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        for action in [ContainerAction::PullImage, ContainerAction::Create] {
            let socket = std::env::temp_dir().join(format!(
                "hk-podman-slow-{}-{}.sock",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let listener = UnixListener::bind(&socket).unwrap();
            let expected_action = action.clone();
            let helper = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await.unwrap();
                let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
                assert!(matches!(
                    request,
                    PrivilegedRequest::Container {
                        runtime: ContainerRuntime::Podman,
                        action,
                        ..
                    } if action == expected_action
                ));
                tokio::time::sleep(Duration::from_millis(50)).await;
                stream
                    .write_all(
                        &serde_json::to_vec(&PrivilegedResponse::Containers {
                            output: "completed".into(),
                        })
                        .unwrap(),
                    )
                    .await
                    .unwrap();
            });

            let plugin = PodmanPlugin::new(&socket);
            let result = plugin
                .call(
                    action.clone(),
                    matches!(action, ContainerAction::Create).then(|| "demo-app".into()),
                    matches!(action, ContainerAction::Create).then(|| {
                        "registry.example/demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()
                    }),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(result["output"], "completed");
            helper.await.unwrap();
            tokio::fs::remove_file(socket).await.unwrap();
        }
    }

    struct TestSecrets;

    #[async_trait]
    impl SecretStore for TestSecrets {
        fn kind(&self) -> homekhelper_secrets::SecretBackendKind {
            homekhelper_secrets::SecretBackendKind::EncryptedVault
        }

        async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            Ok((namespace == "apps" && key == "database-password")
                .then(|| b"transient-secret-value".to_vec()))
        }

        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    struct TestAuthorizer(bool);

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for TestAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(self.0
                && ((resource.starts_with("container:") && action == "containers.manage")
                    || (resource == "secret:apps/database-password" && action == "secret.use")
                    || (resource.starts_with("storage:workload-volume/")
                        && action == "storage.manage")))
        }
    }

    struct AllowContainerDenyStorageAuthorizer;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for AllowContainerDenyStorageAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource.starts_with("container:") && action == "containers.manage")
        }
    }

    fn invocation_context(allow: bool) -> InvocationContext {
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(TestAuthorizer(allow)),
        )
    }

    fn revoked_after_preflight_context(resource: &str, action: &str) -> InvocationContext {
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(TestAuthorizer(false)),
        )
        .with_authorized_decisions([homekhelper_plugin_api::InvocationAuthorizationDecision {
            resource: resource.into(),
            action: action.into(),
            allowed: true,
        }])
        .unwrap()
    }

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
                .operation_resource("inspect", &serde_json::json!({"id": "media-server"}))
                .unwrap(),
            "container:media-server"
        );
        assert_eq!(
            plugin
                .operation_resource(
                    "rename",
                    &serde_json::json!({"id":"media-server","new_id":"hk-rollback-1"}),
                )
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

    #[tokio::test]
    async fn revoked_authority_after_preflight_blocks_podman_helper_dispatch() {
        let plugin = PodmanPlugin::new("/path/that/must/not/be/contacted");
        let error = plugin
            .invoke_with_context(
                "restart",
                serde_json::json!({"id":"media-app"}),
                revoked_after_preflight_context("container:media-app", "containers.manage"),
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("authorization was revoked before helper dispatch")
        );
    }

    #[tokio::test]
    async fn revoked_volume_authority_after_preflight_blocks_podman_helper_dispatch() {
        let plugin = PodmanPlugin::new("/path/that/must/not/be/contacted");
        let context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(AllowContainerDenyStorageAuthorizer),
        )
        .with_authorized_decisions([
            homekhelper_plugin_api::InvocationAuthorizationDecision {
                resource: "container:media-app".into(),
                action: "containers.manage".into(),
                allowed: true,
            },
            homekhelper_plugin_api::InvocationAuthorizationDecision {
                resource: "storage:workload-volume/media-app/config".into(),
                action: "storage.manage".into(),
                allowed: true,
            },
        ])
        .unwrap();
        let error = plugin
            .invoke_with_context(
                "create",
                serde_json::json!({"id":"media-app","volumes":[{"name":"config","mount_path":"/config","storage_root":"default"}]}),
                context,
            )
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("managed volume authorization was revoked")
        );
    }

    #[test]
    fn missing_runtime_is_not_available() {
        assert!(!runtime_is_available_at(Path::new(
            "/not-a-homekhelper-runtime/podman"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn non_executable_runtime_file_is_not_considered_installed() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "homekhelper-podman-runtime-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, b"fixture").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!runtime_is_available_at(&path));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(runtime_is_available_at(&path));
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn purge_forwards_declared_volume_roots_to_the_privileged_helper() {
        use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let socket = Path::new("/tmp").join(format!(
            "hkp{}{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            match request {
                PrivilegedRequest::PurgeManagedVolumes {
                    runtime: ContainerRuntime::Podman,
                    request_id,
                    container: id,
                    volumes,
                    confirmation,
                } => {
                    assert_eq!(id, "media-app");
                    assert_eq!(
                        request_id,
                        uuid::Uuid::parse_str("7d036cc7-c4cf-4374-ac05-14bb299cd532").unwrap()
                    );
                    assert_eq!(confirmation, "PURGE MANAGED VOLUMES media-app");
                    assert_eq!(volumes.len(), 1);
                    assert_eq!(volumes[0].name, "data");
                    assert_eq!(volumes[0].storage_root.as_deref(), Some("archive-ssd"));
                    stream
                        .write_all(&serde_json::to_vec(&PrivilegedResponse::ManagedVolumesPurged {
                            receipt: homekhelper_privileged::ManagedVolumePurgeReceipt {
                                request_id,
                                receipt_id: uuid::Uuid::parse_str("a0dc992d-a852-48f1-b493-9f8c7210d679").unwrap(),
                                runtime: ContainerRuntime::Podman,
                                container: "media-app".into(),
                                complete: true,
                                volumes: vec![homekhelper_privileged::ManagedVolumePurgeReceiptEntry {
                                    name: "data".into(), mount_path: "/data".into(), shared_scope: None,
                                    storage_root: Some("archive-ssd".into()), subvolume_uuid: None,
                                    device: 1, inode: 2,
                                    state: homekhelper_privileged::ManagedVolumePurgeState::Removed,
                                }],
                            },
                        }).unwrap())
                        .await
                        .unwrap();
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
        });

        let plugin = PodmanPlugin::new(&socket);
        let input = serde_json::json!({
            "id":"media-app",
            "request_id":"7d036cc7-c4cf-4374-ac05-14bb299cd532",
            "volumes":[{"name":"data","mount_path":"/data","storage_root":"archive-ssd"}],
            "confirmation":"PURGE MANAGED VOLUMES media-app"
        });
        let denied = plugin
            .invoke_with_context(
                "purge_managed_volumes",
                input.clone(),
                invocation_context(false),
            )
            .await
            .unwrap_err();
        assert!(denied.to_string().contains("storage.manage denied"));
        assert!(
            plugin
                .invoke("purge_managed_volumes", input.clone())
                .await
                .is_err()
        );
        let legacy = serde_json::json!({
            "id":"media-app",
            "volumes":[{"name":"data","mount_path":"/data","storage_root":"archive-ssd"}],
            "confirmation":"PURGE MANAGED VOLUMES media-app"
        });
        let legacy_error = plugin
            .invoke_with_context("purge_managed_volumes", legacy, invocation_context(true))
            .await
            .unwrap_err();
        assert!(
            legacy_error
                .to_string()
                .contains("durable purge request_id is required")
        );
        let result = plugin
            .invoke_with_context("purge_managed_volumes", input, invocation_context(true))
            .await
            .unwrap();
        assert_eq!(
            result["receipt"]["request_id"],
            "7d036cc7-c4cf-4374-ac05-14bb299cd532"
        );
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn rename_sends_a_typed_container_request_to_the_helper() {
        let socket = Path::new("/tmp").join(format!(
            "hkp-rename-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
                PrivilegedRequest::Container {
                    runtime: ContainerRuntime::Podman,
                    action: ContainerAction::Rename,
                    id: Some(id),
                    new_id: Some(new_id),
                    image: None,
                    ..
                } => {
                    assert_eq!(id, "media-app");
                    assert_eq!(new_id, "hk-rollback-transaction");
                }
                request => panic!("unexpected privileged request: {request:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::Containers {
                        output: "renamed".into(),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        PodmanPlugin::new(&socket)
            .invoke(
                "rename",
                serde_json::json!({"id":"media-app","new_id":"hk-rollback-transaction"}),
            )
            .await
            .unwrap();
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[tokio::test]
    async fn container_secret_is_acl_checked_and_forwarded_without_debug_leak() {
        use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let socket = Path::new("/tmp").join(format!(
            "hkp-secret-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            match request {
                PrivilegedRequest::Container {
                    runtime: ContainerRuntime::Podman,
                    action: ContainerAction::Create,
                    environment,
                    command,
                    ..
                } => {
                    assert_eq!(environment.len(), 1);
                    assert_eq!(environment[0].name, "DATABASE_PASSWORD");
                    assert_eq!(environment[0].value, "transient-secret-value");
                    assert!(!format!("{environment:?}").contains("transient-secret-value"));
                    assert_eq!(command, ["sleep", "600"]);
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::Containers {
                        output: "created".into(),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        let plugin = PodmanPlugin::with_secret_store(&socket, Arc::new(TestSecrets));
        let input = serde_json::json!({
            "id":"media-app",
            "image":"registry.example/media@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "command":["sleep","600"],
            "secret_environment":[{"environment":"DATABASE_PASSWORD","secret_ref":"database-password"}]
        });
        let error = plugin
            .invoke_with_context("create", input.clone(), invocation_context(false))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not authorized"));
        assert!(!error.to_string().contains("transient-secret-value"));
        assert!(plugin.invoke("create", input.clone()).await.is_err());
        let result = plugin
            .invoke_with_context("create", input, invocation_context(true))
            .await
            .unwrap();
        assert_eq!(result, serde_json::json!({"output":"created"}));
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }
}
