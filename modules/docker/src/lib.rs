use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_apps::SecretEnvironment;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    ContainerAction, ContainerDevice, ContainerEnvironment, ContainerPort, ContainerRuntime,
    ContainerVolume, PrivilegedRequest, PrivilegedResponse,
};
use homekhelper_secrets::SecretStore;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DOCKER_BINARY: &str = "/usr/bin/docker";

pub struct DockerPlugin {
    socket: PathBuf,
    secrets: Option<Arc<dyn SecretStore>>,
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
            secrets: None,
        }
    }

    pub fn with_secret_store(socket: impl Into<PathBuf>, secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            socket: socket.into(),
            secrets: Some(secrets),
        }
    }

    async fn purge_managed_volumes_with_receipt(
        &self,
        request_id: uuid::Uuid,
        container: &str,
        volumes: Vec<ContainerVolume>,
        confirmation: &str,
    ) -> Result<serde_json::Value> {
        let request = serde_json::to_vec(&PrivilegedRequest::PurgeManagedVolumes {
            runtime: ContainerRuntime::Docker,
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

    async fn acknowledge_managed_volume_purge(
        &self,
        request_id: uuid::Uuid,
        receipt_id: uuid::Uuid,
    ) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::AcknowledgeManagedVolumePurge {
            request_id,
            receipt_id,
        })?;
        let response = tokio::time::timeout(Duration::from_secs(5), async {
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
            bail!("runtime-identity guarded Compose mutations are unavailable for macOS Docker")
        }
        if runtime_name
            .as_deref()
            .is_some_and(|name| !valid_container_name(name))
        {
            bail!("runtime container name is invalid")
        }
        let timeout = homekhelper_privileged::container_client_timeout(&action);
        let request = serde_json::to_vec(&PrivilegedRequest::Container {
            runtime: ContainerRuntime::Docker,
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
            PrivilegedResponse::Containers { output } => Ok(serde_json::json!({"output":output})),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged container request rejected: {message}")
            }
            _ => bail!("unexpected privileged container response"),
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
    plugin: &DockerPlugin,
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
                id: "preflight_list".into(),
                title: "Check container inventory access".into(),
                description:
                    "Authorize reading Docker workload state without contacting Docker.".into(),
                kind: OperationKind::Query,
                capability: "containers.view".into(),
                input_example: serde_json::json!({}),
            },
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
                id: "list_images".into(),
                title: "List local images".into(),
                description: "Show locally available Docker images and their digests.".into(),
                kind: OperationKind::Query,
                capability: "containers.images.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "remove_image".into(),
                title: "Remove unused image".into(),
                description: "Remove one local image by full ID. Docker refuses removal while a container references it; managed volumes are unaffected.".into(),
                kind: OperationKind::Command,
                capability: "containers.images.manage".into(),
                input_example: serde_json::json!({"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirmation":"REMOVE IMAGE sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "stats".into(),
                title: "Read container resource usage".into(),
                description: "Return one on-demand CPU and memory sample without background polling.".into(),
                kind: OperationKind::Query,
                capability: "containers.stats.view".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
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
                id: "inspect".into(),
                title: "Inspect workload readiness".into(),
                description: "Read only bounded state, health, and exit fields used by Compose dependency conditions.".into(),
                kind: OperationKind::Query,
                capability: "containers.view".into(),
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
                id: "preflight_create".into(),
                title: "Check container update access".into(),
                description: "Authorize a typed container replacement without contacting Docker.".into(),
                kind: OperationKind::Query,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "preflight_pull".into(),
                title: "Check image pull access".into(),
                description: "Authorize an immutable image pull without contacting Docker.".into(),
                kind: OperationKind::Query,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "preflight_network".into(),
                title: "Check network management access".into(),
                description: "Authorize a network creation without contacting Docker.".into(),
                kind: OperationKind::Query,
                capability: "containers.network.manage".into(),
                input_example: serde_json::json!({"id":"media-private"}),
            },
            PluginOperation {
                id: "create".into(),
                title: "Create pre-pulled container".into(),
                description: "Create a container from an already-present immutable image digest; optional command is passed as bounded argv after the image without a shell. This operation does not pull images."
                    .into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","command":["/usr/bin/jellyfin"],"ports":[{"host_port":8096,"container_port":8096,"protocol":"tcp"}]}),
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
                id: "rename".into(),
                title: "Rename container".into(),
                description: "Rename one Docker container without recreating its writable layer.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","new_id":"hk-rb-transaction"}),
            },
            PluginOperation {
                id: "purge_managed_volumes".into(),
                title: "Permanently delete managed data".into(),
                description: "Permanently delete helper-managed volumes only after the Docker container has been removed. This cannot be undone; use a stable request ID so retries recover the same helper receipt."
                    .into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","request_id":"00000000-0000-4000-8000-000000000001","volumes":[{"name":"config","mount_path":"/config","storage_root":"default"}],"confirmation":"PURGE MANAGED VOLUMES jellyfin"}),
            },
            PluginOperation {
                id: "set_managed_volume_compression".into(),
                title: "Set managed volume compression".into(),
                description: "Set Btrfs compression on retained Docker data before recreating its removed workload. Requires an explicit confirmation and never creates a volume.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","volumes":[{"name":"config","mount_path":"/config","btrfs_compression":"zstd"}],"confirmation":"SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"}),
            },
            PluginOperation {
                id: "recompress_managed_volume".into(),
                title: "Recompress existing volume data".into(),
                description: "Recompress existing files in one Btrfs volume after removing its container. This may break reflink/shared-extent savings and increase disk use; it requires exact confirmation and is safe to retry after interruption.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","volumes":[{"name":"config","mount_path":"/config","btrfs_compression":"zstd"}],"confirmation":"RECOMPRESS MANAGED VOLUME jellyfin/config zstd"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "list_networks" | "list_images" | "preflight_list" | "pull_image"
            | "preflight_pull" => Ok("plugin:containers.docker".into()),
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

impl DockerPlugin {
    async fn invoke_with_environment(
        &self,
        operation: &str,
        input: serde_json::Value,
        environment: Vec<ContainerEnvironment>,
    ) -> Result<serde_json::Value> {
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
            if input.as_object().is_some_and(|object| {
                object.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "id" | "image"
                            | "runtime_name"
                            | "devices"
                            | "ports"
                            | "volumes"
                            | "command"
                            | "network"
                            | "secret_environment"
                    )
                })
            }) {
                bail!("container create preflight contains unsupported fields")
            }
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
                self.call_runtime(ContainerAction::Stats, id, runtime_name.clone())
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
                    runtime_name.clone(),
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
            "logs" => {
                self.call_runtime(ContainerAction::Logs, id, runtime_name.clone())
                    .await
            }
            "inspect" => {
                self.call_runtime(ContainerAction::Inspect, id, runtime_name.clone())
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
                    runtime_name.clone(),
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
                    runtime_name.clone(),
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
                    runtime_name.clone(),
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
                    runtime_name.clone(),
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
                self.call_runtime(ContainerAction::Restart, id, runtime_name.clone())
                    .await
            }
            "remove" => {
                self.call_with_runtime_name(
                    ContainerAction::Remove,
                    id,
                    runtime_name.clone(),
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
                        "container rename accepts only id, new_id, and optional runtime identity/state expectations"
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
                    runtime_name.clone(),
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
                    bail!("runtime_name is not supported by receipt-based managed-volume purge yet")
                }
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
            "set_managed_volume_compression" => {
                self.call_runtime_with_confirmation(
                    ContainerAction::SetManagedVolumeCompression,
                    id,
                    runtime_name.clone(),
                    volumes,
                    confirmation,
                )
                .await
            }
            "recompress_managed_volume" => {
                self.call_runtime_with_confirmation(
                    ContainerAction::RecompressManagedVolume,
                    id,
                    runtime_name.clone(),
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
mod tests;
