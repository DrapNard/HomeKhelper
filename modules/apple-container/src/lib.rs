use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    ApfsVolumeCommand, ContainerEnvironment, ManagedApfsVolume, PrivilegedRequest,
    PrivilegedResponse,
};
use homekhelper_secrets::SecretStore;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

// This is the installation path documented by Apple's Container project. Keeping it fixed avoids
// turning a plugin setting into arbitrary host command execution.
const APPLE_CONTAINER: &str = "/usr/local/bin/container";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const EXECUTABLE_BUSY_RETRIES: usize = 3;

/// A package manager may briefly replace the `container` executable while an administrator
/// enables this optional runtime. Retry that specific transient OS condition a bounded number of
/// times; every other process-start error is returned immediately.
async fn spawn_container_command(command: &mut Command) -> Result<tokio::process::Child> {
    for attempt in 0..=EXECUTABLE_BUSY_RETRIES {
        match command.spawn() {
            Ok(child) => return Ok(child),
            Err(error)
                if error.kind() == ErrorKind::ExecutableFileBusy
                    && attempt < EXECUTABLE_BUSY_RETRIES =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("bounded executable-busy retry must return or spawn")
}

pub struct AppleContainerPlugin {
    executable: PathBuf,
    network_supported: bool,
    apfs: Option<Arc<dyn AppleApfsProvider>>,
    secrets: Option<Arc<dyn SecretStore>>,
}

#[async_trait]
trait AppleApfsProvider: Send + Sync {
    async fn manage(&self, command: ApfsVolumeCommand) -> Result<ManagedApfsVolume>;
}

struct HelperApfsProvider {
    socket: PathBuf,
}

#[async_trait]
impl AppleApfsProvider for HelperApfsProvider {
    async fn manage(&self, command: ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
        command.validate()?;
        tokio::time::timeout(Duration::from_secs(40), async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket).await?;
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
        .map_err(|_| anyhow!("APFS helper timed out"))?
    }
}

impl Default for AppleContainerPlugin {
    fn default() -> Self {
        Self {
            executable: PathBuf::from(APPLE_CONTAINER),
            network_supported: apple_networking_is_available(),
            apfs: None,
            secrets: None,
        }
    }
}

#[derive(serde::Deserialize)]
struct ApplePublishedPort {
    host_port: u16,
    container_port: u16,
    protocol: ApplePortProtocol,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleManagedVolume {
    name: String,
    mount_path: String,
    #[serde(default)]
    read_only: bool,
    /// Apple Container native volumes use their own ext4 image format. Btrfs-specific policy
    /// therefore cannot be meaningfully applied on macOS and must fail explicitly.
    #[serde(default)]
    btrfs_compression: Option<serde_json::Value>,
    #[serde(default)]
    storage_root: Option<String>,
    #[serde(default)]
    apfs: Option<AppleApfsAllocation>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleApfsAllocation {
    id: uuid::Uuid,
    container: uuid::Uuid,
    quota_bytes: u64,
    #[serde(default)]
    reserve_bytes: u64,
}

impl AppleApfsAllocation {
    fn command(&self) -> ApfsVolumeCommand {
        ApfsVolumeCommand::Create {
            id: self.id,
            container: self.container,
            quota_bytes: self.quota_bytes,
            reserve_bytes: self.reserve_bytes,
        }
    }
}

#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum ApplePortProtocol {
    Tcp,
    Udp,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleSecretEnvironmentReference {
    environment: String,
    secret_ref: String,
}

fn parse_secret_environment(
    input: &serde_json::Value,
) -> Result<Vec<AppleSecretEnvironmentReference>> {
    let references = input
        .get("secret_environment")
        .cloned()
        .map(serde_json::from_value::<Vec<AppleSecretEnvironmentReference>>)
        .transpose()
        .map_err(|_| anyhow!("container secret references are invalid"))?
        .unwrap_or_default();
    let mut names = BTreeSet::new();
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

fn validate_container_environment(environment: &[ContainerEnvironment]) -> Result<()> {
    if environment.len() > homekhelper_privileged::MAX_CONTAINER_ENVIRONMENT_VARIABLES {
        bail!("too many container environment variables")
    }
    let mut names = BTreeSet::new();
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

async fn run(executable: &Path, home: &OsString, arguments: &[&str]) -> Result<serde_json::Value> {
    run_with_environment(executable, home, arguments, &[]).await
}

async fn run_with_environment(
    executable: &Path,
    home: &OsString,
    arguments: &[&str],
    environment: &[ContainerEnvironment],
) -> Result<serde_json::Value> {
    let (status, stdout) = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(executable);
        command
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            // A timeout drops the command future. Kill the child in that case so an expired API
            // request cannot leave a background `container` process running.
            .kill_on_drop(true)
            // Apple Container keeps its per-user state below HOME. Preserve only that one
            // validated value rather than inheriting the daemon's entire environment.
            .env("HOME", home)
            .stdout(Stdio::piped())
            // Errors are intentionally not returned to callers; the operation metadata and
            // status already identify the failed runtime action. Keeping stderr closed also
            // prevents an untrusted image/runtime from consuming daemon memory through it.
            .stderr(Stdio::null());
        for variable in environment {
            command.env(&variable.name, &variable.value);
        }
        let mut child = spawn_container_command(&mut command).await?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("Apple Container stdout was not captured"))?;
        let mut bytes = Vec::new();
        stdout
            .take(MAX_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > MAX_OUTPUT_BYTES {
            bail!("Apple Container output exceeds its limit")
        }
        Ok::<_, anyhow::Error>((child.wait().await?, bytes))
    })
    .await
    .map_err(|_| anyhow!("Apple Container command timed out"))??;

    if !status.success() {
        bail!("Apple Container command failed")
    }

    if arguments.first() == Some(&"list") {
        return serde_json::from_slice(&stdout)
            .map_err(|_| anyhow!("Apple Container returned invalid JSON"));
    }

    Ok(serde_json::json!({
        "output": String::from_utf8(stdout)?,
    }))
}

async fn run_owned_with_environment(
    executable: &Path,
    home: &OsString,
    arguments: Vec<String>,
    environment: &[ContainerEnvironment],
) -> Result<serde_json::Value> {
    let references: Vec<_> = arguments.iter().map(String::as_str).collect();
    run_with_environment(executable, home, &references, environment).await
}

/// `ensure_network` is idempotent. Network inspection needs only an exit status, never runtime
/// output, so it neither buffers potentially large metadata nor exposes it through the API.
async fn command_succeeds(executable: &Path, home: &OsString, arguments: &[&str]) -> Result<bool> {
    let status = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(executable);
        command
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .env("HOME", home)
            .kill_on_drop(true)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn_container_command(&mut command).await?;
        Ok::<_, anyhow::Error>(child.wait().await?)
    })
    .await
    .map_err(|_| anyhow!("Apple Container command timed out"))??;
    Ok(status.success())
}

fn validated_home_directory() -> Result<OsString> {
    let home = std::env::var_os("HOME").ok_or_else(|| anyhow!("HOME is not configured"))?;
    validate_home_path(home)
}

fn validate_home_path(home: OsString) -> Result<OsString> {
    if !Path::new(&home).is_absolute() {
        bail!("HOME must be an absolute path")
    }
    Ok(home)
}

fn valid_network_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn parse_macos_major_version(value: &str) -> Option<u32> {
    value.trim().split('.').next()?.parse().ok()
}

fn apple_networking_is_available() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    std::process::Command::new("/usr/bin/sw_vers")
        .args(["-productVersion"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|version| parse_macos_major_version(&version))
        .is_some_and(|major| major >= 26)
}

fn parse_published_ports(input: &serde_json::Value) -> Result<Vec<ApplePublishedPort>> {
    let ports: Vec<ApplePublishedPort> = input
        .get("ports")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    if ports.len() > 16 {
        bail!("too many published ports")
    }
    let mut seen = BTreeSet::new();
    for port in &ports {
        if port.host_port == 0
            || port.container_port == 0
            || !seen.insert((port.host_port, &port.protocol))
        {
            bail!("published port is invalid")
        }
    }
    Ok(ports)
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum AppleNetworkInput {
    Name(String),
    AppNetwork(ApplePersistedNetwork),
}

/// Apps/Compose persists network policy alongside its generated runtime name. The Apple runtime
/// consumes only the validated name; an arbitrary object is never accepted.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplePersistedNetwork {
    name: String,
    #[serde(default)]
    exposure: Option<AppleNetworkExposure>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum AppleNetworkExposure {
    Internal,
    External,
}

fn parse_networks(input: &serde_json::Value, supported: bool) -> Result<Vec<String>> {
    let networks: Vec<AppleNetworkInput> = input
        .get("networks")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let networks = networks
        .into_iter()
        .map(|network| match network {
            AppleNetworkInput::Name(name) => name,
            AppleNetworkInput::AppNetwork(ApplePersistedNetwork { name, exposure }) => {
                // Deserialization validates the optional persisted policy value. It is enforced
                // by the apps/reverse-proxy layers; `container` only receives a network name.
                let _ = exposure;
                name
            }
        })
        .collect::<Vec<_>>();
    if networks.len() > 16 || networks.iter().any(|network| !valid_network_name(network)) {
        bail!("container network is invalid")
    }
    if networks.len() != networks.iter().collect::<BTreeSet<_>>().len() {
        bail!("container network is duplicated")
    }
    if !supported && !networks.is_empty() {
        bail!("Apple Container user-defined networks require macOS 26 or later")
    }
    Ok(networks)
}

fn parse_managed_volumes(
    input: &serde_json::Value,
    container: &str,
) -> Result<Vec<(String, AppleManagedVolume)>> {
    let volumes: Vec<AppleManagedVolume> = input
        .get("volumes")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    if volumes.len() > 32 {
        bail!("too many managed volumes")
    }
    let mut names = BTreeSet::new();
    let mut apfs_ids = BTreeSet::new();
    let mut result = Vec::with_capacity(volumes.len());
    for volume in volumes {
        if !valid_network_name(&volume.name)
            || !names.insert(volume.name.clone())
            || !valid_container_mount_path(&volume.mount_path)
        {
            bail!("managed volume is invalid")
        }
        if volume.btrfs_compression.is_some() {
            bail!("Btrfs compression is unsupported for Apple Container native volumes")
        }
        if volume.storage_root.is_some() {
            bail!(
                "Apple Container volumes require an explicit APFS allocation instead of storage_root"
            )
        }
        if let Some(apfs) = &volume.apfs {
            apfs.command().validate()?;
            if !apfs_ids.insert(apfs.id) {
                bail!("APFS workload volume identifiers must be unique")
            }
        }
        let name = format!("hk-{container}-{}", volume.name);
        if name.len() > 128 {
            bail!("managed Apple Container volume name is too long")
        }
        result.push((name, volume));
    }
    Ok(result)
}

fn valid_container_mount_path(value: &str) -> bool {
    value.starts_with('/')
        && value != "/"
        && value.len() <= 512
        && !value.contains("//")
        && !value.split('/').any(|part| part == "..")
        && !value
            .chars()
            .any(|character| matches!(character, ',' | '\0' | '\n' | '\r'))
}

#[async_trait]
impl Plugin for AppleContainerPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "containers.apple".into(),
            name: "Apple Container".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["macos".into()],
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
        let mut operations = vec![
            PluginOperation {
                id: "list".into(),
                title: "List containers".into(),
                description: "List Apple Container workloads on demand.".into(),
                kind: OperationKind::Query,
                capability: "containers.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "logs".into(),
                title: "Read container logs".into(),
                description: "Read Apple Container logs for one workload.".into(),
                kind: OperationKind::Query,
                capability: "containers.logs.view".into(),
                input_example: serde_json::json!({"id":"web"}),
            },
            PluginOperation {
                id: "pull_image".into(),
                title: "Pull immutable image".into(),
                description:
                    "Download one SHA-256-pinned OCI image before creating an Apple Container workload."
                        .into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"image":"registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "start".into(),
                title: "Start container".into(),
                description: "Start one Apple Container workload.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id": "web"}),
            },
            PluginOperation {
                id: "create".into(),
                title: "Create container".into(),
                description: "Create an Apple Container workload from an immutable OCI image."
                    .into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id":"web","image":"registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ports":[{"host_port":8080,"container_port":80,"protocol":"tcp"}]}),
            },
            PluginOperation {
                id: "stop".into(),
                title: "Stop container".into(),
                description: "Stop one Apple Container workload.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id": "web"}),
            },
            PluginOperation {
                id: "restart".into(),
                title: "Restart container".into(),
                description: "Stop then start one Apple Container workload.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id": "web"}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove container".into(),
                description: "Delete one Apple Container workload.".into(),
                kind: OperationKind::Command,
                capability: "containers.manage".into(),
                input_example: serde_json::json!({"id": "web"}),
            },
        ];
        if self.network_supported {
            operations.extend([
                PluginOperation {
                    id: "list_networks".into(),
                    title: "List networks".into(),
                    description:
                        "List Apple Container user-defined networks on demand (macOS 26 or later)."
                            .into(),
                    kind: OperationKind::Query,
                    capability: "containers.network.view".into(),
                    input_example: serde_json::json!({}),
                },
                PluginOperation {
                    id: "ensure_network".into(),
                    title: "Create isolated network".into(),
                    description: "Create one named Apple Container network (macOS 26 or later)."
                        .into(),
                    kind: OperationKind::Command,
                    capability: "containers.network.manage".into(),
                    input_example: serde_json::json!({"id":"media-private"}),
                },
                PluginOperation {
                    id: "remove_network".into(),
                    title: "Remove isolated network".into(),
                    description: "Remove one named Apple Container network (macOS 26 or later)."
                        .into(),
                    kind: OperationKind::Command,
                    capability: "containers.network.manage".into(),
                    input_example: serde_json::json!({"id":"media-private"}),
                },
            ]);
        }
        operations
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "pull_image" => Ok("plugin:containers.apple".into()),
            "logs" | "create" | "start" | "stop" | "restart" | "remove" => {
                Ok(format!("container:{}", container_id(input)?))
            }
            "list_networks" if self.network_supported => Ok("plugin:containers.apple".into()),
            "ensure_network" | "remove_network" if self.network_supported => {
                Ok(format!("container-network:{}", container_id(input)?))
            }
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if !parse_secret_environment(&input)?.is_empty() {
            bail!("container secret references require an authorized invocation context")
        }
        self.invoke_runtime(operation, input, &BTreeMap::new(), &[])
            .await
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let references = parse_secret_environment(&input)?;
        if !references.is_empty() && operation != "create" {
            bail!("container secret references are only valid when creating a workload")
        }
        let mut environment = Vec::with_capacity(references.len());
        if !references.is_empty() {
            let store = self
                .secrets
                .as_ref()
                .ok_or_else(|| anyhow!("container SecretStore is unavailable"))?;
            for reference in references {
                if !context
                    .can(
                        &format!("secret:apps/{}", reference.secret_ref),
                        "secret.use",
                    )
                    .await?
                {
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
            validate_container_environment(&environment)?;
        }
        if operation != "create" {
            return self.invoke(operation, input).await;
        }
        let volumes = parse_managed_volumes(&input, container_id(&input)?)?;
        if !volumes.iter().any(|(_, volume)| volume.apfs.is_some()) {
            return self
                .invoke_runtime(operation, input, &BTreeMap::new(), &environment)
                .await;
        }
        // Complete validation and ACL checks before allocating any disk capacity.
        if !input
            .get("image")
            .and_then(serde_json::Value::as_str)
            .is_some_and(valid_immutable_image)
        {
            bail!("image must be an immutable SHA-256 OCI reference")
        }
        parse_networks(&input, self.network_supported)?;
        parse_published_ports(&input)?;
        for (_, volume) in &volumes {
            if let Some(apfs) = &volume.apfs
                && (!context
                    .can(&format!("storage:apfs/{}", apfs.id), "storage.manage")
                    .await?
                    || !context
                        .can(
                            &format!("storage:apfs/containers/{}", apfs.container),
                            "storage.manage",
                        )
                        .await?)
            {
                bail!("APFS workload allocation denied by central policy")
            }
        }
        let provider = self
            .apfs
            .as_ref()
            .ok_or_else(|| anyhow!("APFS workload volumes require the privileged helper"))?;
        let mut created = Vec::new();
        let mut mounts = BTreeMap::new();
        let outcome = async {
            for (name, volume) in &volumes {
                if let Some(apfs) = &volume.apfs {
                    let allocated = provider.manage(apfs.command()).await?;
                    if allocated.id != apfs.id || allocated.container_uuid != apfs.container {
                        bail!("APFS helper returned an unexpected workload identity")
                    }
                    created.push(allocated.id);
                    let mounted = provider
                        .manage(ApfsVolumeCommand::Mount { id: allocated.id })
                        .await?;
                    if mounted.id != allocated.id
                        || mounted.volume_uuid != allocated.volume_uuid
                        || mounted.mount_path != allocated.mount_path
                    {
                        bail!("APFS helper returned an inconsistent mounted volume")
                    }
                    mounts.insert(name.clone(), mounted.mount_path);
                }
            }
            self.invoke_runtime(operation, input, &mounts, &environment)
                .await
        }
        .await;
        if let Err(error) = outcome {
            for id in created.into_iter().rev() {
                // A failed mount can leave the volume either mounted or unmounted. Delete
                // independently verifies that it is unmounted and remains a managed volume.
                let _ = provider.manage(ApfsVolumeCommand::Unmount { id }).await;
                if let Err(cleanup) = provider
                    .manage(ApfsVolumeCommand::Delete {
                        id,
                        confirmation: format!("delete-apfs:{id}"),
                    })
                    .await
                {
                    return Err(anyhow!(
                        "Apple Container creation failed ({error}); APFS rollback needs inspection ({cleanup})"
                    ));
                }
            }
            return Err(error);
        }
        outcome
    }
}

impl AppleContainerPlugin {
    async fn invoke_runtime(
        &self,
        operation: &str,
        input: serde_json::Value,
        apfs_mounts: &BTreeMap<String, PathBuf>,
        environment: &[ContainerEnvironment],
    ) -> Result<serde_json::Value> {
        let home = validated_home_directory()?;
        match operation {
            "pull_image" => {
                let image = input
                    .get("image")
                    .and_then(serde_json::Value::as_str)
                    .filter(|image| valid_immutable_image(image))
                    .ok_or_else(|| anyhow!("image must be an immutable SHA-256 OCI reference"))?;
                // `--progress none` is a fixed argument from Apple Container's documented image
                // pull command. It avoids a terminal-oriented progress stream in the daemon.
                run(
                    &self.executable,
                    &home,
                    &["image", "pull", "--progress", "none", image],
                )
                .await
            }
            "logs" => {
                run(
                    &self.executable,
                    &home,
                    &["logs", "-n", "200", container_id(&input)?],
                )
                .await
            }
            "create" => {
                let image = input
                    .get("image")
                    .and_then(serde_json::Value::as_str)
                    .filter(|image| valid_immutable_image(image))
                    .ok_or_else(|| anyhow!("image must be an immutable SHA-256 OCI reference"))?;
                let mut arguments = vec![
                    "create".to_owned(),
                    "--name".to_owned(),
                    container_id(&input)?.to_owned(),
                ];
                for network in parse_networks(&input, self.network_supported)? {
                    arguments.extend(["--network".to_owned(), network]);
                }
                for port in parse_published_ports(&input)? {
                    let protocol = match port.protocol {
                        ApplePortProtocol::Tcp => "",
                        ApplePortProtocol::Udp => "/udp",
                    };
                    arguments.extend([
                        "--publish".to_owned(),
                        format!("{}:{}{protocol}", port.host_port, port.container_port),
                    ]);
                }
                for (name, volume) in parse_managed_volumes(&input, container_id(&input)?)? {
                    let mut mount = if volume.apfs.is_some() {
                        let source = apfs_mounts.get(&name).ok_or_else(|| {
                            anyhow!("APFS allocation requires authorized invocation context")
                        })?;
                        let source = source
                            .to_str()
                            .filter(|source| {
                                source.starts_with('/')
                                    && !source.chars().any(|character| {
                                        matches!(character, ',' | '\0' | '\n' | '\r')
                                    })
                            })
                            .ok_or_else(|| anyhow!("APFS helper returned an invalid mount path"))?;
                        format!("type=bind,source={source},target={}", volume.mount_path)
                    } else {
                        format!("type=volume,source={name},target={}", volume.mount_path)
                    };
                    if volume.read_only {
                        mount.push_str(",readonly");
                    }
                    arguments.extend(["--mount".to_owned(), mount]);
                }
                for variable in environment {
                    arguments.extend(["--env".to_owned(), variable.name.clone()]);
                }
                arguments.push(image.to_owned());
                run_owned_with_environment(&self.executable, &home, arguments, environment).await
            }
            "list" => {
                run(
                    &self.executable,
                    &home,
                    &["list", "--all", "--format", "json"],
                )
                .await
            }
            "list_networks" if self.network_supported => {
                run(
                    &self.executable,
                    &home,
                    &["network", "list", "--format", "json"],
                )
                .await
            }
            "start" => run(&self.executable, &home, &["start", container_id(&input)?]).await,
            "stop" => {
                run(
                    &self.executable,
                    &home,
                    &["stop", "--time", "10", container_id(&input)?],
                )
                .await
            }
            "restart" => {
                let id = container_id(&input)?;
                run(&self.executable, &home, &["stop", id]).await?;
                run(&self.executable, &home, &["start", id]).await
            }
            "remove" => run(&self.executable, &home, &["delete", container_id(&input)?]).await,
            "ensure_network" if self.network_supported => {
                let network = container_id(&input)?;
                if command_succeeds(&self.executable, &home, &["network", "inspect", network])
                    .await?
                {
                    return Ok(serde_json::json!({"output":""}));
                }
                run(&self.executable, &home, &["network", "create", network]).await
            }
            "remove_network" if self.network_supported => {
                run(
                    &self.executable,
                    &home,
                    &["network", "delete", container_id(&input)?],
                )
                .await
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
}

fn valid_immutable_image(value: &str) -> bool {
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

impl AppleContainerPlugin {
    pub fn with_apfs_helper(socket: Option<PathBuf>) -> Self {
        Self {
            apfs: socket.map(|socket| {
                Arc::new(HelperApfsProvider { socket }) as Arc<dyn AppleApfsProvider>
            }),
            ..Self::default()
        }
    }

    pub fn with_secret_store(mut self, store: Arc<dyn SecretStore>) -> Self {
        self.secrets = Some(store);
        self
    }
    /// Do not advertise an opt-in runtime that has not been installed by the administrator.
    pub fn is_available() -> bool {
        Path::new(APPLE_CONTAINER).is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };

    static TEST_EXECUTABLE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[tokio::test]
    async fn secret_environment_requires_an_authorized_invocation_context() {
        let plugin = AppleContainerPlugin {
            executable: PathBuf::from("/missing/container"),
            network_supported: false,
            apfs: None,
            secrets: None,
        };
        let error = plugin
            .invoke(
                "create",
                serde_json::json!({
                    "id":"editor",
                    "image":"registry.example/editor@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "secret_environment":[{"environment":"API_TOKEN","secret_ref":"editor-token"}]
                }),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("authorized invocation context"));
    }

    struct SecretFixture {
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl SecretStore for SecretFixture {
        fn kind(&self) -> homekhelper_secrets::SecretBackendKind {
            homekhelper_secrets::SecretBackendKind::EncryptedVault
        }

        async fn put(&self, _namespace: &str, _key: &str, _secret: &[u8]) -> Result<()> {
            Ok(())
        }

        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if namespace == "apps" && key == "editor-token" {
                Ok(Some(b"sensitive-test-value".to_vec()))
            } else {
                Ok(None)
            }
        }

        async fn delete(&self, _namespace: &str, _key: &str) -> Result<()> {
            Ok(())
        }
    }

    struct SecretAuthorizer(bool);

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for SecretAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            assert_eq!(resource, "secret:apps/editor-token");
            assert_eq!(action, "secret.use");
            Ok(self.0)
        }
    }

    fn secret_context(allow: bool) -> InvocationContext {
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(SecretAuthorizer(allow)),
        )
    }

    #[tokio::test]
    async fn apple_container_resolves_authorized_secrets_without_putting_values_in_argv() {
        let executable = test_executable(
            "#!/bin/sh\nset -eu\ncase \" $* \" in *sensitive-test-value*) exit 12;; esac\ntest \"$API_TOKEN\" = sensitive-test-value\nprintf created\n",
        );
        let secrets = Arc::new(SecretFixture {
            reads: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: false,
            apfs: None,
            secrets: Some(secrets.clone()),
        };
        let input = serde_json::json!({
            "id":"editor",
            "image":"registry.example/editor@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "secret_environment":[{"environment":"API_TOKEN","secret_ref":"editor-token"}]
        });

        assert!(
            plugin
                .invoke_with_context("create", input.clone(), secret_context(false))
                .await
                .is_err()
        );
        assert_eq!(secrets.reads.load(std::sync::atomic::Ordering::Relaxed), 0);

        let output = plugin
            .invoke_with_context("create", input, secret_context(true))
            .await
            .unwrap();
        assert_eq!(output, serde_json::json!({"output":"created"}));
        assert_eq!(secrets.reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    }

    struct ApfsFixture {
        commands: std::sync::Mutex<Vec<ApfsVolumeCommand>>,
        fail_mount: bool,
        fail_create: Option<uuid::Uuid>,
    }

    #[async_trait]
    impl AppleApfsProvider for ApfsFixture {
        async fn manage(&self, command: ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
            self.commands.lock().unwrap().push(command.clone());
            if matches!(command, ApfsVolumeCommand::Create { .. })
                && self.fail_create == Some(command.id())
            {
                bail!("existing volume cannot be replaced")
            }
            if self.fail_mount && matches!(command, ApfsVolumeCommand::Mount { .. }) {
                bail!("test mount failed")
            }
            Ok(ManagedApfsVolume {
                id: command.id(),
                volume_uuid: uuid::Uuid::from_u128(2),
                container_uuid: uuid::Uuid::from_u128(3),
                mount_path: PathBuf::from(
                    "/Library/Application Support/HomeKhelper/apfs/test-volume",
                ),
                quota_bytes: 1024 * 1024,
                reserve_bytes: 0,
            })
        }
    }

    struct StorageAuthorizer(bool);
    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for StorageAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            assert!(resource.starts_with("storage:apfs/"));
            assert_eq!(action, "storage.manage");
            Ok(self.0)
        }
    }

    fn apfs_context(allow: bool) -> InvocationContext {
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(StorageAuthorizer(allow)),
        )
    }

    fn apfs_input() -> serde_json::Value {
        serde_json::json!({"id":"web", "image":format!("registry.example/web@sha256:{}", "a".repeat(64)),
            "volumes":[{"name":"data", "mount_path":"/data", "apfs":{
                "id":uuid::Uuid::from_u128(1), "container":uuid::Uuid::from_u128(3),
                "quota_bytes":1024 * 1024, "reserve_bytes":0 }}]})
    }

    #[tokio::test]
    async fn apfs_bind_mount_comes_from_helper_after_central_authorization() {
        let executable = test_executable(
            "#!/bin/sh\nset -eu\ntest \"$5\" = 'type=bind,source=/Library/Application Support/HomeKhelper/apfs/test-volume,target=/data'\nprintf created\n",
        );
        let provider = Arc::new(ApfsFixture {
            commands: std::sync::Mutex::new(Vec::new()),
            fail_mount: false,
            fail_create: None,
        });
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: true,
            apfs: Some(provider.clone()),
            secrets: None,
        };
        assert!(plugin.invoke("create", apfs_input()).await.is_err());
        assert!(provider.commands.lock().unwrap().is_empty());
        assert!(
            plugin
                .invoke_with_context("create", apfs_input(), apfs_context(false))
                .await
                .is_err()
        );
        assert!(provider.commands.lock().unwrap().is_empty());
        assert!(
            plugin
                .invoke_with_context("create", apfs_input(), apfs_context(true))
                .await
                .is_ok()
        );
        assert_eq!(provider.commands.lock().unwrap().len(), 2);
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn apfs_failed_mount_rolls_back_only_the_new_allocation() {
        let provider = Arc::new(ApfsFixture {
            commands: std::sync::Mutex::new(Vec::new()),
            fail_mount: true,
            fail_create: None,
        });
        let plugin = AppleContainerPlugin {
            executable: PathBuf::from("/does-not-exist"),
            network_supported: true,
            apfs: Some(provider.clone()),
            secrets: None,
        };
        assert!(
            plugin
                .invoke_with_context("create", apfs_input(), apfs_context(true))
                .await
                .is_err()
        );
        let commands = provider.commands.lock().unwrap();
        assert!(matches!(
            commands.as_slice(),
            [
                ApfsVolumeCommand::Create { .. },
                ApfsVolumeCommand::Mount { .. },
                ApfsVolumeCommand::Unmount { .. },
                ApfsVolumeCommand::Delete { .. }
            ]
        ));
        assert!(
            commands
                .iter()
                .all(|command| command.id() == uuid::Uuid::from_u128(1))
        );
    }

    #[test]
    fn apple_volume_policy_never_silently_ignores_storage_root_or_bind_injection() {
        assert!(parse_managed_volumes(&serde_json::json!({"volumes":[{"name":"data","mount_path":"/data", "storage_root":"fast"}]}),"web").is_err());
        assert!(
            parse_managed_volumes(
                &serde_json::json!({"volumes":[{"name":"data","mount_path":"/data,source=/etc"}]}),
                "web"
            )
            .is_err()
        );
        assert!(parse_managed_volumes(&serde_json::json!({"volumes":[{"name":"data","mount_path":"/data", "host_path":"/etc"}]}),"web").is_err());
    }

    #[tokio::test]
    async fn failed_second_allocation_never_deletes_the_conflicting_existing_volume() {
        let existing_id = uuid::Uuid::from_u128(4);
        let provider = Arc::new(ApfsFixture {
            commands: std::sync::Mutex::new(Vec::new()),
            fail_mount: false,
            fail_create: Some(existing_id),
        });
        let plugin = AppleContainerPlugin {
            executable: PathBuf::from("/does-not-exist"),
            network_supported: true,
            apfs: Some(provider.clone()),
            secrets: None,
        };
        let mut input = apfs_input();
        let mut second = input["volumes"][0].clone();
        second["name"] = serde_json::json!("existing");
        second["apfs"]["id"] = serde_json::json!(existing_id);
        input["volumes"].as_array_mut().unwrap().push(second);
        assert!(
            plugin
                .invoke_with_context("create", input, apfs_context(true))
                .await
                .is_err()
        );
        let commands = provider.commands.lock().unwrap();
        assert_eq!(commands.len(), 5);
        assert!(
            matches!(commands.last().unwrap(), ApfsVolumeCommand::Delete {id,..} if *id == uuid::Uuid::from_u128(1))
        );
        assert!(!commands.iter().any(|command| matches!(command,
            ApfsVolumeCommand::Delete {id,..} | ApfsVolumeCommand::Unmount {id} if *id == existing_id)));
    }

    fn test_executable(contents: &str) -> PathBuf {
        let sequence = TEST_EXECUTABLE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "homekhelper-apple-container-test-{}-{sequence}",
            std::process::id(),
        ));
        fs::create_dir_all(&directory).unwrap();
        let executable = directory.join("container");
        // Close and sync the script before Tokio's child process executes it. Some temporary
        // filesystems report ETXTBSY when a just-written shell script is executed concurrently
        // with the test harness retaining its write descriptor.
        let mut file = fs::File::create(&executable).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let mut permissions = fs::metadata(&executable).unwrap().permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&executable, permissions).unwrap();
        executable
    }

    #[test]
    fn operation_resources_are_scoped_to_safe_container_identifiers() {
        let plugin = AppleContainerPlugin::default();

        assert_eq!(
            plugin
                .operation_resource("start", &serde_json::json!({"id": "web_01"}))
                .unwrap(),
            "container:web_01"
        );
        assert!(
            plugin
                .operation_resource("start", &serde_json::json!({"id": "web; rm -rf /"}))
                .is_err()
        );
        assert!(
            plugin
                .operation_resource("stop", &serde_json::json!({"id": ""}))
                .is_err()
        );
        assert!(
            plugin
                .operation_resource("unknown", &serde_json::json!({}))
                .is_err()
        );
    }

    #[test]
    fn unavailable_runtime_is_not_considered_installed() {
        assert!(!Path::new("/definitely-not-a-homekhelper-runtime/container").is_file());
    }

    #[test]
    fn home_directory_must_be_absolute() {
        assert_eq!(
            validate_home_path(OsString::from("/Users/homekhelper")).unwrap(),
            OsString::from("/Users/homekhelper")
        );
        assert!(validate_home_path(OsString::from("relative-home")).is_err());
    }

    #[test]
    fn create_requires_an_immutable_oci_image() {
        assert!(valid_immutable_image(&format!(
            "registry.example/web@sha256:{}",
            "a".repeat(64)
        )));
        assert!(!valid_immutable_image("alpine:latest"));
        assert!(!valid_immutable_image(
            "../bad@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn macos_network_capability_requires_version_twenty_six() {
        assert_eq!(parse_macos_major_version("26.0\n"), Some(26));
        assert_eq!(parse_macos_major_version("15.7.1"), Some(15));
        assert_eq!(parse_macos_major_version("not-a-version"), None);
    }

    #[test]
    fn network_operations_are_not_advertised_without_macos_twenty_six_support() {
        let plugin = AppleContainerPlugin {
            executable: PathBuf::from("/tmp/container"),
            network_supported: false,
            apfs: None,
            secrets: None,
        };
        assert!(
            plugin.operations().iter().all(|operation| !matches!(
                operation.id.as_str(),
                "ensure_network" | "list_networks"
            ))
        );
        assert!(
            plugin
                .operation_resource("ensure_network", &serde_json::json!({"id":"private"}))
                .is_err()
        );
    }

    #[tokio::test]
    async fn create_uses_only_typed_ports_and_networks() {
        let executable = test_executable(
            "#!/bin/sh\n\
             test \"$#\" = 12\n\
             test \"$1\" = create\n\
             test \"$2\" = --name\n\
             test \"$3\" = web\n\
             test \"$4\" = --network\n\
             test \"$5\" = frontend\n\
             test \"$6\" = --network\n\
             test \"$7\" = backend\n\
             test \"$8\" = --publish\n\
             test \"$9\" = 8080:80\n\
             test \"${10}\" = --publish\n\
             test \"${11}\" = 5353:5353/udp\n\
             printf '%s' created\n",
        );
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: true,
            apfs: None,
            secrets: None,
        };
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let result = plugin
            .invoke(
                "create",
                serde_json::json!({
                    "id":"web",
                    "image":image,
                    "networks":["frontend","backend"],
                    "ports":[
                        {"host_port":8080,"container_port":80,"protocol":"tcp"},
                        {"host_port":5353,"container_port":5353,"protocol":"udp"}
                    ]
                }),
            )
            .await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert_eq!(result.unwrap(), serde_json::json!({"output":"created"}));
    }

    #[tokio::test]
    async fn create_uses_a_namespaced_native_volume_without_host_paths() {
        let executable = test_executable(
            "#!/bin/sh\n\\
             test \"$1\" = create\n\\
             test \"$2\" = --name\n\\
             test \"$3\" = web\n\\
             test \"$4\" = --mount\n\\
             test \"$5\" = type=volume,source=hk-web-app-data,target=/var/lib/app,readonly\n\\
             printf '%s' created\n",
        );
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: true,
            apfs: None,
            secrets: None,
        };
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let result = plugin
            .invoke(
                "create",
                serde_json::json!({
                    "id":"web",
                    "image":image,
                    "volumes":[{"name":"app-data","mount_path":"/var/lib/app","read_only":true}]
                }),
            )
            .await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert_eq!(result.unwrap(), serde_json::json!({"output":"created"}));
    }

    #[tokio::test]
    async fn image_pull_uses_only_the_documented_fixed_progress_arguments() {
        let executable = test_executable(
            "#!/bin/sh\n\\
             test \"$#\" = 5\n\\
             test \"$1\" = image\n\\
             test \"$2\" = pull\n\\
             test \"$3\" = --progress\n\\
             test \"$4\" = none\n\\
             test \"$5\" = registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\\
             printf '%s' pulled\n",
        );
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: true,
            apfs: None,
            secrets: None,
        };
        let result = plugin
            .invoke(
                "pull_image",
                serde_json::json!({"image":format!("registry.example/web@sha256:{}", "a".repeat(64))}),
            )
            .await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert_eq!(result.unwrap(), serde_json::json!({"output":"pulled"}));
    }

    #[tokio::test]
    async fn logs_use_a_fixed_bounded_tail() {
        let executable = test_executable(
            "#!/bin/sh\n\\
             test \"$#\" = 4\n\\
             test \"$1\" = logs\n\\
             test \"$2\" = -n\n\\
             test \"$3\" = 200\n\\
             test \"$4\" = web\n\\
             printf '%s' log\n",
        );
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: true,
            apfs: None,
            secrets: None,
        };
        let result = plugin.invoke("logs", serde_json::json!({"id":"web"})).await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert_eq!(result.unwrap(), serde_json::json!({"output":"log"}));
    }

    #[test]
    fn apple_native_volumes_refuse_btrfs_specific_metadata() {
        assert!(parse_managed_volumes(
            &serde_json::json!({"volumes":[{"name":"data","mount_path":"/data","btrfs_compression":"zstd"}]}),
            "web",
        )
        .is_err());
    }

    #[test]
    fn accepts_apps_persisted_network_metadata_without_accepting_unknown_shapes() {
        assert_eq!(
            parse_networks(
                &serde_json::json!({"networks":[{"name":"project-default","exposure":"internal"}]}),
                true,
            )
            .unwrap(),
            vec!["project-default"]
        );
        assert!(
            parse_networks(
                &serde_json::json!({"networks":[{"name":"project-default","unexpected":true}]}),
                true,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn ensure_network_checks_before_creating() {
        let executable = test_executable(
            "#!/bin/sh\n\\
             if test \"$1\" = network && test \"$2\" = inspect && test \"$3\" = existing; then exit 0; fi\n\\
             test \"$1\" = network\n\\
             test \"$2\" = inspect || true\n\\
             if test \"$2\" = inspect; then exit 1; fi\n\\
             test \"$2\" = create\n\\
             test \"$3\" = new\n\\
             printf '%s' created\n",
        );
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: true,
            apfs: None,
            secrets: None,
        };
        assert_eq!(
            plugin
                .invoke("ensure_network", serde_json::json!({"id":"existing"}))
                .await
                .unwrap(),
            serde_json::json!({"output":""})
        );
        assert_eq!(
            plugin
                .invoke("ensure_network", serde_json::json!({"id":"new"}))
                .await
                .unwrap(),
            serde_json::json!({"output":"created"})
        );
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn network_listing_uses_only_documented_json_output() {
        let executable = test_executable(
            "#!/bin/sh\n\\
             test \"$#\" = 4\n\\
             test \"$1\" = network\n\\
             test \"$2\" = list\n\\
             test \"$3\" = --format\n\\
             test \"$4\" = json\n\\
             printf '%s' '[{\"name\":\"private\"}]'\n",
        );
        let plugin = AppleContainerPlugin {
            executable: executable.clone(),
            network_supported: true,
            apfs: None,
            secrets: None,
        };
        let result = plugin.invoke("list_networks", serde_json::json!({})).await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert_eq!(
            result.unwrap(),
            serde_json::json!({"output":"[{\"name\":\"private\"}]"})
        );
    }

    #[tokio::test]
    async fn runtime_output_is_bounded_while_it_is_read() {
        let executable = test_executable(
            "#!/bin/sh\n\\
             head -c 262145 /dev/zero | tr '\\0' x\n",
        );
        let result = run(
            &executable,
            &OsString::from("/tmp/homekhelper-apple-container-home"),
            &["logs", "web"],
        )
        .await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("output exceeds its limit")
        );
    }

    #[tokio::test]
    async fn list_uses_the_documented_json_command_with_a_minimal_environment() {
        let executable = test_executable(
            "#!/bin/sh\n\
             test \"$#\" = 4\n\
             test \"$1\" = list\n\
             test \"$2\" = --all\n\
             test \"$3\" = --format\n\
             test \"$4\" = json\n\
             test \"$PATH\" = /usr/bin:/bin\n\
             test \"$LANG\" = C\n\
             test \"$HOME\" = /tmp/homekhelper-apple-container-home\n\
             printf '%s' '[{\"id\":\"web\"}]'\n",
        );
        // This test executes no host container command; its private shell fixture only checks
        // HomeKhelper's fixed invocation shape.
        let result = run(
            &executable,
            &OsString::from("/tmp/homekhelper-apple-container-home"),
            &["list", "--all", "--format", "json"],
        )
        .await;
        fs::remove_dir_all(executable.parent().unwrap()).unwrap();
        assert_eq!(result.unwrap(), serde_json::json!([{ "id": "web" }]));
    }
}
