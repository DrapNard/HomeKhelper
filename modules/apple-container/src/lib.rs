use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};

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
}

impl Default for AppleContainerPlugin {
    fn default() -> Self {
        Self {
            executable: PathBuf::from(APPLE_CONTAINER),
            network_supported: apple_networking_is_available(),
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
struct AppleManagedVolume {
    name: String,
    mount_path: String,
    #[serde(default)]
    read_only: bool,
    /// Apple Container native volumes use their own ext4 image format. Btrfs-specific policy
    /// therefore cannot be meaningfully applied on macOS and must fail explicitly.
    #[serde(default)]
    btrfs_compression: Option<serde_json::Value>,
}

#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum ApplePortProtocol {
    Tcp,
    Udp,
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

async fn run_owned(
    executable: &Path,
    home: &OsString,
    arguments: Vec<String>,
) -> Result<serde_json::Value> {
    let references: Vec<_> = arguments.iter().map(String::as_str).collect();
    run(executable, home, &references).await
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

fn parse_networks(input: &serde_json::Value, supported: bool) -> Result<Vec<String>> {
    let networks: Vec<String> = input
        .get("networks")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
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
                    let mut mount =
                        format!("type=volume,source={name},target={}", volume.mount_path);
                    if volume.read_only {
                        mount.push_str(",readonly");
                    }
                    arguments.extend(["--mount".to_owned(), mount]);
                }
                arguments.push(image.to_owned());
                run_owned(&self.executable, &home, arguments).await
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
