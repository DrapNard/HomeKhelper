use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use homekhelper_auth::{AuthService, UserUpdate};
use homekhelper_secrets::platform_default;
use homekhelper_state::StateStore;
use std::{
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(name = "homectl", about = "HomeKhelper administration CLI")]
struct Cli {
    #[arg(long, default_value = "http://127.0.0.1:9080")]
    server: String,
    /// Opaque API token created in the HomeKhelper web UI. Prefer HOMEKHELPER_API_TOKEN in
    /// non-interactive environments so it does not appear in a process list.
    #[arg(long, env = "HOMEKHELPER_API_TOKEN")]
    token: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Status,
    Plugins,
    /// Enable or disable an externally packaged plugin from the active signed generation.
    Plugin {
        #[command(subcommand)]
        command: PluginCommand,
    },
    Performance,
    /// Revoke the bearer token currently supplied to homectl.
    Logout,
    Policy {
        resource: String,
        action: String,
    },
    /// Manage local encrypted secrets. Values are accepted only on stdin.
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// Recover a local account directly from the protected state store. This is for physical
    /// administrator recovery when no browser or API credential remains.
    Recovery {
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    /// Deploy a minimal, immutable-image application through a selected container runtime.
    App {
        #[command(subcommand)]
        command: AppCommand,
    },
}

#[derive(Subcommand)]
enum SecretCommand {
    /// Store one secret read from standard input without logging it.
    Put {
        namespace: String,
        key: String,
        /// Database path used by the daemon; its parent contains the SecretStore directory.
        #[arg(long, default_value = "./homekhelper.db")]
        state_path: PathBuf,
    },
    /// Replace one secret from standard input without reading or printing its previous value.
    Rotate {
        namespace: String,
        key: String,
        /// Database path used by the daemon; its parent contains the SecretStore directory.
        #[arg(long, default_value = "./homekhelper.db")]
        state_path: PathBuf,
    },
}

#[derive(Subcommand)]
enum RecoveryCommand {
    /// Reset a local password. The replacement password is read only from standard input.
    ResetPassword {
        username: String,
        /// Database path used by the daemon.
        #[arg(long, default_value = "/var/lib/homekhelper/homekhelper.db")]
        state_path: PathBuf,
        /// Required acknowledgement because this invalidates every existing session for the user.
        #[arg(long)]
        i_understand_this_resets_local_access: bool,
    },
}

#[derive(Subcommand)]
enum PluginCommand {
    Enable { id: String },
    Disable { id: String },
}

#[derive(Subcommand)]
enum AppCommand {
    /// Create a container from a pre-pulled digest-pinned image, then add its Apps launcher.
    Deploy {
        #[arg(value_enum)]
        runtime: AppRuntime,
        id: String,
        name: String,
        image: String,
        url: String,
        #[arg(long)]
        embed_url: Option<String>,
        #[arg(long)]
        icon: Option<String>,
        /// Isolated runtime network to ensure and attach. May be repeated; Docker and Podman
        /// create on the first network then attach the remaining ones.
        #[arg(long = "network")]
        networks: Vec<String>,
        /// Publish a TCP port as HOST:CONTAINER, or a UDP port as HOST:CONTAINER/udp.
        /// May be repeated. The runtime helper validates the parsed mapping again.
        #[arg(long = "publish")]
        published_ports: Vec<String>,
        /// Create a helper-managed data volume as NAME:/absolute/container/path[:ro]. This is
        /// never a host bind-mount path.
        #[arg(long = "volume")]
        managed_volumes: Vec<String>,
    },
    /// Manage named application stacks and their isolated Docker or Podman network.
    Stack {
        #[command(subcommand)]
        command: StackCommand,
    },
    /// Validate a constrained Compose YAML document before converting it to app manifests.
    Compose {
        #[command(subcommand)]
        command: ComposeCommand,
    },
    /// Import a reviewed, versioned application catalog bundle.
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },
}

#[derive(Subcommand)]
enum ComposeCommand {
    Validate {
        file: PathBuf,
    },
    Import {
        #[arg(value_enum)]
        runtime: AppRuntime,
        prefix: String,
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum CatalogCommand {
    /// Atomically import a local JSON bundle. Existing catalog entries are never overwritten.
    Import { file: PathBuf },
}

#[derive(Subcommand)]
enum StackCommand {
    Create {
        #[arg(value_enum)]
        runtime: AppRuntime,
        id: String,
        name: String,
        network: String,
        /// Comma-separated application identifiers already managed by HomeKhelper.
        #[arg(long, value_delimiter = ',', required = true)]
        apps: Vec<String>,
    },
    List,
    /// Remove only persisted stack metadata. Workloads and their network stay untouched; remove
    /// a network separately through its runtime provider after it has no attachments.
    Remove {
        id: String,
    },
    /// Start every workload declared by one persisted stack.
    Start {
        id: String,
    },
    /// Stop every workload declared by one persisted stack.
    Stop {
        id: String,
    },
    /// Restart every workload declared by one persisted stack.
    Restart {
        id: String,
    },
}

#[derive(Clone, ValueEnum)]
enum AppRuntime {
    Docker,
    Podman,
    AppleContainer,
}

impl AppRuntime {
    fn plugin_id(&self) -> &'static str {
        match self {
            Self::Docker => "containers.docker",
            Self::Podman => "containers.podman",
            Self::AppleContainer => "containers.apple",
        }
    }

    fn catalog_runtime(&self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::AppleContainer => "apple_container",
        }
    }
}

fn deployment_catalog_entry(
    runtime: &AppRuntime,
    id: &str,
    name: &str,
    image: &str,
    ports: Vec<serde_json::Value>,
    volumes: Vec<serde_json::Value>,
    networks: &[String],
) -> serde_json::Value {
    serde_json::json!({
        "manifest_version": 1,
        "id": id,
        "name": name,
        "runtime": runtime.catalog_runtime(),
        "description": "Installed with homectl.",
        "package": {
            "format_version": 1,
            "image": image,
            "deployment": {
                "ports": ports,
                "volumes": volumes,
                "networks": networks.iter().map(|name| serde_json::json!({
                    "name": name,
                    "exposure": "internal",
                })).collect::<Vec<_>>(),
                "secret_environment": [],
                "requested_capabilities": [],
                "privileged_access": [],
                "launcher": null,
            }
        }
    })
}

fn parse_published_port(value: &str) -> Result<serde_json::Value> {
    let (mapping, protocol) = value
        .strip_suffix("/udp")
        .map_or((value, "tcp"), |mapping| (mapping, "udp"));
    let (host_port, container_port) = mapping
        .split_once(':')
        .context("published port must use HOST:CONTAINER or HOST:CONTAINER/udp")?;
    if host_port.is_empty()
        || container_port.is_empty()
        || container_port.contains(':')
        || !host_port.bytes().all(|byte| byte.is_ascii_digit())
        || !container_port.bytes().all(|byte| byte.is_ascii_digit())
    {
        anyhow::bail!("published port must use numeric HOST:CONTAINER")
    }
    let host_port: u16 = host_port.parse().context("invalid published host port")?;
    let container_port: u16 = container_port.parse().context("invalid container port")?;
    if host_port == 0 || container_port == 0 {
        anyhow::bail!("published ports must be greater than zero")
    }
    Ok(serde_json::json!({
        "host_port": host_port,
        "container_port": container_port,
        "protocol": protocol,
    }))
}

fn parse_managed_volume(value: &str) -> Result<serde_json::Value> {
    let (mapping, read_only) = value
        .strip_suffix(":ro")
        .map_or((value, false), |mapping| (mapping, true));
    let (name, mount_path) = mapping
        .split_once(':')
        .context("managed volume must use NAME:/container/path[:ro]")?;
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || !mount_path.starts_with('/')
        || mount_path == "/"
        || mount_path.contains("//")
        || mount_path.split('/').any(|part| part == "..")
    {
        anyhow::bail!("managed volume is invalid")
    }
    Ok(serde_json::json!({
        "name": name,
        "mount_path": mount_path,
        "read_only": read_only,
    }))
}

/// A failed deployment must not leave an installable-but-nonexistent catalog record behind.
/// This is best effort because the original runtime error remains the useful error for callers.
async fn remove_deployment_catalog(client: &reqwest::Client, server: &str, id: &str) {
    let _ = client
        .post(format!(
            "{server}/api/v1/plugins/apps.core/operations/remove_catalog"
        ))
        .json(&serde_json::json!({"id": id}))
        .send()
        .await;
}

fn stack_runtime_plugin_id(runtime: &str) -> Result<&'static str> {
    match runtime {
        "docker" => Ok("containers.docker"),
        "podman" => Ok("containers.podman"),
        "apple_container" => Ok("containers.apple"),
        _ => anyhow::bail!("stack has an unsupported runtime"),
    }
}

async fn invoke_stack_lifecycle(
    client: &reqwest::Client,
    server: &str,
    id: &str,
    action: &str,
) -> Result<()> {
    let stacks: Vec<serde_json::Value> = client
        .post(format!(
            "{server}/api/v1/plugins/apps.core/operations/list_stacks"
        ))
        .json(&serde_json::json!({}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let stack = stacks
        .iter()
        .find(|stack| stack.get("id").and_then(serde_json::Value::as_str) == Some(id))
        .context("application stack was not found")?;
    let plugin_id = stack_runtime_plugin_id(
        stack
            .get("runtime")
            .and_then(serde_json::Value::as_str)
            .context("application stack runtime is missing")?,
    )?;
    let apps = stack
        .get("app_ids")
        .and_then(serde_json::Value::as_array)
        .context("application stack workload list is missing")?;
    for app in apps {
        let app = app
            .as_str()
            .context("application stack has an invalid workload id")?;
        client
            .post(format!(
                "{server}/api/v1/plugins/{}/operations/{action}",
                url::form_urlencoded::byte_serialize(plugin_id.as_bytes()).collect::<String>()
            ))
            .json(&serde_json::json!({"id":app}))
            .send()
            .await?
            .error_for_status()?;
    }
    println!("{action} completed for stack {id}");
    Ok(())
}

fn read_secret_stdin() -> Result<Vec<u8>> {
    let mut value = Vec::new();
    std::io::stdin().read_to_end(&mut value)?;
    if value.is_empty() {
        anyhow::bail!("secret standard input is empty")
    }
    Ok(value)
}

fn secret_store_root(state_path: &Path) -> PathBuf {
    state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets")
}

/// A root-operated CLI must not accidentally create a vault that the unprivileged daemon cannot
/// later read. This is especially easy to do during WireGuard setup: the plan stores only a
/// reference, so the failure would otherwise surface much later as an apparently missing key.
#[cfg(unix)]
fn require_secret_store_owner(state_path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let current_uid = std::process::Command::new("id")
        .arg("--user")
        .output()
        .context("determine the current Unix user for SecretStore access")?;
    if !current_uid.status.success() || current_uid.stdout != b"0\n" {
        return Ok(());
    }
    let owner = state_path
        .metadata()
        .or_else(|_| {
            state_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .metadata()
        })
        .context("inspect daemon state ownership before writing a secret")?
        .uid();
    if owner != 0 {
        anyhow::bail!(
            "refusing to write a daemon-owned SecretStore as root; run homectl as UID {owner} so the daemon can read the secret"
        )
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_secret_store_owner(_: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn require_root_recovery() -> Result<()> {
    let output = std::process::Command::new("id")
        .arg("--user")
        .output()
        .context("determine the current Unix user for local recovery")?;
    if !output.status.success() || output.stdout != b"0\n" {
        anyhow::bail!("local recovery must be run by root")
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_root_recovery() -> Result<()> {
    anyhow::bail!("local recovery is currently supported only on Unix hosts")
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(token) = cli.token.as_deref() {
        let value: reqwest::header::HeaderValue = format!("Bearer {token}").parse()?;
        headers.insert(reqwest::header::AUTHORIZATION, value);
    }
    let client = reqwest::Client::builder()
        .default_headers(headers)
        .build()?;
    match cli.command {
        Command::Status => {
            let value: serde_json::Value = client
                .get(format!("{}/api/v1/health", cli.server))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Plugins => {
            let value: serde_json::Value = client
                .get(format!("{}/api/v1/plugins", cli.server))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Plugin {
            command: PluginCommand::Enable { id },
        } => {
            let value: serde_json::Value = client
                .put(format!(
                    "{}/api/v1/plugins/{}/enabled",
                    cli.server,
                    url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>()
                ))
                .json(&serde_json::json!({"enabled":true}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Plugin {
            command: PluginCommand::Disable { id },
        } => {
            let value: serde_json::Value = client
                .put(format!(
                    "{}/api/v1/plugins/{}/enabled",
                    cli.server,
                    url::form_urlencoded::byte_serialize(id.as_bytes()).collect::<String>()
                ))
                .json(&serde_json::json!({"enabled":false}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Performance => {
            let value: serde_json::Value = client
                .get(format!("{}/api/v1/performance", cli.server))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Logout => {
            let value: serde_json::Value = client
                .delete(format!("{}/api/v1/auth/tokens/current", cli.server))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Policy { resource, action } => {
            let value: serde_json::Value = client
                .post(format!("{}/api/v1/policy/check", cli.server))
                .json(&serde_json::json!({"resource":resource,"action":action,"context":{}}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Secret {
            command:
                SecretCommand::Put {
                    namespace,
                    key,
                    state_path,
                },
        } => {
            require_secret_store_owner(&state_path)?;
            let value = read_secret_stdin()?;
            let store = platform_default(secret_store_root(&state_path));
            store.put(&namespace, &key, &value).await?;
            eprintln!("stored secret {namespace}/{key}");
        }
        Command::Secret {
            command:
                SecretCommand::Rotate {
                    namespace,
                    key,
                    state_path,
                },
        } => {
            require_secret_store_owner(&state_path)?;
            let value = read_secret_stdin()?;
            let store = platform_default(secret_store_root(&state_path));
            store.rotate(&namespace, &key, &value).await?;
            eprintln!("rotated secret {namespace}/{key}");
        }
        Command::App {
            command:
                AppCommand::Deploy {
                    runtime,
                    id,
                    name,
                    image,
                    url,
                    embed_url,
                    icon,
                    networks,
                    published_ports,
                    managed_volumes,
                },
        } => {
            let plugin_id = runtime.plugin_id();
            let encoded_plugin =
                url::form_urlencoded::byte_serialize(plugin_id.as_bytes()).collect::<String>();
            let ports = published_ports
                .iter()
                .map(|value| parse_published_port(value))
                .collect::<Result<Vec<_>>>()?;
            let volumes = managed_volumes
                .iter()
                .map(|value| parse_managed_volume(value))
                .collect::<Result<Vec<_>>>()?;
            // A deployment must leave a catalog record behind. Stack validation uses this
            // versioned declaration to ensure every member belongs to its selected runtime;
            // otherwise `homectl app deploy` would create an un-stackable workload.
            let catalog = deployment_catalog_entry(
                &runtime,
                &id,
                &name,
                &image,
                ports.clone(),
                volumes.clone(),
                &networks,
            );
            client
                .post(format!(
                    "{}/api/v1/plugins/apps.core/operations/upsert_catalog",
                    cli.server
                ))
                .json(&catalog)
                .send()
                .await?
                .error_for_status()?;
            let pull = client
                .post(format!(
                    "{}/api/v1/plugins/{encoded_plugin}/operations/pull_image",
                    cli.server
                ))
                .json(&serde_json::json!({"image": image.as_str()}))
                .send()
                .await;
            match pull {
                Ok(response) => {
                    if let Err(error) = response.error_for_status() {
                        remove_deployment_catalog(&client, &cli.server, &id).await;
                        return Err(error.into());
                    }
                }
                Err(error) => {
                    remove_deployment_catalog(&client, &cli.server, &id).await;
                    return Err(error.into());
                }
            }
            let create_url = format!(
                "{}/api/v1/plugins/{encoded_plugin}/operations/create",
                cli.server
            );
            let ensure_network_url = format!(
                "{}/api/v1/plugins/{encoded_plugin}/operations/ensure_network",
                cli.server
            );
            for network in &networks {
                let ensured = client
                    .post(&ensure_network_url)
                    .json(&serde_json::json!({"id": network}))
                    .send()
                    .await;
                match ensured {
                    Ok(response) => {
                        if let Err(error) = response.error_for_status() {
                            remove_deployment_catalog(&client, &cli.server, &id).await;
                            return Err(error.into());
                        }
                    }
                    Err(error) => {
                        remove_deployment_catalog(&client, &cli.server, &id).await;
                        return Err(error.into());
                    }
                }
            }
            let create_input = match &runtime {
                AppRuntime::AppleContainer => serde_json::json!({
                    "id": id,
                    "image": image,
                    "networks": networks,
                    "ports": ports,
                    "volumes": volumes,
                }),
                AppRuntime::Docker | AppRuntime::Podman => serde_json::json!({
                    "id": id,
                    "image": image,
                    "network": networks.first(),
                    "ports": ports,
                    "volumes": volumes,
                }),
            };
            let created = client.post(create_url).json(&create_input).send().await;
            match created {
                Ok(response) => {
                    if let Err(error) = response.error_for_status() {
                        remove_deployment_catalog(&client, &cli.server, &id).await;
                        return Err(error.into());
                    }
                }
                Err(error) => {
                    remove_deployment_catalog(&client, &cli.server, &id).await;
                    return Err(error.into());
                }
            }

            if !matches!(&runtime, AppRuntime::AppleContainer) {
                let connect_url = format!(
                    "{}/api/v1/plugins/{encoded_plugin}/operations/connect_network",
                    cli.server
                );
                for network in networks.iter().skip(1) {
                    let response = match client
                        .post(&connect_url)
                        .json(&serde_json::json!({"id": id, "network": network}))
                        .send()
                        .await
                    {
                        Ok(response) => response,
                        Err(error) => {
                            let _ = client
                                .post(format!(
                                    "{}/api/v1/plugins/{encoded_plugin}/operations/remove",
                                    cli.server
                                ))
                                .json(&serde_json::json!({"id": id}))
                                .send()
                                .await;
                            remove_deployment_catalog(&client, &cli.server, &id).await;
                            return Err(error.into());
                        }
                    };
                    if let Err(error) = response.error_for_status() {
                        let _ = client
                            .post(format!(
                                "{}/api/v1/plugins/{encoded_plugin}/operations/remove",
                                cli.server
                            ))
                            .json(&serde_json::json!({"id": id}))
                            .send()
                            .await;
                        remove_deployment_catalog(&client, &cli.server, &id).await;
                        return Err(error.into());
                    }
                }
            }

            let launcher = serde_json::json!({
                "id": id,
                "name": name,
                "url": url,
                "embed_url": embed_url,
                "icon": icon,
                "enabled": true,
            });
            let launcher_url = format!("{}/api/v1/plugins/apps.core/operations/upsert", cli.server);
            match client.post(launcher_url).json(&launcher).send().await {
                Ok(response) if response.status().is_success() => {
                    let start_url = format!(
                        "{}/api/v1/plugins/{encoded_plugin}/operations/start",
                        cli.server
                    );
                    let started = client
                        .post(start_url)
                        .json(&serde_json::json!({"id": launcher["id"]}))
                        .send()
                        .await;
                    let start_error = match started {
                        Ok(response) => response.error_for_status().err(),
                        Err(error) => Some(error),
                    };
                    if let Some(error) = start_error {
                        let _ = client
                            .post(format!(
                                "{}/api/v1/plugins/apps.core/operations/remove",
                                cli.server
                            ))
                            .json(&serde_json::json!({"id": launcher["id"]}))
                            .send()
                            .await;
                        let _ = client
                            .post(format!(
                                "{}/api/v1/plugins/{encoded_plugin}/operations/remove",
                                cli.server
                            ))
                            .json(&serde_json::json!({"id": launcher["id"]}))
                            .send()
                            .await;
                        remove_deployment_catalog(&client, &cli.server, &id).await;
                        return Err(error.into());
                    }
                    println!("{}", serde_json::to_string_pretty(&launcher)?);
                }
                Ok(response) => {
                    let remove_url = format!(
                        "{}/api/v1/plugins/{encoded_plugin}/operations/remove",
                        cli.server
                    );
                    let _ = client
                        .post(remove_url)
                        .json(&serde_json::json!({"id": launcher["id"]}))
                        .send()
                        .await;
                    remove_deployment_catalog(&client, &cli.server, &id).await;
                    anyhow::bail!(
                        "container created but launcher was rejected: {}",
                        response.status()
                    )
                }
                Err(error) => {
                    let remove_url = format!(
                        "{}/api/v1/plugins/{encoded_plugin}/operations/remove",
                        cli.server
                    );
                    let _ = client
                        .post(remove_url)
                        .json(&serde_json::json!({"id": launcher["id"]}))
                        .send()
                        .await;
                    remove_deployment_catalog(&client, &cli.server, &id).await;
                    return Err(error.into());
                }
            }
        }
        Command::App {
            command:
                AppCommand::Stack {
                    command:
                        StackCommand::Create {
                            runtime,
                            id,
                            name,
                            network,
                            apps,
                        },
                },
        } => {
            let plugin_id = runtime.plugin_id();
            let encoded_plugin =
                url::form_urlencoded::byte_serialize(plugin_id.as_bytes()).collect::<String>();
            client
                .post(format!(
                    "{}/api/v1/plugins/{encoded_plugin}/operations/ensure_network",
                    cli.server
                ))
                .json(&serde_json::json!({"id": network}))
                .send()
                .await?
                .error_for_status()?;
            let runtime_name = match &runtime {
                AppRuntime::Docker => "docker",
                AppRuntime::Podman => "podman",
                AppRuntime::AppleContainer => "apple_container",
            };
            let stack = serde_json::json!({
                "manifest_version": 1,
                "id": id,
                "name": name,
                "runtime": runtime_name,
                "app_ids": apps.clone(),
                "network": network,
                "enabled": true,
            });
            let mut attached = Vec::new();
            if !matches!(runtime, AppRuntime::AppleContainer) {
                let connect_url = format!(
                    "{}/api/v1/plugins/{encoded_plugin}/operations/connect_network",
                    cli.server
                );
                for app_id in &apps {
                    let response = client
                        .post(&connect_url)
                        .json(&serde_json::json!({"id": app_id, "network": stack["network"]}))
                        .send()
                        .await?;
                    if let Err(error) = response.error_for_status() {
                        for attached_id in attached.iter().rev() {
                            let _ = client
                                .post(format!(
                                    "{}/api/v1/plugins/{encoded_plugin}/operations/disconnect_network",
                                    cli.server
                                ))
                                .json(&serde_json::json!({"id": attached_id, "network": stack["network"]}))
                                .send()
                                .await;
                        }
                        return Err(error.into());
                    }
                    attached.push(app_id);
                }
            }
            let response = client
                .post(format!(
                    "{}/api/v1/plugins/apps.core/operations/upsert_stack",
                    cli.server
                ))
                .json(&stack)
                .send()
                .await?;
            if !response.status().is_success() {
                for attached_id in attached.iter().rev() {
                    let _ = client
                        .post(format!(
                            "{}/api/v1/plugins/{encoded_plugin}/operations/disconnect_network",
                            cli.server
                        ))
                        .json(&serde_json::json!({"id": attached_id, "network": stack["network"]}))
                        .send()
                        .await;
                }
                anyhow::bail!("stack metadata was rejected: {}", response.status());
            }
            println!("{}", serde_json::to_string_pretty(&stack)?);
        }
        Command::App {
            command: AppCommand::Stack {
                command: StackCommand::List,
            },
        } => {
            let value: serde_json::Value = client
                .post(format!(
                    "{}/api/v1/plugins/apps.core/operations/list_stacks",
                    cli.server
                ))
                .json(&serde_json::json!({}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::App {
            command:
                AppCommand::Stack {
                    command: StackCommand::Start { id },
                },
        } => invoke_stack_lifecycle(&client, &cli.server, &id, "start").await?,
        Command::App {
            command:
                AppCommand::Stack {
                    command: StackCommand::Stop { id },
                },
        } => invoke_stack_lifecycle(&client, &cli.server, &id, "stop").await?,
        Command::App {
            command:
                AppCommand::Stack {
                    command: StackCommand::Restart { id },
                },
        } => invoke_stack_lifecycle(&client, &cli.server, &id, "restart").await?,
        Command::App {
            command:
                AppCommand::Stack {
                    command: StackCommand::Remove { id },
                },
        } => {
            client
                .post(format!(
                    "{}/api/v1/plugins/apps.core/operations/remove_stack",
                    cli.server
                ))
                .json(&serde_json::json!({"id": id}))
                .send()
                .await?
                .error_for_status()?;
            println!("stack metadata removed; workloads and runtime network were retained");
        }
        Command::App {
            command:
                AppCommand::Compose {
                    command: ComposeCommand::Validate { file },
                },
        } => {
            let document = std::fs::read_to_string(&file)
                .with_context(|| format!("read Compose document {}", file.display()))?;
            let import = homekhelper_module_apps::parse_compose_subset(&document)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "services": import.services.iter().map(|service| serde_json::json!({
                        "id": service.id,
                        "image": service.image,
                        "container_name": service.container_name,
                        "networks": service.networks,
                        "ports": service.ports,
                    })).collect::<Vec<_>>(),
                    "networks": import.networks,
                }))?
            );
        }
        Command::App {
            command:
                AppCommand::Compose {
                    command:
                        ComposeCommand::Import {
                            runtime,
                            prefix,
                            file,
                        },
                },
        } => {
            let document = std::fs::read_to_string(&file)
                .with_context(|| format!("read Compose document {}", file.display()))?;
            let runtime = match runtime {
                AppRuntime::Docker => "docker",
                AppRuntime::Podman => "podman",
                AppRuntime::AppleContainer => "apple_container",
            };
            let value: serde_json::Value = client
                .post(format!(
                    "{}/api/v1/plugins/apps.core/operations/import_compose",
                    cli.server
                ))
                .json(&serde_json::json!({
                    "runtime": runtime,
                    "prefix": prefix,
                    "document": document,
                }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::App {
            command:
                AppCommand::Catalog {
                    command: CatalogCommand::Import { file },
                },
        } => {
            let bytes = std::fs::read(&file)
                .with_context(|| format!("read catalog bundle {}", file.display()))?;
            if bytes.len() > 1024 * 1024 {
                anyhow::bail!("catalog bundle must contain at most 1 MiB")
            }
            let bundle: serde_json::Value = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse catalog bundle {}", file.display()))?;
            let value: serde_json::Value = client
                .post(format!(
                    "{}/api/v1/plugins/apps.core/operations/import_catalog",
                    cli.server
                ))
                .json(&bundle)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Recovery {
            command:
                RecoveryCommand::ResetPassword {
                    username,
                    state_path,
                    i_understand_this_resets_local_access,
                },
        } => {
            require_root_recovery()?;
            if !i_understand_this_resets_local_access {
                anyhow::bail!(
                    "pass --i-understand-this-resets-local-access to reset a local password"
                )
            }
            let password = String::from_utf8(read_secret_stdin()?)
                .map_err(|_| anyhow::anyhow!("password standard input must be valid UTF-8"))?;
            let auth = AuthService::new(StateStore::open(state_path)?);
            auth.update_user(
                &username,
                UserUpdate {
                    enabled: None,
                    password: Some(password),
                },
            )?;
            eprintln!(
                "reset password for local account {username}; existing sessions were revoked"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_reset_requires_an_explicit_acknowledgement_flag() {
        let parsed = Cli::try_parse_from([
            "homectl",
            "recovery",
            "reset-password",
            "administrator",
            "--i-understand-this-resets-local-access",
        ])
        .unwrap();
        let Command::Recovery {
            command:
                RecoveryCommand::ResetPassword {
                    username,
                    state_path,
                    i_understand_this_resets_local_access,
                },
        } = parsed.command
        else {
            panic!("expected recovery reset-password command")
        };
        assert_eq!(username, "administrator");
        assert_eq!(
            state_path,
            PathBuf::from("/var/lib/homekhelper/homekhelper.db")
        );
        assert!(i_understand_this_resets_local_access);
    }

    #[test]
    fn published_ports_are_parsed_without_forwarding_runtime_syntax() {
        assert_eq!(
            parse_published_port("8096:8096").unwrap(),
            serde_json::json!({"host_port":8096,"container_port":8096,"protocol":"tcp"})
        );
        assert_eq!(
            parse_published_port("5353:5353/udp").unwrap(),
            serde_json::json!({"host_port":5353,"container_port":5353,"protocol":"udp"})
        );
        for value in ["0:80", "80:0", "127.0.0.1:80:80", "80:80/tcp", "80;rm:80"] {
            assert!(parse_published_port(value).is_err(), "{value}");
        }
    }

    #[test]
    fn managed_volumes_are_typed_and_never_accept_host_source_syntax() {
        assert_eq!(
            parse_managed_volume("app-data:/var/lib/app:ro").unwrap(),
            serde_json::json!({"name":"app-data","mount_path":"/var/lib/app","read_only":true})
        );
        for value in [
            "/host:/container",
            "data:relative",
            "data:/",
            "data:/var/../etc",
        ] {
            assert!(parse_managed_volume(value).is_err(), "{value}");
        }
    }

    #[test]
    fn app_deploy_accepts_multiple_typed_networks() {
        let digest = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let parsed = Cli::try_parse_from([
            "homectl",
            "app",
            "deploy",
            "docker",
            "web",
            "Web",
            &digest,
            "https://web.example",
            "--network",
            "frontend",
            "--network",
            "backend",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Command::App {
                command: AppCommand::Deploy { networks, .. }
            } if networks == ["frontend", "backend"]
        ));
    }

    #[test]
    fn deployment_persists_a_stack_compatible_catalog_package() {
        let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
        let entry = deployment_catalog_entry(
            &AppRuntime::AppleContainer,
            "web",
            "Web",
            &image,
            vec![serde_json::json!({
                "host_port": 8080,
                "container_port": 80,
                "protocol": "tcp",
            })],
            vec![serde_json::json!({
                "name": "data",
                "mount_path": "/var/lib/web",
                "read_only": false,
            })],
            &["private".into()],
        );
        assert_eq!(entry["runtime"], "apple_container");
        assert_eq!(entry["package"]["image"], image);
        assert_eq!(
            entry["package"]["deployment"]["networks"],
            serde_json::json!([{ "name": "private", "exposure": "internal" }])
        );
        assert_eq!(
            entry["package"]["deployment"]["volumes"][0]["mount_path"],
            "/var/lib/web"
        );
    }

    #[test]
    fn stack_lifecycle_uses_only_known_runtime_plugin_ids() {
        assert_eq!(
            stack_runtime_plugin_id("docker").unwrap(),
            "containers.docker"
        );
        assert_eq!(
            stack_runtime_plugin_id("podman").unwrap(),
            "containers.podman"
        );
        assert_eq!(
            stack_runtime_plugin_id("apple_container").unwrap(),
            "containers.apple"
        );
        assert!(stack_runtime_plugin_id("shell").is_err());
        assert!(matches!(
            Cli::try_parse_from(["homectl", "app", "stack", "restart", "media"])
                .unwrap()
                .command,
            Command::App {
                command: AppCommand::Stack {
                    command: StackCommand::Restart { id }
                }
            } if id == "media"
        ));
    }

    #[test]
    fn stack_removal_only_accepts_the_stack_identifier() {
        assert!(matches!(
            Cli::try_parse_from(["homectl", "app", "stack", "remove", "media"])
                .unwrap()
                .command,
            Command::App {
                command: AppCommand::Stack {
                    command: StackCommand::Remove { id }
                }
            } if id == "media"
        ));
    }
}
