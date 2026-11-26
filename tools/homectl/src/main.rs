use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use homekhelper_auth::{AuthService, UserUpdate};
use homekhelper_secrets::{
    EncryptedVaultStore, RecoverableTpmVaultStore, SystemdCredentialsStore,
    linux_tpm_credentials_backend_detected, platform_default,
};
use homekhelper_state::StateStore;
use homekhelper_webauthn::PasskeyService;
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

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
    /// Compare a stored secret with standard input without printing either value.
    Verify {
        namespace: String,
        key: String,
        /// Database path used by the daemon; its parent contains the SecretStore directory.
        #[arg(long, default_value = "./homekhelper.db")]
        state_path: PathBuf,
    },
    /// Delete one secret from the local SecretStore.
    Delete {
        namespace: String,
        key: String,
        /// Database path used by the daemon; its parent contains the SecretStore directory.
        #[arg(long, default_value = "./homekhelper.db")]
        state_path: PathBuf,
        /// Required acknowledgement because deletion may disconnect integrations using this key.
        #[arg(long)]
        i_understand_this_deletes_the_secret: bool,
    },
    /// Export encrypted-vault records into a recovery package authenticated by a 32-byte key on stdin.
    RecoveryExport {
        package: PathBuf,
        /// Database path used by the daemon; its parent contains the SecretStore directory.
        #[arg(long, default_value = "./homekhelper.db")]
        state_path: PathBuf,
        /// Required acknowledgement because the package contains every decryptable SecretStore value.
        #[arg(long)]
        i_understand_this_exports_all_secrets: bool,
    },
    /// Restore a package on a vault-only host; TPM hosts require --tpm-wrapped.
    RecoveryImport {
        package: PathBuf,
        /// Database path used by the daemon; its parent contains the SecretStore directory.
        #[arg(long, default_value = "./homekhelper.db")]
        state_path: PathBuf,
        /// Import as a versioned vault with TPM and recovery-key wrappers instead of the legacy local-key vault.
        #[arg(long)]
        tpm_wrapped: bool,
    },
    /// Verify the package envelope, manifest, and every encrypted record without importing it.
    RecoveryVerify { package: PathBuf },
    /// Rotate an export package key. Standard input contains old then new 32-byte keys.
    RecoveryRotate {
        package: PathBuf,
        replacement_package: PathBuf,
    },
    /// Rotate the recovery wrapper for a TPM-backed live vault; stdin contains old then new 32-byte keys.
    RecoveryKeyRotate {
        /// Database path used by the daemon; its parent contains the SecretStore directory.
        #[arg(long, default_value = "./homekhelper.db")]
        state_path: PathBuf,
    },
    /// Recreate the live TPM wrapper from the external recovery key; the key is read from stdin.
    RecoveryTpmRebind {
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
    /// Issue a ten-minute, single-use code which allows password recovery in the browser. The
    /// code is printed once; share it only with the person performing the recovery.
    IssueBrowserCode {
        username: String,
        /// Database path used by the daemon.
        #[arg(long, default_value = "/var/lib/homekhelper/homekhelper.db")]
        state_path: PathBuf,
        /// Required acknowledgement because the code authorizes a password reset.
        #[arg(long)]
        i_understand_this_issues_a_password_reset_code: bool,
    },
    /// Remove enrolled passkeys after a local administrator verifies the account holder out of band.
    ResetPasskeys {
        username: String,
        /// Database path used by the daemon.
        #[arg(long, default_value = "/var/lib/homekhelper/homekhelper.db")]
        state_path: PathBuf,
        /// Required acknowledgement because passkey protected elevation stays unavailable until re-enrollment.
        #[arg(long)]
        i_understand_this_removes_all_passkeys: bool,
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
        /// Create a helper-managed volume as NAME:/container/path[:ro][;root=ID]
        /// [;compression=zstd|lzo|zlib][;uid=UID;gid=GID]. Ownership applies only when
        /// the helper creates the volume; existing data is never recursively chowned.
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
    let mut parts = value.split(';');
    let mapping = parts
        .next()
        .context("managed volume declaration is empty")?;
    let (mapping, read_only) = mapping
        .strip_suffix(":ro")
        .map_or((mapping, false), |mapping| (mapping, true));
    let (name, mount_path) = mapping.split_once(':').context(
        "managed volume must use NAME:/container/path[:ro][;root=ID][;compression=POLICY][;uid=UID;gid=GID]",
    )?;
    if !valid_managed_volume_component(name)
        || !mount_path.starts_with('/')
        || mount_path == "/"
        || mount_path.contains("//")
        || mount_path.split('/').any(|part| part == "..")
    {
        anyhow::bail!("managed volume is invalid")
    }
    let mut storage_root = None;
    let mut compression = None;
    let mut owner_uid = None;
    let mut owner_gid = None;
    for option in parts {
        let (key, value) = option
            .split_once('=')
            .context("managed-volume options must use key=value")?;
        match key {
            "root" if storage_root.is_none() && valid_managed_volume_component(value) => {
                storage_root = Some(value);
            }
            "compression" if compression.is_none() && matches!(value, "zstd" | "lzo" | "zlib") => {
                compression = Some(value);
            }
            "uid" if owner_uid.is_none() => {
                owner_uid = Some(
                    value
                        .parse::<u32>()
                        .context("managed-volume uid must be a numeric user id")?,
                );
            }
            "gid" if owner_gid.is_none() => {
                owner_gid = Some(
                    value
                        .parse::<u32>()
                        .context("managed-volume gid must be a numeric group id")?,
                );
            }
            _ => anyhow::bail!("managed-volume option is invalid or repeated: {key}"),
        }
    }
    if owner_uid.is_some() != owner_gid.is_some() {
        anyhow::bail!("managed-volume uid and gid must be specified together")
    }
    let mut volume = serde_json::json!({
        "name": name,
        "mount_path": mount_path,
        "read_only": read_only,
    });
    if let Some(storage_root) = storage_root {
        volume["storage_root"] = serde_json::json!(storage_root);
    }
    if let Some(compression) = compression {
        volume["btrfs_compression"] = serde_json::json!(compression);
    }
    if let Some(owner_uid) = owner_uid {
        volume["owner_uid"] = serde_json::json!(owner_uid);
        volume["owner_gid"] = serde_json::json!(owner_gid.expect("owner pair validated"));
    }
    Ok(volume)
}

fn valid_managed_volume_component(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.starts_with("homekhelper-copy-")
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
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

fn secret_values_match(expected: &[u8], actual: &[u8]) -> bool {
    if expected.len() != actual.len() {
        return false;
    }
    expected
        .iter()
        .zip(actual)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

fn read_recovery_key_stdin() -> Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(33));
    std::io::stdin().take(33).read_to_end(&mut bytes)?;
    recovery_key_from_bytes(bytes)
}

type RecoveryKeyPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn read_recovery_key_pair_stdin() -> Result<RecoveryKeyPair> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(65));
    std::io::stdin().take(65).read_to_end(&mut bytes)?;
    recovery_key_pair_from_bytes(bytes)
}

fn recovery_key_from_bytes(bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<[u8; 32]>> {
    if bytes.len() != 32 {
        anyhow::bail!("recovery key standard input must contain exactly 32 bytes")
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn recovery_key_pair_from_bytes(bytes: Zeroizing<Vec<u8>>) -> Result<RecoveryKeyPair> {
    if bytes.len() != 64 {
        anyhow::bail!("recovery key rotation standard input must contain exactly 64 bytes")
    }
    let mut old = Zeroizing::new([0; 32]);
    let mut new = Zeroizing::new([0; 32]);
    old.copy_from_slice(&bytes[..32]);
    new.copy_from_slice(&bytes[32..]);
    Ok((old, new))
}

fn ensure_recovery_import_backend_compatible(
    tpm_credentials_backend_detected: bool,
    tpm_wrapped: bool,
) -> Result<()> {
    if tpm_credentials_backend_detected && !tpm_wrapped {
        anyhow::bail!(
            "this host selects the TPM-backed SecretStore; refusing a vault-only import that the daemon would not read. Retry with --tpm-wrapped"
        )
    }
    if !tpm_credentials_backend_detected && tpm_wrapped {
        anyhow::bail!(
            "--tpm-wrapped requires systemd-creds and a detected TPM; retry without the flag to restore into the encrypted vault"
        )
    }
    Ok(())
}

fn require_secret_delete_ack(acknowledged: bool) -> Result<()> {
    if !acknowledged {
        anyhow::bail!("pass --i-understand-this-deletes-the-secret to delete a SecretStore value")
    }
    Ok(())
}

fn require_secret_export_ack(acknowledged: bool) -> Result<()> {
    if !acknowledged {
        anyhow::bail!(
            "pass --i-understand-this-exports-all-secrets before exporting the complete SecretStore"
        )
    }
    Ok(())
}

fn require_passkey_recovery_ack(acknowledged: bool) -> Result<()> {
    if !acknowledged {
        anyhow::bail!("pass --i-understand-this-removes-all-passkeys to reset local passkeys")
    }
    Ok(())
}

/// Clear the account's WebAuthn state after first revoking all account credentials. If clearing
/// passkeys fails, the earlier revocation still leaves existing browser/API access invalidated.
fn reset_passkeys_for_recovery(
    auth: &AuthService,
    state: &StateStore,
    username: &str,
) -> Result<usize> {
    let user = auth.user_by_username(username)?;
    auth.revoke_sessions_for_user(user.id)?;
    PasskeyService::clear_passkeys_for_recovery(state, user.id)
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
        Command::Secret {
            command:
                SecretCommand::Verify {
                    namespace,
                    key,
                    state_path,
                },
        } => {
            require_secret_store_owner(&state_path)?;
            let expected = Zeroizing::new(read_secret_stdin()?);
            let store = platform_default(secret_store_root(&state_path));
            let actual = Zeroizing::new(
                store
                    .get(&namespace, &key)
                    .await?
                    .context("secret does not exist")?,
            );
            if !secret_values_match(&expected, &actual) {
                anyhow::bail!("stored secret does not match standard input")
            }
            eprintln!("verified secret {namespace}/{key}");
        }
        Command::Secret {
            command:
                SecretCommand::Delete {
                    namespace,
                    key,
                    state_path,
                    i_understand_this_deletes_the_secret,
                },
        } => {
            require_secret_delete_ack(i_understand_this_deletes_the_secret)?;
            require_secret_store_owner(&state_path)?;
            let store = platform_default(secret_store_root(&state_path));
            store.delete(&namespace, &key).await?;
            eprintln!("deleted secret {namespace}/{key}");
        }
        Command::Secret {
            command:
                SecretCommand::RecoveryExport {
                    package,
                    state_path,
                    i_understand_this_exports_all_secrets,
                },
        } => {
            require_secret_export_ack(i_understand_this_exports_all_secrets)?;
            require_secret_store_owner(&state_path)?;
            let recovery_key = read_recovery_key_stdin()?;
            let root = secret_store_root(&state_path);
            let result = if RecoverableTpmVaultStore::is_recoverable_root(&root) {
                RecoverableTpmVaultStore::open_with_recovery_key(root, &recovery_key)
                    .and_then(|store| store.export_recovery_package(&package, &recovery_key))
            } else {
                SystemdCredentialsStore::tpm2(root).export_recovery_package(&package, &recovery_key)
            };
            let count = result?;
            eprintln!(
                "exported {count} encrypted SecretStore record(s) to {}",
                package.display()
            );
        }
        Command::Secret {
            command:
                SecretCommand::RecoveryImport {
                    package,
                    state_path,
                    tpm_wrapped,
                },
        } => {
            require_secret_store_owner(&state_path)?;
            ensure_recovery_import_backend_compatible(
                linux_tpm_credentials_backend_detected(),
                tpm_wrapped,
            )?;
            let recovery_key = read_recovery_key_stdin()?;
            let root = secret_store_root(&state_path);
            let result = if tpm_wrapped {
                RecoverableTpmVaultStore::restore_from_package(&package, &root, &recovery_key)
            } else {
                EncryptedVaultStore::recover_from_package(&package, &root, &recovery_key)
            };
            let count = result?;
            eprintln!(
                "restored {count} encrypted secret record(s) into {}",
                root.display()
            );
        }
        Command::Secret {
            command: SecretCommand::RecoveryVerify { package },
        } => {
            let recovery_key = read_recovery_key_stdin()?;
            let result =
                EncryptedVaultStore::verify_recovery_package_integrity(&package, &recovery_key);
            let count = result?;
            eprintln!(
                "verified {count} encrypted recovery record(s) in {}",
                package.display()
            );
        }
        Command::Secret {
            command:
                SecretCommand::RecoveryRotate {
                    package,
                    replacement_package,
                },
        } => {
            let (old_recovery_key, new_recovery_key) = read_recovery_key_pair_stdin()?;
            let result = EncryptedVaultStore::rotate_recovery_package(
                &package,
                &replacement_package,
                &old_recovery_key,
                &new_recovery_key,
            );
            let count = result?;
            eprintln!(
                "rotated the recovery key for {count} encrypted record(s); original package remains unchanged"
            );
        }
        Command::Secret {
            command: SecretCommand::RecoveryKeyRotate { state_path },
        } => {
            require_secret_store_owner(&state_path)?;
            let (old_recovery_key, new_recovery_key) = read_recovery_key_pair_stdin()?;
            let root = secret_store_root(&state_path);
            let result = RecoverableTpmVaultStore::rotate_recovery_key(
                &root,
                &old_recovery_key,
                &new_recovery_key,
            );
            result?;
            eprintln!(
                "rotated live TPM vault recovery wrapper in {}",
                root.display()
            );
        }
        Command::Secret {
            command: SecretCommand::RecoveryTpmRebind { state_path },
        } => {
            require_secret_store_owner(&state_path)?;
            let recovery_key = read_recovery_key_stdin()?;
            let root = secret_store_root(&state_path);
            RecoverableTpmVaultStore::rebind_tpm_wrapper(&root, &recovery_key)?;
            eprintln!("rebound the SecretStore TPM wrapper in {}", root.display());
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
                        "description": service.description,
                        "container_name": service.container_name,
                        "networks": service.networks,
                        "ports": service.ports,
                        "secret_environment": service.secret_environment,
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
                    display_name: None,
                    enabled: None,
                    password: Some(password),
                    administrator: None,
                },
            )?;
            eprintln!(
                "reset password for local account {username}; existing sessions were revoked"
            );
        }
        Command::Recovery {
            command:
                RecoveryCommand::IssueBrowserCode {
                    username,
                    state_path,
                    i_understand_this_issues_a_password_reset_code,
                },
        } => {
            require_root_recovery()?;
            if !i_understand_this_issues_a_password_reset_code {
                anyhow::bail!(
                    "pass --i-understand-this-issues-a-password-reset-code to issue a browser recovery code"
                )
            }
            let auth = AuthService::new(StateStore::open(state_path)?);
            let (code, expires_at_unix) = auth.issue_browser_recovery_code(&username)?;
            println!("{code}");
            eprintln!(
                "one-time browser recovery code issued for {}; expires at Unix time {expires_at_unix}",
                username.trim().to_ascii_lowercase()
            );
        }
        Command::Recovery {
            command:
                RecoveryCommand::ResetPasskeys {
                    username,
                    state_path,
                    i_understand_this_removes_all_passkeys,
                },
        } => {
            require_root_recovery()?;
            require_passkey_recovery_ack(i_understand_this_removes_all_passkeys)?;
            let state = StateStore::open(state_path)?;
            let auth = AuthService::new(state.clone());
            let user = auth.user_by_username(&username)?;
            let removed = reset_passkeys_for_recovery(&auth, &state, &user.username)?;
            eprintln!(
                "removed {removed} passkey(s) for {}; active sessions, API tokens, and elevation tokens were revoked; sign in again and enroll a replacement passkey",
                user.username
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_verification_compares_without_exposing_values() {
        assert!(secret_values_match(b"matching secret", b"matching secret"));
        assert!(!secret_values_match(
            b"matching secret",
            b"different secret"
        ));
        assert!(!secret_values_match(b"short", b"longer"));

        let parsed = Cli::try_parse_from([
            "homectl",
            "secret",
            "verify",
            "integration",
            "probe",
            "--state-path",
            "/tmp/homekhelper-test/homekhelper.db",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Command::Secret {
                command: SecretCommand::Verify { .. }
            }
        ));
    }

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
    fn passkey_recovery_requires_an_explicit_acknowledgement_flag() {
        let parsed = Cli::try_parse_from([
            "homectl",
            "recovery",
            "reset-passkeys",
            "administrator",
            "--i-understand-this-removes-all-passkeys",
        ])
        .unwrap();
        let Command::Recovery {
            command:
                RecoveryCommand::ResetPasskeys {
                    username,
                    i_understand_this_removes_all_passkeys,
                    ..
                },
        } = parsed.command
        else {
            panic!("expected recovery reset-passkeys command")
        };
        assert_eq!(username, "administrator");
        assert!(i_understand_this_removes_all_passkeys);
        assert!(require_passkey_recovery_ack(i_understand_this_removes_all_passkeys).is_ok());
        let parsed =
            Cli::try_parse_from(["homectl", "recovery", "reset-passkeys", "administrator"])
                .unwrap();
        let Command::Recovery {
            command:
                RecoveryCommand::ResetPasskeys {
                    i_understand_this_removes_all_passkeys,
                    ..
                },
        } = parsed.command
        else {
            panic!("expected recovery reset-passkeys command")
        };
        assert!(!i_understand_this_removes_all_passkeys);
        assert!(require_passkey_recovery_ack(i_understand_this_removes_all_passkeys).is_err());
    }

    #[test]
    fn passkey_recovery_revokes_sessions_api_tokens_and_elevation_before_clearing_keys() {
        let state = StateStore::open(":memory:").unwrap();
        let auth = AuthService::new(state.clone());
        let user = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let api_token = auth.issue_api_token(user.id).unwrap();
        let elevation = auth
            .issue_host_access_token(user.id, &session.token)
            .unwrap();
        let other = auth
            .create_user("another", "Another", "another password long enough", false)
            .unwrap();
        let passkeys = PasskeyService::new(
            state.clone(),
            "home.example",
            "https://home.example",
            "HomeKhelper",
        )
        .unwrap();
        passkeys
            .begin_registration(user.id, "admin", "Administrator")
            .unwrap();
        passkeys
            .begin_registration(other.id, "another", "Another")
            .unwrap();

        assert_eq!(
            reset_passkeys_for_recovery(&auth, &state, "ADMIN").unwrap(),
            0
        );
        assert!(auth.authenticate_session(&session.token).is_err());
        assert!(auth.authenticate_api_token(&api_token.token).is_err());
        assert!(
            auth.authenticate_host_access_token(&session.token, &elevation.token)
                .is_err()
        );
        assert_eq!(state.list("webauthn.registration").unwrap().len(), 1);
    }

    #[test]
    fn secret_recovery_import_rejects_a_vault_the_detected_tpm_backend_would_ignore() {
        assert!(ensure_recovery_import_backend_compatible(false, false).is_ok());
        assert!(ensure_recovery_import_backend_compatible(false, true).is_err());
        assert!(ensure_recovery_import_backend_compatible(true, true).is_ok());
        let error = ensure_recovery_import_backend_compatible(true, false).unwrap_err();
        assert!(error.to_string().contains("daemon would not read"));
        assert!(error.to_string().contains("--tpm-wrapped"));
    }

    #[test]
    fn encrypted_vault_recovery_commands_require_explicit_package_paths() {
        let export = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-export",
            "/backup/hk-recovery",
            "--state-path",
            "/var/lib/homekhelper/homekhelper.db",
        ])
        .unwrap();
        let Command::Secret {
            command:
                SecretCommand::RecoveryExport {
                    package,
                    state_path,
                    i_understand_this_exports_all_secrets,
                },
        } = export.command
        else {
            panic!("expected secret recovery-export command")
        };
        assert_eq!(package, PathBuf::from("/backup/hk-recovery"));
        assert_eq!(
            state_path,
            PathBuf::from("/var/lib/homekhelper/homekhelper.db")
        );
        assert!(!i_understand_this_exports_all_secrets);
        assert!(require_secret_export_ack(i_understand_this_exports_all_secrets).is_err());

        let acknowledged_export = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-export",
            "/backup/hk-recovery",
            "--i-understand-this-exports-all-secrets",
        ])
        .unwrap();
        let Command::Secret {
            command:
                SecretCommand::RecoveryExport {
                    i_understand_this_exports_all_secrets,
                    ..
                },
        } = acknowledged_export.command
        else {
            panic!("expected acknowledged secret recovery export")
        };
        assert!(i_understand_this_exports_all_secrets);
        assert!(require_secret_export_ack(i_understand_this_exports_all_secrets).is_ok());

        let verify = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-verify",
            "/backup/hk-recovery",
        ])
        .unwrap();
        let Command::Secret {
            command: SecretCommand::RecoveryVerify { package },
        } = verify.command
        else {
            panic!("expected secret recovery-verify command")
        };
        assert_eq!(package, PathBuf::from("/backup/hk-recovery"));

        let rotation = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-rotate",
            "/backup/old-package",
            "/backup/new-package",
        ])
        .unwrap();
        let Command::Secret {
            command:
                SecretCommand::RecoveryRotate {
                    package,
                    replacement_package,
                },
        } = rotation.command
        else {
            panic!("expected secret recovery-rotate command")
        };
        assert_eq!(package, PathBuf::from("/backup/old-package"));
        assert_eq!(replacement_package, PathBuf::from("/backup/new-package"));

        let import = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-import",
            "/backup/hk-recovery",
            "--state-path",
            "/var/lib/homekhelper/homekhelper.db",
        ])
        .unwrap();
        let Command::Secret {
            command:
                SecretCommand::RecoveryImport {
                    package,
                    state_path,
                    tpm_wrapped,
                },
        } = import.command
        else {
            panic!("expected secret recovery-import command")
        };
        assert_eq!(package, PathBuf::from("/backup/hk-recovery"));
        assert_eq!(
            state_path,
            PathBuf::from("/var/lib/homekhelper/homekhelper.db")
        );
        assert!(!tpm_wrapped);

        let tpm_import = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-import",
            "/backup/hk-recovery",
            "--state-path",
            "/var/lib/homekhelper/homekhelper.db",
            "--tpm-wrapped",
        ])
        .unwrap();
        assert!(matches!(
            tpm_import.command,
            Command::Secret {
                command: SecretCommand::RecoveryImport {
                    tpm_wrapped: true,
                    ..
                }
            }
        ));

        let live_rotation = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-key-rotate",
            "--state-path",
            "/var/lib/homekhelper/homekhelper.db",
        ])
        .unwrap();
        assert!(matches!(
            live_rotation.command,
            Command::Secret {
                command: SecretCommand::RecoveryKeyRotate { .. }
            }
        ));

        let tpm_rebind = Cli::try_parse_from([
            "homectl",
            "secret",
            "recovery-tpm-rebind",
            "--state-path",
            "/var/lib/homekhelper/homekhelper.db",
        ])
        .unwrap();
        assert!(matches!(
            tpm_rebind.command,
            Command::Secret {
                command: SecretCommand::RecoveryTpmRebind { .. }
            }
        ));
    }

    #[test]
    fn recovery_keys_are_exactly_32_stdin_bytes() {
        assert_eq!(
            &*recovery_key_from_bytes(Zeroizing::new(vec![0x42; 32])).unwrap(),
            &[0x42; 32]
        );
        assert!(recovery_key_from_bytes(Zeroizing::new(vec![0x42; 31])).is_err());
        assert!(recovery_key_from_bytes(Zeroizing::new(vec![0x42; 33])).is_err());
        let (old, new) =
            recovery_key_pair_from_bytes(Zeroizing::new([vec![0x11; 32], vec![0x22; 32]].concat()))
                .unwrap();
        assert_eq!((&*old, &*new), (&[0x11; 32], &[0x22; 32]));
        assert!(recovery_key_pair_from_bytes(Zeroizing::new(vec![0; 63])).is_err());
        assert!(recovery_key_pair_from_bytes(Zeroizing::new(vec![0; 65])).is_err());
    }

    #[test]
    fn secret_delete_requires_an_explicit_acknowledgement_flag() {
        let missing_ack =
            Cli::try_parse_from(["homectl", "secret", "delete", "backup.sftp", "test-key"])
                .unwrap();
        let Command::Secret {
            command:
                SecretCommand::Delete {
                    i_understand_this_deletes_the_secret: false,
                    ..
                },
        } = missing_ack.command
        else {
            panic!("expected secret delete without acknowledgement")
        };
        assert!(require_secret_delete_ack(false).is_err());

        let parsed = Cli::try_parse_from([
            "homectl",
            "secret",
            "delete",
            "backup.sftp",
            "test-key",
            "--state-path",
            "/var/lib/homekhelper/homekhelper.db",
            "--i-understand-this-deletes-the-secret",
        ])
        .unwrap();
        let Command::Secret {
            command:
                SecretCommand::Delete {
                    namespace,
                    key,
                    state_path,
                    i_understand_this_deletes_the_secret,
                },
        } = parsed.command
        else {
            panic!("expected secret delete command")
        };
        assert_eq!(namespace, "backup.sftp");
        assert_eq!(key, "test-key");
        assert_eq!(
            state_path,
            PathBuf::from("/var/lib/homekhelper/homekhelper.db")
        );
        assert!(i_understand_this_deletes_the_secret);
        assert!(require_secret_delete_ack(i_understand_this_deletes_the_secret).is_ok());
    }

    #[test]
    fn browser_recovery_code_requires_an_explicit_acknowledgement_flag() {
        let parsed = Cli::try_parse_from([
            "homectl",
            "recovery",
            "issue-browser-code",
            "administrator",
            "--i-understand-this-issues-a-password-reset-code",
        ])
        .unwrap();
        let Command::Recovery {
            command:
                RecoveryCommand::IssueBrowserCode {
                    username,
                    state_path,
                    i_understand_this_issues_a_password_reset_code,
                },
        } = parsed.command
        else {
            panic!("expected recovery issue-browser-code command")
        };
        assert_eq!(username, "administrator");
        assert_eq!(
            state_path,
            PathBuf::from("/var/lib/homekhelper/homekhelper.db")
        );
        assert!(i_understand_this_issues_a_password_reset_code);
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
        assert_eq!(
            parse_managed_volume("app-data:/var/lib/app:ro;root=archive-btrfs;compression=zstd")
                .unwrap(),
            serde_json::json!({
                "name":"app-data",
                "mount_path":"/var/lib/app",
                "read_only":true,
                "storage_root":"archive-btrfs",
                "btrfs_compression":"zstd"
            })
        );
        assert_eq!(
            parse_managed_volume("app-data:/var/lib/app;uid=1000;gid=1000").unwrap(),
            serde_json::json!({
                "name":"app-data",
                "mount_path":"/var/lib/app",
                "read_only":false,
                "owner_uid":1000,
                "owner_gid":1000
            })
        );
        for value in [
            "/host:/container",
            "data:relative",
            "data:/",
            "data:/var/../etc",
            ".:/data",
            "..:/data",
            "homekhelper-copy-123e4567-e89b-42d3-a456-426614174000:/data",
            "data:/data;root=../outside",
            "data:/data;compression=invalid",
            "data:/data;root=fast;root=slow",
            "data:/data;uid=1000",
            "data:/data;uid=alice;gid=1000",
            "data:/data;unknown=value",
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
