use anyhow::{Context, Result};
use async_trait::async_trait;
use homekhelper_auth::Subject;
use homekhelper_core::{PolicyDecision, PolicyProvider, PolicyRequest};
use homekhelper_module_docker_hub::DockerHubApi;
use homekhelper_plugin_api::{
    InvocationAuthorizationRequest, InvocationContext, OperationKind, Plugin, PluginMetadata,
    PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{
    ContainerAction, ContainerEnvironment, ContainerPort, ContainerPortBindAddress,
    ContainerPortProtocol, ContainerRuntime, ContainerSeedFile, ContainerTmpfs, ContainerVolume,
    PrivilegedRequest, PrivilegedResponse, container_action_timeout,
};
use homekhelper_secrets::SecretStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::{process::Command, sync::Mutex, time::timeout};
use url::Url;
use zeroize::Zeroizing;

const STATUS_CACHE_TTL: Duration = Duration::from_secs(30);
const STATUS_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailnetIdentity {
    pub login: Option<String>,
    pub node: Option<String>,
    pub tags: Vec<String>,
}

#[async_trait]
pub trait TailnetIdentityResolver: Send + Sync {
    /// `None` means that the source is not a currently verified Tailnet peer; never allow.
    async fn resolve_source(&self, source_ip: IpAddr) -> Result<Option<TailnetIdentity>>;
}

#[derive(Default)]
struct DisabledResolver;

#[async_trait]
impl TailnetIdentityResolver for DisabledResolver {
    async fn resolve_source(&self, _: IpAddr) -> Result<Option<TailnetIdentity>> {
        Ok(None)
    }
}

#[derive(Clone)]
pub struct CommandTailnetResolver {
    executable: PathBuf,
    cache: Arc<Mutex<Option<CachedStatus>>>,
}

#[derive(Clone)]
struct CachedStatus {
    loaded_at: Instant,
    status: TailnetStatus,
}

impl CommandTailnetResolver {
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            cache: Arc::new(Mutex::new(None)),
        }
    }

    async fn status(&self) -> Result<TailnetStatus> {
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref()
            && cached.loaded_at.elapsed() < STATUS_CACHE_TTL
        {
            return Ok(cached.status.clone());
        }
        let mut command = Command::new(&self.executable);
        command
            .args(["status", "--json"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .kill_on_drop(true);
        let output = timeout(STATUS_TIMEOUT, command.output())
            .await
            .context("tailscale status command timed out")??;
        if !output.status.success() {
            anyhow::bail!("tailscale status command failed with {}", output.status);
        }
        let status: TailnetStatus =
            serde_json::from_slice(&output.stdout).context("parse tailscale status JSON")?;
        *cache = Some(CachedStatus {
            loaded_at: Instant::now(),
            status: status.clone(),
        });
        Ok(status)
    }
}

#[async_trait]
impl TailnetIdentityResolver for CommandTailnetResolver {
    async fn resolve_source(&self, source_ip: IpAddr) -> Result<Option<TailnetIdentity>> {
        if !is_tailnet_ip(source_ip) {
            return Ok(None);
        }
        self.status().await?.identity_for(source_ip)
    }
}

fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]),
        IpAddr::V6(ip) => ip.octets()[..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0],
    }
}

#[derive(Clone, Deserialize)]
struct TailnetStatus {
    #[serde(rename = "BackendState")]
    backend_state: Option<String>,
    #[serde(rename = "Self")]
    self_node: Option<TailnetNode>,
    // A newly enrolled Headscale client reports `Peer: null` until another node is visible.
    #[serde(rename = "Peer", default)]
    peers: Option<BTreeMap<String, TailnetNode>>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct TailnetStatusSnapshot {
    backend_state: Option<String>,
    self_node: Option<String>,
    peers: usize,
}

impl TailnetStatus {
    fn identity_for(&self, source_ip: IpAddr) -> Result<Option<TailnetIdentity>> {
        for node in self
            .self_node
            .iter()
            .chain(self.peers.iter().flat_map(|peers| peers.values()))
        {
            if node
                .tailscale_ips
                .iter()
                .filter_map(|value| value.parse::<IpAddr>().ok())
                .any(|ip| ip == source_ip)
            {
                return Ok(Some(node.identity()));
            }
        }
        Ok(None)
    }

    fn snapshot(&self) -> TailnetStatusSnapshot {
        TailnetStatusSnapshot {
            backend_state: self.backend_state.clone(),
            self_node: self
                .self_node
                .as_ref()
                .and_then(|node| node.id.as_ref())
                .map(|id| format!("node:{id}")),
            peers: self.peers.as_ref().map_or(0, BTreeMap::len),
        }
    }
}

#[derive(Clone, Deserialize)]
struct TailnetNode {
    #[serde(rename = "ID")]
    id: Option<String>,
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Vec<String>,
    #[serde(rename = "LoginName")]
    login_name: Option<String>,
    #[serde(rename = "UserLogin")]
    user_login: Option<String>,
    // Tailscale returns `null` rather than an empty array for an untagged Headscale node.
    // Both forms mean that no network tags may be added to the authorization context.
    #[serde(rename = "Tags", default)]
    tags: Option<Vec<String>>,
}

impl TailnetNode {
    fn identity(&self) -> TailnetIdentity {
        let mut tags = self.tags.clone().unwrap_or_default();
        tags.sort();
        tags.dedup();
        TailnetIdentity {
            login: self.login_name.clone().or_else(|| self.user_login.clone()),
            node: self.id.as_ref().map(|id| format!("node:{id}")),
            tags,
        }
    }
}

#[derive(Clone)]
pub struct TailnetPolicyPlugin {
    resolver: Arc<dyn TailnetIdentityResolver>,
    status_resolver: Option<Arc<CommandTailnetResolver>>,
    provisioner: Option<Arc<TailnetContainerProvisioner>>,
}

struct TailnetContainerProvisioner {
    socket: PathBuf,
    secrets: Arc<dyn SecretStore>,
    registry: Arc<dyn DockerHubApi>,
}

impl Default for TailnetPolicyPlugin {
    fn default() -> Self {
        Self::new(Arc::new(DisabledResolver))
    }
}

impl TailnetPolicyPlugin {
    pub fn new(resolver: Arc<dyn TailnetIdentityResolver>) -> Self {
        Self {
            resolver,
            status_resolver: None,
            provisioner: None,
        }
    }
    pub fn with_status_command(executable: impl Into<PathBuf>) -> Self {
        let resolver = Arc::new(CommandTailnetResolver::new(executable));
        Self {
            resolver: resolver.clone(),
            status_resolver: Some(resolver),
            provisioner: None,
        }
    }

    pub fn with_container_provisioning(
        mut self,
        socket: impl Into<PathBuf>,
        secrets: Arc<dyn SecretStore>,
        registry: Arc<dyn DockerHubApi>,
    ) -> Self {
        self.provisioner = Some(Arc::new(TailnetContainerProvisioner {
            socket: socket.into(),
            secrets,
            registry,
        }));
        self
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeInput {
    #[serde(default)]
    runtime: ContainerRuntime,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TailscaleSetupInput {
    #[serde(default)]
    runtime: ContainerRuntime,
    login_server: String,
    #[serde(default = "default_tailscale_socks_port")]
    socks_port: u16,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreTailscaleAuthKeyInput {
    auth_secret: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadscaleSetupInput {
    #[serde(default)]
    runtime: ContainerRuntime,
    server_url: String,
    #[serde(default = "default_headscale_host_port")]
    host_port: u16,
}

fn default_tailscale_socks_port() -> u16 {
    1055
}

fn default_headscale_host_port() -> u16 {
    8080
}

const TAILSCALE_CONTAINER_ID: &str = "homekhelper-tailscale";
const HEADSCALE_CONTAINER_ID: &str = "homekhelper-headscale";
const TAILSCALE_SECRET_NAMESPACE: &str = "vpn.tailnet";
const TAILSCALE_AUTH_KEY_NAME: &str = "client-auth-key";

impl TailnetContainerProvisioner {
    async fn pin_image(&self, repository: &str) -> Result<String> {
        if !matches!(repository, "tailscale/tailscale" | "headscale/headscale") {
            anyhow::bail!("unsupported Tailnet container image")
        }
        // Headscale publishes versioned releases rather than a stable channel. Keep its config
        // schema aligned with this explicit release; the digest is what the helper runs.
        let tag = match repository {
            "tailscale/tailscale" => "stable",
            "headscale/headscale" => "0.29.8",
            _ => anyhow::bail!("unsupported Tailnet container image"),
        };
        let image = self.registry.resolve(repository, tag).await?;
        let expected = format!("docker.io/{repository}@sha256:");
        let digest = image
            .strip_prefix(&expected)
            .context("Docker Hub did not return the expected official immutable image")?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            anyhow::bail!("Docker Hub returned an invalid image digest")
        }
        Ok(image)
    }

    async fn call(&self, request: PrivilegedRequest, action: &ContainerAction) -> Result<String> {
        let bytes = serde_json::to_vec(&request)?;
        let response = timeout(container_action_timeout(action), async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket).await?;
            stream.write_all(&bytes).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES as u64 + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() > homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES {
                anyhow::bail!("privileged container response exceeds its limit")
            }
            Ok::<_, anyhow::Error>(serde_json::from_slice::<PrivilegedResponse>(&response)?)
        })
        .await
        .map_err(|_| anyhow::anyhow!("privileged container helper timed out"))??;
        match response {
            PrivilegedResponse::Containers { output } => Ok(output),
            PrivilegedResponse::Rejected { message } => anyhow::bail!("{message}"),
            _ => anyhow::bail!("unexpected privileged container response"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn lifecycle(
        &self,
        runtime: ContainerRuntime,
        action: ContainerAction,
        container: &'static str,
        image: Option<String>,
        ports: Vec<ContainerPort>,
        volumes: Vec<ContainerVolume>,
        environment: Vec<ContainerEnvironment>,
        seed_files: Vec<ContainerSeedFile>,
        command: Vec<String>,
    ) -> Result<String> {
        self.call(
            PrivilegedRequest::Container {
                runtime,
                action: action.clone(),
                id: Some(container.into()),
                runtime_name: Some(container.into()),
                new_id: None,
                image,
                devices: Vec::new(),
                ports,
                volumes,
                environment,
                seed_files,
                tmpfs_mounts: if container == HEADSCALE_CONTAINER_ID
                    && matches!(action, ContainerAction::Create)
                {
                    vec![ContainerTmpfs {
                        mount_path: "/var/run/headscale".into(),
                        size_mib: 16,
                    }]
                } else {
                    Vec::new()
                },
                command,
                network: None,
                confirmation: None,
                expected_runtime_id: None,
                expected_runtime_state: None,
            },
            &action,
        )
        .await
    }

    async fn setup_tailscale(&self, input: TailscaleSetupInput) -> Result<serde_json::Value> {
        let login_server = validated_https_url(&input.login_server)?;
        if !(1024..=65535).contains(&input.socks_port) {
            anyhow::bail!("SOCKS port must be between 1024 and 65535")
        }
        let secret = self
            .secrets
            .get(TAILSCALE_SECRET_NAMESPACE, TAILSCALE_AUTH_KEY_NAME)
            .await?
            .context("Tailscale auth key was not found in SecretStore")?;
        let secret = Zeroizing::new(secret);
        let auth_key = std::str::from_utf8(secret.as_slice())
            .context("Tailscale auth key in SecretStore is not valid UTF-8")?;
        if auth_key.is_empty() || auth_key.len() > 4096 || auth_key.contains('\0') {
            anyhow::bail!("Tailscale auth key in SecretStore has an invalid size")
        }
        let image = self.pin_image("tailscale/tailscale").await?;
        let ports = vec![ContainerPort {
            host_port: input.socks_port,
            container_port: 1055,
            protocol: ContainerPortProtocol::Tcp,
            bind_address: ContainerPortBindAddress::Loopback,
        }];
        let volumes = vec![ContainerVolume {
            name: "state".into(),
            mount_path: "/var/lib/tailscale".into(),
            shared_scope: None,
            read_only: false,
            storage_root: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        }];
        let environment = vec![
            ContainerEnvironment {
                name: "TS_USERSPACE".into(),
                value: "true".into(),
            },
            ContainerEnvironment {
                name: "TS_STATE_DIR".into(),
                value: "/var/lib/tailscale".into(),
            },
            ContainerEnvironment {
                name: "TS_SOCKS5_SERVER".into(),
                value: "0.0.0.0:1055".into(),
            },
            ContainerEnvironment {
                name: "TS_EXTRA_ARGS".into(),
                value: format!("--login-server={login_server}"),
            },
            ContainerEnvironment {
                name: "TS_AUTHKEY".into(),
                value: auth_key.to_owned(),
            },
        ];
        self.lifecycle(
            input.runtime.clone(),
            ContainerAction::PullImage,
            TAILSCALE_CONTAINER_ID,
            Some(image.clone()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .await?;
        self.lifecycle(
            input.runtime.clone(),
            ContainerAction::Create,
            TAILSCALE_CONTAINER_ID,
            Some(image.clone()),
            ports,
            volumes,
            environment,
            Vec::new(),
            Vec::new(),
        )
        .await?;
        if let Err(start_error) = self
            .lifecycle(
                input.runtime.clone(),
                ContainerAction::Start,
                TAILSCALE_CONTAINER_ID,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .await
        {
            let _ = self
                .lifecycle(
                    input.runtime.clone(),
                    ContainerAction::Remove,
                    TAILSCALE_CONTAINER_ID,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
                .await;
            return Err(start_error
                .context("Tailscale container failed to start; managed state was retained"));
        }
        let secret_removed = self
            .secrets
            .delete(TAILSCALE_SECRET_NAMESPACE, TAILSCALE_AUTH_KEY_NAME)
            .await
            .is_ok();
        Ok(serde_json::json!({
            "container": TAILSCALE_CONTAINER_ID,
            "runtime": runtime_name(&input.runtime),
            "mode": "userspace",
            "proxy": format!("127.0.0.1:{}", input.socks_port),
            "image": image,
            "secret_removed_from_secret_store": secret_removed,
            "credential_note": "Use an ephemeral/single-use Tailscale auth key. The container runtime keeps TS_AUTHKEY in its inspect metadata until the container is removed.",
            "limitations": ["SOCKS5 proxy only; no host tunnel interface", "host Tailnet identity enrichment does not include this container"]
        }))
    }

    async fn setup_headscale(&self, input: HeadscaleSetupInput) -> Result<serde_json::Value> {
        let server_url = validated_https_url(&input.server_url)?;
        if !(1024..=65535).contains(&input.host_port) {
            anyhow::bail!("Headscale port must be between 1024 and 65535")
        }
        let image = self.pin_image("headscale/headscale").await?;
        let volumes = vec![
            ContainerVolume {
                name: "config".into(),
                mount_path: "/etc/headscale".into(),
                shared_scope: None,
                read_only: true,
                storage_root: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            },
            ContainerVolume {
                name: "data".into(),
                mount_path: "/var/lib/headscale".into(),
                shared_scope: None,
                read_only: false,
                storage_root: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            },
        ];
        let config = format!(
            "server_url: {}\nlisten_addr: 0.0.0.0:8080\nmetrics_listen_addr: 127.0.0.1:9090\nnoise:\n  private_key_path: /var/lib/headscale/noise_private.key\nprefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\nderp:\n  urls:\n    - https://controlplane.tailscale.com/derpmap/default\ndatabase:\n  type: sqlite\n  sqlite:\n    path: /var/lib/headscale/db.sqlite\nunix_socket: /var/run/headscale/headscale.sock\ndns:\n  magic_dns: false\n  override_local_dns: false\n",
            serde_json::to_string(&server_url)?
        );
        let ports = vec![ContainerPort {
            host_port: input.host_port,
            container_port: 8080,
            protocol: ContainerPortProtocol::Tcp,
            bind_address: ContainerPortBindAddress::Loopback,
        }];
        self.lifecycle(
            input.runtime.clone(),
            ContainerAction::PullImage,
            HEADSCALE_CONTAINER_ID,
            Some(image.clone()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .await?;
        self.lifecycle(
            input.runtime.clone(),
            ContainerAction::Create,
            HEADSCALE_CONTAINER_ID,
            Some(image.clone()),
            ports,
            volumes,
            Vec::new(),
            vec![ContainerSeedFile {
                volume_name: "config".into(),
                filename: "config.yaml".into(),
                contents: config,
            }],
            vec!["serve".into()],
        )
        .await?;
        if let Err(start_error) = self
            .lifecycle(
                input.runtime.clone(),
                ContainerAction::Start,
                HEADSCALE_CONTAINER_ID,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .await
        {
            let _ = self
                .lifecycle(
                    input.runtime.clone(),
                    ContainerAction::Remove,
                    HEADSCALE_CONTAINER_ID,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
                .await;
            return Err(start_error
                .context("Headscale container failed to start; config and data were retained"));
        }
        Ok(serde_json::json!({
            "container": HEADSCALE_CONTAINER_ID,
            "runtime": runtime_name(&input.runtime),
            "server_url": server_url,
            "bind": format!("127.0.0.1:{}", input.host_port),
            "image": image,
            "image_version": "0.29.8",
            "limitations": ["loopback-only; publish through an authorized reverse proxy after review", "no Headscale user or preauth key is created", "Tailscale client enrollment requires a single-use auth key stored in SecretStore", "config schema is pinned to Headscale 0.29.8", "runtime socket uses a bounded HomeKhelper tmpfs"]
        }))
    }
}

fn runtime_name(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => "docker",
        ContainerRuntime::Podman => "podman",
    }
}

fn validated_https_url(value: &str) -> Result<String> {
    let url = Url::parse(value).context("parse HTTPS URL")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        anyhow::bail!("URL must use HTTPS and cannot contain credentials, query, or fragment")
    }
    Ok(url.to_string().trim_end_matches('/').to_owned())
}

#[async_trait]
impl PolicyProvider for TailnetPolicyPlugin {
    fn id(&self) -> &str {
        "vpn.tailnet"
    }
    async fn enrich_context(&self, _: &Subject, request: &mut PolicyRequest) -> Result<()> {
        let Some(source_ip) = request
            .context
            .get("source_ip")
            .and_then(|value| value.parse::<IpAddr>().ok())
        else {
            return Ok(());
        };
        let Some(identity) = self.resolver.resolve_source(source_ip).await? else {
            return Ok(());
        };
        if let Some(login) = identity.login {
            request.context.insert("network_login".into(), login);
        }
        if let Some(node) = identity.node {
            request.context.insert("network_node".into(), node);
        }
        if !identity.tags.is_empty() {
            request
                .context
                .insert("network_tags".into(), identity.tags.join(","));
        }
        Ok(())
    }
    async fn evaluate(&self, _: &Subject, _: &PolicyRequest) -> Result<Option<PolicyDecision>> {
        Ok(None)
    }
}

#[async_trait]
impl Plugin for TailnetPolicyPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.tailnet".into(),
            name: "Tailnet policy bridge".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/tailnet-policy".into(),
            title: "Tailnet ACL".into(),
            icon: "network".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        let mut operations = vec![PluginOperation {
            id: "status".into(),
            title: "Read Tailnet status".into(),
            description: "Read bounded local Tailscale or Headscale client status on demand; no identity is accepted from browser input."
                .into(),
            kind: OperationKind::Query,
            capability: "tailnet.view".into(),
            input_example: serde_json::json!({}),
        }];
        if self.provisioner.is_some() {
            operations.extend([
                PluginOperation {
                    id: "store_client_auth_key".into(),
                    title: "Store Tailscale auth key".into(),
                    description: "Store an ephemeral, single-use Tailscale preauth key in SecretStore for one client enrollment. The value is not returned or stored in SQLite.".into(),
                    kind: OperationKind::Command,
                    capability: "vpn.tailnet.manage".into(),
                    input_example: serde_json::json!({"auth_secret":""}),
                },
                PluginOperation {
                    id: "setup_client".into(),
                    title: "Set up Tailscale client".into(),
                    description: "Enroll an official Tailscale userspace container using a single-use auth key stored in SecretStore. It exposes only a loopback SOCKS5 proxy; the runtime retains TS_AUTHKEY in container metadata.".into(),
                    kind: OperationKind::Command,
                    capability: "vpn.tailnet.manage".into(),
                    input_example: serde_json::json!({"runtime":"docker","login_server":"https://control.example.net","socks_port":1055}),
                },
                PluginOperation {
                    id: "setup_headscale".into(),
                    title: "Set up Headscale server".into(),
                    description: "Prepare the official Headscale server with generated config and persistent data. This does not create an initial user or preauth key; client enrollment still requires a single-use key stored in SecretStore. Its host binding remains loopback-only.".into(),
                    kind: OperationKind::Command,
                    capability: "vpn.tailnet.manage".into(),
                    input_example: serde_json::json!({"runtime":"docker","server_url":"https://control.example.net","host_port":8080}),
                },
                PluginOperation {
                    id: "client_status".into(),
                    title: "Tailscale container status".into(),
                    description: "Read the lifecycle state of HomeKhelper's fixed Tailscale container.".into(),
                    kind: OperationKind::Query,
                    capability: "tailnet.view".into(),
                    input_example: serde_json::json!({"runtime":"docker"}),
                },
                PluginOperation {
                    id: "headscale_status".into(),
                    title: "Headscale container status".into(),
                    description: "Read the lifecycle state of HomeKhelper's fixed Headscale container.".into(),
                    kind: OperationKind::Query,
                    capability: "tailnet.view".into(),
                    input_example: serde_json::json!({"runtime":"docker"}),
                },
                PluginOperation {
                    id: "stop_client".into(),
                    title: "Stop Tailscale client".into(),
                    description: "Stop the managed Tailscale container while retaining its enrollment state.".into(),
                    kind: OperationKind::Command,
                    capability: "vpn.tailnet.manage".into(),
                    input_example: serde_json::json!({"runtime":"docker"}),
                },
                PluginOperation {
                    id: "remove_client".into(),
                    title: "Remove Tailscale client".into(),
                    description: "Remove the managed Tailscale container but retain its persistent state volume.".into(),
                    kind: OperationKind::Command,
                    capability: "vpn.tailnet.manage".into(),
                    input_example: serde_json::json!({"runtime":"docker"}),
                },
                PluginOperation {
                    id: "stop_headscale".into(),
                    title: "Stop Headscale".into(),
                    description: "Stop the managed Headscale container while preserving config and database.".into(),
                    kind: OperationKind::Command,
                    capability: "vpn.tailnet.manage".into(),
                    input_example: serde_json::json!({"runtime":"docker"}),
                },
                PluginOperation {
                    id: "remove_headscale".into(),
                    title: "Remove Headscale".into(),
                    description: "Remove the managed Headscale container but retain its configuration and database volumes.".into(),
                    kind: OperationKind::Command,
                    capability: "vpn.tailnet.manage".into(),
                    input_example: serde_json::json!({"runtime":"docker"}),
                },
            ]);
        }
        operations
    }
    fn operation_resource(&self, operation: &str, _: &serde_json::Value) -> Result<String> {
        if self
            .operations()
            .iter()
            .any(|candidate| candidate.id == operation)
        {
            Ok("plugin:vpn.tailnet".into())
        } else {
            anyhow::bail!("unknown tailnet operation")
        }
    }
    fn allows_scheduled_operation(&self, _operation: &str) -> bool {
        false
    }
    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        let runtime = serde_json::json!({
            "type": "string",
            "enum": ["docker", "podman"],
            "description": "Select the already installed container runtime."
        });
        let properties = match operation {
            "store_client_auth_key" => serde_json::json!({
                "auth_secret": {"type":"string", "description":"Ephemeral/single-use Tailscale preauth key. Stored in SecretStore and never returned."}
            }),
            "setup_client" => serde_json::json!({
                "runtime": runtime,
                "login_server": {"type":"string", "description":"HTTPS control URL; use the Headscale server URL for a self-hosted control plane."},
                "socks_port": {"type":"integer", "format":"uint16", "description":"Loopback-only host port for the userspace SOCKS5 proxy (1024–65535)."}
            }),
            "setup_headscale" => serde_json::json!({
                "runtime": runtime,
                "server_url": {"type":"string", "description":"HTTPS URL clients will use after an authorized reverse proxy publishes this loopback-only server."},
                "host_port": {"type":"integer", "format":"uint16", "description":"Initial loopback-only HTTP port (1024–65535)."}
            }),
            "client_status" | "headscale_status" | "stop_client" | "remove_client"
            | "stop_headscale" | "remove_headscale" => {
                serde_json::json!({"runtime": runtime})
            }
            "status" => serde_json::json!({}),
            _ => return None,
        };
        let required = match operation {
            "store_client_auth_key" => serde_json::json!(["auth_secret"]),
            "setup_client" => serde_json::json!(["runtime", "login_server"]),
            "setup_headscale" => serde_json::json!(["runtime", "server_url"]),
            "client_status" | "headscale_status" | "stop_client" | "remove_client"
            | "stop_headscale" | "remove_headscale" => {
                serde_json::json!(["runtime"])
            }
            _ => serde_json::json!([]),
        };
        Some(serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties":properties,
            "required":required
        }))
    }
    async fn authorization_requirements(
        &self,
        operation: &str,
        _input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        if !matches!(
            operation,
            "store_client_auth_key"
                | "setup_client"
                | "setup_headscale"
                | "stop_client"
                | "remove_client"
                | "stop_headscale"
                | "remove_headscale"
        ) {
            return Ok(Vec::new());
        }
        if operation == "store_client_auth_key" {
            return Ok(vec![InvocationAuthorizationRequest {
                resource: format!("secret:{TAILSCALE_SECRET_NAMESPACE}/{TAILSCALE_AUTH_KEY_NAME}"),
                action: "secret.write".into(),
            }]);
        }
        let container = match operation {
            "setup_client" | "stop_client" | "remove_client" => TAILSCALE_CONTAINER_ID,
            "setup_headscale" | "stop_headscale" | "remove_headscale" => HEADSCALE_CONTAINER_ID,
            _ => unreachable!(),
        };
        let mut requirements = vec![InvocationAuthorizationRequest {
            resource: format!("container:{container}"),
            action: "containers.manage".into(),
        }];
        if operation == "setup_client" {
            requirements.push(InvocationAuthorizationRequest {
                resource: format!("secret:{TAILSCALE_SECRET_NAMESPACE}/{TAILSCALE_AUTH_KEY_NAME}"),
                action: "secret.use".into(),
            });
        }
        Ok(requirements)
    }
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation == "status" {
            let Some(resolver) = self.status_resolver.as_ref() else {
                return Ok(serde_json::json!({
                    "available": false,
                    "source": "host_cli",
                    "reason": "host Tailscale CLI is not configured; managed container status is available separately"
                }));
            };
            return Ok(serde_json::to_value(resolver.status().await?.snapshot())?);
        }
        let provisioner = self
            .provisioner
            .as_ref()
            .context("Tailnet container provisioning is not configured")?;
        match operation {
            "store_client_auth_key" => {
                let input: StoreTailscaleAuthKeyInput = serde_json::from_value(input)?;
                let auth_secret = Zeroizing::new(input.auth_secret);
                if auth_secret.is_empty() || auth_secret.len() > 4096 || auth_secret.contains('\0')
                {
                    anyhow::bail!("Tailscale auth key must contain 1–4096 bytes")
                }
                let resource =
                    format!("secret:{TAILSCALE_SECRET_NAMESPACE}/{TAILSCALE_AUTH_KEY_NAME}");
                revalidate(&context, &resource, "secret.write").await?;
                provisioner
                    .secrets
                    .rotate(
                        TAILSCALE_SECRET_NAMESPACE,
                        TAILSCALE_AUTH_KEY_NAME,
                        auth_secret.as_bytes(),
                    )
                    .await?;
                Ok(serde_json::json!({"stored":true,"secret_store_only":true}))
            }
            "setup_client" => {
                let input: TailscaleSetupInput = serde_json::from_value(input)?;
                revalidate(
                    &context,
                    "container:homekhelper-tailscale",
                    "containers.manage",
                )
                .await?;
                revalidate(
                    &context,
                    &format!("secret:{TAILSCALE_SECRET_NAMESPACE}/{TAILSCALE_AUTH_KEY_NAME}"),
                    "secret.use",
                )
                .await?;
                provisioner.setup_tailscale(input).await
            }
            "setup_headscale" => {
                let input: HeadscaleSetupInput = serde_json::from_value(input)?;
                revalidate(
                    &context,
                    "container:homekhelper-headscale",
                    "containers.manage",
                )
                .await?;
                provisioner.setup_headscale(input).await
            }
            "client_status" => {
                let input: RuntimeInput = serde_json::from_value(input)?;
                container_status(provisioner, input.runtime, TAILSCALE_CONTAINER_ID).await
            }
            "headscale_status" => {
                let input: RuntimeInput = serde_json::from_value(input)?;
                container_status(provisioner, input.runtime, HEADSCALE_CONTAINER_ID).await
            }
            "stop_client" | "remove_client" | "stop_headscale" | "remove_headscale" => {
                let input: RuntimeInput = serde_json::from_value(input)?;
                let (container, action) = match operation {
                    "stop_client" => (TAILSCALE_CONTAINER_ID, ContainerAction::Stop),
                    "remove_client" => (TAILSCALE_CONTAINER_ID, ContainerAction::Remove),
                    "stop_headscale" => (HEADSCALE_CONTAINER_ID, ContainerAction::Stop),
                    "remove_headscale" => (HEADSCALE_CONTAINER_ID, ContainerAction::Remove),
                    _ => unreachable!(),
                };
                revalidate(
                    &context,
                    &format!("container:{container}"),
                    "containers.manage",
                )
                .await?;
                provisioner
                    .lifecycle(
                        input.runtime.clone(),
                        action,
                        container,
                        None,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    )
                    .await?;
                Ok(
                    serde_json::json!({"container": container, "state": if operation.starts_with("stop") {"stopped"} else {"removed"}, "managed_data_retained": true}),
                )
            }
            _ => anyhow::bail!("unknown tailnet operation"),
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation != "status" {
            anyhow::bail!("this Tailnet operation requires its central authorization context")
        }
        let Some(resolver) = self.status_resolver.as_ref() else {
            anyhow::bail!(
                "host Tailscale CLI is not configured; use client_status or headscale_status"
            )
        };
        if !input.is_object() || input.as_object().is_some_and(|object| !object.is_empty()) {
            anyhow::bail!("Tailnet status takes no input")
        }
        Ok(serde_json::to_value(resolver.status().await?.snapshot())?)
    }
}

async fn revalidate(context: &InvocationContext, resource: &str, action: &str) -> Result<()> {
    if !context.revalidate(resource, action).await? {
        anyhow::bail!("HomeKhelper policy denied {action} on {resource}")
    }
    Ok(())
}

async fn container_status(
    provisioner: &TailnetContainerProvisioner,
    runtime: ContainerRuntime,
    container: &'static str,
) -> Result<serde_json::Value> {
    let output = provisioner
        .lifecycle(
            runtime.clone(),
            ContainerAction::Inspect,
            container,
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .await?;
    let state: serde_json::Value =
        serde_json::from_str(&output).context("parse container lifecycle status")?;
    Ok(
        serde_json::json!({"container": container, "runtime": runtime_name(&runtime), "status": state}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Clone)]
    struct TestResolver(Option<TailnetIdentity>);
    #[async_trait]
    impl TailnetIdentityResolver for TestResolver {
        async fn resolve_source(&self, _: IpAddr) -> Result<Option<TailnetIdentity>> {
            Ok(self.0.clone())
        }
    }
    fn subject() -> Subject {
        Subject {
            id: uuid::Uuid::nil(),
            username: "alice".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        }
    }
    #[tokio::test]
    async fn verified_tailnet_identity_enriches_context() {
        let plugin = TailnetPolicyPlugin::new(Arc::new(TestResolver(Some(TailnetIdentity {
            login: Some("alice@example.test".into()),
            node: Some("node:alice-laptop".into()),
            tags: vec!["tag:family".into(), "tag:media".into()],
        }))));
        let mut request = PolicyRequest {
            resource: "share:photos".into(),
            action: "share.connect".into(),
            context: [("source_ip".into(), "100.64.0.12".into())]
                .into_iter()
                .collect(),
        };
        plugin
            .enrich_context(&subject(), &mut request)
            .await
            .unwrap();
        assert_eq!(
            request.context.get("network_login").map(String::as_str),
            Some("alice@example.test")
        );
        assert_eq!(
            request.context.get("network_node").map(String::as_str),
            Some("node:alice-laptop")
        );
        assert_eq!(
            request.context.get("network_tags").map(String::as_str),
            Some("tag:family,tag:media")
        );
    }
    #[test]
    fn status_maps_only_verified_source_node() {
        let status: TailnetStatus = serde_json::from_str(r#"{"Self":{"ID":"self","TailscaleIPs":["100.64.0.1"]},"Peer":{"peer":{"ID":"peer-id","TailscaleIPs":["100.64.0.12"],"LoginName":"alice@example.test","Tags":["tag:family","tag:family"]}}}"#).unwrap();
        let identity = status
            .identity_for("100.64.0.12".parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(identity.node.as_deref(), Some("node:peer-id"));
        assert_eq!(identity.login.as_deref(), Some("alice@example.test"));
        assert_eq!(identity.tags, ["tag:family"]);
        assert!(
            status
                .identity_for("100.64.0.99".parse().unwrap())
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn status_snapshot_exposes_only_routing_safe_summary() {
        let status: TailnetStatus = serde_json::from_str(
            r#"{"BackendState":"Running","Self":{"ID":"self-id","TailscaleIPs":["100.64.0.1"]},"Peer":{"peer-a":{"ID":"a","TailscaleIPs":["100.64.0.2"]},"peer-b":{"ID":"b","TailscaleIPs":["100.64.0.3"]}}}"#,
        )
        .unwrap();
        assert_eq!(
            status.snapshot(),
            TailnetStatusSnapshot {
                backend_state: Some("Running".into()),
                self_node: Some("node:self-id".into()),
                peers: 2,
            }
        );
    }
    #[test]
    fn status_accepts_headscale_null_tags() {
        let status: TailnetStatus = serde_json::from_str(
            r#"{"Self":{"ID":"headscale-node","TailscaleIPs":["100.64.0.1"],"Tags":null}}"#,
        )
        .unwrap();
        let identity = status
            .identity_for("100.64.0.1".parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(identity.node.as_deref(), Some("node:headscale-node"));
        assert!(identity.tags.is_empty());
    }
    #[test]
    fn status_accepts_headscale_without_peers() {
        let status: TailnetStatus = serde_json::from_str(
            r#"{"Self":{"ID":"headscale-node","TailscaleIPs":["100.64.0.1"]},"Peer":null}"#,
        )
        .unwrap();
        assert_eq!(
            status
                .identity_for("100.64.0.1".parse().unwrap())
                .unwrap()
                .unwrap()
                .node
                .as_deref(),
            Some("node:headscale-node")
        );
    }
    #[test]
    fn only_tailscale_ranges_trigger_resolution() {
        assert!(is_tailnet_ip("100.64.0.1".parse().unwrap()));
        assert!(is_tailnet_ip("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!is_tailnet_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_tailnet_ip("192.168.1.2".parse().unwrap()));
    }

    #[test]
    fn setup_urls_require_clean_https_origin() {
        assert_eq!(
            validated_https_url("https://control.example.test/").unwrap(),
            "https://control.example.test"
        );
        for invalid in [
            "http://control.example.test",
            "https://user:password@control.example.test",
            "https://control.example.test/path?query=yes",
            "https://control.example.test/#fragment",
            "not a url",
        ] {
            assert!(validated_https_url(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[tokio::test]
    async fn client_setup_declares_central_container_and_secret_authorization() {
        let plugin = TailnetPolicyPlugin::default();
        let schema = plugin.operation_input_schema("setup_client").unwrap();
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"]["runtime"]["enum"],
            serde_json::json!(["docker", "podman"])
        );
        assert_eq!(schema["properties"]["login_server"]["type"], "string");
        assert_eq!(
            plugin
                .operation_input_schema("store_client_auth_key")
                .unwrap()["properties"]["auth_secret"]["type"],
            "string"
        );
        let requirements = plugin
            .authorization_requirements(
                "setup_client",
                &serde_json::json!({"login_server":"https://control.example.test"}),
            )
            .await
            .unwrap();
        assert_eq!(requirements.len(), 2);
        assert_eq!(requirements[0].resource, "container:homekhelper-tailscale");
        assert_eq!(requirements[0].action, "containers.manage");
        assert_eq!(
            requirements[1].resource,
            "secret:vpn.tailnet/client-auth-key"
        );
        assert_eq!(requirements[1].action, "secret.use");
        let store_requirements = plugin
            .authorization_requirements(
                "store_client_auth_key",
                &serde_json::json!({"auth_secret":"one-time-key"}),
            )
            .await
            .unwrap();
        assert_eq!(store_requirements.len(), 1);
        assert_eq!(
            store_requirements[0].resource,
            "secret:vpn.tailnet/client-auth-key"
        );
        assert_eq!(store_requirements[0].action, "secret.write");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn command_resolver_parses_status_once_then_uses_its_short_cache() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            time::{SystemTime, UNIX_EPOCH},
        };

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-tailnet-status-{nonce}"));
        fs::create_dir_all(&root).unwrap();
        let command = root.join("tailscale-status");
        fs::write(
            &command,
            "#!/bin/sh\nprintf '%s\\n' '{\"Peer\":{\"peer\":{\"ID\":\"peer-id\",\"TailscaleIPs\":[\"100.64.0.12\"],\"Tags\":[\"tag:family\"]}}}'\n",
        )
        .unwrap();
        fs::set_permissions(&command, fs::Permissions::from_mode(0o700)).unwrap();

        let resolver = CommandTailnetResolver::new(&command);
        let source = "100.64.0.12".parse().unwrap();
        assert_eq!(
            resolver
                .resolve_source(source)
                .await
                .unwrap()
                .unwrap()
                .node
                .as_deref(),
            Some("node:peer-id")
        );
        fs::remove_file(&command).unwrap();
        // The command is gone, so this successful second lookup proves that the cache rather
        // than a permanent polling task supplies a recent identity.
        assert!(resolver.resolve_source(source).await.unwrap().is_some());
        fs::remove_dir_all(root).unwrap();
    }
}
