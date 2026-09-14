use anyhow::{Context, Result};
use async_trait::async_trait;
use homekhelper_auth::Subject;
use homekhelper_core::{PolicyDecision, PolicyProvider, PolicyRequest};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{process::Command, sync::Mutex, time::timeout};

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
        }
    }
    pub fn with_status_command(executable: impl Into<PathBuf>) -> Self {
        let resolver = Arc::new(CommandTailnetResolver::new(executable));
        Self {
            resolver: resolver.clone(),
            status_resolver: Some(resolver),
        }
    }
}

#[async_trait]
impl PolicyProvider for TailnetPolicyPlugin {
    fn id(&self) -> &str {
        "network.tailnet-policy"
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
            id: "network.tailnet-policy".into(),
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
        vec![PluginOperation {
            id: "status".into(),
            title: "Read Tailnet status".into(),
            description: "Read bounded local Tailscale or Headscale client status on demand; no identity is accepted from browser input."
                .into(),
            kind: OperationKind::Query,
            capability: "tailnet.view".into(),
            input_example: serde_json::json!({}),
        }]
    }
    fn operation_resource(&self, operation: &str, _: &serde_json::Value) -> Result<String> {
        if operation == "status" {
            Ok("plugin:network.tailnet-policy".into())
        } else {
            anyhow::bail!("unknown tailnet operation")
        }
    }
    async fn invoke(&self, operation: &str, _: serde_json::Value) -> Result<serde_json::Value> {
        if operation != "status" {
            anyhow::bail!("unknown tailnet operation")
        }
        let Some(resolver) = self.status_resolver.as_ref() else {
            anyhow::bail!("Tailnet status provider is not configured")
        };
        Ok(serde_json::to_value(resolver.status().await?.snapshot())?)
    }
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
