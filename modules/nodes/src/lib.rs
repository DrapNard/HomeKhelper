use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    sync::RwLock,
    time::{SystemTime, UNIX_EPOCH},
};

pub const CONFIG_NAMESPACE: &str = "nodes.config";
const PEERS_NAMESPACE: &str = "nodes.peers";
const ENDPOINTS_NAMESPACE: &str = "nodes.endpoints";
pub const CONFIG_KEY: &str = "current";
pub const ENDPOINT_ADVERTISEMENT_VERSION: u32 = 1;
const MAX_ENDPOINT_LIFETIME_SECONDS: u64 = 300;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeMode {
    Mesh,
    MasterSlave,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodeConfiguration {
    pub mode: NodeMode,
    pub local_node_id: String,
    /// In master/slave mode this identifies the policy authority. In mesh mode it is forbidden.
    pub master_node_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodePeer {
    pub node_id: String,
    /// Hex-encoded Ed25519 public identity key. Private enrollment material intentionally never
    /// belongs in this SQLite-backed configuration model.
    pub identity_public_key: String,
    pub revoked: bool,
}

/// Read the core-owned mode configuration for a provider without duplicating its storage schema.
/// Providers may act only when this returns their expected mode.
pub fn configured_mode(state: &StateStore) -> Result<Option<NodeConfiguration>> {
    state
        .get(CONFIG_NAMESPACE, CONFIG_KEY)?
        .map(|value| serde_json::from_str(&value).map_err(Into::into))
        .transpose()
}

/// A signed, short-lived hint for routing a client to a healthy node. It is never a grant of
/// resource access: the receiving endpoint must authorize the request independently.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodeEndpointAdvertisement {
    pub version: u32,
    pub node_id: String,
    pub resource: String,
    pub endpoint: String,
    pub latency_millis: u32,
    pub expires_at_unix_seconds: u64,
    /// Hex-encoded Ed25519 signature over the canonical wire fields below.
    pub signature: String,
}

#[derive(Default)]
pub struct NodesPlugin {
    state: RwLock<Option<StateStore>>,
}

impl NodesPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("node state lock is poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("nodes plugin is not initialized"))
    }

    fn configuration(&self) -> Result<Option<NodeConfiguration>> {
        configured_mode(&self.store()?)
    }

    fn peers(&self) -> Result<Vec<NodePeer>> {
        let mut peers: Vec<NodePeer> = self
            .store()?
            .list(PEERS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        peers.sort_by(|left, right| left.node_id.cmp(&right.node_id));
        Ok(peers)
    }

    fn validate_configuration(configuration: &NodeConfiguration) -> Result<()> {
        validate_node_id(&configuration.local_node_id)?;
        match (&configuration.mode, &configuration.master_node_id) {
            (NodeMode::Mesh, None) => Ok(()),
            (NodeMode::Mesh, Some(_)) => bail!("mesh mode cannot declare a master node"),
            (NodeMode::MasterSlave, Some(master)) => validate_node_id(master),
            (NodeMode::MasterSlave, None) => bail!("master/slave mode requires a master node"),
        }
    }

    fn validate_peer(&self, peer: &NodePeer) -> Result<()> {
        validate_node_id(&peer.node_id)?;
        validate_public_key(&peer.identity_public_key)?;
        if self
            .configuration()?
            .is_some_and(|configuration| configuration.local_node_id == peer.node_id)
        {
            bail!("local node cannot be added as a peer")
        }
        Ok(())
    }

    fn peer(&self, node_id: &str) -> Result<NodePeer> {
        validate_node_id(node_id)?;
        self.store()?
            .get(PEERS_NAMESPACE, node_id)?
            .context("node peer does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    fn endpoint_advertisements(&self, node_id: &str) -> Result<Vec<NodeEndpointAdvertisement>> {
        self.store()?
            .get(ENDPOINTS_NAMESPACE, node_id)?
            .map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
            .map(|entries| entries.unwrap_or_default())
    }

    fn upsert_endpoint_advertisement(
        &self,
        advertisement: NodeEndpointAdvertisement,
    ) -> Result<()> {
        let mut entries = self.endpoint_advertisements(&advertisement.node_id)?;
        entries.retain(|entry| entry.resource != advertisement.resource);
        entries.push(advertisement.clone());
        entries.sort_by(|left, right| left.resource.cmp(&right.resource));
        self.store()?.put(
            ENDPOINTS_NAMESPACE,
            &advertisement.node_id,
            &serde_json::to_string(&entries)?,
        )
    }

    fn select_endpoint(
        &self,
        resource: &str,
        now: u64,
    ) -> Result<Option<NodeEndpointAdvertisement>> {
        validate_resource(resource)?;
        let mut candidates = Vec::new();
        for peer in self.peers()? {
            if peer.revoked {
                continue;
            }
            candidates.extend(
                self.endpoint_advertisements(&peer.node_id)?
                    .into_iter()
                    .filter(|advertisement| {
                        advertisement.resource == resource
                            && advertisement.expires_at_unix_seconds > now
                    }),
            );
        }
        candidates.sort_by(|left, right| {
            left.latency_millis
                .cmp(&right.latency_millis)
                .then(left.node_id.cmp(&right.node_id))
        });
        Ok(candidates.into_iter().next())
    }
}

fn validate_node_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("node identifier is not portable")
    }
    Ok(())
}

fn validate_public_key(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("node identity key must be a 32-byte hexadecimal public key")
    }
    Ok(())
}

fn validate_resource(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-' | b'/')
        })
    {
        bail!("node endpoint resource is invalid")
    }
    Ok(())
}

fn advertisement_signing_bytes(advertisement: &NodeEndpointAdvertisement) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        advertisement.version,
        advertisement.node_id,
        advertisement.resource,
        advertisement.endpoint,
        advertisement.latency_millis,
        advertisement.expires_at_unix_seconds,
    )
    .into_bytes()
}

fn now_unix_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock is before Unix epoch"))?
        .as_secs())
}

fn validate_advertisement(
    advertisement: &NodeEndpointAdvertisement,
    peer: &NodePeer,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot advertise endpoints")
    }
    if advertisement.version != ENDPOINT_ADVERTISEMENT_VERSION
        || advertisement.node_id != peer.node_id
    {
        bail!("node endpoint advertisement has an incompatible identity or version")
    }
    validate_resource(&advertisement.resource)?;
    let endpoint = url::Url::parse(&advertisement.endpoint)
        .map_err(|_| anyhow!("node endpoint URL is invalid"))?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        bail!("node endpoint must be an absolute HTTPS URL without credentials")
    }
    if advertisement.expires_at_unix_seconds <= now
        || advertisement.expires_at_unix_seconds > now + MAX_ENDPOINT_LIFETIME_SECONDS
    {
        bail!("node endpoint advertisement expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&advertisement.signature, "node endpoint signature")?;
    verifying_key
        .verify(
            &advertisement_signing_bytes(advertisement),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("node endpoint signature does not match peer identity"))
}

fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        bail!("{label} is invalid")
    }
    let mut output = [0_u8; N];
    for (index, byte) in output.iter_mut().enumerate() {
        let pair = &value[index * 2..index * 2 + 2];
        *byte = u8::from_str_radix(pair, 16).map_err(|_| anyhow!("{label} is invalid"))?;
    }
    Ok(output)
}

#[async_trait]
impl Plugin for NodesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.core".into(),
            name: "Nodes".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("node state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/nodes".into(),
            title: "Nodes".into(),
            icon: "network".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "status".into(),
                title: "Read node configuration".into(),
                description: "List configured node membership and revocation state without network activity."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "configure".into(),
                title: "Configure node mode".into(),
                description: "Configure mesh or master/slave policy authority; this does not create a tunnel."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"mode":"mesh","local_node_id":"home-a","master_node_id":null}),
            },
            PluginOperation {
                id: "upsert_peer".into(),
                title: "Add or update node peer".into(),
                description: "Persist a peer's public identity and membership state; no peer is contacted."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","identity_public_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revoked":false}),
            },
            PluginOperation {
                id: "revoke_peer".into(),
                title: "Revoke node peer".into(),
                description: "Mark a peer revoked. Future transport plugins must fail closed for revoked peers."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "remove_peer".into(),
                title: "Remove node peer".into(),
                description: "Remove an enrolled peer record without changing any tunnel provider."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "publish_endpoint".into(),
                title: "Publish signed node endpoint".into(),
                description: "Accept a peer-signed, short-lived HTTPS endpoint hint; it never grants resource access."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"version":1,"node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin","latency_millis":12,"expires_at_unix_seconds":1900000000,"signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "select_endpoint".into(),
                title: "Select nearest valid endpoint".into(),
                description: "Return the lowest-latency non-revoked, non-expired signed endpoint hint. Authorization remains at the selected endpoint."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.endpoints.view".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "status" | "configure" => Ok("plugin:nodes.core".into()),
            "upsert_peer" | "revoke_peer" | "remove_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                Ok(format!("node:{id}"))
            }
            "publish_endpoint" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                Ok(format!("node:{id}"))
            }
            "select_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_resource(resource)?;
                Ok(format!("node-endpoint:{resource}"))
            }
            _ => bail!("unknown nodes operation"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "status" => Ok(serde_json::json!({
                "configuration": self.configuration()?,
                "peers": self.peers()?,
            })),
            "configure" => {
                let configuration: NodeConfiguration = serde_json::from_value(input)?;
                Self::validate_configuration(&configuration)?;
                self.store()?.put(
                    CONFIG_NAMESPACE,
                    CONFIG_KEY,
                    &serde_json::to_string(&configuration)?,
                )?;
                Ok(serde_json::to_value(configuration)?)
            }
            "upsert_peer" => {
                let mut peer: NodePeer = serde_json::from_value(input)?;
                self.validate_peer(&peer)?;
                peer.identity_public_key.make_ascii_lowercase();
                self.store()?.put(
                    PEERS_NAMESPACE,
                    &peer.node_id,
                    &serde_json::to_string(&peer)?,
                )?;
                Ok(serde_json::to_value(peer)?)
            }
            "revoke_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                let mut peer: NodePeer = self
                    .store()?
                    .get(PEERS_NAMESPACE, id)?
                    .ok_or_else(|| anyhow!("node peer does not exist"))
                    .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
                peer.revoked = true;
                self.store()?
                    .put(PEERS_NAMESPACE, id, &serde_json::to_string(&peer)?)?;
                Ok(serde_json::to_value(peer)?)
            }
            "remove_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                self.store()?.delete(PEERS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "publish_endpoint" => {
                let advertisement: NodeEndpointAdvertisement = serde_json::from_value(input)?;
                let peer = self.peer(&advertisement.node_id)?;
                validate_advertisement(&advertisement, &peer, now_unix_seconds()?)?;
                self.upsert_endpoint_advertisement(advertisement.clone())?;
                Ok(serde_json::to_value(advertisement)?)
            }
            "select_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                Ok(serde_json::to_value(
                    self.select_endpoint(resource, now_unix_seconds()?)?,
                )?)
            }
            _ => bail!("unknown nodes operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use homekhelper_events::EventBus;

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn advertisement(
        signing_key: &SigningKey,
        node_id: &str,
        resource: &str,
        endpoint: &str,
        latency_millis: u32,
        expires_at_unix_seconds: u64,
    ) -> NodeEndpointAdvertisement {
        let mut advertisement = NodeEndpointAdvertisement {
            version: ENDPOINT_ADVERTISEMENT_VERSION,
            node_id: node_id.into(),
            resource: resource.into(),
            endpoint: endpoint.into(),
            latency_millis,
            expires_at_unix_seconds,
            signature: String::new(),
        };
        advertisement.signature = hex_encode(
            &signing_key
                .sign(&advertisement_signing_bytes(&advertisement))
                .to_bytes(),
        );
        advertisement
    }

    #[test]
    fn mode_rules_and_public_identity_format_are_strict() {
        assert!(
            NodesPlugin::validate_configuration(&NodeConfiguration {
                mode: NodeMode::Mesh,
                local_node_id: "home-a".into(),
                master_node_id: None,
            })
            .is_ok()
        );
        assert!(
            NodesPlugin::validate_configuration(&NodeConfiguration {
                mode: NodeMode::Mesh,
                local_node_id: "home-a".into(),
                master_node_id: Some("home-b".into()),
            })
            .is_err()
        );
        assert!(
            NodesPlugin::validate_configuration(&NodeConfiguration {
                mode: NodeMode::MasterSlave,
                local_node_id: "home-a".into(),
                master_node_id: None,
            })
            .is_err()
        );
        assert!(validate_public_key(&"a".repeat(64)).is_ok());
        assert!(validate_public_key("not-a-key").is_err());
    }

    #[test]
    fn operation_resources_are_individual_node_resources() {
        let plugin = NodesPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("revoke_peer", &serde_json::json!({"node_id":"home-b"}))
                .unwrap(),
            "node:home-b"
        );
        assert!(
            plugin
                .operation_resource("revoke_peer", &serde_json::json!({"node_id":"../unsafe"}))
                .is_err()
        );
    }

    #[tokio::test]
    async fn membership_and_revocation_are_persisted_in_state() {
        let plugin = NodesPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"master_slave",
                    "local_node_id":"home-a",
                    "master_node_id":"home-a",
                }),
            )
            .await
            .unwrap();
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id":"home-b",
                    "identity_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "revoked":false,
                }),
            )
            .await
            .unwrap();
        plugin
            .invoke("revoke_peer", serde_json::json!({"node_id":"home-b"}))
            .await
            .unwrap();
        let status = plugin
            .invoke("status", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(status["configuration"]["mode"], "master_slave");
        assert_eq!(status["peers"][0]["node_id"], "home-b");
        assert_eq!(status["peers"][0]["revoked"], true);
        assert_eq!(
            status["peers"][0]["identity_public_key"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[tokio::test]
    async fn only_valid_non_revoked_signed_endpoints_are_selected_by_latency() {
        let plugin = NodesPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        let near_key = SigningKey::from_bytes(&[7; 32]);
        let far_key = SigningKey::from_bytes(&[8; 32]);
        let revoked_key = SigningKey::from_bytes(&[9; 32]);
        for (node_id, key, revoked) in [
            ("home-near", &near_key, false),
            ("home-far", &far_key, false),
            ("home-revoked", &revoked_key, true),
        ] {
            plugin
                .invoke(
                    "upsert_peer",
                    serde_json::json!({
                        "node_id": node_id,
                        "identity_public_key": hex_encode(&key.verifying_key().to_bytes()),
                        "revoked": revoked,
                    }),
                )
                .await
                .unwrap();
        }
        let now = now_unix_seconds().unwrap();
        for (key, node_id, endpoint, latency) in [
            (&far_key, "home-far", "https://far.example.test", 30),
            (&near_key, "home-near", "https://near.example.test", 5),
        ] {
            plugin
                .invoke(
                    "publish_endpoint",
                    serde_json::to_value(advertisement(
                        key,
                        node_id,
                        "app:jellyfin",
                        endpoint,
                        latency,
                        now + 120,
                    ))
                    .unwrap(),
                )
                .await
                .unwrap();
        }
        let selected = plugin
            .invoke(
                "select_endpoint",
                serde_json::json!({"resource":"app:jellyfin"}),
            )
            .await
            .unwrap();
        assert_eq!(selected["node_id"], "home-near");

        let revoked = advertisement(
            &revoked_key,
            "home-revoked",
            "app:jellyfin",
            "https://revoked.example.test",
            1,
            now + 120,
        );
        assert!(
            plugin
                .invoke("publish_endpoint", serde_json::to_value(revoked).unwrap())
                .await
                .is_err()
        );
    }

    #[test]
    fn endpoint_advertisements_reject_bad_signatures_and_unsafe_urls() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let peer = NodePeer {
            node_id: "home-b".into(),
            identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
            revoked: false,
        };
        let now = 1_900_000_000;
        let valid = advertisement(
            &key,
            "home-b",
            "app:jellyfin",
            "https://home-b.example.test",
            1,
            now + 60,
        );
        assert!(validate_advertisement(&valid, &peer, now).is_ok());
        let mut changed = valid.clone();
        changed.endpoint = "https://other.example.test".into();
        assert!(validate_advertisement(&changed, &peer, now).is_err());
        let mut unsafe_url = valid;
        unsafe_url.endpoint = "http://home-b.example.test".into();
        unsafe_url.signature = "00".repeat(64);
        assert!(validate_advertisement(&unsafe_url, &peer, now).is_err());
    }
}
