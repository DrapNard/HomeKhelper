use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

const CONFIG_NAMESPACE: &str = "nodes.config";
const PEERS_NAMESPACE: &str = "nodes.peers";
const CONFIG_KEY: &str = "current";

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
        self.store()?
            .get(CONFIG_NAMESPACE, CONFIG_KEY)?
            .map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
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
            _ => bail!("unknown nodes operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;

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
}
