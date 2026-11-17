//! Primary-secondary node provider. Policy remains centralized in `nodes.core`; this plugin never
//! converts a secondary into an implicit policy authority.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_nodes::{NodeMode, PrimaryAuthorityRegistry, configured_mode};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use std::sync::RwLock;

pub struct NodesPrimarySecondaryPlugin {
    state: RwLock<Option<StateStore>>,
    authority_registry: std::sync::Arc<PrimaryAuthorityRegistry>,
}

impl Default for NodesPrimarySecondaryPlugin {
    fn default() -> Self {
        Self {
            state: RwLock::new(None),
            authority_registry: std::sync::Arc::new(PrimaryAuthorityRegistry::default()),
        }
    }
}

impl NodesPrimarySecondaryPlugin {
    pub fn with_authority_registry(registry: std::sync::Arc<PrimaryAuthorityRegistry>) -> Self {
        Self {
            state: RwLock::new(None),
            authority_registry: registry,
        }
    }

    /// Leadership is deliberately fixed until the cluster has a real, independently enforced
    /// fencing provider. Local SQLite state cannot safely arbitrate authority after a partition:
    /// two isolated nodes could otherwise both believe they are the primary.
    fn leadership_status(&self) -> Result<serde_json::Value> {
        let readiness = self.authority_registry.readiness()?;
        Ok(serde_json::json!({
            "authority_model": "fixed_primary",
            "automatic_transfer": false,
            "manual_fencing_first": true,
            "transfer_supported": readiness.transfer_supported,
            "transfer_state": if readiness.transfer_supported { "ready_for_coordinated_transfer" } else { "blocked_provider_or_coordinator_missing" },
            "fencing_provider_contract": "PrimaryFencingProvider",
            "fencing_provider_id": readiness.fencing_provider_id.clone(),
            "quorum_provider_id": readiness.quorum_provider_id.clone(),
            "policy_mutation_guard_ready": readiness.mutation_guard_ready,
            "requires_all_member_acknowledgements": true,
            "quorum": if readiness.quorum_provider_id.is_some() { "registered" } else { "unavailable" },
            "fencing": if readiness.fencing_provider_id.is_some() { "registered" } else { "unavailable" },
            "recovery": "restore_configured_primary",
            "reason": readiness.reason
        }))
    }

    fn status(&self) -> Result<serde_json::Value> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("primary-secondary state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary-secondary provider is not initialized"))?;
        match configured_mode(&state)? {
            Some(configuration) if configuration.mode == NodeMode::MasterSlave => {
                Ok(serde_json::json!({
                    "configured": true,
                    "mode": "primary_secondary",
                    "local_node_id": configuration.local_node_id,
                    "primary_node_id": configuration.master_node_id,
                    "leadership": self.leadership_status()?
                }))
            }
            Some(_) => Ok(serde_json::json!({
                "configured": false,
                "reason": "nodes.core is configured for mesh mode",
                "leadership": self.leadership_status()?
            })),
            None => Ok(serde_json::json!({
                "configured": false,
                "reason": "nodes.core has no configuration",
                "leadership": self.leadership_status()?
            })),
        }
    }
}

#[async_trait]
impl Plugin for NodesPrimarySecondaryPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.primary-secondary".into(),
            name: "Primary-secondary nodes".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("primary-secondary state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/nodes/primary-secondary".into(),
            title: "Primary-secondary nodes".into(),
            icon: "server".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "status".into(),
            title: "Primary-secondary status".into(),
            description: "Show the fixed policy authority and failover readiness. Leadership transfer remains blocked until a fencing provider, quorum, and member acknowledgements are available.".into(),
            kind: OperationKind::Query,
            capability: "nodes.view".into(),
            input_example: serde_json::json!({}),
        }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "status" && input == &serde_json::json!({}) {
            Ok("plugin:nodes.primary-secondary".into())
        } else {
            bail!("unknown primary-secondary operation")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation == "status" && input == serde_json::json!({}) {
            self.status()
        } else {
            bail!("unknown primary-secondary operation")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_module_nodes::NodesPlugin;

    #[tokio::test]
    async fn requires_an_explicit_primary_authority() {
        let state = StateStore::open(":memory:").unwrap();
        let nodes = NodesPlugin::default();
        nodes
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let provider = NodesPrimarySecondaryPlugin::default();
        provider
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        nodes
            .invoke(
                "configure",
                serde_json::json!({"mode":"mesh","local_node_id":"node-a","master_node_id":null}),
            )
            .await
            .unwrap();
        assert!(
            !provider
                .invoke("status", serde_json::json!({}))
                .await
                .unwrap()["configured"]
                .as_bool()
                .unwrap()
        );
        nodes.invoke("configure", serde_json::json!({"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"})).await.unwrap();
        let status = provider
            .invoke("status", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(status["primary_node_id"], "node-a");
        assert_eq!(status["leadership"]["authority_model"], "fixed_primary");
        assert_eq!(status["leadership"]["automatic_transfer"], false);
        assert_eq!(status["leadership"]["manual_fencing_first"], true);
        assert_eq!(status["leadership"]["transfer_supported"], false);
        assert_eq!(
            status["leadership"]["transfer_state"],
            "blocked_provider_or_coordinator_missing"
        );
        assert_eq!(
            status["leadership"]["fencing_provider_contract"],
            "PrimaryFencingProvider"
        );
        assert_eq!(
            status["leadership"]["requires_all_member_acknowledgements"],
            true
        );
        assert_eq!(status["leadership"]["quorum"], "unavailable");
        assert_eq!(status["leadership"]["fencing"], "unavailable");
        assert_eq!(
            status["leadership"]["recovery"],
            "restore_configured_primary"
        );
    }
}
