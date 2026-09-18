//! Mesh-mode node provider. Transport enrollment remains delegated to a VPN transport provider;
//! this module enforces that no hidden master node can be introduced into a mesh deployment.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_nodes::{NodeMode, configured_mode};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use std::sync::RwLock;

#[derive(Default)]
pub struct NodesMeshPlugin {
    state: RwLock<Option<StateStore>>,
}

impl NodesMeshPlugin {
    fn status(&self) -> Result<serde_json::Value> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("mesh state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("mesh provider is not initialized"))?;
        match configured_mode(&state)? {
            Some(configuration) if configuration.mode == NodeMode::Mesh => Ok(
                serde_json::json!({"configured":true,"mode":"mesh","local_node_id":configuration.local_node_id}),
            ),
            Some(_) => Ok(
                serde_json::json!({"configured":false,"reason":"nodes.core is configured for primary-secondary mode"}),
            ),
            None => Ok(
                serde_json::json!({"configured":false,"reason":"nodes.core has no configuration"}),
            ),
        }
    }
}

#[async_trait]
impl Plugin for NodesMeshPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.mesh".into(),
            name: "Mesh nodes".into(),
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
            .map_err(|_| anyhow!("mesh state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/nodes/mesh".into(),
            title: "Mesh nodes".into(),
            icon: "network".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation { id:"status".into(), title:"Mesh status".into(), description:"Show whether nodes.core is configured for peer-to-peer mesh mode. Transport setup is supplied separately by VPN providers.".into(), kind:OperationKind::Query, capability:"nodes.view".into(), input_example:serde_json::json!({}) }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "status" && input == &serde_json::json!({}) {
            Ok("plugin:nodes.mesh".into())
        } else {
            bail!("unknown mesh operation")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation == "status" && input == serde_json::json!({}) {
            self.status()
        } else {
            bail!("unknown mesh operation")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_module_nodes::NodesPlugin;

    #[tokio::test]
    async fn reports_only_the_mesh_configuration_as_active() {
        let state = StateStore::open(":memory:").unwrap();
        let nodes = NodesPlugin::default();
        nodes
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let mesh = NodesMeshPlugin::default();
        mesh.init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
        assert!(
            !mesh.invoke("status", serde_json::json!({})).await.unwrap()["configured"]
                .as_bool()
                .unwrap()
        );
        nodes
            .invoke(
                "configure",
                serde_json::json!({"mode":"mesh","local_node_id":"node-a","master_node_id":null}),
            )
            .await
            .unwrap();
        assert!(
            mesh.invoke("status", serde_json::json!({})).await.unwrap()["configured"]
                .as_bool()
                .unwrap()
        );
    }
}
