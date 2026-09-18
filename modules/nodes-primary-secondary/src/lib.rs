//! Primary-secondary node provider. Policy remains centralized in `nodes.core`; this plugin never
//! converts a secondary into an implicit policy authority.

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
pub struct NodesPrimarySecondaryPlugin {
    state: RwLock<Option<StateStore>>,
}

impl NodesPrimarySecondaryPlugin {
    fn status(&self) -> Result<serde_json::Value> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("primary-secondary state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary-secondary provider is not initialized"))?;
        match configured_mode(&state)? {
            Some(configuration) if configuration.mode == NodeMode::MasterSlave => Ok(
                serde_json::json!({"configured":true,"mode":"primary_secondary","local_node_id":configuration.local_node_id,"primary_node_id":configuration.master_node_id}),
            ),
            Some(_) => Ok(
                serde_json::json!({"configured":false,"reason":"nodes.core is configured for mesh mode"}),
            ),
            None => Ok(
                serde_json::json!({"configured":false,"reason":"nodes.core has no configuration"}),
            ),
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
        vec![PluginOperation { id:"status".into(), title:"Primary-secondary status".into(), description:"Show whether nodes.core has one explicit primary policy authority. VPN transport is supplied separately.".into(), kind:OperationKind::Query, capability:"nodes.view".into(), input_example:serde_json::json!({}) }]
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
