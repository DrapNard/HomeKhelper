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

    /// Crash failover is deliberately unavailable until an independently enforced durable quorum
    /// and fencing provider exist. The separate graceful online handover is unanimous but has a
    /// recovery window if the old primary crashes before peers receive its committed certificate.
    fn leadership_status(&self) -> Result<serde_json::Value> {
        let readiness = self.authority_registry.readiness()?;
        Ok(serde_json::json!({
            "authority_model": "fixed_primary",
            "automatic_transfer": false,
            "manual_fencing_first": true,
            "graceful_handover_supported": true,
            "graceful_handover_mode": "online_unanimous_prepare_commit",
            "graceful_handover_crash_window": "after_local_commit_before_peer_certificate_delivery",
            "graceful_handover_recovery": "restore_old_primary_state_then_repair",
            "crash_failover_supported": false,
            "crash_failover_blockers": readiness.crash_failover_blockers,
            "transfer_supported": readiness.transfer_supported,
            "transfer_state": readiness.transfer_state,
            "fencing_provider_contract": "PrimaryFencingProvider",
            "fencing_provider_id": readiness.fencing_provider_id.clone(),
            "quorum_provider_id": readiness.quorum_provider_id.clone(),
            "quorum_observer_id": readiness.quorum_observer_id.clone(),
            "activation_provider_id": readiness.activation_provider_id.clone(),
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
        vec![
            PluginOperation {
                id: "status".into(),
                title: "Primary-secondary status".into(),
                description: "Show policy authority and transfer readiness. Online unanimous handover is available but has a crash-recovery window; crash failover remains disabled until durable quorum, fencing, and member activation exist.".into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "refresh_quorum_observation".into(),
                title: "Refresh quorum observation".into(),
                description: "Perform one explicit Consul lease observation for diagnostics. This read-only refresh does not install an enforcing quorum provider, persist policy authority, authorize a transfer, or enable failover.".into(),
                kind: OperationKind::Query,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "revalidate_activation".into(),
                title: "Revalidate cluster activation".into(),
                description: "After a daemon restart, ask the configured activation provider to load its durable current activation and revalidate its provider proof. This cannot create or change an activation and does not enable failover.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if matches!(
            operation,
            "status" | "refresh_quorum_observation" | "revalidate_activation"
        ) && input == &serde_json::json!({})
        {
            Ok("plugin:nodes.primary-secondary".into())
        } else {
            bail!("unknown primary-secondary operation")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation == "status" && input == serde_json::json!({}) {
            self.status()
        } else if operation == "refresh_quorum_observation" && input == serde_json::json!({}) {
            let lease = self.authority_registry.refresh_quorum_observation().await?;
            Ok(serde_json::json!({
                "provider_id": lease.provider_id,
                "cluster_id": lease.cluster_id,
                "primary_node_id": lease.local_node_id,
                "authority_epoch": lease.authority_epoch,
                "lease_expires_at_unix_seconds": lease.lease_expires_at_unix_seconds,
                "observation_only": true,
                "transfer_supported": false,
                "failover_enabled": false
            }))
        } else if operation == "revalidate_activation" && input == serde_json::json!({}) {
            let state = self
                .state
                .read()
                .map_err(|_| anyhow!("primary-secondary state lock poisoned"))?
                .clone()
                .ok_or_else(|| anyhow!("primary-secondary provider is not initialized"))?;
            let configuration = configured_mode(&state)?
                .filter(|configuration| configuration.mode == NodeMode::MasterSlave)
                .ok_or_else(|| anyhow!("primary-secondary mode is not configured"))?;
            let receipt = self
                .authority_registry
                .restore_current_activation(&state, &configuration.local_node_id)
                .await?;
            Ok(serde_json::json!({
                "provider_id": receipt.provider_id,
                "cluster_id": receipt.cluster_id,
                "activation_id": receipt.activation_id,
                "activation_epoch": receipt.activation_epoch,
                "primary_node_id": receipt.primary_node_id,
                "membership_revision": receipt.membership_revision,
                "local_node_id": configuration.local_node_id,
                "revalidated": true,
                "transfer_supported": false,
                "failover_enabled": false
            }))
        } else {
            bail!("unknown primary-secondary operation")
        }
    }
}

#[cfg(test)]
mod tests;
