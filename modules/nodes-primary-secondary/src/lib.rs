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
        assert_eq!(status["leadership"]["graceful_handover_supported"], true);
        assert_eq!(
            status["leadership"]["graceful_handover_mode"],
            "online_unanimous_prepare_commit"
        );
        assert_eq!(status["leadership"]["crash_failover_supported"], false);
        assert_eq!(
            status["leadership"]["graceful_handover_crash_window"],
            "after_local_commit_before_peer_certificate_delivery"
        );
        assert_eq!(
            status["leadership"]["graceful_handover_recovery"],
            "restore_old_primary_state_then_repair"
        );
        assert_eq!(status["leadership"]["transfer_supported"], false);
        assert_eq!(
            status["leadership"]["crash_failover_blockers"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            status["leadership"]["transfer_state"],
            "blocked_providers_missing"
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

    struct RegisteredFenceProvider;

    #[async_trait]
    impl homekhelper_module_nodes::PrimaryFencingProvider for RegisteredFenceProvider {
        fn provider_id(&self) -> &str {
            "fence.test"
        }

        async fn fence_primary(
            &self,
            _request: &homekhelper_module_nodes::PrimaryTransferFenceRequest,
        ) -> Result<homekhelper_module_nodes::PrimaryTransferFenceReceipt> {
            bail!("status test must not fence a node")
        }

        async fn verify_receipt(
            &self,
            _request: &homekhelper_module_nodes::PrimaryTransferFenceRequest,
            _receipt: &homekhelper_module_nodes::PrimaryTransferFenceReceipt,
        ) -> Result<()> {
            bail!("status test must not verify a fence receipt")
        }

        fn validate_node_policy_authority(&self, _node_id: &str, _epoch: u64) -> Result<()> {
            Ok(())
        }

        async fn ensure_node_unfenced(&self, _node_id: &str, _epoch: u64) -> Result<()> {
            Ok(())
        }
    }

    struct RegisteredQuorumProvider;

    #[async_trait]
    impl homekhelper_module_nodes::PrimaryQuorumLeaseProvider for RegisteredQuorumProvider {
        fn provider_id(&self) -> &str {
            "quorum.test"
        }

        async fn refresh_observation(
            &self,
        ) -> Result<homekhelper_module_nodes::PolicyAuthorityState> {
            Ok(homekhelper_module_nodes::PolicyAuthorityState {
                version: 1,
                cluster_id: "cluster-test".into(),
                local_node_id: "node-a".into(),
                authority_epoch: 3,
                lease_expires_at_unix_seconds: 1_900_000_030,
                provider_id: self.provider_id().into(),
                provider_proof: "read-only-test-observation".into(),
            })
        }

        fn verify_lease(
            &self,
            _lease: &homekhelper_module_nodes::PolicyAuthorityState,
        ) -> Result<()> {
            Ok(())
        }

        fn ensure_current_quorum_lease(
            &self,
            _lease: &homekhelper_module_nodes::PolicyAuthorityState,
        ) -> Result<()> {
            Ok(())
        }

        fn quorum_available(&self, _cluster_id: &str) -> Result<bool> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn registered_adapters_do_not_claim_transfer_ready_without_cluster_activation() {
        let state = StateStore::open(":memory:").unwrap();
        let registry = std::sync::Arc::new(PrimaryAuthorityRegistry::default());
        registry
            .register_fencing_provider(std::sync::Arc::new(RegisteredFenceProvider))
            .unwrap();
        registry
            .register_quorum_provider(std::sync::Arc::new(RegisteredQuorumProvider))
            .unwrap();

        let nodes = NodesPlugin::default();
        nodes
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        nodes
            .invoke(
                "configure",
                serde_json::json!({
                    "mode": "master_slave",
                    "local_node_id": "node-b",
                    "master_node_id": "node-a"
                }),
            )
            .await
            .unwrap();

        let provider = NodesPrimarySecondaryPlugin::with_authority_registry(registry);
        provider
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        let status = provider
            .invoke("status", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(status["leadership"]["fencing_provider_id"], "fence.test");
        assert_eq!(status["leadership"]["quorum_provider_id"], "quorum.test");
        assert_eq!(status["leadership"]["policy_mutation_guard_ready"], false);
        assert_eq!(status["leadership"]["transfer_supported"], false);
        assert_eq!(
            status["leadership"]["transfer_state"],
            "blocked_cluster_activation_missing"
        );
        let blockers = status["leadership"]["crash_failover_blockers"]
            .as_array()
            .unwrap();
        assert!(blockers.iter().any(|blocker| {
            blocker
                .as_str()
                .is_some_and(|text| text.contains("rollback-resistant trusted clock"))
        }));
        assert!(blockers.iter().any(|blocker| {
            blocker
                .as_str()
                .is_some_and(|text| text.contains("root-owned persistent fence"))
        }));
        assert!(
            provider
                .operations()
                .iter()
                .all(|operation| operation.id != "coordinate_primary_transfer")
        );
        assert!(
            provider
                .invoke("coordinate_primary_transfer", serde_json::json!({}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn read_only_quorum_observer_is_reported_without_becoming_enforcing() {
        let state = StateStore::open(":memory:").unwrap();
        let registry = std::sync::Arc::new(PrimaryAuthorityRegistry::default());
        registry
            .register_quorum_observer(std::sync::Arc::new(RegisteredQuorumProvider))
            .unwrap();
        let plugin = NodesPrimarySecondaryPlugin::with_authority_registry(registry);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        let status = plugin
            .invoke("status", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(
            status["leadership"]["quorum_provider_id"],
            serde_json::Value::Null
        );
        assert_eq!(status["leadership"]["quorum_observer_id"], "quorum.test");
        assert_eq!(status["leadership"]["policy_mutation_guard_ready"], false);
        assert_eq!(status["leadership"]["transfer_supported"], false);
        let refresh = plugin
            .invoke("refresh_quorum_observation", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(refresh["observation_only"], true);
        assert_eq!(refresh["failover_enabled"], false);
        assert_eq!(refresh["authority_epoch"], 3);
    }
}
