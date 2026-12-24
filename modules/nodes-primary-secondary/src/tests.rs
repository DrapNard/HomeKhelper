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

    async fn refresh_observation(&self) -> Result<homekhelper_module_nodes::PolicyAuthorityState> {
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

    fn verify_lease(&self, _lease: &homekhelper_module_nodes::PolicyAuthorityState) -> Result<()> {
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
