use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::sync::atomic::{AtomicUsize, Ordering};

struct TestActivationProvider {
    activation_calls: Arc<AtomicUsize>,
    current_checks: Arc<AtomicUsize>,
}

#[async_trait]
impl PrimaryClusterActivationProvider for TestActivationProvider {
    fn provider_id(&self) -> &str {
        "activation.test"
    }

    async fn activate_and_roll_out(
        &self,
        proposal: &PrimaryClusterActivationProposal,
        _acknowledgements: &[PrimaryClusterActivationAcknowledgement],
    ) -> Result<PrimaryClusterActivationReceipt> {
        self.activation_calls.fetch_add(1, Ordering::SeqCst);
        Ok(PrimaryClusterActivationReceipt {
            version: 1,
            provider_id: self.provider_id().into(),
            cluster_id: proposal.cluster_id.clone(),
            activation_id: proposal.activation_id.clone(),
            activation_epoch: 4,
            primary_node_id: proposal.primary_node_id.clone(),
            membership_revision: proposal.membership_revision,
            membership_digest: proposal.membership_digest.clone(),
            active_member_ids: proposal.active_member_ids.clone(),
            issued_at_unix_seconds: 1_900_000_000,
            provider_proof: "test-provider-proof".into(),
        })
    }

    async fn verify_activation_receipt(
        &self,
        proposal: &PrimaryClusterActivationProposal,
        receipt: &PrimaryClusterActivationReceipt,
    ) -> Result<()> {
        receipt.validate_binding(proposal, self.provider_id())
    }

    async fn load_current_activation(
        &self,
        _local_node_id: &str,
    ) -> Result<PrimaryClusterActivationReceipt> {
        let proposal = activation_proposal();
        Ok(PrimaryClusterActivationReceipt {
            version: 1,
            provider_id: self.provider_id().into(),
            cluster_id: proposal.cluster_id,
            activation_id: proposal.activation_id,
            activation_epoch: 4,
            primary_node_id: proposal.primary_node_id,
            membership_revision: proposal.membership_revision,
            membership_digest: proposal.membership_digest,
            active_member_ids: proposal.active_member_ids,
            issued_at_unix_seconds: 1_900_000_000,
            provider_proof: "test-provider-proof".into(),
        })
    }

    fn validate_current_activation(
        &self,
        cluster_id: &str,
        activation_id: &str,
        activation_epoch: u64,
        membership_revision: u64,
        membership_digest: &str,
        local_node_id: &str,
    ) -> Result<()> {
        if cluster_id != "family-home"
            || activation_id != "activation-3"
            || activation_epoch != 4
            || membership_revision != 3
            || membership_digest != activation_proposal().membership_digest
            || !["node-a", "node-b", "node-c"].contains(&local_node_id)
        {
            bail!("test activation is not current for this member")
        }
        self.current_checks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct TestFenceProvider {
    fenced: bool,
}

#[async_trait]
impl PrimaryFencingProvider for TestFenceProvider {
    fn provider_id(&self) -> &str {
        "fence.test"
    }

    async fn fence_primary(
        &self,
        request: &PrimaryTransferFenceRequest,
    ) -> Result<PrimaryTransferFenceReceipt> {
        Ok(PrimaryTransferFenceReceipt {
            version: 1,
            provider_id: self.provider_id().into(),
            cluster_id: request.cluster_id.clone(),
            fenced_node_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: now_unix_seconds().expect("system time is valid"),
            provider_proof: "test-fence-proof".into(),
        })
    }

    async fn verify_receipt(
        &self,
        request: &PrimaryTransferFenceRequest,
        receipt: &PrimaryTransferFenceReceipt,
    ) -> Result<()> {
        receipt.validate_binding(request, self.provider_id())
    }

    fn validate_node_policy_authority(&self, _node_id: &str, _epoch: u64) -> Result<()> {
        if self.fenced {
            bail!("test provider marks the node fenced")
        }
        Ok(())
    }

    async fn ensure_node_unfenced(&self, _node_id: &str, _epoch: u64) -> Result<()> {
        self.validate_node_policy_authority(_node_id, _epoch)
    }
}

struct TestQuorumProvider {
    current_epoch: u64,
    available: bool,
}

struct TransferAttemptQuorumProvider {
    authorization_attempts: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait]
impl PrimaryQuorumLeaseProvider for TestQuorumProvider {
    fn provider_id(&self) -> &str {
        "quorum.test"
    }

    fn verify_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
        if lease.provider_id != self.provider_id() || lease.provider_proof != "test-quorum-proof" {
            bail!("invalid test quorum proof")
        }
        Ok(())
    }

    fn ensure_current_quorum_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
        if lease.authority_epoch != self.current_epoch {
            bail!("stale test authority epoch")
        }
        Ok(())
    }

    fn quorum_available(&self, _cluster_id: &str) -> Result<bool> {
        Ok(self.available)
    }
}

#[async_trait]
impl PrimaryQuorumLeaseProvider for TransferAttemptQuorumProvider {
    fn provider_id(&self) -> &str {
        "quorum.test"
    }

    fn verify_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
        if lease.provider_id != self.provider_id() || lease.provider_proof != "test-quorum-proof" {
            bail!("invalid test quorum proof")
        }
        Ok(())
    }

    fn ensure_current_quorum_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
        if lease.authority_epoch != 7 {
            bail!("stale test authority epoch")
        }
        Ok(())
    }

    fn quorum_available(&self, _cluster_id: &str) -> Result<bool> {
        Ok(true)
    }

    async fn authorize_primary_transfer(
        &self,
        _request: &PrimaryTransferFenceRequest,
        _acknowledgements: &[PrimaryTransferMemberAcknowledgement],
    ) -> Result<PrimaryTransferQuorumReceipt> {
        self.authorization_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        bail!("test transfer quorum must not be reached while activation is disabled")
    }
}

fn policy_context(epoch: Option<u64>) -> PolicyMutationAuthorityContext {
    PolicyMutationAuthorityContext {
        mode: "master_slave".into(),
        local_node_id: "node-b".into(),
        primary_node_id: "node-a".into(),
        authority_node_id: "node-a".into(),
        replicated_snapshot: true,
        lease: epoch.map(|authority_epoch| PolicyAuthorityState {
            version: 1,
            cluster_id: "family-home".into(),
            local_node_id: "node-a".into(),
            authority_epoch,
            lease_expires_at_unix_seconds: now_unix_seconds().expect("system time is valid") + 60,
            provider_id: "quorum.test".into(),
            provider_proof: "test-quorum-proof".into(),
        }),
    }
}

#[test]
fn registry_keeps_legacy_primary_writes_until_providers_are_provisioned() {
    let registry = PrimaryAuthorityRegistry::default();
    registry
        .check_policy_mutation(&policy_context(None))
        .unwrap();
    let readiness = registry.readiness().unwrap();
    assert!(!readiness.mutation_guard_ready);
    assert!(!readiness.transfer_supported);
}

#[test]
fn read_only_quorum_observer_does_not_enter_policy_enforcement() {
    let registry = PrimaryAuthorityRegistry::default();
    registry
        .register_quorum_observer(Arc::new(TestQuorumProvider {
            current_epoch: 1,
            available: true,
        }))
        .unwrap();
    registry
        .check_policy_mutation(&policy_context(None))
        .expect("read-only observation must preserve local ACL administration");
    let readiness = registry.readiness().unwrap();
    assert_eq!(readiness.quorum_provider_id, None);
    assert_eq!(readiness.quorum_observer_id.as_deref(), Some("quorum.test"));
    assert!(!readiness.mutation_guard_ready);
    assert!(!readiness.transfer_supported);
}

#[tokio::test]
async fn registry_rejects_partial_quorum_stale_epoch_and_fenced_primary() {
    let partial = PrimaryAuthorityRegistry::default();
    partial
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();
    assert!(
        partial
            .check_policy_mutation(&policy_context(None))
            .is_err()
    );
    assert!(!partial.readiness().unwrap().transfer_supported);

    let stale = PrimaryAuthorityRegistry::default();
    stale
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 8,
            available: true,
        }))
        .unwrap();
    stale
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    let stale_state = StateStore::open(":memory:").unwrap();
    register_and_activate_test_cluster(&stale, &stale_state, "node-b").await;
    assert!(
        stale
            .check_policy_mutation(&policy_context(Some(7)))
            .is_err()
    );

    let fenced = PrimaryAuthorityRegistry::default();
    fenced
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();
    fenced
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: true }))
        .unwrap();
    let fenced_state = StateStore::open(":memory:").unwrap();
    register_and_activate_test_cluster(&fenced, &fenced_state, "node-b").await;
    assert!(
        fenced
            .check_policy_mutation(&policy_context(Some(7)))
            .is_err()
    );

    let valid = PrimaryAuthorityRegistry::default();
    valid
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();
    valid
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    assert!(
        valid
            .check_policy_mutation(&policy_context(Some(7)))
            .is_err()
    );
    assert!(!valid.readiness().unwrap().mutation_guard_ready);
    let valid_state = StateStore::open(":memory:").unwrap();
    register_and_activate_test_cluster(&valid, &valid_state, "node-b").await;
    valid
        .check_policy_mutation(&policy_context(Some(7)))
        .unwrap();
    assert!(valid.readiness().unwrap().mutation_guard_ready);
    assert!(!valid.readiness().unwrap().transfer_supported);
}

async fn evaluate_with_authority(
    lease_expiry: Option<u64>,
    quorum_available: bool,
    activate_cluster: bool,
) -> homekhelper_core::PolicyDecision {
    let state = StateStore::open(":memory:").unwrap();
    let configuration = NodeConfiguration {
        mode: NodeMode::MasterSlave,
        local_node_id: "node-a".into(),
        master_node_id: Some("node-a".into()),
    };
    state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&configuration).unwrap(),
        )
        .unwrap();
    if let Some(lease_expiry) = lease_expiry {
        let lease = PolicyAuthorityState {
            version: 1,
            cluster_id: "family-home".into(),
            local_node_id: "node-a".into(),
            authority_epoch: 7,
            lease_expires_at_unix_seconds: lease_expiry,
            provider_id: "quorum.test".into(),
            provider_proof: "test-quorum-proof".into(),
        };
        state
            .put(
                NODE_AUTHORITY_STATE_NAMESPACE,
                NODE_AUTHORITY_STATE_KEY,
                &serde_json::to_string(&lease).unwrap(),
            )
            .unwrap();
    }

    let registry = Arc::new(PrimaryAuthorityRegistry::default());
    registry
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: quorum_available,
        }))
        .unwrap();
    registry
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    if activate_cluster {
        register_and_activate_test_cluster(&registry, &state, "node-a").await;
    }
    let policy = PolicyEngine::new(state);
    registry.install_policy_guard(&policy).unwrap();
    policy
        .evaluate(
            &homekhelper_auth::Subject::bootstrap_admin(),
            &homekhelper_core::PolicyRequest {
                resource: "app:media".into(),
                action: "app.open".into(),
                context: BTreeMap::new(),
            },
        )
        .await
}

#[tokio::test]
async fn policy_evaluation_requires_current_quorum_lease_when_authority_is_configured() {
    let valid = evaluate_with_authority(Some(now_unix_seconds().unwrap() + 60), true, true).await;
    assert!(valid.allowed, "{}", valid.reason);

    let expired = evaluate_with_authority(
        Some(now_unix_seconds().unwrap().saturating_sub(1)),
        true,
        true,
    )
    .await;
    assert!(!expired.allowed);
    assert!(expired.reason.contains("lease"));

    let lost_quorum =
        evaluate_with_authority(Some(now_unix_seconds().unwrap() + 60), false, true).await;
    assert!(!lost_quorum.allowed);
    assert!(lost_quorum.reason.contains("quorum"));

    let missing_activation =
        evaluate_with_authority(Some(now_unix_seconds().unwrap() + 60), true, false).await;
    assert!(!missing_activation.allowed);
    assert!(missing_activation.reason.contains("activation"));
}

#[tokio::test]
async fn policy_evaluation_preserves_unprovisioned_fixed_primary_behavior() {
    let state = StateStore::open(":memory:").unwrap();
    let configuration = NodeConfiguration {
        mode: NodeMode::MasterSlave,
        local_node_id: "node-a".into(),
        master_node_id: Some("node-a".into()),
    };
    state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&configuration).unwrap(),
        )
        .unwrap();
    let registry = Arc::new(PrimaryAuthorityRegistry::default());
    let policy = PolicyEngine::new(state);
    registry.install_policy_guard(&policy).unwrap();
    let decision = policy
        .evaluate(
            &homekhelper_auth::Subject::bootstrap_admin(),
            &homekhelper_core::PolicyRequest {
                resource: "app:media".into(),
                action: "app.open".into(),
                context: BTreeMap::new(),
            },
        )
        .await;
    assert!(decision.allowed, "{}", decision.reason);
}

#[tokio::test]
async fn transfer_coordinator_fails_closed_without_real_adapters_or_current_acks() {
    let request = PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "family-home".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 8,
        operation_id: "transfer-8".into(),
    };
    let lease = policy_context(Some(7)).lease.unwrap();
    let members = BTreeMap::from([
        (
            "node-a".into(),
            hex_encode(&SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()),
        ),
        (
            "node-b".into(),
            hex_encode(&SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes()),
        ),
    ]);

    // Merely having signed acknowledgements cannot start fencing without durable providers.
    let empty = PrimaryAuthorityRegistry::default();
    assert!(
        empty
            .coordinate_primary_transfer(&request, &[], &members, &lease)
            .await
            .is_err()
    );
    assert!(!empty.readiness().unwrap().transfer_supported);

    // Legacy lease providers do not implicitly gain transfer authority: their default
    // transfer methods deny the operation before the fencing provider is called.
    let partial = PrimaryAuthorityRegistry::default();
    partial
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();
    partial
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    assert!(
        partial
            .coordinate_primary_transfer(&request, &[], &members, &lease)
            .await
            .is_err()
    );
    assert!(!partial.readiness().unwrap().transfer_supported);
}

#[tokio::test]
async fn transfer_coordinator_never_contacts_providers_while_activation_is_disabled() {
    use ed25519_dalek::Signer;

    let authorization_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let registry = PrimaryAuthorityRegistry::default();
    registry
        .register_quorum_provider(Arc::new(TransferAttemptQuorumProvider {
            authorization_attempts: Arc::clone(&authorization_attempts),
        }))
        .unwrap();
    registry
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    let request = PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "family-home".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 8,
        operation_id: "transfer-8-disabled".into(),
    };
    let keys = [
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    ];
    let issued_at = now_unix_seconds().unwrap();
    let acknowledgements: Vec<_> = ["node-a", "node-b"]
        .into_iter()
        .zip(keys.iter())
        .map(|(node_id, key)| {
            let mut acknowledgement = PrimaryTransferMemberAcknowledgement {
                version: 1,
                node_id: node_id.into(),
                cluster_id: request.cluster_id.clone(),
                current_primary_id: request.current_primary_id.clone(),
                replacement_primary_id: request.replacement_primary_id.clone(),
                authority_epoch: request.next_authority_epoch,
                operation_id: request.operation_id.clone(),
                issued_at_unix_seconds: issued_at,
                signature: String::new(),
            };
            acknowledgement.signature =
                hex_encode(&key.sign(&acknowledgement.signing_bytes()).to_bytes());
            acknowledgement
        })
        .collect();
    let member_keys = BTreeMap::from([
        (
            "node-a".into(),
            hex_encode(&keys[0].verifying_key().to_bytes()),
        ),
        (
            "node-b".into(),
            hex_encode(&keys[1].verifying_key().to_bytes()),
        ),
    ]);
    let current_lease = policy_context(Some(7)).lease.unwrap();

    let error = registry
        .coordinate_primary_transfer(&request, &acknowledgements, &member_keys, &current_lease)
        .await
        .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("blocked_cluster_activation_missing")
    );
    assert_eq!(
        authorization_attempts.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    assert!(!registry.readiness().unwrap().transfer_supported);
}

#[test]
fn quorum_lock_alone_does_not_enable_transfer_without_fencing_and_cluster_activation() {
    let registry = PrimaryAuthorityRegistry::default();
    registry
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();

    let quorum_only = registry.readiness().unwrap();
    assert_eq!(
        quorum_only.quorum_provider_id.as_deref(),
        Some("quorum.test")
    );
    assert_eq!(
        quorum_only.transfer_state,
        "blocked_fencing_provider_missing"
    );
    assert!(!quorum_only.transfer_supported);
    assert!(
        quorum_only
            .crash_failover_blockers
            .iter()
            .any(|item| { item.contains("Consul provider can establish a quorum-backed lease") })
    );
    assert!(
        !quorum_only.crash_failover_blockers.iter().any(|item| {
            item.contains("Consul KV CAS primitives are not a quorum lease provider")
        })
    );

    registry
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    let both_registered = registry.readiness().unwrap();
    assert_eq!(
        both_registered.transfer_state,
        "blocked_cluster_activation_missing"
    );
    assert!(!both_registered.transfer_supported);
    assert!(
        both_registered.crash_failover_blockers.iter().any(|item| {
            item.contains("libvirt adapter verifies a root-owned persistent fence")
        })
    );
}

#[tokio::test]
async fn transfer_coordinator_rejects_stale_epoch_before_provider_side_effects() {
    use ed25519_dalek::Signer;

    let registry = PrimaryAuthorityRegistry::default();
    registry
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();
    registry
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    let request = PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "family-home".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 8,
        operation_id: "transfer-8".into(),
    };
    let keys = [
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    ];
    let now = now_unix_seconds().unwrap();
    let acknowledgements: Vec<_> = ["node-a", "node-b"]
        .into_iter()
        .zip(keys.iter())
        .map(|(node_id, key)| {
            let mut ack = PrimaryTransferMemberAcknowledgement {
                version: 1,
                node_id: node_id.into(),
                cluster_id: request.cluster_id.clone(),
                current_primary_id: request.current_primary_id.clone(),
                replacement_primary_id: request.replacement_primary_id.clone(),
                authority_epoch: request.next_authority_epoch,
                operation_id: request.operation_id.clone(),
                issued_at_unix_seconds: now.saturating_sub(121),
                signature: String::new(),
            };
            ack.signature = hex_encode(&key.sign(&ack.signing_bytes()).to_bytes());
            ack
        })
        .collect();
    let members = BTreeMap::from([
        (
            "node-a".into(),
            hex_encode(&keys[0].verifying_key().to_bytes()),
        ),
        (
            "node-b".into(),
            hex_encode(&keys[1].verifying_key().to_bytes()),
        ),
    ]);
    let lease = policy_context(Some(7)).lease.unwrap();
    assert!(
        registry
            .coordinate_primary_transfer(&request, &acknowledgements, &members, &lease)
            .await
            .is_err()
    );
    assert!(!registry.readiness().unwrap().transfer_supported);
}

#[test]
fn transfer_receipt_is_bound_to_cluster_primary_epoch_and_operation() {
    let request = PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "family-home".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 4,
        operation_id: "c7b03278-02f9-4a92-9c13-56054e2a19f4".into(),
    };
    let receipt = PrimaryTransferFenceReceipt {
        version: 1,
        provider_id: "fence.hypervisor".into(),
        cluster_id: request.cluster_id.clone(),
        fenced_node_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        authority_epoch: request.next_authority_epoch,
        operation_id: request.operation_id.clone(),
        issued_at_unix_seconds: 1_900_000_000,
        provider_proof: "opaque-provider-proof".into(),
    };

    request.validate().unwrap();
    receipt
        .validate_binding(&request, "fence.hypervisor")
        .unwrap();
    let mut wrong_epoch = receipt.clone();
    wrong_epoch.authority_epoch += 1;
    assert!(
        wrong_epoch
            .validate_binding(&request, "fence.hypervisor")
            .is_err()
    );
    let mut wrong_target = receipt;
    wrong_target.replacement_primary_id = "node-c".into();
    assert!(
        wrong_target
            .validate_binding(&request, "fence.hypervisor")
            .is_err()
    );
}

#[test]
fn primary_transfer_request_rejects_self_target_and_zero_epoch() {
    let mut request = PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "family-home".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 4,
        operation_id: "c7b03278-02f9-4a92-9c13-56054e2a19f4".into(),
    };
    assert!(request.validate().is_ok());
    request.replacement_primary_id = request.current_primary_id.clone();
    assert!(request.validate().is_err());
    request.replacement_primary_id = "node-b".into();
    request.next_authority_epoch = 0;
    assert!(request.validate().is_err());
}

#[test]
fn primary_transfer_epoch_overflow_fails_closed_instead_of_reusing_max_epoch() {
    let request = PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "family-home".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: u64::MAX,
        operation_id: "transfer-max-epoch".into(),
    };
    let lease = PolicyAuthorityState {
        version: 1,
        cluster_id: "family-home".into(),
        local_node_id: "node-a".into(),
        authority_epoch: u64::MAX,
        lease_expires_at_unix_seconds: u64::MAX,
        provider_id: "quorum.test".into(),
        provider_proof: "test-proof".into(),
    };

    assert!(validate_primary_transfer_advance(&request, &lease).is_err());

    let mut valid_next_epoch = request;
    valid_next_epoch.next_authority_epoch = 8;
    let mut current_lease = lease;
    current_lease.authority_epoch = 7;
    assert!(validate_primary_transfer_advance(&valid_next_epoch, &current_lease).is_ok());
}

fn activation_proposal() -> PrimaryClusterActivationProposal {
    let membership = activation_membership_revision();
    PrimaryClusterActivationProposal {
        version: 1,
        cluster_id: membership.cluster_id.clone(),
        primary_node_id: membership.authority_node_id.clone(),
        membership_revision: membership.revision,
        membership_digest: membership.membership_digest.clone(),
        active_member_ids: membership
            .members
            .iter()
            .map(|member| member.node_id.clone())
            .collect(),
        activation_id: "activation-3".into(),
    }
}

fn activation_member_signing_keys() -> [SigningKey; 3] {
    [
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
        SigningKey::from_bytes(&[3; 32]),
    ]
}

fn activation_membership_revision() -> ConsulMembershipRevision {
    let keys = activation_member_signing_keys();
    let members = ["node-a", "node-b", "node-c"]
        .into_iter()
        .zip(keys.iter())
        .map(|(node_id, key)| ConsulMembershipMember {
            node_id: node_id.into(),
            identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
        })
        .collect();
    ConsulMembershipRevision::sign("family-home".into(), "node-a".into(), 3, members, &keys[0])
        .unwrap()
}

fn activation_acknowledgement(
    proposal: &PrimaryClusterActivationProposal,
    node_id: &str,
    key: &SigningKey,
    issued_at_unix_seconds: u64,
) -> PrimaryClusterActivationAcknowledgement {
    let mut acknowledgement = PrimaryClusterActivationAcknowledgement {
        version: 1,
        node_id: node_id.into(),
        cluster_id: proposal.cluster_id.clone(),
        activation_id: proposal.activation_id.clone(),
        membership_revision: proposal.membership_revision,
        membership_digest: proposal.membership_digest.clone(),
        proposal_digest: proposal.digest().unwrap(),
        issued_at_unix_seconds,
        signature: String::new(),
    };
    acknowledgement.signature = hex_encode(&key.sign(&acknowledgement.signing_bytes()).to_bytes());
    acknowledgement
}

async fn register_and_activate_test_cluster(
    registry: &PrimaryAuthorityRegistry,
    state: &StateStore,
    local_node_id: &str,
) -> PrimaryClusterActivationReceipt {
    let proposal = activation_proposal();
    let membership = activation_membership_revision();
    let keys = activation_member_signing_keys();
    let trusted_primary_key = hex_encode(&keys[0].verifying_key().to_bytes());
    let local_identity_key = membership
        .public_keys()
        .unwrap()
        .remove(local_node_id)
        .expect("local node key is in signed membership");
    persist_verified_primary_membership(
        state,
        &membership,
        &trusted_primary_key,
        local_node_id,
        &local_identity_key,
    )
    .unwrap();
    let now = now_unix_seconds().expect("current time");
    let acknowledgements = ["node-a", "node-b", "node-c"]
        .into_iter()
        .zip(keys.iter())
        .map(|(node_id, key)| activation_acknowledgement(&proposal, node_id, key, now))
        .collect::<Vec<_>>();
    registry
        .register_activation_provider(Arc::new(TestActivationProvider {
            activation_calls: Arc::new(AtomicUsize::new(0)),
            current_checks: Arc::new(AtomicUsize::new(0)),
        }))
        .unwrap();
    registry
        .activate_planned_cluster(
            state,
            &proposal,
            &membership,
            PrimaryActivationLocalIdentity {
                node_id: local_node_id,
                identity_public_key: &local_identity_key,
            },
            &acknowledgements,
            now,
        )
        .await
        .unwrap()
}

#[test]
fn cluster_activation_requires_fresh_signed_ack_from_every_active_member() {
    let proposal = activation_proposal();
    let membership = activation_membership_revision();
    let keys = activation_member_signing_keys();
    let trusted_primary_key = hex_encode(&keys[0].verifying_key().to_bytes());
    let now = 1_900_000_000;
    let acknowledgements = ["node-a", "node-b", "node-c"]
        .into_iter()
        .zip(keys.iter())
        .map(|(node_id, key)| activation_acknowledgement(&proposal, node_id, key, now))
        .collect::<Vec<_>>();

    validate_primary_cluster_activation_acknowledgements(
        &proposal,
        &membership,
        &trusted_primary_key,
        &acknowledgements,
        now,
    )
    .unwrap();

    let providers_only = PrimaryAuthorityRegistry::default();
    providers_only
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();
    providers_only
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();
    assert!(!providers_only.readiness().unwrap().transfer_supported);

    assert!(
        validate_primary_cluster_activation_acknowledgements(
            &proposal,
            &membership,
            &trusted_primary_key,
            &acknowledgements[..2],
            now,
        )
        .is_err()
    );

    let mut stale = acknowledgements.clone();
    stale[1] = activation_acknowledgement(&proposal, "node-b", &keys[1], now - 121);
    assert!(
        validate_primary_cluster_activation_acknowledgements(
            &proposal,
            &membership,
            &trusted_primary_key,
            &stale,
            now,
        )
        .is_err()
    );

    let mut wrong_membership = proposal.clone();
    wrong_membership.membership_revision += 1;
    assert!(
        validate_primary_cluster_activation_acknowledgements(
            &wrong_membership,
            &membership,
            &trusted_primary_key,
            &acknowledgements,
            now,
        )
        .is_err()
    );

    let mut unenrolled = acknowledgements;
    unenrolled[2] =
        activation_acknowledgement(&proposal, "node-d", &SigningKey::from_bytes(&[4; 32]), now);
    assert!(
        validate_primary_cluster_activation_acknowledgements(
            &proposal,
            &membership,
            &trusted_primary_key,
            &unenrolled,
            now,
        )
        .is_err()
    );
}

#[tokio::test]
async fn registry_runs_planned_activation_only_after_all_acknowledgements_and_keeps_failover_off() {
    let state = StateStore::open(":memory:").unwrap();
    let proposal = activation_proposal();
    let membership = activation_membership_revision();
    let keys = activation_member_signing_keys();
    let member_keys = membership.public_keys().unwrap();
    let trusted_primary_key = hex_encode(&keys[0].verifying_key().to_bytes());
    let local_identity_key = member_keys.get("node-a").unwrap().clone();
    persist_verified_primary_membership(
        &state,
        &membership,
        &trusted_primary_key,
        "node-a",
        &local_identity_key,
    )
    .unwrap();
    let now = 1_900_000_000;
    let acknowledgements = ["node-a", "node-b", "node-c"]
        .into_iter()
        .zip(keys.iter())
        .map(|(node_id, key)| activation_acknowledgement(&proposal, node_id, key, now))
        .collect::<Vec<_>>();
    let activation_calls = Arc::new(AtomicUsize::new(0));
    let current_checks = Arc::new(AtomicUsize::new(0));
    let registry = PrimaryAuthorityRegistry::default();
    registry
        .register_activation_provider(Arc::new(TestActivationProvider {
            activation_calls: Arc::clone(&activation_calls),
            current_checks: Arc::clone(&current_checks),
        }))
        .unwrap();
    registry
        .register_quorum_provider(Arc::new(TestQuorumProvider {
            current_epoch: 7,
            available: true,
        }))
        .unwrap();
    registry
        .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
        .unwrap();

    let mut wrong_key_acknowledgements = acknowledgements.clone();
    wrong_key_acknowledgements[1] =
        activation_acknowledgement(&proposal, "node-b", &SigningKey::from_bytes(&[9; 32]), now);
    assert!(
        registry
            .activate_planned_cluster(
                &state,
                &proposal,
                &membership,
                PrimaryActivationLocalIdentity {
                    node_id: "node-a",
                    identity_public_key: &local_identity_key,
                },
                &wrong_key_acknowledgements,
                now,
            )
            .await
            .is_err()
    );
    let wrong_local_key = hex_encode(&SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes());
    assert!(
        registry
            .activate_planned_cluster(
                &state,
                &proposal,
                &membership,
                PrimaryActivationLocalIdentity {
                    node_id: "node-a",
                    identity_public_key: &wrong_local_key,
                },
                &acknowledgements,
                now,
            )
            .await
            .is_err()
    );
    assert_eq!(activation_calls.load(Ordering::SeqCst), 0);

    assert!(
        registry
            .activate_planned_cluster(
                &state,
                &proposal,
                &membership,
                PrimaryActivationLocalIdentity {
                    node_id: "node-a",
                    identity_public_key: &local_identity_key,
                },
                &acknowledgements[..2],
                now,
            )
            .await
            .is_err()
    );
    assert_eq!(activation_calls.load(Ordering::SeqCst), 0);

    let receipt = registry
        .activate_planned_cluster(
            &state,
            &proposal,
            &membership,
            PrimaryActivationLocalIdentity {
                node_id: "node-a",
                identity_public_key: &local_identity_key,
            },
            &acknowledgements,
            now,
        )
        .await
        .unwrap();
    assert_eq!(receipt.activation_epoch, 4);
    assert_eq!(activation_calls.load(Ordering::SeqCst), 1);
    assert_eq!(current_checks.load(Ordering::SeqCst), 1);
    assert!(
        state
            .get(ACTIVATION_HIGH_WATER_NAMESPACE, ACTIVATION_HIGH_WATER_KEY)
            .unwrap()
            .is_some()
    );
    registry
        .check_policy_mutation(&policy_context(Some(7)))
        .expect("policy write requires the provider's current activation proof");
    assert_eq!(current_checks.load(Ordering::SeqCst), 2);

    let readiness = registry.readiness().unwrap();
    assert_eq!(
        readiness.activation_provider_id.as_deref(),
        Some("activation.test")
    );
    assert_eq!(
        readiness.transfer_state,
        "blocked_transfer_commit_path_missing"
    );
    assert!(!readiness.transfer_supported);
    assert!(
        readiness.crash_failover_blockers.iter().any(|item| {
            item.contains("libvirt adapter verifies a root-owned persistent fence")
        })
    );
    assert!(
        !readiness
            .crash_failover_blockers
            .iter()
            .any(|item| item.contains("no adapter that invokes and verifies"))
    );
}

#[test]
fn signed_membership_keys_are_persisted_and_successors_are_verified_on_each_node() {
    let database = std::env::temp_dir().join(format!(
        "homekhelper-node-membership-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let keys = activation_member_signing_keys();
    let bootstrap_key = hex_encode(&keys[0].verifying_key().to_bytes());
    let local_key = hex_encode(&keys[1].verifying_key().to_bytes());
    let initial = activation_membership_revision();

    {
        let state = StateStore::open(&database).unwrap();
        let unrelated_key =
            hex_encode(&SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes());
        assert!(
            persist_verified_primary_membership(
                &state,
                &initial,
                &bootstrap_key,
                "node-b",
                &unrelated_key,
            )
            .is_err()
        );
        assert!(
            state
                .get(
                    PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
                    PRIMARY_MEMBERSHIP_TRUST_KEY
                )
                .unwrap()
                .is_none()
        );

        let keys_by_node = persist_verified_primary_membership(
            &state,
            &initial,
            &bootstrap_key,
            "node-b",
            &local_key,
        )
        .unwrap();
        assert_eq!(keys_by_node.get("node-b"), Some(&local_key));
        assert_eq!(
            verify_accepted_primary_membership(&state, &initial, "node-b", &local_key).unwrap(),
            keys_by_node
        );
        assert!(
            verify_accepted_primary_membership(
                &state,
                &initial,
                "node-b",
                &hex_encode(&SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes()),
            )
            .is_err()
        );
    }

    let mut members = initial.members.clone();
    members.retain(|member| member.node_id != "node-c");
    let successor = ConsulMembershipRevision::sign(
        initial.cluster_id.clone(),
        initial.authority_node_id.clone(),
        initial.revision + 1,
        members,
        &keys[0],
    )
    .unwrap();
    let next_primary = SigningKey::from_bytes(&[4; 32]);
    let mut rotated_members = successor.members.clone();
    rotated_members[0].identity_public_key = hex_encode(&next_primary.verifying_key().to_bytes());
    let rotated = ConsulMembershipRevision::sign_primary_key_transition(
        &successor,
        rotated_members.clone(),
        &keys[0],
        &next_primary,
    )
    .unwrap();
    let post_rotation = ConsulMembershipRevision::sign(
        successor.cluster_id.clone(),
        successor.authority_node_id.clone(),
        rotated.revision + 1,
        rotated_members,
        &next_primary,
    )
    .unwrap();

    {
        let state = StateStore::open(&database).unwrap();
        persist_verified_primary_membership(&state, &initial, &bootstrap_key, "node-b", &local_key)
            .expect("exact current revision is idempotent after restart");
        persist_verified_primary_membership(
            &state,
            &successor,
            &bootstrap_key,
            "node-b",
            &local_key,
        )
        .expect("immediate primary-signed successor advances the durable proof");
        persist_verified_primary_membership(&state, &rotated, &bootstrap_key, "node-b", &local_key)
            .expect("cross-signed primary key rotation advances the durable proof");
        persist_verified_primary_membership(
            &state,
            &post_rotation,
            &bootstrap_key,
            "node-b",
            &local_key,
        )
        .expect("new primary key signs subsequent revisions without replacing bootstrap trust");
        assert!(
            persist_verified_primary_membership(
                &state,
                &initial,
                &bootstrap_key,
                "node-b",
                &local_key,
            )
            .is_err()
        );

        let alternate_bootstrap =
            hex_encode(&SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes());
        assert!(
            persist_verified_primary_membership(
                &state,
                &successor,
                &alternate_bootstrap,
                "node-b",
                &local_key,
            )
            .is_err()
        );

        let mut tampered = post_rotation.clone();
        tampered.members[1].identity_public_key =
            hex_encode(&SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes());
        assert!(
            persist_verified_primary_membership(
                &state,
                &tampered,
                &bootstrap_key,
                "node-b",
                &local_key,
            )
            .is_err()
        );

        let stored: PrimaryMembershipTrustRecord = serde_json::from_str(
            &state
                .get(
                    PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
                    PRIMARY_MEMBERSHIP_TRUST_KEY,
                )
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stored.revision, post_rotation);
        assert_eq!(
            stored.current_primary_public_key,
            hex_encode(&next_primary.verifying_key().to_bytes())
        );
    }

    let _ = std::fs::remove_file(&database);
    let _ = std::fs::remove_file(database.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(database.with_extension("sqlite-shm"));
}

#[tokio::test]
async fn registry_restores_only_provider_verified_current_activation_after_restart() {
    let state = StateStore::open(":memory:").unwrap();
    let activation_calls = Arc::new(AtomicUsize::new(0));
    let current_checks = Arc::new(AtomicUsize::new(0));
    let registry = PrimaryAuthorityRegistry::default();
    registry
        .register_activation_provider(Arc::new(TestActivationProvider {
            activation_calls: Arc::clone(&activation_calls),
            current_checks: Arc::clone(&current_checks),
        }))
        .unwrap();

    let receipt = registry
        .restore_current_activation(&state, "node-b")
        .await
        .expect("restore provider-owned activation after daemon restart");

    assert_eq!(receipt.activation_id, "activation-3");
    assert_eq!(activation_calls.load(Ordering::SeqCst), 0);
    assert_eq!(current_checks.load(Ordering::SeqCst), 1);
    registry
        .validate_current_activation_for("family-home", "node-a", "node-b")
        .expect("restored process-local cache should be usable after current-state check");
    assert_eq!(current_checks.load(Ordering::SeqCst), 2);
    assert!(!registry.readiness().unwrap().transfer_supported);
}

#[tokio::test]
async fn registry_refuses_restored_activation_for_non_member() {
    let state = StateStore::open(":memory:").unwrap();
    let registry = PrimaryAuthorityRegistry::default();
    registry
        .register_activation_provider(Arc::new(TestActivationProvider {
            activation_calls: Arc::new(AtomicUsize::new(0)),
            current_checks: Arc::new(AtomicUsize::new(0)),
        }))
        .unwrap();

    assert!(
        registry
            .restore_current_activation(&state, "node-outsider")
            .await
            .is_err()
    );
}

#[test]
fn activation_high_water_survives_restart_and_rejects_replayed_provider_state() {
    let database = std::env::temp_dir().join(format!(
        "homekhelper-nodes-activation-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let receipt = PrimaryClusterActivationReceipt {
        version: 1,
        provider_id: "activation.test".into(),
        cluster_id: "family-home".into(),
        activation_id: "activation-3".into(),
        activation_epoch: 4,
        primary_node_id: "node-a".into(),
        membership_revision: 3,
        membership_digest: "ab".repeat(32),
        active_member_ids: vec!["node-a".into(), "node-b".into(), "node-c".into()],
        issued_at_unix_seconds: 1_900_000_000,
        provider_proof: "test-provider-proof".into(),
    };

    {
        let state = StateStore::open(&database).unwrap();
        persist_activation_high_water(&state, &receipt).unwrap();
    }

    {
        let state = StateStore::open(&database).unwrap();
        let mut stale = receipt.clone();
        stale.activation_epoch = 3;
        assert!(persist_activation_high_water(&state, &stale).is_err());

        let mut conflicting_same_epoch = receipt.clone();
        conflicting_same_epoch.activation_id = "activation-stale".into();
        assert!(persist_activation_high_water(&state, &conflicting_same_epoch).is_err());

        let mut reused_id = receipt.clone();
        reused_id.activation_epoch = 5;
        assert!(persist_activation_high_water(&state, &reused_id).is_err());

        let mut regressed_membership = receipt.clone();
        regressed_membership.activation_epoch = 5;
        regressed_membership.activation_id = "activation-4".into();
        regressed_membership.membership_revision = 2;
        assert!(persist_activation_high_water(&state, &regressed_membership).is_err());

        let mut next = receipt.clone();
        next.activation_epoch = 5;
        next.activation_id = "activation-4".into();
        next.membership_revision = 4;
        next.membership_digest = "cd".repeat(32);
        persist_activation_high_water(&state, &next).unwrap();

        let stored: ActivationHighWaterMark = serde_json::from_str(
            &state
                .get(ACTIVATION_HIGH_WATER_NAMESPACE, ACTIVATION_HIGH_WATER_KEY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stored.activation_epoch, 5);
        assert_eq!(stored.membership_revision, 4);
        assert_eq!(stored.activation_id, "activation-4");
    }

    let _ = std::fs::remove_file(&database);
    let _ = std::fs::remove_file(database.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(database.with_extension("sqlite-shm"));
}

#[test]
fn cluster_activation_receipt_binds_provider_and_all_members() {
    let proposal = activation_proposal();
    let receipt = PrimaryClusterActivationReceipt {
        version: 1,
        provider_id: "activation.external-anchor".into(),
        cluster_id: proposal.cluster_id.clone(),
        activation_id: proposal.activation_id.clone(),
        activation_epoch: 1,
        primary_node_id: proposal.primary_node_id.clone(),
        membership_revision: proposal.membership_revision,
        membership_digest: proposal.membership_digest.clone(),
        active_member_ids: proposal.active_member_ids.clone(),
        issued_at_unix_seconds: 1_900_000_000,
        provider_proof: "opaque-provider-proof".into(),
    };
    receipt
        .validate_binding(&proposal, "activation.external-anchor")
        .unwrap();

    let mut missing_member = receipt.clone();
    missing_member.active_member_ids.pop();
    assert!(
        missing_member
            .validate_binding(&proposal, "activation.external-anchor")
            .is_err()
    );
    assert!(
        receipt
            .validate_binding(&proposal, "activation.untrusted")
            .is_err()
    );
}
