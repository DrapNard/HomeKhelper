use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct TestMutationAuthorityGuard {
    epoch: u64,
    fenced: bool,
}

impl PolicyMutationAuthorityGuard for TestMutationAuthorityGuard {
    fn id(&self) -> &str {
        "test.authority"
    }

    fn check_policy_mutation(&self, context: &PolicyMutationAuthorityContext) -> Result<()> {
        let lease = context
            .lease
            .as_ref()
            .ok_or_else(|| anyhow!("missing lease"))?;
        if lease.authority_epoch != self.epoch {
            return Err(anyhow!("stale authority epoch"));
        }
        if self.fenced {
            return Err(anyhow!("local node is fenced"));
        }
        Ok(())
    }
}

fn primary_authority_state(epoch: u64) -> PolicyAuthorityState {
    PolicyAuthorityState {
        version: 1,
        cluster_id: "family-home".into(),
        local_node_id: "node-a".into(),
        authority_epoch: epoch,
        lease_expires_at_unix_seconds: unix_time_now() + 60,
        provider_id: "quorum.test".into(),
        provider_proof: "signed-quorum-lease".into(),
    }
}

fn configure_local_primary(state: &StateStore) {
    state
        .put(
            NODE_CONFIGURATION_NAMESPACE,
            NODE_CONFIGURATION_KEY,
            r#"{"mode":"master_slave","local_node_id":"node-a","master_node_id":"node-a"}"#,
        )
        .unwrap();
}

fn mutation_test_rule(id: &str) -> AclRule {
    AclRule {
        id: id.into(),
        priority: 10,
        subject: AclSubject::Everyone,
        resource: "app:media".into(),
        action: "app.view".into(),
        effect: AclEffect::Allow,
    }
}

#[test]
fn primary_policy_writes_keep_legacy_behavior_until_authority_is_provisioned() {
    let state = StateStore::open(":memory:").unwrap();
    configure_local_primary(&state);
    let policy = PolicyEngine::new(state);
    policy
        .upsert_rule(&mutation_test_rule("legacy-primary-write"))
        .unwrap();
    assert_eq!(policy.revision().unwrap(), 1);
}

#[test]
fn policy_writes_reject_stale_epochs_fenced_nodes_and_missing_guards() {
    let state = StateStore::open(":memory:").unwrap();
    configure_local_primary(&state);
    state
        .put(
            NODE_AUTHORITY_STATE_NAMESPACE,
            NODE_AUTHORITY_STATE_KEY,
            &serde_json::to_string(&primary_authority_state(3)).unwrap(),
        )
        .unwrap();
    let policy = PolicyEngine::new(state.clone());
    let rule = mutation_test_rule("guarded-primary-write");

    assert!(policy.upsert_rule(&rule).is_err());
    assert_eq!(policy.revision().unwrap(), 0);

    policy
        .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
            epoch: 4,
            fenced: false,
        }))
        .unwrap();
    assert!(policy.upsert_rule(&rule).is_err());
    assert_eq!(policy.revision().unwrap(), 0);

    state
        .put(
            NODE_AUTHORITY_STATE_NAMESPACE,
            NODE_AUTHORITY_STATE_KEY,
            &serde_json::to_string(&primary_authority_state(4)).unwrap(),
        )
        .unwrap();
    let fenced_policy = PolicyEngine::new(state.clone());
    fenced_policy
        .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
            epoch: 4,
            fenced: true,
        }))
        .unwrap();
    assert!(fenced_policy.upsert_rule(&rule).is_err());
    assert_eq!(fenced_policy.revision().unwrap(), 0);

    let live_policy = PolicyEngine::new(state);
    live_policy
        .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
            epoch: 4,
            fenced: false,
        }))
        .unwrap();
    live_policy.upsert_rule(&rule).unwrap();
    assert_eq!(live_policy.revision().unwrap(), 1);
}

#[test]
fn replicated_policy_snapshots_require_primary_epoch_evidence_when_guarded() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            NODE_CONFIGURATION_NAMESPACE,
            NODE_CONFIGURATION_KEY,
            r#"{"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"}"#,
        )
        .unwrap();
    let policy = PolicyEngine::new(state);
    policy
        .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
            epoch: 9,
            fenced: false,
        }))
        .unwrap();
    let rule = mutation_test_rule("node-policy.replica");

    // The old sequence-only path remains usable only before authority guards are provisioned.
    assert!(
        policy
            .replace_rules_with_id_prefix_at_revision(
                "node-policy.",
                std::slice::from_ref(&rule),
                "nodes.policy-sync",
                "node-a",
                1,
            )
            .is_err()
    );
    assert_eq!(policy.revision().unwrap(), 0);

    let stale_lease = primary_authority_state(8);
    assert!(
        policy
            .replace_rules_with_id_prefix_at_revision_from_authority(
                "node-policy.",
                std::slice::from_ref(&rule),
                "nodes.policy-sync",
                "node-a",
                1,
                PolicyReplicaAuthority {
                    authority_node_id: "node-a",
                    lease: Some(&stale_lease),
                },
            )
            .is_err()
    );
    assert_eq!(policy.revision().unwrap(), 0);

    let current_lease = primary_authority_state(9);
    policy
        .replace_rules_with_id_prefix_at_revision_from_authority(
            "node-policy.",
            std::slice::from_ref(&rule),
            "nodes.policy-sync",
            "node-a",
            1,
            PolicyReplicaAuthority {
                authority_node_id: "node-a",
                lease: Some(&current_lease),
            },
        )
        .unwrap();
    assert_eq!(policy.revision().unwrap(), 1);
    assert_eq!(policy.rules().unwrap()[0].id, rule.id);
}

#[tokio::test]
async fn acl_mutations_advance_durable_revision_and_publish_after_commit() {
    let state = StateStore::open(":memory:").unwrap();
    let events = EventBus::default();
    let mut receiver = events.subscribe();
    let policy = PolicyEngine::with_events(state, events);

    assert_eq!(policy.revision().unwrap(), 0);
    let rule = AclRule {
        id: "revision-test".into(),
        priority: 10,
        subject: AclSubject::Everyone,
        resource: "app:media".into(),
        action: "app.view".into(),
        effect: AclEffect::Allow,
    };
    policy.upsert_rule(&rule).unwrap();
    let first = receiver.recv().await.unwrap();
    assert_eq!(first.topic, "policy.changed");
    assert_eq!(first.payload["revision"], 1);
    assert_eq!(policy.revision().unwrap(), 1);

    policy.remove_rule("missing-rule").unwrap();
    assert!(matches!(
        receiver.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert_eq!(policy.revision().unwrap(), 1);

    policy.remove_rule("revision-test").unwrap();
    let second = receiver.recv().await.unwrap();
    assert_eq!(second.payload["revision"], 2);
    assert_eq!(policy.revision().unwrap(), 2);
}

#[test]
fn secondary_keeps_replica_policy_but_rejects_local_acl_mutations() {
    let state = StateStore::open(":memory:").unwrap();
    let policy = PolicyEngine::new(state.clone());
    let primary_rule = AclRule {
        id: "node-policy.primary-allow".into(),
        priority: 100,
        subject: AclSubject::Group("family".into()),
        resource: "app:photos".into(),
        action: "app.view".into(),
        effect: AclEffect::Allow,
    };
    // Seed policy before the node is configured as a secondary, as if it had received the
    // last valid signed snapshot while the primary was online.
    policy.upsert_rule(&primary_rule).unwrap();
    let previous_revision = policy.revision().unwrap();
    state
        .put(
            NODE_CONFIGURATION_NAMESPACE,
            NODE_CONFIGURATION_KEY,
            r#"{"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"}"#,
        )
        .unwrap();

    let local_write = AclRule {
        id: "local-secondary-allow".into(),
        priority: 200,
        subject: AclSubject::Everyone,
        resource: "app:private".into(),
        action: "app.view".into(),
        effect: AclEffect::Allow,
    };
    assert!(policy.upsert_rule(&local_write).is_err());
    assert!(policy.remove_rule(&primary_rule.id).is_err());
    assert!(
        policy
            .replace_rules_with_id_prefix("local-", std::slice::from_ref(&local_write))
            .is_err()
    );
    assert_eq!(policy.revision().unwrap(), previous_revision);
    let retained = policy.rules().unwrap();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].id, primary_rule.id);

    // A verified, monotonic primary snapshot remains the only way to update replica ACLs.
    let replacement = AclRule {
        id: "node-policy.primary-deny".into(),
        priority: 100,
        subject: AclSubject::Group("family".into()),
        resource: "app:photos".into(),
        action: "app.view".into(),
        effect: AclEffect::Deny,
    };
    policy
        .replace_rules_with_id_prefix_at_revision(
            "node-policy.",
            std::slice::from_ref(&replacement),
            "nodes.policy-sync",
            "node-a",
            1,
        )
        .unwrap();
    let updated = policy.rules().unwrap();
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0].id, replacement.id);

    // Corrupt/unknown authority state cannot silently reopen the policy writer.
    state
        .put(NODE_CONFIGURATION_NAMESPACE, NODE_CONFIGURATION_KEY, "{}")
        .unwrap();
    assert!(policy.upsert_rule(&local_write).is_err());
}

struct TestPlugin {
    id: String,
    version: String,
    init_calls: Arc<AtomicUsize>,
    start_calls: Arc<AtomicUsize>,
    stop_calls: Arc<AtomicUsize>,
    fail_init: bool,
    fail_start: AtomicBool,
    fail_stop: AtomicBool,
}

#[async_trait]
impl Plugin for TestPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.id.clone(),
            name: "Test plugin".into(),
            version: self.version.clone(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: homekhelper_plugin_api::PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        self.init_calls.fetch_add(1, Ordering::SeqCst);
        context.state.put("plugin-tests", &self.id, "initialized")?;
        if self.fail_init {
            return Err(anyhow!("test init failure"));
        }
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_start.load(Ordering::SeqCst) {
            return Err(anyhow!("test start failure"));
        }
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_stop.load(Ordering::SeqCst) {
            return Err(anyhow!("test stop failure"));
        }
        Ok(())
    }
}

struct FileOpenerPlugin {
    opener_operation: String,
    download_result_field: String,
}

#[async_trait]
impl Plugin for FileOpenerPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "test.file-opener".into(),
            name: "Test file opener".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: homekhelper_plugin_api::PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![
            UiContribution::FileOpener {
                id: "archive.open".into(),
                title: "Archive viewer".into(),
                description: "Open supported archives in a controlled workspace.".into(),
                targets: vec![homekhelper_plugin_api::FileOpenTarget::Managed],
                access: homekhelper_plugin_api::FileOpenAccess::ReadOnly,
                extensions: vec!["zip".into(), "tar.gz".into()],
                operation: self.opener_operation.clone(),
            },
            UiContribution::FileAction {
                id: "archive.create".into(),
                title: "Create archive".into(),
                description: "Create a new archive from this folder.".into(),
                targets: vec![homekhelper_plugin_api::FileOpenTarget::Managed],
                extensions: vec![],
                directories: true,
                download_result_field: Some(self.download_result_field.clone()),
                operation: self.opener_operation.clone(),
            },
        ]
    }

    fn operations(&self) -> Vec<homekhelper_plugin_api::PluginOperation> {
        vec![homekhelper_plugin_api::PluginOperation {
            id: "open".into(),
            title: "Open archive".into(),
            description: "Test operation".into(),
            kind: homekhelper_plugin_api::OperationKind::Query,
            capability: "archive.read".into(),
            input_example: serde_json::json!({}),
        }]
    }
}

struct WorkspacePagePlugin {
    workspace_id: String,
}

#[async_trait]
impl Plugin for WorkspacePagePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "test.workspace-page".into(),
            name: "Test workspace page".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: homekhelper_plugin_api::PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::WorkspacePage {
            workspace_id: self.workspace_id.clone(),
            workspace_title: "Network & access".into(),
            workspace_icon: "network".into(),
            route: "/network/test".into(),
            title: "Test provider".into(),
            icon: "plug".into(),
        }]
    }
}

fn test_plugin(
    id: &str,
    fail_init: bool,
) -> (
    Arc<TestPlugin>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    test_plugin_with_version(id, "1.0.0", fail_init)
}

fn test_plugin_with_version(
    id: &str,
    version: &str,
    fail_init: bool,
) -> (
    Arc<TestPlugin>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    let init_calls = Arc::new(AtomicUsize::new(0));
    let start_calls = Arc::new(AtomicUsize::new(0));
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let plugin = Arc::new(TestPlugin {
        id: id.into(),
        version: version.into(),
        init_calls: Arc::clone(&init_calls),
        start_calls: Arc::clone(&start_calls),
        stop_calls: Arc::clone(&stop_calls),
        fail_init,
        fail_start: AtomicBool::new(false),
        fail_stop: AtomicBool::new(false),
    });
    (plugin, init_calls, start_calls, stop_calls)
}

#[tokio::test]
async fn plugin_registration_initializes_starts_and_publishes_an_event() {
    let state = StateStore::open(":memory:").unwrap();
    let events = EventBus::new(4);
    let mut receiver = events.subscribe();
    let manager = PluginManager::new(events, state.clone());
    let (plugin, init_calls, start_calls, _) = test_plugin("test.lifecycle", false);

    manager.register(plugin).await.unwrap();

    assert_eq!(init_calls.load(Ordering::SeqCst), 1);
    assert_eq!(start_calls.load(Ordering::SeqCst), 1);
    assert!(manager.get("test.lifecycle").is_some());
    assert_eq!(
        state
            .get("plugin-tests", "test.lifecycle")
            .unwrap()
            .as_deref(),
        Some("initialized")
    );
    let event = receiver.recv().await.unwrap();
    assert_eq!(event.topic, "plugin.started");
    assert_eq!(event.payload["id"], "test.lifecycle");
}

#[tokio::test]
async fn unsupported_platform_is_rejected_before_plugin_lifecycle_runs() {
    let state = StateStore::open(":memory:").unwrap();
    let manager = PluginManager::new_for_platform(EventBus::new(4), state, "windows");
    let (plugin, init_calls, start_calls, stop_calls) = test_plugin("test.linux-only", false);

    let error = manager.register(plugin).await.unwrap_err().to_string();
    assert!(error.contains("does not support host platform windows"));
    assert_eq!(init_calls.load(Ordering::SeqCst), 0);
    assert_eq!(start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stop_calls.load(Ordering::SeqCst), 0);
    assert!(manager.is_empty());
}

#[tokio::test]
async fn invalid_package_version_is_rejected_before_plugin_lifecycle_runs() {
    let state = StateStore::open(":memory:").unwrap();
    let manager = PluginManager::new(EventBus::new(4), state);
    let (plugin, init_calls, start_calls, stop_calls) =
        test_plugin_with_version("test.version", "not-semver", false);

    let error = manager.register(plugin).await.unwrap_err().to_string();
    assert!(error.contains("invalid package version"));
    assert_eq!(init_calls.load(Ordering::SeqCst), 0);
    assert_eq!(start_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stop_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn duplicate_and_failed_plugins_are_not_registered() {
    let state = StateStore::open(":memory:").unwrap();
    let manager = PluginManager::new(EventBus::new(4), state);
    let (first, _, _, _) = test_plugin("test.duplicate", false);
    manager.register(first).await.unwrap();
    let (duplicate, duplicate_init, duplicate_start, _) = test_plugin("test.duplicate", false);
    assert!(manager.register(duplicate).await.is_err());
    assert_eq!(duplicate_init.load(Ordering::SeqCst), 0);
    assert_eq!(duplicate_start.load(Ordering::SeqCst), 0);

    let (failed, failed_init, failed_start, _) = test_plugin("test.failed", true);
    assert!(manager.register(failed).await.is_err());
    assert_eq!(failed_init.load(Ordering::SeqCst), 1);
    assert_eq!(failed_start.load(Ordering::SeqCst), 0);
    assert!(manager.get("test.failed").is_none());
}

#[tokio::test]
async fn plugin_unregistration_stops_before_removing_and_publishes_an_event() {
    let state = StateStore::open(":memory:").unwrap();
    let events = EventBus::new(4);
    let mut receiver = events.subscribe();
    let manager = PluginManager::new(events, state);
    let (plugin, _, _, stop_calls) = test_plugin("test.stop", false);
    manager.register(plugin).await.unwrap();
    let _ = receiver.recv().await.unwrap();

    manager.unregister("test.stop").await.unwrap();
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert!(manager.get("test.stop").is_none());
    let event = receiver.recv().await.unwrap();
    assert_eq!(event.topic, "plugin.stopped");
    assert_eq!(event.payload["id"], "test.stop");
}

#[tokio::test]
async fn failed_plugin_stop_keeps_the_plugin_registered() {
    let state = StateStore::open(":memory:").unwrap();
    let manager = PluginManager::new(EventBus::new(4), state);
    let (plugin, _, _, stop_calls) = test_plugin("test.stop-failure", false);
    plugin.fail_stop.store(true, Ordering::SeqCst);
    manager.register(plugin).await.unwrap();
    assert!(manager.unregister("test.stop-failure").await.is_err());
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert!(manager.get("test.stop-failure").is_some());
}

#[tokio::test]
async fn failed_plugin_start_is_compensated_with_stop_and_never_registered() {
    let state = StateStore::open(":memory:").unwrap();
    let manager = PluginManager::new(EventBus::new(4), state);
    let (plugin, _, start_calls, stop_calls) = test_plugin("test.start-failure", false);
    plugin.fail_start.store(true, Ordering::SeqCst);

    assert!(manager.register(plugin).await.is_err());
    assert_eq!(start_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert!(manager.get("test.start-failure").is_none());
}

#[tokio::test]
async fn plugin_shutdown_stops_every_plugin_before_reporting_failures() {
    let state = StateStore::open(":memory:").unwrap();
    let manager = PluginManager::new(EventBus::new(8), state);
    let (healthy, _, _, healthy_stops) = test_plugin("test.shutdown-healthy", false);
    let (failing, _, _, failing_stops) = test_plugin("test.shutdown-failing", false);
    failing.fail_stop.store(true, Ordering::SeqCst);
    manager.register(healthy).await.unwrap();
    manager.register(failing).await.unwrap();

    assert!(manager.shutdown().await.is_err());
    assert_eq!(healthy_stops.load(Ordering::SeqCst), 1);
    assert_eq!(failing_stops.load(Ordering::SeqCst), 1);
    assert!(manager.get("test.shutdown-healthy").is_none());
    assert!(manager.get("test.shutdown-failing").is_some());
}

#[tokio::test]
async fn acl_deny_wins_at_the_same_priority() {
    let state = StateStore::open(":memory:").unwrap();
    let policy = PolicyEngine::new(state);
    policy
        .upsert_rule(&AclRule {
            id: "allow".into(),
            priority: 10,
            subject: AclSubject::Everyone,
            resource: "app:*".into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    policy
        .upsert_rule(&AclRule {
            id: "deny".into(),
            priority: 10,
            subject: AclSubject::User("alice".into()),
            resource: "app:jellyfin".into(),
            action: "app.view".into(),
            effect: AclEffect::Deny,
        })
        .unwrap();
    let subject = Subject {
        id: uuid::Uuid::nil(),
        username: "alice".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    assert!(
        !policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "app:jellyfin".into(),
                    action: "app.view".into(),
                    context: Default::default()
                }
            )
            .await
            .allowed
    );
}

#[test]
fn acl_patterns_reject_ambiguous_wildcards_and_unsafe_ids() {
    let mut rule = AclRule {
        id: "valid-rule".into(),
        priority: 1,
        subject: AclSubject::Everyone,
        resource: "app:*".into(),
        action: "app.view".into(),
        effect: AclEffect::Allow,
    };
    assert!(validate_acl_rule(&rule).is_ok());
    rule.resource = "app:*:more*".into();
    assert!(validate_acl_rule(&rule).is_err());
    rule.resource = "app:*".into();
    rule.id = "unsafe id".into();
    assert!(validate_acl_rule(&rule).is_err());
    rule.id = "valid-rule".into();
    rule.subject = AclSubject::NetworkTag("tag:family".into());
    assert!(validate_acl_rule(&rule).is_ok());
    rule.subject = AclSubject::Context {
        key: "source_ip".into(),
        value: "192.168.1.20".into(),
    };
    assert!(validate_acl_rule(&rule).is_ok());
    rule.subject = AclSubject::NetworkNode("not a node id".into());
    assert!(validate_acl_rule(&rule).is_err());
}

#[test]
fn replacing_provider_acl_rules_is_atomic_and_preserves_local_rules() {
    let state = StateStore::open(":memory:").unwrap();
    let policy = PolicyEngine::new(state.clone());
    let rule = |id: &str, resource: &str| AclRule {
        id: id.into(),
        priority: 10,
        subject: AclSubject::Everyone,
        resource: resource.into(),
        action: "app.view".into(),
        effect: AclEffect::Allow,
    };

    policy
        .upsert_rule(&rule("local-family", "app:photos"))
        .unwrap();
    policy
        .upsert_rule(&rule("node-policy.old", "app:old"))
        .unwrap();
    policy
        .replace_rules_with_id_prefix("node-policy.", &[rule("node-policy.new", "app:new")])
        .unwrap();
    let active = policy.rules().unwrap();
    assert!(active.iter().any(|entry| entry.id == "local-family"));
    assert!(active.iter().any(|entry| entry.id == "node-policy.new"));
    assert!(!active.iter().any(|entry| entry.id == "node-policy.old"));

    // Invalid replacement input is rejected before the transaction, leaving the active
    // provider rules intact rather than partially removing the old snapshot.
    assert!(
        policy
            .replace_rules_with_id_prefix("node-policy.", &[rule("unowned-rule", "app:invalid")],)
            .is_err()
    );
    let after_failure = policy.rules().unwrap();
    assert!(
        after_failure
            .iter()
            .any(|entry| entry.id == "node-policy.new")
    );
    assert!(after_failure.iter().any(|entry| entry.id == "local-family"));
}

#[test]
fn provider_acl_revision_and_replacement_commit_as_one_monotonic_transition() {
    let state = StateStore::open(":memory:").unwrap();
    let policy = PolicyEngine::new(state.clone());
    let local = AclRule {
        id: "local-break-glass".into(),
        priority: 100,
        subject: AclSubject::Role("administrator".into()),
        resource: "*".into(),
        action: "*".into(),
        effect: AclEffect::Allow,
    };
    let imported = AclRule {
        id: "node-policy.primary-rule".into(),
        priority: 10,
        subject: AclSubject::Everyone,
        resource: "app:media".into(),
        action: "app.view".into(),
        effect: AclEffect::Allow,
    };
    policy.upsert_rule(&local).unwrap();
    policy
        .replace_rules_with_id_prefix_at_revision(
            "node-policy.",
            std::slice::from_ref(&imported),
            "nodes.policy-sync",
            "primary",
            4,
        )
        .unwrap();

    // A stale snapshot cannot clear rules or advance the stored checkpoint.
    assert!(
        policy
            .replace_rules_with_id_prefix_at_revision(
                "node-policy.",
                &[],
                "nodes.policy-sync",
                "primary",
                4,
            )
            .is_err()
    );
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .any(|rule| rule.id == imported.id)
    );
    assert_eq!(
        state.get("nodes.policy-sync", "primary").unwrap(),
        Some("4".into())
    );

    // A genuinely newer empty snapshot clears only the provider-owned ACL set.
    policy
        .replace_rules_with_id_prefix_at_revision(
            "node-policy.",
            &[],
            "nodes.policy-sync",
            "primary",
            5,
        )
        .unwrap();
    let rules = policy.rules().unwrap();
    assert!(rules.iter().any(|rule| rule.id == local.id));
    assert!(
        rules
            .iter()
            .all(|rule| !rule.id.starts_with("node-policy."))
    );
    assert_eq!(
        state.get("nodes.policy-sync", "primary").unwrap(),
        Some("5".into())
    );
}

#[tokio::test]
async fn network_and_context_subjects_require_matching_trusted_context() {
    let state = StateStore::open(":memory:").unwrap();
    let policy = PolicyEngine::new(state.clone());
    policy
        .upsert_rule(&AclRule {
            id: "family-network".into(),
            priority: 10,
            subject: AclSubject::NetworkTag("tag:family".into()),
            resource: "share:photos".into(),
            action: "share.connect".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    policy
        .upsert_rule(&AclRule {
            id: "deny-guest-node".into(),
            priority: 10,
            subject: AclSubject::NetworkNode("node:guest-laptop".into()),
            resource: "share:photos".into(),
            action: "share.connect".into(),
            effect: AclEffect::Deny,
        })
        .unwrap();
    let subject = Subject {
        id: uuid::Uuid::nil(),
        username: "guest".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    let request = PolicyRequest {
        resource: "share:photos".into(),
        action: "share.connect".into(),
        context: [
            ("network_tags".into(), "tag:family,tag:media".into()),
            ("network_node".into(), "node:guest-laptop".into()),
        ]
        .into_iter()
        .collect(),
    };
    assert!(!policy.evaluate(&subject, &request).await.allowed);

    let request = PolicyRequest {
        context: [("network_tags".into(), "tag:family".into())]
            .into_iter()
            .collect(),
        ..request
    };
    assert!(policy.evaluate(&subject, &request).await.allowed);

    let reloaded = PolicyEngine::new(state);
    assert!(reloaded.evaluate(&subject, &request).await.allowed);
    assert!(
        !reloaded
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "share:photos".into(),
                    action: "share.connect".into(),
                    context: Default::default(),
                }
            )
            .await
            .allowed
    );
}

struct NetworkContextProvider;

#[async_trait]
impl PolicyProvider for NetworkContextProvider {
    fn id(&self) -> &str {
        "test.network-context"
    }

    async fn enrich_context(&self, _: &Subject, request: &mut PolicyRequest) -> Result<()> {
        request
            .context
            .insert("network_node".into(), "node:verified".into());
        Ok(())
    }

    async fn evaluate(&self, _: &Subject, _: &PolicyRequest) -> Result<Option<PolicyDecision>> {
        Ok(None)
    }
}

#[tokio::test]
async fn provider_enrichment_precedes_persistent_acl_evaluation() {
    let policy = PolicyEngine::new(StateStore::open(":memory:").unwrap());
    policy.register(Arc::new(NetworkContextProvider));
    policy
        .upsert_rule(&AclRule {
            id: "verified-network-node".into(),
            priority: 1,
            subject: AclSubject::NetworkNode("node:verified".into()),
            resource: "share:photos".into(),
            action: "share.connect".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    let subject = Subject {
        id: uuid::Uuid::nil(),
        username: "guest".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    assert!(
        policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "share:photos".into(),
                    action: "share.connect".into(),
                    context: Default::default(),
                }
            )
            .await
            .allowed
    );
}

#[tokio::test]
async fn higher_priority_rule_overrides_lower_priority_rule() {
    let state = StateStore::open(":memory:").unwrap();
    let policy = PolicyEngine::new(state);
    policy
        .upsert_rule(&AclRule {
            id: "allow".into(),
            priority: 20,
            subject: AclSubject::Everyone,
            resource: "file:*".into(),
            action: "files.read".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    policy
        .upsert_rule(&AclRule {
            id: "deny".into(),
            priority: 10,
            subject: AclSubject::Everyone,
            resource: "file:private/*".into(),
            action: "files.read".into(),
            effect: AclEffect::Deny,
        })
        .unwrap();
    let subject = Subject {
        id: uuid::Uuid::nil(),
        username: "alice".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    assert!(
        policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "file:private/notes.txt".into(),
                    action: "files.read".into(),
                    context: Default::default()
                }
            )
            .await
            .allowed
    );
}

#[tokio::test]
async fn unmatched_subject_is_not_granted_access() {
    let state = StateStore::open(":memory:").unwrap();
    let policy = PolicyEngine::new(state);
    policy
        .upsert_rule(&AclRule {
            id: "family".into(),
            priority: 1,
            subject: AclSubject::Group("family".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    let subject = Subject {
        id: uuid::Uuid::nil(),
        username: "guest".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    assert!(
        !policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "app:jellyfin".into(),
                    action: "app.open".into(),
                    context: Default::default()
                }
            )
            .await
            .allowed
    );
}

#[tokio::test]
async fn authenticated_shell_access_does_not_grant_every_app() {
    let policy = PolicyEngine::new(StateStore::open(":memory:").unwrap());
    let subject = Subject {
        id: uuid::Uuid::nil(),
        username: "guest".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    assert!(
        !policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "plugin:apps.core".into(),
                    action: "plugin.view".into(),
                    context: Default::default(),
                },
            )
            .await
            .allowed
    );
    assert!(
        policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "plugins".into(),
                    action: "plugin.view".into(),
                    context: Default::default(),
                },
            )
            .await
            .allowed
    );
    assert!(
        !policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: "app:jellyfin".into(),
                    action: "app.view".into(),
                    context: Default::default(),
                },
            )
            .await
            .allowed
    );
}

#[test]
fn audit_log_persists_security_records() {
    let audit = AuditLog::new(StateStore::open(":memory:").unwrap());
    audit
        .record(
            "alice",
            "share:family",
            "share.manage",
            false,
            "ACL rule deny",
        )
        .unwrap();
    let records = audit.list(10).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].subject, "alice");
    assert!(!records[0].allowed);
}

#[test]
fn file_contributions_must_reference_a_real_plugin_operation() {
    let valid = Arc::new(FileOpenerPlugin {
        opener_operation: "open".into(),
        download_result_field: "created".into(),
    });
    assert!(validate_ui_contributions(valid.as_ref()).is_ok());
    let invalid = Arc::new(FileOpenerPlugin {
        opener_operation: "not-registered".into(),
        download_result_field: "created".into(),
    });
    assert!(validate_ui_contributions(invalid.as_ref()).is_err());
    let invalid_download_field = Arc::new(FileOpenerPlugin {
        opener_operation: "open".into(),
        download_result_field: "../path".into(),
    });
    assert!(validate_ui_contributions(invalid_download_field.as_ref()).is_err());
}

#[test]
fn workspace_pages_require_a_portable_workspace_identifier() {
    let valid = WorkspacePagePlugin {
        workspace_id: "network-access".into(),
    };
    assert!(validate_ui_contributions(&valid).is_ok());
    let invalid = WorkspacePagePlugin {
        workspace_id: "../../host".into(),
    };
    assert!(validate_ui_contributions(&invalid).is_err());
}

#[test]
fn audit_records_bound_untrusted_field_lengths() {
    let audit = AuditLog::new(StateStore::open(":memory:").unwrap());
    audit
        .record(
            "s".repeat(MAX_AUDIT_SUBJECT_CHARS + 1),
            "r".repeat(MAX_AUDIT_RESOURCE_CHARS + 1),
            "a".repeat(MAX_AUDIT_ACTION_CHARS + 1),
            false,
            "x".repeat(MAX_AUDIT_REASON_CHARS + 1),
        )
        .unwrap();
    let record = audit.list(1).unwrap().pop().unwrap();
    assert_eq!(record.subject.chars().count(), MAX_AUDIT_SUBJECT_CHARS + 1);
    assert_eq!(
        record.resource.chars().count(),
        MAX_AUDIT_RESOURCE_CHARS + 1
    );
    assert_eq!(record.action.chars().count(), MAX_AUDIT_ACTION_CHARS + 1);
    assert_eq!(record.reason.chars().count(), MAX_AUDIT_REASON_CHARS + 1);
    assert!(record.reason.ends_with('…'));
}

#[test]
fn scheduler_persists_orders_and_atomically_claims_due_jobs() {
    let state = StateStore::open(":memory:").unwrap();
    let scheduler = Scheduler::new(state.clone());
    scheduler
        .schedule(ScheduledJob::pending(
            "later",
            "backup.core",
            200,
            serde_json::json!({"destination":"usb"}),
        ))
        .unwrap();
    scheduler
        .schedule(ScheduledJob::pending(
            "first",
            "backup.core",
            100,
            serde_json::Value::Null,
        ))
        .unwrap();
    let reloaded = Scheduler::new(state);
    assert_eq!(
        reloaded
            .jobs()
            .unwrap()
            .iter()
            .map(|job| job.id.as_str())
            .collect::<Vec<_>>(),
        ["first", "later"]
    );
    assert_eq!(
        reloaded
            .claim_due(100)
            .unwrap()
            .iter()
            .map(|job| job.id.as_str())
            .collect::<Vec<_>>(),
        ["first"]
    );
    assert!(reloaded.claim_due(100).unwrap().is_empty());
    assert_eq!(reloaded.jobs().unwrap()[0].id, "first");
    assert_eq!(
        reloaded.jobs().unwrap()[0].status,
        ScheduledJobStatus::Running
    );
    assert_eq!(reloaded.jobs().unwrap()[1].id, "later");
    reloaded
        .finish("first", ScheduledJobStatus::Succeeded, 150)
        .unwrap();
    assert_eq!(
        reloaded.jobs().unwrap()[0].status,
        ScheduledJobStatus::Succeeded
    );
}

#[test]
fn scheduler_restart_marks_abandoned_work_interrupted_without_replay() {
    let root =
        std::env::temp_dir().join(format!("homekhelper-scheduler-restart-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    let database = root.join("state.sqlite");
    let state = StateStore::open(&database).unwrap();
    let scheduler = Scheduler::new(state.clone());
    scheduler
        .schedule(ScheduledJob::pending(
            "restart-job",
            "user-id",
            10,
            serde_json::Value::Null,
        ))
        .unwrap();
    assert_eq!(scheduler.claim_due(10).unwrap().len(), 1);

    drop(scheduler);
    drop(state);

    let restarted_state = StateStore::open(&database).unwrap();
    let restarted = Scheduler::new(restarted_state.clone());
    let running = restarted.running_jobs().unwrap();
    assert_eq!(running.len(), 1);
    assert_eq!(running[0].status, ScheduledJobStatus::Running);
    restarted.mark_interrupted("restart-job", 20).unwrap();

    drop(restarted);
    drop(restarted_state);

    let recovered_state = StateStore::open(&database).unwrap();
    let recovered = Scheduler::new(recovered_state);
    let job = recovered.jobs().unwrap().pop().unwrap();
    assert_eq!(job.status, ScheduledJobStatus::Interrupted);
    assert_eq!(job.started_at_unix, Some(10));
    assert_eq!(job.finished_at_unix, Some(20));
    assert!(recovered.claim_due(u64::MAX).unwrap().is_empty());
    drop(recovered);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn scheduler_migrates_jobs_without_lifecycle_fields_to_pending() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            SCHEDULED_JOBS_NAMESPACE,
            "legacy-job",
            r#"{"id":"legacy-job","owner":"backup.core","run_at_unix":5,"payload":null}"#,
        )
        .unwrap();
    let scheduler = Scheduler::new(state);
    let legacy = scheduler.jobs().unwrap().pop().unwrap();
    assert_eq!(legacy.status, ScheduledJobStatus::Pending);
    assert_eq!(legacy.started_at_unix, None);
    assert_eq!(legacy.finished_at_unix, None);
    assert_eq!(scheduler.claim_due(5).unwrap().len(), 1);
}

#[tokio::test]
async fn scheduler_waits_for_notification_without_a_polling_timer() {
    let scheduler = Scheduler::new(StateStore::open(":memory:").unwrap());
    let waiter = scheduler.clone();
    let task = tokio::spawn(async move { waiter.wait_for_due().await });
    tokio::task::yield_now().await;
    scheduler
        .schedule(ScheduledJob::pending(
            "immediate",
            "test.core",
            current_unix(),
            serde_json::Value::Null,
        ))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("scheduled change must wake the waiter")
        .unwrap()
        .unwrap();
}

#[test]
fn scheduler_rejects_unsafe_identifiers_and_oversized_payloads() {
    let scheduler = Scheduler::new(StateStore::open(":memory:").unwrap());
    assert!(
        scheduler
            .schedule(ScheduledJob {
                id: "../escape".into(),
                owner: "test.core".into(),
                run_at_unix: 1,
                payload: serde_json::Value::Null,
                status: ScheduledJobStatus::Pending,
                started_at_unix: None,
                finished_at_unix: None,
            })
            .is_err()
    );
    assert!(
        scheduler
            .schedule(ScheduledJob {
                id: "large".into(),
                owner: "test.core".into(),
                run_at_unix: 1,
                payload: serde_json::Value::String("x".repeat(MAX_SCHEDULED_JOB_PAYLOAD_BYTES)),
                status: ScheduledJobStatus::Pending,
                started_at_unix: None,
                finished_at_unix: None,
            })
            .is_err()
    );
}

#[test]
fn file_place_and_directory_user_extension_require_valid_ids_and_declared_operations() {
    struct SurfacePlugin {
        ui: Vec<UiContribution>,
        ops: Vec<homekhelper_plugin_api::PluginOperation>,
    }

    #[async_trait]
    impl Plugin for SurfacePlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "test.surfaces".into(),
                name: "Test surfaces".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: homekhelper_plugin_api::PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn ui(&self) -> Vec<UiContribution> {
            self.ui.clone()
        }

        fn operations(&self) -> Vec<homekhelper_plugin_api::PluginOperation> {
            self.ops.clone()
        }
    }

    let op = homekhelper_plugin_api::PluginOperation {
        id: "list_places".into(),
        title: "List places".into(),
        description: "Test".into(),
        kind: homekhelper_plugin_api::OperationKind::Query,
        capability: "app.open".into(),
        input_example: serde_json::json!({}),
    };

    let valid = SurfacePlugin {
        ui: vec![
            UiContribution::FilePlace {
                id: "test.devices".into(),
                title: "Devices".into(),
                icon: "storage".into(),
                operation: "list_places".into(),
            },
            UiContribution::DirectoryUserExtension {
                id: "test.namespaces".into(),
                title: "User namespaces".into(),
                description: "Inspect user namespaces".into(),
                operation: "list_places".into(),
            },
        ],
        ops: vec![op.clone()],
    };
    assert!(validate_ui_contributions(&valid).is_ok());

    let missing_op = SurfacePlugin {
        ui: vec![UiContribution::FilePlace {
            id: "test.devices".into(),
            title: "Devices".into(),
            icon: "storage".into(),
            operation: "nonexistent".into(),
        }],
        ops: vec![op.clone()],
    };
    assert!(validate_ui_contributions(&missing_op).is_err());

    let bad_dir_id = SurfacePlugin {
        ui: vec![UiContribution::DirectoryUserExtension {
            id: "../bad".into(),
            title: "Bad".into(),
            description: "Bad".into(),
            operation: "list_places".into(),
        }],
        ops: vec![op],
    };
    assert!(validate_ui_contributions(&bad_dir_id).is_err());
}
