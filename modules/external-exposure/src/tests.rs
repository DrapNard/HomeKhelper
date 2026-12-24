use super::*;
use homekhelper_auth::Subject;
use homekhelper_core::Core;
use homekhelper_events::EventBus;
use homekhelper_module_reverse_proxy::ReverseProxyPlugin;
use homekhelper_plugin_api::InvocationAuthorizer;
use std::{
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct BlockingIntegration {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl ExternalExposureIntegration for BlockingIntegration {
    async fn apply(
        &self,
        _: &ExternalExposure,
        _: Vec<PortForward>,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        self.entered.notify_one();
        self.release.notified().await;
        Ok(())
    }

    async fn disable(
        &self,
        _: &ExternalExposure,
        _: Vec<PortForward>,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct RecoveryIntegration(Mutex<Vec<String>>);

#[async_trait]
impl ExternalExposureIntegration for RecoveryIntegration {
    async fn apply(
        &self,
        exposure: &ExternalExposure,
        _: Vec<PortForward>,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("apply:{}", exposure.id));
        Ok(())
    }

    async fn disable(
        &self,
        exposure: &ExternalExposure,
        _: Vec<PortForward>,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("disable:{}", exposure.id));
        Ok(())
    }

    async fn apply_proxy_provider(&self, provider_id: &str, _: InvocationContext) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("apply-proxy:{provider_id}"));
        Ok(())
    }

    async fn preflight_proxy_provider(
        &self,
        provider_id: &str,
        _: InvocationContext,
    ) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("preflight-proxy:{provider_id}"));
        Ok(())
    }
}

#[cfg(unix)]
async fn firewall_socket_fixture(
    response: PrivilegedResponse,
    expected: Vec<ExternalFirewallBinding>,
) -> (PathBuf, tokio::task::JoinHandle<()>) {
    let socket = std::env::temp_dir().join(format!(
        "homekhelper-exposure-firewall-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    firewall_socket_fixture_at(socket, response, expected).await
}

#[cfg(unix)]
async fn firewall_socket_fixture_at(
    socket: PathBuf,
    response: PrivilegedResponse,
    expected: Vec<ExternalFirewallBinding>,
) -> (PathBuf, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        match serde_json::from_slice::<PrivilegedRequest>(&request).unwrap() {
            PrivilegedRequest::ApplyExternalFirewall { bindings } => {
                assert_eq!(bindings, expected)
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(&serde_json::to_vec(&response).unwrap())
            .await
            .unwrap();
    });
    (socket, task)
}

#[cfg(unix)]
#[tokio::test]
async fn firewall_provider_preflight_uses_a_read_only_typed_helper_request() {
    let binding = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let socket = std::env::temp_dir().join(format!(
        "homekhelper-exposure-firewall-preflight-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let expected = binding.clone();
    let fixture = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<PrivilegedRequest>(&request).unwrap(),
            PrivilegedRequest::CheckExternalFirewall {
                bindings: vec![expected]
            }
        );
        stream
            .write_all(&serde_json::to_vec(&PrivilegedResponse::Applied).unwrap())
            .await
            .unwrap();
    });

    UnixSocketFirewallProvider::new(&socket)
        .preflight(&[binding])
        .await
        .unwrap();
    fixture.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn nftables_provider_uses_typed_preflight_and_apply_requests() {
    let binding = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let socket = std::env::temp_dir().join(format!(
        "homekhelper-exposure-nftables-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let expected = binding.clone();
    let fixture = tokio::spawn(async move {
        for expected_request in [
            PrivilegedRequest::CheckExternalNftables {
                bindings: vec![expected.clone()],
            },
            PrivilegedRequest::ApplyExternalNftables {
                bindings: vec![expected],
            },
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<PrivilegedRequest>(&request).unwrap(),
                expected_request
            );
            stream
                .write_all(&serde_json::to_vec(&PrivilegedResponse::Applied).unwrap())
                .await
                .unwrap();
        }
    });
    let provider = UnixSocketFirewallProvider::new_nftables(&socket);
    assert_eq!(provider.id(), "linux.nftables");
    provider
        .preflight(std::slice::from_ref(&binding))
        .await
        .unwrap();
    provider.apply(vec![binding]).await.unwrap();
    fixture.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn empty_firewall_apply_reconciles_managed_rules_and_disabled_provider_refuses_rollback() {
    let (socket, fixture) = firewall_socket_fixture(PrivilegedResponse::Applied, vec![]).await;
    UnixSocketFirewallProvider::new(&socket)
        .apply(Vec::new())
        .await
        .unwrap();
    fixture.await.unwrap();
    std::fs::remove_file(&socket).unwrap();

    let disabled = UnixSocketFirewallProvider::new_configurable(
        &socket,
        Some(FirewallProviderSelection::Disabled),
        false,
    );
    let error = disabled.apply(Vec::new()).await.unwrap_err();
    assert!(error.to_string().contains("cannot reconcile or remove"));
    assert!(
        !socket.exists(),
        "disabled provider must not report a successful rollback without a helper request"
    );
}

#[tokio::test]
async fn switching_firewall_provider_requires_successful_empty_reconciliation() {
    struct AllowFirewallManage;
    #[async_trait]
    impl InvocationAuthorizer for AllowFirewallManage {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource == "plugin:network.external-exposure"
                && action == "network.firewall.manage")
        }
    }

    let state = StateStore::open(":memory:").unwrap();
    let socket = std::env::temp_dir().join(format!(
        "homekhelper-firewall-switch-empty-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let firewall = Arc::new(UnixSocketFirewallProvider::new_configurable(
        &socket,
        Some(FirewallProviderSelection::Iptables),
        false,
    ));
    let plugin =
        ExternalExposurePlugin::with_firewall(Arc::new(ReadOnlyNatProvider), firewall.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let admin = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage));

    let unconfirmed = plugin
        .invoke_with_context(
            "configure_firewall",
            serde_json::json!({"provider":"nftables"}),
            admin.clone(),
        )
        .await
        .unwrap_err();
    assert!(
        unconfirmed
            .to_string()
            .contains("reconcile the current firewall provider")
    );
    assert_eq!(firewall.id(), "linux.iptables");

    let (failed_socket, failed_fixture) = firewall_socket_fixture_at(
        socket.clone(),
        PrivilegedResponse::Rejected {
            message: "fixture left the managed set unchanged".into(),
        },
        vec![],
    )
    .await;
    assert_eq!(failed_socket, socket);
    assert!(
        plugin
            .invoke("rollback_firewall", serde_json::json!({}))
            .await
            .is_err()
    );
    failed_fixture.await.unwrap();
    std::fs::remove_file(&socket).unwrap();
    assert!(
        plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"nftables"}),
                admin.clone(),
            )
            .await
            .is_err()
    );

    let (successful_socket, successful_fixture) =
        firewall_socket_fixture_at(socket.clone(), PrivilegedResponse::Applied, vec![]).await;
    assert_eq!(successful_socket, socket);
    plugin
        .invoke("rollback_firewall", serde_json::json!({}))
        .await
        .unwrap();
    successful_fixture.await.unwrap();
    std::fs::remove_file(&socket).unwrap();

    let switched = plugin
        .invoke_with_context(
            "configure_firewall",
            serde_json::json!({"provider":"nftables"}),
            admin,
        )
        .await
        .unwrap();
    assert_eq!(switched["provider"], "linux.nftables");
    assert_eq!(firewall.id(), "linux.nftables");
    assert_eq!(
        state
            .get(
                FIREWALL_RECONCILIATION_NAMESPACE,
                FIREWALL_RECONCILIATION_KEY,
            )
            .unwrap(),
        None
    );
}

#[derive(Default)]
struct RecordingNat(Mutex<Vec<PortForward>>);
#[async_trait]
impl NatProvider for RecordingNat {
    async fn apply(&self, forwards: Vec<PortForward>) -> Result<()> {
        *self.0.lock().unwrap() = forwards;
        Ok(())
    }
    fn id(&self) -> &'static str {
        "test.mock-router"
    }
}

#[derive(Default)]
struct LoopbackPcpNat {
    lease_expiry: Mutex<u64>,
    renewals: Mutex<Vec<PortForward>>,
}

#[async_trait]
impl NatProvider for LoopbackPcpNat {
    async fn apply(&self, _: Vec<PortForward>) -> Result<()> {
        Ok(())
    }

    async fn renew_one(&self, forward: PortForward) -> Result<NatLeaseStatus> {
        self.renewals.lock().unwrap().push(forward.clone());
        let expiry = unix_time_seconds().saturating_add(MAX_PCP_LEASE_SECONDS);
        *self.lease_expiry.lock().unwrap() = expiry;
        Ok(NatLeaseStatus {
            exposure_id: forward.exposure_id,
            expires_at_unix: Some(expiry),
            state: NatLeaseState::Active,
        })
    }

    fn lease_status(&self) -> Result<Vec<NatLeaseStatus>> {
        Ok(vec![NatLeaseStatus {
            exposure_id: "photos".into(),
            expires_at_unix: Some(*self.lease_expiry.lock().unwrap()),
            state: NatLeaseState::Active,
        }])
    }

    fn id(&self) -> &'static str {
        "router.pcp"
    }

    fn renewal_scope(&self) -> String {
        "router.pcp|loopback-fixture".into()
    }
}

#[derive(Default)]
struct LoopbackScheduler {
    jobs: Mutex<Vec<PluginOperationScheduleRequest>>,
    statuses: Mutex<std::collections::BTreeMap<String, ScheduledPluginOperationStatus>>,
}

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for LoopbackScheduler {
    async fn can(&self, _: &str, _: &str) -> Result<bool> {
        Ok(true)
    }

    async fn schedule_plugin_operation(
        &self,
        request: PluginOperationScheduleRequest,
    ) -> Result<String> {
        let mut jobs = self.jobs.lock().unwrap();
        let job_id = format!("loopback-job-{}", jobs.len() + 1);
        jobs.push(request);
        self.statuses
            .lock()
            .unwrap()
            .insert(job_id.clone(), ScheduledPluginOperationStatus::Pending);
        Ok(job_id)
    }

    async fn cancel_scheduled_plugin_operation(&self, job_id: &str) -> Result<()> {
        self.statuses.lock().unwrap().remove(job_id);
        Ok(())
    }

    async fn scheduled_plugin_operation_status(
        &self,
        job_id: &str,
    ) -> Result<Option<ScheduledPluginOperationStatus>> {
        Ok(self.statuses.lock().unwrap().get(job_id).cloned())
    }
}

#[derive(Default)]
struct RecordingFirewall(Mutex<Vec<ExternalFirewallBinding>>);
#[async_trait]
impl FirewallProvider for RecordingFirewall {
    async fn apply(&self, bindings: Vec<ExternalFirewallBinding>) -> Result<()> {
        *self.0.lock().unwrap() = bindings;
        Ok(())
    }
    fn id(&self) -> &'static str {
        "test.mock-firewall"
    }
}

#[tokio::test]
async fn firewall_provider_selection_persists_without_applying_host_rules() {
    struct AllowFirewallManage;
    #[async_trait]
    impl InvocationAuthorizer for AllowFirewallManage {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource == "plugin:network.external-exposure"
                && action == "network.firewall.manage")
        }
    }

    let state = StateStore::open(":memory:").unwrap();
    let socket = std::env::temp_dir().join(format!(
        "homekhelper-firewall-selection-no-helper-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    assert!(!socket.exists());
    let firewall = Arc::new(UnixSocketFirewallProvider::new_configurable(
        &socket, None, false,
    ));
    let plugin =
        ExternalExposurePlugin::with_firewall(Arc::new(ReadOnlyNatProvider), firewall.clone());
    plugin
        .init(homekhelper_plugin_api::PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let admin = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage));
    let configured = plugin
        .invoke_with_context(
            "configure_firewall",
            serde_json::json!({"provider":"nftables"}),
            admin,
        )
        .await
        .unwrap();
    assert_eq!(configured["provider"], "linux.nftables");
    assert_eq!(configured["rules_applied"], false);
    assert_eq!(firewall.id(), "linux.nftables");
    assert_eq!(
        state
            .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)
            .unwrap()
            .as_deref(),
        Some("nftables")
    );
    assert!(
        !socket.exists(),
        "selection must not contact the privileged helper"
    );

    let mut administrator = Subject::bootstrap_admin();
    administrator.roles.clear();
    let denied = plugin
        .invoke_with_context(
            "configure_firewall",
            serde_json::json!({"provider":"disabled"}),
            InvocationContext::new(administrator, Arc::new(AllowFirewallManage)),
        )
        .await;
    assert!(
        denied.is_err(),
        "non-admin must not configure firewall provider"
    );
    assert_eq!(firewall.id(), "linux.nftables");

    struct DenyFirewallManage;
    #[async_trait]
    impl InvocationAuthorizer for DenyFirewallManage {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(false)
        }
    }
    let acl_denied = plugin
        .invoke_with_context(
            "configure_firewall",
            serde_json::json!({"provider":"iptables"}),
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyFirewallManage)),
        )
        .await;
    assert!(acl_denied.is_err(), "central ACL denial must be enforced");
    assert_eq!(firewall.id(), "linux.nftables");

    let environment_locked = Arc::new(UnixSocketFirewallProvider::new_configurable(
        &socket,
        Some(FirewallProviderSelection::Iptables),
        true,
    ));
    let locked_plugin = ExternalExposurePlugin::with_firewall(
        Arc::new(ReadOnlyNatProvider),
        environment_locked.clone(),
    );
    locked_plugin
        .init(homekhelper_plugin_api::PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        state
            .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)
            .unwrap()
            .as_deref(),
        Some("iptables"),
        "record an environment-selected backend so removing the override cannot forget which rule set may be active"
    );
    let override_denied = locked_plugin
        .invoke_with_context(
            "configure_firewall",
            serde_json::json!({"provider":"nftables"}),
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage)),
        )
        .await;
    assert!(
        override_denied.is_err(),
        "environment override must lock settings"
    );
    assert_eq!(environment_locked.id(), "linux.iptables");

    let mut publication = compose_publication(2283);
    publication.mode = ExposureMode::ExternalTls;
    state
        .put(
            PROXY_NAMESPACE,
            &publication.id,
            &serde_json::to_string(&publication).unwrap(),
        )
        .unwrap();
    state
        .put(
            NAMESPACE,
            "photos",
            &serde_json::to_string(&exposure()).unwrap(),
        )
        .unwrap();
    let blocked_switch = plugin
        .invoke_with_context(
            "configure_firewall",
            serde_json::json!({"provider":"iptables"}),
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage)),
        )
        .await;
    assert!(
        blocked_switch.is_err(),
        "switching backend while external bindings exist could strand helper-managed rules"
    );
    assert_eq!(firewall.id(), "linux.nftables");
    assert_eq!(
        state
            .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)
            .unwrap()
            .as_deref(),
        Some("iptables")
    );
    assert!(!socket.exists());
}

fn exposure() -> ExternalExposure {
    ExternalExposure {
        id: "photos".into(),
        publication_id: "photos-public".into(),
        hostname: "photos.example.net".into(),
        public_address: "8.8.8.8".parse().unwrap(),
        proxy_address: "192.168.1.10".parse().unwrap(),
        vpn_bind_address: None,
        external_port: 443,
        proxy_port: 443,
        protocol: TransportProtocol::Tcp,
    }
}

fn compose_publication(upstream_port: u16) -> Publication {
    Publication {
        id: "photos-public".into(),
        app_id: "photos".into(),
        provider_id: Some("vpn.reverse-proxy.caddy".into()),
        hostname: "photos.example.net".into(),
        bind_address: "192.168.1.10".into(),
        upstream_port,
        mode: ExposureMode::ExternalTls,
    }
}

#[test]
fn compose_recovery_journal_survives_restart_and_blocks_overlapping_intents() {
    let state = StateStore::open(":memory:").unwrap();
    let mut publication = compose_publication(2283);
    publication.mode = ExposureMode::VpnOnly;
    let request = ComposeProxyStateReplacement {
        app_id: "photos".into(),
        expected_publications: Vec::new(),
        publications: vec![publication],
        expected_exposures: Vec::new(),
        exposures: vec![exposure()],
    };
    let record = ComposeRecoveryRecord {
        version: 1,
        phase: "prepared".into(),
        request,
    };

    write_compose_recovery(&state, &record).unwrap();
    assert_eq!(load_compose_recovery(&state).unwrap(), Some(record.clone()));
    assert!(write_compose_recovery(&state, &record).is_err());
    update_compose_recovery(&state, "applying:photos-public").unwrap();

    let persisted = load_compose_recovery(&state).unwrap().unwrap();
    assert_eq!(persisted.phase, "applying:photos-public");
    assert_eq!(persisted.request, record.request);
    clear_compose_recovery(&state, &record).unwrap();
    assert!(load_compose_recovery(&state).unwrap().is_none());
}

#[tokio::test]
async fn interrupted_compose_apply_recovers_after_plugin_restart_with_acl_rechecks() {
    use homekhelper_auth::Subject;

    struct AllowAll;
    #[async_trait]
    impl InvocationAuthorizer for AllowAll {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(true)
        }
    }

    struct DenyExposure;
    #[async_trait]
    impl InvocationAuthorizer for DenyExposure {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(!(resource == "external-exposure:photos" && action == "network.exposure.manage"))
        }
    }

    let state = StateStore::open(":memory:").unwrap();
    let mut desired_publication = compose_publication(2283);
    desired_publication.mode = ExposureMode::VpnOnly;
    let request = ComposeProxyStateReplacement {
        app_id: "photos".into(),
        expected_publications: Vec::new(),
        publications: vec![desired_publication],
        expected_exposures: Vec::new(),
        exposures: vec![exposure()],
    };
    let recovery = ComposeRecoveryRecord {
        version: 1,
        phase: "applying:photos-public".into(),
        request: request.clone(),
    };

    // Simulate a daemon stopping after the journal and SQLite intent were saved, while a
    // provider's response was still ambiguous.
    write_compose_recovery(&state, &recovery).unwrap();
    replace_compose_proxy_state_transaction(
        &state,
        &request.app_id,
        &request.expected_publications,
        &request.publications,
        &request.expected_exposures,
        &request.exposures,
    )
    .unwrap();
    update_compose_recovery(&state, &recovery.phase).unwrap();

    let calls = Arc::new(RecoveryIntegration::default());
    let first_instance =
        ExternalExposurePlugin::new(Arc::new(ReadOnlyNatProvider)).with_integration(calls.clone());
    first_instance
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    drop(first_instance);

    // A fresh plugin instance sees the durable pending record. Its mutations fail closed,
    // the status remains inspectable, and denied recovery cannot reach any provider.
    let restarted =
        ExternalExposurePlugin::new(Arc::new(ReadOnlyNatProvider)).with_integration(calls.clone());
    restarted
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    assert!(
        restarted
            .invoke("upsert", serde_json::to_value(exposure()).unwrap())
            .await
            .unwrap_err()
            .to_string()
            .contains("must be inspected and recovered")
    );

    let denied = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyExposure));
    assert!(
        restarted
            .invoke_with_context("recover_compose_state", serde_json::json!({}), denied,)
            .await
            .unwrap_err()
            .to_string()
            .contains("not authorized")
    );
    assert!(calls.0.lock().unwrap().is_empty());
    assert!(load_compose_recovery(&state).unwrap().is_some());

    let allowed = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll));
    let recovery_status = restarted
        .invoke_with_context(
            "list_compose_recoveries",
            serde_json::json!({}),
            allowed.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        recovery_status["pending"]["phase"],
        "applying:photos-public"
    );

    let result = restarted
        .invoke_with_context("recover_compose_state", serde_json::json!({}), allowed)
        .await
        .unwrap();
    assert_eq!(result["recovered"], true);
    assert_eq!(result["state_restored"], true);
    assert!(load_compose_recovery(&state).unwrap().is_none());
    assert!(load_publications(&state).unwrap().is_empty());
    assert!(restarted.list().unwrap().is_empty());
    assert_eq!(
        *calls.0.lock().unwrap(),
        vec![
            "disable:photos".to_owned(),
            "apply-proxy:vpn.reverse-proxy.caddy".to_owned(),
        ]
    );
}

#[tokio::test]
async fn compose_vpn_only_route_uses_journaled_proxy_coordinator() {
    use homekhelper_auth::Subject;

    struct AllowAll;
    #[async_trait]
    impl InvocationAuthorizer for AllowAll {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(true)
        }
    }

    let state = StateStore::open(":memory:").unwrap();
    let calls = Arc::new(RecoveryIntegration::default());
    let plugin =
        ExternalExposurePlugin::new(Arc::new(ReadOnlyNatProvider)).with_integration(calls.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll));
    let mut publication = compose_publication(2283);
    publication.mode = ExposureMode::VpnOnly;
    let result = plugin
        .invoke_with_context(
            "replace_compose_state",
            serde_json::json!({
                "app_id":"photos",
                "expected_publications":[],
                "publications":[publication],
                "expected_exposures":[],
                "exposures":[]
            }),
            context,
        )
        .await
        .unwrap();

    assert_eq!(result["providers_applied"], true);
    assert_eq!(result["exposures"], serde_json::json!([]));
    assert_eq!(plugin.list().unwrap().len(), 0);
    assert_eq!(load_publications(&state).unwrap().len(), 1);
    assert!(load_compose_recovery(&state).unwrap().is_none());
    assert_eq!(
        *calls.0.lock().unwrap(),
        vec![
            "preflight-proxy:vpn.reverse-proxy.caddy".to_owned(),
            "apply-proxy:vpn.reverse-proxy.caddy".to_owned(),
        ]
    );
}

#[tokio::test]
async fn compose_external_replacement_disables_old_preflights_new_and_rolls_back_on_failure() {
    use homekhelper_auth::Subject;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct AllowAll;
    #[async_trait]
    impl InvocationAuthorizer for AllowAll {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(true)
        }
    }

    #[derive(Default)]
    struct ReplacementIntegration {
        calls: Mutex<Vec<String>>,
        fail_first_apply: AtomicBool,
    }
    #[async_trait]
    impl ExternalExposureIntegration for ReplacementIntegration {
        async fn preflight(
            &self,
            exposure: &ExternalExposure,
            _: &Publication,
            _: Vec<PortForward>,
            _: Vec<ExternalFirewallBinding>,
            _: InvocationContext,
        ) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("preflight-apply:{}", exposure.id));
            Ok(())
        }
        async fn preflight_disable(
            &self,
            exposure: &ExternalExposure,
            _: Vec<PortForward>,
            _: Vec<ExternalFirewallBinding>,
            _: InvocationContext,
        ) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("preflight-disable:{}", exposure.id));
            Ok(())
        }
        async fn apply(
            &self,
            exposure: &ExternalExposure,
            _: Vec<PortForward>,
            _: Vec<PortForward>,
            _: Vec<ExternalFirewallBinding>,
            _: Vec<ExternalFirewallBinding>,
            _: InvocationContext,
        ) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("apply:{}", exposure.id));
            if self.fail_first_apply.swap(false, Ordering::SeqCst) {
                bail!("injected new exposure provider failure")
            }
            Ok(())
        }
        async fn disable(
            &self,
            exposure: &ExternalExposure,
            _: Vec<PortForward>,
            _: Vec<PortForward>,
            _: Vec<ExternalFirewallBinding>,
            _: Vec<ExternalFirewallBinding>,
            _: InvocationContext,
        ) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("disable:{}", exposure.id));
            Ok(())
        }
        async fn apply_proxy_provider(&self, provider: &str, _: InvocationContext) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("apply-proxy:{provider}"));
            Ok(())
        }
        async fn preflight_proxy_provider(
            &self,
            provider: &str,
            _: InvocationContext,
        ) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("preflight-proxy:{provider}"));
            Ok(())
        }
    }

    let state = StateStore::open(":memory:").unwrap();
    let old_publication = compose_publication(2283);
    let old_exposure = exposure();
    state
        .put(
            PROXY_NAMESPACE,
            &old_publication.id,
            &serde_json::to_string(&old_publication).unwrap(),
        )
        .unwrap();
    state
        .put(
            NAMESPACE,
            &old_exposure.id,
            &serde_json::to_string(&old_exposure).unwrap(),
        )
        .unwrap();
    let integration = Arc::new(ReplacementIntegration::default());
    integration.fail_first_apply.store(true, Ordering::SeqCst);
    let plugin = ExternalExposurePlugin::with_firewall(
        Arc::new(LoopbackPcpNat::default()),
        Arc::new(RecordingFirewall::default()),
    )
    .with_integration(integration.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    let mut desired_publication = compose_publication(9000);
    desired_publication.hostname = "photos-new.example.net".into();
    desired_publication.mode = ExposureMode::VpnOnly;
    let mut desired_exposure = old_exposure.clone();
    desired_exposure.hostname = desired_publication.hostname.clone();
    desired_exposure.public_address = "8.8.4.4".parse().unwrap();
    let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll));
    let result = plugin
        .invoke_with_context(
            "replace_compose_state",
            serde_json::json!({
                "app_id":"photos",
                "expected_publications":[old_publication.clone()],
                "publications":[desired_publication.clone()],
                "expected_exposures":[old_exposure.clone()],
                "exposures":[desired_exposure.clone()]
            }),
            context,
        )
        .await
        .unwrap_err();

    assert!(
        format!("{result:#}").contains("injected new exposure provider failure"),
        "unexpected Compose replacement error: {result:#}"
    );
    let restored_publication: Publication = serde_json::from_str(
        &state
            .get(PROXY_NAMESPACE, &old_publication.id)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let restored_exposure: ExternalExposure =
        serde_json::from_str(&state.get(NAMESPACE, &old_exposure.id).unwrap().unwrap()).unwrap();
    assert_eq!(restored_publication, old_publication);
    assert_eq!(restored_exposure, old_exposure);
    assert!(load_compose_recovery(&state).unwrap().is_none());
    assert_eq!(
        *integration.calls.lock().unwrap(),
        vec![
            "preflight-proxy:vpn.reverse-proxy.caddy",
            "preflight-disable:photos",
            "preflight-apply:photos",
            "disable:photos",
            "apply:photos",
            "apply:photos",
            "apply-proxy:vpn.reverse-proxy.caddy",
        ]
    );

    integration.calls.lock().unwrap().clear();
    let result = plugin
        .invoke_with_context(
            "replace_compose_state",
            serde_json::json!({
                "app_id":"photos",
                "expected_publications":[old_publication],
                "publications":[desired_publication.clone()],
                "expected_exposures":[old_exposure],
                "exposures":[desired_exposure.clone()]
            }),
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll)),
        )
        .await
        .unwrap();
    assert_eq!(result["replaced"], true);
    assert_eq!(result["providers_applied"], true);
    let final_publication: Publication = serde_json::from_str(
        &state
            .get(PROXY_NAMESPACE, &desired_publication.id)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let final_exposure: ExternalExposure =
        serde_json::from_str(&state.get(NAMESPACE, &desired_exposure.id).unwrap().unwrap())
            .unwrap();
    assert_eq!(final_publication, desired_publication);
    assert_eq!(final_exposure, desired_exposure);
    assert!(load_compose_recovery(&state).unwrap().is_none());
    assert_eq!(
        *integration.calls.lock().unwrap(),
        vec![
            "preflight-proxy:vpn.reverse-proxy.caddy",
            "preflight-disable:photos",
            "preflight-apply:photos",
            "disable:photos",
            "apply:photos",
            "apply-proxy:vpn.reverse-proxy.caddy",
        ]
    );
}

#[tokio::test]
async fn compose_route_and_exposure_replacement_is_cas_and_transactional() {
    use homekhelper_auth::Subject;

    struct DenyExposure;
    #[async_trait]
    impl InvocationAuthorizer for DenyExposure {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(!(resource == "external-exposure:photos" && action == "network.exposure.manage"))
        }
    }

    let state = StateStore::open(":memory:").unwrap();
    let old_publication = compose_publication(2283);
    let old_exposure = exposure();
    state
        .put(
            PROXY_NAMESPACE,
            &old_publication.id,
            &serde_json::to_string(&old_publication).unwrap(),
        )
        .unwrap();
    state
        .put(
            NAMESPACE,
            &old_exposure.id,
            &serde_json::to_string(&old_exposure).unwrap(),
        )
        .unwrap();
    let plugin = ExternalExposurePlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    // A competing route edit after the browser's snapshot must reject the complete batch.
    state
        .put(
            PROXY_NAMESPACE,
            "photos-public",
            &serde_json::to_string(&compose_publication(3000)).unwrap(),
        )
        .unwrap();
    assert!(
        replace_compose_proxy_state_transaction(
            &state,
            "photos",
            std::slice::from_ref(&old_publication),
            &[compose_publication(9000)],
            std::slice::from_ref(&old_exposure),
            &[exposure()],
        )
        .unwrap_err()
        .to_string()
        .contains("route set changed")
    );
    assert_eq!(
        serde_json::from_str::<Publication>(
            &state
                .get(PROXY_NAMESPACE, "photos-public")
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .upstream_port,
        3000
    );

    let denied_request = serde_json::json!({
        "app_id":"photos",
        "expected_publications":[compose_publication(3000)],
        "publications":[compose_publication(4000)],
        "expected_exposures":[exposure()],
        "exposures":[exposure()]
    });
    let denied_context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyExposure));
    assert!(
        plugin
            .invoke_with_context("replace_compose_state", denied_request, denied_context)
            .await
            .unwrap_err()
            .to_string()
            .contains("not authorized")
    );
    assert_eq!(
        serde_json::from_str::<Publication>(
            &state
                .get(PROXY_NAMESPACE, "photos-public")
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .upstream_port,
        3000
    );

    // Conditional compensation must not overwrite an edit made after the forward batch.
    replace_compose_proxy_state_transaction(
        &state,
        "photos",
        &[compose_publication(3000)],
        &[compose_publication(9000)],
        &[exposure()],
        &[exposure()],
    )
    .unwrap();
    state
        .put(
            PROXY_NAMESPACE,
            "photos-public",
            &serde_json::to_string(&compose_publication(8000)).unwrap(),
        )
        .unwrap();
    assert!(
        replace_compose_proxy_state_transaction(
            &state,
            "photos",
            &[compose_publication(9000)],
            &[compose_publication(3000)],
            &[exposure()],
            &[exposure()],
        )
        .unwrap_err()
        .to_string()
        .contains("route set changed")
    );
    assert_eq!(
        serde_json::from_str::<Publication>(
            &state
                .get(PROXY_NAMESPACE, "photos-public")
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .upstream_port,
        8000
    );

    // Restore the test's expected baseline before fault-injecting the exposure write below.
    state
        .put(
            PROXY_NAMESPACE,
            "photos-public",
            &serde_json::to_string(&compose_publication(3000)).unwrap(),
        )
        .unwrap();

    // If either namespace fails during commit, SQLite rolls back both route and exposure
    // writes. This fixture aborts the exposure insert after the route rows were replaced.
    state
        .transaction(|transaction| {
            transaction.execute_batch(
                "CREATE TRIGGER reject_compose_exposure_insert \
                 BEFORE INSERT ON kv \
                 WHEN NEW.namespace = 'network.external-exposures' \
                 BEGIN SELECT RAISE(ABORT, 'fixture exposure insert failure'); END;",
            )?;
            Ok(())
        })
        .unwrap();
    let current_publication = compose_publication(3000);
    assert!(
        replace_compose_proxy_state_transaction(
            &state,
            "photos",
            &[current_publication],
            &[compose_publication(9000)],
            &[exposure()],
            &[exposure()],
        )
        .is_err()
    );
    assert_eq!(
        serde_json::from_str::<Publication>(
            &state
                .get(PROXY_NAMESPACE, "photos-public")
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .upstream_port,
        3000
    );
    assert_eq!(
        serde_json::from_str::<ExternalExposure>(&state.get(NAMESPACE, "photos").unwrap().unwrap())
            .unwrap(),
        exposure()
    );
}

#[tokio::test]
async fn configuration_update_waits_for_in_flight_exposure_transaction() {
    use homekhelper_auth::Subject;
    use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext};

    struct Allow;
    #[async_trait]
    impl InvocationAuthorizer for Allow {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(true)
        }
    }

    let state = StateStore::open(":memory:").unwrap();
    let proxy = ReverseProxyPlugin::default();
    proxy
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    proxy
        .invoke(
            "upsert",
            serde_json::json!({
                "id":"photos-public",
                "app_id":"photos",
                "hostname":"photos.example.net",
                "bind_address":"192.168.1.10",
                "upstream_port":2283,
                "mode":"vpn_only"
            }),
        )
        .await
        .unwrap();

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let plugin = Arc::new(
        ExternalExposurePlugin::with_firewall(
            Arc::new(ReadOnlyNatProvider),
            Arc::new(ReadOnlyFirewallProvider),
        )
        .with_integration(Arc::new(BlockingIntegration {
            entered: entered.clone(),
            release: release.clone(),
        })),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(exposure()).unwrap())
        .await
        .unwrap();

    let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(Allow));
    let applying = {
        let plugin = plugin.clone();
        let context = context.clone();
        tokio::spawn(async move {
            plugin
                .invoke_with_context("apply", serde_json::json!({"id":"photos"}), context)
                .await
        })
    };
    entered.notified().await;

    let mut update = {
        let plugin = plugin.clone();
        tokio::spawn(async move {
            plugin
                .invoke(
                    "upsert",
                    serde_json::json!({
                        "id":"photos",
                        "publication_id":"photos-public",
                        "hostname":"photos.example.net",
                        "public_address":"8.8.4.4",
                        "proxy_address":"192.168.1.10",
                        "external_port":443,
                        "proxy_port":443,
                        "protocol":"tcp"
                    }),
                )
                .await
        })
    };

    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut update)
            .await
            .is_err(),
        "exposure config changed while its provider transaction was still in flight"
    );
    release.notify_one();
    applying.await.unwrap().unwrap();
    update.await.unwrap().unwrap();
}

#[test]
fn validates_public_https_and_private_proxy_targets() {
    let mut item = exposure();
    assert!(validate(&item).is_ok());
    item.proxy_address = "8.8.8.8".parse().unwrap();
    assert!(validate(&item).is_err());
    item.proxy_address = "192.168.1.10".parse().unwrap();
    item.external_port = 80;
    assert!(validate(&item).is_err());
    item.external_port = 443;
    item.hostname = "https://evil.example".into();
    assert!(validate(&item).is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn privileged_firewall_adapter_uses_typed_local_socket_protocol() {
    let binding = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let (socket, fixture) =
        firewall_socket_fixture(PrivilegedResponse::Applied, vec![binding.clone()]).await;
    UnixSocketFirewallProvider::new(&socket)
        .apply(vec![binding])
        .await
        .unwrap();
    fixture.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn privileged_firewall_adapter_propagates_helper_rejection() {
    let binding = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let (socket, fixture) = firewall_socket_fixture(
        PrivilegedResponse::Rejected {
            message: "fixture refused without applying rules".into(),
        },
        vec![binding.clone()],
    )
    .await;
    let error = UnixSocketFirewallProvider::new(&socket)
        .apply(vec![binding])
        .await
        .unwrap_err()
        .to_string();
    fixture.await.unwrap();
    std::fs::remove_file(socket).unwrap();
    assert!(error.contains("fixture refused without applying rules"));
}

#[test]
fn hostname_labels_follow_dns_length_and_hyphen_rules() {
    let mut item = exposure();
    item.hostname = format!("{}.example.net", "a".repeat(63));
    assert!(validate(&item).is_ok());
    item.hostname = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(item.hostname.len(), 253);
    assert!(validate(&item).is_ok());

    for invalid in [
        "-leading.example.net".to_owned(),
        "trailing-.example.net".to_owned(),
        "valid.-leading.example.net".to_owned(),
        "valid.trailing-.example.net".to_owned(),
        format!("{}.example.net", "a".repeat(64)),
        format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        ),
    ] {
        item.hostname = invalid;
        assert!(
            validate(&item).is_err(),
            "accepted invalid hostname: {}",
            item.hostname
        );
    }
}

#[test]
fn direct_ipv6_requires_one_exact_global_proxy_destination() {
    let mut item = exposure();
    item.public_address = "2606:4700::20".parse().unwrap();
    item.proxy_address = item.public_address;
    item.vpn_bind_address = Some("fd00::10".parse().unwrap());
    assert!(validate(&item).is_ok());
    item.vpn_bind_address = None;
    assert!(
        validate(&item).is_err(),
        "IPv6 must declare its VPN fallback"
    );
    item.vpn_bind_address = Some("fd00::10".parse().unwrap());
    for fallback in ["::1", "fe80::1", "2001:db8::30", "0.0.0.0"] {
        item.vpn_bind_address = Some(fallback.parse().unwrap());
        assert!(
            validate(&item).is_err(),
            "accepted unsafe VPN fallback {fallback}"
        );
    }
    item.vpn_bind_address = Some("fd00::10".parse().unwrap());

    item.proxy_address = "2606:4700::21".parse().unwrap();
    assert!(
        validate(&item).is_err(),
        "must not permit a different destination"
    );

    item.proxy_address = item.public_address;
    for address in [
        "::",
        "::1",
        "fe80::1",
        "fd00::1",
        "ff02::1",
        "2001:db8::30",
        "3fff::1",
        "2002::1",
        "5f00::1",
        "::ffff:192.0.2.1",
    ] {
        item.public_address = address.parse().unwrap();
        item.proxy_address = item.public_address;
        assert!(
            validate(&item).is_err(),
            "accepted unusable IPv6 address {address}"
        );
    }

    item.public_address = "2606:4700::20".parse().unwrap();
    item.proxy_address = "192.168.1.10".parse().unwrap();
    item.vpn_bind_address = Some("fd00::10".parse().unwrap());
    assert!(
        validate(&item).is_err(),
        "must not NAT a global IPv6 exposure"
    );
}

#[test]
fn ipv6_publication_transitions_require_external_or_explicit_vpn_bind() {
    let mut item = exposure();
    item.public_address = "2606:4700::20".parse().unwrap();
    item.proxy_address = item.public_address;
    item.vpn_bind_address = Some("fd00::10".parse().unwrap());
    let publication = Publication {
        id: item.publication_id.clone(),
        app_id: "photos".into(),
        provider_id: Some("vpn.reverse-proxy.caddy".into()),
        hostname: item.hostname.clone(),
        bind_address: "fd00::10".into(),
        upstream_port: 8080,
        mode: ExposureMode::VpnOnly,
    };
    assert!(publication_binding_matches(&item, &publication).unwrap());

    let external = external_publication(&item, &publication);
    assert_eq!(external.mode, ExposureMode::ExternalTls);
    assert_eq!(external.bind_address, "2606:4700::20");
    assert!(publication_binding_matches(&item, &external).unwrap());

    let stale_public_vpn = Publication {
        bind_address: "2606:4700::20".into(),
        ..publication.clone()
    };
    assert!(!publication_binding_matches(&item, &stale_public_vpn).unwrap());
    let no_fallback_public_vpn = ExternalExposure {
        vpn_bind_address: None,
        ..item.clone()
    };
    assert!(!publication_binding_matches(&no_fallback_public_vpn, &stale_public_vpn).unwrap());
    let wrong_vpn = Publication {
        bind_address: "fd00::11".into(),
        ..publication
    };
    assert!(!publication_binding_matches(&item, &wrong_vpn).unwrap());
}

#[test]
fn public_ipv4_rejects_special_purpose_and_shared_address_ranges() {
    let mut item = exposure();
    for address in ["8.8.8.8", "1.1.1.1"] {
        assert!(
            is_public_unicast_ipv4(address.parse().unwrap()),
            "{address}"
        );
    }
    for address in [
        "0.1.2.3",
        "100.64.0.1",
        "100.127.255.254",
        "192.0.2.1",
        "192.88.99.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
    ] {
        assert!(
            !is_public_unicast_ipv4(address.parse().unwrap()),
            "{address}"
        );
        item.public_address = address.parse().unwrap();
        assert!(validate(&item).is_err(), "exposure accepted {address}");
    }
}

#[tokio::test]
async fn plan_matches_publication_and_apply_uses_mock_nat_only() {
    let state = StateStore::open(":memory:").unwrap();
    let core = ReverseProxyPlugin::default();
    core.init(PluginContext {
        events: EventBus::default(),
        state: state.clone(),
    })
    .await
    .unwrap();
    core.invoke("upsert", serde_json::json!({"id":"photos-public","app_id":"photos","hostname":"photos.example.net","bind_address":"192.168.1.10","upstream_port":2283,"mode":"external_tls"})).await.unwrap();
    let nat = Arc::new(RecordingNat::default());
    let firewall = Arc::new(RecordingFirewall::default());
    let plugin = ExternalExposurePlugin::with_firewall(nat.clone(), firewall.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
    let operation_ids: Vec<_> = plugin
        .operations()
        .into_iter()
        .map(|operation| operation.id)
        .collect();
    assert_eq!(
        operation_ids,
        [
            "list",
            "list_compose_recoveries",
            "recover_compose_state",
            "replace_compose_state",
            "upsert",
            "preflight_upsert",
            "remove",
            "plan",
            "apply_nat",
            "enable_pcp_auto_renew",
            "disable_pcp_auto_renew",
            "renew_pcp",
            "firewall_status",
            "configure_firewall",
            "apply_firewall",
            "rollback_firewall",
            "apply",
            "preflight_apply",
            "disable"
        ]
    );
    assert_eq!(
        plugin
            .operation_resource("plan", &serde_json::json!({}))
            .unwrap(),
        "plugin:network.external-exposure"
    );
    let item = exposure();
    assert_eq!(
        plugin
            .operation_resource("apply", &serde_json::json!({"id":"photos"}))
            .unwrap(),
        "external-exposure:photos"
    );
    assert_eq!(
        plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "apply")
            .unwrap()
            .capability,
        "network.exposure.apply"
    );
    plugin
        .invoke("upsert", serde_json::to_value(&item).unwrap())
        .await
        .unwrap();
    assert_eq!(plugin.nat_forwards(None).unwrap().len(), 1);
    assert_eq!(plugin.nat_forwards(Some((&item, false))).unwrap().len(), 0);
    assert_eq!(plugin.nat_forwards(Some((&item, true))).unwrap().len(), 1);
    let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
    assert_eq!(plan["dns_targets"][0]["record_type"], "A");
    assert_eq!(plan["port_forwards"][0]["public_address"], "8.8.8.8");
    assert_eq!(plan["port_forwards"][0]["internal_port"], 443);
    assert_eq!(plan["firewall_provider"], "test.mock-firewall");
    assert_eq!(plan["firewall_bindings"][0]["port"], 443);
    assert_eq!(plan["nat_lease_status"], serde_json::json!([]));
    let renew = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "apply_nat")
        .unwrap();
    assert_eq!(renew.capability, "network.exposure.apply");
    assert_eq!(renew.title, "Reconcile router mappings");
    plugin
        .invoke("apply_nat", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(nat.0.lock().unwrap().len(), 1);
    plugin
        .invoke("apply_firewall", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(firewall.0.lock().unwrap().len(), 1);
    plugin
        .invoke("rollback_firewall", serde_json::json!({}))
        .await
        .unwrap();
    assert!(firewall.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn ipv6_plan_publishes_aaaa_and_never_requests_router_nat() {
    let state = StateStore::open(":memory:").unwrap();
    let proxy = ReverseProxyPlugin::default();
    proxy
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    proxy
        .invoke(
            "upsert",
            serde_json::json!({
                "id":"photos-v6",
                "app_id":"photos",
                "hostname":"photos.example.net",
                "bind_address":"2606:4700::20",
                "upstream_port":2283,
                "mode":"external_tls"
            }),
        )
        .await
        .unwrap();

    let plugin = ExternalExposurePlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
    let mut item = exposure();
    item.id = "photos-v6".into();
    item.publication_id = "photos-v6".into();
    item.public_address = "2606:4700::20".parse().unwrap();
    item.proxy_address = item.public_address;
    item.vpn_bind_address = Some("fd00::10".parse().unwrap());
    plugin
        .invoke("upsert", serde_json::to_value(&item).unwrap())
        .await
        .unwrap();

    assert!(plugin.nat_forwards(None).unwrap().is_empty());
    let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
    assert!(plan["port_forwards"].as_array().unwrap().is_empty());
    assert_eq!(plan["dns_targets"][0]["record_type"], "AAAA");
    assert_eq!(plan["dns_targets"][0]["value"], "2606:4700::20");
    assert_eq!(plan["firewall_bindings"][0]["address"], "2606:4700::20");

    item.proxy_address = "fd00::20".parse().unwrap();
    assert!(validate(&item).is_err());
}

#[tokio::test]
async fn vpn_only_intent_is_excluded_from_public_plan_until_explicit_apply() {
    let state = StateStore::open(":memory:").unwrap();
    let proxy = ReverseProxyPlugin::default();
    proxy
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    proxy
        .invoke(
            "upsert",
            serde_json::json!({
                "id":"photos-public",
                "app_id":"photos",
                "hostname":"photos.example.net",
                "bind_address":"192.168.1.10",
                "upstream_port":2283,
                "mode":"vpn_only"
            }),
        )
        .await
        .unwrap();

    let plugin = ExternalExposurePlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
    let item = exposure();
    plugin
        .invoke("upsert", serde_json::to_value(&item).unwrap())
        .await
        .unwrap();

    let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
    assert!(plan["port_forwards"].as_array().unwrap().is_empty());
    assert!(plan["firewall_bindings"].as_array().unwrap().is_empty());
    assert!(plan["dns_targets"].as_array().unwrap().is_empty());
    assert!(plan["notes"].as_array().unwrap().iter().any(|note| {
        note.as_str().is_some_and(|note| {
            note.contains("VPN-only") && note.contains("excluded from public NAT")
        })
    }));
    assert!(plugin.nat_forwards(None).unwrap().is_empty());
}

#[tokio::test]
async fn preflight_apply_accepts_compose_full_intent_and_stored_id() {
    let state = StateStore::open(":memory:").unwrap();
    let proxy = ReverseProxyPlugin::default();
    proxy
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let plugin = ExternalExposurePlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let item = exposure();
    let publication = Publication {
        id: item.publication_id.clone(),
        app_id: "photos".into(),
        provider_id: Some("vpn.reverse-proxy.caddy".into()),
        hostname: item.hostname.clone(),
        bind_address: item.proxy_address.to_string(),
        upstream_port: 8080,
        mode: ExposureMode::VpnOnly,
    };
    plugin
        .invoke("upsert", serde_json::to_value(&item).unwrap())
        .await
        .unwrap();
    let full_intent = serde_json::to_value(ExternalExposurePreflight {
        exposure: item.clone(),
        publication: publication.clone(),
    })
    .unwrap();

    assert_eq!(
        plugin.preflight_target(&full_intent).unwrap(),
        (item.clone(), publication.clone())
    );
    assert_eq!(
        plugin
            .nat_forwards_with_publication(Some((&item, true)), Some(&publication))
            .unwrap(),
        vec![PortForward {
            exposure_id: item.id.clone(),
            protocol: item.protocol.clone(),
            public_address: item.public_address,
            external_port: item.external_port,
            internal_address: item.proxy_address,
            internal_port: item.proxy_port,
        }],
        "preflight includes a proposed route that has not yet been persisted"
    );
    assert_eq!(
        plugin
            .operation_resource("preflight_apply", &full_intent)
            .unwrap(),
        "external-exposure:photos"
    );
    proxy
        .invoke("upsert", serde_json::to_value(&publication).unwrap())
        .await
        .unwrap();
    assert_eq!(
        plugin
            .preflight_target(&serde_json::json!({"id":"photos"}))
            .unwrap(),
        (item, publication)
    );
    assert!(
        plugin
            .preflight_target(&serde_json::json!({"id":"photos","unexpected":true}))
            .is_err()
    );
}

#[tokio::test]
async fn default_nat_provider_never_applies_network_changes() {
    let state = StateStore::open(":memory:").unwrap();
    let core = Core::new(state);
    core.plugins
        .register(Arc::new(ReverseProxyPlugin::default()))
        .await
        .unwrap();
    core.plugins
        .register(Arc::new(ExternalExposurePlugin::default()))
        .await
        .unwrap();
    let operations = core
        .plugins
        .operations("network.external-exposure")
        .unwrap();
    assert!(operations.iter().any(|operation| operation.id == "plan"));
    assert!(
        operations
            .iter()
            .any(|operation| operation.id == "apply_nat")
    );
    assert!(
        operations
            .iter()
            .any(|operation| operation.id == "apply_firewall")
    );
    assert!(
        operations
            .iter()
            .any(|operation| operation.id == "rollback_firewall")
    );
    let plugin = core.plugins.get("network.external-exposure").unwrap();
    let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
    assert_eq!(plan["nat_provider"], "router.unconfigured");
    assert!(
        plugin
            .invoke("apply_nat", serde_json::json!({}))
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke("apply_firewall", serde_json::json!({}))
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke("rollback_firewall", serde_json::json!({}))
            .await
            .is_err()
    );
    core.plugins.shutdown().await.unwrap();
}

#[tokio::test]
async fn pcp_consent_invocation_renews_one_mapping_and_schedules_next_job_locally() {
    use homekhelper_auth::Subject;
    use homekhelper_plugin_api::InvocationContext;

    let state = StateStore::open(":memory:").unwrap();
    let proxy = ReverseProxyPlugin::default();
    proxy
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    proxy
        .invoke(
            "upsert",
            serde_json::json!({
                "id":"photos-public",
                "app_id":"photos",
                "hostname":"photos.example.net",
                "bind_address":"192.168.1.10",
                "upstream_port":2283,
                "mode":"external_tls"
            }),
        )
        .await
        .unwrap();
    let nat = Arc::new(LoopbackPcpNat::default());
    *nat.lease_expiry.lock().unwrap() = unix_time_seconds().saturating_add(MAX_PCP_LEASE_SECONDS);
    let plugin =
        ExternalExposurePlugin::with_firewall(nat.clone(), Arc::new(RecordingFirewall::default()));
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(exposure()).unwrap())
        .await
        .unwrap();
    let scheduler = Arc::new(LoopbackScheduler::default());
    let context = InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone());

    plugin
        .invoke_with_context(
            "enable_pcp_auto_renew",
            serde_json::json!({"id":"photos","consent_seconds":3_600}),
            context.clone(),
        )
        .await
        .unwrap();
    let first_job = scheduler.jobs.lock().unwrap()[0].clone();
    assert_eq!(first_job.plugin_id, "network.external-exposure");
    assert_eq!(first_job.operation_id, "renew_pcp");
    assert_eq!(
        first_job.input["provider_scope"],
        "router.pcp|loopback-fixture"
    );
    assert!(first_job.run_at_unix > unix_time_seconds());

    scheduler.statuses.lock().unwrap().insert(
        "loopback-job-1".into(),
        ScheduledPluginOperationStatus::Running,
    );
    plugin
        .invoke_with_context("renew_pcp", first_job.input, context.clone())
        .await
        .unwrap();
    scheduler.statuses.lock().unwrap().insert(
        "loopback-job-1".into(),
        ScheduledPluginOperationStatus::Succeeded,
    );

    assert_eq!(
        nat.renewals.lock().unwrap().as_slice(),
        &[{
            let item = exposure();
            PortForward {
                exposure_id: item.id,
                protocol: item.protocol,
                public_address: item.public_address,
                external_port: item.external_port,
                internal_address: item.proxy_address,
                internal_port: item.proxy_port,
            }
        }]
    );
    {
        let jobs = scheduler.jobs.lock().unwrap();
        assert_eq!(
            jobs.len(),
            2,
            "successful renewal must schedule one successor"
        );
        assert!(jobs[1].run_at_unix < jobs[1].input["consent_expires_at_unix"].as_u64().unwrap());
    }
    let plan = plugin
        .invoke_with_context("plan", serde_json::json!({}), context)
        .await
        .unwrap();
    assert_eq!(plan["pcp_auto_renewals"][0]["state"], "scheduled");
    assert_eq!(plan["nat_lease_status"][0]["state"], "active");

    let mut consent = plugin.auto_renew_consent("photos").unwrap().unwrap();
    consent.scheduled_at_unix =
        unix_time_seconds().saturating_sub(PCP_RENEWAL_COMPLETION_GRACE_SECONDS.saturating_add(1));
    plugin.save_auto_renew_consent("photos", &consent).unwrap();
    scheduler.statuses.lock().unwrap().insert(
        "loopback-job-2".into(),
        ScheduledPluginOperationStatus::Pending,
    );
    let plan = plugin
        .invoke_with_context(
            "plan",
            serde_json::json!({}),
            InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone()),
        )
        .await
        .unwrap();
    assert_eq!(plan["pcp_auto_renewals"][0]["state"], "scheduled");

    scheduler.statuses.lock().unwrap().insert(
        "loopback-job-2".into(),
        ScheduledPluginOperationStatus::Running,
    );
    let plan = plugin
        .invoke_with_context(
            "plan",
            serde_json::json!({}),
            InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone()),
        )
        .await
        .unwrap();
    assert_eq!(plan["pcp_auto_renewals"][0]["state"], "scheduled");

    scheduler.statuses.lock().unwrap().insert(
        "loopback-job-2".into(),
        ScheduledPluginOperationStatus::Failed,
    );
    let plan = plugin
        .invoke_with_context(
            "plan",
            serde_json::json!({}),
            InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone()),
        )
        .await
        .unwrap();
    assert_eq!(plan["pcp_auto_renewals"][0]["state"], "needs_attention");
    assert!(
        plan["pcp_auto_renewals"][0]["attention"]
            .as_str()
            .unwrap()
            .contains("failed")
    );

    let mut consent = plugin.auto_renew_consent("photos").unwrap().unwrap();
    consent.state = PcpAutoRenewalState::Scheduled;
    consent.attention = None;
    consent.scheduled_job_id = "loopback-job-2".into();
    consent.scheduled_at_unix =
        unix_time_seconds().saturating_sub(PCP_RENEWAL_COMPLETION_GRACE_SECONDS.saturating_add(1));
    plugin.save_auto_renew_consent("photos", &consent).unwrap();
    scheduler.statuses.lock().unwrap().insert(
        "loopback-job-2".into(),
        ScheduledPluginOperationStatus::Interrupted,
    );
    let plan = plugin
        .invoke_with_context(
            "plan",
            serde_json::json!({}),
            InvocationContext::new(Subject::bootstrap_admin(), scheduler),
        )
        .await
        .unwrap();
    assert_eq!(plan["pcp_auto_renewals"][0]["state"], "needs_attention");
    assert!(
        plan["pcp_auto_renewals"][0]["attention"]
            .as_str()
            .unwrap()
            .contains("interrupted")
    );
}

#[test]
fn unconfigured_nat_preflight_allows_empty_plan_and_rejects_mapping() {
    let provider = ReadOnlyNatProvider;
    assert!(provider.prepare(&[]).is_ok());

    let item = exposure();
    let forward = PortForward {
        exposure_id: item.id,
        protocol: item.protocol,
        public_address: item.public_address,
        external_port: item.external_port,
        internal_address: item.proxy_address,
        internal_port: item.proxy_port,
    };
    let error = provider.prepare(&[forward]).unwrap_err().to_string();
    assert!(error.contains("no router NAT provider is configured"));
}

#[test]
fn pcp_auto_renew_time_is_bounded_and_precedes_consent_expiry() {
    let now = 10_000;
    assert_eq!(
        ExternalExposurePlugin::renewal_time(now + 3_600, now + 86_400, now).unwrap(),
        Some(now + 3_000)
    );
    assert!(ExternalExposurePlugin::renewal_time(now + 599, now + 86_400, now).is_err());
    assert!(ExternalExposurePlugin::renewal_time(now + 3_601, now + 86_400, now).is_err());
    assert_eq!(
        ExternalExposurePlugin::renewal_time(now + 3_600, now + 2_999, now).unwrap(),
        None,
        "do not create a job that outlives the fixed consent window"
    );
}
