use super::*;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_plugin_api::InvocationAuthorizer;
use homekhelper_secrets::{SecretBackendKind, SecretStore};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TestSecrets {
    value: Vec<u8>,
    reads: Mutex<usize>,
}

#[async_trait]
impl SecretStore for TestSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::Unavailable
    }

    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        bail!("unused")
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        assert_eq!(namespace, SECRET_NAMESPACE);
        assert_eq!(key, "test-client-secret");
        *self.reads.lock().unwrap() += 1;
        Ok(Some(self.value.clone()))
    }

    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        bail!("unused")
    }
}

struct AllowSecret(bool);

#[async_trait]
impl InvocationAuthorizer for AllowSecret {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(self.0
            && resource == "secret:vpn.dns.tailscale/test-client-secret"
            && action == "secret.use")
    }
}

fn invocation(allow: bool) -> InvocationContext {
    InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowSecret(allow)))
}

#[derive(Default)]
struct FakeTailscaleApi {
    current: Mutex<BTreeMap<String, Vec<IpAddr>>>,
    patches: Mutex<Vec<BTreeMap<String, Option<Vec<IpAddr>>>>>,
    fail_after_patch: bool,
    token_exchanges: Mutex<usize>,
}

#[async_trait]
impl TailscaleDnsApi for FakeTailscaleApi {
    async fn exchange_token(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Zeroizing<String>> {
        assert_eq!(client_id, "test-client-id");
        assert_eq!(client_secret, "tskey-client-test-secret");
        *self.token_exchanges.lock().unwrap() += 1;
        Ok(Zeroizing::new("tskey-test-access-token".into()))
    }

    async fn get_split_dns(&self, _: &str, _: &str) -> Result<BTreeMap<String, Vec<IpAddr>>> {
        Ok(self.current.lock().unwrap().clone())
    }

    async fn patch_split_dns(
        &self,
        _: &str,
        _: &str,
        changes: &BTreeMap<String, Option<Vec<IpAddr>>>,
    ) -> Result<()> {
        self.patches.lock().unwrap().push(changes.clone());
        let mut current = self.current.lock().unwrap();
        for (domain, value) in changes {
            match value {
                Some(value) => {
                    current.insert(domain.clone(), value.clone());
                }
                None => {
                    current.remove(domain);
                }
            }
        }
        if self.fail_after_patch && self.patches.lock().unwrap().len() == 1 {
            bail!("injected lost acknowledgement")
        }
        Ok(())
    }
}

fn tailscale_config() -> TailscaleDnsConfig {
    TailscaleDnsConfig {
        enabled: true,
        tailnet_domain: "example.com".into(),
        oauth_client_id: "test-client-id".into(),
        client_secret_key: "test-client-secret".into(),
    }
}

async fn initialized_plugin(
    secrets: Arc<TestSecrets>,
    api: Arc<dyn TailscaleDnsApi>,
) -> VpnDnsPlugin {
    let plugin = VpnDnsPlugin::with_secret_store_and_api(secrets, api);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
}

async fn configure_and_add(plugin: &VpnDnsPlugin) {
    plugin
        .invoke(
            "configure_tailscale",
            serde_json::to_value(tailscale_config()).unwrap(),
        )
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(assignment()).unwrap())
        .await
        .unwrap();
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Result<(String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            bail!("client closed before a complete HTTP request")
        }
        bytes.extend_from_slice(&chunk[..read]);
        let Some(header_end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
            if bytes.len() > MAX_RESPONSE_BYTES {
                bail!("test request headers exceed bound")
            }
            continue;
        };
        let header_end = header_end + 4;
        let headers = String::from_utf8(bytes[..header_end].to_vec())?;
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        if content_length > MAX_RESPONSE_BYTES {
            bail!("test request body exceeds bound")
        }
        if bytes.len() >= header_end + content_length {
            return Ok((
                headers,
                bytes[header_end..header_end + content_length].to_vec(),
            ));
        }
    }
}

fn assignment() -> VpnDnsAssignment {
    VpnDnsAssignment {
        id: "home".into(),
        domain: "home.example.test".into(),
        resolvers: vec!["100.64.0.53".parse().unwrap()],
        transport: VpnDnsTransport::Tailnet,
        interface_id: None,
    }
}

fn wireguard_assignment(id: &str) -> VpnDnsAssignment {
    VpnDnsAssignment {
        id: id.into(),
        domain: format!("{id}.example.test"),
        resolvers: vec!["10.0.0.53".parse().unwrap()],
        transport: VpnDnsTransport::Wireguard,
        interface_id: Some("wg-home".into()),
    }
}

#[test]
fn transport_delivery_replacement_is_atomic_when_sqlite_fails() {
    let state = StateStore::open(":memory:").unwrap();
    let previous = wireguard_assignment("previous");
    record_transport_delivery(
        &state,
        VpnDnsTransport::Wireguard,
        "wg-home",
        std::slice::from_ref(&previous),
    )
    .unwrap();

    state
        .transaction(|transaction| {
            transaction.execute_batch(
                r#"CREATE TRIGGER fail_new_vpn_dns_marker
                BEFORE INSERT ON kv
                WHEN NEW.namespace='vpn.dns.applied-assignments' AND NEW.key='next'
                BEGIN SELECT RAISE(ABORT, 'injected marker write failure'); END;"#,
            )?;
            Ok(())
        })
        .unwrap();

    let next = wireguard_assignment("next");
    assert!(
        record_transport_delivery(
            &state,
            VpnDnsTransport::Wireguard,
            "wg-home",
            std::slice::from_ref(&next),
        )
        .is_err()
    );

    let retained: AppliedTransportAssignment =
        serde_json::from_str(&state.get(APPLIED_NAMESPACE, "previous").unwrap().unwrap()).unwrap();
    assert_eq!(retained.assignment, previous);
    assert!(state.get(APPLIED_NAMESPACE, "next").unwrap().is_none());
}

#[test]
fn transport_delivery_rejects_duplicate_ids_before_writing_markers() {
    let state = StateStore::open(":memory:").unwrap();
    let duplicate = wireguard_assignment("duplicate");
    assert!(
        record_transport_delivery(
            &state,
            VpnDnsTransport::Wireguard,
            "wg-home",
            &[duplicate.clone(), duplicate],
        )
        .is_err()
    );
    assert!(state.list(APPLIED_NAMESPACE).unwrap().is_empty());
}

#[derive(Default)]
struct FakeTailnetLinkDnsApplier {
    applied: std::sync::Mutex<Vec<TailnetDnsApply>>,
    clears: std::sync::Mutex<usize>,
    fail_apply: std::sync::Mutex<bool>,
    fail_clear: std::sync::Mutex<bool>,
}

#[async_trait]
impl TailnetLinkDnsApplier for FakeTailnetLinkDnsApplier {
    async fn apply(&self, settings: TailnetDnsApply) -> Result<()> {
        if std::mem::take(&mut *self.fail_apply.lock().unwrap()) {
            bail!("injected local Tailnet apply failure")
        }
        self.applied.lock().unwrap().push(settings);
        Ok(())
    }

    async fn clear(&self) -> Result<()> {
        if std::mem::take(&mut *self.fail_clear.lock().unwrap()) {
            bail!("injected local Tailnet clear failure")
        }
        *self.clears.lock().unwrap() += 1;
        Ok(())
    }
}

#[tokio::test]
async fn local_tailnet_apply_uses_all_assignments_and_tracks_exact_intent() {
    let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
    let plugin = VpnDnsPlugin {
        tailnet_link_applier: Some(applier.clone()),
        ..VpnDnsPlugin::default()
    };
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    let first = assignment();
    let mut second = first.clone();
    second.id = "media".into();
    second.domain = "media.example.test".into();
    second.resolvers = vec!["100.64.0.54".parse().unwrap()];
    for item in [&first, &second] {
        plugin
            .invoke("upsert", serde_json::to_value(item).unwrap())
            .await
            .unwrap();
    }

    plugin.apply_tailnet_local().await.unwrap();
    {
        let applied = applier.applied.lock().unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].resolvers.len(), 2);
        assert_eq!(
            applied[0].domains,
            ["~home.example.test", "~media.example.test"]
        );
    }
    for id in ["home", "media"] {
        let record: AppliedTransportAssignment =
            serde_json::from_str(&state.get(APPLIED_NAMESPACE, id).unwrap().unwrap()).unwrap();
        assert_eq!(record.transport, VpnDnsTransport::Tailnet);
        assert_eq!(record.interface_id, "tailscale0");
    }

    let pending = tailnet_delivery_records(
        &[first.clone(), second.clone()],
        AppliedDeliveryState::Applying,
    )
    .unwrap();
    replace_tailnet_delivery_records(&state, &pending).unwrap();
    let pending_status = plugin.delivery_status().unwrap();
    let home_status = pending_status
        .iter()
        .find(|item| item["id"] == "home")
        .unwrap();
    assert_eq!(
        home_status["delivery_status"],
        "tailnet_local_recovery_required"
    );
    assert_eq!(home_status["delivery_recovery_required"], true);
    replace_tailnet_delivery_records(
        &state,
        &tailnet_delivery_records(
            &[first.clone(), second.clone()],
            AppliedDeliveryState::Applied,
        )
        .unwrap(),
    )
    .unwrap();

    let mut edited = first.clone();
    edited.resolvers = vec!["100.64.0.55".parse().unwrap()];
    plugin
        .invoke("upsert", serde_json::to_value(edited).unwrap())
        .await
        .unwrap();
    let status = plugin.delivery_status().unwrap();
    assert_eq!(
        status.iter().find(|item| item["id"] == "home").unwrap()["delivery_status"],
        "tailnet_local_apply_required"
    );

    plugin.clear_tailnet_local().await.unwrap();
    assert_eq!(*applier.clears.lock().unwrap(), 1);
    assert!(state.get(APPLIED_NAMESPACE, "home").unwrap().is_none());
    assert!(state.get(APPLIED_NAMESPACE, "media").unwrap().is_none());
}

#[tokio::test]
async fn local_tailnet_marker_transitions_precede_helper_mutations() {
    let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
    let plugin = VpnDnsPlugin {
        tailnet_link_applier: Some(applier.clone()),
        ..VpnDnsPlugin::default()
    };
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(assignment()).unwrap())
        .await
        .unwrap();

    *applier.fail_apply.lock().unwrap() = true;
    assert!(plugin.apply_tailnet_local().await.is_err());
    assert!(read_tailnet_delivery_records(&state).unwrap().is_empty());
    assert!(applier.applied.lock().unwrap().is_empty());

    plugin.apply_tailnet_local().await.unwrap();
    *applier.fail_clear.lock().unwrap() = true;
    assert!(plugin.clear_tailnet_local().await.is_err());
    let status = plugin.delivery_status().unwrap();
    assert_eq!(status[0]["delivery_status"], "tailnet_local_last_applied");
    assert_eq!(status[0]["delivery_recovery_required"], false);
}

#[tokio::test]
async fn removing_last_tailnet_intent_keeps_marker_until_helper_clear_succeeds() {
    let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
    let plugin = VpnDnsPlugin {
        tailnet_link_applier: Some(applier.clone()),
        ..VpnDnsPlugin::default()
    };
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(assignment()).unwrap())
        .await
        .unwrap();
    plugin.apply_tailnet_local().await.unwrap();

    plugin
        .invoke("remove", serde_json::json!({"id":"home"}))
        .await
        .unwrap();
    assert!(state.get(NAMESPACE, "home").unwrap().is_none());
    assert!(state.get(APPLIED_NAMESPACE, "home").unwrap().is_some());

    *applier.fail_clear.lock().unwrap() = true;
    assert!(plugin.clear_tailnet_local().await.is_err());
    let retained: AppliedTransportAssignment =
        serde_json::from_str(&state.get(APPLIED_NAMESPACE, "home").unwrap().unwrap()).unwrap();
    assert_eq!(retained.delivery_state, AppliedDeliveryState::Applied);

    plugin.clear_tailnet_local().await.unwrap();
    assert!(state.get(APPLIED_NAMESPACE, "home").unwrap().is_none());
}

#[tokio::test]
async fn sqlite_failure_after_tailnet_apply_compensates_and_keeps_recovery_visible() {
    let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
    let plugin = VpnDnsPlugin {
        tailnet_link_applier: Some(applier.clone()),
        ..VpnDnsPlugin::default()
    };
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(assignment()).unwrap())
        .await
        .unwrap();
    state
        .transaction(|transaction| {
            transaction.execute_batch(
                r#"CREATE TRIGGER fail_tailnet_applied_marker
                BEFORE INSERT ON kv
                WHEN NEW.namespace='vpn.dns.applied-assignments'
                AND instr(NEW.value, '"delivery_state":"applied"') > 0
                BEGIN SELECT RAISE(ABORT, 'injected applied marker failure'); END;"#,
            )?;
            Ok(())
        })
        .unwrap();

    *applier.fail_clear.lock().unwrap() = true;
    assert!(plugin.apply_tailnet_local().await.is_err());
    assert_eq!(*applier.clears.lock().unwrap(), 0);
    assert_eq!(
        read_tailnet_delivery_records(&state)
            .unwrap()
            .iter()
            .map(|(_, record)| record.delivery_state)
            .collect::<Vec<_>>(),
        [AppliedDeliveryState::Applying]
    );
    let status = plugin.delivery_status().unwrap();
    assert_eq!(status[0]["delivery_recovery_required"], true);
}

#[tokio::test]
async fn sqlite_failure_after_tailnet_clear_never_reports_dns_as_applied() {
    let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
    let plugin = VpnDnsPlugin {
        tailnet_link_applier: Some(applier.clone()),
        ..VpnDnsPlugin::default()
    };
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(assignment()).unwrap())
        .await
        .unwrap();
    plugin.apply_tailnet_local().await.unwrap();
    state
        .transaction(|transaction| {
            transaction.execute_batch(
                r#"CREATE TRIGGER fail_tailnet_cleared_marker
                BEFORE DELETE ON kv
                WHEN OLD.namespace='vpn.dns.applied-assignments'
                AND instr(OLD.value, '"delivery_state":"clearing"') > 0
                BEGIN SELECT RAISE(ABORT, 'injected clear marker failure'); END;"#,
            )?;
            Ok(())
        })
        .unwrap();

    assert!(plugin.clear_tailnet_local().await.is_err());
    let status = plugin.delivery_status().unwrap();
    assert_eq!(
        status[0]["delivery_status"],
        "tailnet_local_recovery_required"
    );
    assert_eq!(status[0]["delivery_last_applied_matches_intent"], false);
    assert_eq!(status[0]["delivery_recovery_required"], true);
}

#[test]
fn rejects_unsafe_dns_assignments() {
    let mut value = assignment();
    value.domain = ".example.test".into();
    assert!(validate_assignment(&value).is_err());
    let mut value = assignment();
    value.resolvers = vec!["0.0.0.0".parse().unwrap()];
    assert!(validate_assignment(&value).is_err());
    let mut value = assignment();
    value.resolvers.push("100.64.0.53".parse().unwrap());
    assert!(validate_assignment(&value).is_err());
    let mut value = assignment();
    value.resolvers.extend([
        "100.64.0.54".parse::<IpAddr>().unwrap(),
        "100.64.0.53".parse::<IpAddr>().unwrap(),
    ]);
    assert!(validate_assignment(&value).is_err());
}

#[tokio::test]
async fn persists_only_validated_intent() {
    let plugin = VpnDnsPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert", serde_json::to_value(assignment()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["id"],
        "home"
    );
    assert!(plugin
        .operation_resource(
            "upsert",
            &serde_json::json!({"id":"bad value","domain":"home.example.test","resolvers":["100.64.0.53"],"transport":"tailnet"}),
        )
        .is_err());
}

#[tokio::test]
async fn delivery_status_marks_pending_and_provider_consumed_transports_explicitly() {
    let plugin = VpnDnsPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    for (id, transport, interface_id) in [
        ("tailnet", VpnDnsTransport::Tailnet, None),
        ("openvpn", VpnDnsTransport::Openvpn, None),
        ("openvpn-bound", VpnDnsTransport::Openvpn, Some("laptop")),
        ("wg-unbound", VpnDnsTransport::Wireguard, None),
        ("wg-bound", VpnDnsTransport::Wireguard, Some("wg0")),
    ] {
        let mut value = assignment();
        value.id = id.into();
        value.transport = transport;
        value.interface_id = interface_id.map(str::to_owned);
        plugin
            .invoke("upsert", serde_json::to_value(value).unwrap())
            .await
            .unwrap();
    }
    let status = plugin.invoke("list", serde_json::json!({})).await.unwrap();
    let status_for = |id: &str| {
        status
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap()["delivery_status"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(status_for("tailnet"), "tailnet_local_apply_required");
    assert_eq!(status_for("openvpn"), "pending_interface_binding");
    assert_eq!(status_for("openvpn-bound"), "openvpn_apply_required");
    assert_eq!(status_for("wg-unbound"), "pending_interface_binding");
    assert_eq!(status_for("wg-bound"), "wireguard_apply_required");

    let tailnet = status
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == "tailnet")
        .unwrap();
    assert_eq!(tailnet["required_provider_id"], "vpn.tailnet");
    assert_eq!(tailnet["delivery_scope"], "managed_interface");
    assert_eq!(tailnet["delivery_applied"], false);
    assert!(
        tailnet["delivery_reason"]
            .as_str()
            .unwrap()
            .contains("tailscale0")
    );
}

#[tokio::test]
async fn delivery_status_reports_last_provider_apply_without_claiming_live_tunnel_state() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = VpnDnsPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let mut wireguard = assignment();
    wireguard.id = "wg-home".into();
    wireguard.transport = VpnDnsTransport::Wireguard;
    wireguard.interface_id = Some("wg-home".into());
    let mut openvpn = assignment();
    openvpn.id = "ovpn-laptop".into();
    openvpn.transport = VpnDnsTransport::Openvpn;
    openvpn.interface_id = Some("laptop".into());
    for item in [&wireguard, &openvpn] {
        state
            .put(NAMESPACE, &item.id, &serde_json::to_string(item).unwrap())
            .unwrap();
    }
    record_transport_delivery(
        &state,
        VpnDnsTransport::Wireguard,
        "wg-home",
        std::slice::from_ref(&wireguard),
    )
    .unwrap();
    record_transport_delivery(
        &state,
        VpnDnsTransport::Openvpn,
        "laptop",
        std::slice::from_ref(&openvpn),
    )
    .unwrap();

    let status = plugin.delivery_status().unwrap();
    for (id, expected_status) in [
        ("wg-home", "wireguard_last_applied"),
        ("ovpn-laptop", "openvpn_last_applied"),
    ] {
        let item = status.iter().find(|item| item["id"] == id).unwrap();
        assert_eq!(item["delivery_status"], expected_status);
        assert_eq!(item["delivery_last_applied_matches_intent"], true);
        assert_eq!(item["delivery_applied"], false);
        assert!(
            item["delivery_reason"]
                .as_str()
                .unwrap()
                .contains("not probed")
        );
    }

    wireguard.resolvers = vec!["100.64.0.54".parse().unwrap()];
    state
        .put(
            NAMESPACE,
            &wireguard.id,
            &serde_json::to_string(&wireguard).unwrap(),
        )
        .unwrap();
    let status = plugin.delivery_status().unwrap();
    let wireguard_status = status.iter().find(|item| item["id"] == "wg-home").unwrap();
    assert_eq!(
        wireguard_status["delivery_status"],
        "wireguard_apply_required"
    );
    assert_eq!(
        wireguard_status["delivery_last_applied_matches_intent"],
        false
    );

    plugin
        .invoke("remove", serde_json::json!({"id":"wg-home"}))
        .await
        .unwrap();
    assert!(state.get(APPLIED_NAMESPACE, "wg-home").unwrap().is_none());
}

#[test]
fn tailnet_contract_requires_explicit_local_link_application() {
    let contract = delivery_contract(&assignment());

    assert_eq!(contract.delivery_status, "tailnet_local_apply_required");
    assert_eq!(contract.required_provider_id, "vpn.tailnet");
    assert_eq!(contract.delivery_scope, "managed_interface");
    assert!(!contract.delivery_applied);
    assert!(contract.delivery_reason.contains("tailscale0"));
}

#[test]
fn tailscale_provider_configuration_is_strict_and_explicit() {
    assert!(tailscale_config().validate().is_ok());
    let mut invalid = tailscale_config();
    invalid.tailnet_domain = "https://attacker.test".into();
    assert!(invalid.validate().is_err());
    let mut invalid = tailscale_config();
    invalid.client_secret_key = "../../token".into();
    assert!(invalid.validate().is_err());
    let pending = delivery_contract(&assignment());
    assert_eq!(pending.delivery_status, "tailnet_local_apply_required");
}

#[test]
fn oauth_response_must_grant_exact_dns_scope_and_short_lived_bearer_token() {
    let token = TailscaleOAuthToken {
        access_token: "tskey-access".into(),
        token_type: "Bearer".into(),
        expires_in: 3600,
        scope: "dns".into(),
    };
    assert_eq!(&*validate_oauth_token(token).unwrap(), "tskey-access");

    let overbroad = TailscaleOAuthToken {
        access_token: "tskey-access".into(),
        token_type: "Bearer".into(),
        expires_in: 3600,
        scope: "all".into(),
    };
    assert!(validate_oauth_token(overbroad).is_err());
}

#[tokio::test]
async fn tailscale_apply_preserves_unrelated_settings_and_removes_only_owned_entry() {
    let unrelated_resolver = "1.1.1.1".parse().unwrap();
    let api = Arc::new(FakeTailscaleApi::default());
    api.current
        .lock()
        .unwrap()
        .insert("unrelated.example".into(), vec![unrelated_resolver]);
    let secrets = Arc::new(TestSecrets {
        value: b"tskey-client-test-secret".to_vec(),
        reads: Mutex::new(0),
    });
    let plugin = initialized_plugin(secrets.clone(), api.clone()).await;
    configure_and_add(&plugin).await;

    let result = plugin
        .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert_eq!(result["applied"], true);
    assert_eq!(result["modified"], 1);
    assert_eq!(
        api.current.lock().unwrap().get("home.example.test"),
        Some(&vec!["100.64.0.53".parse().unwrap()])
    );
    assert_eq!(
        api.current.lock().unwrap().get("unrelated.example"),
        Some(&vec![unrelated_resolver])
    );
    let status = plugin.invoke("list", serde_json::json!({})).await.unwrap();
    assert_eq!(
        status[0]["delivery_status"],
        "tailscale_control_plane_applied"
    );
    assert_eq!(status[0]["delivery_applied"], true);

    plugin
        .invoke("remove", serde_json::json!({"id":"home"}))
        .await
        .unwrap();
    plugin
        .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    let current = api.current.lock().unwrap();
    assert!(!current.contains_key("home.example.test"));
    assert_eq!(
        current.get("unrelated.example"),
        Some(&vec![unrelated_resolver])
    );
    assert_eq!(*secrets.reads.lock().unwrap(), 2);
    assert_eq!(*api.token_exchanges.lock().unwrap(), 2);
}

#[tokio::test]
async fn denied_secret_use_never_reads_secret_or_contacts_tailscale() {
    let api = Arc::new(FakeTailscaleApi::default());
    let secrets = Arc::new(TestSecrets {
        value: b"tskey-client-test-secret".to_vec(),
        reads: Mutex::new(0),
    });
    let plugin = initialized_plugin(secrets.clone(), api.clone()).await;
    configure_and_add(&plugin).await;

    assert!(
        plugin
            .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(false))
            .await
            .is_err()
    );
    assert_eq!(*secrets.reads.lock().unwrap(), 0);
    assert!(api.patches.lock().unwrap().is_empty());
    assert_eq!(*api.token_exchanges.lock().unwrap(), 0);
}

#[tokio::test]
async fn lost_tailscale_patch_acknowledgement_compensates_prior_state() {
    let api = Arc::new(FakeTailscaleApi {
        fail_after_patch: true,
        ..FakeTailscaleApi::default()
    });
    let secrets = Arc::new(TestSecrets {
        value: b"tskey-client-test-secret".to_vec(),
        reads: Mutex::new(0),
    });
    let plugin = initialized_plugin(secrets, api.clone()).await;
    configure_and_add(&plugin).await;

    assert!(
        plugin
            .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(true))
            .await
            .is_err()
    );
    assert!(
        !api.current
            .lock()
            .unwrap()
            .contains_key("home.example.test")
    );
    assert_eq!(api.patches.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn http_provider_uses_fixed_api_route_and_bounded_loopback_test_origin() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut remote = BTreeMap::<String, Vec<IpAddr>>::new();
        remote.insert("unrelated.example".into(), vec!["1.1.1.1".parse().unwrap()]);
        for expected_method in ["POST", "GET", "PATCH", "GET"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (headers, body) = read_request(&mut stream).await.unwrap();
            assert!(headers.starts_with(&format!("{expected_method} ")));
            if expected_method == "POST" {
                assert!(headers.contains("/api/v2/oauth/token "));
                let form = String::from_utf8(body.clone()).unwrap();
                assert!(form.contains("scope=dns"));
                assert!(form.contains("grant_type=client_credentials"));
            } else {
                assert!(headers.contains("/api/v2/tailnet/example.com/dns/split-dns "));
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains("authorization: bearer ")
                );
            }
            if expected_method == "PATCH" {
                let changes: BTreeMap<String, Option<Vec<IpAddr>>> =
                    serde_json::from_slice(&body).unwrap();
                for (domain, value) in changes {
                    match value {
                        Some(value) => {
                            remote.insert(domain, value);
                        }
                        None => {
                            remote.remove(&domain);
                        }
                    }
                }
            }
            let body = if expected_method == "POST" {
                br#"{"access_token":"tskey-test-access-token","token_type":"Bearer","expires_in":3600,"scope":"dns"}"#.to_vec()
            } else {
                serde_json::to_vec(&remote).unwrap()
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
        }
    });
    let api = HttpTailscaleDnsApi::for_test_loopback(&format!("http://{address}")).unwrap();
    let token = api
        .exchange_token("test-client-id", "tskey-client-test-secret")
        .await
        .unwrap();
    let before = api.get_split_dns(&token, "example.com").await.unwrap();
    assert!(before.contains_key("unrelated.example"));
    let changes = BTreeMap::from([(
        "home.example.test".into(),
        Some(vec!["100.64.0.53".parse().unwrap()]),
    )]);
    api.patch_split_dns(&token, "example.com", &changes)
        .await
        .unwrap();
    let after = api.get_split_dns(&token, "example.com").await.unwrap();
    assert!(after.contains_key("unrelated.example"));
    assert!(after.contains_key("home.example.test"));
    server.await.unwrap();

    assert!(HttpTailscaleDnsApi::for_test_loopback("http://example.test").is_err());
    assert!(HttpTailscaleDnsApi::for_test_loopback("https://127.0.0.1").is_err());
}
