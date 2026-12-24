use super::*;
use async_trait::async_trait;
use homekhelper_events::EventBus;
use homekhelper_secrets::SecretBackendKind;
use std::{collections::BTreeMap, net::IpAddr, sync::Mutex};

#[derive(Default)]
struct TestSecrets(Mutex<BTreeMap<(String, String), Vec<u8>>>);

#[async_trait]
impl SecretStore for TestSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }
    async fn put(&self, namespace: &str, key: &str, value: &[u8]) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert((namespace.into(), key.into()), value.into());
        Ok(())
    }
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&(namespace.into(), key.into()))
            .cloned())
    }
    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .remove(&(namespace.into(), key.into()));
        Ok(())
    }
}

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[derive(Default)]
struct TestApplier {
    calls: Mutex<Vec<String>>,
    dns: Mutex<Vec<(Vec<IpAddr>, Vec<String>)>>,
}

#[async_trait]
impl WireGuardApplier for TestApplier {
    async fn apply(&self, interface: WireGuardInterfaceApply) -> Result<()> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("apply:{}", interface.name));
        self.dns
            .lock()
            .unwrap()
            .push((interface.dns_resolvers, interface.dns_domains));
        Ok(())
    }

    async fn remove(&self, name: String) -> Result<()> {
        self.calls.lock().unwrap().push(format!("remove:{name}"));
        Ok(())
    }
}

fn plan() -> WireGuardInterfacePlan {
    WireGuardInterfacePlan {
        name: "wg-home".into(),
        addresses: vec!["10.7.0.1/24".into()],
        listen_port: 51820,
        private_key_secret_key: "vpn.wireguard.wg-home.private-key".into(),
        peers: vec![WireGuardPeerPlan {
            id: "laptop".into(),
            public_key: KEY.into(),
            allowed_ips: vec!["10.7.0.2/32".into()],
            endpoint: None,
        }],
    }
}

#[test]
fn secret_free_wireguard_status_is_strictly_parsed() {
    let mut interfaces = super::parse_interfaces("wg0 wg1\n").unwrap();
    super::add_handshakes(&mut interfaces, &format!("wg0 {KEY} 42\n")).unwrap();
    assert_eq!(interfaces["wg0"][0].latest_handshake_unix_seconds, 42);
    assert!(super::parse_interfaces("wg0 wg0").is_err());
    assert!(super::add_handshakes(&mut interfaces, "wg0 private-key 1\n").is_err());
    assert!(super::add_handshakes(&mut interfaces, &format!("unknown {KEY} 1\n")).is_err());
}

#[test]
fn interface_plans_keep_private_keys_as_references_and_validate_routes() {
    validate_plan(&plan()).unwrap();
    let mut invalid = plan();
    invalid.private_key_secret_key = "../../private-key".into();
    assert!(validate_plan(&invalid).is_err());
    let mut invalid = plan();
    invalid.peers[0].allowed_ips = vec!["10.7.0.2/99".into()];
    assert!(validate_plan(&invalid).is_err());
    let mut invalid = plan();
    invalid.peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
    assert!(validate_plan(&invalid).is_err());
    let mut invalid = plan();
    invalid.addresses = vec!["10.7.0.1/24".into(), "10.7.0.1/24".into()];
    assert!(validate_plan(&invalid).is_err());
    let mut invalid = plan();
    invalid.peers.push(invalid.peers[0].clone());
    assert!(validate_plan(&invalid).is_err());
}

#[tokio::test]
async fn persists_validated_interface_plans_without_a_live_apply() {
    let plugin = WireGuardPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
        .await
        .unwrap();
    let plans = plugin
        .invoke("list_plans", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(plans[0]["name"], "wg-home");
    assert_eq!(
        plans[0]["private_key_secret_key"],
        "vpn.wireguard.wg-home.private-key"
    );
}

#[tokio::test]
async fn key_readiness_exposes_only_presence_not_private_material() {
    let secrets = Arc::new(TestSecrets::default());
    let plugin = WireGuardPlugin::with_secret_store(secrets.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
        .await
        .unwrap();
    assert!(
        !plugin
            .invoke("private_key_ready", serde_json::json!({"name":"wg-home"}))
            .await
            .unwrap()["ready"]
            .as_bool()
            .unwrap()
    );
    secrets
        .put(
            "vpn.wireguard",
            "vpn.wireguard.wg-home.private-key",
            b"private-key",
        )
        .await
        .unwrap();
    assert!(
        plugin
            .invoke("private_key_ready", serde_json::json!({"name":"wg-home"}))
            .await
            .unwrap()["ready"]
            .as_bool()
            .unwrap()
    );
}

#[tokio::test]
async fn stopping_a_plan_uses_the_typed_helper_removal_without_deleting_the_plan() {
    let secrets = Arc::new(TestSecrets::default());
    let applier = Arc::new(TestApplier::default());
    let plugin = WireGuardPlugin::with_secret_store_and_applier(secrets, applier.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
        .await
        .unwrap();
    plugin
        .invoke("stop_interface", serde_json::json!({"name":"wg-home"}))
        .await
        .unwrap();
    assert_eq!(applier.calls.lock().unwrap().as_slice(), ["remove:wg-home"]);
    assert_eq!(plugin.list_plans().unwrap().len(), 1);
}

#[tokio::test]
async fn applying_a_wireguard_plan_consumes_only_dns_bound_to_that_interface() {
    let secrets = Arc::new(TestSecrets::default());
    let applier = Arc::new(TestApplier::default());
    let plugin = WireGuardPlugin::with_secret_store_and_applier(secrets.clone(), applier.clone());
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
        .await
        .unwrap();
    secrets
        .put(
            "vpn.wireguard",
            "vpn.wireguard.wg-home.private-key",
            KEY.as_bytes(),
        )
        .await
        .unwrap();
    secrets
        .put(
            "vpn.wireguard",
            "vpn.wireguard.wg-other.private-key",
            KEY.as_bytes(),
        )
        .await
        .unwrap();

    for (id, interface_id, transport, resolver, domain) in [
        (
            "home",
            Some("wg-home"),
            VpnDnsTransport::Wireguard,
            "100.64.0.53",
            "home.example.test",
        ),
        (
            "other",
            Some("wg-other"),
            VpnDnsTransport::Wireguard,
            "100.64.0.54",
            "other.example.test",
        ),
        (
            "pending-openvpn",
            None,
            VpnDnsTransport::Openvpn,
            "100.64.0.55",
            "pending.example.test",
        ),
    ] {
        state
            .put(
                "vpn.dns.assignments",
                id,
                &serde_json::to_string(&homekhelper_module_vpn_dns::VpnDnsAssignment {
                    id: id.into(),
                    domain: domain.into(),
                    resolvers: vec![resolver.parse().unwrap()],
                    transport,
                    interface_id: interface_id.map(str::to_owned),
                })
                .unwrap(),
            )
            .unwrap();
    }

    plugin
        .invoke("apply_plan", serde_json::json!({"name":"wg-home"}))
        .await
        .unwrap();
    let mut other_plan = plan();
    other_plan.name = "wg-other".into();
    other_plan.private_key_secret_key = "vpn.wireguard.wg-other.private-key".into();
    plugin
        .invoke("upsert_plan", serde_json::to_value(other_plan).unwrap())
        .await
        .unwrap();
    plugin
        .invoke("apply_plan", serde_json::json!({"name":"wg-other"}))
        .await
        .unwrap();

    for assignment_id in ["home", "other"] {
        let applied: serde_json::Value = serde_json::from_str(
            &state
                .get("vpn.dns.applied-assignments", assignment_id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(applied["transport"], "wireguard");
    }
    assert!(
        state
            .get("vpn.dns.applied-assignments", "pending-openvpn")
            .unwrap()
            .is_none()
    );

    assert_eq!(
        applier.dns.lock().unwrap().as_slice(),
        &[
            (
                vec!["100.64.0.53".parse::<IpAddr>().unwrap()],
                vec!["home.example.test".to_owned()],
            ),
            (
                vec!["100.64.0.54".parse::<IpAddr>().unwrap()],
                vec!["other.example.test".to_owned()],
            ),
        ]
    );
}
