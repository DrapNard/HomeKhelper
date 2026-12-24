use super::*;
use homekhelper_events::EventBus;
use homekhelper_secrets::SecretBackendKind;
use std::{collections::BTreeMap, sync::Mutex};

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

#[derive(Debug, PartialEq, Eq)]
struct ClientDnsApply {
    id: String,
    resolvers: Vec<std::net::IpAddr>,
    domains: Vec<String>,
}

#[derive(Default)]
struct TestApplier {
    servers: Mutex<Vec<OpenVpnServerApply>>,
    clients: Mutex<Vec<OpenVpnClientApply>>,
    client_dns: Mutex<Vec<ClientDnsApply>>,
    removed_servers: Mutex<Vec<String>>,
    removed_clients: Mutex<Vec<String>>,
    cleared_client_dns: Mutex<Vec<String>>,
}
#[async_trait]
impl OpenVpnApplier for TestApplier {
    async fn apply(&self, server: OpenVpnServerApply) -> Result<()> {
        self.servers.lock().unwrap().push(server);
        Ok(())
    }
    async fn remove(&self, id: String) -> Result<()> {
        self.removed_servers.lock().unwrap().push(id);
        Ok(())
    }
    async fn apply_client(&self, client: OpenVpnClientApply) -> Result<()> {
        self.clients.lock().unwrap().push(client);
        Ok(())
    }
    async fn remove_client(&self, id: String) -> Result<()> {
        self.removed_clients.lock().unwrap().push(id);
        Ok(())
    }
    async fn apply_client_dns(
        &self,
        id: String,
        resolvers: Vec<std::net::IpAddr>,
        domains: Vec<String>,
    ) -> Result<()> {
        self.client_dns.lock().unwrap().push(ClientDnsApply {
            id,
            resolvers,
            domains,
        });
        Ok(())
    }
    async fn clear_client_dns(&self, id: String) -> Result<()> {
        self.cleared_client_dns.lock().unwrap().push(id);
        Ok(())
    }
}

fn plan() -> OpenVpnServerPlan {
    OpenVpnServerPlan {
        id: "home".into(),
        bind_address: "127.0.0.1".into(),
        port: 1194,
        network: "10.8.0.0/24".into(),
        ca_secret_key: "ca".into(),
        certificate_secret_key: "certificate".into(),
        private_key_secret_key: "private-key".into(),
    }
}
#[test]
fn openvpn_status_rows_are_bounded_and_complete() {
    let clients = super::parse_clients(
        "TITLE,OpenVPN 2.6\nCLIENT_LIST,alice,198.51.100.1:1,10.8.0.2,,1,2,now,1700000000,,1,1\nEND\n",
    )
    .unwrap();
    assert_eq!(clients[0].common_name, "alice");
    assert_eq!(clients[0].virtual_address, "10.8.0.2");
    assert_eq!(clients[0].connected_since_unix_seconds, 1_700_000_000);
    assert!(super::parse_clients("CLIENT_LIST,a,b,c\nEND\n").is_err());
    assert!(super::parse_clients("CLIENT_LIST,a,b,c,d,e,f,g,nope\nEND\n").is_err());
    assert!(super::parse_clients("CLIENT_LIST,a,b,c,d,e,f,g,1\n").is_err());
}

#[test]
fn management_socket_must_be_absolute() {
    assert!(super::OpenVpnPlugin::new("run/openvpn.sock").is_err());
    assert!(super::OpenVpnPlugin::new("/run/openvpn.sock").is_ok());
}

#[test]
fn server_plans_reject_unsafe_networks_and_secret_references() {
    let plan = plan();
    validate_server_plan(&plan).unwrap();
    let mut invalid = plan;
    invalid.private_key_secret_key = "../key".into();
    assert!(validate_server_plan(&invalid).is_err());
}

#[tokio::test]
async fn apply_reads_secrets_only_transiently_and_never_persists_them() {
    let secrets = Arc::new(TestSecrets::default());
    let applier = Arc::new(TestApplier::default());
    let plugin = OpenVpnPlugin::with_secret_store_and_applier(
        "/run/openvpn.sock",
        secrets.clone(),
        applier.clone(),
    )
    .unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_server_plan", serde_json::to_value(plan()).unwrap())
        .await
        .unwrap();
    for (key, value) in [
        ("ca", b"ca-pem".as_slice()),
        ("certificate", b"certificate-pem"),
        ("private-key", b"private-pem"),
    ] {
        secrets.put("vpn.openvpn", key, value).await.unwrap();
    }
    plugin
        .invoke("apply_server_plan", serde_json::json!({"id":"home"}))
        .await
        .unwrap();
    let applied = applier.servers.lock().unwrap();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].private_key, "private-pem");
    let persisted = plugin
        .store()
        .unwrap()
        .get(PLAN_NAMESPACE, "home")
        .unwrap()
        .unwrap();
    assert!(!persisted.contains("private-pem"));
    assert!(!persisted.contains("certificate-pem"));
}

#[tokio::test]
async fn client_apply_uses_the_same_transient_secret_boundary() {
    let secrets = Arc::new(TestSecrets::default());
    let applier = Arc::new(TestApplier::default());
    let plugin = OpenVpnPlugin::with_secret_store_and_applier(
        "/run/openvpn.sock",
        secrets.clone(),
        applier.clone(),
    )
    .unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let client = OpenVpnClientPlan {
        id: "laptop".into(),
        remote_host: "vpn.example.test".into(),
        remote_port: 1194,
        ca_secret_key: "ca".into(),
        certificate_secret_key: "certificate".into(),
        private_key_secret_key: "private-key".into(),
    };
    plugin
        .invoke("upsert_client_plan", serde_json::to_value(&client).unwrap())
        .await
        .unwrap();
    for (key, value) in [
        ("ca", b"ca-pem".as_slice()),
        ("certificate", b"certificate-pem"),
        ("private-key", b"private-pem"),
    ] {
        secrets.put("vpn.openvpn", key, value).await.unwrap();
    }
    plugin
        .invoke("apply_client_plan", serde_json::json!({"id":"laptop"}))
        .await
        .unwrap();
    plugin
        .invoke("stop_client", serde_json::json!({"id":"laptop"}))
        .await
        .unwrap();
    assert_eq!(
        applier.clients.lock().unwrap()[0].remote_host,
        "vpn.example.test"
    );
    let persisted = plugin
        .store()
        .unwrap()
        .get(CLIENT_PLAN_NAMESPACE, "laptop")
        .unwrap()
        .unwrap();
    assert!(!persisted.contains("private-pem"));
    assert_eq!(
        applier.removed_clients.lock().unwrap().as_slice(),
        ["laptop"]
    );
}

#[tokio::test]
async fn client_dns_consumes_only_assignments_bound_to_that_openvpn_client() {
    let applier = Arc::new(TestApplier::default());
    let plugin = OpenVpnPlugin::with_secret_store_and_applier(
        "/run/openvpn.sock",
        Arc::new(TestSecrets::default()),
        applier.clone(),
    )
    .unwrap();
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let assignment = VpnDnsAssignment {
        id: "family-zone".into(),
        domain: "family.example.test".into(),
        resolvers: vec!["10.8.0.53".parse().unwrap()],
        transport: VpnDnsTransport::Openvpn,
        interface_id: Some("laptop".into()),
    };
    state
        .put(
            "vpn.dns.assignments",
            &assignment.id,
            &serde_json::to_string(&assignment).unwrap(),
        )
        .unwrap();

    plugin
        .invoke("apply_client_dns", serde_json::json!({"id":"laptop"}))
        .await
        .unwrap();
    plugin
        .invoke("apply_client_dns", serde_json::json!({"id":"phone"}))
        .await
        .unwrap();

    let applied: serde_json::Value = serde_json::from_str(
        &state
            .get("vpn.dns.applied-assignments", "family-zone")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(applied["transport"], "openvpn");
    assert_eq!(applied["interface_id"], "laptop");
    assert_eq!(applied["assignment"]["domain"], "family.example.test");

    assert_eq!(
        applier.client_dns.lock().unwrap().as_slice(),
        &[ClientDnsApply {
            id: "laptop".into(),
            resolvers: vec!["10.8.0.53".parse().unwrap()],
            domains: vec!["~family.example.test".into()],
        }]
    );
    assert_eq!(
        applier.cleared_client_dns.lock().unwrap().as_slice(),
        ["phone"]
    );
}

#[tokio::test]
async fn stopping_client_with_same_id_does_not_remove_server_plan_or_runtime() {
    let secrets = Arc::new(TestSecrets::default());
    let applier = Arc::new(TestApplier::default());
    let state = StateStore::open(":memory:").unwrap();
    let plugin = OpenVpnPlugin::with_secret_store_and_applier(
        "/run/openvpn.sock",
        secrets.clone(),
        applier.clone(),
    )
    .unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let server = plan();
    let client = OpenVpnClientPlan {
        id: server.id.clone(),
        remote_host: "vpn.example.test".into(),
        remote_port: 1194,
        ca_secret_key: server.ca_secret_key.clone(),
        certificate_secret_key: server.certificate_secret_key.clone(),
        private_key_secret_key: server.private_key_secret_key.clone(),
    };
    plugin
        .invoke("upsert_server_plan", serde_json::to_value(&server).unwrap())
        .await
        .unwrap();
    plugin
        .invoke("upsert_client_plan", serde_json::to_value(&client).unwrap())
        .await
        .unwrap();
    for (key, value) in [
        ("ca", b"ca-pem".as_slice()),
        ("certificate", b"certificate-pem"),
        ("private-key", b"private-pem"),
    ] {
        secrets.put("vpn.openvpn", key, value).await.unwrap();
    }
    plugin
        .invoke("apply_server_plan", serde_json::json!({"id":"home"}))
        .await
        .unwrap();
    plugin
        .invoke("apply_client_plan", serde_json::json!({"id":"home"}))
        .await
        .unwrap();
    let assignment = VpnDnsAssignment {
        id: "home-dns".into(),
        domain: "home.example.test".into(),
        resolvers: vec!["10.8.0.53".parse().unwrap()],
        transport: VpnDnsTransport::Openvpn,
        interface_id: Some("home".into()),
    };
    state
        .put(
            "vpn.dns.assignments",
            &assignment.id,
            &serde_json::to_string(&assignment).unwrap(),
        )
        .unwrap();
    plugin
        .invoke("apply_client_dns", serde_json::json!({"id":"home"}))
        .await
        .unwrap();
    assert!(
        state
            .get("vpn.dns.applied-assignments", "home-dns")
            .unwrap()
            .is_some()
    );

    plugin
        .invoke("stop_client", serde_json::json!({"id":"home"}))
        .await
        .unwrap();

    assert_eq!(applier.servers.lock().unwrap().len(), 1);
    assert_eq!(applier.clients.lock().unwrap().len(), 1);
    assert!(applier.removed_servers.lock().unwrap().is_empty());
    assert_eq!(applier.removed_clients.lock().unwrap().as_slice(), ["home"]);
    assert_eq!(plugin.plan("home").unwrap().id, "home");
    assert!(
        state
            .get("vpn.dns.applied-assignments", "home-dns")
            .unwrap()
            .is_none()
    );
}
