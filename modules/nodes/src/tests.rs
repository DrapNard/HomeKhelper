use super::*;
use ed25519_dalek::{Signer, SigningKey};
use homekhelper_core::{AclEffect, AclSubject};
use homekhelper_events::EventBus;
use homekhelper_plugin_api::{InvocationAuthorizer, TrustedPolicyContext};
use homekhelper_secrets::SecretBackendKind;
use std::{collections::BTreeMap, sync::Mutex};

#[derive(Default)]
struct TestSecrets(Mutex<BTreeMap<(String, String), Vec<u8>>>);

struct HandoffAuthorizer {
    allowed: bool,
}

struct RemotePowerAuthorizer {
    node_allowed: bool,
    host_allowed: bool,
}

#[async_trait]
impl InvocationAuthorizer for HandoffAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(self.allowed && resource == "app:jellyfin" && action == "app.open")
    }
}

#[async_trait]
impl InvocationAuthorizer for RemotePowerAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(match (resource, action) {
            ("node:node-b", "power.reboot" | "power.shutdown") => self.node_allowed,
            ("host:power", "power.reboot" | "power.shutdown") => self.host_allowed,
            _ => false,
        })
    }
}

fn handoff_context(username: &str, allowed: bool) -> InvocationContext {
    let mut subject = homekhelper_auth::Subject::bootstrap_admin();
    subject.id = uuid::Uuid::new_v4();
    subject.username = username.into();
    InvocationContext::new(subject, Arc::new(HandoffAuthorizer { allowed }))
}

fn remote_power_context_for(
    subject: homekhelper_auth::Subject,
    node_allowed: bool,
    host_allowed: bool,
) -> InvocationContext {
    InvocationContext::new(
        subject,
        Arc::new(RemotePowerAuthorizer {
            node_allowed,
            host_allowed,
        }),
    )
}

fn signed_remote_power_handoff(
    signing_key: &SigningKey,
    username: &str,
    action: &str,
    request_id: &str,
    nonce_byte: u8,
    now: u64,
) -> RemotePowerAuthorizationHandoff {
    use ed25519_dalek::Signer;

    let confirmation = remote_power_confirmation(action, "node-b").unwrap();
    let mut handoff = RemotePowerAuthorizationHandoff {
        version: REMOTE_POWER_HANDOFF_VERSION,
        issuer_node_id: "node-a".into(),
        audience_node_id: "node-b".into(),
        subject_id: uuid::Uuid::new_v4().to_string(),
        subject_username: username.into(),
        resource: "node:node-b".into(),
        action: action.into(),
        confirmation,
        request_id: request_id.into(),
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + MAX_REMOTE_POWER_HANDOFF_LIFETIME_SECONDS,
        nonce: hex_encode(&[nonce_byte; 32]),
        signature: String::new(),
    };
    handoff.signature = hex_encode(
        &signing_key
            .sign(&remote_power_handoff_signing_bytes(&handoff))
            .to_bytes(),
    );
    handoff
}

fn node_plugin_with_identity(
    state: StateStore,
    node_id: &str,
    identity_key: [u8; 32],
) -> NodesPlugin {
    let secrets = Arc::new(TestSecrets::default());
    secrets.0.lock().unwrap().insert(
        (IDENTITY_SECRET_NAMESPACE.into(), IDENTITY_SECRET_KEY.into()),
        identity_key.to_vec(),
    );
    let plugin = NodesPlugin::with_secret_store(secrets);
    configure_node_state(&plugin, state, node_id);
    plugin
}

fn configure_node_state(plugin: &NodesPlugin, state: StateStore, node_id: &str) {
    *plugin.state.write().unwrap() = Some(state.clone());
    state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&NodeConfiguration {
                mode: NodeMode::Mesh,
                local_node_id: node_id.into(),
                master_node_id: None,
            })
            .unwrap(),
        )
        .unwrap();
}

fn sign_handoff(
    signing_key: &SigningKey,
    subject: &homekhelper_auth::Subject,
    issued_at: u64,
    expires_at: u64,
) -> AppOpenAuthorizationHandoff {
    let mut handoff = AppOpenAuthorizationHandoff {
        version: APP_OPEN_HANDOFF_VERSION,
        issuer_node_id: "node-a".into(),
        audience_node_id: "node-b".into(),
        subject_id: subject.id.to_string(),
        subject_username: subject.username.clone(),
        resource: "app:jellyfin".into(),
        endpoint: "https://node-b.example.test/jellyfin".into(),
        action: "app.open".into(),
        issued_at_unix_seconds: issued_at,
        expires_at_unix_seconds: expires_at,
        nonce: "ab".repeat(32),
        signature: String::new(),
    };
    handoff.signature = hex_encode(
        &signing_key
            .sign(&app_open_handoff_signing_bytes(&handoff))
            .to_bytes(),
    );
    handoff
}

#[derive(Default)]
struct RecordedTransport(Mutex<Vec<(String, String, String, serde_json::Value)>>);

#[derive(Default)]
struct LatencyTransport(Mutex<BTreeMap<String, Duration>>);

#[derive(Default)]
struct AutomaticDiscoveryTransport {
    advertisements: BTreeMap<String, Vec<NodeEndpointAdvertisement>>,
    probe_delays: Arc<Mutex<BTreeMap<String, Duration>>>,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

/// A deliberately small in-process transport used to prove the complete node protocol
/// without opening a listener in unit tests.  It preserves the same outbound-only shape as
/// HTTPS transport: callers select an explicit origin, provide a bearer credential, and can
/// invoke only the allow-listed node operations.
#[derive(Default)]
struct RoutedTransport {
    targets: Mutex<BTreeMap<String, Arc<NodesPlugin>>>,
    credentials: Mutex<BTreeMap<String, String>>,
    failures: Mutex<BTreeSet<(String, String)>>,
    unavailable_operations: Mutex<BTreeSet<(String, String)>>,
    policy_mutations: Mutex<BTreeMap<String, (StateStore, AclRule)>>,
    membership_mutations: Mutex<BTreeMap<String, (StateStore, NodePeer)>>,
}

impl RoutedTransport {
    fn add_target(&self, endpoint: &str, credential: &str, target: Arc<NodesPlugin>) {
        self.targets.lock().unwrap().insert(endpoint.into(), target);
        self.credentials
            .lock()
            .unwrap()
            .insert(endpoint.into(), credential.into());
    }

    fn remove_target(&self, endpoint: &str) {
        self.targets.lock().unwrap().remove(endpoint);
    }

    fn fail_once(&self, endpoint: &str, operation: &str) {
        self.failures
            .lock()
            .unwrap()
            .insert((endpoint.into(), operation.into()));
    }

    fn fail_always(&self, endpoint: &str, operation: &str) {
        self.unavailable_operations
            .lock()
            .unwrap()
            .insert((endpoint.into(), operation.into()));
    }

    fn restore_operation(&self, endpoint: &str, operation: &str) {
        self.unavailable_operations
            .lock()
            .unwrap()
            .remove(&(endpoint.into(), operation.into()));
    }

    fn mutate_policy_after_prepare_once(&self, endpoint: &str, state: StateStore, rule: AclRule) {
        self.policy_mutations
            .lock()
            .unwrap()
            .insert(endpoint.into(), (state, rule));
    }

    fn mutate_membership_after_prepare_once(
        &self,
        endpoint: &str,
        state: StateStore,
        peer: NodePeer,
    ) {
        self.membership_mutations
            .lock()
            .unwrap()
            .insert(endpoint.into(), (state, peer));
    }
}

#[async_trait]
impl NodeTransport for RecordedTransport {
    async fn invoke(
        &self,
        endpoint: &url::Url,
        bearer_token: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.0.lock().unwrap().push((
            endpoint.to_string(),
            bearer_token.into(),
            operation.into(),
            input,
        ));
        Ok(serde_json::json!({"accepted":true}))
    }
}

#[async_trait]
impl NodeTransport for LatencyTransport {
    async fn invoke(
        &self,
        endpoint: &url::Url,
        bearer_token: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        validate_transport_operation(operation)?;
        if operation != "probe" || input != serde_json::json!({}) || bearer_token.is_empty() {
            bail!("invalid latency probe")
        }
        let delay = self
            .0
            .lock()
            .unwrap()
            .get(endpoint.as_str())
            .copied()
            .context("latency probe endpoint is not configured")?;
        tokio::time::sleep(delay).await;
        Ok(serde_json::json!({"reachable": true}))
    }
}

#[async_trait]
impl NodeTransport for AutomaticDiscoveryTransport {
    async fn invoke(
        &self,
        endpoint: &url::Url,
        bearer_token: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        validate_transport_operation(operation)?;
        if bearer_token.is_empty() {
            bail!("automatic discovery peer credential is empty")
        }
        self.calls
            .lock()
            .unwrap()
            .push((endpoint.to_string(), operation.to_owned()));
        match operation {
            "list_endpoint_advertisements" => {
                if input != serde_json::json!({"resource":"app:jellyfin"}) {
                    bail!("invalid discovery request")
                }
                Ok(serde_json::to_value(
                    self.advertisements
                        .get(endpoint.as_str())
                        .context("discovery peer is not configured")?,
                )?)
            }
            "probe" => {
                if input != serde_json::json!({}) {
                    bail!("invalid latency probe")
                }
                let delay = self
                    .probe_delays
                    .lock()
                    .unwrap()
                    .get(endpoint.as_str())
                    .copied()
                    .context("latency peer is not configured")?;
                tokio::time::sleep(delay).await;
                Ok(serde_json::json!({"reachable": true}))
            }
            _ => bail!("unexpected automatic discovery operation"),
        }
    }
}

#[async_trait]
impl NodeTransport for RoutedTransport {
    async fn invoke(
        &self,
        endpoint: &url::Url,
        bearer_token: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        validate_transport_operation(operation)?;
        let key = endpoint.to_string();
        let expected = self
            .credentials
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .context("in-process peer credential is not configured")?;
        if bearer_token != expected {
            bail!("in-process peer credential was rejected")
        }
        if self
            .unavailable_operations
            .lock()
            .unwrap()
            .contains(&(key.clone(), operation.to_owned()))
        {
            bail!("in-process peer operation is unavailable")
        }
        if self
            .failures
            .lock()
            .unwrap()
            .remove(&(key.clone(), operation.to_owned()))
        {
            bail!("in-process peer transport injected a one-time failure")
        }
        let target = self
            .targets
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .context("in-process peer endpoint is not configured")?;
        let output = target.invoke(operation, input).await?;
        if operation == "prepare_graceful_handover"
            && let Some((state, rule)) = self.policy_mutations.lock().unwrap().remove(&key)
        {
            state.put("policy.acl", &rule.id, &serde_json::to_string(&rule)?)?;
            let revision = state
                .get("policy.metadata", "revision")?
                .map(|value| value.parse::<u64>())
                .transpose()?
                .unwrap_or(0)
                .saturating_add(1);
            state.put("policy.metadata", "revision", &revision.to_string())?;
        }
        if operation == "prepare_graceful_handover"
            && let Some((state, peer)) = self.membership_mutations.lock().unwrap().remove(&key)
        {
            state.put(
                PEERS_NAMESPACE,
                &peer.node_id,
                &serde_json::to_string(&peer)?,
            )?;
        }
        Ok(output)
    }
}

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

#[tokio::test]
async fn app_open_handoff_round_trip_checks_local_acl_and_rejects_replay() {
    let issuer_key = SigningKey::from_bytes(&[71; 32]);
    let audience_key = SigningKey::from_bytes(&[72; 32]);
    let secrets = Arc::new(TestSecrets::default());
    secrets
        .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &[71; 32])
        .await
        .unwrap();

    let source_state = StateStore::open(":memory:").unwrap();
    let source = NodesPlugin::with_secret_store(secrets);
    *source.state.write().unwrap() = Some(source_state.clone());
    source_state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&NodeConfiguration {
                mode: NodeMode::Mesh,
                local_node_id: "node-a".into(),
                master_node_id: None,
            })
            .unwrap(),
        )
        .unwrap();
    let audience_peer = NodePeer {
        node_id: "node-b".into(),
        identity_public_key: hex_encode(&audience_key.verifying_key().to_bytes()),
        revoked: false,
    };
    let app_endpoint = "https://node-b.example.test/jellyfin";
    let now = now_unix_seconds().unwrap();
    let destination_advertisement = advertisement(
        &audience_key,
        "node-b",
        "app:jellyfin",
        app_endpoint,
        9,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    source_state
        .put(
            PEERS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&audience_peer).unwrap(),
        )
        .unwrap();
    source_state
        .put(
            ENDPOINTS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&vec![destination_advertisement.clone()]).unwrap(),
        )
        .unwrap();

    let source_context = handoff_context("alice", true);
    let handoff = serde_json::from_value::<AppOpenAuthorizationHandoff>(
        source
            .invoke_with_context(
                "create_app_open_handoff",
                serde_json::json!({
                    "audience_node_id":"node-b",
                    "resource":"app:jellyfin",
                    "endpoint":app_endpoint
                }),
                source_context,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(handoff.issuer_node_id, "node-a");
    assert_eq!(handoff.audience_node_id, "node-b");
    assert_eq!(handoff.endpoint, app_endpoint);
    assert_eq!(handoff.action, "app.open");
    assert_eq!(
        handoff.expires_at_unix_seconds - handoff.issued_at_unix_seconds,
        30
    );

    let destination_state = StateStore::open(":memory:").unwrap();
    let destination = node_plugin_with_identity(destination_state.clone(), "node-b", [72; 32]);
    let issuer_peer = NodePeer {
        node_id: "node-a".into(),
        identity_public_key: hex_encode(&issuer_key.verifying_key().to_bytes()),
        revoked: false,
    };
    destination_state
        .put(
            PEERS_NAMESPACE,
            "node-a",
            &serde_json::to_string(&issuer_peer).unwrap(),
        )
        .unwrap();
    destination_state
        .put(
            ENDPOINTS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&vec![destination_advertisement]).unwrap(),
        )
        .unwrap();
    let request = serde_json::json!({
        "handoff": handoff,
        "resource":"app:jellyfin",
        "action":"app.open"
    });
    let authorized = destination
        .invoke_with_context(
            "validate_app_open_handoff",
            request.clone(),
            handoff_context("alice", true),
        )
        .await
        .unwrap();
    assert_eq!(authorized["authorized"], true);
    assert_eq!(authorized["resource"], "app:jellyfin");

    assert!(
        destination
            .invoke_with_context(
                "validate_app_open_handoff",
                request,
                handoff_context("alice", true),
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn app_proxy_ticket_binds_request_checks_identity_and_mode_policy() {
    let issuer_key = SigningKey::from_bytes(&[81; 32]);
    let audience_key = SigningKey::from_bytes(&[82; 32]);
    let source_state = StateStore::open(":memory:").unwrap();
    let source = node_plugin_with_identity(source_state.clone(), "node-a", [81; 32]);
    let audience_peer = NodePeer {
        node_id: "node-b".into(),
        identity_public_key: hex_encode(&audience_key.verifying_key().to_bytes()),
        revoked: false,
    };
    source_state
        .put(
            PEERS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&audience_peer).unwrap(),
        )
        .unwrap();
    let now = now_unix_seconds().unwrap();
    let local_endpoint = "https://node-b.example.test/jellyfin";
    let advertisement = advertisement(
        &audience_key,
        "node-b",
        "app:jellyfin",
        local_endpoint,
        5,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    source_state
        .put(
            ENDPOINTS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&vec![advertisement.clone()]).unwrap(),
        )
        .unwrap();

    let target = "/web/index.html?theme=dark";
    let create_input = serde_json::json!({
        "audience_node_id":"node-b",
        "resource":"app:jellyfin",
        "method":"GET",
        "path_and_query":target,
    });
    assert!(
        source
            .invoke_with_context(
                "create_app_proxy_ticket",
                create_input.clone(),
                handoff_context("alice", false),
            )
            .await
            .is_err()
    );
    let ticket = serde_json::from_value::<AppProxyAuthorizationTicket>(
        source
            .invoke_with_context(
                "create_app_proxy_ticket",
                create_input,
                handoff_context("alice", true),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ticket.issuer_node_id, "node-a");
    assert_eq!(ticket.audience_node_id, "node-b");
    assert_eq!(ticket.method, "GET");
    assert_eq!(ticket.path_and_query, target);
    assert_eq!(ticket.action, "app.open");
    assert_eq!(
        ticket.expires_at_unix_seconds - ticket.issued_at_unix_seconds,
        MAX_APP_PROXY_TICKET_LIFETIME_SECONDS
    );
    assert!(
        validate_app_proxy_ticket(
            &ticket,
            &NodePeer {
                node_id: "node-a".into(),
                identity_public_key: hex_encode(
                    &SigningKey::from_bytes(&[83; 32]).verifying_key().to_bytes()
                ),
                revoked: false,
            },
            "node-b",
            AppProxyRequestBinding {
                resource: "app:jellyfin",
                method: "GET",
                path_and_query: target,
                body_sha256: EMPTY_APP_PROXY_BODY_SHA256,
            },
            now,
        )
        .is_err()
    );

    let destination_state = StateStore::open(":memory:").unwrap();
    let destination = node_plugin_with_identity(destination_state.clone(), "node-b", [82; 32]);
    destination_state
        .put(
            PEERS_NAMESPACE,
            "node-a",
            &serde_json::to_string(&NodePeer {
                node_id: "node-a".into(),
                identity_public_key: hex_encode(&issuer_key.verifying_key().to_bytes()),
                revoked: false,
            })
            .unwrap(),
        )
        .unwrap();
    destination_state
        .put(
            ENDPOINTS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&vec![advertisement]).unwrap(),
        )
        .unwrap();

    let validate_input = serde_json::json!({
        "ticket":ticket,
        "resource":"app:jellyfin",
        "method":"GET",
        "path_and_query":target,
    });
    // The source-signed ticket carries the source app.open decision. The destination still
    // requires a matching local account, but its independent ACL may differ in mesh mode.
    let authorized_without_destination_acl = destination
        .invoke_with_context(
            "validate_app_proxy_ticket",
            validate_input.clone(),
            handoff_context("alice", false),
        )
        .await
        .unwrap();
    assert_eq!(authorized_without_destination_acl["authorized"], true);
    assert_eq!(
        authorized_without_destination_acl["source_ticket_authority"],
        true
    );

    let mut altered_method = validate_input.clone();
    altered_method["method"] = serde_json::json!("POST");
    assert!(
        destination
            .invoke_with_context(
                "validate_app_proxy_ticket",
                altered_method,
                handoff_context("alice", true),
            )
            .await
            .is_err()
    );
    let mut altered_path = validate_input.clone();
    altered_path["path_and_query"] = serde_json::json!("/admin");
    assert!(
        destination
            .invoke_with_context(
                "validate_app_proxy_ticket",
                altered_path,
                handoff_context("alice", true),
            )
            .await
            .is_err()
    );
    let mut altered_audience = validate_input.clone();
    altered_audience["ticket"]["audience_node_id"] = serde_json::json!("node-c");
    assert!(
        destination
            .invoke_with_context(
                "validate_app_proxy_ticket",
                altered_audience,
                handoff_context("alice", true),
            )
            .await
            .is_err()
    );
    assert!(
        destination
            .invoke_with_context(
                "validate_app_proxy_ticket",
                validate_input.clone(),
                handoff_context("bob", true),
            )
            .await
            .is_err()
    );

    // A successfully authorized ticket cannot be replayed, even if the destination ACL
    // happens to allow the request locally.
    assert!(
        destination
            .invoke_with_context(
                "validate_app_proxy_ticket",
                validate_input,
                handoff_context("alice", true),
            )
            .await
            .is_err()
    );

    // Primary-secondary mode does not give the source ticket authority over the destination
    // ACL. The same signed issuer and matching local identity are still insufficient when
    // destination policy denies; a fresh ticket succeeds only after the local allow.
    destination_state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&NodeConfiguration {
                mode: NodeMode::MasterSlave,
                local_node_id: "node-b".into(),
                master_node_id: Some("node-a".into()),
            })
            .unwrap(),
        )
        .unwrap();
    let second_ticket = source
        .invoke_with_context(
            "create_app_proxy_ticket",
            serde_json::json!({"audience_node_id":"node-b","resource":"app:jellyfin","method":"GET","path_and_query":target}),
            handoff_context("alice", true),
        )
        .await
        .unwrap();
    let second_validation = serde_json::json!({
        "ticket": second_ticket,
        "resource":"app:jellyfin",
        "method":"GET",
        "path_and_query":target,
    });
    assert!(
        destination
            .invoke_with_context(
                "validate_app_proxy_ticket",
                second_validation.clone(),
                handoff_context("alice", false),
            )
            .await
            .is_err()
    );
    let primary_secondary_allow = destination
        .invoke_with_context(
            "validate_app_proxy_ticket",
            second_validation,
            handoff_context("alice", true),
        )
        .await
        .unwrap();
    assert_eq!(primary_secondary_allow["source_ticket_authority"], false);
}

#[test]
fn app_proxy_ticket_rejects_unsafe_methods_and_request_targets() {
    for method in ["CONNECT", "TRACE", "get", "PURGE"] {
        assert!(validate_app_proxy_request_target(method, "/health").is_err());
    }
    for target in [
        "https://node-b.example.test/path",
        "//other.example.test/path",
        "/path#fragment",
        "/path\\..\\secret",
        "/bad%encoding",
        "/has space",
    ] {
        assert!(validate_app_proxy_request_target("GET", target).is_err());
    }
    assert!(validate_app_proxy_request_target("GET", "/ok?q=a%20b").is_ok());
}

#[test]
fn app_proxy_ticket_signs_the_body_digest_and_limits_legacy_tickets() {
    use ed25519_dalek::Signer;

    let signing_key = SigningKey::from_bytes(&[84; 32]);
    let peer = NodePeer {
        node_id: "node-a".into(),
        identity_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        revoked: false,
    };
    let now = now_unix_seconds().unwrap();
    let body_digest = hex_encode(&Sha256::digest(b"payload"));
    let mut ticket = AppProxyAuthorizationTicket {
        version: APP_PROXY_TICKET_VERSION,
        issuer_node_id: "node-a".into(),
        audience_node_id: "node-b".into(),
        subject_id: uuid::Uuid::new_v4().to_string(),
        subject_username: "alice".into(),
        resource: "app:jellyfin".into(),
        action: "app.open".into(),
        method: "POST".into(),
        path_and_query: "/api/item".into(),
        body_sha256: body_digest.clone(),
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + MAX_APP_PROXY_TICKET_LIFETIME_SECONDS,
        nonce: "ab".repeat(32),
        signature: String::new(),
    };
    ticket.signature = hex_encode(
        &signing_key
            .sign(&app_proxy_ticket_signing_bytes(&ticket))
            .to_bytes(),
    );

    assert!(
        validate_app_proxy_ticket(
            &ticket,
            &peer,
            "node-b",
            AppProxyRequestBinding {
                resource: "app:jellyfin",
                method: "POST",
                path_and_query: "/api/item",
                body_sha256: &body_digest,
            },
            now,
        )
        .is_ok()
    );
    let altered_body_digest = hex_encode(&Sha256::digest(b"altered"));
    assert!(
        validate_app_proxy_ticket(
            &ticket,
            &peer,
            "node-b",
            AppProxyRequestBinding {
                resource: "app:jellyfin",
                method: "POST",
                path_and_query: "/api/item",
                body_sha256: &altered_body_digest,
            },
            now,
        )
        .is_err()
    );

    let mut legacy = AppProxyAuthorizationTicket {
        version: 1,
        issuer_node_id: "node-a".into(),
        audience_node_id: "node-b".into(),
        subject_id: ticket.subject_id.clone(),
        subject_username: "alice".into(),
        resource: "app:jellyfin".into(),
        action: "app.open".into(),
        method: "GET".into(),
        path_and_query: "/web".into(),
        body_sha256: EMPTY_APP_PROXY_BODY_SHA256.into(),
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + MAX_APP_PROXY_TICKET_LIFETIME_SECONDS,
        nonce: "cd".repeat(32),
        signature: String::new(),
    };
    legacy.signature = hex_encode(
        &signing_key
            .sign(&app_proxy_ticket_signing_bytes(&legacy))
            .to_bytes(),
    );
    let mut serialized_legacy = serde_json::to_value(&legacy).unwrap();
    serialized_legacy
        .as_object_mut()
        .unwrap()
        .remove("body_sha256");
    let decoded_legacy: AppProxyAuthorizationTicket =
        serde_json::from_value(serialized_legacy).unwrap();
    assert_eq!(decoded_legacy.body_sha256, EMPTY_APP_PROXY_BODY_SHA256);
    assert_eq!(
        app_proxy_ticket_signing_bytes(&decoded_legacy),
        app_proxy_ticket_signing_bytes(&legacy)
    );
    assert!(
        validate_app_proxy_ticket(
            &legacy,
            &peer,
            "node-b",
            AppProxyRequestBinding {
                resource: "app:jellyfin",
                method: "GET",
                path_and_query: "/web",
                body_sha256: EMPTY_APP_PROXY_BODY_SHA256,
            },
            now,
        )
        .is_ok()
    );
    assert!(
        validate_app_proxy_ticket(
            &legacy,
            &peer,
            "node-b",
            AppProxyRequestBinding {
                resource: "app:jellyfin",
                method: "POST",
                path_and_query: "/web",
                body_sha256: EMPTY_APP_PROXY_BODY_SHA256,
            },
            now,
        )
        .is_err()
    );
}

#[test]
fn sticky_endpoint_selection_expires_and_fails_over_when_route_is_withdrawn() {
    let now = now_unix_seconds().unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let plugin = node_plugin_with_identity(state.clone(), "source", [74; 32]);
    let key_a = SigningKey::from_bytes(&[75; 32]);
    let key_b = SigningKey::from_bytes(&[76; 32]);
    for (node_id, key, endpoint, latency) in [
        ("node-a", &key_a, "https://node-a.test/", 5),
        ("node-b", &key_b, "https://node-b.test/", 20),
    ] {
        state
            .put(
                PEERS_NAMESPACE,
                node_id,
                &serde_json::to_string(&NodePeer {
                    node_id: node_id.into(),
                    identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
                    revoked: false,
                })
                .unwrap(),
            )
            .unwrap();
        state
            .put(
                ENDPOINTS_NAMESPACE,
                node_id,
                &serde_json::to_string(&vec![advertisement(
                    key,
                    node_id,
                    "app:jellyfin",
                    endpoint,
                    latency,
                    now + MAX_ENDPOINT_LIFETIME_SECONDS,
                )])
                .unwrap(),
            )
            .unwrap();
    }

    let subject_id = uuid::Uuid::new_v4();
    let initial = plugin
        .select_sticky_endpoint("app:jellyfin", subject_id, now)
        .unwrap()
        .unwrap();
    assert_eq!(initial["node_id"], "node-a");

    // A second subject is assigned to B because A already has one live affinity, despite
    // B being slightly slower and still within the latency envelope.
    let second_subject_id = uuid::Uuid::new_v4();
    let second_initial = plugin
        .select_sticky_endpoint("app:jellyfin", second_subject_id, now)
        .unwrap()
        .unwrap();
    assert_eq!(second_initial["node_id"], "node-b");

    // New measurements reorder the endpoints, but both remain within the latency envelope
    // and the active subjects keep their existing routes, including after plugin recreation.
    for (node_id, key, latency) in [("node-a", &key_a, 20), ("node-b", &key_b, 10)] {
        let key = endpoint_observation_key(
            node_id,
            &hex_encode(&key.verifying_key().to_bytes()),
            "app:jellyfin",
        );
        state
            .put(
                ENDPOINT_OBSERVATIONS_NAMESPACE,
                &key,
                &serde_json::to_string(&EndpointLatencyObservation {
                    probe_sequence: 0,
                    measured_at_unix_seconds: now,
                    latency_millis: latency,
                    reachable: true,
                })
                .unwrap(),
            )
            .unwrap();
    }
    // Recreate the plugin with the same StateStore as on a daemon restart. Persisted
    // affinity keeps the subject on A even though B is now the fastest candidate.
    let restarted_plugin = node_plugin_with_identity(state.clone(), "source", [74; 32]);
    let sticky = restarted_plugin
        .select_sticky_endpoint("app:jellyfin", subject_id, now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(sticky["node_id"], "node-a");
    let second_sticky = restarted_plugin
        .select_sticky_endpoint("app:jellyfin", second_subject_id, now + 1)
        .unwrap()
        .unwrap();
    assert_eq!(second_sticky["node_id"], "node-b");

    // A valid but now much slower route remains sticky for its current subject, while a new
    // subject is balanced only across routes inside the latency envelope.
    for (node_id, key, latency) in [("node-a", &key_a, 1_000), ("node-b", &key_b, 10)] {
        let key = endpoint_observation_key(
            node_id,
            &hex_encode(&key.verifying_key().to_bytes()),
            "app:jellyfin",
        );
        state
            .put(
                ENDPOINT_OBSERVATIONS_NAMESPACE,
                &key,
                &serde_json::to_string(&EndpointLatencyObservation {
                    probe_sequence: 0,
                    measured_at_unix_seconds: now + 1,
                    latency_millis: latency,
                    reachable: true,
                })
                .unwrap(),
            )
            .unwrap();
    }
    let slow_but_valid_sticky = restarted_plugin
        .select_sticky_endpoint("app:jellyfin", subject_id, now + 2)
        .unwrap()
        .unwrap();
    assert_eq!(slow_but_valid_sticky["node_id"], "node-a");

    // A request-local transport failure can bypass the sticky endpoint without reporting a
    // global node outage. The alternate remains subject to the same eligible endpoint set.
    let excluded = BTreeSet::from(["node-a".to_owned()]);
    let after_transport_failure = restarted_plugin
        .select_sticky_endpoint_excluding_for_client(
            "app:jellyfin",
            subject_id,
            now + 2,
            &excluded,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(after_transport_failure["node_id"], "node-b");

    let new_subject = uuid::Uuid::new_v4();
    let new_subject_route = restarted_plugin
        .select_sticky_endpoint("app:jellyfin", new_subject, now + 2)
        .unwrap()
        .unwrap();
    assert_eq!(new_subject_route["node_id"], "node-b");

    // Expired affinities are removed and new sessions return to the fastest eligible node.
    for (subject, node) in [(subject_id, "node-a"), (second_subject_id, "node-b")] {
        state
            .put(
                ENDPOINT_AFFINITY_NAMESPACE,
                &endpoint_affinity_key(subject, "app:jellyfin"),
                &serde_json::to_string(&EndpointAffinity {
                    resource: "app:jellyfin".into(),
                    node_id: node.into(),
                    expires_at_unix_seconds: now + 2,
                })
                .unwrap(),
            )
            .unwrap();
    }
    let after_expiry = plugin
        .select_sticky_endpoint("app:jellyfin", subject_id, now + 2)
        .unwrap()
        .unwrap();
    assert_eq!(after_expiry["node_id"], "node-b");

    // A selected node failure bypasses affinity immediately, before its TTL expires.
    plugin
        .report_endpoint_failure("node-b", "app:jellyfin")
        .unwrap();
    let after_withdrawal = plugin
        .select_sticky_endpoint("app:jellyfin", subject_id, now + 3)
        .unwrap()
        .unwrap();
    assert_eq!(after_withdrawal["node_id"], "node-a");
}

#[test]
fn session_distribution_stays_within_the_latency_envelope() {
    let eligible = latency_eligible_endpoint_candidates(vec![
        serde_json::json!({
            "node_id":"fast",
            "latency_source":"measured",
            "selection_latency_millis":10
        }),
        serde_json::json!({
            "node_id":"nearby",
            "latency_source":"measured",
            "selection_latency_millis":40
        }),
        serde_json::json!({
            "node_id":"slow",
            "latency_source":"measured",
            "selection_latency_millis":100
        }),
        serde_json::json!({
            "node_id":"advertised-only",
            "latency_source":"advertised",
            "selection_latency_millis":1
        }),
    ]);
    assert_eq!(
        eligible
            .iter()
            .map(|candidate| candidate["node_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["fast", "nearby"]
    );
}

#[test]
fn signed_capacity_weight_affects_new_sessions_but_not_existing_affinity() {
    let now = now_unix_seconds().unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let plugin = node_plugin_with_identity(state.clone(), "source", [93; 32]);
    let key_a = SigningKey::from_bytes(&[94; 32]);
    let key_b = SigningKey::from_bytes(&[95; 32]);
    for (node_id, key, weight) in [("node-a", &key_a, 3), ("node-b", &key_b, 1)] {
        state
            .put(
                PEERS_NAMESPACE,
                node_id,
                &serde_json::to_string(&NodePeer {
                    node_id: node_id.into(),
                    identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
                    revoked: false,
                })
                .unwrap(),
            )
            .unwrap();
        state
            .put(
                ENDPOINTS_NAMESPACE,
                node_id,
                &serde_json::to_string(&vec![advertisement_with_weight(
                    key,
                    node_id,
                    "app:jellyfin",
                    &format!("https://{node_id}.test/"),
                    10,
                    now + MAX_ENDPOINT_LIFETIME_SECONDS,
                    (1, weight),
                )])
                .unwrap(),
            )
            .unwrap();
    }

    let active_a = [uuid::Uuid::from_u128(101), uuid::Uuid::from_u128(102)];
    let active_b = uuid::Uuid::from_u128(103);
    for subject_id in active_a {
        state
            .put(
                ENDPOINT_AFFINITY_NAMESPACE,
                &endpoint_affinity_key(subject_id, "app:jellyfin"),
                &serde_json::to_string(&EndpointAffinity {
                    resource: "app:jellyfin".into(),
                    node_id: "node-a".into(),
                    expires_at_unix_seconds: now + ENDPOINT_AFFINITY_LIFETIME_SECONDS,
                })
                .unwrap(),
            )
            .unwrap();
    }
    state
        .put(
            ENDPOINT_AFFINITY_NAMESPACE,
            &endpoint_affinity_key(active_b, "app:jellyfin"),
            &serde_json::to_string(&EndpointAffinity {
                resource: "app:jellyfin".into(),
                node_id: "node-b".into(),
                expires_at_unix_seconds: now + ENDPOINT_AFFINITY_LIFETIME_SECONDS,
            })
            .unwrap(),
        )
        .unwrap();

    let existing = plugin
        .select_sticky_endpoint("app:jellyfin", active_b, now)
        .unwrap()
        .unwrap();
    assert_eq!(existing["node_id"], "node-b");
    let new_session = plugin
        .select_sticky_endpoint("app:jellyfin", uuid::Uuid::from_u128(104), now)
        .unwrap()
        .unwrap();
    assert_eq!(new_session["node_id"], "node-a");
    assert_eq!(new_session["capacity_weight"], 3);
    assert!(validate_capacity_weight(0).is_err());
    assert!(validate_capacity_weight(MAX_ENDPOINT_CAPACITY_WEIGHT + 1).is_err());
    assert!(validate_capacity_weight(1).is_ok());
}

#[tokio::test]
async fn authorized_endpoint_selection_binds_handoff_to_the_selected_peer() {
    let destination_key = SigningKey::from_bytes(&[76; 32]);
    let secrets = Arc::new(TestSecrets::default());
    secrets
        .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &[75; 32])
        .await
        .unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let source = NodesPlugin::with_secret_store(secrets);
    *source.state.write().unwrap() = Some(state.clone());
    state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&NodeConfiguration {
                mode: NodeMode::Mesh,
                local_node_id: "node-a".into(),
                master_node_id: None,
            })
            .unwrap(),
        )
        .unwrap();
    state
        .put(
            PEERS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&NodePeer {
                node_id: "node-b".into(),
                identity_public_key: hex_encode(&destination_key.verifying_key().to_bytes()),
                revoked: false,
            })
            .unwrap(),
        )
        .unwrap();
    let now = now_unix_seconds().unwrap();
    let advertisement = advertisement(
        &destination_key,
        "node-b",
        "app:jellyfin",
        "https://node-b.example.test/jellyfin",
        9,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    state
        .put(
            ENDPOINTS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&vec![advertisement]).unwrap(),
        )
        .unwrap();
    state
        .put(
            TRANSPORT_CONFIG_NAMESPACE,
            "node-b",
            &serde_json::to_string(&NodeTransportConfiguration {
                node_id: "node-b".into(),
                endpoint: "https://node-b.example.test/".into(),
                credential_secret_key: "node-b-token".into(),
            })
            .unwrap(),
        )
        .unwrap();

    let result = source
        .invoke_with_context(
            "select_authorized_app_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
            handoff_context("alice", true),
        )
        .await
        .unwrap();
    assert_eq!(result["endpoint"], "https://node-b.example.test/jellyfin");
    assert_eq!(result["node_id"], "node-b");
    assert_eq!(result["node_api_origin"], "https://node-b.example.test/");
    assert_eq!(result["handoff"]["audience_node_id"], "node-b");
    assert_eq!(result["handoff"]["resource"], "app:jellyfin");
    assert!(
        source
            .invoke_with_context(
                "select_authorized_app_endpoint",
                serde_json::json!({"resource":"app:jellyfin"}),
                handoff_context("alice", false),
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn authorized_app_open_discovers_and_measures_routes_on_demand() {
    let now = now_unix_seconds().unwrap();
    let key_b = SigningKey::from_bytes(&[111; 32]);
    let key_c = SigningKey::from_bytes(&[112; 32]);
    let advertisement_b = advertisement(
        &key_b,
        "node-b",
        "app:jellyfin",
        "https://node-b.example.test/jellyfin",
        500,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    let advertisement_c = advertisement(
        &key_c,
        "node-c",
        "app:jellyfin",
        "https://node-c.example.test/jellyfin",
        500,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    let automatic_transport = Arc::new(AutomaticDiscoveryTransport {
        advertisements: BTreeMap::from([
            ("https://node-b.api.test/".into(), vec![advertisement_b]),
            ("https://node-c.api.test/".into(), vec![advertisement_c]),
        ]),
        probe_delays: Arc::new(Mutex::new(BTreeMap::from([
            ("https://node-b.api.test/".into(), Duration::from_millis(40)),
            ("https://node-c.api.test/".into(), Duration::from_millis(2)),
        ]))),
        calls: Arc::default(),
    });
    let calls = automatic_transport.calls.clone();
    let probe_delays = automatic_transport.probe_delays.clone();
    let transport: Arc<dyn NodeTransport> = automatic_transport;
    let secrets = Arc::new(TestSecrets::default());
    secrets
        .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &[110; 32])
        .await
        .unwrap();
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "node-b-token", b"node-b-secret")
        .await
        .unwrap();
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "node-c-token", b"node-c-secret")
        .await
        .unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let source = NodesPlugin::with_secret_store_and_transport(secrets, Arc::clone(&transport));
    configure_node_state(&source, state.clone(), "node-a");

    for (node_id, key, endpoint, credential_secret_key) in [
        ("node-b", &key_b, "https://node-b.api.test/", "node-b-token"),
        ("node-c", &key_c, "https://node-c.api.test/", "node-c-token"),
    ] {
        state
            .put(
                PEERS_NAMESPACE,
                node_id,
                &serde_json::to_string(&NodePeer {
                    node_id: node_id.into(),
                    identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
                    revoked: false,
                })
                .unwrap(),
            )
            .unwrap();
        state
            .put(
                TRANSPORT_CONFIG_NAMESPACE,
                node_id,
                &serde_json::to_string(&NodeTransportConfiguration {
                    node_id: node_id.into(),
                    endpoint: endpoint.into(),
                    credential_secret_key: credential_secret_key.into(),
                })
                .unwrap(),
            )
            .unwrap();
    }

    let alice = handoff_context("alice", true);
    let bob = handoff_context("bob", true);
    let bob_affinity_key = endpoint_affinity_key(bob.subject.id, "app:jellyfin");
    let first = source
        .invoke_with_context(
            "select_authorized_app_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
            alice.clone(),
        )
        .await
        .unwrap();
    assert_eq!(first["node_id"], "node-c");
    let calls_after_first_open = calls.lock().unwrap().clone();
    assert_eq!(calls_after_first_open.len(), 4);
    assert!(
        calls_after_first_open
            .iter()
            .any(|(_, op)| op == "list_endpoint_advertisements")
    );
    assert!(calls_after_first_open.iter().any(|(_, op)| op == "probe"));

    // Fresh measurements are reused for later opens, so this remains demand-driven rather
    // than turning app traffic into continuous peer polling.
    let second = source
        .invoke_with_context(
            "select_authorized_app_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
            bob,
        )
        .await
        .unwrap();
    assert_eq!(second["node_id"], "node-c");
    assert_eq!(calls.lock().unwrap().len(), calls_after_first_open.len());

    // A fresh failed observation causes immediate failover, while the recovered peer is
    // retried after a short failure cooldown even if another peer still has fresh latency.
    probe_delays
        .lock()
        .unwrap()
        .remove("https://node-c.api.test/");
    let failed_probe = source
        .measure_endpoint_latencies("app:jellyfin")
        .await
        .unwrap();
    assert_eq!(
        failed_probe["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|observation| observation["node_id"] == "node-c")
            .unwrap()["reachable"],
        false
    );
    let failover = source
        .invoke_with_context(
            "select_authorized_app_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
            alice,
        )
        .await
        .unwrap();
    assert_eq!(failover["node_id"], "node-b");
    state
        .delete(ENDPOINT_AFFINITY_NAMESPACE, &bob_affinity_key)
        .unwrap();

    let peer_c = source.peer("node-c").unwrap();
    let observation_key =
        endpoint_observation_key(&peer_c.node_id, &peer_c.identity_public_key, "app:jellyfin");
    let mut failed_observation: EndpointLatencyObservation = serde_json::from_str(
        &state
            .get(ENDPOINT_OBSERVATIONS_NAMESPACE, &observation_key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    failed_observation.measured_at_unix_seconds = now_unix_seconds()
        .unwrap()
        .saturating_sub(MAX_FAILED_ENDPOINT_RETRY_SECONDS + 1);
    state
        .put(
            ENDPOINT_OBSERVATIONS_NAMESPACE,
            &observation_key,
            &serde_json::to_string(&failed_observation).unwrap(),
        )
        .unwrap();
    probe_delays
        .lock()
        .unwrap()
        .insert("https://node-c.api.test/".into(), Duration::from_millis(2));

    let recovered = source
        .invoke_with_context(
            "select_authorized_app_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
            handoff_context("carol", true),
        )
        .await
        .unwrap();
    assert_eq!(recovered["node_id"], "node-c");
    assert_eq!(
        calls.lock().unwrap().len(),
        calls_after_first_open.len() + 6
    );
}

#[tokio::test]
async fn app_open_handoff_uses_local_authenticated_subject_and_acl() {
    let issuer_key = SigningKey::from_bytes(&[73; 32]);
    let destination_key = SigningKey::from_bytes(&[74; 32]);
    let destination_state = StateStore::open(":memory:").unwrap();
    let destination = node_plugin_with_identity(destination_state.clone(), "node-b", [74; 32]);
    destination_state
        .put(
            PEERS_NAMESPACE,
            "node-a",
            &serde_json::to_string(&NodePeer {
                node_id: "node-a".into(),
                identity_public_key: hex_encode(&issuer_key.verifying_key().to_bytes()),
                revoked: false,
            })
            .unwrap(),
        )
        .unwrap();
    let now = now_unix_seconds().unwrap();
    destination_state
        .put(
            ENDPOINTS_NAMESPACE,
            "node-b",
            &serde_json::to_string(&vec![advertisement(
                &destination_key,
                "node-b",
                "app:jellyfin",
                "https://node-b.example.test/jellyfin",
                3,
                now + MAX_ENDPOINT_LIFETIME_SECONDS,
            )])
            .unwrap(),
        )
        .unwrap();
    let subject = handoff_context("alice", true).subject;
    let handoff = sign_handoff(&issuer_key, &subject, now, now + 30);

    let request = |resource: &str, action: &str| {
        serde_json::json!({
            "handoff": handoff.clone(),
            "resource": resource,
            "action": action
        })
    };
    assert!(
        destination
            .invoke_with_context(
                "validate_app_open_handoff",
                request("app:jellyfin", "app.open"),
                handoff_context("bob", true),
            )
            .await
            .is_err()
    );
    assert!(
        destination
            .invoke_with_context(
                "validate_app_open_handoff",
                request("app:jellyfin", "app.open"),
                handoff_context("alice", false),
            )
            .await
            .is_err()
    );
}

#[test]
fn app_open_handoff_rejects_expiry_resource_action_and_signature_mismatch() {
    let signing_key = SigningKey::from_bytes(&[74; 32]);
    let peer = NodePeer {
        node_id: "node-a".into(),
        identity_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        revoked: false,
    };
    let subject = handoff_context("alice", true).subject;
    let valid = sign_handoff(&signing_key, &subject, 100, 130);
    validate_app_open_handoff(&valid, &peer, "node-b", "app:jellyfin", "app.open", 110).unwrap();

    assert!(
        validate_app_open_handoff(&valid, &peer, "node-b", "app:jellyfin", "app.open", 131,)
            .is_err()
    );
    assert!(
        validate_app_open_handoff(&valid, &peer, "node-b", "app:photos", "app.open", 110,).is_err()
    );
    assert!(
        validate_app_open_handoff(&valid, &peer, "node-b", "app:jellyfin", "app.restart", 110,)
            .is_err()
    );

    let mut altered = valid.clone();
    altered.resource = "app:photos".into();
    assert!(
        validate_app_open_handoff(&altered, &peer, "node-b", "app:photos", "app.open", 110,)
            .is_err()
    );
    let mut altered_subject = valid;
    altered_subject.subject_id = uuid::Uuid::new_v4().to_string();
    assert!(
        validate_app_open_handoff(
            &altered_subject,
            &peer,
            "node-b",
            "app:jellyfin",
            "app.open",
            110,
        )
        .is_err()
    );
    let mut altered_endpoint = sign_handoff(&signing_key, &subject, 100, 130);
    altered_endpoint.endpoint = "https://attacker.example.test/".into();
    assert!(
        validate_app_open_handoff(
            &altered_endpoint,
            &peer,
            "node-b",
            "app:jellyfin",
            "app.open",
            110,
        )
        .is_err()
    );
}

#[tokio::test]
async fn remote_power_handoff_binds_peer_target_subject_confirmation_acl_and_replay() {
    let source_key = SigningKey::from_bytes(&[121; 32]);
    let peer = NodePeer {
        node_id: "node-a".into(),
        identity_public_key: hex_encode(&source_key.verifying_key().to_bytes()),
        revoked: false,
    };
    let state = StateStore::open(":memory:").unwrap();
    let target = node_plugin_with_identity(state.clone(), "node-b", [122; 32]);
    state
        .put(
            PEERS_NAMESPACE,
            "node-a",
            &serde_json::to_string(&peer).unwrap(),
        )
        .unwrap();
    let mut target_user = homekhelper_auth::Subject::bootstrap_admin();
    target_user.id = uuid::Uuid::new_v4();
    target_user.username = "alice-local".into();
    let allowed_context = remote_power_context_for(target_user.clone(), true, true);
    let now = now_unix_seconds().unwrap();
    let handoff = signed_remote_power_handoff(
        &source_key,
        "alice-source",
        "power.reboot",
        &uuid::Uuid::new_v4().to_string(),
        1,
        now,
    );
    let source_subject_id = handoff.subject_id.clone();
    target
        .set_remote_user_mapping("node-a", &handoff.subject_id, &target_user.id.to_string())
        .unwrap();
    validate_remote_power_handoff(&handoff, &peer, "node-b", now).unwrap();

    let mut wrong_target = handoff.clone();
    wrong_target.audience_node_id = "node-c".into();
    assert!(validate_remote_power_handoff(&wrong_target, &peer, "node-b", now).is_err());
    let mut altered_action = handoff.clone();
    altered_action.action = "power.shutdown".into();
    assert!(validate_remote_power_handoff(&altered_action, &peer, "node-b", now).is_err());
    let mut altered_confirmation = handoff.clone();
    altered_confirmation.confirmation = "SHUT DOWN NODE node-b".into();
    assert!(validate_remote_power_handoff(&altered_confirmation, &peer, "node-b", now).is_err());
    let mut altered_subject = handoff.clone();
    altered_subject.subject_id = uuid::Uuid::new_v4().to_string();
    assert!(validate_remote_power_handoff(&altered_subject, &peer, "node-b", now).is_err());

    let mut wrong_user = target_user.clone();
    wrong_user.id = uuid::Uuid::new_v4();
    let wrong_user_context = remote_power_context_for(wrong_user, true, true);
    assert!(
        target
            .authorize_remote_power_handoff(handoff.clone(), &wrong_user_context)
            .await
            .is_err(),
        "the source account must map to this exact target account UUID"
    );
    let denied_acl = remote_power_context_for(target_user.clone(), false, true);
    assert!(
        target
            .authorize_remote_power_handoff(handoff.clone(), &denied_acl)
            .await
            .is_err(),
        "the destination's own node ACL must deny the action"
    );
    let denied_host_acl = remote_power_context_for(target_user.clone(), true, false);
    assert!(
        target
            .authorize_remote_power_handoff(handoff.clone(), &denied_host_acl)
            .await
            .is_err(),
        "the destination host power ACL must also allow the action"
    );

    target
        .consume_authorized_remote_power_handoff(handoff.clone(), &allowed_context)
        .await
        .unwrap();
    assert!(
        target
            .consume_authorized_remote_power_handoff(handoff, &allowed_context)
            .await
            .is_err(),
        "a consumed nonce/request id must reject replay"
    );

    let changed_peer = NodePeer {
        identity_public_key: hex_encode(
            &SigningKey::from_bytes(&[123; 32])
                .verifying_key()
                .to_bytes(),
        ),
        ..peer
    };
    state
        .put(
            PEERS_NAMESPACE,
            "node-a",
            &serde_json::to_string(&changed_peer).unwrap(),
        )
        .unwrap();
    assert!(
        target
            .resolve_remote_user_mapping("node-a", &source_subject_id)
            .is_err()
    );
}

fn advertisement(
    signing_key: &SigningKey,
    node_id: &str,
    resource: &str,
    endpoint: &str,
    latency_millis: u32,
    expires_at_unix_seconds: u64,
) -> NodeEndpointAdvertisement {
    advertisement_with_sequence(
        signing_key,
        node_id,
        resource,
        endpoint,
        latency_millis,
        expires_at_unix_seconds,
        1,
    )
}

fn advertisement_with_sequence(
    signing_key: &SigningKey,
    node_id: &str,
    resource: &str,
    endpoint: &str,
    latency_millis: u32,
    expires_at_unix_seconds: u64,
    sequence: u64,
) -> NodeEndpointAdvertisement {
    advertisement_with_weight(
        signing_key,
        node_id,
        resource,
        endpoint,
        latency_millis,
        expires_at_unix_seconds,
        (sequence, DEFAULT_ENDPOINT_CAPACITY_WEIGHT),
    )
}

fn advertisement_with_weight(
    signing_key: &SigningKey,
    node_id: &str,
    resource: &str,
    endpoint: &str,
    latency_millis: u32,
    expires_at_unix_seconds: u64,
    sequence_and_capacity_weight: (u64, u16),
) -> NodeEndpointAdvertisement {
    let (sequence, capacity_weight) = sequence_and_capacity_weight;
    let mut advertisement = NodeEndpointAdvertisement {
        version: ENDPOINT_ADVERTISEMENT_VERSION,
        node_id: node_id.into(),
        resource: resource.into(),
        endpoint: endpoint.into(),
        latency_millis,
        capacity_weight,
        sequence,
        issued_at_unix_seconds: expires_at_unix_seconds
            .saturating_sub(MAX_ENDPOINT_LIFETIME_SECONDS),
        expires_at_unix_seconds,
        signature: String::new(),
    };
    advertisement.signature = hex_encode(
        &signing_key
            .sign(&advertisement_signing_bytes(&advertisement))
            .to_bytes(),
    );
    advertisement
}

fn enrollment_request(signing_key: &SigningKey, node_id: &str, now: u64) -> NodeEnrollmentRequest {
    let mut request = NodeEnrollmentRequest {
        version: ENROLLMENT_REQUEST_VERSION,
        node_id: node_id.into(),
        identity_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + 120,
        nonce: "1a".repeat(32),
        signature: String::new(),
    };
    request.signature = hex_encode(
        &signing_key
            .sign(&enrollment_request_signing_bytes(&request))
            .to_bytes(),
    );
    request
}

fn policy_snapshot(
    signing_key: &SigningKey,
    authority: &str,
    sequence: u64,
    now: u64,
    rules: Vec<AclRule>,
) -> NodePolicySnapshot {
    let mut snapshot = NodePolicySnapshot {
        version: POLICY_SNAPSHOT_VERSION,
        authority_node_id: authority.into(),
        sequence,
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + 120,
        authority_lease: None,
        rules,
        signature: String::new(),
    };
    snapshot.signature = hex_encode(
        &signing_key
            .sign(&policy_snapshot_signing_bytes(&snapshot).unwrap())
            .to_bytes(),
    );
    snapshot
}

#[test]
fn mode_rules_and_public_identity_format_are_strict() {
    assert!(
        NodesPlugin::validate_configuration(&NodeConfiguration {
            mode: NodeMode::Mesh,
            local_node_id: "home-a".into(),
            master_node_id: None,
        })
        .is_ok()
    );
    assert!(
        NodesPlugin::validate_configuration(&NodeConfiguration {
            mode: NodeMode::Mesh,
            local_node_id: "home-a".into(),
            master_node_id: Some("home-b".into()),
        })
        .is_err()
    );
    assert!(
        NodesPlugin::validate_configuration(&NodeConfiguration {
            mode: NodeMode::MasterSlave,
            local_node_id: "home-a".into(),
            master_node_id: None,
        })
        .is_err()
    );
    assert!(validate_public_key(&"a".repeat(64)).is_ok());
    assert!(validate_public_key("not-a-key").is_err());
    assert!(validate_transport_endpoint("https://node.example.test/").is_ok());
    assert!(validate_transport_endpoint("https://node.example.test/control").is_err());
    assert!(validate_transport_endpoint("https://node.example.test/?token=no").is_err());
}

#[test]
fn https_transport_revalidates_origin_and_constructs_only_allowlisted_routes() {
    let endpoint = url::Url::parse("https://node.example.test/").unwrap();
    assert_eq!(
        HttpsNodeTransport::operation_url(&endpoint, "publish_endpoint")
            .unwrap()
            .as_str(),
        "https://node.example.test/api/v1/plugins/nodes.core/operations/publish_endpoint"
    );
    assert_eq!(
        HttpsNodeTransport::operation_url(&endpoint, "list_endpoint_advertisements")
            .unwrap()
            .as_str(),
        "https://node.example.test/api/v1/plugins/nodes.core/operations/list_endpoint_advertisements"
    );
    assert_eq!(
        HttpsNodeTransport::remote_power_handoff_url(&endpoint)
            .unwrap()
            .as_str(),
        "https://node.example.test/api/v1/nodes/power/handoff"
    );

    for rejected in [
        "http://node.example.test/",
        "https://node.example.test/control",
        "https://node.example.test/?credential=leak",
        "https://user:pass@node.example.test/",
    ] {
        assert!(
            HttpsNodeTransport::operation_url(
                &url::Url::parse(rejected).unwrap(),
                "publish_endpoint"
            )
            .is_err()
        );
    }
    assert!(HttpsNodeTransport::operation_url(&endpoint, "unrelated_operation").is_err());
}

#[test]
fn https_transport_error_details_are_json_only_and_bounded() {
    assert_eq!(
        bounded_transport_error_detail(
            br#"{"error":"enrollment rejected","debug":"must not be exposed"}"#
        )
        .as_deref(),
        Some("enrollment rejected")
    );
    assert_eq!(
        bounded_transport_error_detail(br#"{"error":"first\nsecond"}"#).as_deref(),
        Some("firstsecond"),
        "control characters must not create multiline diagnostics"
    );
    assert_eq!(
        bounded_transport_error_detail(
            format!(
                "{{\"error\":\"{}\"}}",
                "x".repeat(MAX_TRANSPORT_ERROR_DETAIL_CHARS + 50)
            )
            .as_bytes()
        )
        .unwrap()
        .chars()
        .count(),
        MAX_TRANSPORT_ERROR_DETAIL_CHARS
    );
    assert!(
        bounded_transport_error_detail(&vec![b' '; MAX_TRANSPORT_ERROR_RESPONSE_BYTES + 1])
            .is_none()
    );
    assert!(bounded_transport_error_detail(b"not json").is_none());
    assert!(bounded_transport_error_detail(br#"{"error":42}"#).is_none());
}

#[test]
fn operation_resources_are_individual_node_resources() {
    let plugin = NodesPlugin::default();
    assert_eq!(
        plugin
            .operation_resource("primary_recovery_status", &serde_json::json!({}))
            .unwrap(),
        "plugin:nodes.core"
    );
    assert_eq!(
        plugin
            .operation_resource(
                "discover_endpoints",
                &serde_json::json!({"resource":"app:photos"}),
            )
            .unwrap(),
        "node-endpoint:app:photos"
    );
    assert!(
        plugin
            .operation_resource(
                "discover_endpoints",
                &serde_json::json!({"resource":"../unsafe"}),
            )
            .is_err()
    );
    assert_eq!(
        plugin
            .operation_resource("revoke_peer", &serde_json::json!({"node_id":"home-b"}))
            .unwrap(),
        "node:home-b"
    );
    assert_eq!(
        plugin
            .operation_resource(
                "remote_reboot",
                &serde_json::json!({
                    "node_id":"home-b",
                    "request_id":"c7b03278-02f9-4a92-9c13-56054e2a19f4",
                    "confirmation":"REBOOT NODE home-b"
                })
            )
            .unwrap(),
        "node:home-b"
    );
    assert!(
        plugin
            .operation_resource(
                "remote_reboot",
                &serde_json::json!({
                    "node_id":"home-b",
                    "request_id":"c7b03278-02f9-4a92-9c13-56054e2a19f4",
                    "confirmation":"REBOOT THIS HOST"
                })
            )
            .is_err()
    );
    assert!(
        plugin
            .operation_resource("revoke_peer", &serde_json::json!({"node_id":"../unsafe"}))
            .is_err()
    );
}

#[test]
fn endpoint_ingestion_operation_documents_the_current_signed_revision() {
    let plugin = NodesPlugin::default();
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "publish_endpoint")
        .unwrap();
    assert_eq!(
        operation.input_example["version"],
        ENDPOINT_ADVERTISEMENT_VERSION
    );
    assert_eq!(operation.input_example["sequence"], 1);
    assert!(operation.input_example["issued_at_unix_seconds"].is_number());
}

#[tokio::test]
async fn membership_and_revocation_are_persisted_in_state() {
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"home-a",
                "master_node_id":"home-a",
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"home-b",
                "identity_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "revoked":false,
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke("revoke_peer", serde_json::json!({"node_id":"home-b"}))
        .await
        .unwrap();
    let status = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(status["configuration"]["mode"], "master_slave");
    assert_eq!(status["peers"][0]["node_id"], "home-b");
    assert_eq!(status["peers"][0]["revoked"], true);
    assert_eq!(
        status["peers"][0]["identity_public_key"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        status["primary_recovery"]["crash_failover_available"],
        false
    );
    assert_eq!(
        status["primary_recovery"]["safe_next_actions"][0],
        "This node is the configured primary. Restore or re-enroll unavailable secondaries."
    );
}

#[tokio::test]
async fn cluster_anchor_provisioning_persists_revision_and_guards_primary_identity() {
    let secrets = Arc::new(TestSecrets::default());
    let plugin = NodesPlugin::with_secret_store(secrets);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"home-a",
                "master_node_id":"home-a",
            }),
        )
        .await
        .unwrap();

    let anchor = plugin
        .invoke(
            "provision_cluster_anchor",
            serde_json::json!({"cluster_id":"home-cluster"}),
        )
        .await
        .unwrap();
    assert_eq!(anchor["cluster_id"], "home-cluster");
    assert_eq!(anchor["primary_node_id"], "home-a");
    assert_eq!(anchor["membership_revision"], 1);
    assert_eq!(anchor["primary_public_key"].as_str().unwrap().len(), 64);
    assert_eq!(
        plugin
            .invoke(
                "provision_cluster_anchor",
                serde_json::json!({"cluster_id":"home-cluster"}),
            )
            .await
            .unwrap(),
        anchor,
        "same anchor provisioning is idempotent"
    );
    assert!(
        plugin
            .invoke(
                "provision_cluster_anchor",
                serde_json::json!({"cluster_id":"other-cluster"}),
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"master_slave",
                    "local_node_id":"replacement",
                    "master_node_id":"replacement",
                }),
            )
            .await
            .is_err()
    );

    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"home-b",
                "identity_public_key":hex_encode(
                    &SigningKey::from_bytes(&[145; 32]).verifying_key().to_bytes()
                ),
                "revoked":false,
            }),
        )
        .await
        .unwrap();
    let status = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(status["cluster_anchor"]["membership_revision"], 2);
    let revision: ConsulMembershipRevision = serde_json::from_str(
        &plugin
            .store()
            .unwrap()
            .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    revision
        .verify(
            "home-cluster",
            "home-a",
            status["cluster_anchor"]["primary_public_key"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        status["primary_recovery"]["crash_failover_available"],
        false
    );
    let unreachable_handover = plugin
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"home-b"}),
        )
        .await
        .unwrap();
    assert_eq!(unreachable_handover["committed"], false);
    assert_eq!(unreachable_handover["old_primary_still_active"], true);
    assert_eq!(
        plugin.cluster_anchor().unwrap().unwrap().primary_node_id,
        "home-a"
    );
    plugin
        .invoke("revoke_peer", serde_json::json!({"node_id":"home-b"}))
        .await
        .unwrap();
    let revoked_status = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(revoked_status["cluster_anchor"]["membership_revision"], 3);
    let revoked_revision: ConsulMembershipRevision = serde_json::from_str(
        &plugin
            .store()
            .unwrap()
            .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(revoked_revision.members.len(), 1);
    plugin
        .invoke("remove_peer", serde_json::json!({"node_id":"home-b"}))
        .await
        .unwrap();
    let removed_status = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(removed_status["cluster_anchor"]["membership_revision"], 4);
    assert_eq!(
        removed_status["primary_recovery"]["crash_failover_available"],
        false
    );

    let joining_key = SigningKey::from_bytes(&[146; 32]);
    let now = now_unix_seconds().unwrap();
    let mut enrollment = NodeEnrollmentRequest {
        version: ENROLLMENT_REQUEST_VERSION,
        node_id: "home-c".into(),
        identity_public_key: hex_encode(&joining_key.verifying_key().to_bytes()),
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + 60,
        nonce: "a1".repeat(32),
        signature: String::new(),
    };
    enrollment.signature = hex_encode(
        &joining_key
            .sign(&enrollment_request_signing_bytes(&enrollment))
            .to_bytes(),
    );
    let enrollment_nonce = enrollment.nonce.clone();
    plugin
        .invoke(
            "accept_enrollment",
            serde_json::to_value(enrollment).unwrap(),
        )
        .await
        .unwrap();
    let enrolled_status = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(enrolled_status["cluster_anchor"]["membership_revision"], 5);
    assert_eq!(enrolled_status["peers"][0]["node_id"], "home-c");
    let state = plugin.store().unwrap();
    let accepted_peer: NodePeer = serde_json::from_str(
        &state
            .get(PEERS_NAMESPACE, "home-c")
            .unwrap()
            .expect("accepted peer row is persisted"),
    )
    .unwrap();
    assert_eq!(accepted_peer.node_id, "home-c");
    assert_eq!(
        accepted_peer.identity_public_key,
        hex_encode(&joining_key.verifying_key().to_bytes())
    );
    assert!(!accepted_peer.revoked);

    let accepted_revision: ConsulMembershipRevision = serde_json::from_str(
        &state
            .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)
            .unwrap()
            .expect("signed membership revision is persisted"),
    )
    .unwrap();
    let primary_public_key = enrolled_status["cluster_anchor"]["primary_public_key"]
        .as_str()
        .unwrap();
    accepted_revision
        .verify("home-cluster", "home-a", primary_public_key)
        .unwrap();
    assert_eq!(accepted_revision.revision, 5);
    assert!(accepted_revision.members.iter().any(|member| {
        member.node_id == "home-c"
            && member.identity_public_key == hex_encode(&joining_key.verifying_key().to_bytes())
    }));
    let exported_revision = plugin
        .invoke("get_membership_revision", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(
        exported_revision,
        serde_json::to_value(&accepted_revision).unwrap()
    );
    let trust_result = plugin
        .invoke(
            "trust_primary_membership",
            serde_json::json!({
                "bootstrap_primary_public_key": primary_public_key,
                "revision": exported_revision,
            }),
        )
        .await
        .unwrap();
    assert_eq!(trust_result["trusted"], true);
    assert_eq!(trust_result["local_identity_verified"], true);
    assert_eq!(trust_result["revision"], 5);

    let accepted_anchor: NodeClusterAnchor = serde_json::from_str(
        &state
            .get(CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY)
            .unwrap()
            .expect("cluster high-water anchor is persisted"),
    )
    .unwrap();
    assert_eq!(
        accepted_anchor.membership_revision,
        accepted_revision.revision
    );
    assert_eq!(
        accepted_anchor.membership_digest,
        accepted_revision.membership_digest
    );
    let replay_key = hex_encode(&Sha256::digest(
        format!("node-enrollment\nhome-c\n{enrollment_nonce}").as_bytes(),
    ));
    assert!(
        state
            .get(ENROLLMENT_REQUEST_NONCES_NAMESPACE, &replay_key)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        enrolled_status["primary_recovery"]["crash_failover_available"],
        false
    );
}

#[tokio::test]
async fn isolated_primary_identity_rotation_is_cross_signed_and_recovers_staged_secret() {
    let secrets = Arc::new(TestSecrets::default());
    let plugin = NodesPlugin::with_secret_store(secrets.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"rotate-a",
                "master_node_id":"rotate-a",
            }),
        )
        .await
        .unwrap();
    let original_anchor = plugin
        .invoke(
            "provision_cluster_anchor",
            serde_json::json!({"cluster_id":"rotate-cluster"}),
        )
        .await
        .unwrap();
    let previous_key = original_anchor["primary_public_key"]
        .as_str()
        .unwrap()
        .to_owned();
    let old_secret = secrets
        .get(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY)
        .await
        .unwrap()
        .unwrap();
    let previous_revision: ConsulMembershipRevision = serde_json::from_str(
        &plugin
            .store()
            .unwrap()
            .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();

    let result = plugin
        .invoke("rotate_isolated_primary_identity", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(result["rotated"], true);
    assert_eq!(result["crash_failover_enabled"], false);
    assert_eq!(result["multi_member_rotation_supported"], false);
    let next_key = result["primary_public_key"].as_str().unwrap();
    assert_ne!(next_key, previous_key);
    let next_anchor: NodeClusterAnchor = serde_json::from_value(
        plugin
            .invoke("status", serde_json::json!({}))
            .await
            .unwrap()["cluster_anchor"]
            .clone(),
    )
    .unwrap();
    assert_eq!(next_anchor.primary_public_key, next_key);
    assert_eq!(
        next_anchor.membership_revision,
        previous_revision.revision + 1
    );

    let next_revision: ConsulMembershipRevision = serde_json::from_str(
        &plugin
            .store()
            .unwrap()
            .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    next_revision
        .verify_successor(&previous_revision, &previous_key)
        .unwrap();
    next_revision
        .verify(
            "rotate-cluster",
            "rotate-a",
            &next_anchor.primary_public_key,
        )
        .unwrap();
    let mut tampered = next_revision.clone();
    tampered
        .primary_key_transition
        .as_mut()
        .unwrap()
        .previous_membership_digest = "00".repeat(32);
    assert!(
        tampered
            .verify_successor(&previous_revision, &previous_key)
            .is_err()
    );

    // Model a process exit after the anchor/revision transaction but before replacing the
    // active SecretStore entry. The staged key is recognized only because its public key is
    // now the committed anchor, then promoted over the stale active key on next use.
    let active = secrets
        .get(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY)
        .await
        .unwrap()
        .unwrap();
    secrets
        .put(
            IDENTITY_SECRET_NAMESPACE,
            PENDING_IDENTITY_SECRET_KEY,
            &active,
        )
        .await
        .unwrap();
    secrets
        .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &old_secret)
        .await
        .unwrap();
    let recovered = plugin.identity_signing_key().await.unwrap();
    assert_eq!(hex_encode(&recovered.verifying_key().to_bytes()), next_key);
    assert!(
        secrets
            .get(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn isolated_primary_identity_rotation_refuses_active_peers_without_mutation() {
    let secrets = Arc::new(TestSecrets::default());
    let plugin = NodesPlugin::with_secret_store(secrets.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"rotate-a",
                "master_node_id":"rotate-a",
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "provision_cluster_anchor",
            serde_json::json!({"cluster_id":"rotate-cluster"}),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"rotate-b",
                "identity_public_key":hex_encode(
                    &SigningKey::from_bytes(&[195; 32]).verifying_key().to_bytes()
                ),
                "revoked":false,
            }),
        )
        .await
        .unwrap();
    let before_rotation = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap()["cluster_anchor"]
        .clone();
    assert!(
        plugin
            .invoke("rotate_isolated_primary_identity", serde_json::json!({}))
            .await
            .is_err()
    );
    let after = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap()["cluster_anchor"]
        .clone();
    assert_eq!(
        after["primary_public_key"],
        before_rotation["primary_public_key"]
    );
    assert_eq!(
        after["membership_revision"],
        before_rotation["membership_revision"]
    );
    assert!(
        secrets
            .get(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn anchored_peer_changes_commit_signed_membership_and_high_water_atomically() {
    let state = StateStore::open(":memory:").unwrap();
    let primary = SigningKey::from_bytes(&[141; 32]);
    let primary_public_key = hex_encode(&primary.verifying_key().to_bytes());
    let configuration = NodeConfiguration {
        mode: NodeMode::MasterSlave,
        local_node_id: "home-a".into(),
        master_node_id: Some("home-a".into()),
    };
    state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&configuration).unwrap(),
        )
        .unwrap();
    let initial_anchor = NodeClusterAnchor {
        version: 1,
        cluster_id: "home-cluster".into(),
        primary_node_id: "home-a".into(),
        primary_public_key: primary_public_key.clone(),
        membership_revision: 0,
        membership_digest: String::new(),
    };
    state
        .put(
            CLUSTER_ANCHOR_NAMESPACE,
            CLUSTER_ANCHOR_KEY,
            &serde_json::to_string(&initial_anchor).unwrap(),
        )
        .unwrap();

    let secondary = SigningKey::from_bytes(&[142; 32]);
    let peer = NodePeer {
        node_id: "home-b".into(),
        identity_public_key: hex_encode(&secondary.verifying_key().to_bytes()),
        revoked: false,
    };
    persist_peer_transition(&state, &peer, Some(&primary)).unwrap();
    let anchor: NodeClusterAnchor = serde_json::from_str(
        &state
            .get(CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(anchor.membership_revision, 1);
    let signed_revision: ConsulMembershipRevision = serde_json::from_str(
        &state
            .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    signed_revision
        .verify("home-cluster", "home-a", &primary_public_key)
        .unwrap();
    assert_eq!(signed_revision.revision, anchor.membership_revision);
    assert_eq!(signed_revision.members.len(), 2);

    let invalid_signer_peer = NodePeer {
        node_id: "home-c".into(),
        identity_public_key: hex_encode(
            &SigningKey::from_bytes(&[143; 32])
                .verifying_key()
                .to_bytes(),
        ),
        revoked: false,
    };
    let wrong_signer = SigningKey::from_bytes(&[144; 32]);
    assert!(persist_peer_transition(&state, &invalid_signer_peer, Some(&wrong_signer)).is_err());
    assert!(state.get(PEERS_NAMESPACE, "home-c").unwrap().is_none());
    assert_eq!(
        serde_json::from_str::<NodeClusterAnchor>(
            &state
                .get(CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY)
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .membership_revision,
        1
    );

    let revoked_peer = NodePeer {
        revoked: true,
        ..peer
    };
    persist_peer_transition(&state, &revoked_peer, Some(&primary)).unwrap();
    let final_anchor: NodeClusterAnchor = serde_json::from_str(
        &state
            .get(CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(final_anchor.membership_revision, 2);
    let final_revision: ConsulMembershipRevision = serde_json::from_str(
        &state
            .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    final_revision
        .verify("home-cluster", "home-a", &primary_public_key)
        .unwrap();
    assert_eq!(final_revision.revision, 2);
    assert_eq!(final_revision.members.len(), 1);
    assert_eq!(final_revision.members[0].node_id, "home-a");
}

#[tokio::test]
async fn primary_recovery_status_is_read_only_and_gives_mode_specific_guidance() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    let unconfigured = plugin
        .invoke("primary_recovery_status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(unconfigured["crash_failover_available"], false);
    assert_eq!(
        unconfigured["safe_next_actions"][0],
        "No node cluster is configured. Configure nodes.core first."
    );

    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"secondary",
                "master_node_id":"primary"
            }),
        )
        .await
        .unwrap();
    state
        .put(
            "nodes.primary-handover",
            "pending",
            r#"{"prepare":{},"local_ack":{},"commit":null}"#,
        )
        .unwrap();
    let prepared = plugin
        .invoke("primary_recovery_status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(prepared["graceful_handover_state"], "prepared");
    assert_eq!(prepared["configured_primary_id"], "primary");
    assert_eq!(prepared["crash_failover_available"], false);
    assert_eq!(
        prepared["safe_next_actions"][0],
        "The handover is prepared but uncommitted. Restore the old primary's durable state and finish or abort the handover there."
    );
    assert!(state.get("nodes.authority", "lease").unwrap().is_none());

    let mesh_state = StateStore::open(":memory:").unwrap();
    let mesh_plugin = NodesPlugin::default();
    mesh_plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: mesh_state,
        })
        .await
        .unwrap();
    mesh_plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"mesh",
                "local_node_id":"mesh-a",
                "master_node_id":null
            }),
        )
        .await
        .unwrap();
    let mesh = mesh_plugin
        .invoke("primary_recovery_status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(mesh["mode"], "mesh");
    assert_eq!(mesh["configured_primary_id"], serde_json::Value::Null);
    assert_eq!(
        mesh["safe_next_actions"][0],
        "Mesh mode has no primary. Restore or re-enroll individual members."
    );
    assert_eq!(mesh["crash_failover_available"], false);
}

#[tokio::test]
async fn primary_recovery_status_routes_committed_and_corrupt_handover_journals_safely() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"secondary",
                "master_node_id":"primary"
            }),
        )
        .await
        .unwrap();

    state
        .put(
            "nodes.primary-handover",
            "pending",
            r#"{"prepare":{},"local_ack":{},"commit":{"certificate":"signed"}}"#,
        )
        .unwrap();
    let committed = plugin
        .invoke("primary_recovery_status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(committed["graceful_handover_state"], "committed");
    assert_eq!(
        committed["safe_next_actions"][0],
        "A handover certificate is retained. Run repair_graceful_handover from a member holding it."
    );

    state
        .put("nodes.primary-handover", "pending", "not-json")
        .unwrap();
    let corrupt = plugin
        .invoke("primary_recovery_status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(corrupt["graceful_handover_state"], "corrupt");
    assert_eq!(corrupt["crash_failover_available"], false);
    assert_eq!(
        corrupt["safe_next_actions"][0],
        "The handover journal is corrupt. Restore a verified Nodes database backup; do not promote a secondary."
    );
}

#[tokio::test]
async fn remote_user_mappings_are_hidden_from_status_and_require_nodes_manage_query() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = node_plugin_with_identity(state.clone(), "node-b", [124; 32]);
    let source_key = SigningKey::from_bytes(&[125; 32]);
    let peer = NodePeer {
        node_id: "node-a".into(),
        identity_public_key: hex_encode(&source_key.verifying_key().to_bytes()),
        revoked: false,
    };
    state
        .put(
            PEERS_NAMESPACE,
            "node-a",
            &serde_json::to_string(&peer).unwrap(),
        )
        .unwrap();
    let source_subject_id = uuid::Uuid::new_v4();
    let target_user_id = uuid::Uuid::new_v4();
    plugin
        .set_remote_user_mapping(
            "node-a",
            &source_subject_id.to_string(),
            &target_user_id.to_string(),
        )
        .unwrap();

    let status = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert!(status.get("remote_user_mappings").is_none());

    let query = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "list_remote_user_mappings")
        .expect("mapping inventory must have a dedicated operation");
    assert!(matches!(query.kind, OperationKind::Query));
    assert_eq!(query.capability, "nodes.manage");
    assert_eq!(
        plugin
            .operation_resource("list_remote_user_mappings", &serde_json::json!({}))
            .unwrap(),
        "nodes"
    );
    assert!(
        plugin
            .operation_resource(
                "list_remote_user_mappings",
                &serde_json::json!({"include_secrets":true})
            )
            .is_err()
    );

    let mappings = plugin
        .invoke("list_remote_user_mappings", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(mappings.as_array().unwrap().len(), 1);
    assert_eq!(mappings[0]["issuer_node_id"], "node-a");
    assert_eq!(
        mappings[0]["source_subject_id"],
        source_subject_id.to_string()
    );
    assert_eq!(mappings[0]["target_user_id"], target_user_id.to_string());
}

#[tokio::test]
async fn enrollment_conflicts_cannot_rebind_or_reactivate_a_revoked_identity() {
    let now = now_unix_seconds().unwrap();
    let current_key = SigningKey::from_bytes(&[31; 32]);
    let replacement_key = SigningKey::from_bytes(&[32; 32]);
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"primary",
                "master_node_id":"primary",
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"secondary",
                "identity_public_key":hex_encode(&current_key.verifying_key().to_bytes()),
                "revoked":false,
            }),
        )
        .await
        .unwrap();

    let previous_identity_hint = advertisement(
        &current_key,
        "secondary",
        "app:jellyfin",
        "https://secondary.example.test/jellyfin",
        5,
        now + 60,
    );
    plugin
        .invoke(
            "publish_endpoint",
            serde_json::to_value(previous_identity_hint).unwrap(),
        )
        .await
        .unwrap();
    let old_observation_key = endpoint_observation_key(
        "secondary",
        &hex_encode(&current_key.verifying_key().to_bytes()),
        "app:jellyfin",
    );
    state
        .put(
            ENDPOINT_OBSERVATIONS_NAMESPACE,
            &old_observation_key,
            &serde_json::to_string(&EndpointLatencyObservation {
                probe_sequence: 1,
                measured_at_unix_seconds: now,
                latency_millis: 10,
                reachable: true,
            })
            .unwrap(),
        )
        .unwrap();
    state
        .put(
            TRANSPORT_CONFIG_NAMESPACE,
            "secondary",
            "{\"endpoint\":\"https://secondary.example.test/\"}",
        )
        .unwrap();
    state
        .put(
            ENDPOINT_CONFLICTS_NAMESPACE,
            &endpoint_conflict_key("secondary", "app:jellyfin"),
            "{}",
        )
        .unwrap();

    let rebound_request = enrollment_request(&replacement_key, "secondary", now);
    assert!(
        plugin
            .invoke(
                "accept_enrollment",
                serde_json::to_value(rebound_request).unwrap()
            )
            .await
            .is_err()
    );
    assert_eq!(
        plugin.peer("secondary").unwrap().identity_public_key,
        hex_encode(&current_key.verifying_key().to_bytes())
    );

    // Key rotation is an explicit remove/re-enroll flow. Removal resets the old endpoint
    // sequence so a freshly signed advertisement from the new key can start at sequence 1.
    plugin
        .invoke("remove_peer", serde_json::json!({"node_id":"secondary"}))
        .await
        .unwrap();
    assert!(
        plugin
            .endpoint_advertisements("secondary")
            .unwrap()
            .is_empty()
    );
    assert!(
        state
            .get(ENDPOINT_OBSERVATIONS_NAMESPACE, &old_observation_key)
            .unwrap()
            .is_none()
    );
    assert!(
        state
            .get(TRANSPORT_CONFIG_NAMESPACE, "secondary")
            .unwrap()
            .is_none()
    );
    assert!(
        state
            .get(
                ENDPOINT_CONFLICTS_NAMESPACE,
                &endpoint_conflict_key("secondary", "app:jellyfin")
            )
            .unwrap()
            .is_none()
    );
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"secondary",
                "identity_public_key":hex_encode(&replacement_key.verifying_key().to_bytes()),
                "revoked":false,
            }),
        )
        .await
        .unwrap();
    let replacement_advertisement = advertisement(
        &replacement_key,
        "secondary",
        "app:jellyfin",
        "https://secondary-new.example.test/jellyfin",
        1,
        now + 60,
    );
    plugin
        .invoke(
            "publish_endpoint",
            serde_json::to_value(replacement_advertisement).unwrap(),
        )
        .await
        .unwrap();
    let selected = plugin
        .invoke(
            "select_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    assert_eq!(
        selected["endpoint"],
        "https://secondary-new.example.test/jellyfin"
    );

    plugin
        .invoke("revoke_peer", serde_json::json!({"node_id":"secondary"}))
        .await
        .unwrap();
    let reactivation_request = enrollment_request(&replacement_key, "secondary", now);
    assert!(
        plugin
            .invoke(
                "accept_enrollment",
                serde_json::to_value(reactivation_request).unwrap(),
            )
            .await
            .is_err()
    );
    assert!(plugin.peer("secondary").unwrap().revoked);
}

#[tokio::test]
async fn only_valid_non_revoked_signed_endpoints_are_selected_by_latency() {
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let near_key = SigningKey::from_bytes(&[7; 32]);
    let far_key = SigningKey::from_bytes(&[8; 32]);
    let revoked_key = SigningKey::from_bytes(&[9; 32]);
    for (node_id, key, revoked) in [
        ("home-near", &near_key, false),
        ("home-far", &far_key, false),
        ("home-revoked", &revoked_key, true),
    ] {
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id": node_id,
                    "identity_public_key": hex_encode(&key.verifying_key().to_bytes()),
                    "revoked": revoked,
                }),
            )
            .await
            .unwrap();
    }
    let now = now_unix_seconds().unwrap();
    for (key, node_id, endpoint, latency) in [
        (&far_key, "home-far", "https://far.example.test", 30),
        (&near_key, "home-near", "https://near.example.test", 5),
    ] {
        plugin
            .invoke(
                "publish_endpoint",
                serde_json::to_value(advertisement(
                    key,
                    node_id,
                    "app:jellyfin",
                    endpoint,
                    latency,
                    now + 120,
                ))
                .unwrap(),
            )
            .await
            .unwrap();
    }
    let selected = plugin
        .invoke(
            "select_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    assert_eq!(selected["node_id"], "home-near");

    // Consumers report an observed connection failure rather than silently retrying a stale
    // endpoint forever. The next selection fails over to the remaining signed peer hint.
    let withdrawn = plugin
        .invoke(
            "report_endpoint_failure",
            serde_json::json!({"node_id":"home-near","resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    assert_eq!(withdrawn["withdrawn"], true);
    let failed_over = plugin
        .invoke(
            "select_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    assert_eq!(failed_over["node_id"], "home-far");
    assert_eq!(
        plugin
            .invoke(
                "report_endpoint_failure",
                serde_json::json!({"node_id":"home-near","resource":"app:jellyfin"}),
            )
            .await
            .unwrap()["withdrawn"],
        false
    );

    let revoked = advertisement(
        &revoked_key,
        "home-revoked",
        "app:jellyfin",
        "https://revoked.example.test",
        1,
        now + 120,
    );
    assert!(
        plugin
            .invoke("publish_endpoint", serde_json::to_value(revoked).unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn app_endpoint_affinity_is_sticky_per_trusted_client_network() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"mesh",
                "local_node_id":"entry-node",
                "master_node_id":null
            }),
        )
        .await
        .unwrap();

    let near_key = SigningKey::from_bytes(&[101; 32]);
    let remote_key = SigningKey::from_bytes(&[102; 32]);
    let now = now_unix_seconds().unwrap();
    for (node_id, key, endpoint) in [
        ("near-node", &near_key, "https://near-node.example.test/app"),
        (
            "remote-node",
            &remote_key,
            "https://remote-node.example.test/app",
        ),
    ] {
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id":node_id,
                    "identity_public_key":hex_encode(&key.verifying_key().to_bytes()),
                    "revoked":false
                }),
            )
            .await
            .unwrap();
        state
            .put(
                TRANSPORT_CONFIG_NAMESPACE,
                node_id,
                &serde_json::to_string(&NodeTransportConfiguration {
                    node_id: node_id.into(),
                    endpoint: format!("https://{node_id}.api.example.test/"),
                    credential_secret_key: format!("{node_id}-token"),
                })
                .unwrap(),
            )
            .unwrap();
        plugin
            .invoke(
                "publish_endpoint",
                serde_json::to_value(advertisement(
                    key,
                    node_id,
                    "app:jellyfin",
                    endpoint,
                    10,
                    now + MAX_ENDPOINT_LIFETIME_SECONDS,
                ))
                .unwrap(),
            )
            .await
            .unwrap();
    }

    let mut subject = homekhelper_auth::Subject::bootstrap_admin();
    subject.id = uuid::Uuid::from_u128(0xfeed);
    subject.username = "alice".into();
    let select = serde_json::json!({
        "resource":"app:jellyfin",
        "excluded_node_ids":[],
        "issue_handoff":false
    });
    let invoke_for_client = |source_ip: &'static str, subject: homekhelper_auth::Subject| {
        let mut values = BTreeMap::new();
        values.insert("source_ip".to_owned(), source_ip.to_owned());
        let context = InvocationContext::with_trusted_context(
            subject,
            Arc::new(HandoffAuthorizer { allowed: true }),
            TrustedPolicyContext::from_verified(values),
        );
        plugin.invoke_with_context("select_authorized_app_endpoint", select.clone(), context)
    };

    let first_client = invoke_for_client("192.0.2.10", subject.clone())
        .await
        .unwrap();
    let second_client = invoke_for_client("198.51.100.20", subject.clone())
        .await
        .unwrap();
    let second_client_again = invoke_for_client("198.51.100.20", subject.clone())
        .await
        .unwrap();
    let first_client_again = invoke_for_client("192.0.2.10", subject).await.unwrap();

    assert_ne!(first_client["node_id"], second_client["node_id"]);
    assert_eq!(second_client["node_id"], second_client_again["node_id"]);
    assert_eq!(first_client["node_id"], first_client_again["node_id"]);
}

#[tokio::test]
async fn on_demand_probe_uses_measured_latency_and_excludes_unreachable_nodes() {
    let secrets = Arc::new(TestSecrets::default());
    let transport = Arc::new(LatencyTransport::default());
    transport.0.lock().unwrap().extend([
        (
            "https://near.example.test/".into(),
            Duration::from_millis(5),
        ),
        (
            "https://far.example.test/".into(),
            Duration::from_millis(45),
        ),
    ]);
    let plugin = NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();

    let near_key = SigningKey::from_bytes(&[41; 32]);
    let far_key = SigningKey::from_bytes(&[42; 32]);
    let now = now_unix_seconds().unwrap();
    for (node_id, key, endpoint, advertised_latency, secret_key) in [
        (
            "home-near",
            &near_key,
            "https://near.example.test/",
            900,
            "near-token",
        ),
        (
            "home-far",
            &far_key,
            "https://far.example.test/",
            1,
            "far-token",
        ),
    ] {
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id": node_id,
                    "identity_public_key": hex_encode(&key.verifying_key().to_bytes()),
                    "revoked": false,
                }),
            )
            .await
            .unwrap();
        plugin
            .invoke(
                "publish_endpoint",
                serde_json::to_value(advertisement(
                    key,
                    node_id,
                    "app:jellyfin",
                    endpoint,
                    advertised_latency,
                    now + 120,
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        secrets
            .put(TRANSPORT_SECRET_NAMESPACE, secret_key, b"peer-token")
            .await
            .unwrap();
        plugin
            .invoke(
                "configure_transport",
                serde_json::json!({
                    "node_id": node_id,
                    "endpoint": endpoint,
                    "credential_secret_key": secret_key,
                }),
            )
            .await
            .unwrap();
    }
    let offline_key = SigningKey::from_bytes(&[43; 32]);
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id": "home-offline",
                "identity_public_key": hex_encode(&offline_key.verifying_key().to_bytes()),
                "revoked": false,
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "publish_endpoint",
            serde_json::to_value(advertisement(
                &offline_key,
                "home-offline",
                "app:jellyfin",
                "https://offline.example.test/",
                0,
                now + 120,
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "offline-token", b"peer-token")
        .await
        .unwrap();
    plugin
        .invoke(
            "configure_transport",
            serde_json::json!({
                "node_id":"home-offline",
                "endpoint":"https://offline.example.test/",
                "credential_secret_key":"offline-token",
            }),
        )
        .await
        .unwrap();

    let measured = plugin
        .invoke(
            "measure_endpoint_latencies",
            serde_json::json!({"resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    assert_eq!(measured["observations"].as_array().unwrap().len(), 3);
    assert_eq!(
        measured["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|observation| observation["node_id"] == "home-offline")
            .unwrap()["reachable"],
        false
    );
    let selected = plugin
        .invoke(
            "select_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    assert_eq!(selected["node_id"], "home-near");
    assert_eq!(selected["latency_source"], "measured");

    // A transiently unreachable peer must become eligible again as soon as a fresh probe
    // succeeds; selection must not wait for the negative observation's TTL to expire.
    transport.0.lock().unwrap().insert(
        "https://offline.example.test/".into(),
        Duration::from_millis(2),
    );
    let recovered_measurement = plugin
        .invoke(
            "measure_endpoint_latencies",
            serde_json::json!({"resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    let recovered_observation = recovered_measurement["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|observation| observation["node_id"] == "home-offline")
        .unwrap();
    assert_eq!(recovered_observation["reachable"], true);
    let recovered_selection = plugin
        .invoke(
            "select_endpoint",
            serde_json::json!({"resource":"app:jellyfin"}),
        )
        .await
        .unwrap();
    assert_eq!(recovered_selection["node_id"], "home-offline");
    assert_eq!(recovered_selection["latency_source"], "measured");
    assert_eq!(
        recovered_selection["selection_latency_millis"],
        recovered_observation["latency_millis"]
    );

    // Withdraw the failed endpoint before its short reachability suppression expires.
    plugin
        .invoke(
            "report_endpoint_failure",
            serde_json::json!({
                "node_id":"home-offline",
                "resource":"app:jellyfin",
            }),
        )
        .await
        .unwrap();

    // Once measurements age out, selection falls back to the signed advertised hint.
    // Base this on the clock after probing: setup can cross a whole-second boundary, so
    // adding the expiry interval to the earlier advertisement timestamp may leave the
    // observation fresh for one more second and make this assertion timing-dependent.
    let expired_at = now_unix_seconds().unwrap() + MAX_ENDPOINT_OBSERVATION_AGE_SECONDS + 1;
    let fallback = plugin
        .select_endpoint("app:jellyfin", expired_at)
        .unwrap()
        .unwrap();
    assert_eq!(fallback["node_id"], "home-far");
    assert_eq!(fallback["latency_source"], "advertised");
}

#[test]
fn endpoint_advertisements_reject_bad_signatures_and_unsafe_urls() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let peer = NodePeer {
        node_id: "home-b".into(),
        identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
        revoked: false,
    };
    let now = 1_900_000_000;
    let valid = advertisement(
        &key,
        "home-b",
        "app:jellyfin",
        "https://home-b.example.test",
        1,
        now + 60,
    );
    assert!(validate_advertisement(&valid, &peer, now).is_ok());
    let mut changed = valid.clone();
    changed.endpoint = "https://other.example.test".into();
    assert!(validate_advertisement(&changed, &peer, now).is_err());
    let mut changed_capacity = valid.clone();
    changed_capacity.capacity_weight = 2;
    assert!(validate_advertisement(&changed_capacity, &peer, now).is_err());
    let mut invalid_capacity = valid.clone();
    invalid_capacity.capacity_weight = MAX_ENDPOINT_CAPACITY_WEIGHT + 1;
    invalid_capacity.signature = hex_encode(
        &key.sign(&advertisement_signing_bytes(&invalid_capacity))
            .to_bytes(),
    );
    assert!(validate_advertisement(&invalid_capacity, &peer, now).is_err());
    let mut unsafe_url = valid;
    unsafe_url.endpoint = "http://home-b.example.test".into();
    unsafe_url.signature = "00".repeat(64);
    assert!(validate_advertisement(&unsafe_url, &peer, now).is_err());
}

#[tokio::test]
async fn endpoint_discovery_imports_only_fresh_signatures_from_known_peers() {
    let transport = Arc::new(RoutedTransport::default());
    let a_secrets = Arc::new(TestSecrets::default());
    let node_a = Arc::new(NodesPlugin::with_secret_store_and_transport(
        a_secrets.clone(),
        transport.clone(),
    ));
    let node_b = Arc::new(NodesPlugin::default());
    let a_state = StateStore::open(":memory:").unwrap();
    let b_state = StateStore::open(":memory:").unwrap();
    node_a
        .init(PluginContext {
            events: EventBus::default(),
            state: a_state.clone(),
        })
        .await
        .unwrap();
    node_b
        .init(PluginContext {
            events: EventBus::default(),
            state: b_state.clone(),
        })
        .await
        .unwrap();
    node_a
        .invoke(
            "configure",
            serde_json::json!({"mode":"mesh","local_node_id":"mesh-a","master_node_id":null}),
        )
        .await
        .unwrap();
    node_b
        .invoke(
            "configure",
            serde_json::json!({"mode":"mesh","local_node_id":"mesh-b","master_node_id":null}),
        )
        .await
        .unwrap();

    let b_key = SigningKey::from_bytes(&[7; 32]);
    let c_key = SigningKey::from_bytes(&[9; 32]);
    for (plugin, node_id, identity_key) in [
        (&*node_a, "mesh-b", &b_key),
        (&*node_a, "mesh-c", &c_key),
        (&*node_b, "mesh-c", &c_key),
    ] {
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id": node_id,
                    "identity_public_key": hex_encode(&identity_key.verifying_key().to_bytes()),
                    "revoked": false,
                }),
            )
            .await
            .unwrap();
    }

    let now = now_unix_seconds().unwrap();
    let fresh = advertisement(
        &c_key,
        "mesh-c",
        "app:photos",
        "https://mesh-c.test/photos",
        8,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    let forged = advertisement(
        &b_key,
        "mesh-c",
        "app:photos",
        "https://attacker.test/photos",
        1,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    let expired = advertisement(
        &c_key,
        "mesh-c",
        "app:photos",
        "https://expired.test/photos",
        1,
        now,
    );
    b_state
        .put(
            ENDPOINTS_NAMESPACE,
            "mesh-c",
            &serde_json::to_string(&vec![fresh, forged, expired]).unwrap(),
        )
        .unwrap();
    transport.add_target("https://mesh-b.test/", "a-to-b", node_b.clone());
    a_secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "mesh-b-token", b"a-to-b")
        .await
        .unwrap();
    node_a
        .invoke(
            "configure_transport",
            serde_json::json!({
                "node_id":"mesh-b",
                "endpoint":"https://mesh-b.test/",
                "credential_secret_key":"mesh-b-token",
            }),
        )
        .await
        .unwrap();

    let discovered = node_a
        .invoke(
            "discover_endpoints",
            serde_json::json!({"resource":"app:photos"}),
        )
        .await
        .unwrap();
    assert_eq!(discovered["complete"], true);
    assert_eq!(discovered["peers_queried"], 1);
    assert_eq!(discovered["advertisements_imported"], 1);
    let selected = node_a
        .invoke(
            "select_endpoint",
            serde_json::json!({"resource":"app:photos"}),
        )
        .await
        .unwrap();
    assert_eq!(selected["node_id"], "mesh-c");
    assert_eq!(selected["endpoint"], "https://mesh-c.test/photos");
    let listed = node_b
        .invoke(
            "list_endpoint_advertisements",
            serde_json::json!({"resource":"app:photos"}),
        )
        .await
        .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["endpoint"], "https://mesh-c.test/photos");
}

#[tokio::test]
async fn event_discovery_resources_are_trusted_bounded_and_keep_expired_refresh_hints() {
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({"mode":"mesh","local_node_id":"mesh-a","master_node_id":null}),
        )
        .await
        .unwrap();

    let peer_key = SigningKey::from_bytes(&[61; 32]);
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"mesh-b",
                "identity_public_key":hex_encode(&peer_key.verifying_key().to_bytes()),
                "revoked":false,
            }),
        )
        .await
        .unwrap();

    plugin
        .store()
        .unwrap()
        .put(
            TRANSPORT_CONFIG_NAMESPACE,
            "mesh-b",
            &serde_json::to_string(&NodeTransportConfiguration {
                node_id: "mesh-b".into(),
                endpoint: "https://mesh-b.api.test/".into(),
                credential_secret_key: "peer-token".into(),
            })
            .unwrap(),
        )
        .unwrap();

    let now = now_unix_seconds().unwrap();
    for index in 0..MAX_AUTOMATIC_ENDPOINT_DISCOVERY_RESOURCES + 2 {
        let resource = format!("app:service-{index:02}");
        plugin
            .upsert_endpoint_advertisement(advertisement(
                &peer_key,
                "mesh-b",
                &resource,
                &format!("https://mesh-b.test/service-{index}"),
                1,
                now + MAX_ENDPOINT_LIFETIME_SECONDS,
            ))
            .unwrap();
    }
    plugin
        .upsert_endpoint_advertisement(advertisement(
            &peer_key,
            "mesh-b",
            "app:000-expired",
            "https://mesh-b.test/expired",
            1,
            now.saturating_sub(1),
        ))
        .unwrap();

    let resources = plugin.known_endpoint_discovery_resources().unwrap();
    assert_eq!(resources.len(), MAX_AUTOMATIC_ENDPOINT_DISCOVERY_RESOURCES);
    assert_eq!(
        resources.first().map(String::as_str),
        Some("app:000-expired")
    );
    assert_eq!(resources.last().map(String::as_str), Some("app:service-06"));
    assert!(
        resources
            .iter()
            .any(|resource| resource == "app:000-expired")
    );

    let next_batch = plugin.known_endpoint_discovery_resources().unwrap();
    assert_eq!(next_batch.len(), MAX_AUTOMATIC_ENDPOINT_DISCOVERY_RESOURCES);
    let covered = resources
        .into_iter()
        .chain(next_batch)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        covered.len(),
        MAX_AUTOMATIC_ENDPOINT_DISCOVERY_RESOURCES + 3
    );
    assert!(covered.contains("app:service-09"));
}

#[test]
fn automatic_endpoint_discovery_backoff_and_refresh_are_bounded() {
    assert_eq!(
        NodesPlugin::endpoint_discovery_retry_delay(false, false, 600),
        None
    );
    assert_eq!(
        NodesPlugin::endpoint_discovery_retry_delay(true, true, 1),
        Some(Duration::from_secs(
            MAX_ENDPOINT_LIFETIME_SECONDS - ENDPOINT_DISCOVERY_REFRESH_MARGIN_SECONDS
        ))
    );
    assert_eq!(
        NodesPlugin::endpoint_discovery_retry_delay(true, false, 2),
        Some(Duration::from_secs(2))
    );
    assert_eq!(
        NodesPlugin::endpoint_discovery_retry_delay(true, false, u64::MAX),
        Some(Duration::from_secs(MAX_ENDPOINT_DISCOVERY_RETRY_SECONDS))
    );
}

#[tokio::test]
async fn automatic_discovery_shutdown_cancels_an_in_flight_transport_wait() {
    let (shutdown_sender, mut shutdown_receiver) = tokio::sync::oneshot::channel();
    let (started_sender, started_receiver) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(async move {
        NodesPlugin::endpoint_discovery_until_shutdown(&mut shutdown_receiver, async move {
            started_sender.send(()).expect("test observes worker start");
            std::future::pending::<()>().await;
        })
        .await
    });
    started_receiver
        .await
        .expect("discovery work started before shutdown");
    shutdown_sender
        .send(())
        .expect("shutdown receiver is still active");
    assert_eq!(worker.await.unwrap(), None);
}

#[tokio::test]
async fn automatic_endpoint_discovery_reconciles_on_restart_and_retries_with_backoff() {
    let now = now_unix_seconds().unwrap();
    let peer_key = SigningKey::from_bytes(&[62; 32]);
    let secrets = Arc::new(TestSecrets::default());
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "peer-token", b"peer-secret")
        .await
        .unwrap();
    let transport = Arc::new(RecordedTransport::default());
    let plugin = NodesPlugin::with_secret_store_and_transport(secrets, transport.clone());
    let events = EventBus::default();
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: events.clone(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"mesh",
                "local_node_id":"mesh-a",
                "master_node_id":null
            }),
        )
        .await
        .unwrap();
    let peer = NodePeer {
        node_id: "mesh-b".into(),
        identity_public_key: hex_encode(&peer_key.verifying_key().to_bytes()),
        revoked: false,
    };
    state
        .put(
            PEERS_NAMESPACE,
            &peer.node_id,
            &serde_json::to_string(&peer).unwrap(),
        )
        .unwrap();
    state
        .put(
            ENDPOINTS_NAMESPACE,
            &peer.node_id,
            &serde_json::to_string(&vec![advertisement(
                &peer_key,
                "mesh-b",
                "app:photos",
                "https://photos.mesh-b.test/",
                1,
                now + MAX_ENDPOINT_LIFETIME_SECONDS,
            )])
            .unwrap(),
        )
        .unwrap();
    state
        .put(
            TRANSPORT_CONFIG_NAMESPACE,
            &peer.node_id,
            &serde_json::to_string(&NodeTransportConfiguration {
                node_id: peer.node_id.clone(),
                endpoint: "https://mesh-b.api.test/".into(),
                credential_secret_key: "peer-token".into(),
            })
            .unwrap(),
        )
        .unwrap();

    plugin.start().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if !transport.0.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a restarted node should reconcile its persisted resource hints");
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let calls = transport.0.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].2, "list_endpoint_advertisements");
        assert_eq!(calls[0].3, serde_json::json!({"resource":"app:photos"}));
    }
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            if transport.0.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("failed discovery should retry after its bounded backoff");
    plugin.publish_nodes_changed();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if transport.0.lock().unwrap().len() >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a membership event should wake discovery without waiting for the retry timer");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(transport.0.lock().unwrap().len(), 3);
    plugin.stop().await.unwrap();
    assert!(plugin.start().await.is_ok());
    plugin.stop().await.unwrap();
}

#[tokio::test]
async fn new_signed_endpoint_is_relayed_across_enrolled_mesh_peers_once() {
    let transport = Arc::new(RoutedTransport::default());
    let secrets_a = Arc::new(TestSecrets::default());
    let secrets_b = Arc::new(TestSecrets::default());
    let secrets_c = Arc::new(TestSecrets::default());
    let key_a = SigningKey::from_bytes(&[104; 32]);
    let key_b = SigningKey::from_bytes(&[105; 32]);
    let key_c = SigningKey::from_bytes(&[106; 32]);
    for (secrets, key) in [
        (&secrets_a, &key_a),
        (&secrets_b, &key_b),
        (&secrets_c, &key_c),
    ] {
        secrets
            .put(
                IDENTITY_SECRET_NAMESPACE,
                IDENTITY_SECRET_KEY,
                &key.to_bytes(),
            )
            .await
            .unwrap();
    }
    let node_a = Arc::new(NodesPlugin::with_secret_store_and_transport(
        secrets_a.clone(),
        transport.clone(),
    ));
    let node_b = Arc::new(NodesPlugin::with_secret_store_and_transport(
        secrets_b.clone(),
        transport.clone(),
    ));
    let node_c = Arc::new(NodesPlugin::with_secret_store_and_transport(
        secrets_c.clone(),
        transport.clone(),
    ));
    for (plugin, node_id) in [
        (&*node_a, "mesh-a"),
        (&*node_b, "mesh-b"),
        (&*node_c, "mesh-c"),
    ] {
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"mesh",
                    "local_node_id":node_id,
                    "master_node_id":null
                }),
            )
            .await
            .unwrap();
    }

    for (plugin, node_id, identity_key) in [
        (&*node_a, "mesh-b", &key_b),
        (&*node_b, "mesh-a", &key_a),
        (&*node_b, "mesh-c", &key_c),
        (&*node_c, "mesh-a", &key_a),
        (&*node_c, "mesh-b", &key_b),
    ] {
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id":node_id,
                    "identity_public_key":hex_encode(&identity_key.verifying_key().to_bytes()),
                    "revoked":false
                }),
            )
            .await
            .unwrap();
    }

    let endpoint_a = "https://mesh-a.api.test/";
    let endpoint_b = "https://mesh-b.api.test/";
    let endpoint_c = "https://mesh-c.api.test/";
    transport.add_target(endpoint_a, "token-a", node_a.clone());
    transport.add_target(endpoint_b, "token-b", node_b.clone());
    transport.add_target(endpoint_c, "token-c", node_c.clone());
    for (secrets, key, token) in [
        (&secrets_a, "mesh-b-token", b"token-b".as_slice()),
        (&secrets_b, "mesh-c-token", b"token-c".as_slice()),
        (&secrets_c, "mesh-b-token", b"token-b".as_slice()),
    ] {
        secrets
            .put(TRANSPORT_SECRET_NAMESPACE, key, token)
            .await
            .unwrap();
    }
    for (plugin, node_id, endpoint, secret_key) in [
        (&*node_a, "mesh-b", endpoint_b, "mesh-b-token"),
        (&*node_b, "mesh-c", endpoint_c, "mesh-c-token"),
        (&*node_c, "mesh-b", endpoint_b, "mesh-b-token"),
    ] {
        plugin
            .invoke(
                "configure_transport",
                serde_json::json!({
                    "node_id":node_id,
                    "endpoint":endpoint,
                    "credential_secret_key":secret_key
                }),
            )
            .await
            .unwrap();
    }

    let publication = node_a
        .invoke(
            "publish_endpoint_to_peer",
            serde_json::json!({
                "node_id":"mesh-b",
                "resource":"app:photos",
                "endpoint":"https://photos.mesh-a.test/",
                "latency_millis":8
            }),
        )
        .await
        .unwrap();
    assert_eq!(publication["propagation"]["attempted"], 1);
    assert_eq!(publication["propagation"]["delivered"], 1);

    let advertisement = node_a
        .endpoint_advertisements("mesh-a")
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(
        node_b.endpoint_advertisements("mesh-a").unwrap(),
        vec![advertisement.clone()]
    );
    assert_eq!(
        node_c.endpoint_advertisements("mesh-a").unwrap(),
        vec![advertisement.clone()]
    );

    let duplicate = node_b
        .invoke(
            "publish_endpoint",
            serde_json::to_value(advertisement).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate["propagation"]["duplicate"], true);
    assert_eq!(duplicate["propagation"]["attempted"], 0);
}

#[tokio::test]
async fn endpoint_discovery_keeps_processing_healthy_peers_after_a_revision_conflict() {
    let transport = Arc::new(RoutedTransport::default());
    let secrets = Arc::new(TestSecrets::default());
    let node_a = Arc::new(NodesPlugin::with_secret_store_and_transport(
        secrets.clone(),
        transport.clone(),
    ));
    let node_b = Arc::new(NodesPlugin::default());
    let node_c = Arc::new(NodesPlugin::default());
    let a_state = StateStore::open(":memory:").unwrap();
    let b_state = StateStore::open(":memory:").unwrap();
    let c_state = StateStore::open(":memory:").unwrap();
    for (plugin, state, local_node_id) in [
        (&*node_a, a_state.clone(), "mesh-a"),
        (&*node_b, b_state.clone(), "mesh-b"),
        (&*node_c, c_state.clone(), "mesh-c"),
    ] {
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"mesh",
                    "local_node_id":local_node_id,
                    "master_node_id":null
                }),
            )
            .await
            .unwrap();
    }

    let b_key = SigningKey::from_bytes(&[61; 32]);
    let c_key = SigningKey::from_bytes(&[62; 32]);
    let d_key = SigningKey::from_bytes(&[63; 32]);
    for (plugin, node_id, key) in [
        (&*node_a, "mesh-b", &b_key),
        (&*node_a, "mesh-c", &c_key),
        (&*node_a, "mesh-d", &d_key),
        (&*node_b, "mesh-c", &c_key),
        (&*node_c, "mesh-d", &d_key),
    ] {
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id":node_id,
                    "identity_public_key":hex_encode(&key.verifying_key().to_bytes()),
                    "revoked":false,
                }),
            )
            .await
            .unwrap();
    }

    let now = now_unix_seconds().unwrap();
    let current_c = advertisement_with_sequence(
        &c_key,
        "mesh-c",
        "app:photos",
        "https://mesh-c.test/photos-v2",
        5,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    node_a
        .upsert_endpoint_advertisement(current_c.clone())
        .unwrap();
    let stale_c = advertisement_with_sequence(
        &c_key,
        "mesh-c",
        "app:photos",
        "https://mesh-c.test/photos-v1",
        1,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        1,
    );
    node_b.upsert_endpoint_advertisement(stale_c).unwrap();
    let fresh_d = advertisement_with_sequence(
        &d_key,
        "mesh-d",
        "app:photos",
        "https://mesh-d.test/photos",
        12,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        1,
    );
    node_c
        .upsert_endpoint_advertisement(fresh_d.clone())
        .unwrap();

    for (peer_id, endpoint, token, target) in [
        ("mesh-b", "https://mesh-b.test/", "a-to-b", node_b.clone()),
        ("mesh-c", "https://mesh-c.test/", "a-to-c", node_c.clone()),
    ] {
        transport.add_target(endpoint, token, target);
        secrets
            .put(
                TRANSPORT_SECRET_NAMESPACE,
                &format!("{peer_id}-token"),
                token.as_bytes(),
            )
            .await
            .unwrap();
        node_a
            .invoke(
                "configure_transport",
                serde_json::json!({
                    "node_id":peer_id,
                    "endpoint":endpoint,
                    "credential_secret_key":format!("{peer_id}-token"),
                }),
            )
            .await
            .unwrap();
    }

    let result = node_a
        .invoke(
            "discover_endpoints",
            serde_json::json!({"resource":"app:photos"}),
        )
        .await
        .unwrap();
    assert_eq!(result["complete"], false);
    assert_eq!(result["peers_queried"], 2);
    assert_eq!(result["advertisements_imported"], 1);
    let peer_results = result["results"].as_array().unwrap();
    let b_result = peer_results
        .iter()
        .find(|entry| entry["node_id"] == "mesh-b")
        .unwrap();
    let c_result = peer_results
        .iter()
        .find(|entry| entry["node_id"] == "mesh-c")
        .unwrap();
    assert_eq!(b_result["success"], false);
    assert_eq!(c_result["success"], true);
    assert_eq!(
        node_a.endpoint_advertisements("mesh-c").unwrap(),
        vec![current_c]
    );
    assert_eq!(
        node_a.endpoint_advertisements("mesh-d").unwrap(),
        vec![fresh_d]
    );
}

#[tokio::test]
async fn endpoint_inventory_is_bounded_but_existing_resources_can_be_refreshed() {
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let now = now_unix_seconds().unwrap();
    for index in 0..MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE {
        plugin
            .upsert_endpoint_advertisement(NodeEndpointAdvertisement {
                version: ENDPOINT_ADVERTISEMENT_VERSION,
                node_id: "peer".into(),
                resource: format!("app:service-{index}"),
                endpoint: format!("https://peer.test/service-{index}"),
                latency_millis: 1,
                capacity_weight: DEFAULT_ENDPOINT_CAPACITY_WEIGHT,
                sequence: 1,
                issued_at_unix_seconds: now,
                expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
                signature: String::new(),
            })
            .unwrap();
    }
    let overflow = NodeEndpointAdvertisement {
        version: ENDPOINT_ADVERTISEMENT_VERSION,
        node_id: "peer".into(),
        resource: "app:overflow".into(),
        endpoint: "https://peer.test/overflow".into(),
        latency_millis: 1,
        capacity_weight: DEFAULT_ENDPOINT_CAPACITY_WEIGHT,
        sequence: 1,
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
        signature: String::new(),
    };
    assert!(plugin.upsert_endpoint_advertisement(overflow).is_err());

    let refreshed = NodeEndpointAdvertisement {
        version: ENDPOINT_ADVERTISEMENT_VERSION,
        node_id: "peer".into(),
        resource: "app:service-0".into(),
        endpoint: "https://peer.test/refreshed".into(),
        latency_millis: 1,
        capacity_weight: DEFAULT_ENDPOINT_CAPACITY_WEIGHT,
        sequence: 2,
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
        signature: String::new(),
    };
    plugin.upsert_endpoint_advertisement(refreshed).unwrap();
    assert_eq!(plugin.endpoint_advertisements("peer").unwrap().len(), 256);
}

#[tokio::test]
async fn endpoint_inventory_reclaims_expired_slots_for_new_resources() {
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    for index in 0..MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE {
        plugin
            .upsert_endpoint_advertisement(NodeEndpointAdvertisement {
                version: ENDPOINT_ADVERTISEMENT_VERSION,
                node_id: "peer".into(),
                resource: format!("app:expired-{index}"),
                endpoint: format!("https://peer.test/expired-{index}"),
                latency_millis: 1,
                capacity_weight: DEFAULT_ENDPOINT_CAPACITY_WEIGHT,
                sequence: 1,
                issued_at_unix_seconds: 0,
                expires_at_unix_seconds: 0,
                signature: String::new(),
            })
            .unwrap();
    }

    let now = now_unix_seconds().unwrap();
    let fresh = NodeEndpointAdvertisement {
        version: ENDPOINT_ADVERTISEMENT_VERSION,
        node_id: "peer".into(),
        resource: "app:new-service".into(),
        endpoint: "https://peer.test/new-service".into(),
        latency_millis: 1,
        capacity_weight: DEFAULT_ENDPOINT_CAPACITY_WEIGHT,
        sequence: 1,
        issued_at_unix_seconds: now,
        expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
        signature: String::new(),
    };
    plugin.upsert_endpoint_advertisement(fresh.clone()).unwrap();

    assert_eq!(plugin.endpoint_advertisements("peer").unwrap(), vec![fresh]);
}

#[tokio::test]
async fn endpoint_revisions_reject_replays_and_conflicting_content() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let signing_key = SigningKey::from_bytes(&[31; 32]);
    let now = now_unix_seconds().unwrap();
    let newest = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://node-new.test/photos",
        10,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    plugin
        .upsert_endpoint_advertisement(newest.clone())
        .unwrap();

    let delayed = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://node-old.test/photos",
        5,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        1,
    );
    assert!(plugin.upsert_endpoint_advertisement(delayed).is_err());

    let equivocation = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://node-conflict.test/photos",
        10,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    assert!(plugin.upsert_endpoint_advertisement(equivocation).is_err());
    // Equivocation removes the contested route and quarantines the whole revision. Neither
    // original nor conflicting signed bytes may restore it; only a newer sequence can.
    assert!(plugin.endpoint_advertisements("peer").unwrap().is_empty());
    assert!(
        plugin
            .upsert_endpoint_advertisement(newest.clone())
            .is_err()
    );
    assert!(plugin.endpoint_advertisements("peer").unwrap().is_empty());
    let conflict_key = endpoint_conflict_key("peer", "app:photos");
    let mut conflict: EndpointConflict = serde_json::from_str(
        &state
            .get(ENDPOINT_CONFLICTS_NAMESPACE, &conflict_key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    // Even after the contested lease expires, the old sequence remains poisoned until a
    // strictly newer signed revision arrives. An old publisher must not be able to refresh
    // that lease and implicitly resurrect one side of an equivocation.
    conflict.expires_at_unix_seconds = now.saturating_sub(1);
    state
        .put(
            ENDPOINT_CONFLICTS_NAMESPACE,
            &conflict_key,
            &serde_json::to_string(&conflict).unwrap(),
        )
        .unwrap();
    let refreshed_old_revision = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://node-refreshed-old.test/photos",
        10,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    assert!(
        plugin
            .upsert_endpoint_advertisement(refreshed_old_revision)
            .is_err()
    );
    assert!(plugin.endpoint_advertisements("peer").unwrap().is_empty());
    let restored = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://node-newer.test/photos",
        11,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        3,
    );
    plugin
        .upsert_endpoint_advertisement(restored.clone())
        .unwrap();
    let stored = plugin.endpoint_advertisements("peer").unwrap();
    assert_eq!(stored, vec![restored]);

    let mut legacy_downgrade = stored[0].clone();
    legacy_downgrade.version = 1;
    legacy_downgrade.sequence = 0;
    legacy_downgrade.issued_at_unix_seconds = 0;
    legacy_downgrade.endpoint = "https://legacy-rollback.test/photos".into();
    legacy_downgrade.signature = hex_encode(
        &signing_key
            .sign(&advertisement_signing_bytes(&legacy_downgrade))
            .to_bytes(),
    );
    assert!(
        plugin
            .upsert_endpoint_advertisement(legacy_downgrade)
            .is_err()
    );
}

#[tokio::test]
async fn full_conflict_quarantine_fails_closed_without_restoring_contested_route() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let signing_key = SigningKey::from_bytes(&[125; 32]);
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"peer",
                "identity_public_key":hex_encode(&signing_key.verifying_key().to_bytes()),
                "revoked":false,
            }),
        )
        .await
        .unwrap();
    let now = now_unix_seconds().unwrap();
    let active = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://peer.test/photos-v1",
        1,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        1,
    );
    plugin.upsert_endpoint_advertisement(active).unwrap();

    state
        .transaction(|transaction| {
            for index in 0..MAX_ENDPOINT_CONFLICTS {
                let marker = EndpointConflict {
                    resource: format!("app:filler-{index}"),
                    sequence: 1,
                    expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
                };
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                    (
                        ENDPOINT_CONFLICTS_NAMESPACE,
                        format!("capacity-filler-{index}"),
                        serde_json::to_string(&marker)?,
                    ),
                )?;
            }
            Ok(())
        })
        .unwrap();

    let first = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://peer.test/photos-v2-a",
        2,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    let second = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://peer.test/photos-v2-b",
        2,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    assert!(
        plugin
            .upsert_endpoint_advertisements(vec![first, second])
            .is_err()
    );
    assert!(plugin.endpoint_advertisements("peer").unwrap().is_empty());
    assert!(
        plugin
            .endpoint_candidates("app:photos", now)
            .unwrap()
            .is_empty()
    );
    assert!(
        plugin
            .valid_endpoint_advertisements("app:photos", now)
            .unwrap()
            .is_empty()
    );
    assert!(plugin.endpoint_routes_globally_quarantined(now).unwrap());

    let mut global: GlobalEndpointQuarantine = serde_json::from_str(
        &state
            .get(ENDPOINT_QUARANTINE_CONTROL_NAMESPACE, "active")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    global.expires_at_unix_seconds = now.saturating_sub(1);
    state
        .put(
            ENDPOINT_QUARANTINE_CONTROL_NAMESPACE,
            "active",
            &serde_json::to_string(&global).unwrap(),
        )
        .unwrap();
    let recovered = advertisement_with_sequence(
        &signing_key,
        "peer",
        "app:photos",
        "https://peer.test/photos-v3",
        3,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        3,
    );
    plugin
        .upsert_endpoint_advertisement(recovered.clone())
        .unwrap();
    assert_eq!(
        plugin.endpoint_candidates("app:photos", now).unwrap()[0]["endpoint"],
        recovered.endpoint
    );
}

#[tokio::test]
async fn conflicting_revisions_inside_one_discovery_batch_are_quarantined() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let signing_key = SigningKey::from_bytes(&[103; 32]);
    let peer = NodePeer {
        node_id: "mesh-peer".into(),
        identity_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        revoked: false,
    };
    plugin
        .invoke("upsert_peer", serde_json::to_value(&peer).unwrap())
        .await
        .unwrap();
    let now = now_unix_seconds().unwrap();
    plugin
        .upsert_endpoint_advertisement(advertisement_with_sequence(
            &signing_key,
            "mesh-peer",
            "app:photos",
            "https://mesh-peer.test/photos-v1",
            5,
            now + MAX_ENDPOINT_LIFETIME_SECONDS,
            1,
        ))
        .unwrap();

    let first = advertisement_with_sequence(
        &signing_key,
        "mesh-peer",
        "app:photos",
        "https://mesh-peer.test/photos-v2-a",
        5,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    let second = advertisement_with_sequence(
        &signing_key,
        "mesh-peer",
        "app:photos",
        "https://mesh-peer.test/photos-v2-b",
        5,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    assert!(
        plugin
            .upsert_endpoint_advertisements(vec![first, second])
            .is_err()
    );

    assert!(
        plugin
            .endpoint_advertisements("mesh-peer")
            .unwrap()
            .is_empty()
    );
    let conflict: EndpointConflict = serde_json::from_str(
        &state
            .get(
                ENDPOINT_CONFLICTS_NAMESPACE,
                &endpoint_conflict_key("mesh-peer", "app:photos"),
            )
            .unwrap()
            .expect("equivocation must leave a quarantine marker"),
    )
    .unwrap();
    assert_eq!(conflict.sequence, 2);
    assert!(
        plugin
            .endpoint_candidates("app:photos", now)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn conflicting_revision_batch_order_converges_to_the_same_quarantine() {
    let signing_key = SigningKey::from_bytes(&[107; 32]);
    let now = now_unix_seconds().unwrap();
    let first = advertisement_with_sequence(
        &signing_key,
        "mesh-peer",
        "app:photos",
        "https://mesh-peer.test/photos-a",
        5,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        8,
    );
    let second = advertisement_with_sequence(
        &signing_key,
        "mesh-peer",
        "app:photos",
        "https://mesh-peer.test/photos-b",
        5,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        8,
    );
    let mut markers = Vec::new();
    for batch in [
        vec![first.clone(), second.clone()],
        vec![second.clone(), first.clone()],
    ] {
        let state = StateStore::open(":memory:").unwrap();
        let plugin = NodesPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id":"mesh-peer",
                    "identity_public_key":hex_encode(&signing_key.verifying_key().to_bytes()),
                    "revoked":false,
                }),
            )
            .await
            .unwrap();
        assert!(plugin.upsert_endpoint_advertisements(batch).is_err());
        assert!(
            plugin
                .endpoint_advertisements("mesh-peer")
                .unwrap()
                .is_empty()
        );
        assert!(
            plugin
                .endpoint_candidates("app:photos", now)
                .unwrap()
                .is_empty()
        );
        markers.push(
            state
                .get(
                    ENDPOINT_CONFLICTS_NAMESPACE,
                    &endpoint_conflict_key("mesh-peer", "app:photos"),
                )
                .unwrap()
                .expect("both arrival orders must persist a quarantine marker"),
        );
    }
    assert_eq!(markers[0], markers[1]);
}

#[tokio::test]
async fn newer_existing_quarantine_watermark_survives_lower_conflict_batch() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let signing_key = SigningKey::from_bytes(&[109; 32]);
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"mesh-peer",
                "identity_public_key":hex_encode(&signing_key.verifying_key().to_bytes()),
                "revoked":false,
            }),
        )
        .await
        .unwrap();
    let now = now_unix_seconds().unwrap();
    let marker_key = endpoint_conflict_key("mesh-peer", "app:photos");
    state
        .put(
            ENDPOINT_CONFLICTS_NAMESPACE,
            &marker_key,
            &serde_json::to_string(&EndpointConflict {
                resource: "app:photos".into(),
                sequence: 9,
                expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
            })
            .unwrap(),
        )
        .unwrap();

    let conflicting_batch = vec![
        advertisement_with_sequence(
            &signing_key,
            "mesh-peer",
            "app:photos",
            "https://mesh-peer.test/photos-a",
            8,
            now + MAX_ENDPOINT_LIFETIME_SECONDS,
            8,
        ),
        advertisement_with_sequence(
            &signing_key,
            "mesh-peer",
            "app:photos",
            "https://mesh-peer.test/photos-b",
            8,
            now + MAX_ENDPOINT_LIFETIME_SECONDS,
            8,
        ),
    ];
    assert!(
        plugin
            .upsert_endpoint_advertisements(conflicting_batch)
            .is_err()
    );
    let marker: EndpointConflict = serde_json::from_str(
        &state
            .get(ENDPOINT_CONFLICTS_NAMESPACE, &marker_key)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(marker.sequence, 9);
    assert!(
        plugin
            .endpoint_advertisements("mesh-peer")
            .unwrap()
            .is_empty()
    );

    let same_revision = advertisement_with_sequence(
        &signing_key,
        "mesh-peer",
        "app:photos",
        "https://mesh-peer.test/photos-replayed",
        9,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        9,
    );
    assert!(plugin.upsert_endpoint_advertisement(same_revision).is_err());
    assert!(
        plugin
            .endpoint_advertisements("mesh-peer")
            .unwrap()
            .is_empty()
    );

    let recovery = advertisement_with_sequence(
        &signing_key,
        "mesh-peer",
        "app:photos",
        "https://mesh-peer.test/photos-recovered",
        10,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        10,
    );
    plugin
        .upsert_endpoint_advertisement(recovery.clone())
        .unwrap();
    assert_eq!(
        plugin.endpoint_advertisements("mesh-peer").unwrap(),
        vec![recovery]
    );
}

#[tokio::test]
async fn corrupt_conflict_marker_fails_closed_without_being_deleted() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let signing_key = SigningKey::from_bytes(&[108; 32]);
    let peer = NodePeer {
        node_id: "mesh-peer".into(),
        identity_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        revoked: false,
    };
    plugin
        .invoke("upsert_peer", serde_json::to_value(&peer).unwrap())
        .await
        .unwrap();
    let now = now_unix_seconds().unwrap();
    plugin
        .upsert_endpoint_advertisement(advertisement_with_sequence(
            &signing_key,
            "mesh-peer",
            "app:photos",
            "https://mesh-peer.test/photos",
            5,
            now + MAX_ENDPOINT_LIFETIME_SECONDS,
            8,
        ))
        .unwrap();
    let marker_key = endpoint_conflict_key("mesh-peer", "app:photos");
    state
        .put(ENDPOINT_CONFLICTS_NAMESPACE, &marker_key, "not-json")
        .unwrap();

    assert!(plugin.endpoint_candidates("app:photos", now).is_err());
    assert!(
        plugin
            .valid_endpoint_advertisements("app:photos", now)
            .is_err()
    );
    assert_eq!(
        state
            .get(ENDPOINT_CONFLICTS_NAMESPACE, &marker_key)
            .unwrap()
            .as_deref(),
        Some("not-json")
    );
}

#[tokio::test]
async fn endpoint_discovery_batch_conflict_rolls_back_all_imports() {
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let node_z_key = SigningKey::from_bytes(&[47; 32]);
    let now = now_unix_seconds().unwrap();
    let existing = advertisement_with_sequence(
        &node_z_key,
        "node-z",
        "app:photos",
        "https://node-z.test/photos-v2",
        2,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        2,
    );
    plugin
        .upsert_endpoint_advertisement(existing.clone())
        .unwrap();

    let node_a_key = SigningKey::from_bytes(&[48; 32]);
    let new_first = advertisement(
        &node_a_key,
        "node-a",
        "app:photos",
        "https://node-a.test/photos",
        1,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
    );
    let stale_later = advertisement_with_sequence(
        &node_z_key,
        "node-z",
        "app:photos",
        "https://node-z.test/photos-v1",
        1,
        now + MAX_ENDPOINT_LIFETIME_SECONDS,
        1,
    );

    assert!(
        plugin
            .upsert_endpoint_advertisements(vec![new_first, stale_later])
            .is_err()
    );
    assert!(plugin.endpoint_advertisements("node-a").unwrap().is_empty());
    assert_eq!(
        plugin.endpoint_advertisements("node-z").unwrap(),
        vec![existing]
    );
}

#[test]
fn late_failure_from_older_probe_cannot_replace_newer_reachable_observation() {
    let state = StateStore::open(":memory:").unwrap();
    let key = endpoint_observation_key("node-a", "public-key", "app:photos");
    let now = 1_800_000_000;
    let newer = EndpointLatencyObservation {
        probe_sequence: 2,
        measured_at_unix_seconds: now,
        latency_millis: 12,
        reachable: true,
    };
    let delayed_failure = EndpointLatencyObservation {
        probe_sequence: 1,
        measured_at_unix_seconds: now,
        latency_millis: 0,
        reachable: false,
    };

    assert!(persist_endpoint_observation(&state, &key, &newer, now).unwrap());
    assert!(!persist_endpoint_observation(&state, &key, &delayed_failure, now).unwrap());
    let stored = state
        .get(ENDPOINT_OBSERVATIONS_NAMESPACE, &key)
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<EndpointLatencyObservation>(&stored).unwrap(),
        newer
    );
    assert_eq!(next_endpoint_probe_sequence(&state).unwrap(), 1);
    assert_eq!(next_endpoint_probe_sequence(&state).unwrap(), 2);
}

#[test]
fn app_proxy_transport_failure_persists_an_unreachable_node_observation() {
    let state = StateStore::open(":memory:").unwrap();
    let key = endpoint_observation_key("node-a", "public-key", "app:photos");
    let now = 1_800_000_000;

    assert!(persist_endpoint_transport_failure_observation(&state, &key, now).unwrap());
    let stored = state
        .get(ENDPOINT_OBSERVATIONS_NAMESPACE, &key)
        .unwrap()
        .unwrap();
    let observation = serde_json::from_str::<EndpointLatencyObservation>(&stored).unwrap();
    assert_eq!(observation.probe_sequence, 1);
    assert_eq!(observation.measured_at_unix_seconds, now);
    assert!(!observation.reachable);
    assert_eq!(next_endpoint_probe_sequence(&state).unwrap(), 2);
}

#[tokio::test]
async fn app_proxy_transport_failure_suppresses_only_the_failed_resource_route() {
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let key = SigningKey::from_bytes(&[93; 32]);
    let now = now_unix_seconds().unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"node-a",
                "identity_public_key":hex_encode(&key.verifying_key().to_bytes()),
                "revoked":false,
            }),
        )
        .await
        .unwrap();
    for resource in ["app:photos", "app:music"] {
        plugin
            .invoke(
                "publish_endpoint",
                serde_json::to_value(advertisement(
                    &key,
                    "node-a",
                    resource,
                    "https://node-a.example.test/app/",
                    20,
                    now + MAX_ENDPOINT_LIFETIME_SECONDS,
                ))
                .unwrap(),
            )
            .await
            .unwrap();
    }
    assert_eq!(
        plugin.endpoint_candidates("app:photos", now).unwrap().len(),
        1
    );
    assert_eq!(
        plugin.endpoint_candidates("app:music", now).unwrap().len(),
        1
    );

    assert!(
        plugin
            .report_app_proxy_transport_failure("node-a", "app:photos")
            .unwrap()
    );
    let after_failure = now_unix_seconds().unwrap();
    assert!(
        plugin
            .endpoint_candidates("app:photos", after_failure)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        plugin
            .endpoint_candidates("app:music", after_failure)
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn endpoint_sequences_are_durable_per_resource() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let database = std::env::temp_dir().join(format!(
        "homekhelper-node-endpoint-sequences-{}-{unique}.db",
        std::process::id()
    ));
    assert!(!database.exists());
    let state = StateStore::open(&database).unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        plugin
            .next_endpoint_sequence("node-a", "app:photos")
            .unwrap(),
        1
    );
    assert_eq!(
        plugin
            .next_endpoint_sequence("node-a", "app:photos")
            .unwrap(),
        2
    );
    assert_eq!(
        plugin
            .next_endpoint_sequence("node-a", "app:music")
            .unwrap(),
        1
    );
    drop(plugin);
    drop(state);

    let reloaded = NodesPlugin::default();
    reloaded
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(&database).unwrap(),
        })
        .await
        .unwrap();
    assert_eq!(
        reloaded
            .next_endpoint_sequence("node-a", "app:photos")
            .unwrap(),
        3
    );
    drop(reloaded);
    std::fs::remove_file(&database).unwrap();
}

#[tokio::test]
async fn concurrent_endpoint_publications_receive_unique_sequences() {
    const WORKERS: usize = 16;
    const SEQUENCES_PER_WORKER: usize = 32;

    let plugin = Arc::new(NodesPlugin::default());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(WORKERS));
    let workers = (0..WORKERS)
        .map(|_| {
            let plugin = plugin.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                (0..SEQUENCES_PER_WORKER)
                    .map(|_| {
                        plugin
                            .next_endpoint_sequence("node-a", "app:photos")
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();

    let mut sequences = workers
        .into_iter()
        .flat_map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    sequences.sort_unstable();
    assert_eq!(sequences.len(), WORKERS * SEQUENCES_PER_WORKER);
    assert_eq!(
        sequences,
        (1..=(WORKERS * SEQUENCES_PER_WORKER) as u64).collect::<Vec<_>>()
    );
}

#[test]
fn legacy_v1_endpoint_signatures_remain_verifiable() {
    let signing_key = SigningKey::from_bytes(&[33; 32]);
    let now = now_unix_seconds().unwrap();
    // Match a V1 JSON row written before sequence and issue-time fields existed.
    let mut legacy: NodeEndpointAdvertisement = serde_json::from_value(serde_json::json!({
        "version": 1,
        "node_id": "peer",
        "resource": "app:photos",
        "endpoint": "https://node.test/photos",
        "latency_millis": 12,
        "expires_at_unix_seconds": now + MAX_ENDPOINT_LIFETIME_SECONDS,
        "signature": "",
    }))
    .unwrap();
    legacy.signature = hex_encode(
        &signing_key
            .sign(&advertisement_signing_bytes(&legacy))
            .to_bytes(),
    );
    let peer = NodePeer {
        node_id: "peer".into(),
        identity_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        revoked: false,
    };
    assert!(validate_advertisement(&legacy, &peer, now).is_ok());
}

#[test]
fn v2_endpoint_signatures_keep_default_weight_and_reject_unsigned_weight() {
    let signing_key = SigningKey::from_bytes(&[34; 32]);
    let now = now_unix_seconds().unwrap();
    let mut legacy: NodeEndpointAdvertisement = serde_json::from_value(serde_json::json!({
        "version": 2,
        "node_id": "peer",
        "resource": "app:photos",
        "endpoint": "https://node.test/photos",
        "latency_millis": 12,
        "sequence": 1,
        "issued_at_unix_seconds": now,
        "expires_at_unix_seconds": now + MAX_ENDPOINT_LIFETIME_SECONDS,
        "signature": "",
    }))
    .unwrap();
    legacy.signature = hex_encode(
        &signing_key
            .sign(&advertisement_signing_bytes(&legacy))
            .to_bytes(),
    );
    let peer = NodePeer {
        node_id: "peer".into(),
        identity_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
        revoked: false,
    };
    assert_eq!(legacy.capacity_weight, DEFAULT_ENDPOINT_CAPACITY_WEIGHT);
    assert!(validate_advertisement(&legacy, &peer, now).is_ok());
    legacy.capacity_weight = 2;
    assert!(validate_advertisement(&legacy, &peer, now).is_err());
}

#[tokio::test]
async fn mutually_signed_requests_can_be_accepted_only_by_allowed_nodes() {
    let now = now_unix_seconds().unwrap();
    let primary_key = SigningKey::from_bytes(&[17; 32]);
    let secondary_key = SigningKey::from_bytes(&[18; 32]);
    let primary = NodesPlugin::default();
    let secondary = NodesPlugin::default();
    for plugin in [&primary, &secondary] {
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
    }
    primary
        .invoke("configure", serde_json::json!({"mode":"master_slave","local_node_id":"primary","master_node_id":"primary"}))
        .await
        .unwrap();
    secondary
        .invoke("configure", serde_json::json!({"mode":"master_slave","local_node_id":"secondary","master_node_id":"primary"}))
        .await
        .unwrap();
    let secondary_request = enrollment_request(&secondary_key, "secondary", now);
    let primary_request = enrollment_request(&primary_key, "primary", now);
    primary
        .invoke(
            "accept_enrollment",
            serde_json::to_value(secondary_request.clone()).unwrap(),
        )
        .await
        .unwrap();
    assert!(
        primary
            .invoke(
                "accept_enrollment",
                serde_json::to_value(secondary_request).unwrap(),
            )
            .await
            .is_err(),
        "an enrollment nonce must not be accepted twice"
    );
    secondary
        .invoke(
            "accept_enrollment",
            serde_json::to_value(primary_request).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(primary.peers().unwrap()[0].node_id, "secondary");
    assert_eq!(secondary.peers().unwrap()[0].node_id, "primary");

    let stranger = enrollment_request(&SigningKey::from_bytes(&[19; 32]), "stranger", now);
    assert!(
        secondary
            .invoke("accept_enrollment", serde_json::to_value(stranger).unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn configured_secondary_cannot_promote_or_change_primary_authority() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let secondary = serde_json::json!({
        "mode":"master_slave",
        "local_node_id":"node-b",
        "master_node_id":"node-a"
    });
    plugin.invoke("configure", secondary.clone()).await.unwrap();

    assert!(
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"master_slave",
                    "local_node_id":"node-b",
                    "master_node_id":"node-b"
                })
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"mesh",
                    "local_node_id":"node-b",
                    "master_node_id":null
                })
            )
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"master_slave",
                    "local_node_id":"node-b",
                    "master_node_id":"node-c"
                })
            )
            .await
            .is_err()
    );

    assert_eq!(
        plugin.invoke("configure", secondary.clone()).await.unwrap(),
        secondary
    );
    assert_eq!(
        configured_mode(&state)
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-a")
    );
}

#[tokio::test]
async fn replicated_policy_authority_cleanup_rejects_wrong_peer_and_local_primary() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let primary_key = SigningKey::from_bytes(&[133; 32]);
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"primary",
                "identity_public_key":hex_encode(&primary_key.verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    let policy = PolicyEngine::new(state.clone());
    policy
        .upsert_rule(&AclRule {
            id: "node-policy.existing".into(),
            priority: 10,
            subject: AclSubject::Everyone,
            resource: "app:test".into(),
            action: "app.open".into(),
            effect: AclEffect::Deny,
        })
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"secondary",
                "master_node_id":"primary"
            }),
        )
        .await
        .unwrap();

    assert!(
        policy
            .remove_replicated_policy_authority("other-primary", true)
            .is_err()
    );
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .any(|rule| rule.id == "node-policy.existing")
    );
    assert!(!plugin.peer("primary").unwrap().revoked);

    state
        .put(
            CONFIG_NAMESPACE,
            CONFIG_KEY,
            &serde_json::to_string(&NodeConfiguration {
                mode: NodeMode::MasterSlave,
                local_node_id: "primary".into(),
                master_node_id: Some("primary".into()),
            })
            .unwrap(),
        )
        .unwrap();
    assert!(
        policy
            .remove_replicated_policy_authority("primary", true)
            .is_err()
    );
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .any(|rule| rule.id == "node-policy.existing")
    );
    assert!(!plugin.peer("primary").unwrap().revoked);
}

#[tokio::test]
async fn secondary_imports_only_new_signed_primary_policy_without_deleting_local_rules() {
    let now = now_unix_seconds().unwrap();
    let primary_key = SigningKey::from_bytes(&[21; 32]);
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"primary",
                "identity_public_key":hex_encode(&primary_key.verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    let policy = PolicyEngine::new(state.clone());
    policy
        .upsert_rule(&AclRule {
            id: "local-break-glass".into(),
            priority: 1000,
            subject: AclSubject::Role("admin".into()),
            resource: "*".into(),
            action: "*".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    plugin
        .invoke("configure", serde_json::json!({"mode":"master_slave","local_node_id":"secondary","master_node_id":"primary"}))
        .await
        .unwrap();
    let source_rule = AclRule {
        id: "family-files".into(),
        priority: 10,
        subject: AclSubject::Group("family".into()),
        resource: "file:photos/*".into(),
        action: "file.read".into(),
        effect: AclEffect::Allow,
    };
    let snapshot = policy_snapshot(&primary_key, "primary", 1, now, vec![source_rule.clone()]);
    plugin
        .invoke(
            "apply_policy_snapshot",
            serde_json::to_value(snapshot.clone()).unwrap(),
        )
        .await
        .unwrap();
    let rules = policy.rules().unwrap();
    assert!(rules.iter().any(|rule| rule.id == "local-break-glass"));
    assert!(
        rules
            .iter()
            .any(|rule| rule.id == replicated_rule_id("primary", "family-files"))
    );
    let replay = plugin
        .invoke(
            "apply_policy_snapshot",
            serde_json::to_value(snapshot).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay["applied"], false);
    assert_eq!(replay["duplicate"], true);

    let next = policy_snapshot(&primary_key, "primary", 2, now, vec![]);
    plugin
        .invoke("apply_policy_snapshot", serde_json::to_value(next).unwrap())
        .await
        .unwrap();
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .all(|rule| rule.id != replicated_rule_id("primary", "family-files"))
    );
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .any(|rule| rule.id == "local-break-glass")
    );

    let invalid = policy_snapshot(
        &primary_key,
        "primary",
        3,
        now,
        vec![AclRule {
            id: "invalid rule id".into(),
            priority: 1,
            subject: AclSubject::Everyone,
            resource: "app:example".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        }],
    );
    assert!(
        plugin
            .invoke(
                "apply_policy_snapshot",
                serde_json::to_value(invalid).unwrap()
            )
            .await
            .is_err()
    );
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .all(|rule| !rule.id.starts_with("node-policy."))
    );

    // A secondary cannot locally switch authorities: that could let it create a competing
    // primary while the configured primary is merely offline. A new authority requires an
    // out-of-band cluster reconfiguration path, which is intentionally not claimed here.
    let replacement_key = SigningKey::from_bytes(&[22; 32]);
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"primary-next",
                "identity_public_key":hex_encode(&replacement_key.verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    assert!(
        plugin
            .invoke(
                "configure",
                serde_json::json!({
                    "mode":"master_slave",
                    "local_node_id":"secondary",
                    "master_node_id":"primary-next"
                }),
            )
            .await
            .is_err()
    );
    let replacement_snapshot = policy_snapshot(
        &replacement_key,
        "primary-next",
        1,
        now,
        vec![AclRule {
            id: "replacement-policy".into(),
            priority: 10,
            subject: AclSubject::Group("new-family".into()),
            resource: "file:shared/*".into(),
            action: "file.read".into(),
            effect: AclEffect::Allow,
        }],
    );
    assert!(
        plugin
            .invoke(
                "apply_policy_snapshot",
                serde_json::to_value(replacement_snapshot).unwrap(),
            )
            .await
            .is_err()
    );
    assert_eq!(
        configured_mode(&state)
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("primary")
    );
    let final_rules = policy.rules().unwrap();
    assert!(
        final_rules
            .iter()
            .any(|rule| rule.id == "local-break-glass")
    );
    assert!(
        final_rules
            .iter()
            .all(|rule| { rule.id != replicated_rule_id("primary-next", "replacement-policy") })
    );
    assert!(
        final_rules
            .iter()
            .all(|rule| !rule.id.starts_with("node-policy."))
    );

    plugin
        .invoke("revoke_peer", serde_json::json!({"node_id":"primary-next"}))
        .await
        .unwrap();
    let rules_after_revoke = policy.rules().unwrap();
    assert!(
        rules_after_revoke
            .iter()
            .any(|rule| rule.id == "local-break-glass")
    );
    assert!(
        rules_after_revoke
            .iter()
            .all(|rule| !rule.id.starts_with("node-policy."))
    );
}

#[tokio::test]
async fn conflicting_signed_policy_at_same_sequence_quarantines_authority() {
    let now = now_unix_seconds().unwrap();
    let primary_key = SigningKey::from_bytes(&[131; 32]);
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"primary",
                "identity_public_key":hex_encode(&primary_key.verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"secondary",
                "master_node_id":"primary"
            }),
        )
        .await
        .unwrap();

    let accepted_rule = AclRule {
        id: "family-files".into(),
        priority: 10,
        subject: AclSubject::Group("family".into()),
        resource: "file:photos/*".into(),
        action: "file.read".into(),
        effect: AclEffect::Allow,
    };
    let accepted = policy_snapshot(&primary_key, "primary", 1, now, vec![accepted_rule.clone()]);
    let initial = plugin
        .invoke(
            "apply_policy_snapshot",
            serde_json::to_value(accepted.clone()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(initial["applied"], true);

    let replay = plugin
        .invoke(
            "apply_policy_snapshot",
            serde_json::to_value(accepted).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay["duplicate"], true);

    let mut conflicting_rule = accepted_rule;
    conflicting_rule.effect = AclEffect::Deny;
    let conflicting = policy_snapshot(&primary_key, "primary", 1, now, vec![conflicting_rule]);
    assert!(
        plugin
            .invoke(
                "apply_policy_snapshot",
                serde_json::to_value(conflicting).unwrap(),
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("quarantined")
    );

    let policy = PolicyEngine::new(state.clone());
    let rules = policy.rules().unwrap();
    let replicated_id = replicated_rule_id("primary", "family-files");
    assert!(
        rules
            .iter()
            .any(|rule| { rule.id == replicated_id && rule.effect == AclEffect::Allow })
    );
    assert!(
        state
            .get(
                POLICY_SNAPSHOT_STATE_NAMESPACE,
                &policy_snapshot_state_key("primary", "quarantine"),
            )
            .unwrap()
            .is_some()
    );
    let status = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(status["policy_snapshot_quarantine"]["sequence"], 1);

    let newer = policy_snapshot(&primary_key, "primary", 2, now, vec![]);
    assert!(
        plugin
            .invoke(
                "apply_policy_snapshot",
                serde_json::to_value(newer).unwrap(),
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("quarantined")
    );
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .any(|rule| { rule.id == replicated_id && rule.effect == AclEffect::Allow })
    );
    plugin
        .invoke("remove_peer", serde_json::json!({"node_id":"primary"}))
        .await
        .unwrap();
    let status_after_reset = plugin
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(
        status_after_reset["policy_snapshot_quarantine"],
        serde_json::Value::Null
    );
    assert!(
        policy
            .rules()
            .unwrap()
            .iter()
            .all(|rule| !rule.id.starts_with("node-policy."))
    );
}

#[tokio::test]
async fn crash_recovery_after_snapshot_commit_preserves_accepted_digest() {
    let now = now_unix_seconds().unwrap();
    let primary_key = SigningKey::from_bytes(&[132; 32]);
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"primary",
                "identity_public_key":hex_encode(&primary_key.verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"secondary",
                "master_node_id":"primary"
            }),
        )
        .await
        .unwrap();
    let snapshot = policy_snapshot(
        &primary_key,
        "primary",
        1,
        now,
        vec![AclRule {
            id: "family-files".into(),
            priority: 10,
            subject: AclSubject::Group("family".into()),
            resource: "file:photos/*".into(),
            action: "file.read".into(),
            effect: AclEffect::Allow,
        }],
    );
    let digest = hex_encode(&Sha256::digest(
        policy_snapshot_signing_bytes(&snapshot).unwrap(),
    ));
    assert_eq!(
        plugin
            .prepare_policy_snapshot_apply(&snapshot, &digest, now)
            .unwrap(),
        PolicySnapshotPrepare::Apply
    );

    // Simulate a process crash after the ACL + sequence transaction committed but before the
    // separate content-digest checkpoint could replace the pending record.
    let imported_rules: Vec<_> = snapshot
        .rules
        .iter()
        .cloned()
        .map(|mut rule| {
            rule.id = replicated_rule_id("primary", &rule.id);
            rule
        })
        .collect();
    let policy = PolicyEngine::new(state.clone());
    plugin
        .authority_registry
        .install_policy_guard(&policy)
        .unwrap();
    policy
        .replace_rules_with_id_prefix_at_revision_from_authority(
            "node-policy.",
            &imported_rules,
            POLICY_SYNC_NAMESPACE,
            "primary",
            snapshot.sequence,
            PolicyReplicaAuthority {
                authority_node_id: "primary",
                lease: None,
            },
        )
        .unwrap();
    plugin.recover_pending_policy_snapshot("primary").unwrap();

    let stored_digest: AcceptedPolicySnapshot = serde_json::from_str(
        &state
            .get(
                POLICY_SNAPSHOT_STATE_NAMESPACE,
                &policy_snapshot_state_key("primary", "digest"),
            )
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stored_digest.sequence, 1);
    assert_eq!(stored_digest.digest, digest);
    assert!(
        state
            .get(
                POLICY_SNAPSHOT_STATE_NAMESPACE,
                &policy_snapshot_state_key("primary", "quarantine"),
            )
            .unwrap()
            .is_none()
    );
    let replay = plugin
        .invoke(
            "apply_policy_snapshot",
            serde_json::to_value(snapshot).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay["duplicate"], true);
}

#[tokio::test]
async fn secret_backed_primary_creates_stable_signed_enrollment_and_policy_exports() {
    let secrets = Arc::new(TestSecrets::default());
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::with_secret_store(secrets.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({"mode":"master_slave","local_node_id":"primary","master_node_id":"primary"}),
        )
        .await
        .unwrap();
    let first: NodeEnrollmentRequest = serde_json::from_value(
        plugin
            .invoke("create_enrollment_request", serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    let second: NodeEnrollmentRequest = serde_json::from_value(
        plugin
            .invoke("create_enrollment_request", serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    validate_enrollment_request(&first, now_unix_seconds().unwrap()).unwrap();
    assert_eq!(first.identity_public_key, second.identity_public_key);
    assert_ne!(first.nonce, second.nonce);
    assert_eq!(
        secrets
            .get(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY)
            .await
            .unwrap()
            .unwrap()
            .len(),
        32
    );

    PolicyEngine::new(state)
        .upsert_rule(&AclRule {
            id: "family".into(),
            priority: 1,
            subject: AclSubject::Group("family".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    let snapshot: NodePolicySnapshot = serde_json::from_value(
        plugin
            .invoke("create_policy_snapshot", serde_json::json!({"sequence":1}))
            .await
            .unwrap(),
    )
    .unwrap();
    let peer = NodePeer {
        node_id: "primary".into(),
        identity_public_key: first.identity_public_key,
        revoked: false,
    };
    validate_policy_snapshot(&snapshot, &peer, now_unix_seconds().unwrap()).unwrap();
}

#[tokio::test]
async fn primary_secondary_transport_enrolls_both_directions_and_replicates_policy() {
    let transport = Arc::new(RoutedTransport::default());
    let primary_secrets = Arc::new(TestSecrets::default());
    let secondary_secrets = Arc::new(TestSecrets::default());
    let primary = Arc::new(NodesPlugin::with_secret_store_and_transport(
        primary_secrets.clone(),
        transport.clone(),
    ));
    let secondary = Arc::new(NodesPlugin::with_secret_store_and_transport(
        secondary_secrets.clone(),
        transport.clone(),
    ));
    let primary_state = StateStore::open(":memory:").unwrap();
    let secondary_state = StateStore::open(":memory:").unwrap();
    primary
        .init(PluginContext {
            events: EventBus::default(),
            state: primary_state.clone(),
        })
        .await
        .unwrap();
    secondary
        .init(PluginContext {
            events: EventBus::default(),
            state: secondary_state.clone(),
        })
        .await
        .unwrap();
    primary
        .invoke(
            "configure",
            serde_json::json!({"mode":"master_slave","local_node_id":"primary","master_node_id":"primary"}),
        )
        .await
        .unwrap();
    secondary
        .invoke(
            "configure",
            serde_json::json!({"mode":"master_slave","local_node_id":"secondary","master_node_id":"primary"}),
        )
        .await
        .unwrap();

    // Generating requests first creates stable SecretStore identities without exposing a
    // private key.  Each side then pins the other side's public identity before any remote
    // delivery is attempted.
    let primary_request: NodeEnrollmentRequest = serde_json::from_value(
        primary
            .invoke("create_enrollment_request", serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    let secondary_request: NodeEnrollmentRequest = serde_json::from_value(
        secondary
            .invoke("create_enrollment_request", serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    for (plugin, peer) in [
        (&*primary, &secondary_request),
        (&*secondary, &primary_request),
    ] {
        plugin
            .invoke(
                "upsert_peer",
                serde_json::json!({
                    "node_id": peer.node_id,
                    "identity_public_key": peer.identity_public_key,
                    "revoked": false,
                }),
            )
            .await
            .unwrap();
    }

    transport.add_target(
        "https://primary.test/",
        "secondary-to-primary",
        primary.clone(),
    );
    transport.add_target(
        "https://secondary.test/",
        "primary-to-secondary",
        secondary.clone(),
    );
    primary_secrets
        .put(
            TRANSPORT_SECRET_NAMESPACE,
            "secondary-token",
            b"primary-to-secondary",
        )
        .await
        .unwrap();
    secondary_secrets
        .put(
            TRANSPORT_SECRET_NAMESPACE,
            "primary-token",
            b"secondary-to-primary",
        )
        .await
        .unwrap();
    primary
        .invoke(
            "configure_transport",
            serde_json::json!({"node_id":"secondary","endpoint":"https://secondary.test/","credential_secret_key":"secondary-token"}),
        )
        .await
        .unwrap();
    secondary
        .invoke(
            "configure_transport",
            serde_json::json!({"node_id":"primary","endpoint":"https://primary.test/","credential_secret_key":"primary-token"}),
        )
        .await
        .unwrap();

    // Delivery invokes the receiver's normal nodes operation, which independently verifies
    // the signature and configured mode.  It is not merely a recorded outbound payload.
    primary
        .invoke(
            "send_enrollment",
            serde_json::json!({"node_id":"secondary"}),
        )
        .await
        .unwrap();
    secondary
        .invoke("send_enrollment", serde_json::json!({"node_id":"primary"}))
        .await
        .unwrap();
    assert_eq!(
        primary.peers().unwrap(),
        vec![NodePeer {
            node_id: "secondary".into(),
            identity_public_key: secondary_request.identity_public_key.clone(),
            revoked: false,
        }]
    );
    assert_eq!(
        secondary.peers().unwrap(),
        vec![NodePeer {
            node_id: "primary".into(),
            identity_public_key: primary_request.identity_public_key.clone(),
            revoked: false,
        }]
    );

    PolicyEngine::new(primary_state)
        .upsert_rule(&AclRule {
            id: "family-jellyfin".into(),
            priority: 10,
            subject: AclSubject::Group("family".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    let delivered = primary
        .invoke(
            "sync_policy_to_peer",
            serde_json::json!({"node_id":"secondary","sequence":1}),
        )
        .await
        .unwrap();
    assert_eq!(delivered["authority_node_id"], "primary");
    assert_eq!(delivered["sequence"], 1);
    assert!(
        PolicyEngine::new(secondary_state)
            .rules()
            .unwrap()
            .iter()
            .any(|rule| rule.id == replicated_rule_id("primary", "family-jellyfin"))
    );
    assert!(
        primary
            .invoke(
                "sync_policy_to_peer",
                serde_json::json!({"node_id":"secondary","sequence":1}),
            )
            .await
            .is_err(),
        "a repeated policy revision must not be re-signed with different issue times"
    );

    let status = primary
        .invoke("status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(
        status["transports"][0]["endpoint"],
        "https://secondary.test/"
    );
    assert_eq!(status["transports"][0]["configured"], true);
}

#[tokio::test]
async fn primary_policy_sync_fans_out_with_persistent_sequences_and_reports_partial_failure() {
    let transport = Arc::new(RecordedTransport::default());
    let secrets = Arc::new(TestSecrets::default());
    secrets
        .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &[91; 32])
        .await
        .unwrap();
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "secondary-a-token", b"token-a")
        .await
        .unwrap();
    let plugin = NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"primary",
                "master_node_id":"primary"
            }),
        )
        .await
        .unwrap();

    let peer_key = SigningKey::from_bytes(&[92; 32]);
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"secondary-a",
                "identity_public_key":hex_encode(&peer_key.verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "configure_transport",
            serde_json::json!({
                "node_id":"secondary-a",
                "endpoint":"https://secondary-a.test/",
                "credential_secret_key":"secondary-a-token"
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"secondary-unconfigured",
                "identity_public_key":hex_encode(&SigningKey::from_bytes(&[93; 32]).verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"secondary-revoked",
                "identity_public_key":hex_encode(&SigningKey::from_bytes(&[94; 32]).verifying_key().to_bytes()),
                "revoked":true
            }),
        )
        .await
        .unwrap();

    PolicyEngine::new(state)
        .upsert_rule(&AclRule {
            id: "family-media".into(),
            priority: 10,
            subject: AclSubject::Group("family".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();

    let first = plugin
        .invoke("sync_policy_to_secondaries", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(first["sequence"], 1);
    assert_eq!(first["secondaries_attempted"], 2);
    assert_eq!(first["complete"], false);
    assert_eq!(first["results"][0]["node_id"], "secondary-a");
    assert_eq!(first["results"][0]["success"], true);
    assert_eq!(first["results"][1]["node_id"], "secondary-unconfigured");
    assert_eq!(first["results"][1]["success"], false);
    assert_eq!(transport.0.lock().unwrap().len(), 1);

    let second = plugin
        .invoke("sync_policy_to_secondaries", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(second["sequence"], 2);
    let calls = transport.0.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].2, "apply_policy_snapshot");
    assert_eq!(calls[1].2, "apply_policy_snapshot");
    let first_snapshot: NodePolicySnapshot = serde_json::from_value(calls[0].3.clone()).unwrap();
    let second_snapshot: NodePolicySnapshot = serde_json::from_value(calls[1].3.clone()).unwrap();
    assert_eq!(first_snapshot.sequence, 1);
    assert_eq!(second_snapshot.sequence, 2);
    assert_eq!(
        serde_json::to_value(&first_snapshot.rules).unwrap(),
        serde_json::to_value(&second_snapshot.rules).unwrap()
    );
    validate_policy_snapshot(
        &second_snapshot,
        &NodePeer {
            node_id: "primary".into(),
            identity_public_key: hex_encode(
                &SigningKey::from_bytes(&[91; 32]).verifying_key().to_bytes(),
            ),
            revoked: false,
        },
        now_unix_seconds().unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn primary_replicates_policy_changes_automatically_from_durable_revision() {
    let transport = Arc::new(RecordedTransport::default());
    let secrets = Arc::new(TestSecrets::default());
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "secondary-token", b"token")
        .await
        .unwrap();
    let events = EventBus::default();
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
    plugin
        .init(PluginContext {
            events: events.clone(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({
                "mode":"master_slave",
                "local_node_id":"primary",
                "master_node_id":"primary"
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"secondary",
                "identity_public_key":hex_encode(&SigningKey::from_bytes(&[95; 32]).verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "configure_transport",
            serde_json::json!({
                "node_id":"secondary",
                "endpoint":"https://secondary.test/",
                "credential_secret_key":"secondary-token"
            }),
        )
        .await
        .unwrap();
    plugin.start().await.unwrap();

    PolicyEngine::with_events(state.clone(), events)
        .upsert_rule(&AclRule {
            id: "family-media".into(),
            priority: 10,
            subject: AclSubject::Group("family".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if state
                .get(POLICY_REPLICATION_ACK_NAMESPACE, POLICY_REPLICATION_ACK_KEY)
                .unwrap()
                .as_deref()
                == Some("1")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("policy event should be replicated and acknowledged");
    assert!(!plugin.policy_replication_pending().unwrap());
    plugin.stop().await.unwrap();

    let calls = transport.0.lock().unwrap().clone();
    assert!(calls.iter().any(|call| call.2 == "apply_policy_snapshot"));
    let latest: NodePolicySnapshot = serde_json::from_value(
        calls
            .iter()
            .rev()
            .find(|call| call.2 == "apply_policy_snapshot")
            .unwrap()
            .3
            .clone(),
    )
    .unwrap();
    assert!(latest.sequence >= 1);
    assert_eq!(latest.rules.len(), 1);
    assert_eq!(latest.rules[0].id, "family-media");
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "secondary-b-token", b"token-b")
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id":"secondary-b",
                "identity_public_key":hex_encode(&SigningKey::from_bytes(&[96; 32]).verifying_key().to_bytes()),
                "revoked":false
            }),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "configure_transport",
            serde_json::json!({
                "node_id":"secondary-b",
                "endpoint":"https://secondary-b.test/",
                "credential_secret_key":"secondary-b-token"
            }),
        )
        .await
        .unwrap();
    assert!(
        plugin.policy_replication_pending().unwrap(),
        "a new peer added while the worker is stopped must invalidate the durable sync checkpoint"
    );
    let topology_restarted_events = EventBus::default();
    let topology_restarted =
        NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
    topology_restarted
        .init(PluginContext {
            events: topology_restarted_events,
            state: state.clone(),
        })
        .await
        .unwrap();
    topology_restarted.start().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let delivered = transport.0.lock().unwrap().iter().any(|call| {
                call.0 == "https://secondary-b.test/" && call.2 == "apply_policy_snapshot"
            });
            if delivered && !topology_restarted.policy_replication_pending().unwrap() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("restart must replicate current policy to a peer enrolled while stopped");
    assert_eq!(
        state
            .get(POLICY_REPLICATION_ACK_NAMESPACE, POLICY_REPLICATION_ACK_KEY)
            .unwrap()
            .as_deref(),
        Some("1"),
        "topology reconciliation should not require an ACL revision change"
    );
    topology_restarted.stop().await.unwrap();

    // A daemon restart must reconcile a durable policy revision even though its change event
    // happened while the replication worker was stopped. A corrupted checkpoint must also
    // fail closed and trigger a full reconciliation. The export sequence stays monotonic and
    // a new acknowledgement is written only after delivery completes.
    PolicyEngine::new(state.clone())
        .upsert_rule(&AclRule {
            id: "family-photos".into(),
            priority: 20,
            subject: AclSubject::Group("family".into()),
            resource: "app:photos".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    state
        .put(
            POLICY_REPLICATION_ACK_NAMESPACE,
            POLICY_REPLICATION_ACK_KEY,
            "corrupt-checkpoint",
        )
        .unwrap();
    let prior_sequence = transport
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|call| call.2 == "apply_policy_snapshot")
        .filter_map(|call| serde_json::from_value::<NodePolicySnapshot>(call.3.clone()).ok())
        .map(|snapshot| snapshot.sequence)
        .max()
        .unwrap();
    let restarted_events = EventBus::default();
    let restarted = NodesPlugin::with_secret_store_and_transport(secrets, transport.clone());
    restarted
        .init(PluginContext {
            events: restarted_events,
            state: state.clone(),
        })
        .await
        .unwrap();
    restarted.start().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if state
                .get(POLICY_REPLICATION_ACK_NAMESPACE, POLICY_REPLICATION_ACK_KEY)
                .unwrap()
                .as_deref()
                == Some("2")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("restart must reconcile a policy change made while the worker was stopped");
    let latest_after_restart: NodePolicySnapshot = serde_json::from_value(
        transport
            .0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|call| call.2 == "apply_policy_snapshot")
            .unwrap()
            .3
            .clone(),
    )
    .unwrap();
    assert!(latest_after_restart.sequence > prior_sequence);
    assert_eq!(
        latest_after_restart
            .rules
            .iter()
            .map(|rule| rule.id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["family-media", "family-photos"])
    );
    restarted.stop().await.unwrap();
}

#[tokio::test]
async fn mesh_broadcast_discovers_endpoints_and_fails_over_across_three_nodes() {
    let transport = Arc::new(RoutedTransport::default());
    let a_secrets = Arc::new(TestSecrets::default());
    let b_secrets = Arc::new(TestSecrets::default());
    let c_secrets = Arc::new(TestSecrets::default());
    let node_a = Arc::new(NodesPlugin::with_secret_store_and_transport(
        a_secrets.clone(),
        transport.clone(),
    ));
    let node_b = Arc::new(NodesPlugin::with_secret_store_and_transport(
        b_secrets.clone(),
        transport.clone(),
    ));
    let node_c = Arc::new(NodesPlugin::with_secret_store_and_transport(
        c_secrets.clone(),
        transport.clone(),
    ));
    for (node, state, id) in [
        (&node_a, StateStore::open(":memory:").unwrap(), "mesh-a"),
        (&node_b, StateStore::open(":memory:").unwrap(), "mesh-b"),
        (&node_c, StateStore::open(":memory:").unwrap(), "mesh-c"),
    ] {
        node.init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
        node.invoke(
            "configure",
            serde_json::json!({"mode":"mesh","local_node_id":id,"master_node_id":null}),
        )
        .await
        .unwrap();
    }

    // Establish stable public identities first.  The private signing keys remain in each
    // node's SecretStore; peer records contain only the public half.
    let a_request: NodeEnrollmentRequest = serde_json::from_value(
        node_a
            .invoke("create_enrollment_request", serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    let b_request: NodeEnrollmentRequest = serde_json::from_value(
        node_b
            .invoke("create_enrollment_request", serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    let c_request: NodeEnrollmentRequest = serde_json::from_value(
        node_c
            .invoke("create_enrollment_request", serde_json::json!({}))
            .await
            .unwrap(),
    )
    .unwrap();
    for (node, peer) in [
        (&node_a, &b_request),
        (&node_a, &c_request),
        (&node_b, &a_request),
        (&node_c, &a_request),
    ] {
        node.invoke(
            "upsert_peer",
            serde_json::json!({
                "node_id": peer.node_id,
                "identity_public_key": peer.identity_public_key,
                "revoked": false,
            }),
        )
        .await
        .unwrap();
    }

    // This is a complete three-node transport topology, not a recording mock: routed
    // requests enter the receiving plugin and validate the sender's signature there.
    transport.add_target("https://mesh-a.test/", "to-a", node_a.clone());
    transport.add_target("https://mesh-b.test/", "a-to-b", node_b.clone());
    transport.add_target("https://mesh-c.test/", "a-to-c", node_c.clone());
    for (secrets, key, value) in [
        (&a_secrets, "to-b", b"a-to-b".as_slice()),
        (&a_secrets, "to-c", b"a-to-c".as_slice()),
        (&b_secrets, "to-a", b"to-a".as_slice()),
        (&c_secrets, "to-a", b"to-a".as_slice()),
    ] {
        secrets
            .put(TRANSPORT_SECRET_NAMESPACE, key, value)
            .await
            .unwrap();
    }
    for (node, node_id, endpoint, key) in [
        (&node_a, "mesh-b", "https://mesh-b.test/", "to-b"),
        (&node_a, "mesh-c", "https://mesh-c.test/", "to-c"),
        (&node_b, "mesh-a", "https://mesh-a.test/", "to-a"),
        (&node_c, "mesh-a", "https://mesh-a.test/", "to-a"),
    ] {
        node.invoke(
            "configure_transport",
            serde_json::json!({
                "node_id": node_id,
                "endpoint": endpoint,
                "credential_secret_key": key,
            }),
        )
        .await
        .unwrap();
    }

    let broadcast = node_a
        .invoke(
            "publish_endpoint_to_mesh",
            serde_json::json!({
                "resource":"app:dashboard",
                "endpoint":"https://mesh-a.test/dashboard",
                "latency_millis": 4,
            }),
        )
        .await
        .unwrap();
    assert_eq!(broadcast["complete"], true);
    assert_eq!(broadcast["deliveries"].as_array().unwrap().len(), 2);
    assert_eq!(node_a.endpoint_advertisements("mesh-a").unwrap().len(), 1);
    for node in [&node_b, &node_c] {
        assert_eq!(
            node.invoke(
                "select_endpoint",
                serde_json::json!({"resource":"app:dashboard"}),
            )
            .await
            .unwrap()["node_id"],
            "mesh-a"
        );
    }

    // B and C now publish alternative copies of a resource to A.  A selects B first,
    // observes a failure, withdraws only B's signed hint, then fails over to C without
    // changing peer membership or authorization state.
    for (node, endpoint, latency) in [
        (&node_b, "https://mesh-b.test/dashboard", 2_u32),
        (&node_c, "https://mesh-c.test/dashboard", 12_u32),
    ] {
        node.invoke(
            "publish_endpoint_to_peer",
            serde_json::json!({
                "node_id":"mesh-a",
                "resource":"app:dashboard",
                "endpoint": endpoint,
                "latency_millis": latency,
            }),
        )
        .await
        .unwrap();
    }
    assert_eq!(node_b.endpoint_advertisements("mesh-b").unwrap().len(), 1);
    assert_eq!(node_c.endpoint_advertisements("mesh-c").unwrap().len(), 1);
    assert_eq!(
        node_a
            .invoke(
                "select_endpoint",
                serde_json::json!({"resource":"app:dashboard"}),
            )
            .await
            .unwrap()["node_id"],
        "mesh-b"
    );

    // Simulate a network partition by dropping B's routed transport while keeping its
    // signed advertisement and membership intact. A fresh probe must select C without
    // withdrawing B's endpoint or weakening the enrollment checks.
    transport.remove_target("https://mesh-b.test/");
    let partitioned = node_a
        .invoke(
            "measure_endpoint_latencies",
            serde_json::json!({"resource":"app:dashboard"}),
        )
        .await
        .unwrap();
    assert_eq!(
        partitioned["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|observation| observation["node_id"] == "mesh-b")
            .unwrap()["reachable"],
        false
    );
    assert_eq!(
        node_a
            .invoke(
                "select_endpoint",
                serde_json::json!({"resource":"app:dashboard"}),
            )
            .await
            .unwrap()["node_id"],
        "mesh-c"
    );

    // Restore B's authenticated transport and measure again before the failure cache TTL.
    transport.add_target("https://mesh-b.test/", "a-to-b", node_b.clone());
    let reconnected = node_a
        .invoke(
            "measure_endpoint_latencies",
            serde_json::json!({"resource":"app:dashboard"}),
        )
        .await
        .unwrap();
    assert_eq!(
        reconnected["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|observation| observation["node_id"] == "mesh-b")
            .unwrap()["reachable"],
        true
    );
    node_a
        .invoke(
            "report_endpoint_failure",
            serde_json::json!({"node_id":"mesh-c","resource":"app:dashboard"}),
        )
        .await
        .unwrap();
    // A's own endpoint is never stored as a local candidate; after C is withdrawn, the
    // recovered B route is available immediately, with the new measured observation.
    let recovered_selection = node_a
        .invoke(
            "select_endpoint",
            serde_json::json!({"resource":"app:dashboard"}),
        )
        .await
        .unwrap();
    assert_eq!(
        recovered_selection["node_id"], "mesh-b",
        "the recovered peer should be selected before a negative observation expires"
    );
    assert_eq!(recovered_selection["latency_source"], "measured");
}

#[tokio::test]
async fn configured_transport_delivers_signed_enrollment_without_storing_credential() {
    let secrets = Arc::new(TestSecrets::default());
    let transport = Arc::new(RecordedTransport::default());
    let state = StateStore::open(":memory:").unwrap();
    let plugin = NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({"mode":"mesh","local_node_id":"home-a","master_node_id":null}),
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_peer",
            serde_json::json!({"node_id":"home-b","identity_public_key":"11".repeat(32),"revoked":false}),
        )
        .await
        .unwrap();
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "home-b-token", b"secret-token")
        .await
        .unwrap();
    let result = plugin
        .invoke(
            "configure_transport",
            serde_json::json!({"node_id":"home-b","endpoint":"https://home-b.example.test/","credential_secret_key":"home-b-token"}),
        )
        .await
        .unwrap();
    assert_eq!(result["credential_configured"], true);
    assert!(
        !state
            .get(TRANSPORT_CONFIG_NAMESPACE, "home-b")
            .unwrap()
            .unwrap()
            .contains("secret-token")
    );

    plugin
        .invoke("send_enrollment", serde_json::json!({"node_id":"home-b"}))
        .await
        .unwrap();
    let calls = transport.0.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "https://home-b.example.test/");
    assert_eq!(calls[0].1, "secret-token");
    assert_eq!(calls[0].2, "accept_enrollment");
    let request: NodeEnrollmentRequest = serde_json::from_value(calls[0].3.clone()).unwrap();
    validate_enrollment_request(&request, now_unix_seconds().unwrap()).unwrap();
}

#[tokio::test]
async fn revoked_peers_fail_closed_before_transport_delivery() {
    let secrets = Arc::new(TestSecrets::default());
    let transport = Arc::new(RecordedTransport::default());
    let plugin = NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "configure",
            serde_json::json!({"mode":"mesh","local_node_id":"home-a","master_node_id":null}),
        )
        .await
        .unwrap();
    plugin.invoke("upsert_peer", serde_json::json!({"node_id":"home-b","identity_public_key":"12".repeat(32),"revoked":false})).await.unwrap();
    secrets
        .put(TRANSPORT_SECRET_NAMESPACE, "home-b", b"token")
        .await
        .unwrap();
    plugin.invoke("configure_transport", serde_json::json!({"node_id":"home-b","endpoint":"https://home-b.example.test/","credential_secret_key":"home-b"})).await.unwrap();
    plugin
        .invoke("revoke_peer", serde_json::json!({"node_id":"home-b"}))
        .await
        .unwrap();
    assert!(
        plugin
            .invoke("send_enrollment", serde_json::json!({"node_id":"home-b"}))
            .await
            .is_err()
    );
    assert!(transport.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unanimous_graceful_handover_demotes_old_primary_before_repairable_commit() {
    let router = Arc::new(RoutedTransport::default());
    let node_ids = ["node-a", "node-b", "node-c"];
    let keys = [
        SigningKey::from_bytes(&[101; 32]),
        SigningKey::from_bytes(&[102; 32]),
        SigningKey::from_bytes(&[103; 32]),
    ];
    let states: Vec<_> = node_ids
        .iter()
        .map(|_| StateStore::open(":memory:").unwrap())
        .collect();
    let mut plugins = Vec::new();
    let mut node_secrets = Vec::new();
    let mut credentials = Vec::new();

    for (index, node_id) in node_ids.iter().enumerate() {
        let secrets = Arc::new(TestSecrets::default());
        secrets
            .put(
                IDENTITY_SECRET_NAMESPACE,
                IDENTITY_SECRET_KEY,
                &keys[index].to_bytes(),
            )
            .await
            .unwrap();
        let plugin = Arc::new(NodesPlugin::with_secret_store_and_transport(
            secrets.clone(),
            router.clone(),
        ));
        node_secrets.push(secrets.clone());
        *plugin.state.write().unwrap() = Some(states[index].clone());
        states[index]
            .put(
                CONFIG_NAMESPACE,
                CONFIG_KEY,
                &serde_json::to_string(&NodeConfiguration {
                    mode: NodeMode::MasterSlave,
                    local_node_id: (*node_id).into(),
                    master_node_id: Some("node-a".into()),
                })
                .unwrap(),
            )
            .unwrap();
        for (peer_index, peer_id) in node_ids.iter().enumerate() {
            if peer_index == index {
                continue;
            }
            let peer = NodePeer {
                node_id: (*peer_id).into(),
                identity_public_key: hex_encode(&keys[peer_index].verifying_key().to_bytes()),
                revoked: false,
            };
            states[index]
                .put(
                    PEERS_NAMESPACE,
                    peer_id,
                    &serde_json::to_string(&peer).unwrap(),
                )
                .unwrap();
            let endpoint = format!("https://{peer_id}.example.test/");
            let credential_key = format!("credential-{peer_id}");
            let token = format!("token-{peer_id}");
            secrets
                .put(
                    TRANSPORT_SECRET_NAMESPACE,
                    &credential_key,
                    token.as_bytes(),
                )
                .await
                .unwrap();
            states[index]
                .put(
                    TRANSPORT_CONFIG_NAMESPACE,
                    peer_id,
                    &serde_json::to_string(&NodeTransportConfiguration {
                        node_id: (*peer_id).into(),
                        endpoint: endpoint.clone(),
                        credential_secret_key: credential_key,
                    })
                    .unwrap(),
                )
                .unwrap();
            credentials.push((endpoint, token));
        }
        plugins.push(plugin);
    }
    // The prepare stage must not demote the primary when one member is unavailable.
    router.add_target(
        "https://node-b.example.test/",
        "token-node-b",
        plugins[1].clone(),
    );
    let partial = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(partial["committed"], false);
    assert_eq!(partial["old_primary_still_active"], true);
    assert_eq!(
        configured_mode(&states[0])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-a")
    );
    assert!(
        states[1]
            .get("nodes.primary-handover", "pending")
            .unwrap()
            .is_some()
    );
    assert!(
        states[0]
            .get("nodes.primary-handover", "pending")
            .unwrap()
            .is_none()
    );
    assert!(
        PolicyEngine::new(states[0].clone())
            .remove_rule("handover-denied")
            .is_ok()
    );

    // Even an online member refuses the prepare if its ACL snapshot differs.
    for (index, node_id) in node_ids.iter().enumerate() {
        let endpoint = format!("https://{node_id}.example.test/");
        let token = credentials
            .iter()
            .find(|entry| entry.0 == endpoint)
            .unwrap()
            .1
            .clone();
        router.add_target(&endpoint, &token, plugins[index].clone());
    }
    let original_peer = states[2].get(PEERS_NAMESPACE, "node-a").unwrap().unwrap();
    let mut changed_peer: NodePeer = serde_json::from_str(&original_peer).unwrap();
    changed_peer.identity_public_key = "ab".repeat(32);
    states[2]
        .put(
            PEERS_NAMESPACE,
            "node-a",
            &serde_json::to_string(&changed_peer).unwrap(),
        )
        .unwrap();
    let changed_membership = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(changed_membership["committed"], false);
    assert_eq!(
        configured_mode(&states[0])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-a")
    );
    assert!(
        states[0]
            .get("nodes.primary-handover", "pending")
            .unwrap()
            .is_none()
    );
    states[2]
        .put(PEERS_NAMESPACE, "node-a", &original_peer)
        .unwrap();

    states[2]
        .put("nodes.primary-handover", "epoch", "1")
        .unwrap();
    let stale_epoch = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(stale_epoch["committed"], false);
    assert!(
        states[2]
            .get("nodes.primary-handover", "pending")
            .unwrap()
            .is_none()
    );
    states[2].delete("nodes.primary-handover", "epoch").unwrap();

    let divergent = AclRule {
        id: "stale-local-rule".into(),
        priority: 1,
        subject: AclSubject::Everyone,
        resource: "app:private".into(),
        action: "app.open".into(),
        effect: AclEffect::Deny,
    };
    states[2]
        .put(
            "policy.acl",
            &divergent.id,
            &serde_json::to_string(&divergent).unwrap(),
        )
        .unwrap();
    states[2].put("policy.metadata", "revision", "1").unwrap();
    let mismatch = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(mismatch["committed"], false);
    assert_eq!(
        configured_mode(&states[0])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-a")
    );
    assert!(
        states[2]
            .get("nodes.primary-handover", "pending")
            .unwrap()
            .is_none()
    );
    states[2].delete("policy.acl", &divergent.id).unwrap();
    states[2].delete("policy.metadata", "revision").unwrap();

    let concurrent_rule = AclRule {
        id: "concurrent-policy-change".into(),
        priority: 2,
        subject: AclSubject::Everyone,
        resource: "app:concurrent".into(),
        action: "app.open".into(),
        effect: AclEffect::Deny,
    };
    router.mutate_policy_after_prepare_once(
        "https://node-c.example.test/",
        states[0].clone(),
        concurrent_rule.clone(),
    );
    assert!(
        plugins[0]
            .invoke(
                "start_graceful_handover",
                serde_json::json!({"replacement_primary_id":"node-b"}),
            )
            .await
            .is_err()
    );
    assert_eq!(
        configured_mode(&states[0])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-a")
    );
    states[0].delete("policy.acl", &concurrent_rule.id).unwrap();
    states[0].delete("policy.metadata", "revision").unwrap();

    // Membership is re-read under the same SQLite transaction that demotes the old
    // primary. An enrollment racing after the final acknowledgement must abort commit.
    let late_member = NodePeer {
        node_id: "node-d".into(),
        identity_public_key: hex_encode(
            &SigningKey::from_bytes(&[104; 32])
                .verifying_key()
                .to_bytes(),
        ),
        revoked: false,
    };
    router.mutate_membership_after_prepare_once(
        "https://node-c.example.test/",
        states[0].clone(),
        late_member.clone(),
    );
    assert!(
        plugins[0]
            .invoke(
                "start_graceful_handover",
                serde_json::json!({"replacement_primary_id":"node-b"}),
            )
            .await
            .is_err()
    );
    assert_eq!(
        configured_mode(&states[0])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-a"),
        "late enrollment must leave the current primary active"
    );
    assert_eq!(
        states[0].get("nodes.primary-handover", "epoch").unwrap(),
        None,
        "late enrollment must not advance the authority epoch"
    );
    assert!(
        states[0]
            .get("nodes.primary-handover", "pending")
            .unwrap()
            .is_none(),
        "late enrollment must not persist a commit certificate"
    );
    states[0]
        .delete(PEERS_NAMESPACE, &late_member.node_id)
        .unwrap();

    // A fresh prepare replaces incomplete same-epoch preparations, obtains every ack, then
    // demotes node-a before attempting the member rollout.
    router.fail_once("https://node-c.example.test/", "commit_graceful_handover");
    let result = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(result["committed"], true);
    assert_eq!(result["complete"], false);
    assert_eq!(
        configured_mode(&states[2])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-a")
    );
    let post_handover_rule = AclRule {
        id: "new-primary-rule".into(),
        priority: 10,
        subject: AclSubject::Everyone,
        resource: "app:shared".into(),
        action: "app.open".into(),
        effect: AclEffect::Allow,
    };
    PolicyEngine::new(states[1].clone())
        .upsert_rule(&post_handover_rule)
        .unwrap();
    let repair = plugins[1]
        .invoke("repair_graceful_handover", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(repair["complete"], true);
    let sync = plugins[1]
        .invoke("sync_policy_to_secondaries", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(sync["complete"], true);
    for state in &states {
        let config = configured_mode(state).unwrap().unwrap();
        assert_eq!(config.master_node_id.as_deref(), Some("node-b"));
        assert_eq!(
            state
                .get("nodes.primary-handover", "epoch")
                .unwrap()
                .as_deref(),
            Some("1")
        );
    }
    assert!(
        PolicyEngine::new(states[2].clone())
            .rules()
            .unwrap()
            .iter()
            .any(|rule| rule.id.starts_with("node-policy.") && rule.resource == "app:shared")
    );
    assert!(
        PolicyEngine::new(states[0].clone())
            .remove_rule("handover-denied")
            .is_err()
    );
    assert!(
        !plugins[0]
            .primary_authority_registry()
            .readiness()
            .unwrap()
            .transfer_supported
    );
    assert_eq!(
        plugins[1]
            .invoke("repair_graceful_handover", serde_json::json!({}))
            .await
            .unwrap()["complete"],
        true
    );

    // If the primary dies after its durable local commit but before propagating any peer
    // commit, prepared peers must remain fail-closed. Restoring the same durable primary
    // state is sufficient to repair the handover; the prepared target cannot elect itself.
    router.fail_always("https://node-a.example.test/", "commit_graceful_handover");
    router.fail_always("https://node-c.example.test/", "commit_graceful_handover");
    let interrupted = plugins[1]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-c"}),
        )
        .await
        .unwrap();
    assert_eq!(interrupted["committed"], true);
    assert_eq!(interrupted["complete"], false);
    assert_eq!(
        configured_mode(&states[1])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-c")
    );
    assert_eq!(
        configured_mode(&states[2])
            .unwrap()
            .unwrap()
            .master_node_id
            .as_deref(),
        Some("node-b"),
        "a prepared target must not activate without the commit certificate"
    );
    assert!(
        plugins[2]
            .invoke("repair_graceful_handover", serde_json::json!({}))
            .await
            .is_err()
    );

    router.restore_operation("https://node-a.example.test/", "commit_graceful_handover");
    router.restore_operation("https://node-c.example.test/", "commit_graceful_handover");
    let restarted_primary = Arc::new(NodesPlugin::with_secret_store_and_transport(
        node_secrets[1].clone(),
        router.clone(),
    ));
    *restarted_primary.state.write().unwrap() = Some(states[1].clone());
    router.add_target(
        "https://node-b.example.test/",
        "token-node-b",
        restarted_primary.clone(),
    );
    let previous_primary = std::mem::replace(&mut plugins[1], restarted_primary.clone());
    drop(previous_primary);
    let recovery = restarted_primary
        .invoke("repair_graceful_handover", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(recovery["complete"], true);
    for state in &states {
        let config = configured_mode(state).unwrap().unwrap();
        assert_eq!(config.master_node_id.as_deref(), Some("node-c"));
        assert_eq!(
            state
                .get("nodes.primary-handover", "epoch")
                .unwrap()
                .as_deref(),
            Some("2")
        );
    }
}

#[tokio::test]
async fn anchored_graceful_handover_rotates_cluster_anchor_and_preserves_old_anchor_on_failure() {
    let router = Arc::new(RoutedTransport::default());
    let node_ids = ["node-a", "node-b", "node-c"];
    let keys = [
        SigningKey::from_bytes(&[121; 32]),
        SigningKey::from_bytes(&[122; 32]),
        SigningKey::from_bytes(&[123; 32]),
    ];
    let mut states = Vec::new();
    let mut plugins = Vec::new();
    let mut node_secrets = Vec::new();
    let mut credentials = Vec::new();

    for (index, node_id) in node_ids.iter().enumerate() {
        let state = StateStore::open(":memory:").unwrap();
        states.push(state.clone());
        let secrets = Arc::new(TestSecrets::default());
        secrets
            .put(
                IDENTITY_SECRET_NAMESPACE,
                IDENTITY_SECRET_KEY,
                &keys[index].to_bytes(),
            )
            .await
            .unwrap();
        let plugin = Arc::new(NodesPlugin::with_secret_store_and_transport(
            secrets.clone(),
            router.clone(),
        ));
        node_secrets.push(secrets.clone());
        *plugin.state.write().unwrap() = Some(state.clone());
        state
            .put(
                CONFIG_NAMESPACE,
                CONFIG_KEY,
                &serde_json::to_string(&NodeConfiguration {
                    mode: NodeMode::MasterSlave,
                    local_node_id: (*node_id).into(),
                    master_node_id: Some("node-a".into()),
                })
                .unwrap(),
            )
            .unwrap();
        for (peer_index, peer_id) in node_ids.iter().enumerate() {
            if peer_index == index {
                continue;
            }
            let peer = NodePeer {
                node_id: (*peer_id).into(),
                identity_public_key: hex_encode(&keys[peer_index].verifying_key().to_bytes()),
                revoked: false,
            };
            state
                .put(
                    PEERS_NAMESPACE,
                    peer_id,
                    &serde_json::to_string(&peer).unwrap(),
                )
                .unwrap();
            let endpoint = format!("https://{peer_id}.example.test/");
            let credential_key = format!("credential-{peer_id}");
            let token = format!("token-{peer_id}");
            secrets
                .put(
                    TRANSPORT_SECRET_NAMESPACE,
                    &credential_key,
                    token.as_bytes(),
                )
                .await
                .unwrap();
            state
                .put(
                    TRANSPORT_CONFIG_NAMESPACE,
                    peer_id,
                    &serde_json::to_string(&NodeTransportConfiguration {
                        node_id: (*peer_id).into(),
                        endpoint: endpoint.clone(),
                        credential_secret_key: credential_key,
                    })
                    .unwrap(),
                )
                .unwrap();
            credentials.push((endpoint, token));
        }
        plugins.push(plugin);
    }

    let initial_anchor: NodeClusterAnchor = serde_json::from_value(
        plugins[0]
            .invoke(
                "provision_cluster_anchor",
                serde_json::json!({"cluster_id":"home-cluster"}),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(initial_anchor.primary_node_id, "node-a");
    assert_eq!(initial_anchor.membership_revision, 1);

    // 1. Peer refusal/unavailability preserves the old cluster_anchor on primary.
    router.add_target(
        "https://node-b.example.test/",
        "token-node-b",
        plugins[1].clone(),
    );
    let partial = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(partial["committed"], false);
    assert_eq!(partial["old_primary_still_active"], true);
    assert_eq!(
        plugins[0].cluster_anchor().unwrap().unwrap(),
        initial_anchor
    );

    // Bring all nodes online.
    for (index, node_id) in node_ids.iter().enumerate() {
        let endpoint = format!("https://{node_id}.example.test/");
        let token = credentials
            .iter()
            .find(|entry| entry.0 == endpoint)
            .unwrap()
            .1
            .clone();
        router.add_target(&endpoint, &token, plugins[index].clone());
    }

    // 2. Peer with conflicting cluster_anchor refuses prepare and preserves old anchor.
    let mut wrong_anchor = initial_anchor.clone();
    wrong_anchor.cluster_id = "other-cluster".into();
    states[2]
        .put(
            CLUSTER_ANCHOR_NAMESPACE,
            CLUSTER_ANCHOR_KEY,
            &serde_json::to_string(&wrong_anchor).unwrap(),
        )
        .unwrap();
    let refused = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(refused["committed"], false);
    assert_eq!(refused["old_primary_still_active"], true);
    assert_eq!(
        plugins[0].cluster_anchor().unwrap().unwrap(),
        initial_anchor
    );
    assert_eq!(plugins[2].cluster_anchor().unwrap().unwrap(), wrong_anchor);
    states[2]
        .delete(CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY)
        .unwrap();

    // 3. Tampered prepare signature / anchor rotation payload is rejected by peer.
    let valid_prepare = plugins[0].make_prepare("node-b").await.unwrap();
    let mut tampered_prepare = valid_prepare.clone();
    tampered_prepare.signature = "00".repeat(64);
    assert!(
        plugins[1]
            .receive_graceful_prepare(tampered_prepare)
            .await
            .is_err()
    );

    let mut missing_anchor_prepare = valid_prepare.clone();
    missing_anchor_prepare.anchor_rotation = None;
    assert!(
        plugins[0]
            .receive_graceful_prepare(missing_anchor_prepare)
            .await
            .is_err()
    );

    // 4. Successful graceful handover rotates cluster_anchor and membership revision across all nodes.
    let committed = plugins[0]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-b"}),
        )
        .await
        .unwrap();
    assert_eq!(committed["committed"], true);
    assert_eq!(committed["complete"], true);
    assert_eq!(committed["phase"], "active");
    assert_eq!(committed["authority_node_id"], "node-b");

    let expected_key_b = hex_encode(&keys[1].verifying_key().to_bytes());
    let anchor_a = plugins[0].cluster_anchor().unwrap().unwrap();
    let anchor_b = plugins[1].cluster_anchor().unwrap().unwrap();
    let anchor_c = plugins[2].cluster_anchor().unwrap().unwrap();
    assert_eq!(anchor_a, anchor_b);
    assert_eq!(anchor_b, anchor_c);
    assert_eq!(anchor_b.cluster_id, "home-cluster");
    assert_eq!(anchor_b.primary_node_id, "node-b");
    assert_eq!(anchor_b.primary_public_key, expected_key_b);
    assert_eq!(anchor_b.membership_revision, 2);

    for plugin in &plugins {
        let rev = plugin.signed_membership_for_export().unwrap();
        assert_eq!(rev.revision, 2);
        assert_eq!(rev.authority_node_id, "node-b");
        assert_eq!(rev.membership_digest, anchor_b.membership_digest);
    }

    // 5. Invalid commit signature is rejected and preserves the persisted anchor.
    let second_prepare = plugins[1].make_prepare("node-c").await.unwrap();
    let ack_a: handover::Ack = serde_json::from_value(
        plugins[0]
            .receive_graceful_prepare(second_prepare.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    let ack_c: handover::Ack = serde_json::from_value(
        plugins[2]
            .receive_graceful_prepare(second_prepare.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    let bad_commit = handover::Commit {
        prepare: second_prepare,
        acknowledgements: vec![ack_a, ack_c],
        committed_at_unix_seconds: now_unix_seconds().unwrap(),
        primary_signature: "ff".repeat(64),
    };
    assert!(
        plugins[2]
            .receive_graceful_commit(bad_commit.clone())
            .await
            .is_err()
    );
    assert_eq!(plugins[2].cluster_anchor().unwrap().unwrap(), anchor_b);

    // 6. Chained handover from new primary (node-b -> node-c) succeeds with the rotated anchor.
    let chained = plugins[1]
        .invoke(
            "start_graceful_handover",
            serde_json::json!({"replacement_primary_id":"node-c"}),
        )
        .await
        .unwrap();
    assert_eq!(chained["committed"], true);
    assert_eq!(chained["complete"], true);
    assert_eq!(chained["authority_node_id"], "node-c");
    let expected_key_c = hex_encode(&keys[2].verifying_key().to_bytes());
    for plugin in &plugins {
        let anchor = plugin.cluster_anchor().unwrap().unwrap();
        assert_eq!(anchor.primary_node_id, "node-c");
        assert_eq!(anchor.primary_public_key, expected_key_c);
        assert_eq!(anchor.membership_revision, 3);
        let rev = plugin.signed_membership_for_export().unwrap();
        assert_eq!(rev.revision, 3);
        assert_eq!(rev.authority_node_id, "node-c");
    }
}
