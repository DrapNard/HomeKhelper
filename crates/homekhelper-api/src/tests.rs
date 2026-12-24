use super::*;
use axum::body::to_bytes;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use homekhelper_core::{PolicyEvaluationAuthorityContext, PolicyEvaluationAuthorityGuard};
use homekhelper_module_files::FilesPlugin;
use homekhelper_oidc::ReqwestOidcHttpClient;
use homekhelper_plugin_api::{
    MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES, OperationKind, Plugin, PluginMetadata,
    PluginOperation, PluginTier,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct HostFilesAuditTestPlugin;

#[async_trait::async_trait]
impl Plugin for HostFilesAuditTestPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "files.host".into(),
            name: "Host files test".into(),
            version: "0.1.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list".into(),
            title: "List host directory".into(),
            description: "Test host filesystem listing audit.".into(),
            kind: OperationKind::Query,
            capability: "filesystem.host.read".into(),
            input_example: serde_json::json!({"path":"/"}),
        }]
    }

    fn operation_resource(
        &self,
        operation: &str,
        _input: &serde_json::Value,
    ) -> anyhow::Result<String> {
        anyhow::ensure!(operation == "list", "unknown test operation");
        Ok("host-file:/".into())
    }

    async fn invoke(
        &self,
        operation: &str,
        _input: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::ensure!(operation == "list", "unknown test operation");
        Ok(serde_json::json!({"entries":[]}))
    }
}

#[tokio::test]
async fn host_files_listing_requires_session_elevation_and_is_audited() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let administrator = core
        .auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let elevation = core
        .auth
        .issue_host_access_token(administrator.id, &session.token)
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "host-files-audit-allow-read".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("admin".into()),
            resource: "host-file:*".into(),
            action: "filesystem.host.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.plugins
        .register(Arc::new(HostFilesAuditTestPlugin))
        .await
        .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let invoke = |headers| {
        plugin_invoke(
            State(ApiState::new(Arc::clone(&core), false, true)),
            headers,
            Path(("files.host".into(), "list".into())),
            Json(serde_json::json!({"path":"/"})),
        )
    };

    let locked = invoke(headers.clone()).await;
    assert_eq!(locked.status(), StatusCode::FORBIDDEN);
    assert!(core.audit.list(100).unwrap().iter().any(|record| {
        record.resource == "host-file:/"
            && record.action == "filesystem.host.read"
            && !record.allowed
    }));

    headers.insert(
        "x-homekhelper-host-access-token",
        HeaderValue::from_str(&elevation.token).unwrap(),
    );
    let response = invoke(headers).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(core.audit.list(100).unwrap().iter().any(|record| {
        record.resource == "host-file:/"
            && record.action == "filesystem.host.read"
            && record.allowed
            && record.reason == "completed"
    }));
}

#[tokio::test]
async fn own_password_change_requires_csrf_and_current_password_then_revokes_credentials() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "password-owner",
            "Password Owner",
            "current password for owner",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password("password-owner", "current password for owner")
        .unwrap();
    let api_token = core.auth.issue_api_token(user.id).unwrap();
    let state = State(ApiState::new(core.clone(), false, false));
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    let request = || {
        Json(ChangeOwnPasswordRequest {
            current_password: "current password for owner".into(),
            new_password: "replacement password for owner".into(),
        })
    };

    let missing_csrf = change_own_password(state.clone(), headers.clone(), request()).await;
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let wrong_current_password = change_own_password(
        state.clone(),
        headers.clone(),
        Json(ChangeOwnPasswordRequest {
            current_password: "wrong password for owner".into(),
            new_password: "replacement password for owner".into(),
        }),
    )
    .await;
    assert_eq!(wrong_current_password.status(), StatusCode::FORBIDDEN);
    assert!(core.auth.authenticate_session(&session.token).is_ok());

    let changed = change_own_password(state, headers, request()).await;
    assert_eq!(changed.status(), StatusCode::OK);
    let body = to_bytes(changed.into_body(), 1024).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["password_changed"], true);
    assert_eq!(body["sessions_revoked"], true);
    assert!(core.auth.authenticate_session(&session.token).is_err());
    assert!(core.auth.authenticate_api_token(&api_token.token).is_err());
    assert!(
        core.auth
            .authenticate_password("password-owner", "current password for owner")
            .is_err()
    );
    assert!(
        core.auth
            .authenticate_password("password-owner", "replacement password for owner")
            .is_ok()
    );
}

#[test]
fn remote_power_context_uses_mapped_local_uuid_not_source_username() {
    let core = Core::new(StateStore::open(":memory:").unwrap());
    let user = core
        .auth
        .create_user(
            "local-operator",
            "Local Operator",
            "local-operator-password-long-enough",
            false,
        )
        .unwrap();
    let subject = mapped_remote_power_subject(&core, "different-source-name", user.id).unwrap();
    assert_eq!(subject.id, user.id);
    assert_eq!(subject.username, "local-operator");
    assert!(
        mapped_remote_power_subject(&core, "local-operator", uuid::Uuid::new_v4(),).is_err(),
        "a matching username cannot substitute for a missing UUID mapping"
    );

    core.auth
        .update_user(
            "local-operator",
            UserUpdate {
                enabled: Some(false),
                ..UserUpdate::default()
            },
        )
        .unwrap();
    assert!(mapped_remote_power_subject(&core, "different-source-name", user.id).is_err());
}

#[tokio::test]
async fn remote_power_handoff_api_checks_local_acls_audits_and_calls_only_mock_power() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "local-power-operator",
            "Local Power Operator",
            "local-power-operator-password-long-enough",
            false,
        )
        .unwrap();
    for (id, resource) in [
        ("remote-node-power", "node:node-b"),
        ("remote-host-power", "host:power"),
    ] {
        core.policy
            .upsert_rule(&AclRule {
                id: id.into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: resource.into(),
                action: "power.reboot".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
    }
    let source_key = SigningKey::from_bytes(&[141; 32]);
    let node_plugin = Arc::new(RemotePowerHandoffTestPlugin {
        local_user_id: user.id,
        trusted_issuer: homekhelper_module_nodes::NodePeer {
            node_id: "node-a".into(),
            identity_public_key: hex::encode(source_key.verifying_key().to_bytes()),
            revoked: false,
        },
        consumed: AtomicBool::new(false),
    });
    let power_plugin = Arc::new(MockSystemPowerPlugin {
        invocations: AtomicUsize::new(0),
    });
    core.plugins.register(node_plugin).await.unwrap();
    core.plugins.register(power_plugin.clone()).await.unwrap();

    let request_id = uuid::Uuid::new_v4();
    let handoff = signed_test_remote_power_handoff(&source_key, user.id, request_id);
    let state = State(ApiState::new(Arc::clone(&core), false, true));
    let response = remote_power_handoff(
        state.clone(),
        Json(serde_json::to_value(handoff.clone()).unwrap()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["scheduled"], "reboot");
    assert_eq!(payload["node_id"], "node-b");
    assert_eq!(payload["request_id"], request_id.to_string());
    assert_eq!(power_plugin.invocations.load(Ordering::SeqCst), 1);

    let replay = remote_power_handoff(state, Json(serde_json::to_value(handoff).unwrap())).await;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        power_plugin.invocations.load(Ordering::SeqCst),
        1,
        "replay must not reach the power provider"
    );

    let audit = core.audit.list(20).unwrap();
    assert!(audit.iter().any(|record| {
        record.subject == user.username
            && record.resource == "node:node-b"
            && record.action == "power.reboot"
            && record.allowed
            && record.reason.contains(&request_id.to_string())
    }));
    assert!(audit.iter().any(|record| {
        record.subject == user.username
            && record.resource == "node:node-b"
            && record.action == "power.reboot"
            && !record.allowed
            && record.reason.contains("replayed")
    }));
}

#[tokio::test]
async fn remote_power_handoff_uses_https_transport_and_api_with_peer_key_and_acl_checks() {
    use homekhelper_module_nodes::NodeTransport;
    use tokio_rustls::TlsAcceptor;

    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls_root = std::env::temp_dir().join(format!(
        "homekhelper-remote-power-tls-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tls_root).unwrap();
    let certificate_pem = tls_root.join("localhost-ca.pem");
    let certificate_der = tls_root.join("localhost-cert.der");
    let private_key_pem = tls_root.join("localhost-key.pem");
    let private_key_der = tls_root.join("localhost-key.der");
    assert!(
        std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-keyout",
            ])
            .arg(&private_key_pem)
            .arg("-out")
            .arg(&certificate_pem)
            .status()
            .unwrap()
            .success(),
        "openssl is required for the loopback TLS fixture"
    );
    assert!(
        std::process::Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&certificate_pem)
            .args(["-outform", "DER", "-out"])
            .arg(&certificate_der)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        std::process::Command::new("openssl")
            .args(["pkcs8", "-topk8", "-nocrypt", "-in"])
            .arg(&private_key_pem)
            .args(["-outform", "DER", "-out"])
            .arg(&private_key_der)
            .status()
            .unwrap()
            .success()
    );

    let source_key = SigningKey::from_bytes(&[151; 32]);
    let local_subject_id = uuid::Uuid::new_v4();
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "loopback-power-operator",
            "Loopback Power Operator",
            "loopback-power-operator-password-long-enough",
            false,
        )
        .unwrap();
    for (id, resource) in [
        ("loopback-node-power", "node:node-b"),
        ("loopback-host-power", "host:power"),
    ] {
        core.policy
            .upsert_rule(&AclRule {
                id: id.into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: resource.into(),
                action: "power.reboot".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
    }
    let node_plugin = Arc::new(RemotePowerHandoffTestPlugin {
        local_user_id: user.id,
        trusted_issuer: homekhelper_module_nodes::NodePeer {
            node_id: "node-a".into(),
            identity_public_key: hex::encode(source_key.verifying_key().to_bytes()),
            revoked: false,
        },
        consumed: AtomicBool::new(false),
    });
    let power_plugin = Arc::new(MockSystemPowerPlugin {
        invocations: AtomicUsize::new(0),
    });
    core.plugins.register(node_plugin).await.unwrap();
    core.plugins.register(power_plugin.clone()).await.unwrap();

    let certificate =
        rustls::pki_types::CertificateDer::from(std::fs::read(&certificate_der).unwrap());
    let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(std::fs::read(&private_key_der).unwrap()),
    );
    let server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], private_key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(ApiState::new(Arc::clone(&core), false, true));
    let server = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(socket).await else {
                    return;
                };
                let io = hyper_util::rt::TokioIo::new(tls_stream);
                let service = hyper_util::service::TowerToHyperService::new(app);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await;
            });
        }
    });
    let endpoint = url::Url::parse(&format!("https://{address}/")).unwrap();
    let transport =
        homekhelper_module_nodes::HttpsNodeTransport::new_with_custom_ca(Some(&certificate_pem))
            .unwrap();
    let make_handoff = |key: &SigningKey| {
        signed_test_remote_power_handoff(key, local_subject_id, uuid::Uuid::new_v4())
    };

    let successful_handoff = make_handoff(&source_key);
    let result = transport
        .deliver_remote_power_handoff(&endpoint, successful_handoff.clone())
        .await
        .unwrap();
    assert_eq!(result["scheduled"], "reboot");
    assert_eq!(result["node_id"], "node-b");
    assert_eq!(power_plugin.invocations.load(Ordering::SeqCst), 1);

    assert!(
        homekhelper_module_nodes::HttpsNodeTransport::new()
            .unwrap()
            .deliver_remote_power_handoff(&endpoint, make_handoff(&source_key))
            .await
            .is_err(),
        "TLS server certificate must be rooted in the configured peer CA"
    );

    let untrusted_key = SigningKey::from_bytes(&[152; 32]);
    assert!(
        transport
            .deliver_remote_power_handoff(&endpoint, make_handoff(&untrusted_key))
            .await
            .is_err(),
        "the enrolled source node key must sign the authorization"
    );

    assert!(
        transport
            .deliver_remote_power_handoff(&endpoint, successful_handoff)
            .await
            .is_err(),
        "the already-consumed request must be rejected as a replay"
    );

    core.policy.remove_rule("loopback-node-power").unwrap();
    assert!(
        transport
            .deliver_remote_power_handoff(&endpoint, make_handoff(&source_key))
            .await
            .is_err(),
        "the target node ACL must be checked locally"
    );
    core.policy.remove_rule("loopback-host-power").unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "loopback-node-power-restored".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User(user.username.clone()),
            resource: "node:node-b".into(),
            action: "power.reboot".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    assert!(
        transport
            .deliver_remote_power_handoff(&endpoint, make_handoff(&source_key))
            .await
            .is_err(),
        "the target host power ACL must also be checked locally"
    );
    assert_eq!(
        power_plugin.invocations.load(Ordering::SeqCst),
        1,
        "denials, untrusted keys, and replay must never invoke real host power"
    );

    server.abort();
    let _ = core.plugins.shutdown().await;
    std::fs::remove_dir_all(tls_root).unwrap();
}

fn signed_test_remote_power_handoff(
    source_key: &SigningKey,
    source_subject_id: uuid::Uuid,
    request_id: uuid::Uuid,
) -> homekhelper_module_nodes::RemotePowerAuthorizationHandoff {
    use ed25519_dalek::Signer;

    let issued_at_unix_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut handoff = homekhelper_module_nodes::RemotePowerAuthorizationHandoff {
        version: 1,
        issuer_node_id: "node-a".into(),
        audience_node_id: "node-b".into(),
        subject_id: source_subject_id.to_string(),
        subject_username: "source-account-name".into(),
        resource: "node:node-b".into(),
        action: "power.reboot".into(),
        confirmation: "REBOOT NODE node-b".into(),
        request_id: request_id.to_string(),
        issued_at_unix_seconds,
        expires_at_unix_seconds: issued_at_unix_seconds + 30,
        nonce: hex::encode(uuid::Uuid::new_v4().as_bytes()).repeat(2),
        signature: String::new(),
    };
    handoff.signature = hex::encode(
        source_key
            .sign(&homekhelper_module_nodes::remote_power_handoff_signing_bytes(&handoff))
            .to_bytes(),
    );
    handoff
}

#[derive(Default)]
struct StaticInvocationAuthorizer {
    results: BTreeMap<(String, String), bool>,
    calls: Mutex<Vec<(String, String)>>,
}

struct SchedulerOptInFixture {
    plugin_id: &'static str,
    operation_id: &'static str,
    opted_in: bool,
}

#[async_trait]
impl Plugin for SchedulerOptInFixture {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.plugin_id.into(),
            name: "Scheduler fixture".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: self.operation_id.into(),
            title: "Scheduled fixture operation".into(),
            description: "Test only".into(),
            kind: OperationKind::Command,
            capability: if self.plugin_id == "network.external-exposure" {
                "network.exposure.apply".into()
            } else {
                "scheduler.test.run".into()
            },
            input_example: serde_json::json!({}),
        }]
    }

    fn allows_scheduled_operation(&self, operation: &str) -> bool {
        self.opted_in && operation == self.operation_id
    }

    async fn invoke(
        &self,
        _operation: &str,
        _input: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        Ok(serde_json::json!({"ok": true}))
    }
}

fn scheduler_authorizer(core: Arc<Core>, subject: Subject) -> ApiInvocationAuthorizer {
    ApiInvocationAuthorizer { core, subject }
}

fn scheduler_request(
    plugin_id: &str,
    operation_id: &str,
    run_at_unix: u64,
) -> PluginOperationScheduleRequest {
    PluginOperationScheduleRequest {
        plugin_id: plugin_id.into(),
        operation_id: operation_id.into(),
        input: serde_json::json!({}),
        run_at_unix,
    }
}

#[tokio::test]
async fn scheduled_operation_creation_is_acl_bounded_opt_in_and_owner_scoped() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let owner = core
        .auth
        .create_user(
            "schedule-owner",
            "Schedule Owner",
            "owner password long enough",
            false,
        )
        .unwrap();
    let other = core
        .auth
        .create_user(
            "schedule-other",
            "Schedule Other",
            "other password long enough",
            false,
        )
        .unwrap();
    core.plugins
        .register(Arc::new(SchedulerOptInFixture {
            plugin_id: "scheduler.test",
            operation_id: "run",
            opted_in: true,
        }))
        .await
        .unwrap();
    core.plugins
        .register(Arc::new(SchedulerOptInFixture {
            plugin_id: "scheduler.unlisted",
            operation_id: "run",
            opted_in: false,
        }))
        .await
        .unwrap();
    core.plugins
        .register(Arc::new(SchedulerOptInFixture {
            plugin_id: "network.external-exposure",
            operation_id: "enable_pcp_auto_renew",
            opted_in: true,
        }))
        .await
        .unwrap();
    let owner_subject = Subject {
        id: owner.id,
        username: owner.username.clone(),
        groups: owner.groups.clone(),
        roles: owner.roles.clone(),
        capabilities: owner.capabilities.clone(),
    };
    let owner_api = scheduler_authorizer(core.clone(), owner_subject.clone());
    let other_api = scheduler_authorizer(
        core.clone(),
        Subject {
            id: other.id,
            username: other.username.clone(),
            groups: other.groups.clone(),
            roles: other.roles.clone(),
            capabilities: other.capabilities.clone(),
        },
    );
    let allow_rule = AclRule {
        id: "scheduler-test-allow".into(),
        priority: 10,
        subject: homekhelper_core::AclSubject::User(owner.username.clone()),
        resource: "plugin:scheduler.test".into(),
        action: "scheduler.test.run".into(),
        effect: homekhelper_core::AclEffect::Allow,
    };
    let deny_rule = AclRule {
        id: "scheduler-test-deny".into(),
        priority: 20,
        subject: homekhelper_core::AclSubject::User(owner.username.clone()),
        resource: "plugin:scheduler.test".into(),
        action: "scheduler.test.run".into(),
        effect: homekhelper_core::AclEffect::Deny,
    };
    core.policy.upsert_rule(&allow_rule).unwrap();
    core.policy.upsert_rule(&deny_rule).unwrap();
    let future = scheduler_now_unix() + 60;

    assert!(
        owner_api
            .schedule_plugin_operation(scheduler_request("scheduler.test", "run", future))
            .await
            .is_err()
    );
    assert!(core.scheduler.jobs().unwrap().is_empty());
    assert!(core.audit.list(50).unwrap().iter().any(|record| {
        record.subject == owner.username && record.action == "scheduler.schedule" && !record.allowed
    }));

    core.policy.remove_rule(&deny_rule.id).unwrap();
    assert!(
        owner_api
            .schedule_plugin_operation(scheduler_request("scheduler.unlisted", "run", future))
            .await
            .is_err()
    );
    assert!(
        owner_api
            .schedule_plugin_operation(scheduler_request(
                "network.external-exposure",
                "enable_pcp_auto_renew",
                future,
            ))
            .await
            .is_err()
    );
    assert!(
        owner_api
            .schedule_plugin_operation(scheduler_request(
                "scheduler.test",
                "run",
                scheduler_now_unix() - 1
            ))
            .await
            .is_err()
    );
    assert!(
        owner_api
            .schedule_plugin_operation(scheduler_request(
                "scheduler.test",
                "run",
                scheduler_now_unix() + MAX_SCHEDULE_AHEAD_SECONDS + 1,
            ))
            .await
            .is_err()
    );
    let mut oversized_input = scheduler_request("scheduler.test", "run", future);
    oversized_input.input = serde_json::json!({
        "value": "x".repeat(MAX_SCHEDULED_OPERATION_INPUT_BYTES + 1)
    });
    assert!(
        owner_api
            .schedule_plugin_operation(oversized_input)
            .await
            .is_err()
    );
    assert!(core.scheduler.jobs().unwrap().is_empty());

    let job_id = owner_api
        .schedule_plugin_operation(scheduler_request("scheduler.test", "run", future))
        .await
        .unwrap();
    assert_eq!(
        owner_api
            .scheduled_plugin_operation_status(&job_id)
            .await
            .unwrap(),
        Some(ScheduledPluginOperationStatus::Pending)
    );
    assert!(
        other_api
            .scheduled_plugin_operation_status(&job_id)
            .await
            .is_err()
    );
    assert!(
        other_api
            .cancel_scheduled_plugin_operation(&job_id)
            .await
            .is_err()
    );
    assert_eq!(core.scheduler.jobs().unwrap().len(), 1);
    assert!(core.audit.list(50).unwrap().iter().any(|record| {
        record.subject == owner.username
            && record.action == "scheduler.schedule.result"
            && record.allowed
    }));
    let claimed = core.scheduler.claim_due(future).unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, job_id);
    assert!(core.scheduler.claim_due(future).unwrap().is_empty());
    assert_eq!(
        owner_api
            .scheduled_plugin_operation_status(&job_id)
            .await
            .unwrap(),
        Some(ScheduledPluginOperationStatus::Running)
    );
    core.scheduler
        .finish(&job_id, ScheduledJobStatus::Succeeded, future + 1)
        .unwrap();
    assert_eq!(
        owner_api
            .scheduled_plugin_operation_status(&job_id)
            .await
            .unwrap(),
        Some(ScheduledPluginOperationStatus::Succeeded)
    );
    assert_eq!(
        owner_api
            .scheduled_plugin_operation_status("missing-job")
            .await
            .unwrap(),
        None
    );
    core.plugins.shutdown().await.unwrap();
}

#[tokio::test]
async fn scheduled_job_mutations_fail_closed_when_intent_audit_fails() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    let owner = core
        .auth
        .create_user(
            "audit-owner",
            "Audit Owner",
            "owner password long enough",
            false,
        )
        .unwrap();
    core.plugins
        .register(Arc::new(SchedulerOptInFixture {
            plugin_id: "scheduler.test",
            operation_id: "run",
            opted_in: true,
        }))
        .await
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "scheduler-audit-allow".into(),
            priority: 10,
            subject: homekhelper_core::AclSubject::User(owner.username.clone()),
            resource: "plugin:scheduler.test".into(),
            action: "scheduler.test.run".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let authorizer = scheduler_authorizer(
        core.clone(),
        Subject {
            id: owner.id,
            username: owner.username.clone(),
            groups: owner.groups.clone(),
            roles: owner.roles.clone(),
            capabilities: owner.capabilities.clone(),
        },
    );
    store
        .transaction(|transaction| {
            transaction.execute_batch(
                "CREATE TRIGGER reject_audit_writes BEFORE INSERT ON kv \
                 WHEN NEW.namespace = 'audit.records' \
                 BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
            )?;
            Ok(())
        })
        .unwrap();

    assert!(
        authorizer
            .schedule_plugin_operation(scheduler_request(
                "scheduler.test",
                "run",
                scheduler_now_unix() + 60,
            ))
            .await
            .is_err()
    );
    assert!(core.scheduler.jobs().unwrap().is_empty());

    let id = uuid::Uuid::new_v4().to_string();
    core.scheduler
        .schedule(ScheduledJob::pending(
            id.clone(),
            owner.id.to_string(),
            scheduler_now_unix() + 60,
            serde_json::to_value(ScheduledPluginOperation {
                version: ScheduledPluginOperation::VERSION,
                plugin_id: "scheduler.test".into(),
                operation_id: "run".into(),
                resource: "plugin:scheduler.test".into(),
                capability: "scheduler.test.run".into(),
                input: serde_json::json!({}),
            })
            .unwrap(),
        ))
        .unwrap();
    assert!(
        authorizer
            .cancel_scheduled_plugin_operation(&id)
            .await
            .is_err()
    );
    assert_eq!(core.scheduler.jobs().unwrap().len(), 1);
    core.plugins.shutdown().await.unwrap();
}

#[tokio::test]
async fn directory_display_name_edits_require_admin_csrf_and_are_audited() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user("member", "Member", "member password is long enough", false)
        .unwrap();
    core.auth.create_group("family", "Family").unwrap();
    let administrator = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let member = core
        .auth
        .authenticate_password("member", "member password is long enough")
        .unwrap();
    let headers_for = |session: &homekhelper_auth::Session, csrf: bool| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        if csrf {
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(&session.csrf_token).unwrap(),
            );
        }
        headers
    };
    let state = State(ApiState::new(core.clone(), false, true));

    let missing_csrf = update_group(
        state.clone(),
        headers_for(&administrator, false),
        Path("family".into()),
        Json(UpdateGroupRequest {
            display_name: "Household".into(),
            icon: None,
            color: None,
            photo_data_url: None,
        }),
    )
    .await;
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    let member_denied = update_user(
        state.clone(),
        headers_for(&member, true),
        Path("member".into()),
        Json(UpdateUserRequest {
            display_name: Some("Member Changed".into()),
            enabled: None,
            password: None,
            administrator: None,
        }),
    )
    .await;
    assert_eq!(member_denied.status(), StatusCode::FORBIDDEN);

    let group_response = update_group(
        state.clone(),
        headers_for(&administrator, true),
        Path("family".into()),
        Json(UpdateGroupRequest {
            display_name: "Household".into(),
            icon: None,
            color: None,
            photo_data_url: None,
        }),
    )
    .await;
    assert_eq!(group_response.status(), StatusCode::OK);
    let group_body = to_bytes(group_response.into_body(), 4096).await.unwrap();
    let group: homekhelper_auth::GroupRecord = serde_json::from_slice(&group_body).unwrap();
    assert_eq!(group.name, "family");
    assert_eq!(group.display_name, "Household");

    let user_response = update_user(
        state,
        headers_for(&administrator, true),
        Path("member".into()),
        Json(UpdateUserRequest {
            display_name: Some("Member Changed".into()),
            enabled: None,
            password: None,
            administrator: None,
        }),
    )
    .await;
    assert_eq!(user_response.status(), StatusCode::OK);
    let user_body = to_bytes(user_response.into_body(), 4096).await.unwrap();
    let user: homekhelper_auth::UserRecord = serde_json::from_slice(&user_body).unwrap();
    assert_eq!(user.username, "member");
    assert_eq!(user.display_name, "Member Changed");

    let records = core.audit.list(20).unwrap();
    assert!(records.iter().any(|record| {
        record.subject == "admin"
            && record.resource == "group:family"
            && record.action == "groups.update"
            && record.allowed
    }));
    assert!(records.iter().any(|record| {
        record.subject == "admin"
            && record.resource == "user:member"
            && record.action == "users.update"
            && record.allowed
    }));
}

#[tokio::test]
async fn delegated_user_management_cannot_grant_or_take_over_administrator_accounts() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "administrator password is long")
        .unwrap();
    core.auth
        .create_user(
            "operator",
            "User operator",
            "operator password is long enough",
            false,
        )
        .unwrap();
    core.auth
        .create_user(
            "backup-admin",
            "Backup administrator",
            "backup password is long enough",
            true,
        )
        .unwrap();
    core.auth
        .create_group("role-admins", "Role administrators")
        .unwrap();
    for (id, resource) in [
        ("operator-users-manage", "users"),
        ("operator-user-records-manage", "user:*"),
        ("operator-groups-manage", "groups"),
    ] {
        core.policy
            .upsert_rule(&AclRule {
                id: id.into(),
                priority: 100,
                subject: AclSubject::User("operator".into()),
                resource: resource.into(),
                action: if id == "operator-groups-manage" {
                    "groups.manage".into()
                } else {
                    "users.manage".into()
                },
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
    }
    core.policy
        .upsert_rule(&AclRule {
            id: "role-admins-can-manage-account-roles".into(),
            priority: 100,
            subject: AclSubject::Group("role-admins".into()),
            resource: "users".into(),
            action: "users.roles.manage".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let operator = core
        .auth
        .authenticate_password("operator", "operator password is long enough")
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", operator.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&operator.csrf_token).unwrap(),
    );
    let state = State(ApiState::new(core.clone(), false, true));

    let admin_creation = create_user(
        state.clone(),
        headers.clone(),
        Json(CreateUserRequest {
            username: "sneaky-admin".into(),
            display_name: "Sneaky Administrator".into(),
            password: "sneaky administrator password".into(),
            administrator: true,
        }),
    )
    .await;
    assert_eq!(admin_creation.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .list_users()
            .unwrap()
            .iter()
            .all(|user| user.username != "sneaky-admin")
    );

    let self_promotion = update_user(
        state.clone(),
        headers.clone(),
        Path("operator".into()),
        Json(UpdateUserRequest {
            display_name: None,
            enabled: None,
            password: None,
            administrator: Some(true),
        }),
    )
    .await;
    assert_eq!(self_promotion.status(), StatusCode::FORBIDDEN);

    let admin_password_reset = update_user(
        state.clone(),
        headers.clone(),
        Path("backup-admin".into()),
        Json(UpdateUserRequest {
            display_name: None,
            enabled: None,
            password: Some("attacker reset password".into()),
            administrator: None,
        }),
    )
    .await;
    assert_eq!(admin_password_reset.status(), StatusCode::FORBIDDEN);

    let admin_deletion =
        delete_user(state.clone(), headers.clone(), Path("backup-admin".into())).await;
    assert_eq!(admin_deletion.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_password("backup-admin", "backup password is long enough")
            .is_ok()
    );

    let membership = set_membership(
        state.clone(),
        headers.clone(),
        Path("role-admins".into()),
        Json(MembershipRequest {
            username: "operator".into(),
            member: true,
        }),
    )
    .await;
    assert_eq!(membership.status(), StatusCode::FORBIDDEN);
    let membership_replace = set_user_groups(
        state.clone(),
        headers.clone(),
        Path("operator".into()),
        Json(GroupsRequest {
            groups: BTreeSet::from(["role-admins".into()]),
        }),
    )
    .await;
    assert_eq!(membership_replace.status(), StatusCode::FORBIDDEN);

    core.policy
        .upsert_rule(&AclRule {
            id: "operator-privileged-membership-management".into(),
            priority: 100,
            subject: AclSubject::User("operator".into()),
            resource: "group:role-admins".into(),
            action: "groups.privileged-membership.manage".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let authorized_membership = set_user_groups(
        state.clone(),
        headers.clone(),
        Path("operator".into()),
        Json(GroupsRequest {
            groups: BTreeSet::from(["role-admins".into()]),
        }),
    )
    .await;
    assert_eq!(authorized_membership.status(), StatusCode::OK);
    let delegated_promotion = update_user(
        state,
        headers,
        Path("operator".into()),
        Json(UpdateUserRequest {
            display_name: None,
            enabled: None,
            password: None,
            administrator: Some(true),
        }),
    )
    .await;
    assert_eq!(delegated_promotion.status(), StatusCode::OK);
    assert!(
        core.auth
            .list_users()
            .unwrap()
            .iter()
            .find(|user| user.username == "operator")
            .is_some_and(|user| user.roles.contains("administrator"))
    );
}

#[tokio::test]
async fn deleting_user_and_group_clears_acl_before_identifier_can_be_reused() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user(
            "caseuser",
            "Case User",
            "case-user-password-is-long-enough",
            false,
        )
        .unwrap();
    core.auth.create_group("family", "Family").unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "deleted-user-file-access".into(),
            priority: 100,
            subject: AclSubject::User("caseuser".into()),
            resource: "file:/photos".into(),
            action: "file.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "deleted-group-app-access".into(),
            priority: 100,
            subject: AclSubject::Group("family".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();

    let administrator = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&administrator.csrf_token).unwrap(),
    );
    let state = State(ApiState::new(Arc::clone(&core), false, true));

    let user_delete = delete_user(state.clone(), headers.clone(), Path("CaseUser".into())).await;
    assert_eq!(user_delete.status(), StatusCode::NO_CONTENT);
    let group_delete = delete_group(state.clone(), headers.clone(), Path("family".into())).await;
    assert_eq!(group_delete.status(), StatusCode::NO_CONTENT);
    assert!(
        acl_rules_for_subject(&core, &AclSubject::User("caseuser".into()))
            .unwrap()
            .is_empty()
    );
    assert!(
        acl_rules_for_subject(&core, &AclSubject::Group("family".into()))
            .unwrap()
            .is_empty()
    );

    let user_recreated = create_user(
        state.clone(),
        headers.clone(),
        Json(CreateUserRequest {
            username: "caseuser".into(),
            display_name: "Recreated User".into(),
            password: "new-case-user-password-is-long-enough".into(),
            administrator: false,
        }),
    )
    .await;
    assert_eq!(user_recreated.status(), StatusCode::CREATED);
    let group_recreated = create_group(
        state.clone(),
        headers,
        Json(CreateGroupRequest {
            name: "family".into(),
            display_name: "Recreated Family".into(),
        }),
    )
    .await;
    assert_eq!(group_recreated.status(), StatusCode::CREATED);

    core.policy
        .upsert_rule(&AclRule {
            id: "legacy-orphaned-user-access".into(),
            priority: 100,
            subject: AclSubject::User("legacyuser".into()),
            resource: "file:/private".into(),
            action: "file.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "legacy-orphaned-group-access".into(),
            priority: 100,
            subject: AclSubject::Group("legacygroup".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let stale_user_rejected = create_user(
        state.clone(),
        {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token))
                    .unwrap(),
            );
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(&administrator.csrf_token).unwrap(),
            );
            headers
        },
        Json(CreateUserRequest {
            username: "legacyuser".into(),
            display_name: "Legacy User".into(),
            password: "legacy-user-password-is-long-enough".into(),
            administrator: false,
        }),
    )
    .await;
    assert_eq!(stale_user_rejected.status(), StatusCode::CONFLICT);
    let stale_group_rejected = create_group(
        state,
        {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token))
                    .unwrap(),
            );
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(&administrator.csrf_token).unwrap(),
            );
            headers
        },
        Json(CreateGroupRequest {
            name: "legacygroup".into(),
            display_name: "Legacy Group".into(),
        }),
    )
    .await;
    assert_eq!(stale_group_rejected.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn oidc_namespaced_group_can_receive_local_resource_acl() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let administrator = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&administrator.csrf_token).unwrap(),
    );
    let state = State(ApiState::new(Arc::clone(&core), false, true));
    let rule = AclRule {
        id: "authentik-family-jellyfin".into(),
        priority: 100,
        subject: AclSubject::Group("oidc:authentik:family".into()),
        resource: "app:jellyfin".into(),
        action: "app.open".into(),
        effect: homekhelper_core::AclEffect::Allow,
    };
    let response = upsert_acl_rule(state, headers, Json(rule)).await;
    assert_eq!(response.status(), StatusCode::OK);

    let external_user = core
        .auth
        .authenticate_external_identity(
            "https://auth.example",
            "user-123",
            Some("Family User"),
            BTreeSet::from(["oidc:authentik:family".into()]),
        )
        .unwrap();
    let decision = core
        .policy
        .evaluate(
            &external_user.subject,
            &PolicyRequest {
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                context: BTreeMap::new(),
            },
        )
        .await;
    assert!(decision.allowed, "{}", decision.reason);

    assert!(!is_namespaced_oidc_group("oidc:../admin"));
    assert!(!is_namespaced_oidc_group("oidc:provider:group:extra"));
    assert!(!is_namespaced_oidc_group("oidc:Provider:family"));
}

#[tokio::test]
async fn concurrent_user_delete_and_acl_upsert_cannot_leave_a_future_grant() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user(
            "reusable",
            "Reusable",
            "reusable-user-password-is-long-enough",
            false,
        )
        .unwrap();
    let administrator = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&administrator.csrf_token).unwrap(),
    );
    let state = State(ApiState::new(Arc::clone(&core), false, true));
    let not_yet_created_rule = AclRule {
        id: "future-user-grant".into(),
        priority: 100,
        subject: AclSubject::User("futureuser".into()),
        resource: "app:jellyfin".into(),
        action: "app.open".into(),
        effect: homekhelper_core::AclEffect::Allow,
    };
    let missing_subject =
        upsert_acl_rule(state.clone(), headers.clone(), Json(not_yet_created_rule)).await;
    assert_eq!(missing_subject.status(), StatusCode::CONFLICT);
    let future_user = create_user(
        state.clone(),
        headers.clone(),
        Json(CreateUserRequest {
            username: "futureuser".into(),
            display_name: "Future User".into(),
            password: "future-user-password-is-long-enough".into(),
            administrator: false,
        }),
    )
    .await;
    assert_eq!(future_user.status(), StatusCode::CREATED);
    assert!(
        acl_rules_for_subject(&core, &AclSubject::User("futureuser".into()))
            .unwrap()
            .is_empty()
    );

    let rule = AclRule {
        id: "concurrent-reusable-user-grant".into(),
        priority: 100,
        subject: AclSubject::User("reusable".into()),
        resource: "app:jellyfin".into(),
        action: "app.open".into(),
        effect: homekhelper_core::AclEffect::Allow,
    };
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let delete_barrier = Arc::clone(&barrier);
    let delete_state = state.clone();
    let delete_headers = headers.clone();
    let delete = tokio::spawn(async move {
        delete_barrier.wait().await;
        delete_user(delete_state, delete_headers, Path("reusable".into()))
            .await
            .status()
    });
    let upsert_barrier = Arc::clone(&barrier);
    let upsert_state = state.clone();
    let upsert_headers = headers.clone();
    let upsert = tokio::spawn(async move {
        upsert_barrier.wait().await;
        upsert_acl_rule(upsert_state, upsert_headers, Json(rule))
            .await
            .status()
    });
    barrier.wait().await;
    let delete_status = delete.await.unwrap();
    let upsert_status = upsert.await.unwrap();

    assert_eq!(delete_status, StatusCode::NO_CONTENT);
    assert!(matches!(
        upsert_status,
        StatusCode::OK | StatusCode::CONFLICT
    ));
    assert!(
        core.policy
            .rules()
            .unwrap()
            .iter()
            .all(|rule| rule.id != "concurrent-reusable-user-grant")
    );
    let recreated = core
        .auth
        .create_user(
            "reusable",
            "Recreated",
            "recreated-user-password-is-long-enough",
            false,
        )
        .unwrap();
    assert_eq!(recreated.username, "reusable");
    assert!(
        acl_rules_for_subject(&core, &AclSubject::User("reusable".into()))
            .unwrap()
            .is_empty()
    );
}

#[async_trait]
impl InvocationAuthorizer for StaticInvocationAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> anyhow::Result<bool> {
        self.calls
            .lock()
            .unwrap()
            .push((resource.to_owned(), action.to_owned()));
        Ok(self
            .results
            .get(&(resource.to_owned(), action.to_owned()))
            .copied()
            .unwrap_or(false))
    }
}

#[tokio::test]
async fn native_nested_authorization_requirements_use_central_policy_and_deny_missing() {
    let authorizer = Arc::new(StaticInvocationAuthorizer {
        results: BTreeMap::from([(("app:media".into(), "app.view".into()), true)]),
        calls: Mutex::new(Vec::new()),
    });
    let context = InvocationContext::new(Subject::bootstrap_admin(), authorizer.clone());
    let allowed = InvocationAuthorizationRequest {
        resource: "app:media".into(),
        action: "app.view".into(),
    };
    let decisions =
        evaluate_plugin_authorization_requirements(&context, vec![allowed.clone(), allowed])
            .await
            .unwrap();
    assert_eq!(decisions.len(), 1);
    assert!(decisions[0].allowed);
    assert_eq!(authorizer.calls.lock().unwrap().len(), 1);

    let missing = InvocationAuthorizationRequest {
        resource: "share:private".into(),
        action: "share.connect".into(),
    };
    let result = evaluate_plugin_authorization_requirements(&context, vec![missing.clone()]).await;
    assert!(matches!(
        result,
        Err(PluginAuthorizationPreflightError::Denied(denied)) if denied == missing
    ));

    let raid_members = vec![
        InvocationAuthorizationRequest {
            resource: "storage-device:/dev/sdb".into(),
            action: "storage.format".into(),
        },
        InvocationAuthorizationRequest {
            resource: "storage-device:/dev/sdc".into(),
            action: "storage.format".into(),
        },
    ];
    let raid_authorizer = Arc::new(StaticInvocationAuthorizer {
        results: BTreeMap::from([(
            ("storage-device:/dev/sdb".into(), "storage.format".into()),
            true,
        )]),
        calls: Mutex::new(Vec::new()),
    });
    let raid_context = InvocationContext::new(Subject::bootstrap_admin(), raid_authorizer);
    let raid_result =
        evaluate_plugin_authorization_requirements(&raid_context, raid_members.clone()).await;
    assert!(matches!(
        raid_result,
        Err(PluginAuthorizationPreflightError::Denied(denied))
            if denied == raid_members[1]
    ));

    let invalid = InvocationAuthorizationRequest {
        resource: "r".repeat(MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES + 1),
        action: "app.view".into(),
    };
    assert!(matches!(
        evaluate_plugin_authorization_requirements(&context, vec![invalid]).await,
        Err(PluginAuthorizationPreflightError::Invalid(_))
    ));
}

#[tokio::test]
async fn files_rename_requires_central_write_authority_for_existing_and_new_destinations() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-api-files-rename-acl-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(root.join("private/existing.txt"), b"protected destination").unwrap();
    let plugin = FilesPlugin::new(&root);

    for destination in ["private/existing.txt", "private/new.txt"] {
        let input = serde_json::json!({
            "path":"public/report.txt",
            "destination":destination
        });
        let source = plugin.operation_resource("rename", &input).unwrap();
        assert_eq!(source, "file:/public/report.txt");
        let requirements = plugin
            .authorization_requirements("rename", &input)
            .await
            .unwrap();
        assert_eq!(requirements.len(), 1);
        assert_eq!(requirements[0].resource, format!("file:/{destination}"));
        assert_eq!(requirements[0].action, "files.write");

        let authorizer = Arc::new(StaticInvocationAuthorizer {
            results: BTreeMap::from([(
                (format!("file:/{destination}"), "files.write".into()),
                false,
            )]),
            calls: Mutex::new(Vec::new()),
        });
        let context = InvocationContext::new(Subject::bootstrap_admin(), authorizer.clone());
        let result = evaluate_plugin_authorization_requirements(&context, requirements).await;
        assert!(matches!(
            result,
            Err(PluginAuthorizationPreflightError::Denied(denied))
                if denied.resource == format!("file:/{destination}")
                    && denied.action == "files.write"
        ));
        assert_eq!(
            *authorizer.calls.lock().unwrap(),
            vec![(format!("file:/{destination}"), "files.write".into())]
        );
    }

    let new_destination = "private/allowed-new.txt";
    let allowed_requirements = plugin
        .authorization_requirements(
            "rename",
            &serde_json::json!({
                "path":"public/report.txt",
                "destination":new_destination
            }),
        )
        .await
        .unwrap();
    let allowed_authorizer = Arc::new(StaticInvocationAuthorizer {
        results: BTreeMap::from([(
            (format!("file:/{new_destination}"), "files.write".into()),
            true,
        )]),
        calls: Mutex::new(Vec::new()),
    });
    let allowed_context = InvocationContext::new(Subject::bootstrap_admin(), allowed_authorizer);
    let allowed =
        evaluate_plugin_authorization_requirements(&allowed_context, allowed_requirements)
            .await
            .unwrap();
    assert_eq!(allowed.len(), 1);
    assert!(allowed[0].allowed);

    std::fs::remove_dir_all(root).unwrap();
}

fn browser_recovery_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::HOST,
        HeaderValue::from_static("home.test:8443"),
    );
    headers.insert(
        axum::http::header::ORIGIN,
        HeaderValue::from_static("https://home.test:8443"),
    );
    headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    headers
}

async fn begin_browser_recovery_for_test(
    state: ApiState,
    mut headers: HeaderMap,
    username: &str,
    recovery_code: &str,
) -> (HeaderMap, StatusCode) {
    let response = begin_browser_recovery(
        State(state),
        headers.clone(),
        Json(BrowserRecoveryChallengeRequest {
            username: username.into(),
            recovery_code: recovery_code.into(),
        }),
    )
    .await;
    let status = response.status();
    if status.is_success() {
        let cookie = response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .expect("recovery session cookie")
            .to_owned();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let challenge: serde_json::Value = serde_json::from_slice(&body).unwrap();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&cookie).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(challenge["csrf_token"].as_str().unwrap()).unwrap(),
        );
    }
    (headers, status)
}

#[test]
fn catalog_volume_retirement_journal_replays_only_bound_post_purge_phases() {
    let actor_id = uuid::Uuid::new_v4();
    let request_id = uuid::Uuid::new_v4();
    let old_entry = serde_json::json!({"id":"media","revision":3});
    let updated_entry = serde_json::json!({"id":"media","revision":4});
    let receipt = serde_json::json!({"request_id":request_id,"receipt_id":uuid::Uuid::new_v4()});
    let mut journal = CatalogVolumeRetirementJournal {
        request_id,
        actor_id,
        app_id: "media".into(),
        volume_name: "config".into(),
        expected_revision: "a".repeat(64),
        expected_entry: old_entry.clone(),
        updated_entry: updated_entry.clone(),
        declaration: serde_json::json!({"name":"config"}),
        runtime_plugin: "containers.docker".into(),
        phase: "prepared".into(),
        helper_receipt: None,
    };
    assert!(journal.is_bound_to(actor_id, "media", "config", &old_entry));
    assert!(!journal.is_bound_to(uuid::Uuid::new_v4(), "media", "config", &old_entry));
    assert!(!journal.can_resume_catalog_commit(&updated_entry));
    journal.phase = "purged".into();
    journal.helper_receipt = Some(receipt);
    assert!(journal.can_resume_catalog_commit(&updated_entry));
    assert!(!journal.can_resume_catalog_commit(&serde_json::json!({"id":"media","revision":5})));
    journal.phase = "catalog_updated".into();
    assert!(journal.can_resume_catalog_commit(&updated_entry));
    journal.phase = "complete".into();
    assert!(!journal.can_resume_catalog_commit(&updated_entry));
}

#[test]
fn generic_managed_volume_purge_also_requires_app_management_acl() {
    assert_eq!(
        additional_plugin_operation_acl_requirements(
            "containers.docker",
            "purge_managed_volumes",
            &serde_json::json!({"id":"media-app","volumes":[{"name":"config"}]}),
        )
        .unwrap(),
        vec![
            ("app:media-app".into(), "app.manage".into()),
            (
                "storage:workload-volume/media-app/config".into(),
                "storage.manage".into(),
            ),
        ]
    );
    assert_eq!(
        additional_plugin_operation_acl_requirements(
            "containers.podman",
            "purge_managed_volumes",
            &serde_json::json!({"id":"media-app","volumes":[{"name":"config"}]}),
        )
        .unwrap(),
        vec![
            ("app:media-app".into(), "app.manage".into()),
            (
                "storage:workload-volume/media-app/config".into(),
                "storage.manage".into(),
            ),
        ]
    );
    assert!(
        additional_plugin_operation_acl_requirements(
            "containers.docker",
            "purge_managed_volumes",
            &serde_json::json!({"id":"../etc"}),
        )
        .is_err()
    );
    assert!(
        additional_plugin_operation_acl_requirements(
            "containers.docker",
            "list",
            &serde_json::json!({}),
        )
        .unwrap()
        .is_empty()
    );
    for plugin in ["containers.docker", "containers.podman"] {
        assert!(operation_requires_administrator_elevation(
            plugin,
            "purge_managed_volumes",
            &serde_json::json!({"id":"media-app"}),
        ));
        assert!(!operation_requires_administrator_elevation(
            plugin,
            "list",
            &serde_json::json!({}),
        ));
    }
}

#[test]
fn managed_volume_purge_requires_exact_catalog_declarations() {
    let catalog = serde_json::json!([{
        "id": "media",
        "runtime": "docker",
        "package": {
            "deployment": {
                "volumes": [
                    {"name": "config", "mount_path": "/config"},
                    {"name": "library", "mount_path": "/library", "storage_root": "archive"}
                ]
            }
        }
    }]);
    let input = |volumes| serde_json::json!({"id":"media", "volumes":volumes});

    assert!(
        validate_declared_managed_volume_purge_catalog(
            "containers.docker",
            &input(serde_json::json!([{"name":"config", "mount_path":"/config"}])),
            &catalog,
            &serde_json::json!([]),
        )
        .is_ok()
    );
    assert!(validate_declared_managed_volume_purge_catalog(
        "containers.docker",
        &input(serde_json::json!([{"name":"library", "mount_path":"/library", "storage_root":"archive"}])),
        &catalog,
        &serde_json::json!([]),
    )
    .is_ok());

    for (runtime, volumes) in [
        ("containers.docker", serde_json::json!([])),
        (
            "containers.podman",
            serde_json::json!([{"name":"config", "mount_path":"/config"}]),
        ),
        (
            "containers.docker",
            serde_json::json!([{"name":"cache", "mount_path":"/cache"}]),
        ),
        (
            "containers.docker",
            serde_json::json!([{"name":"config", "mount_path":"/elsewhere"}]),
        ),
        (
            "containers.docker",
            serde_json::json!([{"name":"library", "mount_path":"/library", "storage_root":"default"}]),
        ),
        (
            "containers.docker",
            serde_json::json!([
                {"name":"config", "mount_path":"/config"},
                {"name":"config", "mount_path":"/config"}
            ]),
        ),
    ] {
        assert!(
            validate_declared_managed_volume_purge_catalog(
                runtime,
                &input(volumes),
                &catalog,
                &serde_json::json!([]),
            )
            .is_err(),
            "undeclared, empty, duplicate, or wrong-runtime volume purge must be rejected"
        );
    }

    let apfs_catalog = serde_json::json!([{
        "id": "media",
        "runtime": "docker",
        "package": {
            "deployment": {
                "volumes": [{
                    "name": "config",
                    "mount_path": "/config",
                    "apfs": {"volume_id":"managed-apfs"}
                }]
            }
        }
    }]);
    assert!(
        validate_declared_managed_volume_purge_catalog(
            "containers.docker",
            &input(serde_json::json!([{"name":"config", "mount_path":"/config"}])),
            &apfs_catalog,
            &serde_json::json!([]),
        )
        .is_err()
    );

    let shared_catalog = serde_json::json!([
        {
            "id":"media-web", "runtime":"podman",
            "package":{"deployment":{"volumes":[{"name":"database","mount_path":"/data","storage_root":"fast","shared_scope":"media"}]}}
        },
        {
            "id":"media-db", "runtime":"podman",
            "package":{"deployment":{"volumes":[{"name":"database","mount_path":"/var/lib/db","storage_root":"fast","shared_scope":"media"}]}}
        }
    ]);
    let shared_stacks = serde_json::json!([
        {"id":"media", "app_ids":["media-web", "media-db"]}
    ]);
    let shared_input = serde_json::json!({
        "id":"media-web",
        "volumes":[{"name":"database", "mount_path":"/data", "storage_root":"fast", "shared_scope":"media"}],
        "stack_id":"media",
        "stack_confirmation":"PURGE STACK DATA media"
    });
    assert!(
        validate_declared_managed_volume_purge_catalog(
            "containers.podman",
            &shared_input,
            &shared_catalog,
            &shared_stacks,
        )
        .is_ok()
    );
    let mut missing_confirmation = shared_input.clone();
    missing_confirmation
        .as_object_mut()
        .unwrap()
        .remove("stack_confirmation");
    assert!(
        validate_declared_managed_volume_purge_catalog(
            "containers.podman",
            &missing_confirmation,
            &shared_catalog,
            &shared_stacks,
        )
        .is_err()
    );
    let external_reference = serde_json::json!([
        shared_catalog[0].clone(),
        shared_catalog[1].clone(),
        {"id":"other-app", "runtime":"podman", "package":{"deployment":{"volumes":[{"name":"database","mount_path":"/data","storage_root":"fast","shared_scope":"media"}]}}}
    ]);
    assert!(
        validate_declared_managed_volume_purge_catalog(
            "containers.podman",
            &shared_input,
            &external_reference,
            &shared_stacks,
        )
        .is_err()
    );
}

struct TestManagedFileOpener(Arc<AtomicBool>);
struct RevokingCommandPlugin {
    core: Arc<Core>,
    invoked: Arc<AtomicBool>,
    revoke_authorization: bool,
}
struct AuthorityExpiryGuard(Arc<AtomicUsize>);

struct NestedContextCheckPlugin;
struct SchemaGuardTestPlugin(Arc<AtomicBool>);
struct S3StagingAuthorizationTestPlugin(Arc<AtomicUsize>);
struct AppOpenTestPlugin;
struct NodeRoutingTestPlugin;
struct OpenVsCodeControllerTestDouble {
    starts: AtomicUsize,
    stops: AtomicUsize,
    launches: AtomicUsize,
    commits: AtomicUsize,
    outcome: Mutex<OpenVsCodeCommitOutcome>,
}

#[async_trait]
impl OpenVsCodeApiController for OpenVsCodeControllerTestDouble {
    async fn start(
        &self,
        _subject: &str,
        _selected_file: &str,
        _authorizer: Arc<dyn InvocationAuthorizer>,
        _context: TrustedPolicyContext,
    ) -> anyhow::Result<OpenVsCodeApiSession> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(OpenVsCodeApiSession {
            id: "00000000-0000-4000-8000-000000000001".into(),
            origin: "https://editor.example.test".into(),
            launch_url: "https://editor.example.test/launch/once".into(),
            launch_token: "one-time-token".into(),
            expires_in_seconds: 60,
        })
    }

    async fn stop(&self, _id: &str, _subject: &str) -> anyhow::Result<bool> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    async fn relaunch(
        &self,
        id: &str,
        _subject: &str,
        _authorizer: Arc<dyn InvocationAuthorizer>,
        _context: TrustedPolicyContext,
    ) -> anyhow::Result<OpenVsCodeApiSession> {
        self.launches.fetch_add(1, Ordering::SeqCst);
        Ok(OpenVsCodeApiSession {
            id: id.into(),
            origin: "https://editor.example.test".into(),
            launch_url: "https://editor.example.test/?__hk_ticket=reissued-token".into(),
            launch_token: "reissued-token".into(),
            expires_in_seconds: 60,
        })
    }

    async fn commit(
        &self,
        _id: &str,
        _subject: &str,
        _authorizer: Arc<dyn InvocationAuthorizer>,
        _context: TrustedPolicyContext,
    ) -> Result<OpenVsCodeCommitOutcome, OpenVsCodeCommitError> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        Ok(*self.outcome.lock().unwrap())
    }
}

#[derive(Clone)]
struct RecordingApplicationProxy(Arc<Mutex<Vec<ProxyCall>>>);

struct EchoPreparedWebSocket;

#[derive(Clone, Debug)]
struct ProxyCall {
    from_node: bool,
    app_id: String,
    subject: Option<String>,
    method: Method,
    uri: String,
    homekhelper_cookie: bool,
    csrf_header: bool,
    ticket_header: bool,
    body_sha256: Option<String>,
}

impl RecordingApplicationProxy {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    fn calls(&self) -> Vec<ProxyCall> {
        self.0.lock().unwrap().clone()
    }

    fn record(&self, from_node: bool, app_id: &str, subject: Option<String>, request: Request) {
        let call = ProxyCall {
            from_node,
            app_id: app_id.to_owned(),
            subject,
            method: request.method().clone(),
            uri: request.uri().to_string(),
            homekhelper_cookie: request
                .headers()
                .get(axum::http::header::COOKIE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("homekhelper_session=")),
            csrf_header: request.headers().contains_key("x-csrf-token"),
            ticket_header: request.headers().contains_key("x-homekhelper-node-ticket"),
            body_sha256: request
                .extensions()
                .get::<ProxyRequestBodySha256>()
                .map(|digest| digest.digest.clone()),
        };
        self.0.lock().unwrap().push(call);
    }
}

#[async_trait]
impl ApplicationProxyService for RecordingApplicationProxy {
    async fn proxy_browser_request(
        &self,
        app_id: &str,
        subject: Subject,
        _trusted_context: TrustedPolicyContext,
        request: Request,
    ) -> anyhow::Result<Response> {
        self.record(false, app_id, Some(subject.username), request);
        Ok((StatusCode::OK, "browser proxy delegated").into_response())
    }

    async fn proxy_node_request(&self, app_id: &str, request: Request) -> anyhow::Result<Response> {
        self.record(true, app_id, None, request);
        Ok((StatusCode::OK, "node proxy delegated").into_response())
    }

    async fn prepare_browser_websocket(
        &self,
        app_id: &str,
        subject: Subject,
        _trusted_context: TrustedPolicyContext,
        request: Request,
        _protocols: Vec<String>,
    ) -> anyhow::Result<Box<dyn PreparedApplicationWebSocket>> {
        self.record(false, app_id, Some(subject.username), request);
        Ok(Box::new(EchoPreparedWebSocket))
    }
}

#[async_trait]
impl PreparedApplicationWebSocket for EchoPreparedWebSocket {
    fn selected_protocol(&self) -> Option<&str> {
        None
    }

    async fn bridge(self: Box<Self>, mut browser: WebSocket) {
        while let Some(Ok(Message::Text(text))) = browser.recv().await {
            if browser.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
    }
}

#[async_trait]
impl Plugin for NestedContextCheckPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "test.context-check".into(),
            name: "Nested context check".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "check".into(),
            title: "Check nested app permission".into(),
            description: "Ask the central authorizer using this request's verified context.".into(),
            kind: OperationKind::Query,
            capability: "test.invoke".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> anyhow::Result<String> {
        if operation != "check" || input != &serde_json::json!({}) {
            anyhow::bail!("invalid nested context check request")
        }
        Ok("plugin:test.context-check".into())
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> anyhow::Result<serde_json::Value> {
        if operation != "check" || input != serde_json::json!({}) {
            anyhow::bail!("invalid nested context check request")
        }
        Ok(serde_json::json!({
            "allowed": context.can("app:jellyfin", "app.open").await?
        }))
    }
}

#[async_trait]
impl Plugin for SchemaGuardTestPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "test.schema-guard".into(),
            name: "Schema guard test".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "run".into(),
            title: "Run schema test".into(),
            description: "Verify host-side schema rejection.".into(),
            kind: OperationKind::Query,
            capability: "test.invoke".into(),
            input_example: serde_json::json!({"name":"guest"}),
        }]
    }

    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        (operation == "run").then(|| {
            serde_json::json!({
                "type":"object",
                "additionalProperties":false,
                "required":["name"],
                "properties":{"name":{"type":"string"}}
            })
        })
    }

    fn operation_resource(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> anyhow::Result<String> {
        self.0.store(true, Ordering::Release);
        if operation != "run" || !input["name"].is_string() {
            anyhow::bail!("invalid operation resource input")
        }
        Ok("plugin:test.schema-guard".into())
    }

    async fn invoke(
        &self,
        operation: &str,
        input: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        if operation == "run" {
            Ok(input)
        } else {
            anyhow::bail!("unknown operation")
        }
    }
}

#[async_trait]
impl Plugin for S3StagingAuthorizationTestPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.s3".into(),
            name: "S3 staging authorization test".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "staging_status".into(),
                title: "Inspect interrupted restores".into(),
                description: "Read staging status for one backup destination.".into(),
                kind: OperationKind::Query,
                capability: "backup.s3.view".into(),
                input_example: serde_json::json!({"id":"offsite"}),
            },
            PluginOperation {
                id: "discard_staging".into(),
                title: "Discard interrupted restore".into(),
                description: "Remove one confirmed restore staging directory.".into(),
                kind: OperationKind::Command,
                capability: "backup.s3.restore".into(),
                input_example: serde_json::json!({"id":"offsite","staging_id":"0123456789abcdef0123456789abcdef","confirmation":"DISCARD S3 RESTORE STAGING 0123456789abcdef0123456789abcdef"}),
            },
        ]
    }

    fn operation_resource(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> anyhow::Result<String> {
        if !matches!(operation, "staging_status" | "discard_staging")
            || input.get("id").and_then(serde_json::Value::as_str) != Some("offsite")
        {
            anyhow::bail!("invalid S3 recovery operation resource")
        }
        Ok("backup.s3:offsite".into())
    }

    async fn invoke(
        &self,
        operation: &str,
        _input: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.0.fetch_add(1, Ordering::SeqCst);
        match operation {
            "staging_status" => Ok(serde_json::json!([])),
            "discard_staging" => Ok(serde_json::json!({"discarded":true})),
            _ => anyhow::bail!("unknown S3 recovery operation"),
        }
    }
}

#[async_trait]
impl Plugin for AppOpenTestPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "apps.core".into(),
            name: "Apps test".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "resolve_open".into(),
            title: "Resolve app".into(),
            description: "Resolve a launcher for an authorized app.".into(),
            kind: OperationKind::Query,
            capability: "app.open".into(),
            input_example: serde_json::json!({"id":"jellyfin"}),
        }]
    }

    fn operation_resource(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> anyhow::Result<String> {
        if operation != "resolve_open"
            || input.get("id").and_then(serde_json::Value::as_str) != Some("jellyfin")
        {
            anyhow::bail!("invalid app resolve request");
        }
        Ok("app:jellyfin".into())
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> anyhow::Result<serde_json::Value> {
        if operation != "resolve_open" || !context.can("app:jellyfin", "app.open").await? {
            anyhow::bail!("app.open denied");
        }
        Ok(serde_json::json!({
            "id":"jellyfin",
            "name":"Jellyfin",
            "url":"https://media.example.test/",
            "embed_url":null,
            "enabled":true,
            "input_id":input.get("id"),
        }))
    }
}

#[async_trait]
impl Plugin for NodeRoutingTestPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.core".into(),
            name: "Nodes test".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "select_authorized_app_endpoint".into(),
                title: "Select endpoint".into(),
                description: "Select an endpoint and create a signed handoff.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "validate_app_open_handoff".into(),
                title: "Validate handoff".into(),
                description: "Validate and authorize a local app handoff.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({}),
            },
        ]
    }

    fn operation_resource(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> anyhow::Result<String> {
        let resource = input
            .get("resource")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("resource required"))?;
        if !matches!(
            operation,
            "select_authorized_app_endpoint" | "validate_app_open_handoff"
        ) || resource != "app:jellyfin"
        {
            anyhow::bail!("invalid app route operation");
        }
        Ok(resource.into())
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> anyhow::Result<serde_json::Value> {
        match operation {
            "select_authorized_app_endpoint" => {
                if !context.can("app:jellyfin", "app.open").await? {
                    anyhow::bail!("app.open denied");
                }
                Ok(serde_json::json!({
                    "endpoint":"https://media-node.example.test/",
                    "node_id":"node-b",
                    "node_api_origin":"https://node-b.example.test/",
                    "handoff":{
                        "resource":"app:jellyfin",
                        "action":"app.open",
                        "endpoint":"https://media-node.example.test/",
                        "signature":"signed-by-the-node-plugin",
                        "nonce":"test-nonce",
                    }
                }))
            }
            "validate_app_open_handoff" => {
                if input["handoff"]["signature"] != "signed-by-the-node-plugin" {
                    anyhow::bail!("signature invalid");
                }
                if !context.can("app:jellyfin", "app.open").await? {
                    anyhow::bail!("app.open denied");
                }
                Ok(serde_json::json!({
                    "authorized":true,
                    "resource":"app:jellyfin",
                    "action":"app.open",
                    "endpoint":input["handoff"]["endpoint"],
                }))
            }
            _ => anyhow::bail!("unknown app route operation"),
        }
    }
}

struct RemotePowerHandoffTestPlugin {
    local_user_id: uuid::Uuid,
    trusted_issuer: homekhelper_module_nodes::NodePeer,
    consumed: AtomicBool,
}

#[async_trait]
impl Plugin for RemotePowerHandoffTestPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.core".into(),
            name: "Remote power API fixture".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        [
            ("validate_remote_power_handoff_claims", "nodes.view"),
            ("resolve_remote_power_user", "nodes.manage"),
            ("authorize_remote_power_handoff", "power.reboot"),
            ("consume_remote_power_handoff", "power.reboot"),
        ]
        .into_iter()
        .map(|(id, capability)| PluginOperation {
            id: id.into(),
            title: "Remote power fixture".into(),
            description: "API integration test only".into(),
            kind: OperationKind::Command,
            capability: capability.into(),
            input_example: serde_json::json!({}),
        })
        .collect()
    }

    async fn invoke(
        &self,
        operation: &str,
        input: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        match operation {
            "validate_remote_power_handoff_claims" => {
                let handoff: homekhelper_module_nodes::RemotePowerAuthorizationHandoff =
                    serde_json::from_value(
                        input
                            .get("handoff")
                            .cloned()
                            .ok_or_else(|| anyhow::anyhow!("handoff required"))?,
                    )?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                homekhelper_module_nodes::validate_remote_power_handoff(
                    &handoff,
                    &self.trusted_issuer,
                    "node-b",
                    now,
                )?;
                Ok(serde_json::json!({
                    "issuer_node_id":handoff.issuer_node_id,
                    "audience_node_id":handoff.audience_node_id,
                    "subject_id":handoff.subject_id,
                    "subject_username":handoff.subject_username,
                    "resource":handoff.resource,
                    "action":handoff.action,
                    "request_id":handoff.request_id,
                    "confirmation":handoff.confirmation,
                }))
            }
            "resolve_remote_power_user" => Ok(serde_json::json!({
                "target_user_id":self.local_user_id,
            })),
            _ => anyhow::bail!("unknown remote power fixture operation"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> anyhow::Result<serde_json::Value> {
        anyhow::ensure!(context.subject.id == self.local_user_id);
        let handoff = input
            .get("handoff")
            .ok_or_else(|| anyhow::anyhow!("handoff required"))?;
        anyhow::ensure!(handoff["resource"] == "node:node-b");
        anyhow::ensure!(handoff["action"] == "power.reboot");
        anyhow::ensure!(context.can("node:node-b", "power.reboot").await?);
        anyhow::ensure!(context.can("host:power", "power.reboot").await?);
        match operation {
            "authorize_remote_power_handoff" => Ok(serde_json::json!({"authorized":true})),
            "consume_remote_power_handoff" => {
                anyhow::ensure!(
                    !self.consumed.swap(true, Ordering::SeqCst),
                    "handoff replayed"
                );
                Ok(serde_json::json!({"authorized":true}))
            }
            _ => anyhow::bail!("unknown remote power fixture operation"),
        }
    }
}

struct MockSystemPowerPlugin {
    invocations: AtomicUsize,
}

#[async_trait]
impl Plugin for MockSystemPowerPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "system.core".into(),
            name: "Mock system power provider".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        [("reboot", "power.reboot"), ("poweroff", "power.shutdown")]
            .into_iter()
            .map(|(id, capability)| PluginOperation {
                id: id.into(),
                title: "Mock host power action".into(),
                description: "Never contacts the host in API tests".into(),
                kind: OperationKind::Command,
                capability: capability.into(),
                input_example: serde_json::json!({"confirmation":"REBOOT THIS HOST"}),
            })
            .collect()
    }

    fn operation_resource(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> anyhow::Result<String> {
        let confirmation = match operation {
            "reboot" => "REBOOT THIS HOST",
            "poweroff" => "POWER OFF THIS HOST",
            _ => anyhow::bail!("unknown power operation"),
        };
        anyhow::ensure!(input["confirmation"] == confirmation);
        Ok("host:power".into())
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> anyhow::Result<serde_json::Value> {
        let capability = match operation {
            "reboot" if input["confirmation"] == "REBOOT THIS HOST" => "power.reboot",
            "poweroff" if input["confirmation"] == "POWER OFF THIS HOST" => "power.shutdown",
            _ => anyhow::bail!("mock provider rejected untyped power request"),
        };
        anyhow::ensure!(context.can("host:power", capability).await?);
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"scheduled":operation}))
    }
}

#[async_trait]
impl Plugin for TestManagedFileOpener {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "test.file-opener".into(),
            name: "Test file opener".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::FileOpener {
            id: "document.open".into(),
            title: "Open document".into(),
            description: "Open a managed document".into(),
            targets: vec![FileOpenTarget::Managed],
            access: FileOpenAccess::ReadWrite,
            extensions: vec!["pdf".into()],
            operation: "open".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "open".into(),
            title: "Open document".into(),
            description: "Open a managed document".into(),
            kind: OperationKind::Query,
            capability: "documents.open".into(),
            input_example: serde_json::json!({"path":"documents/report.pdf"}),
        }]
    }

    async fn invoke(
        &self,
        _operation: &str,
        _input: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.0.store(true, Ordering::SeqCst);
        Ok(serde_json::json!({"opened":true}))
    }
}

#[async_trait]
impl Plugin for RevokingCommandPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "test.revoking-command".into(),
            name: "Revoking command fixture".into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "commit".into(),
            title: "Commit effect".into(),
            description: "Test command whose permission is revoked during preflight".into(),
            kind: OperationKind::Command,
            capability: "test.effect.commit".into(),
            input_example: serde_json::json!({}),
        }]
    }

    async fn authorization_requirements(
        &self,
        _operation: &str,
        _input: &serde_json::Value,
    ) -> anyhow::Result<Vec<InvocationAuthorizationRequest>> {
        if self.revoke_authorization {
            self.core.policy.remove_rule("test-effect-allow")?;
        }
        Ok(Vec::new())
    }

    async fn invoke(
        &self,
        _operation: &str,
        _input: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.invoked.store(true, Ordering::SeqCst);
        Ok(serde_json::json!({"committed":true}))
    }
}

impl PolicyEvaluationAuthorityGuard for AuthorityExpiryGuard {
    fn id(&self) -> &str {
        "test.authority-expiry"
    }

    fn check_policy_evaluation(
        &self,
        _context: &PolicyEvaluationAuthorityContext,
    ) -> anyhow::Result<()> {
        if self.0.fetch_add(1, Ordering::SeqCst) >= 2 {
            anyhow::bail!("test quorum lease expired before effect dispatch")
        }
        Ok(())
    }
}

#[test]
fn managed_file_openers_require_a_confined_path_and_derive_the_file_acl_resource() {
    let legacy_contribution: UiContribution = serde_json::from_value(serde_json::json!({
        "type":"file_opener",
        "id":"legacy.open",
        "title":"Legacy opener",
        "description":"Old read-only opener",
        "targets":["managed"],
        "extensions":["txt"],
        "operation":"open"
    }))
    .unwrap();
    assert!(matches!(
        legacy_contribution,
        UiContribution::FileOpener {
            access: FileOpenAccess::ReadOnly,
            ..
        }
    ));

    let opener = UiContribution::FileOpener {
        id: "document.open".into(),
        title: "Open document".into(),
        description: "Open a managed document".into(),
        targets: vec![FileOpenTarget::Managed],
        access: FileOpenAccess::ReadOnly,
        extensions: vec!["pdf".into()],
        operation: "open".into(),
    };
    assert_eq!(
        managed_file_opener_resource(
            std::slice::from_ref(&opener),
            "open",
            &serde_json::json!({"path":"documents/manual.pdf"}),
        )
        .unwrap(),
        Some((
            "file:/documents/manual.pdf".into(),
            FileOpenAccess::ReadOnly
        ))
    );
    for path in [
        "",
        "/etc/passwd",
        "../secret",
        "docs/../secret",
        "docs//secret",
    ] {
        assert!(
            managed_file_opener_resource(
                std::slice::from_ref(&opener),
                "open",
                &serde_json::json!({"path":path}),
            )
            .is_err(),
            "unsafe opener path should be rejected: {path:?}"
        );
    }
    assert_eq!(
        managed_file_opener_resource(
            std::slice::from_ref(&opener),
            "other-operation",
            &serde_json::json!({}),
        )
        .unwrap(),
        None
    );

    let editable = UiContribution::FileOpener {
        id: "document.edit".into(),
        title: "Edit document".into(),
        description: "Edit a managed document".into(),
        targets: vec![FileOpenTarget::Managed],
        access: FileOpenAccess::ReadWrite,
        extensions: vec!["pdf".into()],
        operation: "open".into(),
    };
    assert_eq!(
        managed_file_opener_resource(
            &[editable],
            "open",
            &serde_json::json!({"path":"documents/manual.pdf"}),
        )
        .unwrap(),
        Some((
            "file:/documents/manual.pdf".into(),
            FileOpenAccess::ReadWrite
        ))
    );

    let dual_target = UiContribution::FileOpener {
        id: "document.open".into(),
        title: "Open document".into(),
        description: "Open on either file surface".into(),
        targets: vec![FileOpenTarget::Managed, FileOpenTarget::Host],
        access: FileOpenAccess::ReadOnly,
        extensions: vec!["pdf".into()],
        operation: "open".into(),
    };
    assert_eq!(
        managed_file_opener_resource(
            std::slice::from_ref(&dual_target),
            "open",
            &serde_json::json!({"path":"documents/manual.pdf"}),
        )
        .unwrap(),
        Some((
            "file:/documents/manual.pdf".into(),
            FileOpenAccess::ReadOnly
        ))
    );
    assert_eq!(
        host_file_opener_resource(
            std::slice::from_ref(&dual_target),
            "open",
            &serde_json::json!({"path":"documents/manual.pdf"}),
        )
        .unwrap(),
        None
    );
    assert_eq!(
        managed_file_opener_resource(
            std::slice::from_ref(&dual_target),
            "open",
            &serde_json::json!({"path":"/srv/documents/manual.pdf"}),
        )
        .unwrap(),
        None
    );
    assert_eq!(
        host_file_opener_resource(
            std::slice::from_ref(&dual_target),
            "open",
            &serde_json::json!({"path":"/srv/documents/manual.pdf"}),
        )
        .unwrap(),
        Some((
            "host-file:/srv/documents/manual.pdf".into(),
            FileOpenAccess::ReadOnly
        ))
    );
}

#[test]
fn host_file_openers_require_normalized_absolute_paths_and_declared_extensions() {
    let opener = UiContribution::FileOpener {
        id: "document.open".into(),
        title: "Open document".into(),
        description: "Open a host document".into(),
        targets: vec![FileOpenTarget::Host],
        access: FileOpenAccess::ReadOnly,
        extensions: vec!["docx".into(), "pdf".into()],
        operation: "open".into(),
    };
    assert_eq!(
        host_file_opener_resource(
            std::slice::from_ref(&opener),
            "open",
            &serde_json::json!({"path":"/srv/documents/Guide.DOCX"}),
        )
        .unwrap(),
        Some((
            "host-file:/srv/documents/Guide.DOCX".into(),
            FileOpenAccess::ReadOnly
        ))
    );
    for path in [
        "",
        "documents/guide.docx",
        "/srv/documents/../secret.docx",
        "/srv/./documents/guide.docx",
        "/srv/documents/guide.txt",
        "/",
    ] {
        assert!(
            host_file_opener_resource(
                std::slice::from_ref(&opener),
                "open",
                &serde_json::json!({"path":path}),
            )
            .is_err(),
            "unsafe or unsupported host opener path should be rejected: {path:?}"
        );
    }
    assert_eq!(
        host_file_opener_resource(
            std::slice::from_ref(&opener),
            "another-operation",
            &serde_json::json!({}),
        )
        .unwrap(),
        None
    );
}

#[tokio::test]
async fn managed_file_opener_api_requires_file_read_and_write_acls_before_invocation() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let reader = core
        .auth
        .create_user(
            "document-reader",
            "Document Reader",
            "document-reader-password-is-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(reader.id).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    core.policy
        .upsert_rule(&AclRule {
            id: "document-opener-capability".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("document-reader".into()),
            resource: "plugin:test.file-opener".into(),
            action: "documents.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let invoked = Arc::new(AtomicBool::new(false));
    core.plugins
        .register(Arc::new(TestManagedFileOpener(Arc::clone(&invoked))))
        .await
        .unwrap();
    let state = State(ApiState::new(Arc::clone(&core), false, false));
    let headers_for_request = headers.clone();
    let invoke = || {
        plugin_invoke(
            state.clone(),
            headers_for_request.clone(),
            Path(("test.file-opener".into(), "open".into())),
            Json(serde_json::json!({"path":"documents/report.pdf"})),
        )
    };

    let denied_without_read = invoke().await;
    assert_eq!(denied_without_read.status(), StatusCode::FORBIDDEN);
    assert!(!invoked.load(Ordering::SeqCst));

    core.policy
        .upsert_rule(&AclRule {
            id: "document-file-read".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("document-reader".into()),
            resource: "file:/documents/report.pdf".into(),
            action: "file.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let denied_without_write = invoke().await;
    assert_eq!(denied_without_write.status(), StatusCode::FORBIDDEN);
    assert!(!invoked.load(Ordering::SeqCst));

    core.policy
        .upsert_rule(&AclRule {
            id: "document-file-write".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("document-reader".into()),
            resource: "file:/documents/report.pdf".into(),
            action: "file.write".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();

    core.policy
        .upsert_rule(&AclRule {
            id: "document-file-write-deny".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("document-reader".into()),
            resource: "file:/documents/report.pdf".into(),
            action: "file.write".into(),
            effect: homekhelper_core::AclEffect::Deny,
        })
        .unwrap();
    let denied_by_explicit_rule = invoke().await;
    assert_eq!(denied_by_explicit_rule.status(), StatusCode::FORBIDDEN);
    assert!(!invoked.load(Ordering::SeqCst));

    core.policy.remove_rule("document-file-write-deny").unwrap();
    let allowed = invoke().await;
    assert_eq!(allowed.status(), StatusCode::OK);
    assert!(invoked.load(Ordering::SeqCst));
}

#[tokio::test]
async fn command_revalidates_authority_and_all_acl_decisions_after_async_preflight() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "commit-user",
            "Commit User",
            "commit-user-password-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    core.policy
        .upsert_rule(&AclRule {
            id: "test-effect-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("commit-user".into()),
            resource: "plugin:test.revoking-command".into(),
            action: "test.effect.commit".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let invoked = Arc::new(AtomicBool::new(false));
    core.plugins
        .register(Arc::new(RevokingCommandPlugin {
            core: Arc::clone(&core),
            invoked: Arc::clone(&invoked),
            revoke_authorization: true,
        }))
        .await
        .unwrap();
    let response = plugin_invoke(
        State(ApiState::new(Arc::clone(&core), false, false)),
        headers,
        Path(("test.revoking-command".into(), "commit".into())),
        Json(serde_json::json!({})),
    )
    .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!invoked.load(Ordering::SeqCst));
    core.plugins.shutdown().await.unwrap();
}

#[tokio::test]
async fn command_rechecks_quorum_and_fence_guard_before_plugin_effect_dispatch() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "authority-user",
            "Authority User",
            "authority-user-password-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    core.policy
        .upsert_rule(&AclRule {
            id: "test-effect-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("authority-user".into()),
            resource: "plugin:test.revoking-command".into(),
            action: "test.effect.commit".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    core.policy
        .register_evaluation_authority_guard(Arc::new(AuthorityExpiryGuard(Arc::clone(&checks))))
        .unwrap();
    let invoked = Arc::new(AtomicBool::new(false));
    core.plugins
        .register(Arc::new(RevokingCommandPlugin {
            core: Arc::clone(&core),
            invoked: Arc::clone(&invoked),
            revoke_authorization: false,
        }))
        .await
        .unwrap();
    let response = plugin_invoke(
        State(ApiState::new(Arc::clone(&core), false, false)),
        headers,
        Path(("test.revoking-command".into(), "commit".into())),
        Json(serde_json::json!({})),
    )
    .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(checks.load(Ordering::SeqCst), 3);
    assert!(!invoked.load(Ordering::SeqCst));
    core.plugins.shutdown().await.unwrap();
}

#[tokio::test]
async fn openvscode_relaunch_requires_csrf_and_returns_a_fresh_single_use_url() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let _user = core
        .auth
        .create_user(
            "editor-user",
            "Editor User",
            "editor-user-password-long-enough",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password("editor-user", "editor-user-password-long-enough")
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "editor-user-launch".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("editor-user".into()),
            resource: "openvscode".into(),
            action: "openvscode.start".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let controller = Arc::new(OpenVsCodeControllerTestDouble {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
        launches: AtomicUsize::new(0),
        commits: AtomicUsize::new(0),
        outcome: Mutex::new(OpenVsCodeCommitOutcome::Saved),
    });
    let state = State(ApiState::new(core, false, false).with_openvscode(controller.clone()));
    let id = "00000000-0000-4000-8000-000000000001".to_owned();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        format!("homekhelper_session={}", session.token)
            .parse()
            .unwrap(),
    );

    let missing_csrf = relaunch_openvscode(state.clone(), Path(id.clone()), headers.clone()).await;
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(controller.launches.load(Ordering::SeqCst), 0);

    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let response = relaunch_openvscode(state, Path(id), headers).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        payload["launch_url"],
        "https://editor.example.test/?__hk_ticket=reissued-token"
    );
    assert_eq!(controller.launches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn openvscode_commit_requires_csrf_and_reports_conflicts() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "editor-user",
            "Editor User",
            "editor-user-password-long-enough",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password("editor-user", "editor-user-password-long-enough")
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "editor-user-commit".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("editor-user".into()),
            resource: "openvscode".into(),
            action: "openvscode.commit".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let controller = Arc::new(OpenVsCodeControllerTestDouble {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
        launches: AtomicUsize::new(0),
        commits: AtomicUsize::new(0),
        outcome: Mutex::new(OpenVsCodeCommitOutcome::Conflict),
    });
    let state = State(ApiState::new(core, false, false).with_openvscode(controller.clone()));
    let id = uuid::Uuid::new_v4().to_string();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        format!("homekhelper_session={}", session.token)
            .parse()
            .unwrap(),
    );
    let missing_csrf = commit_openvscode(state.clone(), Path(id.clone()), headers.clone()).await;
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(controller.commits.load(Ordering::SeqCst), 0);

    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let response = commit_openvscode(state, Path(id), headers).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["saved"], false);
    assert_eq!(body["conflict"], true);
    assert_eq!(controller.commits.load(Ordering::SeqCst), 1);
    let _ = user;
}

#[tokio::test]
async fn files_core_read_chunk_enforces_acl_and_streams_media_chunks() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-api-files-read-chunk-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(root.join("media")).unwrap();
    let payload = b"%PDF-1.7\nchunked-media-preview-payload";
    std::fs::write(root.join("media/sample.pdf"), payload).unwrap();

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.plugins
        .register(Arc::new(FilesPlugin::new(&root)))
        .await
        .unwrap();
    core.auth
        .create_user(
            "media-reader",
            "Media Reader",
            "media-reader-password-long-enough",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password("media-reader", "media-reader-password-long-enough")
        .unwrap();

    let app = router(ApiState::new(core.clone(), false, false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let cookie = format!("homekhelper_session={}", session.token);

    let denied = client
        .post(format!(
            "http://{address}/api/v1/plugins/files.core/operations/read_chunk"
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", &session.csrf_token)
        .json(&serde_json::json!({
            "path": "media/sample.pdf",
            "offset": 0,
            "limit": 16
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    core.policy
        .upsert_rule(&AclRule {
            id: "allow-media-read".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("media-reader".into()),
            resource: "file:/media/sample.pdf".into(),
            action: "files.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();

    let mut reassembled = Vec::new();
    let mut offset = 0u64;
    loop {
        let response = client
            .post(format!(
                "http://{address}/api/v1/plugins/files.core/operations/read_chunk"
            ))
            .header(axum::http::header::COOKIE, &cookie)
            .header("x-csrf-token", &session.csrf_token)
            .json(&serde_json::json!({
                "path": "media/sample.pdf",
                "offset": offset,
                "limit": 12
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = response.json().await.unwrap();
        let chunk_b64 = body["base64"].as_str().unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(chunk_b64)
            .unwrap();
        reassembled.extend_from_slice(&bytes);
        offset = body["next_offset"].as_u64().unwrap();
        let size = body["size"].as_u64().unwrap();
        assert_eq!(size, payload.len() as u64);
        if offset >= size {
            break;
        }
    }
    assert_eq!(reassembled, payload);

    server.abort();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn openvscode_start_stops_session_when_outcome_audit_fails() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .create_user(
            "editor-start-user",
            "Editor Start User",
            "editor-start-password-long-enough",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password("editor-start-user", "editor-start-password-long-enough")
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "editor-start-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("editor-start-user".into()),
            resource: "openvscode".into(),
            action: "openvscode.start".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let controller = Arc::new(OpenVsCodeControllerTestDouble {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
        launches: AtomicUsize::new(0),
        commits: AtomicUsize::new(0),
        outcome: Mutex::new(OpenVsCodeCommitOutcome::Saved),
    });
    let state = State(ApiState::new(core, false, false).with_openvscode(controller.clone()));
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        format!("homekhelper_session={}", session.token)
            .parse()
            .unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    store
        .transaction(|transaction| {
            transaction.execute_batch(
                "CREATE TRIGGER reject_openvscode_outcome BEFORE INSERT ON kv \
                 WHEN NEW.namespace = 'audit.records' AND \
                      (SELECT COUNT(*) FROM kv WHERE namespace = 'audit.records') >= 1 \
                 BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
            )?;
            Ok(())
        })
        .unwrap();

    let response = start_openvscode(
        state,
        headers,
        Json(OpenVsCodeStartRequest {
            selected_file: "notes/example.txt".into(),
        }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(controller.starts.load(Ordering::SeqCst), 1);
    assert_eq!(controller.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn openvscode_status_distinguishes_configuration_and_account_permission() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .create_user(
            "editor-status-user",
            "Editor Status User",
            "editor-status-password-long-enough",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password("editor-status-user", "editor-status-password-long-enough")
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        format!("homekhelper_session={}", session.token)
            .parse()
            .unwrap(),
    );

    let no_runtime = openvscode_status(
        State(ApiState::new(Arc::clone(&core), false, false)),
        headers.clone(),
    )
    .await;
    assert_eq!(no_runtime.status(), StatusCode::OK);
    let body = to_bytes(no_runtime.into_body(), 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["ready"], false);
    assert_eq!(value["reason"], "not_configured");

    let controller = Arc::new(OpenVsCodeControllerTestDouble {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
        launches: AtomicUsize::new(0),
        commits: AtomicUsize::new(0),
        outcome: Mutex::new(OpenVsCodeCommitOutcome::Saved),
    });
    let state = State(ApiState::new(core.clone(), false, false).with_openvscode(controller));
    let denied = openvscode_status(state.clone(), headers.clone()).await;
    let body = to_bytes(denied.into_body(), 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["ready"], false);
    assert_eq!(value["reason"], "permission_required");

    core.policy
        .upsert_rule(&AclRule {
            id: "editor-status-start".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("editor-status-user".into()),
            resource: "openvscode".into(),
            action: "openvscode.start".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let ready = openvscode_status(state, headers).await;
    let body = to_bytes(ready.into_body(), 1024).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["ready"], true);
    assert_eq!(value["reason"], "ready");
}

#[test]
fn legacy_ui_preferences_default_all_widget_visibility_to_visible() {
    let preferences: UiPreferences = serde_json::from_value(serde_json::json!({
        "nav": {"home": true, "network": true, "files": true, "apps": true, "management": true},
        "widget_order": ["load", "memory", "uptime", "platform"],
        "theme": "light"
    }))
    .unwrap();
    assert!(validate_ui_preferences(&preferences).is_ok());
    assert_eq!(preferences.nav_order, default_nav_order());
    assert_eq!(preferences.accent, "violet");
    assert_eq!(preferences.motion, "full");
    assert!(
        preferences
            .widget_visibility
            .values()
            .all(|visible| *visible)
    );
    let invalid_accent = UiPreferences {
        accent: "unknown".into(),
        ..UiPreferences::default()
    };
    assert_eq!(
        validate_ui_preferences(&invalid_accent),
        Err("accent preference is invalid")
    );
    let invalid_motion = UiPreferences {
        motion: "always".into(),
        ..UiPreferences::default()
    };
    assert_eq!(
        validate_ui_preferences(&invalid_motion),
        Err("motion preference is invalid")
    );
}

#[test]
fn generation_artifact_upload_is_bounded_and_base64_decoded() {
    let result = decode_generation_artifact(GenerationArtifactUpload {
        files: vec![GenerationArtifactUploadFile {
            path: "generation.json".into(),
            data_base64: BASE64.encode(b"{}"),
        }],
    });
    assert!(result.is_ok());
    let files = match result {
        Ok(files) => files,
        Err(_) => unreachable!(),
    };
    assert_eq!(files[0].path, "generation.json");
    assert_eq!(files[0].contents, b"{}");
    assert!(
        decode_generation_artifact(GenerationArtifactUpload {
            files: vec![GenerationArtifactUploadFile {
                path: "generation.json".into(),
                data_base64: "not base64".into(),
            }],
        })
        .is_err()
    );
}
use homekhelper_secrets::{SecretBackendKind, SecretStore};
use homekhelper_state::StateStore;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::JwkSet};
use std::{collections::HashMap, sync::Mutex};

struct UiTestPlugin(&'static str);

#[async_trait]
impl homekhelper_plugin_api::Plugin for UiTestPlugin {
    fn metadata(&self) -> homekhelper_plugin_api::PluginMetadata {
        homekhelper_plugin_api::PluginMetadata {
            id: self.0.into(),
            name: self.0.into(),
            version: "1.0.0".into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: homekhelper_plugin_api::PluginTier::CompileTime,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    fn ui(&self) -> Vec<homekhelper_plugin_api::UiContribution> {
        vec![homekhelper_plugin_api::UiContribution::Page {
            route: format!("/{}", self.0),
            title: self.0.into(),
            icon: "page".into(),
        }]
    }
}

#[tokio::test]
async fn plugin_ui_hides_pages_without_per_plugin_access() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.plugins
        .register(Arc::new(UiTestPlugin("visible.plugin")))
        .await
        .unwrap();
    core.plugins
        .register(Arc::new(UiTestPlugin("hidden.plugin")))
        .await
        .unwrap();
    let user = core
        .auth
        .create_user(
            "limited-ui-user",
            "Limited UI user",
            "limited-ui-user-password-is-long-enough",
            false,
        )
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "limited-ui-visible-plugin".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User(user.username.clone()),
            resource: "plugin:visible.plugin".into(),
            action: "plugin.view".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();

    let pages = visible_plugin_ui(&core, &user.subject(), BTreeMap::new()).await;
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0].0, "visible.plugin");
    let plugins = visible_plugin_metadata(&core, &user.subject(), BTreeMap::new()).await;
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].id, "visible.plugin");
    let statuses = visible_plugin_statuses(&core, &user.subject(), BTreeMap::new()).await;
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].0.id, "visible.plugin");
}

#[derive(Default)]
struct TestExternalPlugins {
    changes: Mutex<Vec<(String, bool)>>,
}

#[async_trait]
impl ExternalPluginController for TestExternalPlugins {
    fn list(&self) -> anyhow::Result<Vec<ExternalPluginStatus>> {
        Ok(vec![ExternalPluginStatus {
            id: "example.wasm".into(),
            name: "Example WASM".into(),
            version: "1.0.0".into(),
            kind: "wasm".into(),
            enabled: true,
            loaded: true,
            dependencies: Vec::new(),
            enabled_dependents: Vec::new(),
            dependencies_ready: true,
        }])
    }

    fn contains(&self, id: &str) -> bool {
        id == "example.wasm"
    }

    async fn set_enabled(&self, id: &str, enabled: bool) -> anyhow::Result<()> {
        self.changes
            .lock()
            .expect("test external plugin lock poisoned")
            .push((id.into(), enabled));
        Ok(())
    }

    fn validate_removal(&self, id: &str) -> anyhow::Result<()> {
        if self.contains(id) {
            Ok(())
        } else {
            anyhow::bail!("plugin is not installed")
        }
    }
}

#[derive(Default)]
struct TestGenerationJobs {
    installs: Mutex<Vec<(String, String, String)>>,
    removals: Mutex<Vec<(String, String)>>,
    core_release_refreshes: Mutex<Vec<String>>,
    core_release_preparations: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl GenerationJobController for TestGenerationJobs {
    fn list(&self) -> anyhow::Result<Vec<GenerationJobStatus>> {
        Ok(Vec::new())
    }

    async fn refresh_core_release(&self, tag: &str) -> anyhow::Result<CoreReleaseRefreshResult> {
        self.core_release_refreshes
            .lock()
            .expect("test core release refresh lock poisoned")
            .push(tag.to_owned());
        Ok(CoreReleaseRefreshResult {
            tag: tag.to_owned(),
            target: "linux-x86_64".into(),
            state: "snapshot_refreshed".into(),
        })
    }

    async fn prepare_core_release(
        &self,
        job_id: &str,
        tag: &str,
    ) -> anyhow::Result<GenerationJobStatus> {
        self.core_release_preparations
            .lock()
            .expect("test core release preparation lock poisoned")
            .push((job_id.to_owned(), tag.to_owned()));
        Ok(GenerationJobStatus {
            id: job_id.to_owned(),
            activate: false,
            core_release_tag: Some(tag.to_owned()),
            state: "staged".into(),
            generation_id: Some("00000000-0000-4000-8000-000000000001".into()),
            message: None,
            plugin_id: None,
            version_requirement: None,
            plugin_operation: None,
        })
    }

    fn plugin_builder_configured(&self) -> bool {
        true
    }

    async fn plugin_catalog(&self) -> anyhow::Result<PluginCatalogSnapshot> {
        let catalog: serde_json::Value = serde_json::from_str(include_str!(
            "../../../examples/plugin-catalog.example.json"
        ))?;
        let packages = catalog["packages"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|package| PluginCatalogPackageSummary {
                id: package["id"].as_str().unwrap_or_default().to_owned(),
                version: package["version"].as_str().unwrap_or_default().to_owned(),
                payload_sha256: package["payload_sha256"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                payload_size_bytes: package["payload_size_bytes"].as_u64().unwrap_or_default(),
                source_repository: package["source_repository"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                source_commit: package["source_commit"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                source_release_tag: package["source_release_tag"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                source_release_asset: package["source_release_asset"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            })
            .collect();
        Ok(PluginCatalogSnapshot {
            sha256: "e".repeat(64),
            generated_at_unix: catalog["generated_at_unix"].as_u64().unwrap_or_default(),
            expires_at_unix: catalog["expires_at_unix"].as_u64().unwrap_or_default(),
            packages,
        })
    }

    async fn install_plugin(
        &self,
        job_id: &str,
        plugin_id: &str,
        version_requirement: &str,
    ) -> anyhow::Result<GenerationJobStatus> {
        self.installs
            .lock()
            .expect("test generation job lock poisoned")
            .push((
                job_id.to_owned(),
                plugin_id.to_owned(),
                version_requirement.to_owned(),
            ));
        Ok(GenerationJobStatus {
            id: job_id.to_owned(),
            activate: true,
            core_release_tag: None,
            state: "building".into(),
            generation_id: None,
            message: None,
            plugin_id: Some(plugin_id.to_owned()),
            version_requirement: Some(version_requirement.to_owned()),
            plugin_operation: Some("install".into()),
        })
    }

    async fn remove_plugin(
        &self,
        job_id: &str,
        plugin_id: &str,
    ) -> anyhow::Result<GenerationJobStatus> {
        self.removals
            .lock()
            .expect("test generation job lock poisoned")
            .push((job_id.to_owned(), plugin_id.to_owned()));
        Ok(GenerationJobStatus {
            id: job_id.to_owned(),
            activate: true,
            core_release_tag: None,
            state: "installing".into(),
            generation_id: None,
            message: None,
            plugin_id: Some(plugin_id.to_owned()),
            version_requirement: None,
            plugin_operation: Some("remove".into()),
        })
    }

    async fn create(&self, _activate: bool) -> anyhow::Result<GenerationJobStatus> {
        anyhow::bail!("unused test operation")
    }

    async fn stage(
        &self,
        _id: &str,
        _files: Vec<GenerationArtifactFile>,
    ) -> anyhow::Result<GenerationJobStatus> {
        anyhow::bail!("unused test operation")
    }

    async fn start(&self, _id: &str) -> anyhow::Result<GenerationJobStatus> {
        anyhow::bail!("unused test operation")
    }
}

fn administrator_headers(core: &Core) -> HeaderMap {
    let administrator = core
        .auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let token = core.auth.issue_api_token(administrator.id).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    headers
}

#[tokio::test]
async fn core_release_refresh_api_is_admin_gated_and_accepts_only_semver_tags() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let admin_session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user("member", "Member", "member password is long enough", false)
        .unwrap();
    let member_session = core
        .auth
        .authenticate_password("member", "member password is long enough")
        .unwrap();
    let generation_jobs = Arc::new(TestGenerationJobs::default());
    let state =
        State(ApiState::new(core, false, true).with_generation_jobs(generation_jobs.clone()));
    let session_headers = |session: &homekhelper_auth::Session| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        headers
    };
    let request = || {
        Json(RefreshCoreReleaseRequest {
            tag: "v1.2.3-rc.1".into(),
        })
    };

    let forbidden =
        refresh_core_release(state.clone(), session_headers(&member_session), request()).await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert!(
        generation_jobs
            .core_release_refreshes
            .lock()
            .unwrap()
            .is_empty()
    );

    let response =
        refresh_core_release(state.clone(), session_headers(&admin_session), request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
        .await
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["tag"], "v1.2.3-rc.1");
    assert_eq!(result["target"], "linux-x86_64");
    assert_eq!(result["state"], "snapshot_refreshed");
    assert_eq!(
        generation_jobs
            .core_release_refreshes
            .lock()
            .unwrap()
            .as_slice(),
        &["v1.2.3-rc.1"]
    );

    let invalid = refresh_core_release(
        state,
        session_headers(&admin_session),
        Json(RefreshCoreReleaseRequest {
            tag: "https://attacker.invalid/v1.2.3".into(),
        }),
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        generation_jobs.core_release_refreshes.lock().unwrap().len(),
        1
    );
}

#[tokio::test]
async fn core_release_prepare_is_admin_gated_and_accepts_only_typed_tags_and_job_ids() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let admin_session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user("member", "Member", "member password is long enough", false)
        .unwrap();
    let member_session = core
        .auth
        .authenticate_password("member", "member password is long enough")
        .unwrap();
    let jobs = Arc::new(TestGenerationJobs::default());
    let state = State(ApiState::new(core, false, true).with_generation_jobs(jobs.clone()));
    let session_headers = |session: &homekhelper_auth::Session| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        headers
    };
    let job_id = "00000000-0000-4000-8000-000000000001";

    let forbidden = prepare_core_release(
        state.clone(),
        session_headers(&member_session),
        Json(PrepareCoreReleaseRequest {
            job_id: job_id.into(),
            tag: "v1.2.3".into(),
        }),
    )
    .await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert!(jobs.core_release_preparations.lock().unwrap().is_empty());

    let staged = prepare_core_release(
        state.clone(),
        session_headers(&admin_session),
        Json(PrepareCoreReleaseRequest {
            job_id: job_id.into(),
            tag: "v1.2.3-rc.1".into(),
        }),
    )
    .await;
    assert_eq!(staged.status(), StatusCode::OK);
    let body = axum::body::to_bytes(staged.into_body(), 8 * 1024)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["tag"], "v1.2.3-rc.1");
    assert_eq!(value["job"]["state"], "staged");

    let invalid = prepare_core_release(
        state.clone(),
        session_headers(&admin_session),
        Json(PrepareCoreReleaseRequest {
            job_id: job_id.into(),
            tag: "https://attacker.invalid/v1.2.3".into(),
        }),
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let invalid_job = prepare_core_release(
        state.clone(),
        session_headers(&admin_session),
        Json(PrepareCoreReleaseRequest {
            job_id: "/var/lib/homekhelper".into(),
            tag: "v1.2.3".into(),
        }),
    )
    .await;
    assert_eq!(invalid_job.status(), StatusCode::BAD_REQUEST);
    assert!(
        serde_json::from_value::<PrepareCoreReleaseRequest>(serde_json::json!({
            "job_id": job_id,
            "tag": "v1.2.3",
            "url": "https://attacker.invalid"
        }))
        .is_err()
    );
    let dispatched = jobs.core_release_preparations.lock().unwrap();
    assert_eq!(
        dispatched.as_slice(),
        &[(job_id.into(), "v1.2.3-rc.1".into())]
    );
}

fn application_proxy_test_state(
    allow: bool,
    proxy: RecordingApplicationProxy,
) -> (ApiState, Session) {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "proxy-user",
            "Proxy User",
            "proxy-user-test-password-long-enough",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password("proxy-user", "proxy-user-test-password-long-enough")
        .unwrap();
    if allow {
        core.policy
            .upsert_rule(&AclRule {
                id: "proxy-user-app-open".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("proxy-user".into()),
                resource: "app:demo".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
    }
    let state = ApiState::new(core, true, false).with_application_proxy(Arc::new(proxy));
    let _ = user;
    (state, session)
}

#[tokio::test]
async fn app_proxy_requires_browser_cookie_and_never_accepts_bearer_only() {
    let proxy = RecordingApplicationProxy::new();
    let (state, _) = application_proxy_test_state(true, proxy.clone());
    let unauthenticated = Request::builder()
        .uri("/api/v1/apps/demo/proxy/")
        .body(Body::empty())
        .unwrap();
    let response =
        app_proxy_browser(state.clone(), "demo".into(), String::new(), unauthenticated).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let bearer_only = Request::builder()
        .uri("/api/v1/apps/demo/proxy/")
        .header(axum::http::header::AUTHORIZATION, "Bearer some-api-token")
        .body(Body::empty())
        .unwrap();
    let response =
        app_proxy_browser(state.clone(), "demo".into(), String::new(), bearer_only).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A bearer header cannot be used as a browser credential even beside a cookie.
    let with_both = Request::builder()
        .uri("/api/v1/apps/demo/proxy/")
        .header(axum::http::header::AUTHORIZATION, "Bearer some-api-token")
        .header(axum::http::header::COOKIE, "homekhelper_session=present")
        .body(Body::empty())
        .unwrap();
    let response = app_proxy_browser(state, "demo".into(), String::new(), with_both).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn app_proxy_checks_app_open_acl_for_every_request() {
    let proxy = RecordingApplicationProxy::new();
    let (state, session) = application_proxy_test_state(false, proxy.clone());
    let request = Request::builder()
        .uri("/api/v1/apps/demo/proxy/index.html")
        .header(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token),
        )
        .body(Body::empty())
        .unwrap();
    let response = app_proxy_browser(state, "demo".into(), "index.html".into(), request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn app_proxy_requires_csrf_for_unsafe_method_and_delegates_valid_request() {
    let proxy = RecordingApplicationProxy::new();
    let (state, session) = application_proxy_test_state(true, proxy.clone());
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/apps/demo/proxy/api/update?mode=fast")
        .header(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token),
        )
        .body(Body::empty())
        .unwrap();
    let response =
        app_proxy_browser(state.clone(), "demo".into(), "api/update".into(), request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(proxy.calls().is_empty());

    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/apps/demo/proxy/api/update?mode=fast")
        .header(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}; app_session=keep", session.token),
        )
        .header("x-csrf-token", session.csrf_token.clone())
        .body(Body::from("payload"))
        .unwrap();
    request.headers_mut().insert(
        "x-homekhelper-node-ticket",
        HeaderValue::from_static("opaque-ticket"),
    );
    let response = app_proxy_browser(state, "demo".into(), "api/update".into(), request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let calls = proxy.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].app_id, "demo");
    assert_eq!(calls[0].subject.as_deref(), Some("proxy-user"));
    assert_eq!(calls[0].method, Method::POST);
    assert_eq!(calls[0].uri, "/api/update?mode=fast");
    assert!(!calls[0].homekhelper_cookie);
    assert!(!calls[0].csrf_header);
    assert!(calls[0].ticket_header);
    assert!(!calls[0].from_node);
    assert_eq!(
        calls[0].body_sha256.as_deref(),
        Some(hex::encode(sha2::Sha256::digest(b"payload")).as_str())
    );
}

#[tokio::test]
async fn app_proxy_rejects_traversal_paths() {
    let proxy = RecordingApplicationProxy::new();
    let (state, session) = application_proxy_test_state(true, proxy.clone());
    let request = Request::builder()
        .uri("/api/v1/apps/demo/proxy/../etc/passwd")
        .header(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token),
        )
        .body(Body::empty())
        .unwrap();
    let response = app_proxy_browser(state, "demo".into(), "../etc/passwd".into(), request).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(proxy.calls().is_empty());
}

#[tokio::test]
async fn browser_websocket_checks_origin_session_acl_and_echoes_frames() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let proxy = RecordingApplicationProxy::new();
    let (state, session) = application_proxy_test_state(true, proxy.clone());
    // Reproduce the reported order: an authorized HTTP app request succeeds first, then a
    // WebSocket for the same app and session must be authorized by the same app.open ACL.
    let http_request = Request::builder()
        .uri("/api/v1/apps/demo/proxy/health?probe=before-websocket")
        .header(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token),
        )
        .body(Body::empty())
        .unwrap();
    let http_response =
        app_proxy_browser(state.clone(), "demo".into(), "health".into(), http_request).await;
    assert_eq!(http_response.status(), StatusCode::OK);
    assert_eq!(proxy.calls().len(), 1);
    assert_eq!(proxy.calls()[0].uri, "/health?probe=before-websocket");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, router(state)).await.unwrap();
    });

    let mut foreign = format!("ws://{address}/api/v1/apps/demo/proxy/socket")
        .into_client_request()
        .unwrap();
    foreign.headers_mut().insert(
        axum::http::header::ORIGIN,
        HeaderValue::from_static("http://foreign.example"),
    );
    foreign.headers_mut().insert(
        axum::http::header::COOKIE,
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    let error = tokio_tungstenite::connect_async(foreign).await.unwrap_err();
    let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
        panic!("foreign WebSocket origin must be rejected during HTTP handshake");
    };
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        proxy.calls().len(),
        1,
        "foreign origin must not invoke the app"
    );

    let mut browser = format!("ws://{address}/api/v1/apps/demo/proxy/socket")
        .into_client_request()
        .unwrap();
    browser.headers_mut().insert(
        axum::http::header::ORIGIN,
        HeaderValue::from_str(&format!("http://{address}")).unwrap(),
    );
    browser.headers_mut().insert(
        axum::http::header::COOKIE,
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(browser).await.unwrap();
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            "api-echo".into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        tokio_tungstenite::tungstenite::Message::Text("api-echo".into())
    );
    assert_eq!(proxy.calls().len(), 2);
    assert!(!proxy.calls()[1].homekhelper_cookie);
    assert_eq!(proxy.calls()[1].app_id, "demo");
    assert_eq!(proxy.calls()[1].subject.as_deref(), Some("proxy-user"));
    assert_eq!(proxy.calls()[1].uri, "/socket");
    server.abort();
}

#[tokio::test]
async fn events_websocket_rejects_cross_site_cookie_handshakes() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let server_core = core.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, router(ApiState::new(server_core, false, false)))
            .await
            .unwrap();
    });

    let mut foreign = format!("ws://{address}/api/v1/events")
        .into_client_request()
        .unwrap();
    foreign.headers_mut().insert(
        axum::http::header::ORIGIN,
        HeaderValue::from_static("http://attacker.example"),
    );
    foreign.headers_mut().insert(
        axum::http::header::COOKIE,
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    let error = tokio_tungstenite::connect_async(foreign).await.unwrap_err();
    let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
        panic!("cross-site event WebSocket must be rejected during HTTP handshake");
    };
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let mut browser = format!("ws://{address}/api/v1/events")
        .into_client_request()
        .unwrap();
    browser.headers_mut().insert(
        axum::http::header::ORIGIN,
        HeaderValue::from_str(&format!("http://{address}")).unwrap(),
    );
    browser.headers_mut().insert(
        axum::http::header::COOKIE,
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(browser).await.unwrap();
    socket.close(None).await.unwrap();
    server.abort();
}

#[test]
fn app_websocket_requires_an_exact_same_origin() {
    let core = Arc::new(Core::new(
        homekhelper_state::StateStore::open(":memory:").unwrap(),
    ));
    let state = ApiState::new(Arc::clone(&core), false, false);
    let mut headers = HeaderMap::new();
    headers.insert(axum::http::header::HOST, "home.local:9080".parse().unwrap());
    headers.insert(
        axum::http::header::ORIGIN,
        "http://home.local:9080".parse().unwrap(),
    );
    assert!(valid_same_origin(&state, &headers));

    headers.insert(
        axum::http::header::ORIGIN,
        "http://home.local.attacker.test:9080".parse().unwrap(),
    );
    assert!(!valid_same_origin(&state, &headers));
    headers.insert(
        axum::http::header::ORIGIN,
        "https://home.local:9080".parse().unwrap(),
    );
    assert!(!valid_same_origin(&state, &headers));
    headers.insert(
        axum::http::header::ORIGIN,
        "http://home.local:9080/elsewhere".parse().unwrap(),
    );
    assert!(!valid_same_origin(&state, &headers));

    let secure_state = ApiState::new(core, false, true);
    headers.insert(
        axum::http::header::ORIGIN,
        "https://home.local:9080".parse().unwrap(),
    );
    assert!(valid_same_origin(&secure_state, &headers));
    headers.remove(axum::http::header::ORIGIN);
    assert!(!valid_same_origin(&secure_state, &headers));
    headers.insert(axum::http::header::ORIGIN, "not an origin".parse().unwrap());
    assert!(!valid_same_origin(&secure_state, &headers));
    headers.insert(
        axum::http::header::ORIGIN,
        "https://home.local:9080".parse().unwrap(),
    );
    headers.append(
        axum::http::header::ORIGIN,
        "https://home.local:9080".parse().unwrap(),
    );
    assert!(!valid_same_origin(&secure_state, &headers));
}

#[tokio::test]
async fn node_proxy_delegates_peer_auth_and_strips_browser_session() {
    let proxy = RecordingApplicationProxy::new();
    let (state, session) = application_proxy_test_state(true, proxy.clone());
    let request = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/node-proxy/apps/demo/health?detail=1")
        .header(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}; app_session=keep", session.token),
        )
        .header("x-homekhelper-node-ticket", "signed-peer-ticket")
        .body(Body::from("payload"))
        .unwrap();
    let response = app_proxy_node(state, "demo".into(), "health".into(), request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let calls = proxy.calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].from_node);
    assert_eq!(calls[0].uri, "/health?detail=1");
    assert!(calls[0].ticket_header);
    assert!(!calls[0].homekhelper_cookie);
    assert_eq!(calls[0].subject, None);
    assert_eq!(
        calls[0].body_sha256.as_deref(),
        Some(hex::encode(sha2::Sha256::digest(b"payload")).as_str())
    );
}

#[test]
fn trusted_policy_context_accepts_only_a_valid_daemon_derived_ip() {
    let mut untrusted_forwarded = HeaderMap::new();
    untrusted_forwarded.insert("x-forwarded-for", "100.64.0.12".parse().unwrap());
    assert!(trusted_policy_context(&untrusted_forwarded).is_empty());

    let mut headers = HeaderMap::new();
    headers.insert(TRUSTED_SOURCE_IP_HEADER, "100.64.0.12".parse().unwrap());
    assert_eq!(
        trusted_policy_context(&headers)
            .get("source_ip")
            .map(String::as_str),
        Some("100.64.0.12")
    );
    headers.insert(TRUSTED_SOURCE_IP_HEADER, "not-an-ip".parse().unwrap());
    assert!(trusted_policy_context(&headers).is_empty());
}

#[tokio::test]
async fn nested_plugin_authorization_receives_only_the_outer_peps_trusted_context() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "context-user",
            "Context User",
            "context-user-password-is-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "nested-context-operation".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("context-user".into()),
            resource: "plugin:test.context-check".into(),
            action: "test.invoke".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "nested-context-app-open".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::Context {
                key: "source_ip".into(),
                value: "100.64.0.12".into(),
            },
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.plugins
        .register(Arc::new(NestedContextCheckPlugin))
        .await
        .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    // A caller-supplied forwarded header alone is ignored by trusted_policy_context and
    // therefore cannot satisfy the app ACL during a nested plugin check.
    headers.insert("x-forwarded-for", "100.64.0.12".parse().unwrap());
    let state = State(ApiState::new(Arc::clone(&core), false, false));
    let response = plugin_invoke(
        state.clone(),
        headers.clone(),
        Path(("test.context-check".into(), "check".into())),
        Json(serde_json::json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["allowed"],
        false
    );

    // This internal header models the value added only by trusted_request_context after
    // validating the socket peer or the configured TLS proxy. The outer PEP and nested check
    // receive the same value.
    headers.insert(TRUSTED_SOURCE_IP_HEADER, "100.64.0.12".parse().unwrap());
    let response = plugin_invoke(
        state.clone(),
        headers,
        Path(("test.context-check".into(), "check".into())),
        Json(serde_json::json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["allowed"],
        true
    );

    core.policy.remove_rule("nested-context-app-open").unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "nested-context-app-open-local".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("context-user".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let mut context_free_headers = HeaderMap::new();
    context_free_headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    let response = plugin_invoke(
        state,
        context_free_headers,
        Path(("test.context-check".into(), "check".into())),
        Json(serde_json::json!({})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["allowed"],
        true
    );
}

#[tokio::test]
async fn plugin_operations_expose_only_validated_input_schema_metadata() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "schema-ui-user",
            "Schema UI User",
            "schema-ui-user-password-is-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "schema-ui-plugin-view".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("schema-ui-user".into()),
            resource: "plugin:test.schema-guard".into(),
            action: "plugin.view".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.plugins
        .register(Arc::new(SchemaGuardTestPlugin(Arc::new(AtomicBool::new(
            false,
        )))))
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );

    let response = plugin_operations(
        State(ApiState::new(core, false, false)),
        headers,
        Path("test.schema-guard".into()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let operations: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(operations[0]["id"], "run");
    assert_eq!(operations[0]["input_schema"]["type"], "object");
    assert_eq!(operations[0]["input_schema"]["required"][0], "name");
    assert_eq!(
        operations[0]["input_schema"]["properties"]["name"]["type"],
        "string"
    );
}

#[tokio::test]
async fn plugin_operations_hide_schema_from_callers_without_plugin_view_access() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "schema-ui-denied",
            "Schema UI Denied",
            "schema-ui-denied-password-is-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    core.plugins
        .register(Arc::new(SchemaGuardTestPlugin(Arc::new(AtomicBool::new(
            false,
        )))))
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );

    let response = plugin_operations(
        State(ApiState::new(core, false, false)),
        headers,
        Path("test.schema-guard".into()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn s3_restore_recovery_http_enforces_browser_csrf_and_plan_acl() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "s3-recovery-browser",
            "S3 Recovery Browser",
            "s3-recovery-browser-password-is-long-enough",
            false,
        )
        .unwrap();
    let session = core
        .auth
        .authenticate_password(
            "s3-recovery-browser",
            "s3-recovery-browser-password-is-long-enough",
        )
        .unwrap();
    let invocations = Arc::new(AtomicUsize::new(0));
    core.plugins
        .register(Arc::new(S3StagingAuthorizationTestPlugin(Arc::clone(
            &invocations,
        ))))
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(ApiState::new(Arc::clone(&core), false, false));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::new();
    let url = |operation: &str| {
        format!("http://{address}/api/v1/plugins/backup.s3/operations/{operation}")
    };
    let request = |operation: &str, include_csrf: bool| {
        let request = client
            .post(url(operation))
            .header(
                reqwest::header::COOKIE,
                format!("homekhelper_session={}", session.token),
            )
            .json(&serde_json::json!({
                "id":"offsite",
                "staging_id":"0123456789abcdef0123456789abcdef",
                "confirmation":"DISCARD S3 RESTORE STAGING 0123456789abcdef0123456789abcdef"
            }));
        if include_csrf {
            request.header("x-csrf-token", &session.csrf_token)
        } else {
            request
        }
    };

    let missing_csrf = request("staging_status", false).send().await.unwrap();
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);

    let no_acl = request("staging_status", true).send().await.unwrap();
    assert_eq!(no_acl.status(), StatusCode::FORBIDDEN);
    assert_eq!(invocations.load(Ordering::SeqCst), 0);

    core.policy
        .upsert_rule(&AclRule {
            id: "s3-recovery-view-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User(user.username.clone()),
            resource: "backup.s3:offsite".into(),
            action: "backup.s3.view".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let status = request("staging_status", true).send().await.unwrap();
    assert_eq!(status.status(), StatusCode::OK);
    assert_eq!(
        status.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!([])
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    let view_only = request("discard_staging", true).send().await.unwrap();
    assert_eq!(view_only.status(), StatusCode::FORBIDDEN);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    core.policy
        .upsert_rule(&AclRule {
            id: "s3-recovery-restore-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User(user.username.clone()),
            resource: "backup.s3:offsite".into(),
            action: "backup.s3.restore".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "s3-recovery-restore-deny".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User(user.username.clone()),
            resource: "backup.s3:offsite".into(),
            action: "backup.s3.restore".into(),
            effect: homekhelper_core::AclEffect::Deny,
        })
        .unwrap();
    let denied_by_policy = request("discard_staging", true).send().await.unwrap();
    assert_eq!(denied_by_policy.status(), StatusCode::FORBIDDEN);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    core.policy.remove_rule("s3-recovery-restore-deny").unwrap();
    let discarded = request("discard_staging", true).send().await.unwrap();
    assert_eq!(discarded.status(), StatusCode::OK);
    assert_eq!(
        discarded.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!({"discarded":true})
    );
    assert_eq!(invocations.load(Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn declared_plugin_schema_rejects_input_before_resource_resolution() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "schema-user",
            "Schema User",
            "schema-user-password-is-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "schema-guard-operation".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("schema-user".into()),
            resource: "plugin:test.schema-guard".into(),
            action: "test.invoke".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let resource_was_resolved = Arc::new(AtomicBool::new(false));
    core.plugins
        .register(Arc::new(SchemaGuardTestPlugin(Arc::clone(
            &resource_was_resolved,
        ))))
        .await
        .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    let state = State(ApiState::new(Arc::clone(&core), false, false));
    let response = plugin_invoke(
        state.clone(),
        headers.clone(),
        Path(("test.schema-guard".into(), "run".into())),
        Json(serde_json::json!({"name":true})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!resource_was_resolved.load(Ordering::Acquire));

    let response = plugin_invoke(
        state,
        headers,
        Path(("test.schema-guard".into(), "run".into())),
        Json(serde_json::json!({"name":"guest"})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(resource_was_resolved.load(Ordering::Acquire));
}

#[tokio::test]
async fn browser_app_open_returns_one_use_post_route_without_token_in_url() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "route-user",
            "Route User",
            "route-user-password-is-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "route-app-open".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("route-user".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.plugins
        .register(Arc::new(AppOpenTestPlugin))
        .await
        .unwrap();
    core.plugins
        .register(Arc::new(NodeRoutingTestPlugin))
        .await
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    let response = app_open(
        State(ApiState::new(Arc::clone(&core), false, true)),
        headers,
        Path("jellyfin".into()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["mode"], "handoff");
    assert_eq!(
        payload["redemption_url"],
        "https://node-b.example.test/api/v1/apps/jellyfin/redeem"
    );
    assert_eq!(
        payload["handoff"]["endpoint"],
        "https://media-node.example.test/"
    );
    assert!(!payload["redemption_url"].as_str().unwrap().contains('?'));
    assert!(
        !payload["redemption_url"]
            .as_str()
            .unwrap()
            .contains("signature")
    );
}

#[tokio::test]
async fn destination_app_redemption_uses_local_account_and_acl() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "route-user",
            "Route User",
            "route-user-password-is-long-enough",
            false,
        )
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "destination-app-open".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("route-user".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.plugins
        .register(Arc::new(NodeRoutingTestPlugin))
        .await
        .unwrap();
    let handoff = serde_json::json!({
        "version":1,
        "issuer_node_id":"node-a",
        "audience_node_id":"node-b",
        "subject_id":user.id,
        "subject_username":"route-user",
        "resource":"app:jellyfin",
        "endpoint":"https://media-node.example.test/",
        "action":"app.open",
        "issued_at_unix_seconds":1,
        "expires_at_unix_seconds":31,
        "nonce":"ab".repeat(32),
        "signature":"signed-by-the-node-plugin",
    });
    let response = redeem_app_open(
        State(ApiState::new(Arc::clone(&core), false, true)),
        HeaderMap::new(),
        Path("jellyfin".into()),
        Form(AppOpenRedemptionForm {
            handoff: serde_json::to_string(&handoff).unwrap(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::LOCATION)
            .unwrap(),
        "https://media-node.example.test/"
    );

    let mut invalid_signature = handoff.clone();
    invalid_signature["signature"] = serde_json::json!("invalid");
    let invalid_response = redeem_app_open(
        State(ApiState::new(Arc::clone(&core), false, true)),
        HeaderMap::new(),
        Path("jellyfin".into()),
        Form(AppOpenRedemptionForm {
            handoff: serde_json::to_string(&invalid_signature).unwrap(),
        }),
    )
    .await;
    assert_eq!(invalid_response.status(), StatusCode::FORBIDDEN);
    let invalid_body = axum::body::to_bytes(invalid_response.into_body(), usize::MAX)
        .await
        .unwrap();

    let mut missing_local_account = handoff.clone();
    missing_local_account["subject_username"] = serde_json::json!("not-a-local-user");
    let missing_response = redeem_app_open(
        State(ApiState::new(Arc::clone(&core), false, true)),
        HeaderMap::new(),
        Path("jellyfin".into()),
        Form(AppOpenRedemptionForm {
            handoff: serde_json::to_string(&missing_local_account).unwrap(),
        }),
    )
    .await;
    assert_eq!(missing_response.status(), StatusCode::FORBIDDEN);
    let missing_body = axum::body::to_bytes(missing_response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(missing_body, invalid_body);

    core.auth
        .create_user(
            "disabled-route-user",
            "Disabled Route User",
            "disabled-route-user-password-long-enough",
            false,
        )
        .unwrap();
    core.auth
        .update_user(
            "disabled-route-user",
            UserUpdate {
                enabled: Some(false),
                ..UserUpdate::default()
            },
        )
        .unwrap();
    let mut disabled_local_account = handoff.clone();
    disabled_local_account["subject_username"] = serde_json::json!("disabled-route-user");
    let disabled_response = redeem_app_open(
        State(ApiState::new(Arc::clone(&core), false, true)),
        HeaderMap::new(),
        Path("jellyfin".into()),
        Form(AppOpenRedemptionForm {
            handoff: serde_json::to_string(&disabled_local_account).unwrap(),
        }),
    )
    .await;
    assert_eq!(disabled_response.status(), StatusCode::FORBIDDEN);
    let disabled_body = axum::body::to_bytes(disabled_response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(disabled_body, invalid_body);

    core.policy.remove_rule("destination-app-open").unwrap();
    let denied = redeem_app_open(
        State(ApiState::new(core, false, true)),
        HeaderMap::new(),
        Path("jellyfin".into()),
        Form(AppOpenRedemptionForm {
            handoff: serde_json::to_string(&handoff).unwrap(),
        }),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
}

#[test]
fn external_proxy_context_requires_an_exact_trusted_peer_and_one_address() {
    let proxy = "127.0.0.1".parse().unwrap();
    assert_eq!(
        trusted_source_from_peer(true, &[proxy], proxy, Some("100.64.0.12")),
        Some("100.64.0.12".parse().unwrap())
    );
    assert!(trusted_source_from_peer(true, &[], proxy, Some("100.64.0.12")).is_none());
    assert!(
        trusted_source_from_peer(true, &[proxy], proxy, Some("100.64.0.12, 127.0.0.1")).is_none()
    );
    assert!(trusted_source_from_peer(true, &[], "100.64.0.2".parse().unwrap(), None).is_none());
}

#[tokio::test]
async fn policy_diagnostic_rejects_caller_supplied_trusted_context() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "diagnostic-user",
            "Diagnostic user",
            "diagnostic-user-password-is-long-enough",
            false,
        )
        .unwrap();
    let token = core.auth.issue_api_token(user.id).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", token.token).parse().unwrap(),
    );
    core.policy
        .upsert_rule(&AclRule {
            id: "diagnostic-access".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("diagnostic-user".into()),
            resource: "policy".into(),
            action: "policy.manage".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "network-context-only".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::Context {
                key: "source_ip".into(),
                value: "100.64.0.12".into(),
            },
            resource: "diagnostic:network".into(),
            action: "diagnostic.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let response = policy_check(
        State(ApiState::new(core, false, false)),
        headers,
        Json(PolicyRequest {
            resource: "diagnostic:network".into(),
            action: "diagnostic.read".into(),
            context: [("source_ip".into(), "100.64.0.12".into())]
                .into_iter()
                .collect(),
        }),
    )
    .await;
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .unwrap();
    let decision: homekhelper_core::PolicyDecision = serde_json::from_slice(&body).unwrap();
    assert!(!decision.allowed);
}

#[tokio::test]
async fn hsts_is_sent_only_for_explicit_external_tls() {
    let tls = security_headers(StatusCode::OK.into_response(), true).await;
    assert_eq!(
        tls.headers()
            .get("strict-transport-security")
            .and_then(|value| value.to_str().ok()),
        Some("max-age=15552000")
    );
    let loopback = security_headers(StatusCode::OK.into_response(), false).await;
    assert!(!loopback.headers().contains_key("strict-transport-security"));
}

#[tokio::test]
async fn external_plugin_lifecycle_requires_an_existing_admin_managed_extension() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let headers = administrator_headers(&core);
    let controller = Arc::new(TestExternalPlugins::default());
    let state =
        ApiState::new(Arc::clone(&core), false, false).with_external_plugins(controller.clone());

    let changed = set_external_plugin_enabled(
        State(state.clone()),
        headers.clone(),
        Path("example.wasm".into()),
        Json(ExternalPluginEnabledRequest { enabled: false }),
    )
    .await;
    assert_eq!(changed.status(), StatusCode::OK);
    assert_eq!(
        controller
            .changes
            .lock()
            .expect("test external plugin lock poisoned")
            .as_slice(),
        &[("example.wasm".into(), false)]
    );

    let unknown = set_external_plugin_enabled(
        State(state),
        headers,
        Path("unknown.wasm".into()),
        Json(ExternalPluginEnabledRequest { enabled: true }),
    )
    .await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn health_requires_a_ready_state_store() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let response = health(State(ApiState::new(core, false, false))).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn browser_recovery_consumes_local_code_without_creating_a_session() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let old_session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let old_api_token = core.auth.issue_api_token(user.id).unwrap();
    let old_elevation = core
        .auth
        .issue_host_access_token(user.id, &old_session.token)
        .unwrap();
    let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
    let state = ApiState::new(core.clone(), false, true);
    let mut stripped_proxy_port = browser_recovery_headers();
    stripped_proxy_port.insert(
        axum::http::header::HOST,
        HeaderValue::from_static("home.test"),
    );
    let rejected_stripped_port = begin_browser_recovery(
        State(state.clone()),
        stripped_proxy_port,
        Json(BrowserRecoveryChallengeRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
        }),
    )
    .await;
    assert_eq!(rejected_stripped_port.status(), StatusCode::FORBIDDEN);

    let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
        state.clone(),
        browser_recovery_headers(),
        "admin",
        &recovery_code,
    )
    .await;
    assert_eq!(challenge_status, StatusCode::OK);

    let mut csrf_wrong = recovery_headers.clone();
    csrf_wrong.insert(
        "x-csrf-token",
        HeaderValue::from_static("invalid-recovery-csrf"),
    );
    let rejected_wrong_csrf = recover_password(
        State(state.clone()),
        csrf_wrong,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(rejected_wrong_csrf.status(), StatusCode::UNAUTHORIZED);

    let mut csrf_missing = recovery_headers.clone();
    csrf_missing.remove("x-csrf-token");
    let rejected_missing_csrf = recover_password(
        State(state.clone()),
        csrf_missing,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(rejected_missing_csrf.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok(),
        "rejected CSRF attempts must not change the password"
    );
    assert!(
        core.auth.authenticate_session(&old_session.token).is_ok(),
        "rejected CSRF attempts must not revoke the current session"
    );

    let response = recover_password(
        State(state.clone()),
        recovery_headers.clone(),
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .contains_key(axum::http::header::SET_COOKIE)
    );
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_err()
    );
    assert!(
        core.auth
            .authenticate_password("admin", "a replacement password long enough")
            .is_ok()
    );
    assert!(core.auth.authenticate_session(&old_session.token).is_err());
    assert!(
        core.auth
            .authenticate_api_token(&old_api_token.token)
            .is_err()
    );
    assert!(
        core.auth
            .authenticate_host_access_token(&old_session.token, &old_elevation.token)
            .is_err()
    );
    let replay = recover_password(
        State(state),
        recovery_headers,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code,
            new_password: "another replacement password".into(),
        }),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn browser_recovery_fails_closed_when_intent_audit_is_unavailable() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
    let state = ApiState::new(core.clone(), false, true);
    let headers = browser_recovery_headers();

    store
        .transaction(|transaction| {
            transaction.execute_batch(
                "CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON kv \
                 WHEN NEW.namespace = 'audit.records' \
                 BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
            )?;
            Ok(())
        })
        .unwrap();
    let failed_challenge = begin_browser_recovery(
        State(state.clone()),
        headers.clone(),
        Json(BrowserRecoveryChallengeRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
        }),
    )
    .await;
    assert_eq!(failed_challenge.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );
    assert_eq!(
        core.state
            .list("auth.browser-recovery-sessions")
            .unwrap()
            .len(),
        0
    );

    store
        .transaction(|transaction| {
            transaction.execute_batch("DROP TRIGGER reject_recovery_audit;")?;
            Ok(())
        })
        .unwrap();
    let (recovery_headers, challenge_status) =
        begin_browser_recovery_for_test(state.clone(), headers, "admin", &recovery_code).await;
    assert_eq!(challenge_status, StatusCode::OK);

    store
        .transaction(|transaction| {
            transaction.execute_batch(
                "CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON kv \
                 WHEN NEW.namespace = 'audit.records' \
                 BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
            )?;
            Ok(())
        })
        .unwrap();
    let failed_reset = recover_password(
        State(state.clone()),
        recovery_headers.clone(),
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(failed_reset.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );

    store
        .transaction(|transaction| {
            transaction.execute_batch("DROP TRIGGER reject_recovery_audit;")?;
            Ok(())
        })
        .unwrap();
    let recovered = recover_password(
        State(state),
        recovery_headers,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code,
            new_password: "replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert!(
        core.auth
            .authenticate_password("admin", "replacement password long enough")
            .is_ok()
    );
}

#[tokio::test]
async fn browser_recovery_rejects_a_wrong_code_without_disclosing_account_state() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let response = begin_browser_recovery(
        State(ApiState::new(core, false, true)),
        browser_recovery_headers(),
        Json(BrowserRecoveryChallengeRequest {
            username: "admin".into(),
            recovery_code: "0".repeat(64),
        }),
    )
    .await;

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        error["error"],
        "recovery code is invalid, expired, or already in use"
    );
}

#[tokio::test]
async fn browser_recovery_rejects_expired_code_and_commits_its_removal() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
    let recovery_records = core.state.list("auth.browser-recovery-codes").unwrap();
    let (code_hash, value) = recovery_records.first().unwrap();
    let mut expired: serde_json::Value = serde_json::from_str(value).unwrap();
    expired["expires_at_unix"] = serde_json::json!(0);
    core.state
        .put(
            "auth.browser-recovery-codes",
            code_hash,
            &serde_json::to_string(&expired).unwrap(),
        )
        .unwrap();

    let response = begin_browser_recovery(
        State(ApiState::new(core.clone(), false, true)),
        browser_recovery_headers(),
        Json(BrowserRecoveryChallengeRequest {
            username: "admin".into(),
            recovery_code,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );
    assert!(
        core.auth
            .authenticate_password("admin", "a replacement password long enough")
            .is_err()
    );
    assert!(
        core.state
            .list("auth.browser-recovery-codes")
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn browser_recovery_refuses_http_before_consuming_the_local_code() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
    let response = begin_browser_recovery(
        State(ApiState::new(core.clone(), false, false)),
        browser_recovery_headers(),
        Json(BrowserRecoveryChallengeRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );
    let state = ApiState::new(core, false, true);
    let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
        state.clone(),
        browser_recovery_headers(),
        "admin",
        &recovery_code,
    )
    .await;
    assert_eq!(challenge_status, StatusCode::OK);
    let retry = recover_password(
        State(state),
        recovery_headers,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code,
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(retry.status(), StatusCode::OK);
}

#[tokio::test]
async fn browser_recovery_rejects_cross_origin_and_forwarded_scheme_spoofing_without_consuming_code()
 {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
    let state = ApiState::new(core.clone(), false, true);
    let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
        state.clone(),
        browser_recovery_headers(),
        "admin",
        &recovery_code,
    )
    .await;
    assert_eq!(challenge_status, StatusCode::OK);

    let mut hostile_origin = recovery_headers.clone();
    hostile_origin.insert(
        axum::http::header::ORIGIN,
        HeaderValue::from_static("https://attacker.test"),
    );
    hostile_origin.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    let response = recover_password(
        State(ApiState::new(core.clone(), false, false)),
        hostile_origin,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );

    let mut cross_site = recovery_headers.clone();
    cross_site.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    let response = recover_password(
        State(state.clone()),
        cross_site,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // A proxy's X-Forwarded-Proto is not treated as authority. HTTPS is accepted only when
    // the daemon is configured for external TLS and the browser origin matches Host.
    let mut https_through_proxy = recovery_headers;
    https_through_proxy.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    let response = recover_password(
        State(state),
        https_through_proxy,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code,
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        core.auth
            .authenticate_password("admin", "a replacement password long enough")
            .is_ok()
    );
}

#[tokio::test]
async fn localhost_https_proxy_covers_secure_cookie_origin_csrf_and_throttle() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user("viewer", "Viewer", "viewer password is long enough", false)
        .unwrap();
    let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "audit-view-from-verified-proxy-address".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::Context {
                key: "source_ip".into(),
                value: "203.0.113.44".into(),
            },
            resource: "audit".into(),
            action: "audit.view".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();

    let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let trusted_state =
        ApiState::new(Arc::clone(&core), false, true).with_trusted_proxy_ips(vec![loopback]);
    let trusted_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trusted_address = trusted_listener.local_addr().unwrap();
    let trusted_server = tokio::spawn(async move {
        axum::serve(
            trusted_listener,
            router(trusted_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let direct_core = Arc::clone(&core);
    let direct_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_address = direct_listener.local_addr().unwrap();
    let direct_server = tokio::spawn(async move {
        axum::serve(
            direct_listener,
            router(ApiState::new(direct_core, false, true))
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let add_proxy_headers = |builder: reqwest::RequestBuilder, origin: &str, source_ip: &str| {
        builder
            .header(axum::http::header::HOST, "dashboard.homekhelper.test")
            .header(axum::http::header::ORIGIN, origin)
            .header("sec-fetch-site", "same-origin")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", source_ip)
    };

    let admin_login = add_proxy_headers(
        client
            .post(format!("http://{trusted_address}/api/v1/auth/login"))
            .json(&serde_json::json!({
                "username":"admin",
                "password":"correct horse battery staple"
            })),
        "https://dashboard.homekhelper.test",
        "203.0.113.44",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(admin_login.status(), StatusCode::OK);
    assert!(
        admin_login
            .headers()
            .get("strict-transport-security")
            .is_some()
    );
    let admin_set_cookie = admin_login
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(admin_set_cookie.contains("HttpOnly"));
    assert!(admin_set_cookie.contains("SameSite=Strict"));
    assert!(admin_set_cookie.ends_with("; Secure"));
    let admin_cookie = admin_set_cookie.split(';').next().unwrap().to_owned();
    let admin_csrf = admin_login.json::<serde_json::Value>().await.unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let preferences = serde_json::to_value(UiPreferences::default()).unwrap();
    let missing_session_csrf = client
        .put(format!("http://{trusted_address}/api/v1/ui/preferences"))
        .header(axum::http::header::HOST, "dashboard.homekhelper.test")
        .header(axum::http::header::COOKIE, admin_cookie.as_str())
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "203.0.113.44")
        .json(&preferences)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_session_csrf.status(), StatusCode::FORBIDDEN);
    let valid_session_csrf = client
        .put(format!("http://{trusted_address}/api/v1/ui/preferences"))
        .header(axum::http::header::HOST, "dashboard.homekhelper.test")
        .header(axum::http::header::COOKIE, admin_cookie.as_str())
        .header("x-csrf-token", admin_csrf.as_str())
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "203.0.113.44")
        .json(&preferences)
        .send()
        .await
        .unwrap();
    assert_eq!(valid_session_csrf.status(), StatusCode::OK);

    let viewer_login = add_proxy_headers(
        client
            .post(format!("http://{trusted_address}/api/v1/auth/login"))
            .json(&serde_json::json!({
                "username":"viewer",
                "password":"viewer password is long enough"
            })),
        "https://dashboard.homekhelper.test",
        "203.0.113.44",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(viewer_login.status(), StatusCode::OK);
    let viewer_set_cookie = viewer_login
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(viewer_set_cookie.ends_with("; Secure"));
    let viewer_cookie = viewer_set_cookie.split(';').next().unwrap().to_owned();
    let _viewer_session = viewer_login.json::<serde_json::Value>().await.unwrap();

    let trusted_audit_read = client
        .get(format!("http://{trusted_address}/api/v1/audit"))
        .header(axum::http::header::HOST, "dashboard.homekhelper.test")
        .header(axum::http::header::COOKIE, viewer_cookie.as_str())
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "203.0.113.44")
        .send()
        .await
        .unwrap();
    assert_eq!(trusted_audit_read.status(), StatusCode::OK);
    let untrusted_audit_read = client
        .get(format!("http://{direct_address}/api/v1/audit"))
        .header(axum::http::header::HOST, "dashboard.homekhelper.test")
        .header(axum::http::header::COOKIE, viewer_cookie.as_str())
        .header("x-forwarded-proto", "https")
        .header("x-forwarded-for", "203.0.113.44")
        .send()
        .await
        .unwrap();
    assert_eq!(untrusted_audit_read.status(), StatusCode::FORBIDDEN);

    let hostile_challenge = add_proxy_headers(
        client
            .post(format!(
                "http://{trusted_address}/api/v1/auth/recovery/challenge"
            ))
            .json(&serde_json::json!({
                "username":"admin",
                "recovery_code":recovery_code
            })),
        "https://attacker.test",
        "203.0.113.44",
    )
    .header("sec-fetch-site", "cross-site")
    .send()
    .await
    .unwrap();
    assert_eq!(hostile_challenge.status(), StatusCode::FORBIDDEN);

    let challenge = add_proxy_headers(
        client
            .post(format!(
                "http://{trusted_address}/api/v1/auth/recovery/challenge"
            ))
            .json(&serde_json::json!({
                "username":"admin",
                "recovery_code":recovery_code
            })),
        "https://dashboard.homekhelper.test",
        "203.0.113.44",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(challenge.status(), StatusCode::OK);
    let recovery_set_cookie = challenge
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(recovery_set_cookie.contains("HttpOnly"));
    assert!(recovery_set_cookie.contains("SameSite=Strict"));
    assert!(recovery_set_cookie.ends_with("; Secure"));
    let recovery_cookie = recovery_set_cookie.split(';').next().unwrap().to_owned();
    let recovery_csrf = challenge.json::<serde_json::Value>().await.unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let recovery_payload = serde_json::json!({
        "username":"admin",
        "recovery_code":recovery_code,
        "new_password":"replacement password is long enough"
    });
    let cross_origin_recovery = add_proxy_headers(
        client
            .post(format!(
                "http://{trusted_address}/api/v1/auth/recovery/password"
            ))
            .header(axum::http::header::COOKIE, recovery_cookie.as_str())
            .header("x-csrf-token", recovery_csrf.as_str())
            .json(&recovery_payload),
        "https://attacker.test",
        "203.0.113.44",
    )
    .header("sec-fetch-site", "cross-site")
    .send()
    .await
    .unwrap();
    assert_eq!(cross_origin_recovery.status(), StatusCode::FORBIDDEN);

    let missing_csrf = add_proxy_headers(
        client
            .post(format!(
                "http://{trusted_address}/api/v1/auth/recovery/password"
            ))
            .header(axum::http::header::COOKIE, recovery_cookie.as_str())
            .json(&recovery_payload),
        "https://dashboard.homekhelper.test",
        "203.0.113.44",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

    // The daemon's explicit external-TLS configuration controls its scheme and Secure
    // cookies. A forwarded proto value cannot downgrade a valid HTTPS origin.
    let mut downgraded_forwarder = add_proxy_headers(
        client
            .post(format!(
                "http://{trusted_address}/api/v1/auth/recovery/password"
            ))
            .header(axum::http::header::COOKIE, recovery_cookie.as_str())
            .header("x-csrf-token", recovery_csrf.as_str())
            .json(&recovery_payload),
        "https://dashboard.homekhelper.test",
        "203.0.113.44",
    );
    downgraded_forwarder = downgraded_forwarder.header("x-forwarded-proto", "http");
    let recovered = downgraded_forwarder.send().await.unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);

    for _ in 0..LOGIN_FAILURE_LIMIT {
        let failed = add_proxy_headers(
            client
                .post(format!(
                    "http://{trusted_address}/api/v1/auth/recovery/challenge"
                ))
                .json(&serde_json::json!({
                    "username":"admin",
                    "recovery_code":"not-a-valid-recovery-code"
                })),
            "https://dashboard.homekhelper.test",
            "203.0.113.44",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
    }
    let throttled = add_proxy_headers(
        client
            .post(format!(
                "http://{trusted_address}/api/v1/auth/recovery/challenge"
            ))
            .json(&serde_json::json!({
                "username":"admin",
                "recovery_code":"not-a-valid-recovery-code"
            })),
        "https://dashboard.homekhelper.test",
        "203.0.113.44",
    )
    .send()
    .await
    .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(throttled.headers().get("retry-after").unwrap(), "30");

    trusted_server.abort();
    direct_server.abort();
}

#[tokio::test]
async fn browser_recovery_rejects_missing_or_ambiguous_origin_without_consuming_code() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();

    let mut missing_origin = browser_recovery_headers();
    missing_origin.remove(axum::http::header::ORIGIN);
    let response = recover_password(
        State(ApiState::new(core.clone(), false, true)),
        missing_origin,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let mut duplicate_origin = browser_recovery_headers();
    duplicate_origin.append(
        axum::http::header::ORIGIN,
        HeaderValue::from_static("https://attacker.test"),
    );
    let response = recover_password(
        State(ApiState::new(core.clone(), false, true)),
        duplicate_origin,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code: recovery_code.clone(),
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );

    let state = ApiState::new(core.clone(), false, true);
    let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
        state.clone(),
        browser_recovery_headers(),
        "admin",
        &recovery_code,
    )
    .await;
    assert_eq!(challenge_status, StatusCode::OK);
    let accepted = recover_password(
        State(state),
        recovery_headers,
        Json(BrowserRecoveryRequest {
            username: "admin".into(),
            recovery_code,
            new_password: "a replacement password long enough".into(),
        }),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert!(
        core.auth
            .authenticate_password("admin", "a replacement password long enough")
            .is_ok()
    );
}

#[derive(Default)]
struct TestSecrets(Mutex<HashMap<(String, String), Vec<u8>>>);

#[async_trait]
impl SecretStore for TestSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }

    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert((namespace.into(), key.into()), secret.into());
        Ok(())
    }

    async fn get(&self, namespace: &str, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&(namespace.into(), key.into()))
            .cloned())
    }

    async fn delete(&self, namespace: &str, key: &str) -> anyhow::Result<()> {
        self.0
            .lock()
            .unwrap()
            .remove(&(namespace.into(), key.into()));
        Ok(())
    }
}

struct CompletionHttp {
    response: Mutex<Option<homekhelper_oidc::OidcTokenResponse>>,
    jwks: JwkSet,
}

impl CompletionHttp {
    fn set_response(&self, response: homekhelper_oidc::OidcTokenResponse) {
        *self.response.lock().unwrap() = Some(response);
    }
}

#[async_trait]
impl OidcHttpClient for CompletionHttp {
    async fn discover(&self, _: &str) -> anyhow::Result<homekhelper_oidc::OidcDiscoveryDocument> {
        anyhow::bail!("discovery is not expected during callback")
    }

    async fn jwks(&self, _: &str) -> anyhow::Result<JwkSet> {
        Ok(self.jwks.clone())
    }

    async fn exchange_code(
        &self,
        _: &str,
        _: homekhelper_oidc::AuthorizationCodeExchange,
    ) -> anyhow::Result<homekhelper_oidc::OidcTokenResponse> {
        self.response
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("OIDC token response was not configured"))
    }
}

fn signed_id_token(nonce: &str) -> (String, JwkSet) {
    let secret = [19_u8; 32];
    let signing = SigningKey::from_bytes(&secret);
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&secret);
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("api-oidc-test-key".into());
    let token = encode(
        &header,
        &serde_json::json!({
            "iss": "https://id.example",
            "sub": "external-user-123",
            "aud": "homekhelper",
            "exp": current_unix() + 60,
            "nonce": nonce,
            "name": "OIDC User",
            "groups": ["family"],
        }),
        &EncodingKey::from_ed_der(&der),
    )
    .unwrap();
    let jwks = serde_json::from_value(serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes()),
            "kid": "api-oidc-test-key",
            "use": "sig",
            "alg": "EdDSA",
        }]
    }))
    .unwrap();
    (token, jwks)
}

#[test]
fn login_throttle_blocks_after_bounded_failures_and_success_clears_it() {
    let throttle = LoginThrottle::default();
    for _ in 0..LOGIN_FAILURE_LIMIT {
        assert!(throttle.allows("Alice"));
        throttle.record_failure("Alice");
    }
    assert!(!throttle.allows("alice"));
    throttle.clear("alice");
    assert!(throttle.allows("alice"));
}

#[test]
fn login_throttle_bounds_identifier_storage() {
    let throttle = LoginThrottle::default();
    for index in 0..(MAX_LOGIN_THROTTLE_ENTRIES + 50) {
        throttle.record_failure(&format!("user-{index}"));
    }
    assert!(
        throttle
            .entries
            .lock()
            .expect("login throttle lock poisoned")
            .len()
            <= MAX_LOGIN_THROTTLE_ENTRIES
    );
}

#[test]
fn login_throttle_capacity_preserves_active_account_lockouts() {
    let throttle = LoginThrottle::default();
    let now = Instant::now();
    {
        let mut entries = throttle.entries.lock().unwrap();
        entries.insert(
            LoginThrottle::key("admin"),
            LoginThrottleEntry {
                failures: 0,
                blocked_until: Some(now + Duration::from_secs(60)),
            },
        );
        for index in 0..(MAX_LOGIN_THROTTLE_ENTRIES - 1) {
            entries.insert(
                format!("unblocked-{index:04}"),
                LoginThrottleEntry {
                    failures: 1,
                    blocked_until: None,
                },
            );
        }
    }

    throttle.record_failure("sprayed-unknown-user");

    assert!(!throttle.allows("admin"));
    let entries = throttle.entries.lock().unwrap();
    assert!(entries.contains_key("admin"));
    assert!(entries.contains_key("sprayed-unknown-user"));
    assert_eq!(entries.len(), MAX_LOGIN_THROTTLE_ENTRIES);
}

#[test]
fn login_throttle_fails_closed_when_every_slot_is_locked() {
    let throttle = LoginThrottle::default();
    let blocked_until = Instant::now() + Duration::from_secs(60);
    {
        let mut entries = throttle.entries.lock().unwrap();
        for index in 0..MAX_LOGIN_THROTTLE_ENTRIES {
            entries.insert(
                format!("locked-{index:04}"),
                LoginThrottleEntry {
                    failures: 0,
                    blocked_until: Some(blocked_until),
                },
            );
        }
    }

    throttle.record_failure("untracked-user");

    assert!(!throttle.allows("untracked-user"));
    assert!(!throttle.allows("locked-0000"));
    let overflow_until = throttle.overflow_blocked_until.lock().unwrap().unwrap();
    assert!(overflow_until > Instant::now());

    *throttle.overflow_blocked_until.lock().unwrap() =
        Some(Instant::now() - Duration::from_secs(1));
    assert!(throttle.allows("untracked-user"));
}

#[tokio::test]
async fn browser_password_recovery_requires_https_same_origin_and_throttles_invalid_codes() {
    let core = Arc::new(Core::new(
        homekhelper_state::StateStore::open(":memory:").unwrap(),
    ));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let request = || {
        Json(BrowserRecoveryChallengeRequest {
            username: "admin".into(),
            recovery_code: "invalid-recovery-code".into(),
        })
    };

    let insecure_state = ApiState::new(Arc::clone(&core), false, false);
    let mut insecure_headers = HeaderMap::new();
    insecure_headers.insert(axum::http::header::HOST, "home.test".parse().unwrap());
    insecure_headers.insert(
        axum::http::header::ORIGIN,
        "http://home.test".parse().unwrap(),
    );
    let insecure = begin_browser_recovery(State(insecure_state), insecure_headers, request()).await;
    assert_eq!(insecure.status(), StatusCode::FORBIDDEN);

    let state = ApiState::new(Arc::clone(&core), false, true);
    let mut cross_origin_headers = HeaderMap::new();
    cross_origin_headers.insert(axum::http::header::HOST, "home.test".parse().unwrap());
    cross_origin_headers.insert(
        axum::http::header::ORIGIN,
        "https://attacker.test".parse().unwrap(),
    );
    cross_origin_headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
    let cross_origin =
        begin_browser_recovery(State(state.clone()), cross_origin_headers, request()).await;
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);
    assert!(state.login_throttle.allows("admin"));

    let mut same_origin_headers = HeaderMap::new();
    same_origin_headers.insert(axum::http::header::HOST, "home.test".parse().unwrap());
    same_origin_headers.insert(
        axum::http::header::ORIGIN,
        "https://home.test".parse().unwrap(),
    );
    same_origin_headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
    for _ in 0..LOGIN_FAILURE_LIMIT {
        let failed =
            begin_browser_recovery(State(state.clone()), same_origin_headers.clone(), request())
                .await;
        assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
    }
    let throttled =
        begin_browser_recovery(State(state.clone()), same_origin_headers, request()).await;
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!state.login_throttle.allows("admin"));
    assert!(
        core.auth
            .authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );
}

#[tokio::test]
async fn plugin_catalog_requires_generation_management_authorization() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user("member", "Member", "member password is long enough", false)
        .unwrap();
    let member_session = core
        .auth
        .authenticate_password("member", "member password is long enough")
        .unwrap();
    let admin_session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = State(ApiState::new(core, false, true));
    let session_headers = |session: &homekhelper_auth::Session| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers
    };

    let anonymous = plugin_catalog(state.clone(), HeaderMap::new()).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let member = plugin_catalog(state.clone(), session_headers(&member_session)).await;
    assert_eq!(member.status(), StatusCode::FORBIDDEN);
    let admin = plugin_catalog(state, session_headers(&admin_session)).await;
    assert_eq!(admin.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn plugin_install_validates_typed_selector_and_requires_configured_builder() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = State(ApiState::new(core, false, true));
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );

    let invalid = install_plugin_from_builder(
        state.clone(),
        headers.clone(),
        Json(InstallPluginRequest {
            job_id: uuid::Uuid::new_v4().to_string(),
            plugin_id: "../untrusted".into(),
            version_requirement: "*".into(),
        }),
    )
    .await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

    let invalid_job_id = install_plugin_from_builder(
        state.clone(),
        headers.clone(),
        Json(InstallPluginRequest {
            job_id: "not-a-uuid".into(),
            plugin_id: "example.notify".into(),
            version_requirement: "^1.2.0".into(),
        }),
    )
    .await;
    assert_eq!(invalid_job_id.status(), StatusCode::BAD_REQUEST);

    let unavailable = install_plugin_from_builder(
        state,
        headers,
        Json(InstallPluginRequest {
            job_id: uuid::Uuid::new_v4().to_string(),
            plugin_id: "example.notify".into(),
            version_requirement: "^1.2.0".into(),
        }),
    )
    .await;
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn plugin_catalog_and_install_dispatch_with_example_catalog() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let jobs = Arc::new(TestGenerationJobs::default());
    let mut api_state = ApiState::new(Arc::clone(&core), false, true);
    api_state.generation_jobs = Some(jobs.clone());
    let host_token = core
        .auth
        .issue_host_access_token(session.subject.id, &session.token)
        .unwrap();
    let state = State(api_state);

    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    headers.insert(
        "x-homekhelper-host-access",
        HeaderValue::from_str(&host_token.token).unwrap(),
    );

    let catalog_response = plugin_catalog(state.clone(), headers.clone()).await;
    assert_eq!(catalog_response.status(), StatusCode::OK);
    let catalog_body = to_bytes(catalog_response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let catalog_json: serde_json::Value = serde_json::from_slice(&catalog_body).unwrap();
    assert_eq!(catalog_json["packages"].as_array().unwrap().len(), 3);
    assert_eq!(
        catalog_json["packages"][2]["id"],
        "example.wasm-component-v3-ui"
    );

    let job_id = uuid::Uuid::new_v4().to_string();
    let install_response = install_plugin_from_builder(
        state,
        headers,
        Json(InstallPluginRequest {
            job_id: job_id.clone(),
            plugin_id: "example.wasm-component-v3-ui".into(),
            version_requirement: "1.0.0".into(),
        }),
    )
    .await;
    assert_eq!(install_response.status(), StatusCode::OK);
    let install_body = to_bytes(install_response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let install_json: serde_json::Value = serde_json::from_slice(&install_body).unwrap();
    assert_eq!(install_json["state"], "building");
    assert_eq!(install_json["plugin_operation"], "install");

    let recorded = jobs.installs.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![(
            job_id,
            "example.wasm-component-v3-ui".to_owned(),
            "1.0.0".to_owned(),
        )]
    );
}

#[tokio::test]
async fn plugin_removal_requires_confirmation_and_an_active_external_generation() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = State(ApiState::new(core, false, true));
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );

    let invalid_confirmation = remove_plugin_from_builder(
        state.clone(),
        headers.clone(),
        Json(RemovePluginRequest {
            job_id: uuid::Uuid::new_v4().to_string(),
            plugin_id: "example.notify".into(),
            confirmation: "remove it".into(),
        }),
    )
    .await;
    assert_eq!(invalid_confirmation.status(), StatusCode::BAD_REQUEST);

    let no_generation = remove_plugin_from_builder(
        state,
        headers,
        Json(RemovePluginRequest {
            job_id: uuid::Uuid::new_v4().to_string(),
            plugin_id: "example.notify".into(),
            confirmation: "REMOVE PLUGIN example.notify".into(),
        }),
    )
    .await;
    assert_eq!(no_generation.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn plugin_removal_api_authorizes_and_dispatches_a_confirmed_typed_job() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user("member", "Member", "member password is long enough", false)
        .unwrap();
    let administrator = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let member = core
        .auth
        .authenticate_password("member", "member password is long enough")
        .unwrap();
    let generation_jobs = Arc::new(TestGenerationJobs::default());
    let state = State(
        ApiState::new(core, false, true)
            .with_external_plugins(Arc::new(TestExternalPlugins::default()))
            .with_generation_jobs(generation_jobs.clone()),
    );
    let job_id = uuid::Uuid::new_v4().to_string();
    let request = || {
        Json(RemovePluginRequest {
            job_id: job_id.clone(),
            plugin_id: "example.wasm".into(),
            confirmation: "REMOVE PLUGIN example.wasm".into(),
        })
    };
    let headers_for = |session: &homekhelper_auth::Session| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        headers
    };

    let forbidden =
        remove_plugin_from_builder(state.clone(), headers_for(&member), request()).await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    assert!(generation_jobs.removals.lock().unwrap().is_empty());

    let response = remove_plugin_from_builder(state, headers_for(&administrator), request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
        .await
        .unwrap();
    let job: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(job["id"], job_id);
    assert_eq!(job["plugin_id"], "example.wasm");
    assert_eq!(job["plugin_operation"], "remove");
    assert_eq!(job["state"], "installing");
    assert_eq!(
        generation_jobs.removals.lock().unwrap().as_slice(),
        &[(job_id, "example.wasm".into())]
    );
}

#[test]
fn plugin_install_request_rejects_browser_supplied_trust_or_command_fields() {
    let request: InstallPluginRequest = serde_json::from_value(serde_json::json!({
        "job_id": uuid::Uuid::new_v4(),
        "plugin_id":"example.notify"
    }))
    .unwrap();
    assert_eq!(request.version_requirement, "*");
    for extra in ["public_key", "signing_key", "command", "registry_url"] {
        let mut value = serde_json::json!({
            "job_id": uuid::Uuid::new_v4(),
            "plugin_id": "example.notify",
            "version_requirement": "^1.2.0"
        });
        value[extra] = serde_json::Value::String("untrusted".into());
        assert!(
            serde_json::from_value::<InstallPluginRequest>(value).is_err(),
            "browser install request must reject {extra}"
        );
    }
    assert!(
        serde_json::from_value::<InstallPluginRequest>(serde_json::json!({
            "plugin_id": "example.notify",
            "version_requirement": "*"
        }))
        .is_err()
    );
}

#[test]
fn externally_terminated_tls_marks_browser_sessions_secure() {
    assert!(session_cookie("token", 60, true).contains("; Secure"));
    assert!(!session_cookie("token", 60, false).contains("; Secure"));
}

#[tokio::test]
async fn passkey_registration_requires_an_authenticated_csrf_protected_browser() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let state = ApiState::new(core, false, true).with_passkeys(PasskeyApiConfiguration {
        service: Arc::new(
            PasskeyService::new(store, "home.example", "https://home.example", "HomeKhelper")
                .unwrap(),
        ),
    });
    let response = passkey_registration_start(State(state), HeaderMap::new()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn passkey_registration_start_accepts_a_valid_browser_csrf_session() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = ApiState::new(core, false, true).with_passkeys(PasskeyApiConfiguration {
        service: Arc::new(
            PasskeyService::new(store, "home.example", "https://home.example", "HomeKhelper")
                .unwrap(),
        ),
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let response = passkey_registration_start(State(state), headers).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn host_access_requires_fresh_password_and_passkey_when_webauthn_is_configured() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = ApiState::new(core, false, true).with_passkeys(PasskeyApiConfiguration {
        service: Arc::new(
            PasskeyService::new(store, "home.example", "https://home.example", "HomeKhelper")
                .unwrap(),
        ),
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );

    let response = create_host_access_challenge(
        State(state.clone()),
        headers.clone(),
        Json(HostAccessChallengeRequest {
            password: "incorrect password".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = create_host_access_challenge(
        State(state.clone()),
        headers.clone(),
        Json(HostAccessChallengeRequest {
            password: "correct horse battery staple".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
}

#[tokio::test]
async fn host_elevation_issue_and_lock_obey_central_acl_and_audit_denials() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let administrator = core
        .auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "deny-host-elevation-issue".into(),
            priority: 200,
            subject: homekhelper_core::AclSubject::User("admin".into()),
            resource: "filesystem:host".into(),
            action: "filesystem.host.elevate".into(),
            effect: homekhelper_core::AclEffect::Deny,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "deny-host-elevation-lock".into(),
            priority: 200,
            subject: homekhelper_core::AclSubject::User("admin".into()),
            resource: "filesystem:host".into(),
            action: "filesystem.host.elevation.lock".into(),
            effect: homekhelper_core::AclEffect::Deny,
        })
        .unwrap();
    let state = ApiState::new(Arc::clone(&core), false, true);
    let headers_for = |extra_token: Option<&str>| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );
        headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());
        if let Some(token) = extra_token {
            headers.insert("x-homekhelper-host-access-token", token.parse().unwrap());
        }
        headers
    };

    let issue = create_host_access_challenge(
        State(state.clone()),
        headers_for(None),
        Json(HostAccessChallengeRequest {
            password: "correct horse battery staple".into(),
        }),
    )
    .await;
    assert_eq!(issue.status(), StatusCode::FORBIDDEN);
    assert!(
        core.state
            .list("auth.host-access-tokens")
            .unwrap()
            .is_empty()
    );

    let existing = core
        .auth
        .issue_host_access_token(administrator.id, &session.token)
        .unwrap();
    let lock = revoke_host_access_token(State(state), headers_for(Some(&existing.token))).await;
    assert_eq!(lock.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_host_access_token(&session.token, &existing.token)
            .is_ok(),
        "ACL denial must not revoke a token as a side effect"
    );

    let audit = core.audit.list(100).unwrap();
    assert!(
        audit
            .iter()
            .any(|record| { record.action == "filesystem.host.elevate" && !record.allowed })
    );
    assert!(
        audit
            .iter()
            .any(|record| { record.action == "filesystem.host.elevation.lock" && !record.allowed })
    );
}

#[tokio::test]
async fn required_host_access_second_factor_fails_closed_without_a_verifier() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = ApiState::new(core, false, true).with_host_access_policy(
        HostAccessPolicy::new(120, SecondFactorRequirement::Required).unwrap(),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );

    let response = create_host_access_challenge(
        State(state),
        headers,
        Json(HostAccessChallengeRequest {
            password: "correct horse battery staple".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("second-factor verifier")
    );
}

#[test]
fn host_access_token_issue_rechecks_policy_at_the_commit_point() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let administrator = core
        .auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = ApiState::new(Arc::clone(&core), false, true);

    // Model a challenge that observed the initial optional policy before an administrator
    // tightened it. The final issuance check must reject that password-only challenge.
    assert_eq!(
        state.current_host_access_policy().unwrap().second_factor(),
        SecondFactorRequirement::WhenAvailable
    );
    *state.host_access_policy.lock().unwrap() =
        HostAccessPolicy::new(240, SecondFactorRequirement::Required).unwrap();
    assert!(matches!(
        state.issue_host_access_token(administrator.id, &session.token, false),
        Err(HostAccessTokenIssueError::SecondFactorRequired)
    ));

    // A policy change to a shorter lifetime is also observed by token creation itself.
    *state.host_access_policy.lock().unwrap() =
        HostAccessPolicy::new(30, SecondFactorRequirement::WhenAvailable).unwrap();
    let before_issue = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = state
        .issue_host_access_token(administrator.id, &session.token, false)
        .unwrap();
    assert!(token.expires_at_unix >= before_issue + 29);
    assert!(token.expires_at_unix <= before_issue + 30);
}

#[tokio::test]
async fn host_access_policy_is_admin_managed_persistent_and_audited() {
    let state_store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(state_store));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let prior_elevation = core
        .auth
        .issue_host_access_token(session.subject.id, &session.token)
        .unwrap();
    assert!(
        core.auth
            .authenticate_host_access_token(&session.token, &prior_elevation.token)
            .is_ok()
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        format!("homekhelper_session={}", session.token)
            .parse()
            .unwrap(),
    );
    headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());

    let state = ApiState::new(Arc::clone(&core), false, true);
    let response = put_host_access_policy(
        State(state.clone()),
        headers.clone(),
        Json(HostAccessPolicyUpdateRequest {
            elevation_ttl_seconds: 480,
            require_second_factor: true,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        core.auth
            .authenticate_host_access_token(&session.token, &prior_elevation.token)
            .is_err(),
        "changing the second-factor policy must revoke elevations minted under the old policy"
    );
    let response = get_host_access_policy(State(state), headers.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let policy: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(policy["elevation_ttl_seconds"], 480);
    assert_eq!(policy["require_second_factor"], true);
    assert_eq!(policy["passkey_verifier_configured"], false);

    // A daemon restart gets the persisted policy from SQLite, even when the environment
    // baseline differs. Required 2FA remains a fail-closed policy without a verifier.
    let restarted = ApiState::new(Arc::clone(&core), false, true)
        .with_host_access_policy(HostAccessPolicy::default())
        .with_persisted_host_access_policy()
        .unwrap();
    let restored = restarted.current_host_access_policy().unwrap();
    assert_eq!(restored.lifetime_seconds(), 480);
    assert_eq!(restored.second_factor(), SecondFactorRequirement::Required);

    let audit = core.audit.list(100).unwrap();
    assert!(audit.iter().any(|record| {
        record.action == "server.security.host_access_policy.manage" && record.allowed
    }));
}

#[tokio::test]
async fn host_elevation_lock_revokes_only_the_current_session_token() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let administrator = core
        .auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let owner_session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let other_session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let elevation = core
        .auth
        .issue_host_access_token(administrator.id, &owner_session.token)
        .unwrap();
    let state = ApiState::new(Arc::clone(&core), false, true);
    let headers_for = |session: &Session| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );
        headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());
        headers.insert(
            "x-homekhelper-host-access-token",
            elevation.token.parse().unwrap(),
        );
        headers
    };

    let mut missing_csrf = headers_for(&owner_session);
    missing_csrf.remove("x-csrf-token");
    let rejected_csrf = revoke_host_access_token(State(state.clone()), missing_csrf).await;
    assert_eq!(rejected_csrf.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_host_access_token(&owner_session.token, &elevation.token)
            .is_ok()
    );

    let rejected_session =
        revoke_host_access_token(State(state.clone()), headers_for(&other_session)).await;
    assert_eq!(rejected_session.status(), StatusCode::FORBIDDEN);
    assert!(
        core.auth
            .authenticate_host_access_token(&owner_session.token, &elevation.token)
            .is_ok(),
        "a different valid administrator session must not lock another session's token"
    );

    let locked = revoke_host_access_token(State(state.clone()), headers_for(&owner_session)).await;
    assert_eq!(locked.status(), StatusCode::OK);
    assert!(core.auth.authenticate_session(&owner_session.token).is_ok());
    assert!(
        core.auth
            .authenticate_host_access_token(&owner_session.token, &elevation.token)
            .is_err()
    );
    let replay = revoke_host_access_token(State(state), headers_for(&owner_session)).await;
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn host_access_policy_rejects_non_admin_even_if_acl_allows_action() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    core.auth
        .create_user("member", "Member", "member-password-long-enough", false)
        .unwrap();
    let session = core
        .auth
        .authenticate_password("member", "member-password-long-enough")
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "member-host-access-policy".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("member".into()),
            resource: "server:security:host-access".into(),
            action: "server.security.host_access_policy.manage".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        format!("homekhelper_session={}", session.token)
            .parse()
            .unwrap(),
    );
    headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());

    let response = put_host_access_policy(
        State(ApiState::new(Arc::clone(&core), false, true)),
        headers,
        Json(HostAccessPolicyUpdateRequest {
            elevation_ttl_seconds: 600,
            require_second_factor: false,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        ApiState::new(Arc::clone(&core), false, true)
            .current_host_access_policy()
            .unwrap()
            .lifetime_seconds(),
        HostAccessPolicy::default().lifetime_seconds()
    );
    let audit = core.audit.list(100).unwrap();
    assert!(audit.iter().any(|record| {
        record.action == "server.security.host_access_policy.manage" && !record.allowed
    }));
}

#[tokio::test]
async fn host_access_password_fallback_is_session_and_csrf_protected_without_webauthn() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let state = ApiState::new(core, false, true).with_host_access_policy(
        HostAccessPolicy::new(120, SecondFactorRequirement::WhenAvailable).unwrap(),
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let response = create_host_access_challenge(
        State(state.clone()),
        headers.clone(),
        Json(HostAccessChallengeRequest {
            password: "correct horse battery staple".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["requires_passkey"], false);
    assert!(
        body["token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        body["expires_at_unix"]
            .as_u64()
            .is_some_and(|expires| { expires > now && expires <= now + 120 })
    );

    headers.insert("x-csrf-token", HeaderValue::from_static("wrong"));
    let response = create_host_access_challenge(
        State(state),
        headers,
        Json(HostAccessChallengeRequest {
            password: "correct horse battery staple".into(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn oidc_transaction_cookie_is_lax_http_only_and_is_cleared_after_callback() {
    let cookie = oidc_state_cookie("state", current_unix() + 60, true);
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(cookie.contains("Path=/api/v1/auth/oidc/"));
    assert!(cookie.contains("; Secure"));
    let response = clear_oidc_state_cookie(StatusCode::OK.into_response(), true);
    let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
    assert_eq!(cookies.len(), 1);
    assert!(cookies[0].to_str().unwrap().contains("Max-Age=0"));
}

#[tokio::test]
async fn configured_oidc_start_redirects_and_binds_state_to_the_browser() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let provider = OidcProviderConfig {
        id: "provider".into(),
        issuer: "https://id.example".into(),
        client_id: "homekhelper".into(),
        authorization_endpoint: "https://id.example/authorize".into(),
        token_endpoint: "https://id.example/token".into(),
        jwks_uri: "https://id.example/jwks".into(),
        redirect_uri: "https://home.example/api/v1/auth/oidc/provider/callback".into(),
        client_secret_key: None,
    };
    let oidc = OidcApiConfiguration {
        service: Arc::new(OidcService::new(store, Arc::new(TestSecrets::default()))),
        provider,
        http: Arc::new(ReqwestOidcHttpClient::new().unwrap()),
    };
    let state = ApiState::new(core, false, true).with_oidc(oidc);
    let response = oidc_start(State(state), Path("provider".into())).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = response
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let state = url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(name, _)| name == "state")
        .map(|(_, value)| value.into_owned())
        .unwrap();
    let cookie = response
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cookie.contains(&format!("homekhelper_oidc_state={state}")));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
}

#[tokio::test]
async fn local_oidc_provider_requires_csrf_consent_and_issues_a_pkce_bound_code() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let service = Arc::new(
        OidcProviderService::new(
            "https://home.example",
            store,
            Arc::new(TestSecrets::default()),
        )
        .unwrap(),
    );
    let state = ApiState::new(core, false, true)
        .with_oidc_provider(OidcProviderApiConfiguration { service });
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let registered = register_oidc_provider_client(
        State(state.clone()),
        headers.clone(),
        Json(RegisterClient {
            id: "files-client".into(),
            name: "Files client".into(),
            redirect_uris: std::collections::BTreeSet::from([
                "https://client.example/callback".into()
            ]),
            allowed_scopes: std::collections::BTreeSet::from(["openid".into()]),
        }),
    )
    .await;
    assert_eq!(registered.status(), StatusCode::OK);
    let mut cookie_only = HeaderMap::new();
    cookie_only.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    let no_csrf = grant_oidc_provider_consent(
        State(state.clone()),
        cookie_only,
        Json(OidcProviderConsentRequest {
            client_id: "files-client".into(),
            scope: "openid".into(),
        }),
    )
    .await;
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        grant_oidc_provider_consent(
            State(state.clone()),
            headers.clone(),
            Json(OidcProviderConsentRequest {
                client_id: "files-client".into(),
                scope: "openid".into(),
            }),
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let listed = list_oidc_provider_consents(State(state.clone()), headers.clone()).await;
    assert_eq!(listed.status(), StatusCode::OK);
    let listed: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(listed.into_body(), 4096)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["client"]["id"], "files-client");
    assert_eq!(listed[0]["scopes"], serde_json::json!(["openid"]));
    let anonymous = list_oidc_provider_consents(State(state.clone()), HeaderMap::new()).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let authorization = oidc_provider_authorize(
        State(state.clone()),
        headers,
        Query(ProviderAuthorizationRequest {
            client_id: "files-client".into(),
            redirect_uri: "https://client.example/callback".into(),
            response_type: "code".into(),
            scope: "openid".into(),
            state: Some("caller-state".into()),
            nonce: Some("nonce".into()),
            code_challenge: "i-jYpu1y2qi2PwjnXqrzrpDUtATQsOoWp3HnIGueUQY".into(),
            code_challenge_method: "S256".into(),
        }),
    )
    .await;
    assert_eq!(authorization.status(), StatusCode::TEMPORARY_REDIRECT);
    let location = authorization
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let redirect = url::Url::parse(location).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .unwrap();
    assert_eq!(
        oidc_provider_token(
            State(state),
            Form(ProviderTokenRequest {
                grant_type: "authorization_code".into(),
                client_id: "files-client".into(),
                code,
                redirect_uri: "https://client.example/callback".into(),
                code_verifier: "a23456789012345678901234567890123456789012345".into(),
            }),
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn oidc_callback_creates_a_non_administrator_browser_session() {
    let store = StateStore::open(":memory:").unwrap();
    let core = Arc::new(Core::new(store.clone()));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let provider = OidcProviderConfig {
        id: "provider".into(),
        issuer: "https://id.example".into(),
        client_id: "homekhelper".into(),
        authorization_endpoint: "https://id.example/authorize".into(),
        token_endpoint: "https://id.example/token".into(),
        jwks_uri: "https://id.example/jwks".into(),
        redirect_uri: "https://home.example/api/v1/auth/oidc/provider/callback".into(),
        client_secret_key: None,
    };
    let (placeholder_token, jwks) = signed_id_token("placeholder");
    let http = Arc::new(CompletionHttp {
        response: Mutex::new(Some(homekhelper_oidc::OidcTokenResponse {
            access_token: "access-token".into(),
            id_token: placeholder_token,
            token_type: "Bearer".into(),
            expires_in: Some(60),
        })),
        jwks,
    });
    let oidc = OidcApiConfiguration {
        service: Arc::new(OidcService::new(store, Arc::new(TestSecrets::default()))),
        provider,
        http: http.clone(),
    };
    let state = ApiState::new(core.clone(), false, true).with_oidc(oidc);
    let start = oidc_start(State(state.clone()), Path("provider".into())).await;
    let location =
        url::Url::parse(start.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let parameter = |name| {
        location
            .query_pairs()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.into_owned())
            .unwrap()
    };
    let transaction_state = parameter("state");
    let nonce = parameter("nonce");
    let (id_token, _) = signed_id_token(&nonce);
    http.set_response(homekhelper_oidc::OidcTokenResponse {
        access_token: "access-token".into(),
        id_token,
        token_type: "Bearer".into(),
        expires_in: Some(60),
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_oidc_state={transaction_state}")).unwrap(),
    );
    let response = oidc_callback(
        State(state.clone()),
        Path("provider".into()),
        headers,
        Query(OidcCallbackQuery {
            state: Some(transaction_state),
            code: Some("authorization-code".into()),
            error: None,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let cookies: Vec<_> = response
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    let session = cookies
        .iter()
        .find(|cookie| cookie.starts_with("homekhelper_session="))
        .unwrap();
    assert!(session.contains("HttpOnly"));
    assert!(session.contains("SameSite=Lax"));
    assert!(cookies.iter().any(|cookie| {
        cookie.starts_with("homekhelper_oidc_state=") && cookie.contains("Max-Age=0")
    }));
    let users = core.auth.list_users().unwrap();
    let external_user = users
        .iter()
        .find(|user| user.username.starts_with("oidc-"))
        .unwrap();
    assert!(!external_user.roles.contains("administrator"));
    assert!(external_user.groups.contains("oidc:provider:family"));
    let token = session
        .strip_prefix("homekhelper_session=")
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let mut session_headers = HeaderMap::new();
    session_headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={token}")).unwrap(),
    );
    assert_eq!(
        browser_session(State(state), session_headers)
            .await
            .status(),
        StatusCode::OK
    );
}

#[test]
fn raid_array_creation_requires_fresh_administrator_elevation() {
    for operation in ["create_array", "assemble_array"] {
        assert!(operation_requires_administrator_elevation(
            "storage.raid",
            operation,
            &serde_json::json!({"array_device":"/dev/md0"})
        ));
    }
    assert!(!operation_requires_administrator_elevation(
        "storage.raid",
        "list_arrays",
        &serde_json::json!({})
    ));
}

#[test]
fn apfs_lifecycle_requires_fresh_administrator_elevation_but_inventory_does_not() {
    for action in ["create", "mount", "unmount", "delete"] {
        assert!(operation_requires_administrator_elevation(
            "storage.apfs",
            "manage",
            &serde_json::json!({"action": action, "id": "00000000-0000-0000-0000-000000000001"})
        ));
    }
    assert!(!operation_requires_administrator_elevation(
        "storage.apfs",
        "list",
        &serde_json::json!({})
    ));
    assert!(operation_requires_administrator_elevation(
        "containers.apple",
        "create",
        &serde_json::json!({"volumes": [{"apfs": {"id": "workload"}}]})
    ));
    assert!(!operation_requires_administrator_elevation(
        "containers.apple",
        "create",
        &serde_json::json!({"volumes": [{"name": "native", "apfs": null}]})
    ));
}

#[test]
fn managed_storage_mount_lifecycle_requires_fresh_administrator_elevation() {
    assert!(
        !operation_requires_administrator_elevation(
            "storage.mount",
            "list",
            &serde_json::json!({})
        ),
        "read-only mount inventory requires storage.view ACL, not administrator step-up"
    );
    for operation in ["mount", "unmount", "recover"] {
        assert!(operation_requires_administrator_elevation(
            "storage.mount",
            operation,
            &serde_json::json!({"id":"media-disk"})
        ));
    }
    assert!(!operation_requires_administrator_elevation(
        "storage.core",
        "list_filesystems",
        &serde_json::json!({})
    ));
    for operation in [
        "copy_managed_volume",
        "rollback_managed_volume_copy",
        "retire_managed_volume",
        "recover_managed_volume_copies",
        "cleanup_backup_snapshot_lease",
    ] {
        assert!(
            operation_requires_administrator_elevation(
                "storage.core",
                operation,
                &serde_json::json!({})
            ),
            "{operation} changes or deletes managed Btrfs data and requires elevation"
        );
    }
    assert!(!operation_requires_administrator_elevation(
        "storage.core",
        "preflight_managed_volume_copy",
        &serde_json::json!({})
    ));
}

#[test]
fn managed_btrfs_compression_mutations_require_fresh_administrator_elevation() {
    for plugin in ["containers.docker", "containers.podman"] {
        for operation in [
            "set_managed_volume_compression",
            "recompress_managed_volume",
        ] {
            assert!(
                operation_requires_administrator_elevation(
                    plugin,
                    operation,
                    &serde_json::json!({"id":"media-app"})
                ),
                "{plugin}/{operation} changes a managed Btrfs data policy or extents"
            );
        }
        assert!(!operation_requires_administrator_elevation(
            plugin,
            "inspect",
            &serde_json::json!({"id":"media-app"})
        ));
    }
}

#[test]
fn closing_an_unreplayable_compose_review_requires_fresh_administrator_elevation() {
    assert!(operation_requires_administrator_elevation(
        "apps.core",
        "resolve_compose_migration_review",
        &serde_json::json!({"id":"00000000-0000-4000-8000-000000000000"}),
    ));
    assert!(!operation_requires_administrator_elevation(
        "apps.core",
        "list_compose_migrations",
        &serde_json::json!({}),
    ));
}

#[test]
fn device_requests_require_an_app_and_device_scoped_step_up() {
    for plugin in ["containers.docker", "containers.podman"] {
        assert!(operation_requires_scoped_device_grant(
            plugin,
            "create",
            &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128","read_only":true}]})
        ));
        assert!(
            !operation_requires_administrator_elevation(
                plugin,
                "create",
                &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128","read_only":true}]})
            ),
            "a general host token must never count as device authorization"
        );
    }
    assert!(!operation_requires_scoped_device_grant(
        "containers.docker",
        "create",
        &serde_json::json!({"devices":[]})
    ));
    assert!(operation_requires_scoped_device_grant(
        "containers.docker",
        "start",
        &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
    ));
    assert!(!operation_requires_scoped_device_grant(
        "containers.apple",
        "create",
        &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
    ));
    assert!(operation_requires_administrator_elevation(
        "storage.format",
        "format",
        &serde_json::json!({"device":"/dev/vdb"})
    ));
    assert!(!operation_requires_administrator_elevation(
        "apps.core",
        "create",
        &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
    ));
    assert!(!operation_requires_administrator_elevation(
        "storage.luks",
        "status",
        &serde_json::json!({"device":"/dev/vdb"})
    ));
    assert_eq!(
        scheduled_operation_rejection(
            "containers.podman",
            "create",
            &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
        ),
        Some(
            "container device access requires a fresh app- and device-scoped confirmation and cannot be scheduled"
        )
    );
    assert_eq!(
        scheduled_operation_rejection(
            "containers.podman",
            "create",
            &serde_json::json!({"devices":[]})
        ),
        None
    );
    for operation in [
        "format",
        "open",
        "close",
        "enable_boot_unlock",
        "disable_boot_unlock",
    ] {
        assert!(operation_requires_administrator_elevation(
            "storage.luks",
            operation,
            &serde_json::json!({"device":"/dev/vdb"})
        ));
    }
}

#[test]
fn scoped_device_grant_binds_session_app_exact_plan_and_is_one_shot() {
    let core = Arc::new(Core::new(
        homekhelper_state::StateStore::open(":memory:").unwrap(),
    ));
    let state = ApiState::new(core, false, true);
    let subject = Subject::bootstrap_admin();
    let devices = vec![ScopedContainerDevice {
        host_path: "/dev/dri/renderD128".into(),
        read_only: true,
    }];
    let reordered = vec![
        ScopedContainerDevice {
            host_path: "/dev/ttyUSB0".into(),
            read_only: true,
        },
        devices[0].clone(),
    ];
    let canonical = vec![
        devices[0].clone(),
        ScopedContainerDevice {
            host_path: "/dev/ttyUSB0".into(),
            read_only: true,
        },
    ];
    assert_eq!(
        container_device_plan_hash("jellyfin", &reordered)
            .unwrap()
            .1,
        container_device_plan_hash("jellyfin", &canonical)
            .unwrap()
            .1,
        "device list order must not change the canonical grant scope"
    );
    let cookie = "session-cookie";

    let (token, _) = issue_container_device_grant(
        &state,
        &subject,
        &secret_digest(cookie.as_bytes()),
        "jellyfin",
        &container_device_plan_hash("jellyfin", &devices).unwrap().1,
    )
    .unwrap();
    assert!(
        consume_container_device_grant(&state, &token, &subject, cookie, "jellyfin", &devices)
            .is_ok()
    );
    assert!(
        consume_container_device_grant(&state, &token, &subject, cookie, "jellyfin", &devices)
            .is_err(),
        "a successful grant must not be replayable"
    );

    let issue = |app_id: &str, plan: &[ScopedContainerDevice]| {
        issue_container_device_grant(
            &state,
            &subject,
            &secret_digest(cookie.as_bytes()),
            app_id,
            &container_device_plan_hash(app_id, plan).unwrap().1,
        )
        .unwrap()
        .0
    };
    let wrong_app = issue("immich", &devices);
    assert!(
        consume_container_device_grant(&state, &wrong_app, &subject, cookie, "jellyfin", &devices)
            .is_err()
    );
    let writable = vec![ScopedContainerDevice {
        host_path: "/dev/dri/renderD128".into(),
        read_only: false,
    }];
    let wrong_mode = issue("jellyfin", &writable);
    assert!(
        consume_container_device_grant(&state, &wrong_mode, &subject, cookie, "jellyfin", &devices)
            .is_err()
    );
    let wrong_session = issue("jellyfin", &devices);
    assert!(
        consume_container_device_grant(
            &state,
            &wrong_session,
            &subject,
            "different-session",
            "jellyfin",
            &devices
        )
        .is_err()
    );
    let wrong_user = issue("jellyfin", &devices);
    let mut another_subject = subject.clone();
    another_subject.id = uuid::Uuid::new_v4();
    assert!(
        consume_container_device_grant(
            &state,
            &wrong_user,
            &another_subject,
            cookie,
            "jellyfin",
            &devices
        )
        .is_err()
    );

    let expired = issue("jellyfin", &devices);
    state
        .container_device_access
        .lock()
        .unwrap()
        .grants
        .get_mut(&secret_digest(expired.as_bytes()))
        .unwrap()
        .expires_at = Instant::now() - Duration::from_secs(1);
    assert!(
        consume_container_device_grant(&state, &expired, &subject, cookie, "jellyfin", &devices)
            .is_err()
    );
}

#[tokio::test]
async fn device_grant_challenge_checks_password_csrf_and_issues_only_scoped_token() {
    let core = Arc::new(Core::new(
        homekhelper_state::StateStore::open(":memory:").unwrap(),
    ));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "fresh-admin-password")
        .unwrap();
    let session = core
        .auth
        .authenticate_password("admin", "fresh-admin-password")
        .unwrap();
    let state = ApiState::new(core.clone(), false, true);
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let devices = vec![ScopedContainerDevice {
        host_path: "/dev/dri/renderD128".into(),
        read_only: true,
    }];
    let response = create_container_device_grant_challenge(
        State(state.clone()),
        headers.clone(),
        Json(ContainerDeviceGrantChallengeRequest {
            password: "fresh-admin-password".into(),
            app_id: "jellyfin".into(),
            devices: devices.clone(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(body["requires_passkey"], false);
    let token = body["token"].as_str().unwrap();
    assert!(
        core.auth
            .authenticate_host_access_token(&session.token, token)
            .is_err(),
        "a device token must not authenticate as a global host token"
    );
    assert!(
        consume_container_device_grant(
            &state,
            token,
            &session.subject,
            &session.token,
            "jellyfin",
            &devices,
        )
        .is_ok()
    );

    headers.remove("x-csrf-token");
    let missing_csrf = create_container_device_grant_challenge(
        State(state),
        headers,
        Json(ContainerDeviceGrantChallengeRequest {
            password: "fresh-admin-password".into(),
            app_id: "jellyfin".into(),
            devices,
        }),
    )
    .await;
    assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
}

#[test]
fn device_grant_lifetime_obeys_the_shared_admin_step_up_policy() {
    let core = Arc::new(Core::new(
        homekhelper_state::StateStore::open(":memory:").unwrap(),
    ));
    let state = ApiState::new(core, false, true).with_host_access_policy(
        HostAccessPolicy::new(30, SecondFactorRequirement::Required).unwrap(),
    );
    let subject = Subject::bootstrap_admin();
    let cookie = "browser-session";
    let devices = [ScopedContainerDevice {
        host_path: "/dev/dri/renderD128".into(),
        read_only: true,
    }];
    let now = current_unix();
    let (token, expires_at_unix) = issue_container_device_grant(
        &state,
        &subject,
        &secret_digest(cookie.as_bytes()),
        "jellyfin",
        &container_device_plan_hash("jellyfin", &devices).unwrap().1,
    )
    .unwrap();

    assert!(expires_at_unix > now);
    assert!(
        expires_at_unix <= now + 30,
        "the scoped device grant must not outlive the configured elevation window"
    );
    let issued_at = Instant::now();
    let access = state.container_device_access.lock().unwrap();
    let stored = access
        .grants
        .get(&secret_digest(token.as_bytes()))
        .expect("issued one-shot grant remains stored until used");
    assert!(stored.expires_at > issued_at);
    assert!(
        stored.expires_at <= issued_at + Duration::from_secs(30),
        "the server-side expiry used by validation must honor the same configured window"
    );
}

#[test]
fn scoped_passkey_ceremony_cannot_be_finished_as_global_host_elevation() {
    let core = Arc::new(Core::new(
        homekhelper_state::StateStore::open(":memory:").unwrap(),
    ));
    let state = ApiState::new(core, false, true);
    state
        .container_device_access
        .lock()
        .unwrap()
        .scoped_ceremonies
        .insert(
            "scoped-ceremony".into(),
            Instant::now() + CONTAINER_DEVICE_CHALLENGE_TTL,
        );
    assert!(is_scoped_container_ceremony(&state, "scoped-ceremony"));
    assert!(!is_scoped_container_ceremony(
        &state,
        "ordinary-host-ceremony"
    ));
    let pending = PendingContainerDeviceChallenge {
        user_id: uuid::Uuid::new_v4(),
        session_hash: "session-a".into(),
        app_id: "jellyfin".into(),
        device_plan_hash: "plan-a".into(),
        expires_at: Instant::now() + Duration::from_secs(30),
    };
    assert!(container_device_challenge_matches(
        &pending,
        pending.user_id,
        "session-a",
        "jellyfin",
        "plan-a"
    ));
    assert!(!container_device_challenge_matches(
        &pending,
        pending.user_id,
        "session-a",
        "immich",
        "plan-a"
    ));
    assert!(!container_device_challenge_matches(
        &pending,
        pending.user_id,
        "session-b",
        "jellyfin",
        "plan-a"
    ));
}

#[test]
fn external_exposure_mutations_require_fresh_administrator_elevation() {
    for operation in [
        "apply_nat",
        "apply_firewall",
        "rollback_firewall",
        "apply",
        "disable",
    ] {
        assert!(operation_requires_administrator_elevation(
            "network.external-exposure",
            operation,
            &serde_json::json!({})
        ));
    }
    for operation in ["list", "plan", "upsert", "remove"] {
        assert!(!operation_requires_administrator_elevation(
            "network.external-exposure",
            operation,
            &serde_json::json!({})
        ));
    }
    assert!(!operation_requires_administrator_elevation(
        "network.other-plugin",
        "apply_nat",
        &serde_json::json!({})
    ));
}

#[test]
fn vpn_runtime_changes_require_fresh_administrator_elevation() {
    for (plugin, operation) in [
        ("vpn.wireguard", "apply_plan"),
        ("vpn.wireguard", "stop_interface"),
        ("vpn.openvpn", "apply_server_plan"),
        ("vpn.openvpn", "stop_server"),
        ("vpn.openvpn", "apply_client_plan"),
        ("vpn.openvpn", "stop_client"),
    ] {
        assert!(operation_requires_administrator_elevation(
            plugin,
            operation,
            &serde_json::json!({"id":"vpn-test"})
        ));
    }
    for (plugin, operation) in [
        ("vpn.wireguard", "list_interfaces"),
        ("vpn.wireguard", "upsert_plan"),
        ("vpn.wireguard", "remove_plan"),
        ("vpn.openvpn", "list_clients"),
        ("vpn.openvpn", "upsert_server_plan"),
        ("vpn.openvpn", "upsert_client_plan"),
    ] {
        assert!(!operation_requires_administrator_elevation(
            plugin,
            operation,
            &serde_json::json!({})
        ));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_resource_acl_denial_skips_c_and_allow_passes_callback_scoped_table() {
    use homekhelper_plugin_runtime::{
        NativePluginAdapter, NativePluginLoader, NativePluginOperationContract,
        NativePluginResourceBinding, TrustedDigestVerifier,
    };
    use std::process::Command;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-api-native-v4-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let library_path = root.join("plugin.so");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../homekhelper-plugin-runtime/examples/native_echo_v4.c");
    let include =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let compiler = Command::new("cc")
        .arg("-I")
        .arg(include)
        .args(["-shared", "-fPIC", "-o"])
        .arg(&library_path)
        .arg(source)
        .output()
        .unwrap();
    assert!(
        compiler.status.success(),
        "compile native API fixture: {}",
        String::from_utf8_lossy(&compiler.stderr)
    );
    let library_path = std::fs::canonicalize(library_path).unwrap();
    let digest = format!(
        "{:x}",
        sha2::Sha256::digest(std::fs::read(&library_path).unwrap())
    );
    let loaded = NativePluginLoader::load(
        &library_path,
        &TrustedDigestVerifier::new(BTreeMap::from([(library_path.clone(), digest)])),
    )
    .unwrap();
    let adapter = NativePluginAdapter::new(
        Arc::new(loaded),
        vec![NativePluginOperationContract {
            operation: PluginOperation {
                id: "check".into(),
                title: "Check target access".into(),
                description: "Evaluate a nested resource permission centrally.".into(),
                kind: OperationKind::Query,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"worker", "target":"private"}),
            },
            host_capabilities: vec![],
            primary_resource: Some(NativePluginResourceBinding {
                json_pointer: "/resource".into(),
                resource_prefix: "app:".into(),
                action: "app.open".into(),
            }),
            authorization_requirements: vec![NativePluginResourceBinding {
                json_pointer: "/target".into(),
                resource_prefix: "file:/".into(),
                action: "file.read".into(),
            }],
        }],
    )
    .unwrap();

    let core = Arc::new(Core::new(
        homekhelper_state::StateStore::open(":memory:").unwrap(),
    ));
    core.auth
        .bootstrap_administrator("admin", "Administrator", "native-test-password")
        .unwrap();
    core.auth
        .create_user("alice", "Alice", "alice-test-password", false)
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "native-plugin-page".into(),
            priority: 10,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "plugin:example.native-v4-policy".into(),
            action: "plugin.view".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "native-primary-allow".into(),
            priority: 10,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "app:worker".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "native-nested-deny".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "file:/private".into(),
            action: "file.read".into(),
            effect: homekhelper_core::AclEffect::Deny,
        })
        .unwrap();
    core.plugins.register(Arc::new(adapter)).await.unwrap();
    let session = core
        .auth
        .authenticate_password("alice", "alice-test-password")
        .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        "cookie",
        HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
    );
    headers.insert(
        "x-csrf-token",
        HeaderValue::from_str(&session.csrf_token).unwrap(),
    );
    let state = ApiState::new(core.clone(), false, false);
    let input = serde_json::json!({"resource":"worker", "target":"private"});
    let denied = plugin_invoke(
        State(state.clone()),
        headers.clone(),
        Path(("example.native-v4-policy".into(), "check".into())),
        Json(input.clone()),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    core.policy.remove_rule("native-nested-deny").unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "native-nested-allow".into(),
            priority: 10,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "file:/private".into(),
            action: "file.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let allowed = plugin_invoke(
        State(state),
        headers,
        Path(("example.native-v4-policy".into(), "check".into())),
        Json(input),
    )
    .await;
    assert_eq!(allowed.status(), StatusCode::OK);
    let body = to_bytes(allowed.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"allowed":true,"missing":false})
    );
    core.plugins.shutdown().await.unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn ssh_private_key_transport_requires_https_or_verified_loopback() {
    let mut headers = HeaderMap::new();
    assert!(!ssh_key_transport_allowed(false, &[], &headers));

    // The helper only accepts loopback when it receives the peer address rebuilt by server
    // middleware, not a client-supplied forwarding header.
    headers.insert(VERIFIED_PEER_IP_HEADER, "127.0.0.1".parse().unwrap());
    assert!(ssh_key_transport_allowed(false, &[], &headers));
    headers.insert(VERIFIED_PEER_IP_HEADER, "192.0.2.8".parse().unwrap());
    assert!(!ssh_key_transport_allowed(false, &[], &headers));

    let proxy_ip = "192.0.2.10".parse::<IpAddr>().unwrap();
    headers.insert(
        VERIFIED_PEER_IP_HEADER,
        proxy_ip.to_string().parse().unwrap(),
    );
    headers.insert("x-forwarded-proto", "https".parse().unwrap());
    assert!(!ssh_key_transport_allowed(true, &[proxy_ip], &headers));
    headers.insert(TRUSTED_SOURCE_IP_HEADER, "192.0.2.8".parse().unwrap());
    assert!(ssh_key_transport_allowed(true, &[proxy_ip], &headers));
    assert!(!ssh_key_transport_allowed(true, &[], &headers));
    headers.insert("x-forwarded-proto", "http".parse().unwrap());
    assert!(!ssh_key_transport_allowed(true, &[proxy_ip], &headers));
}

#[tokio::test]
async fn ssh_terminal_assets_serve_the_pinned_terminal_bundle() {
    let response = ssh_terminal_xterm_js().await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "text/javascript; charset=utf-8"
    );
    let body = to_bytes(response.into_body(), 700_000).await.unwrap();
    let source = std::str::from_utf8(&body).unwrap();
    assert!(source.contains("Terminal"));
    assert!(body.len() > 400_000);

    let response = ssh_terminal_xterm_css().await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 20_000).await.unwrap();
    assert!(std::str::from_utf8(&body).unwrap().contains(".xterm"));
}
