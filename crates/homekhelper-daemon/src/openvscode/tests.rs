use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

async fn fake_http_upstream(
    status: &'static str,
    content_type: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 2048];
        let _ = stream.read(&mut request).await;
        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    (address, task)
}

struct AllowAll;

#[async_trait]
impl InvocationAuthorizer for AllowAll {
    async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
        Ok(true)
    }
}

struct DenyWrite;

#[async_trait]
impl InvocationAuthorizer for DenyWrite {
    async fn can(&self, _resource: &str, action: &str) -> Result<bool> {
        Ok(action != "file.write")
    }
}

struct RevocableFileAccess(AtomicBool);

#[async_trait]
impl InvocationAuthorizer for RevocableFileAccess {
    async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

struct Provider {
    starts: AtomicUsize,
    stops: AtomicUsize,
}

#[async_trait]
impl OpenVsCodeContainerProvider for Provider {
    async fn create_and_start(&self, launch: &OpenVsCodeLaunch) -> Result<OpenVsCodeEndpoint> {
        assert!(launch.root_filesystem_read_only && launch.drop_all_capabilities);
        assert!(launch.no_new_privileges && launch.no_external_egress);
        assert!(launch.devices.is_empty());
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(OpenVsCodeEndpoint {
            container_id: launch.id.clone(),
            address: "172.22.0.2:3000".parse().unwrap(),
        })
    }

    async fn stop_and_remove(&self, id: &str) -> Result<()> {
        assert!(id.starts_with("hk-openvscode-"));
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct Workspaces {
    root: PathBuf,
    removes: AtomicUsize,
}

struct MissingWorkspace {
    root: PathBuf,
    removes: AtomicUsize,
}

struct ReadinessFailureProvider {
    upstream: SocketAddr,
    starts: AtomicUsize,
    rollbacks: AtomicUsize,
}

#[async_trait]
impl OpenVsCodeContainerProvider for ReadinessFailureProvider {
    async fn create_and_start(&self, launch: &OpenVsCodeLaunch) -> Result<OpenVsCodeEndpoint> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        if let Err(error) =
            wait_for_loopback_upstream(self.upstream, Duration::from_millis(40)).await
        {
            self.rollbacks.fetch_add(1, Ordering::SeqCst);
            return Err(error).context("fake runtime rollback after failed health check");
        }
        Ok(OpenVsCodeEndpoint {
            container_id: launch.id.clone(),
            address: "172.22.0.2:3000".parse().unwrap(),
        })
    }

    async fn stop_and_remove(&self, _id: &str) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl OpenVsCodeWorkspaceStore for Workspaces {
    fn root(&self) -> &Path {
        &self.root
    }
    async fn stage_one_file(&self, session: Uuid, selected_file: &str) -> Result<PathBuf> {
        assert_eq!(selected_file, "docs/readme.md");
        let workspace = self.root.join(session.to_string()).join("workspace");
        tokio::fs::create_dir_all(&workspace).await?;
        Ok(workspace)
    }
    async fn remove(&self, _session: Uuid) -> Result<()> {
        self.removes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait]
impl OpenVsCodeWorkspaceStore for MissingWorkspace {
    fn root(&self) -> &Path {
        &self.root
    }

    async fn stage_one_file(&self, session: Uuid, _selected_file: &str) -> Result<PathBuf> {
        Ok(self.root.join(session.to_string()).join("workspace"))
    }

    async fn remove(&self, _session: Uuid) -> Result<()> {
        self.removes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn launch_plan_is_private_bridge_only_and_least_privilege() {
    let plan = OpenVsCodeLaunch::new(
        Uuid::new_v4(),
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        PathBuf::from("/srv/editor/session"),
    )
    .unwrap();
    assert_eq!(plan.workspace_mount, "/workspace");
    assert!(!plan.workspace_read_only);
    assert!(plan.root_filesystem_read_only);
    assert!(plan.drop_all_capabilities && plan.no_new_privileges);
    assert!(plan.no_external_egress && plan.devices.is_empty());
    assert!(
        OpenVsCodeLaunch::new(
            Uuid::new_v4(),
            "example/editor:latest",
            PathBuf::from("/tmp")
        )
        .is_err()
    );
}

#[test]
fn helper_endpoint_is_bound_to_its_uuid_and_cannot_select_arbitrary_targets() {
    let id = Uuid::new_v4();
    let launch = OpenVsCodeLaunch::new(
        id,
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        PathBuf::from("/srv/editor/session"),
    )
    .unwrap();
    let valid = serde_json::json!({
        "container_id": launch.id.clone(),
        "address": "172.22.0.2:3000"
    });
    assert!(parse_openvscode_endpoint(&valid.to_string(), &launch).is_ok());

    for endpoint in [
        serde_json::json!({"container_id":"hk-openvscode-other","address":"172.22.0.2:3000"}),
        serde_json::json!({"container_id":launch.id.clone(),"address":"169.254.169.254:3000"}),
        serde_json::json!({"container_id":launch.id.clone(),"address":"8.8.8.8:3000"}),
        serde_json::json!({"container_id":launch.id.clone(),"address":"172.22.0.2:80"}),
        serde_json::json!({"container_id":launch.id.clone(),"address":"172.22.0.2:3000","url":"http://169.254.169.254"}),
    ] {
        assert!(parse_openvscode_endpoint(&endpoint.to_string(), &launch).is_err());
    }
}

#[tokio::test]
async fn readiness_probe_requires_successful_html_from_loopback() {
    let (address, response) = fake_http_upstream("200 OK", "text/html; charset=utf-8").await;
    wait_for_loopback_upstream(address, Duration::from_secs(1))
        .await
        .unwrap();
    response.await.unwrap();

    let (address, response) = fake_http_upstream("200 OK", "application/json").await;
    assert!(
        wait_for_loopback_upstream(address, Duration::from_millis(40))
            .await
            .is_err(),
        "a generic TCP/HTTP service is not the editor HTML readiness signal"
    );
    response.await.unwrap();

    assert!(
        wait_for_loopback_upstream("192.0.2.1:3000".parse().unwrap(), Duration::from_millis(1),)
            .await
            .is_err(),
        "non-loopback addresses must be rejected before any connect attempt"
    );
}

#[tokio::test]
async fn unix_provider_removes_container_when_editor_http_health_fails() {
    let files_root =
        std::env::temp_dir().join(format!("homekhelper-editor-provider-{}", Uuid::new_v4()));
    let id = Uuid::new_v4();
    let workspace = files_root
        .join("openvscode")
        .join(id.to_string())
        .join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let socket_path = files_root.join("helper.sock");
    let helper = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let actions = Arc::new(StdMutex::new(Vec::<&'static str>::new()));
    let recorded_actions = Arc::clone(&actions);
    let helper_task = tokio::spawn(async move {
        for expected in ["create", "remove"] {
            let (mut stream, _) = helper.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            let PrivilegedRequest::OpenVsCode { command, .. } = request else {
                panic!("unexpected helper request")
            };
            let response = match command {
                OpenVsCodeAction::Create { id, .. } if expected == "create" => {
                    PrivilegedResponse::Containers {
                        output: serde_json::to_string(&OpenVsCodeEndpoint {
                            container_id: format!("hk-openvscode-{id}"),
                            address: "172.22.0.2:3000".parse().unwrap(),
                        })
                        .unwrap(),
                    }
                }
                OpenVsCodeAction::Remove { .. } if expected == "remove" => {
                    PrivilegedResponse::Applied
                }
                other => panic!("unexpected OpenVSCode helper action: {other:?}"),
            };
            recorded_actions.lock().unwrap().push(expected);
            stream
                .write_all(&serde_json::to_vec(&response).unwrap())
                .await
                .unwrap();
        }
    });
    let provider = UnixSocketOpenVsCodeProvider::new(
        &socket_path,
        ContainerRuntime::Docker,
        files_root.join("openvscode"),
    )
    .with_readiness_timeout(Duration::from_millis(40));
    let launch = OpenVsCodeLaunch::new(
        id,
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        workspace,
    )
    .unwrap();
    let error = provider.create_and_start(&launch).await.unwrap_err();
    assert!(format!("{error:#}").contains("did not become ready"));
    helper_task.await.unwrap();
    assert_eq!(*actions.lock().unwrap(), ["create", "remove"]);
    std::fs::remove_dir_all(files_root).unwrap();
}

#[tokio::test]
async fn manager_discards_staged_workspace_when_fake_runtime_health_fails() {
    let (upstream, response) = fake_http_upstream("503 Service Unavailable", "text/html").await;
    let workspace_root =
        std::env::temp_dir().join(format!("homekhelper-editor-health-fail-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace_root).unwrap();
    let provider = Arc::new(ReadinessFailureProvider {
        upstream,
        starts: AtomicUsize::new(0),
        rollbacks: AtomicUsize::new(0),
    });
    let workspaces = Arc::new(Workspaces {
        root: workspace_root.clone(),
        removes: AtomicUsize::new(0),
    });
    let manager = OpenVsCodeSessions::new(
        provider.clone(),
        workspaces.clone(),
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "editor.homekhelper.example",
        8443,
    )
    .unwrap();
    let error = manager
        .start(
            "user-1",
            "docs/readme.md",
            Arc::new(AllowAll),
            TrustedPolicyContext::default(),
        )
        .await
        .unwrap_err();
    response.await.unwrap();
    assert!(format!("{error:#}").contains("failed health check"));
    assert_eq!(provider.starts.load(Ordering::SeqCst), 1);
    assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
    assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
    assert!(manager.sessions.lock().await.is_empty());
    std::fs::remove_dir_all(workspace_root).unwrap();
}

#[tokio::test]
async fn manager_removes_workspace_when_startup_path_validation_fails() {
    let workspace_root =
        std::env::temp_dir().join(format!("homekhelper-editor-missing-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace_root).unwrap();
    let provider = Arc::new(Provider {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
    });
    let workspaces = Arc::new(MissingWorkspace {
        root: workspace_root.clone(),
        removes: AtomicUsize::new(0),
    });
    let manager = OpenVsCodeSessions::new(
        provider.clone(),
        workspaces.clone(),
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "editor.homekhelper.example",
        8443,
    )
    .unwrap();

    assert!(
        manager
            .start(
                "user-1",
                "docs/readme.md",
                Arc::new(AllowAll),
                TrustedPolicyContext::default(),
            )
            .await
            .is_err()
    );
    assert_eq!(provider.starts.load(Ordering::SeqCst), 0);
    assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
    assert!(manager.sessions.lock().await.is_empty());
    std::fs::remove_dir_all(workspace_root).unwrap();
}

#[tokio::test]
async fn lifecycle_stages_only_after_acl_checks_and_cleans_up() {
    let workspace_root =
        std::env::temp_dir().join(format!("homekhelper-editor-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace_root).unwrap();
    let provider = Arc::new(Provider {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
    });
    let workspaces = Arc::new(Workspaces {
        root: workspace_root.clone(),
        removes: AtomicUsize::new(0),
    });
    let manager = OpenVsCodeSessions::new(
        provider.clone(),
        workspaces.clone(),
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "editor.homekhelper.example",
        8443,
    )
    .unwrap();
    assert!(
        manager
            .start(
                "user-1",
                "docs/readme.md",
                Arc::new(DenyWrite),
                TrustedPolicyContext::default(),
            )
            .await
            .is_err(),
        "both file.read and file.write ACLs are required"
    );
    assert_eq!(provider.starts.load(Ordering::SeqCst), 0);
    let session = manager
        .start(
            "user-1",
            "docs/readme.md",
            Arc::new(AllowAll),
            TrustedPolicyContext::default(),
        )
        .await
        .unwrap();
    assert!(
        manager
            .start(
                "user-1",
                "docs/readme.md",
                Arc::new(AllowAll),
                TrustedPolicyContext::default(),
            )
            .await
            .is_err(),
        "single-session provider must reject a concurrent session"
    );
    assert!(session.origin.starts_with("https://"));
    assert!(
        manager
            .relaunch(
                session.id,
                "another-user",
                Arc::new(AllowAll),
                TrustedPolicyContext::default(),
            )
            .await
            .is_err(),
        "a different account cannot receive a launch ticket for this private workspace"
    );
    assert!(
        manager
            .relaunch(
                session.id,
                "user-1",
                Arc::new(DenyWrite),
                TrustedPolicyContext::default(),
            )
            .await
            .is_err(),
        "the current file.write permission is checked before a fresh ticket is issued"
    );
    let relaunched = manager
        .relaunch(
            session.id,
            "user-1",
            Arc::new(AllowAll),
            TrustedPolicyContext::default(),
        )
        .await
        .unwrap();
    assert_ne!(session.launch_token, relaunched.launch_token);
    let editor_host = format!("{}.editor.homekhelper.example:8443", session.id);
    assert!(
        manager
            .exchange_proxy_ticket(
                session.id,
                &editor_host,
                &session.origin,
                &session.launch_token,
            )
            .await
            .is_none(),
        "relaunch invalidates the previous unconsumed launch ticket"
    );
    let (cookie, upstream) = manager
        .exchange_proxy_ticket(
            session.id,
            &editor_host,
            &relaunched.origin,
            &relaunched.launch_token,
        )
        .await
        .unwrap();
    assert_eq!(upstream, "172.22.0.2:3000".parse().unwrap());
    assert!(
        manager
            .exchange_proxy_ticket(
                session.id,
                &editor_host,
                &session.origin,
                &session.launch_token,
            )
            .await
            .is_none(),
        "launch tickets are one-use"
    );
    assert_eq!(
        manager
            .authorize_proxy(session.id, &editor_host, &session.origin, &cookie)
            .await,
        Some(upstream)
    );
    assert!(
        manager
            .authorize_proxy(
                session.id,
                "dashboard.example:8443",
                &session.origin,
                &cookie
            )
            .await
            .is_none()
    );
    assert!(
        manager
            .authorize_proxy(
                session.id,
                &editor_host,
                &session.origin,
                &session.launch_token
            )
            .await
            .is_none()
    );
    let socket_lease = crate::openvscode_gateway::OpenVsCodeGatewaySessions::lease_proxy_websocket(
        &manager, session.id,
    )
    .await
    .unwrap();
    {
        let mut live = manager.sessions.lock().await;
        let entry = live.get_mut(&session.id).unwrap();
        *entry
            .last_activity
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) =
            Instant::now() - MAX_SESSION_IDLE - Duration::from_secs(1);
        manager.reap_expired_locked(&mut live).await;
        assert!(
            live.contains_key(&session.id),
            "an active websocket is a lease"
        );
    }
    drop(socket_lease);
    {
        let mut live = manager.sessions.lock().await;
        let entry = live.get_mut(&session.id).unwrap();
        *entry
            .last_activity
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) =
            Instant::now() - MAX_SESSION_IDLE - Duration::from_secs(1);
        manager.reap_expired_locked(&mut live).await;
        assert!(
            !live.contains_key(&session.id),
            "idle session should be cleaned up"
        );
    }
    assert!(!manager.stop(session.id, "user-1").await.unwrap());
    assert_eq!(provider.starts.load(Ordering::SeqCst), 1);
    assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
    assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(workspace_root).unwrap();
}

#[tokio::test]
async fn proxy_revokes_editor_session_when_file_acl_is_removed() {
    let workspace_root =
        std::env::temp_dir().join(format!("homekhelper-editor-acl-revoke-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace_root).unwrap();
    let provider = Arc::new(Provider {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
    });
    let workspaces = Arc::new(Workspaces {
        root: workspace_root.clone(),
        removes: AtomicUsize::new(0),
    });
    let manager = OpenVsCodeSessions::new(
        provider.clone(),
        workspaces.clone(),
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "editor.homekhelper.example",
        8443,
    )
    .unwrap();
    let access = Arc::new(RevocableFileAccess(AtomicBool::new(true)));
    let session = manager
        .start(
            "user-1",
            "docs/readme.md",
            access.clone(),
            TrustedPolicyContext::default(),
        )
        .await
        .unwrap();
    let host = format!("{}.editor.homekhelper.example:8443", session.id);
    let (cookie, _) = manager
        .exchange_proxy_ticket(session.id, &host, &session.origin, &session.launch_token)
        .await
        .expect("one-use editor ticket is exchanged");
    assert!(
        manager
            .authorize_proxy(session.id, &host, &session.origin, &cookie)
            .await
            .is_some()
    );
    let mut socket_lease =
        crate::openvscode_gateway::OpenVsCodeGatewaySessions::lease_proxy_websocket(
            &manager, session.id,
        )
        .await
        .expect("authorized editor websocket holds its runtime lease");

    access.0.store(false, Ordering::SeqCst);
    manager.reap_and_revalidate().await;
    tokio::time::timeout(Duration::from_secs(1), socket_lease.wait_for_shutdown())
        .await
        .expect("file ACL revocation signals every active editor WebSocket");
    assert!(!manager.sessions.lock().await.contains_key(&session.id));
    drop(socket_lease);
    assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
    assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(workspace_root).unwrap();
}

#[tokio::test]
async fn authenticated_api_to_https_editor_ticket_publish_vertical_uses_local_fixtures() {
    use homekhelper_core::{AclEffect, AclRule, AclSubject, Core};
    use homekhelper_state::StateStore;
    use std::process::Command;

    let root = std::env::temp_dir().join(format!("homekhelper-editor-vertical-{}", Uuid::new_v4()));
    let files_root = root.join("files");
    std::fs::create_dir_all(files_root.join("notes")).unwrap();
    let source_file = files_root.join("notes/e2e.txt");
    std::fs::write(&source_file, "original from managed files").unwrap();

    let certificate_pem = root.join("editor.crt.pem");
    let key_pem = root.join("editor.key.pem");
    let certificate_der = root.join("editor.crt.der");
    let key_der = root.join("editor.key.der");
    let generated = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout",
        ])
        .arg(&key_pem)
        .args(["-out"])
        .arg(&certificate_pem)
        .args([
            "-subj",
            "/CN=editor.example.test",
            "-addext",
            "subjectAltName=DNS:*.editor.example.test",
        ])
        .output()
        .expect("OpenSSL is required for the local HTTPS fixture");
    assert!(
        generated.status.success(),
        "could not create local editor certificate: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    for (args, input, output) in [
        (vec!["x509", "-in"], &certificate_pem, &certificate_der),
        (
            vec!["pkcs8", "-topk8", "-nocrypt", "-in"],
            &key_pem,
            &key_der,
        ),
    ] {
        let result = Command::new("openssl")
            .args(args)
            .arg(input)
            .args(["-outform", "DER", "-out"])
            .arg(output)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "could not convert local TLS fixture: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_app = axum::Router::new().route(
        "/",
        axum::routing::get(|| async {
            axum::response::Html(
                "<!doctype html><title>Editor fixture</title><p>EDITOR_FIXTURE_LOADED</p>",
            )
        }),
    );
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream, upstream_app).await.unwrap();
    });

    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_address = tls_listener.local_addr().unwrap();
    let gateway_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_address = gateway_listener.local_addr().unwrap();
    let workspace_store = Arc::new(ManagedOpenVsCodeWorkspaceStore::new(&files_root));
    let provider = Arc::new(Provider {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
    });
    let sessions = Arc::new(
        OpenVsCodeSessions::new(
            provider.clone(),
            workspace_store.clone(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "editor.example.test",
            tls_address.port(),
        )
        .unwrap(),
    );
    let gateway_sessions: Arc<dyn crate::openvscode_gateway::OpenVsCodeGatewaySessions> =
        sessions.clone();
    let gateway_task = tokio::spawn(async move {
        axum::serve(
            gateway_listener,
            crate::openvscode_gateway::OpenVsCodeGateway::new(
                "editor.example.test",
                tls_address.port(),
                gateway_sessions,
            )
            .unwrap()
            .router(),
        )
        .await
        .unwrap();
    });

    let certificate =
        rustls::pki_types::CertificateDer::from(std::fs::read(&certificate_der).unwrap());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        std::fs::read(&key_der).unwrap(),
    ));
    let tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate], key)
    .unwrap();
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let tls_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = tls_listener.accept().await else {
                break;
            };
            let acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(mut gateway_stream) = tokio::net::TcpStream::connect(gateway_address).await
                else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut gateway_stream).await;
            });
        }
    });

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let user = core
        .auth
        .create_user(
            "editor-e2e-user",
            "Editor E2E User",
            "editor-e2e-password-long-enough",
            false,
        )
        .unwrap();
    for (id, resource, action) in [
        ("editor-start", "openvscode", "openvscode.start"),
        ("editor-stop", "openvscode", "openvscode.stop"),
        ("editor-commit", "openvscode", "openvscode.commit"),
        ("editor-file-read", "file:/notes/e2e.txt", "file.read"),
        ("editor-file-write", "file:/notes/e2e.txt", "file.write"),
    ] {
        core.policy
            .upsert_rule(&AclRule {
                id: id.into(),
                priority: 100,
                subject: AclSubject::User(user.username.clone()),
                resource: resource.into(),
                action: action.into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
    }
    let api_state =
        homekhelper_api::ApiState::new(core, false, false).with_openvscode(sessions.clone());
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let api_task = tokio::spawn(async move {
        axum::serve(api_listener, homekhelper_api::router(api_state))
            .await
            .unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap();

    let unauthenticated = client
        .post(format!("http://{api_address}/api/v1/openvscode/sessions"))
        .json(&serde_json::json!({"selected_file":"notes/e2e.txt"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        unauthenticated.status(),
        axum::http::StatusCode::UNAUTHORIZED
    );

    let login = client
        .post(format!("http://{api_address}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "username":"editor-e2e-user",
            "password":"editor-e2e-password-long-enough"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), axum::http::StatusCode::OK);
    let cookie = login.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session: serde_json::Value = login.json().await.unwrap();
    let csrf = session["csrf_token"].as_str().unwrap();

    let no_csrf = client
        .post(format!("http://{api_address}/api/v1/openvscode/sessions"))
        .header(axum::http::header::COOKIE, &cookie)
        .json(&serde_json::json!({"selected_file":"notes/e2e.txt"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), axum::http::StatusCode::FORBIDDEN);
    assert_eq!(provider.starts.load(Ordering::SeqCst), 0);

    let start = client
        .post(format!("http://{api_address}/api/v1/openvscode/sessions"))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", csrf)
        .json(&serde_json::json!({"selected_file":"notes/e2e.txt"}))
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), axum::http::StatusCode::OK);
    let session: serde_json::Value = start.json().await.unwrap();
    let session_id = Uuid::parse_str(session["id"].as_str().unwrap()).unwrap();
    let launch_url = url::Url::parse(session["launch_url"].as_str().unwrap()).unwrap();
    assert_eq!(launch_url.scheme(), "https");
    assert_eq!(
        launch_url.host_str(),
        Some(format!("{session_id}.editor.example.test").as_str())
    );
    assert_eq!(provider.starts.load(Ordering::SeqCst), 1);

    // The fake provider returns the private address enforced by the production API contract.
    // Redirect only the test manager to a loopback HTTP fixture; no container is started.
    sessions
        .sessions
        .lock()
        .await
        .get_mut(&session_id)
        .unwrap()
        .upstream = upstream_address;
    let host = format!("{}:{}", launch_url.host_str().unwrap(), tls_address.port());
    let local_launch = format!(
        "https://127.0.0.1:{}{}?{}",
        tls_address.port(),
        launch_url.path(),
        launch_url.query().unwrap()
    );
    let exchange = client
        .get(&local_launch)
        .header(axum::http::header::HOST, &host)
        .send()
        .await
        .unwrap();
    assert_eq!(exchange.status(), axum::http::StatusCode::SEE_OTHER);
    assert_eq!(exchange.headers()[axum::http::header::LOCATION], "/");
    let editor_cookie = exchange.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let replay = client
        .get(&local_launch)
        .header(axum::http::header::HOST, &host)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), axum::http::StatusCode::FORBIDDEN);
    let editor_page = client
        .get(format!("https://127.0.0.1:{}/", tls_address.port()))
        .header(axum::http::header::HOST, &host)
        .header(axum::http::header::COOKIE, &editor_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(editor_page.status(), axum::http::StatusCode::OK);
    assert!(
        editor_page
            .text()
            .await
            .unwrap()
            .contains("EDITOR_FIXTURE_LOADED")
    );

    let staged_file = workspace_store
        .workspace_root()
        .join(session_id.to_string())
        .join("workspace/e2e.txt");
    tokio::fs::write(&staged_file, "published through authenticated API")
        .await
        .unwrap();
    let commit = client
        .post(format!(
            "http://{api_address}/api/v1/openvscode/sessions/{session_id}/commit"
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(commit.status(), axum::http::StatusCode::OK);
    let commit: serde_json::Value = commit.json().await.unwrap();
    assert_eq!(commit["saved"], true);
    assert_eq!(
        tokio::fs::read_to_string(&source_file).await.unwrap(),
        "published through authenticated API"
    );

    let stop = client
        .delete(format!(
            "http://{api_address}/api/v1/openvscode/sessions/{session_id}"
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(stop.status(), axum::http::StatusCode::OK);
    assert_eq!(
        stop.json::<serde_json::Value>().await.unwrap()["stopped"],
        true
    );
    assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
    assert!(!staged_file.parent().unwrap().parent().unwrap().exists());

    api_task.abort();
    gateway_task.abort();
    tls_task.abort();
    upstream_task.abort();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn authenticated_api_commit_preserves_editor_copy_after_concurrent_files_core_write() {
    use homekhelper_core::{AclEffect, AclRule, AclSubject, Core};
    use homekhelper_module_files::FilesPlugin;
    use homekhelper_state::StateStore;

    let root = std::env::temp_dir().join(format!("homekhelper-editor-conflict-{}", Uuid::new_v4()));
    let files_root = root.join("files");
    std::fs::create_dir_all(files_root.join("notes")).unwrap();
    let source_file = files_root.join("notes/conflict.txt");
    std::fs::write(&source_file, "initial managed content").unwrap();

    let workspace_store = Arc::new(ManagedOpenVsCodeWorkspaceStore::new(&files_root));
    let provider = Arc::new(Provider {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
    });
    let sessions = Arc::new(
        OpenVsCodeSessions::new(
            provider.clone(),
            workspace_store.clone(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "editor.example.test",
            8443,
        )
        .unwrap(),
    );

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.plugins
        .register(Arc::new(FilesPlugin::new(&files_root)))
        .await
        .unwrap();
    let user = core
        .auth
        .create_user(
            "editor-conflict-user",
            "Editor Conflict User",
            "editor-conflict-password-long-enough",
            false,
        )
        .unwrap();
    for (id, resource, action) in [
        ("editor-start", "openvscode", "openvscode.start"),
        ("editor-stop", "openvscode", "openvscode.stop"),
        ("editor-commit", "openvscode", "openvscode.commit"),
        ("editor-file-read", "file:/notes/conflict.txt", "file.read"),
        (
            "editor-file-write",
            "file:/notes/conflict.txt",
            "file.write",
        ),
        (
            "files-core-write",
            "file:/notes/conflict.txt",
            "files.write",
        ),
    ] {
        core.policy
            .upsert_rule(&AclRule {
                id: id.into(),
                priority: 100,
                subject: AclSubject::User(user.username.clone()),
                resource: resource.into(),
                action: action.into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
    }

    let api_state =
        homekhelper_api::ApiState::new(core, false, false).with_openvscode(sessions.clone());
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let api_task = tokio::spawn(async move {
        axum::serve(api_listener, homekhelper_api::router(api_state))
            .await
            .unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();

    let login = client
        .post(format!("http://{api_address}/api/v1/auth/login"))
        .json(&serde_json::json!({
            "username": "editor-conflict-user",
            "password": "editor-conflict-password-long-enough"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), axum::http::StatusCode::OK);
    let cookie = login.headers()[axum::http::header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let login_body: serde_json::Value = login.json().await.unwrap();
    let csrf = login_body["csrf_token"].as_str().unwrap();

    let start = client
        .post(format!("http://{api_address}/api/v1/openvscode/sessions"))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", csrf)
        .json(&serde_json::json!({ "selected_file": "notes/conflict.txt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), axum::http::StatusCode::OK);
    let session: serde_json::Value = start.json().await.unwrap();
    let session_id = Uuid::parse_str(session["id"].as_str().unwrap()).unwrap();

    let staged_file = workspace_store
        .workspace_root()
        .join(session_id.to_string())
        .join("workspace/conflict.txt");
    tokio::fs::write(&staged_file, "unsaved editor changes")
        .await
        .unwrap();

    let concurrent_write = client
        .post(format!(
            "http://{api_address}/api/v1/plugins/files.core/operations/write_text"
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", csrf)
        .json(&serde_json::json!({
            "path": "notes/conflict.txt",
            "content": "concurrent files.core write"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(concurrent_write.status(), axum::http::StatusCode::OK);

    let commit = client
        .post(format!(
            "http://{api_address}/api/v1/openvscode/sessions/{session_id}/commit"
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(commit.status(), axum::http::StatusCode::OK);
    let commit_body: serde_json::Value = commit.json().await.unwrap();
    assert_eq!(commit_body["saved"], false);
    assert_eq!(commit_body["conflict"], true);

    assert_eq!(
        tokio::fs::read_to_string(&source_file).await.unwrap(),
        "concurrent files.core write"
    );
    assert_eq!(
        tokio::fs::read_to_string(&staged_file).await.unwrap(),
        "unsaved editor changes",
        "editor workspace copy must be preserved for manual recovery on conflict"
    );

    let stop = client
        .delete(format!(
            "http://{api_address}/api/v1/openvscode/sessions/{session_id}"
        ))
        .header(axum::http::header::COOKIE, &cookie)
        .header("x-csrf-token", csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(stop.status(), axum::http::StatusCode::OK);
    assert!(!staged_file.parent().unwrap().parent().unwrap().exists());

    api_task.abort();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn graceful_shutdown_removes_every_live_editor_runtime() {
    let workspace_root =
        std::env::temp_dir().join(format!("homekhelper-editor-shutdown-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&workspace_root).unwrap();
    let provider = Arc::new(Provider {
        starts: AtomicUsize::new(0),
        stops: AtomicUsize::new(0),
    });
    let workspaces = Arc::new(Workspaces {
        root: workspace_root.clone(),
        removes: AtomicUsize::new(0),
    });
    let manager = OpenVsCodeSessions::new(
        provider.clone(),
        workspaces.clone(),
        "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "editor.homekhelper.example",
        8443,
    )
    .unwrap();
    let session = manager
        .start(
            "user-1",
            "docs/readme.md",
            Arc::new(AllowAll),
            TrustedPolicyContext::default(),
        )
        .await
        .unwrap();
    assert!(manager.sessions.lock().await.contains_key(&session.id));

    manager.shutdown_all().await.unwrap();
    assert!(manager.sessions.lock().await.is_empty());
    assert_eq!(provider.starts.load(Ordering::SeqCst), 1);
    assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
    assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(workspace_root).unwrap();
}

#[tokio::test]
async fn managed_workspace_store_copies_only_the_selected_file_and_removes_it() {
    let files_root =
        std::env::temp_dir().join(format!("homekhelper-files-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(files_root.join("docs")).unwrap();
    std::fs::write(files_root.join("docs/readme.md"), b"selected").unwrap();
    std::fs::write(files_root.join("docs/sibling.md"), b"not mounted").unwrap();
    let store = ManagedOpenVsCodeWorkspaceStore::new(&files_root);
    let session = Uuid::new_v4();
    let workspace = store
        .stage_one_file(session, "docs/readme.md")
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read(workspace.join("readme.md")).await.unwrap(),
        b"selected"
    );
    assert_eq!(
        tokio::fs::read_dir(&workspace)
            .await
            .unwrap()
            .next_entry()
            .await
            .unwrap()
            .unwrap()
            .file_name(),
        "readme.md"
    );
    tokio::fs::write(workspace.join("readme.md"), b"edited")
        .await
        .unwrap();
    assert_eq!(
        tokio::fs::read(workspace.join("readme.md")).await.unwrap(),
        b"edited"
    );
    store.remove(session).await.unwrap();
    assert!(!workspace.exists());
    std::fs::remove_dir_all(files_root).unwrap();
}

#[test]
fn openvscode_provider_uses_the_managed_workspace_store_root() {
    let files_root = std::env::temp_dir().join(format!(
        "homekhelper-openvscode-root-test-{}",
        Uuid::new_v4()
    ));
    let workspaces = ManagedOpenVsCodeWorkspaceStore::new(&files_root);
    let provider = UnixSocketOpenVsCodeProvider::for_workspace_store(
        "/run/homekhelper/privileged.sock",
        ContainerRuntime::Docker,
        &workspaces,
    );

    assert_eq!(workspaces.workspace_root(), workspaces.root());
    assert_eq!(provider.workspace_root, files_root.join("openvscode"));
    assert_eq!(provider.workspace_root, workspaces.workspace_root());
}

#[test]
fn openvscode_helper_rpc_deadline_exceeds_the_runtime_command_deadline() {
    assert!(
        OPENVSCODE_HELPER_RPC_TIMEOUT > homekhelper_privileged::OPENVSCODE_HELPER_ACTION_TIMEOUT
    );
    assert_eq!(OPENVSCODE_HELPER_RPC_TIMEOUT, Duration::from_secs(600));
}

#[tokio::test]
async fn openvscode_client_waits_for_a_delayed_helper_response_within_its_deadline() {
    let socket_path = std::env::temp_dir().join(format!(
        "homekhelper-openvscode-helper-test-{}.sock",
        Uuid::new_v4()
    ));
    let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stream
            .write_all(&serde_json::to_vec(&PrivilegedResponse::Applied).unwrap())
            .await
            .unwrap();
    });
    let provider = UnixSocketOpenVsCodeProvider::new(
        &socket_path,
        ContainerRuntime::Docker,
        "/var/lib/homekhelper/files/openvscode",
    );

    let response = provider
        .call_with_timeout(
            OpenVsCodeAction::Stop { id: Uuid::new_v4() },
            Duration::from_millis(500),
        )
        .await
        .unwrap();
    helper.await.unwrap();
    std::fs::remove_file(socket_path).unwrap();
    assert!(response.is_empty());
}

#[tokio::test]
async fn managed_workspace_commit_rechecks_acl_and_rejects_source_conflicts() {
    let files_root =
        std::env::temp_dir().join(format!("homekhelper-editor-save-{}", Uuid::new_v4()));
    std::fs::create_dir_all(files_root.join("docs")).unwrap();
    let source = files_root.join("docs/readme.md");
    std::fs::write(&source, b"original").unwrap();
    let store = ManagedOpenVsCodeWorkspaceStore::new(&files_root);
    let session = Uuid::new_v4();
    let workspace = store
        .stage_one_file(session, "docs/readme.md")
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(workspace.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&workspace).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(workspace.join("readme.md"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let context = TrustedPolicyContext::default();

    tokio::fs::write(workspace.join("readme.md"), b"saved")
        .await
        .unwrap();
    assert_eq!(
        store.commit(session, &AllowAll, &context).await.unwrap(),
        WorkspaceCommitResult::Saved
    );
    assert_eq!(tokio::fs::read(&source).await.unwrap(), b"saved");

    tokio::fs::write(workspace.join("readme.md"), b"denied")
        .await
        .unwrap();
    assert_eq!(
        store.commit(session, &DenyWrite, &context).await.unwrap(),
        WorkspaceCommitResult::Denied
    );
    assert_eq!(tokio::fs::read(&source).await.unwrap(), b"saved");

    tokio::fs::write(&source, b"changed elsewhere")
        .await
        .unwrap();
    assert_eq!(
        store.commit(session, &AllowAll, &context).await.unwrap(),
        WorkspaceCommitResult::Conflict
    );
    assert_eq!(
        tokio::fs::read(&source).await.unwrap(),
        b"changed elsewhere"
    );
    store.remove(session).await.unwrap();
    std::fs::remove_dir_all(files_root).unwrap();
}

#[test]
fn managed_path_and_origin_configuration_reject_ambiguous_inputs() {
    for path in ["/etc/passwd", "../secret", "a//b", "a\\b", "a/./b"] {
        assert!(validate_managed_path(path).is_err(), "{path}");
    }
    assert!(validate_origin_suffix(".localhost").is_err());
    assert!(validate_origin_suffix("editor.example.org").is_ok());
    assert!(validate_origin_suffix("homekhelper.example").is_ok());
}
