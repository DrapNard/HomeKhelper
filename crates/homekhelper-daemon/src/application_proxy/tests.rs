use super::*;
use axum::{Router, body::to_bytes, http::StatusCode, routing::any};
use homekhelper_core::{AclEffect, AclRule, AclSubject};
use homekhelper_module_apps::AppsPlugin;
use homekhelper_plugin_api::{OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier};
use homekhelper_state::StateStore;
use std::sync::Mutex;

struct TicketValidationFixture {
    source_ticket_authority: bool,
}

struct TransportReportingNodesFixture {
    node_origin: String,
    reports: Arc<Mutex<Vec<String>>>,
    selections: Arc<Mutex<usize>>,
}

#[async_trait]
impl Plugin for TransportReportingNodesFixture {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.core".into(),
            name: "Transport reporting fixture".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "select_authorized_app_endpoint".into(),
            title: "Select endpoint".into(),
            description: "Test fixture".into(),
            kind: OperationKind::Query,
            capability: "app.open".into(),
            input_example: serde_json::json!({}),
        }]
    }

    async fn invoke(&self, operation: &str, input: Value) -> Result<Value> {
        match operation {
            "select_authorized_app_endpoint" => {
                *self.selections.lock().unwrap() += 1;
                if self.reports.lock().unwrap().contains(&"node-a".to_owned()) {
                    return Ok(serde_json::json!({}));
                }
                Ok(serde_json::json!({
                    "node_id":"node-a",
                    "node_api_origin":self.node_origin,
                    "endpoint":"http://127.0.0.1:8096/app/",
                }))
            }
            "create_app_proxy_ticket" => Ok(serde_json::json!({"ticket":"test"})),
            "record_app_proxy_transport_failure" => {
                self.reports.lock().unwrap().push(
                    input["node_id"]
                        .as_str()
                        .context("fixture report has no node id")?
                        .to_owned(),
                );
                Ok(serde_json::json!({"recorded":true}))
            }
            _ => bail!("unknown fixture operation {operation}"),
        }
    }
}

#[async_trait]
impl Plugin for TicketValidationFixture {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.core".into(),
            name: "Nodes ticket fixture".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "validate_app_proxy_ticket".into(),
            title: "Validate test ticket".into(),
            description: "Test fixture".into(),
            kind: OperationKind::Command,
            capability: "app.open".into(),
            input_example: serde_json::json!({}),
        }]
    }

    async fn invoke(&self, operation: &str, _input: Value) -> Result<Value> {
        if operation != "validate_app_proxy_ticket" {
            bail!("unknown fixture operation")
        }
        Ok(serde_json::json!({
            "authorized": true,
            "source_ticket_authority": self.source_ticket_authority,
        }))
    }
}

#[test]
fn application_urls_keep_the_catalog_prefix_and_request_query() {
    let upstream = Url::parse("http://127.0.0.1:8096/jellyfin/").unwrap();
    let result = app_request_url(&upstream, "/web/index.html?lang=en").unwrap();
    assert_eq!(
        result.as_str(),
        "http://127.0.0.1:8096/jellyfin/web/index.html?lang=en"
    );
}

#[tokio::test]
async fn mesh_ticket_authority_does_not_skip_destination_app_catalog_resolution() {
    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let apps = Arc::new(AppsPlugin::default());
    core.plugins.register(apps.clone()).await.unwrap();
    apps.invoke(
        "upsert",
        serde_json::json!({
            "id":"proxy-ticket-app",
            "name":"Proxy ticket app",
            "url":"http://127.0.0.1:18080/app/",
            "embed_url":null,
            "icon":null,
            "enabled":true
        }),
    )
    .await
    .unwrap();
    core.policy
        .upsert_rule(&AclRule {
            id: "deny-local-proxy-ticket-app".into(),
            priority: 100,
            subject: AclSubject::Everyone,
            resource: "app:proxy-ticket-app".into(),
            action: "app.open".into(),
            effect: AclEffect::Deny,
        })
        .unwrap();
    let proxy = NodeApplicationProxy::new(Arc::clone(&core), None).unwrap();
    let subject = Subject::bootstrap_admin();

    // Without a validated mesh ticket the destination's ordinary app.open ACL denies.
    assert!(
        proxy
            .app_url("proxy-ticket-app", subject.clone(), false)
            .await
            .is_err()
    );
    // A validated source ticket supplies only this exact app.open check; resolve_open still
    // runs on the destination and requires an enabled local catalog entry.
    let resolved = proxy
        .app_url("proxy-ticket-app", subject.clone(), true)
        .await
        .unwrap();
    assert_eq!(resolved.as_str(), "http://127.0.0.1:18080/app/");

    apps.invoke(
        "upsert",
        serde_json::json!({
            "id":"proxy-ticket-app",
            "name":"Proxy ticket app",
            "url":"http://127.0.0.1:18080/app/",
            "embed_url":null,
            "icon":null,
            "enabled":false
        }),
    )
    .await
    .unwrap();
    assert!(
        proxy
            .app_url("proxy-ticket-app", subject, true)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn http_and_websocket_ticket_resolution_share_mesh_allow_and_primary_secondary_deny() {
    async fn proxy(authority: bool) -> (NodeApplicationProxy, Arc<Core>) {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let apps = Arc::new(AppsPlugin::default());
        core.plugins.register(apps.clone()).await.unwrap();
        apps.invoke(
            "upsert",
            serde_json::json!({
                "id":"shared-proxy-app",
                "name":"Shared proxy app",
                "url":"http://127.0.0.1:18081/app/",
                "embed_url":null,
                "icon":null,
                "enabled":true
            }),
        )
        .await
        .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "deny-shared-proxy-app".into(),
                priority: 100,
                subject: AclSubject::Everyone,
                resource: "app:shared-proxy-app".into(),
                action: "app.open".into(),
                effect: AclEffect::Deny,
            })
            .unwrap();
        core.plugins
            .register(Arc::new(TicketValidationFixture {
                source_ticket_authority: authority,
            }))
            .await
            .unwrap();
        (
            NodeApplicationProxy::new(Arc::clone(&core), None).unwrap(),
            core,
        )
    }

    let ticket = serde_json::json!({"subject_username":"admin"});
    let subject = Subject::bootstrap_admin();
    let (mesh_proxy, _) = proxy(true).await;
    for transport in ["HTTP", "WebSocket"] {
        let resolved = mesh_proxy
            .app_url_from_node_ticket(
                "shared-proxy-app",
                subject.clone(),
                ticket.clone(),
                "GET",
                "/socket?mode=mesh",
                homekhelper_module_nodes::EMPTY_APP_PROXY_BODY_SHA256,
            )
            .await
            .unwrap_or_else(|error| panic!("{transport} mesh ticket was denied: {error:#}"));
        assert_eq!(resolved.as_str(), "http://127.0.0.1:18081/app/");
    }

    let (primary_secondary_proxy, _) = proxy(false).await;
    assert!(
        primary_secondary_proxy
            .app_url_from_node_ticket(
                "shared-proxy-app",
                subject,
                ticket,
                "GET",
                "/socket?mode=primary-secondary",
                homekhelper_module_nodes::EMPTY_APP_PROXY_BODY_SHA256,
            )
            .await
            .is_err(),
        "a false source-authority result must retain the destination ACL deny"
    );
}

#[test]
fn proxy_targets_reject_traversal_absolute_urls_and_fragments() {
    assert!(validate_target("/api?q=1").is_ok());
    assert!(validate_target("/../etc/passwd").is_err());
    assert!(validate_target("//evil.example/path").is_err());
    assert!(validate_target("/path#fragment").is_err());
}

#[tokio::test]
async fn proxy_body_digest_is_bounded_and_preserves_body_bytes() {
    let request = Request::builder()
        .method("POST")
        .uri("/api/item")
        .body(Body::from("payload"))
        .unwrap();
    let (request, digest) = buffer_proxy_body(request).await.unwrap();
    assert_eq!(digest, sha256_hex(b"payload"));
    let body = to_bytes(request.into_body(), MAX_PROXY_REQUEST_BODY_BYTES)
        .await
        .unwrap();
    assert_eq!(body.as_ref(), b"payload");
}

#[test]
fn remote_retry_is_transport_only_and_replays_only_empty_get_or_head() {
    let get = Request::builder()
        .method(axum::http::Method::GET)
        .uri("/health?detail=1")
        .header(header::COOKIE, "app_session=kept")
        .body(Body::empty())
        .unwrap();
    let template = empty_safe_method_request_template(&get).unwrap();
    let replay = template.build_request();
    assert_eq!(replay.method(), axum::http::Method::GET);
    assert_eq!(replay.uri(), "/health?detail=1");
    assert_eq!(replay.headers()[header::COOKIE], "app_session=kept");

    let head = Request::builder()
        .method(axum::http::Method::HEAD)
        .uri("/metadata")
        .body(Body::empty())
        .unwrap();
    assert!(empty_safe_method_request_template(&head).is_some());

    let post = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/submit")
        .body(Body::empty())
        .unwrap();
    assert!(empty_safe_method_request_template(&post).is_none());
    let body = Request::builder()
        .method(axum::http::Method::GET)
        .uri("/health")
        .body(Body::from("payload"))
        .unwrap();
    assert!(empty_safe_method_request_template(&body).is_none());

    assert!(is_retryable_proxy_transport_failure(
        &RetryableProxyTransportFailure {
            node_unavailable: true,
        }
        .into()
    ));
    assert!(is_node_unavailable_proxy_transport_failure(
        &RetryableProxyTransportFailure {
            node_unavailable: true,
        }
        .into()
    ));
    let app_timeout = anyhow::Error::from(RetryableProxyTransportFailure {
        node_unavailable: false,
    });
    assert!(is_retryable_proxy_transport_failure(&app_timeout));
    assert!(!is_node_unavailable_proxy_transport_failure(&app_timeout));
    assert!(!is_retryable_proxy_transport_failure(&anyhow!("HTTP 403")));
}

#[tokio::test]
async fn http_and_websocket_connection_failures_are_retryable_transport_errors() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused_address = listener.local_addr().unwrap();
    drop(listener);

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let proxy = NodeApplicationProxy::new(core, None).unwrap();
    let request = Request::builder()
        .method(axum::http::Method::GET)
        .uri("/health")
        .body(Body::empty())
        .unwrap();
    let http_error = proxy
        .forward_request(
            Url::parse(&format!("http://{unused_address}/")).unwrap(),
            None,
            request,
            None,
        )
        .await
        .unwrap_err();
    assert!(is_retryable_proxy_transport_failure(&http_error));
    assert!(is_node_unavailable_proxy_transport_failure(&http_error));

    let websocket_result = proxy
        .connect_websocket(
            Url::parse(&format!("ws://{unused_address}/socket")).unwrap(),
            HeaderMap::new(),
            None,
            &[],
            None,
        )
        .await;
    let websocket_error = match websocket_result {
        Ok(_) => panic!("connection to the closed test port unexpectedly succeeded"),
        Err(error) => error,
    };
    assert!(is_retryable_proxy_transport_failure(&websocket_error));
    assert!(is_node_unavailable_proxy_transport_failure(
        &websocket_error
    ));
}

#[tokio::test]
async fn failed_remote_node_is_reported_and_skipped_for_subsequent_sessions() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused_address = listener.local_addr().unwrap();
    drop(listener);

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.policy
        .upsert_rule(&AclRule {
            id: "allow-proxy-failure-report".into(),
            priority: 100,
            subject: AclSubject::Everyone,
            resource: "app:photos".into(),
            action: "app.open".into(),
            effect: AclEffect::Allow,
        })
        .unwrap();
    let reports = Arc::new(Mutex::new(Vec::new()));
    let selections = Arc::new(Mutex::new(0));
    let fixture = Arc::new(TransportReportingNodesFixture {
        node_origin: format!("https://{unused_address}"),
        reports: Arc::clone(&reports),
        selections: Arc::clone(&selections),
    });
    assert!(
        fixture
            .operations()
            .iter()
            .all(|operation| operation.id != "record_app_proxy_transport_failure")
    );
    core.plugins.register(fixture).await.unwrap();
    let proxy = NodeApplicationProxy::new(core, None).unwrap();

    for _ in 0..2 {
        let request = Request::builder()
            .method(axum::http::Method::GET)
            .uri("/dashboard")
            .body(Body::empty())
            .unwrap();
        assert!(
            proxy
                .proxy_browser_request(
                    "photos",
                    Subject::bootstrap_admin(),
                    TrustedPolicyContext::default(),
                    request,
                )
                .await
                .is_err()
        );
    }

    assert_eq!(*reports.lock().unwrap(), ["node-a"]);
    // The first session performs one selection and one post-failure retry; the second
    // session asks Nodes again but receives no route for the now-suppressed peer.
    assert_eq!(*selections.lock().unwrap(), 3);
}

#[test]
fn websocket_urls_preserve_paths_and_require_http_transports() {
    assert_eq!(
        websocket_url(Url::parse("http://127.0.0.1:9000/app/socket?x=1").unwrap())
            .unwrap()
            .as_str(),
        "ws://127.0.0.1:9000/app/socket?x=1"
    );
    assert_eq!(
        websocket_url(Url::parse("https://node.local:9443/api/ws").unwrap())
            .unwrap()
            .as_str(),
        "wss://node.local:9443/api/ws"
    );
    assert!(websocket_url(Url::parse("file:///tmp/socket").unwrap()).is_err());
    assert_eq!(
        websocket_origin(&Url::parse("https://[::1]:9443/apps/").unwrap()).unwrap(),
        "https://[::1]:9443"
    );
}

#[tokio::test]
async fn websocket_proxy_bridges_frames_and_negotiates_protocol() {
    use axum::{
        extract::{State, ws::WebSocketUpgrade},
        routing::get,
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let app = Router::new().route(
            "/socket",
            get(|upgrade: WebSocketUpgrade| async move {
                upgrade
                    .protocols(["homekhelper-echo.v1"])
                    .on_upgrade(|mut socket| async move {
                        while let Some(Ok(BrowserMessage::Text(text))) = socket.recv().await {
                            if socket.send(BrowserMessage::Text(text)).await.is_err() {
                                break;
                            }
                        }
                    })
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let proxy = Arc::new(NodeApplicationProxy::new(core, None).unwrap());
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let proxy_app = Router::new()
        .route(
            "/socket",
            get(
                |State((proxy, upstream)): State<(Arc<NodeApplicationProxy>, String)>,
                 upgrade: WebSocketUpgrade| async move {
                    let protocols = upgrade
                        .requested_protocols()
                        .filter_map(|value| value.to_str().ok().map(str::to_owned))
                        .collect::<Vec<_>>();
                    let prepared = proxy
                        .connect_websocket(
                            Url::parse(&upstream).unwrap(),
                            HeaderMap::new(),
                            None,
                            &protocols,
                            None,
                        )
                        .await
                        .unwrap();
                    let mut upgrade = upgrade
                        .max_message_size(MAX_WEBSOCKET_MESSAGE_BYTES)
                        .max_frame_size(MAX_WEBSOCKET_MESSAGE_BYTES);
                    if let Some(protocol) = prepared.selected_protocol() {
                        upgrade.set_selected_protocol(HeaderValue::from_str(protocol).unwrap());
                    }
                    upgrade.on_upgrade(move |browser| async move {
                        Box::new(prepared).bridge(browser).await;
                    })
                },
            ),
        )
        .with_state((proxy, format!("ws://{address}/socket")));
    let proxy_server = tokio::spawn(async move {
        axum::serve(proxy_listener, proxy_app).await.unwrap();
    });

    let mut request = format!("ws://{proxy_address}/socket")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static("homekhelper-echo.v1"),
    );
    let (mut socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(
        response
            .headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .unwrap(),
        "homekhelper-echo.v1"
    );
    socket
        .send(UpstreamMessage::Text("hello".into()))
        .await
        .unwrap();
    assert_eq!(
        socket.next().await.unwrap().unwrap(),
        UpstreamMessage::Text("hello".into())
    );
    server.abort();
    proxy_server.abort();
}

#[tokio::test]
async fn node_websocket_ticket_reaches_catalog_upstream_and_relays_frames() {
    use axum::{extract::ws::WebSocketUpgrade, routing::get};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let expected_origin = format!("http://{address}");
    let upstream = tokio::spawn(async move {
        let app = Router::new().route(
            "/socket",
            get({
                let expected_origin = expected_origin.clone();
                move |headers: HeaderMap, upgrade: WebSocketUpgrade| {
                    let expected_origin = expected_origin.clone();
                    async move {
                        if headers
                            .get(header::ORIGIN)
                            .and_then(|value| value.to_str().ok())
                            != Some(expected_origin.as_str())
                        {
                            return Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .body(Body::empty())
                                .unwrap();
                        }
                        upgrade
                            .protocols(["hkh-e2e-v1"])
                            .on_upgrade(|mut socket| async move {
                                while let Some(Ok(BrowserMessage::Text(text))) = socket.recv().await
                                {
                                    if socket.send(BrowserMessage::Text(text)).await.is_err() {
                                        break;
                                    }
                                }
                            })
                    }
                }
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.auth
        .create_user(
            "mesh-websocket-user",
            "Mesh WebSocket User",
            "mesh-websocket-password-long-enough",
            false,
        )
        .unwrap();
    let apps = Arc::new(AppsPlugin::default());
    core.plugins.register(apps.clone()).await.unwrap();
    apps.invoke(
        "upsert",
        serde_json::json!({
            "id":"node-websocket-app",
            "name":"Node WebSocket app",
            "url":format!("http://{address}/"),
            "embed_url":null,
            "icon":null,
            "enabled":true
        }),
    )
    .await
    .unwrap();
    core.plugins
        .register(Arc::new(TicketValidationFixture {
            source_ticket_authority: true,
        }))
        .await
        .unwrap();

    let proxy = NodeApplicationProxy::new(core, None).unwrap();
    let encoded_ticket = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "subject_username":"mesh-websocket-user"
        }))
        .unwrap(),
    );
    let request = Request::builder()
        .uri("/socket?source=node-a")
        .header(PROXY_TICKET_HEADER, encoded_ticket)
        .body(Body::empty())
        .unwrap();
    let mut prepared = proxy
        .prepare_node_websocket("node-websocket-app", request, vec!["hkh-e2e-v1".into()])
        .await
        .unwrap();
    assert_eq!(prepared.selected_protocol.as_deref(), Some("hkh-e2e-v1"));
    prepared
        .socket
        .send(UpstreamMessage::Text("ticket-authorized-echo".into()))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), prepared.socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        UpstreamMessage::Text("ticket-authorized-echo".into())
    );
    upstream.abort();
}

#[test]
fn proxy_filters_node_credentials_and_isolates_application_cookies() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("homekhelper_session=secret; jellyfin=ok"),
    );
    headers.insert("x-csrf-token", HeaderValue::from_static("secret"));
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer must-not-cross-node-boundary"),
    );
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://dashboard.local"),
    );
    headers.insert(
        header::SEC_WEBSOCKET_KEY,
        HeaderValue::from_static("browser-handshake-key"),
    );
    headers.insert(
        "x-homekhelper-proxy-ticket",
        HeaderValue::from_static("ticket"),
    );
    let filtered = filter_request_headers(headers);
    assert_eq!(filtered.get(header::COOKIE).unwrap(), "jellyfin=ok");
    assert!(!filtered.contains_key("x-csrf-token"));
    assert!(!filtered.contains_key(header::AUTHORIZATION));
    assert!(!filtered.contains_key(header::ORIGIN));
    assert!(!filtered.contains_key(header::SEC_WEBSOCKET_KEY));
    assert!(!filtered.contains_key("x-homekhelper-proxy-ticket"));

    let mut response = HeaderMap::new();
    response.append(
        header::SET_COOKIE,
        HeaderValue::from_static("sid=123; Domain=app.local; Path=/; HttpOnly"),
    );
    isolate_app_cookies(&mut response, "media");
    let cookie = response.get(header::SET_COOKIE).unwrap().to_str().unwrap();
    assert!(cookie.contains("Path=/api/v1/apps/media/proxy"));
    assert!(cookie.contains("HttpOnly"));
    assert!(!cookie.contains("Domain="));
}

#[tokio::test]
async fn local_proxy_uses_catalog_url_streams_response_and_scopes_cookies() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let app = Router::new().fallback(any(|request: Request<Body>| async move {
            let body = format!(
                "{}|{}|{}",
                request.uri().path(),
                request.uri().query().unwrap_or_default(),
                request
                    .headers()
                    .get(header::COOKIE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default(),
            );
            Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::SET_COOKIE,
                    "app_session=abc; Domain=localhost; Path=/; HttpOnly",
                )
                .body(Body::from(body))
                .unwrap()
        }));
        axum::serve(listener, app).await.unwrap();
    });

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    let apps = Arc::new(AppsPlugin::default());
    core.plugins.register(apps.clone()).await.unwrap();
    apps.invoke(
        "upsert",
        serde_json::json!({
            "id":"proxy-test",
            "name":"Proxy test",
            "url":format!("http://{address}/apps/"),
            "embed_url":null,
            "icon":null,
            "enabled":true
        }),
    )
    .await
    .unwrap();

    let proxy = NodeApplicationProxy::new(core, None).unwrap();
    let request = Request::builder()
        .uri("/health?detail=1")
        .header(
            header::COOKIE,
            "homekhelper_session=secret; app_session=keep",
        )
        .body(Body::empty())
        .unwrap();
    let response = proxy
        .proxy_browser_request(
            "proxy-test",
            Subject::bootstrap_admin(),
            TrustedPolicyContext::default(),
            request,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::SET_COOKIE).unwrap(),
        "app_session=abc; HttpOnly; Path=/api/v1/apps/proxy-test/proxy"
    );
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        "/apps/health|detail=1|app_session=keep"
    );
    server.abort();
}
