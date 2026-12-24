use super::*;
use axum::routing::get;
use futures_util::stream;
use std::{
    fs,
    process::Stdio,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

#[tokio::test]
async fn bounded_body_stream_rejects_an_oversized_chunk_without_collecting_the_body() {
    let chunks = stream::iter([
        Ok::<_, io::Error>(Bytes::from_static(b"123")),
        Ok(Bytes::from_static(b"456")),
    ]);
    let too_large = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut bounded = Box::pin(bounded_body_stream(chunks, 4, Some(Arc::clone(&too_large))));

    assert_eq!(
        bounded.next().await.unwrap().unwrap(),
        Bytes::from_static(b"123")
    );
    assert_eq!(
        bounded.next().await.unwrap().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(too_large.load(std::sync::atomic::Ordering::Relaxed));
    assert!(bounded.next().await.is_none());
}

struct MockSessions {
    ticket: Mutex<Option<String>>,
    cookie: String,
    target: SocketAddr,
    shutdown: Option<watch::Receiver<bool>>,
}
#[async_trait]
impl OpenVsCodeGatewaySessions for MockSessions {
    async fn exchange_proxy_ticket(
        &self,
        _id: Uuid,
        host: &str,
        origin: &str,
        ticket: &str,
    ) -> Option<(String, SocketAddr)> {
        assert_eq!(origin, format!("https://{host}"));
        let mut value = self.ticket.lock().unwrap();
        if value.as_deref() != Some(ticket) {
            return None;
        }
        *value = None;
        Some((self.cookie.clone(), self.target))
    }
    async fn authorize_proxy(
        &self,
        _id: Uuid,
        host: &str,
        origin: &str,
        cookie: &str,
    ) -> Option<SocketAddr> {
        assert_eq!(origin, format!("https://{host}"));
        (cookie == self.cookie).then_some(self.target)
    }

    async fn lease_proxy_websocket(&self, _id: Uuid) -> Option<ProxySocketLease> {
        Some(match self.shutdown.as_ref() {
            Some(shutdown) => ProxySocketLease::with_shutdown(shutdown.clone(), || {}),
            None => ProxySocketLease::new(|| {}),
        })
    }
}

#[test]
fn requires_a_separate_valid_editor_hostname_and_private_container_target() {
    assert!(validate_suffix("editor.example.test").is_ok());
    assert!(validate_suffix("localhost").is_err());
    assert!(validate_suffix("editor.example.test/path").is_err());
    assert!(is_private_container_endpoint(
        "127.0.0.1:3000".parse().unwrap()
    ));
    assert!(!is_private_container_endpoint(
        "169.254.169.254:3000".parse().unwrap()
    ));
    assert!(!is_private_container_endpoint(
        "8.8.8.8:3000".parse().unwrap()
    ));
    assert!(!is_private_container_endpoint(
        "172.22.0.2:80".parse().unwrap()
    ));
    assert_eq!(
        host_suffix("editor.example.test", 443),
        ".editor.example.test"
    );
    assert_eq!(
        host_suffix("editor.example.test", 8443),
        ".editor.example.test:8443"
    );
    let gateway = OpenVsCodeGateway::new(
        "editor.example.test",
        443,
        Arc::new(MockSessions {
            ticket: Mutex::new(None),
            cookie: "a".repeat(64),
            target: "127.0.0.1:1".parse().unwrap(),
            shutdown: None,
        }),
    )
    .unwrap();
    let id = Uuid::new_v4();
    assert_eq!(
        gateway.session_id_for_host(&format!("{id}.editor.example.test")),
        Some(id)
    );
    assert_eq!(
        gateway.session_id_for_host(&format!("{id}.editor.example.test:443")),
        None
    );
    let gateway_8443 = OpenVsCodeGateway::new(
        "editor.example.test",
        8443,
        Arc::new(MockSessions {
            ticket: Mutex::new(None),
            cookie: "a".repeat(64),
            target: "127.0.0.1:1".parse().unwrap(),
            shutdown: None,
        }),
    )
    .unwrap();
    assert_eq!(
        gateway_8443.session_id_for_host(&format!("{id}.editor.example.test:8443")),
        Some(id)
    );
    assert_eq!(
        gateway_8443.session_id_for_host(&format!("{id}.editor.example.test")),
        None
    );
}

#[test]
fn strips_dashboard_identity_and_sensitive_response_headers() {
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, "editor.test:443".parse().unwrap());
    headers.insert(header::COOKIE, "dashboard=session".parse().unwrap());
    headers.insert(header::AUTHORIZATION, "Bearer dashboard".parse().unwrap());
    headers.insert("x-homekhelper-user", "admin".parse().unwrap());
    let filtered = filtered_request_headers(&headers);
    assert!(filtered.is_empty());
    assert_eq!(
        query_value(Some("a=1&__hk_ticket=secret"), TICKET_QUERY).as_deref(),
        Some("secret")
    );
    let mut cookie_headers = HeaderMap::new();
    cookie_headers.insert(
        header::COOKIE,
        format!("other=x; {EXCHANGE_COOKIE}=cookie")
            .parse()
            .unwrap(),
    );
    assert_eq!(cookie_value(&cookie_headers), Some("cookie"));
}

#[tokio::test]
async fn exchanges_one_time_ticket_and_proxies_only_with_session_cookie() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_app = Router::new()
        .route("/", get(|| async { "editor-home" }))
        .route(
            "/check",
            get(|headers: HeaderMap| async move {
                let leaked = headers.contains_key(header::AUTHORIZATION)
                    || headers.contains_key(header::COOKIE)
                    || headers.contains_key("x-homekhelper-user");
                if leaked {
                    (StatusCode::BAD_REQUEST, "credential forwarded")
                } else {
                    (StatusCode::OK, "isolated")
                }
            }),
        );
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream, upstream_app).await.unwrap();
    });
    let id = Uuid::new_v4();
    let host = format!("{id}.editor.example.test");
    let origin = format!("https://{host}");
    let sessions = Arc::new(MockSessions {
        ticket: Mutex::new(Some("one-use-token".into())),
        cookie: "c".repeat(64),
        target: upstream_address,
        shutdown: None,
    });
    let gateway = OpenVsCodeGateway::new("editor.example.test", 443, sessions.clone()).unwrap();
    let gateway_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_address = gateway_listener.local_addr().unwrap();
    let gateway_task = tokio::spawn(async move {
        axum::serve(gateway_listener, gateway.router())
            .await
            .unwrap();
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let exchange = client
        .get(format!(
            "http://{gateway_address}/?{TICKET_QUERY}=one-use-token"
        ))
        .header(header::HOST, &host)
        .send()
        .await
        .unwrap();
    assert_eq!(exchange.status(), StatusCode::SEE_OTHER);
    let cookie = exchange
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cookie.starts_with("__Host-hk_editor_session="));
    assert!(!cookie.to_ascii_lowercase().contains("; domain="));
    assert!(cookie.contains("Secure; HttpOnly; SameSite=Strict"));
    assert!(cookie.contains("Path=/"));
    assert_eq!(exchange.headers().get(header::LOCATION).unwrap(), "/");
    assert!(
        sessions.ticket.lock().unwrap().is_none(),
        "the one-time ticket should have been consumed"
    );

    // Browser top-level navigations and redirect follow-ups omit Origin. The host-only
    // editor cookie still binds the request to this exact session origin.
    let redirected_navigation = client
        .get(format!("http://{gateway_address}/"))
        .header(header::HOST, &host)
        .header(
            header::COOKIE,
            format!("{EXCHANGE_COOKIE}={}", "c".repeat(64)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(redirected_navigation.status(), StatusCode::OK);
    assert_eq!(redirected_navigation.text().await.unwrap(), "editor-home");

    let missing_cookie = client
        .get(format!("http://{gateway_address}/check"))
        .header(header::HOST, &host)
        .send()
        .await
        .unwrap();
    assert_eq!(missing_cookie.status(), StatusCode::FORBIDDEN);

    let rejected_reuse = client
        .get(format!(
            "http://{gateway_address}/?{TICKET_QUERY}=one-use-token"
        ))
        .header(header::HOST, &host)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected_reuse.status(), StatusCode::FORBIDDEN);

    let proxied = client
        .get(format!("http://{gateway_address}/check"))
        .header(header::HOST, &host)
        .header(header::ORIGIN, &origin)
        .header(
            header::COOKIE,
            format!(
                "homekhelper_session=dashboard; {EXCHANGE_COOKIE}={}",
                "c".repeat(64)
            ),
        )
        .header(header::AUTHORIZATION, "Bearer dashboard")
        .header("x-homekhelper-user", "admin")
        .send()
        .await
        .unwrap();
    assert_eq!(proxied.status(), StatusCode::OK);
    assert_eq!(proxied.text().await.unwrap(), "isolated");

    let wrong_origin = client
        .get(format!("http://{gateway_address}/check"))
        .header(header::HOST, &host)
        .header(header::ORIGIN, "https://dashboard.example.test")
        .header(
            header::COOKIE,
            format!("{EXCHANGE_COOKIE}={}", "c".repeat(64)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);

    gateway_task.abort();
    upstream_task.abort();
}

/// Exercises the browser boundary that unit-level HTTP tests cannot cover: an HTTPS
/// reverse-proxy terminator, one-time ticket redirect, Secure/HttpOnly cookie storage,
/// and subsequent same-origin asset fetches through the real gateway router.
///
/// This intentionally uses a fixture editor page, not the production OpenVSCode image.
#[tokio::test]
async fn browser_ticket_session_loads_protected_assets_through_local_https_proxy() {
    let browser = ["chromium", "chromium-browser", "google-chrome"]
        .into_iter()
        .find_map(|name| {
            std::env::var_os("PATH").and_then(|path| {
                std::env::split_paths(&path)
                    .map(|directory| directory.join(name))
                    .find(|candidate| candidate.is_file())
            })
        });
    let openssl = ["openssl"].into_iter().find_map(|name| {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|directory| directory.join(name))
                .find(|candidate| candidate.is_file())
        })
    });
    let (Some(browser), Some(openssl)) = (browser, openssl) else {
        eprintln!("skipping browser OpenVSCode gateway test: Chromium or OpenSSL unavailable");
        return;
    };

    struct TempDirectory(std::path::PathBuf);
    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temporary = TempDirectory(std::env::temp_dir().join(format!(
        "homekhelper-openvscode-browser-{}-{unique}",
        std::process::id()
    )));
    fs::create_dir(&temporary.0).unwrap();
    let key_pem = temporary.0.join("key.pem");
    let certificate_pem = temporary.0.join("certificate.pem");
    let certificate_der = temporary.0.join("certificate.der");
    let key_der = temporary.0.join("key.der");
    let certificate = tokio::process::Command::new(&openssl)
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
        .arg(&key_pem)
        .args(["-out"])
        .arg(&certificate_pem)
        .args([
            "-days",
            "1",
            "-subj",
            "/CN=editor.example.test",
            "-addext",
            "subjectAltName=DNS:*.editor.example.test",
        ])
        .output()
        .await
        .expect("run OpenSSL to create an ephemeral local test certificate");
    assert!(
        certificate.status.success(),
        "OpenSSL certificate generation failed: {}",
        String::from_utf8_lossy(&certificate.stderr)
    );
    for (args, input, output) in [
        (vec!["x509", "-in"], &certificate_pem, &certificate_der),
        (
            vec!["pkcs8", "-topk8", "-nocrypt", "-in"],
            &key_pem,
            &key_der,
        ),
    ] {
        let converted = tokio::process::Command::new(&openssl)
            .args(args)
            .arg(input)
            .args(["-outform", "DER", "-out"])
            .arg(output)
            .output()
            .await
            .unwrap();
        assert!(
            converted.status.success(),
            "OpenSSL DER conversion failed: {}",
            String::from_utf8_lossy(&converted.stderr)
        );
    }

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_app = Router::new()
        .route(
            "/",
            get(|| async {
                axum::response::Html(
                    r#"<!doctype html><meta charset="utf-8"><title>Editor fixture</title>
                    <p id="result">PENDING</p>
                    <script>
                    fetch('/fixture.js').then(r => r.text()).then(code => {
                      const script = document.createElement('script');
                      script.textContent = code;
                      document.body.append(script);
                    }).catch(() => { document.querySelector('#result').textContent = 'ASSET_DENIED'; });
                    </script>"#,
                )
            }),
        )
        .route(
            "/fixture.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/javascript")],
                    "document.querySelector('#result').textContent = 'BROWSER_AUTH_OK';",
                )
            }),
        );
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream, upstream_app).await.unwrap();
    });

    let id = Uuid::new_v4();
    let sessions = Arc::new(MockSessions {
        ticket: Mutex::new(Some("browser-one-use-ticket".to_owned())),
        cookie: "e".repeat(64),
        target: upstream_address,
        shutdown: None,
    });
    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_address = tls_listener.local_addr().unwrap();
    let gateway_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gateway_address = gateway_listener.local_addr().unwrap();
    let gateway_task = tokio::spawn(async move {
        axum::serve(
            gateway_listener,
            OpenVsCodeGateway::new("editor.example.test", tls_address.port(), sessions)
                .unwrap()
                .router(),
        )
        .await
        .unwrap();
    });

    let certificate = rustls::pki_types::CertificateDer::from(fs::read(certificate_der).unwrap());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        fs::read(key_der).unwrap(),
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

    let host = format!("{id}.editor.example.test:{}", tls_address.port());
    let url = format!("https://{host}/?{TICKET_QUERY}=browser-one-use-ticket");
    let profile = temporary.0.join("chromium-profile");
    let child = tokio::process::Command::new(browser)
        .args([
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-background-networking",
            "--disable-component-update",
            "--ignore-certificate-errors",
            "--no-proxy-server",
            "--host-resolver-rules=MAP *.editor.example.test 127.0.0.1",
            "--virtual-time-budget=5000",
            "--dump-dom",
        ])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(&url)
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("launch installed Chromium against the loopback HTTPS fixture");
    let result = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("Chromium browser fixture timed out")
        .expect("wait for Chromium browser fixture");
    assert!(
        result.status.success(),
        "Chromium failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let dom = String::from_utf8_lossy(&result.stdout);
    assert!(
        dom.contains("BROWSER_AUTH_OK"),
        "browser did not load its cookie-protected same-origin asset; DOM: {dom}; stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );

    tls_task.abort();
    gateway_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn websocket_frames_bridge_to_the_bound_test_target() {
    async fn echo_socket(
        headers: HeaderMap,
        ws: WebSocketUpgrade,
        State(observed_headers): State<tokio::sync::mpsc::UnboundedSender<(String, String, bool)>>,
    ) -> impl IntoResponse {
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let credentials_forwarded = headers.contains_key(header::COOKIE)
            || headers.contains_key(header::AUTHORIZATION)
            || headers.contains_key("x-homekhelper-user");
        let _ = observed_headers.send((host, origin, credentials_forwarded));
        ws.on_upgrade(|mut socket| async move {
            while let Some(Ok(message)) = socket.recv().await {
                if socket.send(message).await.is_err() {
                    break;
                }
            }
        })
    }

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let (observed_headers_tx, mut observed_headers_rx) = tokio::sync::mpsc::unbounded_channel();
    let upstream_task = tokio::spawn(async move {
        axum::serve(
            upstream,
            Router::new()
                .route("/socket", get(echo_socket))
                .with_state(observed_headers_tx),
        )
        .await
        .unwrap();
    });
    let id = Uuid::new_v4();
    let host = format!("{id}.editor.example.test");
    let origin = format!("https://{host}");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sessions = Arc::new(MockSessions {
        ticket: Mutex::new(None),
        cookie: "d".repeat(64),
        target: upstream_address,
        shutdown: Some(shutdown_rx),
    });
    let gateway = OpenVsCodeGateway::new("editor.example.test", 443, sessions).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let gateway_task = tokio::spawn(async move {
        axum::serve(listener, gateway.router()).await.unwrap();
    });

    for origin_header in [Some("https://attacker.example"), None] {
        let mut rejected = format!("ws://{address}/socket")
            .into_client_request()
            .unwrap();
        rejected
            .headers_mut()
            .insert(header::HOST, host.parse().unwrap());
        if let Some(origin_header) = origin_header {
            rejected
                .headers_mut()
                .insert(header::ORIGIN, origin_header.parse().unwrap());
        }
        rejected.headers_mut().insert(
            header::COOKIE,
            format!("{EXCHANGE_COOKIE}={}", "d".repeat(64))
                .parse()
                .unwrap(),
        );
        let error = tokio_tungstenite::connect_async(rejected)
            .await
            .expect_err("external or missing WebSocket Origin must be rejected");
        let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
            panic!("expected an HTTP denial for an invalid WebSocket Origin, got {error}");
        };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    let mut request = format!("ws://{address}/socket")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert(header::HOST, host.parse().unwrap());
    request
        .headers_mut()
        .insert(header::ORIGIN, origin.parse().unwrap());
    request.headers_mut().insert(
        header::COOKIE,
        format!("{EXCHANGE_COOKIE}={}", "d".repeat(64))
            .parse()
            .unwrap(),
    );
    let (mut socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let observed_headers = tokio::time::timeout(Duration::from_secs(3), observed_headers_rx.recv())
        .await
        .expect("upstream authenticated WebSocket handshake timed out")
        .expect("upstream handshake observer dropped");
    assert_eq!(observed_headers.0, host);
    assert_eq!(observed_headers.1, origin);
    assert!(
        !observed_headers.2,
        "browser credentials must stay at the gateway"
    );
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            "hello".into(),
        ))
        .await
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.into_text().unwrap(), "hello");

    shutdown_tx.send_replace(true);
    let closed = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .expect("revoked editor WebSocket remained open");
    assert!(
        closed.is_none()
            || matches!(
                closed,
                Some(Err(_)) | Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))
            ),
        "expected session revocation to close the authenticated proxy WebSocket"
    );

    gateway_task.abort();
    upstream_task.abort();
}
