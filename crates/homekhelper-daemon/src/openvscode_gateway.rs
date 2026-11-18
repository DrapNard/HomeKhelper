//! Isolated-origin, session-scoped OpenVSCode reverse proxy.
//!
//! TLS termination and hostname routing are provided by the configured Caddy boundary. This
//! router is mounted on the daemon listener, but only accepts the separately configured editor
//! hostname and exact HTTPS Origin. The editor is never routed through the dashboard origin.

use async_trait::async_trait;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{
        FromRequestParts, Path, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header},
    response::IntoResponse,
    routing::any,
};
use futures_util::{SinkExt, Stream, StreamExt};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Semaphore, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_WEBSOCKET_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ACTIVE_SOCKETS: usize = 32;
const TICKET_QUERY: &str = "__hk_ticket";
const EXCHANGE_COOKIE: &str = "__Host-hk_editor_session";

/// Lifecycle authority. Implementations must check that `id` is live, unexpired, and belongs to
/// the token/cookie being presented; returned targets must be the managed session's private
/// container address on its fixed editor port.
#[async_trait]
pub trait OpenVsCodeGatewaySessions: Send + Sync {
    async fn exchange_proxy_ticket(
        &self,
        id: Uuid,
        host: &str,
        origin: &str,
        ticket: &str,
    ) -> Option<(String, SocketAddr)>;

    async fn authorize_proxy(
        &self,
        id: Uuid,
        host: &str,
        origin: &str,
        cookie: &str,
    ) -> Option<SocketAddr>;

    /// Keep an authenticated editor WebSocket alive as an activity lease. The returned guard is
    /// held through the bridge and releases the lease when either side closes.
    async fn lease_proxy_websocket(&self, _id: Uuid) -> Option<ProxySocketLease> {
        Some(ProxySocketLease::new(|| {}))
    }
}

pub struct ProxySocketLease {
    release: Option<Box<dyn FnOnce() + Send + 'static>>,
    shutdown: Option<watch::Receiver<bool>>,
}

impl ProxySocketLease {
    pub fn new(release: impl FnOnce() + Send + 'static) -> Self {
        Self {
            release: Some(Box::new(release)),
            shutdown: None,
        }
    }

    pub fn with_shutdown(
        shutdown: watch::Receiver<bool>,
        release: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self {
            release: Some(Box::new(release)),
            shutdown: Some(shutdown),
        }
    }

    pub(crate) async fn wait_for_shutdown(&mut self) {
        let Some(shutdown) = &mut self.shutdown else {
            std::future::pending::<()>().await;
            return;
        };
        loop {
            if *shutdown.borrow() {
                return;
            }
            if shutdown.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Drop for ProxySocketLease {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}

#[derive(Clone)]
pub struct OpenVsCodeGateway {
    suffix: Arc<str>,
    public_port: u16,
    sessions: Arc<dyn OpenVsCodeGatewaySessions>,
    http: reqwest::Client,
    sockets: Arc<Semaphore>,
}

struct WebsocketProxyRequest {
    request: Request<Body>,
    upstream: SocketAddr,
    path: String,
    host: String,
    origin: String,
    upgrade: WebSocketUpgrade,
}

impl OpenVsCodeGateway {
    pub fn new(
        suffix: impl Into<String>,
        public_port: u16,
        sessions: Arc<dyn OpenVsCodeGatewaySessions>,
    ) -> anyhow::Result<Self> {
        let suffix = suffix.into();
        validate_suffix(&suffix)?;
        anyhow::ensure!(public_port != 0, "editor HTTPS port must be nonzero");
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            // Never route this proxy through process-wide HTTP_PROXY settings. Session upstreams
            // are verified private container addresses and requests must connect directly.
            .no_proxy()
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self {
            suffix: suffix.into(),
            public_port,
            sessions,
            http,
            sockets: Arc::new(Semaphore::new(MAX_ACTIVE_SOCKETS)),
        })
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/", any(root_handler))
            .route("/{*path}", any(path_handler))
            .with_state(Arc::new(self))
    }

    async fn handle(
        &self,
        request: Request<Body>,
        path: String,
        ws: Option<WebSocketUpgrade>,
    ) -> Response<Body> {
        let host = match request
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
        {
            Some(host) => host,
            None => return denied(),
        };
        let Some(id) = self.session_id_for_host(host) else {
            return denied();
        };
        let host = host.to_owned();
        let is_websocket = request
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"));
        let origin = match request
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            Some(origin) => origin.to_owned(),
            None if !is_websocket
                && request.method() == Method::GET
                && ((path == "/"
                    && query_value(request.uri().query(), TICKET_QUERY).is_some())
                    || cookie_value(request.headers()).is_some()) =>
            {
                format!("https://{host}")
            }
            None => return denied(),
        };
        let expected_origin = format!("https://{host}");
        if origin != expected_origin
            || request.headers().len() > 64
            || request
                .headers()
                .iter()
                .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
                .sum::<usize>()
                > 32 * 1024
        {
            return denied();
        }

        // A ticket is accepted only on the initial document navigation. Strip it before proxying
        // and redirect to a clean URL after setting the isolated-origin cookie.
        let uri = request.uri().clone();
        if request.method() == Method::GET
            && path == "/"
            && let Some(ticket) = query_value(uri.query(), TICKET_QUERY)
        {
            let Some((cookie, upstream)) = self
                .sessions
                .exchange_proxy_ticket(id, &host, &origin, &ticket)
                .await
            else {
                return denied();
            };
            if !is_private_container_endpoint(upstream) {
                return denied();
            }
            if cookie.len() < 32
                || cookie.len() > 256
                || !cookie
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return denied();
            }
            let mut response = Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, "/")
                .header(header::CACHE_CONTROL, "no-store")
                .header(
                    header::SET_COOKIE,
                    format!(
                        "{EXCHANGE_COOKIE}={cookie}; Path=/; Secure; HttpOnly; SameSite=Strict"
                    ),
                )
                .body(Body::empty())
                .expect("valid response");
            response.headers_mut().insert(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            );
            return response;
        }
        let cookie = cookie_value(request.headers());
        let Some(cookie) = cookie else {
            return denied();
        };
        let Some(upstream) = self
            .sessions
            .authorize_proxy(id, &host, &origin, cookie)
            .await
        else {
            return denied();
        };
        if !is_private_container_endpoint(upstream) {
            return denied();
        }
        let permit = match self.sockets.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return unavailable(),
        };

        if is_websocket {
            return match ws {
                Some(ws) => {
                    let Some(lease) = self.sessions.lease_proxy_websocket(id).await else {
                        return denied();
                    };
                    self.proxy_websocket(
                        WebsocketProxyRequest {
                            request,
                            upstream,
                            path,
                            host,
                            origin,
                            upgrade: ws,
                        },
                        permit,
                        lease,
                    )
                    .await
                }
                None => denied(),
            };
        }
        self.proxy_http(request, upstream, path, permit).await
    }

    fn session_id_for_host(&self, host: &str) -> Option<Uuid> {
        let expected_suffix = host_suffix(&self.suffix, self.public_port);
        let subdomain = host.strip_suffix(&expected_suffix)?;
        if subdomain.contains('.') {
            return None;
        }
        Uuid::parse_str(subdomain).ok()
    }

    async fn proxy_http(
        &self,
        request: Request<Body>,
        upstream: SocketAddr,
        path: String,
        _permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Response<Body> {
        let (parts, body) = request.into_parts();
        if parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok())
            .is_some_and(|length| length > MAX_REQUEST_BYTES)
        {
            return payload_too_large();
        }
        let uri = upstream_uri(upstream, &path, parts.uri.query());
        let mut outbound = self.http.request(parts.method, uri);
        for (name, value) in filtered_request_headers(&parts.headers) {
            outbound = outbound.header(name, value);
        }
        // Keep file uploads bounded without holding the full body in daemon memory. The request
        // can be chunked, so the Content-Length precheck above is only an early rejection; the
        // stream guard enforces the same limit when the length is absent or untrusted.
        let request_too_large = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request_body = bounded_body_stream(
            body.into_data_stream()
                .map(|chunk| chunk.map_err(|error| io::Error::other(error.to_string()))),
            MAX_REQUEST_BYTES,
            Some(Arc::clone(&request_too_large)),
        );
        let result = match outbound
            .body(reqwest::Body::wrap_stream(request_body))
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) if request_too_large.load(std::sync::atomic::Ordering::Relaxed) => {
                return payload_too_large();
            }
            Err(_) => return bad_gateway(),
        };
        let status = result.status();
        let headers = result.headers().clone();
        if headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok())
            .is_some_and(|length| length > MAX_RESPONSE_BYTES)
        {
            return payload_too_large();
        }
        let response_stream = bounded_body_stream(
            result
                .bytes_stream()
                .map(|chunk| chunk.map_err(|error| io::Error::other(error.to_string()))),
            MAX_RESPONSE_BYTES,
            None,
        );
        let response_stream = response_stream.map(move |chunk| {
            // Keep the active-request permit until the client finishes or drops the streamed
            // response, rather than releasing it as soon as proxy_http returns.
            let _permit = &_permit;
            chunk
        });
        let mut response = Response::builder().status(status);
        if let Some(target) = response.headers_mut() {
            for (name, value) in filtered_response_headers(&headers) {
                target.append(name, value);
            }
        }
        response
            .body(Body::from_stream(response_stream))
            .unwrap_or_else(|_| bad_gateway())
    }

    async fn proxy_websocket(
        &self,
        proxy: WebsocketProxyRequest,
        permit: tokio::sync::OwnedSemaphorePermit,
        mut lease: ProxySocketLease,
    ) -> Response<Body> {
        let WebsocketProxyRequest {
            request,
            upstream,
            path,
            host,
            origin,
            upgrade: ws,
        } = proxy;
        let (parts, _body) = request.into_parts();
        let ws_uri = format!(
            "ws://{}{}{}",
            upstream,
            path,
            parts
                .uri
                .query()
                .map(|q| format!("?{q}"))
                .unwrap_or_default()
        );
        let mut ws_request = match ws_uri.into_client_request() {
            Ok(request) => request,
            Err(_) => return bad_gateway(),
        };
        for (name, value) in filtered_request_headers(&parts.headers) {
            if name != header::HOST
                && name != header::CONNECTION
                && name != header::UPGRADE
                && name != header::SEC_WEBSOCKET_KEY
                && name != header::SEC_WEBSOCKET_VERSION
            {
                ws_request.headers_mut().insert(name, value);
            }
        }
        // The backend is reached by its private container address, but OpenVSCode validates the
        // browser Origin against the public Host. Preserve only the exact host/origin already
        // checked against this session's isolated HTTPS origin.
        let Ok(host_value) = HeaderValue::from_str(&host) else {
            return denied();
        };
        let Ok(origin_value) = HeaderValue::from_str(&origin) else {
            return denied();
        };
        ws_request.headers_mut().insert(header::HOST, host_value);
        ws_request
            .headers_mut()
            .insert(header::ORIGIN, origin_value);
        let upstream_socket = match tokio_tungstenite::connect_async(ws_request).await {
            Ok((socket, _)) => socket,
            Err(_) => return bad_gateway(),
        };
        ws.max_message_size(MAX_WEBSOCKET_MESSAGE_BYTES)
            .max_frame_size(MAX_WEBSOCKET_MESSAGE_BYTES)
            .on_upgrade(move |browser| async move {
                bridge_websockets(browser, upstream_socket, &mut lease).await;
                drop(permit);
                drop(lease);
            })
    }
}

fn bounded_body_stream<S>(
    stream: S,
    limit: usize,
    too_large: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> impl Stream<Item = Result<Bytes, io::Error>> + Send
where
    S: Stream<Item = Result<Bytes, io::Error>> + Send,
{
    let mut transferred = 0usize;
    stream.map(move |chunk| match chunk {
        Ok(chunk) => {
            transferred = transferred.saturating_add(chunk.len());
            if transferred > limit {
                if let Some(too_large) = too_large.as_ref() {
                    too_large.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "editor response exceeds the gateway limit",
                ))
            } else {
                Ok(chunk)
            }
        }
        Err(error) => Err(error),
    })
}

fn host_suffix(suffix: &str, port: u16) -> String {
    if port == 443 {
        format!(".{suffix}")
    } else {
        format!(".{suffix}:{port}")
    }
}

async fn root_handler(
    State(gateway): State<Arc<OpenVsCodeGateway>>,
    request: Request<Body>,
) -> Response<Body> {
    let (mut parts, body) = request.into_parts();
    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .ok();
    let request = Request::from_parts(parts, body);
    gateway.handle(request, "/".to_owned(), ws).await
}

async fn path_handler(
    State(gateway): State<Arc<OpenVsCodeGateway>>,
    Path(path): Path<String>,
    request: Request<Body>,
) -> Response<Body> {
    let (mut parts, body) = request.into_parts();
    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .ok();
    let request = Request::from_parts(parts, body);
    gateway.handle(request, format!("/{path}"), ws).await
}

async fn bridge_websockets(
    browser: WebSocket,
    upstream: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    lease: &mut ProxySocketLease,
) {
    use tokio_tungstenite::tungstenite::Message as UpstreamMessage;
    let (mut browser_tx, mut browser_rx) = browser.split();
    let (mut upstream_tx, mut upstream_rx) = upstream.split();
    loop {
        tokio::select! {
            _ = lease.wait_for_shutdown() => {
                let _ = browser_tx.send(Message::Close(None)).await;
                let _ = upstream_tx.send(UpstreamMessage::Close(None)).await;
                break;
            },
            incoming = browser_rx.next() => match incoming {
                Some(Ok(Message::Text(text))) if text.len() <= MAX_WEBSOCKET_MESSAGE_BYTES => if upstream_tx.send(UpstreamMessage::Text(text.to_string().into())).await.is_err() { break },
                Some(Ok(Message::Binary(bytes))) if bytes.len() <= MAX_WEBSOCKET_MESSAGE_BYTES => if upstream_tx.send(UpstreamMessage::Binary(bytes)).await.is_err() { break },
                Some(Ok(Message::Ping(bytes))) => if upstream_tx.send(UpstreamMessage::Ping(bytes)).await.is_err() { break },
                Some(Ok(Message::Pong(bytes))) => if upstream_tx.send(UpstreamMessage::Pong(bytes)).await.is_err() { break },
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => break,
            },
            incoming = upstream_rx.next() => match incoming {
                Some(Ok(UpstreamMessage::Text(text))) if text.len() <= MAX_WEBSOCKET_MESSAGE_BYTES => if browser_tx.send(Message::Text(text.to_string().into())).await.is_err() { break },
                Some(Ok(UpstreamMessage::Binary(bytes))) if bytes.len() <= MAX_WEBSOCKET_MESSAGE_BYTES => if browser_tx.send(Message::Binary(bytes)).await.is_err() { break },
                Some(Ok(UpstreamMessage::Ping(bytes))) => if browser_tx.send(Message::Ping(bytes)).await.is_err() { break },
                Some(Ok(UpstreamMessage::Pong(bytes))) => if browser_tx.send(Message::Pong(bytes)).await.is_err() { break },
                Some(Ok(UpstreamMessage::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => break,
            }
        }
    }
}

fn validate_suffix(suffix: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        suffix.len() >= 16 && suffix.len() <= 200,
        "editor hostname suffix is invalid"
    );
    anyhow::ensure!(
        !suffix.starts_with('.') && !suffix.ends_with('.') && !suffix.contains(".."),
        "editor hostname suffix is invalid"
    );
    anyhow::ensure!(
        suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
        "editor hostname suffix is invalid"
    );
    anyhow::ensure!(
        !suffix.ends_with("localhost"),
        "editor hostname suffix must be separately configured"
    );
    Ok(())
}

fn upstream_uri(upstream: SocketAddr, path: &str, query: Option<&str>) -> String {
    format!(
        "http://{upstream}{path}{}",
        query.map(|q| format!("?{q}")).unwrap_or_default()
    )
}

fn is_private_container_endpoint(address: SocketAddr) -> bool {
    #[cfg(test)]
    if address.ip().is_loopback() && address.port() != 0 {
        return true;
    }
    let IpAddr::V4(ip) = address.ip() else {
        return false;
    };
    let octets = ip.octets();
    (octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168))
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && address.port() == 3000
}

fn query_value(query: Option<&str>, key: &str) -> Option<String> {
    query?.split('&').find_map(|part| {
        let (name, value) = part.split_once('=')?;
        (name == key && !value.is_empty() && value.len() <= 512).then(|| value.to_owned())
    })
}

fn cookie_value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name == EXCHANGE_COOKIE && !value.is_empty() && value.len() <= 512).then_some(value)
        })
}

fn filtered_request_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            let text = name.as_str();
            let connection_nominated = headers
                .get(header::CONNECTION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(',').any(|n| n.trim().eq_ignore_ascii_case(text)));
            let forbidden = matches!(
                text,
                "host"
                    | "origin"
                    | "cookie"
                    | "authorization"
                    | "proxy-authorization"
                    | "connection"
                    | "upgrade"
                    | "content-length"
                    | "transfer-encoding"
                    | "x-forwarded-for"
                    | "x-forwarded-host"
                    | "x-forwarded-proto"
            ) || text.starts_with("x-homekhelper-")
                || connection_nominated;
            (!forbidden).then(|| (name.clone(), value.clone()))
        })
        .collect()
}

fn filtered_response_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            let text = name.as_str();
            let forbidden = matches!(
                text,
                "connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "set-cookie"
                    | "location"
                    | "strict-transport-security"
            );
            (!forbidden).then(|| (name.clone(), value.clone()))
        })
        .collect()
}

fn denied() -> Response<Body> {
    (StatusCode::FORBIDDEN, "editor session authorization denied")
        .into_response()
        .map(Body::new)
}
fn unavailable() -> Response<Body> {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "editor gateway is at capacity",
    )
        .into_response()
        .map(Body::new)
}
fn bad_gateway() -> Response<Body> {
    (StatusCode::BAD_GATEWAY, "editor upstream unavailable")
        .into_response()
        .map(Body::new)
}
fn payload_too_large() -> Response<Body> {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        "editor request exceeds the gateway limit",
    )
        .into_response()
        .map(Body::new)
}

#[cfg(test)]
mod tests {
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
            (vec!["pkey", "-in"], &key_pem, &key_der),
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

        let certificate =
            rustls::pki_types::CertificateDer::from(fs::read(certificate_der).unwrap());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(fs::read(key_der).unwrap()),
        );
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
                    let Ok(mut gateway_stream) =
                        tokio::net::TcpStream::connect(gateway_address).await
                    else {
                        return;
                    };
                    let _ =
                        tokio::io::copy_bidirectional(&mut tls_stream, &mut gateway_stream).await;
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
            State(observed_headers): State<
                tokio::sync::mpsc::UnboundedSender<(String, String, bool)>,
            >,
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
        let observed_headers =
            tokio::time::timeout(Duration::from_secs(3), observed_headers_rx.recv())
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
}
