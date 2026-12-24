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
mod tests;
