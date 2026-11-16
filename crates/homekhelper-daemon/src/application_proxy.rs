use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, header};
use axum::{
    body::Body,
    extract::ws::{Message as BrowserMessage, WebSocket as BrowserWebSocket},
};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use homekhelper_api::{
    ApplicationProxyService, PreparedApplicationWebSocket, ProxyRequestBodySha256,
};
use homekhelper_auth::Subject;
use homekhelper_core::{Core, PolicyRequest};
use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext, TrustedPolicyContext};
use http_body::Body as HttpBody;
use rustls::pki_types::pem::PemObject;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};
use tokio_tungstenite::tungstenite::{Message as UpstreamMessage, client::IntoClientRequest};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
};
use url::Url;

const PROXY_TICKET_HEADER: &str = "x-homekhelper-node-ticket";
const PROXY_PREFIX: &str = "/api/v1/apps/";
const MAX_TARGET_BYTES: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_WEBSOCKET_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROXY_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_ACTIVE_APP_WEBSOCKETS: usize = 32;
const MAX_REMOTE_NODE_ATTEMPTS: usize = 3;

/// The daemon owns the streaming data plane while the nodes plugin owns identities and tickets.
/// Keeping this adapter here avoids teaching the API or individual app-runtime plugins about
/// node enrollment and keeps disabled node support out of the core event loop.
pub struct NodeApplicationProxy {
    core: Arc<Core>,
    client: reqwest::Client,
    websocket_tls: Option<Arc<rustls::ClientConfig>>,
    websocket_slots: Arc<tokio::sync::Semaphore>,
}

impl NodeApplicationProxy {
    pub fn new(core: Arc<Core>, node_ca_certificate: Option<&Path>) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        let websocket_tls = if let Some(path) = node_ca_certificate {
            let pem = std::fs::read(path)
                .with_context(|| format!("read node proxy CA certificate at {}", path.display()))?;
            let certificate = reqwest::Certificate::from_pem(&pem)
                .context("node proxy CA certificate must be PEM-encoded")?;
            builder = builder.add_root_certificate(certificate);
            let certs = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .context("parse node proxy CA certificate PEM")?;
            if certs.is_empty() {
                bail!("node proxy CA certificate file contains no certificates");
            }
            let mut roots = rustls::RootCertStore::empty();
            for certificate in certs {
                roots
                    .add(certificate)
                    .context("add node proxy CA certificate to WebSocket trust store")?;
            }
            Some(Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ))
        } else {
            None
        };
        let client = builder
            .build()
            .context("create application proxy HTTP client")?;
        Ok(Self {
            core,
            client,
            websocket_tls,
            websocket_slots: Arc::new(tokio::sync::Semaphore::new(MAX_ACTIVE_APP_WEBSOCKETS)),
        })
    }

    async fn connect_websocket(
        &self,
        target_url: Url,
        request_headers: HeaderMap,
        proxy_ticket: Option<String>,
        protocols: &[String],
        upstream_origin: Option<HeaderValue>,
    ) -> Result<PreparedProxyWebSocket> {
        let slot = Arc::clone(&self.websocket_slots)
            .try_acquire_owned()
            .context("application WebSocket concurrency limit reached")?;
        let mut request = target_url
            .as_str()
            .into_client_request()
            .context("build upstream WebSocket request")?;
        let filtered = filter_request_headers(request_headers);
        for (name, value) in &filtered {
            request.headers_mut().insert(name, value.clone());
        }
        if let Some(origin) = upstream_origin {
            request.headers_mut().insert(header::ORIGIN, origin);
        }
        if !protocols.is_empty() {
            let value = HeaderValue::from_str(&protocols.join(", "))
                .context("encode requested WebSocket subprotocols")?;
            request
                .headers_mut()
                .insert(header::SEC_WEBSOCKET_PROTOCOL, value);
        }
        if let Some(ticket) = proxy_ticket {
            request.headers_mut().insert(
                HeaderName::from_static(PROXY_TICKET_HEADER),
                HeaderValue::from_str(&ticket).context("encode WebSocket node ticket")?,
            );
        }
        let connector = self
            .websocket_tls
            .as_ref()
            .map(|config| Connector::Rustls(Arc::clone(config)));
        let mut config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
        config.max_message_size = Some(MAX_WEBSOCKET_MESSAGE_BYTES);
        config.max_frame_size = Some(MAX_WEBSOCKET_MESSAGE_BYTES);
        let (socket, response) = match tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_async_tls_with_config(request, Some(config), false, connector),
        )
        .await
        {
            Err(_) => {
                return Err(RetryableProxyTransportFailure {
                    node_unavailable: true,
                }
                .into());
            }
            Ok(Err(tokio_tungstenite::tungstenite::Error::Io(_))) => {
                return Err(RetryableProxyTransportFailure {
                    node_unavailable: true,
                }
                .into());
            }
            Ok(Err(error)) => return Err(error).context("connect upstream WebSocket"),
            Ok(Ok(connection)) => connection,
        };
        let selected_protocol = response
            .headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()
            .context("upstream selected an invalid WebSocket protocol")?;
        Ok(PreparedProxyWebSocket {
            socket,
            selected_protocol,
            _slot: slot,
        })
    }

    async fn select_authorized_remote_endpoint(
        &self,
        resource: &str,
        excluded_node_ids: &BTreeSet<String>,
        subject: Subject,
        trusted_context: TrustedPolicyContext,
    ) -> Result<Value> {
        let nodes = self
            .core
            .plugins
            .get("nodes.core")
            .context("node routing is unavailable")?;
        nodes
            .invoke_with_context(
                "select_authorized_app_endpoint",
                serde_json::json!({
                    "resource": resource,
                    "excluded_node_ids": excluded_node_ids,
                    "issue_handoff": false,
                }),
                invocation_context_with_context(&self.core, subject, trusted_context),
            )
            .await
    }

    async fn report_remote_node_transport_failure(
        &self,
        node_id: &str,
        resource: &str,
        subject: Subject,
        trusted_context: TrustedPolicyContext,
    ) {
        let Some(nodes) = self.core.plugins.get("nodes.core") else {
            return;
        };
        // The update is a routing hint, not a reason to replace the original proxy error.
        // The hidden plugin operation rechecks `app.open` against the current request subject.
        let _ = nodes
            .invoke_with_context(
                "record_app_proxy_transport_failure",
                serde_json::json!({"node_id": node_id, "resource": resource}),
                invocation_context_with_context(&self.core, subject, trusted_context),
            )
            .await;
    }

    async fn prepare_browser_websocket(
        &self,
        app_id: &str,
        subject: Subject,
        trusted_context: TrustedPolicyContext,
        request: Request<Body>,
        protocols: Vec<String>,
    ) -> Result<PreparedProxyWebSocket> {
        validate_app_id(app_id)?;
        let target = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());
        validate_target(&target)?;
        let resource = format!("app:{app_id}");
        let mut headers = request.headers().clone();
        headers.remove(header::ORIGIN);

        if self.core.plugins.get("nodes.core").is_some() {
            let mut excluded_node_ids = BTreeSet::new();
            let mut last_transport_error: Option<anyhow::Error> = None;
            for attempt in 0..MAX_REMOTE_NODE_ATTEMPTS {
                let selection = match self
                    .select_authorized_remote_endpoint(
                        &resource,
                        &excluded_node_ids,
                        subject.clone(),
                        trusted_context.clone(),
                    )
                    .await
                {
                    Ok(selection) => selection,
                    Err(_) if attempt == 0 => break,
                    Err(error) => {
                        return Err(last_transport_error
                            .unwrap_or(error)
                            .context("no additional authorized app node is available after a transport failure"));
                    }
                };
                let Some(node_id) = selection.get("node_id").and_then(Value::as_str) else {
                    if let Some(error) = last_transport_error {
                        return Err(error.context("selected node response has no node identity"));
                    }
                    break;
                };
                let node_id = node_id.to_owned();
                let node_origin = selection
                    .get("node_api_origin")
                    .and_then(Value::as_str)
                    .context("selected node has no API origin")?;
                let upstream = selection
                    .get("endpoint")
                    .and_then(Value::as_str)
                    .context("selected node has no application endpoint")?;
                let upstream =
                    Url::parse(upstream).context("selected application endpoint is invalid")?;
                validate_app_upstream(&upstream)?;
                let nodes = self
                    .core
                    .plugins
                    .get("nodes.core")
                    .context("node routing became unavailable")?;
                let ticket = nodes
                    .invoke_with_context(
                        "create_app_proxy_ticket",
                        serde_json::json!({
                            "audience_node_id": node_id,
                            "resource": resource,
                            "method": "GET",
                            "path_and_query": target,
                            "body_sha256": homekhelper_module_nodes::EMPTY_APP_PROXY_BODY_SHA256,
                        }),
                        invocation_context_with_context(
                            &self.core,
                            subject.clone(),
                            trusted_context.clone(),
                        ),
                    )
                    .await?;
                let ticket = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(&ticket)?);
                let node_url = websocket_url(node_proxy_url(node_origin, app_id, &target)?)?;
                match self
                    .connect_websocket(node_url, headers.clone(), Some(ticket), &protocols, None)
                    .await
                {
                    Ok(prepared) => return Ok(prepared),
                    Err(error) if is_retryable_proxy_transport_failure(&error) => {
                        if is_node_unavailable_proxy_transport_failure(&error) {
                            self.report_remote_node_transport_failure(
                                &node_id,
                                &resource,
                                subject.clone(),
                                trusted_context.clone(),
                            )
                            .await;
                        }
                        if attempt + 1 < MAX_REMOTE_NODE_ATTEMPTS {
                            if !excluded_node_ids.insert(node_id) {
                                return Err(
                                    error.context("node selector repeated a failed app node")
                                );
                            }
                            last_transport_error = Some(error);
                        } else {
                            return Err(error);
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            if let Some(error) = last_transport_error {
                return Err(error.context("all bounded app node transport attempts failed"));
            }
        }

        let upstream = self.app_url(app_id, subject, false).await?;
        let app_url = websocket_url(app_request_url(&upstream, &target)?)?;
        let origin = websocket_origin(&upstream)?;
        self.connect_websocket(app_url, headers, None, &protocols, Some(origin))
            .await
    }

    async fn prepare_node_websocket(
        &self,
        app_id: &str,
        mut request: Request<Body>,
        protocols: Vec<String>,
    ) -> Result<PreparedProxyWebSocket> {
        validate_app_id(app_id)?;
        let target = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());
        validate_target(&target)?;
        let encoded_ticket = request
            .headers_mut()
            .remove(PROXY_TICKET_HEADER)
            .and_then(|value| value.to_str().ok().map(str::to_owned))
            .context("node WebSocket proxy ticket is missing")?;
        let ticket_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded_ticket)
            .context("node WebSocket proxy ticket is invalid")?;
        if ticket_bytes.len() > 8192 {
            bail!("node WebSocket proxy ticket exceeds its size limit");
        }
        let ticket: Value = serde_json::from_slice(&ticket_bytes)
            .context("node WebSocket proxy ticket payload is invalid")?;
        let username = ticket
            .get("subject_username")
            .and_then(Value::as_str)
            .context("node WebSocket proxy ticket has no subject")?;
        let user = self
            .core
            .auth
            .user_by_username(username)
            .context("node WebSocket proxy subject is unknown")?;
        if !user.enabled || user.username != username {
            bail!("node WebSocket proxy subject is disabled");
        }
        let subject = user.subject();
        let upstream = self
            .app_url_from_node_ticket(
                app_id,
                subject,
                ticket,
                "GET",
                &target,
                homekhelper_module_nodes::EMPTY_APP_PROXY_BODY_SHA256,
            )
            .await
            .context("node WebSocket proxy ticket was denied")?;
        let app_url = websocket_url(app_request_url(&upstream, &target)?)?;
        let origin = websocket_origin(&upstream)?;
        let mut headers = request.headers().clone();
        headers.remove(header::ORIGIN);
        self.connect_websocket(app_url, headers, None, &protocols, Some(origin))
            .await
    }

    async fn invoke_plugin_with_authorizer(
        &self,
        plugin_id: &str,
        operation: &str,
        input: Value,
        subject: Subject,
        authorizer: Arc<dyn InvocationAuthorizer>,
    ) -> Result<Value> {
        let plugin = self
            .core
            .plugins
            .get(plugin_id)
            .with_context(|| format!("required plugin {plugin_id} is not installed"))?;
        plugin
            .invoke_with_context(
                operation,
                input,
                InvocationContext::new(subject, authorizer),
            )
            .await
    }

    async fn app_url(
        &self,
        app_id: &str,
        subject: Subject,
        source_ticket_authority: bool,
    ) -> Result<Url> {
        let authorizer: Arc<dyn InvocationAuthorizer> = if source_ticket_authority {
            Arc::new(ProxyTicketInvocationAuthorizer {
                core: Arc::clone(&self.core),
                subject: subject.clone(),
                resource: format!("app:{app_id}"),
            })
        } else {
            Arc::new(CoreInvocationAuthorizer {
                core: Arc::clone(&self.core),
                subject: subject.clone(),
            })
        };
        // Always resolve through apps.core.resolve_open so the destination's installed/enabled
        // catalog remains authoritative. In mesh mode only the app.open policy check is supplied
        // by the already validated source ticket; all other authorization falls back to local ACL.
        let app = self
            .invoke_plugin_with_authorizer(
                "apps.core",
                "resolve_open",
                serde_json::json!({"id":app_id}),
                subject,
                authorizer,
            )
            .await?;
        let raw_url = app
            .get("url")
            .and_then(Value::as_str)
            .context("application has no configured URL")?;
        let url = Url::parse(raw_url).context("application URL is invalid")?;
        validate_app_upstream(&url)?;
        Ok(url)
    }

    /// Validate a source-signed grant and resolve the destination's enabled app entry through
    /// one path shared by HTTP and WebSocket forwarding. This keeps the final destination ACL
    /// decision and ticket-authority interpretation identical across both transports.
    async fn app_url_from_node_ticket(
        &self,
        app_id: &str,
        subject: Subject,
        ticket: Value,
        method: &str,
        target: &str,
        body_sha256: &str,
    ) -> Result<Url> {
        let nodes = self
            .core
            .plugins
            .get("nodes.core")
            .context("node routing is unavailable")?;
        let validation = nodes
            .invoke_with_context(
                "validate_app_proxy_ticket",
                serde_json::json!({
                    "ticket": ticket,
                    "resource": format!("app:{app_id}"),
                    "method": method,
                    "path_and_query": target,
                    "body_sha256": body_sha256,
                }),
                invocation_context(&self.core, subject.clone()),
            )
            .await
            .context("node proxy ticket was denied")?;
        let source_ticket_authority = validation["source_ticket_authority"] == true;
        self.app_url(app_id, subject, source_ticket_authority)
            .await
            .with_context(|| {
                format!(
                    "resolve destination app {app_id} for node proxy ticket (source ticket authority: {source_ticket_authority})"
                )
            })
    }

    async fn forward_request(
        &self,
        target_url: Url,
        cookie_scope: Option<(&Url, &str)>,
        request: Request<Body>,
        proxy_ticket: Option<String>,
    ) -> Result<Response<Body>> {
        let (parts, body) = request.into_parts();
        let target = parts
            .uri
            .path_and_query()
            .map(|value| value.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());
        validate_target(&target)?;
        let mut outgoing = self.client.request(parts.method, target_url);
        let mut headers = filter_request_headers(parts.headers);
        if let Some(ticket) = proxy_ticket {
            headers.insert(
                HeaderName::from_static(PROXY_TICKET_HEADER),
                HeaderValue::from_str(&ticket).context("encode app proxy ticket header")?,
            );
        }
        outgoing = outgoing.headers(headers);
        // Keep request bodies streaming. The API boundary enforces a strict body limit before
        // this provider receives the request.
        outgoing = outgoing.body(reqwest::Body::wrap_stream(body.into_data_stream()));
        let upstream_response = match outgoing.send().await {
            Ok(response) => response,
            Err(error) if error.is_connect() => {
                return Err(RetryableProxyTransportFailure {
                    node_unavailable: true,
                }
                .into());
            }
            Err(error) if error.is_timeout() => {
                // The node may be reachable while its app is slow to answer. Keep the current
                // bounded retry behavior, but do not feed this app-level timeout into node health.
                return Err(RetryableProxyTransportFailure {
                    node_unavailable: false,
                }
                .into());
            }
            Err(error) => return Err(error).context("send application proxy request"),
        };
        let status = upstream_response.status();
        let response_headers = filter_response_headers(upstream_response.headers());
        let mut response = Response::builder().status(status);
        for (name, value) in response_headers.iter() {
            response = response.header(name, value);
        }
        let mut response = response
            .body(Body::from_stream(upstream_response.bytes_stream()))
            .map_err(|error| anyhow!("build application proxy response: {error}"))?;
        if let Some((upstream, app_id)) = cookie_scope {
            isolate_app_cookies(response.headers_mut(), app_id);
            rewrite_location(response.headers_mut(), upstream, app_id);
        }
        Ok(response)
    }
}

#[async_trait]
impl ApplicationProxyService for NodeApplicationProxy {
    async fn proxy_browser_request(
        &self,
        app_id: &str,
        subject: Subject,
        trusted_context: TrustedPolicyContext,
        request: Request<Body>,
    ) -> Result<Response<Body>> {
        validate_app_id(app_id)?;
        let (request, body_sha256) = buffer_proxy_body(request).await?;
        let target = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());
        validate_target(&target)?;
        let resource = format!("app:{app_id}");
        let request_method = request.method().as_str().to_owned();

        let mut pending_request = Some(request);
        let retry_template = pending_request
            .as_ref()
            .and_then(empty_safe_method_request_template);
        if self.core.plugins.get("nodes.core").is_some() {
            let mut excluded_node_ids = BTreeSet::new();
            let mut last_transport_error: Option<anyhow::Error> = None;
            for attempt in 0..MAX_REMOTE_NODE_ATTEMPTS {
                let selection = match self
                    .select_authorized_remote_endpoint(
                        &resource,
                        &excluded_node_ids,
                        subject.clone(),
                        trusted_context.clone(),
                    )
                    .await
                {
                    Ok(selection) => selection,
                    Err(_) if attempt == 0 => break,
                    Err(error) => return Err(error),
                };
                let Some(node_id) = selection.get("node_id").and_then(Value::as_str) else {
                    if let Some(error) = last_transport_error {
                        return Err(error.context("selected node response has no node identity"));
                    }
                    break;
                };
                let node_id = node_id.to_owned();
                let node_origin = selection
                    .get("node_api_origin")
                    .and_then(Value::as_str)
                    .context("selected node has no API origin")?;
                let upstream = selection
                    .get("endpoint")
                    .and_then(Value::as_str)
                    .context("selected node has no application endpoint")?;
                let upstream =
                    Url::parse(upstream).context("selected application endpoint is invalid")?;
                validate_app_upstream(&upstream)?;
                let nodes = self
                    .core
                    .plugins
                    .get("nodes.core")
                    .context("node routing became unavailable")?;
                let ticket = nodes
                    .invoke_with_context(
                        "create_app_proxy_ticket",
                        serde_json::json!({
                            "audience_node_id": node_id,
                            "resource": resource,
                            "method": request_method,
                            "path_and_query": target,
                            "body_sha256": body_sha256,
                        }),
                        invocation_context_with_context(
                            &self.core,
                            subject.clone(),
                            trusted_context.clone(),
                        ),
                    )
                    .await?;
                let target_url = node_proxy_url(node_origin, app_id, &target)?;
                let encoded_ticket = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(&ticket)?);
                let request = if let Some(request) = pending_request.take() {
                    request
                } else if let Some(template) = retry_template.as_ref() {
                    template.build_request()
                } else {
                    return Err(last_transport_error
                        .unwrap_or_else(|| anyhow!("failed app request cannot be replayed safely"))
                        .context("failed app request cannot be replayed safely"));
                };
                match self
                    .forward_request(
                        target_url,
                        Some((&upstream, app_id)),
                        request,
                        Some(encoded_ticket),
                    )
                    .await
                {
                    Ok(response) => return Ok(response),
                    Err(error) if is_retryable_proxy_transport_failure(&error) => {
                        if is_node_unavailable_proxy_transport_failure(&error) {
                            self.report_remote_node_transport_failure(
                                &node_id,
                                &resource,
                                subject.clone(),
                                trusted_context.clone(),
                            )
                            .await;
                        }
                        if retry_template.is_some() && attempt + 1 < MAX_REMOTE_NODE_ATTEMPTS {
                            if !excluded_node_ids.insert(node_id) {
                                return Err(
                                    error.context("node selector repeated a failed app node")
                                );
                            }
                            last_transport_error = Some(error);
                        } else {
                            return Err(error);
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            if let Some(error) = last_transport_error {
                return Err(error.context("all bounded app node transport attempts failed"));
            }
        }

        // A node without a routable remote replica still serves its local app through the same
        // cookie/CSRF/ACL boundary. The app catalog remains the only source of upstream URLs.
        let upstream = self.app_url(app_id, subject, false).await?;
        let target_url = app_request_url(&upstream, &target)?;
        self.forward_request(
            target_url,
            Some((&upstream, app_id)),
            pending_request.context("local app request was consumed during remote routing")?,
            None,
        )
        .await
    }

    async fn proxy_node_request(
        &self,
        app_id: &str,
        mut request: Request<Body>,
    ) -> Result<Response<Body>> {
        validate_app_id(app_id)?;
        let target = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());
        validate_target(&target)?;
        let request_method = request.method().as_str().to_owned();
        let Some(encoded_ticket) = request
            .headers_mut()
            .remove(PROXY_TICKET_HEADER)
            .and_then(|value| value.to_str().ok().map(str::to_owned))
        else {
            return Ok(denied_proxy_response());
        };
        let Ok(ticket_bytes) =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded_ticket)
        else {
            return Ok(denied_proxy_response());
        };
        if ticket_bytes.len() > 8192 {
            return Ok(denied_proxy_response());
        }
        let Ok(ticket) = serde_json::from_slice::<Value>(&ticket_bytes) else {
            return Ok(denied_proxy_response());
        };
        let Some(username) = ticket.get("subject_username").and_then(Value::as_str) else {
            return Ok(denied_proxy_response());
        };
        let Ok(user) = self.core.auth.user_by_username(username) else {
            return Ok(denied_proxy_response());
        };
        if !user.enabled || user.username != username {
            return Ok(denied_proxy_response());
        }
        let subject = user.subject();
        let (request, body_sha256) = match buffer_proxy_body(request).await {
            Ok(buffered) => buffered,
            Err(_) => return Ok(denied_proxy_response()),
        };
        if self.core.plugins.get("nodes.core").is_none() {
            return Ok(Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .body(Body::from("node routing is unavailable"))?);
        }
        let upstream = match self
            .app_url_from_node_ticket(
                app_id,
                subject,
                ticket,
                &request_method,
                &target,
                &body_sha256,
            )
            .await
        {
            Ok(upstream) => upstream,
            Err(_) => return Ok(denied_proxy_response()),
        };
        let target_url = app_request_url(&upstream, &target)?;
        self.forward_request(target_url, None, request, None).await
    }

    async fn prepare_browser_websocket(
        &self,
        app_id: &str,
        subject: Subject,
        trusted_context: TrustedPolicyContext,
        request: Request<Body>,
        protocols: Vec<String>,
    ) -> Result<Box<dyn PreparedApplicationWebSocket>> {
        Ok(Box::new(
            NodeApplicationProxy::prepare_browser_websocket(
                self,
                app_id,
                subject,
                trusted_context,
                request,
                protocols,
            )
            .await?,
        ))
    }

    async fn prepare_node_websocket(
        &self,
        app_id: &str,
        request: Request<Body>,
        protocols: Vec<String>,
    ) -> Result<Box<dyn PreparedApplicationWebSocket>> {
        Ok(Box::new(
            NodeApplicationProxy::prepare_node_websocket(self, app_id, request, protocols).await?,
        ))
    }
}

async fn buffer_proxy_body(request: Request<Body>) -> Result<(Request<Body>, String)> {
    let api_digest = request
        .extensions()
        .get::<ProxyRequestBodySha256>()
        .map(|digest| digest.digest.clone());
    if let Some(digest) = api_digest {
        if !is_sha256_digest(&digest) {
            bail!("API supplied an invalid proxy request body digest")
        }
        return Ok((request, digest));
    }

    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, MAX_PROXY_REQUEST_BODY_BYTES)
        .await
        .context("read bounded application proxy request body")?;
    let digest = sha256_hex(&body);
    Ok((Request::from_parts(parts, Body::from(body)), digest))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_sha256_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

struct PreparedProxyWebSocket {
    socket: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    selected_protocol: Option<String>,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

#[async_trait]
impl PreparedApplicationWebSocket for PreparedProxyWebSocket {
    fn selected_protocol(&self) -> Option<&str> {
        self.selected_protocol.as_deref()
    }

    async fn bridge(self: Box<Self>, mut browser: BrowserWebSocket) {
        let (mut upstream_sink, mut upstream_stream) = self.socket.split();
        loop {
            tokio::select! {
                message = browser.recv() => {
                    match message {
                        Some(Ok(message)) => {
                            let close = matches!(message, BrowserMessage::Close(_));
                            if upstream_sink.send(browser_to_upstream(message)).await.is_err() || close {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                message = upstream_stream.next() => {
                    match message {
                        Some(Ok(message)) => {
                            let close = matches!(message, UpstreamMessage::Close(_));
                            if browser.send(upstream_to_browser(message)).await.is_err() || close {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        let _ = upstream_sink.close().await;
    }
}

fn browser_to_upstream(message: BrowserMessage) -> UpstreamMessage {
    match message {
        BrowserMessage::Text(value) => UpstreamMessage::Text(value.to_string().into()),
        BrowserMessage::Binary(value) => UpstreamMessage::Binary(value),
        BrowserMessage::Ping(value) => UpstreamMessage::Ping(value),
        BrowserMessage::Pong(value) => UpstreamMessage::Pong(value),
        BrowserMessage::Close(_) => UpstreamMessage::Close(None),
    }
}

fn upstream_to_browser(message: UpstreamMessage) -> BrowserMessage {
    match message {
        UpstreamMessage::Text(value) => BrowserMessage::Text(value.to_string().into()),
        UpstreamMessage::Binary(value) => BrowserMessage::Binary(value),
        UpstreamMessage::Ping(value) => BrowserMessage::Ping(value),
        UpstreamMessage::Pong(value) => BrowserMessage::Pong(value),
        UpstreamMessage::Close(_) | UpstreamMessage::Frame(_) => BrowserMessage::Close(None),
    }
}

fn denied_proxy_response() -> Response<Body> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .body(Body::from("node application proxy authorization denied"))
        .expect("static proxy denial response is valid")
}

#[derive(Debug)]
struct RetryableProxyTransportFailure {
    node_unavailable: bool,
}

impl std::fmt::Display for RetryableProxyTransportFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("upstream node transport connection failed")
    }
}

impl std::error::Error for RetryableProxyTransportFailure {}

fn is_retryable_proxy_transport_failure(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<RetryableProxyTransportFailure>()
        .is_some()
}

fn is_node_unavailable_proxy_transport_failure(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<RetryableProxyTransportFailure>()
        .is_some_and(|failure| failure.node_unavailable)
}

#[derive(Clone)]
struct EmptySafeRequestTemplate {
    method: axum::http::Method,
    uri: axum::http::Uri,
    version: axum::http::Version,
    headers: HeaderMap,
}

impl EmptySafeRequestTemplate {
    fn build_request(&self) -> Request<Body> {
        let mut request = Request::builder()
            .method(self.method.clone())
            .uri(self.uri.clone())
            .version(self.version)
            .body(Body::empty())
            .expect("validated request template remains valid");
        *request.headers_mut() = self.headers.clone();
        request
    }
}

fn empty_safe_method_request_template(request: &Request<Body>) -> Option<EmptySafeRequestTemplate> {
    if !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) || request.body().size_hint().exact() != Some(0)
    {
        return None;
    }
    Some(EmptySafeRequestTemplate {
        method: request.method().clone(),
        uri: request.uri().clone(),
        version: request.version(),
        headers: request.headers().clone(),
    })
}

#[derive(Clone)]
struct CoreInvocationAuthorizer {
    core: Arc<Core>,
    subject: Subject,
}

#[async_trait]
impl InvocationAuthorizer for CoreInvocationAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(self
            .core
            .policy
            .evaluate(
                &self.subject,
                &PolicyRequest {
                    resource: resource.to_owned(),
                    action: action.to_owned(),
                    context: Default::default(),
                },
            )
            .await
            .allowed)
    }
}

/// A successfully validated mesh ticket supplies only the exact `app.open` permission for one
/// app. Other resource/action checks continue through the destination's ordinary policy engine.
struct ProxyTicketInvocationAuthorizer {
    core: Arc<Core>,
    subject: Subject,
    resource: String,
}

#[async_trait]
impl InvocationAuthorizer for ProxyTicketInvocationAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        if resource == self.resource && action == "app.open" {
            return Ok(true);
        }
        CoreInvocationAuthorizer {
            core: Arc::clone(&self.core),
            subject: self.subject.clone(),
        }
        .can(resource, action)
        .await
    }
}

fn invocation_context(core: &Arc<Core>, subject: Subject) -> InvocationContext {
    invocation_context_with_context(core, subject, TrustedPolicyContext::default())
}

fn invocation_context_with_context(
    core: &Arc<Core>,
    subject: Subject,
    trusted_context: TrustedPolicyContext,
) -> InvocationContext {
    InvocationContext::with_trusted_context(
        subject.clone(),
        Arc::new(CoreInvocationAuthorizer {
            core: Arc::clone(core),
            subject,
        }),
        trusted_context,
    )
}

fn validate_app_id(app_id: &str) -> Result<()> {
    if app_id.is_empty()
        || app_id.len() > 128
        || !app_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("application ID is invalid")
    }
    Ok(())
}

fn validate_target(target: &str) -> Result<()> {
    if target.is_empty()
        || target.len() > MAX_TARGET_BYTES
        || !target.starts_with('/')
        || target.starts_with("//")
        || target.contains('#')
        || target
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
        || target
            .split('?')
            .next()
            .unwrap_or_default()
            .split('/')
            .any(|part| matches!(part, "." | ".."))
    {
        bail!("application proxy target is invalid")
    }
    Ok(())
}

fn validate_app_upstream(url: &Url) -> Result<()> {
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("application upstream must be an HTTP(S) URL without credentials or fragment")
    }
    Ok(())
}

fn app_request_url(upstream: &Url, target: &str) -> Result<Url> {
    validate_target(target)?;
    validate_app_upstream(upstream)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut base = upstream.clone();
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let relative = path.trim_start_matches('/');
    let mut result = base.join(relative).context("join app proxy target")?;
    result.set_query((!query.is_empty()).then_some(query));
    Ok(result)
}

fn node_proxy_url(origin: &str, app_id: &str, target: &str) -> Result<Url> {
    validate_app_id(app_id)?;
    validate_target(target)?;
    let origin = Url::parse(origin).context("node API origin is invalid")?;
    if origin.scheme() != "https"
        || origin.host_str().is_none()
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        bail!("node API origin must be a credential-free HTTPS origin")
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path_suffix = if path == "/" { "" } else { path };
    let query_suffix = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    Url::parse(&format!(
        "{origin}api/v1/node-proxy/apps/{app_id}{path_suffix}{query_suffix}"
    ))
    .context("construct node application proxy URL")
}

fn websocket_url(mut url: Url) -> Result<Url> {
    match url.scheme() {
        "http" => url
            .set_scheme("ws")
            .map_err(|_| anyhow!("convert application URL to WebSocket scheme"))?,
        "https" => url
            .set_scheme("wss")
            .map_err(|_| anyhow!("convert application URL to secure WebSocket scheme"))?,
        "ws" | "wss" => return Ok(url),
        _ => bail!("application WebSocket URL uses an unsupported scheme"),
    }
    Ok(url)
}

fn websocket_origin(upstream: &Url) -> Result<HeaderValue> {
    validate_app_upstream(upstream)?;
    let scheme = match upstream.scheme() {
        "http" => "http",
        "https" => "https",
        _ => bail!("application origin must use HTTP or HTTPS"),
    };
    let authority = upstream
        .host_str()
        .context("application upstream has no host")?;
    let unbracketed_host = authority.trim_matches(['[', ']']);
    let host = if unbracketed_host.contains(':') {
        format!("[{unbracketed_host}]")
    } else {
        unbracketed_host.to_owned()
    };
    let port = upstream
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    HeaderValue::from_str(&format!("{scheme}://{host}{port}"))
        .context("build application origin header")
}

fn filter_request_headers(mut headers: HeaderMap) -> HeaderMap {
    let connection_tokens = connection_header_tokens(&headers);
    for name in connection_tokens {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::HOST,
    ] {
        headers.remove(name);
    }
    headers.remove("forwarded");
    headers.remove("x-forwarded-for");
    headers.remove("x-forwarded-host");
    headers.remove("x-forwarded-proto");
    headers.remove("x-csrf-token");
    headers.remove(header::ORIGIN);
    headers.remove(header::SEC_WEBSOCKET_KEY);
    headers.remove(header::SEC_WEBSOCKET_VERSION);
    headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    headers.remove(header::SEC_WEBSOCKET_PROTOCOL);
    headers.remove("homekhelper_session");
    let homekhelper_cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(';')
                .filter_map(|part| {
                    let (name, value) = part.trim().split_once('=')?;
                    (name != "homekhelper_session").then(|| format!("{name}={value}"))
                })
                .collect::<Vec<_>>()
                .join("; ")
        });
    match homekhelper_cookie {
        Some(value) if value.is_empty() => {
            headers.remove(header::COOKIE);
        }
        Some(value) => {
            if let Ok(value) = HeaderValue::from_str(&value) {
                headers.insert(header::COOKIE, value);
            }
        }
        None => {}
    }
    let reserved_headers: Vec<_> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-homekhelper-"))
        .cloned()
        .collect();
    for name in reserved_headers {
        headers.remove(name);
    }
    headers
}

fn filter_response_headers(headers: &HeaderMap) -> HeaderMap {
    let mut filtered = headers.clone();
    for name in connection_header_tokens(headers) {
        filtered.remove(name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::CONTENT_LENGTH,
    ] {
        filtered.remove(name);
    }
    filtered
}

fn connection_header_tokens(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect()
}

fn isolate_app_cookies(headers: &mut HeaderMap, app_id: &str) {
    let path = format!("{PROXY_PREFIX}{app_id}/proxy");
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect();
    if cookies.is_empty() {
        return;
    }
    headers.remove(header::SET_COOKIE);
    for cookie in cookies {
        let mut parts = cookie.split(';').map(str::trim);
        let Some(pair) = parts.next() else {
            continue;
        };
        let mut rewritten = vec![pair.to_owned()];
        for attribute in parts {
            let name = attribute.split('=').next().unwrap_or_default().trim();
            if name.eq_ignore_ascii_case("path") || name.eq_ignore_ascii_case("domain") {
                continue;
            }
            rewritten.push(attribute.to_owned());
        }
        rewritten.push(format!("Path={path}"));
        if let Ok(value) = HeaderValue::from_str(&rewritten.join("; ")) {
            headers.append(header::SET_COOKIE, value);
        }
    }
}

fn rewrite_location(headers: &mut HeaderMap, upstream: &Url, app_id: &str) {
    let Some(location) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) else {
        return;
    };
    let Ok(target) = upstream.join(location) else {
        headers.remove(header::LOCATION);
        return;
    };
    if target.origin() != upstream.origin() {
        return;
    }
    let prefix = format!("{PROXY_PREFIX}{app_id}/proxy");
    let mut rewritten = format!("{prefix}/{}", target.path().trim_start_matches('/'));
    if let Some(query) = target.query() {
        rewritten.push('?');
        rewritten.push_str(query);
    }
    if let Ok(value) = HeaderValue::from_str(&rewritten) {
        headers.insert(header::LOCATION, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::to_bytes, http::StatusCode, routing::any};
    use homekhelper_core::{AclEffect, AclRule, AclSubject};
    use homekhelper_module_apps::AppsPlugin;
    use homekhelper_plugin_api::{
        OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier,
    };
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
                                    while let Some(Ok(BrowserMessage::Text(text))) =
                                        socket.recv().await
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
}
