//! Transport.

use super::*;

/// Explicit outbound connection details for one already-enrolled node. The credential is only a
/// SecretStore key; its value never enters SQLite or operation output.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodeTransportConfiguration {
    pub node_id: String,
    pub endpoint: String,
    pub credential_secret_key: String,
}

/// Narrow, outbound-only node transport. The receiving daemon still performs its ordinary API
/// authentication and authorization; this trait only carries already-signed node messages.
#[async_trait]
pub trait NodeTransport: Send + Sync {
    async fn invoke(
        &self,
        endpoint: &url::Url,
        bearer_token: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value>;

    /// Deliver a node-signed, one-use power authorization without forwarding a bearer token.
    /// Transports that cannot preserve this contract must fail closed.
    async fn deliver_remote_power_handoff(
        &self,
        _endpoint: &url::Url,
        _handoff: RemotePowerAuthorizationHandoff,
    ) -> Result<serde_json::Value> {
        bail!("signed remote power delivery is unavailable for this transport")
    }
}

/// HTTPS implementation used by the daemon. Redirects are forbidden so a node credential cannot
/// be forwarded to a different origin. The endpoint must be an explicit HTTPS origin.
pub struct HttpsNodeTransport {
    pub(crate) client: reqwest::Client,
}

impl HttpsNodeTransport {
    pub fn new() -> Result<Self> {
        Self::new_with_custom_ca(None)
    }

    /// Build the peer transport with an optional private PEM CA. This is useful when nodes are
    /// reached through an administrator-operated TLS endpoint. It only adds a trust anchor;
    /// certificate validation, HTTPS-only endpoints, and redirect refusal remain mandatory.
    pub fn new_with_custom_ca(certificate_path: Option<&Path>) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(Duration::from_secs(10));
        if let Some(path) = certificate_path {
            let pem = std::fs::read(path).with_context(|| {
                format!("read nodes transport CA certificate at {}", path.display())
            })?;
            let certificate = reqwest::Certificate::from_pem(&pem)
                .context("nodes transport CA certificate must be PEM-encoded")?;
            builder = builder.add_root_certificate(certificate);
        }
        Ok(Self {
            client: builder.build().context("create nodes HTTPS transport")?,
        })
    }

    pub(crate) fn operation_url(endpoint: &url::Url, operation: &str) -> Result<url::Url> {
        // NodeTransport is public so callers other than NodesPlugin can use it. Revalidate at
        // this boundary rather than relying on persisted configuration validation alone.
        validate_transport_endpoint(endpoint.as_str())?;
        validate_transport_operation(operation)?;
        endpoint
            .join(&format!("api/v1/plugins/nodes.core/operations/{operation}"))
            .context("construct nodes peer API URL")
    }

    pub(crate) fn remote_power_handoff_url(endpoint: &url::Url) -> Result<url::Url> {
        validate_transport_endpoint(endpoint.as_str())?;
        endpoint
            .join("api/v1/nodes/power/handoff")
            .context("construct signed remote power handoff URL")
    }
}

pub(crate) fn bounded_transport_error_detail(body: &[u8]) -> Option<String> {
    if body.len() > MAX_TRANSPORT_ERROR_RESPONSE_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let error = value.get("error")?.as_str()?;
    let detail: String = error
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_TRANSPORT_ERROR_DETAIL_CHARS)
        .collect();
    (!detail.is_empty()).then_some(detail)
}

pub(crate) async fn read_bounded_transport_error_detail(
    response: &mut reqwest::Response,
) -> Option<String> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_TRANSPORT_ERROR_RESPONSE_BYTES as u64)
    {
        return None;
    }

    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let new_len = body.len().checked_add(chunk.len())?;
                if new_len > MAX_TRANSPORT_ERROR_RESPONSE_BYTES {
                    return None;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return bounded_transport_error_detail(&body),
            Err(_) => return None,
        }
    }
}

#[async_trait]
impl NodeTransport for HttpsNodeTransport {
    async fn invoke(
        &self,
        endpoint: &url::Url,
        bearer_token: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        if bearer_token.is_empty() {
            bail!("nodes peer credential is empty")
        }
        let url = Self::operation_url(endpoint, operation)?;
        let mut response = self
            .client
            .post(url)
            .bearer_auth(bearer_token)
            .json(&input)
            .send()
            .await
            .context("send nodes peer request")?;
        let status = response.status();
        if !status.is_success() {
            if let Some(detail) = read_bounded_transport_error_detail(&mut response).await {
                bail!(
                    "nodes peer request failed with HTTP {}: {}",
                    status.as_u16(),
                    detail
                )
            }
            bail!("nodes peer request failed with HTTP {}", status.as_u16())
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_TRANSPORT_RESPONSE_BYTES as u64)
        {
            bail!("nodes peer response exceeds the control-plane size limit")
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.context("read nodes peer response")? {
            let new_len = body
                .len()
                .checked_add(chunk.len())
                .context("nodes peer response length overflow")?;
            if new_len > MAX_TRANSPORT_RESPONSE_BYTES {
                bail!("nodes peer response exceeds the control-plane size limit")
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).context("decode nodes peer response")
    }

    async fn deliver_remote_power_handoff(
        &self,
        endpoint: &url::Url,
        handoff: RemotePowerAuthorizationHandoff,
    ) -> Result<serde_json::Value> {
        let url = Self::remote_power_handoff_url(endpoint)?;
        let mut response = self
            .client
            .post(url)
            .json(&handoff)
            .send()
            .await
            .context("send signed remote power handoff")?;
        let status = response.status();
        if !status.is_success() {
            bail!(
                "signed remote power handoff failed with HTTP {}",
                status.as_u16()
            )
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_TRANSPORT_RESPONSE_BYTES as u64)
        {
            bail!("signed remote power response exceeds the control-plane size limit")
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .context("read remote power response")?
        {
            let new_len = body
                .len()
                .checked_add(chunk.len())
                .context("remote power response length overflow")?;
            if new_len > MAX_TRANSPORT_RESPONSE_BYTES {
                bail!("signed remote power response exceeds the control-plane size limit")
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).context("decode signed remote power response")
    }
}
