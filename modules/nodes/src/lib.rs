use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use homekhelper_core::{AclRule, PolicyEngine};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const CONFIG_NAMESPACE: &str = "nodes.config";
const PEERS_NAMESPACE: &str = "nodes.peers";
const ENDPOINTS_NAMESPACE: &str = "nodes.endpoints";
const POLICY_SYNC_NAMESPACE: &str = "nodes.policy-sync";
const POLICY_SYNC_RULES_NAMESPACE: &str = "nodes.policy-sync.rules";
const IDENTITY_SECRET_NAMESPACE: &str = "nodes.core";
const IDENTITY_SECRET_KEY: &str = "identity-ed25519";
const TRANSPORT_SECRET_NAMESPACE: &str = "nodes.transport";
const TRANSPORT_CONFIG_NAMESPACE: &str = "nodes.transport.config";
pub const CONFIG_KEY: &str = "current";
pub const ENDPOINT_ADVERTISEMENT_VERSION: u32 = 1;
pub const ENROLLMENT_REQUEST_VERSION: u32 = 1;
pub const POLICY_SNAPSHOT_VERSION: u32 = 1;
const MAX_ENDPOINT_LIFETIME_SECONDS: u64 = 300;
const MAX_ENROLLMENT_LIFETIME_SECONDS: u64 = 600;
const MAX_POLICY_SNAPSHOT_LIFETIME_SECONDS: u64 = 300;
const MAX_POLICY_SNAPSHOT_RULES: usize = 4_096;
/// A node message is a short signed control-plane document, never a bulk-transfer channel.
/// Bound replies even when a peer sends a chunked response without a Content-Length header.
const MAX_TRANSPORT_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeMode {
    Mesh,
    MasterSlave,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodeConfiguration {
    pub mode: NodeMode,
    pub local_node_id: String,
    /// In master/slave mode this identifies the policy authority. In mesh mode it is forbidden.
    pub master_node_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodePeer {
    pub node_id: String,
    /// Hex-encoded Ed25519 public identity key. Private enrollment material intentionally never
    /// belongs in this SQLite-backed configuration model.
    pub identity_public_key: String,
    pub revoked: bool,
}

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
}

/// HTTPS implementation used by the daemon. Redirects are forbidden so a node credential cannot
/// be forwarded to a different origin. The endpoint must be an explicit HTTPS origin.
pub struct HttpsNodeTransport {
    client: reqwest::Client,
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

    fn operation_url(endpoint: &url::Url, operation: &str) -> Result<url::Url> {
        // NodeTransport is public so callers other than NodesPlugin can use it. Revalidate at
        // this boundary rather than relying on persisted configuration validation alone.
        validate_transport_endpoint(endpoint.as_str())?;
        validate_transport_operation(operation)?;
        endpoint
            .join(&format!("api/v1/plugins/nodes.core/operations/{operation}"))
            .context("construct nodes peer API URL")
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
}

/// A self-signed enrollment request. It can be transported over any authenticated channel
/// (Tailnet, WireGuard, a USB transfer, or a future nodes transport), but is not itself a grant.
/// An administrator on the receiving node must accept it through the centrally authorized
/// `accept_enrollment` operation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodeEnrollmentRequest {
    pub version: u32,
    pub node_id: String,
    pub identity_public_key: String,
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
    /// A 32-byte random nonce encoded as lowercase hexadecimal, preventing accidental request
    /// reuse from being confused with a fresh enrollment ceremony.
    pub nonce: String,
    pub signature: String,
}

/// A complete, signed policy snapshot issued by the configured primary node. Secondary nodes
/// import it under an isolated namespace; local break-glass rules are never deleted.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodePolicySnapshot {
    pub version: u32,
    pub authority_node_id: String,
    pub sequence: u64,
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
    pub rules: Vec<AclRule>,
    pub signature: String,
}

/// Read the core-owned mode configuration for a provider without duplicating its storage schema.
/// Providers may act only when this returns their expected mode.
pub fn configured_mode(state: &StateStore) -> Result<Option<NodeConfiguration>> {
    state
        .get(CONFIG_NAMESPACE, CONFIG_KEY)?
        .map(|value| serde_json::from_str(&value).map_err(Into::into))
        .transpose()
}

/// A signed, short-lived hint for routing a client to a healthy node. It is never a grant of
/// resource access: the receiving endpoint must authorize the request independently.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NodeEndpointAdvertisement {
    pub version: u32,
    pub node_id: String,
    pub resource: String,
    pub endpoint: String,
    pub latency_millis: u32,
    pub expires_at_unix_seconds: u64,
    /// Hex-encoded Ed25519 signature over the canonical wire fields below.
    pub signature: String,
}

#[derive(Default)]
pub struct NodesPlugin {
    state: RwLock<Option<StateStore>>,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
}

impl NodesPlugin {
    /// Enable signing operations using a daemon-owned SecretStore. Nodes without this optional
    /// dependency can still verify/accept externally generated requests, but cannot generate
    /// identity-bound enrollment requests or primary policy snapshots themselves.
    pub fn with_secret_store(secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            state: RwLock::new(None),
            secrets: Some(secrets),
            transport: None,
        }
    }

    /// Enable explicit, HTTPS-only peer delivery. It is separate from identity/enrollment so a
    /// deployment can use Tailnet, WireGuard, USB, or no automatic transport at all.
    pub fn with_secret_store_and_transport(
        secrets: Arc<dyn SecretStore>,
        transport: Arc<dyn NodeTransport>,
    ) -> Self {
        Self {
            state: RwLock::new(None),
            secrets: Some(secrets),
            transport: Some(transport),
        }
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("node state lock is poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("nodes plugin is not initialized"))
    }

    fn configuration(&self) -> Result<Option<NodeConfiguration>> {
        configured_mode(&self.store()?)
    }

    fn peers(&self) -> Result<Vec<NodePeer>> {
        let mut peers: Vec<NodePeer> = self
            .store()?
            .list(PEERS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        peers.sort_by(|left, right| left.node_id.cmp(&right.node_id));
        Ok(peers)
    }

    fn validate_configuration(configuration: &NodeConfiguration) -> Result<()> {
        validate_node_id(&configuration.local_node_id)?;
        match (&configuration.mode, &configuration.master_node_id) {
            (NodeMode::Mesh, None) => Ok(()),
            (NodeMode::Mesh, Some(_)) => bail!("mesh mode cannot declare a master node"),
            (NodeMode::MasterSlave, Some(master)) => validate_node_id(master),
            (NodeMode::MasterSlave, None) => bail!("master/slave mode requires a master node"),
        }
    }

    fn validate_peer(&self, peer: &NodePeer) -> Result<()> {
        validate_node_id(&peer.node_id)?;
        validate_public_key(&peer.identity_public_key)?;
        if self
            .configuration()?
            .is_some_and(|configuration| configuration.local_node_id == peer.node_id)
        {
            bail!("local node cannot be added as a peer")
        }
        Ok(())
    }

    fn peer(&self, node_id: &str) -> Result<NodePeer> {
        validate_node_id(node_id)?;
        self.store()?
            .get(PEERS_NAMESPACE, node_id)?
            .context("node peer does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    fn transport_configuration(&self, node_id: &str) -> Result<NodeTransportConfiguration> {
        validate_node_id(node_id)?;
        self.store()?
            .get(TRANSPORT_CONFIG_NAMESPACE, node_id)?
            .context("node transport is not configured")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    /// Return transport metadata suitable for the UI and audit log.  The bearer credential is
    /// deliberately reduced to a readiness bit: SecretStore keys and values are never returned
    /// through a plugin operation.
    fn transport_status(&self) -> Result<Vec<serde_json::Value>> {
        let mut entries = Vec::new();
        for peer in self.peers()? {
            let configured = self
                .store()?
                .get(TRANSPORT_CONFIG_NAMESPACE, &peer.node_id)?
                .map(|value| serde_json::from_str::<NodeTransportConfiguration>(&value))
                .transpose()?;
            entries.push(match configured {
                Some(configuration) => serde_json::json!({
                    "node_id": peer.node_id,
                    "revoked": peer.revoked,
                    "configured": true,
                    "endpoint": configuration.endpoint,
                }),
                None => serde_json::json!({
                    "node_id": peer.node_id,
                    "revoked": peer.revoked,
                    "configured": false,
                }),
            });
        }
        Ok(entries)
    }

    fn validate_transport_configuration(
        &self,
        configuration: &NodeTransportConfiguration,
    ) -> Result<()> {
        validate_node_id(&configuration.node_id)?;
        let peer = self.peer(&configuration.node_id)?;
        if peer.revoked {
            bail!("a revoked node cannot have an active transport")
        }
        validate_transport_endpoint(&configuration.endpoint)?;
        validate_secret_key_reference(&configuration.credential_secret_key)?;
        Ok(())
    }

    async fn send_to_peer(
        &self,
        node_id: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        validate_transport_operation(operation)?;
        let peer = self.peer(node_id)?;
        if peer.revoked {
            bail!("refusing to contact a revoked node")
        }
        let configuration = self.transport_configuration(node_id)?;
        self.validate_transport_configuration(&configuration)?;
        let endpoint = url::Url::parse(&configuration.endpoint)?;
        let secrets = self
            .secrets
            .as_ref()
            .context("nodes transport requires a configured SecretStore")?;
        let token = secrets
            .get(
                TRANSPORT_SECRET_NAMESPACE,
                &configuration.credential_secret_key,
            )
            .await?
            .context("node transport credential does not exist")?;
        let token =
            std::str::from_utf8(&token).context("node transport credential is not UTF-8")?;
        if token.is_empty() {
            bail!("node transport credential is empty")
        }
        let transport = self
            .transport
            .as_ref()
            .context("no nodes transport provider is deployed")?;
        transport.invoke(&endpoint, token, operation, input).await
    }

    fn endpoint_advertisements(&self, node_id: &str) -> Result<Vec<NodeEndpointAdvertisement>> {
        self.store()?
            .get(ENDPOINTS_NAMESPACE, node_id)?
            .map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
            .map(|entries| entries.unwrap_or_default())
    }

    fn upsert_endpoint_advertisement(
        &self,
        advertisement: NodeEndpointAdvertisement,
    ) -> Result<()> {
        let mut entries = self.endpoint_advertisements(&advertisement.node_id)?;
        entries.retain(|entry| entry.resource != advertisement.resource);
        entries.push(advertisement.clone());
        entries.sort_by(|left, right| left.resource.cmp(&right.resource));
        self.store()?.put(
            ENDPOINTS_NAMESPACE,
            &advertisement.node_id,
            &serde_json::to_string(&entries)?,
        )
    }

    fn select_endpoint(
        &self,
        resource: &str,
        now: u64,
    ) -> Result<Option<NodeEndpointAdvertisement>> {
        validate_resource(resource)?;
        let mut candidates = Vec::new();
        for peer in self.peers()? {
            if peer.revoked {
                continue;
            }
            candidates.extend(
                self.endpoint_advertisements(&peer.node_id)?
                    .into_iter()
                    .filter(|advertisement| {
                        advertisement.resource == resource
                            && advertisement.expires_at_unix_seconds > now
                    }),
            );
        }
        candidates.sort_by(|left, right| {
            left.latency_millis
                .cmp(&right.latency_millis)
                .then(left.node_id.cmp(&right.node_id))
        });
        Ok(candidates.into_iter().next())
    }

    /// Remove one stale hint after the consumer observes a connection failure. This is a
    /// failover signal, not an authorization decision: the next selected endpoint still has to
    /// authorize every request independently.
    fn report_endpoint_failure(&self, node_id: &str, resource: &str) -> Result<bool> {
        validate_node_id(node_id)?;
        validate_resource(resource)?;
        let mut entries = self.endpoint_advertisements(node_id)?;
        let before = entries.len();
        entries.retain(|entry| entry.resource != resource);
        if entries.len() == before {
            return Ok(false);
        }
        let store = self.store()?;
        if entries.is_empty() {
            store.delete(ENDPOINTS_NAMESPACE, node_id)?;
        } else {
            store.put(
                ENDPOINTS_NAMESPACE,
                node_id,
                &serde_json::to_string(&entries)?,
            )?;
        }
        Ok(true)
    }

    fn validate_enrollment_target(&self, request: &NodeEnrollmentRequest) -> Result<()> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before accepting enrollment")?;
        if configuration.local_node_id == request.node_id {
            bail!("local node cannot enroll itself")
        }
        if configuration.mode == NodeMode::MasterSlave
            && configuration.master_node_id.as_deref() != Some(&configuration.local_node_id)
            && configuration.master_node_id.as_deref() != Some(&request.node_id)
        {
            bail!("a secondary may only enroll its configured primary node")
        }
        Ok(())
    }

    fn apply_policy_snapshot(&self, snapshot: NodePolicySnapshot, now: u64) -> Result<()> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before synchronizing policy")?;
        if configuration.mode != NodeMode::MasterSlave {
            bail!("policy snapshots are only valid in primary-secondary mode")
        }
        if configuration.master_node_id.as_deref() == Some(&configuration.local_node_id) {
            bail!("the primary node must not import a remote policy snapshot")
        }
        if configuration.master_node_id.as_deref() != Some(&snapshot.authority_node_id) {
            bail!("policy snapshot authority is not the configured primary node")
        }
        let peer = self.peer(&snapshot.authority_node_id)?;
        validate_policy_snapshot(&snapshot, &peer, now)?;

        let previous_sequence = self
            .store()?
            .get(POLICY_SYNC_NAMESPACE, &snapshot.authority_node_id)?
            .map(|value| value.parse::<u64>().map_err(anyhow::Error::from))
            .transpose()?
            .unwrap_or(0);
        if snapshot.sequence <= previous_sequence {
            bail!("policy snapshot sequence is not newer than the applied snapshot")
        }

        // Validate the complete replacement set off-line before changing the active policy.
        // A malformed rule must never leave a half-imported remote policy behind.
        let validator = PolicyEngine::new(StateStore::open(":memory:")?);
        let mut imported_rules = Vec::with_capacity(snapshot.rules.len());
        for rule in &snapshot.rules {
            // Validate the authority's original rule too. Its id is not used locally, but
            // accepting malformed source records would make the signed protocol ambiguous.
            validator.upsert_rule(rule)?;
            let mut imported = rule.clone();
            imported.id = replicated_rule_id(&snapshot.authority_node_id, &rule.id);
            validator.upsert_rule(&imported)?;
            imported_rules.push(imported);
        }

        let policy = PolicyEngine::new(self.store()?);
        let mut imported_ids = Vec::with_capacity(imported_rules.len());
        for rule in imported_rules {
            imported_ids.push(rule.id.clone());
            policy.upsert_rule(&rule)?;
        }

        let store = self.store()?;
        let previous_ids: Vec<String> = store
            .get(POLICY_SYNC_RULES_NAMESPACE, &snapshot.authority_node_id)?
            .map(|value| serde_json::from_str(&value).map_err(anyhow::Error::from))
            .transpose()?
            .unwrap_or_default();
        for id in previous_ids {
            if !imported_ids.contains(&id) {
                policy.remove_rule(&id)?;
            }
        }
        store.put(
            POLICY_SYNC_RULES_NAMESPACE,
            &snapshot.authority_node_id,
            &serde_json::to_string(&imported_ids)?,
        )?;
        store.put(
            POLICY_SYNC_NAMESPACE,
            &snapshot.authority_node_id,
            &snapshot.sequence.to_string(),
        )?;
        Ok(())
    }

    async fn identity_signing_key(&self) -> Result<ed25519_dalek::SigningKey> {
        let secrets = self
            .secrets
            .as_ref()
            .context("nodes signing requires a configured SecretStore")?;
        if let Some(bytes) = secrets
            .get(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY)
            .await?
        {
            let bytes: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("nodes identity secret has an invalid length"))?;
            return Ok(ed25519_dalek::SigningKey::from_bytes(&bytes));
        }
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|error| anyhow!("generate node identity: {error}"))?;
        secrets
            .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &bytes)
            .await?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
    }

    async fn create_enrollment_request(&self) -> Result<NodeEnrollmentRequest> {
        use ed25519_dalek::Signer;

        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before creating enrollment")?;
        let now = now_unix_seconds()?;
        let key = self.identity_signing_key().await?;
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow!("generate enrollment nonce: {error}"))?;
        let mut request = NodeEnrollmentRequest {
            version: ENROLLMENT_REQUEST_VERSION,
            node_id: configuration.local_node_id,
            identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_ENROLLMENT_LIFETIME_SECONDS,
            nonce: hex_encode(&nonce),
            signature: String::new(),
        };
        request.signature = hex_encode(
            &key.sign(&enrollment_request_signing_bytes(&request))
                .to_bytes(),
        );
        Ok(request)
    }

    async fn create_policy_snapshot(&self, sequence: u64) -> Result<NodePolicySnapshot> {
        use ed25519_dalek::Signer;

        if sequence == 0 {
            bail!("policy snapshot sequence must be greater than zero")
        }
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before exporting policy")?;
        if configuration.mode != NodeMode::MasterSlave
            || configuration.master_node_id.as_deref() != Some(&configuration.local_node_id)
        {
            bail!("only the configured primary node may export a policy snapshot")
        }
        let now = now_unix_seconds()?;
        let key = self.identity_signing_key().await?;
        let rules = PolicyEngine::new(self.store()?)
            .rules()?
            .into_iter()
            .filter(|rule| !rule.id.starts_with("node-policy."))
            .collect();
        let mut snapshot = NodePolicySnapshot {
            version: POLICY_SNAPSHOT_VERSION,
            authority_node_id: configuration.local_node_id,
            sequence,
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_POLICY_SNAPSHOT_LIFETIME_SECONDS,
            rules,
            signature: String::new(),
        };
        snapshot.signature = hex_encode(
            &key.sign(&policy_snapshot_signing_bytes(&snapshot)?)
                .to_bytes(),
        );
        Ok(snapshot)
    }

    async fn publish_endpoint_to_peer(
        &self,
        node_id: &str,
        resource: String,
        endpoint: String,
        latency_millis: u32,
    ) -> Result<serde_json::Value> {
        use ed25519_dalek::Signer;

        validate_node_id(node_id)?;
        validate_resource(&resource)?;
        let parsed = url::Url::parse(&endpoint).context("node endpoint URL is invalid")?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            bail!("node endpoint must be an absolute HTTPS URL without credentials")
        }
        let now = now_unix_seconds()?;
        let key = self.identity_signing_key().await?;
        let mut advertisement = NodeEndpointAdvertisement {
            version: ENDPOINT_ADVERTISEMENT_VERSION,
            node_id: self
                .configuration()?
                .context("nodes.core must be configured before publishing an endpoint")?
                .local_node_id,
            resource,
            endpoint,
            latency_millis,
            expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
            signature: String::new(),
        };
        advertisement.signature = hex_encode(
            &key.sign(&advertisement_signing_bytes(&advertisement))
                .to_bytes(),
        );
        self.send_to_peer(
            node_id,
            "publish_endpoint",
            serde_json::to_value(advertisement)?,
        )
        .await
    }

    /// Publish this node's endpoint hint to every non-revoked mesh peer with an explicitly
    /// configured transport.  This is deliberately on-demand rather than a background gossip
    /// loop: an administrator or a future scheduler decides when discovery information should
    /// be refreshed.  Delivery is not transactional across remote nodes, so the result always
    /// reports every peer that was attempted instead of pretending a partial broadcast succeeded.
    async fn publish_endpoint_to_mesh(
        &self,
        resource: String,
        endpoint: String,
        latency_millis: u32,
    ) -> Result<serde_json::Value> {
        use ed25519_dalek::Signer;

        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before publishing an endpoint")?;
        if configuration.mode != NodeMode::Mesh {
            bail!("mesh endpoint discovery requires mesh mode")
        }
        validate_resource(&resource)?;
        let parsed = url::Url::parse(&endpoint).context("node endpoint URL is invalid")?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            bail!("node endpoint must be an absolute HTTPS URL without credentials")
        }

        let key = self.identity_signing_key().await?;
        let mut advertisement = NodeEndpointAdvertisement {
            version: ENDPOINT_ADVERTISEMENT_VERSION,
            node_id: configuration.local_node_id,
            resource,
            endpoint,
            latency_millis,
            expires_at_unix_seconds: now_unix_seconds()? + MAX_ENDPOINT_LIFETIME_SECONDS,
            signature: String::new(),
        };
        advertisement.signature = hex_encode(
            &key.sign(&advertisement_signing_bytes(&advertisement))
                .to_bytes(),
        );

        let mut deliveries = Vec::new();
        for peer in self.peers()? {
            if peer.revoked {
                continue;
            }
            let delivered = self
                .send_to_peer(
                    &peer.node_id,
                    "publish_endpoint",
                    serde_json::to_value(&advertisement)?,
                )
                .await
                .is_ok();
            deliveries.push(serde_json::json!({
                "node_id": peer.node_id,
                "delivered": delivered,
            }));
        }
        let complete =
            !deliveries.is_empty() && deliveries.iter().all(|entry| entry["delivered"] == true);
        Ok(serde_json::json!({
            "resource": advertisement.resource,
            "node_id": advertisement.node_id,
            "deliveries": deliveries,
            "complete": complete,
        }))
    }
}

fn validate_node_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("node identifier is not portable")
    }
    Ok(())
}

fn validate_public_key(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("node identity key must be a 32-byte hexadecimal public key")
    }
    Ok(())
}

fn validate_secret_key_reference(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("node transport credential key is invalid")
    }
    Ok(())
}

fn validate_transport_endpoint(value: &str) -> Result<()> {
    let endpoint =
        url::Url::parse(value).map_err(|_| anyhow!("node transport endpoint is invalid"))?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.path() != "/"
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        bail!(
            "node transport endpoint must be an absolute HTTPS origin without a path, credentials, query, or fragment"
        )
    }
    Ok(())
}

fn validate_transport_operation(operation: &str) -> Result<()> {
    match operation {
        "accept_enrollment" | "apply_policy_snapshot" | "publish_endpoint" => Ok(()),
        _ => bail!("nodes transport operation is not allowed"),
    }
}

fn validate_resource(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-' | b'/')
        })
    {
        bail!("node endpoint resource is invalid")
    }
    Ok(())
}

fn advertisement_signing_bytes(advertisement: &NodeEndpointAdvertisement) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        advertisement.version,
        advertisement.node_id,
        advertisement.resource,
        advertisement.endpoint,
        advertisement.latency_millis,
        advertisement.expires_at_unix_seconds,
    )
    .into_bytes()
}

/// Canonical bytes used by a joining node to sign its enrollment request. This is public so
/// optional transports can construct the request without importing a private Rust API.
pub fn enrollment_request_signing_bytes(request: &NodeEnrollmentRequest) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        request.version,
        request.node_id,
        request.identity_public_key,
        request.issued_at_unix_seconds,
        request.expires_at_unix_seconds,
        request.nonce,
    )
    .into_bytes()
}

/// Canonical bytes used by the configured primary to sign a policy snapshot. Rules are encoded
/// as JSON after sorting by their original id, making the signature independent of input order.
pub fn policy_snapshot_signing_bytes(snapshot: &NodePolicySnapshot) -> Result<Vec<u8>> {
    let mut rules = snapshot.rules.clone();
    rules.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        snapshot.version,
        snapshot.authority_node_id,
        snapshot.sequence,
        snapshot.issued_at_unix_seconds,
        snapshot.expires_at_unix_seconds,
        serde_json::to_string(&rules)?,
    )
    .into_bytes())
}

/// Verify a self-signed request before it is presented to an administrator for acceptance.
pub fn validate_enrollment_request(request: &NodeEnrollmentRequest, now: u64) -> Result<()> {
    if request.version != ENROLLMENT_REQUEST_VERSION {
        bail!("node enrollment request has an incompatible version")
    }
    validate_node_id(&request.node_id)?;
    validate_public_key(&request.identity_public_key)?;
    if request.nonce.len() != 64 || !request.nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("node enrollment nonce must be a 32-byte hexadecimal value")
    }
    if request.expires_at_unix_seconds <= now
        || request.expires_at_unix_seconds <= request.issued_at_unix_seconds
        || request.expires_at_unix_seconds > now + MAX_ENROLLMENT_LIFETIME_SECONDS
    {
        bail!("node enrollment request expiry is invalid")
    }
    let key = decode_hex::<32>(&request.identity_public_key, "node enrollment public key")?;
    let signature = decode_hex::<64>(&request.signature, "node enrollment signature")?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| anyhow!("node enrollment public key is invalid"))?
        .verify(
            &enrollment_request_signing_bytes(request),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("node enrollment signature does not match identity"))
}

fn validate_policy_snapshot(
    snapshot: &NodePolicySnapshot,
    peer: &NodePeer,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked nodes cannot synchronize policy")
    }
    if snapshot.version != POLICY_SNAPSHOT_VERSION || snapshot.authority_node_id != peer.node_id {
        bail!("policy snapshot has an incompatible authority or version")
    }
    if snapshot.sequence == 0 || snapshot.rules.len() > MAX_POLICY_SNAPSHOT_RULES {
        bail!("policy snapshot has an invalid sequence or rule count")
    }
    if snapshot.expires_at_unix_seconds <= now
        || snapshot.expires_at_unix_seconds <= snapshot.issued_at_unix_seconds
        || snapshot.expires_at_unix_seconds > now + MAX_POLICY_SNAPSHOT_LIFETIME_SECONDS
    {
        bail!("policy snapshot expiry is invalid")
    }
    let mut ids = std::collections::BTreeSet::new();
    for rule in &snapshot.rules {
        if !ids.insert(&rule.id) {
            bail!("policy snapshot contains duplicate rule ids")
        }
    }
    let key = decode_hex::<32>(&peer.identity_public_key, "policy authority public key")?;
    let signature = decode_hex::<64>(&snapshot.signature, "policy snapshot signature")?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| anyhow!("policy authority public key is invalid"))?
        .verify(
            &policy_snapshot_signing_bytes(snapshot)?,
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("policy snapshot signature does not match authority"))
}

fn replicated_rule_id(authority_node_id: &str, source_rule_id: &str) -> String {
    let digest = Sha256::digest(format!("{authority_node_id}\n{source_rule_id}").as_bytes());
    let suffix: String = digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("node-policy.{suffix}")
}

fn now_unix_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock is before Unix epoch"))?
        .as_secs())
}

fn validate_advertisement(
    advertisement: &NodeEndpointAdvertisement,
    peer: &NodePeer,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot advertise endpoints")
    }
    if advertisement.version != ENDPOINT_ADVERTISEMENT_VERSION
        || advertisement.node_id != peer.node_id
    {
        bail!("node endpoint advertisement has an incompatible identity or version")
    }
    validate_resource(&advertisement.resource)?;
    let endpoint = url::Url::parse(&advertisement.endpoint)
        .map_err(|_| anyhow!("node endpoint URL is invalid"))?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        bail!("node endpoint must be an absolute HTTPS URL without credentials")
    }
    if advertisement.expires_at_unix_seconds <= now
        || advertisement.expires_at_unix_seconds > now + MAX_ENDPOINT_LIFETIME_SECONDS
    {
        bail!("node endpoint advertisement expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&advertisement.signature, "node endpoint signature")?;
    verifying_key
        .verify(
            &advertisement_signing_bytes(advertisement),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("node endpoint signature does not match peer identity"))
}

fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        bail!("{label} is invalid")
    }
    let mut output = [0_u8; N];
    for (index, byte) in output.iter_mut().enumerate() {
        let pair = &value[index * 2..index * 2 + 2];
        *byte = u8::from_str_radix(pair, 16).map_err(|_| anyhow!("{label} is invalid"))?;
    }
    Ok(output)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[async_trait]
impl Plugin for NodesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.core".into(),
            name: "Nodes".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("node state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/nodes".into(),
            title: "Nodes".into(),
            icon: "network".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "status".into(),
                title: "Read node configuration".into(),
                description: "List configured node membership and revocation state without network activity."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "configure".into(),
                title: "Configure node mode".into(),
                description: "Configure mesh or master/slave policy authority; this does not create a tunnel."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"mode":"mesh","local_node_id":"home-a","master_node_id":null}),
            },
            PluginOperation {
                id: "upsert_peer".into(),
                title: "Add or update node peer".into(),
                description: "Persist a peer's public identity and membership state; no peer is contacted."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","identity_public_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revoked":false}),
            },
            PluginOperation {
                id: "accept_enrollment".into(),
                title: "Accept node enrollment".into(),
                description: "Verify and accept a self-signed peer enrollment request. This is a local, authorized approval; transports only carry the request.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"version":1,"node_id":"home-b","identity_public_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000300,"nonce":"<64 hex characters>","signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "create_enrollment_request".into(),
                title: "Create enrollment request".into(),
                description: "Create a short-lived self-signed request using the daemon SecretStore. Send it through a separately authenticated transport for administrator approval on the peer.".into(),
                kind: OperationKind::Command,
                capability: "nodes.enroll".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "revoke_peer".into(),
                title: "Revoke node peer".into(),
                description: "Mark a peer revoked. Future transport plugins must fail closed for revoked peers."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "remove_peer".into(),
                title: "Remove node peer".into(),
                description: "Remove an enrolled peer record without changing any tunnel provider."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "publish_endpoint".into(),
                title: "Publish signed node endpoint".into(),
                description: "Accept a peer-signed, short-lived HTTPS endpoint hint; it never grants resource access."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"version":1,"node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin","latency_millis":12,"expires_at_unix_seconds":1900000000,"signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "select_endpoint".into(),
                title: "Select nearest valid endpoint".into(),
                description: "Return the lowest-latency non-revoked, non-expired signed endpoint hint. Authorization remains at the selected endpoint."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.endpoints.view".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "report_endpoint_failure".into(),
                title: "Report unreachable node endpoint".into(),
                description: "Withdraw one peer endpoint hint after an observed connection failure so selection can fail over to another valid peer. It does not revoke the peer or change ACLs.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "apply_policy_snapshot".into(),
                title: "Apply primary policy snapshot".into(),
                description: "Verify and import a monotonic, signed policy snapshot from the configured primary. Local break-glass ACL rules remain untouched.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({"version":1,"authority_node_id":"home-primary","sequence":1,"issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000300,"rules":[],"signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "configure_transport".into(),
                title: "Configure node HTTPS transport".into(),
                description: "Store an explicit HTTPS peer origin and an opaque SecretStore credential reference. This never contacts the peer or stores the credential value in SQLite.".into(),
                kind: OperationKind::Command,
                capability: "nodes.transport.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","endpoint":"https://home-b.tailnet.example/","credential_secret_key":"home-b-api-token"}),
            },
            PluginOperation {
                id: "send_enrollment".into(),
                title: "Send signed enrollment request".into(),
                description: "Deliver this node's self-signed enrollment request to an explicitly configured peer over HTTPS. The receiving peer's normal API authorization still decides acceptance.".into(),
                kind: OperationKind::Command,
                capability: "nodes.enroll".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "sync_policy_to_peer".into(),
                title: "Synchronize primary policy".into(),
                description: "Create a signed policy snapshot and deliver it to a configured secondary. Only the configured primary may use this operation.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({"node_id":"home-secondary","sequence":1}),
            },
            PluginOperation {
                id: "publish_endpoint_to_peer".into(),
                title: "Publish endpoint to peer".into(),
                description: "Sign and deliver a short-lived HTTPS endpoint hint to one configured peer. Endpoint selection never bypasses authorization.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-a.tailnet.example/jellyfin","latency_millis":10}),
            },
            PluginOperation {
                id: "publish_endpoint_to_mesh".into(),
                title: "Broadcast endpoint to mesh peers".into(),
                description: "Sign and send this node's endpoint hint to every active peer with an explicit transport. Delivery is reported per peer and never bypasses authorization.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","endpoint":"https://home-a.tailnet.example/jellyfin","latency_millis":10}),
            },
            PluginOperation {
                id: "create_policy_snapshot".into(),
                title: "Create primary policy snapshot".into(),
                description: "Export the current primary ACL set as a signed, short-lived snapshot. Only the configured primary can perform this operation.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({"sequence":1}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "status" | "configure" | "create_enrollment_request" => Ok("plugin:nodes.core".into()),
            "upsert_peer"
            | "revoke_peer"
            | "remove_peer"
            | "accept_enrollment"
            | "configure_transport"
            | "send_enrollment"
            | "sync_policy_to_peer"
            | "publish_endpoint_to_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                Ok(format!("node:{id}"))
            }
            "publish_endpoint" | "report_endpoint_failure" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                Ok(format!("node:{id}"))
            }
            "publish_endpoint_to_mesh" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_resource(resource)?;
                Ok(format!("node-endpoint:{resource}"))
            }
            "select_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_resource(resource)?;
                Ok(format!("node-endpoint:{resource}"))
            }
            "apply_policy_snapshot" => {
                let authority = input
                    .get("authority_node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("authority_node_id is required"))?;
                validate_node_id(authority)?;
                Ok(format!("node-policy:{authority}"))
            }
            "create_policy_snapshot" => Ok("node-policy:primary".into()),
            _ => bail!("unknown nodes operation"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "status" => Ok(serde_json::json!({
                "configuration": self.configuration()?,
                "peers": self.peers()?,
                "transports": self.transport_status()?,
            })),
            "configure" => {
                let configuration: NodeConfiguration = serde_json::from_value(input)?;
                Self::validate_configuration(&configuration)?;
                self.store()?.put(
                    CONFIG_NAMESPACE,
                    CONFIG_KEY,
                    &serde_json::to_string(&configuration)?,
                )?;
                Ok(serde_json::to_value(configuration)?)
            }
            "upsert_peer" => {
                let mut peer: NodePeer = serde_json::from_value(input)?;
                self.validate_peer(&peer)?;
                peer.identity_public_key.make_ascii_lowercase();
                self.store()?.put(
                    PEERS_NAMESPACE,
                    &peer.node_id,
                    &serde_json::to_string(&peer)?,
                )?;
                Ok(serde_json::to_value(peer)?)
            }
            "accept_enrollment" => {
                let request: NodeEnrollmentRequest = serde_json::from_value(input)?;
                validate_enrollment_request(&request, now_unix_seconds()?)?;
                self.validate_enrollment_target(&request)?;
                let peer = NodePeer {
                    node_id: request.node_id,
                    identity_public_key: request.identity_public_key.to_ascii_lowercase(),
                    revoked: false,
                };
                self.store()?.put(
                    PEERS_NAMESPACE,
                    &peer.node_id,
                    &serde_json::to_string(&peer)?,
                )?;
                Ok(serde_json::to_value(peer)?)
            }
            "create_enrollment_request" => {
                if input != serde_json::json!({}) {
                    bail!("create_enrollment_request does not accept input")
                }
                Ok(serde_json::to_value(
                    self.create_enrollment_request().await?,
                )?)
            }
            "revoke_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                let mut peer: NodePeer = self
                    .store()?
                    .get(PEERS_NAMESPACE, id)?
                    .ok_or_else(|| anyhow!("node peer does not exist"))
                    .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
                peer.revoked = true;
                self.store()?
                    .put(PEERS_NAMESPACE, id, &serde_json::to_string(&peer)?)?;
                Ok(serde_json::to_value(peer)?)
            }
            "remove_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                self.store()?.delete(PEERS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "publish_endpoint" => {
                let advertisement: NodeEndpointAdvertisement = serde_json::from_value(input)?;
                let peer = self.peer(&advertisement.node_id)?;
                validate_advertisement(&advertisement, &peer, now_unix_seconds()?)?;
                self.upsert_endpoint_advertisement(advertisement.clone())?;
                Ok(serde_json::to_value(advertisement)?)
            }
            "select_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                Ok(serde_json::to_value(
                    self.select_endpoint(resource, now_unix_seconds()?)?,
                )?)
            }
            "report_endpoint_failure" => {
                let node_id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("node_id is required")?;
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 2) {
                    bail!("report_endpoint_failure accepts node_id and resource")
                }
                Ok(serde_json::json!({
                    "node_id": node_id,
                    "resource": resource,
                    "withdrawn": self.report_endpoint_failure(node_id, resource)?,
                }))
            }
            "apply_policy_snapshot" => {
                let snapshot: NodePolicySnapshot = serde_json::from_value(input)?;
                self.apply_policy_snapshot(snapshot.clone(), now_unix_seconds()?)?;
                Ok(serde_json::json!({
                    "authority_node_id": snapshot.authority_node_id,
                    "sequence": snapshot.sequence,
                    "applied_rules": snapshot.rules.len(),
                }))
            }
            "create_policy_snapshot" => {
                let sequence = input
                    .get("sequence")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| anyhow!("sequence is required"))?;
                Ok(serde_json::to_value(
                    self.create_policy_snapshot(sequence).await?,
                )?)
            }
            "configure_transport" => {
                let configuration: NodeTransportConfiguration = serde_json::from_value(input)?;
                self.validate_transport_configuration(&configuration)?;
                self.store()?.put(
                    TRANSPORT_CONFIG_NAMESPACE,
                    &configuration.node_id,
                    &serde_json::to_string(&configuration)?,
                )?;
                Ok(serde_json::json!({
                    "node_id": configuration.node_id,
                    "endpoint": configuration.endpoint,
                    "credential_configured": true,
                }))
            }
            "send_enrollment" => {
                let node_id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("node_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("send_enrollment accepts only node_id")
                }
                let request = self.create_enrollment_request().await?;
                self.send_to_peer(node_id, "accept_enrollment", serde_json::to_value(request)?)
                    .await
            }
            "sync_policy_to_peer" => {
                let node_id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("node_id is required")?;
                let sequence = input
                    .get("sequence")
                    .and_then(serde_json::Value::as_u64)
                    .context("sequence is required")?;
                if input.as_object().is_none_or(|object| object.len() != 2) {
                    bail!("sync_policy_to_peer accepts node_id and sequence")
                }
                let snapshot = self.create_policy_snapshot(sequence).await?;
                self.send_to_peer(
                    node_id,
                    "apply_policy_snapshot",
                    serde_json::to_value(snapshot)?,
                )
                .await
            }
            "publish_endpoint_to_peer" => {
                #[derive(Deserialize)]
                struct Input {
                    node_id: String,
                    resource: String,
                    endpoint: String,
                    latency_millis: u32,
                }
                let request: Input = serde_json::from_value(input)?;
                self.publish_endpoint_to_peer(
                    &request.node_id,
                    request.resource,
                    request.endpoint,
                    request.latency_millis,
                )
                .await
            }
            "publish_endpoint_to_mesh" => {
                #[derive(Deserialize)]
                struct Input {
                    resource: String,
                    endpoint: String,
                    latency_millis: u32,
                }
                let request: Input = serde_json::from_value(input)?;
                self.publish_endpoint_to_mesh(
                    request.resource,
                    request.endpoint,
                    request.latency_millis,
                )
                .await
            }
            _ => bail!("unknown nodes operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use homekhelper_core::{AclEffect, AclSubject};
    use homekhelper_events::EventBus;
    use homekhelper_secrets::SecretBackendKind;
    use std::{collections::BTreeMap, sync::Mutex};

    #[derive(Default)]
    struct TestSecrets(Mutex<BTreeMap<(String, String), Vec<u8>>>);

    #[derive(Default)]
    struct RecordedTransport(Mutex<Vec<(String, String, String, serde_json::Value)>>);

    /// A deliberately small in-process transport used to prove the complete node protocol
    /// without opening a listener in unit tests.  It preserves the same outbound-only shape as
    /// HTTPS transport: callers select an explicit origin, provide a bearer credential, and can
    /// invoke only the allow-listed node operations.
    #[derive(Default)]
    struct RoutedTransport {
        targets: Mutex<BTreeMap<String, Arc<NodesPlugin>>>,
        credentials: Mutex<BTreeMap<String, String>>,
    }

    impl RoutedTransport {
        fn add_target(&self, endpoint: &str, credential: &str, target: Arc<NodesPlugin>) {
            self.targets.lock().unwrap().insert(endpoint.into(), target);
            self.credentials
                .lock()
                .unwrap()
                .insert(endpoint.into(), credential.into());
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
            let target = self
                .targets
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .context("in-process peer endpoint is not configured")?;
            target.invoke(operation, input).await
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

    fn advertisement(
        signing_key: &SigningKey,
        node_id: &str,
        resource: &str,
        endpoint: &str,
        latency_millis: u32,
        expires_at_unix_seconds: u64,
    ) -> NodeEndpointAdvertisement {
        let mut advertisement = NodeEndpointAdvertisement {
            version: ENDPOINT_ADVERTISEMENT_VERSION,
            node_id: node_id.into(),
            resource: resource.into(),
            endpoint: endpoint.into(),
            latency_millis,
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

    fn enrollment_request(
        signing_key: &SigningKey,
        node_id: &str,
        now: u64,
    ) -> NodeEnrollmentRequest {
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
    fn operation_resources_are_individual_node_resources() {
        let plugin = NodesPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("revoke_peer", &serde_json::json!({"node_id":"home-b"}))
                .unwrap(),
            "node:home-b"
        );
        assert!(
            plugin
                .operation_resource("revoke_peer", &serde_json::json!({"node_id":"../unsafe"}))
                .is_err()
        );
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
        let mut unsafe_url = valid;
        unsafe_url.endpoint = "http://home-b.example.test".into();
        unsafe_url.signature = "00".repeat(64);
        assert!(validate_advertisement(&unsafe_url, &peer, now).is_err());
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
                serde_json::to_value(secondary_request).unwrap(),
            )
            .await
            .unwrap();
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
            .invoke("configure", serde_json::json!({"mode":"master_slave","local_node_id":"secondary","master_node_id":"primary"}))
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
        assert!(
            plugin
                .invoke(
                    "apply_policy_snapshot",
                    serde_json::to_value(snapshot).unwrap()
                )
                .await
                .is_err()
        );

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
        node_a
            .invoke(
                "report_endpoint_failure",
                serde_json::json!({"node_id":"mesh-b","resource":"app:dashboard"}),
            )
            .await
            .unwrap();
        // A's own endpoint is never stored as a local candidate, so after B is withdrawn C is
        // the remaining remote target.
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
    }

    #[tokio::test]
    async fn configured_transport_delivers_signed_enrollment_without_storing_credential() {
        let secrets = Arc::new(TestSecrets::default());
        let transport = Arc::new(RecordedTransport::default());
        let state = StateStore::open(":memory:").unwrap();
        let plugin =
            NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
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
        let plugin =
            NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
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
}
