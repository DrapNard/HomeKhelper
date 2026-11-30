use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
pub use homekhelper_core::PolicyAuthorityState;
use homekhelper_core::{AclRule, PolicyEngine};
use homekhelper_core::{
    NODE_AUTHORITY_STATE_KEY, NODE_AUTHORITY_STATE_NAMESPACE, PolicyEvaluationAuthorityContext,
    PolicyEvaluationAuthorityGuard, PolicyMutationAuthorityContext, PolicyMutationAuthorityGuard,
    PolicyReplicaAuthority,
};
use homekhelper_events::{Event, EventBus};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use rusqlite::{OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::{
    path::Path,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub mod consul_quorum;
mod handover;
#[cfg(target_os = "linux")]
mod libvirt_fencing;
use consul_quorum::{ConsulMembershipMember, ConsulMembershipRevision};
use handover::{Commit as GracefulHandoverCommit, Prepare as GracefulHandoverPrepare};
#[cfg(target_os = "linux")]
pub use libvirt_fencing::{LibvirtFenceGrantSource, LibvirtPrimaryFencingProvider};

pub const CONFIG_NAMESPACE: &str = "nodes.config";
const PEERS_NAMESPACE: &str = "nodes.peers";
const ENDPOINTS_NAMESPACE: &str = "nodes.endpoints";
const ENDPOINT_SEQUENCE_NAMESPACE: &str = "nodes.endpoint-sequences";
const ENDPOINT_OBSERVATIONS_NAMESPACE: &str = "nodes.endpoint-observations";
const ENDPOINT_PROBE_SEQUENCE_NAMESPACE: &str = "nodes.endpoint-probe-sequences";
const ENDPOINT_PROBE_SEQUENCE_KEY: &str = "global";
const ENDPOINT_AFFINITY_NAMESPACE: &str = "nodes.endpoint-affinity";
const ENDPOINT_DISCOVERY_CURSOR_NAMESPACE: &str = "nodes.endpoint-discovery";
const ENDPOINT_DISCOVERY_CURSOR_KEY: &str = "resource-cursor";
const ENDPOINT_CONFLICTS_NAMESPACE: &str = "nodes.endpoint-conflicts";
const ENDPOINT_QUARANTINE_CONTROL_NAMESPACE: &str = "nodes.endpoint-quarantine-control";
const POLICY_SYNC_NAMESPACE: &str = "nodes.policy-sync";
const POLICY_SNAPSHOT_STATE_NAMESPACE: &str = "nodes.policy-snapshot-state";
const POLICY_EXPORT_SEQUENCE_NAMESPACE: &str = "nodes.policy-export-sequences";
const POLICY_REPLICATION_ACK_NAMESPACE: &str = "nodes.policy-replication-ack";
const POLICY_REPLICATION_ACK_KEY: &str = "last-acked-revision";
const POLICY_REPLICATION_TOPOLOGY_KEY: &str = "last-acked-topology-sha256";
const POLICY_CHANGED_TOPIC: &str = "policy.changed";
const NODES_CHANGED_TOPIC: &str = "nodes.changed";
const APP_OPEN_HANDOFF_NONCES_NAMESPACE: &str = "nodes.app-open-handoff-nonces";
const APP_PROXY_TICKET_NONCES_NAMESPACE: &str = "nodes.app-proxy-ticket-nonces";
const REMOTE_POWER_HANDOFF_NONCES_NAMESPACE: &str = "nodes.remote-power-handoff-nonces";
const ENROLLMENT_REQUEST_NONCES_NAMESPACE: &str = "nodes.enrollment-request-nonces";
const IDENTITY_SECRET_NAMESPACE: &str = "nodes.core";
const IDENTITY_SECRET_KEY: &str = "identity-ed25519";
const PENDING_IDENTITY_SECRET_KEY: &str = "identity-ed25519-pending";
const CLUSTER_ANCHOR_NAMESPACE: &str = "nodes.cluster-anchor";
const CLUSTER_ANCHOR_KEY: &str = "current";
const PRIMARY_MEMBERSHIP_TRUST_NAMESPACE: &str = "nodes.primary-membership-trust";
const PRIMARY_MEMBERSHIP_TRUST_KEY: &str = "current";
const ACTIVATION_HIGH_WATER_NAMESPACE: &str = "nodes.activation-high-water";
const ACTIVATION_HIGH_WATER_KEY: &str = "current";
const MEMBERSHIP_REVISION_NAMESPACE: &str = "nodes.membership-revisions";
const MEMBERSHIP_REVISION_KEY: &str = "current";
const TRANSPORT_SECRET_NAMESPACE: &str = "nodes.transport";
const TRANSPORT_CONFIG_NAMESPACE: &str = "nodes.transport.config";
const REMOTE_USER_MAPPING_NAMESPACE: &str = "nodes.remote-user-mappings";
pub const CONFIG_KEY: &str = "current";
pub const ENDPOINT_ADVERTISEMENT_VERSION: u32 = 3;
pub const ENROLLMENT_REQUEST_VERSION: u32 = 1;
pub const POLICY_SNAPSHOT_VERSION: u32 = 2;
pub const APP_OPEN_HANDOFF_VERSION: u32 = 1;
pub const APP_PROXY_TICKET_VERSION: u32 = 2;
pub const REMOTE_POWER_HANDOFF_VERSION: u32 = 1;
pub const EMPTY_APP_PROXY_BODY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_ENDPOINT_LIFETIME_SECONDS: u64 = 300;
const ENDPOINT_DISCOVERY_REFRESH_MARGIN_SECONDS: u64 = 30;
const MAX_ENDPOINT_DISCOVERY_RETRY_SECONDS: u64 = 300;
const MAX_ENDPOINT_OBSERVATION_AGE_SECONDS: u64 = 30;
const MAX_FAILED_ENDPOINT_RETRY_SECONDS: u64 = 10;
const MAX_ENDPOINT_OBSERVATIONS: usize = 4_096;
const MAX_ENDPOINT_AFFINITIES: i64 = 4_096;
const MAX_ENDPOINT_CONFLICTS: i64 = 4_096;
const ENDPOINT_AFFINITY_LIFETIME_SECONDS: u64 = 900;
const DEFAULT_ENDPOINT_CAPACITY_WEIGHT: u16 = 1;
const MAX_ENDPOINT_CAPACITY_WEIGHT: u16 = 100;
const MAX_ENDPOINT_LATENCY_RATIO: u32 = 2;
const MAX_ENDPOINT_LATENCY_SKEW_MILLIS: u32 = 25;
const MAX_ENDPOINT_PROBES: usize = 64;
const MAX_ENDPOINT_SELECTION_EXCLUSIONS: usize = 16;
const MAX_CONCURRENT_ENDPOINT_PROBES: usize = 8;
const MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE: usize = 256;
const MAX_ENDPOINT_ADVERTISEMENTS_PER_DISCOVERY: usize = 4_096;
const MAX_AUTOMATIC_ENDPOINT_DISCOVERY_RESOURCES: usize = 8;
const MAX_PRIMARY_ACTIVATION_MEMBERS: usize = 1_024;
const ENDPOINT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ENROLLMENT_LIFETIME_SECONDS: u64 = 600;
const MAX_ACTIVE_ENROLLMENT_REQUESTS: i64 = 4_096;
const MAX_POLICY_SNAPSHOT_LIFETIME_SECONDS: u64 = 300;
const MAX_APP_OPEN_HANDOFF_LIFETIME_SECONDS: u64 = 30;
const MAX_ACTIVE_APP_OPEN_HANDOFFS: i64 = 4_096;
const MAX_APP_PROXY_TICKET_LIFETIME_SECONDS: u64 = 30;
const MAX_ACTIVE_APP_PROXY_TICKETS: i64 = 4_096;
const MAX_REMOTE_POWER_HANDOFF_LIFETIME_SECONDS: u64 = 30;
const MAX_ACTIVE_REMOTE_POWER_HANDOFFS: i64 = 4_096;
const MAX_APP_PROXY_TARGET_BYTES: usize = 4_096;
const MAX_POLICY_SNAPSHOT_RULES: usize = 4_096;
/// A node message is a short signed control-plane document, never a bulk-transfer channel.
/// Bound replies even when a peer sends a chunked response without a Content-Length header.
const MAX_TRANSPORT_RESPONSE_BYTES: usize = 1024 * 1024;
/// Error responses are diagnostics only. Read at most this amount and expose only a short JSON
/// `error` string, never arbitrary peer response bodies or headers.
const MAX_TRANSPORT_ERROR_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_TRANSPORT_ERROR_DETAIL_CHARS: usize = 256;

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

/// Locally administrator-provisioned trust anchor for the current Nodes cluster.
/// `membership_revision` and its digest are a durable local anti-rollback high-water mark. This
/// anchor is intentionally not enough to enable crash failover: a rollback of the entire SQLite
/// state or an unproved transport/fencing state still requires manual recovery.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NodeClusterAnchor {
    pub version: u32,
    pub cluster_id: String,
    pub primary_node_id: String,
    pub primary_public_key: String,
    pub membership_revision: u64,
    pub membership_digest: String,
}

fn validate_cluster_anchor(anchor: &NodeClusterAnchor) -> Result<()> {
    validate_node_id(&anchor.cluster_id)?;
    validate_node_id(&anchor.primary_node_id)?;
    validate_public_key(&anchor.primary_public_key)?;
    let public_key = decode_hex::<32>(&anchor.primary_public_key, "cluster primary key")?;
    VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("cluster primary identity key is invalid"))?;
    if anchor.version != 1
        || (anchor.membership_revision == 0 && !anchor.membership_digest.is_empty())
        || (anchor.membership_revision > 0
            && (anchor.membership_digest.len() != 64
                || !anchor
                    .membership_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())))
    {
        bail!("Nodes cluster trust anchor fields are invalid")
    }
    Ok(())
}

fn signing_key_from_secret(bytes: &[u8], secret_name: &str) -> Result<ed25519_dalek::SigningKey> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("{secret_name} has an invalid length"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}

/// If a local primary anchor has been provisioned, commit the current peer membership and its
/// signed revision/high-water mark together with the caller's peer mutation. With no anchor, the
/// legacy local peer operation remains available but cannot claim quorum-ready membership.
fn update_cluster_membership_in_transaction(
    transaction: &Transaction<'_>,
    signing_key: &SigningKey,
) -> Result<Option<ConsulMembershipRevision>> {
    let serialized_anchor: String = transaction.query_row(
        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
        (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
        |row| row.get(0),
    )?;
    if serialized_anchor.is_empty() {
        return Ok(None);
    }
    let mut anchor: NodeClusterAnchor = serde_json::from_str(&serialized_anchor)?;
    validate_cluster_anchor(&anchor)?;

    let serialized_configuration: String = transaction.query_row(
        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
        (CONFIG_NAMESPACE, CONFIG_KEY),
        |row| row.get(0),
    )?;
    let configuration: NodeConfiguration = serde_json::from_str(&serialized_configuration)
        .context("cluster anchor requires a configured primary node")?;
    if configuration.mode != NodeMode::MasterSlave
        || configuration.local_node_id != anchor.primary_node_id
        || configuration.master_node_id.as_deref() != Some(anchor.primary_node_id.as_str())
    {
        bail!("membership can only be changed on its anchored configured primary")
    }
    let local_public_key = hex_encode(&signing_key.verifying_key().to_bytes());
    if local_public_key != anchor.primary_public_key {
        bail!("local Nodes identity does not match the persisted cluster primary anchor")
    }

    let serialized_current: String = transaction.query_row(
        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
        (MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY),
        |row| row.get(0),
    )?;
    let previous = if anchor.membership_revision == 0 {
        if !serialized_current.is_empty() {
            bail!("membership revision exists without a matching high-water mark")
        }
        None
    } else {
        if serialized_current.is_empty() {
            bail!("persisted membership high-water mark has no signed revision")
        }
        let revision: ConsulMembershipRevision = serde_json::from_str(&serialized_current)?;
        revision.verify(
            &anchor.cluster_id,
            &anchor.primary_node_id,
            &anchor.primary_public_key,
        )?;
        if revision.revision != anchor.membership_revision
            || revision.membership_digest != anchor.membership_digest
        {
            bail!("persisted membership revision differs from its anti-rollback anchor")
        }
        Some(revision)
    };
    let next_revision = anchor
        .membership_revision
        .checked_add(1)
        .ok_or_else(|| anyhow!("Nodes membership revision overflow"))?;

    let peer_values = {
        let mut statement =
            transaction.prepare("SELECT value FROM kv WHERE namespace=?1 ORDER BY key")?;
        let rows = statement.query_map([PEERS_NAMESPACE], |row| row.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    let mut members = Vec::with_capacity(peer_values.len() + 1);
    members.push(ConsulMembershipMember {
        node_id: anchor.primary_node_id.clone(),
        identity_public_key: anchor.primary_public_key.clone(),
    });
    for value in peer_values {
        let peer: NodePeer = serde_json::from_str(&value)?;
        if peer.revoked {
            continue;
        }
        if peer.node_id == anchor.primary_node_id {
            bail!("peer table attempts to redefine the anchored local primary")
        }
        members.push(ConsulMembershipMember {
            node_id: peer.node_id,
            identity_public_key: peer.identity_public_key.to_ascii_lowercase(),
        });
    }
    let revision = ConsulMembershipRevision::sign(
        anchor.cluster_id.clone(),
        anchor.primary_node_id.clone(),
        next_revision,
        members,
        signing_key,
    )?;
    if let Some(previous) = previous {
        revision.verify_successor(&previous, &anchor.primary_public_key)?;
    }
    anchor.membership_revision = revision.revision;
    anchor.membership_digest = revision.membership_digest.clone();
    validate_cluster_anchor(&anchor)?;
    transaction.execute(
        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
        (
            MEMBERSHIP_REVISION_NAMESPACE,
            MEMBERSHIP_REVISION_KEY,
            serde_json::to_string(&revision)?,
        ),
    )?;
    transaction.execute(
        "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
        (
            CLUSTER_ANCHOR_NAMESPACE,
            CLUSTER_ANCHOR_KEY,
            serde_json::to_string(&anchor)?,
        ),
    )?;
    Ok(Some(revision))
}

fn persist_peer_transition(
    state: &StateStore,
    peer: &NodePeer,
    signing_key: Option<&SigningKey>,
) -> Result<()> {
    let peer_json = serde_json::to_string(peer)?;
    state.transaction(|transaction| {
        let existing: String = transaction.query_row(
            "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
            (PEERS_NAMESPACE, &peer.node_id),
            |row| row.get(0),
        )?;
        if !existing.is_empty() {
            let existing: NodePeer = serde_json::from_str(&existing)?;
            if !existing
                .identity_public_key
                .eq_ignore_ascii_case(&peer.identity_public_key)
            {
                bail!("node identity key conflict; remove the existing peer before re-enrollment")
            }
        }
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (PEERS_NAMESPACE, &peer.node_id, peer_json),
        )?;
        let anchored: String = transaction.query_row(
            "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
            (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
            |row| row.get(0),
        )?;
        if !anchored.is_empty() {
            let signing_key = signing_key.context(
                "updating anchored cluster membership requires the primary identity key",
            )?;
            update_cluster_membership_in_transaction(transaction, signing_key)?;
        }
        Ok(())
    })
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

    fn remote_power_handoff_url(endpoint: &url::Url) -> Result<url::Url> {
        validate_transport_endpoint(endpoint.as_str())?;
        endpoint
            .join("api/v1/nodes/power/handoff")
            .context("construct signed remote power handoff URL")
    }
}

fn bounded_transport_error_detail(body: &[u8]) -> Option<String> {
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

async fn read_bounded_transport_error_detail(response: &mut reqwest::Response) -> Option<String> {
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
    #[serde(default)]
    pub authority_lease: Option<PolicyAuthorityState>,
    pub rules: Vec<AclRule>,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct PendingPolicySnapshot {
    sequence: u64,
    digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct AcceptedPolicySnapshot {
    sequence: u64,
    digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct PolicySnapshotQuarantine {
    sequence: u64,
    accepted_digest: String,
    conflicting_digest: String,
    detected_at_unix_seconds: u64,
    reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicySnapshotPrepare {
    Apply,
    Duplicate,
    Stale,
    Quarantined,
    UnverifiableReplay,
}

fn policy_snapshot_state_key(authority_node_id: &str, kind: &str) -> String {
    format!("{authority_node_id}:{kind}")
}

/// Operator-approved failover request passed to a future cluster fencing provider. The cluster
/// identifier must be provisioned identically on every member; it is intentionally not inferred
/// from node names or local SQLite state.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryTransferFenceRequest {
    pub version: u32,
    pub cluster_id: String,
    pub current_primary_id: String,
    pub replacement_primary_id: String,
    /// Monotonic authority epoch allocated by the cluster coordinator.
    pub next_authority_epoch: u64,
    /// Random, one-use operation identifier, generated by the caller and persisted by the
    /// coordinator before asking the provider to fence anything.
    pub operation_id: String,
}

/// Immutable proposal to activate a primary-secondary cluster against one exact, already
/// accepted membership revision. Activation is a separate protocol from enrollment: every
/// non-revoked member must acknowledge this exact proposal before an external anti-rollback
/// provider can publish it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryClusterActivationProposal {
    pub version: u32,
    pub cluster_id: String,
    pub primary_node_id: String,
    pub membership_revision: u64,
    pub membership_digest: String,
    /// Canonical sorted IDs from the verified membership snapshot, including the primary.
    pub active_member_ids: Vec<String>,
    pub activation_id: String,
}

impl PrimaryClusterActivationProposal {
    pub fn validate(&self) -> Result<()> {
        validate_node_id(&self.cluster_id)?;
        validate_node_id(&self.primary_node_id)?;
        if self.version != 1
            || self.membership_revision == 0
            || self.membership_digest.len() != 64
            || !self
                .membership_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.active_member_ids.len() < 2
            || self.active_member_ids.len() > MAX_PRIMARY_ACTIVATION_MEMBERS
            || !self
                .active_member_ids
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            || !self
                .active_member_ids
                .iter()
                .any(|member_id| member_id == &self.primary_node_id)
            || self.activation_id.is_empty()
            || self.activation_id.len() > 128
            || !self
                .activation_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("primary cluster activation proposal is invalid")
        }
        for member_id in &self.active_member_ids {
            validate_node_id(member_id)?;
        }
        Ok(())
    }

    fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let members = self.active_member_ids.join(",");
        Ok(format!(
            "homekhelper/primary-cluster-activation/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.version,
            self.cluster_id,
            self.primary_node_id,
            self.membership_revision,
            self.membership_digest.to_ascii_lowercase(),
            members,
            self.activation_id,
        )
        .into_bytes())
    }

    pub fn digest(&self) -> Result<String> {
        Ok(hex_encode(&Sha256::digest(self.signing_bytes()?)))
    }
}

/// A node-local, administrator-bootstrapped proof that the member keys belong to one
/// primary-signed membership revision. The latest signer key is retained so a later immediate
/// successor (including a cross-signed primary key transition) can be verified without trusting
/// a new key supplied by the caller.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PrimaryMembershipTrustRecord {
    version: u32,
    bootstrap_primary_public_key: String,
    current_primary_public_key: String,
    revision: ConsulMembershipRevision,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustPrimaryMembershipInput {
    revision: ConsulMembershipRevision,
    /// The administrator-approved primary identity key supplied out-of-band at initial trust.
    bootstrap_primary_public_key: String,
}

fn persist_verified_primary_membership(
    state: &StateStore,
    revision: &ConsulMembershipRevision,
    bootstrap_primary_public_key: &str,
    local_node_id: &str,
    local_identity_public_key: &str,
) -> Result<BTreeMap<String, String>> {
    validate_node_id(local_node_id)?;
    validate_public_key(bootstrap_primary_public_key)?;
    validate_public_key(local_identity_public_key)?;
    let bootstrap_primary_public_key = bootstrap_primary_public_key.to_ascii_lowercase();
    let local_identity_public_key = local_identity_public_key.to_ascii_lowercase();
    let members = revision.public_keys()?;
    if members.len() > MAX_PRIMARY_ACTIVATION_MEMBERS {
        bail!("signed membership exceeds the node membership limit")
    }
    if members.get(local_node_id) != Some(&local_identity_public_key) {
        bail!("signed membership does not bind this node ID to its local identity key")
    }

    state.transaction(|transaction| {
        let existing: Option<String> = transaction
            .query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (PRIMARY_MEMBERSHIP_TRUST_NAMESPACE, PRIMARY_MEMBERSHIP_TRUST_KEY),
                |row| row.get(0),
            )
            .optional()?;
        let next_record = if let Some(existing) = existing {
            let previous: PrimaryMembershipTrustRecord = serde_json::from_str(&existing)
                .context("stored signed membership trust record is invalid")?;
            if previous.version != 1
                || previous.revision.cluster_id != revision.cluster_id
                || previous.revision.authority_node_id != revision.authority_node_id
                || previous.bootstrap_primary_public_key != bootstrap_primary_public_key
            {
                bail!("signed membership does not match this node's administrator-approved trust anchor")
            }
            previous.revision.verify(
                &previous.revision.cluster_id,
                &previous.revision.authority_node_id,
                &previous.current_primary_public_key,
            )?;
            let previous_keys = previous.revision.public_keys()?;
            let previous_primary = previous_keys
                .get(&previous.revision.authority_node_id)
                .context("stored signed membership omits its authority key")?;
            if previous.current_primary_public_key != *previous_primary {
                bail!("stored signed membership current key does not match its signer")
            }

            if revision.revision == previous.revision.revision {
                if revision != &previous.revision {
                    bail!("conflicting signed membership revision at the persisted high-water")
                }
                previous
            } else {
                revision.verify_successor(
                    &previous.revision,
                    &previous.current_primary_public_key,
                )?;
                let current_primary_public_key = revision
                    .public_keys()?
                    .get(&revision.authority_node_id)
                    .context("signed membership omits its authority key")?
                    .clone();
                PrimaryMembershipTrustRecord {
                    version: 1,
                    bootstrap_primary_public_key,
                    current_primary_public_key,
                    revision: revision.clone(),
                }
            }
        } else {
            revision.verify(
                &revision.cluster_id,
                &revision.authority_node_id,
                &bootstrap_primary_public_key,
            )?;
            let current_primary_public_key = members
                .get(&revision.authority_node_id)
                .context("signed membership omits its authority key")?
                .clone();
            PrimaryMembershipTrustRecord {
                version: 1,
                bootstrap_primary_public_key,
                current_primary_public_key,
                revision: revision.clone(),
            }
        };
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (
                PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
                PRIMARY_MEMBERSHIP_TRUST_KEY,
                serde_json::to_string(&next_record)?,
            ),
        )?;
        Ok(())
    })?;
    Ok(members)
}

fn verify_accepted_primary_membership(
    state: &StateStore,
    revision: &ConsulMembershipRevision,
    local_node_id: &str,
    local_identity_public_key: &str,
) -> Result<BTreeMap<String, String>> {
    validate_node_id(local_node_id)?;
    validate_public_key(local_identity_public_key)?;
    let local_identity_public_key = local_identity_public_key.to_ascii_lowercase();
    let serialized = state
        .get(
            PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
            PRIMARY_MEMBERSHIP_TRUST_KEY,
        )?
        .ok_or_else(|| anyhow!("this node has no administrator-approved signed membership"))?;
    let trust: PrimaryMembershipTrustRecord = serde_json::from_str(&serialized)
        .context("stored signed membership trust record is invalid")?;
    if trust.version != 1
        || trust.revision != *revision
        || trust.revision.cluster_id != revision.cluster_id
        || trust.revision.authority_node_id != revision.authority_node_id
    {
        bail!("activation does not use this node's current trusted membership revision")
    }
    revision.verify(
        &revision.cluster_id,
        &revision.authority_node_id,
        &trust.current_primary_public_key,
    )?;
    let members = revision.public_keys()?;
    if members.get(&revision.authority_node_id) != Some(&trust.current_primary_public_key) {
        bail!("trusted membership signer key does not match its persisted membership entry")
    }
    if members.get(local_node_id) != Some(&local_identity_public_key) {
        bail!("trusted membership does not bind this node to its local identity key")
    }
    Ok(members)
}

/// Signature from one currently enrolled member acknowledging the exact activation proposal.
/// Acknowledgements are not themselves a quorum/anti-rollback proof; the external activation
/// provider must durably publish and attest the rollout.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryClusterActivationAcknowledgement {
    pub version: u32,
    pub node_id: String,
    pub cluster_id: String,
    pub activation_id: String,
    pub membership_revision: u64,
    pub membership_digest: String,
    pub proposal_digest: String,
    pub issued_at_unix_seconds: u64,
    pub signature: String,
}

impl PrimaryClusterActivationAcknowledgement {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "homekhelper/primary-cluster-activation-ack/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.version,
            self.node_id,
            self.cluster_id,
            self.activation_id,
            self.membership_revision,
            self.membership_digest.to_ascii_lowercase(),
            self.proposal_digest.to_ascii_lowercase(),
            self.issued_at_unix_seconds,
        )
        .into_bytes()
    }

    fn validate_binding(
        &self,
        proposal: &PrimaryClusterActivationProposal,
        now: u64,
    ) -> Result<()> {
        let proposal_digest = proposal.digest()?;
        if self.version != 1
            || !proposal
                .active_member_ids
                .iter()
                .any(|id| id == &self.node_id)
            || self.cluster_id != proposal.cluster_id
            || self.activation_id != proposal.activation_id
            || self.membership_revision != proposal.membership_revision
            || !self
                .membership_digest
                .eq_ignore_ascii_case(&proposal.membership_digest)
            || !self.proposal_digest.eq_ignore_ascii_case(&proposal_digest)
            || self.issued_at_unix_seconds == 0
            || self.issued_at_unix_seconds > now
            || now.saturating_sub(self.issued_at_unix_seconds) > 120
            || self.signature.is_empty()
            || self.signature.len() > 128
        {
            bail!("primary cluster activation acknowledgement is stale or mismatched")
        }
        validate_node_id(&self.node_id)?;
        Ok(())
    }

    fn verify_signature(&self, enrolled_public_key: &str) -> Result<()> {
        let key = decode_hex::<32>(enrolled_public_key, "activation acknowledgement public key")?;
        let signature = decode_hex::<64>(&self.signature, "activation acknowledgement signature")?;
        VerifyingKey::from_bytes(&key)
            .map_err(|_| anyhow!("activation acknowledgement public key is invalid"))?
            .verify(&self.signing_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("activation acknowledgement signature is invalid"))
    }
}

/// Verify exact all-member approval against keys from the caller's verified, non-revoked
/// membership snapshot. A stale or missing acknowledgement prevents activation; a request may
/// not supply or replace those public keys.
pub fn validate_primary_cluster_activation_acknowledgements(
    proposal: &PrimaryClusterActivationProposal,
    signed_membership: &ConsulMembershipRevision,
    trusted_primary_public_key: &str,
    acknowledgements: &[PrimaryClusterActivationAcknowledgement],
    now: u64,
) -> Result<()> {
    proposal.validate()?;
    signed_membership.verify(
        &proposal.cluster_id,
        &proposal.primary_node_id,
        trusted_primary_public_key,
    )?;
    let member_keys = signed_membership.public_keys()?;
    if signed_membership.revision != proposal.membership_revision
        || !signed_membership
            .membership_digest
            .eq_ignore_ascii_case(&proposal.membership_digest)
        || member_keys.keys().cloned().collect::<Vec<_>>().as_slice()
            != proposal.active_member_ids.as_slice()
    {
        bail!("activation proposal does not match its signed membership revision")
    }
    validate_primary_cluster_activation_acknowledgements_with_keys(
        proposal,
        acknowledgements,
        &member_keys,
        now,
    )
}

fn validate_primary_cluster_activation_acknowledgements_with_keys(
    proposal: &PrimaryClusterActivationProposal,
    acknowledgements: &[PrimaryClusterActivationAcknowledgement],
    enrolled_member_keys: &BTreeMap<String, String>,
    now: u64,
) -> Result<()> {
    proposal.validate()?;
    if acknowledgements.len() != proposal.active_member_ids.len() {
        bail!("primary cluster activation requires every active member acknowledgement")
    }
    let mut acknowledged = BTreeSet::new();
    for acknowledgement in acknowledgements {
        acknowledgement.validate_binding(proposal, now)?;
        if !acknowledged.insert(acknowledgement.node_id.as_str()) {
            bail!("duplicate primary cluster activation acknowledgement")
        }
        let public_key = enrolled_member_keys
            .get(&acknowledgement.node_id)
            .ok_or_else(|| anyhow!("activation acknowledgement is from an unenrolled member"))?;
        acknowledgement.verify_signature(public_key)?;
    }
    if acknowledged
        != proposal
            .active_member_ids
            .iter()
            .map(String::as_str)
            .collect()
    {
        bail!("primary cluster activation acknowledgement set is incomplete")
    }
    Ok(())
}

/// External, rollback-resistant authority for cluster activation. Production implementations
/// must persist activation outside each node's rollbackable SQLite state and expose a bounded,
/// synchronous current-state check that the policy/fencing path can call on every node. A signed
/// local activation record or Consul KV CAS alone is not sufficient to implement this contract.
#[async_trait]
pub trait PrimaryClusterActivationProvider: Send + Sync {
    fn provider_id(&self) -> &str;

    async fn activate_and_roll_out(
        &self,
        proposal: &PrimaryClusterActivationProposal,
        acknowledgements: &[PrimaryClusterActivationAcknowledgement],
    ) -> Result<PrimaryClusterActivationReceipt>;

    async fn verify_activation_receipt(
        &self,
        proposal: &PrimaryClusterActivationProposal,
        receipt: &PrimaryClusterActivationReceipt,
    ) -> Result<()>;

    /// Return the provider's persisted current activation for this member after a daemon restart.
    /// Implementations must read provider-owned anti-rollback state and fail closed if the member
    /// is not part of the current activation. The default keeps older providers deny-by-default.
    async fn load_current_activation(
        &self,
        _local_node_id: &str,
    ) -> Result<PrimaryClusterActivationReceipt> {
        bail!("activation provider cannot restore its current activation")
    }

    /// Must consult provider-owned rollback-resistant state, not the caller's SQLite database;
    /// it runs at authorization boundaries and must not perform unbounded blocking I/O.
    fn validate_current_activation(
        &self,
        cluster_id: &str,
        activation_id: &str,
        activation_epoch: u64,
        membership_revision: u64,
        membership_digest: &str,
        local_node_id: &str,
    ) -> Result<()>;
}

/// Provider-issued proof that an all-member activation was durably committed and rolled out.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryClusterActivationReceipt {
    pub version: u32,
    pub provider_id: String,
    pub cluster_id: String,
    pub activation_id: String,
    pub activation_epoch: u64,
    pub primary_node_id: String,
    pub membership_revision: u64,
    pub membership_digest: String,
    pub active_member_ids: Vec<String>,
    pub issued_at_unix_seconds: u64,
    pub provider_proof: String,
}

/// Local durable replay guard for provider activations. This is deliberately only a high-water
/// mark: it cannot replace the provider's rollback-resistant current-state check or authorize
/// failover if the SQLite database itself is restored from an old backup.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ActivationHighWaterMark {
    version: u32,
    provider_id: String,
    cluster_id: String,
    activation_id: String,
    activation_epoch: u64,
    primary_node_id: String,
    membership_revision: u64,
    membership_digest: String,
}

impl From<&PrimaryClusterActivationReceipt> for ActivationHighWaterMark {
    fn from(receipt: &PrimaryClusterActivationReceipt) -> Self {
        Self {
            version: 1,
            provider_id: receipt.provider_id.clone(),
            cluster_id: receipt.cluster_id.clone(),
            activation_id: receipt.activation_id.clone(),
            activation_epoch: receipt.activation_epoch,
            primary_node_id: receipt.primary_node_id.clone(),
            membership_revision: receipt.membership_revision,
            membership_digest: receipt.membership_digest.to_ascii_lowercase(),
        }
    }
}

fn persist_activation_high_water(
    state: &StateStore,
    receipt: &PrimaryClusterActivationReceipt,
) -> Result<()> {
    validate_provider_id(&receipt.provider_id)?;
    validate_node_id(&receipt.cluster_id)?;
    validate_node_id(&receipt.primary_node_id)?;
    if receipt.activation_epoch == 0
        || receipt.membership_revision == 0
        || receipt.membership_digest.len() != 64
        || !receipt
            .membership_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("verified activation high-water fields are invalid")
    }
    let next = ActivationHighWaterMark::from(receipt);
    state.transaction(|transaction| {
        let previous: Option<String> = transaction
            .query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (ACTIVATION_HIGH_WATER_NAMESPACE, ACTIVATION_HIGH_WATER_KEY),
                |row| row.get(0),
            )
            .optional()?;
        if let Some(previous) = previous {
            let previous: ActivationHighWaterMark = serde_json::from_str(&previous)
                .context("stored activation high-water mark is invalid")?;
            if previous.version != 1
                || previous.provider_id != next.provider_id
                || previous.cluster_id != next.cluster_id
                || next.activation_epoch < previous.activation_epoch
                || next.membership_revision < previous.membership_revision
                || (next.activation_epoch > previous.activation_epoch
                    && next.activation_id == previous.activation_id)
                || (next.membership_revision == previous.membership_revision
                    && next.membership_digest != previous.membership_digest)
            {
                bail!("provider activation does not advance the persisted cluster high-water mark")
            }
            if next.activation_epoch == previous.activation_epoch {
                if next != previous {
                    bail!("provider returned a conflicting activation at the persisted epoch")
                }
                return Ok(());
            }
        }
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (
                ACTIVATION_HIGH_WATER_NAMESPACE,
                ACTIVATION_HIGH_WATER_KEY,
                serde_json::to_string(&next)?,
            ),
        )?;
        Ok(())
    })
}

impl PrimaryClusterActivationReceipt {
    pub fn validate_binding(
        &self,
        proposal: &PrimaryClusterActivationProposal,
        expected_provider_id: &str,
    ) -> Result<()> {
        proposal.validate()?;
        validate_provider_id(expected_provider_id)?;
        if self.version != 1
            || self.provider_id != expected_provider_id
            || self.cluster_id != proposal.cluster_id
            || self.activation_id != proposal.activation_id
            || self.activation_epoch == 0
            || self.primary_node_id != proposal.primary_node_id
            || self.membership_revision != proposal.membership_revision
            || !self
                .membership_digest
                .eq_ignore_ascii_case(&proposal.membership_digest)
            || self.active_member_ids != proposal.active_member_ids
            || self.issued_at_unix_seconds == 0
            || self.provider_proof.is_empty()
            || self.provider_proof.len() > 8_192
        {
            bail!("primary cluster activation receipt does not match the proposal")
        }
        Ok(())
    }
}

impl PrimaryTransferFenceRequest {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported primary-transfer request version")
        }
        validate_node_id(&self.cluster_id)?;
        validate_node_id(&self.current_primary_id)?;
        validate_node_id(&self.replacement_primary_id)?;
        if self.current_primary_id == self.replacement_primary_id {
            bail!("primary-transfer target must differ from the current primary")
        }
        if self.next_authority_epoch == 0 {
            bail!("primary-transfer authority epoch must be nonzero")
        }
        if self.operation_id.is_empty()
            || self.operation_id.len() > 128
            || !self
                .operation_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("primary-transfer operation ID is not portable")
        }
        Ok(())
    }
}

/// Provider attestation that the old primary is persistently fenced for the requested cluster
/// and epoch. `provider_proof` is opaque to nodes.core and must be authenticated by the provider.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryTransferFenceReceipt {
    pub version: u32,
    pub provider_id: String,
    pub cluster_id: String,
    pub fenced_node_id: String,
    pub replacement_primary_id: String,
    pub authority_epoch: u64,
    pub operation_id: String,
    pub issued_at_unix_seconds: u64,
    pub provider_proof: String,
}

/// One enrolled member's explicit acknowledgement of a proposed leadership epoch. Its signature
/// is verified against the member key already stored by nodes.core; public keys supplied with an
/// acknowledgement are never trusted.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryTransferMemberAcknowledgement {
    pub version: u32,
    pub node_id: String,
    pub cluster_id: String,
    pub current_primary_id: String,
    pub replacement_primary_id: String,
    pub authority_epoch: u64,
    pub operation_id: String,
    pub issued_at_unix_seconds: u64,
    pub signature: String,
}

impl PrimaryTransferMemberAcknowledgement {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "homekhelper/primary-transfer-ack/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.version,
            self.node_id,
            self.cluster_id,
            self.current_primary_id,
            self.replacement_primary_id,
            self.authority_epoch,
            self.operation_id,
            self.issued_at_unix_seconds,
        )
        .into_bytes()
    }

    pub fn validate_binding(&self, request: &PrimaryTransferFenceRequest, now: u64) -> Result<()> {
        request.validate()?;
        validate_node_id(&self.node_id)?;
        if self.version != 1
            || self.cluster_id != request.cluster_id
            || self.current_primary_id != request.current_primary_id
            || self.replacement_primary_id != request.replacement_primary_id
            || self.authority_epoch != request.next_authority_epoch
            || self.operation_id != request.operation_id
            || self.issued_at_unix_seconds > now
            || now.saturating_sub(self.issued_at_unix_seconds) > 120
            || self.signature.is_empty()
            || self.signature.len() > 128
        {
            bail!("primary transfer acknowledgement does not match the request")
        }
        Ok(())
    }

    pub fn verify_signature(&self, enrolled_public_key: &str) -> Result<()> {
        let key = decode_hex::<32>(enrolled_public_key, "transfer acknowledgement public key")?;
        let signature = decode_hex::<64>(&self.signature, "transfer acknowledgement signature")?;
        VerifyingKey::from_bytes(&key)
            .map_err(|_| anyhow!("transfer acknowledgement public key is invalid"))?
            .verify(&self.signing_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("transfer acknowledgement signature is invalid"))
    }
}

/// Durable quorum-provider attestation that a particular member set approved one transfer.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrimaryTransferQuorumReceipt {
    pub version: u32,
    pub provider_id: String,
    pub cluster_id: String,
    pub current_primary_id: String,
    pub replacement_primary_id: String,
    pub authority_epoch: u64,
    pub operation_id: String,
    pub acknowledged_node_ids: Vec<String>,
    pub issued_at_unix_seconds: u64,
    pub provider_proof: String,
}

impl PrimaryTransferQuorumReceipt {
    pub fn validate_binding(
        &self,
        request: &PrimaryTransferFenceRequest,
        acknowledgements: &[PrimaryTransferMemberAcknowledgement],
        expected_provider_id: &str,
    ) -> Result<()> {
        self.validate_request_binding(request, expected_provider_id)?;
        let mut acknowledged = self.acknowledged_node_ids.clone();
        acknowledged.sort();
        acknowledged.dedup();
        let mut requested: Vec<_> = acknowledgements
            .iter()
            .map(|acknowledgement| acknowledgement.node_id.clone())
            .collect();
        requested.sort();
        requested.dedup();
        if acknowledged != self.acknowledged_node_ids || acknowledged != requested {
            bail!("primary transfer quorum receipt does not match its acknowledgements")
        }
        Ok(())
    }

    pub fn validate_request_binding(
        &self,
        request: &PrimaryTransferFenceRequest,
        expected_provider_id: &str,
    ) -> Result<()> {
        request.validate()?;
        validate_node_id(expected_provider_id)?;
        let mut acknowledged = self.acknowledged_node_ids.clone();
        acknowledged.sort();
        acknowledged.dedup();
        if self.version != 1
            || self.provider_id != expected_provider_id
            || self.cluster_id != request.cluster_id
            || self.current_primary_id != request.current_primary_id
            || self.replacement_primary_id != request.replacement_primary_id
            || self.authority_epoch != request.next_authority_epoch
            || self.operation_id != request.operation_id
            || self.issued_at_unix_seconds == 0
            || acknowledged.len() < 2
            || acknowledged != self.acknowledged_node_ids
            || !acknowledged.contains(&request.current_primary_id)
            || !acknowledged.contains(&request.replacement_primary_id)
            || self.provider_proof.is_empty()
            || self.provider_proof.len() > 8_192
        {
            bail!("primary transfer quorum receipt does not match the request")
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PrimaryTransferOutcome {
    pub quorum_receipt: PrimaryTransferQuorumReceipt,
    pub fencing_receipt: PrimaryTransferFenceReceipt,
    pub new_authority_lease: PolicyAuthorityState,
}

impl PrimaryTransferFenceReceipt {
    /// Check the fields common to all providers before verifying their provider-specific proof.
    pub fn validate_binding(
        &self,
        request: &PrimaryTransferFenceRequest,
        expected_provider_id: &str,
    ) -> Result<()> {
        request.validate()?;
        validate_node_id(expected_provider_id)?;
        if self.version != 1
            || self.provider_id != expected_provider_id
            || self.cluster_id != request.cluster_id
            || self.fenced_node_id != request.current_primary_id
            || self.replacement_primary_id != request.replacement_primary_id
            || self.authority_epoch != request.next_authority_epoch
            || self.operation_id != request.operation_id
            || self.issued_at_unix_seconds == 0
            || self.provider_proof.is_empty()
            || self.provider_proof.len() > 8_192
        {
            bail!("primary-fencing receipt does not match the transfer request")
        }
        Ok(())
    }
}

/// Contract for a future fencing adapter (for example, a BMC or hypervisor controller).
/// Implementations must keep a fenced primary from resuming execution after host/provider reboot
/// until an explicit, separately authorized release. Merely observing a node as unreachable is
/// never a fence. The trait is an extension boundary; no provider is currently registered, and
/// nodes.core must keep leadership transfer disabled until this contract is wired into the
/// central policy enforcement path and all cluster members can verify the same receipt.
#[async_trait]
pub trait PrimaryFencingProvider: Send + Sync {
    fn provider_id(&self) -> &str;

    async fn fence_primary(
        &self,
        request: &PrimaryTransferFenceRequest,
    ) -> Result<PrimaryTransferFenceReceipt>;

    async fn verify_receipt(
        &self,
        request: &PrimaryTransferFenceRequest,
        receipt: &PrimaryTransferFenceReceipt,
    ) -> Result<()>;

    /// Synchronous read of the provider's persistent fencing record, called by the central ACL
    /// writer while its SQLite transaction is open. Implementations must not perform network I/O;
    /// a missing, unreadable, or ambiguous record is an error and denies the policy mutation.
    fn validate_node_policy_authority(&self, node_id: &str, authority_epoch: u64) -> Result<()>;

    /// Called before a node is permitted to act as policy authority. A fenced old primary must
    /// remain blocked even if it boots with stale local SQLite state.
    async fn ensure_node_unfenced(&self, node_id: &str, authority_epoch: u64) -> Result<()>;
}

/// Synchronous view of a quorum-backed authority lease. Providers verify locally cached,
/// quorum-authenticated leases and fail closed when the epoch is stale, expired, or no longer
/// backed by a quorum. This is deliberately separate from app endpoint routing and latency hints.
///
/// A Consul KV lock/session can supply durable quorum state, but it is not itself a fence: session
/// invalidation or lock delay does not prove that the previous primary has stopped serving writes.
/// A provider must not report transfer readiness from a lock alone. These synchronous checks run
/// inside the ACL mutation boundary, so they may only validate bounded local proof/cache state and
/// must reject stale or ambiguous state without performing network I/O.
#[async_trait]
pub trait PrimaryQuorumLeaseProvider: Send + Sync {
    fn provider_id(&self) -> &str;

    /// Refresh a bounded, linearizable observation for diagnostics or an explicit operator
    /// request. This does not persist an authority lease or make the provider eligible for policy
    /// enforcement; the provider must be separately registered as an enforcing quorum provider.
    async fn refresh_observation(&self) -> Result<PolicyAuthorityState> {
        bail!("quorum provider does not support explicit observation refresh")
    }

    fn verify_lease(&self, lease: &PolicyAuthorityState) -> Result<()>;

    fn ensure_current_quorum_lease(&self, lease: &PolicyAuthorityState) -> Result<()>;

    fn quorum_available(&self, cluster_id: &str) -> Result<bool>;

    /// Obtain a durable quorum decision for one leadership change. Providers that only validate
    /// ordinary leases must keep this default-deny implementation.
    async fn authorize_primary_transfer(
        &self,
        _request: &PrimaryTransferFenceRequest,
        _acknowledgements: &[PrimaryTransferMemberAcknowledgement],
    ) -> Result<PrimaryTransferQuorumReceipt> {
        bail!("quorum provider does not implement primary-transfer authorization")
    }

    /// Verify the provider's durable quorum decision before any fence is requested.
    async fn verify_primary_transfer_quorum(
        &self,
        _request: &PrimaryTransferFenceRequest,
        _acknowledgements: &[PrimaryTransferMemberAcknowledgement],
        _receipt: &PrimaryTransferQuorumReceipt,
    ) -> Result<()> {
        bail!("quorum provider does not implement primary-transfer verification")
    }

    /// Commit the new authority epoch only after the previous primary is fenced.
    async fn commit_primary_transfer(
        &self,
        _request: &PrimaryTransferFenceRequest,
        _quorum_receipt: &PrimaryTransferQuorumReceipt,
        _fencing_receipt: &PrimaryTransferFenceReceipt,
    ) -> Result<PolicyAuthorityState> {
        bail!("quorum provider does not implement primary-transfer commit")
    }

    /// Recover the local authority cache after a transfer already committed durably but the
    /// replacement node restarted before it recorded the new high-water mark. This must never
    /// create or commit an epoch: providers must prove the exact current authority, immutable
    /// transfer commit, quorum receipt, and independently verified persistent fence.
    async fn recover_committed_primary_transfer(
        &self,
        _request: &PrimaryTransferFenceRequest,
        _fencing_provider: &dyn PrimaryFencingProvider,
    ) -> Result<PolicyAuthorityState> {
        bail!("quorum provider does not support committed-transfer recovery")
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PrimaryAuthorityReadiness {
    pub fencing_provider_id: Option<String>,
    pub quorum_provider_id: Option<String>,
    /// Read-only observations do not participate in ACL enforcement or enable failover.
    pub quorum_observer_id: Option<String>,
    pub activation_provider_id: Option<String>,
    pub mutation_guard_ready: bool,
    /// Transfer remains disabled until the complete transfer/commit path is production-backed.
    pub transfer_supported: bool,
    pub transfer_state: String,
    pub reason: String,
    /// Concrete invariants that still prevent crash promotion. Keeping these in the API makes
    /// it harder for operators or UI code to mistake a registered adapter for failover safety.
    /// This list is intentionally non-empty until cluster activation, durable quorum leases,
    /// and a runtime-wired fence are all verified end to end.
    pub crash_failover_blockers: Vec<String>,
}

/// Read-only operator guidance for recovering primary-secondary authority. This deliberately
/// never authorizes a local promotion: restoring the old primary or completing a previously
/// committed graceful handover are the only safe actions until durable quorum and fencing are
/// configured cluster-wide.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PrimaryRecoveryStatus {
    pub mode: Option<NodeMode>,
    pub local_node_id: Option<String>,
    pub configured_primary_id: Option<String>,
    pub graceful_handover_state: String,
    pub crash_failover_available: bool,
    pub authority: PrimaryAuthorityReadiness,
    pub safe_next_actions: Vec<String>,
}

/// The local identity context used when validating signed cluster activation.
#[derive(Clone, Copy, Debug)]
pub struct PrimaryActivationLocalIdentity<'a> {
    pub node_id: &'a str,
    pub identity_public_key: &'a str,
}

/// Injectable registry shared by nodes.core, nodes.primary-secondary, and the central
/// `PolicyEngine`. It registers independently implemented fencing and quorum providers, exposes
/// honest readiness, and enforces signed lease/fence checks on ACL writes when provisioned.
#[derive(Default)]
pub struct PrimaryAuthorityRegistry {
    fencing_provider: RwLock<Option<Arc<dyn PrimaryFencingProvider>>>,
    quorum_provider: RwLock<Option<Arc<dyn PrimaryQuorumLeaseProvider>>>,
    quorum_observer: RwLock<Option<Arc<dyn PrimaryQuorumLeaseProvider>>>,
    activation_provider: RwLock<Option<Arc<dyn PrimaryClusterActivationProvider>>>,
    current_activation: RwLock<Option<PrimaryClusterActivationReceipt>>,
}

impl PrimaryAuthorityRegistry {
    pub fn register_fencing_provider(
        &self,
        provider: Arc<dyn PrimaryFencingProvider>,
    ) -> Result<()> {
        validate_provider_id(provider.provider_id())?;
        let mut current = self
            .fencing_provider
            .write()
            .map_err(|_| anyhow!("primary fencing registry lock poisoned"))?;
        if current.is_some() {
            bail!("a primary fencing provider is already registered")
        }
        *current = Some(provider);
        Ok(())
    }

    pub fn register_quorum_provider(
        &self,
        provider: Arc<dyn PrimaryQuorumLeaseProvider>,
    ) -> Result<()> {
        validate_provider_id(provider.provider_id())?;
        let mut current = self
            .quorum_provider
            .write()
            .map_err(|_| anyhow!("primary quorum registry lock poisoned"))?;
        if current.is_some() {
            bail!("a primary quorum lease provider is already registered")
        }
        *current = Some(provider);
        Ok(())
    }

    /// Register a quorum provider for explicit, read-only observation. It is deliberately kept
    /// separate from the enforcement provider so merely configuring Consul cannot disable local
    /// ACL writes or be mistaken for crash-failover readiness.
    pub fn register_quorum_observer(
        &self,
        provider: Arc<dyn PrimaryQuorumLeaseProvider>,
    ) -> Result<()> {
        validate_provider_id(provider.provider_id())?;
        let mut current = self
            .quorum_observer
            .write()
            .map_err(|_| anyhow!("primary quorum observer registry lock poisoned"))?;
        if current.is_some() {
            bail!("a primary quorum observer is already registered")
        }
        *current = Some(provider);
        Ok(())
    }

    /// Perform one bounded, administrator-triggered refresh. The result is diagnostic only and
    /// is not written into the policy authority lease store.
    pub async fn refresh_quorum_observation(&self) -> Result<PolicyAuthorityState> {
        let provider = self
            .quorum_observer
            .read()
            .map_err(|_| anyhow!("primary quorum observer registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary quorum observation provider is not registered"))?;
        provider.refresh_observation().await
    }

    /// Register the external authority that durably activates a cluster and rolls the exact
    /// activation out to every member. Registration is deliberately independent from readiness:
    /// the provider must still be combined with quorum and fencing before a transfer can run.
    pub fn register_activation_provider(
        &self,
        provider: Arc<dyn PrimaryClusterActivationProvider>,
    ) -> Result<()> {
        validate_provider_id(provider.provider_id())?;
        let mut current = self
            .activation_provider
            .write()
            .map_err(|_| anyhow!("primary activation registry lock poisoned"))?;
        if current.is_some() {
            bail!("a primary cluster activation provider is already registered")
        }
        *current = Some(provider);
        Ok(())
    }

    /// Validate and publish a planned cluster activation without promoting a primary.
    ///
    /// This is the safe first step toward planned transfer: it requires a verified acknowledgement
    /// from every member in the primary-signed membership revision, persists the revision and its
    /// local identity binding, persists through the registered provider, verifies the provider
    /// receipt, then checks that this node observes that exact activation as current. The trusted
    /// primary key must come from administrator-approved bootstrap material; the member key map is
    /// always derived from the signed revision, never accepted separately from the caller. This
    /// does not grant an authority lease or claim that the old primary is fenced.
    pub async fn activate_planned_cluster(
        &self,
        state: &StateStore,
        proposal: &PrimaryClusterActivationProposal,
        signed_membership: &ConsulMembershipRevision,
        local_identity: PrimaryActivationLocalIdentity<'_>,
        acknowledgements: &[PrimaryClusterActivationAcknowledgement],
        now: u64,
    ) -> Result<PrimaryClusterActivationReceipt> {
        validate_node_id(local_identity.node_id)?;
        proposal.validate()?;
        if signed_membership.cluster_id != proposal.cluster_id
            || signed_membership.authority_node_id != proposal.primary_node_id
            || signed_membership.revision != proposal.membership_revision
            || !signed_membership
                .membership_digest
                .eq_ignore_ascii_case(&proposal.membership_digest)
        {
            bail!("activation proposal does not match its signed membership revision")
        }
        let enrolled_member_keys = verify_accepted_primary_membership(
            state,
            signed_membership,
            local_identity.node_id,
            local_identity.identity_public_key,
        )?;
        if enrolled_member_keys
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .as_slice()
            != proposal.active_member_ids.as_slice()
        {
            bail!("activation proposal member IDs do not match the signed membership revision")
        }
        if !proposal
            .active_member_ids
            .iter()
            .any(|member| member == local_identity.node_id)
        {
            bail!("local node is not part of the proposed cluster activation")
        }
        validate_primary_cluster_activation_acknowledgements_with_keys(
            proposal,
            acknowledgements,
            &enrolled_member_keys,
            now,
        )?;
        let provider = self
            .activation_provider
            .read()
            .map_err(|_| anyhow!("primary activation registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary cluster activation provider is not registered"))?;
        let receipt = provider
            .activate_and_roll_out(proposal, acknowledgements)
            .await?;
        receipt.validate_binding(proposal, provider.provider_id())?;
        provider
            .verify_activation_receipt(proposal, &receipt)
            .await?;
        provider.validate_current_activation(
            &proposal.cluster_id,
            &receipt.activation_id,
            receipt.activation_epoch,
            proposal.membership_revision,
            &proposal.membership_digest,
            local_identity.node_id,
        )?;
        persist_activation_high_water(state, &receipt)?;
        *self
            .current_activation
            .write()
            .map_err(|_| anyhow!("primary activation receipt lock poisoned"))? =
            Some(receipt.clone());
        Ok(receipt)
    }

    /// Restore the process-local activation cache from provider-owned durable state after a
    /// restart. This does not create or change an activation: the provider must return its exact
    /// current record, and both its receipt verifier and anti-rollback current-state check must
    /// accept it before policy operations can use it.
    pub async fn restore_current_activation(
        &self,
        state: &StateStore,
        local_node_id: &str,
    ) -> Result<PrimaryClusterActivationReceipt> {
        validate_node_id(local_node_id)?;
        let provider = self
            .activation_provider
            .read()
            .map_err(|_| anyhow!("primary activation registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary cluster activation provider is not registered"))?;
        let receipt = provider.load_current_activation(local_node_id).await?;
        let proposal = PrimaryClusterActivationProposal {
            version: 1,
            cluster_id: receipt.cluster_id.clone(),
            primary_node_id: receipt.primary_node_id.clone(),
            membership_revision: receipt.membership_revision,
            membership_digest: receipt.membership_digest.clone(),
            active_member_ids: receipt.active_member_ids.clone(),
            activation_id: receipt.activation_id.clone(),
        };
        receipt.validate_binding(&proposal, provider.provider_id())?;
        if !receipt
            .active_member_ids
            .iter()
            .any(|member_id| member_id == local_node_id)
        {
            bail!("provider current activation does not include this node")
        }
        provider
            .verify_activation_receipt(&proposal, &receipt)
            .await?;
        provider.validate_current_activation(
            &receipt.cluster_id,
            &receipt.activation_id,
            receipt.activation_epoch,
            receipt.membership_revision,
            &receipt.membership_digest,
            local_node_id,
        )?;
        persist_activation_high_water(state, &receipt)?;
        *self
            .current_activation
            .write()
            .map_err(|_| anyhow!("primary activation receipt lock poisoned"))? =
            Some(receipt.clone());
        Ok(receipt)
    }

    /// Enforce the provider's current activation proof at every ACL boundary. The receipt is
    /// intentionally process-local: after restart, policy operations remain blocked until the
    /// external provider revalidates its durable current activation through
    /// `restore_current_activation`.
    fn validate_current_activation_for(
        &self,
        cluster_id: &str,
        primary_node_id: &str,
        local_node_id: &str,
    ) -> Result<()> {
        let provider = self
            .activation_provider
            .read()
            .map_err(|_| anyhow!("primary activation registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("cluster activation provider is not registered"))?;
        let receipt = self
            .current_activation
            .read()
            .map_err(|_| anyhow!("primary activation receipt lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("no current cluster activation has been verified locally"))?;
        if receipt.provider_id != provider.provider_id()
            || receipt.cluster_id != cluster_id
            || receipt.primary_node_id != primary_node_id
            || !receipt
                .active_member_ids
                .iter()
                .any(|member_id| member_id == local_node_id)
        {
            bail!("current cluster activation does not authorize this node and primary")
        }
        provider.validate_current_activation(
            &receipt.cluster_id,
            &receipt.activation_id,
            receipt.activation_epoch,
            receipt.membership_revision,
            &receipt.membership_digest,
            local_node_id,
        )
    }

    pub fn install_policy_guard(self: &Arc<Self>, policy: &PolicyEngine) -> Result<()> {
        policy.register_mutation_authority_guard(
            Arc::clone(self) as Arc<dyn PolicyMutationAuthorityGuard>
        )?;
        policy.register_evaluation_authority_guard(
            Arc::clone(self) as Arc<dyn PolicyEvaluationAuthorityGuard>
        )
    }

    pub fn readiness(&self) -> Result<PrimaryAuthorityReadiness> {
        let fencing_provider_id = self
            .fencing_provider
            .read()
            .map_err(|_| anyhow!("primary fencing registry lock poisoned"))?
            .as_ref()
            .map(|provider| provider.provider_id().to_owned());
        let quorum_provider_id = self
            .quorum_provider
            .read()
            .map_err(|_| anyhow!("primary quorum registry lock poisoned"))?
            .as_ref()
            .map(|provider| provider.provider_id().to_owned());
        let quorum_observer_id = self
            .quorum_observer
            .read()
            .map_err(|_| anyhow!("primary quorum observer registry lock poisoned"))?
            .as_ref()
            .map(|provider| provider.provider_id().to_owned());
        let activation_provider_id = self
            .activation_provider
            .read()
            .map_err(|_| anyhow!("primary activation registry lock poisoned"))?
            .as_ref()
            .map(|provider| provider.provider_id().to_owned());
        let current_activation_available = self
            .current_activation
            .read()
            .map_err(|_| anyhow!("primary activation receipt lock poisoned"))?
            .is_some();
        let mutation_guard_ready = fencing_provider_id.is_some()
            && quorum_provider_id.is_some()
            && activation_provider_id.is_some()
            && current_activation_available;
        let (transfer_state, reason) = match (
            fencing_provider_id.is_some(),
            quorum_provider_id.is_some(),
        ) {
            (true, true) if activation_provider_id.is_some() => (
                "blocked_transfer_commit_path_missing",
                "activation provider is registered, but the runtime still lacks a verified transfer commit path that combines persistent quorum, fencing, and activation checks at every policy boundary",
            ),
            (true, true) => (
                "blocked_cluster_activation_missing",
                "quorum and fencing providers are registered, but no external rollback-resistant cluster activation and member-rollout provider is wired",
            ),
            (true, false) => (
                "blocked_quorum_provider_missing",
                "quorum lease provider is missing",
            ),
            (false, true) => (
                "blocked_fencing_provider_missing",
                "persistent fencing provider is missing",
            ),
            (false, false) => (
                "blocked_providers_missing",
                "quorum and fencing providers are not configured",
            ),
        };
        let reason = if quorum_observer_id.is_some()
            && quorum_provider_id.is_none()
            && fencing_provider_id.is_none()
        {
            "a read-only quorum observer is configured; it is not an enforcing lease provider and cannot authorize transfers or failover"
        } else {
            reason
        };
        Ok(PrimaryAuthorityReadiness {
            fencing_provider_id,
            quorum_provider_id,
            quorum_observer_id,
            activation_provider_id,
            mutation_guard_ready,
            transfer_supported: false,
            transfer_state: transfer_state.to_owned(),
            reason: reason.to_owned(),
            crash_failover_blockers: vec![
                "Each node can persist and verify an administrator-bootstrapped primary-signed membership revision, but no runtime distribution protocol ensures every member has accepted the same current revision before activation."
                    .to_owned(),
                "The Consul provider can establish a quorum-backed lease with linearizable reads and CAS, but lease expiry has no rollback-resistant trusted clock across daemon restarts and a coordinated rollback of both Consul and local state is not detected."
                    .to_owned(),
                "The libvirt adapter verifies a root-owned persistent fence only for VMs on one local hypervisor; no configured cross-host fence is proven for promotion."
                    .to_owned(),
                "Nodes persist local membership and activation high-water marks in rollbackable SQLite; neither replaces provider-owned rollback-resistant activation and member rollout."
                    .to_owned(),
            ],
        })
    }

    /// Transfer coordination is intentionally blocked until readiness can prove durable
    /// cluster-wide activation and member rollout. Provider traits alone are insufficient: a
    /// quorum decision and fence without persistent propagation could strand or split the cluster.
    /// `member_keys` must come from the caller's enrolled-node registry, never from the request or
    /// acknowledgement payload.
    pub async fn coordinate_primary_transfer(
        &self,
        request: &PrimaryTransferFenceRequest,
        acknowledgements: &[PrimaryTransferMemberAcknowledgement],
        member_keys: &BTreeMap<String, String>,
        current_lease: &PolicyAuthorityState,
    ) -> Result<PrimaryTransferOutcome> {
        let readiness = self.readiness()?;
        if !readiness.transfer_supported {
            bail!(
                "primary crash failover is disabled ({}): {}",
                readiness.transfer_state,
                readiness.reason
            )
        }
        request.validate()?;
        validate_authority_lease(current_lease)?;
        validate_primary_transfer_advance(request, current_lease)?;
        let quorum = self
            .quorum_provider
            .read()
            .map_err(|_| anyhow!("primary quorum registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary quorum provider is not registered"))?;
        let fencing = self
            .fencing_provider
            .read()
            .map_err(|_| anyhow!("primary fencing registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("persistent primary-fencing provider is not registered"))?;
        if current_lease.provider_id != quorum.provider_id()
            || !quorum.quorum_available(&request.cluster_id)?
        {
            bail!("current authority lease has no available registered quorum")
        }
        quorum.verify_lease(current_lease)?;
        quorum.ensure_current_quorum_lease(current_lease)?;
        if acknowledgements.len() < 2 {
            bail!("primary transfer requires acknowledgements from multiple enrolled members")
        }
        let mut seen = std::collections::BTreeSet::new();
        for acknowledgement in acknowledgements {
            acknowledgement.validate_binding(request, now_unix_seconds()?)?;
            if !seen.insert(acknowledgement.node_id.as_str()) {
                bail!("duplicate primary transfer acknowledgement")
            }
            let public_key = member_keys.get(&acknowledgement.node_id).ok_or_else(|| {
                anyhow!("primary transfer acknowledgement is from an unenrolled member")
            })?;
            acknowledgement.verify_signature(public_key)?;
        }
        if !seen.contains(request.current_primary_id.as_str())
            || !seen.contains(request.replacement_primary_id.as_str())
        {
            bail!("both current and replacement primary must acknowledge the transfer")
        }

        let quorum_receipt = quorum
            .authorize_primary_transfer(request, acknowledgements)
            .await?;
        quorum_receipt.validate_binding(request, acknowledgements, quorum.provider_id())?;
        quorum
            .verify_primary_transfer_quorum(request, acknowledgements, &quorum_receipt)
            .await?;

        // A failure after this point is fail-safe but may require operator recovery: the old
        // primary is fenced before the quorum provider grants the new epoch.
        let fencing_receipt = fencing.fence_primary(request).await?;
        fencing_receipt.validate_binding(request, fencing.provider_id())?;
        fencing.verify_receipt(request, &fencing_receipt).await?;
        let new_authority_lease = quorum
            .commit_primary_transfer(request, &quorum_receipt, &fencing_receipt)
            .await?;
        validate_authority_lease(&new_authority_lease)?;
        if new_authority_lease.cluster_id != request.cluster_id
            || new_authority_lease.local_node_id != request.replacement_primary_id
            || new_authority_lease.authority_epoch != request.next_authority_epoch
            || new_authority_lease.provider_id != quorum.provider_id()
        {
            bail!("quorum provider returned a lease that does not match the committed transfer")
        }
        quorum.verify_lease(&new_authority_lease)?;
        quorum.ensure_current_quorum_lease(&new_authority_lease)?;
        Ok(PrimaryTransferOutcome {
            quorum_receipt,
            fencing_receipt,
            new_authority_lease,
        })
    }

    /// Restore a replacement node's local authority view after an exact transfer was already
    /// committed by the durable quorum provider. This does not coordinate a new transfer or
    /// override `transfer_supported`; missing or unverifiable receipts remain fail-closed.
    pub async fn recover_committed_primary_transfer(
        &self,
        request: &PrimaryTransferFenceRequest,
    ) -> Result<PolicyAuthorityState> {
        request.validate()?;
        let quorum = self
            .quorum_provider
            .read()
            .map_err(|_| anyhow!("primary quorum registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary quorum provider is not registered"))?;
        let fencing = self
            .fencing_provider
            .read()
            .map_err(|_| anyhow!("primary fencing registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("persistent primary-fencing provider is not registered"))?;
        let lease = quorum
            .recover_committed_primary_transfer(request, fencing.as_ref())
            .await?;
        validate_authority_lease(&lease)?;
        if lease.cluster_id != request.cluster_id
            || lease.local_node_id != request.replacement_primary_id
            || lease.authority_epoch != request.next_authority_epoch
            || lease.provider_id != quorum.provider_id()
        {
            bail!("recovered authority lease does not match the committed transfer")
        }
        quorum.verify_lease(&lease)?;
        quorum.ensure_current_quorum_lease(&lease)?;
        fencing
            .ensure_node_unfenced(
                &request.replacement_primary_id,
                request.next_authority_epoch,
            )
            .await?;
        Ok(lease)
    }

    /// Verify and durably publish a provider-authenticated lease. Epochs are strictly monotonic;
    /// replacing a cluster or local identity requires a separate re-enrollment procedure.
    pub fn persist_verified_lease(
        &self,
        state: &StateStore,
        lease: &PolicyAuthorityState,
    ) -> Result<()> {
        validate_authority_lease(lease)?;
        let quorum = self
            .quorum_provider
            .read()
            .map_err(|_| anyhow!("primary quorum registry lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("primary quorum lease provider is not registered"))?;
        if quorum.provider_id() != lease.provider_id {
            bail!("authority lease was issued by an unexpected quorum provider")
        }
        if !quorum.quorum_available(&lease.cluster_id)? {
            bail!("primary authority lease has no available quorum")
        }
        quorum.verify_lease(lease)?;
        quorum.ensure_current_quorum_lease(lease)?;
        let configuration = configured_mode(state)?.ok_or_else(|| {
            anyhow!("nodes.core must be configured before accepting an authority lease")
        })?;
        if configuration.mode != NodeMode::MasterSlave
            || configuration.local_node_id != lease.local_node_id
            || configuration.master_node_id.as_deref() != Some(lease.local_node_id.as_str())
        {
            bail!("authority lease does not belong to the configured local primary")
        }
        state.transaction(|transaction| {
            let previous_count: i64 = transaction
                .query_row(
                    "SELECT COUNT(*) FROM kv WHERE namespace=?1 AND key=?2",
                    (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
                    |row| row.get(0),
                )
                ?;
            if previous_count > 0 {
                let previous: String = transaction.query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
                    |row| row.get(0),
                )?;
                let previous: PolicyAuthorityState = serde_json::from_str(&previous)
                    .context("stored authority lease is invalid")?;
                if previous.cluster_id != lease.cluster_id
                    || previous.local_node_id != lease.local_node_id
                    || lease.authority_epoch <= previous.authority_epoch
                {
                    bail!("authority lease does not advance the persisted cluster epoch")
                }
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (
                    NODE_AUTHORITY_STATE_NAMESPACE,
                    NODE_AUTHORITY_STATE_KEY,
                    serde_json::to_string(lease)?,
                ),
            )?;
            Ok(())
        })
    }
}

fn validate_primary_transfer_advance(
    request: &PrimaryTransferFenceRequest,
    current_lease: &PolicyAuthorityState,
) -> Result<()> {
    let expected_epoch = current_lease.authority_epoch.checked_add(1);
    if current_lease.cluster_id != request.cluster_id
        || current_lease.local_node_id != request.current_primary_id
        || expected_epoch != Some(request.next_authority_epoch)
    {
        bail!("primary transfer request does not advance the current authority lease")
    }
    Ok(())
}

impl PolicyMutationAuthorityGuard for PrimaryAuthorityRegistry {
    fn id(&self) -> &str {
        "nodes.primary-authority"
    }

    fn check_policy_mutation(&self, context: &PolicyMutationAuthorityContext) -> Result<()> {
        let fencing = self
            .fencing_provider
            .read()
            .map_err(|_| anyhow!("primary fencing registry lock poisoned"))?
            .clone();
        let quorum = self
            .quorum_provider
            .read()
            .map_err(|_| anyhow!("primary quorum registry lock poisoned"))?
            .clone();
        match (fencing, quorum) {
            (None, None) if context.lease.is_none() => Ok(()),
            (None, None) => {
                bail!("authority lease exists but its quorum and fencing providers are unavailable")
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!(
                    "primary authority providers are only partially configured; ACL writes are disabled"
                )
            }
            (Some(fencing), Some(quorum)) => {
                if context.mode != "master_slave" {
                    bail!("quorum authority providers require configured primary-secondary mode")
                }
                if context.authority_node_id != context.primary_node_id
                    || (!context.replicated_snapshot
                        && context.local_node_id != context.primary_node_id)
                {
                    bail!("policy mutation is not authorized by the configured primary")
                }
                let lease = context
                    .lease
                    .as_ref()
                    .ok_or_else(|| anyhow!("no verified primary authority lease is persisted"))?;
                validate_authority_lease(lease)?;
                if lease.local_node_id != context.authority_node_id {
                    bail!("authority lease belongs to another node")
                }
                if lease.provider_id != quorum.provider_id() {
                    bail!("authority lease uses an unregistered quorum provider")
                }
                self.validate_current_activation_for(
                    &lease.cluster_id,
                    &context.authority_node_id,
                    &context.local_node_id,
                )?;
                if !quorum.quorum_available(&lease.cluster_id)? {
                    bail!("primary authority lease has no available quorum")
                }
                quorum.verify_lease(lease)?;
                quorum.ensure_current_quorum_lease(lease)?;
                fencing.validate_node_policy_authority(
                    &context.authority_node_id,
                    lease.authority_epoch,
                )
            }
        }
    }
}

impl PolicyEvaluationAuthorityGuard for PrimaryAuthorityRegistry {
    fn id(&self) -> &str {
        "nodes.primary-authority"
    }

    fn check_policy_evaluation(&self, context: &PolicyEvaluationAuthorityContext) -> Result<()> {
        let fencing = self
            .fencing_provider
            .read()
            .map_err(|_| anyhow!("primary fencing registry lock poisoned"))?
            .clone();
        let quorum = self
            .quorum_provider
            .read()
            .map_err(|_| anyhow!("primary quorum registry lock poisoned"))?
            .clone();
        match (fencing, quorum) {
            (None, None) if context.lease.is_none() => Ok(()),
            (None, None) => {
                bail!("authority lease exists but its quorum and fencing providers are unavailable")
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("primary authority providers are only partially configured")
            }
            (Some(fencing), Some(quorum)) => {
                if context.mode != "master_slave" {
                    bail!("quorum authority providers require configured primary-secondary mode")
                }
                validate_node_id(&context.local_node_id)?;
                validate_node_id(&context.primary_node_id)?;
                let lease = context
                    .lease
                    .as_ref()
                    .ok_or_else(|| anyhow!("no current primary authority lease is persisted"))?;
                validate_authority_lease(lease)?;
                if lease.local_node_id != context.primary_node_id {
                    bail!("authority lease does not belong to the configured primary")
                }
                if lease.provider_id != quorum.provider_id() {
                    bail!("authority lease uses an unregistered quorum provider")
                }
                self.validate_current_activation_for(
                    &lease.cluster_id,
                    &context.primary_node_id,
                    &context.local_node_id,
                )?;
                if !quorum.quorum_available(&lease.cluster_id)? {
                    bail!("primary authority quorum is unavailable")
                }
                quorum.verify_lease(lease)?;
                quorum.ensure_current_quorum_lease(lease)?;
                fencing
                    .validate_node_policy_authority(&context.primary_node_id, lease.authority_epoch)
            }
        }
    }
}

fn validate_provider_id(provider_id: &str) -> Result<()> {
    if provider_id.is_empty()
        || provider_id.len() > 128
        || !provider_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("primary authority provider id is invalid")
    }
    Ok(())
}

fn validate_authority_lease(lease: &PolicyAuthorityState) -> Result<()> {
    validate_provider_id(&lease.provider_id)?;
    validate_node_id(&lease.cluster_id)?;
    validate_node_id(&lease.local_node_id)?;
    if lease.version != 1
        || lease.authority_epoch == 0
        || lease.lease_expires_at_unix_seconds <= now_unix_seconds()?
        || lease.provider_proof.is_empty()
        || lease.provider_proof.len() > 8_192
    {
        bail!("primary authority lease is invalid or expired")
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrimaryTransferState {
    BlockedNoQuorum,
    BlockedNoFencingProvider,
    FencingPrimary,
    FencedAwaitingMemberAcks,
    ReadyToActivate,
    Active,
}

#[cfg(test)]
mod primary_transfer_contract_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestActivationProvider {
        activation_calls: Arc<AtomicUsize>,
        current_checks: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl PrimaryClusterActivationProvider for TestActivationProvider {
        fn provider_id(&self) -> &str {
            "activation.test"
        }

        async fn activate_and_roll_out(
            &self,
            proposal: &PrimaryClusterActivationProposal,
            _acknowledgements: &[PrimaryClusterActivationAcknowledgement],
        ) -> Result<PrimaryClusterActivationReceipt> {
            self.activation_calls.fetch_add(1, Ordering::SeqCst);
            Ok(PrimaryClusterActivationReceipt {
                version: 1,
                provider_id: self.provider_id().into(),
                cluster_id: proposal.cluster_id.clone(),
                activation_id: proposal.activation_id.clone(),
                activation_epoch: 4,
                primary_node_id: proposal.primary_node_id.clone(),
                membership_revision: proposal.membership_revision,
                membership_digest: proposal.membership_digest.clone(),
                active_member_ids: proposal.active_member_ids.clone(),
                issued_at_unix_seconds: 1_900_000_000,
                provider_proof: "test-provider-proof".into(),
            })
        }

        async fn verify_activation_receipt(
            &self,
            proposal: &PrimaryClusterActivationProposal,
            receipt: &PrimaryClusterActivationReceipt,
        ) -> Result<()> {
            receipt.validate_binding(proposal, self.provider_id())
        }

        async fn load_current_activation(
            &self,
            _local_node_id: &str,
        ) -> Result<PrimaryClusterActivationReceipt> {
            let proposal = activation_proposal();
            Ok(PrimaryClusterActivationReceipt {
                version: 1,
                provider_id: self.provider_id().into(),
                cluster_id: proposal.cluster_id,
                activation_id: proposal.activation_id,
                activation_epoch: 4,
                primary_node_id: proposal.primary_node_id,
                membership_revision: proposal.membership_revision,
                membership_digest: proposal.membership_digest,
                active_member_ids: proposal.active_member_ids,
                issued_at_unix_seconds: 1_900_000_000,
                provider_proof: "test-provider-proof".into(),
            })
        }

        fn validate_current_activation(
            &self,
            cluster_id: &str,
            activation_id: &str,
            activation_epoch: u64,
            membership_revision: u64,
            membership_digest: &str,
            local_node_id: &str,
        ) -> Result<()> {
            if cluster_id != "family-home"
                || activation_id != "activation-3"
                || activation_epoch != 4
                || membership_revision != 3
                || membership_digest != activation_proposal().membership_digest
                || !["node-a", "node-b", "node-c"].contains(&local_node_id)
            {
                bail!("test activation is not current for this member")
            }
            self.current_checks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct TestFenceProvider {
        fenced: bool,
    }

    #[async_trait]
    impl PrimaryFencingProvider for TestFenceProvider {
        fn provider_id(&self) -> &str {
            "fence.test"
        }

        async fn fence_primary(
            &self,
            request: &PrimaryTransferFenceRequest,
        ) -> Result<PrimaryTransferFenceReceipt> {
            Ok(PrimaryTransferFenceReceipt {
                version: 1,
                provider_id: self.provider_id().into(),
                cluster_id: request.cluster_id.clone(),
                fenced_node_id: request.current_primary_id.clone(),
                replacement_primary_id: request.replacement_primary_id.clone(),
                authority_epoch: request.next_authority_epoch,
                operation_id: request.operation_id.clone(),
                issued_at_unix_seconds: now_unix_seconds().expect("system time is valid"),
                provider_proof: "test-fence-proof".into(),
            })
        }

        async fn verify_receipt(
            &self,
            request: &PrimaryTransferFenceRequest,
            receipt: &PrimaryTransferFenceReceipt,
        ) -> Result<()> {
            receipt.validate_binding(request, self.provider_id())
        }

        fn validate_node_policy_authority(&self, _node_id: &str, _epoch: u64) -> Result<()> {
            if self.fenced {
                bail!("test provider marks the node fenced")
            }
            Ok(())
        }

        async fn ensure_node_unfenced(&self, _node_id: &str, _epoch: u64) -> Result<()> {
            self.validate_node_policy_authority(_node_id, _epoch)
        }
    }

    struct TestQuorumProvider {
        current_epoch: u64,
        available: bool,
    }

    struct TransferAttemptQuorumProvider {
        authorization_attempts: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl PrimaryQuorumLeaseProvider for TestQuorumProvider {
        fn provider_id(&self) -> &str {
            "quorum.test"
        }

        fn verify_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
            if lease.provider_id != self.provider_id()
                || lease.provider_proof != "test-quorum-proof"
            {
                bail!("invalid test quorum proof")
            }
            Ok(())
        }

        fn ensure_current_quorum_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
            if lease.authority_epoch != self.current_epoch {
                bail!("stale test authority epoch")
            }
            Ok(())
        }

        fn quorum_available(&self, _cluster_id: &str) -> Result<bool> {
            Ok(self.available)
        }
    }

    #[async_trait]
    impl PrimaryQuorumLeaseProvider for TransferAttemptQuorumProvider {
        fn provider_id(&self) -> &str {
            "quorum.test"
        }

        fn verify_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
            if lease.provider_id != self.provider_id()
                || lease.provider_proof != "test-quorum-proof"
            {
                bail!("invalid test quorum proof")
            }
            Ok(())
        }

        fn ensure_current_quorum_lease(&self, lease: &PolicyAuthorityState) -> Result<()> {
            if lease.authority_epoch != 7 {
                bail!("stale test authority epoch")
            }
            Ok(())
        }

        fn quorum_available(&self, _cluster_id: &str) -> Result<bool> {
            Ok(true)
        }

        async fn authorize_primary_transfer(
            &self,
            _request: &PrimaryTransferFenceRequest,
            _acknowledgements: &[PrimaryTransferMemberAcknowledgement],
        ) -> Result<PrimaryTransferQuorumReceipt> {
            self.authorization_attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            bail!("test transfer quorum must not be reached while activation is disabled")
        }
    }

    fn policy_context(epoch: Option<u64>) -> PolicyMutationAuthorityContext {
        PolicyMutationAuthorityContext {
            mode: "master_slave".into(),
            local_node_id: "node-b".into(),
            primary_node_id: "node-a".into(),
            authority_node_id: "node-a".into(),
            replicated_snapshot: true,
            lease: epoch.map(|authority_epoch| PolicyAuthorityState {
                version: 1,
                cluster_id: "family-home".into(),
                local_node_id: "node-a".into(),
                authority_epoch,
                lease_expires_at_unix_seconds: now_unix_seconds().expect("system time is valid")
                    + 60,
                provider_id: "quorum.test".into(),
                provider_proof: "test-quorum-proof".into(),
            }),
        }
    }

    #[test]
    fn registry_keeps_legacy_primary_writes_until_providers_are_provisioned() {
        let registry = PrimaryAuthorityRegistry::default();
        registry
            .check_policy_mutation(&policy_context(None))
            .unwrap();
        let readiness = registry.readiness().unwrap();
        assert!(!readiness.mutation_guard_ready);
        assert!(!readiness.transfer_supported);
    }

    #[test]
    fn read_only_quorum_observer_does_not_enter_policy_enforcement() {
        let registry = PrimaryAuthorityRegistry::default();
        registry
            .register_quorum_observer(Arc::new(TestQuorumProvider {
                current_epoch: 1,
                available: true,
            }))
            .unwrap();
        registry
            .check_policy_mutation(&policy_context(None))
            .expect("read-only observation must preserve local ACL administration");
        let readiness = registry.readiness().unwrap();
        assert_eq!(readiness.quorum_provider_id, None);
        assert_eq!(readiness.quorum_observer_id.as_deref(), Some("quorum.test"));
        assert!(!readiness.mutation_guard_ready);
        assert!(!readiness.transfer_supported);
    }

    #[tokio::test]
    async fn registry_rejects_partial_quorum_stale_epoch_and_fenced_primary() {
        let partial = PrimaryAuthorityRegistry::default();
        partial
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();
        assert!(
            partial
                .check_policy_mutation(&policy_context(None))
                .is_err()
        );
        assert!(!partial.readiness().unwrap().transfer_supported);

        let stale = PrimaryAuthorityRegistry::default();
        stale
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 8,
                available: true,
            }))
            .unwrap();
        stale
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        let stale_state = StateStore::open(":memory:").unwrap();
        register_and_activate_test_cluster(&stale, &stale_state, "node-b").await;
        assert!(
            stale
                .check_policy_mutation(&policy_context(Some(7)))
                .is_err()
        );

        let fenced = PrimaryAuthorityRegistry::default();
        fenced
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();
        fenced
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: true }))
            .unwrap();
        let fenced_state = StateStore::open(":memory:").unwrap();
        register_and_activate_test_cluster(&fenced, &fenced_state, "node-b").await;
        assert!(
            fenced
                .check_policy_mutation(&policy_context(Some(7)))
                .is_err()
        );

        let valid = PrimaryAuthorityRegistry::default();
        valid
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();
        valid
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        assert!(
            valid
                .check_policy_mutation(&policy_context(Some(7)))
                .is_err()
        );
        assert!(!valid.readiness().unwrap().mutation_guard_ready);
        let valid_state = StateStore::open(":memory:").unwrap();
        register_and_activate_test_cluster(&valid, &valid_state, "node-b").await;
        valid
            .check_policy_mutation(&policy_context(Some(7)))
            .unwrap();
        assert!(valid.readiness().unwrap().mutation_guard_ready);
        assert!(!valid.readiness().unwrap().transfer_supported);
    }

    async fn evaluate_with_authority(
        lease_expiry: Option<u64>,
        quorum_available: bool,
        activate_cluster: bool,
    ) -> homekhelper_core::PolicyDecision {
        let state = StateStore::open(":memory:").unwrap();
        let configuration = NodeConfiguration {
            mode: NodeMode::MasterSlave,
            local_node_id: "node-a".into(),
            master_node_id: Some("node-a".into()),
        };
        state
            .put(
                CONFIG_NAMESPACE,
                CONFIG_KEY,
                &serde_json::to_string(&configuration).unwrap(),
            )
            .unwrap();
        if let Some(lease_expiry) = lease_expiry {
            let lease = PolicyAuthorityState {
                version: 1,
                cluster_id: "family-home".into(),
                local_node_id: "node-a".into(),
                authority_epoch: 7,
                lease_expires_at_unix_seconds: lease_expiry,
                provider_id: "quorum.test".into(),
                provider_proof: "test-quorum-proof".into(),
            };
            state
                .put(
                    NODE_AUTHORITY_STATE_NAMESPACE,
                    NODE_AUTHORITY_STATE_KEY,
                    &serde_json::to_string(&lease).unwrap(),
                )
                .unwrap();
        }

        let registry = Arc::new(PrimaryAuthorityRegistry::default());
        registry
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: quorum_available,
            }))
            .unwrap();
        registry
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        if activate_cluster {
            register_and_activate_test_cluster(&registry, &state, "node-a").await;
        }
        let policy = PolicyEngine::new(state);
        registry.install_policy_guard(&policy).unwrap();
        policy
            .evaluate(
                &homekhelper_auth::Subject::bootstrap_admin(),
                &homekhelper_core::PolicyRequest {
                    resource: "app:media".into(),
                    action: "app.open".into(),
                    context: BTreeMap::new(),
                },
            )
            .await
    }

    #[tokio::test]
    async fn policy_evaluation_requires_current_quorum_lease_when_authority_is_configured() {
        let valid =
            evaluate_with_authority(Some(now_unix_seconds().unwrap() + 60), true, true).await;
        assert!(valid.allowed, "{}", valid.reason);

        let expired = evaluate_with_authority(
            Some(now_unix_seconds().unwrap().saturating_sub(1)),
            true,
            true,
        )
        .await;
        assert!(!expired.allowed);
        assert!(expired.reason.contains("lease"));

        let lost_quorum =
            evaluate_with_authority(Some(now_unix_seconds().unwrap() + 60), false, true).await;
        assert!(!lost_quorum.allowed);
        assert!(lost_quorum.reason.contains("quorum"));

        let missing_activation =
            evaluate_with_authority(Some(now_unix_seconds().unwrap() + 60), true, false).await;
        assert!(!missing_activation.allowed);
        assert!(missing_activation.reason.contains("activation"));
    }

    #[tokio::test]
    async fn policy_evaluation_preserves_unprovisioned_fixed_primary_behavior() {
        let state = StateStore::open(":memory:").unwrap();
        let configuration = NodeConfiguration {
            mode: NodeMode::MasterSlave,
            local_node_id: "node-a".into(),
            master_node_id: Some("node-a".into()),
        };
        state
            .put(
                CONFIG_NAMESPACE,
                CONFIG_KEY,
                &serde_json::to_string(&configuration).unwrap(),
            )
            .unwrap();
        let registry = Arc::new(PrimaryAuthorityRegistry::default());
        let policy = PolicyEngine::new(state);
        registry.install_policy_guard(&policy).unwrap();
        let decision = policy
            .evaluate(
                &homekhelper_auth::Subject::bootstrap_admin(),
                &homekhelper_core::PolicyRequest {
                    resource: "app:media".into(),
                    action: "app.open".into(),
                    context: BTreeMap::new(),
                },
            )
            .await;
        assert!(decision.allowed, "{}", decision.reason);
    }

    #[tokio::test]
    async fn transfer_coordinator_fails_closed_without_real_adapters_or_current_acks() {
        let request = PrimaryTransferFenceRequest {
            version: 1,
            cluster_id: "family-home".into(),
            current_primary_id: "node-a".into(),
            replacement_primary_id: "node-b".into(),
            next_authority_epoch: 8,
            operation_id: "transfer-8".into(),
        };
        let lease = policy_context(Some(7)).lease.unwrap();
        let members = BTreeMap::from([
            (
                "node-a".into(),
                hex_encode(&SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()),
            ),
            (
                "node-b".into(),
                hex_encode(&SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes()),
            ),
        ]);

        // Merely having signed acknowledgements cannot start fencing without durable providers.
        let empty = PrimaryAuthorityRegistry::default();
        assert!(
            empty
                .coordinate_primary_transfer(&request, &[], &members, &lease)
                .await
                .is_err()
        );
        assert!(!empty.readiness().unwrap().transfer_supported);

        // Legacy lease providers do not implicitly gain transfer authority: their default
        // transfer methods deny the operation before the fencing provider is called.
        let partial = PrimaryAuthorityRegistry::default();
        partial
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();
        partial
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        assert!(
            partial
                .coordinate_primary_transfer(&request, &[], &members, &lease)
                .await
                .is_err()
        );
        assert!(!partial.readiness().unwrap().transfer_supported);
    }

    #[tokio::test]
    async fn transfer_coordinator_never_contacts_providers_while_activation_is_disabled() {
        use ed25519_dalek::Signer;

        let authorization_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let registry = PrimaryAuthorityRegistry::default();
        registry
            .register_quorum_provider(Arc::new(TransferAttemptQuorumProvider {
                authorization_attempts: Arc::clone(&authorization_attempts),
            }))
            .unwrap();
        registry
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        let request = PrimaryTransferFenceRequest {
            version: 1,
            cluster_id: "family-home".into(),
            current_primary_id: "node-a".into(),
            replacement_primary_id: "node-b".into(),
            next_authority_epoch: 8,
            operation_id: "transfer-8-disabled".into(),
        };
        let keys = [
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
        ];
        let issued_at = now_unix_seconds().unwrap();
        let acknowledgements: Vec<_> = ["node-a", "node-b"]
            .into_iter()
            .zip(keys.iter())
            .map(|(node_id, key)| {
                let mut acknowledgement = PrimaryTransferMemberAcknowledgement {
                    version: 1,
                    node_id: node_id.into(),
                    cluster_id: request.cluster_id.clone(),
                    current_primary_id: request.current_primary_id.clone(),
                    replacement_primary_id: request.replacement_primary_id.clone(),
                    authority_epoch: request.next_authority_epoch,
                    operation_id: request.operation_id.clone(),
                    issued_at_unix_seconds: issued_at,
                    signature: String::new(),
                };
                acknowledgement.signature =
                    hex_encode(&key.sign(&acknowledgement.signing_bytes()).to_bytes());
                acknowledgement
            })
            .collect();
        let member_keys = BTreeMap::from([
            (
                "node-a".into(),
                hex_encode(&keys[0].verifying_key().to_bytes()),
            ),
            (
                "node-b".into(),
                hex_encode(&keys[1].verifying_key().to_bytes()),
            ),
        ]);
        let current_lease = policy_context(Some(7)).lease.unwrap();

        let error = registry
            .coordinate_primary_transfer(&request, &acknowledgements, &member_keys, &current_lease)
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("blocked_cluster_activation_missing")
        );
        assert_eq!(
            authorization_attempts.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(!registry.readiness().unwrap().transfer_supported);
    }

    #[test]
    fn quorum_lock_alone_does_not_enable_transfer_without_fencing_and_cluster_activation() {
        let registry = PrimaryAuthorityRegistry::default();
        registry
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();

        let quorum_only = registry.readiness().unwrap();
        assert_eq!(
            quorum_only.quorum_provider_id.as_deref(),
            Some("quorum.test")
        );
        assert_eq!(
            quorum_only.transfer_state,
            "blocked_fencing_provider_missing"
        );
        assert!(!quorum_only.transfer_supported);
        assert!(
            quorum_only.crash_failover_blockers.iter().any(|item| {
                item.contains("Consul provider can establish a quorum-backed lease")
            })
        );
        assert!(!quorum_only.crash_failover_blockers.iter().any(|item| {
            item.contains("Consul KV CAS primitives are not a quorum lease provider")
        }));

        registry
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        let both_registered = registry.readiness().unwrap();
        assert_eq!(
            both_registered.transfer_state,
            "blocked_cluster_activation_missing"
        );
        assert!(!both_registered.transfer_supported);
        assert!(both_registered.crash_failover_blockers.iter().any(|item| {
            item.contains("libvirt adapter verifies a root-owned persistent fence")
        }));
    }

    #[tokio::test]
    async fn transfer_coordinator_rejects_stale_epoch_before_provider_side_effects() {
        use ed25519_dalek::Signer;

        let registry = PrimaryAuthorityRegistry::default();
        registry
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();
        registry
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        let request = PrimaryTransferFenceRequest {
            version: 1,
            cluster_id: "family-home".into(),
            current_primary_id: "node-a".into(),
            replacement_primary_id: "node-b".into(),
            next_authority_epoch: 8,
            operation_id: "transfer-8".into(),
        };
        let keys = [
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
        ];
        let now = now_unix_seconds().unwrap();
        let acknowledgements: Vec<_> = ["node-a", "node-b"]
            .into_iter()
            .zip(keys.iter())
            .map(|(node_id, key)| {
                let mut ack = PrimaryTransferMemberAcknowledgement {
                    version: 1,
                    node_id: node_id.into(),
                    cluster_id: request.cluster_id.clone(),
                    current_primary_id: request.current_primary_id.clone(),
                    replacement_primary_id: request.replacement_primary_id.clone(),
                    authority_epoch: request.next_authority_epoch,
                    operation_id: request.operation_id.clone(),
                    issued_at_unix_seconds: now.saturating_sub(121),
                    signature: String::new(),
                };
                ack.signature = hex_encode(&key.sign(&ack.signing_bytes()).to_bytes());
                ack
            })
            .collect();
        let members = BTreeMap::from([
            (
                "node-a".into(),
                hex_encode(&keys[0].verifying_key().to_bytes()),
            ),
            (
                "node-b".into(),
                hex_encode(&keys[1].verifying_key().to_bytes()),
            ),
        ]);
        let lease = policy_context(Some(7)).lease.unwrap();
        assert!(
            registry
                .coordinate_primary_transfer(&request, &acknowledgements, &members, &lease)
                .await
                .is_err()
        );
        assert!(!registry.readiness().unwrap().transfer_supported);
    }

    #[test]
    fn transfer_receipt_is_bound_to_cluster_primary_epoch_and_operation() {
        let request = PrimaryTransferFenceRequest {
            version: 1,
            cluster_id: "family-home".into(),
            current_primary_id: "node-a".into(),
            replacement_primary_id: "node-b".into(),
            next_authority_epoch: 4,
            operation_id: "c7b03278-02f9-4a92-9c13-56054e2a19f4".into(),
        };
        let receipt = PrimaryTransferFenceReceipt {
            version: 1,
            provider_id: "fence.hypervisor".into(),
            cluster_id: request.cluster_id.clone(),
            fenced_node_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: 1_900_000_000,
            provider_proof: "opaque-provider-proof".into(),
        };

        request.validate().unwrap();
        receipt
            .validate_binding(&request, "fence.hypervisor")
            .unwrap();
        let mut wrong_epoch = receipt.clone();
        wrong_epoch.authority_epoch += 1;
        assert!(
            wrong_epoch
                .validate_binding(&request, "fence.hypervisor")
                .is_err()
        );
        let mut wrong_target = receipt;
        wrong_target.replacement_primary_id = "node-c".into();
        assert!(
            wrong_target
                .validate_binding(&request, "fence.hypervisor")
                .is_err()
        );
    }

    #[test]
    fn primary_transfer_request_rejects_self_target_and_zero_epoch() {
        let mut request = PrimaryTransferFenceRequest {
            version: 1,
            cluster_id: "family-home".into(),
            current_primary_id: "node-a".into(),
            replacement_primary_id: "node-b".into(),
            next_authority_epoch: 4,
            operation_id: "c7b03278-02f9-4a92-9c13-56054e2a19f4".into(),
        };
        assert!(request.validate().is_ok());
        request.replacement_primary_id = request.current_primary_id.clone();
        assert!(request.validate().is_err());
        request.replacement_primary_id = "node-b".into();
        request.next_authority_epoch = 0;
        assert!(request.validate().is_err());
    }

    #[test]
    fn primary_transfer_epoch_overflow_fails_closed_instead_of_reusing_max_epoch() {
        let request = PrimaryTransferFenceRequest {
            version: 1,
            cluster_id: "family-home".into(),
            current_primary_id: "node-a".into(),
            replacement_primary_id: "node-b".into(),
            next_authority_epoch: u64::MAX,
            operation_id: "transfer-max-epoch".into(),
        };
        let lease = PolicyAuthorityState {
            version: 1,
            cluster_id: "family-home".into(),
            local_node_id: "node-a".into(),
            authority_epoch: u64::MAX,
            lease_expires_at_unix_seconds: u64::MAX,
            provider_id: "quorum.test".into(),
            provider_proof: "test-proof".into(),
        };

        assert!(validate_primary_transfer_advance(&request, &lease).is_err());

        let mut valid_next_epoch = request;
        valid_next_epoch.next_authority_epoch = 8;
        let mut current_lease = lease;
        current_lease.authority_epoch = 7;
        assert!(validate_primary_transfer_advance(&valid_next_epoch, &current_lease).is_ok());
    }

    fn activation_proposal() -> PrimaryClusterActivationProposal {
        let membership = activation_membership_revision();
        PrimaryClusterActivationProposal {
            version: 1,
            cluster_id: membership.cluster_id.clone(),
            primary_node_id: membership.authority_node_id.clone(),
            membership_revision: membership.revision,
            membership_digest: membership.membership_digest.clone(),
            active_member_ids: membership
                .members
                .iter()
                .map(|member| member.node_id.clone())
                .collect(),
            activation_id: "activation-3".into(),
        }
    }

    fn activation_member_signing_keys() -> [SigningKey; 3] {
        [
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
            SigningKey::from_bytes(&[3; 32]),
        ]
    }

    fn activation_membership_revision() -> ConsulMembershipRevision {
        let keys = activation_member_signing_keys();
        let members = ["node-a", "node-b", "node-c"]
            .into_iter()
            .zip(keys.iter())
            .map(|(node_id, key)| ConsulMembershipMember {
                node_id: node_id.into(),
                identity_public_key: hex_encode(&key.verifying_key().to_bytes()),
            })
            .collect();
        ConsulMembershipRevision::sign("family-home".into(), "node-a".into(), 3, members, &keys[0])
            .unwrap()
    }

    fn activation_acknowledgement(
        proposal: &PrimaryClusterActivationProposal,
        node_id: &str,
        key: &SigningKey,
        issued_at_unix_seconds: u64,
    ) -> PrimaryClusterActivationAcknowledgement {
        let mut acknowledgement = PrimaryClusterActivationAcknowledgement {
            version: 1,
            node_id: node_id.into(),
            cluster_id: proposal.cluster_id.clone(),
            activation_id: proposal.activation_id.clone(),
            membership_revision: proposal.membership_revision,
            membership_digest: proposal.membership_digest.clone(),
            proposal_digest: proposal.digest().unwrap(),
            issued_at_unix_seconds,
            signature: String::new(),
        };
        acknowledgement.signature =
            hex_encode(&key.sign(&acknowledgement.signing_bytes()).to_bytes());
        acknowledgement
    }

    async fn register_and_activate_test_cluster(
        registry: &PrimaryAuthorityRegistry,
        state: &StateStore,
        local_node_id: &str,
    ) -> PrimaryClusterActivationReceipt {
        let proposal = activation_proposal();
        let membership = activation_membership_revision();
        let keys = activation_member_signing_keys();
        let trusted_primary_key = hex_encode(&keys[0].verifying_key().to_bytes());
        let local_identity_key = membership
            .public_keys()
            .unwrap()
            .remove(local_node_id)
            .expect("local node key is in signed membership");
        persist_verified_primary_membership(
            state,
            &membership,
            &trusted_primary_key,
            local_node_id,
            &local_identity_key,
        )
        .unwrap();
        let now = now_unix_seconds().expect("current time");
        let acknowledgements = ["node-a", "node-b", "node-c"]
            .into_iter()
            .zip(keys.iter())
            .map(|(node_id, key)| activation_acknowledgement(&proposal, node_id, key, now))
            .collect::<Vec<_>>();
        registry
            .register_activation_provider(Arc::new(TestActivationProvider {
                activation_calls: Arc::new(AtomicUsize::new(0)),
                current_checks: Arc::new(AtomicUsize::new(0)),
            }))
            .unwrap();
        registry
            .activate_planned_cluster(
                state,
                &proposal,
                &membership,
                PrimaryActivationLocalIdentity {
                    node_id: local_node_id,
                    identity_public_key: &local_identity_key,
                },
                &acknowledgements,
                now,
            )
            .await
            .unwrap()
    }

    #[test]
    fn cluster_activation_requires_fresh_signed_ack_from_every_active_member() {
        let proposal = activation_proposal();
        let membership = activation_membership_revision();
        let keys = activation_member_signing_keys();
        let trusted_primary_key = hex_encode(&keys[0].verifying_key().to_bytes());
        let now = 1_900_000_000;
        let acknowledgements = ["node-a", "node-b", "node-c"]
            .into_iter()
            .zip(keys.iter())
            .map(|(node_id, key)| activation_acknowledgement(&proposal, node_id, key, now))
            .collect::<Vec<_>>();

        validate_primary_cluster_activation_acknowledgements(
            &proposal,
            &membership,
            &trusted_primary_key,
            &acknowledgements,
            now,
        )
        .unwrap();

        let providers_only = PrimaryAuthorityRegistry::default();
        providers_only
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();
        providers_only
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();
        assert!(!providers_only.readiness().unwrap().transfer_supported);

        assert!(
            validate_primary_cluster_activation_acknowledgements(
                &proposal,
                &membership,
                &trusted_primary_key,
                &acknowledgements[..2],
                now,
            )
            .is_err()
        );

        let mut stale = acknowledgements.clone();
        stale[1] = activation_acknowledgement(&proposal, "node-b", &keys[1], now - 121);
        assert!(
            validate_primary_cluster_activation_acknowledgements(
                &proposal,
                &membership,
                &trusted_primary_key,
                &stale,
                now,
            )
            .is_err()
        );

        let mut wrong_membership = proposal.clone();
        wrong_membership.membership_revision += 1;
        assert!(
            validate_primary_cluster_activation_acknowledgements(
                &wrong_membership,
                &membership,
                &trusted_primary_key,
                &acknowledgements,
                now,
            )
            .is_err()
        );

        let mut unenrolled = acknowledgements;
        unenrolled[2] =
            activation_acknowledgement(&proposal, "node-d", &SigningKey::from_bytes(&[4; 32]), now);
        assert!(
            validate_primary_cluster_activation_acknowledgements(
                &proposal,
                &membership,
                &trusted_primary_key,
                &unenrolled,
                now,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn registry_runs_planned_activation_only_after_all_acknowledgements_and_keeps_failover_off()
     {
        let state = StateStore::open(":memory:").unwrap();
        let proposal = activation_proposal();
        let membership = activation_membership_revision();
        let keys = activation_member_signing_keys();
        let member_keys = membership.public_keys().unwrap();
        let trusted_primary_key = hex_encode(&keys[0].verifying_key().to_bytes());
        let local_identity_key = member_keys.get("node-a").unwrap().clone();
        persist_verified_primary_membership(
            &state,
            &membership,
            &trusted_primary_key,
            "node-a",
            &local_identity_key,
        )
        .unwrap();
        let now = 1_900_000_000;
        let acknowledgements = ["node-a", "node-b", "node-c"]
            .into_iter()
            .zip(keys.iter())
            .map(|(node_id, key)| activation_acknowledgement(&proposal, node_id, key, now))
            .collect::<Vec<_>>();
        let activation_calls = Arc::new(AtomicUsize::new(0));
        let current_checks = Arc::new(AtomicUsize::new(0));
        let registry = PrimaryAuthorityRegistry::default();
        registry
            .register_activation_provider(Arc::new(TestActivationProvider {
                activation_calls: Arc::clone(&activation_calls),
                current_checks: Arc::clone(&current_checks),
            }))
            .unwrap();
        registry
            .register_quorum_provider(Arc::new(TestQuorumProvider {
                current_epoch: 7,
                available: true,
            }))
            .unwrap();
        registry
            .register_fencing_provider(Arc::new(TestFenceProvider { fenced: false }))
            .unwrap();

        let mut wrong_key_acknowledgements = acknowledgements.clone();
        wrong_key_acknowledgements[1] =
            activation_acknowledgement(&proposal, "node-b", &SigningKey::from_bytes(&[9; 32]), now);
        assert!(
            registry
                .activate_planned_cluster(
                    &state,
                    &proposal,
                    &membership,
                    PrimaryActivationLocalIdentity {
                        node_id: "node-a",
                        identity_public_key: &local_identity_key,
                    },
                    &wrong_key_acknowledgements,
                    now,
                )
                .await
                .is_err()
        );
        let wrong_local_key =
            hex_encode(&SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes());
        assert!(
            registry
                .activate_planned_cluster(
                    &state,
                    &proposal,
                    &membership,
                    PrimaryActivationLocalIdentity {
                        node_id: "node-a",
                        identity_public_key: &wrong_local_key,
                    },
                    &acknowledgements,
                    now,
                )
                .await
                .is_err()
        );
        assert_eq!(activation_calls.load(Ordering::SeqCst), 0);

        assert!(
            registry
                .activate_planned_cluster(
                    &state,
                    &proposal,
                    &membership,
                    PrimaryActivationLocalIdentity {
                        node_id: "node-a",
                        identity_public_key: &local_identity_key,
                    },
                    &acknowledgements[..2],
                    now,
                )
                .await
                .is_err()
        );
        assert_eq!(activation_calls.load(Ordering::SeqCst), 0);

        let receipt = registry
            .activate_planned_cluster(
                &state,
                &proposal,
                &membership,
                PrimaryActivationLocalIdentity {
                    node_id: "node-a",
                    identity_public_key: &local_identity_key,
                },
                &acknowledgements,
                now,
            )
            .await
            .unwrap();
        assert_eq!(receipt.activation_epoch, 4);
        assert_eq!(activation_calls.load(Ordering::SeqCst), 1);
        assert_eq!(current_checks.load(Ordering::SeqCst), 1);
        assert!(
            state
                .get(ACTIVATION_HIGH_WATER_NAMESPACE, ACTIVATION_HIGH_WATER_KEY)
                .unwrap()
                .is_some()
        );
        registry
            .check_policy_mutation(&policy_context(Some(7)))
            .expect("policy write requires the provider's current activation proof");
        assert_eq!(current_checks.load(Ordering::SeqCst), 2);

        let readiness = registry.readiness().unwrap();
        assert_eq!(
            readiness.activation_provider_id.as_deref(),
            Some("activation.test")
        );
        assert_eq!(
            readiness.transfer_state,
            "blocked_transfer_commit_path_missing"
        );
        assert!(!readiness.transfer_supported);
        assert!(readiness.crash_failover_blockers.iter().any(|item| {
            item.contains("libvirt adapter verifies a root-owned persistent fence")
        }));
        assert!(
            !readiness
                .crash_failover_blockers
                .iter()
                .any(|item| item.contains("no adapter that invokes and verifies"))
        );
    }

    #[test]
    fn signed_membership_keys_are_persisted_and_successors_are_verified_on_each_node() {
        let database = std::env::temp_dir().join(format!(
            "homekhelper-node-membership-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let keys = activation_member_signing_keys();
        let bootstrap_key = hex_encode(&keys[0].verifying_key().to_bytes());
        let local_key = hex_encode(&keys[1].verifying_key().to_bytes());
        let initial = activation_membership_revision();

        {
            let state = StateStore::open(&database).unwrap();
            let unrelated_key =
                hex_encode(&SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes());
            assert!(
                persist_verified_primary_membership(
                    &state,
                    &initial,
                    &bootstrap_key,
                    "node-b",
                    &unrelated_key,
                )
                .is_err()
            );
            assert!(
                state
                    .get(
                        PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
                        PRIMARY_MEMBERSHIP_TRUST_KEY
                    )
                    .unwrap()
                    .is_none()
            );

            let keys_by_node = persist_verified_primary_membership(
                &state,
                &initial,
                &bootstrap_key,
                "node-b",
                &local_key,
            )
            .unwrap();
            assert_eq!(keys_by_node.get("node-b"), Some(&local_key));
            assert_eq!(
                verify_accepted_primary_membership(&state, &initial, "node-b", &local_key).unwrap(),
                keys_by_node
            );
            assert!(
                verify_accepted_primary_membership(
                    &state,
                    &initial,
                    "node-b",
                    &hex_encode(&SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes()),
                )
                .is_err()
            );
        }

        let mut members = initial.members.clone();
        members.retain(|member| member.node_id != "node-c");
        let successor = ConsulMembershipRevision::sign(
            initial.cluster_id.clone(),
            initial.authority_node_id.clone(),
            initial.revision + 1,
            members,
            &keys[0],
        )
        .unwrap();
        let next_primary = SigningKey::from_bytes(&[4; 32]);
        let mut rotated_members = successor.members.clone();
        rotated_members[0].identity_public_key =
            hex_encode(&next_primary.verifying_key().to_bytes());
        let rotated = ConsulMembershipRevision::sign_primary_key_transition(
            &successor,
            rotated_members.clone(),
            &keys[0],
            &next_primary,
        )
        .unwrap();
        let post_rotation = ConsulMembershipRevision::sign(
            successor.cluster_id.clone(),
            successor.authority_node_id.clone(),
            rotated.revision + 1,
            rotated_members,
            &next_primary,
        )
        .unwrap();

        {
            let state = StateStore::open(&database).unwrap();
            persist_verified_primary_membership(
                &state,
                &initial,
                &bootstrap_key,
                "node-b",
                &local_key,
            )
            .expect("exact current revision is idempotent after restart");
            persist_verified_primary_membership(
                &state,
                &successor,
                &bootstrap_key,
                "node-b",
                &local_key,
            )
            .expect("immediate primary-signed successor advances the durable proof");
            persist_verified_primary_membership(
                &state,
                &rotated,
                &bootstrap_key,
                "node-b",
                &local_key,
            )
            .expect("cross-signed primary key rotation advances the durable proof");
            persist_verified_primary_membership(
                &state,
                &post_rotation,
                &bootstrap_key,
                "node-b",
                &local_key,
            )
            .expect("new primary key signs subsequent revisions without replacing bootstrap trust");
            assert!(
                persist_verified_primary_membership(
                    &state,
                    &initial,
                    &bootstrap_key,
                    "node-b",
                    &local_key,
                )
                .is_err()
            );

            let alternate_bootstrap =
                hex_encode(&SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes());
            assert!(
                persist_verified_primary_membership(
                    &state,
                    &successor,
                    &alternate_bootstrap,
                    "node-b",
                    &local_key,
                )
                .is_err()
            );

            let mut tampered = post_rotation.clone();
            tampered.members[1].identity_public_key =
                hex_encode(&SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes());
            assert!(
                persist_verified_primary_membership(
                    &state,
                    &tampered,
                    &bootstrap_key,
                    "node-b",
                    &local_key,
                )
                .is_err()
            );

            let stored: PrimaryMembershipTrustRecord = serde_json::from_str(
                &state
                    .get(
                        PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
                        PRIMARY_MEMBERSHIP_TRUST_KEY,
                    )
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(stored.revision, post_rotation);
            assert_eq!(
                stored.current_primary_public_key,
                hex_encode(&next_primary.verifying_key().to_bytes())
            );
        }

        let _ = std::fs::remove_file(&database);
        let _ = std::fs::remove_file(database.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(database.with_extension("sqlite-shm"));
    }

    #[tokio::test]
    async fn registry_restores_only_provider_verified_current_activation_after_restart() {
        let state = StateStore::open(":memory:").unwrap();
        let activation_calls = Arc::new(AtomicUsize::new(0));
        let current_checks = Arc::new(AtomicUsize::new(0));
        let registry = PrimaryAuthorityRegistry::default();
        registry
            .register_activation_provider(Arc::new(TestActivationProvider {
                activation_calls: Arc::clone(&activation_calls),
                current_checks: Arc::clone(&current_checks),
            }))
            .unwrap();

        let receipt = registry
            .restore_current_activation(&state, "node-b")
            .await
            .expect("restore provider-owned activation after daemon restart");

        assert_eq!(receipt.activation_id, "activation-3");
        assert_eq!(activation_calls.load(Ordering::SeqCst), 0);
        assert_eq!(current_checks.load(Ordering::SeqCst), 1);
        registry
            .validate_current_activation_for("family-home", "node-a", "node-b")
            .expect("restored process-local cache should be usable after current-state check");
        assert_eq!(current_checks.load(Ordering::SeqCst), 2);
        assert!(!registry.readiness().unwrap().transfer_supported);
    }

    #[tokio::test]
    async fn registry_refuses_restored_activation_for_non_member() {
        let state = StateStore::open(":memory:").unwrap();
        let registry = PrimaryAuthorityRegistry::default();
        registry
            .register_activation_provider(Arc::new(TestActivationProvider {
                activation_calls: Arc::new(AtomicUsize::new(0)),
                current_checks: Arc::new(AtomicUsize::new(0)),
            }))
            .unwrap();

        assert!(
            registry
                .restore_current_activation(&state, "node-outsider")
                .await
                .is_err()
        );
    }

    #[test]
    fn activation_high_water_survives_restart_and_rejects_replayed_provider_state() {
        let database = std::env::temp_dir().join(format!(
            "homekhelper-nodes-activation-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        let receipt = PrimaryClusterActivationReceipt {
            version: 1,
            provider_id: "activation.test".into(),
            cluster_id: "family-home".into(),
            activation_id: "activation-3".into(),
            activation_epoch: 4,
            primary_node_id: "node-a".into(),
            membership_revision: 3,
            membership_digest: "ab".repeat(32),
            active_member_ids: vec!["node-a".into(), "node-b".into(), "node-c".into()],
            issued_at_unix_seconds: 1_900_000_000,
            provider_proof: "test-provider-proof".into(),
        };

        {
            let state = StateStore::open(&database).unwrap();
            persist_activation_high_water(&state, &receipt).unwrap();
        }

        {
            let state = StateStore::open(&database).unwrap();
            let mut stale = receipt.clone();
            stale.activation_epoch = 3;
            assert!(persist_activation_high_water(&state, &stale).is_err());

            let mut conflicting_same_epoch = receipt.clone();
            conflicting_same_epoch.activation_id = "activation-stale".into();
            assert!(persist_activation_high_water(&state, &conflicting_same_epoch).is_err());

            let mut reused_id = receipt.clone();
            reused_id.activation_epoch = 5;
            assert!(persist_activation_high_water(&state, &reused_id).is_err());

            let mut regressed_membership = receipt.clone();
            regressed_membership.activation_epoch = 5;
            regressed_membership.activation_id = "activation-4".into();
            regressed_membership.membership_revision = 2;
            assert!(persist_activation_high_water(&state, &regressed_membership).is_err());

            let mut next = receipt.clone();
            next.activation_epoch = 5;
            next.activation_id = "activation-4".into();
            next.membership_revision = 4;
            next.membership_digest = "cd".repeat(32);
            persist_activation_high_water(&state, &next).unwrap();

            let stored: ActivationHighWaterMark = serde_json::from_str(
                &state
                    .get(ACTIVATION_HIGH_WATER_NAMESPACE, ACTIVATION_HIGH_WATER_KEY)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(stored.activation_epoch, 5);
            assert_eq!(stored.membership_revision, 4);
            assert_eq!(stored.activation_id, "activation-4");
        }

        let _ = std::fs::remove_file(&database);
        let _ = std::fs::remove_file(database.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(database.with_extension("sqlite-shm"));
    }

    #[test]
    fn cluster_activation_receipt_binds_provider_and_all_members() {
        let proposal = activation_proposal();
        let receipt = PrimaryClusterActivationReceipt {
            version: 1,
            provider_id: "activation.external-anchor".into(),
            cluster_id: proposal.cluster_id.clone(),
            activation_id: proposal.activation_id.clone(),
            activation_epoch: 1,
            primary_node_id: proposal.primary_node_id.clone(),
            membership_revision: proposal.membership_revision,
            membership_digest: proposal.membership_digest.clone(),
            active_member_ids: proposal.active_member_ids.clone(),
            issued_at_unix_seconds: 1_900_000_000,
            provider_proof: "opaque-provider-proof".into(),
        };
        receipt
            .validate_binding(&proposal, "activation.external-anchor")
            .unwrap();

        let mut missing_member = receipt.clone();
        missing_member.active_member_ids.pop();
        assert!(
            missing_member
                .validate_binding(&proposal, "activation.external-anchor")
                .is_err()
        );
        assert!(
            receipt
                .validate_binding(&proposal, "activation.untrusted")
                .is_err()
        );
    }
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
    /// Operator-configured relative placement capacity. The value is signed with the route and
    /// affects only new-session placement; it is not live utilization telemetry or an ACL grant.
    #[serde(default = "default_endpoint_capacity_weight")]
    pub capacity_weight: u16,
    /// Monotonically increasing per node and resource. It prevents a delayed but otherwise
    /// valid signed message from rolling the route back to an older endpoint.
    #[serde(default)]
    pub sequence: u64,
    /// Source timestamp covered by the signature. Version 1 advertisements omit both fields.
    #[serde(default)]
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
    /// Hex-encoded Ed25519 signature over the canonical wire fields below.
    pub signature: String,
}

fn default_endpoint_capacity_weight() -> u16 {
    DEFAULT_ENDPOINT_CAPACITY_WEIGHT
}

/// A one-use authorization handoff for routing one authenticated user's `app.open` request to
/// one enrolled destination. It is signed by the source node identity and is not a reusable login
/// credential: the destination must match the authenticated local username and make its own ACL
/// decision before consuming the nonce.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppOpenAuthorizationHandoff {
    pub version: u32,
    pub issuer_node_id: String,
    pub audience_node_id: String,
    /// Source-local account UUID, retained for audit correlation only. Destination ACLs use its
    /// own authenticated subject and never trust roles, groups, or capabilities from this token.
    pub subject_id: String,
    pub subject_username: String,
    pub resource: String,
    /// The selected destination's app endpoint. The destination checks this against its own
    /// current signed advertisement before returning it to the browser.
    pub endpoint: String,
    pub action: String,
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
    /// Random 32-byte, single-use nonce encoded as lowercase hexadecimal.
    pub nonce: String,
    pub signature: String,
}

/// One-use authorization for a source user to power one enrolled node. The signature proves
/// which trusted source node asserted the authenticated user; the destination still resolves an
/// enabled local account and evaluates its own ACL before executing the action.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemotePowerAuthorizationHandoff {
    pub version: u32,
    pub issuer_node_id: String,
    pub audience_node_id: String,
    pub subject_id: String,
    pub subject_username: String,
    pub resource: String,
    pub action: String,
    pub confirmation: String,
    pub request_id: String,
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
    pub nonce: String,
    pub signature: String,
}

/// Locally approved identity binding. Source account IDs are not assumed to match across
/// independent node databases; the target administrator explicitly maps each source identity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct RemoteUserMapping {
    issuer_node_id: String,
    source_subject_id: String,
    issuer_identity_public_key: String,
    target_user_id: String,
}

/// A short-lived per-request authorization ticket for the node application data plane. This is
/// separate from the browser handoff: it binds the exact method and origin-form request target
/// and is consumed once by the destination node.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppProxyAuthorizationTicket {
    pub version: u32,
    pub issuer_node_id: String,
    pub audience_node_id: String,
    pub subject_id: String,
    pub subject_username: String,
    pub resource: String,
    pub action: String,
    pub method: String,
    pub path_and_query: String,
    /// SHA-256 of the bounded HTTP request body. Legacy v1 tickets default to the empty body.
    #[serde(default = "empty_app_proxy_body_sha256")]
    pub body_sha256: String,
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
    pub nonce: String,
    pub signature: String,
}

/// Exact HTTP request attributes checked against a source-signed app proxy ticket.
#[derive(Clone, Copy, Debug)]
pub struct AppProxyRequestBinding<'a> {
    pub resource: &'a str,
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub body_sha256: &'a str,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAppOpenHandoffRequest {
    audience_node_id: String,
    resource: String,
    endpoint: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateAppOpenHandoffRequest {
    handoff: AppOpenAuthorizationHandoff,
    resource: String,
    action: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAppProxyTicketRequest {
    audience_node_id: String,
    resource: String,
    method: String,
    path_and_query: String,
    #[serde(default = "empty_app_proxy_body_sha256")]
    body_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateAppProxyTicketRequest {
    ticket: AppProxyAuthorizationTicket,
    resource: String,
    method: String,
    path_and_query: String,
    #[serde(default = "empty_app_proxy_body_sha256")]
    body_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemotePowerRequest {
    node_id: String,
    request_id: String,
    confirmation: String,
}

fn empty_app_proxy_body_sha256() -> String {
    EMPTY_APP_PROXY_BODY_SHA256.to_owned()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportAppProxyTransportFailureRequest {
    node_id: String,
    resource: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectAuthorizedAppEndpointRequest {
    resource: String,
    #[serde(default)]
    excluded_node_ids: Vec<String>,
    #[serde(default = "default_true")]
    issue_handoff: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct EndpointLatencyObservation {
    #[serde(default)]
    probe_sequence: u64,
    measured_at_unix_seconds: u64,
    latency_millis: u32,
    reachable: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct EndpointAffinity {
    resource: String,
    node_id: String,
    expires_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct EndpointConflict {
    resource: String,
    sequence: u64,
    expires_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct GlobalEndpointQuarantine {
    expires_at_unix_seconds: u64,
    reason: String,
}

pub struct NodesPlugin {
    state: RwLock<Option<StateStore>>,
    events: RwLock<Option<EventBus>>,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    authority_registry: Arc<PrimaryAuthorityRegistry>,
    probe_semaphore: Arc<tokio::sync::Semaphore>,
    identity_key_lock: tokio::sync::Mutex<()>,
    handover_lock: tokio::sync::Mutex<()>,
    policy_snapshot_lock: Mutex<()>,
    sync_worker: Mutex<Option<NodesSyncWorker>>,
}

struct NodesSyncWorker {
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Default for NodesPlugin {
    fn default() -> Self {
        Self {
            state: RwLock::new(None),
            events: RwLock::new(None),
            secrets: None,
            transport: None,
            authority_registry: Arc::new(PrimaryAuthorityRegistry::default()),
            probe_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ENDPOINT_PROBES)),
            identity_key_lock: tokio::sync::Mutex::new(()),
            handover_lock: tokio::sync::Mutex::new(()),
            policy_snapshot_lock: Mutex::new(()),
            sync_worker: Mutex::new(None),
        }
    }
}

impl NodesPlugin {
    /// Enable signing operations using a daemon-owned SecretStore. Nodes without this optional
    /// dependency can still verify/accept externally generated requests, but cannot generate
    /// identity-bound enrollment requests or primary policy snapshots themselves.
    pub fn with_secret_store(secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            secrets: Some(secrets),
            ..Self::default()
        }
    }

    /// Enable explicit, HTTPS-only peer delivery. It is separate from identity/enrollment so a
    /// deployment can use Tailnet, WireGuard, USB, or no automatic transport at all.
    pub fn with_secret_store_and_transport(
        secrets: Arc<dyn SecretStore>,
        transport: Arc<dyn NodeTransport>,
    ) -> Self {
        Self {
            secrets: Some(secrets),
            transport: Some(transport),
            ..Self::default()
        }
    }

    pub fn with_primary_authority_registry(
        mut self,
        registry: Arc<PrimaryAuthorityRegistry>,
    ) -> Self {
        self.authority_registry = registry;
        self
    }

    pub fn primary_authority_registry(&self) -> Arc<PrimaryAuthorityRegistry> {
        Arc::clone(&self.authority_registry)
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

    fn cluster_anchor(&self) -> Result<Option<NodeClusterAnchor>> {
        self.store()?
            .get(CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY)?
            .map(|value| {
                let anchor: NodeClusterAnchor = serde_json::from_str(&value)?;
                validate_cluster_anchor(&anchor)?;
                Ok(anchor)
            })
            .transpose()
    }

    fn signed_membership_for_export(&self) -> Result<ConsulMembershipRevision> {
        let state = self.store()?;
        if let Some(anchor) = self.cluster_anchor()? {
            let serialized = state
                .get(MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY)?
                .ok_or_else(|| anyhow!("anchored cluster has no signed membership revision"))?;
            let revision: ConsulMembershipRevision = serde_json::from_str(&serialized)?;
            revision.verify(
                &anchor.cluster_id,
                &anchor.primary_node_id,
                &anchor.primary_public_key,
            )?;
            if revision.revision != anchor.membership_revision
                || revision.membership_digest != anchor.membership_digest
            {
                bail!("signed membership revision differs from the cluster high-water anchor")
            }
            return Ok(revision);
        }
        let serialized = state
            .get(
                PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
                PRIMARY_MEMBERSHIP_TRUST_KEY,
            )?
            .ok_or_else(|| anyhow!("this node has no administrator-approved signed membership"))?;
        let trust: PrimaryMembershipTrustRecord = serde_json::from_str(&serialized)?;
        if trust.version != 1 {
            bail!("stored signed membership trust version is unsupported")
        }
        trust.revision.verify(
            &trust.revision.cluster_id,
            &trust.revision.authority_node_id,
            &trust.current_primary_public_key,
        )?;
        Ok(trust.revision)
    }

    async fn provision_cluster_anchor(&self, cluster_id: &str) -> Result<NodeClusterAnchor> {
        validate_node_id(cluster_id)?;
        let configuration = self
            .configuration()?
            .context("configure nodes.core before provisioning a cluster anchor")?;
        if configuration.mode != NodeMode::MasterSlave
            || configuration.master_node_id.as_deref() != Some(configuration.local_node_id.as_str())
        {
            bail!(
                "only the locally configured master/slave primary can provision the cluster anchor"
            )
        }
        let signing_key = self.identity_signing_key().await?;
        let candidate = NodeClusterAnchor {
            version: 1,
            cluster_id: cluster_id.to_owned(),
            primary_node_id: configuration.local_node_id.clone(),
            primary_public_key: hex_encode(&signing_key.verifying_key().to_bytes()),
            membership_revision: 0,
            membership_digest: String::new(),
        };
        validate_cluster_anchor(&candidate)?;
        let state = self.store()?;
        let anchor = state.transaction(|transaction| {
            let existing: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
                |row| row.get(0),
            )?;
            if !existing.is_empty() {
                let existing: NodeClusterAnchor = serde_json::from_str(&existing)?;
                validate_cluster_anchor(&existing)?;
                if existing.cluster_id == candidate.cluster_id
                    && existing.primary_node_id == candidate.primary_node_id
                    && existing.primary_public_key == candidate.primary_public_key
                {
                    return Ok(existing);
                }
                bail!("a different Nodes cluster anchor is already provisioned")
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    CLUSTER_ANCHOR_NAMESPACE,
                    CLUSTER_ANCHOR_KEY,
                    serde_json::to_string(&candidate)?,
                ),
            )?;
            update_cluster_membership_in_transaction(transaction, &signing_key)?;
            let serialized: String = transaction.query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
                |row| row.get(0),
            )?;
            Ok(serde_json::from_str(&serialized)?)
        })?;
        validate_cluster_anchor(&anchor)?;
        Ok(anchor)
    }

    async fn trust_primary_membership(
        &self,
        input: TrustPrimaryMembershipInput,
    ) -> Result<serde_json::Value> {
        let configuration = self
            .configuration()?
            .context("configure nodes.core before trusting signed membership")?;
        let expected_primary = match configuration.mode {
            NodeMode::MasterSlave => configuration
                .master_node_id
                .as_deref()
                .context("primary-secondary configuration has no primary identity")?,
            NodeMode::Mesh => {
                bail!("signed primary membership is available only in primary-secondary mode")
            }
        };
        let revision = input.revision;
        if revision.authority_node_id != expected_primary {
            bail!("signed membership belongs to another configured primary")
        }
        if let Some(anchor) = self.cluster_anchor()?
            && (revision.cluster_id != anchor.cluster_id
                || revision.authority_node_id != anchor.primary_node_id
                || !input
                    .bootstrap_primary_public_key
                    .eq_ignore_ascii_case(&anchor.primary_public_key))
        {
            bail!("signed membership does not match this node's existing cluster trust anchor")
        }
        let identity_key = self.identity_signing_key().await?;
        let local_identity_public_key = hex_encode(&identity_key.verifying_key().to_bytes());
        let keys = persist_verified_primary_membership(
            &self.store()?,
            &revision,
            &input.bootstrap_primary_public_key,
            &configuration.local_node_id,
            &local_identity_public_key,
        )?;
        Ok(serde_json::json!({
            "trusted": true,
            "cluster_id": revision.cluster_id,
            "authority_node_id": revision.authority_node_id,
            "revision": revision.revision,
            "membership_digest": revision.membership_digest,
            "member_count": keys.len(),
            "local_node_id": configuration.local_node_id,
            "local_identity_verified": true,
            "bootstrap_key_rotation_required": false
        }))
    }

    /// Rotate the anchored primary identity only for an isolated single-member cluster. A
    /// multi-member rotation needs a unanimous prepare/commit protocol; silently changing the
    /// anchor here would strand peers that still trust the old key.
    async fn rotate_isolated_primary_identity(&self) -> Result<NodeClusterAnchor> {
        let _identity_lock = self.identity_key_lock.lock().await;
        let secrets = self
            .secrets
            .as_ref()
            .context("primary identity rotation requires a configured SecretStore")?;
        let old_key = self.identity_signing_key_locked().await?;
        let old_public_key = hex_encode(&old_key.verifying_key().to_bytes());
        let anchor = self
            .cluster_anchor()?
            .context("provision a cluster trust anchor before rotating its primary identity")?;
        if anchor.primary_public_key != old_public_key {
            bail!("primary identity does not match the cluster trust anchor")
        }
        let configuration = self
            .configuration()?
            .context("configure nodes.core before rotating its primary identity")?;
        if configuration.mode != NodeMode::MasterSlave
            || configuration.local_node_id != anchor.primary_node_id
            || configuration.master_node_id.as_deref() != Some(anchor.primary_node_id.as_str())
        {
            bail!("only the configured local primary may rotate its cluster identity")
        }
        let readiness = self.authority_registry.readiness()?;
        if readiness.quorum_provider_id.is_some()
            || readiness.quorum_observer_id.is_some()
            || readiness.fencing_provider_id.is_some()
            || readiness.activation_provider_id.is_some()
            || self
                .store()?
                .get(NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY)?
                .is_some()
        {
            bail!(
                "primary identity rotation is unavailable while external authority providers are configured"
            )
        }

        let mut next_bytes = [0_u8; 32];
        getrandom::fill(&mut next_bytes)
            .map_err(|error| anyhow!("generate replacement primary identity: {error}"))?;
        let next_key = ed25519_dalek::SigningKey::from_bytes(&next_bytes);
        let next_secret = next_key.to_bytes();
        secrets
            .put(
                IDENTITY_SECRET_NAMESPACE,
                PENDING_IDENTITY_SECRET_KEY,
                &next_secret,
            )
            .await?;

        let state = self.store()?;
        let rotated = state.transaction(|transaction| {
            let current_anchor_json: String = transaction.query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
                |row| row.get(0),
            )?;
            let current_anchor: NodeClusterAnchor = serde_json::from_str(&current_anchor_json)?;
            validate_cluster_anchor(&current_anchor)?;
            if current_anchor != anchor {
                bail!("cluster trust anchor changed while primary identity rotation was prepared")
            }
            let current_config_json: String = transaction.query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (CONFIG_NAMESPACE, CONFIG_KEY),
                |row| row.get(0),
            )?;
            let current_config: NodeConfiguration = serde_json::from_str(&current_config_json)?;
            if current_config != configuration {
                bail!("node authority changed while primary identity rotation was prepared")
            }

            let peer_values = {
                let mut statement = transaction.prepare(
                    "SELECT value FROM kv WHERE namespace=?1 ORDER BY key",
                )?;
                let rows = statement.query_map([PEERS_NAMESPACE], |row| row.get::<_, String>(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            let mut members = vec![ConsulMembershipMember {
                node_id: anchor.primary_node_id.clone(),
                identity_public_key: hex_encode(&next_key.verifying_key().to_bytes()),
            }];
            for value in peer_values {
                let peer: NodePeer = serde_json::from_str(&value)?;
                if !peer.revoked {
                    bail!("primary identity rotation requires every enrolled peer to be revoked or removed")
                }
            }

            let current_revision_json: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (MEMBERSHIP_REVISION_NAMESPACE, MEMBERSHIP_REVISION_KEY),
                |row| row.get(0),
            )?;
            if anchor.membership_revision == 0 || current_revision_json.is_empty() {
                bail!("primary identity rotation requires an established signed membership revision")
            }
            let previous: ConsulMembershipRevision = serde_json::from_str(&current_revision_json)?;
            previous.verify(
                &anchor.cluster_id,
                &anchor.primary_node_id,
                &old_public_key,
            )?;
            if previous.revision != anchor.membership_revision
                || previous.membership_digest != anchor.membership_digest
            {
                bail!("membership revision does not match the cluster trust anchor")
            }
            let revision = ConsulMembershipRevision::sign_primary_key_transition(
                &previous,
                std::mem::take(&mut members),
                &old_key,
                &next_key,
            )?;
            revision.verify_successor(&previous, &old_public_key)?;

            let mut next_anchor = anchor.clone();
            next_anchor.primary_public_key =
                hex_encode(&next_key.verifying_key().to_bytes());
            next_anchor.membership_revision = revision.revision;
            next_anchor.membership_digest = revision.membership_digest.clone();
            validate_cluster_anchor(&next_anchor)?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (
                    MEMBERSHIP_REVISION_NAMESPACE,
                    MEMBERSHIP_REVISION_KEY,
                    serde_json::to_string(&revision)?,
                ),
            )?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (
                    CLUSTER_ANCHOR_NAMESPACE,
                    CLUSTER_ANCHOR_KEY,
                    serde_json::to_string(&next_anchor)?,
                ),
            )?;
            Ok(next_anchor)
        });

        let next_anchor = match rotated {
            Ok(anchor) => anchor,
            Err(error) => {
                let _ = secrets
                    .delete(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
                    .await;
                return Err(error);
            }
        };
        // If this write fails or the daemon exits here, identity_signing_key_locked recognizes
        // the pending secret by the newly committed anchor and finishes promotion on next use.
        secrets
            .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &next_secret)
            .await?;
        secrets
            .delete(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
            .await?;
        Ok(next_anchor)
    }

    fn primary_recovery_status(&self) -> Result<PrimaryRecoveryStatus> {
        let configuration = self.configuration()?;
        let handover_state = match self.store()?.get("nodes.primary-handover", "pending")? {
            None => "none",
            Some(serialized) => match serde_json::from_str::<serde_json::Value>(&serialized) {
                Ok(journal)
                    if journal
                        .get("commit")
                        .is_some_and(|commit| !commit.is_null()) =>
                {
                    "committed"
                }
                Ok(journal) if journal.get("commit").is_some() => "prepared",
                _ => "corrupt",
            },
        };
        let authority = self.authority_registry.readiness()?;
        let (mode, local_node_id, configured_primary_id) = match configuration {
            Some(configuration) => {
                let primary = match &configuration.mode {
                    NodeMode::Mesh => None,
                    NodeMode::MasterSlave => configuration.master_node_id.clone(),
                };
                (
                    Some(configuration.mode),
                    Some(configuration.local_node_id),
                    primary,
                )
            }
            None => (None, None, None),
        };

        let safe_next_actions = if mode.is_none() {
            vec!["No node cluster is configured. Configure nodes.core first.".to_owned()]
        } else if mode == Some(NodeMode::Mesh) {
            vec!["Mesh mode has no primary. Restore or re-enroll individual members.".to_owned()]
        } else if handover_state == "committed" {
            vec![
                "A handover certificate is retained. Run repair_graceful_handover from a member holding it.".to_owned(),
            ]
        } else if handover_state == "prepared" {
            vec!["The handover is prepared but uncommitted. Restore the old primary's durable state and finish or abort the handover there.".to_owned()]
        } else if handover_state == "corrupt" {
            vec!["The handover journal is corrupt. Restore a verified Nodes database backup; do not promote a secondary.".to_owned()]
        } else if local_node_id.as_deref() == configured_primary_id.as_deref() {
            vec![
                "This node is the configured primary. Restore or re-enroll unavailable secondaries.".to_owned(),
            ]
        } else {
            vec!["The configured primary is unavailable. Restore it or its verified durable state; do not promote a secondary.".to_owned()]
        };

        Ok(PrimaryRecoveryStatus {
            mode,
            local_node_id,
            configured_primary_id,
            graceful_handover_state: handover_state.to_owned(),
            crash_failover_available: authority.transfer_supported,
            authority,
            safe_next_actions,
        })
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

    fn validate_configuration_transition(
        previous: Option<&NodeConfiguration>,
        next: &NodeConfiguration,
    ) -> Result<()> {
        if let Some(previous) = previous
            && previous.mode == NodeMode::MasterSlave
            && previous.master_node_id.as_deref() != Some(previous.local_node_id.as_str())
            && (next.mode != NodeMode::MasterSlave
                || next.local_node_id != previous.local_node_id
                || next.master_node_id != previous.master_node_id)
        {
            bail!(
                "a configured secondary cannot change or promote its policy authority locally; restore the configured primary to change cluster authority"
            )
        }
        Ok(())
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

    fn remote_user_mappings(&self) -> Result<Vec<RemoteUserMapping>> {
        self.store()?
            .list(REMOTE_USER_MAPPING_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect()
    }

    fn remote_user_mapping_key(issuer_node_id: &str, source_subject_id: &str) -> String {
        format!("{issuer_node_id}:{source_subject_id}")
    }

    fn resolve_remote_user_mapping(
        &self,
        issuer_node_id: &str,
        source_subject_id: &str,
    ) -> Result<uuid::Uuid> {
        validate_node_id(issuer_node_id)?;
        let source_subject_id = uuid::Uuid::parse_str(source_subject_id)
            .map_err(|_| anyhow!("remote user source subject id is invalid"))?
            .to_string();
        let peer = self.peer(issuer_node_id)?;
        if peer.revoked {
            bail!("revoked node peers cannot assert a remote user identity")
        }
        let value = self
            .store()?
            .get(
                REMOTE_USER_MAPPING_NAMESPACE,
                &Self::remote_user_mapping_key(issuer_node_id, &source_subject_id),
            )?
            .context("remote user identity has no local administrator-approved mapping")?;
        let mapping: RemoteUserMapping = serde_json::from_str(&value)?;
        if mapping.issuer_node_id != issuer_node_id
            || mapping.source_subject_id != source_subject_id
            || mapping.issuer_identity_public_key != peer.identity_public_key
        {
            bail!("remote user mapping is stale or bound to another peer identity")
        }
        uuid::Uuid::parse_str(&mapping.target_user_id)
            .map_err(|_| anyhow!("remote user mapping target id is invalid"))
    }

    fn set_remote_user_mapping(
        &self,
        issuer_node_id: &str,
        source_subject_id: &str,
        target_user_id: &str,
    ) -> Result<RemoteUserMapping> {
        validate_node_id(issuer_node_id)?;
        let source_subject_id = uuid::Uuid::parse_str(source_subject_id)
            .map_err(|_| anyhow!("remote user source subject id is invalid"))?
            .to_string();
        let target_user_id = uuid::Uuid::parse_str(target_user_id)
            .map_err(|_| anyhow!("local user target id is invalid"))?
            .to_string();
        let peer = self.peer(issuer_node_id)?;
        if peer.revoked {
            bail!("revoked node peers cannot be mapped to local users")
        }
        let mapping = RemoteUserMapping {
            issuer_node_id: issuer_node_id.to_owned(),
            source_subject_id: source_subject_id.clone(),
            issuer_identity_public_key: peer.identity_public_key,
            target_user_id,
        };
        self.store()?.put(
            REMOTE_USER_MAPPING_NAMESPACE,
            &Self::remote_user_mapping_key(issuer_node_id, &source_subject_id),
            &serde_json::to_string(&mapping)?,
        )?;
        Ok(mapping)
    }

    fn remove_remote_user_mapping(
        &self,
        issuer_node_id: &str,
        source_subject_id: &str,
    ) -> Result<bool> {
        validate_node_id(issuer_node_id)?;
        let source_subject_id = uuid::Uuid::parse_str(source_subject_id)
            .map_err(|_| anyhow!("remote user source subject id is invalid"))?
            .to_string();
        let store = self.store()?;
        let key = Self::remote_user_mapping_key(issuer_node_id, &source_subject_id);
        let existed = store.get(REMOTE_USER_MAPPING_NAMESPACE, &key)?.is_some();
        store.delete(REMOTE_USER_MAPPING_NAMESPACE, &key)?;
        Ok(existed)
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

    fn transport_endpoint(&self, node_id: &str) -> Result<String> {
        let configuration: NodeTransportConfiguration = self
            .store()?
            .get(TRANSPORT_CONFIG_NAMESPACE, node_id)?
            .context("selected node has no configured HTTPS API endpoint")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
        self.validate_transport_configuration(&configuration)?;
        Ok(configuration.endpoint)
    }

    async fn send_to_peer(
        &self,
        node_id: &str,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        send_node_message(
            self.store()?,
            self.secrets.clone(),
            self.transport.clone(),
            node_id.to_owned(),
            operation.to_owned(),
            input,
        )
        .await
    }

    fn endpoint_advertisements(&self, node_id: &str) -> Result<Vec<NodeEndpointAdvertisement>> {
        self.store()?
            .get(ENDPOINTS_NAMESPACE, node_id)?
            .map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
            .map(|entries| entries.unwrap_or_default())
    }

    fn endpoint_revision_is_quarantined(
        &self,
        node_id: &str,
        resource: &str,
        sequence: u64,
        _now: u64,
    ) -> Result<bool> {
        let key = endpoint_conflict_key(node_id, resource);
        let store = self.store()?;
        let Some(value) = store.get(ENDPOINT_CONFLICTS_NAMESPACE, &key)? else {
            return Ok(false);
        };
        let marker = serde_json::from_str::<EndpointConflict>(&value)
            .context("stored endpoint conflict marker is invalid")?;
        if marker.resource != resource || marker.sequence == 0 {
            bail!("stored endpoint conflict marker does not match its key")
        }
        // A lease expiry only ends the old route; it must not erase evidence that this revision
        // equivocated. Keep the tombstone until a strictly newer signed revision is imported.
        Ok(sequence <= marker.sequence)
    }

    fn endpoint_routes_globally_quarantined(&self, now: u64) -> Result<bool> {
        let store = self.store()?;
        store.transaction(|transaction| {
            let value = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key='active'), '')",
                [ENDPOINT_QUARANTINE_CONTROL_NAMESPACE],
                |row| row.get::<_, String>(0),
            )?;
            if value.is_empty() {
                return Ok(false);
            }
            let marker = serde_json::from_str::<GlobalEndpointQuarantine>(&value)
                .context("stored global endpoint quarantine is invalid")?;
            if marker.expires_at_unix_seconds <= now {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key='active'",
                    [ENDPOINT_QUARANTINE_CONTROL_NAMESPACE],
                )?;
                return Ok(false);
            }
            Ok(true)
        })
    }

    fn valid_endpoint_advertisements(
        &self,
        resource: &str,
        now: u64,
    ) -> Result<Vec<NodeEndpointAdvertisement>> {
        validate_resource(resource)?;
        if self.endpoint_routes_globally_quarantined(now)? {
            return Ok(Vec::new());
        }
        let mut advertisements = Vec::new();
        for peer in self.peers()? {
            if peer.revoked {
                continue;
            }
            for advertisement in self.endpoint_advertisements(&peer.node_id)? {
                if advertisement.resource != resource
                    || validate_advertisement(&advertisement, &peer, now).is_err()
                {
                    continue;
                }
                if self.endpoint_revision_is_quarantined(
                    &peer.node_id,
                    &advertisement.resource,
                    advertisement.sequence,
                    now,
                )? {
                    continue;
                }
                advertisements.push(advertisement);
                if advertisements.len() > MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE {
                    bail!("node endpoint response exceeds its advertisement limit")
                }
            }
        }
        advertisements.sort_by(|left, right| {
            left.node_id
                .cmp(&right.node_id)
                .then(left.endpoint.cmp(&right.endpoint))
        });
        Ok(advertisements)
    }

    fn endpoint_observation(
        &self,
        peer: &NodePeer,
        resource: &str,
        now: u64,
    ) -> Result<Option<EndpointLatencyObservation>> {
        let key = endpoint_observation_key(&peer.node_id, &peer.identity_public_key, resource);
        let Some(value) = self.store()?.get(ENDPOINT_OBSERVATIONS_NAMESPACE, &key)? else {
            return Ok(None);
        };
        let observation: EndpointLatencyObservation = serde_json::from_str(&value)?;
        if observation.measured_at_unix_seconds > now
            || now.saturating_sub(observation.measured_at_unix_seconds)
                > MAX_ENDPOINT_OBSERVATION_AGE_SECONDS
        {
            return Ok(None);
        }
        Ok(Some(observation))
    }

    fn upsert_endpoint_advertisement(
        &self,
        advertisement: NodeEndpointAdvertisement,
    ) -> Result<bool> {
        Ok(self.upsert_endpoint_advertisements(vec![advertisement])? > 0)
    }

    async fn relay_endpoint_advertisement(
        &self,
        advertisement: &NodeEndpointAdvertisement,
    ) -> Result<serde_json::Value> {
        let store = self.store()?;
        let mut targets = Vec::new();
        for peer in self
            .peers()?
            .into_iter()
            .filter(|peer| !peer.revoked && peer.node_id != advertisement.node_id)
        {
            if store
                .get(TRANSPORT_CONFIG_NAMESPACE, &peer.node_id)?
                .is_some()
            {
                targets.push(peer.node_id);
            }
        }
        let skipped_capacity = targets.len().saturating_sub(MAX_ENDPOINT_PROBES);
        targets.truncate(MAX_ENDPOINT_PROBES);
        let payload = serde_json::to_value(advertisement)?;
        let mut remaining = targets.into_iter();
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..MAX_CONCURRENT_ENDPOINT_PROBES {
            spawn_endpoint_relay(
                &mut workers,
                &mut remaining,
                store.clone(),
                self.secrets.clone(),
                self.transport.clone(),
                payload.clone(),
            );
        }

        let mut results = Vec::new();
        while let Some(result) = workers.join_next().await {
            let (node_id, delivered) = result.context("endpoint relay worker terminated")?;
            results.push(serde_json::json!({
                "node_id": node_id,
                "delivered": delivered,
            }));
            spawn_endpoint_relay(
                &mut workers,
                &mut remaining,
                store.clone(),
                self.secrets.clone(),
                self.transport.clone(),
                payload.clone(),
            );
        }
        results.sort_by(|left, right| left["node_id"].as_str().cmp(&right["node_id"].as_str()));
        let delivered = results
            .iter()
            .filter(|result| result["delivered"] == true)
            .count();
        let complete = skipped_capacity == 0 && delivered == results.len();
        Ok(serde_json::json!({
            "attempted": results.len(),
            "delivered": delivered,
            "skipped_capacity": skipped_capacity,
            "complete": complete,
            "results": results,
        }))
    }

    /// Atomically validate and persist a peer's complete discovery reply. A conflicting revision
    /// late in the batch must not leave earlier resources imported from the same response.
    fn upsert_endpoint_advertisements(
        &self,
        advertisements: Vec<NodeEndpointAdvertisement>,
    ) -> Result<usize> {
        if advertisements.is_empty() {
            return Ok(0);
        }

        let mut grouped = BTreeMap::<(String, String), Vec<NodeEndpointAdvertisement>>::new();
        for advertisement in advertisements {
            validate_node_id(&advertisement.node_id)?;
            validate_resource(&advertisement.resource)?;
            grouped
                .entry((
                    advertisement.node_id.clone(),
                    advertisement.resource.clone(),
                ))
                .or_default()
                .push(advertisement);
        }

        let mut updates = BTreeMap::<String, Vec<NodeEndpointAdvertisement>>::new();
        let mut batch_conflicts = BTreeMap::<(String, String), EndpointConflict>::new();
        for ((node_id, resource), candidates) in grouped {
            let Some(first) = candidates.first() else {
                continue;
            };
            if candidates.iter().all(|candidate| candidate == first) {
                updates.entry(node_id).or_default().push(first.clone());
                continue;
            }

            if candidates.iter().any(|candidate| candidate.version < 2) {
                bail!("peer returned duplicate legacy endpoint advertisements")
            }

            let highest_sequence = candidates
                .iter()
                .map(|candidate| candidate.sequence)
                .max()
                .expect("non-empty endpoint candidate group");
            let highest = candidates
                .iter()
                .filter(|candidate| candidate.sequence == highest_sequence)
                .collect::<Vec<_>>();
            if highest.iter().any(|candidate| *candidate != highest[0]) {
                batch_conflicts.insert(
                    (node_id, resource.clone()),
                    EndpointConflict {
                        resource,
                        sequence: highest_sequence,
                        expires_at_unix_seconds: highest
                            .iter()
                            .map(|candidate| candidate.expires_at_unix_seconds)
                            .max()
                            .unwrap_or_default(),
                    },
                );
                continue;
            }

            updates
                .entry(node_id)
                .or_default()
                .push((*highest[0]).clone());
        }

        let store = self.store()?;
        let now = now_unix_seconds()?;
        let (imported, quarantined, globally_quarantined) = store.transaction(|transaction| {
            let mut conflicts = batch_conflicts;
            for (node_id, incoming) in &updates {
                let value = transaction.query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '[]')",
                    (ENDPOINTS_NAMESPACE, node_id),
                    |row| row.get::<_, String>(0),
                )?;
                let entries: Vec<NodeEndpointAdvertisement> =
                    serde_json::from_str(&value).context("stored endpoint inventory is invalid")?;
                for advertisement in incoming {
                    if advertisement.version < 2 {
                        continue;
                    }
                    let marker_key = endpoint_conflict_key(node_id, &advertisement.resource);
                    let marker_exists = transaction.query_row(
                        "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                        (ENDPOINT_CONFLICTS_NAMESPACE, &marker_key),
                        |row| row.get::<_, bool>(0),
                    )?;
                    if marker_exists {
                        let marker_value = transaction.query_row(
                            "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                            (ENDPOINT_CONFLICTS_NAMESPACE, &marker_key),
                            |row| row.get::<_, String>(0),
                        )?;
                        let marker = serde_json::from_str::<EndpointConflict>(&marker_value)
                            .context("stored endpoint conflict marker is invalid")?;
                        if marker.resource != advertisement.resource || marker.sequence == 0 {
                            bail!("stored endpoint conflict marker does not match its key")
                        }
                        if advertisement.sequence <= marker.sequence {
                            conflicts.insert((node_id.clone(), advertisement.resource.clone()), marker);
                            continue;
                        }
                    }
                    if let Some(existing) = entries.iter().find(|entry| {
                        entry.resource == advertisement.resource
                            && entry.version >= 2
                            && entry.sequence == advertisement.sequence
                            && *entry != advertisement
                    }) {
                        conflicts.insert(
                            (node_id.clone(), advertisement.resource.clone()),
                            EndpointConflict {
                                resource: advertisement.resource.clone(),
                                sequence: advertisement.sequence,
                                expires_at_unix_seconds: existing
                                    .expires_at_unix_seconds
                                    .max(advertisement.expires_at_unix_seconds),
                            },
                        );
                    }
                }
            }

            if !conflicts.is_empty() {
                // The marker is a per-resource high-water tombstone. A later-arriving batch can
                // itself equivocate at a lower sequence than an existing marker, so never let
                // that batch lower the quarantine watermark.
                let mut effective_conflicts = BTreeMap::new();
                for ((node_id, resource), incoming) in &conflicts {
                    let key = endpoint_conflict_key(node_id, resource);
                    let previous = transaction.query_row(
                        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                        (ENDPOINT_CONFLICTS_NAMESPACE, &key),
                        |row| row.get::<_, String>(0),
                    )?;
                    let marker = if !previous.is_empty() {
                        let previous = serde_json::from_str::<EndpointConflict>(&previous)
                            .context("stored endpoint conflict marker is invalid")?;
                        if previous.resource != *resource || previous.sequence == 0 {
                            bail!("stored endpoint conflict marker does not match its key")
                        }
                        EndpointConflict {
                            resource: resource.clone(),
                            sequence: previous.sequence.max(incoming.sequence),
                            expires_at_unix_seconds: previous
                                .expires_at_unix_seconds
                                .max(incoming.expires_at_unix_seconds),
                        }
                    } else {
                        incoming.clone()
                    };
                    effective_conflicts.insert((node_id.clone(), resource.clone()), marker);
                }
                let conflicts = effective_conflicts;
                let mut inventories = BTreeMap::<String, Vec<NodeEndpointAdvertisement>>::new();
                let mut global_quarantine_required = false;
                for ((node_id, resource), marker) in &conflicts {
                    if !inventories.contains_key(node_id) {
                        let value = transaction.query_row(
                            "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '[]')",
                            (ENDPOINTS_NAMESPACE, node_id),
                            |row| row.get::<_, String>(0),
                        )?;
                        inventories.insert(
                            node_id.clone(),
                            serde_json::from_str(&value)
                                .context("stored endpoint inventory is invalid")?,
                        );
                    }
                    let inventory = inventories.get_mut(node_id).expect("inventory inserted");
                    inventory.retain(|entry| &entry.resource != resource);
                    let key = endpoint_conflict_key(node_id, resource);
                    let exists = transaction.query_row(
                        "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                        (ENDPOINT_CONFLICTS_NAMESPACE, &key),
                        |row| row.get::<_, bool>(0),
                    )?;
                    let count = transaction.query_row(
                        "SELECT COUNT(*) FROM kv WHERE namespace=?1",
                        [ENDPOINT_CONFLICTS_NAMESPACE],
                        |row| row.get::<_, i64>(0),
                    )?;
                    if !exists && count >= MAX_ENDPOINT_CONFLICTS {
                        // Do not roll this transaction back: that would restore the contested
                        // route and leave it selectable merely because the bounded per-resource
                        // marker table is full. A short global route quarantine is fail-closed
                        // and naturally outlives every signed endpoint lease that could be in
                        // conflict, including the allowed issue-time skew.
                        global_quarantine_required = true;
                        continue;
                    }
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                        (ENDPOINT_CONFLICTS_NAMESPACE, key, serde_json::to_string(marker)?),
                    )?;
                }
                for (node_id, inventory) in inventories {
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                        (ENDPOINTS_NAMESPACE, node_id, serde_json::to_string(&inventory)?),
                    )?;
                }
                if global_quarantine_required {
                    let global = GlobalEndpointQuarantine {
                        expires_at_unix_seconds: now
                            .saturating_add(MAX_ENDPOINT_LIFETIME_SECONDS)
                            .saturating_add(30),
                        reason: "per-resource conflict quarantine capacity reached".into(),
                    };
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,'active',?2) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                        (
                            ENDPOINT_QUARANTINE_CONTROL_NAMESPACE,
                            serde_json::to_string(&global)?,
                        ),
                    )?;
                }
                return Ok((0, conflicts.len(), global_quarantine_required));
            }

            let mut imported = 0usize;
            for (node_id, advertisements) in &updates {
                let value = transaction.query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '[]')",
                    (ENDPOINTS_NAMESPACE, node_id),
                    |row| row.get::<_, String>(0),
                )?;
                let mut entries: Vec<NodeEndpointAdvertisement> =
                    serde_json::from_str(&value).context("stored endpoint inventory is invalid")?;
                // Expired advertisements are ignored by selection and by remote listings, but
                // retaining them forever lets a peer that has published 256 distinct, temporary
                // resources exhaust its inventory permanently. Prune only after the conflict
                // scan above, so an expired signed revision cannot hide equivocation at the same
                // sequence number.
                retain_unexpired_endpoint_advertisements(&mut entries, now);

                for advertisement in advertisements {
                    if advertisement.version >= 2 {
                        transaction.execute(
                            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                            (
                                ENDPOINT_CONFLICTS_NAMESPACE,
                                endpoint_conflict_key(node_id, &advertisement.resource),
                            ),
                        )?;
                    }
                    if merge_endpoint_advertisement(&mut entries, advertisement.clone())? {
                        imported += 1;
                    }
                }

                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (
                        ENDPOINTS_NAMESPACE,
                        node_id,
                        serde_json::to_string(&entries)?,
                    ),
                )?;
            }
            Ok((imported, 0, false))
        })?;
        if quarantined > 0 {
            if globally_quarantined {
                tracing::warn!(
                    conflicts = quarantined,
                    "endpoint revision conflict activated global fail-closed quarantine because per-resource markers are full"
                );
            }
            bail!("{quarantined} endpoint revision conflict(s) quarantined")
        }
        Ok(imported)
    }

    fn persist_local_endpoint_advertisement(
        &self,
        advertisement: NodeEndpointAdvertisement,
        identity_key: &VerifyingKey,
        now: u64,
    ) -> Result<()> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before publishing an endpoint")?;
        if advertisement.node_id != configuration.local_node_id {
            bail!("local endpoint advertisement has a different node identity")
        }
        let local_peer = NodePeer {
            node_id: configuration.local_node_id,
            identity_public_key: hex_encode(&identity_key.to_bytes()),
            revoked: false,
        };
        validate_advertisement(&advertisement, &local_peer, now)?;
        self.upsert_endpoint_advertisements(vec![advertisement])?;
        Ok(())
    }

    fn endpoint_candidates(&self, resource: &str, now: u64) -> Result<Vec<serde_json::Value>> {
        validate_resource(resource)?;
        if self.endpoint_routes_globally_quarantined(now)? {
            return Ok(Vec::new());
        }
        let mut candidates = Vec::new();
        for peer in self.peers()? {
            if peer.revoked {
                continue;
            }
            // Re-verify the persisted hint at selection time. In particular, a peer that was
            // removed and re-enrolled under a new identity must not inherit cached routes signed
            // by its previous key.
            for advertisement in self.endpoint_advertisements(&peer.node_id)? {
                if advertisement.resource == resource
                    && validate_advertisement(&advertisement, &peer, now).is_ok()
                {
                    if self.endpoint_revision_is_quarantined(
                        &peer.node_id,
                        &advertisement.resource,
                        advertisement.sequence,
                        now,
                    )? {
                        continue;
                    }
                    let observation =
                        self.endpoint_observation(&peer, resource, now)?
                            .filter(|observation| {
                                observation.reachable
                                    || now.saturating_sub(observation.measured_at_unix_seconds)
                                        <= MAX_FAILED_ENDPOINT_RETRY_SECONDS
                            });
                    if observation
                        .as_ref()
                        .is_some_and(|observation| !observation.reachable)
                    {
                        continue;
                    }
                    let (measured, latency_millis, latency_source) = observation.map_or_else(
                        || (false, advertisement.latency_millis, "advertised"),
                        |observation| (true, observation.latency_millis, "measured"),
                    );
                    let mut value = serde_json::to_value(advertisement)?;
                    value["selection_latency_millis"] = serde_json::json!(latency_millis);
                    value["latency_source"] = serde_json::json!(latency_source);
                    candidates.push((measured, latency_millis, value));
                }
            }
        }
        candidates.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then(left.1.cmp(&right.1))
                .then(left.2["node_id"].as_str().cmp(&right.2["node_id"].as_str()))
        });
        Ok(candidates.into_iter().map(|(_, _, value)| value).collect())
    }

    fn select_endpoint(&self, resource: &str, now: u64) -> Result<Option<serde_json::Value>> {
        Ok(self.endpoint_candidates(resource, now)?.into_iter().next())
    }

    async fn refresh_endpoint_routes_if_needed(&self, resource: &str) -> Result<()> {
        validate_resource(resource)?;
        if self.transport.is_none()
            || self.endpoint_routes_globally_quarantined(now_unix_seconds()?)?
        {
            return Ok(());
        }
        let candidates = self.endpoint_candidates(resource, now_unix_seconds()?)?;
        let needs_refresh = candidates.is_empty()
            || candidates
                .iter()
                .any(|candidate| candidate["latency_source"] != "measured");
        if needs_refresh {
            self.discover_endpoint_advertisements(resource).await?;
            self.measure_endpoint_latencies(resource).await?;
        }
        Ok(())
    }

    /// Preserve one app route per authenticated subject and resource for fifteen minutes. The
    /// route remains sticky while its signed advertisement and reachability observation remain
    /// valid. Expiry, withdrawal, revocation, identity conflict or a failed probe causes immediate
    /// reselection from the current eligible endpoints.
    #[cfg(test)]
    fn select_sticky_endpoint(
        &self,
        resource: &str,
        subject_id: uuid::Uuid,
        now: u64,
    ) -> Result<Option<serde_json::Value>> {
        self.select_sticky_endpoint_excluding_for_client(
            resource,
            subject_id,
            now,
            &BTreeSet::new(),
            None,
        )
    }

    fn select_sticky_endpoint_excluding_for_client(
        &self,
        resource: &str,
        subject_id: uuid::Uuid,
        now: u64,
        excluded_node_ids: &BTreeSet<String>,
        source_ip: Option<&str>,
    ) -> Result<Option<serde_json::Value>> {
        validate_app_resource(resource)?;
        let valid_candidates = self
            .endpoint_candidates(resource, now)?
            .into_iter()
            .filter(|candidate| {
                candidate["node_id"]
                    .as_str()
                    .is_some_and(|node_id| !excluded_node_ids.contains(node_id))
            })
            .collect::<Vec<_>>();
        let candidates = latency_eligible_endpoint_candidates(valid_candidates.clone());
        let Some(fallback) = candidates.first().cloned() else {
            let key = endpoint_affinity_key_for_client(subject_id, resource, source_ip);
            self.store()?.delete(ENDPOINT_AFFINITY_NAMESPACE, &key)?;
            return Ok(None);
        };
        let key = endpoint_affinity_key_for_client(subject_id, resource, source_ip);
        // Existing sessions remain on any still-valid and reachable route even when a new
        // session would fall outside the latency envelope. Only new assignments use the
        // narrower pool; this avoids moving active users just because a measurement shifted.
        let sticky_candidate_nodes: BTreeMap<&str, &serde_json::Value> = valid_candidates
            .iter()
            .filter_map(|candidate| candidate["node_id"].as_str().map(|id| (id, candidate)))
            .collect();
        let balanced_node_ids: BTreeSet<&str> = candidates
            .iter()
            .filter_map(|candidate| candidate["node_id"].as_str())
            .collect();
        self.store()?.transaction(|transaction| {
            let exists = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                (ENDPOINT_AFFINITY_NAMESPACE, &key),
                |row| row.get::<_, bool>(0),
            )?;
            if exists {
                let value = transaction.query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_AFFINITY_NAMESPACE, &key),
                    |row| row.get::<_, String>(0),
                )?;
                if let Ok(existing) = serde_json::from_str::<EndpointAffinity>(&value)
                    && existing.resource == resource
                    && existing.expires_at_unix_seconds > now
                    && let Some(candidate) =
                        sticky_candidate_nodes.get(existing.node_id.as_str())
                {
                    return Ok(Some((*candidate).clone()));
                }
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_AFFINITY_NAMESPACE, &key),
                )?;
            }

            // Affinity is a convenience cache. Keep it bounded and evict expired or malformed
            // entries before adding a new subject/resource pair.
            let mut statement = transaction
                .prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
            let entries = statement
                .query_map([ENDPOINT_AFFINITY_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(statement);
            let mut active_affinities = BTreeMap::<String, i64>::new();
            for (stored_key, stored_value) in entries {
                let affinity = serde_json::from_str::<EndpointAffinity>(&stored_value);
                let expired = affinity
                    .as_ref()
                    .map(|value| value.expires_at_unix_seconds <= now)
                    .unwrap_or(true);
                if expired {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (ENDPOINT_AFFINITY_NAMESPACE, stored_key),
                    )?;
                } else if let Ok(affinity) = affinity
                    && affinity.resource == resource
                    && balanced_node_ids.contains(affinity.node_id.as_str())
                {
                    *active_affinities.entry(affinity.node_id).or_default() += 1;
                }
            }
            let count = transaction.query_row(
                "SELECT COUNT(*) FROM kv WHERE namespace=?1",
                [ENDPOINT_AFFINITY_NAMESPACE],
                |row| row.get::<_, i64>(0),
            )?;
            // Choose the lowest assigned-affinity load relative to the node's signed,
            // operator-configured capacity weight. Ties prefer lower latency, then a stable
            // subject/node hash; existing sessions remain sticky regardless of later weights.
            let selected = candidates
                .iter()
                .min_by(|left, right| {
                    let left_id = left["node_id"].as_str().unwrap_or_default();
                    let right_id = right["node_id"].as_str().unwrap_or_default();
                    let left_load = active_affinities
                        .get(left_id)
                        .copied()
                        .unwrap_or_default() as u64;
                    let right_load = active_affinities
                        .get(right_id)
                        .copied()
                        .unwrap_or_default() as u64;
                    let left_weight = left["capacity_weight"].as_u64().unwrap_or(1).max(1);
                    let right_weight = right["capacity_weight"].as_u64().unwrap_or(1).max(1);
                    (left_load * right_weight)
                        .cmp(&(right_load * left_weight))
                        .then(
                            left["selection_latency_millis"]
                                .as_u64()
                                .cmp(&right["selection_latency_millis"].as_u64()),
                        )
                        .then_with(|| {
                            endpoint_affinity_tie_break(subject_id, resource, right_id).cmp(
                                &endpoint_affinity_tie_break(subject_id, resource, left_id),
                            )
                        })
                })
                .cloned()
                .unwrap_or(fallback);
            let selected_node_id = selected["node_id"]
                .as_str()
                .context("selected endpoint has no node identity")?
                .to_owned();
            let affinity = EndpointAffinity {
                resource: resource.to_owned(),
                node_id: selected_node_id,
                expires_at_unix_seconds: now.saturating_add(ENDPOINT_AFFINITY_LIFETIME_SECONDS),
            };
            if count < MAX_ENDPOINT_AFFINITIES {
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (ENDPOINT_AFFINITY_NAMESPACE, key, serde_json::to_string(&affinity)?),
                )?;
            }
            Ok(Some(selected))
        })
    }

    async fn measure_endpoint_latencies(&self, resource: &str) -> Result<serde_json::Value> {
        validate_resource(resource)?;
        let now = now_unix_seconds()?;
        // Reserve a durable generation before launching probes. Concurrent batches can complete
        // out of order; persisting their results by completion time alone lets a slow, older
        // failure overwrite a newer successful observation and incorrectly eject a live route.
        let probe_sequence = next_endpoint_probe_sequence(&self.store()?)?;
        let mut eligible = Vec::new();
        for peer in self.peers()? {
            // A signed app URL can be discovered through another peer without a direct node
            // control transport. That leaves the endpoint usable by clients, but unmeasured;
            // absence of a control channel is not evidence that the app node is unreachable.
            if peer.revoked
                || self
                    .store()?
                    .get(TRANSPORT_CONFIG_NAMESPACE, &peer.node_id)?
                    .is_none()
            {
                continue;
            }
            let advertisements = self.endpoint_advertisements(&peer.node_id)?;
            if advertisements.iter().any(|advertisement| {
                advertisement.resource == resource
                    && validate_advertisement(advertisement, &peer, now).is_ok()
            }) {
                eligible.push(peer.node_id);
            }
        }
        if eligible.len() > MAX_ENDPOINT_PROBES {
            bail!("endpoint discovery exceeds the configured peer limit")
        }

        let store = self.store()?;
        let secrets = self.secrets.clone();
        let transport = self.transport.clone();
        let probe_semaphore = self.probe_semaphore.clone();
        let mut remaining = eligible.into_iter();
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..MAX_CONCURRENT_ENDPOINT_PROBES {
            spawn_endpoint_probe(
                &mut workers,
                &mut remaining,
                store.clone(),
                secrets.clone(),
                transport.clone(),
                probe_semaphore.clone(),
            );
        }

        let mut observations = Vec::new();
        while let Some(result) = workers.join_next().await {
            let (node_id, result) = result.context("endpoint probe worker terminated")?;
            let peer = self.peer(&node_id)?;
            let observation_key =
                endpoint_observation_key(&peer.node_id, &peer.identity_public_key, resource);
            match result {
                Ok(latency_millis) => {
                    let observation = EndpointLatencyObservation {
                        probe_sequence,
                        measured_at_unix_seconds: now,
                        latency_millis,
                        reachable: true,
                    };
                    persist_endpoint_observation(&store, &observation_key, &observation, now)?;
                    observations.push(serde_json::json!({
                        "node_id": node_id,
                        "reachable": true,
                        "latency_millis": latency_millis,
                    }));
                }
                Err(_) => {
                    let observation = EndpointLatencyObservation {
                        probe_sequence,
                        measured_at_unix_seconds: now,
                        latency_millis: 0,
                        reachable: false,
                    };
                    persist_endpoint_observation(&store, &observation_key, &observation, now)?;
                    observations.push(serde_json::json!({
                        "node_id": node_id,
                        "reachable": false,
                    }));
                }
            }
            spawn_endpoint_probe(
                &mut workers,
                &mut remaining,
                store.clone(),
                secrets.clone(),
                transport.clone(),
                probe_semaphore.clone(),
            );
        }
        observations
            .sort_by(|left, right| left["node_id"].as_str().cmp(&right["node_id"].as_str()));
        Ok(serde_json::json!({
            "resource": resource,
            "observations": observations,
            "fresh_for_seconds": MAX_ENDPOINT_OBSERVATION_AGE_SECONDS,
        }))
    }

    async fn discover_endpoint_advertisements(&self, resource: &str) -> Result<serde_json::Value> {
        validate_resource(resource)?;
        let local_node_id = self
            .configuration()?
            .context("nodes.core must be configured before endpoint discovery")?
            .local_node_id;
        let store = self.store()?;
        let mut configured_peers = Vec::new();
        for peer in self.peers()? {
            if peer.revoked || peer.node_id == local_node_id {
                continue;
            }
            if store
                .get(TRANSPORT_CONFIG_NAMESPACE, &peer.node_id)?
                .is_some()
            {
                configured_peers.push(peer.node_id);
            }
        }
        if configured_peers.len() > MAX_ENDPOINT_PROBES {
            bail!("endpoint discovery exceeds the configured peer limit")
        }

        let mut remaining = configured_peers.into_iter();
        let mut workers = tokio::task::JoinSet::new();
        let concurrency = MAX_CONCURRENT_ENDPOINT_PROBES.min(MAX_ENDPOINT_PROBES);
        for _ in 0..concurrency {
            spawn_endpoint_discovery(
                &mut workers,
                &mut remaining,
                store.clone(),
                self.secrets.clone(),
                self.transport.clone(),
                resource.to_owned(),
            );
        }

        let mut discovered = 0usize;
        let mut results = Vec::new();
        while let Some(result) = workers.join_next().await {
            let (peer_id, response) = result.context("endpoint discovery worker terminated")?;
            let outcome = match response {
                Ok(advertisements) => {
                    if discovered.saturating_add(advertisements.len())
                        > MAX_ENDPOINT_ADVERTISEMENTS_PER_DISCOVERY
                    {
                        json!({
                            "node_id": peer_id,
                            "success": false,
                            "reason": "discovery advertisement limit exceeded",
                        })
                    } else {
                        let validated = advertisements
                            .into_iter()
                            .map(|advertisement| {
                                if advertisement.resource != resource {
                                    bail!("peer returned an advertisement for another resource")
                                }
                                let peer = self.peer(&advertisement.node_id)?;
                                validate_advertisement(&advertisement, &peer, now_unix_seconds()?)?;
                                Ok(advertisement)
                            })
                            .collect::<Result<Vec<_>>>();
                        match validated {
                            Ok(advertisements) => {
                                match self.upsert_endpoint_advertisements(advertisements.clone()) {
                                    Ok(imported) => {
                                        discovered += imported;
                                        json!({
                                            "node_id": peer_id,
                                            "success": true,
                                            "advertisements": advertisements.len(),
                                            "imported": imported,
                                        })
                                    }
                                    Err(_) => json!({
                                        "node_id": peer_id,
                                        "success": false,
                                        "reason": "peer returned a stale or conflicting endpoint revision",
                                    }),
                                }
                            }
                            Err(_) => json!({
                                "node_id": peer_id,
                                "success": false,
                                "reason": "peer returned an invalid or untrusted endpoint advertisement",
                            }),
                        }
                    }
                }
                Err(_) => json!({
                    "node_id": peer_id,
                    "success": false,
                    "reason": "peer endpoint discovery failed",
                }),
            };
            results.push(outcome);
            spawn_endpoint_discovery(
                &mut workers,
                &mut remaining,
                store.clone(),
                self.secrets.clone(),
                self.transport.clone(),
                resource.to_owned(),
            );
        }
        results.sort_by(|left, right| left["node_id"].as_str().cmp(&right["node_id"].as_str()));
        let complete = !results.is_empty()
            && results
                .iter()
                .all(|result| result["success"].as_bool() == Some(true));
        Ok(json!({
            "resource": resource,
            "peers_queried": results.len(),
            "advertisements_imported": discovered,
            "complete": complete,
            "results": results,
        }))
    }

    fn known_endpoint_discovery_resources(&self) -> Result<Vec<String>> {
        let store = self.store()?;
        let peers = self.peers()?;
        let mut resources = BTreeSet::new();
        let mut peers_with_transport = 0usize;
        for peer in peers {
            if peer.revoked
                || store
                    .get(TRANSPORT_CONFIG_NAMESPACE, &peer.node_id)?
                    .is_none()
            {
                continue;
            }
            peers_with_transport += 1;
            if peers_with_transport > MAX_ENDPOINT_PROBES {
                break;
            }
            for advertisement in self.endpoint_advertisements(&peer.node_id)? {
                // Expired and quarantined records still identify a resource worth refreshing.
                // They are never returned as routes: this list is only a bounded query hint for
                // peers whose identity and transport have already been configured locally.
                if validate_resource(&advertisement.resource).is_err() {
                    continue;
                }
                resources.insert(advertisement.resource);
            }
        }
        let resources = resources.into_iter().collect::<Vec<_>>();
        if resources.len() <= MAX_AUTOMATIC_ENDPOINT_DISCOVERY_RESOURCES {
            return Ok(resources);
        }

        // Keep each event-driven refresh bounded without permanently starving resources after
        // the lexicographically first batch. The cursor is only a scheduling hint; every result
        // is still signature-validated before it can become a route.
        let cursor = store
            .get(
                ENDPOINT_DISCOVERY_CURSOR_NAMESPACE,
                ENDPOINT_DISCOVERY_CURSOR_KEY,
            )?
            .unwrap_or_default();
        let start = resources.partition_point(|resource| resource.as_str() <= cursor.as_str());
        let selected = resources
            .iter()
            .cycle()
            .skip(start)
            .take(MAX_AUTOMATIC_ENDPOINT_DISCOVERY_RESOURCES)
            .cloned()
            .collect::<Vec<_>>();
        if let Some(last) = selected.last() {
            store.put(
                ENDPOINT_DISCOVERY_CURSOR_NAMESPACE,
                ENDPOINT_DISCOVERY_CURSOR_KEY,
                last,
            )?;
        }
        Ok(selected)
    }

    async fn discover_known_endpoint_resources(&self) -> (bool, bool) {
        let resources = match self.known_endpoint_discovery_resources() {
            Ok(resources) => resources,
            Err(error) => {
                tracing::warn!(%error, "could not enumerate known node endpoint resources after a membership event");
                // The state read failed, rather than returning an empty inventory. Retry at a
                // bounded backoff so a temporary SQLite error does not strand discovery until
                // the next membership event.
                return (true, false);
            }
        };
        if resources.is_empty() {
            return (false, true);
        }
        let mut complete = true;
        for resource in resources {
            match self.discover_endpoint_advertisements(&resource).await {
                Ok(result) if result["complete"] == true => {}
                Ok(result) => {
                    complete = false;
                    tracing::debug!(
                        resource = %resource,
                        peers_queried = result["peers_queried"].as_u64().unwrap_or_default(),
                        "event-driven node endpoint discovery was partial"
                    );
                }
                Err(error) => {
                    complete = false;
                    tracing::debug!(%resource, %error, "event-driven node endpoint discovery failed");
                }
            }
        }
        (true, complete)
    }

    fn endpoint_discovery_retry_delay(
        has_resources: bool,
        complete: bool,
        backoff: u64,
    ) -> Option<Duration> {
        if !has_resources {
            return None;
        }
        let seconds = if complete {
            MAX_ENDPOINT_LIFETIME_SECONDS.saturating_sub(ENDPOINT_DISCOVERY_REFRESH_MARGIN_SECONDS)
        } else {
            backoff.clamp(1, MAX_ENDPOINT_DISCOVERY_RETRY_SECONDS)
        };
        Some(Duration::from_secs(seconds))
    }

    async fn wait_for_endpoint_discovery_retry(deadline: Option<tokio::time::Instant>) {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    }

    async fn endpoint_discovery_until_shutdown<F, T>(
        shutdown: &mut tokio::sync::oneshot::Receiver<()>,
        work: F,
    ) -> Option<T>
    where
        F: std::future::Future<Output = T>,
    {
        tokio::select! {
            biased;
            _ = shutdown => None,
            result = work => Some(result),
        }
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

    fn report_app_proxy_transport_failure(&self, node_id: &str, resource: &str) -> Result<bool> {
        validate_node_id(node_id)?;
        validate_app_resource(resource)?;
        let peer = self.peer(node_id)?;
        if peer.revoked {
            return Ok(false);
        }
        let now = now_unix_seconds()?;
        let has_current_advertisement =
            self.endpoint_advertisements(node_id)?
                .iter()
                .any(|advertisement| {
                    advertisement.resource == resource
                        && validate_advertisement(advertisement, &peer, now).is_ok()
                });
        if !has_current_advertisement {
            return Ok(false);
        }
        let observation_key =
            endpoint_observation_key(node_id, &peer.identity_public_key, resource);
        persist_endpoint_transport_failure_observation(&self.store()?, &observation_key, now)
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

    fn next_endpoint_sequence(&self, node_id: &str, resource: &str) -> Result<u64> {
        let state = self.store()?;
        let key = format!("{node_id}/{resource}");
        state.transaction(|transaction| {
            let previous = transaction
                .query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                    (ENDPOINT_SEQUENCE_NAMESPACE, &key),
                    |row| row.get::<_, String>(0),
                )?
                .parse::<u64>()
                .context("stored node endpoint sequence is invalid")?;
            let next = previous
                .checked_add(1)
                .context("node endpoint sequence is exhausted")?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (ENDPOINT_SEQUENCE_NAMESPACE, &key, next.to_string()),
            )?;
            Ok(next)
        })
    }

    fn reserve_policy_export_sequence(&self, requested: Option<u64>) -> Result<u64> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before synchronizing policy")?;
        if configuration.mode != NodeMode::MasterSlave
            || configuration.master_node_id.as_deref() != Some(&configuration.local_node_id)
        {
            bail!("only the configured primary may synchronize policy")
        }
        let store = self.store()?;
        store.transaction(|transaction| {
            let previous = transaction
                .query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                    (POLICY_EXPORT_SEQUENCE_NAMESPACE, &configuration.local_node_id),
                    |row| row.get::<_, String>(0),
                )?
                .parse::<u64>()
                .context("stored policy export sequence is invalid")?;
            let next = match requested {
                Some(sequence) if sequence > previous => sequence,
                Some(_) => bail!("policy export sequence must increase monotonically"),
                None => previous
                    .checked_add(1)
                    .context("policy export sequence is exhausted")?,
            };
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (
                    POLICY_EXPORT_SEQUENCE_NAMESPACE,
                    &configuration.local_node_id,
                    next.to_string(),
                ),
            )?;
            Ok(next)
        })
    }

    fn current_policy_revision(&self) -> Result<u64> {
        PolicyEngine::new(self.store()?).revision()
    }

    fn is_local_primary(&self) -> Result<bool> {
        let Some(configuration) = self.configuration()? else {
            return Ok(false);
        };
        Ok(configuration.mode == NodeMode::MasterSlave
            && configuration.master_node_id.as_deref() == Some(&configuration.local_node_id))
    }

    fn policy_replication_pending(&self) -> Result<bool> {
        if !self.is_local_primary()? {
            return Ok(false);
        }
        let store = self.store()?;
        let Some(acknowledged) =
            store.get(POLICY_REPLICATION_ACK_NAMESPACE, POLICY_REPLICATION_ACK_KEY)?
        else {
            return Ok(true);
        };
        let acknowledged = acknowledged
            .parse::<u64>()
            .context("stored policy replication acknowledgment is invalid")?;
        if self.current_policy_revision()? != acknowledged {
            return Ok(true);
        }
        let Some(acknowledged_topology) = store.get(
            POLICY_REPLICATION_ACK_NAMESPACE,
            POLICY_REPLICATION_TOPOLOGY_KEY,
        )?
        else {
            // Older versions only checkpointed the policy revision. Reconcile once after upgrade
            // so a peer added while the daemon was stopped cannot miss the current ACL snapshot.
            return Ok(true);
        };
        Ok(self.policy_replication_topology_digest()? != acknowledged_topology)
    }

    fn policy_replication_topology_digest(&self) -> Result<String> {
        let state = self.store()?;
        let configuration = self.configuration()?;
        let mut members = Vec::new();
        for peer in self.peers()? {
            let transport = state
                .get(TRANSPORT_CONFIG_NAMESPACE, &peer.node_id)?
                .map(|value| serde_json::from_str::<NodeTransportConfiguration>(&value))
                .transpose()?;
            members.push((peer, transport));
        }
        let encoded = serde_json::to_vec(&(configuration, members))?;
        Ok(hex_encode(&Sha256::digest(encoded)))
    }

    fn publish_nodes_changed(&self) {
        let Ok(events) = self.events.read() else {
            return;
        };
        if let Some(events) = events.as_ref() {
            events.publish(Event::new(
                NODES_CHANGED_TOPIC,
                "nodes.core",
                serde_json::json!({}),
            ));
        }
    }

    /// Remove ACL rules and the sequence checkpoint copied from a no-longer-trusted primary.
    /// The policy engine keeps this ACL replacement atomic and emits its normal revision event.
    fn clear_replicated_policy(&self, authority_node_id: &str) -> Result<()> {
        PolicyEngine::new(self.store()?)
            .remove_replicated_policy_authority(authority_node_id, false)
    }

    fn policy_snapshot_quarantine(&self) -> Result<serde_json::Value> {
        let Some(configuration) = self.configuration()? else {
            return Ok(serde_json::Value::Null);
        };
        if configuration.mode != NodeMode::MasterSlave
            || configuration.master_node_id.as_deref() == Some(&configuration.local_node_id)
        {
            return Ok(serde_json::Value::Null);
        }
        let Some(authority_node_id) = configuration.master_node_id else {
            return Ok(serde_json::Value::Null);
        };
        self.store()?
            .get(
                POLICY_SNAPSHOT_STATE_NAMESPACE,
                &policy_snapshot_state_key(&authority_node_id, "quarantine"),
            )?
            .map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
            .map(|value| value.unwrap_or(serde_json::Value::Null))
    }

    fn recover_pending_policy_snapshot(&self, authority_node_id: &str) -> Result<()> {
        let state = self.store()?;
        let pending_key = policy_snapshot_state_key(authority_node_id, "pending");
        let digest_key = policy_snapshot_state_key(authority_node_id, "digest");
        let quarantine_key = policy_snapshot_state_key(authority_node_id, "quarantine");
        let now = now_unix_seconds()?;
        state.transaction(|transaction| {
            let pending_value: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (POLICY_SNAPSHOT_STATE_NAMESPACE, &pending_key),
                |row| row.get(0),
            )?;
            if pending_value.is_empty() {
                return Ok(());
            }
            let pending: PendingPolicySnapshot = serde_json::from_str(&pending_value)
                .context("pending policy snapshot checkpoint is corrupt")?;
            let current_sequence: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                (POLICY_SYNC_NAMESPACE, authority_node_id),
                |row| row.get(0),
            )?;
            let current_sequence = current_sequence
                .parse::<u64>()
                .context("stored policy snapshot sequence is invalid")?;
            if current_sequence == pending.sequence {
                let accepted_value: String = transaction.query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                    (POLICY_SNAPSHOT_STATE_NAMESPACE, &digest_key),
                    |row| row.get(0),
                )?;
                let accepted = if accepted_value.is_empty() {
                    None
                } else {
                    Some(
                        serde_json::from_str::<AcceptedPolicySnapshot>(&accepted_value)
                            .context("accepted policy snapshot digest checkpoint is corrupt")?,
                    )
                };
                if accepted
                    .as_ref()
                    .is_none_or(|accepted| accepted.sequence < pending.sequence)
                {
                    let accepted = AcceptedPolicySnapshot {
                        sequence: pending.sequence,
                        digest: pending.digest.clone(),
                    };
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                        (
                            POLICY_SNAPSHOT_STATE_NAMESPACE,
                            &digest_key,
                            serde_json::to_string(&accepted)?,
                        ),
                    )?;
                } else if accepted.as_ref().is_some_and(|accepted| {
                    accepted.sequence == pending.sequence && accepted.digest != pending.digest
                }) {
                    let marker_exists: i64 = transaction.query_row(
                        "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                        (POLICY_SNAPSHOT_STATE_NAMESPACE, &quarantine_key),
                        |row| row.get(0),
                    )?;
                    if marker_exists == 0 {
                        let marker = PolicySnapshotQuarantine {
                            sequence: pending.sequence,
                            accepted_digest: accepted.expect("same-sequence accepted digest").digest,
                            conflicting_digest: pending.digest,
                            detected_at_unix_seconds: now,
                            reason: "recovered pending snapshot disagrees with accepted digest"
                                .into(),
                        };
                        transaction.execute(
                            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                            (
                                POLICY_SNAPSHOT_STATE_NAMESPACE,
                                &quarantine_key,
                                serde_json::to_string(&marker)?,
                            ),
                        )?;
                    }
                } else if accepted
                    .as_ref()
                    .is_some_and(|accepted| accepted.sequence > pending.sequence)
                {
                    bail!("accepted policy snapshot sequence exceeds the committed sequence")
                }
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (POLICY_SNAPSHOT_STATE_NAMESPACE, &pending_key),
            )?;
            Ok(())
        })
    }

    fn prepare_policy_snapshot_apply(
        &self,
        snapshot: &NodePolicySnapshot,
        digest: &str,
        now: u64,
    ) -> Result<PolicySnapshotPrepare> {
        let authority = &snapshot.authority_node_id;
        let state = self.store()?;
        let digest_key = policy_snapshot_state_key(authority, "digest");
        let pending_key = policy_snapshot_state_key(authority, "pending");
        let quarantine_key = policy_snapshot_state_key(authority, "quarantine");
        state.transaction(|transaction| {
            let quarantine_exists: i64 = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                (POLICY_SNAPSHOT_STATE_NAMESPACE, &quarantine_key),
                |row| row.get(0),
            )?;
            if quarantine_exists != 0 {
                return Ok(PolicySnapshotPrepare::Quarantined);
            }
            let current_sequence: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                (POLICY_SYNC_NAMESPACE, authority),
                |row| row.get(0),
            )?;
            let current_sequence = current_sequence
                .parse::<u64>()
                .context("stored policy snapshot sequence is invalid")?;
            if snapshot.sequence < current_sequence {
                return Ok(PolicySnapshotPrepare::Stale);
            }
            let accepted_value: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (POLICY_SNAPSHOT_STATE_NAMESPACE, &digest_key),
                |row| row.get(0),
            )?;
            let accepted = if accepted_value.is_empty() {
                None
            } else {
                Some(
                    serde_json::from_str::<AcceptedPolicySnapshot>(&accepted_value)
                        .context("accepted policy snapshot digest checkpoint is corrupt")?,
                )
            };
            if accepted
                .as_ref()
                .is_some_and(|accepted| accepted.sequence > current_sequence)
            {
                bail!("accepted policy snapshot sequence exceeds the applied revision")
            }
            if snapshot.sequence == current_sequence {
                if accepted.as_ref().is_some_and(|accepted| {
                    accepted.sequence == snapshot.sequence && accepted.digest == digest
                }) {
                    return Ok(PolicySnapshotPrepare::Duplicate);
                }
                if accepted
                    .as_ref()
                    .is_some_and(|accepted| accepted.sequence > snapshot.sequence)
                {
                    bail!("accepted policy snapshot sequence exceeds the applied revision")
                }
                if let Some(accepted) = accepted
                    .filter(|accepted| accepted.sequence == snapshot.sequence)
                {
                    let marker = PolicySnapshotQuarantine {
                        sequence: snapshot.sequence,
                        accepted_digest: accepted.digest,
                        conflicting_digest: digest.to_owned(),
                        detected_at_unix_seconds: now,
                        reason: "same signed authority sequence has different snapshot content"
                            .into(),
                    };
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
                        (
                            POLICY_SNAPSHOT_STATE_NAMESPACE,
                            &quarantine_key,
                            serde_json::to_string(&marker)?,
                        ),
                    )?;
                    return Ok(PolicySnapshotPrepare::Quarantined);
                }
                // A snapshot applied by an older HomeKhelper version has no content digest. It is
                // unsafe to infer that an equal-sequence replay is identical; require a newer
                // signed sequence instead of overwriting the accepted ACL.
                return Ok(PolicySnapshotPrepare::UnverifiableReplay);
            }
            let pending = PendingPolicySnapshot {
                sequence: snapshot.sequence,
                digest: digest.to_owned(),
            };
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (
                    POLICY_SNAPSHOT_STATE_NAMESPACE,
                    &pending_key,
                    serde_json::to_string(&pending)?,
                ),
            )?;
            Ok(PolicySnapshotPrepare::Apply)
        })
    }

    fn commit_policy_snapshot_digest(
        &self,
        snapshot: &NodePolicySnapshot,
        digest: &str,
    ) -> Result<()> {
        let authority = &snapshot.authority_node_id;
        let state = self.store()?;
        let pending_key = policy_snapshot_state_key(authority, "pending");
        let digest_key = policy_snapshot_state_key(authority, "digest");
        state.transaction(|transaction| {
            let applied_sequence: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                (POLICY_SYNC_NAMESPACE, authority),
                |row| row.get(0),
            )?;
            let applied_sequence = applied_sequence
                .parse::<u64>()
                .context("stored policy snapshot sequence is invalid")?;
            if applied_sequence != snapshot.sequence {
                bail!("applied policy snapshot sequence changed before digest commit")
            }
            let pending_value: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (POLICY_SNAPSHOT_STATE_NAMESPACE, &pending_key),
                |row| row.get(0),
            )?;
            let pending: PendingPolicySnapshot = serde_json::from_str(&pending_value)
                .context("pending policy snapshot checkpoint is missing or corrupt")?;
            if pending.sequence != snapshot.sequence || pending.digest != digest {
                bail!("pending policy snapshot checkpoint does not match the applied snapshot")
            }
            let accepted = AcceptedPolicySnapshot {
                sequence: snapshot.sequence,
                digest: digest.to_owned(),
            };
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (
                    POLICY_SNAPSHOT_STATE_NAMESPACE,
                    &digest_key,
                    serde_json::to_string(&accepted)?,
                ),
            )?;
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (POLICY_SNAPSHOT_STATE_NAMESPACE, &pending_key),
            )?;
            Ok(())
        })
    }

    fn clear_policy_for_removed_authority(&self, node_id: &str, remove_peer: bool) -> Result<bool> {
        if self.configuration()?.is_some_and(|configuration| {
            configuration.mode == NodeMode::MasterSlave
                && configuration.master_node_id.as_deref() == Some(node_id)
                && configuration.local_node_id != node_id
        }) {
            PolicyEngine::new(self.store()?)
                .remove_replicated_policy_authority(node_id, remove_peer)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn remove_peer_state(&self, node_id: &str, signing_key: Option<&SigningKey>) -> Result<()> {
        let store = self.store()?;
        store.transaction(|transaction| {
            let peer: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (PEERS_NAMESPACE, node_id),
                |row| row.get(0),
            )?;
            let endpoint_inventory: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (ENDPOINTS_NAMESPACE, node_id),
                |row| row.get(0),
            )?;
            let mut observation_keys = BTreeSet::new();
            let mut conflict_keys = BTreeSet::new();
            if !endpoint_inventory.is_empty() {
                let advertisements: Vec<NodeEndpointAdvertisement> =
                    serde_json::from_str(&endpoint_inventory)?;
                if !peer.is_empty() {
                    let peer: NodePeer = serde_json::from_str(&peer)?;
                    for advertisement in &advertisements {
                        observation_keys.insert(endpoint_observation_key(
                            node_id,
                            &peer.identity_public_key,
                            &advertisement.resource,
                        ));
                    }
                }
                for advertisement in advertisements {
                    conflict_keys.insert(endpoint_conflict_key(node_id, &advertisement.resource));
                }
            }

            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (PEERS_NAMESPACE, node_id),
            )?;
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (ENDPOINTS_NAMESPACE, node_id),
            )?;
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (TRANSPORT_CONFIG_NAMESPACE, node_id),
            )?;
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (POLICY_SYNC_NAMESPACE, node_id),
            )?;
            for suffix in ["digest", "pending", "quarantine"] {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (
                        POLICY_SNAPSHOT_STATE_NAMESPACE,
                        policy_snapshot_state_key(node_id, suffix),
                    ),
                )?;
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND substr(key,1,length(?2))=?2",
                (REMOTE_USER_MAPPING_NAMESPACE, format!("{node_id}:")),
            )?;
            for key in observation_keys {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_OBSERVATIONS_NAMESPACE, key),
                )?;
            }

            for key in conflict_keys {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_CONFLICTS_NAMESPACE, key),
                )?;
            }

            let affinities = {
                let mut statement = transaction
                    .prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
                let rows = statement.query_map([ENDPOINT_AFFINITY_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for (key, value) in affinities {
                if serde_json::from_str::<EndpointAffinity>(&value)
                    .is_ok_and(|affinity| affinity.node_id == node_id)
                {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (ENDPOINT_AFFINITY_NAMESPACE, key),
                    )?;
                }
            }
            let anchored: String = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
                |row| row.get(0),
            )?;
            if !anchored.is_empty() {
                let signing_key = signing_key.context(
                    "removing a peer from an anchored cluster requires the primary identity key",
                )?;
                update_cluster_membership_in_transaction(transaction, signing_key)?;
            }
            Ok(())
        })
    }

    async fn automatic_policy_sync_loop(
        self,
        mut events: tokio::sync::broadcast::Receiver<Event>,
        mut shutdown: tokio::sync::oneshot::Receiver<()>,
    ) {
        // An unreadable or corrupt acknowledgement must be treated as pending, never as proof
        // that remote policy is current. Retry at the bounded worker backoff until SQLite can be
        // read and every configured secondary has accepted a snapshot.
        let mut pending = self.policy_replication_pending().unwrap_or(true);
        // Reconcile persisted discovery hints once when the worker starts. A daemon restart may
        // have missed membership events while offline, but this stays event-driven afterwards:
        // with no known resources the scan is a local no-op and schedules no timer.
        let mut endpoint_discovery_pending = true;
        let mut endpoint_discovery_retry_at = None;
        let mut endpoint_discovery_retry_seconds = 1_u64;
        let mut retry_seconds = 1_u64;
        loop {
            if endpoint_discovery_pending {
                endpoint_discovery_pending = false;
                let Some((had_resources, complete)) = Self::endpoint_discovery_until_shutdown(
                    &mut shutdown,
                    self.discover_known_endpoint_resources(),
                )
                .await
                else {
                    break;
                };
                endpoint_discovery_retry_at = Self::endpoint_discovery_retry_delay(
                    had_resources,
                    complete,
                    endpoint_discovery_retry_seconds,
                )
                .map(|delay| tokio::time::Instant::now() + delay);
                if !had_resources || complete {
                    endpoint_discovery_retry_seconds = 1;
                } else {
                    endpoint_discovery_retry_seconds = endpoint_discovery_retry_seconds
                        .saturating_mul(2)
                        .min(MAX_ENDPOINT_DISCOVERY_RETRY_SECONDS);
                }
            }

            if pending {
                let sync_result = tokio::select! {
                    biased;
                    _ = &mut shutdown => break,
                    result = self.sync_policy_to_secondaries() => result,
                };
                let synchronized = sync_result.is_ok_and(|result| result["complete"] == true);
                if synchronized {
                    pending = false;
                    retry_seconds = 1;
                    continue;
                }

                tokio::select! {
                    _ = &mut shutdown => break,
                    _ = tokio::time::sleep(Duration::from_secs(retry_seconds)) => {
                        retry_seconds = (retry_seconds.saturating_mul(2)).min(300);
                    }
                    _ = Self::wait_for_endpoint_discovery_retry(endpoint_discovery_retry_at) => {
                        endpoint_discovery_retry_at = None;
                        endpoint_discovery_pending = true;
                    }
                    received = events.recv() => match received {
                        Ok(event) if matches!(event.topic.as_str(), POLICY_CHANGED_TOPIC | NODES_CHANGED_TOPIC) => {
                            if event.topic == NODES_CHANGED_TOPIC {
                                pending = self.is_local_primary().unwrap_or(true);
                                endpoint_discovery_pending = true;
                                endpoint_discovery_retry_at = None;
                                endpoint_discovery_retry_seconds = 1;
                            }
                            retry_seconds = 1;
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            retry_seconds = 1;
                            endpoint_discovery_pending = true;
                            endpoint_discovery_retry_at = None;
                            endpoint_discovery_retry_seconds = 1;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                continue;
            }

            tokio::select! {
                _ = &mut shutdown => break,
                _ = Self::wait_for_endpoint_discovery_retry(endpoint_discovery_retry_at) => {
                    endpoint_discovery_retry_at = None;
                    endpoint_discovery_pending = true;
                }
                received = events.recv() => match received {
                    Ok(event) if matches!(event.topic.as_str(), POLICY_CHANGED_TOPIC | NODES_CHANGED_TOPIC) => {
                        pending = if event.topic == NODES_CHANGED_TOPIC {
                            self.is_local_primary().unwrap_or(true)
                        } else {
                            self.policy_replication_pending().unwrap_or(true)
                        };
                        endpoint_discovery_pending = event.topic == NODES_CHANGED_TOPIC;
                        if endpoint_discovery_pending {
                            endpoint_discovery_retry_at = None;
                            endpoint_discovery_retry_seconds = 1;
                        }
                        retry_seconds = 1;
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        pending = self.is_local_primary().unwrap_or(true);
                        endpoint_discovery_pending = true;
                        endpoint_discovery_retry_at = None;
                        endpoint_discovery_retry_seconds = 1;
                        retry_seconds = 1;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }

    async fn sync_policy_to_secondaries(&self) -> Result<serde_json::Value> {
        let store = self.store()?;
        let revision = PolicyEngine::new(store.clone()).revision()?;
        let topology_digest = self.policy_replication_topology_digest()?;
        let sequence = self.reserve_policy_export_sequence(None)?;
        let snapshot = self.create_policy_snapshot(sequence).await?;
        let mut results = Vec::new();
        for peer in self.peers()?.into_iter().filter(|peer| !peer.revoked) {
            let configured = self
                .store()?
                .get(TRANSPORT_CONFIG_NAMESPACE, &peer.node_id)?;
            let result = if configured.is_none() {
                Err(anyhow!("peer HTTPS transport is not configured"))
            } else {
                self.send_to_peer(
                    &peer.node_id,
                    "apply_policy_snapshot",
                    serde_json::to_value(&snapshot)?,
                )
                .await
                .map(|_| ())
            };
            results.push(match result {
                Ok(()) => serde_json::json!({"node_id": peer.node_id, "success": true}),
                Err(error) => serde_json::json!({
                    "node_id": peer.node_id,
                    "success": false,
                    "error": format!("{error:#}"),
                }),
            });
        }
        let all_peers_succeeded = results
            .iter()
            .all(|result| result["success"].as_bool() == Some(true));
        let policy_changed_during_sync = PolicyEngine::new(store.clone()).revision()? != revision;
        let topology_changed_during_sync =
            self.policy_replication_topology_digest()? != topology_digest;
        let complete =
            all_peers_succeeded && !policy_changed_during_sync && !topology_changed_during_sync;
        if complete {
            store.transaction(|transaction| {
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (
                        POLICY_REPLICATION_ACK_NAMESPACE,
                        POLICY_REPLICATION_ACK_KEY,
                        revision.to_string(),
                    ),
                )?;
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (
                        POLICY_REPLICATION_ACK_NAMESPACE,
                        POLICY_REPLICATION_TOPOLOGY_KEY,
                        topology_digest,
                    ),
                )?;
                Ok(())
            })?;
        }
        Ok(serde_json::json!({
            "authority_node_id": self.configuration()?.context("nodes.core must be configured")?.local_node_id,
            "sequence": sequence,
            "secondaries_attempted": results.len(),
            "complete": complete,
            "policy_changed_during_sync": policy_changed_during_sync,
            "topology_changed_during_sync": topology_changed_during_sync,
            "results": results,
        }))
    }

    fn apply_policy_snapshot(&self, snapshot: NodePolicySnapshot, now: u64) -> Result<bool> {
        let _snapshot_guard = self
            .policy_snapshot_lock
            .lock()
            .map_err(|_| anyhow!("policy snapshot apply lock is poisoned"))?;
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
        self.recover_pending_policy_snapshot(&snapshot.authority_node_id)?;
        let snapshot_digest =
            hex_encode(&Sha256::digest(policy_snapshot_signing_bytes(&snapshot)?));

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

        match self.prepare_policy_snapshot_apply(&snapshot, &snapshot_digest, now)? {
            PolicySnapshotPrepare::Apply => {}
            PolicySnapshotPrepare::Duplicate => return Ok(false),
            PolicySnapshotPrepare::Stale => {
                bail!("policy snapshot sequence is older than the applied revision")
            }
            PolicySnapshotPrepare::Quarantined => {
                bail!("policy authority is quarantined after a conflicting snapshot revision")
            }
            PolicySnapshotPrepare::UnverifiableReplay => {
                bail!(
                    "equal-sequence policy snapshot cannot be verified against the legacy checkpoint; a newer sequence is required"
                )
            }
        }

        let store = self.store()?;
        // Only one primary authority is active at a time. Replace the entire provider-owned ACL
        // namespace and advance its sequence in one SQLite transaction. This removes stale rules
        // after a primary change, prevents partially-applied snapshots, and serializes concurrent
        // snapshot delivery so an older revision cannot overwrite a newer one.
        let policy = PolicyEngine::new(store.clone());
        self.authority_registry.install_policy_guard(&policy)?;
        if let Err(error) = policy.replace_rules_with_id_prefix_at_revision_from_authority(
            "node-policy.",
            &imported_rules,
            POLICY_SYNC_NAMESPACE,
            &snapshot.authority_node_id,
            snapshot.sequence,
            PolicyReplicaAuthority {
                authority_node_id: &snapshot.authority_node_id,
                lease: snapshot.authority_lease.as_ref(),
            },
        ) {
            self.recover_pending_policy_snapshot(&snapshot.authority_node_id)?;
            return Err(error);
        }
        self.commit_policy_snapshot_digest(&snapshot, &snapshot_digest)?;
        Ok(true)
    }

    async fn identity_signing_key(&self) -> Result<ed25519_dalek::SigningKey> {
        let _identity_lock = self.identity_key_lock.lock().await;
        self.identity_signing_key_locked().await
    }

    async fn identity_signing_key_locked(&self) -> Result<ed25519_dalek::SigningKey> {
        let secrets = self
            .secrets
            .as_ref()
            .context("nodes signing requires a configured SecretStore")?;
        let active = secrets
            .get(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY)
            .await?;
        let pending = secrets
            .get(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
            .await?;
        let anchor = self.cluster_anchor()?;

        if let Some(anchor) = anchor {
            if let Some(active) = active {
                let active_key = signing_key_from_secret(&active, "nodes identity secret")?;
                if hex_encode(&active_key.verifying_key().to_bytes()) == anchor.primary_public_key {
                    if pending.is_some() {
                        // The database still trusts the active key, so an uncommitted staged
                        // rollover can be safely discarded after a crash.
                        secrets
                            .delete(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
                            .await?;
                    }
                    return Ok(active_key);
                }
            }
            if let Some(pending) = pending {
                let pending_key =
                    signing_key_from_secret(&pending, "pending Nodes identity secret")?;
                if hex_encode(&pending_key.verifying_key().to_bytes()) == anchor.primary_public_key
                {
                    // The anchor transaction committed before the process stopped. Promote the
                    // staged secret on demand so signing resumes with the key the anchor trusts.
                    secrets
                        .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &pending)
                        .await?;
                    secrets
                        .delete(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
                        .await?;
                    return Ok(pending_key);
                }
            }
            bail!(
                "Nodes identity key does not match its cluster anchor; manual recovery is required"
            )
        }

        if let Some(active) = active {
            if pending.is_some() {
                secrets
                    .delete(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
                    .await?;
            }
            return signing_key_from_secret(&active, "nodes identity secret");
        }
        if pending.is_some() {
            secrets
                .delete(IDENTITY_SECRET_NAMESPACE, PENDING_IDENTITY_SECRET_KEY)
                .await?;
        }
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|error| anyhow!("generate node identity: {error}"))?;
        secrets
            .put(IDENTITY_SECRET_NAMESPACE, IDENTITY_SECRET_KEY, &bytes)
            .await?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
    }

    async fn membership_signing_key_if_anchored(&self) -> Result<Option<SigningKey>> {
        if self.cluster_anchor()?.is_some() {
            Ok(Some(self.identity_signing_key().await?))
        } else {
            Ok(None)
        }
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

    async fn create_app_open_authorization_handoff(
        &self,
        request: CreateAppOpenHandoffRequest,
        context: &InvocationContext,
    ) -> Result<AppOpenAuthorizationHandoff> {
        use ed25519_dalek::Signer;

        validate_node_id(&request.audience_node_id)?;
        validate_app_resource(&request.resource)?;
        validate_app_endpoint(&request.endpoint)?;
        if !context.can(&request.resource, "app.open").await? {
            bail!("source node ACL denied app.open")
        }
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before issuing a route handoff")?;
        let audience = self.peer(&request.audience_node_id)?;
        if audience.revoked {
            bail!("a revoked peer cannot receive an app-open handoff")
        }
        let now = now_unix_seconds()?;
        let advertised_endpoint = self
            .endpoint_advertisements(&request.audience_node_id)?
            .into_iter()
            .any(|advertisement| {
                advertisement.resource == request.resource
                    && advertisement.endpoint == request.endpoint
                    && validate_advertisement(&advertisement, &audience, now).is_ok()
            });
        if !advertised_endpoint {
            bail!("handoff endpoint is not a current signed advertisement from its destination")
        }
        let key = self.identity_signing_key().await?;
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow!("generate app-open handoff nonce: {error}"))?;
        let mut handoff = AppOpenAuthorizationHandoff {
            version: APP_OPEN_HANDOFF_VERSION,
            issuer_node_id: configuration.local_node_id,
            audience_node_id: request.audience_node_id,
            subject_id: context.subject.id.to_string(),
            subject_username: context.subject.username.clone(),
            resource: request.resource,
            endpoint: request.endpoint,
            action: "app.open".into(),
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_APP_OPEN_HANDOFF_LIFETIME_SECONDS,
            nonce: hex_encode(&nonce),
            signature: String::new(),
        };
        validate_handoff_username(&handoff.subject_username)?;
        handoff.signature = hex_encode(
            &key.sign(&app_open_handoff_signing_bytes(&handoff))
                .to_bytes(),
        );
        Ok(handoff)
    }

    async fn invoke_remote_power(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        use ed25519_dalek::Signer;

        let request: RemotePowerRequest = serde_json::from_value(input)?;
        let (action, expected_operation) = match operation {
            "remote_reboot" => ("power.reboot", "reboot"),
            "remote_shutdown" => ("power.shutdown", "poweroff"),
            _ => bail!("remote power operation is not allowed"),
        };
        validate_node_id(&request.node_id)?;
        uuid::Uuid::parse_str(&request.request_id)
            .map_err(|_| anyhow!("remote power request id must be a UUID"))?;
        if request.confirmation != remote_power_confirmation(action, &request.node_id)? {
            bail!("remote power action requires its exact target confirmation")
        }
        let resource = format!("node:{}", request.node_id);
        if !context.can(&resource, action).await? {
            bail!("source node ACL denied remote power action")
        }
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before remote power control")?;
        if configuration.local_node_id == request.node_id {
            bail!("remote power target must be another enrolled node")
        }
        let peer = self.peer(&request.node_id)?;
        if peer.revoked {
            bail!("revoked nodes cannot receive remote power actions")
        }
        let transport_configuration: NodeTransportConfiguration = self
            .store()?
            .get(TRANSPORT_CONFIG_NAMESPACE, &request.node_id)?
            .context("remote power target has no configured HTTPS transport")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
        self.validate_transport_configuration(&transport_configuration)?;
        let endpoint = url::Url::parse(&transport_configuration.endpoint)?;
        let transport = self
            .transport
            .as_ref()
            .context("signed remote power transport is unavailable")?;
        let now = now_unix_seconds()?;
        let key = self.identity_signing_key().await?;
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow!("generate remote power handoff nonce: {error}"))?;
        let mut handoff = RemotePowerAuthorizationHandoff {
            version: REMOTE_POWER_HANDOFF_VERSION,
            issuer_node_id: configuration.local_node_id,
            audience_node_id: request.node_id.clone(),
            subject_id: context.subject.id.to_string(),
            subject_username: context.subject.username.clone(),
            resource,
            action: action.into(),
            confirmation: request.confirmation,
            request_id: request.request_id,
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_REMOTE_POWER_HANDOFF_LIFETIME_SECONDS,
            nonce: hex_encode(&nonce),
            signature: String::new(),
        };
        validate_handoff_username(&handoff.subject_username)?;
        handoff.signature = hex_encode(
            &key.sign(&remote_power_handoff_signing_bytes(&handoff))
                .to_bytes(),
        );
        let response = transport
            .deliver_remote_power_handoff(&endpoint, handoff)
            .await?;
        if response.get("node_id").and_then(serde_json::Value::as_str)
            != Some(request.node_id.as_str())
            || response
                .get("scheduled")
                .and_then(serde_json::Value::as_str)
                != Some(expected_operation)
        {
            bail!("remote node returned an unexpected power handoff result")
        }
        Ok(response)
    }

    async fn authorize_remote_power_handoff(
        &self,
        handoff: RemotePowerAuthorizationHandoff,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before remote power control")?;
        let issuer = self.peer(&handoff.issuer_node_id)?;
        let now = now_unix_seconds()?;
        validate_remote_power_handoff(&handoff, &issuer, &configuration.local_node_id, now)?;
        // The source username is informative only. Local ACL identity is resolved from an
        // explicit admin-approved UUID mapping, so usernames may differ or be renamed.
        if self.resolve_remote_user_mapping(&handoff.issuer_node_id, &handoff.subject_id)?
            != context.subject.id
        {
            bail!("remote power handoff does not map to the active local user")
        }
        if !context.can(&handoff.resource, &handoff.action).await? {
            bail!("target node ACL denied remote power action")
        }
        if !context.can("host:power", &handoff.action).await? {
            bail!("target host power ACL denied remote power action")
        }
        Ok(serde_json::json!({
            "authorized": true,
            "node_id": configuration.local_node_id,
            "subject_id": handoff.subject_id,
            "subject_username": handoff.subject_username,
            "resource": handoff.resource,
            "action": handoff.action,
            "request_id": handoff.request_id,
            "confirmation": handoff.confirmation,
        }))
    }

    async fn consume_authorized_remote_power_handoff(
        &self,
        handoff: RemotePowerAuthorizationHandoff,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let authorization = self
            .authorize_remote_power_handoff(handoff.clone(), context)
            .await?;
        consume_remote_power_handoff(&self.store()?, &handoff, now_unix_seconds()?)?;
        Ok(authorization)
    }

    async fn validate_app_open_authorization_handoff(
        &self,
        request: ValidateAppOpenHandoffRequest,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before validating a route handoff")?;
        let issuer = self.peer(&request.handoff.issuer_node_id)?;
        let now = now_unix_seconds()?;
        validate_app_open_handoff(
            &request.handoff,
            &issuer,
            &configuration.local_node_id,
            &request.resource,
            &request.action,
            now,
        )?;
        let local_identity = self.identity_signing_key().await?;
        let local_peer = NodePeer {
            node_id: configuration.local_node_id.clone(),
            identity_public_key: hex_encode(&local_identity.verifying_key().to_bytes()),
            revoked: false,
        };
        let is_local_endpoint = self
            .endpoint_advertisements(&configuration.local_node_id)?
            .into_iter()
            .any(|advertisement| {
                advertisement.resource == request.resource
                    && advertisement.endpoint == request.handoff.endpoint
                    && validate_advertisement(&advertisement, &local_peer, now).is_ok()
            });
        if !is_local_endpoint {
            bail!("handoff endpoint is not a current signed advertisement from this node")
        }
        // The source's signed identity claims identify the handoff but do not create a local
        // principal. The destination requires a real local session for the same username and
        // evaluates its own ACL/groups/roles; no source roles or groups cross this boundary.
        if request.handoff.subject_username != context.subject.username {
            bail!("app-open handoff subject does not match the authenticated local user")
        }
        if !context.can(&request.resource, "app.open").await? {
            bail!("destination node ACL denied app.open")
        }
        consume_app_open_handoff_nonce(&self.store()?, &request.handoff, now_unix_seconds()?)?;
        Ok(serde_json::json!({
            "authorized": true,
            "resource": request.resource,
            "endpoint": request.handoff.endpoint,
            "action": "app.open",
            "audience_node_id": configuration.local_node_id,
            "expires_at_unix_seconds": request.handoff.expires_at_unix_seconds,
        }))
    }

    async fn create_app_proxy_authorization_ticket(
        &self,
        request: CreateAppProxyTicketRequest,
        context: &InvocationContext,
    ) -> Result<AppProxyAuthorizationTicket> {
        use ed25519_dalek::Signer;

        validate_node_id(&request.audience_node_id)?;
        validate_app_resource(&request.resource)?;
        validate_app_proxy_request_target(&request.method, &request.path_and_query)?;
        validate_app_proxy_body_digest(&request.body_sha256)?;
        if !context.can(&request.resource, "app.open").await? {
            bail!("source node ACL denied app.open")
        }
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before issuing an app proxy ticket")?;
        if configuration.local_node_id == request.audience_node_id {
            bail!("app proxy ticket audience must be another enrolled node")
        }
        let audience = self.peer(&request.audience_node_id)?;
        if audience.revoked {
            bail!("a revoked peer cannot receive an app proxy ticket")
        }
        let now = now_unix_seconds()?;
        let has_live_endpoint = self
            .endpoint_advertisements(&request.audience_node_id)?
            .into_iter()
            .any(|advertisement| {
                advertisement.resource == request.resource
                    && validate_advertisement(&advertisement, &audience, now).is_ok()
            });
        if !has_live_endpoint {
            bail!("app proxy audience has no current signed endpoint for this application")
        }

        let key = self.identity_signing_key().await?;
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow!("generate app proxy ticket nonce: {error}"))?;
        let mut ticket = AppProxyAuthorizationTicket {
            version: APP_PROXY_TICKET_VERSION,
            issuer_node_id: configuration.local_node_id,
            audience_node_id: request.audience_node_id,
            subject_id: context.subject.id.to_string(),
            subject_username: context.subject.username.clone(),
            resource: request.resource,
            action: "app.open".into(),
            method: request.method,
            path_and_query: request.path_and_query,
            body_sha256: request.body_sha256,
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_APP_PROXY_TICKET_LIFETIME_SECONDS,
            nonce: hex_encode(&nonce),
            signature: String::new(),
        };
        validate_handoff_username(&ticket.subject_username)?;
        ticket.signature = hex_encode(
            &key.sign(&app_proxy_ticket_signing_bytes(&ticket))
                .to_bytes(),
        );
        Ok(ticket)
    }

    async fn validate_app_proxy_authorization_ticket(
        &self,
        request: ValidateAppProxyTicketRequest,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before validating an app proxy ticket")?;
        let issuer = self.peer(&request.ticket.issuer_node_id)?;
        let now = now_unix_seconds()?;
        validate_app_proxy_ticket(
            &request.ticket,
            &issuer,
            &configuration.local_node_id,
            AppProxyRequestBinding {
                resource: &request.resource,
                method: &request.method,
                path_and_query: &request.path_and_query,
                body_sha256: &request.body_sha256,
            },
            now,
        )?;

        let local_identity = self.identity_signing_key().await?;
        let local_peer = NodePeer {
            node_id: configuration.local_node_id.clone(),
            identity_public_key: hex_encode(&local_identity.verifying_key().to_bytes()),
            revoked: false,
        };
        let has_local_endpoint = self
            .endpoint_advertisements(&configuration.local_node_id)?
            .into_iter()
            .any(|advertisement| {
                advertisement.resource == request.resource
                    && validate_advertisement(&advertisement, &local_peer, now).is_ok()
            });
        if !has_local_endpoint {
            bail!("destination has no current signed endpoint for this application")
        }
        if request.ticket.subject_username != context.subject.username {
            bail!("app proxy ticket subject does not match the local authenticated user")
        }
        // In mesh mode, an enrolled peer's exact one-use signed ticket carries the source
        // app.open decision. In primary-secondary mode, policy is replicated and this node keeps
        // its own ACL check so a stale or mismatched source grant cannot open the local app.
        let source_ticket_authority = configuration.mode == NodeMode::Mesh;
        if !source_ticket_authority && !context.can(&request.resource, "app.open").await? {
            bail!("destination node ACL denied app.open")
        }
        consume_app_proxy_ticket_nonce(&self.store()?, &request.ticket, now_unix_seconds()?)?;
        Ok(serde_json::json!({
            "authorized": true,
            "source_ticket_authority": source_ticket_authority,
            "resource": request.resource,
            "action": "app.open",
            "audience_node_id": configuration.local_node_id,
            "expires_at_unix_seconds": request.ticket.expires_at_unix_seconds,
        }))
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
        let state = self.store()?;
        let authority_lease = state
            .get(NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY)?
            .map(|value| serde_json::from_str::<PolicyAuthorityState>(&value))
            .transpose()
            .context("stored primary authority lease is invalid")?;
        if authority_lease.as_ref().is_some_and(|lease| {
            lease.local_node_id != configuration.local_node_id
                || lease.lease_expires_at_unix_seconds <= now
        }) {
            bail!("primary authority lease is expired or belongs to another node")
        }
        let mut snapshot = NodePolicySnapshot {
            version: POLICY_SNAPSHOT_VERSION,
            authority_node_id: configuration.local_node_id,
            sequence,
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_POLICY_SNAPSHOT_LIFETIME_SECONDS,
            authority_lease,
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
        capacity_weight: u16,
    ) -> Result<serde_json::Value> {
        use ed25519_dalek::Signer;

        validate_node_id(node_id)?;
        validate_resource(&resource)?;
        validate_capacity_weight(capacity_weight)?;
        let parsed = url::Url::parse(&endpoint).context("node endpoint URL is invalid")?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            bail!("node endpoint must be an absolute HTTPS URL without credentials")
        }
        let now = now_unix_seconds()?;
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before publishing an endpoint")?;
        let sequence = self.next_endpoint_sequence(&configuration.local_node_id, &resource)?;
        let key = self.identity_signing_key().await?;
        let mut advertisement = NodeEndpointAdvertisement {
            version: ENDPOINT_ADVERTISEMENT_VERSION,
            node_id: configuration.local_node_id,
            resource,
            endpoint,
            latency_millis,
            capacity_weight,
            sequence,
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
            signature: String::new(),
        };
        advertisement.signature = hex_encode(
            &key.sign(&advertisement_signing_bytes(&advertisement))
                .to_bytes(),
        );
        self.persist_local_endpoint_advertisement(
            advertisement.clone(),
            &key.verifying_key(),
            now,
        )?;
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
        capacity_weight: u16,
    ) -> Result<serde_json::Value> {
        use ed25519_dalek::Signer;

        let configuration = self
            .configuration()?
            .context("nodes.core must be configured before publishing an endpoint")?;
        if configuration.mode != NodeMode::Mesh {
            bail!("mesh endpoint discovery requires mesh mode")
        }
        validate_resource(&resource)?;
        validate_capacity_weight(capacity_weight)?;
        let parsed = url::Url::parse(&endpoint).context("node endpoint URL is invalid")?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            bail!("node endpoint must be an absolute HTTPS URL without credentials")
        }

        let now = now_unix_seconds()?;
        let sequence = self.next_endpoint_sequence(&configuration.local_node_id, &resource)?;
        let key = self.identity_signing_key().await?;
        let mut advertisement = NodeEndpointAdvertisement {
            version: ENDPOINT_ADVERTISEMENT_VERSION,
            node_id: configuration.local_node_id,
            resource,
            endpoint,
            latency_millis,
            capacity_weight,
            sequence,
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now + MAX_ENDPOINT_LIFETIME_SECONDS,
            signature: String::new(),
        };
        advertisement.signature = hex_encode(
            &key.sign(&advertisement_signing_bytes(&advertisement))
                .to_bytes(),
        );
        self.persist_local_endpoint_advertisement(
            advertisement.clone(),
            &key.verifying_key(),
            now,
        )?;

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

async fn send_node_message(
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    node_id: String,
    operation: String,
    input: serde_json::Value,
) -> Result<serde_json::Value> {
    validate_transport_operation(&operation)?;
    validate_node_id(&node_id)?;
    let peer: NodePeer = store
        .get(PEERS_NAMESPACE, &node_id)?
        .context("node peer does not exist")
        .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
    if peer.revoked {
        bail!("refusing to contact a revoked node")
    }
    let configuration: NodeTransportConfiguration = store
        .get(TRANSPORT_CONFIG_NAMESPACE, &node_id)?
        .context("node transport is not configured")
        .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
    validate_transport_endpoint(&configuration.endpoint)?;
    validate_secret_key_reference(&configuration.credential_secret_key)?;
    let endpoint = url::Url::parse(&configuration.endpoint)?;
    let secrets = secrets.context("nodes transport requires a configured SecretStore")?;
    let token = secrets
        .get(
            TRANSPORT_SECRET_NAMESPACE,
            &configuration.credential_secret_key,
        )
        .await?
        .context("node transport credential does not exist")?;
    let token = std::str::from_utf8(&token).context("node transport credential is not UTF-8")?;
    if token.is_empty() {
        bail!("node transport credential is empty")
    }
    let transport = transport.context("no nodes transport provider is deployed")?;
    transport.invoke(&endpoint, token, &operation, input).await
}

fn spawn_endpoint_discovery(
    workers: &mut tokio::task::JoinSet<(String, Result<Vec<NodeEndpointAdvertisement>>)>,
    remaining: &mut std::vec::IntoIter<String>,
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    resource: String,
) {
    let Some(node_id) = remaining.next() else {
        return;
    };
    workers.spawn(async move {
        let response = send_node_message(
            store,
            secrets,
            transport,
            node_id.clone(),
            "list_endpoint_advertisements".into(),
            json!({"resource":resource}),
        )
        .await
        .and_then(|value| {
            let advertisements: Vec<NodeEndpointAdvertisement> =
                serde_json::from_value(value).context("decode peer endpoint advertisements")?;
            if advertisements.len() > MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE {
                bail!("peer endpoint response exceeds its advertisement limit")
            }
            Ok(advertisements)
        });
        (node_id, response)
    });
}

fn spawn_endpoint_relay(
    workers: &mut tokio::task::JoinSet<(String, bool)>,
    remaining: &mut std::vec::IntoIter<String>,
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    advertisement: serde_json::Value,
) {
    let Some(node_id) = remaining.next() else {
        return;
    };
    workers.spawn(async move {
        let delivered = send_node_message(
            store,
            secrets,
            transport,
            node_id.clone(),
            "publish_endpoint".into(),
            advertisement,
        )
        .await
        .is_ok();
        (node_id, delivered)
    });
}

fn spawn_endpoint_probe(
    workers: &mut tokio::task::JoinSet<(String, Result<u32>)>,
    remaining: &mut std::vec::IntoIter<String>,
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    semaphore: Arc<tokio::sync::Semaphore>,
) {
    let Some(node_id) = remaining.next() else {
        return;
    };
    workers.spawn(async move {
        let permit = tokio::time::timeout(ENDPOINT_PROBE_TIMEOUT, semaphore.acquire_owned()).await;
        let Ok(Ok(_permit)) = permit else {
            return (node_id, Err(anyhow!("node probe capacity is unavailable")));
        };
        let started = Instant::now();
        let probe = tokio::time::timeout(
            ENDPOINT_PROBE_TIMEOUT,
            send_node_message(
                store,
                secrets,
                transport,
                node_id.clone(),
                "probe".into(),
                serde_json::json!({}),
            ),
        )
        .await;
        let result = match probe {
            Ok(Ok(response)) if response == serde_json::json!({"reachable": true}) => {
                Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
            }
            Ok(Ok(_)) => Err(anyhow!("node probe response was invalid")),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(anyhow!("node probe timed out")),
        };
        (node_id, result)
    });
}

fn endpoint_affinity_key(subject_id: uuid::Uuid, resource: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(subject_id.as_bytes());
    hasher.update([0]);
    hasher.update(resource.as_bytes());
    hex_encode(&hasher.finalize())
}

fn endpoint_affinity_key_for_client(
    subject_id: uuid::Uuid,
    resource: &str,
    source_ip: Option<&str>,
) -> String {
    let Some(source_ip) = source_ip
        .and_then(|value| value.parse::<std::net::IpAddr>().ok())
        .map(|value| value.to_string())
    else {
        return endpoint_affinity_key(subject_id, resource);
    };
    let mut hasher = Sha256::new();
    hasher.update(b"client-affinity-v1\0");
    hasher.update(subject_id.as_bytes());
    hasher.update([0]);
    hasher.update(source_ip.as_bytes());
    hasher.update([0]);
    hasher.update(resource.as_bytes());
    hex_encode(&hasher.finalize())
}

fn endpoint_conflict_key(node_id: &str, resource: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update((node_id.len() as u64).to_be_bytes());
    hasher.update(node_id.as_bytes());
    hasher.update((resource.len() as u64).to_be_bytes());
    hasher.update(resource.as_bytes());
    hex_encode(&hasher.finalize())
}

fn endpoint_affinity_tie_break(subject_id: uuid::Uuid, resource: &str, node_id: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(subject_id.as_bytes());
    hasher.update([0]);
    hasher.update(resource.as_bytes());
    hasher.update([0]);
    hasher.update(node_id.as_bytes());
    hasher.finalize().into()
}

/// Balance new sessions only among the fresher measured routes when any exist, or among
/// advertised-latency routes otherwise. The two-times-plus-25ms envelope avoids assigning a
/// session to an endpoint that is materially slower than the best available candidate.
fn latency_eligible_endpoint_candidates(
    candidates: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    let has_measurements = candidates
        .iter()
        .any(|candidate| candidate["latency_source"] == "measured");
    let mut preferred = candidates
        .into_iter()
        .filter(|candidate| !has_measurements || candidate["latency_source"] == "measured")
        .collect::<Vec<_>>();
    let best_latency = preferred
        .iter()
        .filter_map(|candidate| candidate["selection_latency_millis"].as_u64())
        .min()
        .unwrap_or_default();
    let latency_limit = best_latency
        .saturating_mul(u64::from(MAX_ENDPOINT_LATENCY_RATIO))
        .saturating_add(u64::from(MAX_ENDPOINT_LATENCY_SKEW_MILLIS));
    preferred.retain(|candidate| {
        candidate["selection_latency_millis"]
            .as_u64()
            .is_some_and(|latency| latency <= latency_limit)
    });
    preferred
}

fn endpoint_observation_key(node_id: &str, identity_public_key: &str, resource: &str) -> String {
    hex_encode(&Sha256::digest(
        format!("{node_id}\n{identity_public_key}\n{resource}").as_bytes(),
    ))
}

fn persist_endpoint_observation(
    store: &StateStore,
    key: &str,
    observation: &EndpointLatencyObservation,
    now: u64,
) -> Result<bool> {
    persist_endpoint_observation_update(store, key, Some(observation.clone()), now)
}

fn persist_endpoint_transport_failure_observation(
    store: &StateStore,
    key: &str,
    now: u64,
) -> Result<bool> {
    // Allocate the observation generation and insert the bounded failure marker in one
    // transaction. An overlapping successful probe therefore either precedes or supersedes
    // this marker according to its durable sequence, never by an interleaved check/write.
    persist_endpoint_observation_update(store, key, None, now)
}

fn persist_endpoint_observation_update(
    store: &StateStore,
    key: &str,
    observation: Option<EndpointLatencyObservation>,
    now: u64,
) -> Result<bool> {
    store.transaction(|transaction| {
        let observation = match observation {
            Some(observation) => observation,
            None => {
                let previous = transaction
                    .query_row(
                        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                        (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY),
                        |row| row.get::<_, String>(0),
                    )?
                    .parse::<u64>()
                    .context("stored endpoint probe sequence is invalid")?;
                let next = previous
                    .checked_add(1)
                    .context("endpoint probe sequence is exhausted")?;
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY, next.to_string()),
                )?;
                EndpointLatencyObservation {
                    probe_sequence: next,
                    measured_at_unix_seconds: now,
                    latency_millis: 0,
                    reachable: false,
                }
            }
        };
        let serialized = serde_json::to_string(&observation)?;
        let entries = {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([ENDPOINT_OBSERVATIONS_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut oldest: Option<(String, u64)> = None;
        let mut count = 0;
        let mut contains_key = false;
        for (existing_key, value) in entries {
            let Ok(existing) = serde_json::from_str::<EndpointLatencyObservation>(&value) else {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_OBSERVATIONS_NAMESPACE, &existing_key),
                )?;
                continue;
            };
            if existing.measured_at_unix_seconds > now
                || now.saturating_sub(existing.measured_at_unix_seconds)
                    > MAX_ENDPOINT_OBSERVATION_AGE_SECONDS
            {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_OBSERVATIONS_NAMESPACE, &existing_key),
                )?;
                continue;
            }
            count += 1;
            if existing_key == key {
                contains_key = true;
                // Compare and replace under one SQLite transaction so simultaneous probe batches
                // cannot interleave the stale check and write and let an older result win.
                if existing.probe_sequence > observation.probe_sequence {
                    return Ok(false);
                }
            } else if oldest
                .as_ref()
                .is_none_or(|(_, timestamp)| existing.measured_at_unix_seconds < *timestamp)
            {
                oldest = Some((existing_key, existing.measured_at_unix_seconds));
            }
        }
        if count >= MAX_ENDPOINT_OBSERVATIONS && !contains_key {
            if let Some((oldest_key, _)) = oldest {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_OBSERVATIONS_NAMESPACE, oldest_key),
                )?;
            } else {
                bail!("endpoint observation cache is at capacity")
            }
        }
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (ENDPOINT_OBSERVATIONS_NAMESPACE, key, serialized),
        )?;
        Ok(true)
    })
}

fn next_endpoint_probe_sequence(store: &StateStore) -> Result<u64> {
    store.transaction(|transaction| {
        let previous = transaction
            .query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY),
                |row| row.get::<_, String>(0),
            )?
            .parse::<u64>()
            .context("stored endpoint probe sequence is invalid")?;
        let next = previous
            .checked_add(1)
            .context("endpoint probe sequence is exhausted")?;
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY, next.to_string()),
        )?;
        Ok(next)
    })
}

/// Merge one revision into an inventory and return whether it changed the stored state.
fn merge_endpoint_advertisement(
    entries: &mut Vec<NodeEndpointAdvertisement>,
    advertisement: NodeEndpointAdvertisement,
) -> Result<bool> {
    if let Some(existing) = entries
        .iter()
        .find(|entry| entry.resource == advertisement.resource)
    {
        let is_older = existing.version > advertisement.version
            || (existing.version >= 2 && advertisement.version == 1)
            || (existing.version >= 2
                && advertisement.version >= 2
                && existing.sequence > advertisement.sequence);
        if is_older {
            bail!("stale node endpoint advertisement conflicts with a newer revision")
        }
        if existing.version >= 2
            && advertisement.version >= 2
            && existing.sequence == advertisement.sequence
            && existing != &advertisement
        {
            bail!("node endpoint advertisement revision conflicts with different content")
        }
        if existing == &advertisement {
            return Ok(false);
        }
    } else if entries.len() >= MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE {
        bail!("node endpoint inventory exceeds its advertisement limit")
    }

    entries.retain(|entry| entry.resource != advertisement.resource);
    entries.push(advertisement);
    entries.sort_by(|left, right| left.resource.cmp(&right.resource));
    Ok(true)
}

fn retain_unexpired_endpoint_advertisements(
    entries: &mut Vec<NodeEndpointAdvertisement>,
    now: u64,
) {
    entries.retain(|entry| entry.expires_at_unix_seconds > now);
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
        "accept_enrollment"
        | "apply_policy_snapshot"
        | "prepare_graceful_handover"
        | "commit_graceful_handover"
        | "publish_endpoint"
        | "list_endpoint_advertisements"
        | "probe" => Ok(()),
        _ => bail!("nodes transport operation is not allowed"),
    }
}

fn validate_resource(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || value
            .split('/')
            .any(|component| matches!(component, "." | ".."))
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-' | b'/')
        })
    {
        bail!("node endpoint resource is invalid")
    }
    Ok(())
}

fn advertisement_signing_bytes(advertisement: &NodeEndpointAdvertisement) -> Vec<u8> {
    if advertisement.version == 1 {
        // Keep verification compatible with endpoint hints already persisted by V1 nodes.
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            advertisement.version,
            advertisement.node_id,
            advertisement.resource,
            advertisement.endpoint,
            advertisement.latency_millis,
            advertisement.expires_at_unix_seconds,
        )
    } else if advertisement.version == 2 {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            advertisement.version,
            advertisement.node_id,
            advertisement.resource,
            advertisement.endpoint,
            advertisement.latency_millis,
            advertisement.sequence,
            advertisement.issued_at_unix_seconds,
            advertisement.expires_at_unix_seconds,
        )
    } else {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            advertisement.version,
            advertisement.node_id,
            advertisement.resource,
            advertisement.endpoint,
            advertisement.latency_millis,
            advertisement.capacity_weight,
            advertisement.sequence,
            advertisement.issued_at_unix_seconds,
            advertisement.expires_at_unix_seconds,
        )
    }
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
    if snapshot.version == 1 {
        return Ok(format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            snapshot.version,
            snapshot.authority_node_id,
            snapshot.sequence,
            snapshot.issued_at_unix_seconds,
            snapshot.expires_at_unix_seconds,
            serde_json::to_string(&rules)?,
        )
        .into_bytes());
    }
    Ok(format!(
        "homekhelper/policy-snapshot/v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        snapshot.authority_node_id,
        snapshot.sequence,
        snapshot.issued_at_unix_seconds,
        snapshot.expires_at_unix_seconds,
        serde_json::to_string(&snapshot.authority_lease)?,
        serde_json::to_string(&rules)?,
        snapshot.version,
    )
    .into_bytes())
}

/// Canonical, domain-separated bytes for the app-open handoff signature. Its claims are kept
/// deliberately small and ordered explicitly so Rust/serde implementation details do not leak
/// into the peer protocol.
pub fn app_open_handoff_signing_bytes(handoff: &AppOpenAuthorizationHandoff) -> Vec<u8> {
    format!(
        "homekhelper/app-open-handoff/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        handoff.version,
        handoff.issuer_node_id,
        handoff.audience_node_id,
        handoff.subject_id,
        handoff.subject_username,
        handoff.resource,
        handoff.endpoint,
        handoff.action,
        handoff.issued_at_unix_seconds,
        handoff.expires_at_unix_seconds,
        handoff.nonce,
    )
    .into_bytes()
}

/// Canonical, domain-separated bytes for a one-use remote power authorization. Bind every
/// authority, target, confirmation and replay field explicitly rather than serializing JSON.
pub fn remote_power_handoff_signing_bytes(handoff: &RemotePowerAuthorizationHandoff) -> Vec<u8> {
    format!(
        "homekhelper/remote-power-handoff/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        handoff.version,
        handoff.issuer_node_id,
        handoff.audience_node_id,
        handoff.subject_id,
        handoff.subject_username,
        handoff.resource,
        handoff.action,
        handoff.confirmation,
        handoff.request_id,
        handoff.issued_at_unix_seconds,
        handoff.expires_at_unix_seconds,
        handoff.nonce,
    )
    .into_bytes()
}

pub fn remote_power_confirmation(action: &str, node_id: &str) -> Result<String> {
    validate_node_id(node_id)?;
    match action {
        "power.reboot" => Ok(format!("REBOOT NODE {node_id}")),
        "power.shutdown" => Ok(format!("SHUT DOWN NODE {node_id}")),
        _ => bail!("remote power action is not allowed"),
    }
}

/// Verify the enrolled source signature and exact target/action/confirmation binding. This is
/// identity evidence only; target ACL evaluation and one-use consumption remain separate steps.
pub fn validate_remote_power_handoff(
    handoff: &RemotePowerAuthorizationHandoff,
    peer: &NodePeer,
    local_node_id: &str,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot issue remote power handoffs")
    }
    validate_node_id(local_node_id)?;
    validate_node_id(&handoff.issuer_node_id)?;
    validate_node_id(&handoff.audience_node_id)?;
    if handoff.version != REMOTE_POWER_HANDOFF_VERSION
        || handoff.issuer_node_id != peer.node_id
        || handoff.audience_node_id != local_node_id
        || handoff.issuer_node_id == handoff.audience_node_id
    {
        bail!("remote power handoff has an incompatible version or node identity")
    }
    let expected_resource = format!("node:{local_node_id}");
    let expected_confirmation = remote_power_confirmation(&handoff.action, local_node_id)?;
    if handoff.resource != expected_resource || handoff.confirmation != expected_confirmation {
        bail!("remote power handoff target or confirmation does not match")
    }
    uuid::Uuid::parse_str(&handoff.subject_id)
        .map_err(|_| anyhow!("remote power handoff subject id is invalid"))?;
    validate_handoff_username(&handoff.subject_username)?;
    uuid::Uuid::parse_str(&handoff.request_id)
        .map_err(|_| anyhow!("remote power handoff request id is invalid"))?;
    if handoff.nonce.len() != 64
        || !handoff
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("remote power handoff nonce must be lowercase 32-byte hexadecimal")
    }
    if handoff.issued_at_unix_seconds > now.saturating_add(5)
        || handoff.expires_at_unix_seconds <= now
        || handoff.expires_at_unix_seconds <= handoff.issued_at_unix_seconds
        || handoff
            .expires_at_unix_seconds
            .saturating_sub(handoff.issued_at_unix_seconds)
            > MAX_REMOTE_POWER_HANDOFF_LIFETIME_SECONDS
        || handoff.expires_at_unix_seconds
            > now.saturating_add(MAX_REMOTE_POWER_HANDOFF_LIFETIME_SECONDS)
    {
        bail!("remote power handoff expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&handoff.signature, "remote power handoff signature")?;
    verifying_key
        .verify(
            &remote_power_handoff_signing_bytes(handoff),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("remote power handoff signature does not match peer identity"))
}

fn consume_remote_power_handoff(
    state: &StateStore,
    handoff: &RemotePowerAuthorizationHandoff,
    now: u64,
) -> Result<()> {
    let nonce_key = Sha256::digest(
        format!(
            "remote-power-nonce\n{}\n{}\n{}",
            handoff.issuer_node_id, handoff.audience_node_id, handoff.nonce
        )
        .as_bytes(),
    );
    let request_key = Sha256::digest(
        format!(
            "remote-power-request\n{}\n{}\n{}",
            handoff.issuer_node_id, handoff.audience_node_id, handoff.request_id
        )
        .as_bytes(),
    );
    let to_hex = |digest: &[u8]| {
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let nonce_key = to_hex(&nonce_key);
    let request_key = to_hex(&request_key);
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (REMOTE_POWER_HANDOFF_NONCES_NAMESPACE, now_sql),
        )?;
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [REMOTE_POWER_HANDOFF_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_REMOTE_POWER_HANDOFFS {
            bail!("remote power handoff replay cache is at capacity")
        }
        let expires = handoff.expires_at_unix_seconds.to_string();
        for key in [&nonce_key, &request_key] {
            let inserted = transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
                (REMOTE_POWER_HANDOFF_NONCES_NAMESPACE, key, &expires),
            )?;
            if inserted != 1 {
                bail!("remote power handoff was already used")
            }
        }
        Ok(())
    })
}

/// Canonical, domain-separated bytes for one signed app proxy request. Every field is included
/// explicitly so a ticket cannot be retargeted to another node, app, method, URI, or body.
pub fn app_proxy_ticket_signing_bytes(ticket: &AppProxyAuthorizationTicket) -> Vec<u8> {
    if ticket.version == 1 {
        format!(
            "homekhelper/app-proxy-ticket/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            ticket.version,
            ticket.issuer_node_id,
            ticket.audience_node_id,
            ticket.subject_id,
            ticket.subject_username,
            ticket.resource,
            ticket.action,
            ticket.method,
            ticket.path_and_query,
            ticket.issued_at_unix_seconds,
            ticket.expires_at_unix_seconds,
            ticket.nonce,
        )
        .into_bytes()
    } else {
        format!(
            "homekhelper/app-proxy-ticket/v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            ticket.version,
            ticket.issuer_node_id,
            ticket.audience_node_id,
            ticket.subject_id,
            ticket.subject_username,
            ticket.resource,
            ticket.action,
            ticket.method,
            ticket.path_and_query,
            ticket.body_sha256,
            ticket.issued_at_unix_seconds,
            ticket.expires_at_unix_seconds,
            ticket.nonce,
        )
        .into_bytes()
    }
}

/// Validate a peer signature and exact app-proxy request binding. The source node's short-lived
/// signed ticket carries its `app.open` decision across the proxy boundary; destination identity
/// matching and nonce consumption are performed by `NodesPlugin` after this check succeeds.
pub fn validate_app_proxy_ticket(
    ticket: &AppProxyAuthorizationTicket,
    peer: &NodePeer,
    local_node_id: &str,
    request: AppProxyRequestBinding<'_>,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot issue app proxy tickets")
    }
    validate_node_id(local_node_id)?;
    validate_node_id(&ticket.issuer_node_id)?;
    validate_node_id(&ticket.audience_node_id)?;
    if !matches!(ticket.version, 1 | APP_PROXY_TICKET_VERSION)
        || ticket.issuer_node_id != peer.node_id
        || ticket.audience_node_id != local_node_id
    {
        bail!("app proxy ticket has an incompatible version or node identity")
    }
    validate_app_resource(&ticket.resource)?;
    validate_app_resource(request.resource)?;
    validate_app_proxy_request_target(&ticket.method, &ticket.path_and_query)?;
    validate_app_proxy_request_target(request.method, request.path_and_query)?;
    validate_app_proxy_body_digest(&ticket.body_sha256)?;
    validate_app_proxy_body_digest(request.body_sha256)?;
    if ticket.resource != request.resource
        || ticket.action != "app.open"
        || ticket.method != request.method
        || ticket.path_and_query != request.path_and_query
    {
        bail!("app proxy ticket does not match the requested app, method or target")
    }
    if ticket.version == 1 {
        // Old peers did not sign a body digest. Accept their tickets only for bodyless safe
        // requests, where there is no payload whose content could be changed in transit.
        if ticket.body_sha256 != EMPTY_APP_PROXY_BODY_SHA256
            || request.body_sha256 != EMPTY_APP_PROXY_BODY_SHA256
            || !matches!(request.method, "GET" | "HEAD" | "OPTIONS")
        {
            bail!("legacy app proxy tickets cannot authorize request bodies or unsafe methods")
        }
    } else if ticket.body_sha256 != request.body_sha256 {
        bail!("app proxy ticket body digest does not match the request body")
    }
    uuid::Uuid::parse_str(&ticket.subject_id)
        .map_err(|_| anyhow!("app proxy ticket subject id is invalid"))?;
    validate_handoff_username(&ticket.subject_username)?;
    if ticket.nonce.len() != 64
        || !ticket
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("app proxy ticket nonce must be lowercase 32-byte hexadecimal")
    }
    if ticket.issued_at_unix_seconds > now.saturating_add(5)
        || ticket.expires_at_unix_seconds <= now
        || ticket.expires_at_unix_seconds <= ticket.issued_at_unix_seconds
        || ticket
            .expires_at_unix_seconds
            .saturating_sub(ticket.issued_at_unix_seconds)
            > MAX_APP_PROXY_TICKET_LIFETIME_SECONDS
        || ticket.expires_at_unix_seconds
            > now.saturating_add(MAX_APP_PROXY_TICKET_LIFETIME_SECONDS)
    {
        bail!("app proxy ticket expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&ticket.signature, "app proxy ticket signature")?;
    verifying_key
        .verify(
            &app_proxy_ticket_signing_bytes(ticket),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("app proxy ticket signature does not match peer identity"))
}

fn validate_app_proxy_body_digest(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("app proxy body digest must be lowercase SHA-256 hexadecimal")
    }
    Ok(())
}

fn validate_app_proxy_request_target(method: &str, path_and_query: &str) -> Result<()> {
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        bail!("app proxy HTTP method is not allowed")
    }
    if path_and_query.is_empty()
        || path_and_query.len() > MAX_APP_PROXY_TARGET_BYTES
        || !path_and_query.starts_with('/')
        || path_and_query.starts_with("//")
        || path_and_query.contains('#')
        || path_and_query.contains('\\')
        || !path_and_query
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte))
    {
        bail!("app proxy target must be a bounded origin-form URI")
    }
    let bytes = path_and_query.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                bail!("app proxy target contains invalid percent encoding")
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn validate_app_resource(resource: &str) -> Result<()> {
    validate_resource(resource)?;
    let Some(app_id) = resource.strip_prefix("app:") else {
        bail!("app-open handoff resource must be an app resource")
    };
    if app_id.is_empty()
        || app_id.len() > 128
        || !app_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("app-open handoff resource is invalid")
    }
    Ok(())
}

fn validate_handoff_username(username: &str) -> Result<()> {
    if !(3..=64).contains(&username.len())
        || !username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        bail!("app-open handoff subject username is invalid")
    }
    Ok(())
}

/// Validate a handoff's issuer signature and the exact destination request. This does not
/// authorize a user; the caller must authenticate that user and apply the destination's ACL.
pub fn validate_app_open_handoff(
    handoff: &AppOpenAuthorizationHandoff,
    peer: &NodePeer,
    local_node_id: &str,
    requested_resource: &str,
    requested_action: &str,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot issue app-open handoffs")
    }
    validate_node_id(local_node_id)?;
    validate_node_id(&handoff.issuer_node_id)?;
    validate_node_id(&handoff.audience_node_id)?;
    if handoff.version != APP_OPEN_HANDOFF_VERSION
        || handoff.issuer_node_id != peer.node_id
        || handoff.audience_node_id != local_node_id
    {
        bail!("app-open handoff has an incompatible version or node identity")
    }
    validate_app_resource(&handoff.resource)?;
    validate_app_resource(requested_resource)?;
    if handoff.resource != requested_resource
        || validate_app_endpoint(&handoff.endpoint).is_err()
        || handoff.action != "app.open"
        || requested_action != "app.open"
    {
        bail!("app-open handoff resource or action does not match the request")
    }
    uuid::Uuid::parse_str(&handoff.subject_id)
        .map_err(|_| anyhow!("app-open handoff subject id is invalid"))?;
    validate_handoff_username(&handoff.subject_username)?;
    if handoff.nonce.len() != 64
        || !handoff
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("app-open handoff nonce must be lowercase 32-byte hexadecimal")
    }
    if handoff.issued_at_unix_seconds > now.saturating_add(5)
        || handoff.expires_at_unix_seconds <= now
        || handoff.expires_at_unix_seconds <= handoff.issued_at_unix_seconds
        || handoff
            .expires_at_unix_seconds
            .saturating_sub(handoff.issued_at_unix_seconds)
            > MAX_APP_OPEN_HANDOFF_LIFETIME_SECONDS
        || handoff.expires_at_unix_seconds
            > now.saturating_add(MAX_APP_OPEN_HANDOFF_LIFETIME_SECONDS)
    {
        bail!("app-open handoff expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&handoff.signature, "app-open handoff signature")?;
    verifying_key
        .verify(
            &app_open_handoff_signing_bytes(handoff),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("app-open handoff signature does not match peer identity"))
}

fn validate_app_endpoint(value: &str) -> Result<()> {
    let endpoint = url::Url::parse(value).map_err(|_| anyhow!("app endpoint is invalid"))?;
    if !matches!(endpoint.scheme(), "http" | "https")
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        bail!("app endpoint must be an absolute HTTP(S) URL without credentials or query data")
    }
    Ok(())
}

fn consume_app_open_handoff_nonce(
    state: &StateStore,
    handoff: &AppOpenAuthorizationHandoff,
    now: u64,
) -> Result<()> {
    let digest = Sha256::digest(
        format!(
            "{}\n{}\n{}",
            handoff.issuer_node_id, handoff.audience_node_id, handoff.nonce
        )
        .as_bytes(),
    );
    let key: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (APP_OPEN_HANDOFF_NONCES_NAMESPACE, now_sql),
        )?;
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [APP_OPEN_HANDOFF_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_APP_OPEN_HANDOFFS {
            bail!("app-open handoff replay cache is at capacity")
        }
        let inserted = transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
            (
                APP_OPEN_HANDOFF_NONCES_NAMESPACE,
                key,
                handoff.expires_at_unix_seconds.to_string(),
            ),
        )?;
        if inserted != 1 {
            bail!("app-open handoff was already used")
        }
        Ok(())
    })
}

fn consume_app_proxy_ticket_nonce(
    state: &StateStore,
    ticket: &AppProxyAuthorizationTicket,
    now: u64,
) -> Result<()> {
    let digest = Sha256::digest(
        format!(
            "app-proxy\n{}\n{}\n{}",
            ticket.issuer_node_id, ticket.audience_node_id, ticket.nonce
        )
        .as_bytes(),
    );
    let key: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (APP_PROXY_TICKET_NONCES_NAMESPACE, now_sql),
        )?;
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [APP_PROXY_TICKET_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_APP_PROXY_TICKETS {
            bail!("app proxy ticket replay cache is at capacity")
        }
        let inserted = transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
            (
                APP_PROXY_TICKET_NONCES_NAMESPACE,
                key,
                ticket.expires_at_unix_seconds.to_string(),
            ),
        )?;
        if inserted != 1 {
            bail!("app proxy ticket was already used")
        }
        Ok(())
    })
}

fn accept_enrollment_once(
    state: &StateStore,
    request: &NodeEnrollmentRequest,
    peer: &NodePeer,
    now: u64,
    signing_key: Option<&SigningKey>,
) -> Result<()> {
    let digest = Sha256::digest(
        format!("node-enrollment\n{}\n{}", request.node_id, request.nonce).as_bytes(),
    );
    let key = hex_encode(&digest);
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    let peer_json = serde_json::to_string(peer)?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (ENROLLMENT_REQUEST_NONCES_NAMESPACE, now_sql),
        )?;
        let existing_peer: String = transaction.query_row(
            "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
            (PEERS_NAMESPACE, &request.node_id),
            |row| row.get(0),
        )?;
        if !existing_peer.is_empty() {
            let existing: NodePeer = serde_json::from_str(&existing_peer)?;
            if !existing
                .identity_public_key
                .eq_ignore_ascii_case(&peer.identity_public_key)
            {
                bail!("node identity key conflict; remove the existing peer before re-enrollment")
            }
            if existing.revoked {
                bail!("revoked node peers require explicit administrator reactivation")
            }
        }
        let nonce_used: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1 AND key=?2",
            (ENROLLMENT_REQUEST_NONCES_NAMESPACE, &key),
            |row| row.get(0),
        )?;
        if nonce_used != 0 {
            bail!("node enrollment request was already accepted")
        }
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [ENROLLMENT_REQUEST_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_ENROLLMENT_REQUESTS {
            bail!("node enrollment replay cache is at capacity")
        }
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
            (
                ENROLLMENT_REQUEST_NONCES_NAMESPACE,
                key,
                request.expires_at_unix_seconds.to_string(),
            ),
        )?;
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (PEERS_NAMESPACE, &peer.node_id, peer_json),
        )?;
        let anchored: String = transaction.query_row(
            "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
            (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
            |row| row.get(0),
        )?;
        if !anchored.is_empty() {
            let signing_key = signing_key.context(
                "accepting enrollment into an anchored cluster requires the primary identity key",
            )?;
            update_cluster_membership_in_transaction(transaction, signing_key)?;
        }
        Ok(())
    })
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
    if !matches!(snapshot.version, 1 | POLICY_SNAPSHOT_VERSION)
        || snapshot.authority_node_id != peer.node_id
    {
        bail!("policy snapshot has an incompatible authority or version")
    }
    if snapshot.version == 1 && snapshot.authority_lease.is_some() {
        bail!("legacy policy snapshots cannot carry an authority lease")
    }
    if snapshot.authority_lease.as_ref().is_some_and(|lease| {
        lease.version != 1
            || lease.cluster_id.is_empty()
            || lease.local_node_id != snapshot.authority_node_id
            || lease.authority_epoch == 0
            || lease.lease_expires_at_unix_seconds <= now
            || lease.provider_id.is_empty()
            || lease.provider_proof.is_empty()
    }) {
        bail!("policy snapshot authority lease is invalid or expired")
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
    if !matches!(
        advertisement.version,
        1 | 2 | ENDPOINT_ADVERTISEMENT_VERSION
    ) || advertisement.node_id != peer.node_id
    {
        bail!("node endpoint advertisement has an incompatible identity or version")
    }
    validate_resource(&advertisement.resource)?;
    if advertisement.version >= 3 {
        validate_capacity_weight(advertisement.capacity_weight)?;
    } else if advertisement.capacity_weight != DEFAULT_ENDPOINT_CAPACITY_WEIGHT {
        bail!("legacy node endpoint capacity weight must use the default")
    }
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
    if advertisement.version >= 2
        && (advertisement.sequence == 0
            || advertisement.issued_at_unix_seconds > now.saturating_add(30)
            || now.saturating_sub(advertisement.issued_at_unix_seconds)
                > MAX_ENDPOINT_LIFETIME_SECONDS
            || advertisement.expires_at_unix_seconds <= advertisement.issued_at_unix_seconds
            || advertisement
                .expires_at_unix_seconds
                .saturating_sub(advertisement.issued_at_unix_seconds)
                > MAX_ENDPOINT_LIFETIME_SECONDS)
    {
        bail!("node endpoint advertisement revision or issue time is invalid")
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

fn validate_capacity_weight(weight: u16) -> Result<()> {
    if !(1..=MAX_ENDPOINT_CAPACITY_WEIGHT).contains(&weight) {
        bail!("node endpoint capacity weight must be between 1 and {MAX_ENDPOINT_CAPACITY_WEIGHT}")
    }
    Ok(())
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
        *self
            .events
            .write()
            .map_err(|_| anyhow!("node event bus lock is poisoned"))? = Some(context.events);
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        let event_bus = self
            .events
            .read()
            .map_err(|_| anyhow!("node event bus lock is poisoned"))?
            .clone()
            .context("nodes plugin was not initialized with an event bus")?;
        let state = self.store()?;
        let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
        let mut current = self
            .sync_worker
            .lock()
            .map_err(|_| anyhow!("node sync worker lock is poisoned"))?;
        if current.is_some() {
            bail!("nodes background worker is already running")
        }
        let worker = Self {
            state: RwLock::new(Some(state)),
            events: RwLock::new(Some(event_bus.clone())),
            secrets: self.secrets.clone(),
            transport: self.transport.clone(),
            authority_registry: Arc::clone(&self.authority_registry),
            probe_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ENDPOINT_PROBES)),
            identity_key_lock: tokio::sync::Mutex::new(()),
            handover_lock: tokio::sync::Mutex::new(()),
            policy_snapshot_lock: Mutex::new(()),
            sync_worker: Mutex::new(None),
        };
        let task = tokio::spawn(
            worker.automatic_policy_sync_loop(event_bus.subscribe(), shutdown_receiver),
        );
        *current = Some(NodesSyncWorker {
            shutdown: shutdown_sender,
            task,
        });
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let worker = self
            .sync_worker
            .lock()
            .map_err(|_| anyhow!("node sync worker lock is poisoned"))?
            .take();
        if let Some(worker) = worker {
            let _ = worker.shutdown.send(());
            worker
                .task
                .await
                .context("join nodes background discovery and replication worker")?;
        }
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
                description: "List configured node membership and revocation state without network activity. Includes safe primary-recovery guidance; it never promotes a node."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "primary_recovery_status".into(),
                title: "Check primary recovery readiness".into(),
                description: "Read authority-provider readiness and the safe next action for a primary outage or interrupted graceful handover. This operation cannot promote a node or change policy authority."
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
                id: "provision_cluster_anchor".into(),
                title: "Provision cluster trust anchor".into(),
                description: "Persist an administrator-approved cluster ID and primary identity key locally. Peer enrollment, revocation, and removal then update the signed membership snapshot and anti-rollback high-water mark in the same SQLite transaction. This does not enable crash failover.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"cluster_id":"home-cluster"}),
            },
            PluginOperation {
                id: "get_membership_revision".into(),
                title: "Export signed membership revision".into(),
                description: "Return this node's verified primary-signed membership document so an administrator can import the same proof on other nodes. This does not distribute it or enable failover.".into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "trust_primary_membership".into(),
                title: "Trust signed cluster membership".into(),
                description: "Import a primary-signed membership revision after verifying the administrator-approved primary key out of band. This node checks that its own identity key is present, persists the signed revision and monotonic successor state, and does not enable quorum, transfer, or failover.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({
                    "bootstrap_primary_public_key":"<64 hex chars, approved out of band>",
                    "revision":{
                        "version":1,
                        "cluster_id":"home-cluster",
                        "authority_node_id":"home-a",
                        "revision":1,
                        "members":[
                            {"node_id":"home-a","identity_public_key":"<64 hex chars>"},
                            {"node_id":"home-b","identity_public_key":"<64 hex chars>"}
                        ],
                        "membership_digest":"<sha256>",
                        "signature":"<128 hex chars>"
                    }
                }),
            },
            PluginOperation {
                id: "rotate_isolated_primary_identity".into(),
                title: "Rotate isolated primary identity".into(),
                description: "Rotate the anchored primary signing key using a cross-signed membership successor. This is allowed only when no peer is active and no external quorum, fencing, activation, or observer provider is configured; multi-node key rotation still requires a unanimous distributed protocol.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({}),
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
                description: "Verify and accept a self-signed peer enrollment request once. This is a local, authorized approval; transports only carry the request.".into(),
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
                id: "map_remote_user".into(),
                title: "Link a peer user to a local account".into(),
                description: "Create an explicit, locally approved identity mapping for remote node power ACL checks. The mapping is bound to the peer's current public key and does not copy roles or groups.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"issuer_node_id":"home-a","source_subject_id":"<source user UUID>","target_user_id":"<local user UUID>"}),
            },
            PluginOperation {
                id: "unmap_remote_user".into(),
                title: "Remove a peer user link".into(),
                description: "Remove an explicit local mapping used by signed remote power requests.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"issuer_node_id":"home-a","source_subject_id":"<source user UUID>"}),
            },
            PluginOperation {
                id: "list_remote_user_mappings".into(),
                title: "List linked peer users".into(),
                description: "List administrator-approved source-to-local user UUID mappings. This inventory is restricted to nodes.manage and is not included in nodes.view status.".into(),
                kind: OperationKind::Query,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "remote_reboot".into(),
                title: "Restart another node".into(),
                description: "Send a short-lived, one-use node-signed request. The destination resolves its local user, checks its own node and host power ACLs, audits, and schedules the restart.".into(),
                kind: OperationKind::Command,
                capability: "power.reboot".into(),
                input_example: serde_json::json!({"node_id":"home-b","request_id":"c7b03278-02f9-4a92-9c13-56054e2a19f4","confirmation":"REBOOT NODE home-b"}),
            },
            PluginOperation {
                id: "remote_shutdown".into(),
                title: "Shut down another node".into(),
                description: "Send a short-lived, one-use node-signed request. The destination resolves its local user, checks its own node and host power ACLs, audits, and schedules shutdown.".into(),
                kind: OperationKind::Command,
                capability: "power.shutdown".into(),
                input_example: serde_json::json!({"node_id":"home-b","request_id":"c7b03278-02f9-4a92-9c13-56054e2a19f4","confirmation":"SHUT DOWN NODE home-b"}),
            },
            PluginOperation {
                id: "publish_endpoint".into(),
                title: "Publish signed node endpoint".into(),
                description: "Accept a peer-signed, short-lived HTTPS endpoint hint and relay a newly learned revision once across configured enrolled peers; duplicate revisions stop mesh cycles and the hint never grants resource access."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"version":3,"node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin","latency_millis":12,"capacity_weight":2,"sequence":1,"issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000300,"signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "select_endpoint".into(),
                title: "Select nearest valid endpoint".into(),
                description: "Choose a reachable signed endpoint using fresh measured latency where available; advertised latency is only a fallback. Authorization remains at the selected endpoint."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.endpoints.view".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "create_app_open_handoff".into(),
                title: "Authorize app routing to a node".into(),
                description: "After source-node app.open authorization, issue a 30-second, destination-bound, one-use signature. The destination still needs a local authenticated user and its own ACL allow.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"audience_node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin"}),
            },
            PluginOperation {
                id: "select_authorized_app_endpoint".into(),
                title: "Select an authorized app node".into(),
                description: "Select a nearest valid signed endpoint authorized by app.open. Bounded transport failover may exclude previously failed candidates; callers can omit the handoff when issuing a request ticket instead. The destination still requires a local authenticated session and its own ACL allow.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","excluded_node_ids":[],"issue_handoff":true}),
            },
            PluginOperation {
                id: "validate_app_open_handoff".into(),
                title: "Validate app routing authorization".into(),
                description: "Validate a peer-signed, one-use handoff for the authenticated local username and re-check this destination's app.open ACL before routing.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","action":"app.open","handoff":{"version":1,"issuer_node_id":"home-a","audience_node_id":"home-b","subject_id":"<source user UUID>","subject_username":"alice","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin","action":"app.open","issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000030,"nonce":"<64 lowercase hex characters>","signature":"<128 hex characters>"}}),
            },
            PluginOperation {
                id: "create_app_proxy_ticket".into(),
                title: "Authorize one proxied app request".into(),
                description: "Issue a short-lived, one-use node signature bound to the exact application, method, request target and bounded HTTP body digest after source-node app.open authorization.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"audience_node_id":"home-b","resource":"app:jellyfin","method":"POST","path_and_query":"/api/item","body_sha256":"<64 lowercase hex characters>"}),
            },
            PluginOperation {
                id: "validate_app_proxy_ticket".into(),
                title: "Validate one proxied app request".into(),
                description: "Validate and consume a peer-signed app proxy request, including its bounded body digest. Legacy v1 tickets are accepted only for bodyless safe requests. In mesh mode the source grant is authoritative after matching the local username; primary-secondary mode also enforces this node's app.open ACL.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","method":"GET","path_and_query":"/web/index.html?theme=dark","ticket":{"version":1,"issuer_node_id":"home-a","audience_node_id":"home-b","subject_id":"<source user UUID>","subject_username":"alice","resource":"app:jellyfin","action":"app.open","method":"GET","path_and_query":"/web/index.html?theme=dark","issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000030,"nonce":"<64 lowercase hex characters>","signature":"<128 hex characters>"}}),
            },
            PluginOperation {
                id: "list_endpoint_advertisements".into(),
                title: "List trusted endpoint advertisements".into(),
                description: "Return fresh signed endpoint hints learned from enrolled, non-revoked peers for one resource. The result grants no access and is bounded.".into(),
                kind: OperationKind::Query,
                capability: "nodes.endpoints.view".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "discover_endpoints".into(),
                title: "Discover endpoints from peers".into(),
                description: "On demand, fetch endpoint hints from configured peers, verify each hint against enrolled identity keys, and merge valid routes. No background polling is started.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.discover".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "measure_endpoint_latencies".into(),
                title: "Measure endpoint latency".into(),
                description: "Probe active signed endpoints on demand, using authenticated HTTPS requests. Results are cached for 30 seconds; no background polling is started.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.measure".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "probe".into(),
                title: "Verify node transport".into(),
                description: "Internal authenticated health probe used by a trusted peer to measure reachability. It does not expose node inventory or grant resource access.".into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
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
                id: "sync_policy_to_secondaries".into(),
                title: "Synchronize policy to all secondaries".into(),
                description: "Allocate the next persistent policy revision and deliver one signed snapshot to every enrolled secondary with a configured transport. Results show partial failures for retry. Only the configured primary may use this operation.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "start_graceful_handover".into(),
                title: "Hand over primary leadership".into(),
                description: "Voluntary online handover. Every active enrolled member must prepare and sign the same membership epoch. The old primary commits its demotion before sending the certificate. If it crashes before any peer receives that certificate, recovery requires restoring its durable state. This does not provide crash failover. Handover is refused after cluster-anchor provisioning until the primary-key rotation protocol is implemented.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({"replacement_primary_id":"home-secondary"}),
            },
            PluginOperation {
                id: "prepare_graceful_handover".into(),
                title: "Prepare primary handover".into(),
                description: "Internal peer operation that durably records a signed unanimous-handover proposal and returns this node's identity-signed acknowledgement.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({"version":1,"operation_id":"<32 hex chars>","current_primary_id":"home-primary","replacement_primary_id":"home-secondary","previous_epoch":0,"next_epoch":1,"policy_revision":12,"policy_digest":"<sha256>","membership":[],"membership_digest":"<sha256>","issued_at_unix_seconds":1900000000,"signature":"<128 hex chars>"}),
            },
            PluginOperation {
                id: "commit_graceful_handover".into(),
                title: "Commit primary handover".into(),
                description: "Internal peer operation that validates unanimous signed acknowledgements and atomically applies the new authority, epoch, and durable commit journal.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({"prepare":{},"acknowledgements":[],"committed_at_unix_seconds":1900000001,"primary_signature":"<128 hex chars>"}),
            },
            PluginOperation {
                id: "repair_graceful_handover".into(),
                title: "Repair handover propagation".into(),
                description: "Idempotently re-send the durable commit certificate to members that did not receive it. A node can repair only if it retained that certificate; if the old primary crashed before any peer received it, restore the old primary's durable state first.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "publish_endpoint_to_peer".into(),
                title: "Publish endpoint to peer".into(),
                description: "Sign and deliver a short-lived HTTPS endpoint hint with a bounded operator-configured capacity weight to one configured peer. Endpoint selection never bypasses authorization.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-a.tailnet.example/jellyfin","latency_millis":10,"capacity_weight":2}),
            },
            PluginOperation {
                id: "publish_endpoint_to_mesh".into(),
                title: "Broadcast endpoint to mesh peers".into(),
                description: "Sign and send this node's endpoint hint with a bounded operator-configured capacity weight to every active peer with an explicit transport. Delivery is reported per peer and never bypasses authorization.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","endpoint":"https://home-a.tailnet.example/jellyfin","latency_millis":10,"capacity_weight":2}),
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
            "status"
            | "primary_recovery_status"
            | "configure"
            | "create_enrollment_request"
            | "probe" => Ok("plugin:nodes.core".into()),
            "trust_primary_membership" => {
                let _: TrustPrimaryMembershipInput = serde_json::from_value(input.clone())?;
                Ok("plugin:nodes.core".into())
            }
            "get_membership_revision" => {
                if *input != serde_json::json!({}) {
                    bail!("get_membership_revision accepts no input")
                }
                Ok("plugin:nodes.core".into())
            }
            "provision_cluster_anchor" => {
                let cluster_id = input
                    .get("cluster_id")
                    .and_then(serde_json::Value::as_str)
                    .context("cluster_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("provision_cluster_anchor accepts only cluster_id")
                }
                validate_node_id(cluster_id)?;
                Ok("plugin:nodes.core".into())
            }
            "rotate_isolated_primary_identity" => {
                if *input != serde_json::json!({}) {
                    bail!("rotate_isolated_primary_identity accepts no input")
                }
                Ok("plugin:nodes.core".into())
            }
            "start_graceful_handover"
            | "prepare_graceful_handover"
            | "commit_graceful_handover"
            | "repair_graceful_handover" => Ok("node-handover:cluster".into()),
            "upsert_peer"
            | "revoke_peer"
            | "remove_peer"
            | "accept_enrollment"
            | "configure_transport"
            | "send_enrollment"
            | "sync_policy_to_peer"
            | "sync_policy_to_secondaries"
            | "publish_endpoint_to_peer" => {
                if operation == "sync_policy_to_secondaries" {
                    if *input != serde_json::json!({}) {
                        bail!("sync_policy_to_secondaries does not accept input")
                    }
                    return Ok("node-policy:primary".into());
                }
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
            "select_endpoint"
            | "list_endpoint_advertisements"
            | "discover_endpoints"
            | "measure_endpoint_latencies" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_resource(resource)?;
                Ok(format!("node-endpoint:{resource}"))
            }
            "create_app_open_handoff"
            | "validate_app_open_handoff"
            | "create_app_proxy_ticket"
            | "validate_app_proxy_ticket"
            | "select_authorized_app_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_app_resource(resource)?;
                Ok(resource.into())
            }
            "remote_reboot" | "remote_shutdown" => {
                let request: RemotePowerRequest = serde_json::from_value(input.clone())?;
                validate_node_id(&request.node_id)?;
                uuid::Uuid::parse_str(&request.request_id)
                    .map_err(|_| anyhow!("remote power request id must be a UUID"))?;
                let action = if operation == "remote_reboot" {
                    "power.reboot"
                } else {
                    "power.shutdown"
                };
                if request.confirmation != remote_power_confirmation(action, &request.node_id)? {
                    bail!("remote power action requires its exact target confirmation")
                }
                Ok(format!("node:{}", request.node_id))
            }
            "map_remote_user" | "unmap_remote_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                validate_node_id(issuer_node_id)?;
                Ok(format!("node:{issuer_node_id}"))
            }
            "list_remote_user_mappings" => {
                if input != &serde_json::json!({}) {
                    bail!("list_remote_user_mappings accepts no input")
                }
                Ok("nodes".into())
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

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        match operation {
            "remote_reboot" | "remote_shutdown" => {
                self.invoke_remote_power(operation, input, &context).await
            }
            "authorize_remote_power_handoff" => {
                let handoff: RemotePowerAuthorizationHandoff = serde_json::from_value(
                    input
                        .get("handoff")
                        .cloned()
                        .context("remote power handoff is required")?,
                )?;
                self.authorize_remote_power_handoff(handoff, &context).await
            }
            "consume_remote_power_handoff" => {
                let handoff: RemotePowerAuthorizationHandoff = serde_json::from_value(
                    input
                        .get("handoff")
                        .cloned()
                        .context("remote power handoff is required")?,
                )?;
                self.consume_authorized_remote_power_handoff(handoff, &context)
                    .await
            }
            // Internal host signal: deliberately omitted from `operations()` so users and
            // untrusted plugin callers cannot quarantine a peer by directly invoking an API
            // endpoint. The daemon calls this only after classifying a node transport error.
            "record_app_proxy_transport_failure" => {
                let request: ReportAppProxyTransportFailureRequest = serde_json::from_value(input)?;
                validate_app_resource(&request.resource)?;
                if !context.can(&request.resource, "app.open").await? {
                    bail!("transport failure report was denied")
                }
                let recorded =
                    self.report_app_proxy_transport_failure(&request.node_id, &request.resource)?;
                Ok(serde_json::json!({
                    "node_id": request.node_id,
                    "resource": request.resource,
                    "recorded": recorded,
                    "retry_after_seconds": MAX_FAILED_ENDPOINT_RETRY_SECONDS,
                }))
            }
            "select_authorized_app_endpoint" => {
                let request: SelectAuthorizedAppEndpointRequest = serde_json::from_value(input)?;
                validate_app_resource(&request.resource)?;
                if !context.can(&request.resource, "app.open").await? {
                    bail!("app endpoint selection was denied")
                }
                if request.excluded_node_ids.len() > MAX_ENDPOINT_SELECTION_EXCLUSIONS {
                    bail!("too many excluded app endpoint nodes")
                }
                let mut excluded_node_ids = BTreeSet::new();
                for node_id in request.excluded_node_ids {
                    validate_node_id(&node_id)?;
                    if !excluded_node_ids.insert(node_id) {
                        bail!("excluded app endpoint node IDs must be unique")
                    }
                }
                // Refresh only on demand when route hints or probe results need updating. This
                // also retries a recovered peer after its bounded failure cooldown.
                self.refresh_endpoint_routes_if_needed(&request.resource)
                    .await?;
                let selection = self
                    .select_sticky_endpoint_excluding_for_client(
                        &request.resource,
                        context.subject.id,
                        now_unix_seconds()?,
                        &excluded_node_ids,
                        context.trusted_context().get("source_ip"),
                    )?
                    .context("no valid remote endpoint is available for this application")?;
                let audience_node_id = selection
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("selected endpoint has no node identity")?
                    .to_owned();
                let endpoint = selection
                    .get("endpoint")
                    .and_then(serde_json::Value::as_str)
                    .context("selected endpoint has no URL")?
                    .to_owned();
                let node_api_origin = self.transport_endpoint(&audience_node_id)?;
                let handoff = if request.issue_handoff {
                    Some(
                        self.create_app_open_authorization_handoff(
                            CreateAppOpenHandoffRequest {
                                audience_node_id,
                                resource: request.resource,
                                endpoint: endpoint.clone(),
                            },
                            &context,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let mut result = serde_json::json!({
                    "endpoint": selection.get("endpoint"),
                    "node_id": selection.get("node_id"),
                    "node_api_origin": node_api_origin,
                });
                if let Some(handoff) = handoff {
                    result["handoff"] = serde_json::to_value(handoff)?;
                }
                Ok(result)
            }
            "create_app_open_handoff" => {
                let request: CreateAppOpenHandoffRequest = serde_json::from_value(input)?;
                let handoff = self
                    .create_app_open_authorization_handoff(request, &context)
                    .await?;
                Ok(serde_json::to_value(handoff)?)
            }
            "validate_app_open_handoff" => {
                let request: ValidateAppOpenHandoffRequest = serde_json::from_value(input)?;
                self.validate_app_open_authorization_handoff(request, &context)
                    .await
            }
            "create_app_proxy_ticket" => {
                let request: CreateAppProxyTicketRequest = serde_json::from_value(input)?;
                let ticket = self
                    .create_app_proxy_authorization_ticket(request, &context)
                    .await?;
                Ok(serde_json::to_value(ticket)?)
            }
            "validate_app_proxy_ticket" => {
                let request: ValidateAppProxyTicketRequest = serde_json::from_value(input)?;
                self.validate_app_proxy_authorization_ticket(request, &context)
                    .await
            }
            _ => self.invoke(operation, input).await,
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "validate_remote_power_handoff_claims" => {
                let handoff: RemotePowerAuthorizationHandoff = serde_json::from_value(
                    input
                        .get("handoff")
                        .cloned()
                        .context("remote power handoff is required")?,
                )?;
                let configuration = self
                    .configuration()?
                    .context("nodes.core must be configured before remote power control")?;
                let issuer = self.peer(&handoff.issuer_node_id)?;
                validate_remote_power_handoff(
                    &handoff,
                    &issuer,
                    &configuration.local_node_id,
                    now_unix_seconds()?,
                )?;
                Ok(serde_json::json!({
                    "issuer_node_id": handoff.issuer_node_id,
                    "audience_node_id": handoff.audience_node_id,
                    "subject_id": handoff.subject_id,
                    "subject_username": handoff.subject_username,
                    "resource": handoff.resource,
                    "action": handoff.action,
                    "request_id": handoff.request_id,
                    "confirmation": handoff.confirmation,
                }))
            }
            "resolve_remote_power_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                let source_subject_id = input
                    .get("source_subject_id")
                    .and_then(serde_json::Value::as_str)
                    .context("source_subject_id is required")?;
                let target_user_id =
                    self.resolve_remote_user_mapping(issuer_node_id, source_subject_id)?;
                Ok(serde_json::json!({"target_user_id":target_user_id}))
            }
            "probe" => {
                if input != serde_json::json!({}) {
                    bail!("probe does not accept input")
                }
                Ok(serde_json::json!({"reachable": true}))
            }
            "status" => {
                let policy_snapshot_quarantine = self.policy_snapshot_quarantine()?;
                let policy_snapshot_quarantine_active = !policy_snapshot_quarantine.is_null();
                Ok(serde_json::json!({
                    "configuration": self.configuration()?,
                    "peers": self.peers()?,
                    "cluster_anchor": self.cluster_anchor()?,
                    "transports": self.transport_status()?,
                    "primary_recovery": self.primary_recovery_status()?,
                    "policy_snapshot_quarantine": policy_snapshot_quarantine,
                    "policy_snapshot_quarantine_recovery": policy_snapshot_quarantine_active.then_some(
                        "verify one primary writer, remove the primary peer, then explicitly re-enroll it; this clears replicated ACLs"
                    ),
                    "remote_power_supported": self.transport.is_some(),
                    "remote_power_identity_mapping_required": true,
                }))
            }
            "primary_recovery_status" => {
                if input != serde_json::json!({}) {
                    bail!("primary_recovery_status accepts no input")
                }
                Ok(serde_json::to_value(self.primary_recovery_status()?)?)
            }
            "get_membership_revision" => {
                if input != serde_json::json!({}) {
                    bail!("get_membership_revision accepts no input")
                }
                Ok(serde_json::to_value(self.signed_membership_for_export()?)?)
            }
            "list_remote_user_mappings" => {
                if input != serde_json::json!({}) {
                    bail!("list_remote_user_mappings accepts no input")
                }
                Ok(serde_json::to_value(self.remote_user_mappings()?)?)
            }
            "provision_cluster_anchor" => {
                let cluster_id = input
                    .get("cluster_id")
                    .and_then(serde_json::Value::as_str)
                    .context("cluster_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("provision_cluster_anchor accepts only cluster_id")
                }
                let anchor = self.provision_cluster_anchor(cluster_id).await?;
                self.publish_nodes_changed();
                Ok(serde_json::to_value(anchor)?)
            }
            "trust_primary_membership" => {
                let trust: TrustPrimaryMembershipInput = serde_json::from_value(input)?;
                let result = self.trust_primary_membership(trust).await?;
                self.publish_nodes_changed();
                Ok(result)
            }
            "rotate_isolated_primary_identity" => {
                if input != serde_json::json!({}) {
                    bail!("rotate_isolated_primary_identity accepts no input")
                }
                let anchor = self.rotate_isolated_primary_identity().await?;
                self.publish_nodes_changed();
                Ok(serde_json::json!({
                    "rotated": true,
                    "cluster_id": anchor.cluster_id,
                    "primary_node_id": anchor.primary_node_id,
                    "primary_public_key": anchor.primary_public_key,
                    "membership_revision": anchor.membership_revision,
                    "membership_digest": anchor.membership_digest,
                    "multi_member_rotation_supported": false,
                    "crash_failover_enabled": false
                }))
            }
            "configure" => {
                let configuration: NodeConfiguration = serde_json::from_value(input)?;
                Self::validate_configuration(&configuration)?;
                let previous = self.configuration()?;
                Self::validate_configuration_transition(previous.as_ref(), &configuration)?;
                if let Some(anchor) = self.cluster_anchor()?
                    && (configuration.mode != NodeMode::MasterSlave
                        || configuration.local_node_id != anchor.primary_node_id
                        || configuration.master_node_id.as_deref()
                            != Some(anchor.primary_node_id.as_str()))
                {
                    bail!(
                        "configured node identity cannot change after cluster anchor provisioning"
                    )
                }
                if let Some(previous) = previous {
                    let previous_primary = if previous.mode == NodeMode::MasterSlave
                        && previous.master_node_id.as_deref()
                            != Some(previous.local_node_id.as_str())
                    {
                        previous.master_node_id.clone()
                    } else {
                        None
                    };
                    let next_primary = if configuration.mode == NodeMode::MasterSlave
                        && configuration.master_node_id.as_deref()
                            != Some(configuration.local_node_id.as_str())
                    {
                        configuration.master_node_id.clone()
                    } else {
                        None
                    };
                    if let Some(previous_primary) = previous_primary
                        && Some(&previous_primary) != next_primary.as_ref()
                    {
                        self.clear_replicated_policy(&previous_primary)?;
                    }
                }
                let serialized = serde_json::to_string(&configuration)?;
                self.store()?.transaction(|transaction| {
                    let anchor: String = transaction.query_row(
                        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                        (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
                        |row| row.get(0),
                    )?;
                    if !anchor.is_empty() {
                        let anchor: NodeClusterAnchor = serde_json::from_str(&anchor)?;
                        validate_cluster_anchor(&anchor)?;
                        if configuration.mode != NodeMode::MasterSlave
                            || configuration.local_node_id != anchor.primary_node_id
                            || configuration.master_node_id.as_deref()
                                != Some(anchor.primary_node_id.as_str())
                        {
                            bail!("configured node identity cannot change after cluster anchor provisioning")
                        }
                    }
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                        (CONFIG_NAMESPACE, CONFIG_KEY, serialized),
                    )?;
                    Ok(())
                })?;
                self.publish_nodes_changed();
                Ok(serde_json::to_value(configuration)?)
            }
            "upsert_peer" => {
                let mut peer: NodePeer = serde_json::from_value(input)?;
                self.validate_peer(&peer)?;
                peer.identity_public_key.make_ascii_lowercase();
                let signing_key = self.membership_signing_key_if_anchored().await?;
                persist_peer_transition(&self.store()?, &peer, signing_key.as_ref())?;
                self.publish_nodes_changed();
                Ok(serde_json::to_value(peer)?)
            }
            "accept_enrollment" => {
                let request: NodeEnrollmentRequest = serde_json::from_value(input)?;
                let now = now_unix_seconds()?;
                validate_enrollment_request(&request, now)?;
                self.validate_enrollment_target(&request)?;
                let peer = NodePeer {
                    node_id: request.node_id.clone(),
                    identity_public_key: request.identity_public_key.to_ascii_lowercase(),
                    revoked: false,
                };
                let signing_key = self.membership_signing_key_if_anchored().await?;
                accept_enrollment_once(&self.store()?, &request, &peer, now, signing_key.as_ref())?;
                self.publish_nodes_changed();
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
                if self.clear_policy_for_removed_authority(id, false)? {
                    peer = self.peer(id)?;
                } else {
                    peer.revoked = true;
                    let signing_key = self.membership_signing_key_if_anchored().await?;
                    persist_peer_transition(&self.store()?, &peer, signing_key.as_ref())?;
                }
                self.publish_nodes_changed();
                Ok(serde_json::to_value(peer)?)
            }
            "remove_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                self.clear_policy_for_removed_authority(id, true)?;
                let signing_key = self.membership_signing_key_if_anchored().await?;
                self.remove_peer_state(id, signing_key.as_ref())?;
                self.publish_nodes_changed();
                Ok(serde_json::json!({"removed": id}))
            }
            "map_remote_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                let source_subject_id = input
                    .get("source_subject_id")
                    .and_then(serde_json::Value::as_str)
                    .context("source_subject_id is required")?;
                let target_user_id = input
                    .get("target_user_id")
                    .and_then(serde_json::Value::as_str)
                    .context("target_user_id is required")?;
                let mapping = self.set_remote_user_mapping(
                    issuer_node_id,
                    source_subject_id,
                    target_user_id,
                )?;
                Ok(serde_json::to_value(mapping)?)
            }
            "unmap_remote_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                let source_subject_id = input
                    .get("source_subject_id")
                    .and_then(serde_json::Value::as_str)
                    .context("source_subject_id is required")?;
                Ok(serde_json::json!({
                    "removed": self.remove_remote_user_mapping(issuer_node_id, source_subject_id)?
                }))
            }
            "publish_endpoint" => {
                let advertisement: NodeEndpointAdvertisement = serde_json::from_value(input)?;
                let peer = self.peer(&advertisement.node_id)?;
                validate_advertisement(&advertisement, &peer, now_unix_seconds()?)?;
                let imported = self.upsert_endpoint_advertisement(advertisement.clone())?;
                let mut result = serde_json::to_value(&advertisement)?;
                if imported {
                    // A newly accepted signed route is fanned out once to configured peers.
                    // Recipients deduplicate exact revisions before relaying, which bounds a
                    // cyclic mesh without trusting an unsigned hop count or weakening identity
                    // validation.
                    result["propagation"] =
                        self.relay_endpoint_advertisement(&advertisement).await?;
                } else {
                    result["propagation"] = serde_json::json!({
                        "attempted": 0,
                        "delivered": 0,
                        "skipped_capacity": 0,
                        "complete": true,
                        "results": [],
                        "duplicate": true,
                    });
                }
                Ok(result)
            }
            "select_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                self.refresh_endpoint_routes_if_needed(resource).await?;
                Ok(serde_json::to_value(
                    self.select_endpoint(resource, now_unix_seconds()?)?,
                )?)
            }
            "list_endpoint_advertisements" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("list_endpoint_advertisements accepts only resource")
                }
                Ok(serde_json::to_value(self.valid_endpoint_advertisements(
                    resource,
                    now_unix_seconds()?,
                )?)?)
            }
            "discover_endpoints" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("discover_endpoints accepts only resource")
                }
                self.discover_endpoint_advertisements(resource).await
            }
            "measure_endpoint_latencies" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("measure_endpoint_latencies accepts only resource")
                }
                self.measure_endpoint_latencies(resource).await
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
                let applied = self.apply_policy_snapshot(snapshot.clone(), now_unix_seconds()?)?;
                Ok(serde_json::json!({
                    "authority_node_id": snapshot.authority_node_id,
                    "sequence": snapshot.sequence,
                    "applied_rules": snapshot.rules.len(),
                    "applied": applied,
                    "duplicate": !applied,
                }))
            }
            "create_policy_snapshot" => {
                let sequence = input
                    .get("sequence")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| anyhow!("sequence is required"))?;
                let sequence = self.reserve_policy_export_sequence(Some(sequence))?;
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
                self.publish_nodes_changed();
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
                let sequence = self.reserve_policy_export_sequence(Some(sequence))?;
                let snapshot = self.create_policy_snapshot(sequence).await?;
                self.send_to_peer(
                    node_id,
                    "apply_policy_snapshot",
                    serde_json::to_value(snapshot)?,
                )
                .await
            }
            "sync_policy_to_secondaries" => {
                if input != serde_json::json!({}) {
                    bail!("sync_policy_to_secondaries does not accept input")
                }
                self.sync_policy_to_secondaries().await
            }
            "start_graceful_handover" => {
                let target = input
                    .get("replacement_primary_id")
                    .and_then(serde_json::Value::as_str)
                    .context("replacement_primary_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("start_graceful_handover accepts only replacement_primary_id")
                }
                self.start_graceful_handover(target).await
            }
            "prepare_graceful_handover" => {
                let prepare: GracefulHandoverPrepare = serde_json::from_value(input)?;
                self.receive_graceful_prepare(prepare).await
            }
            "commit_graceful_handover" => {
                let commit: GracefulHandoverCommit = serde_json::from_value(input)?;
                self.receive_graceful_commit(commit).await
            }
            "repair_graceful_handover" => {
                if input != serde_json::json!({}) {
                    bail!("repair_graceful_handover accepts no input")
                }
                let results = self.repair_graceful_handover().await?;
                let complete = results
                    .iter()
                    .all(|result| result["committed"].as_bool() == Some(true));
                Ok(serde_json::json!({"complete":complete,"results":results}))
            }
            "publish_endpoint_to_peer" => {
                #[derive(Deserialize)]
                struct Input {
                    node_id: String,
                    resource: String,
                    endpoint: String,
                    latency_millis: u32,
                    #[serde(default = "default_endpoint_capacity_weight")]
                    capacity_weight: u16,
                }
                let request: Input = serde_json::from_value(input)?;
                self.publish_endpoint_to_peer(
                    &request.node_id,
                    request.resource,
                    request.endpoint,
                    request.latency_millis,
                    request.capacity_weight,
                )
                .await
            }
            "publish_endpoint_to_mesh" => {
                #[derive(Deserialize)]
                struct Input {
                    resource: String,
                    endpoint: String,
                    latency_millis: u32,
                    #[serde(default = "default_endpoint_capacity_weight")]
                    capacity_weight: u16,
                }
                let request: Input = serde_json::from_value(input)?;
                self.publish_endpoint_to_mesh(
                    request.resource,
                    request.endpoint,
                    request.latency_millis,
                    request.capacity_weight,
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

        fn mutate_policy_after_prepare_once(
            &self,
            endpoint: &str,
            state: StateStore,
            rule: AclRule,
        ) {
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
        validate_app_open_handoff(&valid, &peer, "node-b", "app:jellyfin", "app.open", 110)
            .unwrap();

        assert!(
            validate_app_open_handoff(&valid, &peer, "node-b", "app:jellyfin", "app.open", 131,)
                .is_err()
        );
        assert!(
            validate_app_open_handoff(&valid, &peer, "node-b", "app:photos", "app.open", 110,)
                .is_err()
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
        assert!(
            validate_remote_power_handoff(&altered_confirmation, &peer, "node-b", now).is_err()
        );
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
        assert!(
            plugin
                .invoke(
                    "start_graceful_handover",
                    serde_json::json!({"replacement_primary_id":"home-b"}),
                )
                .await
                .unwrap_err()
                .to_string()
                .contains("primary-key anchor rotation")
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
        assert!(
            persist_peer_transition(&state, &invalid_signer_peer, Some(&wrong_signer)).is_err()
        );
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
        let plugin =
            NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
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
            final_rules.iter().all(|rule| {
                rule.id != replicated_rule_id("primary-next", "replacement-policy")
            })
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
        let accepted =
            policy_snapshot(&primary_key, "primary", 1, now, vec![accepted_rule.clone()]);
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
        let plugin =
            NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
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
        let first_snapshot: NodePolicySnapshot =
            serde_json::from_value(calls[0].3.clone()).unwrap();
        let second_snapshot: NodePolicySnapshot =
            serde_json::from_value(calls[1].3.clone()).unwrap();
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
        let plugin =
            NodesPlugin::with_secret_store_and_transport(secrets.clone(), transport.clone());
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
}
