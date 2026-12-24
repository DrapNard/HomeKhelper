//! Messages.

use super::*;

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

pub(crate) fn default_endpoint_capacity_weight() -> u16 {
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
pub(crate) struct RemoteUserMapping {
    pub(crate) issuer_node_id: String,
    pub(crate) source_subject_id: String,
    pub(crate) issuer_identity_public_key: String,
    pub(crate) target_user_id: String,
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
pub(crate) struct CreateAppOpenHandoffRequest {
    pub(crate) audience_node_id: String,
    pub(crate) resource: String,
    pub(crate) endpoint: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValidateAppOpenHandoffRequest {
    pub(crate) handoff: AppOpenAuthorizationHandoff,
    pub(crate) resource: String,
    pub(crate) action: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateAppProxyTicketRequest {
    pub(crate) audience_node_id: String,
    pub(crate) resource: String,
    pub(crate) method: String,
    pub(crate) path_and_query: String,
    #[serde(default = "empty_app_proxy_body_sha256")]
    pub(crate) body_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValidateAppProxyTicketRequest {
    pub(crate) ticket: AppProxyAuthorizationTicket,
    pub(crate) resource: String,
    pub(crate) method: String,
    pub(crate) path_and_query: String,
    #[serde(default = "empty_app_proxy_body_sha256")]
    pub(crate) body_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemotePowerRequest {
    pub(crate) node_id: String,
    pub(crate) request_id: String,
    pub(crate) confirmation: String,
}

pub(crate) fn empty_app_proxy_body_sha256() -> String {
    EMPTY_APP_PROXY_BODY_SHA256.to_owned()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReportAppProxyTransportFailureRequest {
    pub(crate) node_id: String,
    pub(crate) resource: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SelectAuthorizedAppEndpointRequest {
    pub(crate) resource: String,
    #[serde(default)]
    pub(crate) excluded_node_ids: Vec<String>,
    #[serde(default = "default_true")]
    pub(crate) issue_handoff: bool,
}

pub(crate) fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct EndpointLatencyObservation {
    #[serde(default)]
    pub(crate) probe_sequence: u64,
    pub(crate) measured_at_unix_seconds: u64,
    pub(crate) latency_millis: u32,
    pub(crate) reachable: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct EndpointAffinity {
    pub(crate) resource: String,
    pub(crate) node_id: String,
    pub(crate) expires_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct EndpointConflict {
    pub(crate) resource: String,
    pub(crate) sequence: u64,
    pub(crate) expires_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct GlobalEndpointQuarantine {
    pub(crate) expires_at_unix_seconds: u64,
    pub(crate) reason: String,
}
