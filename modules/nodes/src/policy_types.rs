//! Policy types.

use super::*;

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
pub(crate) struct PendingPolicySnapshot {
    pub(crate) sequence: u64,
    pub(crate) digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct AcceptedPolicySnapshot {
    pub(crate) sequence: u64,
    pub(crate) digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct PolicySnapshotQuarantine {
    pub(crate) sequence: u64,
    pub(crate) accepted_digest: String,
    pub(crate) conflicting_digest: String,
    pub(crate) detected_at_unix_seconds: u64,
    pub(crate) reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicySnapshotPrepare {
    Apply,
    Duplicate,
    Stale,
    Quarantined,
    UnverifiableReplay,
}

pub(crate) fn policy_snapshot_state_key(authority_node_id: &str, kind: &str) -> String {
    format!("{authority_node_id}:{kind}")
}
