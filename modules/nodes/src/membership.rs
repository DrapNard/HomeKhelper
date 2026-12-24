//! Membership.

use super::*;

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

pub(crate) fn validate_cluster_anchor(anchor: &NodeClusterAnchor) -> Result<()> {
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

pub(crate) fn signing_key_from_secret(
    bytes: &[u8],
    secret_name: &str,
) -> Result<ed25519_dalek::SigningKey> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("{secret_name} has an invalid length"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}

/// If a local primary anchor has been provisioned, commit the current peer membership and its
/// signed revision/high-water mark together with the caller's peer mutation. With no anchor, the
/// legacy local peer operation remains available but cannot claim quorum-ready membership.
pub(crate) fn update_cluster_membership_in_transaction(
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

pub(crate) fn persist_peer_transition(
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
