//! Unanimous, voluntary primary handover. This protocol never performs crash failover: the old
//! primary must be online, durably demote itself, and keep the commit certificate for repair.

use super::*;
use ed25519_dalek::Signer;
use rusqlite::OptionalExtension;

const JOURNAL_NAMESPACE: &str = "nodes.primary-handover";
const JOURNAL_KEY: &str = "pending";
const EPOCH_KEY: &str = "epoch";
const MAX_HANDOVER_AGE_SECONDS: u64 = 600;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(super) struct Member {
    node_id: String,
    identity_public_key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct AnchorRotation {
    cluster_id: String,
    previous_primary_public_key: String,
    previous_membership_revision: u64,
    previous_membership_digest: String,
    next_primary_public_key: String,
    next_membership_revision: u64,
    next_membership_digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepare {
    version: u32,
    operation_id: String,
    current_primary_id: String,
    replacement_primary_id: String,
    previous_epoch: u64,
    next_epoch: u64,
    policy_revision: u64,
    policy_digest: String,
    membership: Vec<Member>,
    membership_digest: String,
    issued_at_unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) anchor_rotation: Option<AnchorRotation>,
    pub(super) signature: String,
}

impl Prepare {
    fn bytes(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Unsigned<'a> {
            version: u32,
            operation_id: &'a str,
            current_primary_id: &'a str,
            replacement_primary_id: &'a str,
            previous_epoch: u64,
            next_epoch: u64,
            policy_revision: u64,
            policy_digest: &'a str,
            membership: &'a [Member],
            membership_digest: &'a str,
            issued_at_unix_seconds: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            anchor_rotation: Option<&'a AnchorRotation>,
        }
        Ok(serde_json::to_vec(&Unsigned {
            version: self.version,
            operation_id: &self.operation_id,
            current_primary_id: &self.current_primary_id,
            replacement_primary_id: &self.replacement_primary_id,
            previous_epoch: self.previous_epoch,
            next_epoch: self.next_epoch,
            policy_revision: self.policy_revision,
            policy_digest: &self.policy_digest,
            membership: &self.membership,
            membership_digest: &self.membership_digest,
            issued_at_unix_seconds: self.issued_at_unix_seconds,
            anchor_rotation: self.anchor_rotation.as_ref(),
        })?)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Ack {
    version: u32,
    node_id: String,
    operation_id: String,
    membership_digest: String,
    next_epoch: u64,
    policy_revision: u64,
    policy_digest: String,
    issued_at_unix_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor_rotation: Option<AnchorRotation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_membership_revision: Option<ConsulMembershipRevision>,
    signature: String,
}

impl Ack {
    fn bytes(&self) -> Vec<u8> {
        let mut message = format!(
            "homekhelper/graceful-handover-ack/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.version,
            self.node_id,
            self.operation_id,
            self.membership_digest,
            self.next_epoch,
            self.policy_revision,
            self.policy_digest,
            self.issued_at_unix_seconds,
        );
        if let Some(rot) = &self.anchor_rotation {
            message.push_str(&format!(
                "\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                rot.cluster_id,
                rot.previous_primary_public_key,
                rot.previous_membership_revision,
                rot.previous_membership_digest,
                rot.next_primary_public_key,
                rot.next_membership_revision,
                rot.next_membership_digest,
            ));
        }
        message.into_bytes()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Commit {
    pub(super) prepare: Prepare,
    pub(super) acknowledgements: Vec<Ack>,
    pub(super) committed_at_unix_seconds: u64,
    pub(super) primary_signature: String,
}

impl Commit {
    fn bytes(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Unsigned<'a> {
            prepare: &'a Prepare,
            acknowledgements: &'a [Ack],
            committed_at_unix_seconds: u64,
        }
        Ok(serde_json::to_vec(&Unsigned {
            prepare: &self.prepare,
            acknowledgements: &self.acknowledgements,
            committed_at_unix_seconds: self.committed_at_unix_seconds,
        })?)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Journal {
    prepare: Prepare,
    local_ack: Ack,
    commit: Option<Commit>,
}

fn membership_digest(members: &[Member]) -> Result<String> {
    Ok(hex_encode(&Sha256::digest(serde_json::to_vec(members)?)))
}

fn consul_members_from_handover(members: &[Member]) -> Vec<ConsulMembershipMember> {
    let mut consul_members: Vec<_> = members
        .iter()
        .map(|member| ConsulMembershipMember {
            node_id: member.node_id.clone(),
            identity_public_key: member.identity_public_key.to_ascii_lowercase(),
        })
        .collect();
    consul_members.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    consul_members
}

fn validate_anchor_rotation(
    rot: &AnchorRotation,
    prepare: &Prepare,
    members: &[Member],
) -> Result<()> {
    validate_node_id(&rot.cluster_id)?;
    validate_public_key(&rot.previous_primary_public_key)?;
    validate_public_key(&rot.next_primary_public_key)?;
    if (rot.previous_membership_revision == 0 && !rot.previous_membership_digest.is_empty())
        || (rot.previous_membership_revision > 0
            && (rot.previous_membership_digest.len() != 64
                || !rot
                    .previous_membership_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())))
    {
        bail!("handover anchor rotation previous membership fields are invalid")
    }
    let expected_next_revision = rot
        .previous_membership_revision
        .checked_add(1)
        .context("handover anchor rotation membership revision overflow")?;
    if rot.next_membership_revision != expected_next_revision {
        bail!("handover anchor rotation does not advance membership revision sequentially")
    }
    let current_member = members
        .iter()
        .find(|member| member.node_id == prepare.current_primary_id)
        .context("current primary is missing from handover membership")?;
    let target_member = members
        .iter()
        .find(|member| member.node_id == prepare.replacement_primary_id)
        .context("replacement primary is missing from handover membership")?;
    if !current_member
        .identity_public_key
        .eq_ignore_ascii_case(&rot.previous_primary_public_key)
        || !target_member
            .identity_public_key
            .eq_ignore_ascii_case(&rot.next_primary_public_key)
    {
        bail!("handover anchor rotation keys do not match enrolled cluster membership")
    }
    let consul_members = consul_members_from_handover(members);
    let expected_digest = hex_encode(&Sha256::digest(serde_json::to_vec(&consul_members)?));
    if rot.next_membership_digest != expected_digest {
        bail!("handover anchor rotation next membership digest does not match cluster membership")
    }
    Ok(())
}

fn canonical_rules(entries: Vec<(String, String)>, primary_id: &str) -> Result<Vec<AclRule>> {
    let _ = primary_id;
    let mut rules = Vec::with_capacity(entries.len());
    for (stored_id, value) in entries {
        let mut rule: AclRule =
            serde_json::from_str(&value).context("stored ACL rule is invalid during handover")?;
        if stored_id != rule.id {
            bail!("stored ACL key does not match its rule ID")
        }
        // Replicated rule IDs are intentionally re-keyed per source node. IDs do not affect
        // authorization, so erase them and sort the canonical policy contents before hashing.
        rule.id.clear();
        rules.push(rule);
    }
    let mut keyed: Vec<_> = rules
        .into_iter()
        .map(|rule| Ok((serde_json::to_string(&rule)?, rule)))
        .collect::<Result<_>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(keyed.into_iter().map(|(_, rule)| rule).collect())
}

fn current_policy_state(state: &StateStore, primary_id: &str) -> Result<(u64, String)> {
    let revision = state
        .get("policy.metadata", "revision")?
        .map(|value| {
            value
                .parse::<u64>()
                .context("stored ACL revision is invalid")
        })
        .transpose()?
        .unwrap_or(0);
    let rules = canonical_rules(state.list("policy.acl")?, primary_id)?;
    Ok((
        revision,
        hex_encode(&Sha256::digest(serde_json::to_vec(&rules)?)),
    ))
}

fn current_policy_state_in_transaction(
    transaction: &rusqlite::Transaction<'_>,
    primary_id: &str,
) -> Result<(u64, String)> {
    let revision: Option<String> = transaction
        .query_row(
            "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
            ("policy.metadata", "revision"),
            |row| row.get(0),
        )
        .optional()?;
    let revision = revision
        .map(|value| {
            value
                .parse::<u64>()
                .context("stored ACL revision is invalid")
        })
        .transpose()?
        .unwrap_or(0);
    let mut statement =
        transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
    let rules = statement
        .query_map(["policy.acl"], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let rules = canonical_rules(rules, primary_id)?;
    Ok((
        revision,
        hex_encode(&Sha256::digest(serde_json::to_vec(&rules)?)),
    ))
}

fn current_members_in_transaction(
    transaction: &rusqlite::Transaction<'_>,
    local_identity_public_key: &str,
) -> Result<Vec<Member>> {
    let configuration_json: String = transaction.query_row(
        "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
        (CONFIG_NAMESPACE, CONFIG_KEY),
        |row| row.get(0),
    )?;
    let configuration: NodeConfiguration = serde_json::from_str(&configuration_json)?;
    let mut members = vec![Member {
        node_id: configuration.local_node_id.clone(),
        identity_public_key: local_identity_public_key.to_ascii_lowercase(),
    }];
    let mut statement =
        transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
    let peers = statement
        .query_map([PEERS_NAMESPACE], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (stored_id, value) in peers {
        let peer: NodePeer = serde_json::from_str(&value)?;
        if stored_id != peer.node_id {
            bail!("stored peer key does not match its node identity")
        }
        if !peer.revoked {
            members.push(Member {
                node_id: peer.node_id,
                identity_public_key: peer.identity_public_key.to_ascii_lowercase(),
            });
        }
    }
    members.sort();
    if members.len() < 2
        || members
            .windows(2)
            .any(|pair| pair[0].node_id == pair[1].node_id)
    {
        bail!("handover membership must contain at least two unique nodes")
    }
    Ok(members)
}

impl NodesPlugin {
    async fn handover_members(&self) -> Result<Vec<Member>> {
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured")?;
        let identity = self.identity_signing_key().await?;
        let mut members = vec![Member {
            node_id: configuration.local_node_id,
            identity_public_key: hex_encode(&identity.verifying_key().to_bytes()),
        }];
        members.extend(
            self.peers()?
                .into_iter()
                .filter(|peer| !peer.revoked)
                .map(|peer| Member {
                    node_id: peer.node_id,
                    identity_public_key: peer.identity_public_key.to_ascii_lowercase(),
                }),
        );
        members.sort();
        if members.len() < 2
            || members
                .windows(2)
                .any(|pair| pair[0].node_id == pair[1].node_id)
        {
            bail!("graceful handover needs a consistent membership of at least two unique nodes")
        }
        Ok(members)
    }

    fn epoch(&self, state: &StateStore) -> Result<u64> {
        state
            .get(JOURNAL_NAMESPACE, EPOCH_KEY)?
            .map(|value| value.parse().context("stored handover epoch is invalid"))
            .transpose()
            .map(|epoch| epoch.unwrap_or(0))
    }

    fn existing_journal(&self) -> Result<Option<Journal>> {
        self.store()?
            .get(JOURNAL_NAMESPACE, JOURNAL_KEY)?
            .map(|value| serde_json::from_str(&value).context("stored handover journal is invalid"))
            .transpose()
    }

    pub(super) async fn make_prepare(&self, target: &str) -> Result<Prepare> {
        let state = self.store()?;
        let configuration = self
            .configuration()?
            .context("nodes.core must be configured")?;
        if configuration.mode != NodeMode::MasterSlave
            || configuration.master_node_id.as_deref() != Some(&configuration.local_node_id)
        {
            bail!("only the online configured primary can initiate voluntary handover")
        }
        if !self
            .peers()?
            .iter()
            .any(|peer| peer.node_id == target && !peer.revoked)
        {
            bail!("replacement primary must be an active enrolled member")
        }
        let readiness = self.authority_registry.readiness()?;
        if state
            .get(NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY)?
            .is_some()
            || readiness.quorum_provider_id.is_some()
            || readiness.fencing_provider_id.is_some()
        {
            bail!("voluntary handover cannot replace a quorum-backed authority lease")
        }
        let members = self.handover_members().await?;
        let anchor_rotation = match self.cluster_anchor()? {
            Some(anchor) => {
                if anchor.primary_node_id != configuration.local_node_id {
                    bail!("cluster anchor does not match the local primary")
                }
                let local_public_key = hex_encode(
                    &self
                        .identity_signing_key()
                        .await?
                        .verifying_key()
                        .to_bytes(),
                );
                if anchor.primary_public_key != local_public_key {
                    bail!("local Nodes identity does not match the cluster anchor")
                }
                let target_member = members
                    .iter()
                    .find(|member| member.node_id == target)
                    .context("replacement primary is missing from handover membership")?;
                let next_membership_revision = anchor
                    .membership_revision
                    .checked_add(1)
                    .context("cluster membership revision overflow")?;
                let consul_members = consul_members_from_handover(&members);
                let next_membership_digest =
                    hex_encode(&Sha256::digest(serde_json::to_vec(&consul_members)?));
                Some(AnchorRotation {
                    cluster_id: anchor.cluster_id,
                    previous_primary_public_key: anchor.primary_public_key,
                    previous_membership_revision: anchor.membership_revision,
                    previous_membership_digest: anchor.membership_digest,
                    next_primary_public_key: target_member.identity_public_key.clone(),
                    next_membership_revision,
                    next_membership_digest,
                })
            }
            None => None,
        };
        if let Some(journal) = self.existing_journal()? {
            if let Some(previous_commit) = journal.commit.as_ref() {
                if previous_commit.prepare.next_epoch != self.epoch(&state)? {
                    bail!("a prior handover commit is not fully activated locally")
                }
            } else {
                if journal.prepare.current_primary_id == configuration.local_node_id
                    && journal.prepare.previous_epoch == self.epoch(&state)?
                    && journal.prepare.replacement_primary_id == target
                    && journal.prepare.anchor_rotation == anchor_rotation
                {
                    return Ok(journal.prepare);
                }
                bail!("a different uncommitted handover is already pending")
            }
        }
        let epoch = self.epoch(&state)?;
        let (policy_revision, policy_digest) =
            current_policy_state(&state, &configuration.local_node_id)?;
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|error| anyhow!("generate handover ID: {error}"))?;
        let mut prepare = Prepare {
            version: 1,
            operation_id: hex_encode(&random),
            current_primary_id: configuration.local_node_id,
            replacement_primary_id: target.into(),
            previous_epoch: epoch,
            next_epoch: epoch.checked_add(1).context("handover epoch exhausted")?,
            policy_revision,
            policy_digest,
            membership_digest: membership_digest(&members)?,
            membership: members,
            issued_at_unix_seconds: now_unix_seconds()?,
            anchor_rotation,
            signature: String::new(),
        };
        prepare.signature = hex_encode(
            &self
                .identity_signing_key()
                .await?
                .sign(&prepare.bytes()?)
                .to_bytes(),
        );
        Ok(prepare)
    }

    async fn validate_prepare(
        &self,
        prepare: &Prepare,
        now: u64,
        require_policy_match: bool,
    ) -> Result<Vec<Member>> {
        let members = self.handover_members().await?;
        let mut supplied = prepare.membership.clone();
        supplied.sort();
        if prepare.version != 1
            || prepare.operation_id.len() != 32
            || !prepare
                .operation_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || prepare.next_epoch != prepare.previous_epoch.saturating_add(1)
            || prepare.issued_at_unix_seconds > now.saturating_add(30)
            || supplied != members
            || prepare.membership_digest != membership_digest(&members)?
        {
            bail!("handover prepare is expired or its membership/epoch binding is invalid")
        }
        let config = self
            .configuration()?
            .context("nodes.core must be configured")?;
        if config.mode != NodeMode::MasterSlave
            || config.master_node_id.as_deref() != Some(&prepare.current_primary_id)
            || self.epoch(&self.store()?)? != prepare.previous_epoch
        {
            bail!("handover prepare does not match this node's active authority and epoch")
        }
        if require_policy_match
            && current_policy_state(&self.store()?, &prepare.current_primary_id)?.1
                != prepare.policy_digest
        {
            bail!("ACL revision or content differs from the unanimous handover prepare")
        }
        let current_key = members
            .iter()
            .find(|member| member.node_id == prepare.current_primary_id)
            .context("current primary is missing from member set")?;
        VerifyingKey::from_bytes(&decode_hex::<32>(
            &current_key.identity_public_key,
            "primary key",
        )?)
        .map_err(|_| anyhow!("current primary key is invalid"))?
        .verify(
            &prepare.bytes()?,
            &Signature::from_bytes(&decode_hex::<64>(&prepare.signature, "prepare signature")?),
        )
        .map_err(|_| anyhow!("handover prepare signature is invalid"))?;
        let readiness = self.authority_registry.readiness()?;
        if self
            .store()?
            .get(NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY)?
            .is_some()
            || readiness.quorum_provider_id.is_some()
            || readiness.fencing_provider_id.is_some()
        {
            bail!("handover cannot replace an authority lease guarded by quorum/fencing providers")
        }
        match (&prepare.anchor_rotation, self.cluster_anchor()?) {
            (Some(rot), Some(anchor)) => {
                if anchor.cluster_id != rot.cluster_id
                    || anchor.primary_node_id != prepare.current_primary_id
                    || anchor.primary_public_key != rot.previous_primary_public_key
                    || anchor.membership_revision != rot.previous_membership_revision
                    || anchor.membership_digest != rot.previous_membership_digest
                {
                    bail!(
                        "handover anchor rotation does not match this node's persisted cluster anchor"
                    )
                }
                validate_anchor_rotation(rot, prepare, &members)?;
            }
            (Some(rot), None) => {
                validate_anchor_rotation(rot, prepare, &members)?;
                if let Some(serialized) = self.store()?.get(
                    PRIMARY_MEMBERSHIP_TRUST_NAMESPACE,
                    PRIMARY_MEMBERSHIP_TRUST_KEY,
                )? {
                    let trust: PrimaryMembershipTrustRecord = serde_json::from_str(&serialized)
                        .context("stored signed membership trust record is invalid")?;
                    if trust.revision.cluster_id != rot.cluster_id
                        || trust.revision.authority_node_id != prepare.current_primary_id
                        || trust.current_primary_public_key != rot.previous_primary_public_key
                        || trust.revision.revision > rot.previous_membership_revision
                    {
                        bail!(
                            "handover anchor rotation conflicts with this node's trusted primary membership"
                        )
                    }
                }
            }
            (None, Some(_)) => {
                bail!(
                    "anchored cluster requires primary-key anchor rotation during graceful handover"
                )
            }
            (None, None) => {}
        }
        Ok(members)
    }

    async fn prepare_local(&self, prepare: Prepare) -> Result<Ack> {
        let state = self.store()?;
        let now = now_unix_seconds()?;
        if now.saturating_sub(prepare.issued_at_unix_seconds) > MAX_HANDOVER_AGE_SECONDS {
            bail!("handover prepare is expired")
        }
        let members = self.validate_prepare(&prepare, now, true).await?;
        let existing_journal_value = state.get(JOURNAL_NAMESPACE, JOURNAL_KEY)?;
        if let Some(value) = existing_journal_value.as_deref() {
            let journal: Journal =
                serde_json::from_str(value).context("stored handover journal is invalid")?;
            if journal.prepare == prepare {
                return Ok(journal.local_ack);
            }
            let can_replace = match journal.commit.as_ref() {
                Some(commit) => commit.prepare.next_epoch == prepare.previous_epoch,
                None => {
                    journal.prepare.current_primary_id == prepare.current_primary_id
                        && journal.prepare.previous_epoch == prepare.previous_epoch
                }
            };
            if !can_replace {
                bail!("a different committed authority or epoch is already journaled")
            }
        }
        let config = self
            .configuration()?
            .context("nodes.core must be configured")?;
        let local_identity_public_key = members
            .iter()
            .find(|member| member.node_id == config.local_node_id)
            .map(|member| member.identity_public_key.clone())
            .context("local node is absent from the handover membership")?;
        let next_membership_revision = match &prepare.anchor_rotation {
            Some(rot) if config.local_node_id == prepare.replacement_primary_id => {
                let signing_key = self.identity_signing_key().await?;
                Some(ConsulMembershipRevision::sign(
                    rot.cluster_id.clone(),
                    prepare.replacement_primary_id.clone(),
                    rot.next_membership_revision,
                    consul_members_from_handover(&members),
                    &signing_key,
                )?)
            }
            _ => None,
        };
        let mut ack = Ack {
            version: 1,
            node_id: config.local_node_id,
            operation_id: prepare.operation_id.clone(),
            membership_digest: prepare.membership_digest.clone(),
            next_epoch: prepare.next_epoch,
            policy_revision: prepare.policy_revision,
            policy_digest: prepare.policy_digest.clone(),
            issued_at_unix_seconds: now_unix_seconds()?,
            anchor_rotation: prepare.anchor_rotation.clone(),
            next_membership_revision,
            signature: String::new(),
        };
        ack.signature = hex_encode(
            &self
                .identity_signing_key()
                .await?
                .sign(&ack.bytes())
                .to_bytes(),
        );
        let journal = Journal {
            prepare,
            local_ack: ack.clone(),
            commit: None,
        };
        state.transaction(|tx| {
            let current_journal: Option<String> = tx
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (JOURNAL_NAMESPACE, JOURNAL_KEY),
                    |row| row.get(0),
                )
                .optional()?;
            if current_journal != existing_journal_value {
                bail!("handover journal changed while preparing this member")
            }
            let current_members = current_members_in_transaction(tx, &local_identity_public_key)?;
            if current_members != journal.prepare.membership
                || membership_digest(&current_members)? != journal.prepare.membership_digest
            {
                bail!("membership changed while this member was preparing handover")
            }
            let configuration_json: String = tx.query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (CONFIG_NAMESPACE, CONFIG_KEY),
                |row| row.get(0),
            )?;
            let configuration: NodeConfiguration = serde_json::from_str(&configuration_json)?;
            let stored_epoch: Option<String> = tx
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (JOURNAL_NAMESPACE, EPOCH_KEY),
                    |row| row.get(0),
                )
                .optional()?;
            let epoch = stored_epoch
                .map(|value| value.parse::<u64>())
                .transpose()
                .context("stored handover epoch is invalid")?
                .unwrap_or(0);
            if configuration.local_node_id != journal.local_ack.node_id
                || configuration.mode != NodeMode::MasterSlave
                || configuration.master_node_id.as_deref()
                    != Some(journal.prepare.current_primary_id.as_str())
                || epoch != journal.prepare.previous_epoch
            {
                bail!("authority changed while this member was preparing handover")
            }
            let current_policy =
                current_policy_state_in_transaction(tx, &journal.prepare.current_primary_id)?;
            if current_policy.0 != journal.prepare.policy_revision
                || current_policy.1 != journal.prepare.policy_digest
            {
                bail!("ACL policy changed while this member was preparing handover")
            }
            tx.execute("INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (JOURNAL_NAMESPACE, JOURNAL_KEY, serde_json::to_string(&journal)?))?;
            Ok(())
        })?;
        Ok(ack)
    }

    async fn validate_commit(&self, commit: &Commit, now: u64) -> Result<Vec<Member>> {
        let members = self.validate_prepare(&commit.prepare, now, false).await?;
        if commit.committed_at_unix_seconds < commit.prepare.issued_at_unix_seconds
            || commit.committed_at_unix_seconds > now.saturating_add(30)
        {
            bail!("handover commit timestamp is invalid")
        }
        let keys: BTreeMap<_, _> = members
            .iter()
            .map(|m| (m.node_id.as_str(), m.identity_public_key.as_str()))
            .collect();
        let mut ack_ids = Vec::new();
        for ack in &commit.acknowledgements {
            if ack.version != 1
                || ack.operation_id != commit.prepare.operation_id
                || ack.membership_digest != commit.prepare.membership_digest
                || ack.next_epoch != commit.prepare.next_epoch
                || ack.policy_revision != commit.prepare.policy_revision
                || ack.policy_digest != commit.prepare.policy_digest
                || ack.issued_at_unix_seconds < commit.prepare.issued_at_unix_seconds
                || ack.issued_at_unix_seconds > commit.committed_at_unix_seconds
                || ack.anchor_rotation != commit.prepare.anchor_rotation
            {
                bail!("handover acknowledgement is not bound to the commit")
            }
            if let Some(rot) = &commit.prepare.anchor_rotation {
                if ack.node_id == commit.prepare.replacement_primary_id {
                    let rev = ack.next_membership_revision.as_ref().context(
                        "replacement primary acknowledgement is missing signed membership revision",
                    )?;
                    rev.verify(
                        &rot.cluster_id,
                        &commit.prepare.replacement_primary_id,
                        &rot.next_primary_public_key,
                    )?;
                    if rev.revision != rot.next_membership_revision
                        || rev.membership_digest != rot.next_membership_digest
                        || rev.members != consul_members_from_handover(&members)
                    {
                        bail!(
                            "replacement primary signed membership revision does not match anchor rotation"
                        )
                    }
                } else if ack.next_membership_revision.is_some() {
                    bail!(
                        "unexpected membership revision certificate on non-target acknowledgement"
                    )
                }
            } else if ack.next_membership_revision.is_some() {
                bail!("unexpected membership revision certificate without anchor rotation")
            }
            let key = keys
                .get(ack.node_id.as_str())
                .context("acknowledgement is from an unknown member")?;
            VerifyingKey::from_bytes(&decode_hex::<32>(key, "member key")?)
                .map_err(|_| anyhow!("member key is invalid"))?
                .verify(
                    &ack.bytes(),
                    &Signature::from_bytes(&decode_hex::<64>(&ack.signature, "ack signature")?),
                )
                .map_err(|_| anyhow!("member acknowledgement signature is invalid"))?;
            ack_ids.push(ack.node_id.as_str());
        }
        ack_ids.sort_unstable();
        let expected: Vec<_> = members.iter().map(|m| m.node_id.as_str()).collect();
        if ack_ids != expected || ack_ids.windows(2).any(|pair| pair[0] == pair[1]) {
            bail!(
                "voluntary handover requires exactly one signed acknowledgement from every member"
            )
        }
        let primary_key = keys
            .get(commit.prepare.current_primary_id.as_str())
            .context("primary key missing")?;
        VerifyingKey::from_bytes(&decode_hex::<32>(primary_key, "primary key")?)
            .map_err(|_| anyhow!("primary key is invalid"))?
            .verify(
                &commit.bytes()?,
                &Signature::from_bytes(&decode_hex::<64>(
                    &commit.primary_signature,
                    "commit signature",
                )?),
            )
            .map_err(|_| anyhow!("handover commit signature is invalid"))?;
        Ok(members)
    }

    async fn apply_commit(&self, commit: Commit) -> Result<()> {
        let state = self.store()?;
        let observed_journal = state.get(JOURNAL_NAMESPACE, JOURNAL_KEY)?;
        let local_identity_public_key = hex_encode(
            &self
                .identity_signing_key()
                .await?
                .verifying_key()
                .to_bytes(),
        );
        let local_node_id = self
            .configuration()?
            .context("nodes.core must be configured")?
            .local_node_id;
        let mut journal = match observed_journal.clone() {
            Some(value) => {
                let existing: Journal = serde_json::from_str(&value)?;
                if existing.prepare == commit.prepare {
                    let certificate_ack = commit
                        .acknowledgements
                        .iter()
                        .find(|ack| ack.node_id == local_node_id)
                        .context("commit certificate is missing this member's acknowledgement")?;
                    if &existing.local_ack != certificate_ack {
                        bail!("commit acknowledgement differs from the locally persisted prepare")
                    }
                    if let Some(old) = &existing.commit {
                        if old == &commit {
                            return Ok(());
                        }
                        bail!("a different handover commit is already durable")
                    }
                    existing
                } else if let Some(previous) = existing.commit.as_ref() {
                    if previous.prepare.next_epoch != commit.prepare.previous_epoch {
                        bail!("new handover does not continue the locally committed epoch")
                    }
                    let local_ack = commit
                        .acknowledgements
                        .iter()
                        .find(|ack| ack.node_id == local_node_id)
                        .context("commit certificate is missing this member's acknowledgement")?
                        .clone();
                    Journal {
                        prepare: commit.prepare.clone(),
                        local_ack,
                        commit: None,
                    }
                } else {
                    bail!("commit does not match durable prepare")
                }
            }
            None => {
                if local_node_id != commit.prepare.current_primary_id {
                    bail!("handover commit has no durable local prepare")
                }
                let local_ack = commit
                    .acknowledgements
                    .iter()
                    .find(|ack| ack.node_id == local_node_id)
                    .context("commit certificate is missing the primary acknowledgement")?
                    .clone();
                Journal {
                    prepare: commit.prepare.clone(),
                    local_ack,
                    commit: None,
                }
            }
        };
        let now = now_unix_seconds()?;
        self.validate_commit(&commit, now).await?;
        state.transaction(|tx| {
            let current_journal: Option<String> = tx
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (JOURNAL_NAMESPACE, JOURNAL_KEY),
                    |row| row.get(0),
                )
                .optional()?;
            if current_journal != observed_journal {
                bail!("handover journal changed while applying commit")
            }
            let current_members = current_members_in_transaction(tx, &local_identity_public_key)?;
            if current_members != commit.prepare.membership
                || membership_digest(&current_members)? != commit.prepare.membership_digest
            {
                bail!("membership changed after unanimous handover preparation")
            }
            let current_policy =
                current_policy_state_in_transaction(tx, &commit.prepare.current_primary_id)?;
            if current_policy.0 != commit.prepare.policy_revision
                || current_policy.1 != commit.prepare.policy_digest
            {
                bail!("ACL policy changed after unanimous handover preparation")
            }
            let config_json: String = tx.query_row("SELECT value FROM kv WHERE namespace=?1 AND key=?2", (CONFIG_NAMESPACE, CONFIG_KEY), |row| row.get(0))?;
            let mut config: NodeConfiguration = serde_json::from_str(&config_json)?;
            if config.local_node_id != local_node_id {
                bail!("local node identity changed during primary handover")
            }
            let epoch_text: Option<String> = tx.query_row("SELECT value FROM kv WHERE namespace=?1 AND key=?2", (JOURNAL_NAMESPACE, EPOCH_KEY), |row| row.get(0)).optional()?;
            let epoch = epoch_text.map(|v| v.parse::<u64>()).transpose()?.unwrap_or(0);
            if config.mode != NodeMode::MasterSlave || config.master_node_id.as_deref() != Some(&commit.prepare.current_primary_id) || epoch != commit.prepare.previous_epoch {
                bail!("authority changed after handover prepare")
            }
            if tx.query_row("SELECT 1 FROM kv WHERE namespace=?1 AND key=?2", (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY), |_| Ok(())).optional()?.is_some() {
                bail!("quorum lease prevents local voluntary handover")
            }
            if let Some(rot) = &commit.prepare.anchor_rotation {
                let existing_anchor: Option<String> = tx
                    .query_row(
                        "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                        (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(serialized) = existing_anchor.filter(|s| !s.is_empty()) {
                    let current_anchor: NodeClusterAnchor = serde_json::from_str(&serialized)?;
                    validate_cluster_anchor(&current_anchor)?;
                    if current_anchor.cluster_id != rot.cluster_id
                        || current_anchor.primary_node_id != commit.prepare.current_primary_id
                        || current_anchor.primary_public_key != rot.previous_primary_public_key
                        || current_anchor.membership_revision != rot.previous_membership_revision
                        || current_anchor.membership_digest != rot.previous_membership_digest
                    {
                        bail!("cluster anchor changed after handover prepare")
                    }
                }
                let next_rev = commit
                    .acknowledgements
                    .iter()
                    .find(|ack| ack.node_id == commit.prepare.replacement_primary_id)
                    .and_then(|ack| ack.next_membership_revision.as_ref())
                    .context("replacement primary acknowledgement is missing signed membership revision")?;
                let next_anchor = NodeClusterAnchor {
                    version: 1,
                    cluster_id: rot.cluster_id.clone(),
                    primary_node_id: commit.prepare.replacement_primary_id.clone(),
                    primary_public_key: rot.next_primary_public_key.clone(),
                    membership_revision: rot.next_membership_revision,
                    membership_digest: rot.next_membership_digest.clone(),
                };
                validate_cluster_anchor(&next_anchor)?;
                tx.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (
                        CLUSTER_ANCHOR_NAMESPACE,
                        CLUSTER_ANCHOR_KEY,
                        serde_json::to_string(&next_anchor)?,
                    ),
                )?;
                tx.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (
                        MEMBERSHIP_REVISION_NAMESPACE,
                        MEMBERSHIP_REVISION_KEY,
                        serde_json::to_string(next_rev)?,
                    ),
                )?;
            }
            config.master_node_id = Some(commit.prepare.replacement_primary_id.clone());
            journal.commit = Some(commit.clone());
            tx.execute("UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2", (CONFIG_NAMESPACE, CONFIG_KEY, serde_json::to_string(&config)?))?;
            tx.execute("INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value", (JOURNAL_NAMESPACE, EPOCH_KEY, commit.prepare.next_epoch.to_string()))?;
            tx.execute("INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value", (JOURNAL_NAMESPACE, JOURNAL_KEY, serde_json::to_string(&journal)?))?;
            Ok(())
        })?;
        self.publish_nodes_changed();
        Ok(())
    }

    pub(super) async fn start_graceful_handover(&self, target: &str) -> Result<serde_json::Value> {
        let _handover_guard = self.handover_lock.lock().await;
        self.start_graceful_handover_locked(target).await
    }

    async fn start_graceful_handover_locked(&self, target: &str) -> Result<serde_json::Value> {
        let prepare = self.make_prepare(target).await?;
        let mut acknowledgements = BTreeMap::new();
        let peers = self
            .peers()?
            .into_iter()
            .filter(|peer| !peer.revoked)
            .collect::<Vec<_>>();
        let mut prepare_results = Vec::new();
        for peer in peers {
            let result = self
                .send_to_peer(
                    &peer.node_id,
                    "prepare_graceful_handover",
                    serde_json::to_value(&prepare)?,
                )
                .await;
            match result {
                Ok(value) => match serde_json::from_value::<Ack>(value) {
                    Ok(ack) if ack.node_id == peer.node_id => { acknowledgements.insert(ack.node_id.clone(), ack); prepare_results.push(serde_json::json!({"node_id":peer.node_id,"prepared":true})); }
                    Ok(_) => prepare_results.push(serde_json::json!({"node_id":peer.node_id,"prepared":false,"error":"peer acknowledged under an unexpected node identity"})),
                    Err(error) => prepare_results.push(serde_json::json!({"node_id":peer.node_id,"prepared":false,"error":error.to_string()})),
                },
                Err(error) => prepare_results.push(serde_json::json!({"node_id":peer.node_id,"prepared":false,"error":format!("{error:#}")})),
            }
        }
        if acknowledgements.len() != prepare.membership.len().saturating_sub(1) {
            return Ok(
                serde_json::json!({"committed":false,"old_primary_still_active":true,"phase":"preparing","operation_id":prepare.operation_id,"required_remote_members":prepare.membership.len().saturating_sub(1),"received_acks":acknowledgements.len(),"results":prepare_results}),
            );
        }
        // The old primary deliberately does not persist its prepare until every remote member
        // has prepared. This keeps it writable and authoritative if a peer is offline or stale.
        let local_id = self
            .configuration()?
            .context("nodes.core must be configured")?
            .local_node_id;
        let mut local_ack = Ack {
            version: 1,
            node_id: local_id,
            operation_id: prepare.operation_id.clone(),
            membership_digest: prepare.membership_digest.clone(),
            next_epoch: prepare.next_epoch,
            policy_revision: prepare.policy_revision,
            policy_digest: prepare.policy_digest.clone(),
            issued_at_unix_seconds: now_unix_seconds()?,
            anchor_rotation: prepare.anchor_rotation.clone(),
            next_membership_revision: None,
            signature: String::new(),
        };
        local_ack.signature = hex_encode(
            &self
                .identity_signing_key()
                .await?
                .sign(&local_ack.bytes())
                .to_bytes(),
        );
        acknowledgements.insert(local_ack.node_id.clone(), local_ack);
        let mut commit = Commit {
            prepare,
            acknowledgements: acknowledgements.into_values().collect(),
            committed_at_unix_seconds: now_unix_seconds()?,
            primary_signature: String::new(),
        };
        commit
            .acknowledgements
            .sort_by(|a, b| a.node_id.cmp(&b.node_id));
        commit.primary_signature = hex_encode(
            &self
                .identity_signing_key()
                .await?
                .sign(&commit.bytes()?)
                .to_bytes(),
        );
        // Persist the new role and commit journal in one transaction before sending any commit.
        self.apply_commit(commit.clone()).await?;
        let results = self.repair_graceful_handover().await?;
        let complete = results
            .iter()
            .all(|r| r["committed"].as_bool() == Some(true));
        Ok(
            serde_json::json!({"committed":true,"complete":complete,"phase":if complete {"active"} else {"repair_required"},"operation_id":commit.prepare.operation_id,"authority_node_id":commit.prepare.replacement_primary_id,"epoch":commit.prepare.next_epoch,"results":results}),
        )
    }

    pub(super) async fn receive_graceful_prepare(
        &self,
        prepare: Prepare,
    ) -> Result<serde_json::Value> {
        Ok(serde_json::to_value(self.prepare_local(prepare).await?)?)
    }

    pub(super) async fn receive_graceful_commit(
        &self,
        commit: Commit,
    ) -> Result<serde_json::Value> {
        let operation_id = commit.prepare.operation_id.clone();
        self.apply_commit(commit).await?;
        Ok(serde_json::json!({"committed":true,"operation_id":operation_id}))
    }

    pub(super) async fn repair_graceful_handover(&self) -> Result<Vec<serde_json::Value>> {
        let journal = self
            .existing_journal()?
            .context("no graceful handover journal exists")?;
        let commit = journal.commit.context(
            "handover is not committed; retry start_primary_handover to finish preparation",
        )?;
        let local = self
            .configuration()?
            .context("nodes.core must be configured")?
            .local_node_id;
        let mut results = Vec::new();
        for member in commit
            .prepare
            .membership
            .iter()
            .filter(|member| member.node_id != local)
        {
            let result = self
                .send_to_peer(
                    &member.node_id,
                    "commit_graceful_handover",
                    serde_json::to_value(&commit)?,
                )
                .await;
            results.push(match result {
                Ok(_) => serde_json::json!({"node_id":member.node_id,"committed":true}),
                Err(error) => serde_json::json!({"node_id":member.node_id,"committed":false,"error":format!("{error:#}")}),
            });
        }
        Ok(results)
    }
}
