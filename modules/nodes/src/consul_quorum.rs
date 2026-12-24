//! Optional Consul KV primitives for nodes primary-secondary coordination.
//!
//! The Consul lease adapter below provides an explicitly bounded quorum-backed lease view and
//! monotonic local high-water checks. It deliberately does not claim cluster activation, fencing,
//! or crash-failover readiness. Every node that enforces policy must refresh this adapter from a
//! linearizable Consul read; stale or unavailable cache state denies mutations. A separately
//! registered cluster-activation provider and a fencing provider are still required before a
//! leadership transfer can be enabled.
//!
//! Lease expiry is checked against a local wall clock with a five-second margin. The in-process
//! guard detects clock steps relative to monotonic time, but the repository has no durable trusted
//! time/anti-rollback source across daemon restart. A provider cannot claim crash-safe leases until
//! trusted time, external anti-rollback/fencing, and integration with the signed membership
//! high-water mark are supplied.
//! Consul CAS preserves revision order only within retained KV history. The local high-water
//! record detects a restored Consul snapshot only while the HomeKhelper state containing that
//! high-water record is retained. Restoring both stores together is not detected; production
//! crash-failover must additionally use an independent rollback-resistant activation/fencing
//! provider. No automatic failover is enabled by this adapter.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use homekhelper_secrets::SecretStore;
use reqwest::{Client, StatusCode, Url, header::HeaderValue};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const CONSUL_TOKEN_NAMESPACE: &str = "nodes.quorum.consul";
const CONSUL_HIGH_WATER_NAMESPACE: &str = "nodes.consul-quorum-high-water";
const CONSUL_HIGH_WATER_KEY_PREFIX: &str = "cluster.";
const EPOCH_TRANSITION_CLOCK_SKEW_SECONDS: u64 = 5;
const MAX_TRANSFER_RECEIPT_AGE_SECONDS: u64 = 120;
const DEFAULT_AUTHORITY_LEASE_SECONDS: u64 = 30;
const MAX_AUTHORITY_CACHE_AGE: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ConsulAuthorityHighWater {
    version: u32,
    cluster_id: String,
    authority_epoch: u64,
    consul_modify_index: u64,
    primary_node_id: String,
    lease_expires_at_unix_seconds: u64,
    membership: ConsulMembershipRevision,
}

#[derive(Clone)]
struct CachedConsulAuthority {
    record: ConsulAuthorityRecord,
    modify_index: u64,
    membership_revision: u64,
    membership_digest: String,
    observed_at: Instant,
}

/// Registered by `nodes.core` when an administrator has provisioned a Consul endpoint, a
/// SecretStore token reference, the cluster signing key, and a signed membership trust anchor.
/// It never enables crash failover by itself: its cached lease is only a bounded read view, and
/// the registry still requires independent activation and fencing providers.
pub struct ConsulPrimaryQuorumProvider {
    client: Arc<ConsulQuorumKvClient>,
    state: homekhelper_state::StateStore,
    cluster_id: String,
    local_node_id: String,
    trusted_membership_public_key: String,
    membership_anchor: ConsulMembershipRevision,
    initial_authority_epoch: u64,
    signing_key: Option<SigningKey>,
    verifying_key: VerifyingKey,
    cache: Mutex<Option<CachedConsulAuthority>>,
    refresh_gate: tokio::sync::Mutex<()>,
}

/// Explicit, administrator-provisioned trust inputs shared by enforcing and observer-only
/// Consul providers. The private signing key remains a separate constructor argument and is
/// omitted entirely for read-only observers.
pub struct ConsulPrimaryQuorumSettings {
    pub cluster_id: String,
    pub local_node_id: String,
    pub trusted_membership_public_key: String,
    pub membership_anchor: ConsulMembershipRevision,
    pub initial_authority_epoch: u64,
}

#[derive(Clone, Copy)]
struct ClockSample {
    wall_unix_seconds: u64,
    monotonic: Instant,
}

/// Runtime-only protection against wall-clock jumps. The first sample trusts the OS clock; after
/// restart, expiry remains unprovable until a platform-provided persistent trusted clock exists.
#[derive(Default)]
pub struct LeaseClockGuard {
    last: Mutex<Option<ClockSample>>,
}

impl LeaseClockGuard {
    pub fn now_unix_seconds(&self) -> Result<u64> {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock predates Unix epoch")?
            .as_secs();
        self.observe(wall, Instant::now())
    }

    fn observe(&self, wall_unix_seconds: u64, monotonic: Instant) -> Result<u64> {
        let mut last = self
            .last
            .lock()
            .map_err(|_| anyhow!("Consul lease clock guard lock poisoned"))?;
        if let Some(previous) = *last {
            let elapsed = monotonic
                .checked_duration_since(previous.monotonic)
                .ok_or_else(|| anyhow!("monotonic clock moved backwards"))?
                .as_secs();
            let expected = previous.wall_unix_seconds.saturating_add(elapsed);
            if wall_unix_seconds.abs_diff(expected) > EPOCH_TRANSITION_CLOCK_SKEW_SECONDS {
                bail!("local wall clock stepped beyond the lease safety margin")
            }
        }
        *last = Some(ClockSample {
            wall_unix_seconds,
            monotonic,
        });
        Ok(wall_unix_seconds)
    }
}

/// Non-secret Consul endpoint and credential reference. Token contents are resolved on demand
/// from SecretStore and are never persisted in node configuration or emitted in diagnostics.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsulQuorumConfig {
    pub api_origin: String,
    /// Relative Consul KV prefix, for example `homekhelper/authority/v1`.
    pub key_prefix: String,
    pub bearer_secret_key: String,
}

impl ConsulQuorumConfig {
    fn validate(&self) -> Result<()> {
        let origin = Url::parse(&self.api_origin).context("parse Consul API origin")?;
        if origin.scheme() != "https"
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
        {
            bail!("Consul API origin must be a bare HTTPS origin")
        }
        validate_key_path(&self.key_prefix)?;
        validate_secret_reference(&self.bearer_secret_key)?;
        Ok(())
    }
}

/// Signed durable epoch value stored under a cluster-specific Consul KV key.
///
/// Consul's `ModifyIndex` is used internally for CAS. A contender may only write the next epoch
/// after the current lease expires. The signature binds the complete
/// identity and epoch tuple, but does not itself fence the old primary.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsulAuthorityRecord {
    pub version: u32,
    pub cluster_id: String,
    pub primary_node_id: String,
    pub authority_epoch: u64,
    pub lease_expires_at_unix_seconds: u64,
    pub signature: String,
}

impl ConsulAuthorityRecord {
    pub fn sign(
        cluster_id: String,
        primary_node_id: String,
        authority_epoch: u64,
        lease_expires_at_unix_seconds: u64,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        let mut record = Self {
            version: 1,
            cluster_id,
            primary_node_id,
            authority_epoch,
            lease_expires_at_unix_seconds,
            signature: String::new(),
        };
        record.validate_fields()?;
        record.signature = encode_hex(&signing_key.sign(&record.signing_bytes()).to_bytes());
        Ok(record)
    }

    pub fn verify(&self, expected_cluster_id: &str, verifying_key: &VerifyingKey) -> Result<()> {
        self.validate_fields()?;
        if self.cluster_id != expected_cluster_id {
            bail!("Consul authority record belongs to another cluster")
        }
        let signature = decode_hex::<64>(&self.signature, "Consul authority signature")?;
        verifying_key
            .verify(&self.signing_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("Consul authority record signature is invalid"))
    }

    /// Verify both the provider signature and a conservative live-lease deadline before the
    /// record is turned into a policy authority state. Expired/near-expiry records may still be
    /// inspected for CAS recovery but must never authorize a mutation.
    pub fn to_policy_authority_state(
        &self,
        expected_cluster_id: &str,
        verifying_key: &VerifyingKey,
        clock: &LeaseClockGuard,
    ) -> Result<super::PolicyAuthorityState> {
        self.to_policy_authority_state_at(
            expected_cluster_id,
            verifying_key,
            clock.now_unix_seconds()?,
        )
    }

    fn to_policy_authority_state_at(
        &self,
        expected_cluster_id: &str,
        verifying_key: &VerifyingKey,
        now_unix_seconds: u64,
    ) -> Result<super::PolicyAuthorityState> {
        self.verify(expected_cluster_id, verifying_key)?;
        if self.lease_expires_at_unix_seconds
            <= now_unix_seconds.saturating_add(EPOCH_TRANSITION_CLOCK_SKEW_SECONDS)
        {
            bail!("Consul authority lease is expired or within the clock-skew margin")
        }
        Ok(super::PolicyAuthorityState {
            version: 1,
            cluster_id: self.cluster_id.clone(),
            local_node_id: self.primary_node_id.clone(),
            authority_epoch: self.authority_epoch,
            lease_expires_at_unix_seconds: self.lease_expires_at_unix_seconds,
            provider_id: "quorum.consul".into(),
            provider_proof: self.signature.clone(),
        })
    }

    pub fn from_policy_authority_state(lease: &super::PolicyAuthorityState) -> Result<Self> {
        if lease.version != 1 || lease.provider_id != "quorum.consul" {
            bail!("policy authority lease is not a Consul quorum lease")
        }
        let record = Self {
            version: 1,
            cluster_id: lease.cluster_id.clone(),
            primary_node_id: lease.local_node_id.clone(),
            authority_epoch: lease.authority_epoch,
            lease_expires_at_unix_seconds: lease.lease_expires_at_unix_seconds,
            signature: lease.provider_proof.clone(),
        };
        record.validate_fields()?;
        Ok(record)
    }

    fn validate_fields(&self) -> Result<()> {
        super::validate_node_id(&self.cluster_id)?;
        super::validate_node_id(&self.primary_node_id)?;
        if self.version != 1 || self.authority_epoch == 0 || self.lease_expires_at_unix_seconds == 0
        {
            bail!("Consul authority record fields are invalid")
        }
        Ok(())
    }

    fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "homekhelper/consul-authority/v1\n{}\n{}\n{}\n{}",
            self.cluster_id,
            self.primary_node_id,
            self.authority_epoch,
            self.lease_expires_at_unix_seconds
        )
        .into_bytes()
    }
}

/// Canonical node/key pair included in a signed cluster membership revision.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct ConsulMembershipMember {
    pub node_id: String,
    pub identity_public_key: String,
}

/// Primary-signed membership snapshot with a monotonically increasing revision and content digest.
/// The signing identity is not a bootstrap trust anchor by itself: callers must match it to a
/// primary key already trusted through an administrator-approved enrollment.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsulMembershipRevision {
    pub version: u32,
    pub cluster_id: String,
    pub authority_node_id: String,
    pub revision: u64,
    pub members: Vec<ConsulMembershipMember>,
    pub membership_digest: String,
    /// Cross-signed primary key rollover. The ordinary revision signature uses the new key;
    /// this certificate proves that both the old and new keys approved this exact successor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_key_transition: Option<ConsulPrimaryKeyTransition>,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsulPrimaryKeyTransition {
    pub version: u32,
    pub previous_primary_public_key: String,
    pub previous_revision: u64,
    pub previous_membership_digest: String,
    pub next_primary_public_key: String,
    pub next_revision: u64,
    pub next_membership_digest: String,
    pub previous_primary_signature: String,
    pub next_primary_signature: String,
}

impl ConsulPrimaryKeyTransition {
    fn signing_bytes(&self, cluster_id: &str, authority_node_id: &str) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Unsigned<'a> {
            domain: &'static str,
            cluster_id: &'a str,
            authority_node_id: &'a str,
            version: u32,
            previous_primary_public_key: &'a str,
            previous_revision: u64,
            previous_membership_digest: &'a str,
            next_primary_public_key: &'a str,
            next_revision: u64,
            next_membership_digest: &'a str,
        }
        Ok(serde_json::to_vec(&Unsigned {
            domain: "homekhelper/nodes/primary-key-transition/v1",
            cluster_id,
            authority_node_id,
            version: self.version,
            previous_primary_public_key: &self.previous_primary_public_key,
            previous_revision: self.previous_revision,
            previous_membership_digest: &self.previous_membership_digest,
            next_primary_public_key: &self.next_primary_public_key,
            next_revision: self.next_revision,
            next_membership_digest: &self.next_membership_digest,
        })?)
    }

    fn verify(&self, revision: &ConsulMembershipRevision) -> Result<()> {
        if self.version != 1
            || self.previous_revision == 0
            || self.previous_revision.checked_add(1) != Some(self.next_revision)
            || self.next_revision != revision.revision
            || self.next_membership_digest != revision.membership_digest
            || self.next_primary_public_key != revision.primary_public_key()?
            || self.previous_primary_public_key == self.next_primary_public_key
            || self.previous_membership_digest.len() != 64
            || !self
                .previous_membership_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("primary key transition does not bind the immediate membership successor")
        }
        let bytes = self.signing_bytes(&revision.cluster_id, &revision.authority_node_id)?;
        for (key, signature, label) in [
            (
                &self.previous_primary_public_key,
                &self.previous_primary_signature,
                "previous primary",
            ),
            (
                &self.next_primary_public_key,
                &self.next_primary_signature,
                "next primary",
            ),
        ] {
            let key = VerifyingKey::from_bytes(&decode_hex::<32>(key, label)?)
                .map_err(|_| anyhow!("{label} public key is invalid"))?;
            let signature = Signature::from_bytes(&decode_hex::<64>(signature, label)?);
            key.verify(&bytes, &signature)
                .map_err(|_| anyhow!("{label} key transition signature is invalid"))?;
        }
        Ok(())
    }
}

impl ConsulMembershipRevision {
    pub fn sign(
        cluster_id: String,
        authority_node_id: String,
        revision: u64,
        mut members: Vec<ConsulMembershipMember>,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        for member in &mut members {
            member.identity_public_key.make_ascii_lowercase();
        }
        members.sort_by(|left, right| left.node_id.cmp(&right.node_id));
        let mut manifest = Self {
            version: 1,
            cluster_id,
            authority_node_id,
            revision,
            membership_digest: String::new(),
            members,
            primary_key_transition: None,
            signature: String::new(),
        };
        manifest.membership_digest = manifest.compute_membership_digest()?;
        manifest.validate_fields()?;
        if manifest.primary_public_key()? != encode_hex(&signing_key.verifying_key().to_bytes()) {
            bail!("membership signing key does not match its declared primary member")
        }
        manifest.signature = encode_hex(&signing_key.sign(&manifest.signing_bytes()?).to_bytes());
        Ok(manifest)
    }

    /// Build the immediate membership successor for a deliberate primary identity rollover.
    /// The previous key approves the successor tuple and the new key co-signs it, so a reader
    /// anchored to the old key can validate the transition without trusting Consul as a root.
    pub fn sign_primary_key_transition(
        previous: &Self,
        members: Vec<ConsulMembershipMember>,
        previous_key: &SigningKey,
        next_key: &SigningKey,
    ) -> Result<Self> {
        let previous_primary_public_key = encode_hex(&previous_key.verifying_key().to_bytes());
        previous.verify(
            &previous.cluster_id,
            &previous.authority_node_id,
            &previous_primary_public_key,
        )?;
        if previous.primary_public_key()? != previous_primary_public_key {
            bail!("previous primary key does not match the anchored membership")
        }
        let next_revision = previous
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow!("Consul membership revision overflow"))?;
        let mut revision = Self::sign(
            previous.cluster_id.clone(),
            previous.authority_node_id.clone(),
            next_revision,
            members,
            next_key,
        )?;
        let mut transition = ConsulPrimaryKeyTransition {
            version: 1,
            previous_primary_public_key,
            previous_revision: previous.revision,
            previous_membership_digest: previous.membership_digest.clone(),
            next_primary_public_key: encode_hex(&next_key.verifying_key().to_bytes()),
            next_revision,
            next_membership_digest: revision.membership_digest.clone(),
            previous_primary_signature: String::new(),
            next_primary_signature: String::new(),
        };
        let bytes = transition.signing_bytes(&revision.cluster_id, &revision.authority_node_id)?;
        transition.previous_primary_signature = encode_hex(&previous_key.sign(&bytes).to_bytes());
        transition.next_primary_signature = encode_hex(&next_key.sign(&bytes).to_bytes());
        revision.primary_key_transition = Some(transition);
        Ok(revision)
    }

    /// `trusted_primary_public_key` must come from a separately administrator-approved node
    /// enrollment. Consul and this manifest cannot establish their own initial trust anchor.
    pub fn verify(
        &self,
        expected_cluster_id: &str,
        expected_authority_node_id: &str,
        trusted_primary_public_key: &str,
    ) -> Result<()> {
        self.validate_fields()?;
        if self.cluster_id != expected_cluster_id
            || self.authority_node_id != expected_authority_node_id
        {
            bail!("Consul membership revision does not match its trusted primary anchor")
        }
        let revision_primary_key = self.primary_public_key()?;
        let trusted_primary_key = trusted_primary_public_key.to_ascii_lowercase();
        if revision_primary_key != trusted_primary_key {
            let transition = self.primary_key_transition.as_ref().ok_or_else(|| {
                anyhow!("Consul membership revision does not match its trusted primary anchor")
            })?;
            if transition.previous_primary_public_key != trusted_primary_key {
                bail!("primary key transition does not continue the trusted primary key")
            }
            transition.verify(self)?;
        } else if let Some(transition) = self.primary_key_transition.as_ref() {
            transition.verify(self)?;
        }
        let public_key = decode_hex::<32>(&revision_primary_key, "membership primary key")?;
        let key = VerifyingKey::from_bytes(&public_key)
            .map_err(|_| anyhow!("membership primary key is invalid"))?;
        let signature = decode_hex::<64>(&self.signature, "membership revision signature")?;
        key.verify(&self.signing_bytes()?, &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("membership revision signature is invalid"))
    }

    /// Verify this revision as the immediate successor of an already anchored revision.
    /// Revisions fetched from Consul must be checked against a durable administrator-approved
    /// anchor/high-water mark before they are used; this method only proves the signed link and
    /// does not make Consul itself a trust root.
    pub fn verify_successor(
        &self,
        previous: &Self,
        trusted_primary_public_key: &str,
    ) -> Result<()> {
        previous.verify(
            &previous.cluster_id,
            &previous.authority_node_id,
            trusted_primary_public_key,
        )?;
        self.verify(
            &previous.cluster_id,
            &previous.authority_node_id,
            trusted_primary_public_key,
        )?;
        if let Some(transition) = self.primary_key_transition.as_ref()
            && (transition.previous_primary_public_key
                != trusted_primary_public_key.to_ascii_lowercase()
                || transition.previous_revision != previous.revision
                || transition.previous_membership_digest != previous.membership_digest)
        {
            bail!("primary key transition does not continue the previous membership revision")
        }
        let expected_revision = previous
            .revision
            .checked_add(1)
            .ok_or_else(|| anyhow!("membership revision overflow"))?;
        if self.revision != expected_revision {
            bail!("Consul membership revision is not the immediate signed successor")
        }
        Ok(())
    }

    pub fn public_keys(&self) -> Result<BTreeMap<String, String>> {
        self.validate_fields()?;
        Ok(self
            .members
            .iter()
            .map(|member| {
                (
                    member.node_id.clone(),
                    member.identity_public_key.to_ascii_lowercase(),
                )
            })
            .collect())
    }

    fn primary_public_key(&self) -> Result<String> {
        self.members
            .iter()
            .find(|member| member.node_id == self.authority_node_id)
            .map(|member| member.identity_public_key.to_ascii_lowercase())
            .ok_or_else(|| anyhow!("membership revision omits its authority node"))
    }

    fn validate_fields(&self) -> Result<()> {
        super::validate_node_id(&self.cluster_id)?;
        super::validate_node_id(&self.authority_node_id)?;
        if self.version != 1 || self.revision == 0 || self.members.is_empty() {
            bail!("Consul membership revision fields are invalid")
        }
        if self
            .members
            .windows(2)
            .any(|pair| pair[0].node_id >= pair[1].node_id)
        {
            bail!("Consul membership entries must be sorted and unique")
        }
        for member in &self.members {
            super::validate_node_id(&member.node_id)?;
            super::validate_public_key(&member.identity_public_key)?;
            let key =
                decode_hex::<32>(&member.identity_public_key, "membership member public key")?;
            VerifyingKey::from_bytes(&key)
                .map_err(|_| anyhow!("membership member public key is invalid"))?;
        }
        if self.membership_digest != self.compute_membership_digest()? {
            bail!("Consul membership revision digest does not match its members")
        }
        Ok(())
    }

    fn compute_membership_digest(&self) -> Result<String> {
        Ok(encode_hex(&Sha256::digest(serde_json::to_vec(
            &self.members,
        )?)))
    }

    fn signing_bytes(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Unsigned<'a> {
            version: u32,
            cluster_id: &'a str,
            authority_node_id: &'a str,
            revision: u64,
            members: &'a [ConsulMembershipMember],
            membership_digest: &'a str,
        }
        Ok(serde_json::to_vec(&Unsigned {
            version: self.version,
            cluster_id: &self.cluster_id,
            authority_node_id: &self.authority_node_id,
            revision: self.revision,
            members: &self.members,
            membership_digest: &self.membership_digest,
        })?)
    }
}

/// Durable signed record containing each enrolled member's signed approval for one proposed epoch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsulTransferReceipt {
    pub version: u32,
    pub cluster_id: String,
    pub current_primary_id: String,
    pub replacement_primary_id: String,
    pub current_epoch: u64,
    pub next_epoch: u64,
    pub operation_id: String,
    pub membership_revision: u64,
    pub membership_digest: String,
    pub member_acknowledgements: Vec<super::PrimaryTransferMemberAcknowledgement>,
    pub issued_at_unix_seconds: u64,
    pub signature: String,
}

/// Signed, immutable audit binding between a new authority epoch and the exact quorum and fence
/// receipts accepted by the transfer coordinator. It is written in the same Consul transaction
/// as the new authority record, with CAS checks on both the old authority and quorum receipt.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConsulAuthorityTransferCommit {
    pub version: u32,
    pub cluster_id: String,
    pub current_primary_id: String,
    pub replacement_primary_id: String,
    pub current_epoch: u64,
    pub next_epoch: u64,
    pub operation_id: String,
    pub membership_revision: u64,
    pub membership_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum_receipt: Option<ConsulTransferReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fencing_receipt: Option<super::PrimaryTransferFenceReceipt>,
    pub quorum_receipt_sha256: String,
    pub fencing_provider_id: String,
    pub fencing_receipt_sha256: String,
    pub committed_at_unix_seconds: u64,
    pub signature: String,
}

impl ConsulAuthorityTransferCommit {
    fn sign(
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        quorum_receipt: &ConsulTransferReceipt,
        fencing_receipt: &super::PrimaryTransferFenceReceipt,
        committed_at_unix_seconds: u64,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        let mut commit = Self {
            version: 2,
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            current_epoch: request.next_authority_epoch - 1,
            next_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            membership_revision: membership.revision,
            membership_digest: membership.membership_digest.clone(),
            quorum_receipt: Some(quorum_receipt.clone()),
            fencing_receipt: Some(fencing_receipt.clone()),
            quorum_receipt_sha256: digest_json(quorum_receipt)?,
            fencing_provider_id: fencing_receipt.provider_id.clone(),
            fencing_receipt_sha256: digest_json(fencing_receipt)?,
            committed_at_unix_seconds,
            signature: String::new(),
        };
        commit.validate_binding(request, membership, quorum_receipt, fencing_receipt)?;
        commit.signature = encode_hex(&signing_key.sign(&commit.signing_bytes()).to_bytes());
        Ok(commit)
    }

    fn verify(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        quorum_receipt: &ConsulTransferReceipt,
        fencing_receipt: &super::PrimaryTransferFenceReceipt,
        verifying_key: &VerifyingKey,
    ) -> Result<()> {
        self.validate_binding(request, membership, quorum_receipt, fencing_receipt)?;
        let signature = decode_hex::<64>(&self.signature, "Consul transfer commit signature")?;
        verifying_key
            .verify(&self.signing_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("Consul transfer commit signature is invalid"))
    }

    fn validate_binding(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        quorum_receipt: &ConsulTransferReceipt,
        fencing_receipt: &super::PrimaryTransferFenceReceipt,
    ) -> Result<()> {
        request.validate()?;
        let embedded_receipts_match = match self.version {
            1 => self.quorum_receipt.is_none() && self.fencing_receipt.is_none(),
            2 => {
                self.quorum_receipt.as_ref() == Some(quorum_receipt)
                    && self.fencing_receipt.as_ref() == Some(fencing_receipt)
            }
            _ => false,
        };
        if !embedded_receipts_match
            || self.cluster_id != request.cluster_id
            || self.current_primary_id != request.current_primary_id
            || self.replacement_primary_id != request.replacement_primary_id
            || self.current_epoch.checked_add(1) != Some(self.next_epoch)
            || self.next_epoch != request.next_authority_epoch
            || self.operation_id != request.operation_id
            || self.membership_revision != membership.revision
            || self.membership_digest != membership.membership_digest
            || self.quorum_receipt_sha256 != digest_json(quorum_receipt)?
            || self.fencing_provider_id != fencing_receipt.provider_id
            || self.fencing_receipt_sha256 != digest_json(fencing_receipt)?
            || self.committed_at_unix_seconds == 0
        {
            bail!("Consul transfer commit does not match its quorum and fencing receipts")
        }
        fencing_receipt.validate_binding(request, &self.fencing_provider_id)?;
        Ok(())
    }

    fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "homekhelper/consul-authority-transfer-commit/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.cluster_id,
            self.current_primary_id,
            self.replacement_primary_id,
            self.current_epoch,
            self.next_epoch,
            self.operation_id,
            self.membership_revision,
            self.membership_digest,
            self.quorum_receipt_sha256,
            self.fencing_provider_id,
            self.fencing_receipt_sha256,
            self.committed_at_unix_seconds,
            self.version,
        )
        .into_bytes()
    }
}

impl ConsulTransferReceipt {
    pub fn sign(
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        trusted_primary_public_key: &str,
        member_acknowledgements: Vec<super::PrimaryTransferMemberAcknowledgement>,
        issued_at_unix_seconds: u64,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        request.validate()?;
        membership.verify(
            &request.cluster_id,
            &request.current_primary_id,
            trusted_primary_public_key,
        )?;
        let mut receipt = Self {
            version: 1,
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            current_epoch: request.next_authority_epoch - 1,
            next_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            membership_revision: membership.revision,
            membership_digest: membership.membership_digest.clone(),
            member_acknowledgements,
            issued_at_unix_seconds,
            signature: String::new(),
        };
        receipt.validate_fields()?;
        let enrolled_public_keys = membership.public_keys()?;
        receipt.validate_members(
            request,
            &enrolled_public_keys,
            issued_at_unix_seconds,
            false,
        )?;
        receipt.signature = encode_hex(&signing_key.sign(&receipt.signing_bytes()).to_bytes());
        Ok(receipt)
    }

    /// The key map must come from a future signed membership revision, not directly from the
    /// current local peer table or a subset selected from the acknowledgements. Nodes enrollment
    /// and revocation do not yet maintain this revision atomically, so this contract cannot
    /// authorize a transfer until that integration and its bootstrap anchor exist.
    pub fn verify(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        trusted_primary_public_key: &str,
        clock: &LeaseClockGuard,
        verifying_key: &VerifyingKey,
    ) -> Result<()> {
        self.validate_fields()?;
        if self.cluster_id != request.cluster_id || self.operation_id != request.operation_id {
            bail!("Consul transfer receipt binding does not match the request")
        }
        membership.verify(
            &request.cluster_id,
            &request.current_primary_id,
            trusted_primary_public_key,
        )?;
        if self.membership_revision != membership.revision
            || self.membership_digest != membership.membership_digest
        {
            bail!("Consul transfer receipt is bound to another membership revision")
        }
        self.validate_members(
            request,
            &membership.public_keys()?,
            clock.now_unix_seconds()?,
            true,
        )?;
        let signature = decode_hex::<64>(&self.signature, "Consul transfer signature")?;
        verifying_key
            .verify(&self.signing_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("Consul transfer receipt signature is invalid"))
    }

    /// Verify a quorum receipt as historical evidence for an already committed transfer. Its
    /// acknowledgements must have been fresh when the quorum record was issued, and the durable
    /// commit must have followed promptly, but the receipt itself may be older than the live
    /// transfer window when a replacement primary is recovering after a restart.
    fn verify_for_committed_transfer(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        trusted_primary_public_key: &str,
        committed_at_unix_seconds: u64,
        verifying_key: &VerifyingKey,
    ) -> Result<()> {
        self.validate_fields()?;
        if self.cluster_id != request.cluster_id
            || self.operation_id != request.operation_id
            || self.issued_at_unix_seconds > committed_at_unix_seconds
            || committed_at_unix_seconds.saturating_sub(self.issued_at_unix_seconds)
                > MAX_TRANSFER_RECEIPT_AGE_SECONDS
        {
            bail!("Consul transfer receipt is not valid evidence for this durable commit")
        }
        membership.verify(
            &request.cluster_id,
            &request.current_primary_id,
            trusted_primary_public_key,
        )?;
        if self.membership_revision != membership.revision
            || self.membership_digest != membership.membership_digest
        {
            bail!("Consul transfer receipt is bound to another membership revision")
        }
        self.validate_members(
            request,
            &membership.public_keys()?,
            self.issued_at_unix_seconds,
            true,
        )?;
        let signature = decode_hex::<64>(&self.signature, "Consul transfer signature")?;
        verifying_key
            .verify(&self.signing_bytes(), &Signature::from_bytes(&signature))
            .map_err(|_| anyhow!("Consul transfer receipt signature is invalid"))
    }

    fn validate_fields(&self) -> Result<()> {
        super::validate_node_id(&self.cluster_id)?;
        super::validate_node_id(&self.current_primary_id)?;
        super::validate_node_id(&self.replacement_primary_id)?;
        if self.version != 1
            || self.current_primary_id == self.replacement_primary_id
            || self.current_epoch == 0
            || self.next_epoch != self.current_epoch.saturating_add(1)
            || self.issued_at_unix_seconds == 0
            || self.operation_id.is_empty()
            || self.operation_id.len() > 128
            || !self
                .operation_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("Consul transfer receipt fields are invalid")
        }
        Ok(())
    }

    fn validate_members(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        enrolled_public_keys: &BTreeMap<String, String>,
        now_unix_seconds: u64,
        verify_signatures: bool,
    ) -> Result<()> {
        self.validate_fields()?;
        request.validate()?;
        if self.cluster_id != request.cluster_id
            || self.current_primary_id != request.current_primary_id
            || self.replacement_primary_id != request.replacement_primary_id
            || self.current_epoch.saturating_add(1) != request.next_authority_epoch
            || self.next_epoch != request.next_authority_epoch
            || self.operation_id != request.operation_id
            || self.membership_revision == 0
            || self.membership_digest.len() != 64
        {
            bail!("Consul transfer receipt does not match its transfer request")
        }
        if self.issued_at_unix_seconds > now_unix_seconds
            || now_unix_seconds.saturating_sub(self.issued_at_unix_seconds)
                > MAX_TRANSFER_RECEIPT_AGE_SECONDS
        {
            bail!("Consul transfer receipt is future-dated or expired")
        }
        let mut unique = BTreeSet::new();
        for acknowledgement in &self.member_acknowledgements {
            acknowledgement.validate_binding(request, now_unix_seconds)?;
            if !unique.insert(acknowledgement.node_id.as_str()) {
                bail!("Consul transfer receipt contains duplicate member acknowledgements")
            }
            if verify_signatures {
                let enrolled_key = enrolled_public_keys
                    .get(&acknowledgement.node_id)
                    .ok_or_else(|| {
                        anyhow!("transfer acknowledgement is not from an enrolled member")
                    })?;
                acknowledgement.verify_signature(enrolled_key)?;
            }
        }
        if !unique.contains(request.current_primary_id.as_str())
            || !unique.contains(request.replacement_primary_id.as_str())
        {
            bail!("Consul transfer receipt lacks current or replacement primary approval")
        }
        if verify_signatures {
            let majority = enrolled_public_keys.len() / 2 + 1;
            if enrolled_public_keys.is_empty() || unique.len() < majority {
                bail!("Consul transfer receipt does not contain an enrolled-member majority")
            }
        } else if unique.len() < 2 {
            bail!("Consul transfer receipt requires at least two member acknowledgements")
        }
        Ok(())
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut digest = Sha256::new();
        for acknowledgement in &self.member_acknowledgements {
            let ack_bytes = acknowledgement.signing_bytes();
            digest.update((ack_bytes.len() as u64).to_be_bytes());
            digest.update(ack_bytes);
            digest.update((acknowledgement.signature.len() as u64).to_be_bytes());
            digest.update(acknowledgement.signature.as_bytes());
        }
        let acknowledgements_digest = encode_hex(&digest.finalize());
        format!(
            "homekhelper/consul-transfer/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.cluster_id,
            self.current_primary_id,
            self.replacement_primary_id,
            self.current_epoch,
            self.next_epoch,
            self.operation_id,
            self.membership_revision,
            self.membership_digest,
            acknowledgements_digest,
            self.issued_at_unix_seconds
        )
        .into_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsulKvRecord<T> {
    pub modify_index: u64,
    pub value: T,
}

struct TransferReceiptRead<'a> {
    cluster_id: &'a str,
    operation_id: &'a str,
    request: &'a super::PrimaryTransferFenceRequest,
    membership: &'a ConsulMembershipRevision,
    trusted_primary_public_key: &'a str,
    verifying_key: &'a VerifyingKey,
    committed_at_unix_seconds: Option<u64>,
}

/// Typed, bounded Consul KV client. It implements consistent reads and compare-and-swap only;
/// background refresh, fencing, and readiness registration belong to their own adapters.
pub struct ConsulQuorumKvClient {
    config: ConsulQuorumConfig,
    secrets: Arc<dyn SecretStore>,
    client: Client,
    origin: Url,
    clock: LeaseClockGuard,
}

impl ConsulQuorumKvClient {
    pub fn new(config: ConsulQuorumConfig, secrets: Arc<dyn SecretStore>) -> Result<Self> {
        config.validate()?;
        Self::build(config, secrets)
    }

    fn build(config: ConsulQuorumConfig, secrets: Arc<dyn SecretStore>) -> Result<Self> {
        let origin = Url::parse(&config.api_origin)?;
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            config,
            secrets,
            client,
            origin,
            clock: LeaseClockGuard::default(),
        })
    }

    #[cfg(test)]
    fn for_test_loopback(
        config: ConsulQuorumConfig,
        secrets: Arc<dyn SecretStore>,
    ) -> Result<Self> {
        let origin = Url::parse(&config.api_origin)?;
        if origin.scheme() != "http"
            || !origin
                .host_str()
                .and_then(|host| host.parse::<std::net::IpAddr>().ok())
                .is_some_and(|address| address.is_loopback())
        {
            bail!("test Consul origin must use loopback HTTP")
        }
        validate_key_path(&config.key_prefix)?;
        validate_secret_reference(&config.bearer_secret_key)?;
        Self::build(config, secrets)
    }

    /// Consistent read for one cluster's durable authority record. The signature is verified
    /// here. Expired records are still returned so a coordinator can safely advance their epoch;
    /// callers must use `to_policy_authority_state` before treating a record as a live lease.
    /// HTTP errors and malformed records fail closed.
    pub async fn read_authority(
        &self,
        cluster_id: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<ConsulKvRecord<ConsulAuthorityRecord>>> {
        super::validate_node_id(cluster_id)?;
        let key = self.kv_key(&format!("authority/{cluster_id}"));
        let response = self
            .authorized(self.client.get(self.endpoint(&key, Some("consistent"))?))
            .await?
            .send()
            .await
            .context("read Consul authority record")?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let response = self.checked_response(response).await?;
        let entries: Vec<ConsulWireEntry> = serde_json::from_slice(&response)?;
        if entries.len() != 1 || entries[0].modify_index == 0 || entries[0].key != key {
            bail!("Consul authority response does not match the requested KV key")
        }
        let bytes = BASE64
            .decode(&entries[0].value)
            .context("decode Consul authority value")?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            bail!("Consul authority record exceeds its size limit")
        }
        let record: ConsulAuthorityRecord = serde_json::from_slice(&bytes)?;
        record.verify(cluster_id, verifying_key)?;
        Ok(Some(ConsulKvRecord {
            modify_index: entries[0].modify_index,
            value: record,
        }))
    }

    /// Persist a signed authority epoch only if the KV ModifyIndex still equals the caller's
    /// observation. Use index zero only for first creation. A successful CAS does not establish
    /// policy rollout or primary fencing and must never toggle transfer readiness.
    pub async fn advance_authority(
        &self,
        record: &ConsulAuthorityRecord,
        expected_previous_epoch: u64,
        verifying_key: &VerifyingKey,
    ) -> Result<bool> {
        record.verify(&record.cluster_id, verifying_key)?;
        if record.lease_expires_at_unix_seconds
            <= self
                .clock
                .now_unix_seconds()?
                .saturating_add(EPOCH_TRANSITION_CLOCK_SKEW_SECONDS)
        {
            bail!("new Consul authority lease expires too soon")
        }
        let current = self
            .read_authority(&record.cluster_id, verifying_key)
            .await?;
        let expected_next_epoch = expected_previous_epoch
            .checked_add(1)
            .ok_or_else(|| anyhow!("Consul authority epoch overflow"))?;
        match current {
            Some(current)
                if current.value.authority_epoch == expected_previous_epoch
                    && record.authority_epoch == expected_next_epoch
                    && current
                        .value
                        .lease_expires_at_unix_seconds
                        .saturating_add(EPOCH_TRANSITION_CLOCK_SKEW_SECONDS)
                        <= self.clock.now_unix_seconds()? =>
            {
                self.compare_and_swap(
                    &self.kv_key(&format!("authority/{}", record.cluster_id)),
                    current.modify_index,
                    record,
                )
                .await
            }
            None if expected_previous_epoch == 0 && record.authority_epoch == 1 => {
                self.compare_and_swap(
                    &self.kv_key(&format!("authority/{}", record.cluster_id)),
                    0,
                    record,
                )
                .await
            }
            _ => bail!("Consul authority epoch is stale, overlapping, skipped, or not monotonic"),
        }
    }

    /// Renew the same primary at the same epoch using a Consul linearizable read and ModifyIndex
    /// CAS. A provider cannot use this to promote a replacement or skip an expired epoch.
    pub async fn renew_authority(
        &self,
        record: &ConsulAuthorityRecord,
        expected_epoch: u64,
        verifying_key: &VerifyingKey,
    ) -> Result<bool> {
        record.verify(&record.cluster_id, verifying_key)?;
        let now = self.clock.now_unix_seconds()?;
        if record.lease_expires_at_unix_seconds
            <= now.saturating_add(EPOCH_TRANSITION_CLOCK_SKEW_SECONDS)
            || record.lease_expires_at_unix_seconds
                > now.saturating_add(DEFAULT_AUTHORITY_LEASE_SECONDS * 4)
        {
            bail!("renewed Consul lease is outside the bounded future window")
        }
        let Some(current) = self
            .read_authority(&record.cluster_id, verifying_key)
            .await?
        else {
            bail!("cannot renew a missing Consul authority lease")
        };
        if current.value.authority_epoch != expected_epoch
            || record.authority_epoch != expected_epoch
            || record.primary_node_id != current.value.primary_node_id
            || current.value.lease_expires_at_unix_seconds
                <= now.saturating_add(EPOCH_TRANSITION_CLOCK_SKEW_SECONDS)
            || record.lease_expires_at_unix_seconds <= current.value.lease_expires_at_unix_seconds
        {
            bail!("Consul authority renewal does not extend the current primary's live lease")
        }
        self.compare_and_swap(
            &self.kv_key(&format!("authority/{}", record.cluster_id)),
            current.modify_index,
            record,
        )
        .await
    }

    /// Read the current signed membership revision from Consul with a linearizable Consul KV
    /// read. The trusted primary key must already be enrolled out-of-band.
    pub async fn read_membership_revision(
        &self,
        cluster_id: &str,
        authority_node_id: &str,
        trusted_primary_public_key: &str,
    ) -> Result<Option<ConsulKvRecord<ConsulMembershipRevision>>> {
        super::validate_node_id(cluster_id)?;
        super::validate_node_id(authority_node_id)?;
        let key = self.kv_key(&format!("membership/{cluster_id}"));
        let response = self
            .authorized(self.client.get(self.endpoint(&key, Some("consistent"))?))
            .await?
            .send()
            .await
            .context("read Consul membership revision")?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body = self.checked_response(response).await?;
        let entries: Vec<ConsulWireEntry> = serde_json::from_slice(&body)?;
        if entries.len() != 1 || entries[0].modify_index == 0 || entries[0].key != key {
            bail!("Consul membership response does not match the requested KV key")
        }
        let bytes = BASE64
            .decode(&entries[0].value)
            .context("decode Consul membership value")?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            bail!("Consul membership revision exceeds its size limit")
        }
        let revision: ConsulMembershipRevision = serde_json::from_slice(&bytes)?;
        revision.verify(cluster_id, authority_node_id, trusted_primary_public_key)?;
        Ok(Some(ConsulKvRecord {
            modify_index: entries[0].modify_index,
            value: revision,
        }))
    }

    /// Advance a previously anchored membership revision with CAS. Bootstrap is intentionally
    /// refused: nodes.core has no administrator-signed initial cluster anchor to trust yet.
    pub async fn advance_membership_revision(
        &self,
        revision: &ConsulMembershipRevision,
        expected_previous_revision: u64,
        trusted_primary_public_key: &str,
    ) -> Result<bool> {
        revision.verify(
            &revision.cluster_id,
            &revision.authority_node_id,
            trusted_primary_public_key,
        )?;
        let current = self
            .read_membership_revision(
                &revision.cluster_id,
                &revision.authority_node_id,
                trusted_primary_public_key,
            )
            .await?;
        let next = expected_previous_revision
            .checked_add(1)
            .ok_or_else(|| anyhow!("membership revision overflow"))?;
        match current {
            Some(current)
                if current.value.revision == expected_previous_revision
                    && revision.revision == next =>
            {
                revision.verify_successor(&current.value, trusted_primary_public_key)?;
                self.compare_and_swap(
                    &self.kv_key(&format!("membership/{}", revision.cluster_id)),
                    current.modify_index,
                    revision,
                )
                .await
            }
            None => bail!(
                "membership revision bootstrap is blocked: no administrator-approved persistent cluster-key anchor exists"
            ),
            _ => bail!("membership revision is stale, skipped, or not monotonic"),
        }
    }

    /// Persist a signed transfer receipt under an operation-specific immutable key. CAS index
    /// zero prevents accidental overwrite or replay. This validates the quorum signature, every
    /// enrolled-member signature, the request binding and the strict-majority requirement first.
    pub async fn persist_transfer_receipt(
        &self,
        receipt: &ConsulTransferReceipt,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        trusted_primary_public_key: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<bool> {
        receipt.verify(
            request,
            membership,
            trusted_primary_public_key,
            &self.clock,
            verifying_key,
        )?;
        let key = self.kv_key(&format!(
            "transfers/{}/{}",
            receipt.cluster_id, receipt.operation_id
        ));
        self.compare_and_swap(&key, 0, receipt).await
    }

    /// Read a previously persisted receipt and verify both the quorum signature and the enrolled
    /// members' signatures before returning it to a caller.
    pub async fn read_transfer_receipt(
        &self,
        cluster_id: &str,
        operation_id: &str,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        trusted_primary_public_key: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<ConsulKvRecord<ConsulTransferReceipt>>> {
        self.read_transfer_receipt_inner(TransferReceiptRead {
            cluster_id,
            operation_id,
            request,
            membership,
            trusted_primary_public_key,
            verifying_key,
            committed_at_unix_seconds: None,
        })
        .await
    }

    async fn read_transfer_receipt_for_committed_transfer(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        trusted_primary_public_key: &str,
        committed_at_unix_seconds: u64,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<ConsulKvRecord<ConsulTransferReceipt>>> {
        self.read_transfer_receipt_inner(TransferReceiptRead {
            cluster_id: &request.cluster_id,
            operation_id: &request.operation_id,
            request,
            membership,
            trusted_primary_public_key,
            verifying_key,
            committed_at_unix_seconds: Some(committed_at_unix_seconds),
        })
        .await
    }

    async fn read_transfer_receipt_inner(
        &self,
        read: TransferReceiptRead<'_>,
    ) -> Result<Option<ConsulKvRecord<ConsulTransferReceipt>>> {
        let TransferReceiptRead {
            cluster_id,
            operation_id,
            request,
            membership,
            trusted_primary_public_key,
            verifying_key,
            committed_at_unix_seconds,
        } = read;
        super::validate_node_id(cluster_id)?;
        if operation_id.is_empty()
            || operation_id.len() > 128
            || !operation_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("Consul transfer operation ID is invalid")
        }
        let key = self.kv_key(&format!("transfers/{cluster_id}/{operation_id}"));
        let response = self
            .authorized(self.client.get(self.endpoint(&key, Some("consistent"))?))
            .await?
            .send()
            .await
            .context("read Consul transfer receipt")?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body = self.checked_response(response).await?;
        let entries: Vec<ConsulWireEntry> = serde_json::from_slice(&body)?;
        if entries.len() != 1 || entries[0].modify_index == 0 || entries[0].key != key {
            bail!("Consul transfer receipt response does not match the requested KV key")
        }
        let bytes = BASE64
            .decode(&entries[0].value)
            .context("decode Consul transfer receipt value")?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            bail!("Consul transfer receipt exceeds its size limit")
        }
        let receipt: ConsulTransferReceipt = serde_json::from_slice(&bytes)?;
        match committed_at_unix_seconds {
            Some(committed_at) => receipt.verify_for_committed_transfer(
                request,
                membership,
                trusted_primary_public_key,
                committed_at,
                verifying_key,
            )?,
            None => receipt.verify(
                request,
                membership,
                trusted_primary_public_key,
                &self.clock,
                verifying_key,
            )?,
        }
        if receipt.cluster_id != cluster_id || receipt.operation_id != operation_id {
            bail!("Consul transfer receipt identity does not match the requested key")
        }
        Ok(Some(ConsulKvRecord {
            modify_index: entries[0].modify_index,
            value: receipt,
        }))
    }

    async fn read_transfer_commit(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        quorum_receipt: &ConsulTransferReceipt,
        fencing_receipt: &super::PrimaryTransferFenceReceipt,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<ConsulKvRecord<ConsulAuthorityTransferCommit>>> {
        super::validate_node_id(&request.cluster_id)?;
        validate_operation_id(&request.operation_id)?;
        let key = self.kv_key(&format!(
            "commits/{}/{}",
            request.cluster_id, request.operation_id
        ));
        let response = self
            .authorized(self.client.get(self.endpoint(&key, Some("consistent"))?))
            .await?
            .send()
            .await
            .context("read Consul authority transfer commit")?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body = self.checked_response(response).await?;
        let entries: Vec<ConsulWireEntry> = serde_json::from_slice(&body)?;
        if entries.len() != 1 || entries[0].modify_index == 0 || entries[0].key != key {
            bail!("Consul transfer commit response does not match the requested KV key")
        }
        let bytes = BASE64
            .decode(&entries[0].value)
            .context("decode Consul transfer commit value")?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            bail!("Consul transfer commit exceeds its size limit")
        }
        let commit: ConsulAuthorityTransferCommit = serde_json::from_slice(&bytes)?;
        commit.verify(
            request,
            membership,
            quorum_receipt,
            fencing_receipt,
            verifying_key,
        )?;
        if commit.cluster_id != request.cluster_id || commit.operation_id != request.operation_id {
            bail!("Consul transfer commit identity does not match the requested key")
        }
        Ok(Some(ConsulKvRecord {
            modify_index: entries[0].modify_index,
            value: commit,
        }))
    }

    async fn read_transfer_commit_for_recovery(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        membership: &ConsulMembershipRevision,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<ConsulKvRecord<ConsulAuthorityTransferCommit>>> {
        super::validate_node_id(&request.cluster_id)?;
        validate_operation_id(&request.operation_id)?;
        let key = self.kv_key(&format!(
            "commits/{}/{}",
            request.cluster_id, request.operation_id
        ));
        let response = self
            .authorized(self.client.get(self.endpoint(&key, Some("consistent"))?))
            .await?
            .send()
            .await
            .context("read Consul authority transfer commit for recovery")?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body = self.checked_response(response).await?;
        let entries: Vec<ConsulWireEntry> = serde_json::from_slice(&body)?;
        if entries.len() != 1 || entries[0].modify_index == 0 || entries[0].key != key {
            bail!("Consul transfer commit response does not match the requested key")
        }
        let bytes = BASE64
            .decode(&entries[0].value)
            .context("decode Consul transfer commit value")?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            bail!("Consul transfer commit exceeds its size limit")
        }
        let commit: ConsulAuthorityTransferCommit = serde_json::from_slice(&bytes)?;
        if commit.version != 2 {
            bail!("legacy Consul transfer commits cannot recover a replacement high-water")
        }
        let quorum_receipt = commit
            .quorum_receipt
            .as_ref()
            .ok_or_else(|| anyhow!("version-two transfer commit has no embedded quorum receipt"))?;
        let fencing_receipt = commit
            .fencing_receipt
            .as_ref()
            .ok_or_else(|| anyhow!("version-two transfer commit has no embedded fence receipt"))?;
        commit.verify(
            request,
            membership,
            quorum_receipt,
            fencing_receipt,
            verifying_key,
        )?;
        if commit.cluster_id != request.cluster_id || commit.operation_id != request.operation_id {
            bail!("Consul transfer commit identity does not match the requested key")
        }
        Ok(Some(ConsulKvRecord {
            modify_index: entries[0].modify_index,
            value: commit,
        }))
    }

    async fn commit_authority_transfer_transaction(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        previous_authority_index: u64,
        quorum_receipt_index: u64,
        authority: &ConsulAuthorityRecord,
        commit: &ConsulAuthorityTransferCommit,
    ) -> Result<bool> {
        if previous_authority_index == 0 || quorum_receipt_index == 0 {
            bail!("Consul transfer commit requires nonzero authority and quorum receipt indexes")
        }
        let authority_key = self.kv_key(&format!("authority/{}", request.cluster_id));
        let receipt_key = self.kv_key(&format!(
            "transfers/{}/{}",
            request.cluster_id, request.operation_id
        ));
        let commit_key = self.kv_key(&format!(
            "commits/{}/{}",
            request.cluster_id, request.operation_id
        ));
        let operations = ConsulTxnRequest {
            transactions: vec![
                ConsulTxnOperation::check_index(authority_key.clone(), previous_authority_index),
                ConsulTxnOperation::check_index(receipt_key, quorum_receipt_index),
                ConsulTxnOperation::check_index(commit_key.clone(), 0),
                ConsulTxnOperation::set(
                    authority_key,
                    BASE64.encode(serde_json::to_vec(authority)?),
                ),
                ConsulTxnOperation::set(commit_key, BASE64.encode(serde_json::to_vec(commit)?)),
            ],
        };
        let mut endpoint = self.origin.clone();
        endpoint.set_path("/v1/txn");
        endpoint.set_query(None);
        let response = self
            .authorized(self.client.put(endpoint))
            .await?
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&operations)
            .send()
            .await
            .context("commit Consul authority transfer transaction")?;
        if response.status() == StatusCode::CONFLICT {
            return Ok(false);
        }
        let body = self.checked_response(response).await?;
        let result: ConsulTxnResponse = serde_json::from_slice(&body)
            .context("decode Consul authority transaction response")?;
        Ok(result.errors.is_none_or(|errors| errors.is_empty()))
    }

    async fn compare_and_swap<T: Serialize>(
        &self,
        key: &str,
        expected_modify_index: u64,
        value: &T,
    ) -> Result<bool> {
        let cas = expected_modify_index.to_string();
        let encoded = serde_json::to_vec(value)?;
        if encoded.len() > MAX_RESPONSE_BYTES {
            bail!("Consul KV value exceeds its size limit")
        }
        let endpoint = self.endpoint(key, Some(&format!("cas={cas}")))?;
        let request = self.authorized(self.client.put(endpoint)).await?;
        let response = request
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(encoded)
            .send()
            .await
            .context("write Consul KV value with CAS")?;
        let body = self.checked_response(response).await?;
        match std::str::from_utf8(&body).context("decode Consul CAS response")? {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => bail!("Consul CAS response is not a boolean"),
        }
    }

    async fn authorized(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder> {
        let token = self
            .secrets
            .get(CONSUL_TOKEN_NAMESPACE, &self.config.bearer_secret_key)
            .await?
            .ok_or_else(|| anyhow!("Consul bearer credential is missing from SecretStore"))?;
        let token = Zeroizing::new(token);
        if token.is_empty() || token.len() > 4_096 {
            bail!("Consul bearer credential has invalid length")
        }
        let value = HeaderValue::from_bytes(&token)
            .context("Consul bearer credential is not a valid HTTP header value")?;
        Ok(request.header("X-Consul-Token", value))
    }

    async fn checked_response(&self, response: reqwest::Response) -> Result<Vec<u8>> {
        let status = response.status();
        if !status.is_success() {
            bail!("Consul API returned HTTP {status}")
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            bail!("Consul response exceeds its size limit")
        }
        let mut body = Vec::new();
        let mut response = response;
        while let Some(chunk) = response.chunk().await.context("read Consul response")? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                bail!("Consul response exceeds its size limit")
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    fn kv_key(&self, suffix: &str) -> String {
        format!("{}/{suffix}", self.config.key_prefix)
    }

    fn endpoint(&self, key: &str, query: Option<&str>) -> Result<Url> {
        let mut url = self.origin.clone();
        url.set_path(&format!("/v1/kv/{key}"));
        url.set_query(query);
        Ok(url)
    }
}

impl ConsulPrimaryQuorumProvider {
    /// Construct a lease verifier from administrator-approved trust material. The configured
    /// initial epoch is an explicit enrollment anchor for a node joining an already-running
    /// cluster; it is never inferred from an arbitrary Consul snapshot. `membership_anchor` must
    /// be provisioned independently and its signing key must already be trusted locally.
    pub fn new(
        client: Arc<ConsulQuorumKvClient>,
        state: homekhelper_state::StateStore,
        settings: ConsulPrimaryQuorumSettings,
        signing_key: SigningKey,
    ) -> Result<Self> {
        let verifying_key = signing_key.verifying_key();
        Self::new_inner(client, state, settings, Some(signing_key), verifying_key)
    }

    /// Construct a read-only quorum observer using a separately provisioned authority public key.
    /// This node can refresh and verify lease observations but has no private signing capability
    /// and cannot renew, transfer, or promote authority.
    pub fn new_observer(
        client: Arc<ConsulQuorumKvClient>,
        state: homekhelper_state::StateStore,
        settings: ConsulPrimaryQuorumSettings,
        authority_verifying_key: VerifyingKey,
    ) -> Result<Self> {
        Self::new_inner(client, state, settings, None, authority_verifying_key)
    }

    fn new_inner(
        client: Arc<ConsulQuorumKvClient>,
        state: homekhelper_state::StateStore,
        settings: ConsulPrimaryQuorumSettings,
        signing_key: Option<SigningKey>,
        verifying_key: VerifyingKey,
    ) -> Result<Self> {
        let ConsulPrimaryQuorumSettings {
            cluster_id,
            local_node_id,
            trusted_membership_public_key,
            membership_anchor,
            initial_authority_epoch,
        } = settings;
        super::validate_node_id(&cluster_id)?;
        super::validate_node_id(&local_node_id)?;
        if initial_authority_epoch == 0 {
            bail!("Consul initial authority epoch must be administrator-provisioned and nonzero")
        }
        membership_anchor.verify(
            &cluster_id,
            &membership_anchor.authority_node_id,
            &trusted_membership_public_key,
        )?;
        if membership_anchor.members.len() < 2 {
            bail!("Consul membership anchor must contain at least two enrolled nodes")
        }
        if !membership_anchor
            .members
            .iter()
            .any(|member| member.node_id == local_node_id)
        {
            bail!("local node is absent from the administrator-approved Consul membership anchor")
        }
        Ok(Self {
            client,
            state,
            cluster_id,
            local_node_id,
            trusted_membership_public_key,
            membership_anchor,
            initial_authority_epoch,
            signing_key,
            verifying_key,
            cache: Mutex::new(None),
            refresh_gate: tokio::sync::Mutex::new(()),
        })
    }

    /// Fetch the current authority and membership with Consul's linearizable `consistent` read,
    /// validate them against administrator-provisioned trust, update the local anti-regression
    /// high-water mark, and refresh the short-lived synchronous policy cache. Call this from the
    /// nodes runtime's event-driven refresh path; there is intentionally no polling task here.
    pub async fn refresh(&self) -> Result<super::PolicyAuthorityState> {
        let _refresh = self.refresh_gate.lock().await;
        let authority = self
            .client
            .read_authority(&self.cluster_id, &self.verifying_key)
            .await?
            .ok_or_else(|| anyhow!("Consul has no authority lease for this cluster"))?;
        let record = authority.value;
        let policy_state = record.to_policy_authority_state(
            &self.cluster_id,
            &self.verifying_key,
            &self.client.clock,
        )?;
        if record.lease_expires_at_unix_seconds
            > self
                .client
                .clock
                .now_unix_seconds()?
                .saturating_add(DEFAULT_AUTHORITY_LEASE_SECONDS * 4)
        {
            bail!("Consul authority lease exceeds the bounded four-interval horizon")
        }
        let membership = self
            .client
            .read_membership_revision(
                &self.cluster_id,
                &self.membership_anchor.authority_node_id,
                &self.trusted_membership_public_key,
            )
            .await?
            .ok_or_else(|| anyhow!("Consul has no signed membership revision"))?;
        self.validate_membership_successor(&membership.value)
            .await?;
        if !membership
            .value
            .members
            .iter()
            .any(|member| member.node_id == record.primary_node_id)
        {
            bail!("Consul authority refers to a primary outside the anchored membership")
        }
        let high_water = ConsulAuthorityHighWater {
            version: 1,
            cluster_id: self.cluster_id.clone(),
            authority_epoch: record.authority_epoch,
            consul_modify_index: authority.modify_index,
            primary_node_id: record.primary_node_id.clone(),
            lease_expires_at_unix_seconds: record.lease_expires_at_unix_seconds,
            membership: membership.value,
        };
        self.persist_high_water(&high_water)?;
        let observed_at = Instant::now();
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))?;
        *cache = Some(CachedConsulAuthority {
            record,
            modify_index: authority.modify_index,
            membership_revision: high_water.membership.revision,
            membership_digest: high_water.membership.membership_digest,
            observed_at,
        });
        Ok(policy_state)
    }

    /// Extend the currently cached local primary lease by a short fixed interval. This is only
    /// an ordinary same-primary renewal; it cannot change epochs or promote a secondary.
    pub async fn renew_current_authority(&self) -> Result<super::PolicyAuthorityState> {
        let cached = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))?
            .clone()
            .ok_or_else(|| {
                anyhow!("Consul authority cache is empty; perform a linearizable refresh")
            })?;
        if !Self::cache_is_fresh(&cached) {
            bail!("Consul authority cache is stale; refuse to renew")
        }
        if cached.record.primary_node_id != self.local_node_id {
            bail!("only the currently leased primary may renew authority")
        }
        let now = self.client.clock.now_unix_seconds()?;
        let new_expiry = now.saturating_add(DEFAULT_AUTHORITY_LEASE_SECONDS);
        if new_expiry <= cached.record.lease_expires_at_unix_seconds {
            return self.refresh().await;
        }
        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or_else(|| anyhow!("read-only Consul observer cannot renew authority"))?;
        let next = ConsulAuthorityRecord::sign(
            self.cluster_id.clone(),
            self.local_node_id.clone(),
            cached.record.authority_epoch,
            new_expiry,
            signing_key,
        )?;
        if !self
            .client
            .renew_authority(&next, cached.record.authority_epoch, &self.verifying_key)
            .await?
        {
            bail!("Consul authority renewal lost its compare-and-swap")
        }
        self.refresh().await
    }

    async fn validate_membership_successor(
        &self,
        observed: &ConsulMembershipRevision,
    ) -> Result<()> {
        observed.verify(
            &self.cluster_id,
            &self.membership_anchor.authority_node_id,
            &self.trusted_membership_public_key,
        )?;
        let previous = self
            .state
            .get(
                CONSUL_HIGH_WATER_NAMESPACE,
                &format!("{}{}", CONSUL_HIGH_WATER_KEY_PREFIX, self.cluster_id),
            )?
            .map(|value| serde_json::from_str::<ConsulAuthorityHighWater>(&value))
            .transpose()?;
        let previous = match previous {
            Some(stored) => {
                if stored.version != 1 || stored.cluster_id != self.cluster_id {
                    bail!("Consul local high-water record has invalid membership identity")
                }
                stored.membership
            }
            None => self.membership_anchor.clone(),
        };
        previous.verify(
            &self.cluster_id,
            &self.membership_anchor.authority_node_id,
            &self.trusted_membership_public_key,
        )?;
        if observed.revision == previous.revision
            && observed.membership_digest == previous.membership_digest
        {
            return Ok(());
        }
        if observed.revision != previous.revision.saturating_add(1) {
            bail!("Consul membership revision is stale, skipped, or rolled back")
        }
        observed.verify_successor(&previous, &self.trusted_membership_public_key)
    }

    fn persist_high_water(&self, next: &ConsulAuthorityHighWater) -> Result<()> {
        let key = format!("{}{}", CONSUL_HIGH_WATER_KEY_PREFIX, self.cluster_id);
        let serialized = serde_json::to_string(next)?;
        self.state.transaction(|transaction| {
            let existing = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CONSUL_HIGH_WATER_NAMESPACE, &key),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            if let Some(existing) = existing {
                let previous: ConsulAuthorityHighWater = serde_json::from_str(&existing)?;
                if previous.version != 1 || previous.cluster_id != self.cluster_id {
                    bail!("Consul local high-water record has invalid identity")
                }
                if next.authority_epoch < previous.authority_epoch
                    || next.consul_modify_index < previous.consul_modify_index
                    || next.membership.revision < previous.membership.revision
                    || (next.authority_epoch == previous.authority_epoch
                        && next.primary_node_id != previous.primary_node_id)
                    || (next.authority_epoch == previous.authority_epoch
                        && next.lease_expires_at_unix_seconds
                            < previous.lease_expires_at_unix_seconds)
                    || (next.membership.revision == previous.membership.revision
                        && next.membership.membership_digest
                            != previous.membership.membership_digest)
                {
                    bail!("Consul authority or membership state regressed below local high-water")
                }
                if next.authority_epoch != previous.authority_epoch {
                    bail!("Consul authority epoch changes require a separately verified activation and fencing provider")
                }
                if next.membership.revision > previous.membership.revision.saturating_add(1) {
                    bail!("Consul membership high-water skipped a signed revision")
                }
            } else if next.authority_epoch != self.initial_authority_epoch
                || next.membership.revision != self.membership_anchor.revision
                    && next.membership.revision
                        != self.membership_anchor.revision.saturating_add(1)
            {
                bail!("first Consul observation does not match the administrator-approved epoch and membership anchor")
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (CONSUL_HIGH_WATER_NAMESPACE, &key, &serialized),
            )?;
            Ok(())
        })
    }

    fn persist_committed_transfer_high_water(
        &self,
        previous: &ConsulAuthorityHighWater,
        next: &ConsulAuthorityHighWater,
    ) -> Result<()> {
        if previous.version != 1
            || next.version != 1
            || previous.cluster_id != self.cluster_id
            || next.cluster_id != self.cluster_id
            || previous.authority_epoch.checked_add(1) != Some(next.authority_epoch)
            || previous.primary_node_id == next.primary_node_id
            || previous.membership.revision != next.membership.revision
            || previous.membership.membership_digest != next.membership.membership_digest
            || next.consul_modify_index <= previous.consul_modify_index
        {
            bail!("Consul transfer high-water does not describe one monotonic authority change")
        }
        let key = format!("{}{}", CONSUL_HIGH_WATER_KEY_PREFIX, self.cluster_id);
        let serialized = serde_json::to_string(next)?;
        self.state.transaction(|transaction| {
            let existing = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CONSUL_HIGH_WATER_NAMESPACE, &key),
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .ok_or_else(|| anyhow!("Consul authority high-water record is missing"))?;
            let existing: ConsulAuthorityHighWater = serde_json::from_str(&existing)
                .context("decode prior Consul authority high-water")?;
            if &existing != previous {
                bail!("Consul local authority high-water changed during primary transfer")
            }
            transaction.execute(
                "UPDATE kv SET value=?1 WHERE namespace=?2 AND key=?3",
                (&serialized, CONSUL_HIGH_WATER_NAMESPACE, &key),
            )?;
            Ok(())
        })
    }

    fn cached_authority(
        &self,
        lease: &super::PolicyAuthorityState,
    ) -> Result<CachedConsulAuthority> {
        let record = ConsulAuthorityRecord::from_policy_authority_state(lease)?;
        record.verify(&self.cluster_id, &self.verifying_key)?;
        if lease.provider_id != "quorum.consul" {
            bail!("policy authority lease is not issued by this Consul provider")
        }
        let cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))?;
        let observed = cache
            .as_ref()
            .filter(|cached| cached.record == record)
            .cloned()
            .ok_or_else(|| {
                anyhow!("policy authority lease is not the current Consul observation")
            })?;
        let high_water_key = format!("{}{}", CONSUL_HIGH_WATER_KEY_PREFIX, self.cluster_id);
        let high_water: ConsulAuthorityHighWater = self
            .state
            .get(CONSUL_HIGH_WATER_NAMESPACE, &high_water_key)?
            .ok_or_else(|| anyhow!("Consul local authority high-water record is missing"))
            .and_then(|value| serde_json::from_str(&value).context("decode Consul high-water"))?;
        if high_water.version != 1
            || high_water.cluster_id != self.cluster_id
            || high_water.authority_epoch != observed.record.authority_epoch
            || high_water.consul_modify_index != observed.modify_index
            || high_water.primary_node_id != observed.record.primary_node_id
            || high_water.lease_expires_at_unix_seconds
                != observed.record.lease_expires_at_unix_seconds
            || high_water.membership.revision != observed.membership_revision
            || high_water.membership.membership_digest != observed.membership_digest
        {
            bail!("Consul cache and local authority high-water do not match")
        }
        high_water.membership.verify(
            &self.cluster_id,
            &self.membership_anchor.authority_node_id,
            &self.trusted_membership_public_key,
        )?;
        record.to_policy_authority_state(
            &self.cluster_id,
            &self.verifying_key,
            &self.client.clock,
        )?;
        Ok(observed)
    }

    fn cache_is_fresh(cached: &CachedConsulAuthority) -> bool {
        cached.observed_at.elapsed() <= MAX_AUTHORITY_CACHE_AGE
    }

    fn cached_high_water(
        &self,
        cached: &CachedConsulAuthority,
    ) -> Result<ConsulAuthorityHighWater> {
        let high_water_key = format!("{}{}", CONSUL_HIGH_WATER_KEY_PREFIX, self.cluster_id);
        let high_water: ConsulAuthorityHighWater = self
            .state
            .get(CONSUL_HIGH_WATER_NAMESPACE, &high_water_key)?
            .ok_or_else(|| anyhow!("Consul authority high-water record is missing"))
            .and_then(|value| serde_json::from_str(&value).context("decode Consul high-water"))?;
        if high_water.version != 1
            || high_water.cluster_id != self.cluster_id
            || high_water.authority_epoch != cached.record.authority_epoch
            || high_water.consul_modify_index != cached.modify_index
            || high_water.primary_node_id != cached.record.primary_node_id
            || high_water.membership.revision != cached.membership_revision
            || high_water.membership.membership_digest != cached.membership_digest
        {
            bail!("Consul membership and authority cache do not match")
        }
        high_water.membership.verify(
            &self.cluster_id,
            &self.membership_anchor.authority_node_id,
            &self.trusted_membership_public_key,
        )?;
        Ok(high_water)
    }

    fn cached_membership(
        &self,
        cached: &CachedConsulAuthority,
    ) -> Result<ConsulMembershipRevision> {
        Ok(self.cached_high_water(cached)?.membership)
    }
}

#[async_trait]
impl super::PrimaryQuorumLeaseProvider for ConsulPrimaryQuorumProvider {
    fn provider_id(&self) -> &str {
        "quorum.consul"
    }

    async fn refresh_observation(&self) -> Result<super::PolicyAuthorityState> {
        self.refresh().await
    }

    fn verify_lease(&self, lease: &super::PolicyAuthorityState) -> Result<()> {
        self.cached_authority(lease)?;
        Ok(())
    }

    fn ensure_current_quorum_lease(&self, lease: &super::PolicyAuthorityState) -> Result<()> {
        let cached = self.cached_authority(lease)?;
        if !Self::cache_is_fresh(&cached) {
            bail!("Consul quorum observation is stale; refresh from the linearizable API")
        }
        Ok(())
    }

    fn quorum_available(&self, cluster_id: &str) -> Result<bool> {
        if cluster_id != self.cluster_id {
            return Ok(false);
        }
        let cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))?;
        let Some(cached) = cache.as_ref() else {
            return Ok(false);
        };
        if !Self::cache_is_fresh(cached) {
            return Ok(false);
        }
        cached
            .record
            .to_policy_authority_state(&self.cluster_id, &self.verifying_key, &self.client.clock)
            .map(|_| true)
    }

    async fn authorize_primary_transfer(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        acknowledgements: &[super::PrimaryTransferMemberAcknowledgement],
    ) -> Result<super::PrimaryTransferQuorumReceipt> {
        request.validate()?;
        if request.cluster_id != self.cluster_id || request.current_primary_id != self.local_node_id
        {
            bail!("only the configured local primary may request a Consul transfer quorum")
        }
        let cached = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("Consul authority cache is empty; refresh before transfer"))?;
        if !Self::cache_is_fresh(&cached)
            || cached.record.primary_node_id != request.current_primary_id
            || cached.record.authority_epoch.checked_add(1) != Some(request.next_authority_epoch)
        {
            bail!("Consul authority is stale or does not match the proposed transfer")
        }
        let current_lease = cached.record.to_policy_authority_state(
            &self.cluster_id,
            &self.verifying_key,
            &self.client.clock,
        )?;
        self.ensure_current_quorum_lease(&current_lease)?;
        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or_else(|| anyhow!("read-only Consul observer cannot authorize a transfer"))?;
        let previous_high_water = self.cached_high_water(&cached)?;
        let membership = previous_high_water.membership.clone();
        if membership.authority_node_id != request.current_primary_id {
            bail!("Consul membership is not authorized by the current primary")
        }
        let now = self.client.clock.now_unix_seconds()?;
        let quorum_receipt = ConsulTransferReceipt::sign(
            request,
            &membership,
            &self.trusted_membership_public_key,
            acknowledgements.to_vec(),
            now,
            signing_key,
        )?;
        quorum_receipt.verify(
            request,
            &membership,
            &self.trusted_membership_public_key,
            &self.client.clock,
            &self.verifying_key,
        )?;

        // Reserve this operation under its immutable ID before any fencing side effect. A lost
        // HTTP response is safe to retry: the existing value is accepted only if it is identical.
        let persisted = self
            .client
            .persist_transfer_receipt(
                &quorum_receipt,
                request,
                &membership,
                &self.trusted_membership_public_key,
                &self.verifying_key,
            )
            .await?;
        let quorum_receipt = if persisted {
            quorum_receipt
        } else {
            let existing = self
                .client
                .read_transfer_receipt(
                    &request.cluster_id,
                    &request.operation_id,
                    request,
                    &membership,
                    &self.trusted_membership_public_key,
                    &self.verifying_key,
                )
                .await?
                .ok_or_else(|| {
                    anyhow!("Consul transfer receipt CAS lost without a stored receipt")
                })?;
            if existing.value.member_acknowledgements != acknowledgements {
                bail!("Consul transfer operation ID was already used for another quorum receipt")
            }
            existing.value
        };

        let mut acknowledged_node_ids: Vec<_> = quorum_receipt
            .member_acknowledgements
            .iter()
            .map(|acknowledgement| acknowledgement.node_id.clone())
            .collect();
        acknowledged_node_ids.sort();
        Ok(super::PrimaryTransferQuorumReceipt {
            version: 1,
            provider_id: "quorum.consul".to_owned(),
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            acknowledged_node_ids,
            issued_at_unix_seconds: quorum_receipt.issued_at_unix_seconds,
            provider_proof: serde_json::to_string(&quorum_receipt)?,
        })
    }

    async fn verify_primary_transfer_quorum(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        acknowledgements: &[super::PrimaryTransferMemberAcknowledgement],
        receipt: &super::PrimaryTransferQuorumReceipt,
    ) -> Result<()> {
        receipt.validate_binding(request, acknowledgements, "quorum.consul")?;
        if request.cluster_id != self.cluster_id {
            bail!("Consul transfer receipt belongs to another cluster")
        }
        let stored_receipt: ConsulTransferReceipt =
            serde_json::from_str(&receipt.provider_proof)
                .context("decode Consul transfer quorum proof")?;
        if stored_receipt.member_acknowledgements != acknowledgements
            || stored_receipt.issued_at_unix_seconds != receipt.issued_at_unix_seconds
        {
            bail!("Consul transfer proof does not match the supplied quorum receipt")
        }
        let cached = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))?
            .clone()
            .ok_or_else(|| {
                anyhow!("Consul authority cache is empty; refresh before verification")
            })?;
        if !Self::cache_is_fresh(&cached)
            || cached.record.primary_node_id != request.current_primary_id
            || cached.record.authority_epoch.checked_add(1) != Some(request.next_authority_epoch)
        {
            bail!("Consul authority changed or became stale during transfer verification")
        }
        let membership = self.cached_membership(&cached)?;
        let persisted = self
            .client
            .read_transfer_receipt(
                &request.cluster_id,
                &request.operation_id,
                request,
                &membership,
                &self.trusted_membership_public_key,
                &self.verifying_key,
            )
            .await?
            .ok_or_else(|| anyhow!("Consul quorum transfer receipt is not durably recorded"))?;
        if persisted.value != stored_receipt {
            bail!("Consul durable transfer receipt does not match the supplied quorum proof")
        }
        Ok(())
    }

    async fn commit_primary_transfer(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        quorum_receipt: &super::PrimaryTransferQuorumReceipt,
        fencing_receipt: &super::PrimaryTransferFenceReceipt,
    ) -> Result<super::PolicyAuthorityState> {
        request.validate()?;
        fencing_receipt.validate_binding(request, &fencing_receipt.provider_id)?;
        if request.cluster_id != self.cluster_id || request.current_primary_id != self.local_node_id
        {
            bail!("only the configured local primary may commit a Consul transfer")
        }
        let stored_quorum_receipt: ConsulTransferReceipt =
            serde_json::from_str(&quorum_receipt.provider_proof)
                .context("decode Consul transfer quorum proof")?;
        let cached = self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("Consul authority cache is empty; refresh before commit"))?;
        if !Self::cache_is_fresh(&cached)
            || cached.record.primary_node_id != request.current_primary_id
            || cached.record.authority_epoch.checked_add(1) != Some(request.next_authority_epoch)
        {
            bail!("Consul authority changed or became stale before transfer commit")
        }
        let previous_high_water = self.cached_high_water(&cached)?;
        let membership = previous_high_water.membership.clone();
        if membership.authority_node_id != request.current_primary_id {
            bail!("Consul membership is not authorized by the current primary")
        }

        // Verify that the exact signed quorum receipt is still durably present and retain its
        // ModifyIndex for an atomic Consul transaction that checks both receipt and old authority.
        let stored = self
            .client
            .read_transfer_receipt(
                &request.cluster_id,
                &request.operation_id,
                request,
                &membership,
                &self.trusted_membership_public_key,
                &self.verifying_key,
            )
            .await?
            .ok_or_else(|| anyhow!("Consul transfer quorum receipt is not durably recorded"))?;
        if stored.value != stored_quorum_receipt {
            bail!("Consul transfer receipt differs from the quorum receipt being committed")
        }
        quorum_receipt.validate_binding(
            request,
            &stored.value.member_acknowledgements,
            "quorum.consul",
        )?;

        // The consistent read is compared with the process-local observation before using its
        // index. The transaction below repeats the index check to close the race with another
        // contender; no local cache is treated as the durable commit point.
        let previous = self
            .client
            .read_authority(&self.cluster_id, &self.verifying_key)
            .await?
            .ok_or_else(|| anyhow!("Consul authority lease is missing during transfer commit"))?;
        if previous.value != cached.record
            || previous.modify_index != cached.modify_index
            || previous.value.primary_node_id != request.current_primary_id
            || previous.value.authority_epoch.checked_add(1) != Some(request.next_authority_epoch)
        {
            bail!("Consul authority changed or is stale; refuse the requested transfer commit")
        }

        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or_else(|| anyhow!("read-only Consul observer cannot commit a transfer"))?;
        let now = self.client.clock.now_unix_seconds()?;
        let expiry = now
            .checked_add(DEFAULT_AUTHORITY_LEASE_SECONDS)
            .ok_or_else(|| anyhow!("Consul authority lease expiry overflow"))?;
        let next_authority = ConsulAuthorityRecord::sign(
            request.cluster_id.clone(),
            request.replacement_primary_id.clone(),
            request.next_authority_epoch,
            expiry,
            signing_key,
        )?;
        let commit = ConsulAuthorityTransferCommit::sign(
            request,
            &membership,
            &stored.value,
            fencing_receipt,
            now,
            signing_key,
        )?;
        commit.verify(
            request,
            &membership,
            &stored.value,
            fencing_receipt,
            &self.verifying_key,
        )?;

        let committed = self
            .client
            .commit_authority_transfer_transaction(
                request,
                previous.modify_index,
                stored.modify_index,
                &next_authority,
                &commit,
            )
            .await?;
        let observed = self
            .client
            .read_authority(&self.cluster_id, &self.verifying_key)
            .await?
            .ok_or_else(|| anyhow!("Consul authority disappeared after transfer commit"))?;
        if observed.value != next_authority {
            // A lost transaction response is recoverable only when the exact intended lease and
            // its commit record are now current. Any competing epoch or operation remains denied.
            if committed {
                bail!(
                    "Consul transfer transaction returned success but another authority is current"
                )
            }
            bail!("Consul authority epoch changed concurrently; refuse the stale transfer commit")
        }
        let observed_commit = self
            .client
            .read_transfer_commit(
                request,
                &membership,
                &stored.value,
                fencing_receipt,
                &self.verifying_key,
            )
            .await?
            .ok_or_else(|| anyhow!("Consul transfer commit record is not durably readable"))?;
        if observed_commit.value != commit {
            bail!("Consul transfer commit record differs from the committed receipts")
        }
        let next_high_water = ConsulAuthorityHighWater {
            version: 1,
            cluster_id: self.cluster_id.clone(),
            authority_epoch: observed.value.authority_epoch,
            consul_modify_index: observed.modify_index,
            primary_node_id: observed.value.primary_node_id.clone(),
            lease_expires_at_unix_seconds: observed.value.lease_expires_at_unix_seconds,
            membership: membership.clone(),
        };
        self.persist_committed_transfer_high_water(&previous_high_water, &next_high_water)?;
        let observed_at = Instant::now();
        *self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))? =
            Some(CachedConsulAuthority {
                record: observed.value.clone(),
                modify_index: observed.modify_index,
                membership_revision: membership.revision,
                membership_digest: membership.membership_digest.clone(),
                observed_at,
            });
        observed.value.to_policy_authority_state(
            &self.cluster_id,
            &self.verifying_key,
            &self.client.clock,
        )
    }

    async fn recover_committed_primary_transfer(
        &self,
        request: &super::PrimaryTransferFenceRequest,
        fencing_provider: &dyn super::PrimaryFencingProvider,
    ) -> Result<super::PolicyAuthorityState> {
        request.validate()?;
        if request.cluster_id != self.cluster_id
            || request.replacement_primary_id != self.local_node_id
        {
            bail!("only the replacement node may recover its committed authority")
        }
        let high_water_key = format!("{}{}", CONSUL_HIGH_WATER_KEY_PREFIX, self.cluster_id);
        let local_high_water: ConsulAuthorityHighWater = self
            .state
            .get(CONSUL_HIGH_WATER_NAMESPACE, &high_water_key)?
            .ok_or_else(|| anyhow!("Consul local authority high-water record is missing"))
            .and_then(|value| serde_json::from_str(&value).context("decode Consul high-water"))?;
        if local_high_water.version != 1
            || local_high_water.cluster_id != self.cluster_id
            || local_high_water.membership.authority_node_id != request.current_primary_id
        {
            bail!("local Consul high-water is not anchored to the transfer's current primary")
        }
        local_high_water.membership.verify(
            &self.cluster_id,
            &self.membership_anchor.authority_node_id,
            &self.trusted_membership_public_key,
        )?;
        let observed_membership = self
            .client
            .read_membership_revision(
                &self.cluster_id,
                &local_high_water.membership.authority_node_id,
                &self.trusted_membership_public_key,
            )
            .await?
            .ok_or_else(|| anyhow!("Consul membership is missing during transfer recovery"))?;
        if observed_membership.value != local_high_water.membership {
            bail!("Consul membership changed since the committed transfer")
        }

        let stored_commit = self
            .client
            .read_transfer_commit_for_recovery(
                request,
                &local_high_water.membership,
                &self.verifying_key,
            )
            .await?
            .ok_or_else(|| anyhow!("Consul authority transfer commit is not durable"))?;
        let commit = stored_commit.value;
        let fencing_receipt = commit
            .fencing_receipt
            .as_ref()
            .ok_or_else(|| anyhow!("legacy transfer commit has no embedded fence receipt"))?;
        fencing_receipt.validate_binding(request, fencing_provider.provider_id())?;
        fencing_provider
            .verify_receipt(request, fencing_receipt)
            .await?;
        let now = self.client.clock.now_unix_seconds()?;
        if commit.committed_at_unix_seconds
            > now.saturating_add(EPOCH_TRANSITION_CLOCK_SKEW_SECONDS)
            || commit.committed_at_unix_seconds < fencing_receipt.issued_at_unix_seconds
        {
            bail!("Consul authority transfer commit has invalid timing")
        }
        let quorum_proof = commit
            .quorum_receipt
            .as_ref()
            .ok_or_else(|| anyhow!("legacy transfer commit has no embedded quorum receipt"))?;
        let stored_quorum = self
            .client
            .read_transfer_receipt_for_committed_transfer(
                request,
                &local_high_water.membership,
                &self.trusted_membership_public_key,
                commit.committed_at_unix_seconds,
                &self.verifying_key,
            )
            .await?
            .ok_or_else(|| anyhow!("Consul transfer quorum receipt is not durable"))?;
        if stored_quorum.value != *quorum_proof {
            bail!("durable Consul quorum receipt differs from the committed transfer proof")
        }
        let mut acknowledged_node_ids: Vec<_> = stored_quorum
            .value
            .member_acknowledgements
            .iter()
            .map(|acknowledgement| acknowledgement.node_id.clone())
            .collect();
        acknowledged_node_ids.sort();
        let quorum_receipt = super::PrimaryTransferQuorumReceipt {
            version: 1,
            provider_id: self.provider_id().into(),
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            acknowledged_node_ids,
            issued_at_unix_seconds: stored_quorum.value.issued_at_unix_seconds,
            provider_proof: serde_json::to_string(&stored_quorum.value)?,
        };
        quorum_receipt.validate_binding(
            request,
            &stored_quorum.value.member_acknowledgements,
            self.provider_id(),
        )?;
        commit.verify(
            request,
            &local_high_water.membership,
            &stored_quorum.value,
            fencing_receipt,
            &self.verifying_key,
        )?;

        let observed = self
            .client
            .read_authority(&self.cluster_id, &self.verifying_key)
            .await?
            .ok_or_else(|| anyhow!("Consul authority lease is missing during recovery"))?;
        if observed.value.primary_node_id != request.replacement_primary_id
            || observed.value.authority_epoch != request.next_authority_epoch
            || observed.value.lease_expires_at_unix_seconds
                > now.saturating_add(DEFAULT_AUTHORITY_LEASE_SECONDS * 4)
        {
            bail!("Consul current authority does not match the committed transfer")
        }
        let lease = observed.value.to_policy_authority_state(
            &self.cluster_id,
            &self.verifying_key,
            &self.client.clock,
        )?;
        let recovered_high_water = ConsulAuthorityHighWater {
            version: 1,
            cluster_id: self.cluster_id.clone(),
            authority_epoch: observed.value.authority_epoch,
            consul_modify_index: observed.modify_index,
            primary_node_id: observed.value.primary_node_id.clone(),
            lease_expires_at_unix_seconds: observed.value.lease_expires_at_unix_seconds,
            membership: local_high_water.membership.clone(),
        };
        if local_high_water.authority_epoch == request.next_authority_epoch {
            if local_high_water != recovered_high_water {
                bail!("local Consul high-water conflicts with the committed transfer")
            }
        } else {
            if local_high_water.authority_epoch.checked_add(1) != Some(request.next_authority_epoch)
                || local_high_water.primary_node_id != request.current_primary_id
                || local_high_water.consul_modify_index >= observed.modify_index
            {
                bail!("local Consul high-water cannot safely recover this transfer")
            }
            self.persist_committed_transfer_high_water(&local_high_water, &recovered_high_water)?;
        }

        *self
            .cache
            .lock()
            .map_err(|_| anyhow!("Consul authority cache lock poisoned"))? =
            Some(CachedConsulAuthority {
                record: observed.value,
                modify_index: observed.modify_index,
                membership_revision: recovered_high_water.membership.revision,
                membership_digest: recovered_high_water.membership.membership_digest,
                observed_at: Instant::now(),
            });
        Ok(lease)
    }
}

#[derive(Deserialize)]
struct ConsulWireEntry {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "ModifyIndex")]
    modify_index: u64,
}

#[derive(Serialize)]
struct ConsulTxnRequest {
    #[serde(rename = "Transactions")]
    transactions: Vec<ConsulTxnOperation>,
}

#[derive(Serialize)]
struct ConsulTxnOperation {
    #[serde(rename = "KV")]
    kv: ConsulTxnKvOperation,
}

impl ConsulTxnOperation {
    fn check_index(key: String, index: u64) -> Self {
        Self {
            kv: ConsulTxnKvOperation::CheckIndex { key, index },
        }
    }

    fn set(key: String, value: String) -> Self {
        Self {
            kv: ConsulTxnKvOperation::Set { key, value },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "Verb")]
enum ConsulTxnKvOperation {
    #[serde(rename = "check-index")]
    CheckIndex {
        #[serde(rename = "Key")]
        key: String,
        #[serde(rename = "Index")]
        index: u64,
    },
    #[serde(rename = "set")]
    Set {
        #[serde(rename = "Key")]
        key: String,
        #[serde(rename = "Value")]
        value: String,
    },
}

#[derive(Deserialize)]
struct ConsulTxnResponse {
    #[serde(rename = "Errors")]
    errors: Option<Vec<serde_json::Value>>,
}

fn validate_key_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 256
        || path.starts_with('/')
        || path.ends_with('/')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == ".." || !safe_component(part))
    {
        bail!("Consul KV prefix is invalid")
    }
    Ok(())
}

fn validate_secret_reference(reference: &str) -> Result<()> {
    if reference.is_empty()
        || reference.len() > 128
        || !reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("Consul bearer SecretStore reference is invalid")
    }
    Ok(())
}

fn validate_operation_id(operation_id: &str) -> Result<()> {
    if operation_id.is_empty()
        || operation_id.len() > 128
        || !operation_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("Consul transfer operation ID is invalid")
    }
    Ok(())
}

fn safe_component(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn digest_json(value: &impl Serialize) -> Result<String> {
    Ok(encode_hex(&Sha256::digest(serde_json::to_vec(value)?)))
}

fn decode_hex<const N: usize>(value: &str, name: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 || !value.is_ascii() {
        bail!("{name} has an invalid encoding")
    }
    let mut output = [0_u8; N];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .with_context(|| format!("{name} has an invalid encoding"))?;
    }
    Ok(output)
}

#[cfg(test)]
fn unix_time_seconds() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock predates Unix epoch")?
        .as_secs())
}

#[cfg(test)]
mod tests;
