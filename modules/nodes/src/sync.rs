//! Sync.

use super::*;

pub struct NodesPlugin {
    pub(crate) state: RwLock<Option<StateStore>>,
    pub(crate) events: RwLock<Option<EventBus>>,
    pub(crate) secrets: Option<Arc<dyn SecretStore>>,
    pub(crate) transport: Option<Arc<dyn NodeTransport>>,
    pub(crate) authority_registry: Arc<PrimaryAuthorityRegistry>,
    pub(crate) probe_semaphore: Arc<tokio::sync::Semaphore>,
    pub(crate) identity_key_lock: tokio::sync::Mutex<()>,
    pub(crate) handover_lock: tokio::sync::Mutex<()>,
    pub(crate) policy_snapshot_lock: Mutex<()>,
    pub(crate) sync_worker: Mutex<Option<NodesSyncWorker>>,
}

pub(crate) struct NodesSyncWorker {
    pub(crate) shutdown: tokio::sync::oneshot::Sender<()>,
    pub(crate) task: tokio::task::JoinHandle<()>,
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

    pub(crate) fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("node state lock is poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("nodes plugin is not initialized"))
    }

    pub(crate) fn configuration(&self) -> Result<Option<NodeConfiguration>> {
        configured_mode(&self.store()?)
    }

    pub(crate) fn cluster_anchor(&self) -> Result<Option<NodeClusterAnchor>> {
        self.store()?
            .get(CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY)?
            .map(|value| {
                let anchor: NodeClusterAnchor = serde_json::from_str(&value)?;
                validate_cluster_anchor(&anchor)?;
                Ok(anchor)
            })
            .transpose()
    }

    pub(crate) fn signed_membership_for_export(&self) -> Result<ConsulMembershipRevision> {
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

    pub(crate) async fn provision_cluster_anchor(
        &self,
        cluster_id: &str,
    ) -> Result<NodeClusterAnchor> {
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

    pub(crate) async fn trust_primary_membership(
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
    pub(crate) async fn rotate_isolated_primary_identity(&self) -> Result<NodeClusterAnchor> {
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

    pub(crate) fn primary_recovery_status(&self) -> Result<PrimaryRecoveryStatus> {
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

    pub(crate) fn peers(&self) -> Result<Vec<NodePeer>> {
        let mut peers: Vec<NodePeer> = self
            .store()?
            .list(PEERS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        peers.sort_by(|left, right| left.node_id.cmp(&right.node_id));
        Ok(peers)
    }

    pub(crate) fn validate_configuration(configuration: &NodeConfiguration) -> Result<()> {
        validate_node_id(&configuration.local_node_id)?;
        match (&configuration.mode, &configuration.master_node_id) {
            (NodeMode::Mesh, None) => Ok(()),
            (NodeMode::Mesh, Some(_)) => bail!("mesh mode cannot declare a master node"),
            (NodeMode::MasterSlave, Some(master)) => validate_node_id(master),
            (NodeMode::MasterSlave, None) => bail!("master/slave mode requires a master node"),
        }
    }

    pub(crate) fn validate_configuration_transition(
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

    pub(crate) fn validate_peer(&self, peer: &NodePeer) -> Result<()> {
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

    pub(crate) fn peer(&self, node_id: &str) -> Result<NodePeer> {
        validate_node_id(node_id)?;
        self.store()?
            .get(PEERS_NAMESPACE, node_id)?
            .context("node peer does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    /// Return transport metadata suitable for the UI and audit log.  The bearer credential is
    /// deliberately reduced to a readiness bit: SecretStore keys and values are never returned
    /// through a plugin operation.
    pub(crate) fn transport_status(&self) -> Result<Vec<serde_json::Value>> {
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

    pub(crate) fn remote_user_mappings(&self) -> Result<Vec<RemoteUserMapping>> {
        self.store()?
            .list(REMOTE_USER_MAPPING_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect()
    }

    pub(crate) fn remote_user_mapping_key(issuer_node_id: &str, source_subject_id: &str) -> String {
        format!("{issuer_node_id}:{source_subject_id}")
    }

    pub(crate) fn resolve_remote_user_mapping(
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

    pub(crate) fn set_remote_user_mapping(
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

    pub(crate) fn remove_remote_user_mapping(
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

    pub(crate) fn validate_transport_configuration(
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

    pub(crate) fn transport_endpoint(&self, node_id: &str) -> Result<String> {
        let configuration: NodeTransportConfiguration = self
            .store()?
            .get(TRANSPORT_CONFIG_NAMESPACE, node_id)?
            .context("selected node has no configured HTTPS API endpoint")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
        self.validate_transport_configuration(&configuration)?;
        Ok(configuration.endpoint)
    }

    pub(crate) async fn send_to_peer(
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

    pub(crate) fn endpoint_advertisements(
        &self,
        node_id: &str,
    ) -> Result<Vec<NodeEndpointAdvertisement>> {
        self.store()?
            .get(ENDPOINTS_NAMESPACE, node_id)?
            .map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
            .map(|entries| entries.unwrap_or_default())
    }

    pub(crate) fn endpoint_revision_is_quarantined(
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

    pub(crate) fn endpoint_routes_globally_quarantined(&self, now: u64) -> Result<bool> {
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

    pub(crate) fn valid_endpoint_advertisements(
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

    pub(crate) fn endpoint_observation(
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

    pub(crate) fn upsert_endpoint_advertisement(
        &self,
        advertisement: NodeEndpointAdvertisement,
    ) -> Result<bool> {
        Ok(self.upsert_endpoint_advertisements(vec![advertisement])? > 0)
    }

    pub(crate) async fn relay_endpoint_advertisement(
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
    pub(crate) fn upsert_endpoint_advertisements(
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

    pub(crate) fn persist_local_endpoint_advertisement(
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

    pub(crate) fn endpoint_candidates(
        &self,
        resource: &str,
        now: u64,
    ) -> Result<Vec<serde_json::Value>> {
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

    pub(crate) fn select_endpoint(
        &self,
        resource: &str,
        now: u64,
    ) -> Result<Option<serde_json::Value>> {
        Ok(self.endpoint_candidates(resource, now)?.into_iter().next())
    }

    pub(crate) async fn refresh_endpoint_routes_if_needed(&self, resource: &str) -> Result<()> {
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
    pub(crate) fn select_sticky_endpoint(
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

    pub(crate) fn select_sticky_endpoint_excluding_for_client(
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

    pub(crate) async fn measure_endpoint_latencies(
        &self,
        resource: &str,
    ) -> Result<serde_json::Value> {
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

    pub(crate) async fn discover_endpoint_advertisements(
        &self,
        resource: &str,
    ) -> Result<serde_json::Value> {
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

    pub(crate) fn known_endpoint_discovery_resources(&self) -> Result<Vec<String>> {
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

    pub(crate) async fn discover_known_endpoint_resources(&self) -> (bool, bool) {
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

    pub(crate) fn endpoint_discovery_retry_delay(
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

    pub(crate) async fn wait_for_endpoint_discovery_retry(deadline: Option<tokio::time::Instant>) {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending::<()>().await,
        }
    }

    pub(crate) async fn endpoint_discovery_until_shutdown<F, T>(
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
    pub(crate) fn report_endpoint_failure(&self, node_id: &str, resource: &str) -> Result<bool> {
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

    pub(crate) fn report_app_proxy_transport_failure(
        &self,
        node_id: &str,
        resource: &str,
    ) -> Result<bool> {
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

    pub(crate) fn validate_enrollment_target(&self, request: &NodeEnrollmentRequest) -> Result<()> {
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

    pub(crate) fn next_endpoint_sequence(&self, node_id: &str, resource: &str) -> Result<u64> {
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

    pub(crate) fn reserve_policy_export_sequence(&self, requested: Option<u64>) -> Result<u64> {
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

    pub(crate) fn current_policy_revision(&self) -> Result<u64> {
        PolicyEngine::new(self.store()?).revision()
    }

    pub(crate) fn is_local_primary(&self) -> Result<bool> {
        let Some(configuration) = self.configuration()? else {
            return Ok(false);
        };
        Ok(configuration.mode == NodeMode::MasterSlave
            && configuration.master_node_id.as_deref() == Some(&configuration.local_node_id))
    }

    pub(crate) fn policy_replication_pending(&self) -> Result<bool> {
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

    pub(crate) fn policy_replication_topology_digest(&self) -> Result<String> {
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

    pub(crate) fn publish_nodes_changed(&self) {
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
    pub(crate) fn clear_replicated_policy(&self, authority_node_id: &str) -> Result<()> {
        PolicyEngine::new(self.store()?)
            .remove_replicated_policy_authority(authority_node_id, false)
    }

    pub(crate) fn policy_snapshot_quarantine(&self) -> Result<serde_json::Value> {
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

    pub(crate) fn recover_pending_policy_snapshot(&self, authority_node_id: &str) -> Result<()> {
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

    pub(crate) fn prepare_policy_snapshot_apply(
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

    pub(crate) fn commit_policy_snapshot_digest(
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

    pub(crate) fn clear_policy_for_removed_authority(
        &self,
        node_id: &str,
        remove_peer: bool,
    ) -> Result<bool> {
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

    pub(crate) fn remove_peer_state(
        &self,
        node_id: &str,
        signing_key: Option<&SigningKey>,
    ) -> Result<()> {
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

    pub(crate) async fn automatic_policy_sync_loop(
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

    pub(crate) async fn sync_policy_to_secondaries(&self) -> Result<serde_json::Value> {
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

    pub(crate) fn apply_policy_snapshot(
        &self,
        snapshot: NodePolicySnapshot,
        now: u64,
    ) -> Result<bool> {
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

    pub(crate) async fn identity_signing_key(&self) -> Result<ed25519_dalek::SigningKey> {
        let _identity_lock = self.identity_key_lock.lock().await;
        self.identity_signing_key_locked().await
    }

    pub(crate) async fn identity_signing_key_locked(&self) -> Result<ed25519_dalek::SigningKey> {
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
            let is_primary = self
                .configuration()?
                .is_none_or(|config| config.local_node_id == anchor.primary_node_id);
            if is_primary {
                if let Some(active) = active {
                    let active_key = signing_key_from_secret(&active, "nodes identity secret")?;
                    if hex_encode(&active_key.verifying_key().to_bytes())
                        == anchor.primary_public_key
                    {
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
                    if hex_encode(&pending_key.verifying_key().to_bytes())
                        == anchor.primary_public_key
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
            bail!("secondary node in an anchored cluster is missing its identity key")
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

    pub(crate) async fn membership_signing_key_if_anchored(&self) -> Result<Option<SigningKey>> {
        if self.cluster_anchor()?.is_some() {
            Ok(Some(self.identity_signing_key().await?))
        } else {
            Ok(None)
        }
    }

    pub(crate) async fn create_enrollment_request(&self) -> Result<NodeEnrollmentRequest> {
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

    pub(crate) async fn create_app_open_authorization_handoff(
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

    pub(crate) async fn invoke_remote_power(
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

    pub(crate) async fn authorize_remote_power_handoff(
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

    pub(crate) async fn consume_authorized_remote_power_handoff(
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

    pub(crate) async fn validate_app_open_authorization_handoff(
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

    pub(crate) async fn create_app_proxy_authorization_ticket(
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

    pub(crate) async fn validate_app_proxy_authorization_ticket(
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

    pub(crate) async fn create_policy_snapshot(&self, sequence: u64) -> Result<NodePolicySnapshot> {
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

    pub(crate) async fn publish_endpoint_to_peer(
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
    pub(crate) async fn publish_endpoint_to_mesh(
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
