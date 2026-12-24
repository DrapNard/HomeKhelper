//! Compose recovery.

use super::*;

pub const NAMESPACE: &str = "network.external-exposures";
pub(crate) const DNS_SNAPSHOT_NAMESPACE: &str = "network.external-exposures.dns-snapshots";
pub(crate) const PCP_AUTO_RENEW_NAMESPACE: &str = "network.external-exposures.pcp-auto-renew";
pub(crate) const COMPOSE_RECOVERY_NAMESPACE: &str = "network.external-exposures.compose-recovery";
pub(crate) const COMPOSE_RECOVERY_KEY: &str = "pending";
pub const FIREWALL_PROVIDER_NAMESPACE: &str = "network.external-exposures.firewall";
pub const FIREWALL_PROVIDER_KEY: &str = "provider";
pub(crate) const FIREWALL_RECONCILIATION_NAMESPACE: &str = "network.external-exposures.firewall";
pub(crate) const FIREWALL_RECONCILIATION_KEY: &str = "empty_provider_reconciled";
pub(crate) const MAX_EXPOSURES: usize = 128;
pub(crate) const PCP_AUTO_RENEW_VERSION: u32 = 1;
pub(crate) const MIN_PCP_AUTO_RENEW_CONSENT_SECONDS: u64 = 3_600;
pub(crate) const MAX_PCP_AUTO_RENEW_CONSENT_SECONDS: u64 = 30 * 24 * 60 * 60;
pub(crate) const MAX_PCP_LEASE_SECONDS: u64 = 3_600;
pub(crate) const MIN_PCP_AUTO_RENEW_LEASE_SECONDS: u64 = 600;
pub(crate) const PCP_RENEWAL_LEAD_SECONDS: u64 = 600;
pub(crate) const MIN_PCP_RENEWAL_DELAY_SECONDS: u64 = 30;
pub(crate) const PCP_RENEWAL_COMPLETION_GRACE_SECONDS: u64 = 120;

#[async_trait]
pub trait ExternalExposureIntegration: Send + Sync {
    fn public_dns_provider_id(&self) -> Option<String> {
        None
    }
    async fn preflight(
        &self,
        _: &ExternalExposure,
        _: &Publication,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        bail!("external proxy and DNS providers are not installed and configured")
    }
    async fn preflight_disable(
        &self,
        _: &ExternalExposure,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        bail!("external proxy and DNS providers do not support safe preflight-disable")
    }
    /// Reapply a selected proxy provider after a conditional Compose rollback.
    async fn apply_proxy_provider(&self, _: &str, _: InvocationContext) -> Result<()> {
        bail!("external proxy and DNS providers are not installed and configured")
    }
    async fn preflight_proxy_provider(&self, _: &str, _: InvocationContext) -> Result<()> {
        bail!("external proxy provider preflight is unavailable")
    }
    async fn apply(
        &self,
        exposure: &ExternalExposure,
        previous_forwards: Vec<PortForward>,
        desired_forwards: Vec<PortForward>,
        previous_firewall: Vec<ExternalFirewallBinding>,
        desired_firewall: Vec<ExternalFirewallBinding>,
        context: InvocationContext,
    ) -> Result<()>;
    async fn disable(
        &self,
        exposure: &ExternalExposure,
        previous_forwards: Vec<PortForward>,
        desired_forwards: Vec<PortForward>,
        previous_firewall: Vec<ExternalFirewallBinding>,
        desired_firewall: Vec<ExternalFirewallBinding>,
        context: InvocationContext,
    ) -> Result<()>;
}

pub(crate) struct UnavailableIntegration;

#[async_trait]
impl ExternalExposureIntegration for UnavailableIntegration {
    async fn preflight(
        &self,
        _: &ExternalExposure,
        _: &Publication,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        bail!("external proxy and DNS providers are not installed and configured")
    }
    async fn apply(
        &self,
        _: &ExternalExposure,
        _: Vec<PortForward>,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        bail!("external proxy and DNS providers are not installed and configured")
    }
    async fn disable(
        &self,
        _: &ExternalExposure,
        _: Vec<PortForward>,
        _: Vec<PortForward>,
        _: Vec<ExternalFirewallBinding>,
        _: Vec<ExternalFirewallBinding>,
        _: InvocationContext,
    ) -> Result<()> {
        bail!("external proxy and DNS providers are not installed and configured")
    }
}

/// One public TCP service. A separate object is required for each hostname and port so each
/// exposure can be reviewed and revoked independently.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalExposure {
    pub id: String,
    pub publication_id: String,
    pub hostname: String,
    /// The public address to publish through `dns.core` and the configured DNS provider. IPv4 uses
    /// an explicit router mapping; IPv6 is direct and must be the exact global address bound by the
    /// proxy on this host.
    pub public_address: IpAddr,
    /// The LAN address of the machine running the reverse proxy.
    pub proxy_address: IpAddr,
    /// Optional private/VPN bind address restored when a direct IPv6 exposure is disabled. A
    /// public IPv6 listener is never reused as the VPN-only listener.
    #[serde(default)]
    pub vpn_bind_address: Option<IpAddr>,
    /// Router-facing port. Must match the proxy listener's public HTTPS port.
    pub external_port: u16,
    /// Port the proxy listens on for external HTTPS.
    pub proxy_port: u16,
    pub protocol: TransportProtocol,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExternalExposurePreflight {
    pub(crate) exposure: ExternalExposure,
    pub(crate) publication: Publication,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeProxyStateReplacement {
    pub(crate) app_id: String,
    pub(crate) expected_publications: Vec<Publication>,
    pub(crate) publications: Vec<Publication>,
    pub(crate) expected_exposures: Vec<ExternalExposure>,
    pub(crate) exposures: Vec<ExternalExposure>,
}

/// Durable write-ahead record for the one cross-provider Compose reconciliation that may be in
/// flight at a time. It is written before state or provider mutation. After a daemon crash, the
/// operation remains visible and blocks further exposure mutations until an administrator asks
/// the plugin to compensate it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ComposeRecoveryRecord {
    pub(crate) version: u32,
    pub(crate) phase: String,
    pub(crate) request: ComposeProxyStateReplacement,
}

pub(crate) fn load_compose_recovery(state: &StateStore) -> Result<Option<ComposeRecoveryRecord>> {
    let mut record = state
        .get(COMPOSE_RECOVERY_NAMESPACE, COMPOSE_RECOVERY_KEY)?
        .map(|value| {
            serde_json::from_str::<ComposeRecoveryRecord>(&value)
                .context("invalid Compose recovery journal")
        })
        .transpose()?;
    if let Some(record) = &mut record {
        let valid_phase = matches!(
            record.phase.as_str(),
            "prepared"
                | "state_saved"
                | "state_staged"
                | "state_replaced"
                | "provider_apply_started"
                | "compensating"
                | "state_rolled_back"
                | "providers_applied"
                | "needs_recovery"
                | "recovering"
                | "needs_operator_review_state_changed"
        ) || record
            .phase
            .strip_prefix("applying:")
            .or_else(|| record.phase.strip_prefix("disabling:"))
            .is_some_and(portable_id);
        if record.version != 1 || !valid_phase {
            bail!("Compose recovery journal version or phase is unsupported")
        }
        validate_compose_proxy_state_replacement(&mut record.request)
            .context("invalid Compose request in recovery journal")?;
    }
    Ok(record)
}

pub(crate) fn write_compose_recovery(
    state: &StateStore,
    record: &ComposeRecoveryRecord,
) -> Result<()> {
    state.transaction(|transaction| {
        let active: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
            (COMPOSE_RECOVERY_NAMESPACE, COMPOSE_RECOVERY_KEY),
            |row| row.get(0),
        )?;
        if active {
            bail!("an unresolved Compose provider operation requires recovery first")
        }
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
            (
                COMPOSE_RECOVERY_NAMESPACE,
                COMPOSE_RECOVERY_KEY,
                serde_json::to_string(record)?,
            ),
        )?;
        Ok(())
    })
}

pub(crate) fn update_compose_recovery(state: &StateStore, phase: &str) -> Result<()> {
    let mut record = load_compose_recovery(state)?
        .ok_or_else(|| anyhow!("Compose recovery journal disappeared during provider apply"))?;
    record.phase = phase.to_owned();
    state.put(
        COMPOSE_RECOVERY_NAMESPACE,
        COMPOSE_RECOVERY_KEY,
        &serde_json::to_string(&record)?,
    )
}

pub(crate) fn clear_compose_recovery(
    state: &StateStore,
    expected: &ComposeRecoveryRecord,
) -> Result<()> {
    state.transaction(|transaction| {
        let stored: Option<String> = transaction
            .query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (COMPOSE_RECOVERY_NAMESPACE, COMPOSE_RECOVERY_KEY),
                |row| row.get(0),
            )
            .optional()?;
        let Some(stored) = stored else {
            return Ok(());
        };
        let current: ComposeRecoveryRecord = serde_json::from_str(&stored)?;
        if current.request != expected.request {
            bail!("Compose recovery journal changed before it could be cleared")
        }
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
            (COMPOSE_RECOVERY_NAMESPACE, COMPOSE_RECOVERY_KEY),
        )?;
        Ok(())
    })
}

pub(crate) fn validate_compose_proxy_state_replacement(
    request: &mut ComposeProxyStateReplacement,
) -> Result<()> {
    if !portable_id(&request.app_id) {
        bail!("Compose application identifier is invalid")
    }
    if request.expected_publications.len() > MAX_EXPOSURES
        || request.publications.len() > MAX_EXPOSURES
        || request.expected_exposures.len() > MAX_EXPOSURES
        || request.exposures.len() > MAX_EXPOSURES
    {
        bail!("Compose proxy reconciliation exceeds 128 route or exposure records")
    }

    for publications in [
        &mut request.expected_publications,
        &mut request.publications,
    ] {
        publications.sort_by(|left, right| left.id.cmp(&right.id));
        let mut previous_id: Option<&str> = None;
        for publication in publications.iter() {
            validate_publication(publication)?;
            if publication.app_id != request.app_id {
                bail!("Compose proxy reconciliation contains a route owned by another application")
            }
            if previous_id == Some(publication.id.as_str()) {
                bail!("Compose proxy reconciliation contains a duplicate route identifier")
            }
            previous_id = Some(&publication.id);
        }
    }

    for (exposures, publications) in [
        (
            &mut request.expected_exposures,
            &request.expected_publications,
        ),
        (&mut request.exposures, &request.publications),
    ] {
        exposures.sort_by(|left, right| left.id.cmp(&right.id));
        let mut previous_id: Option<&str> = None;
        for exposure in exposures.iter() {
            validate(exposure)?;
            if previous_id == Some(exposure.id.as_str()) {
                bail!("Compose proxy reconciliation contains a duplicate exposure identifier")
            }
            previous_id = Some(&exposure.id);
            let publication = publications
                .iter()
                .find(|publication| publication.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("Compose exposure does not reference a route in its snapshot")
                })?;
            if publication.hostname != exposure.hostname
                || !publication_binding_matches(exposure, publication)?
            {
                bail!("Compose external exposure does not match its proxy route binding")
            }
        }
    }
    Ok(())
}

pub(crate) fn staged_compose_publications(
    request: &ComposeProxyStateReplacement,
) -> Result<Vec<Publication>> {
    let mut staged = request.expected_publications.clone();
    for publication in &mut staged {
        if publication.mode != ExposureMode::ExternalTls {
            continue;
        }
        let exposure = request
            .expected_exposures
            .iter()
            .find(|exposure| exposure.publication_id == publication.id)
            .ok_or_else(|| {
                anyhow!(
                    "Compose cannot replace an active external route without its expected exposure"
                )
            })?;
        publication.mode = ExposureMode::VpnOnly;
        publication.bind_address = if exposure.public_address.is_ipv6() {
            exposure
                .vpn_bind_address
                .context("replacing a direct IPv6 exposure requires its VPN bind address")?
                .to_string()
        } else {
            exposure.proxy_address.to_string()
        };
    }
    for publication in &request.publications {
        if !staged.iter().any(|old| old.id == publication.id) {
            staged.push(publication.clone());
        }
    }
    staged.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(staged)
}

pub(crate) fn compose_desired_state_matches(
    current: &[Publication],
    desired: &[Publication],
    exposures: &[ExternalExposure],
) -> bool {
    if current.len() != desired.len() {
        return false;
    }
    let mut current = current.to_vec();
    current.sort_by(|left, right| left.id.cmp(&right.id));
    let mut desired = desired.to_vec();
    desired.sort_by(|left, right| left.id.cmp(&right.id));
    current.iter().zip(&desired).all(|(actual, wanted)| {
        if actual == wanted {
            return true;
        }
        exposures
            .iter()
            .find(|exposure| exposure.publication_id == wanted.id)
            .is_some_and(|exposure| external_publication(exposure, wanted) == *actual)
    })
}

pub(crate) fn preflight_compose_replacement_constraints(
    state: &StateStore,
    request: &ComposeProxyStateReplacement,
) -> Result<()> {
    for previous in &request.expected_exposures {
        let replacement = request
            .exposures
            .iter()
            .find(|exposure| exposure.id == previous.id);
        if replacement != Some(previous)
            && state.get(PCP_AUTO_RENEW_NAMESPACE, &previous.id)?.is_some()
        {
            bail!("revoke PCP auto-renew consent before changing or removing this Compose exposure")
        }
    }
    let expected_ids = request
        .expected_exposures
        .iter()
        .map(|exposure| exposure.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    for exposure in &request.exposures {
        if !expected_ids.contains(exposure.id.as_str())
            && state.get(NAMESPACE, &exposure.id)?.is_some()
        {
            bail!("Compose exposure identifier is already owned by unrelated state")
        }
    }
    Ok(())
}

pub(crate) fn read_publications_in_transaction(
    transaction: &Transaction<'_>,
) -> Result<Vec<(String, Publication)>> {
    let mut statement =
        transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
    let rows = statement.query_map([PROXY_NAMESPACE], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut publications = Vec::new();
    for row in rows {
        let (key, value) = row?;
        let publication: Publication = serde_json::from_str(&value)?;
        validate_publication(&publication)?;
        if key != publication.id {
            bail!("stored proxy publication key does not match its identifier")
        }
        publications.push((key, publication));
    }
    Ok(publications)
}

pub(crate) fn read_exposures_in_transaction(
    transaction: &Transaction<'_>,
) -> Result<Vec<(String, ExternalExposure)>> {
    let mut statement =
        transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
    let rows = statement.query_map([NAMESPACE], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut exposures = Vec::new();
    for row in rows {
        let (key, value) = row?;
        let exposure: ExternalExposure = serde_json::from_str(&value)?;
        validate(&exposure)?;
        if key != exposure.id {
            bail!("stored external exposure key does not match its identifier")
        }
        exposures.push((key, exposure));
    }
    Ok(exposures)
}

pub(crate) fn replace_compose_proxy_state_transaction(
    state: &StateStore,
    app_id: &str,
    expected_publications: &[Publication],
    publications: &[Publication],
    expected_exposures: &[ExternalExposure],
    exposures: &[ExternalExposure],
) -> Result<()> {
    state.transaction(|transaction| {
        let stored_publications = read_publications_in_transaction(transaction)?;
        let app_publications = stored_publications
            .iter()
            .filter(|(_, publication)| publication.app_id == app_id)
            .map(|(_, publication)| publication.clone())
            .collect::<Vec<_>>();
        if app_publications != expected_publications {
            bail!("Compose reverse-proxy route set changed before commit")
        }

        let scoped_publication_ids = expected_publications
            .iter()
            .chain(publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let stored_exposures = read_exposures_in_transaction(transaction)?;
        if stored_exposures.iter().any(|(_, exposure)| {
            !stored_publications
                .iter()
                .any(|(_, publication)| publication.id == exposure.publication_id)
        }) {
            bail!("external exposure state contains an orphaned publication reference")
        }
        let app_exposures = stored_exposures
            .iter()
            .filter(|(_, exposure)| {
                scoped_publication_ids.contains(exposure.publication_id.as_str())
            })
            .map(|(_, exposure)| exposure.clone())
            .collect::<Vec<_>>();
        if app_exposures != expected_exposures {
            bail!("Compose external-exposure set changed before commit")
        }

        for (key, publication) in &stored_publications {
            if publication.app_id != app_id
                && publications.iter().any(|next| next.id == publication.id)
            {
                bail!("Compose proxy route identifier belongs to another application")
            }
            if publication.app_id == app_id {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (PROXY_NAMESPACE, key),
                )?;
            }
        }
        for publication in publications {
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    PROXY_NAMESPACE,
                    &publication.id,
                    serde_json::to_string(publication)?,
                ),
            )?;
        }

        let app_exposure_ids = app_exposures
            .iter()
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for (key, exposure) in &stored_exposures {
            if app_exposure_ids.contains(key.as_str()) {
                let changed = exposures.iter().find(|next| next.id == exposure.id) != Some(exposure);
                if changed {
                    let active_dns_snapshot: bool = transaction.query_row(
                        "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                        (DNS_SNAPSHOT_NAMESPACE, key),
                        |row| row.get(0),
                    )?;
                    let active_pcp_consent: bool = transaction.query_row(
                        "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                        (PCP_AUTO_RENEW_NAMESPACE, key),
                        |row| row.get(0),
                    )?;
                    if active_dns_snapshot || active_pcp_consent {
                        bail!("disable the active external exposure and revoke PCP consent before changing it")
                    }
                }
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (NAMESPACE, key),
                )?;
            }
        }
        for exposure in exposures {
            let id_conflict: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                (NAMESPACE, &exposure.id),
                |row| row.get(0),
            )?;
            if id_conflict {
                bail!("external exposure identifier is already owned by unrelated state")
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (NAMESPACE, &exposure.id, serde_json::to_string(exposure)?),
            )?;
        }
        Ok(())
    })
}
