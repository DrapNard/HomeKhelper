//! Safe coordination for externally published services.
//!
//! This plugin stores reviewed intent and builds an explicit plan. Apply/disable coordinate the
//! selected proxy provider and the configured DNS provider through the daemon's ACL-checked
//! plugin dispatcher. Router port-forward changes remain manual unless an explicit NAT provider
//! such as PCP is selected; the default NAT provider is read-only.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_reverse_proxy::{
    ExposureMode, NAMESPACE as PROXY_NAMESPACE, Publication, load_publications,
    validate as validate_publication,
};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginOperationScheduleRequest, PluginTier, ScheduledPluginOperationStatus, UiContribution,
};
use homekhelper_privileged::{ExternalFirewallBinding, PrivilegedRequest, PrivilegedResponse};
use homekhelper_state::StateStore;
use rusqlite::{OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const NAMESPACE: &str = "network.external-exposures";
const DNS_SNAPSHOT_NAMESPACE: &str = "network.external-exposures.dns-snapshots";
const PCP_AUTO_RENEW_NAMESPACE: &str = "network.external-exposures.pcp-auto-renew";
const COMPOSE_RECOVERY_NAMESPACE: &str = "network.external-exposures.compose-recovery";
const COMPOSE_RECOVERY_KEY: &str = "pending";
pub const FIREWALL_PROVIDER_NAMESPACE: &str = "network.external-exposures.firewall";
pub const FIREWALL_PROVIDER_KEY: &str = "provider";
const FIREWALL_RECONCILIATION_NAMESPACE: &str = "network.external-exposures.firewall";
const FIREWALL_RECONCILIATION_KEY: &str = "empty_provider_reconciled";
const MAX_EXPOSURES: usize = 128;
const PCP_AUTO_RENEW_VERSION: u32 = 1;
const MIN_PCP_AUTO_RENEW_CONSENT_SECONDS: u64 = 3_600;
const MAX_PCP_AUTO_RENEW_CONSENT_SECONDS: u64 = 30 * 24 * 60 * 60;
const MAX_PCP_LEASE_SECONDS: u64 = 3_600;
const MIN_PCP_AUTO_RENEW_LEASE_SECONDS: u64 = 600;
const PCP_RENEWAL_LEAD_SECONDS: u64 = 600;
const MIN_PCP_RENEWAL_DELAY_SECONDS: u64 = 30;
const PCP_RENEWAL_COMPLETION_GRACE_SECONDS: u64 = 120;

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

struct UnavailableIntegration;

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
struct ExternalExposurePreflight {
    exposure: ExternalExposure,
    publication: Publication,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeProxyStateReplacement {
    app_id: String,
    expected_publications: Vec<Publication>,
    publications: Vec<Publication>,
    expected_exposures: Vec<ExternalExposure>,
    exposures: Vec<ExternalExposure>,
}

/// Durable write-ahead record for the one cross-provider Compose reconciliation that may be in
/// flight at a time. It is written before state or provider mutation. After a daemon crash, the
/// operation remains visible and blocks further exposure mutations until an administrator asks
/// the plugin to compensate it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ComposeRecoveryRecord {
    version: u32,
    phase: String,
    request: ComposeProxyStateReplacement,
}

fn load_compose_recovery(state: &StateStore) -> Result<Option<ComposeRecoveryRecord>> {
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

fn write_compose_recovery(state: &StateStore, record: &ComposeRecoveryRecord) -> Result<()> {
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

fn update_compose_recovery(state: &StateStore, phase: &str) -> Result<()> {
    let mut record = load_compose_recovery(state)?
        .ok_or_else(|| anyhow!("Compose recovery journal disappeared during provider apply"))?;
    record.phase = phase.to_owned();
    state.put(
        COMPOSE_RECOVERY_NAMESPACE,
        COMPOSE_RECOVERY_KEY,
        &serde_json::to_string(&record)?,
    )
}

fn clear_compose_recovery(state: &StateStore, expected: &ComposeRecoveryRecord) -> Result<()> {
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

fn validate_compose_proxy_state_replacement(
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

fn staged_compose_publications(request: &ComposeProxyStateReplacement) -> Result<Vec<Publication>> {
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

fn compose_desired_state_matches(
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

fn preflight_compose_replacement_constraints(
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

fn read_publications_in_transaction(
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

fn read_exposures_in_transaction(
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

fn replace_compose_proxy_state_transaction(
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

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    Tcp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PortForward {
    pub exposure_id: String,
    pub protocol: TransportProtocol,
    /// Exact public IPv4 address which the associated DNS record will advertise.
    pub public_address: IpAddr,
    pub external_port: u16,
    pub internal_address: IpAddr,
    pub internal_port: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsTarget {
    pub hostname: String,
    pub record_type: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NatLeaseState {
    Active,
    RenewalRequired,
    ExpiryUnknown,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NatLeaseStatus {
    pub exposure_id: String,
    pub expires_at_unix: Option<u64>,
    pub state: NatLeaseState,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ExposurePlan {
    pub nat_provider: String,
    pub firewall_provider: String,
    pub public_dns_provider: String,
    /// Current lease status for configured NAT mappings. Providers without leases return none.
    #[serde(default)]
    pub nat_lease_status: Vec<NatLeaseStatus>,
    /// Durable, owner-scoped PCP renewal consents. These never expose scheduler job IDs.
    #[serde(default)]
    pub pcp_auto_renewals: Vec<PcpAutoRenewalStatus>,
    pub port_forwards: Vec<PortForward>,
    pub firewall_bindings: Vec<ExternalFirewallBinding>,
    pub dns_targets: Vec<DnsTarget>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PcpAutoRenewalStatus {
    pub exposure_id: String,
    pub lease_expires_at_unix: u64,
    pub consent_expires_at_unix: u64,
    pub scheduled_at_unix: u64,
    pub state: PcpAutoRenewalState,
    pub attention: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PcpAutoRenewalState {
    #[default]
    Scheduled,
    ConsentExpired,
    NeedsAttention,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PcpAutoRenewConsent {
    version: u32,
    owner_id: String,
    provider_scope: String,
    mapping: PortForward,
    lease_expires_at_unix: u64,
    consent_expires_at_unix: u64,
    #[serde(default)]
    scheduled_at_unix: u64,
    scheduled_job_id: String,
    #[serde(default)]
    state: PcpAutoRenewalState,
    #[serde(default)]
    attention: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PcpAutoRenewRequest {
    id: String,
    consent_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PcpAutoRenewJobInput {
    id: String,
    provider_scope: String,
    mapping: PortForward,
    lease_expires_at_unix: u64,
    consent_expires_at_unix: u64,
}

#[async_trait]
pub trait NatProvider: Send + Sync {
    /// Validate the complete desired mapping set without contacting the router.
    fn prepare(&self, _: &[PortForward]) -> Result<()> {
        Ok(())
    }
    /// Apply only the complete, validated set of HomeKhelper-managed port forwards.
    async fn apply(&self, forwards: Vec<PortForward>) -> Result<()>;
    /// Renew one already-managed mapping without reconciling or deleting other exposures.
    /// Providers that cannot prove single-mapping semantics remain fail-closed by default.
    async fn renew_one(&self, _: PortForward) -> Result<NatLeaseStatus> {
        bail!("this NAT provider does not support scoped lease renewal")
    }
    /// Stable identity for the exact provider endpoint/configuration to which consent applies.
    fn renewal_scope(&self) -> String {
        self.id().to_owned()
    }
    /// Remove mappings absent from the new complete set.
    async fn disable(&self, desired_forwards: Vec<PortForward>) -> Result<()> {
        self.apply(desired_forwards).await
    }
    /// Restore a previously active complete set after another provider step fails.
    async fn compensate(&self, previous_forwards: Vec<PortForward>) -> Result<()> {
        self.apply(previous_forwards).await
    }
    /// Report bounded provider-owned lease state without contacting the router.
    fn lease_status(&self) -> Result<Vec<NatLeaseStatus>> {
        Ok(Vec::new())
    }
    fn id(&self) -> &'static str;
}

#[async_trait]
pub trait FirewallProvider: Send + Sync {
    /// Validate the complete desired managed rule set without changing host state.
    fn prepare(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        Ok(())
    }
    /// Check backend readiness and current owned-rule integrity without applying changes.
    async fn preflight(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        self.prepare(bindings)
    }
    async fn apply(&self, bindings: Vec<ExternalFirewallBinding>) -> Result<()>;
    fn id(&self) -> &'static str;
    fn can_configure(&self) -> bool {
        false
    }
    fn environment_override(&self) -> bool {
        false
    }
    fn configure(&self, _: FirewallProviderSelection) -> Result<()> {
        bail!("this firewall provider cannot be changed through HomeKhelper")
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProviderSelection {
    Disabled,
    Iptables,
    Nftables,
}

impl FirewallProviderSelection {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "disabled" => Ok(Self::Disabled),
            "iptables" => Ok(Self::Iptables),
            "nftables" => Ok(Self::Nftables),
            _ => bail!("unknown external firewall provider"),
        }
    }

    fn id(self) -> &'static str {
        match self {
            Self::Disabled => "firewall.disabled",
            Self::Iptables => "linux.iptables",
            Self::Nftables => "linux.nftables",
        }
    }

    fn config_value(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Iptables => "iptables",
            Self::Nftables => "nftables",
        }
    }
}

/// Safe default: configuration can be reviewed, but no router/firewall is contacted.
pub struct ReadOnlyNatProvider;

#[async_trait]
impl NatProvider for ReadOnlyNatProvider {
    fn prepare(&self, forwards: &[PortForward]) -> Result<()> {
        if !forwards.is_empty() {
            bail!(
                "no router NAT provider is configured; review the plan and configure the router manually"
            )
        }
        Ok(())
    }

    async fn apply(&self, _: Vec<PortForward>) -> Result<()> {
        bail!(
            "no router NAT provider is configured; review the plan and configure the router manually"
        )
    }
    fn id(&self) -> &'static str {
        "router.unconfigured"
    }
}

pub struct ReadOnlyFirewallProvider;

#[async_trait]
impl FirewallProvider for ReadOnlyFirewallProvider {
    fn prepare(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        if bindings.is_empty() {
            return Ok(());
        }
        bail!(
            "external HTTPS needs a host firewall provider; select one in Server settings → Network, or configure HOMEKHELPER_EXTERNAL_FIREWALL on Linux"
        )
    }

    async fn apply(&self, _: Vec<ExternalFirewallBinding>) -> Result<()> {
        bail!(
            "Linux external firewall provider is disabled; select iptables or nftables in Server settings → Network"
        )
    }
    fn id(&self) -> &'static str {
        "firewall.unconfigured"
    }
}

/// Linux-only adapter which asks the root helper to apply the exact managed HTTPS rule set.
pub struct UnixSocketFirewallProvider {
    socket: PathBuf,
    backend: RwLock<Option<FirewallProviderSelection>>,
    environment_override: bool,
}

impl UnixSocketFirewallProvider {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            backend: RwLock::new(Some(FirewallProviderSelection::Iptables)),
            environment_override: false,
        }
    }

    pub fn new_nftables(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            backend: RwLock::new(Some(FirewallProviderSelection::Nftables)),
            environment_override: false,
        }
    }

    pub fn new_configurable(
        socket: impl Into<PathBuf>,
        selection: Option<FirewallProviderSelection>,
        environment_override: bool,
    ) -> Self {
        Self {
            socket: socket.into(),
            backend: RwLock::new(selection),
            environment_override,
        }
    }

    fn backend(&self) -> Result<Option<FirewallProviderSelection>> {
        self.backend
            .read()
            .map(|backend| *backend)
            .map_err(|_| anyhow!("external firewall configuration lock poisoned"))
    }

    async fn call_helper(&self, request: PrivilegedRequest) -> Result<()> {
        let request = serde_json::to_vec(&request)?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("external firewall request exceeds the privileged helper limit")
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .context("connect to privileged external firewall helper")?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged external firewall response exceeds 1 MiB")
            }
            match serde_json::from_slice(&response)
                .context("invalid privileged firewall response")?
            {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged firewall operation rejected: {message}")
                }
                _ => bail!("privileged firewall helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged firewall helper did not respond within five seconds")?
    }
}

#[async_trait]
impl FirewallProvider for UnixSocketFirewallProvider {
    fn prepare(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        let Some(backend) = self.backend()? else {
            if bindings.is_empty() {
                return Ok(());
            }
            bail!(
                "select a host firewall provider in Network & access before publishing external HTTPS"
            )
        };
        if backend == FirewallProviderSelection::Disabled {
            if bindings.is_empty() {
                return Ok(());
            }
            bail!("the host firewall provider is disabled in Network & access")
        }
        homekhelper_privileged::validate_external_firewall_bindings(bindings)
    }

    async fn preflight(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        self.prepare(bindings)?;
        if bindings.is_empty() {
            return Ok(());
        }
        let backend = self
            .backend()?
            .context("external firewall provider is not configured")?;
        let request = match backend {
            FirewallProviderSelection::Iptables => PrivilegedRequest::CheckExternalFirewall {
                bindings: bindings.to_vec(),
            },
            FirewallProviderSelection::Nftables => PrivilegedRequest::CheckExternalNftables {
                bindings: bindings.to_vec(),
            },
            FirewallProviderSelection::Disabled => bail!("the host firewall provider is disabled"),
        };
        self.call_helper(request).await
    }

    async fn apply(&self, bindings: Vec<ExternalFirewallBinding>) -> Result<()> {
        self.prepare(&bindings)?;
        let Some(backend) = self.backend()? else {
            if bindings.is_empty() {
                return Ok(());
            }
            bail!("external firewall provider is not configured")
        };
        let request = match backend {
            FirewallProviderSelection::Iptables => {
                PrivilegedRequest::ApplyExternalFirewall { bindings }
            }
            FirewallProviderSelection::Nftables => {
                PrivilegedRequest::ApplyExternalNftables { bindings }
            }
            FirewallProviderSelection::Disabled => {
                bail!(
                    "the host firewall provider is disabled; it cannot reconcile or remove managed rules"
                )
            }
        };
        self.call_helper(request).await
    }
    fn id(&self) -> &'static str {
        self.backend()
            .ok()
            .flatten()
            .map(FirewallProviderSelection::id)
            .unwrap_or("firewall.unconfigured")
    }

    fn can_configure(&self) -> bool {
        !self.environment_override
    }

    fn environment_override(&self) -> bool {
        self.environment_override
    }

    fn configure(&self, selection: FirewallProviderSelection) -> Result<()> {
        if self.environment_override {
            bail!("the daemon environment overrides firewall selection")
        }
        *self
            .backend
            .write()
            .map_err(|_| anyhow!("external firewall configuration lock poisoned"))? =
            Some(selection);
        Ok(())
    }
}

pub struct ExternalExposurePlugin {
    state: RwLock<Option<StateStore>>,
    /// Serializes changes to exposure intent with multi-provider apply/disable transactions.
    /// Without this gate, two concurrent requests could each compute a complete NAT/firewall
    /// plan from the same old state and the later provider call would silently drop the other's
    /// exposure.
    operation_gate: tokio::sync::Mutex<()>,
    nat: Arc<dyn NatProvider>,
    firewall: Arc<dyn FirewallProvider>,
    integration: Arc<dyn ExternalExposureIntegration>,
}

impl Default for ExternalExposurePlugin {
    fn default() -> Self {
        Self::new(Arc::new(ReadOnlyNatProvider))
    }
}

impl ExternalExposurePlugin {
    pub fn new(nat: Arc<dyn NatProvider>) -> Self {
        Self {
            state: RwLock::new(None),
            operation_gate: tokio::sync::Mutex::new(()),
            nat,
            firewall: Arc::new(ReadOnlyFirewallProvider),
            integration: Arc::new(UnavailableIntegration),
        }
    }

    pub fn with_firewall(nat: Arc<dyn NatProvider>, firewall: Arc<dyn FirewallProvider>) -> Self {
        Self {
            state: RwLock::new(None),
            operation_gate: tokio::sync::Mutex::new(()),
            nat,
            firewall,
            integration: Arc::new(UnavailableIntegration),
        }
    }

    pub fn with_integration(mut self, integration: Arc<dyn ExternalExposureIntegration>) -> Self {
        self.integration = integration;
        self
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("external exposure state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("external exposure plugin is not initialized"))
    }

    fn invalidate_firewall_reconciliation(&self) -> Result<()> {
        self.store()?.delete(
            FIREWALL_RECONCILIATION_NAMESPACE,
            FIREWALL_RECONCILIATION_KEY,
        )?;
        Ok(())
    }

    fn mark_firewall_reconciled_empty(&self) -> Result<()> {
        let provider = self.firewall.id();
        if !matches!(provider, "linux.iptables" | "linux.nftables") {
            return Ok(());
        }
        self.store()?.put(
            FIREWALL_RECONCILIATION_NAMESPACE,
            FIREWALL_RECONCILIATION_KEY,
            provider,
        )?;
        Ok(())
    }

    fn list(&self) -> Result<Vec<ExternalExposure>> {
        let mut entries: Vec<_> = self
            .store()?
            .list(NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        for entry in &entries {
            validate(entry)?;
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(entries)
    }

    fn auto_renew_consent(&self, exposure_id: &str) -> Result<Option<PcpAutoRenewConsent>> {
        self.store()?
            .get(PCP_AUTO_RENEW_NAMESPACE, exposure_id)?
            .map(|raw| {
                let consent: PcpAutoRenewConsent =
                    serde_json::from_str(&raw).context("decode PCP auto-renew consent")?;
                if consent.version != PCP_AUTO_RENEW_VERSION
                    || consent.mapping.exposure_id != exposure_id
                    || !portable_id(exposure_id)
                    || consent.owner_id.is_empty()
                    || consent.owner_id.len() > 64
                    || consent.provider_scope.is_empty()
                    || consent.provider_scope.len() > 256
                    || (consent.state == PcpAutoRenewalState::Scheduled
                        && consent.scheduled_job_id.is_empty())
                    || consent.scheduled_job_id.len() > 128
                    || consent
                        .attention
                        .as_ref()
                        .is_some_and(|text| text.len() > 256)
                {
                    bail!("stored PCP auto-renew consent is invalid")
                }
                Ok(consent)
            })
            .transpose()
    }

    fn save_auto_renew_consent(
        &self,
        exposure_id: &str,
        consent: &PcpAutoRenewConsent,
    ) -> Result<()> {
        self.store()?.put(
            PCP_AUTO_RENEW_NAMESPACE,
            exposure_id,
            &serde_json::to_string(consent)?,
        )
    }

    fn delete_auto_renew_consent(&self, exposure_id: &str) -> Result<()> {
        self.store()?.delete(PCP_AUTO_RENEW_NAMESPACE, exposure_id)
    }

    fn mark_auto_renew_attention(&self, exposure_id: &str, reason: &str) -> Result<()> {
        if let Some(mut consent) = self.auto_renew_consent(exposure_id)? {
            consent.state = PcpAutoRenewalState::NeedsAttention;
            consent.attention = Some(reason.chars().take(256).collect());
            consent.scheduled_at_unix = 0;
            consent.scheduled_job_id.clear();
            self.save_auto_renew_consent(exposure_id, &consent)?;
        }
        Ok(())
    }

    fn has_auto_renew_consents(&self) -> Result<bool> {
        Ok(!self.store()?.list(PCP_AUTO_RENEW_NAMESPACE)?.is_empty())
    }

    fn auto_renew_statuses(&self) -> Result<Vec<PcpAutoRenewalStatus>> {
        let entries = self.store()?.list(PCP_AUTO_RENEW_NAMESPACE)?;
        if entries.len() > MAX_EXPOSURES {
            bail!("PCP auto-renew consent inventory exceeds its limit")
        }
        let now = unix_time_seconds();
        let mut statuses = entries
            .into_iter()
            .map(|(exposure_id, raw)| {
                let consent: PcpAutoRenewConsent =
                    serde_json::from_str(&raw).context("decode PCP auto-renew consent")?;
                if consent.version != PCP_AUTO_RENEW_VERSION
                    || consent.mapping.exposure_id != exposure_id
                    || !portable_id(&exposure_id)
                {
                    bail!("stored PCP auto-renew consent is invalid")
                }
                Ok(PcpAutoRenewalStatus {
                    exposure_id,
                    lease_expires_at_unix: consent.lease_expires_at_unix,
                    consent_expires_at_unix: consent.consent_expires_at_unix,
                    scheduled_at_unix: consent.scheduled_at_unix,
                    state: if consent.state == PcpAutoRenewalState::NeedsAttention {
                        PcpAutoRenewalState::NeedsAttention
                    } else if consent.consent_expires_at_unix > now {
                        consent.state
                    } else {
                        PcpAutoRenewalState::ConsentExpired
                    },
                    attention: consent.attention,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        statuses.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        Ok(statuses)
    }

    fn confirmed_lease_expiration(&self, exposure_id: &str) -> Result<u64> {
        self.nat
            .lease_status()?
            .into_iter()
            .find(|status| status.exposure_id == exposure_id)
            .filter(|status| status.state == NatLeaseState::Active)
            .and_then(|status| status.expires_at_unix)
            .ok_or_else(|| anyhow!("PCP lease is not active with a confirmed expiry"))
    }

    fn renewal_time(lease_expiry: u64, consent_expiry: u64, now: u64) -> Result<Option<u64>> {
        let remaining = lease_expiry.saturating_sub(now);
        if !(MIN_PCP_AUTO_RENEW_LEASE_SECONDS..=MAX_PCP_LEASE_SECONDS).contains(&remaining) {
            bail!("PCP lease expiry is outside the automatic renewal window")
        }
        let run_at = lease_expiry
            .saturating_sub(PCP_RENEWAL_LEAD_SECONDS)
            .max(now.saturating_add(MIN_PCP_RENEWAL_DELAY_SECONDS));
        Ok((run_at < consent_expiry).then_some(run_at))
    }

    async fn enable_pcp_auto_renew(
        &self,
        input: serde_json::Value,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let request: PcpAutoRenewRequest = serde_json::from_value(input)?;
        if self.nat.id() != "router.pcp" {
            bail!("scheduled renewal is available only for the PCP provider")
        }
        if self.auto_renew_consent(&request.id)?.is_some() {
            bail!("PCP auto-renewal is already enabled for this exposure")
        }
        let mapping = self.current_active_forward(&request.id)?;
        let lease_expiry = self.confirmed_lease_expiration(&request.id)?;
        let now = unix_time_seconds();
        let consent_expiry = now.saturating_add(request.consent_seconds);
        let run_at = Self::renewal_time(lease_expiry, consent_expiry, now)?
            .ok_or_else(|| anyhow!("PCP lease does not expire before this consent ends"))?;
        let job_id = context
            .schedule_plugin_operation(PluginOperationScheduleRequest {
                plugin_id: "network.external-exposure".into(),
                operation_id: "renew_pcp".into(),
                input: serde_json::to_value(PcpAutoRenewJobInput {
                    id: request.id.clone(),
                    provider_scope: self.nat.renewal_scope(),
                    mapping: mapping.clone(),
                    lease_expires_at_unix: lease_expiry,
                    consent_expires_at_unix: consent_expiry,
                })?,
                run_at_unix: run_at,
            })
            .await?;
        let consent = PcpAutoRenewConsent {
            version: PCP_AUTO_RENEW_VERSION,
            owner_id: context.subject.id.to_string(),
            provider_scope: self.nat.renewal_scope(),
            mapping,
            lease_expires_at_unix: lease_expiry,
            consent_expires_at_unix: consent_expiry,
            scheduled_at_unix: run_at,
            scheduled_job_id: job_id.clone(),
            state: PcpAutoRenewalState::Scheduled,
            attention: None,
        };
        if let Err(error) = self.save_auto_renew_consent(&request.id, &consent) {
            let _ = context.cancel_scheduled_plugin_operation(&job_id).await;
            return Err(error);
        }
        Ok(serde_json::json!({
            "enabled": true,
            "id": request.id,
            "lease_expires_at_unix": lease_expiry,
            "consent_expires_at_unix": consent_expiry,
        }))
    }

    async fn disable_pcp_auto_renew(
        &self,
        input: serde_json::Value,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("id is required"))?;
        let consent = self
            .auto_renew_consent(id)?
            .ok_or_else(|| anyhow!("PCP auto-renew consent does not exist"))?;
        if consent.owner_id != context.subject.id.to_string() {
            bail!("only the user who granted PCP auto-renew consent may revoke it")
        }
        // Delete durable consent first: a worker racing with cancellation will fail closed before
        // it contacts the router.
        self.delete_auto_renew_consent(id)?;
        let cancelled = !consent.scheduled_job_id.is_empty()
            && context
                .cancel_scheduled_plugin_operation(&consent.scheduled_job_id)
                .await
                .is_ok();
        Ok(serde_json::json!({"revoked":true,"job_cancelled":cancelled}))
    }

    async fn renew_pcp(
        &self,
        input: serde_json::Value,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let request: PcpAutoRenewJobInput = serde_json::from_value(input)?;
        let Some(mut consent) = self.auto_renew_consent(&request.id)? else {
            bail!("PCP renewal consent was revoked")
        };
        let now = unix_time_seconds();
        if consent.owner_id != context.subject.id.to_string() {
            bail!("scheduled PCP renewal owner does not match its consent")
        }
        if consent.state != PcpAutoRenewalState::Scheduled {
            bail!("PCP renewal consent is not in the scheduled state")
        }
        if now >= consent.consent_expires_at_unix {
            consent.state = PcpAutoRenewalState::ConsentExpired;
            consent.scheduled_at_unix = 0;
            consent.scheduled_job_id.clear();
            self.save_auto_renew_consent(&request.id, &consent)?;
            bail!("PCP renewal consent has expired")
        }
        if self.nat.id() != "router.pcp"
            || consent.provider_scope != self.nat.renewal_scope()
            || consent.provider_scope != request.provider_scope
            || consent.mapping != request.mapping
            || consent.lease_expires_at_unix != request.lease_expires_at_unix
            || consent.consent_expires_at_unix != request.consent_expires_at_unix
        {
            self.mark_auto_renew_attention(&request.id, "Provider or scheduled consent changed")?;
            bail!("PCP renewal consent no longer matches this job")
        }
        let current_mapping = match self.current_active_forward(&request.id) {
            Ok(mapping) => mapping,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "Published mapping is no longer active",
                )?;
                return Err(error.context("PCP publication changed; renewal consent revoked"));
            }
        };
        let current_expiry = match self.confirmed_lease_expiration(&request.id) {
            Ok(expiry) => expiry,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "PCP lease state is no longer confirmed",
                )?;
                return Err(
                    error.context("PCP lease state is no longer confirmed; consent revoked")
                );
            }
        };
        if current_mapping != consent.mapping || current_expiry != consent.lease_expires_at_unix {
            self.mark_auto_renew_attention(&request.id, "Mapping or confirmed lease changed")?;
            bail!("PCP mapping or lease changed; automatic renewal consent was revoked")
        }
        let allowed = context
            .can(
                &format!("external-exposure:{}", request.id),
                "network.exposure.apply",
            )
            .await;
        if !matches!(allowed, Ok(true)) {
            self.mark_auto_renew_attention(&request.id, "Current policy denied renewal")?;
            bail!("current policy denies PCP renewal")
        }
        let renewed = match self.nat.renew_one(consent.mapping.clone()).await {
            Ok(renewed) => renewed,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "PCP renewal failed; lease needs reconciliation",
                )?;
                return Err(error.context("PCP renewal failed; automatic renewal consent revoked"));
            }
        };
        if renewed.exposure_id != request.id
            || renewed.state != NatLeaseState::Active
            || renewed.expires_at_unix.is_none()
        {
            self.mark_auto_renew_attention(&request.id, "Provider returned an unconfirmed lease")?;
            bail!("PCP provider returned an invalid renewed lease; consent was revoked")
        }
        let new_expiry = renewed.expires_at_unix.expect("validated as present");
        let next_run = match Self::renewal_time(
            new_expiry,
            consent.consent_expires_at_unix,
            unix_time_seconds(),
        ) {
            Ok(next_run) => next_run,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "Renewed lease is outside policy bounds",
                )?;
                return Err(error.context("renewed PCP lease is outside policy; consent revoked"));
            }
        };
        let Some(next_run) = next_run else {
            consent.state = PcpAutoRenewalState::ConsentExpired;
            consent.scheduled_at_unix = 0;
            consent.scheduled_job_id.clear();
            self.save_auto_renew_consent(&request.id, &consent)?;
            return Ok(serde_json::json!({"renewed":true,"scheduled":false}));
        };
        consent.lease_expires_at_unix = new_expiry;
        let next_job_id = match context
            .schedule_plugin_operation(PluginOperationScheduleRequest {
                plugin_id: "network.external-exposure".into(),
                operation_id: "renew_pcp".into(),
                input: serde_json::to_value(PcpAutoRenewJobInput {
                    id: request.id.clone(),
                    provider_scope: consent.provider_scope.clone(),
                    mapping: consent.mapping.clone(),
                    lease_expires_at_unix: new_expiry,
                    consent_expires_at_unix: consent.consent_expires_at_unix,
                })?,
                run_at_unix: next_run,
            })
            .await
        {
            Ok(job_id) => job_id,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "Could not schedule the next PCP renewal",
                )?;
                return Err(error.context("could not schedule next PCP renewal; consent revoked"));
            }
        };
        consent.scheduled_job_id = next_job_id.clone();
        consent.scheduled_at_unix = next_run;
        consent.state = PcpAutoRenewalState::Scheduled;
        consent.attention = None;
        if let Err(error) = self.save_auto_renew_consent(&request.id, &consent) {
            let _ = context
                .cancel_scheduled_plugin_operation(&next_job_id)
                .await;
            let _ = self.mark_auto_renew_attention(
                &request.id,
                "Could not persist the next PCP renewal job",
            );
            return Err(error);
        }
        Ok(serde_json::json!({
            "renewed": true,
            "scheduled": true,
            "lease_expires_at_unix": new_expiry,
        }))
    }

    fn current_active_forward(&self, exposure_id: &str) -> Result<PortForward> {
        self.plan()?
            .port_forwards
            .into_iter()
            .find(|forward| forward.exposure_id == exposure_id)
            .ok_or_else(|| anyhow!("exposure is not currently active for external HTTPS"))
    }

    fn preflight_target(
        &self,
        input: &serde_json::Value,
    ) -> Result<(ExternalExposure, Publication)> {
        let object = input
            .as_object()
            .ok_or_else(|| anyhow!("external exposure input must be an object"))?;
        if object.len() == 1 && object.contains_key("id") {
            let id = input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("id is required"))?;
            if !portable_id(id) {
                bail!("external exposure identifier is invalid")
            }
            let exposure = self
                .list()?
                .into_iter()
                .find(|item| item.id == id)
                .ok_or_else(|| anyhow!("external exposure does not exist"))?;
            let publication = load_publications(&self.store()?)?
                .into_iter()
                .find(|item| item.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            return Ok((exposure, publication));
        }
        let request: ExternalExposurePreflight = serde_json::from_value(input.clone())?;
        validate(&request.exposure)?;
        if !portable_id(&request.publication.id)
            || request.publication.id != request.exposure.publication_id
            || request.publication.hostname != request.exposure.hostname
            || !publication_binding_matches(&request.exposure, &request.publication)?
            || request.publication.upstream_port == 0
            || !matches!(
                request.publication.provider_id.as_deref(),
                Some("vpn.reverse-proxy.caddy" | "vpn.reverse-proxy.traefik")
            )
        {
            bail!("external exposure preflight does not match a supported proxy publication")
        }
        Ok((request.exposure, request.publication))
    }

    async fn replace_compose_proxy_state(
        &self,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let mut request: ComposeProxyStateReplacement = serde_json::from_value(input)?;
        validate_compose_proxy_state_replacement(&mut request)?;

        // One operation resource is checked by the API dispatcher. Recheck every route and
        // exposure in the batch here so the atomic state transaction never broadens ACLs from
        // one authorized route to its siblings.
        let _operation_guard = self.operation_gate.lock().await;
        let route_ids = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for id in route_ids {
            if !context
                .revalidate(&format!("proxy:{id}"), "proxy.manage")
                .await?
            {
                bail!("proxy route {id} is not authorized for Compose reconciliation")
            }
        }
        let exposure_ids = request
            .expected_exposures
            .iter()
            .chain(&request.exposures)
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for id in exposure_ids {
            if !context
                .revalidate(
                    &format!("external-exposure:{id}"),
                    "network.exposure.manage",
                )
                .await?
            {
                bail!("external exposure {id} is not authorized for Compose reconciliation")
            }
        }

        if !request.expected_publications.is_empty() || !request.expected_exposures.is_empty() {
            return self
                .replace_existing_compose_proxy_state(request, context)
                .await;
        }
        let vpn_only_routes = request.exposures.is_empty();
        let exposure_publications = request
            .exposures
            .iter()
            .map(|exposure| exposure.publication_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let route_providers = request
            .publications
            .iter()
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let exposure_providers = request
            .publications
            .iter()
            .filter(|publication| exposure_publications.contains(publication.id.as_str()))
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose exposure route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        if !vpn_only_routes && route_providers != exposure_providers {
            bail!(
                "each Compose proxy provider must own at least one external exposure in this coordinated apply"
            )
        }
        if request
            .publications
            .iter()
            .any(|publication| publication.mode != ExposureMode::VpnOnly)
        {
            bail!("new Compose routes must start VPN-only before provider activation")
        }

        let state = self.store()?;
        let recovery = ComposeRecoveryRecord {
            version: 1,
            phase: "prepared".into(),
            request: request.clone(),
        };
        // Write ahead before the route/exposure state transaction. If the daemon exits at any
        // subsequent point, the next administrator session can inspect and compensate the exact
        // request instead of assuming the providers and SQLite committed together.
        write_compose_recovery(&state, &recovery)?;
        replace_compose_proxy_state_transaction(
            &state,
            &request.app_id,
            &request.expected_publications,
            &request.publications,
            &request.expected_exposures,
            &request.exposures,
        )?;
        update_compose_recovery(&state, "state_saved")?;

        // Build one plan for the entire exposure set, then validate every provider against that
        // same plan before the first external side effect. The stored routes are still VPN-only.
        let external_exposure_ids = request
            .exposures
            .iter()
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let preflight = async {
            if vpn_only_routes {
                for provider in &route_providers {
                    self.integration
                        .preflight_proxy_provider(provider, context.clone())
                        .await?;
                }
                return Ok::<_, anyhow::Error>((Vec::new(), Vec::new()));
            }
            let (desired_forwards, desired_firewall) =
                self.provider_plan_with_enabled_exposures(&external_exposure_ids)?;
            self.firewall.preflight(&desired_firewall).await?;
            for exposure in &request.exposures {
                let publication = request
                    .publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
                    .ok_or_else(|| {
                        anyhow!("Compose exposure does not reference a requested route")
                    })?;
                let desired_publication = external_publication(exposure, publication);
                self.integration
                    .preflight(
                        exposure,
                        &desired_publication,
                        desired_forwards.clone(),
                        desired_firewall.clone(),
                        context.clone(),
                    )
                    .await?;
            }
            Ok::<_, anyhow::Error>((desired_forwards, desired_firewall))
        }
        .await;
        let (desired_forwards, desired_firewall) = match preflight {
            Ok(plan) => plan,
            Err(preflight_error) => {
                if let Err(rollback_error) = replace_compose_proxy_state_transaction(
                    &state,
                    &request.app_id,
                    &request.publications,
                    &request.expected_publications,
                    &request.exposures,
                    &request.expected_exposures,
                ) {
                    let _ = update_compose_recovery(&state, "needs_recovery");
                    bail!(
                        "Compose provider preflight failed: {preflight_error:#}; conditional state rollback failed: {rollback_error:#}"
                    )
                }
                clear_compose_recovery(&state, &recovery)?;
                return Err(preflight_error);
            }
        };

        update_compose_recovery(&state, "provider_apply_started")?;
        let mut attempted = Vec::new();
        let mut apply_error = None;
        if vpn_only_routes {
            for provider in &route_providers {
                update_compose_recovery(&state, &format!("applying:{provider}"))?;
                let result = self
                    .integration
                    .apply_proxy_provider(provider, context.clone())
                    .await;
                if let Err(error) = result {
                    apply_error = Some(error);
                    break;
                }
            }
        } else {
            for exposure in &request.exposures {
                update_compose_recovery(&state, &format!("applying:{}", exposure.id))?;
                attempted.push(exposure.clone());
                let result = async {
                    let previous_forwards = self.nat_forwards(None)?;
                    let previous_firewall = self.plan()?.firewall_bindings;
                    self.integration
                        .apply(
                            exposure,
                            previous_forwards,
                            desired_forwards.clone(),
                            previous_firewall,
                            desired_firewall.clone(),
                            context.clone(),
                        )
                        .await
                }
                .await;
                if let Err(error) = result {
                    apply_error = Some(error);
                    break;
                }
            }
        }

        if let Some(apply_error) = apply_error {
            update_compose_recovery(&state, "compensating")?;
            let mut rollback_errors = Vec::new();
            for exposure in attempted.iter().rev() {
                let result = async {
                    let previous_forwards = self.nat_forwards(None)?;
                    let previous_firewall = self.plan()?.firewall_bindings;
                    let desired_forwards = self.nat_forwards(Some((exposure, false)))?;
                    let desired_firewall = self.firewall_bindings_with_override(exposure, false)?;
                    self.integration
                        .disable(
                            exposure,
                            previous_forwards,
                            desired_forwards,
                            previous_firewall,
                            desired_firewall,
                            context.clone(),
                        )
                        .await
                }
                .await;
                if let Err(error) = result {
                    rollback_errors.push(format!("disable {}: {error:#}", exposure.id));
                }
            }
            if rollback_errors.is_empty() {
                if let Err(error) = replace_compose_proxy_state_transaction(
                    &state,
                    &request.app_id,
                    &request.publications,
                    &request.expected_publications,
                    &request.exposures,
                    &request.expected_exposures,
                ) {
                    rollback_errors.push(format!("conditional state rollback: {error:#}"));
                } else if let Err(error) = update_compose_recovery(&state, "state_rolled_back") {
                    rollback_errors.push(format!("journal state update: {error:#}"));
                }
            }
            if rollback_errors.is_empty() {
                for provider in route_providers {
                    if let Err(error) = self
                        .integration
                        .apply_proxy_provider(provider, context.clone())
                        .await
                    {
                        rollback_errors.push(format!("restore provider {provider}: {error:#}"));
                    }
                }
            }
            if rollback_errors.is_empty() {
                clear_compose_recovery(&state, &recovery)?;
                return Err(apply_error);
            }
            let _ = update_compose_recovery(&state, "needs_recovery");
            bail!(
                "Compose provider apply failed: {apply_error:#}; compensation incomplete: {}",
                rollback_errors.join("; ")
            )
        }

        let active_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        update_compose_recovery(&state, "providers_applied")?;
        clear_compose_recovery(&state, &recovery)?;
        Ok(serde_json::json!({
            "app_id": request.app_id,
            "publications": active_publications,
            "exposures": request.exposures,
            "providers_applied": true,
        }))
    }

    async fn replace_existing_compose_proxy_state(
        &self,
        request: ComposeProxyStateReplacement,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let state = self.store()?;
        let staged_publications = staged_compose_publications(&request)?;
        let expected_active_ids = request
            .expected_exposures
            .iter()
            .filter(|exposure| {
                request.expected_publications.iter().any(|publication| {
                    publication.id == exposure.publication_id
                        && publication.mode == ExposureMode::ExternalTls
                })
            })
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if expected_active_ids.len() != request.expected_exposures.len() {
            bail!("Compose expected exposures must match active external proxy routes")
        }
        let desired_route_providers = request
            .publications
            .iter()
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let desired_exposure_providers = request
            .exposures
            .iter()
            .map(|exposure| {
                request
                    .publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
                    .and_then(|publication| publication.provider_id.as_deref())
                    .ok_or_else(|| anyhow!("Compose exposure route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        if !request.exposures.is_empty() && desired_route_providers != desired_exposure_providers {
            bail!(
                "each Compose proxy provider must own an external exposure in this coordinated replacement"
            )
        }
        let desired_active_ids = request
            .exposures
            .iter()
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let provider_ids = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;

        // Preflight both halves before changing the stored route snapshot. Old public routes are
        // explicitly checked for disable, while new publications are checked for their final
        // external state. No DNS/NAT/firewall mutation happens in these calls.
        for provider in &provider_ids {
            self.integration
                .preflight_proxy_provider(provider, context.clone())
                .await?;
        }
        let (disabled_forwards, disabled_firewall) = self.provider_plan_for_compose_state(
            &request.app_id,
            &request.expected_publications,
            &request.expected_exposures,
            &std::collections::BTreeSet::new(),
        )?;
        for exposure in &request.expected_exposures {
            self.integration
                .preflight_disable(
                    exposure,
                    disabled_forwards.clone(),
                    disabled_firewall.clone(),
                    context.clone(),
                )
                .await?;
        }
        if !request.exposures.is_empty() {
            let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.publications,
                &request.exposures,
                &desired_active_ids,
            )?;
            self.firewall.preflight(&desired_firewall).await?;
            for exposure in &request.exposures {
                let publication = request
                    .publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
                    .ok_or_else(|| {
                        anyhow!("Compose exposure does not reference a requested route")
                    })?;
                self.integration
                    .preflight(
                        exposure,
                        &external_publication(exposure, publication),
                        desired_forwards.clone(),
                        desired_firewall.clone(),
                        context.clone(),
                    )
                    .await?;
            }
        }
        preflight_compose_replacement_constraints(&state, &request)?;

        let recovery = ComposeRecoveryRecord {
            version: 1,
            phase: "prepared".into(),
            request: request.clone(),
        };
        write_compose_recovery(&state, &recovery)?;
        if let Err(error) = replace_compose_proxy_state_transaction(
            &state,
            &request.app_id,
            &request.expected_publications,
            &staged_publications,
            &request.expected_exposures,
            &request.expected_exposures,
        ) {
            clear_compose_recovery(&state, &recovery)?;
            return Err(error);
        }
        update_compose_recovery(&state, "state_staged")?;

        let apply_result = async {
            let mut disabled_ids = std::collections::BTreeSet::new();
            for exposure in request.expected_exposures.iter().rev() {
                update_compose_recovery(&state, &format!("disabling:{}", exposure.id))?;
                let previous_ids = expected_active_ids
                    .difference(&disabled_ids)
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                let mut desired_ids = previous_ids.clone();
                desired_ids.remove(exposure.id.as_str());
                let (previous_forwards, previous_firewall) = self.provider_plan_for_compose_state(
                    &request.app_id,
                    &request.expected_publications,
                    &request.expected_exposures,
                    &previous_ids,
                )?;
                let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                    &request.app_id,
                    &request.expected_publications,
                    &request.expected_exposures,
                    &desired_ids,
                )?;
                disabled_ids.insert(exposure.id.as_str());
                self.integration
                    .disable(
                        exposure,
                        previous_forwards,
                        desired_forwards,
                        previous_firewall,
                        desired_firewall,
                        context.clone(),
                    )
                    .await?;
            }

            replace_compose_proxy_state_transaction(
                &state,
                &request.app_id,
                &staged_publications,
                &request.publications,
                &request.expected_exposures,
                &request.exposures,
            )?;
            update_compose_recovery(&state, "state_replaced")?;

            let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.publications,
                &request.exposures,
                &desired_active_ids,
            )?;
            let mut applied_ids = std::collections::BTreeSet::new();
            for exposure in &request.exposures {
                update_compose_recovery(&state, &format!("applying:{}", exposure.id))?;
                let (previous_forwards, previous_firewall) = self.provider_plan_for_compose_state(
                    &request.app_id,
                    &request.publications,
                    &request.exposures,
                    &applied_ids,
                )?;
                applied_ids.insert(exposure.id.as_str());
                self.integration
                    .apply(
                        exposure,
                        previous_forwards,
                        desired_forwards.clone(),
                        previous_firewall,
                        desired_firewall.clone(),
                        context.clone(),
                    )
                    .await?;
            }
            // Reconcile every adapter from the final complete route set. This clears staged
            // VPN-only copies from a removed route's former provider when an app switches from,
            // for example, Caddy to Traefik.
            for provider in &provider_ids {
                self.integration
                    .apply_proxy_provider(provider, context.clone())
                    .await?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;

        if let Err(error) = apply_result {
            let rollback = self
                .restore_compose_proxy_replacement(&recovery, &context)
                .await;
            return match rollback {
                Ok(()) => Err(error),
                Err(rollback_error) => {
                    let _ = update_compose_recovery(&state, "needs_recovery");
                    bail!(
                        "Compose replacement failed: {error:#}; compensation incomplete: {rollback_error:#}"
                    )
                }
            };
        }

        let active_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        update_compose_recovery(&state, "providers_applied")?;
        clear_compose_recovery(&state, &recovery)?;
        Ok(serde_json::json!({
            "app_id": request.app_id,
            "publications": active_publications,
            "exposures": request.exposures,
            "providers_applied": true,
            "replaced": true,
        }))
    }

    async fn restore_compose_proxy_replacement(
        &self,
        recovery: &ComposeRecoveryRecord,
        context: &InvocationContext,
    ) -> Result<()> {
        let request = &recovery.request;
        let state = self.store()?;
        let staged = staged_compose_publications(request)?;
        let scoped_ids = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let current_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        let current_exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| scoped_ids.contains(exposure.publication_id.as_str()))
            .collect::<Vec<_>>();
        let is_expected = current_publications == request.expected_publications
            && current_exposures == request.expected_exposures;
        let is_staged =
            current_publications == staged && current_exposures == request.expected_exposures;
        let is_desired = current_exposures == request.exposures
            && compose_desired_state_matches(
                &current_publications,
                &request.publications,
                &request.exposures,
            );
        if !is_expected && !is_staged && !is_desired {
            bail!("Compose replacement recovery is blocked because route or exposure state changed")
        }

        if is_desired {
            for exposure in request.exposures.iter().rev() {
                let current = load_publications(&state)?;
                let is_active = current.iter().any(|publication| {
                    publication.id == exposure.publication_id
                        && publication.mode == ExposureMode::ExternalTls
                });
                if !is_active {
                    continue;
                }
                let previous_forwards = self.nat_forwards(None)?;
                let previous_firewall = self.plan()?.firewall_bindings;
                let desired_forwards = self.nat_forwards(Some((exposure, false)))?;
                let desired_firewall = self.firewall_bindings_with_override(exposure, false)?;
                self.integration
                    .disable(
                        exposure,
                        previous_forwards,
                        desired_forwards,
                        previous_firewall,
                        desired_firewall,
                        context.clone(),
                    )
                    .await?;
            }
        }

        let current_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        let current_exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| scoped_ids.contains(exposure.publication_id.as_str()))
            .collect::<Vec<_>>();
        if current_publications != request.expected_publications
            || current_exposures != request.expected_exposures
        {
            let expected_current = if is_staged {
                &staged
            } else {
                &request.publications
            };
            let current_exposure_snapshot = if is_staged {
                &request.expected_exposures
            } else {
                &request.exposures
            };
            replace_compose_proxy_state_transaction(
                &state,
                &request.app_id,
                expected_current,
                &request.expected_publications,
                current_exposure_snapshot,
                &request.expected_exposures,
            )?;
        }

        let expected_active_ids = request
            .expected_exposures
            .iter()
            .filter(|exposure| {
                request.expected_publications.iter().any(|publication| {
                    publication.id == exposure.publication_id
                        && publication.mode == ExposureMode::ExternalTls
                })
            })
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let mut restored_ids = std::collections::BTreeSet::new();
        for exposure in &request.expected_exposures {
            if !expected_active_ids.contains(exposure.id.as_str()) {
                continue;
            }
            let mut next_ids = restored_ids.clone();
            next_ids.insert(exposure.id.as_str());
            let (previous_forwards, previous_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.expected_publications,
                &request.expected_exposures,
                &restored_ids,
            )?;
            let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.expected_publications,
                &request.expected_exposures,
                &next_ids,
            )?;
            self.integration
                .apply(
                    exposure,
                    previous_forwards,
                    desired_forwards,
                    previous_firewall,
                    desired_firewall,
                    context.clone(),
                )
                .await?;
            restored_ids = next_ids;
        }
        let providers = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .filter_map(|publication| publication.provider_id.as_deref())
            .collect::<std::collections::BTreeSet<_>>();
        for provider in providers {
            self.integration
                .apply_proxy_provider(provider, context.clone())
                .await?;
        }
        clear_compose_recovery(&state, recovery)
    }

    async fn recover_compose_proxy_state(
        &self,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let _operation_guard = self.operation_gate.lock().await;
        let state = self.store()?;
        let mut recovery = load_compose_recovery(&state)?
            .ok_or_else(|| anyhow!("there is no pending Compose provider recovery"))?;
        for id in recovery
            .request
            .expected_publications
            .iter()
            .chain(&recovery.request.publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if !context
                .revalidate(&format!("proxy:{id}"), "proxy.manage")
                .await?
            {
                bail!("proxy route {id} is not authorized for Compose recovery")
            }
        }
        for id in recovery
            .request
            .expected_exposures
            .iter()
            .chain(&recovery.request.exposures)
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if !context
                .revalidate(
                    &format!("external-exposure:{id}"),
                    "network.exposure.manage",
                )
                .await?
            {
                bail!("external exposure {id} is not authorized for Compose recovery")
            }
        }

        if !recovery.request.expected_publications.is_empty()
            || !recovery.request.expected_exposures.is_empty()
        {
            let phase = recovery.phase.clone();
            self.restore_compose_proxy_replacement(&recovery, context)
                .await?;
            return Ok(serde_json::json!({
                "app_id": recovery.request.app_id,
                "recovered": true,
                "phase": phase,
                "state_restored": true,
            }));
        }

        let current_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == recovery.request.app_id)
            .collect::<Vec<_>>();
        let scoped_publication_ids = recovery
            .request
            .publications
            .iter()
            .chain(&recovery.request.expected_publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let current_exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| scoped_publication_ids.contains(exposure.publication_id.as_str()))
            .collect::<Vec<_>>();
        let desired_state_is_current = current_publications == recovery.request.publications
            && current_exposures == recovery.request.exposures;
        let previous_state_is_current = current_publications
            == recovery.request.expected_publications
            && current_exposures == recovery.request.expected_exposures;
        if !desired_state_is_current && !previous_state_is_current {
            recovery.phase = "needs_operator_review_state_changed".into();
            state.put(
                COMPOSE_RECOVERY_NAMESPACE,
                COMPOSE_RECOVERY_KEY,
                &serde_json::to_string(&recovery)?,
            )?;
            bail!(
                "Compose recovery is blocked because routes or exposures changed after the journal was written"
            )
        }

        recovery.phase = "recovering".into();
        state.put(
            COMPOSE_RECOVERY_NAMESPACE,
            COMPOSE_RECOVERY_KEY,
            &serde_json::to_string(&recovery)?,
        )?;
        if desired_state_is_current {
            for exposure in recovery.request.exposures.iter().rev() {
                let previous_forwards = self.nat_forwards(None)?;
                let previous_firewall = self.plan()?.firewall_bindings;
                let desired_forwards = self.nat_forwards(Some((exposure, false)))?;
                let desired_firewall = self.firewall_bindings_with_override(exposure, false)?;
                self.integration
                    .disable(
                        exposure,
                        previous_forwards,
                        desired_forwards,
                        previous_firewall,
                        desired_firewall,
                        context.clone(),
                    )
                    .await?;
            }
            replace_compose_proxy_state_transaction(
                &state,
                &recovery.request.app_id,
                &recovery.request.publications,
                &recovery.request.expected_publications,
                &recovery.request.exposures,
                &recovery.request.expected_exposures,
            )?;
        }

        let providers = recovery
            .request
            .publications
            .iter()
            .chain(&recovery.request.expected_publications)
            .filter_map(|publication| publication.provider_id.as_deref())
            .collect::<std::collections::BTreeSet<_>>();
        for provider in providers {
            self.integration
                .apply_proxy_provider(provider, context.clone())
                .await?;
        }
        clear_compose_recovery(&state, &recovery)?;
        Ok(serde_json::json!({
            "app_id": recovery.request.app_id,
            "recovered": true,
            "phase": recovery.phase,
            "state_restored": desired_state_is_current,
        }))
    }

    fn nat_forwards(
        &self,
        override_exposure: Option<(&ExternalExposure, bool)>,
    ) -> Result<Vec<PortForward>> {
        self.nat_forwards_with_publication(override_exposure, None)
    }

    fn nat_forwards_with_publication(
        &self,
        override_exposure: Option<(&ExternalExposure, bool)>,
        proposed_publication: Option<&Publication>,
    ) -> Result<Vec<PortForward>> {
        let mut exposures = self.list()?;
        if let Some((selected, _)) = override_exposure
            && !exposures.iter().any(|exposure| exposure.id == selected.id)
        {
            exposures.push(selected.clone());
        }
        let publications = load_publications(&self.store()?)?;
        let mut forwards = Vec::new();
        for exposure in exposures {
            let selected = override_exposure.filter(|(selected, _)| selected.id == exposure.id);
            let publication = if selected.is_some()
                && proposed_publication.is_some_and(|item| item.id == exposure.publication_id)
            {
                proposed_publication
            } else {
                publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
            };
            let enabled = selected.map_or_else(
                || publication.is_some_and(|item| item.mode == ExposureMode::ExternalTls),
                |(_, enabled)| enabled,
            );
            if !enabled {
                continue;
            }
            let publication = publication.ok_or_else(|| {
                anyhow!("external exposure references a missing proxy publication")
            })?;
            let effective_publication = if selected.is_some() {
                external_publication(&exposure, publication)
            } else {
                publication.clone()
            };
            validate_matches(&exposure, &effective_publication)?;
            // IPv6 is routed directly to the assigned host address; PCP is IPv4-only and must
            // never be asked to create an IPv6 mapping.
            if exposure.public_address.is_ipv6() {
                continue;
            }
            forwards.push(PortForward {
                exposure_id: exposure.id,
                protocol: exposure.protocol,
                public_address: exposure.public_address,
                external_port: exposure.external_port,
                internal_address: exposure.proxy_address,
                internal_port: exposure.proxy_port,
            });
        }
        Ok(forwards)
    }

    fn plan(&self) -> Result<ExposurePlan> {
        let exposures = self.list()?;
        if exposures.len() > MAX_EXPOSURES {
            bail!("external exposure plan exceeds 128 entries")
        }
        let publications = load_publications(&self.store()?)?;
        let mut forwards = Vec::with_capacity(exposures.len());
        let mut firewall_bindings = Vec::with_capacity(exposures.len());
        let mut dns = Vec::with_capacity(exposures.len());
        let mut vpn_only_intents = 0;
        for exposure in exposures {
            let publication = publications
                .iter()
                .find(|p| p.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            // An exposure intent is configuration only. Keep VPN-only publications out of the
            // public NAT, firewall and DNS plan until the user explicitly applies the exposure.
            if publication.mode != ExposureMode::ExternalTls {
                vpn_only_intents += 1;
                continue;
            }
            validate_matches(&exposure, publication)?;
            if exposure.public_address.is_ipv4() {
                forwards.push(PortForward {
                    exposure_id: exposure.id.clone(),
                    protocol: exposure.protocol.clone(),
                    public_address: exposure.public_address,
                    external_port: exposure.external_port,
                    internal_address: exposure.proxy_address,
                    internal_port: exposure.proxy_port,
                });
            }
            firewall_bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
            dns.push(DnsTarget {
                hostname: exposure.hostname,
                record_type: if exposure.public_address.is_ipv4() {
                    "A"
                } else {
                    "AAAA"
                }
                .into(),
                value: exposure.public_address.to_string(),
            });
        }
        let mut notes = vec![
            "IPv4 exposures require the listed TCP HTTPS router forward; PCP applies IPv4 mappings only when explicitly enabled, otherwise configure them manually. IPv6 exposures bind the exact global address directly and never create NAT mappings.".into(),
            "The explicit apply operation writes the listed A/AAAA records to dns.core and synchronizes them through the configured public DNS provider.".into(),
            "Apply the matching host firewall rules only after confirming the proxy provider and exact destination address are configured.".into(),
            "An optional iptables or nftables provider stores only its managed rule set and the privileged helper restores it after distro firewall services on boot.".into(),
            "This plan does not open a host firewall port or change DNS by itself.".into(),
        ];
        if vpn_only_intents > 0 {
            notes.push(format!(
                "{vpn_only_intents} VPN-only exposure intent(s) are excluded from public NAT, firewall and DNS targets until explicitly applied."
            ));
        }
        Ok(ExposurePlan {
            nat_provider: self.nat.id().into(),
            firewall_provider: self.firewall.id().into(),
            public_dns_provider: self
                .integration
                .public_dns_provider_id()
                .unwrap_or_else(|| "dns.unconfigured".into()),
            nat_lease_status: self.nat.lease_status()?,
            pcp_auto_renewals: self.auto_renew_statuses()?,
            port_forwards: forwards,
            firewall_bindings,
            dns_targets: dns,
            notes,
        })
    }

    async fn plan_with_context(&self, context: &InvocationContext) -> Result<ExposurePlan> {
        let plan = self.plan()?;
        let now = unix_time_seconds();
        for status in &plan.pcp_auto_renewals {
            if status.state != PcpAutoRenewalState::Scheduled
                || status.scheduled_at_unix == 0
                || now
                    <= status
                        .scheduled_at_unix
                        .saturating_add(PCP_RENEWAL_COMPLETION_GRACE_SECONDS)
            {
                continue;
            }
            let Some(consent) = self.auto_renew_consent(&status.exposure_id)? else {
                continue;
            };
            if consent.owner_id != context.subject.id.to_string()
                || consent.state != PcpAutoRenewalState::Scheduled
                || consent.scheduled_job_id.is_empty()
            {
                continue;
            }
            let job_status = context
                .scheduled_plugin_operation_status(&consent.scheduled_job_id)
                .await?;
            let attention = match job_status {
                Some(
                    ScheduledPluginOperationStatus::Pending
                    | ScheduledPluginOperationStatus::Running,
                ) => None,
                Some(ScheduledPluginOperationStatus::Failed) => {
                    Some("Scheduled PCP renewal failed; reconcile the lease and re-enable consent")
                }
                Some(ScheduledPluginOperationStatus::Interrupted) => Some(
                    "Scheduled PCP renewal was interrupted; reconcile the lease and re-enable consent",
                ),
                Some(ScheduledPluginOperationStatus::Succeeded) => Some(
                    "Scheduled PCP renewal completed without updating its consent; reconcile and re-enable",
                ),
                None => Some(
                    "Scheduled PCP renewal is missing; reconcile the lease and re-enable consent",
                ),
            };
            if let Some(reason) = attention {
                self.mark_auto_renew_attention(&status.exposure_id, reason)?;
            }
        }
        let mut plan = self.plan()?;
        let owner_id = context.subject.id.to_string();
        let mut own_renewals = Vec::new();
        for status in plan.pcp_auto_renewals {
            if self
                .auto_renew_consent(&status.exposure_id)?
                .is_some_and(|consent| consent.owner_id == owner_id)
            {
                own_renewals.push(status);
            }
        }
        plan.pcp_auto_renewals = own_renewals;
        Ok(plan)
    }

    fn firewall_bindings_with_override(
        &self,
        exposure: &ExternalExposure,
        enabled: bool,
    ) -> Result<Vec<ExternalFirewallBinding>> {
        let mut bindings = self.plan()?.firewall_bindings;
        bindings.retain(|binding| binding.exposure_id != exposure.id);
        if enabled {
            bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
        }
        bindings.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        homekhelper_privileged::validate_external_firewall_bindings(&bindings)?;
        Ok(bindings)
    }

    fn provider_plan_with_enabled_exposures(
        &self,
        enabled_exposure_ids: &std::collections::BTreeSet<&str>,
    ) -> Result<(Vec<PortForward>, Vec<ExternalFirewallBinding>)> {
        let exposures = self.list()?;
        let publications = load_publications(&self.store()?)?;
        let mut forwards = Vec::new();
        let mut firewall_bindings = Vec::new();
        for exposure in exposures {
            let publication = publications
                .iter()
                .find(|publication| publication.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            let enabled = enabled_exposure_ids.contains(exposure.id.as_str())
                || publication.mode == ExposureMode::ExternalTls;
            if !enabled {
                continue;
            }
            let effective_publication = if enabled_exposure_ids.contains(exposure.id.as_str()) {
                external_publication(&exposure, publication)
            } else {
                publication.clone()
            };
            validate_matches(&exposure, &effective_publication)?;
            firewall_bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
            if exposure.public_address.is_ipv4() {
                forwards.push(PortForward {
                    exposure_id: exposure.id,
                    protocol: exposure.protocol,
                    public_address: exposure.public_address,
                    external_port: exposure.external_port,
                    internal_address: exposure.proxy_address,
                    internal_port: exposure.proxy_port,
                });
            }
        }
        forwards.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        firewall_bindings.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        homekhelper_privileged::validate_external_firewall_bindings(&firewall_bindings)?;
        Ok((forwards, firewall_bindings))
    }

    fn provider_plan_for_compose_state(
        &self,
        app_id: &str,
        app_publications: &[Publication],
        app_exposures: &[ExternalExposure],
        enabled_app_exposure_ids: &std::collections::BTreeSet<&str>,
    ) -> Result<(Vec<PortForward>, Vec<ExternalFirewallBinding>)> {
        let store = self.store()?;
        let app_route_ids = load_publications(&store)?
            .into_iter()
            .filter(|publication| publication.app_id == app_id)
            .chain(app_publications.iter().cloned())
            .map(|publication| publication.id)
            .collect::<std::collections::BTreeSet<_>>();
        let mut publications = load_publications(&store)?
            .into_iter()
            .filter(|publication| publication.app_id != app_id)
            .collect::<Vec<_>>();
        publications.extend(app_publications.iter().cloned());
        let mut exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| !app_route_ids.contains(&exposure.publication_id))
            .collect::<Vec<_>>();
        exposures.extend(app_exposures.iter().cloned());

        let mut forwards = Vec::new();
        let mut firewall_bindings = Vec::new();
        for exposure in exposures {
            let publication = publications
                .iter()
                .find(|publication| publication.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            let app_owned = publication.app_id == app_id;
            let enabled = if app_owned {
                enabled_app_exposure_ids.contains(exposure.id.as_str())
            } else {
                publication.mode == ExposureMode::ExternalTls
            };
            if !enabled {
                continue;
            }
            let effective_publication = if app_owned {
                external_publication(&exposure, publication)
            } else {
                publication.clone()
            };
            validate_matches(&exposure, &effective_publication)?;
            firewall_bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
            if exposure.public_address.is_ipv4() {
                forwards.push(PortForward {
                    exposure_id: exposure.id,
                    protocol: exposure.protocol,
                    public_address: exposure.public_address,
                    external_port: exposure.external_port,
                    internal_address: exposure.proxy_address,
                    internal_port: exposure.proxy_port,
                });
            }
        }
        forwards.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        firewall_bindings.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        homekhelper_privileged::validate_external_firewall_bindings(&firewall_bindings)?;
        Ok((forwards, firewall_bindings))
    }
}

fn portable_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value.parse::<IpAddr>().is_err()
        && value.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

pub fn validate(exposure: &ExternalExposure) -> Result<()> {
    if !portable_id(&exposure.id) || !portable_id(&exposure.publication_id) {
        bail!("external exposure identifier is invalid")
    }
    if !valid_hostname(&exposure.hostname) {
        bail!("external exposure hostname is invalid")
    }
    if exposure.external_port != 443 || exposure.proxy_port != 443 {
        bail!("external HTTPS exposures must forward TCP 443 to the proxy's TCP 443 listener")
    }
    let valid_public = match exposure.public_address {
        IpAddr::V4(ip) => {
            is_public_unicast_ipv4(ip)
                && exposure.proxy_address.is_ipv4()
                && is_private_unicast(exposure.proxy_address)
        }
        IpAddr::V6(ip) => {
            is_global_unicast_ipv6(ip)
                && exposure.proxy_address == exposure.public_address
                && exposure.vpn_bind_address.is_some_and(is_vpn_bind_address)
        }
    };
    if !valid_public {
        bail!("public DNS address must be a usable unicast address")
    }
    if exposure.public_address.is_ipv4() && !is_private_unicast(exposure.proxy_address) {
        bail!("IPv4 proxy address must be a private LAN address")
    }
    Ok(())
}

fn is_global_unicast_ipv6(address: std::net::Ipv6Addr) -> bool {
    let segments = address.segments();
    let non_global_special_purpose = (segments[0] == 0x2001
        && (segments[1] <= 0x01ff || segments[1] == 0x0db8)) // IETF assignments and documentation.
            || segments[0] == 0x2002 // Deprecated 6to4.
            || (segments[0] == 0x3fff && segments[1] <= 0x0fff) // Documentation.
            || segments[0] == 0x5f00 // SRv6 SIDs are not globally reachable.
            || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
            || (segments[0] == 0x0100
                && segments[1] == 0
                && segments[2] == 0
                && (segments[3] == 0 || segments[3] == 1));
    (address.segments()[0] & 0xe000) == 0x2000
        && !non_global_special_purpose
        && !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_unicast_link_local()
        && !address.is_unique_local()
}

/// IPv4 ranges that are syntactically unicast but cannot serve as a public Internet endpoint.
/// The standard library classifies RFC 1918/private, loopback, link-local, multicast and
/// unspecified addresses, but does not cover all IANA special-purpose blocks.
pub fn is_public_unicast_ipv4(address: std::net::Ipv4Addr) -> bool {
    let value = u32::from(address);
    let in_prefix = |network: u32, prefix: u32| value >> (32 - prefix) == network >> (32 - prefix);
    const SPECIAL_PURPOSE: [(std::net::Ipv4Addr, u32); 10] = [
        (std::net::Ipv4Addr::new(0, 0, 0, 0), 8),
        (std::net::Ipv4Addr::new(100, 64, 0, 0), 10),
        (std::net::Ipv4Addr::new(192, 0, 0, 0), 24),
        (std::net::Ipv4Addr::new(192, 0, 2, 0), 24),
        (std::net::Ipv4Addr::new(192, 88, 99, 0), 24),
        (std::net::Ipv4Addr::new(198, 18, 0, 0), 15),
        (std::net::Ipv4Addr::new(198, 51, 100, 0), 24),
        (std::net::Ipv4Addr::new(203, 0, 113, 0), 24),
        (std::net::Ipv4Addr::new(224, 0, 0, 0), 4),
        (std::net::Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    !address.is_private()
        && !address.is_loopback()
        && !address.is_link_local()
        && !address.is_unspecified()
        && !address.is_multicast()
        && address != std::net::Ipv4Addr::BROADCAST
        && !SPECIAL_PURPOSE
            .into_iter()
            .any(|(network, prefix)| in_prefix(u32::from(network), prefix))
}

fn is_vpn_bind_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            (ip.is_private() || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])))
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
        }
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

fn publication_binding_matches(
    exposure: &ExternalExposure,
    publication: &Publication,
) -> Result<bool> {
    let bind_address = publication.bind_address.parse::<IpAddr>()?;
    let exact_external_bind = bind_address == exposure.proxy_address
        && (publication.mode != ExposureMode::VpnOnly || !exposure.public_address.is_ipv6());
    Ok(exact_external_bind
        || (exposure.public_address.is_ipv6()
            && publication.mode == ExposureMode::VpnOnly
            && exposure.vpn_bind_address == Some(bind_address)))
}

fn external_publication(exposure: &ExternalExposure, publication: &Publication) -> Publication {
    Publication {
        mode: ExposureMode::ExternalTls,
        bind_address: exposure.proxy_address.to_string(),
        ..publication.clone()
    }
}

fn is_private_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => ip.is_private() && !ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

fn validate_matches(exposure: &ExternalExposure, publication: &Publication) -> Result<()> {
    validate(exposure)?;
    if publication.mode != ExposureMode::ExternalTls || publication.hostname != exposure.hostname {
        bail!("external exposure must match an ExternalTls publication with the same hostname")
    }
    if publication.bind_address.parse::<IpAddr>()? != exposure.proxy_address {
        bail!("proxy publication must bind on the exact approved receiving address")
    }
    Ok(())
}

#[async_trait]
impl Plugin for ExternalExposurePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "network.external-exposure".into(),
            name: "External exposure".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        if self.firewall.environment_override() {
            let selection = match self.firewall.id() {
                "linux.iptables" => FirewallProviderSelection::Iptables,
                "linux.nftables" => FirewallProviderSelection::Nftables,
                _ => bail!("environment override selected an unknown firewall provider"),
            };
            // Preserve the active backend as the starting point when an operator later removes
            // the environment override. Backend changes still require a successful empty-set
            // reconciliation recorded by rollback_firewall.
            context.state.put(
                FIREWALL_PROVIDER_NAMESPACE,
                FIREWALL_PROVIDER_KEY,
                selection.config_value(),
            )?;
        }
        *self
            .state
            .write()
            .map_err(|_| anyhow!("external exposure state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::WorkspacePage {
            workspace_id: "network-access".into(),
            workspace_title: "Network & access".into(),
            workspace_icon: "network".into(),
            route: "/network/external-exposure".into(),
            title: "External access plan".into(),
            icon: "globe".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation { id: "list".into(), title: "List external exposures".into(), description: "List reviewed external HTTPS exposure intents.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "list_compose_recoveries".into(), title: "Inspect interrupted Compose changes".into(), description: "Show any provider reconciliation left incomplete by a daemon restart. Pending changes block further external-access mutations until recovered.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "recover_compose_state".into(), title: "Recover interrupted Compose change".into(), description: "Revalidate route and exposure ACLs, disable the recorded external publication, restore the prior route set, and reapply its proxy provider.".into(), kind: OperationKind::Command, capability: "proxy.manage".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "replace_compose_state".into(), title: "Create Compose proxy state".into(), description: "Atomically save new VPN-only routes or publish new external HTTPS routes with write-ahead recovery and conditional provider compensation.".into(), kind: OperationKind::Command, capability: "proxy.manage".into(), input_example: serde_json::json!({"app_id":"photos","expected_publications":[],"publications":[{"id":"photos-public","app_id":"photos","provider_id":"vpn.reverse-proxy.caddy","hostname":"photos.example.net","bind_address":"192.168.1.10","upstream_port":2283,"mode":"vpn_only"}],"expected_exposures":[],"exposures":[]}) },
            PluginOperation { id: "upsert".into(), title: "Configure external exposure".into(), description: "Save an IPv4 router-forward or direct IPv6 HTTPS exposure. IPv6 requires its exact proxy address and a separate VPN fallback bind.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"8.8.8.8","proxy_address":"192.168.1.10","vpn_bind_address":null,"external_port":443,"proxy_port":443,"protocol":"tcp"}) },
            PluginOperation { id: "preflight_upsert".into(), title: "Check external exposure intent".into(), description: "Validate an external exposure intent without storing or publishing it.".into(), kind: OperationKind::Query, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"2606:4700::20","proxy_address":"2606:4700::20","vpn_bind_address":"fd00::10","external_port":443,"proxy_port":443,"protocol":"tcp"}) },
            PluginOperation { id: "remove".into(), title: "Remove external exposure".into(), description: "Remove one exposure intent.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "plan".into(), title: "Preview external exposure plan".into(), description: "Show IPv4 router forwards, direct IPv6 listener addresses, exact public DNS targets, and firewall bindings.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply_nat".into(), title: "Reconcile router mappings".into(), description: "Manually reconcile the complete reviewed port-forward set. PCP renewal can be scheduled only through a separate, bounded per-exposure consent.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "enable_pcp_auto_renew".into(), title: "Enable scheduled PCP renewal".into(), description: "Grant a bounded, exposure-specific consent for automatic PCP lease renewal. Requires fresh administrator step-up.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos","consent_seconds":86400}) },
            PluginOperation { id: "disable_pcp_auto_renew".into(), title: "Revoke scheduled PCP renewal".into(), description: "Revoke your consent and cancel its pending one-shot renewal job.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "renew_pcp".into(), title: "Renew one PCP mapping".into(), description: "Renew exactly one previously consented PCP mapping; the scheduler rechecks current ACL and consent.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos","provider_scope":"router.pcp|gateway=192.168.1.1|client=192.168.1.20|owner=homekhelper","mapping":{"exposure_id":"photos","protocol":"tcp","public_address":"8.8.8.8","external_port":443,"internal_address":"192.168.1.10","internal_port":443},"lease_expires_at_unix":1893456000,"consent_expires_at_unix":1896048000}) },
            PluginOperation { id: "firewall_status".into(), title: "Host firewall provider".into(), description: "Show which Linux firewall provider is selected. Selecting a provider does not change host rules; use the separately elevated apply action after reviewing the plan.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "configure_firewall".into(), title: "Select host firewall provider".into(), description: "Choose disabled, iptables, or nftables for future external HTTPS rules. This saves the selection only. Before switching from an active backend, disable external publications and successfully reconcile its managed rules to empty.".into(), kind: OperationKind::Command, capability: "network.firewall.manage".into(), input_example: serde_json::json!({"provider":"nftables"}) },
            PluginOperation { id: "apply_firewall".into(), title: "Apply host firewall rules".into(), description: "Apply the exact private-address TCP 443 rules through the explicitly enabled Linux firewall provider.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "rollback_firewall".into(), title: "Remove managed host firewall rules".into(), description: "Remove only HomeKhelper-managed external HTTPS host firewall rules; administrator-owned rules remain untouched.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply".into(), title: "Publish external service".into(), description: "Apply the selected reverse-proxy publication, optional PCP mapping, and public DNS record through configured providers.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "preflight_apply".into(), title: "Check external publication access".into(), description: "Authorize and validate DNS, proxy, host firewall, and optional PCP providers before workload changes. External HTTPS is refused when its firewall provider is unavailable.".into(), kind: OperationKind::Query, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"exposure":{"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"8.8.8.8","proxy_address":"192.168.1.10","external_port":443,"proxy_port":443,"protocol":"tcp"},"publication":{"id":"photos-public","app_id":"photos","provider_id":"vpn.reverse-proxy.caddy","hostname":"photos.example.net","bind_address":"192.168.1.10","upstream_port":8080,"mode":"vpn_only"}}) },
            PluginOperation { id: "disable".into(), title: "Disable external service".into(), description: "Remove its optional PCP mapping and managed public DNS record, then return the proxy publication to VPN-only mode.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos"}) },
        ]
    }
    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        (operation == "configure_firewall").then(|| {
            serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["provider"],
                "properties": {
                    "provider": {
                        "type": "string",
                        "enum": ["disabled", "iptables", "nftables"],
                        "description": "Linux host firewall backend for HomeKhelper-managed external HTTPS rules."
                    }
                }
            })
        })
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "plan" | "firewall_status" | "apply_nat" | "apply_firewall"
            | "rollback_firewall"
                if input == &serde_json::json!({}) =>
            {
                Ok("plugin:network.external-exposure".into())
            }
            "configure_firewall" => {
                let provider = input
                    .get("provider")
                    .and_then(serde_json::Value::as_str)
                    .context("firewall provider is required")?;
                FirewallProviderSelection::parse(provider)?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("firewall provider selection contains unsupported fields")
                }
                Ok("plugin:network.external-exposure".into())
            }
            "list_compose_recoveries" if input == &serde_json::json!({}) => {
                Ok("plugin:network.external-exposure".into())
            }
            "recover_compose_state" if input == &serde_json::json!({}) => {
                let recovery = load_compose_recovery(&self.store()?)?
                    .ok_or_else(|| anyhow!("there is no pending Compose provider recovery"))?;
                recovery
                    .request
                    .publications
                    .first()
                    .or_else(|| recovery.request.expected_publications.first())
                    .map(|publication| format!("proxy:{}", publication.id))
                    .ok_or_else(|| anyhow!("Compose recovery journal contains no proxy route"))
            }
            "replace_compose_state" => {
                let mut request: ComposeProxyStateReplacement =
                    serde_json::from_value(input.clone())?;
                validate_compose_proxy_state_replacement(&mut request)?;
                request
                    .expected_publications
                    .first()
                    .or_else(|| request.publications.first())
                    .map(|publication| format!("proxy:{}", publication.id))
                    .ok_or_else(|| anyhow!("Compose proxy reconciliation must include at least one current or desired route"))
            }
            "enable_pcp_auto_renew" => {
                let request: PcpAutoRenewRequest = serde_json::from_value(input.clone())?;
                if !portable_id(&request.id)
                    || input.as_object().is_none_or(|object| object.len() != 2)
                    || !(MIN_PCP_AUTO_RENEW_CONSENT_SECONDS..=MAX_PCP_AUTO_RENEW_CONSENT_SECONDS)
                        .contains(&request.consent_seconds)
                {
                    bail!("PCP auto-renew consent request is invalid")
                }
                Ok(format!("external-exposure:{}", request.id))
            }
            "disable_pcp_auto_renew" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) || input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("PCP auto-renew exposure identifier is invalid")
                }
                Ok(format!("external-exposure:{id}"))
            }
            "renew_pcp" => {
                let request: PcpAutoRenewJobInput = serde_json::from_value(input.clone())?;
                if !portable_id(&request.id)
                    || request.provider_scope.is_empty()
                    || request.provider_scope.len() > 256
                    || !request.provider_scope.is_ascii()
                    || request
                        .provider_scope
                        .bytes()
                        .any(|byte| byte.is_ascii_control())
                    || request.mapping.exposure_id != request.id
                    || input.as_object().is_none_or(|object| object.len() != 5)
                {
                    bail!("PCP renewal job input is invalid")
                }
                Ok(format!("external-exposure:{}", request.id))
            }
            "apply" | "disable" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) || input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("external exposure identifier is invalid")
                }
                Ok(format!("external-exposure:{id}"))
            }
            "preflight_apply" => {
                if let Some(id) = input.get("id").and_then(|value| value.as_str())
                    && input.as_object().is_some_and(|object| object.len() == 1)
                {
                    if !portable_id(id) {
                        bail!("external exposure identifier is invalid")
                    }
                    return Ok(format!("external-exposure:{id}"));
                }
                let request: ExternalExposurePreflight = serde_json::from_value(input.clone())?;
                validate(&request.exposure)?;
                if !portable_id(&request.publication.id)
                    || request.publication.id != request.exposure.publication_id
                {
                    bail!("external exposure preflight does not match its proxy publication")
                }
                Ok(format!("external-exposure:{}", request.exposure.id))
            }
            "upsert" | "preflight_upsert" => {
                let item: ExternalExposure = serde_json::from_value(input.clone())?;
                validate(&item)?;
                Ok(format!("external-exposure:{}", item.id))
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) {
                    bail!("external exposure identifier is invalid")
                }
                Ok(format!("external-exposure:{id}"))
            }
            _ => bail!("unknown external exposure operation"),
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let coordinator = self.store()?.operation_coordinator();
        coordinator
            .run_exclusive(async move {
                if load_compose_recovery(&self.store()?)?.is_some()
                    && operation != "list"
                    && operation != "plan"
                    && operation != "list_compose_recoveries"
                {
                    bail!("an interrupted Compose provider change must be inspected and recovered before other mutations")
                }
                if operation == "recover_compose_state" {
                    bail!("Compose recovery requires the central invocation context")
                }
                if operation == "replace_compose_state" {
                    bail!("Compose proxy reconciliation requires the central invocation context")
                }
        let _operation_guard = match operation {
            "upsert"
            | "remove"
            | "apply_nat"
            | "enable_pcp_auto_renew"
            | "disable_pcp_auto_renew"
            | "renew_pcp"
            | "configure_firewall"
            | "apply_firewall"
            | "rollback_firewall" => Some(self.operation_gate.lock().await),
            _ => None,
        };
        match operation {
            "list" if input == serde_json::json!({}) => Ok(serde_json::to_value(self.list()?)?),
            "firewall_status" if input == serde_json::json!({}) => Ok(serde_json::json!({
                "provider": self.firewall.id(),
                "configurable": self.firewall.can_configure(),
                "environment_override": self.firewall.environment_override(),
                "selection_only": true
            })),
            "list_compose_recoveries" if input == serde_json::json!({}) => Ok(
                serde_json::json!({
                    "pending": load_compose_recovery(&self.store()?)?,
                }),
            ),
            "plan" if input == serde_json::json!({}) => Ok(serde_json::to_value(self.plan()?)?),
            "apply_nat" if input == serde_json::json!({}) => {
                if self.has_auto_renew_consents()? {
                    bail!("revoke PCP auto-renew consent before reconciling all router mappings")
                }
                let plan = self.plan()?;
                self.nat.prepare(&plan.port_forwards)?;
                self.nat.apply(plan.port_forwards).await?;
                Ok(serde_json::json!({"applied":true,"provider":self.nat.id()}))
            }
            "apply_firewall" if input == serde_json::json!({}) => {
                let plan = self.plan()?;
                self.invalidate_firewall_reconciliation()?;
                self.firewall.preflight(&plan.firewall_bindings).await?;
                self.firewall.apply(plan.firewall_bindings).await?;
                if self.plan()?.firewall_bindings.is_empty() {
                    self.mark_firewall_reconciled_empty()?;
                }
                Ok(serde_json::json!({"applied":true,"provider":self.firewall.id()}))
            }
            "rollback_firewall" if input == serde_json::json!({}) => {
                self.invalidate_firewall_reconciliation()?;
                self.firewall.preflight(&[]).await?;
                self.firewall.apply(Vec::new()).await?;
                self.mark_firewall_reconciled_empty()?;
                Ok(serde_json::json!({"rolled_back":true,"provider":self.firewall.id()}))
            }
            "configure_firewall" => {
                bail!("firewall provider selection requires the central administrator invocation context")
            }
            "preflight_upsert" => {
                let item: ExternalExposure = serde_json::from_value(input)?;
                validate(&item)?;
                Ok(serde_json::to_value(item)?)
            }
            "upsert" => {
                let item: ExternalExposure = serde_json::from_value(input)?;
                validate(&item)?;
                if self.auto_renew_consent(&item.id)?.is_some() {
                    bail!("revoke PCP auto-renew consent before changing this exposure")
                }
                if self
                    .store()?
                    .get(DNS_SNAPSHOT_NAMESPACE, &item.id)?
                    .is_some()
                {
                    bail!("disable this exposure before changing its configuration")
                }
                self.store()?
                    .put(NAMESPACE, &item.id, &serde_json::to_string(&item)?)?;
                Ok(serde_json::to_value(item)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) {
                    bail!("external exposure identifier is invalid")
                };
                if self.auto_renew_consent(id)?.is_some() {
                    bail!("revoke PCP auto-renew consent before removing this exposure")
                }
                if self.store()?.get(DNS_SNAPSHOT_NAMESPACE, id)?.is_some() {
                    bail!("disable this exposure before removing its configuration")
                }
                self.store()?.delete(NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            _ => bail!("unknown external exposure operation"),
        }
            })
            .await
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let coordinator = self.store()?.operation_coordinator();
        coordinator
            .run_exclusive(async move {
                if load_compose_recovery(&self.store()?)?.is_some()
                    && !matches!(
                        operation,
                        "list"
                            | "plan"
                            | "firewall_status"
                            | "preflight_apply"
                            | "preflight_upsert"
                            | "list_compose_recoveries"
                            | "recover_compose_state"
                    )
                {
                    bail!("an interrupted Compose provider change must be inspected and recovered before other mutations")
                }
                if operation == "list_compose_recoveries" {
                    if input != serde_json::json!({}) {
                        bail!("Compose recovery listing takes no input")
                    }
                    return Ok(serde_json::json!({
                        "pending": load_compose_recovery(&self.store()?)?,
                    }));
                }
                if operation == "recover_compose_state" {
                    if input != serde_json::json!({}) {
                        bail!("Compose recovery takes no input")
                    }
                    self.invalidate_firewall_reconciliation()?;
                    return self.recover_compose_proxy_state(&context).await;
                }
                if operation == "replace_compose_state" {
                    self.invalidate_firewall_reconciliation()?;
                    return self.replace_compose_proxy_state(input, context).await;
                }
                if operation == "plan" && input == serde_json::json!({}) {
                    let _operation_guard = self.operation_gate.lock().await;
                    return Ok(serde_json::to_value(
                        self.plan_with_context(&context).await?,
                    )?);
                }
                if operation == "enable_pcp_auto_renew" {
                    let _operation_guard = self.operation_gate.lock().await;
                    return self.enable_pcp_auto_renew(input, &context).await;
                }
                if operation == "disable_pcp_auto_renew" {
                    let _operation_guard = self.operation_gate.lock().await;
                    return self.disable_pcp_auto_renew(input, &context).await;
                }
                if operation == "renew_pcp" {
                    let _operation_guard = self.operation_gate.lock().await;
                    return self.renew_pcp(input, &context).await;
                }
                if operation == "configure_firewall" {
                    let _operation_guard = self.operation_gate.lock().await;
                    if !context.subject.roles.contains("administrator") {
                        bail!("firewall provider settings require an administrator")
                    }
                    if !context
                        .revalidate("plugin:network.external-exposure", "network.firewall.manage")
                        .await?
                    {
                        bail!("not authorized to configure the host firewall provider")
                    }
                    if !self.firewall.can_configure() {
                        bail!("the daemon environment overrides host firewall provider settings")
                    }
                    let provider = input
                        .get("provider")
                        .and_then(serde_json::Value::as_str)
                        .context("firewall provider is required")?;
                    if input.as_object().is_none_or(|object| object.len() != 1) {
                        bail!("firewall provider selection contains unsupported fields")
                    }
                    let selection = FirewallProviderSelection::parse(provider)?;
                    let previous_provider = self.firewall.id();
                    if previous_provider != selection.id()
                        && matches!(previous_provider, "linux.iptables" | "linux.nftables")
                    {
                        let reconciled = self
                            .store()?
                            .get(
                                FIREWALL_RECONCILIATION_NAMESPACE,
                                FIREWALL_RECONCILIATION_KEY,
                            )?;
                        if reconciled.as_deref() != Some(previous_provider) {
                            bail!("reconcile the current firewall provider to an empty rule set with Roll back managed firewall rules before switching providers")
                        }
                    }
                    if !self.plan()?.firewall_bindings.is_empty() {
                        bail!("disable all external HTTPS publications before switching the firewall backend")
                    }
                    let store = self.store()?;
                    store.put(
                        FIREWALL_PROVIDER_NAMESPACE,
                        FIREWALL_PROVIDER_KEY,
                        selection.config_value(),
                    )?;
                    self.firewall.configure(selection)?;
                    if previous_provider != selection.id() {
                        self.invalidate_firewall_reconciliation()?;
                    }
                    return Ok(serde_json::json!({
                        "provider": selection.id(),
                        "configured": true,
                        "rules_applied": false
                    }));
                }
                if operation == "preflight_apply" {
                    let (exposure, publication) = self.preflight_target(&input)?;
                    let id = exposure.id.as_str();
                    let desired_forwards = self.nat_forwards_with_publication(
                        Some((&exposure, true)),
                        Some(&publication),
                    )?;
                    let firewall_bindings =
                        self.firewall_bindings_with_override(&exposure, true)?;
                    self.firewall.preflight(&firewall_bindings).await?;
                    self.integration
                        .preflight(
                            &exposure,
                            &publication,
                            desired_forwards,
                            firewall_bindings,
                            context,
                        )
                        .await?;
                    return Ok(serde_json::json!({"ready":true,"id":id}));
                }
                if operation != "apply" && operation != "disable" {
                    return self.invoke(operation, input).await;
                }
                let _operation_guard = self.operation_gate.lock().await;
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) || input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("external exposure identifier is invalid")
                }
                let exposure = self
                    .list()?
                    .into_iter()
                    .find(|item| item.id == id)
                    .ok_or_else(|| anyhow!("external exposure does not exist"))?;
                if self.auto_renew_consent(id)?.is_some() {
                    bail!("revoke PCP auto-renew consent before changing this publication")
                }
                let previous_forwards = self.nat_forwards(None)?;
                let previous_firewall = self.plan()?.firewall_bindings;
                if operation == "apply" {
                    let desired_forwards = self.nat_forwards(Some((&exposure, true)))?;
                    let desired_firewall = self.firewall_bindings_with_override(&exposure, true)?;
                    self.invalidate_firewall_reconciliation()?;
                    self.integration
                        .apply(
                            &exposure,
                            previous_forwards,
                            desired_forwards,
                            previous_firewall,
                            desired_firewall,
                            context,
                        )
                        .await?;
                    Ok(serde_json::json!({"applied":true,"id":id}))
                } else {
                    let desired_forwards = self.nat_forwards(Some((&exposure, false)))?;
                    let desired_firewall =
                        self.firewall_bindings_with_override(&exposure, false)?;
                    self.invalidate_firewall_reconciliation()?;
                    self.integration
                        .disable(
                            &exposure,
                            previous_forwards,
                            desired_forwards,
                            previous_firewall,
                            desired_firewall,
                            context,
                        )
                        .await?;
                    Ok(serde_json::json!({"disabled":true,"id":id}))
                }
            })
            .await
    }

    fn allows_scheduled_operation(&self, operation: &str) -> bool {
        operation == "renew_pcp"
    }
}

fn unix_time_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_auth::Subject;
    use homekhelper_core::Core;
    use homekhelper_events::EventBus;
    use homekhelper_module_reverse_proxy::ReverseProxyPlugin;
    use homekhelper_plugin_api::InvocationAuthorizer;
    use std::{
        sync::Mutex,
        time::{SystemTime, UNIX_EPOCH},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct BlockingIntegration {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl ExternalExposureIntegration for BlockingIntegration {
        async fn apply(
            &self,
            _: &ExternalExposure,
            _: Vec<PortForward>,
            _: Vec<PortForward>,
            _: Vec<ExternalFirewallBinding>,
            _: Vec<ExternalFirewallBinding>,
            _: InvocationContext,
        ) -> Result<()> {
            self.entered.notify_one();
            self.release.notified().await;
            Ok(())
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
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecoveryIntegration(Mutex<Vec<String>>);

    #[async_trait]
    impl ExternalExposureIntegration for RecoveryIntegration {
        async fn apply(
            &self,
            exposure: &ExternalExposure,
            _: Vec<PortForward>,
            _: Vec<PortForward>,
            _: Vec<ExternalFirewallBinding>,
            _: Vec<ExternalFirewallBinding>,
            _: InvocationContext,
        ) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("apply:{}", exposure.id));
            Ok(())
        }

        async fn disable(
            &self,
            exposure: &ExternalExposure,
            _: Vec<PortForward>,
            _: Vec<PortForward>,
            _: Vec<ExternalFirewallBinding>,
            _: Vec<ExternalFirewallBinding>,
            _: InvocationContext,
        ) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("disable:{}", exposure.id));
            Ok(())
        }

        async fn apply_proxy_provider(
            &self,
            provider_id: &str,
            _: InvocationContext,
        ) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("apply-proxy:{provider_id}"));
            Ok(())
        }

        async fn preflight_proxy_provider(
            &self,
            provider_id: &str,
            _: InvocationContext,
        ) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("preflight-proxy:{provider_id}"));
            Ok(())
        }
    }

    #[cfg(unix)]
    async fn firewall_socket_fixture(
        response: PrivilegedResponse,
        expected: Vec<ExternalFirewallBinding>,
    ) -> (PathBuf, tokio::task::JoinHandle<()>) {
        let socket = std::env::temp_dir().join(format!(
            "homekhelper-exposure-firewall-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        firewall_socket_fixture_at(socket, response, expected).await
    }

    #[cfg(unix)]
    async fn firewall_socket_fixture_at(
        socket: PathBuf,
        response: PrivilegedResponse,
        expected: Vec<ExternalFirewallBinding>,
    ) -> (PathBuf, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            match serde_json::from_slice::<PrivilegedRequest>(&request).unwrap() {
                PrivilegedRequest::ApplyExternalFirewall { bindings } => {
                    assert_eq!(bindings, expected)
                }
                other => panic!("unexpected privileged request: {other:?}"),
            }
            stream
                .write_all(&serde_json::to_vec(&response).unwrap())
                .await
                .unwrap();
        });
        (socket, task)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn firewall_provider_preflight_uses_a_read_only_typed_helper_request() {
        let binding = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let socket = std::env::temp_dir().join(format!(
            "homekhelper-exposure-firewall-preflight-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let expected = binding.clone();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<PrivilegedRequest>(&request).unwrap(),
                PrivilegedRequest::CheckExternalFirewall {
                    bindings: vec![expected]
                }
            );
            stream
                .write_all(&serde_json::to_vec(&PrivilegedResponse::Applied).unwrap())
                .await
                .unwrap();
        });

        UnixSocketFirewallProvider::new(&socket)
            .preflight(&[binding])
            .await
            .unwrap();
        fixture.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nftables_provider_uses_typed_preflight_and_apply_requests() {
        let binding = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let socket = std::env::temp_dir().join(format!(
            "homekhelper-exposure-nftables-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let expected = binding.clone();
        let fixture = tokio::spawn(async move {
            for expected_request in [
                PrivilegedRequest::CheckExternalNftables {
                    bindings: vec![expected.clone()],
                },
                PrivilegedRequest::ApplyExternalNftables {
                    bindings: vec![expected],
                },
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                assert_eq!(
                    serde_json::from_slice::<PrivilegedRequest>(&request).unwrap(),
                    expected_request
                );
                stream
                    .write_all(&serde_json::to_vec(&PrivilegedResponse::Applied).unwrap())
                    .await
                    .unwrap();
            }
        });
        let provider = UnixSocketFirewallProvider::new_nftables(&socket);
        assert_eq!(provider.id(), "linux.nftables");
        provider
            .preflight(std::slice::from_ref(&binding))
            .await
            .unwrap();
        provider.apply(vec![binding]).await.unwrap();
        fixture.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn empty_firewall_apply_reconciles_managed_rules_and_disabled_provider_refuses_rollback()
    {
        let (socket, fixture) = firewall_socket_fixture(PrivilegedResponse::Applied, vec![]).await;
        UnixSocketFirewallProvider::new(&socket)
            .apply(Vec::new())
            .await
            .unwrap();
        fixture.await.unwrap();
        std::fs::remove_file(&socket).unwrap();

        let disabled = UnixSocketFirewallProvider::new_configurable(
            &socket,
            Some(FirewallProviderSelection::Disabled),
            false,
        );
        let error = disabled.apply(Vec::new()).await.unwrap_err();
        assert!(error.to_string().contains("cannot reconcile or remove"));
        assert!(
            !socket.exists(),
            "disabled provider must not report a successful rollback without a helper request"
        );
    }

    #[tokio::test]
    async fn switching_firewall_provider_requires_successful_empty_reconciliation() {
        struct AllowFirewallManage;
        #[async_trait]
        impl InvocationAuthorizer for AllowFirewallManage {
            async fn can(&self, resource: &str, action: &str) -> Result<bool> {
                Ok(resource == "plugin:network.external-exposure"
                    && action == "network.firewall.manage")
            }
        }

        let state = StateStore::open(":memory:").unwrap();
        let socket = std::env::temp_dir().join(format!(
            "homekhelper-firewall-switch-empty-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let firewall = Arc::new(UnixSocketFirewallProvider::new_configurable(
            &socket,
            Some(FirewallProviderSelection::Iptables),
            false,
        ));
        let plugin =
            ExternalExposurePlugin::with_firewall(Arc::new(ReadOnlyNatProvider), firewall.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let admin =
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage));

        let unconfirmed = plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"nftables"}),
                admin.clone(),
            )
            .await
            .unwrap_err();
        assert!(
            unconfirmed
                .to_string()
                .contains("reconcile the current firewall provider")
        );
        assert_eq!(firewall.id(), "linux.iptables");

        let (failed_socket, failed_fixture) = firewall_socket_fixture_at(
            socket.clone(),
            PrivilegedResponse::Rejected {
                message: "fixture left the managed set unchanged".into(),
            },
            vec![],
        )
        .await;
        assert_eq!(failed_socket, socket);
        assert!(
            plugin
                .invoke("rollback_firewall", serde_json::json!({}))
                .await
                .is_err()
        );
        failed_fixture.await.unwrap();
        std::fs::remove_file(&socket).unwrap();
        assert!(
            plugin
                .invoke_with_context(
                    "configure_firewall",
                    serde_json::json!({"provider":"nftables"}),
                    admin.clone(),
                )
                .await
                .is_err()
        );

        let (successful_socket, successful_fixture) =
            firewall_socket_fixture_at(socket.clone(), PrivilegedResponse::Applied, vec![]).await;
        assert_eq!(successful_socket, socket);
        plugin
            .invoke("rollback_firewall", serde_json::json!({}))
            .await
            .unwrap();
        successful_fixture.await.unwrap();
        std::fs::remove_file(&socket).unwrap();

        let switched = plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"nftables"}),
                admin,
            )
            .await
            .unwrap();
        assert_eq!(switched["provider"], "linux.nftables");
        assert_eq!(firewall.id(), "linux.nftables");
        assert_eq!(
            state
                .get(
                    FIREWALL_RECONCILIATION_NAMESPACE,
                    FIREWALL_RECONCILIATION_KEY,
                )
                .unwrap(),
            None
        );
    }

    #[derive(Default)]
    struct RecordingNat(Mutex<Vec<PortForward>>);
    #[async_trait]
    impl NatProvider for RecordingNat {
        async fn apply(&self, forwards: Vec<PortForward>) -> Result<()> {
            *self.0.lock().unwrap() = forwards;
            Ok(())
        }
        fn id(&self) -> &'static str {
            "test.mock-router"
        }
    }

    #[derive(Default)]
    struct LoopbackPcpNat {
        lease_expiry: Mutex<u64>,
        renewals: Mutex<Vec<PortForward>>,
    }

    #[async_trait]
    impl NatProvider for LoopbackPcpNat {
        async fn apply(&self, _: Vec<PortForward>) -> Result<()> {
            Ok(())
        }

        async fn renew_one(&self, forward: PortForward) -> Result<NatLeaseStatus> {
            self.renewals.lock().unwrap().push(forward.clone());
            let expiry = unix_time_seconds().saturating_add(MAX_PCP_LEASE_SECONDS);
            *self.lease_expiry.lock().unwrap() = expiry;
            Ok(NatLeaseStatus {
                exposure_id: forward.exposure_id,
                expires_at_unix: Some(expiry),
                state: NatLeaseState::Active,
            })
        }

        fn lease_status(&self) -> Result<Vec<NatLeaseStatus>> {
            Ok(vec![NatLeaseStatus {
                exposure_id: "photos".into(),
                expires_at_unix: Some(*self.lease_expiry.lock().unwrap()),
                state: NatLeaseState::Active,
            }])
        }

        fn id(&self) -> &'static str {
            "router.pcp"
        }

        fn renewal_scope(&self) -> String {
            "router.pcp|loopback-fixture".into()
        }
    }

    #[derive(Default)]
    struct LoopbackScheduler {
        jobs: Mutex<Vec<PluginOperationScheduleRequest>>,
        statuses: Mutex<std::collections::BTreeMap<String, ScheduledPluginOperationStatus>>,
    }

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for LoopbackScheduler {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(true)
        }

        async fn schedule_plugin_operation(
            &self,
            request: PluginOperationScheduleRequest,
        ) -> Result<String> {
            let mut jobs = self.jobs.lock().unwrap();
            let job_id = format!("loopback-job-{}", jobs.len() + 1);
            jobs.push(request);
            self.statuses
                .lock()
                .unwrap()
                .insert(job_id.clone(), ScheduledPluginOperationStatus::Pending);
            Ok(job_id)
        }

        async fn cancel_scheduled_plugin_operation(&self, job_id: &str) -> Result<()> {
            self.statuses.lock().unwrap().remove(job_id);
            Ok(())
        }

        async fn scheduled_plugin_operation_status(
            &self,
            job_id: &str,
        ) -> Result<Option<ScheduledPluginOperationStatus>> {
            Ok(self.statuses.lock().unwrap().get(job_id).cloned())
        }
    }

    #[derive(Default)]
    struct RecordingFirewall(Mutex<Vec<ExternalFirewallBinding>>);
    #[async_trait]
    impl FirewallProvider for RecordingFirewall {
        async fn apply(&self, bindings: Vec<ExternalFirewallBinding>) -> Result<()> {
            *self.0.lock().unwrap() = bindings;
            Ok(())
        }
        fn id(&self) -> &'static str {
            "test.mock-firewall"
        }
    }

    #[tokio::test]
    async fn firewall_provider_selection_persists_without_applying_host_rules() {
        struct AllowFirewallManage;
        #[async_trait]
        impl InvocationAuthorizer for AllowFirewallManage {
            async fn can(&self, resource: &str, action: &str) -> Result<bool> {
                Ok(resource == "plugin:network.external-exposure"
                    && action == "network.firewall.manage")
            }
        }

        let state = StateStore::open(":memory:").unwrap();
        let socket = std::env::temp_dir().join(format!(
            "homekhelper-firewall-selection-no-helper-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(!socket.exists());
        let firewall = Arc::new(UnixSocketFirewallProvider::new_configurable(
            &socket, None, false,
        ));
        let plugin =
            ExternalExposurePlugin::with_firewall(Arc::new(ReadOnlyNatProvider), firewall.clone());
        plugin
            .init(homekhelper_plugin_api::PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let admin =
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage));
        let configured = plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"nftables"}),
                admin,
            )
            .await
            .unwrap();
        assert_eq!(configured["provider"], "linux.nftables");
        assert_eq!(configured["rules_applied"], false);
        assert_eq!(firewall.id(), "linux.nftables");
        assert_eq!(
            state
                .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)
                .unwrap()
                .as_deref(),
            Some("nftables")
        );
        assert!(
            !socket.exists(),
            "selection must not contact the privileged helper"
        );

        let mut administrator = Subject::bootstrap_admin();
        administrator.roles.clear();
        let denied = plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"disabled"}),
                InvocationContext::new(administrator, Arc::new(AllowFirewallManage)),
            )
            .await;
        assert!(
            denied.is_err(),
            "non-admin must not configure firewall provider"
        );
        assert_eq!(firewall.id(), "linux.nftables");

        struct DenyFirewallManage;
        #[async_trait]
        impl InvocationAuthorizer for DenyFirewallManage {
            async fn can(&self, _: &str, _: &str) -> Result<bool> {
                Ok(false)
            }
        }
        let acl_denied = plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"iptables"}),
                InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyFirewallManage)),
            )
            .await;
        assert!(acl_denied.is_err(), "central ACL denial must be enforced");
        assert_eq!(firewall.id(), "linux.nftables");

        let environment_locked = Arc::new(UnixSocketFirewallProvider::new_configurable(
            &socket,
            Some(FirewallProviderSelection::Iptables),
            true,
        ));
        let locked_plugin = ExternalExposurePlugin::with_firewall(
            Arc::new(ReadOnlyNatProvider),
            environment_locked.clone(),
        );
        locked_plugin
            .init(homekhelper_plugin_api::PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        assert_eq!(
            state
                .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)
                .unwrap()
                .as_deref(),
            Some("iptables"),
            "record an environment-selected backend so removing the override cannot forget which rule set may be active"
        );
        let override_denied = locked_plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"nftables"}),
                InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage)),
            )
            .await;
        assert!(
            override_denied.is_err(),
            "environment override must lock settings"
        );
        assert_eq!(environment_locked.id(), "linux.iptables");

        let mut publication = compose_publication(2283);
        publication.mode = ExposureMode::ExternalTls;
        state
            .put(
                PROXY_NAMESPACE,
                &publication.id,
                &serde_json::to_string(&publication).unwrap(),
            )
            .unwrap();
        state
            .put(
                NAMESPACE,
                "photos",
                &serde_json::to_string(&exposure()).unwrap(),
            )
            .unwrap();
        let blocked_switch = plugin
            .invoke_with_context(
                "configure_firewall",
                serde_json::json!({"provider":"iptables"}),
                InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFirewallManage)),
            )
            .await;
        assert!(
            blocked_switch.is_err(),
            "switching backend while external bindings exist could strand helper-managed rules"
        );
        assert_eq!(firewall.id(), "linux.nftables");
        assert_eq!(
            state
                .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)
                .unwrap()
                .as_deref(),
            Some("iptables")
        );
        assert!(!socket.exists());
    }

    fn exposure() -> ExternalExposure {
        ExternalExposure {
            id: "photos".into(),
            publication_id: "photos-public".into(),
            hostname: "photos.example.net".into(),
            public_address: "8.8.8.8".parse().unwrap(),
            proxy_address: "192.168.1.10".parse().unwrap(),
            vpn_bind_address: None,
            external_port: 443,
            proxy_port: 443,
            protocol: TransportProtocol::Tcp,
        }
    }

    fn compose_publication(upstream_port: u16) -> Publication {
        Publication {
            id: "photos-public".into(),
            app_id: "photos".into(),
            provider_id: Some("vpn.reverse-proxy.caddy".into()),
            hostname: "photos.example.net".into(),
            bind_address: "192.168.1.10".into(),
            upstream_port,
            mode: ExposureMode::ExternalTls,
        }
    }

    #[test]
    fn compose_recovery_journal_survives_restart_and_blocks_overlapping_intents() {
        let state = StateStore::open(":memory:").unwrap();
        let mut publication = compose_publication(2283);
        publication.mode = ExposureMode::VpnOnly;
        let request = ComposeProxyStateReplacement {
            app_id: "photos".into(),
            expected_publications: Vec::new(),
            publications: vec![publication],
            expected_exposures: Vec::new(),
            exposures: vec![exposure()],
        };
        let record = ComposeRecoveryRecord {
            version: 1,
            phase: "prepared".into(),
            request,
        };

        write_compose_recovery(&state, &record).unwrap();
        assert_eq!(load_compose_recovery(&state).unwrap(), Some(record.clone()));
        assert!(write_compose_recovery(&state, &record).is_err());
        update_compose_recovery(&state, "applying:photos-public").unwrap();

        let persisted = load_compose_recovery(&state).unwrap().unwrap();
        assert_eq!(persisted.phase, "applying:photos-public");
        assert_eq!(persisted.request, record.request);
        clear_compose_recovery(&state, &record).unwrap();
        assert!(load_compose_recovery(&state).unwrap().is_none());
    }

    #[tokio::test]
    async fn interrupted_compose_apply_recovers_after_plugin_restart_with_acl_rechecks() {
        use homekhelper_auth::Subject;

        struct AllowAll;
        #[async_trait]
        impl InvocationAuthorizer for AllowAll {
            async fn can(&self, _: &str, _: &str) -> Result<bool> {
                Ok(true)
            }
        }

        struct DenyExposure;
        #[async_trait]
        impl InvocationAuthorizer for DenyExposure {
            async fn can(&self, resource: &str, action: &str) -> Result<bool> {
                Ok(
                    !(resource == "external-exposure:photos"
                        && action == "network.exposure.manage"),
                )
            }
        }

        let state = StateStore::open(":memory:").unwrap();
        let mut desired_publication = compose_publication(2283);
        desired_publication.mode = ExposureMode::VpnOnly;
        let request = ComposeProxyStateReplacement {
            app_id: "photos".into(),
            expected_publications: Vec::new(),
            publications: vec![desired_publication],
            expected_exposures: Vec::new(),
            exposures: vec![exposure()],
        };
        let recovery = ComposeRecoveryRecord {
            version: 1,
            phase: "applying:photos-public".into(),
            request: request.clone(),
        };

        // Simulate a daemon stopping after the journal and SQLite intent were saved, while a
        // provider's response was still ambiguous.
        write_compose_recovery(&state, &recovery).unwrap();
        replace_compose_proxy_state_transaction(
            &state,
            &request.app_id,
            &request.expected_publications,
            &request.publications,
            &request.expected_exposures,
            &request.exposures,
        )
        .unwrap();
        update_compose_recovery(&state, &recovery.phase).unwrap();

        let calls = Arc::new(RecoveryIntegration::default());
        let first_instance = ExternalExposurePlugin::new(Arc::new(ReadOnlyNatProvider))
            .with_integration(calls.clone());
        first_instance
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        drop(first_instance);

        // A fresh plugin instance sees the durable pending record. Its mutations fail closed,
        // the status remains inspectable, and denied recovery cannot reach any provider.
        let restarted = ExternalExposurePlugin::new(Arc::new(ReadOnlyNatProvider))
            .with_integration(calls.clone());
        restarted
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        assert!(
            restarted
                .invoke("upsert", serde_json::to_value(exposure()).unwrap())
                .await
                .unwrap_err()
                .to_string()
                .contains("must be inspected and recovered")
        );

        let denied = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyExposure));
        assert!(
            restarted
                .invoke_with_context("recover_compose_state", serde_json::json!({}), denied,)
                .await
                .unwrap_err()
                .to_string()
                .contains("not authorized")
        );
        assert!(calls.0.lock().unwrap().is_empty());
        assert!(load_compose_recovery(&state).unwrap().is_some());

        let allowed = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll));
        let recovery_status = restarted
            .invoke_with_context(
                "list_compose_recoveries",
                serde_json::json!({}),
                allowed.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            recovery_status["pending"]["phase"],
            "applying:photos-public"
        );

        let result = restarted
            .invoke_with_context("recover_compose_state", serde_json::json!({}), allowed)
            .await
            .unwrap();
        assert_eq!(result["recovered"], true);
        assert_eq!(result["state_restored"], true);
        assert!(load_compose_recovery(&state).unwrap().is_none());
        assert!(load_publications(&state).unwrap().is_empty());
        assert!(restarted.list().unwrap().is_empty());
        assert_eq!(
            *calls.0.lock().unwrap(),
            vec![
                "disable:photos".to_owned(),
                "apply-proxy:vpn.reverse-proxy.caddy".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn compose_vpn_only_route_uses_journaled_proxy_coordinator() {
        use homekhelper_auth::Subject;

        struct AllowAll;
        #[async_trait]
        impl InvocationAuthorizer for AllowAll {
            async fn can(&self, _: &str, _: &str) -> Result<bool> {
                Ok(true)
            }
        }

        let state = StateStore::open(":memory:").unwrap();
        let calls = Arc::new(RecoveryIntegration::default());
        let plugin = ExternalExposurePlugin::new(Arc::new(ReadOnlyNatProvider))
            .with_integration(calls.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll));
        let mut publication = compose_publication(2283);
        publication.mode = ExposureMode::VpnOnly;
        let result = plugin
            .invoke_with_context(
                "replace_compose_state",
                serde_json::json!({
                    "app_id":"photos",
                    "expected_publications":[],
                    "publications":[publication],
                    "expected_exposures":[],
                    "exposures":[]
                }),
                context,
            )
            .await
            .unwrap();

        assert_eq!(result["providers_applied"], true);
        assert_eq!(result["exposures"], serde_json::json!([]));
        assert_eq!(plugin.list().unwrap().len(), 0);
        assert_eq!(load_publications(&state).unwrap().len(), 1);
        assert!(load_compose_recovery(&state).unwrap().is_none());
        assert_eq!(
            *calls.0.lock().unwrap(),
            vec![
                "preflight-proxy:vpn.reverse-proxy.caddy".to_owned(),
                "apply-proxy:vpn.reverse-proxy.caddy".to_owned(),
            ]
        );
    }

    #[tokio::test]
    async fn compose_external_replacement_disables_old_preflights_new_and_rolls_back_on_failure() {
        use homekhelper_auth::Subject;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct AllowAll;
        #[async_trait]
        impl InvocationAuthorizer for AllowAll {
            async fn can(&self, _: &str, _: &str) -> Result<bool> {
                Ok(true)
            }
        }

        #[derive(Default)]
        struct ReplacementIntegration {
            calls: Mutex<Vec<String>>,
            fail_first_apply: AtomicBool,
        }
        #[async_trait]
        impl ExternalExposureIntegration for ReplacementIntegration {
            async fn preflight(
                &self,
                exposure: &ExternalExposure,
                _: &Publication,
                _: Vec<PortForward>,
                _: Vec<ExternalFirewallBinding>,
                _: InvocationContext,
            ) -> Result<()> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("preflight-apply:{}", exposure.id));
                Ok(())
            }
            async fn preflight_disable(
                &self,
                exposure: &ExternalExposure,
                _: Vec<PortForward>,
                _: Vec<ExternalFirewallBinding>,
                _: InvocationContext,
            ) -> Result<()> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("preflight-disable:{}", exposure.id));
                Ok(())
            }
            async fn apply(
                &self,
                exposure: &ExternalExposure,
                _: Vec<PortForward>,
                _: Vec<PortForward>,
                _: Vec<ExternalFirewallBinding>,
                _: Vec<ExternalFirewallBinding>,
                _: InvocationContext,
            ) -> Result<()> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("apply:{}", exposure.id));
                if self.fail_first_apply.swap(false, Ordering::SeqCst) {
                    bail!("injected new exposure provider failure")
                }
                Ok(())
            }
            async fn disable(
                &self,
                exposure: &ExternalExposure,
                _: Vec<PortForward>,
                _: Vec<PortForward>,
                _: Vec<ExternalFirewallBinding>,
                _: Vec<ExternalFirewallBinding>,
                _: InvocationContext,
            ) -> Result<()> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("disable:{}", exposure.id));
                Ok(())
            }
            async fn apply_proxy_provider(
                &self,
                provider: &str,
                _: InvocationContext,
            ) -> Result<()> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("apply-proxy:{provider}"));
                Ok(())
            }
            async fn preflight_proxy_provider(
                &self,
                provider: &str,
                _: InvocationContext,
            ) -> Result<()> {
                self.calls
                    .lock()
                    .unwrap()
                    .push(format!("preflight-proxy:{provider}"));
                Ok(())
            }
        }

        let state = StateStore::open(":memory:").unwrap();
        let old_publication = compose_publication(2283);
        let old_exposure = exposure();
        state
            .put(
                PROXY_NAMESPACE,
                &old_publication.id,
                &serde_json::to_string(&old_publication).unwrap(),
            )
            .unwrap();
        state
            .put(
                NAMESPACE,
                &old_exposure.id,
                &serde_json::to_string(&old_exposure).unwrap(),
            )
            .unwrap();
        let integration = Arc::new(ReplacementIntegration::default());
        integration.fail_first_apply.store(true, Ordering::SeqCst);
        let plugin = ExternalExposurePlugin::with_firewall(
            Arc::new(LoopbackPcpNat::default()),
            Arc::new(RecordingFirewall::default()),
        )
        .with_integration(integration.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();

        let mut desired_publication = compose_publication(9000);
        desired_publication.hostname = "photos-new.example.net".into();
        desired_publication.mode = ExposureMode::VpnOnly;
        let mut desired_exposure = old_exposure.clone();
        desired_exposure.hostname = desired_publication.hostname.clone();
        desired_exposure.public_address = "8.8.4.4".parse().unwrap();
        let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll));
        let result = plugin
            .invoke_with_context(
                "replace_compose_state",
                serde_json::json!({
                    "app_id":"photos",
                    "expected_publications":[old_publication.clone()],
                    "publications":[desired_publication.clone()],
                    "expected_exposures":[old_exposure.clone()],
                    "exposures":[desired_exposure.clone()]
                }),
                context,
            )
            .await
            .unwrap_err();

        assert!(
            format!("{result:#}").contains("injected new exposure provider failure"),
            "unexpected Compose replacement error: {result:#}"
        );
        let restored_publication: Publication = serde_json::from_str(
            &state
                .get(PROXY_NAMESPACE, &old_publication.id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let restored_exposure: ExternalExposure =
            serde_json::from_str(&state.get(NAMESPACE, &old_exposure.id).unwrap().unwrap())
                .unwrap();
        assert_eq!(restored_publication, old_publication);
        assert_eq!(restored_exposure, old_exposure);
        assert!(load_compose_recovery(&state).unwrap().is_none());
        assert_eq!(
            *integration.calls.lock().unwrap(),
            vec![
                "preflight-proxy:vpn.reverse-proxy.caddy",
                "preflight-disable:photos",
                "preflight-apply:photos",
                "disable:photos",
                "apply:photos",
                "apply:photos",
                "apply-proxy:vpn.reverse-proxy.caddy",
            ]
        );

        integration.calls.lock().unwrap().clear();
        let result = plugin
            .invoke_with_context(
                "replace_compose_state",
                serde_json::json!({
                    "app_id":"photos",
                    "expected_publications":[old_publication],
                    "publications":[desired_publication.clone()],
                    "expected_exposures":[old_exposure],
                    "exposures":[desired_exposure.clone()]
                }),
                InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowAll)),
            )
            .await
            .unwrap();
        assert_eq!(result["replaced"], true);
        assert_eq!(result["providers_applied"], true);
        let final_publication: Publication = serde_json::from_str(
            &state
                .get(PROXY_NAMESPACE, &desired_publication.id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let final_exposure: ExternalExposure =
            serde_json::from_str(&state.get(NAMESPACE, &desired_exposure.id).unwrap().unwrap())
                .unwrap();
        assert_eq!(final_publication, desired_publication);
        assert_eq!(final_exposure, desired_exposure);
        assert!(load_compose_recovery(&state).unwrap().is_none());
        assert_eq!(
            *integration.calls.lock().unwrap(),
            vec![
                "preflight-proxy:vpn.reverse-proxy.caddy",
                "preflight-disable:photos",
                "preflight-apply:photos",
                "disable:photos",
                "apply:photos",
                "apply-proxy:vpn.reverse-proxy.caddy",
            ]
        );
    }

    #[tokio::test]
    async fn compose_route_and_exposure_replacement_is_cas_and_transactional() {
        use homekhelper_auth::Subject;

        struct DenyExposure;
        #[async_trait]
        impl InvocationAuthorizer for DenyExposure {
            async fn can(&self, resource: &str, action: &str) -> Result<bool> {
                Ok(
                    !(resource == "external-exposure:photos"
                        && action == "network.exposure.manage"),
                )
            }
        }

        let state = StateStore::open(":memory:").unwrap();
        let old_publication = compose_publication(2283);
        let old_exposure = exposure();
        state
            .put(
                PROXY_NAMESPACE,
                &old_publication.id,
                &serde_json::to_string(&old_publication).unwrap(),
            )
            .unwrap();
        state
            .put(
                NAMESPACE,
                &old_exposure.id,
                &serde_json::to_string(&old_exposure).unwrap(),
            )
            .unwrap();
        let plugin = ExternalExposurePlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        // A competing route edit after the browser's snapshot must reject the complete batch.
        state
            .put(
                PROXY_NAMESPACE,
                "photos-public",
                &serde_json::to_string(&compose_publication(3000)).unwrap(),
            )
            .unwrap();
        assert!(
            replace_compose_proxy_state_transaction(
                &state,
                "photos",
                std::slice::from_ref(&old_publication),
                &[compose_publication(9000)],
                std::slice::from_ref(&old_exposure),
                &[exposure()],
            )
            .unwrap_err()
            .to_string()
            .contains("route set changed")
        );
        assert_eq!(
            serde_json::from_str::<Publication>(
                &state
                    .get(PROXY_NAMESPACE, "photos-public")
                    .unwrap()
                    .unwrap()
            )
            .unwrap()
            .upstream_port,
            3000
        );

        let denied_request = serde_json::json!({
            "app_id":"photos",
            "expected_publications":[compose_publication(3000)],
            "publications":[compose_publication(4000)],
            "expected_exposures":[exposure()],
            "exposures":[exposure()]
        });
        let denied_context =
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyExposure));
        assert!(
            plugin
                .invoke_with_context("replace_compose_state", denied_request, denied_context)
                .await
                .unwrap_err()
                .to_string()
                .contains("not authorized")
        );
        assert_eq!(
            serde_json::from_str::<Publication>(
                &state
                    .get(PROXY_NAMESPACE, "photos-public")
                    .unwrap()
                    .unwrap()
            )
            .unwrap()
            .upstream_port,
            3000
        );

        // Conditional compensation must not overwrite an edit made after the forward batch.
        replace_compose_proxy_state_transaction(
            &state,
            "photos",
            &[compose_publication(3000)],
            &[compose_publication(9000)],
            &[exposure()],
            &[exposure()],
        )
        .unwrap();
        state
            .put(
                PROXY_NAMESPACE,
                "photos-public",
                &serde_json::to_string(&compose_publication(8000)).unwrap(),
            )
            .unwrap();
        assert!(
            replace_compose_proxy_state_transaction(
                &state,
                "photos",
                &[compose_publication(9000)],
                &[compose_publication(3000)],
                &[exposure()],
                &[exposure()],
            )
            .unwrap_err()
            .to_string()
            .contains("route set changed")
        );
        assert_eq!(
            serde_json::from_str::<Publication>(
                &state
                    .get(PROXY_NAMESPACE, "photos-public")
                    .unwrap()
                    .unwrap()
            )
            .unwrap()
            .upstream_port,
            8000
        );

        // Restore the test's expected baseline before fault-injecting the exposure write below.
        state
            .put(
                PROXY_NAMESPACE,
                "photos-public",
                &serde_json::to_string(&compose_publication(3000)).unwrap(),
            )
            .unwrap();

        // If either namespace fails during commit, SQLite rolls back both route and exposure
        // writes. This fixture aborts the exposure insert after the route rows were replaced.
        state
            .transaction(|transaction| {
                transaction.execute_batch(
                    "CREATE TRIGGER reject_compose_exposure_insert \
                     BEFORE INSERT ON kv \
                     WHEN NEW.namespace = 'network.external-exposures' \
                     BEGIN SELECT RAISE(ABORT, 'fixture exposure insert failure'); END;",
                )?;
                Ok(())
            })
            .unwrap();
        let current_publication = compose_publication(3000);
        assert!(
            replace_compose_proxy_state_transaction(
                &state,
                "photos",
                &[current_publication],
                &[compose_publication(9000)],
                &[exposure()],
                &[exposure()],
            )
            .is_err()
        );
        assert_eq!(
            serde_json::from_str::<Publication>(
                &state
                    .get(PROXY_NAMESPACE, "photos-public")
                    .unwrap()
                    .unwrap()
            )
            .unwrap()
            .upstream_port,
            3000
        );
        assert_eq!(
            serde_json::from_str::<ExternalExposure>(
                &state.get(NAMESPACE, "photos").unwrap().unwrap()
            )
            .unwrap(),
            exposure()
        );
    }

    #[tokio::test]
    async fn configuration_update_waits_for_in_flight_exposure_transaction() {
        use homekhelper_auth::Subject;
        use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext};

        struct Allow;
        #[async_trait]
        impl InvocationAuthorizer for Allow {
            async fn can(&self, _: &str, _: &str) -> Result<bool> {
                Ok(true)
            }
        }

        let state = StateStore::open(":memory:").unwrap();
        let proxy = ReverseProxyPlugin::default();
        proxy
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        proxy
            .invoke(
                "upsert",
                serde_json::json!({
                    "id":"photos-public",
                    "app_id":"photos",
                    "hostname":"photos.example.net",
                    "bind_address":"192.168.1.10",
                    "upstream_port":2283,
                    "mode":"vpn_only"
                }),
            )
            .await
            .unwrap();

        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let plugin = Arc::new(
            ExternalExposurePlugin::with_firewall(
                Arc::new(ReadOnlyNatProvider),
                Arc::new(ReadOnlyFirewallProvider),
            )
            .with_integration(Arc::new(BlockingIntegration {
                entered: entered.clone(),
                release: release.clone(),
            })),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(exposure()).unwrap())
            .await
            .unwrap();

        let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(Allow));
        let applying = {
            let plugin = plugin.clone();
            let context = context.clone();
            tokio::spawn(async move {
                plugin
                    .invoke_with_context("apply", serde_json::json!({"id":"photos"}), context)
                    .await
            })
        };
        entered.notified().await;

        let mut update = {
            let plugin = plugin.clone();
            tokio::spawn(async move {
                plugin
                    .invoke(
                        "upsert",
                        serde_json::json!({
                            "id":"photos",
                            "publication_id":"photos-public",
                            "hostname":"photos.example.net",
                            "public_address":"8.8.4.4",
                            "proxy_address":"192.168.1.10",
                            "external_port":443,
                            "proxy_port":443,
                            "protocol":"tcp"
                        }),
                    )
                    .await
            })
        };

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut update)
                .await
                .is_err(),
            "exposure config changed while its provider transaction was still in flight"
        );
        release.notify_one();
        applying.await.unwrap().unwrap();
        update.await.unwrap().unwrap();
    }

    #[test]
    fn validates_public_https_and_private_proxy_targets() {
        let mut item = exposure();
        assert!(validate(&item).is_ok());
        item.proxy_address = "8.8.8.8".parse().unwrap();
        assert!(validate(&item).is_err());
        item.proxy_address = "192.168.1.10".parse().unwrap();
        item.external_port = 80;
        assert!(validate(&item).is_err());
        item.external_port = 443;
        item.hostname = "https://evil.example".into();
        assert!(validate(&item).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn privileged_firewall_adapter_uses_typed_local_socket_protocol() {
        let binding = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let (socket, fixture) =
            firewall_socket_fixture(PrivilegedResponse::Applied, vec![binding.clone()]).await;
        UnixSocketFirewallProvider::new(&socket)
            .apply(vec![binding])
            .await
            .unwrap();
        fixture.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn privileged_firewall_adapter_propagates_helper_rejection() {
        let binding = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        };
        let (socket, fixture) = firewall_socket_fixture(
            PrivilegedResponse::Rejected {
                message: "fixture refused without applying rules".into(),
            },
            vec![binding.clone()],
        )
        .await;
        let error = UnixSocketFirewallProvider::new(&socket)
            .apply(vec![binding])
            .await
            .unwrap_err()
            .to_string();
        fixture.await.unwrap();
        std::fs::remove_file(socket).unwrap();
        assert!(error.contains("fixture refused without applying rules"));
    }

    #[test]
    fn hostname_labels_follow_dns_length_and_hyphen_rules() {
        let mut item = exposure();
        item.hostname = format!("{}.example.net", "a".repeat(63));
        assert!(validate(&item).is_ok());
        item.hostname = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(item.hostname.len(), 253);
        assert!(validate(&item).is_ok());

        for invalid in [
            "-leading.example.net".to_owned(),
            "trailing-.example.net".to_owned(),
            "valid.-leading.example.net".to_owned(),
            "valid.trailing-.example.net".to_owned(),
            format!("{}.example.net", "a".repeat(64)),
            format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(62)
            ),
        ] {
            item.hostname = invalid;
            assert!(
                validate(&item).is_err(),
                "accepted invalid hostname: {}",
                item.hostname
            );
        }
    }

    #[test]
    fn direct_ipv6_requires_one_exact_global_proxy_destination() {
        let mut item = exposure();
        item.public_address = "2606:4700::20".parse().unwrap();
        item.proxy_address = item.public_address;
        item.vpn_bind_address = Some("fd00::10".parse().unwrap());
        assert!(validate(&item).is_ok());
        item.vpn_bind_address = None;
        assert!(
            validate(&item).is_err(),
            "IPv6 must declare its VPN fallback"
        );
        item.vpn_bind_address = Some("fd00::10".parse().unwrap());
        for fallback in ["::1", "fe80::1", "2001:db8::30", "0.0.0.0"] {
            item.vpn_bind_address = Some(fallback.parse().unwrap());
            assert!(
                validate(&item).is_err(),
                "accepted unsafe VPN fallback {fallback}"
            );
        }
        item.vpn_bind_address = Some("fd00::10".parse().unwrap());

        item.proxy_address = "2606:4700::21".parse().unwrap();
        assert!(
            validate(&item).is_err(),
            "must not permit a different destination"
        );

        item.proxy_address = item.public_address;
        for address in [
            "::",
            "::1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::30",
            "3fff::1",
            "2002::1",
            "5f00::1",
            "::ffff:192.0.2.1",
        ] {
            item.public_address = address.parse().unwrap();
            item.proxy_address = item.public_address;
            assert!(
                validate(&item).is_err(),
                "accepted unusable IPv6 address {address}"
            );
        }

        item.public_address = "2606:4700::20".parse().unwrap();
        item.proxy_address = "192.168.1.10".parse().unwrap();
        item.vpn_bind_address = Some("fd00::10".parse().unwrap());
        assert!(
            validate(&item).is_err(),
            "must not NAT a global IPv6 exposure"
        );
    }

    #[test]
    fn ipv6_publication_transitions_require_external_or_explicit_vpn_bind() {
        let mut item = exposure();
        item.public_address = "2606:4700::20".parse().unwrap();
        item.proxy_address = item.public_address;
        item.vpn_bind_address = Some("fd00::10".parse().unwrap());
        let publication = Publication {
            id: item.publication_id.clone(),
            app_id: "photos".into(),
            provider_id: Some("vpn.reverse-proxy.caddy".into()),
            hostname: item.hostname.clone(),
            bind_address: "fd00::10".into(),
            upstream_port: 8080,
            mode: ExposureMode::VpnOnly,
        };
        assert!(publication_binding_matches(&item, &publication).unwrap());

        let external = external_publication(&item, &publication);
        assert_eq!(external.mode, ExposureMode::ExternalTls);
        assert_eq!(external.bind_address, "2606:4700::20");
        assert!(publication_binding_matches(&item, &external).unwrap());

        let stale_public_vpn = Publication {
            bind_address: "2606:4700::20".into(),
            ..publication.clone()
        };
        assert!(!publication_binding_matches(&item, &stale_public_vpn).unwrap());
        let no_fallback_public_vpn = ExternalExposure {
            vpn_bind_address: None,
            ..item.clone()
        };
        assert!(!publication_binding_matches(&no_fallback_public_vpn, &stale_public_vpn).unwrap());
        let wrong_vpn = Publication {
            bind_address: "fd00::11".into(),
            ..publication
        };
        assert!(!publication_binding_matches(&item, &wrong_vpn).unwrap());
    }

    #[test]
    fn public_ipv4_rejects_special_purpose_and_shared_address_ranges() {
        let mut item = exposure();
        for address in ["8.8.8.8", "1.1.1.1"] {
            assert!(
                is_public_unicast_ipv4(address.parse().unwrap()),
                "{address}"
            );
        }
        for address in [
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
        ] {
            assert!(
                !is_public_unicast_ipv4(address.parse().unwrap()),
                "{address}"
            );
            item.public_address = address.parse().unwrap();
            assert!(validate(&item).is_err(), "exposure accepted {address}");
        }
    }

    #[tokio::test]
    async fn plan_matches_publication_and_apply_uses_mock_nat_only() {
        let state = StateStore::open(":memory:").unwrap();
        let core = ReverseProxyPlugin::default();
        core.init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
        core.invoke("upsert", serde_json::json!({"id":"photos-public","app_id":"photos","hostname":"photos.example.net","bind_address":"192.168.1.10","upstream_port":2283,"mode":"external_tls"})).await.unwrap();
        let nat = Arc::new(RecordingNat::default());
        let firewall = Arc::new(RecordingFirewall::default());
        let plugin = ExternalExposurePlugin::with_firewall(nat.clone(), firewall.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        let operation_ids: Vec<_> = plugin
            .operations()
            .into_iter()
            .map(|operation| operation.id)
            .collect();
        assert_eq!(
            operation_ids,
            [
                "list",
                "list_compose_recoveries",
                "recover_compose_state",
                "replace_compose_state",
                "upsert",
                "preflight_upsert",
                "remove",
                "plan",
                "apply_nat",
                "enable_pcp_auto_renew",
                "disable_pcp_auto_renew",
                "renew_pcp",
                "firewall_status",
                "configure_firewall",
                "apply_firewall",
                "rollback_firewall",
                "apply",
                "preflight_apply",
                "disable"
            ]
        );
        assert_eq!(
            plugin
                .operation_resource("plan", &serde_json::json!({}))
                .unwrap(),
            "plugin:network.external-exposure"
        );
        let item = exposure();
        assert_eq!(
            plugin
                .operation_resource("apply", &serde_json::json!({"id":"photos"}))
                .unwrap(),
            "external-exposure:photos"
        );
        assert_eq!(
            plugin
                .operations()
                .into_iter()
                .find(|operation| operation.id == "apply")
                .unwrap()
                .capability,
            "network.exposure.apply"
        );
        plugin
            .invoke("upsert", serde_json::to_value(&item).unwrap())
            .await
            .unwrap();
        assert_eq!(plugin.nat_forwards(None).unwrap().len(), 1);
        assert_eq!(plugin.nat_forwards(Some((&item, false))).unwrap().len(), 0);
        assert_eq!(plugin.nat_forwards(Some((&item, true))).unwrap().len(), 1);
        let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
        assert_eq!(plan["dns_targets"][0]["record_type"], "A");
        assert_eq!(plan["port_forwards"][0]["public_address"], "8.8.8.8");
        assert_eq!(plan["port_forwards"][0]["internal_port"], 443);
        assert_eq!(plan["firewall_provider"], "test.mock-firewall");
        assert_eq!(plan["firewall_bindings"][0]["port"], 443);
        assert_eq!(plan["nat_lease_status"], serde_json::json!([]));
        let renew = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "apply_nat")
            .unwrap();
        assert_eq!(renew.capability, "network.exposure.apply");
        assert_eq!(renew.title, "Reconcile router mappings");
        plugin
            .invoke("apply_nat", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(nat.0.lock().unwrap().len(), 1);
        plugin
            .invoke("apply_firewall", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(firewall.0.lock().unwrap().len(), 1);
        plugin
            .invoke("rollback_firewall", serde_json::json!({}))
            .await
            .unwrap();
        assert!(firewall.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ipv6_plan_publishes_aaaa_and_never_requests_router_nat() {
        let state = StateStore::open(":memory:").unwrap();
        let proxy = ReverseProxyPlugin::default();
        proxy
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        proxy
            .invoke(
                "upsert",
                serde_json::json!({
                    "id":"photos-v6",
                    "app_id":"photos",
                    "hostname":"photos.example.net",
                    "bind_address":"2606:4700::20",
                    "upstream_port":2283,
                    "mode":"external_tls"
                }),
            )
            .await
            .unwrap();

        let plugin = ExternalExposurePlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        let mut item = exposure();
        item.id = "photos-v6".into();
        item.publication_id = "photos-v6".into();
        item.public_address = "2606:4700::20".parse().unwrap();
        item.proxy_address = item.public_address;
        item.vpn_bind_address = Some("fd00::10".parse().unwrap());
        plugin
            .invoke("upsert", serde_json::to_value(&item).unwrap())
            .await
            .unwrap();

        assert!(plugin.nat_forwards(None).unwrap().is_empty());
        let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
        assert!(plan["port_forwards"].as_array().unwrap().is_empty());
        assert_eq!(plan["dns_targets"][0]["record_type"], "AAAA");
        assert_eq!(plan["dns_targets"][0]["value"], "2606:4700::20");
        assert_eq!(plan["firewall_bindings"][0]["address"], "2606:4700::20");

        item.proxy_address = "fd00::20".parse().unwrap();
        assert!(validate(&item).is_err());
    }

    #[tokio::test]
    async fn vpn_only_intent_is_excluded_from_public_plan_until_explicit_apply() {
        let state = StateStore::open(":memory:").unwrap();
        let proxy = ReverseProxyPlugin::default();
        proxy
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        proxy
            .invoke(
                "upsert",
                serde_json::json!({
                    "id":"photos-public",
                    "app_id":"photos",
                    "hostname":"photos.example.net",
                    "bind_address":"192.168.1.10",
                    "upstream_port":2283,
                    "mode":"vpn_only"
                }),
            )
            .await
            .unwrap();

        let plugin = ExternalExposurePlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        let item = exposure();
        plugin
            .invoke("upsert", serde_json::to_value(&item).unwrap())
            .await
            .unwrap();

        let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
        assert!(plan["port_forwards"].as_array().unwrap().is_empty());
        assert!(plan["firewall_bindings"].as_array().unwrap().is_empty());
        assert!(plan["dns_targets"].as_array().unwrap().is_empty());
        assert!(plan["notes"].as_array().unwrap().iter().any(|note| {
            note.as_str().is_some_and(|note| {
                note.contains("VPN-only") && note.contains("excluded from public NAT")
            })
        }));
        assert!(plugin.nat_forwards(None).unwrap().is_empty());
    }

    #[tokio::test]
    async fn preflight_apply_accepts_compose_full_intent_and_stored_id() {
        let state = StateStore::open(":memory:").unwrap();
        let proxy = ReverseProxyPlugin::default();
        proxy
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let plugin = ExternalExposurePlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let item = exposure();
        let publication = Publication {
            id: item.publication_id.clone(),
            app_id: "photos".into(),
            provider_id: Some("vpn.reverse-proxy.caddy".into()),
            hostname: item.hostname.clone(),
            bind_address: item.proxy_address.to_string(),
            upstream_port: 8080,
            mode: ExposureMode::VpnOnly,
        };
        plugin
            .invoke("upsert", serde_json::to_value(&item).unwrap())
            .await
            .unwrap();
        let full_intent = serde_json::to_value(ExternalExposurePreflight {
            exposure: item.clone(),
            publication: publication.clone(),
        })
        .unwrap();

        assert_eq!(
            plugin.preflight_target(&full_intent).unwrap(),
            (item.clone(), publication.clone())
        );
        assert_eq!(
            plugin
                .nat_forwards_with_publication(Some((&item, true)), Some(&publication))
                .unwrap(),
            vec![PortForward {
                exposure_id: item.id.clone(),
                protocol: item.protocol.clone(),
                public_address: item.public_address,
                external_port: item.external_port,
                internal_address: item.proxy_address,
                internal_port: item.proxy_port,
            }],
            "preflight includes a proposed route that has not yet been persisted"
        );
        assert_eq!(
            plugin
                .operation_resource("preflight_apply", &full_intent)
                .unwrap(),
            "external-exposure:photos"
        );
        proxy
            .invoke("upsert", serde_json::to_value(&publication).unwrap())
            .await
            .unwrap();
        assert_eq!(
            plugin
                .preflight_target(&serde_json::json!({"id":"photos"}))
                .unwrap(),
            (item, publication)
        );
        assert!(
            plugin
                .preflight_target(&serde_json::json!({"id":"photos","unexpected":true}))
                .is_err()
        );
    }

    #[tokio::test]
    async fn default_nat_provider_never_applies_network_changes() {
        let state = StateStore::open(":memory:").unwrap();
        let core = Core::new(state);
        core.plugins
            .register(Arc::new(ReverseProxyPlugin::default()))
            .await
            .unwrap();
        core.plugins
            .register(Arc::new(ExternalExposurePlugin::default()))
            .await
            .unwrap();
        let operations = core
            .plugins
            .operations("network.external-exposure")
            .unwrap();
        assert!(operations.iter().any(|operation| operation.id == "plan"));
        assert!(
            operations
                .iter()
                .any(|operation| operation.id == "apply_nat")
        );
        assert!(
            operations
                .iter()
                .any(|operation| operation.id == "apply_firewall")
        );
        assert!(
            operations
                .iter()
                .any(|operation| operation.id == "rollback_firewall")
        );
        let plugin = core.plugins.get("network.external-exposure").unwrap();
        let plan = plugin.invoke("plan", serde_json::json!({})).await.unwrap();
        assert_eq!(plan["nat_provider"], "router.unconfigured");
        assert!(
            plugin
                .invoke("apply_nat", serde_json::json!({}))
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke("apply_firewall", serde_json::json!({}))
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke("rollback_firewall", serde_json::json!({}))
                .await
                .is_err()
        );
        core.plugins.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn pcp_consent_invocation_renews_one_mapping_and_schedules_next_job_locally() {
        use homekhelper_auth::Subject;
        use homekhelper_plugin_api::InvocationContext;

        let state = StateStore::open(":memory:").unwrap();
        let proxy = ReverseProxyPlugin::default();
        proxy
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        proxy
            .invoke(
                "upsert",
                serde_json::json!({
                    "id":"photos-public",
                    "app_id":"photos",
                    "hostname":"photos.example.net",
                    "bind_address":"192.168.1.10",
                    "upstream_port":2283,
                    "mode":"external_tls"
                }),
            )
            .await
            .unwrap();
        let nat = Arc::new(LoopbackPcpNat::default());
        *nat.lease_expiry.lock().unwrap() =
            unix_time_seconds().saturating_add(MAX_PCP_LEASE_SECONDS);
        let plugin = ExternalExposurePlugin::with_firewall(
            nat.clone(),
            Arc::new(RecordingFirewall::default()),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(exposure()).unwrap())
            .await
            .unwrap();
        let scheduler = Arc::new(LoopbackScheduler::default());
        let context = InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone());

        plugin
            .invoke_with_context(
                "enable_pcp_auto_renew",
                serde_json::json!({"id":"photos","consent_seconds":3_600}),
                context.clone(),
            )
            .await
            .unwrap();
        let first_job = scheduler.jobs.lock().unwrap()[0].clone();
        assert_eq!(first_job.plugin_id, "network.external-exposure");
        assert_eq!(first_job.operation_id, "renew_pcp");
        assert_eq!(
            first_job.input["provider_scope"],
            "router.pcp|loopback-fixture"
        );
        assert!(first_job.run_at_unix > unix_time_seconds());

        scheduler.statuses.lock().unwrap().insert(
            "loopback-job-1".into(),
            ScheduledPluginOperationStatus::Running,
        );
        plugin
            .invoke_with_context("renew_pcp", first_job.input, context.clone())
            .await
            .unwrap();
        scheduler.statuses.lock().unwrap().insert(
            "loopback-job-1".into(),
            ScheduledPluginOperationStatus::Succeeded,
        );

        assert_eq!(
            nat.renewals.lock().unwrap().as_slice(),
            &[{
                let item = exposure();
                PortForward {
                    exposure_id: item.id,
                    protocol: item.protocol,
                    public_address: item.public_address,
                    external_port: item.external_port,
                    internal_address: item.proxy_address,
                    internal_port: item.proxy_port,
                }
            }]
        );
        {
            let jobs = scheduler.jobs.lock().unwrap();
            assert_eq!(
                jobs.len(),
                2,
                "successful renewal must schedule one successor"
            );
            assert!(
                jobs[1].run_at_unix < jobs[1].input["consent_expires_at_unix"].as_u64().unwrap()
            );
        }
        let plan = plugin
            .invoke_with_context("plan", serde_json::json!({}), context)
            .await
            .unwrap();
        assert_eq!(plan["pcp_auto_renewals"][0]["state"], "scheduled");
        assert_eq!(plan["nat_lease_status"][0]["state"], "active");

        let mut consent = plugin.auto_renew_consent("photos").unwrap().unwrap();
        consent.scheduled_at_unix = unix_time_seconds()
            .saturating_sub(PCP_RENEWAL_COMPLETION_GRACE_SECONDS.saturating_add(1));
        plugin.save_auto_renew_consent("photos", &consent).unwrap();
        scheduler.statuses.lock().unwrap().insert(
            "loopback-job-2".into(),
            ScheduledPluginOperationStatus::Pending,
        );
        let plan = plugin
            .invoke_with_context(
                "plan",
                serde_json::json!({}),
                InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone()),
            )
            .await
            .unwrap();
        assert_eq!(plan["pcp_auto_renewals"][0]["state"], "scheduled");

        scheduler.statuses.lock().unwrap().insert(
            "loopback-job-2".into(),
            ScheduledPluginOperationStatus::Running,
        );
        let plan = plugin
            .invoke_with_context(
                "plan",
                serde_json::json!({}),
                InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone()),
            )
            .await
            .unwrap();
        assert_eq!(plan["pcp_auto_renewals"][0]["state"], "scheduled");

        scheduler.statuses.lock().unwrap().insert(
            "loopback-job-2".into(),
            ScheduledPluginOperationStatus::Failed,
        );
        let plan = plugin
            .invoke_with_context(
                "plan",
                serde_json::json!({}),
                InvocationContext::new(Subject::bootstrap_admin(), scheduler.clone()),
            )
            .await
            .unwrap();
        assert_eq!(plan["pcp_auto_renewals"][0]["state"], "needs_attention");
        assert!(
            plan["pcp_auto_renewals"][0]["attention"]
                .as_str()
                .unwrap()
                .contains("failed")
        );

        let mut consent = plugin.auto_renew_consent("photos").unwrap().unwrap();
        consent.state = PcpAutoRenewalState::Scheduled;
        consent.attention = None;
        consent.scheduled_job_id = "loopback-job-2".into();
        consent.scheduled_at_unix = unix_time_seconds()
            .saturating_sub(PCP_RENEWAL_COMPLETION_GRACE_SECONDS.saturating_add(1));
        plugin.save_auto_renew_consent("photos", &consent).unwrap();
        scheduler.statuses.lock().unwrap().insert(
            "loopback-job-2".into(),
            ScheduledPluginOperationStatus::Interrupted,
        );
        let plan = plugin
            .invoke_with_context(
                "plan",
                serde_json::json!({}),
                InvocationContext::new(Subject::bootstrap_admin(), scheduler),
            )
            .await
            .unwrap();
        assert_eq!(plan["pcp_auto_renewals"][0]["state"], "needs_attention");
        assert!(
            plan["pcp_auto_renewals"][0]["attention"]
                .as_str()
                .unwrap()
                .contains("interrupted")
        );
    }

    #[test]
    fn unconfigured_nat_preflight_allows_empty_plan_and_rejects_mapping() {
        let provider = ReadOnlyNatProvider;
        assert!(provider.prepare(&[]).is_ok());

        let item = exposure();
        let forward = PortForward {
            exposure_id: item.id,
            protocol: item.protocol,
            public_address: item.public_address,
            external_port: item.external_port,
            internal_address: item.proxy_address,
            internal_port: item.proxy_port,
        };
        let error = provider.prepare(&[forward]).unwrap_err().to_string();
        assert!(error.contains("no router NAT provider is configured"));
    }

    #[test]
    fn pcp_auto_renew_time_is_bounded_and_precedes_consent_expiry() {
        let now = 10_000;
        assert_eq!(
            ExternalExposurePlugin::renewal_time(now + 3_600, now + 86_400, now).unwrap(),
            Some(now + 3_000)
        );
        assert!(ExternalExposurePlugin::renewal_time(now + 599, now + 86_400, now).is_err());
        assert!(ExternalExposurePlugin::renewal_time(now + 3_601, now + 86_400, now).is_err());
        assert_eq!(
            ExternalExposurePlugin::renewal_time(now + 3_600, now + 2_999, now).unwrap(),
            None,
            "do not create a job that outlives the fixed consent window"
        );
    }
}
