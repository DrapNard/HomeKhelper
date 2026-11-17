//! Safe coordination for externally published services.
//!
//! This plugin stores reviewed intent and builds an explicit plan. Apply/disable coordinate the
//! selected proxy provider and the configured DNS provider through the daemon's ACL-checked
//! plugin dispatcher. Router port-forward changes remain manual unless an explicit NAT provider
//! such as PCP is selected; the default NAT provider is read-only.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_reverse_proxy::{ExposureMode, Publication, load_publications};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_privileged::{ExternalFirewallBinding, PrivilegedRequest, PrivilegedResponse};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const NAMESPACE: &str = "network.external-exposures";
const DNS_SNAPSHOT_NAMESPACE: &str = "network.external-exposures.dns-snapshots";
const MAX_EXPOSURES: usize = 128;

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
    /// The public address to publish through `dns.core` and the configured DNS provider.
    pub public_address: IpAddr,
    /// The LAN address of the machine running the reverse proxy.
    pub proxy_address: IpAddr,
    /// Router-facing port. Must match the proxy listener's public HTTPS port.
    pub external_port: u16,
    /// Port the proxy listens on for external HTTPS.
    pub proxy_port: u16,
    pub protocol: TransportProtocol,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExternalExposurePreflight {
    exposure: ExternalExposure,
    publication: Publication,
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
    pub port_forwards: Vec<PortForward>,
    pub firewall_bindings: Vec<ExternalFirewallBinding>,
    pub dns_targets: Vec<DnsTarget>,
    pub notes: Vec<String>,
}

#[async_trait]
pub trait NatProvider: Send + Sync {
    /// Validate the complete desired mapping set without contacting the router.
    fn prepare(&self, _: &[PortForward]) -> Result<()> {
        Ok(())
    }
    /// Apply only the complete, validated set of HomeKhelper-managed port forwards.
    async fn apply(&self, forwards: Vec<PortForward>) -> Result<()>;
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
            "external HTTPS needs a configured host firewall provider; set HOMEKHELPER_EXTERNAL_FIREWALL=iptables or nftables on Linux"
        )
    }

    async fn apply(&self, _: Vec<ExternalFirewallBinding>) -> Result<()> {
        bail!(
            "Linux external firewall provider is disabled; set HOMEKHELPER_EXTERNAL_FIREWALL=iptables or nftables to enable it"
        )
    }
    fn id(&self) -> &'static str {
        "firewall.unconfigured"
    }
}

/// Linux-only adapter which asks the root helper to apply the exact managed HTTPS rule set.
pub struct UnixSocketFirewallProvider {
    socket: PathBuf,
    backend: ExternalFirewallBackend,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExternalFirewallBackend {
    Iptables,
    Nftables,
}

impl UnixSocketFirewallProvider {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            backend: ExternalFirewallBackend::Iptables,
        }
    }

    pub fn new_nftables(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
            backend: ExternalFirewallBackend::Nftables,
        }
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
        homekhelper_privileged::validate_external_firewall_bindings(bindings)
    }

    async fn preflight(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        self.prepare(bindings)?;
        let request = match self.backend {
            ExternalFirewallBackend::Iptables => PrivilegedRequest::CheckExternalFirewall {
                bindings: bindings.to_vec(),
            },
            ExternalFirewallBackend::Nftables => PrivilegedRequest::CheckExternalNftables {
                bindings: bindings.to_vec(),
            },
        };
        self.call_helper(request).await
    }

    async fn apply(&self, bindings: Vec<ExternalFirewallBinding>) -> Result<()> {
        self.prepare(&bindings)?;
        let request = match self.backend {
            ExternalFirewallBackend::Iptables => {
                PrivilegedRequest::ApplyExternalFirewall { bindings }
            }
            ExternalFirewallBackend::Nftables => {
                PrivilegedRequest::ApplyExternalNftables { bindings }
            }
        };
        self.call_helper(request).await
    }
    fn id(&self) -> &'static str {
        match self.backend {
            ExternalFirewallBackend::Iptables => "linux.iptables",
            ExternalFirewallBackend::Nftables => "linux.nftables",
        }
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
            || request.publication.bind_address.parse::<IpAddr>()? != request.exposure.proxy_address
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
                Publication {
                    mode: ExposureMode::ExternalTls,
                    ..publication.clone()
                }
            } else {
                publication.clone()
            };
            validate_matches(&exposure, &effective_publication)?;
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
            if !exposure.public_address.is_ipv4() {
                bail!("public IPv6 exposure is not supported by the IPv4 router-forward plan")
            }
            validate_matches(&exposure, publication)?;
            forwards.push(PortForward {
                exposure_id: exposure.id.clone(),
                protocol: exposure.protocol.clone(),
                public_address: exposure.public_address,
                external_port: exposure.external_port,
                internal_address: exposure.proxy_address,
                internal_port: exposure.proxy_port,
            });
            firewall_bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
            dns.push(DnsTarget {
                hostname: exposure.hostname,
                record_type: "A".into(),
                value: exposure.public_address.to_string(),
            });
        }
        let mut notes = vec![
            "Forward only the listed TCP HTTPS ports; PCP applies these mappings only when explicitly enabled, otherwise configure them manually.".into(),
            "The explicit apply operation writes the listed A records to dns.core and synchronizes them through the configured public DNS provider.".into(),
            "Apply the matching host firewall rules only after confirming the proxy provider is configured and the router forwards TCP 443 to this private address.".into(),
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
            port_forwards: forwards,
            firewall_bindings,
            dns_targets: dns,
            notes,
        })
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
    if !exposure.public_address.is_ipv4() {
        bail!("public IPv6 exposure is not supported by the IPv4 router-forward plan")
    }
    if exposure.external_port != 443 || exposure.proxy_port != 443 {
        bail!("external HTTPS exposures must forward TCP 443 to the proxy's TCP 443 listener")
    }
    if exposure.public_address.is_loopback()
        || exposure.public_address.is_unspecified()
        || exposure.public_address.is_multicast()
        || is_private_unicast(exposure.public_address)
        || match exposure.public_address {
            IpAddr::V4(ip) => ip.is_link_local() || ip == std::net::Ipv4Addr::BROADCAST,
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        }
    {
        bail!("public DNS address must be a usable unicast address")
    }
    if !is_private_unicast(exposure.proxy_address) {
        bail!("proxy address must be a private LAN address")
    }
    Ok(())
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
        bail!("proxy publication must bind on the private address receiving the port forward")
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
            PluginOperation { id: "upsert".into(), title: "Configure external exposure".into(), description: "Save one validated HTTPS router, proxy and DNS intent for review.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"203.0.113.10","proxy_address":"192.168.1.10","external_port":443,"proxy_port":443,"protocol":"tcp"}) },
            PluginOperation { id: "preflight_upsert".into(), title: "Check external exposure intent".into(), description: "Validate an external exposure intent without storing or publishing it.".into(), kind: OperationKind::Query, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"203.0.113.10","proxy_address":"192.168.1.10","external_port":443,"proxy_port":443,"protocol":"tcp"}) },
            PluginOperation { id: "remove".into(), title: "Remove external exposure".into(), description: "Remove one exposure intent.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "plan".into(), title: "Preview external exposure plan".into(), description: "Show the exact router port forwards and public DNS targets that match the configured ExternalTls publications.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply_nat".into(), title: "Renew router mappings".into(), description: "Manually renew or reconcile the complete reviewed port-forward set. PCP leases are not renewed in the background.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply_firewall".into(), title: "Apply host firewall rules".into(), description: "Apply the exact private-address TCP 443 rules through the explicitly enabled Linux firewall provider.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "rollback_firewall".into(), title: "Remove managed host firewall rules".into(), description: "Remove only HomeKhelper-managed external HTTPS host firewall rules; administrator-owned rules remain untouched.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply".into(), title: "Publish external service".into(), description: "Apply the selected reverse-proxy publication, optional PCP mapping, and public DNS record through configured providers.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "preflight_apply".into(), title: "Check external publication access".into(), description: "Authorize and validate DNS, proxy, host firewall, and optional PCP providers before workload changes. External HTTPS is refused when its firewall provider is unavailable.".into(), kind: OperationKind::Query, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"exposure":{"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"203.0.113.10","proxy_address":"192.168.1.10","external_port":443,"proxy_port":443,"protocol":"tcp"},"publication":{"id":"photos-public","app_id":"photos","provider_id":"vpn.reverse-proxy.caddy","hostname":"photos.example.net","bind_address":"192.168.1.10","upstream_port":8080,"mode":"vpn_only"}}) },
            PluginOperation { id: "disable".into(), title: "Disable external service".into(), description: "Remove its optional PCP mapping and managed public DNS record, then return the proxy publication to VPN-only mode.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos"}) },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "plan" | "apply_nat" | "apply_firewall" | "rollback_firewall"
                if input == &serde_json::json!({}) =>
            {
                Ok("plugin:network.external-exposure".into())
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
        let _operation_guard = match operation {
            "upsert" | "remove" | "apply_nat" | "apply_firewall" | "rollback_firewall" => {
                Some(self.operation_gate.lock().await)
            }
            _ => None,
        };
        match operation {
            "list" if input == serde_json::json!({}) => Ok(serde_json::to_value(self.list()?)?),
            "plan" if input == serde_json::json!({}) => Ok(serde_json::to_value(self.plan()?)?),
            "apply_nat" if input == serde_json::json!({}) => {
                let plan = self.plan()?;
                self.nat.prepare(&plan.port_forwards)?;
                self.nat.apply(plan.port_forwards).await?;
                Ok(serde_json::json!({"applied":true,"provider":self.nat.id()}))
            }
            "apply_firewall" if input == serde_json::json!({}) => {
                let plan = self.plan()?;
                self.firewall.preflight(&plan.firewall_bindings).await?;
                self.firewall.apply(plan.firewall_bindings).await?;
                Ok(serde_json::json!({"applied":true,"provider":self.firewall.id()}))
            }
            "rollback_firewall" if input == serde_json::json!({}) => {
                self.firewall.preflight(&[]).await?;
                self.firewall.apply(Vec::new()).await?;
                Ok(serde_json::json!({"rolled_back":true,"provider":self.firewall.id()}))
            }
            "preflight_upsert" => {
                let item: ExternalExposure = serde_json::from_value(input)?;
                validate(&item)?;
                Ok(serde_json::to_value(item)?)
            }
            "upsert" => {
                let item: ExternalExposure = serde_json::from_value(input)?;
                validate(&item)?;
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
                if self.store()?.get(DNS_SNAPSHOT_NAMESPACE, id)?.is_some() {
                    bail!("disable this exposure before removing its configuration")
                }
                self.store()?.delete(NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            _ => bail!("unknown external exposure operation"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation == "preflight_apply" {
            let (exposure, publication) = self.preflight_target(&input)?;
            let id = exposure.id.as_str();
            let desired_forwards =
                self.nat_forwards_with_publication(Some((&exposure, true)), Some(&publication))?;
            let firewall_bindings = self.firewall_bindings_with_override(&exposure, true)?;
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
        let previous_forwards = self.nat_forwards(None)?;
        let previous_firewall = self.plan()?.firewall_bindings;
        if operation == "apply" {
            let desired_forwards = self.nat_forwards(Some((&exposure, true)))?;
            let desired_firewall = self.firewall_bindings_with_override(&exposure, true)?;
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
            let desired_firewall = self.firewall_bindings_with_override(&exposure, false)?;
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_core::Core;
    use homekhelper_events::EventBus;
    use homekhelper_module_reverse_proxy::ReverseProxyPlugin;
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

    fn exposure() -> ExternalExposure {
        ExternalExposure {
            id: "photos".into(),
            publication_id: "photos-public".into(),
            hostname: "photos.example.net".into(),
            public_address: "203.0.113.10".parse().unwrap(),
            proxy_address: "192.168.1.10".parse().unwrap(),
            external_port: 443,
            proxy_port: 443,
            protocol: TransportProtocol::Tcp,
        }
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
                            "public_address":"203.0.113.11",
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
                "upsert",
                "preflight_upsert",
                "remove",
                "plan",
                "apply_nat",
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
        assert_eq!(plan["port_forwards"][0]["public_address"], "203.0.113.10");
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
        assert!(renew.title.to_ascii_lowercase().contains("renew"));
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
}
