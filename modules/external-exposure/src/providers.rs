//! Providers.

use super::*;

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
pub(crate) struct PcpAutoRenewConsent {
    pub(crate) version: u32,
    pub(crate) owner_id: String,
    pub(crate) provider_scope: String,
    pub(crate) mapping: PortForward,
    pub(crate) lease_expires_at_unix: u64,
    pub(crate) consent_expires_at_unix: u64,
    #[serde(default)]
    pub(crate) scheduled_at_unix: u64,
    pub(crate) scheduled_job_id: String,
    #[serde(default)]
    pub(crate) state: PcpAutoRenewalState,
    #[serde(default)]
    pub(crate) attention: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PcpAutoRenewRequest {
    pub(crate) id: String,
    pub(crate) consent_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PcpAutoRenewJobInput {
    pub(crate) id: String,
    pub(crate) provider_scope: String,
    pub(crate) mapping: PortForward,
    pub(crate) lease_expires_at_unix: u64,
    pub(crate) consent_expires_at_unix: u64,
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

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Disabled => "firewall.disabled",
            Self::Iptables => "linux.iptables",
            Self::Nftables => "linux.nftables",
        }
    }

    pub(crate) fn config_value(self) -> &'static str {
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
    pub(crate) socket: PathBuf,
    pub(crate) backend: RwLock<Option<FirewallProviderSelection>>,
    pub(crate) environment_override: bool,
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

    pub(crate) fn backend(&self) -> Result<Option<FirewallProviderSelection>> {
        self.backend
            .read()
            .map(|backend| *backend)
            .map_err(|_| anyhow!("external firewall configuration lock poisoned"))
    }

    pub(crate) async fn call_helper(&self, request: PrivilegedRequest) -> Result<()> {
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
