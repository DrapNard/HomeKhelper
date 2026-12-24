//! Network types.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ShareDefinition {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub provider: ShareProvider,
    pub read_only: bool,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    /// Existing Samba account names permitted by this share. This is meaningful only for SMB;
    /// credentials are supplied to Samba directly and never enter generated configuration.
    #[serde(default)]
    pub allowed_users: Vec<String>,
}

/// Transient password material for one existing local Samba identity. The password is resolved
/// from SecretStore by the daemon immediately before this request and is never persisted by the
/// helper or represented in a share definition.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SambaAccountApply {
    pub username: String,
    pub password: String,
    /// Previous credential for a rotation. It is transient and lets the helper compensate if
    /// setting the new credential or reloading Samba fails.
    #[serde(default)]
    pub previous_password: Option<String>,
    /// Desired passdb state, retained while a password is rotated.
    #[serde(default = "samba_account_enabled_by_default")]
    pub enabled: bool,
    /// Prior passdb state for rotation rollback.
    #[serde(default)]
    pub previous_enabled: Option<bool>,
}

pub(crate) fn samba_account_enabled_by_default() -> bool {
    true
}

impl Drop for SambaAccountApply {
    fn drop(&mut self) {
        use zeroize::Zeroize;

        self.password.zeroize();
        if let Some(previous_password) = &mut self.previous_password {
            previous_password.zeroize();
        }
    }
}

/// Transient credentials used only while synchronizing a HomeKhelper account with its local
/// Unix login. Debug output is redacted and the secret is erased when the request is dropped.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UnixUserApply {
    pub username: String,
    pub display_name: String,
    pub password: String,
}

impl fmt::Debug for UnixUserApply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnixUserApply")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for UnixUserApply {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
    }
}

impl std::fmt::Debug for SambaAccountApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SambaAccountApply")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field(
                "previous_password",
                &self.previous_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// One fully validated reverse-proxy site. The helper renders this narrow representation itself;
/// callers never provide Caddyfile text, command arguments, certificate paths, or shell input.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CaddyPublication {
    pub id: String,
    pub hostname: String,
    pub bind_address: IpAddr,
    pub upstream_port: u16,
    pub external_tls: bool,
}

/// One narrowly scoped host-firewall exception for an externally published HTTPS proxy.
/// The helper accepts private LAN addresses or an exact global IPv6 destination already assigned
/// to this host, and TCP 443 only. It never accepts a wildcard, arbitrary port, or command
/// fragment. One exposure ID can name only one receiving address per complete rule set; dual-stack
/// publications use separate exposure IDs. IPv4 and IPv6 are applied through their respective
/// iptables frontends.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExternalFirewallBinding {
    pub exposure_id: String,
    pub address: IpAddr,
    pub port: u16,
}

/// A single DNS answer rendered by the dnsmasq provider. This deliberately models records,
/// rather than accepting dnsmasq configuration fragments from the unprivileged daemon.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DnsmasqRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsmasqRecord {
    pub name: String,
    pub record_type: DnsmasqRecordType,
    pub value: String,
}

/// `allow` is retained in the typed request so the helper, not a daemon-side renderer, decides
/// which rules result in an NXDOMAIN directive. Allow rules win over equivalent deny rules.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsmasqFilterRule {
    pub domain: String,
    pub allow: bool,
}

/// A deliberately narrow Unbound local answer. The helper renders the configuration itself,
/// preventing arbitrary Unbound directives or listener changes from crossing the privilege
/// boundary.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum UnboundRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundRecord {
    pub name: String,
    pub record_type: UnboundRecordType,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundFilterRule {
    pub domain: String,
    pub allow: bool,
}

/// Split-DNS forwarding that applies only to the provider-neutral `any` VPN DNS scope. A local
/// resolver cannot safely infer the client transport; WireGuard-scoped assignments are sent to
/// the selected tunnel's link resolver, while unsupported transports remain pending.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundForwardZone {
    pub domain: String,
    pub resolvers: Vec<IpAddr>,
}

/// One transient, helper-only WireGuard interface configuration. Private key material is never
/// persisted by this protocol and its Debug implementation is deliberately redacted.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardInterfaceApply {
    pub name: String,
    pub addresses: Vec<String>,
    pub listen_port: u16,
    pub private_key: String,
    pub peers: Vec<WireGuardPeerApply>,
    #[serde(default)]
    pub dns_resolvers: Vec<IpAddr>,
    #[serde(default)]
    pub dns_domains: Vec<String>,
}

impl std::fmt::Debug for WireGuardInterfaceApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireGuardInterfaceApply")
            .field("name", &self.name)
            .field("addresses", &self.addresses)
            .field("listen_port", &self.listen_port)
            .field("private_key", &"[REDACTED]")
            .field("peers", &self.peers)
            .field("dns_resolvers", &self.dns_resolvers)
            .field("dns_domains", &self.dns_domains)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardPeerApply {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: Option<String>,
}

/// A transient OpenVPN server configuration.  Certificate and key values come from the daemon's
/// SecretStore immediately before this request is sent; they are never part of a persisted plan
/// or logged through `Debug`.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnServerApply {
    pub id: String,
    pub bind_address: IpAddr,
    pub port: u16,
    pub network: String,
    pub ca_certificate: String,
    pub certificate: String,
    pub private_key: String,
}

impl std::fmt::Debug for OpenVpnServerApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenVpnServerApply")
            .field("id", &self.id)
            .field("bind_address", &self.bind_address)
            .field("port", &self.port)
            .field("network", &self.network)
            .field("ca_certificate", &"[REDACTED]")
            .field("certificate", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Transient client endpoint material.  A client has the same credential boundary as a server:
/// opaque SecretStore references are resolved only by the trusted daemon immediately before the
/// typed helper request.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnClientApply {
    pub id: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub ca_certificate: String,
    pub certificate: String,
    pub private_key: String,
}

/// Split-DNS settings for one helper-managed OpenVPN client tunnel. The id is resolved to the
/// dedicated interface declared in that client's root-owned generated configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnClientDnsApply {
    pub id: String,
    pub resolvers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

/// Split-DNS settings for the local Tailnet link. The interface is intentionally absent from
/// this protocol: the helper owns the fixed `tailscale0` target and verifies its live identity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TailnetDnsApply {
    pub resolvers: Vec<IpAddr>,
    pub domains: Vec<String>,
}

impl std::fmt::Debug for OpenVpnClientApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenVpnClientApply")
            .field("id", &self.id)
            .field("remote_host", &self.remote_host)
            .field("remote_port", &self.remote_port)
            .field("ca_certificate", &"[REDACTED]")
            .field("certificate", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}
