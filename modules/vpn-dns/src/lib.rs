//! Private-DNS intent for VPN transports. This is deliberately not a resolver daemon: it stores
//! strictly validated, ACL-controlled desired assignments that a separately enabled Tailnet,
//! WireGuard, OpenVPN, or DNS provider can consume. Delivery status is an explicit provider
//! contract: storing an assignment never implies that it has been applied.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_privileged::{PrivilegedRequest, PrivilegedResponse, TailnetDnsApply};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{Duration, timeout},
};
use zeroize::Zeroizing;

const NAMESPACE: &str = "vpn.dns.assignments";
const APPLIED_NAMESPACE: &str = "vpn.dns.applied-assignments";
const CONFIG_NAMESPACE: &str = "vpn.dns.provider-config";
const CONFIG_KEY: &str = "tailscale";
const OWNED_NAMESPACE: &str = "vpn.dns.tailscale.owned";
const OWNED_KEY: &str = "split-dns";
const SECRET_NAMESPACE: &str = "vpn.dns.tailscale";
const MAX_ASSIGNMENTS: usize = 256;
const MAX_RESOLVERS: usize = 8;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const API_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const API_ORIGIN: &str = "https://api.tailscale.com";
const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

#[async_trait]
pub trait TailnetLinkDnsApplier: Send + Sync {
    async fn apply(&self, settings: TailnetDnsApply) -> Result<()>;
    async fn clear(&self) -> Result<()>;
}

pub struct UnixSocketTailnetLinkDnsApplier {
    socket: PathBuf,
}

impl UnixSocketTailnetLinkDnsApplier {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn request(&self, request: PrivilegedRequest) -> Result<()> {
        let payload = serde_json::to_vec(&request)?;
        if payload.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("Tailnet DNS request exceeds the privileged helper limit")
        }
        let mut stream = timeout(HELPER_TIMEOUT, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| anyhow!("connect to privileged Tailnet DNS helper timed out"))??;
        stream.write_all(&payload).await?;
        stream.shutdown().await?;
        let mut response = Vec::new();
        stream
            .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
            .read_to_end(&mut response)
            .await?;
        if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("privileged Tailnet DNS response exceeds its limit")
        }
        match serde_json::from_slice(&response)? {
            PrivilegedResponse::Applied => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged Tailnet DNS apply rejected: {message}")
            }
            _ => bail!("privileged Tailnet DNS helper returned an unexpected response"),
        }
    }
}

#[async_trait]
impl TailnetLinkDnsApplier for UnixSocketTailnetLinkDnsApplier {
    async fn apply(&self, settings: TailnetDnsApply) -> Result<()> {
        self.request(PrivilegedRequest::ApplyTailnetDns { settings })
            .await
    }

    async fn clear(&self) -> Result<()> {
        self.request(PrivilegedRequest::ClearTailnetDns).await
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct TailscaleDnsConfig {
    enabled: bool,
    tailnet_domain: String,
    oauth_client_id: String,
    client_secret_key: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct TailscaleSyncState {
    owned: BTreeMap<String, Vec<IpAddr>>,
    last_applied: BTreeMap<String, Vec<IpAddr>>,
}

impl TailscaleDnsConfig {
    fn validate(&self) -> Result<()> {
        if !valid_domain(&self.tailnet_domain)
            || self.oauth_client_id.is_empty()
            || self.oauth_client_id.len() > 128
            || !self
                .oauth_client_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || self.client_secret_key.is_empty()
            || self.client_secret_key.len() > 128
            || !self
                .client_secret_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("Tailscale DNS provider configuration is invalid")
        }
        Ok(())
    }
}

#[async_trait]
trait TailscaleDnsApi: Send + Sync {
    async fn exchange_token(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Zeroizing<String>>;
    async fn get_split_dns(
        &self,
        token: &str,
        tailnet: &str,
    ) -> Result<BTreeMap<String, Vec<IpAddr>>>;
    async fn patch_split_dns(
        &self,
        token: &str,
        tailnet: &str,
        changes: &BTreeMap<String, Option<Vec<IpAddr>>>,
    ) -> Result<()>;
}

struct HttpTailscaleDnsApi {
    client: reqwest::Client,
    origin: String,
}

impl HttpTailscaleDnsApi {
    fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(3))
            .timeout(API_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            client,
            origin: API_ORIGIN.to_owned(),
        })
    }

    #[cfg(test)]
    fn with_origin(origin: &str) -> Result<Self> {
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(3))
            .timeout(API_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            client,
            origin: origin.trim_end_matches('/').to_owned(),
        })
    }

    #[cfg(test)]
    fn for_test_loopback(origin: &str) -> Result<Self> {
        let parsed = reqwest::Url::parse(origin)?;
        if parsed.scheme() != "http"
            || !parsed
                .host_str()
                .and_then(|host| host.parse::<std::net::IpAddr>().ok())
                .is_some_and(|address| address.is_loopback())
        {
            bail!("test API origin must be a loopback HTTP URL")
        }
        Self::with_origin(origin)
    }

    fn endpoint(&self, tailnet: &str) -> Result<String> {
        if !valid_domain(tailnet) {
            bail!("Tailscale tailnet domain is invalid")
        }
        Ok(format!(
            "{}/api/v2/tailnet/{tailnet}/dns/split-dns",
            self.origin
        ))
    }

    fn token_endpoint(&self) -> String {
        format!("{}/api/v2/oauth/token", self.origin)
    }

    async fn decode<T: DeserializeOwned>(&self, response: reqwest::Response) -> Result<T> {
        let status = response.status();
        if !status.is_success() {
            bail!("Tailscale DNS API returned HTTP {status}")
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            bail!("Tailscale DNS API response exceeds the size limit")
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                bail!("Tailscale DNS API response exceeds the size limit")
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).context("invalid Tailscale API response")
    }
}

#[async_trait]
impl TailscaleDnsApi for HttpTailscaleDnsApi {
    async fn exchange_token(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<Zeroizing<String>> {
        let response = self
            .client
            .post(self.token_endpoint())
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "dns"),
                ("client_id", client_id),
                ("client_secret", client_secret),
            ])
            .send()
            .await
            .context("request Tailscale DNS-scoped OAuth token")?;
        validate_oauth_token(self.decode(response).await?)
    }

    async fn get_split_dns(
        &self,
        token: &str,
        tailnet: &str,
    ) -> Result<BTreeMap<String, Vec<IpAddr>>> {
        let response = self
            .client
            .get(self.endpoint(tailnet)?)
            .bearer_auth(token)
            .send()
            .await
            .context("request Tailscale split-DNS settings")?;
        self.decode(response).await
    }

    async fn patch_split_dns(
        &self,
        token: &str,
        tailnet: &str,
        changes: &BTreeMap<String, Option<Vec<IpAddr>>>,
    ) -> Result<()> {
        let body = serde_json::to_vec(changes)?;
        if body.len() > MAX_RESPONSE_BYTES {
            bail!("Tailscale DNS update exceeds the request size limit")
        }
        let response = self
            .client
            .patch(self.endpoint(tailnet)?)
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .context("update Tailscale split-DNS settings")?;
        let _: BTreeMap<String, Vec<IpAddr>> = self.decode(response).await?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct TailscaleOAuthToken {
    access_token: String,
    token_type: String,
    expires_in: u64,
    scope: String,
}

fn validate_oauth_token(mut token: TailscaleOAuthToken) -> Result<Zeroizing<String>> {
    let access_token = Zeroizing::new(std::mem::take(&mut token.access_token));
    if token.token_type != "Bearer"
        || token.scope != "dns"
        || token.expires_in == 0
        || token.expires_in > 3600
    {
        bail!("Tailscale OAuth response did not grant the exact DNS scope")
    }
    if access_token.is_empty() || access_token.len() > 8192 {
        bail!("Tailscale OAuth response contains an invalid access token")
    }
    Ok(access_token)
}

async fn compensate_split_dns(
    api: &dyn TailscaleDnsApi,
    token: &str,
    tailnet: &str,
    before: &BTreeMap<String, Vec<IpAddr>>,
    applied: &BTreeMap<String, Option<Vec<IpAddr>>>,
) -> Result<()> {
    let current = api
        .get_split_dns(token, tailnet)
        .await
        .context("read Tailscale DNS state before compensation")?;
    let mut restore = BTreeMap::new();
    for (domain, target) in applied {
        let target_matches = current.get(domain).cloned() == *target;
        if target_matches {
            restore.insert(domain.clone(), before.get(domain).cloned());
        }
    }
    if restore.is_empty() {
        return Ok(());
    }
    api.patch_split_dns(token, tailnet, &restore)
        .await
        .context("restore prior Tailscale split-DNS values")?;
    let restored = api
        .get_split_dns(token, tailnet)
        .await
        .context("verify restored Tailscale split-DNS values")?;
    if restore
        .iter()
        .any(|(domain, expected)| restored.get(domain).cloned() != *expected)
    {
        bail!("Tailscale DNS compensation did not restore every prior value")
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnDnsTransport {
    Any,
    Tailnet,
    Wireguard,
    Openvpn,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VpnDnsAssignment {
    /// Stable portable identifier, used as the ACL resource suffix.
    pub id: String,
    /// Split-DNS suffix. Names are stored without a trailing dot.
    pub domain: String,
    /// Private resolver addresses advertised only by an explicit transport provider.
    pub resolvers: Vec<IpAddr>,
    /// The transport this intent is scoped to; `any` is useful for a provider-neutral policy.
    pub transport: VpnDnsTransport,
    /// Required for tunnel-scoped delivery. WireGuard uses the exact interface name; OpenVPN
    /// uses the exact HomeKhelper client id (the helper derives that client's dedicated link).
    /// These settings are never copied into system-wide resolver configuration.
    #[serde(default)]
    pub interface_id: Option<String>,
}

/// Machine-readable delivery contract reported alongside each stored intent.
///
/// `applied` is deliberately false for the current plugin: it stores desired state, while
/// transport providers own the actual system/control-plane mutation and report their own result.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct DeliveryContract {
    delivery_status: &'static str,
    required_provider_id: &'static str,
    delivery_scope: &'static str,
    delivery_applied: bool,
    delivery_last_applied_matches_intent: bool,
    delivery_recovery_required: bool,
    delivery_reason: &'static str,
}

fn delivery_contract(assignment: &VpnDnsAssignment) -> DeliveryContract {
    match &assignment.transport {
        VpnDnsTransport::Any => DeliveryContract {
            delivery_status: "unbound_apply_required",
            required_provider_id: "dns.unbound",
            delivery_scope: "local_resolver",
            delivery_applied: false,
            delivery_last_applied_matches_intent: false,
            delivery_recovery_required: false,
            delivery_reason: "The Unbound provider must apply this provider-neutral assignment.",
        },
        VpnDnsTransport::Wireguard if assignment.interface_id.is_some() => DeliveryContract {
            delivery_status: "wireguard_apply_required",
            required_provider_id: "vpn.wireguard",
            delivery_scope: "managed_interface",
            delivery_applied: false,
            delivery_last_applied_matches_intent: false,
            delivery_recovery_required: false,
            delivery_reason: "The WireGuard provider must apply this assignment to its managed interface.",
        },
        VpnDnsTransport::Wireguard => DeliveryContract {
            delivery_status: "pending_interface_binding",
            required_provider_id: "vpn.wireguard",
            delivery_scope: "managed_interface",
            delivery_applied: false,
            delivery_last_applied_matches_intent: false,
            delivery_recovery_required: false,
            delivery_reason: "Select an exact HomeKhelper-managed WireGuard interface before delivery.",
        },
        VpnDnsTransport::Openvpn if assignment.interface_id.is_some() => DeliveryContract {
            delivery_status: "openvpn_apply_required",
            required_provider_id: "vpn.openvpn",
            delivery_scope: "managed_client_tunnel",
            delivery_applied: false,
            delivery_last_applied_matches_intent: false,
            delivery_recovery_required: false,
            delivery_reason: "The OpenVPN provider must apply this assignment to its managed client tunnel.",
        },
        VpnDnsTransport::Openvpn => DeliveryContract {
            delivery_status: "pending_interface_binding",
            required_provider_id: "vpn.openvpn",
            delivery_scope: "managed_client_tunnel",
            delivery_applied: false,
            delivery_last_applied_matches_intent: false,
            delivery_recovery_required: false,
            delivery_reason: "Select an exact HomeKhelper-managed OpenVPN client before delivery.",
        },
        VpnDnsTransport::Tailnet => DeliveryContract {
            delivery_status: "tailnet_local_apply_required",
            required_provider_id: "vpn.tailnet",
            delivery_scope: "managed_interface",
            delivery_applied: false,
            delivery_last_applied_matches_intent: false,
            delivery_recovery_required: false,
            delivery_reason: "The explicit local Tailnet provider applies split DNS only to a verified tailscale0 link.",
        },
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct AppliedTransportAssignment {
    transport: VpnDnsTransport,
    interface_id: String,
    assignment: VpnDnsAssignment,
    #[serde(default)]
    delivery_state: AppliedDeliveryState,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum AppliedDeliveryState {
    Applying,
    #[default]
    Applied,
    Clearing,
}

fn read_tailnet_delivery_records(
    state: &StateStore,
) -> Result<Vec<(String, AppliedTransportAssignment)>> {
    state
        .list(APPLIED_NAMESPACE)?
        .into_iter()
        .map(|(id, raw)| {
            let record: AppliedTransportAssignment = serde_json::from_str(&raw)?;
            Ok((id, record))
        })
        .collect::<Result<Vec<_>>>()
        .map(|records| {
            records
                .into_iter()
                .filter(|(_, record)| {
                    record.transport == VpnDnsTransport::Tailnet
                        && record.interface_id == "tailscale0"
                })
                .collect()
        })
}

/// Replace all local Tailnet delivery markers atomically. The transition marker is written before
/// external helper I/O and is not reported as applied until the helper operation succeeds.
fn replace_tailnet_delivery_records(
    state: &StateStore,
    records: &[(String, AppliedTransportAssignment)],
) -> Result<()> {
    for (id, record) in records {
        if !valid_id(id)
            || id != &record.assignment.id
            || record.transport != VpnDnsTransport::Tailnet
            || record.interface_id != "tailscale0"
            || record.assignment.transport != VpnDnsTransport::Tailnet
            || record.assignment.interface_id.is_some()
        {
            bail!("local Tailnet delivery marker is invalid")
        }
        validate_assignment(&record.assignment)?;
    }
    state.transaction(|transaction| {
        let existing = {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([APPLIED_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for (id, raw) in existing {
            let record: AppliedTransportAssignment = serde_json::from_str(&raw)?;
            if record.transport == VpnDnsTransport::Tailnet && record.interface_id == "tailscale0" {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (APPLIED_NAMESPACE, id),
                )?;
            }
        }
        for (id, record) in records {
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (APPLIED_NAMESPACE, id, serde_json::to_string(record)?),
            )?;
        }
        Ok(())
    })
}

fn tailnet_delivery_records(
    assignments: &[VpnDnsAssignment],
    delivery_state: AppliedDeliveryState,
) -> Result<Vec<(String, AppliedTransportAssignment)>> {
    assignments
        .iter()
        .map(|assignment| {
            validate_assignment(assignment)?;
            if assignment.transport != VpnDnsTransport::Tailnet || assignment.interface_id.is_some()
            {
                bail!("assignment does not target local Tailnet DNS")
            }
            Ok((
                assignment.id.clone(),
                AppliedTransportAssignment {
                    transport: VpnDnsTransport::Tailnet,
                    interface_id: "tailscale0".into(),
                    assignment: assignment.clone(),
                    delivery_state,
                },
            ))
        })
        .collect()
}

fn tailnet_link_settings(assignments: &[VpnDnsAssignment]) -> Result<TailnetDnsApply> {
    let mut resolvers = Vec::new();
    let mut domains = Vec::new();
    for assignment in assignments {
        validate_assignment(assignment)?;
        if assignment.transport != VpnDnsTransport::Tailnet || assignment.interface_id.is_some() {
            bail!("assignment does not target local Tailnet DNS")
        }
        for resolver in &assignment.resolvers {
            if !resolvers.contains(resolver) {
                resolvers.push(*resolver);
            }
        }
        let domain = format!("~{}", assignment.domain);
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if assignments.is_empty() {
        bail!("no Tailnet DNS assignments are configured")
    }
    if resolvers.len() > 32 || domains.len() > 128 {
        bail!("combined Tailnet DNS settings exceed the helper limits")
    }
    Ok(TailnetDnsApply { resolvers, domains })
}

/// Record the exact assignments carried by a successful, typed VPN provider apply. This records
/// the last successful configuration only; it does not claim that the tunnel is currently up.
pub fn record_transport_delivery(
    state: &StateStore,
    transport: VpnDnsTransport,
    interface_id: &str,
    assignments: &[VpnDnsAssignment],
) -> Result<()> {
    if !matches!(
        &transport,
        VpnDnsTransport::Tailnet | VpnDnsTransport::Wireguard | VpnDnsTransport::Openvpn
    ) || interface_id.is_empty()
        || interface_id.len() > 63
        || (transport == VpnDnsTransport::Tailnet && interface_id != "tailscale0")
    {
        bail!("VPN DNS delivery binding is invalid")
    }
    for assignment in assignments {
        validate_assignment(assignment)?;
        let binding_matches = match &transport {
            VpnDnsTransport::Tailnet => {
                assignment.interface_id.is_none() && interface_id == "tailscale0"
            }
            VpnDnsTransport::Wireguard | VpnDnsTransport::Openvpn => {
                assignment.interface_id.as_deref() == Some(interface_id)
            }
            VpnDnsTransport::Any => false,
        };
        if assignment.transport != transport || !binding_matches {
            bail!("VPN DNS assignment does not match the applied tunnel binding")
        }
    }
    let mut current_ids = BTreeSet::new();
    let records = assignments
        .iter()
        .map(|assignment| {
            if !current_ids.insert(assignment.id.clone()) {
                bail!("VPN DNS apply contains duplicate assignment identifiers")
            }
            let record = AppliedTransportAssignment {
                transport: transport.clone(),
                interface_id: interface_id.to_owned(),
                assignment: assignment.clone(),
                delivery_state: AppliedDeliveryState::Applied,
            };
            Ok((assignment.id.clone(), serde_json::to_string(&record)?))
        })
        .collect::<Result<Vec<_>>>()?;

    // The markers describe one completed provider operation. Persist replacements and stale
    // marker removal together so an SQLite error cannot report a partial set as applied.
    state.transaction(|transaction| {
        let existing = {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([APPLIED_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for (id, raw) in existing {
            let previous: AppliedTransportAssignment = serde_json::from_str(&raw)?;
            if previous.transport == transport
                && previous.interface_id == interface_id
                && !current_ids.contains(&id)
            {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (APPLIED_NAMESPACE, id),
                )?;
            }
        }
        for (id, raw) in &records {
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (APPLIED_NAMESPACE, id, raw),
            )?;
        }
        Ok(())
    })
}

/// Forget the last-applied marker only after the corresponding managed tunnel has been removed.
pub fn clear_transport_delivery(
    state: &StateStore,
    transport: VpnDnsTransport,
    interface_id: &str,
) -> Result<()> {
    if !matches!(
        &transport,
        VpnDnsTransport::Tailnet | VpnDnsTransport::Wireguard | VpnDnsTransport::Openvpn
    ) || interface_id.is_empty()
        || interface_id.len() > 63
        || (transport == VpnDnsTransport::Tailnet && interface_id != "tailscale0")
    {
        bail!("VPN DNS delivery binding is invalid")
    }
    state.transaction(|transaction| {
        let existing = {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([APPLIED_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for (id, raw) in existing {
            let record: AppliedTransportAssignment = serde_json::from_str(&raw)?;
            if record.transport == transport && record.interface_id == interface_id {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (APPLIED_NAMESPACE, id),
                )?;
            }
        }
        Ok(())
    })
}

#[derive(Default)]
pub struct VpnDnsPlugin {
    state: RwLock<Option<StateStore>>,
    secrets: Option<Arc<dyn SecretStore>>,
    tailscale_api: Option<Arc<dyn TailscaleDnsApi>>,
    tailnet_link_applier: Option<Arc<dyn TailnetLinkDnsApplier>>,
}

impl VpnDnsPlugin {
    pub fn with_secret_store(secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            state: RwLock::new(None),
            secrets: Some(secrets),
            tailscale_api: None,
            tailnet_link_applier: None,
        }
    }

    pub fn with_secret_store_and_tailnet_link_applier(
        secrets: Arc<dyn SecretStore>,
        applier: Arc<dyn TailnetLinkDnsApplier>,
    ) -> Self {
        Self {
            state: RwLock::new(None),
            secrets: Some(secrets),
            tailscale_api: None,
            tailnet_link_applier: Some(applier),
        }
    }

    #[cfg(test)]
    fn with_secret_store_and_api(
        secrets: Arc<dyn SecretStore>,
        tailscale_api: Arc<dyn TailscaleDnsApi>,
    ) -> Self {
        Self {
            state: RwLock::new(None),
            secrets: Some(secrets),
            tailscale_api: Some(tailscale_api),
            tailnet_link_applier: None,
        }
    }

    async fn apply_tailnet_local(&self) -> Result<serde_json::Value> {
        let state = self.store()?;
        let assignments: Vec<_> = load_assignments(&state)?
            .into_iter()
            .filter(|assignment| assignment.transport == VpnDnsTransport::Tailnet)
            .collect();
        let settings = tailnet_link_settings(&assignments)?;
        let applier = self
            .tailnet_link_applier
            .as_ref()
            .context("local Tailnet DNS helper is not configured")?;
        let previous = read_tailnet_delivery_records(&state)?;
        replace_tailnet_delivery_records(
            &state,
            &tailnet_delivery_records(&assignments, AppliedDeliveryState::Applying)?,
        )?;
        if let Err(error) = applier.apply(settings).await {
            return match replace_tailnet_delivery_records(&state, &previous) {
                Ok(()) => Err(error).context("local Tailnet DNS apply failed; delivery markers were restored"),
                Err(restore_error) => Err(error).context(format!(
                    "local Tailnet DNS apply failed and prior delivery markers could not be restored: {restore_error:#}"
                )),
            };
        }
        let applied_records =
            tailnet_delivery_records(&assignments, AppliedDeliveryState::Applied)?;
        if let Err(error) = replace_tailnet_delivery_records(&state, &applied_records) {
            let persisted = match read_tailnet_delivery_records(&state) {
                Ok(records) => records,
                Err(read_error) => {
                    return Err(error).context(format!(
                        "SQLite could not confirm the Tailnet delivery transition; no compensating DNS mutation was attempted, and the helper ownership ledger remains available: {read_error:#}"
                    ));
                }
            };
            let committed = persisted.len() == applied_records.len()
                && applied_records.iter().all(|(id, record)| {
                    persisted.iter().any(|(persisted_id, persisted_record)| {
                        persisted_id == id && persisted_record == record
                    })
                });
            if committed {
                return Err(error).context(
                    "Tailnet DNS and its delivery marker were committed, but SQLite file hardening reported an error",
                );
            }
            let previous_assignments: Vec<_> = previous
                .iter()
                .filter(|(_, record)| record.delivery_state == AppliedDeliveryState::Applied)
                .map(|(_, record)| record.assignment.clone())
                .collect();
            let compensation = if previous_assignments.is_empty() {
                applier.clear().await
            } else {
                match tailnet_link_settings(&previous_assignments) {
                    Ok(settings) => applier.apply(settings).await,
                    Err(restore_error) => Err(restore_error),
                }
            };
            return match compensation {
                Ok(()) => match replace_tailnet_delivery_records(&state, &previous) {
                    Ok(()) => Err(error).context(
                        "could not persist local Tailnet apply status; the previous resolver state was restored",
                    ),
                    Err(restore_error) => Err(error).context(format!(
                        "could not persist local Tailnet apply status and delivery markers could not be restored: {restore_error:#}"
                    )),
                },
                Err(rollback_error) => Err(error).context(format!(
                    "could not persist local Tailnet apply status; helper compensation failed and the applying marker was retained: {rollback_error:#}"
                )),
            };
        }
        Ok(serde_json::json!({
            "applied": true,
            "provider": "vpn.tailnet",
            "interface": "tailscale0",
            "assignment_count": assignments.len(),
        }))
    }

    async fn clear_tailnet_local(&self) -> Result<serde_json::Value> {
        let state = self.store()?;
        let applier = self
            .tailnet_link_applier
            .as_ref()
            .context("local Tailnet DNS helper is not configured")?;
        let previous = read_tailnet_delivery_records(&state)?;
        let clearing: Vec<_> = previous
            .iter()
            .map(|(id, record)| {
                let mut record = record.clone();
                record.delivery_state = AppliedDeliveryState::Clearing;
                (id.clone(), record)
            })
            .collect();
        replace_tailnet_delivery_records(&state, &clearing)?;
        if let Err(error) = applier.clear().await {
            return match replace_tailnet_delivery_records(&state, &previous) {
                Ok(()) => Err(error).context("local Tailnet DNS clear failed; delivery markers were restored"),
                Err(restore_error) => Err(error).context(format!(
                    "local Tailnet DNS clear failed and delivery markers remain in recovery state: {restore_error:#}"
                )),
            };
        }
        replace_tailnet_delivery_records(&state, &[])
            .context("local Tailnet DNS was restored, but SQLite delivery markers need cleanup")?;
        Ok(serde_json::json!({
            "cleared": true,
            "provider": "vpn.tailnet",
            "interface": "tailscale0",
        }))
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

pub fn validate_assignment(assignment: &VpnDnsAssignment) -> Result<()> {
    if !valid_id(&assignment.id) || !valid_domain(&assignment.domain) {
        bail!("VPN DNS assignment identifier or domain is invalid")
    }
    if assignment.resolvers.is_empty() || assignment.resolvers.len() > MAX_RESOLVERS {
        bail!("VPN DNS assignments require between one and {MAX_RESOLVERS} resolvers")
    }
    if let Some(interface_id) = assignment.interface_id.as_deref() {
        let valid = match assignment.transport {
            VpnDnsTransport::Wireguard => {
                !interface_id.is_empty()
                    && interface_id.len() <= 15
                    && interface_id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            }
            VpnDnsTransport::Openvpn => {
                !interface_id.is_empty()
                    && interface_id.len() <= 63
                    && interface_id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }
            VpnDnsTransport::Any | VpnDnsTransport::Tailnet => false,
        };
        if !valid {
            bail!("VPN DNS transport binding is invalid")
        }
    }
    let resolvers: BTreeSet<_> = assignment.resolvers.iter().copied().collect();
    if assignment.resolvers.iter().any(IpAddr::is_unspecified)
        || resolvers.len() != assignment.resolvers.len()
    {
        bail!("VPN DNS resolvers must be unique concrete addresses")
    }
    Ok(())
}

/// Load the complete validated VPN DNS intent for an explicit provider. A provider must decide
/// which transport scopes it can honour; it must never turn transport-scoped intent into global
/// resolver configuration by accident.
pub fn load_assignments(state: &StateStore) -> Result<Vec<VpnDnsAssignment>> {
    let mut assignments: Vec<VpnDnsAssignment> = state
        .list(NAMESPACE)?
        .into_iter()
        .map(|(_, raw)| serde_json::from_str(&raw).map_err(Into::into))
        .collect::<Result<_>>()?;
    for assignment in &assignments {
        validate_assignment(assignment)?;
    }
    assignments.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(assignments)
}

impl VpnDnsPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("VPN DNS state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("VPN DNS plugin is not initialized"))
    }

    fn list(&self) -> Result<Vec<VpnDnsAssignment>> {
        load_assignments(&self.store()?)
    }

    fn tailscale_config(&self) -> Result<Option<TailscaleDnsConfig>> {
        let Some(raw) = self.store()?.get(CONFIG_NAMESPACE, CONFIG_KEY)? else {
            return Ok(None);
        };
        let config: TailscaleDnsConfig = serde_json::from_str(&raw)?;
        config.validate()?;
        Ok(Some(config))
    }

    fn tailscale_sync_state(&self) -> Result<TailscaleSyncState> {
        let Some(raw) = self.store()?.get(OWNED_NAMESPACE, OWNED_KEY)? else {
            return Ok(TailscaleSyncState::default());
        };
        let state = serde_json::from_str(&raw)?;
        Ok(state)
    }

    async fn apply_tailscale(&self, context: &InvocationContext) -> Result<serde_json::Value> {
        let config = self
            .tailscale_config()?
            .filter(|config| config.enabled)
            .ok_or_else(|| anyhow!("Tailscale DNS provider is not explicitly enabled"))?;
        let secret_resource = format!("secret:{SECRET_NAMESPACE}/{}", config.client_secret_key);
        if !context.can(&secret_resource, "secret.use").await? {
            bail!("not authorized to use the Tailscale DNS API token")
        }
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| anyhow!("Tailscale DNS SecretStore is unavailable"))?;
        let secret = secrets
            .get(SECRET_NAMESPACE, &config.client_secret_key)
            .await?
            .ok_or_else(|| anyhow!("Tailscale OAuth client secret is missing from SecretStore"))?;
        let secret = Zeroizing::new(secret);
        if secret.is_empty()
            || secret.len() > 8192
            || secret.iter().any(|byte| !byte.is_ascii_graphic())
        {
            bail!("Tailscale OAuth client secret has an invalid format")
        }
        let client_secret = std::str::from_utf8(&secret)
            .context("Tailscale OAuth client secret is not valid UTF-8")?;
        let api = match &self.tailscale_api {
            Some(api) => Arc::clone(api),
            None => Arc::new(HttpTailscaleDnsApi::new()?) as Arc<dyn TailscaleDnsApi>,
        };
        let token = api
            .exchange_token(&config.oauth_client_id, client_secret)
            .await?;
        self.apply_tailscale_with_api(&config, &token, api.as_ref())
            .await
    }

    async fn apply_tailscale_with_api(
        &self,
        config: &TailscaleDnsConfig,
        token: &str,
        api: &dyn TailscaleDnsApi,
    ) -> Result<serde_json::Value> {
        let state = self.store()?;
        let mut desired = BTreeMap::new();
        for assignment in load_assignments(&state)?
            .into_iter()
            .filter(|assignment| assignment.transport == VpnDnsTransport::Tailnet)
        {
            if desired
                .insert(assignment.domain.clone(), assignment.resolvers)
                .is_some()
            {
                bail!("multiple Tailnet DNS assignments use the same domain")
            }
        }
        let previous_sync_state = self.tailscale_sync_state()?;
        let owned = previous_sync_state.owned;
        let before = api
            .get_split_dns(token, &config.tailnet_domain)
            .await
            .context("read current Tailscale split-DNS settings")?;
        let mut changes = BTreeMap::new();
        let mut next_owned = BTreeMap::new();
        let mut preserved_existing = 0usize;

        for (domain, resolvers) in &desired {
            match (owned.get(domain), before.get(domain)) {
                (Some(previous), Some(current)) if current == previous => {
                    if current != resolvers {
                        changes.insert(domain.clone(), Some(resolvers.clone()));
                    }
                    next_owned.insert(domain.clone(), resolvers.clone());
                }
                (Some(_), Some(current)) if current == resolvers => {
                    next_owned.insert(domain.clone(), resolvers.clone());
                }
                (Some(_), _) => {
                    bail!(
                        "Tailscale split-DNS domain {domain} changed outside HomeKhelper; refusing to overwrite it"
                    )
                }
                (None, Some(current)) if current == resolvers => {
                    // The desired value already exists, but HomeKhelper did not create it. Keep
                    // it usable without claiming ownership or deleting it in a future sync.
                    preserved_existing += 1;
                }
                (None, Some(_)) => {
                    bail!(
                        "Tailscale split-DNS domain {domain} is already configured outside HomeKhelper"
                    )
                }
                (None, None) => {
                    changes.insert(domain.clone(), Some(resolvers.clone()));
                    next_owned.insert(domain.clone(), resolvers.clone());
                }
            }
        }

        for (domain, previous) in &owned {
            if desired.contains_key(domain) {
                continue;
            }
            match before.get(domain) {
                Some(current) if current == previous => {
                    changes.insert(domain.clone(), None);
                }
                None => {}
                Some(_) => {
                    bail!(
                        "Tailscale split-DNS domain {domain} changed outside HomeKhelper; refusing to remove it"
                    )
                }
            }
        }

        if !changes.is_empty() {
            if let Err(error) = api
                .patch_split_dns(token, &config.tailnet_domain, &changes)
                .await
            {
                let rollback =
                    compensate_split_dns(api, token, &config.tailnet_domain, &before, &changes)
                        .await;
                return match rollback {
                    Ok(()) => Err(error)
                        .context("Tailscale DNS update failed; prior settings were restored"),
                    Err(rollback_error) => Err(error).context(format!(
                        "Tailscale DNS update failed and compensation also failed: {rollback_error}"
                    )),
                };
            }
            let after = match api.get_split_dns(token, &config.tailnet_domain).await {
                Ok(after) => after,
                Err(error) => {
                    let rollback =
                        compensate_split_dns(api, token, &config.tailnet_domain, &before, &changes)
                            .await;
                    return match rollback {
                        Ok(()) => Err(error).context("could not verify Tailscale DNS update; prior settings were restored"),
                        Err(rollback_error) => Err(error).context(format!("could not verify Tailscale DNS update and compensation also failed: {rollback_error}")),
                    };
                }
            };
            let verified = changes
                .iter()
                .all(|(domain, expected)| after.get(domain).cloned() == *expected);
            if !verified {
                let rollback =
                    compensate_split_dns(api, token, &config.tailnet_domain, &before, &changes)
                        .await;
                return match rollback {
                    Ok(()) => Err(anyhow!(
                        "Tailscale did not retain the requested split-DNS values; prior settings were restored"
                    )),
                    Err(rollback_error) => Err(anyhow!(
                        "Tailscale split-DNS verification failed and compensation also failed: {rollback_error}"
                    )),
                };
            }
        }

        let next_sync_state = TailscaleSyncState {
            owned: next_owned,
            last_applied: desired,
        };
        if let Err(error) = state.put(
            OWNED_NAMESPACE,
            OWNED_KEY,
            &serde_json::to_string(&next_sync_state)?,
        ) {
            if !changes.is_empty() {
                let rollback =
                    compensate_split_dns(api, token, &config.tailnet_domain, &before, &changes)
                        .await;
                return match rollback {
                    Ok(()) => Err(error).context("could not persist Tailscale DNS ownership; prior settings were restored"),
                    Err(rollback_error) => Err(error).context(format!("could not persist Tailscale DNS ownership and compensation also failed: {rollback_error}")),
                };
            }
            return Err(error).context("could not persist Tailscale DNS ownership");
        }
        Ok(serde_json::json!({
            "applied": true,
            "modified": changes.len(),
            "preserved_existing": preserved_existing,
            "provider": "tailscale",
            "tailnet_domain": config.tailnet_domain,
        }))
    }

    fn delivery_status(&self) -> Result<Vec<serde_json::Value>> {
        let tailscale_enabled = self
            .tailscale_config()?
            .is_some_and(|config| config.enabled);
        let tailscale_state = self.tailscale_sync_state()?;
        let applied_transports: BTreeMap<String, AppliedTransportAssignment> = self
            .store()?
            .list(APPLIED_NAMESPACE)?
            .into_iter()
            .map(|(id, raw)| Ok((id, serde_json::from_str(&raw)?)))
            .collect::<Result<_>>()?;
        self.list()?
            .into_iter()
            .map(|assignment| {
                let mut value = serde_json::to_value(&assignment)?;
                let mut contract = delivery_contract(&assignment);
                let tailnet_transition_pending = applied_transports
                    .get(&assignment.id)
                    .is_some_and(|applied| {
                        applied.transport == VpnDnsTransport::Tailnet
                            && applied.interface_id == "tailscale0"
                            && applied.delivery_state != AppliedDeliveryState::Applied
                    });
                if let Some(applied) = applied_transports.get(&assignment.id)
                    && applied.assignment == assignment
                    && applied.transport == assignment.transport
                    && applied.delivery_state == AppliedDeliveryState::Applied
                    && match &assignment.transport {
                        VpnDnsTransport::Tailnet => applied.interface_id == "tailscale0",
                        VpnDnsTransport::Wireguard | VpnDnsTransport::Openvpn => {
                            assignment.interface_id.as_deref()
                                == Some(applied.interface_id.as_str())
                        }
                        VpnDnsTransport::Any => false,
                    }
                {
                    match &assignment.transport {
                        VpnDnsTransport::Wireguard => {
                            contract.delivery_status = "wireguard_last_applied";
                            contract.delivery_last_applied_matches_intent = true;
                            contract.delivery_reason = "The HomeKhelper WireGuard provider last applied this matching assignment. Live tunnel state is not probed by vpn.dns.";
                        }
                        VpnDnsTransport::Openvpn => {
                            contract.delivery_status = "openvpn_last_applied";
                            contract.delivery_last_applied_matches_intent = true;
                            contract.delivery_reason = "The HomeKhelper OpenVPN provider last applied this matching assignment. Live tunnel state is not probed by vpn.dns.";
                        }
                        VpnDnsTransport::Tailnet => {
                            contract.delivery_status = "tailnet_local_last_applied";
                            contract.delivery_last_applied_matches_intent = true;
                            contract.delivery_reason = "The local Tailnet provider last applied this matching split-DNS assignment to tailscale0. Live link state is not probed by vpn.dns.";
                        }
                        VpnDnsTransport::Any => {}
                    }
                }
                if assignment.transport == VpnDnsTransport::Tailnet {
                    if tailnet_transition_pending {
                        contract.delivery_status = "tailnet_local_recovery_required";
                        contract.delivery_last_applied_matches_intent = false;
                        contract.delivery_recovery_required = true;
                        contract.delivery_reason = "A local Tailnet DNS transition is incomplete in SQLite. The helper keeps a root-owned ownership ledger whenever it has applied DNS; retry apply or clear to reconcile.";
                    }
                    if tailscale_enabled {
                        if tailscale_state
                            .last_applied
                            .get(&assignment.domain)
                            == Some(&assignment.resolvers)
                        {
                            contract.delivery_status = "tailscale_control_plane_applied";
                            contract.delivery_applied = true;
                            contract.delivery_last_applied_matches_intent = true;
                            contract.delivery_reason = "The Tailscale provider last verified these split-DNS values in the control plane.";
                        } else if !contract.delivery_last_applied_matches_intent
                            && !tailnet_transition_pending
                        {
                            contract.delivery_status = "tailnet_local_apply_required";
                            contract.delivery_reason = "Explicitly apply this assignment to the local tailscale0 link or, separately, use the configured control-plane provider.";
                        }
                    } else if !contract.delivery_last_applied_matches_intent
                        && !tailnet_transition_pending
                    {
                        contract.delivery_status = "tailnet_local_apply_required";
                        contract.delivery_reason = "Explicitly apply local DNS to the verified tailscale0 link; the optional control-plane provider is separate.";
                    }
                }
                let contract = serde_json::to_value(contract)?;
                if let (Some(value), Some(contract)) = (value.as_object_mut(), contract.as_object())
                {
                    value.extend(contract.clone());
                }
                Ok(value)
            })
            .collect()
    }
}

#[async_trait]
impl Plugin for VpnDnsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.dns".into(),
            name: "VPN DNS bridge".into(),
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
            .map_err(|_| anyhow!("VPN DNS state lock poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/vpn/dns".into(),
            title: "VPN DNS".into(),
            icon: "globe".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation { id: "list".into(), title: "List VPN DNS assignments".into(), description: "List desired private split-DNS assignments with their provider, scope, last-apply match, and live-state limits.".into(), kind: OperationKind::Query, capability: "vpn.dns.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "upsert".into(), title: "Create or update VPN DNS assignment".into(), description: "Persist validated private-DNS intent; this does not apply it. WireGuard and OpenVPN require an exact managed tunnel binding. Tailnet assignments can be applied explicitly to the verified local tailscale0 link; the optional control-plane provider remains a separate operation. The list operation compares intent to the last successful provider apply but does not probe live tunnel state.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({"id":"home","domain":"home.example.test","resolvers":["100.64.0.53"],"transport":"tailnet"}) },
            PluginOperation { id: "configure_tailscale".into(), title: "Configure Tailscale DNS provider".into(), description: "Explicitly enable Tailscale split-DNS delivery for one validated tailnet domain. Store the OAuth client secret in SecretStore and provide its opaque key reference plus the non-secret client ID here. The provider requests a short-lived OAuth token with exactly the dns scope. Headscale is not configured by this operation.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({"enabled":true,"tailnet_domain":"example.com","oauth_client_id":"example-client-id","client_secret_key":"tailscale-dns-client-secret"}) },
            PluginOperation { id: "apply_tailscale".into(), title: "Apply Tailscale split-DNS assignments".into(), description: "Read, patch and verify only HomeKhelper-managed split-DNS domains in the configured Tailscale tailnet. Existing unrelated entries are preserved; conflicting external edits fail closed. Requires authorization to use the referenced SecretStore token.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply_tailnet_local".into(), title: "Apply local Tailnet split DNS".into(), description: "Apply all stored Tailnet DNS assignments to the verified local tailscale0 link through the privileged helper. This changes only per-link systemd-resolved settings, never global DNS or the Tailnet control plane.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "clear_tailnet_local".into(), title: "Clear local Tailnet split DNS".into(), description: "Restore the exact per-link resolver and domain snapshot saved before the HomeKhelper Tailnet apply. It fails closed if the Tailnet identity or current managed link settings changed.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "remove".into(), title: "Remove VPN DNS assignment".into(), description: "Remove one desired private-DNS assignment.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({"id":"home"}) },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" if input == &serde_json::json!({}) => Ok("plugin:vpn.dns".into()),
            "configure_tailscale" => {
                let config: TailscaleDnsConfig = serde_json::from_value(input.clone())?;
                config.validate()?;
                Ok("plugin:vpn.dns".into())
            }
            "apply_tailscale" if input == &serde_json::json!({}) => Ok("plugin:vpn.dns".into()),
            "apply_tailnet_local" | "clear_tailnet_local" if input == &serde_json::json!({}) => {
                Ok("plugin:vpn.dns".into())
            }
            "upsert" => {
                let assignment: VpnDnsAssignment = serde_json::from_value(input.clone())?;
                validate_assignment(&assignment)?;
                Ok(format!("vpn-dns:{}", assignment.id))
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !valid_id(id) {
                    bail!("VPN DNS assignment identifier is invalid")
                }
                Ok(format!("vpn-dns:{id}"))
            }
            _ => bail!("unknown VPN DNS operation"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" if input == serde_json::json!({}) => {
                Ok(serde_json::to_value(self.delivery_status()?)?)
            }
            "upsert" => {
                let assignment: VpnDnsAssignment = serde_json::from_value(input)?;
                validate_assignment(&assignment)?;
                if self.list()?.len() >= MAX_ASSIGNMENTS
                    && self.store()?.get(NAMESPACE, &assignment.id)?.is_none()
                {
                    bail!("VPN DNS assignment limit reached")
                }
                self.store()?.put(
                    NAMESPACE,
                    &assignment.id,
                    &serde_json::to_string(&assignment)?,
                )?;
                Ok(serde_json::to_value(assignment)?)
            }
            "configure_tailscale" => {
                let config: TailscaleDnsConfig = serde_json::from_value(input)?;
                config.validate()?;
                self.store()?.put(
                    CONFIG_NAMESPACE,
                    CONFIG_KEY,
                    &serde_json::to_string(&config)?,
                )?;
                Ok(serde_json::json!({
                    "configured": true,
                    "enabled": config.enabled,
                    "provider": "tailscale",
                    "tailnet_domain": config.tailnet_domain,
                    "oauth_client_id": config.oauth_client_id,
                    "client_secret_key": config.client_secret_key,
                }))
            }
            "apply_tailscale" if input == serde_json::json!({}) => {
                bail!("Tailscale DNS apply requires an authorized invocation context")
            }
            "apply_tailnet_local" | "clear_tailnet_local" if input == serde_json::json!({}) => {
                bail!("local Tailnet DNS apply requires an authorized invocation context")
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !valid_id(id) {
                    bail!("VPN DNS assignment identifier is invalid")
                }
                let state = self.store()?;
                let keep_tailnet_delivery = state
                    .get(APPLIED_NAMESPACE, id)?
                    .map(|raw| serde_json::from_str::<AppliedTransportAssignment>(&raw))
                    .transpose()?
                    .is_some_and(|record| {
                        record.transport == VpnDnsTransport::Tailnet
                            && record.interface_id == "tailscale0"
                    });
                state.delete(NAMESPACE, id)?;
                if !keep_tailnet_delivery {
                    state.delete(APPLIED_NAMESPACE, id)?;
                }
                Ok(serde_json::json!({"removed": id}))
            }
            _ => bail!("unknown VPN DNS operation"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        match operation {
            "apply_tailscale" => self.apply_tailscale(&context).await,
            "apply_tailnet_local" if input == serde_json::json!({}) => {
                self.apply_tailnet_local().await
            }
            "clear_tailnet_local" if input == serde_json::json!({}) => {
                self.clear_tailnet_local().await
            }
            _ => self.invoke(operation, input).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_auth::Subject;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::InvocationAuthorizer;
    use homekhelper_secrets::{SecretBackendKind, SecretStore};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct TestSecrets {
        value: Vec<u8>,
        reads: Mutex<usize>,
    }

    #[async_trait]
    impl SecretStore for TestSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::Unavailable
        }

        async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
            bail!("unused")
        }

        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            assert_eq!(namespace, SECRET_NAMESPACE);
            assert_eq!(key, "test-client-secret");
            *self.reads.lock().unwrap() += 1;
            Ok(Some(self.value.clone()))
        }

        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            bail!("unused")
        }
    }

    struct AllowSecret(bool);

    #[async_trait]
    impl InvocationAuthorizer for AllowSecret {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(self.0
                && resource == "secret:vpn.dns.tailscale/test-client-secret"
                && action == "secret.use")
        }
    }

    fn invocation(allow: bool) -> InvocationContext {
        InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowSecret(allow)))
    }

    #[derive(Default)]
    struct FakeTailscaleApi {
        current: Mutex<BTreeMap<String, Vec<IpAddr>>>,
        patches: Mutex<Vec<BTreeMap<String, Option<Vec<IpAddr>>>>>,
        fail_after_patch: bool,
        token_exchanges: Mutex<usize>,
    }

    #[async_trait]
    impl TailscaleDnsApi for FakeTailscaleApi {
        async fn exchange_token(
            &self,
            client_id: &str,
            client_secret: &str,
        ) -> Result<Zeroizing<String>> {
            assert_eq!(client_id, "test-client-id");
            assert_eq!(client_secret, "tskey-client-test-secret");
            *self.token_exchanges.lock().unwrap() += 1;
            Ok(Zeroizing::new("tskey-test-access-token".into()))
        }

        async fn get_split_dns(&self, _: &str, _: &str) -> Result<BTreeMap<String, Vec<IpAddr>>> {
            Ok(self.current.lock().unwrap().clone())
        }

        async fn patch_split_dns(
            &self,
            _: &str,
            _: &str,
            changes: &BTreeMap<String, Option<Vec<IpAddr>>>,
        ) -> Result<()> {
            self.patches.lock().unwrap().push(changes.clone());
            let mut current = self.current.lock().unwrap();
            for (domain, value) in changes {
                match value {
                    Some(value) => {
                        current.insert(domain.clone(), value.clone());
                    }
                    None => {
                        current.remove(domain);
                    }
                }
            }
            if self.fail_after_patch && self.patches.lock().unwrap().len() == 1 {
                bail!("injected lost acknowledgement")
            }
            Ok(())
        }
    }

    fn tailscale_config() -> TailscaleDnsConfig {
        TailscaleDnsConfig {
            enabled: true,
            tailnet_domain: "example.com".into(),
            oauth_client_id: "test-client-id".into(),
            client_secret_key: "test-client-secret".into(),
        }
    }

    async fn initialized_plugin(
        secrets: Arc<TestSecrets>,
        api: Arc<dyn TailscaleDnsApi>,
    ) -> VpnDnsPlugin {
        let plugin = VpnDnsPlugin::with_secret_store_and_api(secrets, api);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
    }

    async fn configure_and_add(plugin: &VpnDnsPlugin) {
        plugin
            .invoke(
                "configure_tailscale",
                serde_json::to_value(tailscale_config()).unwrap(),
            )
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(assignment()).unwrap())
            .await
            .unwrap();
    }

    async fn read_request(stream: &mut tokio::net::TcpStream) -> Result<(String, Vec<u8>)> {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                bail!("client closed before a complete HTTP request")
            }
            bytes.extend_from_slice(&chunk[..read]);
            let Some(header_end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
                if bytes.len() > MAX_RESPONSE_BYTES {
                    bail!("test request headers exceed bound")
                }
                continue;
            };
            let header_end = header_end + 4;
            let headers = String::from_utf8(bytes[..header_end].to_vec())?;
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if content_length > MAX_RESPONSE_BYTES {
                bail!("test request body exceeds bound")
            }
            if bytes.len() >= header_end + content_length {
                return Ok((
                    headers,
                    bytes[header_end..header_end + content_length].to_vec(),
                ));
            }
        }
    }

    fn assignment() -> VpnDnsAssignment {
        VpnDnsAssignment {
            id: "home".into(),
            domain: "home.example.test".into(),
            resolvers: vec!["100.64.0.53".parse().unwrap()],
            transport: VpnDnsTransport::Tailnet,
            interface_id: None,
        }
    }

    fn wireguard_assignment(id: &str) -> VpnDnsAssignment {
        VpnDnsAssignment {
            id: id.into(),
            domain: format!("{id}.example.test"),
            resolvers: vec!["10.0.0.53".parse().unwrap()],
            transport: VpnDnsTransport::Wireguard,
            interface_id: Some("wg-home".into()),
        }
    }

    #[test]
    fn transport_delivery_replacement_is_atomic_when_sqlite_fails() {
        let state = StateStore::open(":memory:").unwrap();
        let previous = wireguard_assignment("previous");
        record_transport_delivery(
            &state,
            VpnDnsTransport::Wireguard,
            "wg-home",
            std::slice::from_ref(&previous),
        )
        .unwrap();

        state
            .transaction(|transaction| {
                transaction.execute_batch(
                    r#"CREATE TRIGGER fail_new_vpn_dns_marker
                    BEFORE INSERT ON kv
                    WHEN NEW.namespace='vpn.dns.applied-assignments' AND NEW.key='next'
                    BEGIN SELECT RAISE(ABORT, 'injected marker write failure'); END;"#,
                )?;
                Ok(())
            })
            .unwrap();

        let next = wireguard_assignment("next");
        assert!(
            record_transport_delivery(
                &state,
                VpnDnsTransport::Wireguard,
                "wg-home",
                std::slice::from_ref(&next),
            )
            .is_err()
        );

        let retained: AppliedTransportAssignment =
            serde_json::from_str(&state.get(APPLIED_NAMESPACE, "previous").unwrap().unwrap())
                .unwrap();
        assert_eq!(retained.assignment, previous);
        assert!(state.get(APPLIED_NAMESPACE, "next").unwrap().is_none());
    }

    #[test]
    fn transport_delivery_rejects_duplicate_ids_before_writing_markers() {
        let state = StateStore::open(":memory:").unwrap();
        let duplicate = wireguard_assignment("duplicate");
        assert!(
            record_transport_delivery(
                &state,
                VpnDnsTransport::Wireguard,
                "wg-home",
                &[duplicate.clone(), duplicate],
            )
            .is_err()
        );
        assert!(state.list(APPLIED_NAMESPACE).unwrap().is_empty());
    }

    #[derive(Default)]
    struct FakeTailnetLinkDnsApplier {
        applied: std::sync::Mutex<Vec<TailnetDnsApply>>,
        clears: std::sync::Mutex<usize>,
        fail_apply: std::sync::Mutex<bool>,
        fail_clear: std::sync::Mutex<bool>,
    }

    #[async_trait]
    impl TailnetLinkDnsApplier for FakeTailnetLinkDnsApplier {
        async fn apply(&self, settings: TailnetDnsApply) -> Result<()> {
            if std::mem::take(&mut *self.fail_apply.lock().unwrap()) {
                bail!("injected local Tailnet apply failure")
            }
            self.applied.lock().unwrap().push(settings);
            Ok(())
        }

        async fn clear(&self) -> Result<()> {
            if std::mem::take(&mut *self.fail_clear.lock().unwrap()) {
                bail!("injected local Tailnet clear failure")
            }
            *self.clears.lock().unwrap() += 1;
            Ok(())
        }
    }

    #[tokio::test]
    async fn local_tailnet_apply_uses_all_assignments_and_tracks_exact_intent() {
        let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
        let plugin = VpnDnsPlugin {
            tailnet_link_applier: Some(applier.clone()),
            ..VpnDnsPlugin::default()
        };
        let state = StateStore::open(":memory:").unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();

        let first = assignment();
        let mut second = first.clone();
        second.id = "media".into();
        second.domain = "media.example.test".into();
        second.resolvers = vec!["100.64.0.54".parse().unwrap()];
        for item in [&first, &second] {
            plugin
                .invoke("upsert", serde_json::to_value(item).unwrap())
                .await
                .unwrap();
        }

        plugin.apply_tailnet_local().await.unwrap();
        {
            let applied = applier.applied.lock().unwrap();
            assert_eq!(applied.len(), 1);
            assert_eq!(applied[0].resolvers.len(), 2);
            assert_eq!(
                applied[0].domains,
                ["~home.example.test", "~media.example.test"]
            );
        }
        for id in ["home", "media"] {
            let record: AppliedTransportAssignment =
                serde_json::from_str(&state.get(APPLIED_NAMESPACE, id).unwrap().unwrap()).unwrap();
            assert_eq!(record.transport, VpnDnsTransport::Tailnet);
            assert_eq!(record.interface_id, "tailscale0");
        }

        let pending = tailnet_delivery_records(
            &[first.clone(), second.clone()],
            AppliedDeliveryState::Applying,
        )
        .unwrap();
        replace_tailnet_delivery_records(&state, &pending).unwrap();
        let pending_status = plugin.delivery_status().unwrap();
        let home_status = pending_status
            .iter()
            .find(|item| item["id"] == "home")
            .unwrap();
        assert_eq!(
            home_status["delivery_status"],
            "tailnet_local_recovery_required"
        );
        assert_eq!(home_status["delivery_recovery_required"], true);
        replace_tailnet_delivery_records(
            &state,
            &tailnet_delivery_records(
                &[first.clone(), second.clone()],
                AppliedDeliveryState::Applied,
            )
            .unwrap(),
        )
        .unwrap();

        let mut edited = first.clone();
        edited.resolvers = vec!["100.64.0.55".parse().unwrap()];
        plugin
            .invoke("upsert", serde_json::to_value(edited).unwrap())
            .await
            .unwrap();
        let status = plugin.delivery_status().unwrap();
        assert_eq!(
            status.iter().find(|item| item["id"] == "home").unwrap()["delivery_status"],
            "tailnet_local_apply_required"
        );

        plugin.clear_tailnet_local().await.unwrap();
        assert_eq!(*applier.clears.lock().unwrap(), 1);
        assert!(state.get(APPLIED_NAMESPACE, "home").unwrap().is_none());
        assert!(state.get(APPLIED_NAMESPACE, "media").unwrap().is_none());
    }

    #[tokio::test]
    async fn local_tailnet_marker_transitions_precede_helper_mutations() {
        let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
        let plugin = VpnDnsPlugin {
            tailnet_link_applier: Some(applier.clone()),
            ..VpnDnsPlugin::default()
        };
        let state = StateStore::open(":memory:").unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(assignment()).unwrap())
            .await
            .unwrap();

        *applier.fail_apply.lock().unwrap() = true;
        assert!(plugin.apply_tailnet_local().await.is_err());
        assert!(read_tailnet_delivery_records(&state).unwrap().is_empty());
        assert!(applier.applied.lock().unwrap().is_empty());

        plugin.apply_tailnet_local().await.unwrap();
        *applier.fail_clear.lock().unwrap() = true;
        assert!(plugin.clear_tailnet_local().await.is_err());
        let status = plugin.delivery_status().unwrap();
        assert_eq!(status[0]["delivery_status"], "tailnet_local_last_applied");
        assert_eq!(status[0]["delivery_recovery_required"], false);
    }

    #[tokio::test]
    async fn removing_last_tailnet_intent_keeps_marker_until_helper_clear_succeeds() {
        let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
        let plugin = VpnDnsPlugin {
            tailnet_link_applier: Some(applier.clone()),
            ..VpnDnsPlugin::default()
        };
        let state = StateStore::open(":memory:").unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(assignment()).unwrap())
            .await
            .unwrap();
        plugin.apply_tailnet_local().await.unwrap();

        plugin
            .invoke("remove", serde_json::json!({"id":"home"}))
            .await
            .unwrap();
        assert!(state.get(NAMESPACE, "home").unwrap().is_none());
        assert!(state.get(APPLIED_NAMESPACE, "home").unwrap().is_some());

        *applier.fail_clear.lock().unwrap() = true;
        assert!(plugin.clear_tailnet_local().await.is_err());
        let retained: AppliedTransportAssignment =
            serde_json::from_str(&state.get(APPLIED_NAMESPACE, "home").unwrap().unwrap()).unwrap();
        assert_eq!(retained.delivery_state, AppliedDeliveryState::Applied);

        plugin.clear_tailnet_local().await.unwrap();
        assert!(state.get(APPLIED_NAMESPACE, "home").unwrap().is_none());
    }

    #[tokio::test]
    async fn sqlite_failure_after_tailnet_apply_compensates_and_keeps_recovery_visible() {
        let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
        let plugin = VpnDnsPlugin {
            tailnet_link_applier: Some(applier.clone()),
            ..VpnDnsPlugin::default()
        };
        let state = StateStore::open(":memory:").unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(assignment()).unwrap())
            .await
            .unwrap();
        state
            .transaction(|transaction| {
                transaction.execute_batch(
                    r#"CREATE TRIGGER fail_tailnet_applied_marker
                    BEFORE INSERT ON kv
                    WHEN NEW.namespace='vpn.dns.applied-assignments'
                    AND instr(NEW.value, '"delivery_state":"applied"') > 0
                    BEGIN SELECT RAISE(ABORT, 'injected applied marker failure'); END;"#,
                )?;
                Ok(())
            })
            .unwrap();

        *applier.fail_clear.lock().unwrap() = true;
        assert!(plugin.apply_tailnet_local().await.is_err());
        assert_eq!(*applier.clears.lock().unwrap(), 0);
        assert_eq!(
            read_tailnet_delivery_records(&state)
                .unwrap()
                .iter()
                .map(|(_, record)| record.delivery_state)
                .collect::<Vec<_>>(),
            [AppliedDeliveryState::Applying]
        );
        let status = plugin.delivery_status().unwrap();
        assert_eq!(status[0]["delivery_recovery_required"], true);
    }

    #[tokio::test]
    async fn sqlite_failure_after_tailnet_clear_never_reports_dns_as_applied() {
        let applier = Arc::new(FakeTailnetLinkDnsApplier::default());
        let plugin = VpnDnsPlugin {
            tailnet_link_applier: Some(applier.clone()),
            ..VpnDnsPlugin::default()
        };
        let state = StateStore::open(":memory:").unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(assignment()).unwrap())
            .await
            .unwrap();
        plugin.apply_tailnet_local().await.unwrap();
        state
            .transaction(|transaction| {
                transaction.execute_batch(
                    r#"CREATE TRIGGER fail_tailnet_cleared_marker
                    BEFORE DELETE ON kv
                    WHEN OLD.namespace='vpn.dns.applied-assignments'
                    AND instr(OLD.value, '"delivery_state":"clearing"') > 0
                    BEGIN SELECT RAISE(ABORT, 'injected clear marker failure'); END;"#,
                )?;
                Ok(())
            })
            .unwrap();

        assert!(plugin.clear_tailnet_local().await.is_err());
        let status = plugin.delivery_status().unwrap();
        assert_eq!(
            status[0]["delivery_status"],
            "tailnet_local_recovery_required"
        );
        assert_eq!(status[0]["delivery_last_applied_matches_intent"], false);
        assert_eq!(status[0]["delivery_recovery_required"], true);
    }

    #[test]
    fn rejects_unsafe_dns_assignments() {
        let mut value = assignment();
        value.domain = ".example.test".into();
        assert!(validate_assignment(&value).is_err());
        let mut value = assignment();
        value.resolvers = vec!["0.0.0.0".parse().unwrap()];
        assert!(validate_assignment(&value).is_err());
        let mut value = assignment();
        value.resolvers.push("100.64.0.53".parse().unwrap());
        assert!(validate_assignment(&value).is_err());
        let mut value = assignment();
        value.resolvers.extend([
            "100.64.0.54".parse::<IpAddr>().unwrap(),
            "100.64.0.53".parse::<IpAddr>().unwrap(),
        ]);
        assert!(validate_assignment(&value).is_err());
    }

    #[tokio::test]
    async fn persists_only_validated_intent() {
        let plugin = VpnDnsPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(assignment()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["id"],
            "home"
        );
        assert!(plugin
            .operation_resource(
                "upsert",
                &serde_json::json!({"id":"bad value","domain":"home.example.test","resolvers":["100.64.0.53"],"transport":"tailnet"}),
            )
            .is_err());
    }

    #[tokio::test]
    async fn delivery_status_marks_pending_and_provider_consumed_transports_explicitly() {
        let plugin = VpnDnsPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        for (id, transport, interface_id) in [
            ("tailnet", VpnDnsTransport::Tailnet, None),
            ("openvpn", VpnDnsTransport::Openvpn, None),
            ("openvpn-bound", VpnDnsTransport::Openvpn, Some("laptop")),
            ("wg-unbound", VpnDnsTransport::Wireguard, None),
            ("wg-bound", VpnDnsTransport::Wireguard, Some("wg0")),
        ] {
            let mut value = assignment();
            value.id = id.into();
            value.transport = transport;
            value.interface_id = interface_id.map(str::to_owned);
            plugin
                .invoke("upsert", serde_json::to_value(value).unwrap())
                .await
                .unwrap();
        }
        let status = plugin.invoke("list", serde_json::json!({})).await.unwrap();
        let status_for = |id: &str| {
            status
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["id"] == id)
                .unwrap()["delivery_status"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(status_for("tailnet"), "tailnet_local_apply_required");
        assert_eq!(status_for("openvpn"), "pending_interface_binding");
        assert_eq!(status_for("openvpn-bound"), "openvpn_apply_required");
        assert_eq!(status_for("wg-unbound"), "pending_interface_binding");
        assert_eq!(status_for("wg-bound"), "wireguard_apply_required");

        let tailnet = status
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "tailnet")
            .unwrap();
        assert_eq!(tailnet["required_provider_id"], "vpn.tailnet");
        assert_eq!(tailnet["delivery_scope"], "managed_interface");
        assert_eq!(tailnet["delivery_applied"], false);
        assert!(
            tailnet["delivery_reason"]
                .as_str()
                .unwrap()
                .contains("tailscale0")
        );
    }

    #[tokio::test]
    async fn delivery_status_reports_last_provider_apply_without_claiming_live_tunnel_state() {
        let state = StateStore::open(":memory:").unwrap();
        let plugin = VpnDnsPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let mut wireguard = assignment();
        wireguard.id = "wg-home".into();
        wireguard.transport = VpnDnsTransport::Wireguard;
        wireguard.interface_id = Some("wg-home".into());
        let mut openvpn = assignment();
        openvpn.id = "ovpn-laptop".into();
        openvpn.transport = VpnDnsTransport::Openvpn;
        openvpn.interface_id = Some("laptop".into());
        for item in [&wireguard, &openvpn] {
            state
                .put(NAMESPACE, &item.id, &serde_json::to_string(item).unwrap())
                .unwrap();
        }
        record_transport_delivery(
            &state,
            VpnDnsTransport::Wireguard,
            "wg-home",
            std::slice::from_ref(&wireguard),
        )
        .unwrap();
        record_transport_delivery(
            &state,
            VpnDnsTransport::Openvpn,
            "laptop",
            std::slice::from_ref(&openvpn),
        )
        .unwrap();

        let status = plugin.delivery_status().unwrap();
        for (id, expected_status) in [
            ("wg-home", "wireguard_last_applied"),
            ("ovpn-laptop", "openvpn_last_applied"),
        ] {
            let item = status.iter().find(|item| item["id"] == id).unwrap();
            assert_eq!(item["delivery_status"], expected_status);
            assert_eq!(item["delivery_last_applied_matches_intent"], true);
            assert_eq!(item["delivery_applied"], false);
            assert!(
                item["delivery_reason"]
                    .as_str()
                    .unwrap()
                    .contains("not probed")
            );
        }

        wireguard.resolvers = vec!["100.64.0.54".parse().unwrap()];
        state
            .put(
                NAMESPACE,
                &wireguard.id,
                &serde_json::to_string(&wireguard).unwrap(),
            )
            .unwrap();
        let status = plugin.delivery_status().unwrap();
        let wireguard_status = status.iter().find(|item| item["id"] == "wg-home").unwrap();
        assert_eq!(
            wireguard_status["delivery_status"],
            "wireguard_apply_required"
        );
        assert_eq!(
            wireguard_status["delivery_last_applied_matches_intent"],
            false
        );

        plugin
            .invoke("remove", serde_json::json!({"id":"wg-home"}))
            .await
            .unwrap();
        assert!(state.get(APPLIED_NAMESPACE, "wg-home").unwrap().is_none());
    }

    #[test]
    fn tailnet_contract_requires_explicit_local_link_application() {
        let contract = delivery_contract(&assignment());

        assert_eq!(contract.delivery_status, "tailnet_local_apply_required");
        assert_eq!(contract.required_provider_id, "vpn.tailnet");
        assert_eq!(contract.delivery_scope, "managed_interface");
        assert!(!contract.delivery_applied);
        assert!(contract.delivery_reason.contains("tailscale0"));
    }

    #[test]
    fn tailscale_provider_configuration_is_strict_and_explicit() {
        assert!(tailscale_config().validate().is_ok());
        let mut invalid = tailscale_config();
        invalid.tailnet_domain = "https://attacker.test".into();
        assert!(invalid.validate().is_err());
        let mut invalid = tailscale_config();
        invalid.client_secret_key = "../../token".into();
        assert!(invalid.validate().is_err());
        let pending = delivery_contract(&assignment());
        assert_eq!(pending.delivery_status, "tailnet_local_apply_required");
    }

    #[test]
    fn oauth_response_must_grant_exact_dns_scope_and_short_lived_bearer_token() {
        let token = TailscaleOAuthToken {
            access_token: "tskey-access".into(),
            token_type: "Bearer".into(),
            expires_in: 3600,
            scope: "dns".into(),
        };
        assert_eq!(&*validate_oauth_token(token).unwrap(), "tskey-access");

        let overbroad = TailscaleOAuthToken {
            access_token: "tskey-access".into(),
            token_type: "Bearer".into(),
            expires_in: 3600,
            scope: "all".into(),
        };
        assert!(validate_oauth_token(overbroad).is_err());
    }

    #[tokio::test]
    async fn tailscale_apply_preserves_unrelated_settings_and_removes_only_owned_entry() {
        let unrelated_resolver = "1.1.1.1".parse().unwrap();
        let api = Arc::new(FakeTailscaleApi::default());
        api.current
            .lock()
            .unwrap()
            .insert("unrelated.example".into(), vec![unrelated_resolver]);
        let secrets = Arc::new(TestSecrets {
            value: b"tskey-client-test-secret".to_vec(),
            reads: Mutex::new(0),
        });
        let plugin = initialized_plugin(secrets.clone(), api.clone()).await;
        configure_and_add(&plugin).await;

        let result = plugin
            .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(true))
            .await
            .unwrap();
        assert_eq!(result["applied"], true);
        assert_eq!(result["modified"], 1);
        assert_eq!(
            api.current.lock().unwrap().get("home.example.test"),
            Some(&vec!["100.64.0.53".parse().unwrap()])
        );
        assert_eq!(
            api.current.lock().unwrap().get("unrelated.example"),
            Some(&vec![unrelated_resolver])
        );
        let status = plugin.invoke("list", serde_json::json!({})).await.unwrap();
        assert_eq!(
            status[0]["delivery_status"],
            "tailscale_control_plane_applied"
        );
        assert_eq!(status[0]["delivery_applied"], true);

        plugin
            .invoke("remove", serde_json::json!({"id":"home"}))
            .await
            .unwrap();
        plugin
            .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(true))
            .await
            .unwrap();
        let current = api.current.lock().unwrap();
        assert!(!current.contains_key("home.example.test"));
        assert_eq!(
            current.get("unrelated.example"),
            Some(&vec![unrelated_resolver])
        );
        assert_eq!(*secrets.reads.lock().unwrap(), 2);
        assert_eq!(*api.token_exchanges.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn denied_secret_use_never_reads_secret_or_contacts_tailscale() {
        let api = Arc::new(FakeTailscaleApi::default());
        let secrets = Arc::new(TestSecrets {
            value: b"tskey-client-test-secret".to_vec(),
            reads: Mutex::new(0),
        });
        let plugin = initialized_plugin(secrets.clone(), api.clone()).await;
        configure_and_add(&plugin).await;

        assert!(
            plugin
                .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(false))
                .await
                .is_err()
        );
        assert_eq!(*secrets.reads.lock().unwrap(), 0);
        assert!(api.patches.lock().unwrap().is_empty());
        assert_eq!(*api.token_exchanges.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn lost_tailscale_patch_acknowledgement_compensates_prior_state() {
        let api = Arc::new(FakeTailscaleApi {
            fail_after_patch: true,
            ..FakeTailscaleApi::default()
        });
        let secrets = Arc::new(TestSecrets {
            value: b"tskey-client-test-secret".to_vec(),
            reads: Mutex::new(0),
        });
        let plugin = initialized_plugin(secrets, api.clone()).await;
        configure_and_add(&plugin).await;

        assert!(
            plugin
                .invoke_with_context("apply_tailscale", serde_json::json!({}), invocation(true))
                .await
                .is_err()
        );
        assert!(
            !api.current
                .lock()
                .unwrap()
                .contains_key("home.example.test")
        );
        assert_eq!(api.patches.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn http_provider_uses_fixed_api_route_and_bounded_loopback_test_origin() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut remote = BTreeMap::<String, Vec<IpAddr>>::new();
            remote.insert("unrelated.example".into(), vec!["1.1.1.1".parse().unwrap()]);
            for expected_method in ["POST", "GET", "PATCH", "GET"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (headers, body) = read_request(&mut stream).await.unwrap();
                assert!(headers.starts_with(&format!("{expected_method} ")));
                if expected_method == "POST" {
                    assert!(headers.contains("/api/v2/oauth/token "));
                    let form = String::from_utf8(body.clone()).unwrap();
                    assert!(form.contains("scope=dns"));
                    assert!(form.contains("grant_type=client_credentials"));
                } else {
                    assert!(headers.contains("/api/v2/tailnet/example.com/dns/split-dns "));
                    assert!(
                        headers
                            .to_ascii_lowercase()
                            .contains("authorization: bearer ")
                    );
                }
                if expected_method == "PATCH" {
                    let changes: BTreeMap<String, Option<Vec<IpAddr>>> =
                        serde_json::from_slice(&body).unwrap();
                    for (domain, value) in changes {
                        match value {
                            Some(value) => {
                                remote.insert(domain, value);
                            }
                            None => {
                                remote.remove(&domain);
                            }
                        }
                    }
                }
                let body = if expected_method == "POST" {
                    br#"{"access_token":"tskey-test-access-token","token_type":"Bearer","expires_in":3600,"scope":"dns"}"#.to_vec()
                } else {
                    serde_json::to_vec(&remote).unwrap()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        let api = HttpTailscaleDnsApi::for_test_loopback(&format!("http://{address}")).unwrap();
        let token = api
            .exchange_token("test-client-id", "tskey-client-test-secret")
            .await
            .unwrap();
        let before = api.get_split_dns(&token, "example.com").await.unwrap();
        assert!(before.contains_key("unrelated.example"));
        let changes = BTreeMap::from([(
            "home.example.test".into(),
            Some(vec!["100.64.0.53".parse().unwrap()]),
        )]);
        api.patch_split_dns(&token, "example.com", &changes)
            .await
            .unwrap();
        let after = api.get_split_dns(&token, "example.com").await.unwrap();
        assert!(after.contains_key("unrelated.example"));
        assert!(after.contains_key("home.example.test"));
        server.await.unwrap();

        assert!(HttpTailscaleDnsApi::for_test_loopback("http://example.test").is_err());
        assert!(HttpTailscaleDnsApi::for_test_loopback("https://127.0.0.1").is_err());
    }
}
