//! Explicitly configured PCP v2 port mapping provider.
//!
//! This provider has no gateway discovery or background task. It manages only a single TCP
//! 443 mapping per HomeKhelper exposure, using a stable PCP nonce and a one-hour lease. The
//! caller must explicitly opt in and provide the exact private gateway, local client address,
//! and stable owner identifier.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_module_external_exposure::{
    NatLeaseState, NatLeaseStatus, NatProvider, PortForward, TransportProtocol,
    is_public_unicast_ipv4,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::net::UdpSocket;

const STATE_NAMESPACE: &str = "network.nat-pcp";
const STATE_KEY: &str = "active-exposures";
const LEASE_STATE_KEY: &str = "lease-expirations";
const MAX_MANAGED_MAPPINGS: usize = 128;
const PCP_PORT: u16 = 5351;
const LEASE_SECONDS: u32 = 60 * 60;
const REQUEST_LEN: usize = 60;
const RESPONSE_LEN: usize = 60;
const PCP_VERSION: u8 = 2;
const PCP_MAP_OPCODE: u8 = 1;
const MAX_REQUEST_ATTEMPTS: usize = 2;

#[derive(Debug)]
struct PcpPublicAddressMismatch;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PcpLeaseRecord {
    expires_at_unix: Option<u64>,
    #[serde(default)]
    renewal_pending: bool,
}

impl std::fmt::Display for PcpPublicAddressMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PCP gateway mapped a different public address than the DNS target")
    }
}

impl std::error::Error for PcpPublicAddressMismatch {}

#[derive(Clone, Debug)]
pub struct PcpConfig {
    pub gateway: Ipv4Addr,
    pub client: Ipv4Addr,
    /// Stable installation-specific identifier (1–128 ASCII letters, digits, `-`, `_`).
    pub owner_id: String,
}

impl PcpConfig {
    pub fn from_environment() -> Result<Self> {
        let gateway = std::env::var("HOMEKHELPER_PCP_GATEWAY")
            .context("HOMEKHELPER_PCP_GATEWAY is required when PCP is enabled")?
            .parse::<Ipv4Addr>()
            .context("HOMEKHELPER_PCP_GATEWAY must be an exact IPv4 address")?;
        let client = std::env::var("HOMEKHELPER_PCP_CLIENT")
            .context("HOMEKHELPER_PCP_CLIENT is required when PCP is enabled")?
            .parse::<Ipv4Addr>()
            .context("HOMEKHELPER_PCP_CLIENT must be an exact IPv4 address")?;
        let owner_id = std::env::var("HOMEKHELPER_PCP_OWNER_ID")
            .context("HOMEKHELPER_PCP_OWNER_ID is required when PCP is enabled")?;
        Self::new(gateway, client, owner_id)
    }

    pub fn new(gateway: Ipv4Addr, client: Ipv4Addr, owner_id: String) -> Result<Self> {
        if !is_private_unicast(gateway) || !is_private_unicast(client) {
            bail!("PCP gateway and client must be exact RFC1918 unicast IPv4 addresses")
        }
        if gateway == client {
            bail!("PCP gateway and client addresses must be different")
        }
        if owner_id.is_empty()
            || owner_id.len() > 128
            || !owner_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("PCP owner identifier must be 1–128 ASCII letters, digits, '-' or '_'")
        }
        Ok(Self {
            gateway,
            client,
            owner_id,
        })
    }
}

pub struct PcpNatProvider {
    config: PcpConfig,
    state: StateStore,
    gateway_port: u16,
    timeout: Duration,
}

impl PcpNatProvider {
    pub fn new(config: PcpConfig, state: StateStore) -> Self {
        Self {
            config,
            state,
            gateway_port: PCP_PORT,
            timeout: Duration::from_secs(2),
        }
    }

    /// Test-only endpoint override. It accepts loopback only, so tests cannot contact a router.
    #[cfg(test)]
    fn for_loopback_test(config: PcpConfig, state: StateStore, port: u16) -> Self {
        Self {
            config,
            state,
            gateway_port: port,
            timeout: Duration::from_millis(25),
        }
    }

    async fn send_mapping(
        &self,
        exposure_id: &str,
        public_address: Ipv4Addr,
        delete: bool,
    ) -> Result<u32> {
        let socket = UdpSocket::bind((self.config.client, 0))
            .await
            .with_context(|| format!("bind PCP client address {}", self.config.client))?;
        socket
            .connect((self.config.gateway, self.gateway_port))
            .await
            .with_context(|| {
                format!("connect to configured PCP gateway {}", self.config.gateway)
            })?;

        let nonce = self.nonce(exposure_id);
        let request = encode_request(self.config.client, public_address, nonce, delete);
        let mut response = [0u8; RESPONSE_LEN + 1];
        for attempt in 0..MAX_REQUEST_ATTEMPTS {
            socket
                .send(&request)
                .await
                .context("send PCP MAP request")?;
            match tokio::time::timeout(self.timeout, socket.recv(&mut response)).await {
                Ok(received) => {
                    let received = received.context("receive PCP MAP response")?;
                    if received != RESPONSE_LEN {
                        bail!("PCP gateway returned an invalid response length")
                    }
                    return validate_response(&response[..received], nonce, public_address, delete);
                }
                Err(_) if attempt + 1 < MAX_REQUEST_ATTEMPTS => {
                    // MAP is idempotent for a stable nonce and port tuple. Retry once before
                    // reporting an ambiguous outcome; deleting immediately here could erase a
                    // previously active mapping when the first reply alone was lost.
                }
                Err(_) => bail!("timed out waiting for the configured PCP gateway after retry"),
            }
        }
        unreachable!("a PCP request attempt either returns or times out")
    }

    fn nonce(&self, exposure_id: &str) -> [u8; 12] {
        let mut digest = Sha256::new();
        digest.update(b"homekhelper-pcp-v1\0");
        digest.update(self.config.owner_id.as_bytes());
        digest.update(b"\0");
        digest.update(exposure_id.as_bytes());
        let hash = digest.finalize();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&hash[..12]);
        nonce
    }

    fn active_exposures(&self) -> Result<BTreeSet<String>> {
        let Some(raw) = self.state.get(STATE_NAMESPACE, STATE_KEY)? else {
            return Ok(BTreeSet::new());
        };
        let values: Vec<String> =
            serde_json::from_str(&raw).context("decode saved PCP mappings")?;
        if values.len() > MAX_MANAGED_MAPPINGS {
            bail!("saved PCP mapping inventory exceeds its limit")
        }
        let mut active = BTreeSet::new();
        for id in values {
            validate_exposure_id(&id)?;
            active.insert(id);
        }
        Ok(active)
    }

    fn store_active(&self, active: &BTreeSet<String>) -> Result<()> {
        let value = serde_json::to_string(active).context("encode PCP mapping state")?;
        self.state.put(STATE_NAMESPACE, STATE_KEY, &value)
    }

    fn lease_records(&self) -> Result<std::collections::BTreeMap<String, PcpLeaseRecord>> {
        let Some(raw) = self.state.get(STATE_NAMESPACE, LEASE_STATE_KEY)? else {
            return Ok(std::collections::BTreeMap::new());
        };
        let records: std::collections::BTreeMap<String, PcpLeaseRecord> =
            serde_json::from_str(&raw).context("decode saved PCP lease records")?;
        if records.len() > MAX_MANAGED_MAPPINGS {
            bail!("saved PCP lease inventory exceeds its limit")
        }
        for id in records.keys() {
            validate_exposure_id(id)?;
        }
        Ok(records)
    }

    fn store_lease_records(
        &self,
        records: &std::collections::BTreeMap<String, PcpLeaseRecord>,
    ) -> Result<()> {
        let value = serde_json::to_string(records).context("encode PCP lease records")?;
        self.state.put(STATE_NAMESPACE, LEASE_STATE_KEY, &value)
    }

    fn lease_status(&self) -> Result<Vec<NatLeaseStatus>> {
        let active = self.active_exposures()?;
        let records = self.lease_records()?;
        if records
            .keys()
            .any(|exposure_id| !active.contains(exposure_id))
        {
            bail!(
                "PCP lease inventory contains a record outside the managed mapping inventory; reconcile manually"
            )
        }
        let now = unix_time_seconds();
        Ok(active
            .into_iter()
            .map(|exposure_id| {
                let record = records.get(&exposure_id);
                let expires_at_unix = record.and_then(|record| record.expires_at_unix);
                let state = match record {
                    Some(record) if record.renewal_pending => NatLeaseState::ExpiryUnknown,
                    Some(_) if expires_at_unix.is_some_and(|expiration| expiration > now) => {
                        NatLeaseState::Active
                    }
                    Some(_) if expires_at_unix.is_some() => NatLeaseState::RenewalRequired,
                    _ => NatLeaseState::ExpiryUnknown,
                };
                NatLeaseStatus {
                    exposure_id,
                    expires_at_unix,
                    state,
                }
            })
            .collect())
    }

    async fn renew_mapping(&self, forward: PortForward) -> Result<NatLeaseStatus> {
        self.prepare(std::slice::from_ref(&forward))?;
        let exposure_id = forward.exposure_id.clone();
        if !self.active_exposures()?.contains(&exposure_id) {
            bail!("PCP mapping is not in the managed mapping inventory")
        }
        let mut records = self.lease_records()?;
        let current = records
            .get_mut(&exposure_id)
            .ok_or_else(|| anyhow::anyhow!("PCP mapping has no confirmed lease state"))?;
        if current.expires_at_unix.is_none() || current.renewal_pending {
            bail!("PCP mapping lease state is unknown; reconcile it manually first")
        }
        current.renewal_pending = true;
        self.store_lease_records(&records)?;

        let IpAddr::V4(public_address) = forward.public_address else {
            unreachable!("prepare rejects non-IPv4 PCP addresses")
        };
        let request_started_at = unix_time_seconds();
        let granted_lifetime =
            match self.send_mapping(&exposure_id, public_address, false).await {
                Ok(lifetime) => lifetime,
                Err(error) => {
                    if error.downcast_ref::<PcpPublicAddressMismatch>().is_some() {
                        let cleanup = self
                            .send_mapping(&exposure_id, Ipv4Addr::UNSPECIFIED, true)
                            .await;
                        return match cleanup {
                            Ok(_) => Err(error),
                            Err(cleanup) => Err(error
                                .context(format!("PCP mapping cleanup also failed: {cleanup:#}"))),
                        };
                    }
                    return Err(error);
                }
            };
        records.insert(
            exposure_id.clone(),
            PcpLeaseRecord {
                expires_at_unix: Some(
                    request_started_at.saturating_add(u64::from(granted_lifetime)),
                ),
                renewal_pending: false,
            },
        );
        self.store_lease_records(&records)?;
        self.lease_status()?
            .into_iter()
            .find(|status| status.exposure_id == exposure_id)
            .ok_or_else(|| anyhow::anyhow!("renewed PCP mapping disappeared from its inventory"))
    }
}

#[async_trait]
impl NatProvider for PcpNatProvider {
    fn prepare(&self, forwards: &[PortForward]) -> Result<()> {
        if forwards.len() > MAX_MANAGED_MAPPINGS {
            bail!("PCP mapping set exceeds its limit")
        }
        let mut desired = BTreeSet::new();
        for forward in forwards {
            validate_forward(forward, self.config.client)?;
            if !desired.insert(forward.exposure_id.clone()) {
                bail!("duplicate PCP exposure ID")
            }
        }
        Ok(())
    }

    async fn apply(&self, forwards: Vec<PortForward>) -> Result<()> {
        self.prepare(&forwards)?;
        let mut desired = BTreeSet::new();
        for forward in &forwards {
            desired.insert(forward.exposure_id.clone());
        }

        let previous = self.active_exposures()?;
        // Record the union before I/O. If the daemon exits or the gateway rejects part of the
        // update, the next apply still knows every potentially-created mapping to reconcile.
        let mut reconciliation = previous.clone();
        reconciliation.extend(desired.iter().cloned());
        self.store_active(&reconciliation)?;
        let mut records = self.lease_records()?;
        for id in &desired {
            // Preserve the last confirmed timestamp as history while marking it unusable until
            // the renewal is acknowledged; a lost response leaves expiry explicitly unknown.
            records
                .entry(id.clone())
                .and_modify(|record| record.renewal_pending = true)
                .or_insert(PcpLeaseRecord {
                    expires_at_unix: None,
                    renewal_pending: true,
                });
        }
        self.store_lease_records(&records)?;

        for id in &desired {
            let forward = forwards
                .iter()
                .find(|forward| &forward.exposure_id == id)
                .expect("desired IDs are derived from the validated forward set");
            let public_address = match forward.public_address {
                IpAddr::V4(address) => address,
                IpAddr::V6(_) => unreachable!("prepare rejects non-IPv4 PCP addresses"),
            };
            // PCP starts the granted lifetime at the gateway, before its response reaches us.
            // Use request-start time so response latency can only make the displayed deadline
            // conservative, never later than the gateway's actual lease expiry.
            let request_started_at = unix_time_seconds();
            let granted_lifetime = match self.send_mapping(id, public_address, false).await {
                Ok(lifetime) => lifetime,
                Err(error) => {
                    // Only a positively received response proving that the gateway mapped a
                    // different address warrants immediate deletion. A timeout or malformed packet
                    // is ambiguous: MAP may have succeeded, so preserve the durable reconciliation
                    // record and let a retry or transaction compensation reuse the same nonce.
                    if error.downcast_ref::<PcpPublicAddressMismatch>().is_some() {
                        let cleanup = self.send_mapping(id, Ipv4Addr::UNSPECIFIED, true).await;
                        return match cleanup {
                            Ok(_) => Err(error),
                            Err(cleanup) => Err(error
                                .context(format!("PCP mapping cleanup also failed: {cleanup:#}"))),
                        };
                    }
                    return Err(error);
                }
            };
            records.insert(
                id.clone(),
                PcpLeaseRecord {
                    expires_at_unix: Some(
                        request_started_at.saturating_add(u64::from(granted_lifetime)),
                    ),
                    renewal_pending: false,
                },
            );
            self.store_lease_records(&records)?;
        }
        for id in previous.difference(&desired) {
            // Deletion is keyed by the stable nonce and local port. The gateway's returned
            // external address can be unspecified on lifetime-zero replies.
            self.send_mapping(id, Ipv4Addr::UNSPECIFIED, true).await?;
            records.remove(id);
            self.store_lease_records(&records)?;
        }
        records.retain(|id, _| desired.contains(id));
        self.store_lease_records(&records)?;
        self.store_active(&desired)?;
        Ok(())
    }

    async fn renew_one(&self, forward: PortForward) -> Result<NatLeaseStatus> {
        self.renew_mapping(forward).await
    }

    async fn disable(&self, desired_forwards: Vec<PortForward>) -> Result<()> {
        self.apply(desired_forwards).await
    }

    async fn compensate(&self, previous_forwards: Vec<PortForward>) -> Result<()> {
        self.apply(previous_forwards).await
    }

    fn lease_status(&self) -> Result<Vec<NatLeaseStatus>> {
        PcpNatProvider::lease_status(self)
    }

    fn id(&self) -> &'static str {
        "router.pcp"
    }

    fn renewal_scope(&self) -> String {
        format!(
            "router.pcp|gateway={}|client={}|owner={}",
            self.config.gateway, self.config.client, self.config.owner_id
        )
    }
}

fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn validate_forward(forward: &PortForward, client: Ipv4Addr) -> Result<()> {
    validate_exposure_id(&forward.exposure_id)?;
    let IpAddr::V4(public_address) = forward.public_address else {
        bail!("PCP requires an exact public IPv4 address")
    };
    if !is_public_unicast_ipv4(public_address) {
        bail!("PCP requires a usable public IPv4 address")
    }
    if forward.protocol != TransportProtocol::Tcp
        || forward.external_port != 443
        || forward.internal_port != 443
        || forward.internal_address != IpAddr::V4(client)
    {
        bail!("PCP manages only the configured client's TCP 443 to TCP 443 mapping")
    }
    Ok(())
}

fn validate_exposure_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("PCP exposure ID must be 1–128 ASCII letters, digits, '-' or '_'")
    }
    Ok(())
}

fn is_private_unicast(address: Ipv4Addr) -> bool {
    address.is_private() && !address.is_loopback() && !address.is_link_local()
}

fn encode_request(
    client: Ipv4Addr,
    public_address: Ipv4Addr,
    nonce: [u8; 12],
    delete: bool,
) -> [u8; REQUEST_LEN] {
    let mut packet = [0u8; REQUEST_LEN];
    packet[0] = PCP_VERSION;
    packet[1] = PCP_MAP_OPCODE;
    packet[4..8].copy_from_slice(&(if delete { 0 } else { LEASE_SECONDS }).to_be_bytes());
    packet[8..24].copy_from_slice(&ipv4_mapped(client));
    packet[24..36].copy_from_slice(&nonce);
    packet[36] = 6; // IANA protocol number for TCP.
    packet[40..42].copy_from_slice(&443u16.to_be_bytes());
    packet[42..44].copy_from_slice(&443u16.to_be_bytes());
    if !public_address.is_unspecified() {
        packet[44..60].copy_from_slice(&ipv4_mapped(public_address));
    }
    packet
}

fn ipv4_mapped(address: Ipv4Addr) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[10] = 0xff;
    bytes[11] = 0xff;
    bytes[12..16].copy_from_slice(&address.octets());
    bytes
}

fn validate_response(
    response: &[u8],
    nonce: [u8; 12],
    expected_public_address: Ipv4Addr,
    delete: bool,
) -> Result<u32> {
    if response.len() != RESPONSE_LEN
        || response[0] != PCP_VERSION
        || response[1] != (0x80 | PCP_MAP_OPCODE)
        || response[24..36] != nonce
        || response[36] != 6
        || response[40..42] != 443u16.to_be_bytes()
        || response[42..44] != 443u16.to_be_bytes()
    {
        bail!("PCP response did not match the requested MAP operation")
    }
    if response[2] != 0 {
        bail!(
            "PCP gateway rejected the mapping with result code {}",
            response[2]
        )
    }
    if !delete && response[44..60] != ipv4_mapped(expected_public_address) {
        return Err(PcpPublicAddressMismatch.into());
    }
    let lifetime = u32::from_be_bytes(response[4..8].try_into().expect("fixed response length"));
    if (delete && lifetime != 0) || (!delete && lifetime == 0) || lifetime > LEASE_SECONDS {
        bail!("PCP gateway returned an unexpected mapping lifetime")
    }
    Ok(lifetime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::task::JoinHandle;

    fn config() -> PcpConfig {
        // Loopback-only local test setup; production config rejects loopback.
        PcpConfig {
            gateway: Ipv4Addr::LOCALHOST,
            client: Ipv4Addr::LOCALHOST,
            owner_id: "test-owner".into(),
        }
    }

    fn forward(id: &str) -> PortForward {
        PortForward {
            exposure_id: id.into(),
            protocol: TransportProtocol::Tcp,
            public_address: "8.8.8.8".parse().unwrap(),
            external_port: 443,
            internal_address: Ipv4Addr::LOCALHOST.into(),
            internal_port: 443,
        }
    }

    fn response_for(
        request: &[u8; REQUEST_LEN],
        public_address: Ipv4Addr,
        lifetime_seconds: u32,
    ) -> [u8; RESPONSE_LEN] {
        let mut response = [0u8; RESPONSE_LEN];
        response[0] = PCP_VERSION;
        response[1] = 0x80 | PCP_MAP_OPCODE;
        response[4..8].copy_from_slice(&lifetime_seconds.to_be_bytes());
        response[24..36].copy_from_slice(&request[24..36]);
        response[36] = request[36];
        response[40..42].copy_from_slice(&request[40..42]);
        response[42..44].copy_from_slice(&request[42..44]);
        response[44..60].copy_from_slice(&ipv4_mapped(public_address));
        response
    }

    async fn fake_gateway(
        expected_packets: usize,
    ) -> (SocketAddr, JoinHandle<Vec<[u8; REQUEST_LEN]>>) {
        fake_gateway_with_response_address(expected_packets, None).await
    }

    async fn fake_gateway_with_response_address(
        expected_packets: usize,
        response_address: Option<Ipv4Addr>,
    ) -> (SocketAddr, JoinHandle<Vec<[u8; REQUEST_LEN]>>) {
        let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = gateway.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..expected_packets {
                let mut request = [0u8; REQUEST_LEN];
                let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
                assert_eq!(length, REQUEST_LEN);
                requests.push(request);
                let mut response = [0u8; RESPONSE_LEN];
                response[0] = PCP_VERSION;
                response[1] = 0x80 | PCP_MAP_OPCODE;
                response[4..8].copy_from_slice(&request[4..8]);
                response[24..36].copy_from_slice(&request[24..36]);
                response[36] = request[36];
                response[40..42].copy_from_slice(&request[40..42]);
                response[42..44].copy_from_slice(&request[42..44]);
                response[44..60].copy_from_slice(&ipv4_mapped(response_address.unwrap_or_else(
                    || Ipv4Addr::new(request[56], request[57], request[58], request[59]),
                )));
                gateway.send_to(&response, peer).await.unwrap();
            }
            requests
        });
        (address, worker)
    }

    #[tokio::test]
    async fn loopback_gateway_receives_prepare_apply_disable_and_compensate_requests() {
        let (address, gateway) = fake_gateway(5).await;
        let provider = PcpNatProvider::for_loopback_test(
            config(),
            StateStore::open(":memory:").unwrap(),
            address.port(),
        );
        provider.prepare(&[forward("media")]).unwrap();
        provider.apply(vec![forward("media")]).await.unwrap();
        provider.apply(vec![forward("media")]).await.unwrap();
        provider.disable(Vec::new()).await.unwrap();
        provider.compensate(vec![forward("media")]).await.unwrap();
        provider.apply(Vec::new()).await.unwrap();
        let packets = gateway.await.unwrap();
        assert_eq!(packets.len(), 5);
        assert!(packets.iter().all(|packet| {
            packet[0] == PCP_VERSION
                && packet[1] == PCP_MAP_OPCODE
                && packet[36] == 6
                && packet[40..44] == [1, 187, 1, 187]
        }));
        assert_eq!(&packets[0][4..8], &LEASE_SECONDS.to_be_bytes());
        assert_eq!(&packets[1][4..8], &LEASE_SECONDS.to_be_bytes());
        assert_eq!(&packets[2][4..8], &0u32.to_be_bytes());
        assert_eq!(&packets[3][4..8], &LEASE_SECONDS.to_be_bytes());
        assert_eq!(&packets[4][4..8], &0u32.to_be_bytes());
        assert_eq!(&packets[0][24..36], &packets[1][24..36]);
        assert_eq!(&packets[0][24..36], &packets[2][24..36]);
        assert_eq!(&packets[0][24..36], &packets[3][24..36]);
        assert_eq!(&packets[0][24..36], &packets[4][24..36]);
    }

    #[tokio::test]
    async fn scoped_renewal_changes_only_the_selected_mapping() {
        let (address, gateway) = fake_gateway(1).await;
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
        let expiry = unix_time_seconds().saturating_add(u64::from(LEASE_SECONDS));
        provider
            .store_active(&BTreeSet::from(["media".to_owned(), "photos".to_owned()]))
            .unwrap();
        provider
            .store_lease_records(&std::collections::BTreeMap::from([
                (
                    "media".to_owned(),
                    PcpLeaseRecord {
                        expires_at_unix: Some(expiry),
                        renewal_pending: false,
                    },
                ),
                (
                    "photos".to_owned(),
                    PcpLeaseRecord {
                        expires_at_unix: Some(expiry),
                        renewal_pending: false,
                    },
                ),
            ]))
            .unwrap();

        provider.renew_one(forward("media")).await.unwrap();

        let packets = gateway.await.unwrap();
        assert_eq!(
            packets.len(),
            1,
            "one mapping renewal sends one MAP request"
        );
        assert_eq!(packets[0][1], PCP_MAP_OPCODE);
        assert_eq!(&packets[0][4..8], &LEASE_SECONDS.to_be_bytes());
        assert_eq!(
            provider.active_exposures().unwrap(),
            BTreeSet::from(["media".to_owned(), "photos".to_owned()]),
            "scoped renewal must not reconcile away unrelated mappings"
        );
        assert_eq!(provider.lease_status().unwrap().len(), 2);
    }

    #[test]
    fn orphan_lease_state_fails_closed_instead_of_disappearing_from_status() {
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, 5351);
        provider
            .store_active(&BTreeSet::from(["media".to_owned()]))
            .unwrap();
        provider
            .store_lease_records(&std::collections::BTreeMap::from([(
                "stale-router-mapping".to_owned(),
                PcpLeaseRecord {
                    expires_at_unix: Some(unix_time_seconds().saturating_add(600)),
                    renewal_pending: false,
                },
            )]))
            .unwrap();

        let error = provider.lease_status().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the managed mapping inventory")
        );
    }

    #[tokio::test]
    async fn manual_apply_reconciles_an_ambiguous_lease_back_to_active() {
        let (address, gateway) = fake_gateway(1).await;
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
        provider
            .store_active(&BTreeSet::from(["media".to_owned()]))
            .unwrap();
        provider
            .store_lease_records(&std::collections::BTreeMap::from([(
                "media".to_owned(),
                PcpLeaseRecord {
                    expires_at_unix: Some(unix_time_seconds().saturating_add(3_600)),
                    renewal_pending: true,
                },
            )]))
            .unwrap();
        assert_eq!(
            provider.lease_status().unwrap()[0].state,
            NatLeaseState::ExpiryUnknown
        );

        provider.apply(vec![forward("media")]).await.unwrap();

        let packets = gateway.await.unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(
            provider.lease_status().unwrap()[0].state,
            NatLeaseState::Active
        );
        assert!(provider.lease_status().unwrap()[0].expires_at_unix.unwrap() > unix_time_seconds());
    }

    #[tokio::test]
    async fn invalid_mapping_is_rejected_before_any_gateway_request() {
        let (address, gateway) = fake_gateway(0).await;
        let provider = PcpNatProvider::for_loopback_test(
            config(),
            StateStore::open(":memory:").unwrap(),
            address.port(),
        );
        let mut invalid = forward("unsafe/id");
        assert!(provider.apply(vec![invalid.clone()]).await.is_err());
        invalid = forward("valid");
        invalid.external_port = 8443;
        assert!(provider.apply(vec![invalid]).await.is_err());
        invalid = forward("private-public-address");
        invalid.public_address = "192.168.1.10".parse().unwrap();
        assert!(provider.apply(vec![invalid]).await.is_err());
        invalid = forward("shared-address-space");
        invalid.public_address = "100.64.1.2".parse().unwrap();
        assert!(provider.apply(vec![invalid]).await.is_err());
        invalid = forward("documentation-address");
        invalid.public_address = "203.0.113.10".parse().unwrap();
        assert!(provider.apply(vec![invalid]).await.is_err());
        let excessive = (0..=MAX_MANAGED_MAPPINGS)
            .map(|index| forward(&format!("exposure-{index}")))
            .collect::<Vec<_>>();
        assert!(provider.prepare(&excessive).is_err());
        gateway.await.unwrap();
    }

    #[tokio::test]
    async fn mismatched_gateway_address_is_rejected_and_mapping_is_deleted() {
        let (address, gateway) =
            fake_gateway_with_response_address(2, Some(Ipv4Addr::new(198, 51, 100, 23))).await;
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());

        let error = provider.apply(vec![forward("media")]).await.unwrap_err();

        assert!(error.to_string().contains("different public address"));
        let packets = gateway.await.unwrap();
        assert_eq!(&packets[0][4..8], &LEASE_SECONDS.to_be_bytes());
        assert_eq!(&packets[1][4..8], &0u32.to_be_bytes());
        assert_eq!(&packets[0][24..36], &packets[1][24..36]);
        assert_eq!(
            &packets[0][44..60],
            &ipv4_mapped("8.8.8.8".parse().unwrap())
        );
        assert_eq!(&packets[1][44..60], &[0; 16]);
        assert_eq!(
            provider.active_exposures().unwrap(),
            BTreeSet::from(["media".to_owned()]),
            "keep a reconciliation record so a later apply retries cleanup"
        );
    }

    #[tokio::test]
    async fn lost_map_reply_retries_idempotently_without_deleting_the_mapping() {
        let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = gateway.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let mut requests = Vec::new();
            for index in 0..2 {
                let mut request = [0u8; REQUEST_LEN];
                let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
                assert_eq!(length, REQUEST_LEN);
                requests.push(request);
                if index == 1 {
                    let response =
                        response_for(&request, "8.8.8.8".parse().unwrap(), LEASE_SECONDS);
                    gateway.send_to(&response, peer).await.unwrap();
                }
            }
            requests
        });
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());

        provider.apply(vec![forward("media")]).await.unwrap();

        let requests = worker.await.unwrap();
        assert_eq!(requests[0], requests[1]);
        assert_eq!(&requests[0][4..8], &LEASE_SECONDS.to_be_bytes());
        assert_eq!(
            provider.active_exposures().unwrap(),
            BTreeSet::from(["media".into()])
        );
        assert_eq!(
            provider.lease_status().unwrap()[0].state,
            NatLeaseState::Active,
            "a successful idempotent retry records the acknowledged lease"
        );
    }

    #[tokio::test]
    async fn ambiguous_map_timeout_keeps_reconciliation_state_without_sending_delete() {
        let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = gateway.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..MAX_REQUEST_ATTEMPTS {
                let mut request = [0u8; REQUEST_LEN];
                let (length, _) = gateway.recv_from(&mut request).await.unwrap();
                assert_eq!(length, REQUEST_LEN);
                requests.push(request);
            }
            requests
        });
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
        let previously_confirmed_expiration = unix_time_seconds().saturating_add(3_600);
        provider
            .store_active(&BTreeSet::from(["media".to_owned()]))
            .unwrap();
        provider
            .store_lease_records(&std::collections::BTreeMap::from([(
                "media".to_owned(),
                PcpLeaseRecord {
                    expires_at_unix: Some(previously_confirmed_expiration),
                    renewal_pending: false,
                },
            )]))
            .unwrap();

        let error = provider.apply(vec![forward("media")]).await.unwrap_err();

        assert!(error.to_string().contains("timed out"));
        let requests = worker.await.unwrap();
        assert_eq!(requests.len(), MAX_REQUEST_ATTEMPTS);
        assert!(requests.iter().all(|request| request[1] == PCP_MAP_OPCODE));
        assert!(requests.iter().all(|request| {
            request[24..36] == requests[0][24..36] && request[4..8] == LEASE_SECONDS.to_be_bytes()
        }));
        assert_eq!(
            provider.active_exposures().unwrap(),
            BTreeSet::from(["media".into()])
        );
        assert_eq!(
            provider.lease_status().unwrap()[0].state,
            NatLeaseState::ExpiryUnknown,
            "a lost acknowledgement must never leave an apparently valid old expiry"
        );
        assert_eq!(
            provider.lease_status().unwrap()[0].expires_at_unix,
            Some(previously_confirmed_expiration),
            "retain the last confirmed expiry as history while marking it unknown"
        );
    }

    #[tokio::test]
    async fn lost_delete_reply_retries_and_clears_only_after_confirmed_delete() {
        let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = gateway.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let mut requests = Vec::new();
            for index in 0..2 {
                let mut request = [0u8; REQUEST_LEN];
                let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
                assert_eq!(length, REQUEST_LEN);
                requests.push(request);
                if index == 1 {
                    let response = response_for(&request, Ipv4Addr::UNSPECIFIED, 0);
                    gateway.send_to(&response, peer).await.unwrap();
                }
            }
            requests
        });
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
        provider
            .store_active(&BTreeSet::from(["media".into()]))
            .unwrap();

        provider.apply(Vec::new()).await.unwrap();

        let requests = worker.await.unwrap();
        assert_eq!(requests[0], requests[1]);
        assert!(requests.iter().all(|request| {
            request[1] == PCP_MAP_OPCODE && request[4..8] == 0u32.to_be_bytes()
        }));
        assert!(provider.active_exposures().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_expired_gateway_lease_can_be_renewed_with_its_stable_nonce() {
        let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = gateway.local_addr().unwrap();
        let worker = tokio::spawn(async move {
            let mut requests = Vec::new();
            for index in 0..2 {
                let mut request = [0u8; REQUEST_LEN];
                let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
                assert_eq!(length, REQUEST_LEN);
                requests.push(request);
                let lifetime = if index == 0 { 2 } else { LEASE_SECONDS };
                let response = response_for(&request, "8.8.8.8".parse().unwrap(), lifetime);
                gateway.send_to(&response, peer).await.unwrap();
            }
            requests
        });
        let state = StateStore::open(":memory:").unwrap();
        let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());

        provider.apply(vec![forward("media")]).await.unwrap();
        let first_status = provider.lease_status().unwrap();
        assert_eq!(first_status.len(), 1);
        assert_eq!(first_status[0].exposure_id, "media");
        assert_eq!(first_status[0].state, NatLeaseState::Active);
        let first_expiration = first_status[0].expires_at_unix.unwrap();
        // Set a stale confirmed expiry directly so this exercises renewal after expiry without
        // a wall-clock sleep or timing-sensitive test behavior.
        provider
            .store_lease_records(&std::collections::BTreeMap::from([(
                "media".to_owned(),
                PcpLeaseRecord {
                    expires_at_unix: Some(unix_time_seconds().saturating_sub(1)),
                    renewal_pending: false,
                },
            )]))
            .unwrap();
        assert_eq!(
            provider.lease_status().unwrap()[0].state,
            NatLeaseState::RenewalRequired
        );
        provider.apply(vec![forward("media")]).await.unwrap();
        let renewed_status = provider.lease_status().unwrap();
        assert_eq!(renewed_status[0].state, NatLeaseState::Active);
        assert!(renewed_status[0].expires_at_unix.unwrap() > first_expiration);

        let requests = worker.await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0][24..36], requests[1][24..36]);
        assert!(
            requests
                .iter()
                .all(|request| request[4..8] == LEASE_SECONDS.to_be_bytes())
        );
        assert_eq!(
            provider.active_exposures().unwrap(),
            BTreeSet::from(["media".into()])
        );
    }

    #[test]
    fn response_nonce_protocol_and_lifetime_are_checked() {
        let mut response = [0u8; RESPONSE_LEN];
        response[0] = PCP_VERSION;
        response[1] = 0x80 | PCP_MAP_OPCODE;
        response[4..8].copy_from_slice(&LEASE_SECONDS.to_be_bytes());
        response[24..36].copy_from_slice(&[7; 12]);
        response[36] = 6;
        response[40..42].copy_from_slice(&443u16.to_be_bytes());
        response[42..44].copy_from_slice(&443u16.to_be_bytes());
        response[44..60].copy_from_slice(&ipv4_mapped("8.8.8.8".parse().unwrap()));
        assert!(validate_response(&response, [7; 12], "8.8.8.8".parse().unwrap(), false).is_ok());
        assert!(validate_response(&response, [8; 12], "8.8.8.8".parse().unwrap(), false).is_err());
        assert!(validate_response(&response, [7; 12], "8.8.4.4".parse().unwrap(), false).is_err());
        response[4..8].copy_from_slice(&(LEASE_SECONDS + 1).to_be_bytes());
        assert!(validate_response(&response, [7; 12], "8.8.8.8".parse().unwrap(), false).is_err());
    }

    #[test]
    fn config_rejects_non_private_and_ambiguous_addresses() {
        assert!(
            PcpConfig::new(
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(192, 168, 1, 2),
                "owner".into()
            )
            .is_err()
        );
        assert!(
            PcpConfig::new(
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 1),
                "owner".into()
            )
            .is_err()
        );
    }
}
