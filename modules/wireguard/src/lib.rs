use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_vpn_dns::{
    VpnDnsTransport, clear_transport_delivery, load_assignments, record_transport_delivery,
};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    PrivilegedRequest, PrivilegedResponse, WireGuardInterfaceApply, WireGuardPeerApply,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

const WG_BINARY: &str = "/usr/bin/wg";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const CONFIG_NAMESPACE: &str = "vpn.wireguard.interfaces";
const MAX_INTERFACES: usize = 32;
const MAX_PEERS_PER_INTERFACE: usize = 512;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WireGuardPeer {
    pub public_key: String,
    pub latest_handshake_unix_seconds: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct WireGuardInterface {
    pub name: String,
    pub peers: Vec<WireGuardPeer>,
}

/// A declarative WireGuard interface. `private_key_secret_key` is an opaque SecretStore key;
/// the private key value is never accepted by this plugin or persisted in SQLite.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardInterfacePlan {
    pub name: String,
    /// CIDRs assigned to the local WireGuard interface. They are required because WireGuard's
    /// cryptographic configuration alone does not assign an address or make the interface useful
    /// as a VPN endpoint.
    #[serde(default)]
    pub addresses: Vec<String>,
    pub listen_port: u16,
    pub private_key_secret_key: String,
    pub peers: Vec<WireGuardPeerPlan>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardPeerPlan {
    pub id: String,
    pub public_key: String,
    /// CIDRs allowed through this peer. The future privileged apply provider must render these
    /// values directly from this validated representation, never from arbitrary `wg` arguments.
    pub allowed_ips: Vec<String>,
    /// Optional `host:port` endpoint. Its absence permits a roaming/listen-only peer.
    pub endpoint: Option<String>,
}

#[derive(Default)]
pub struct WireGuardPlugin {
    state: RwLock<Option<StateStore>>,
    /// Available only to this trusted provider. It is intentionally not part of PluginContext,
    /// so native/WASM/community plugins cannot acquire ambient secret access.
    secrets: Option<Arc<dyn SecretStore>>,
    applier: Option<Arc<dyn WireGuardApplier>>,
}

#[async_trait]
pub trait WireGuardApplier: Send + Sync {
    async fn apply(&self, interface: WireGuardInterfaceApply) -> Result<()>;
    async fn remove(&self, name: String) -> Result<()>;
}

pub struct UnixSocketWireGuardApplier {
    socket: std::path::PathBuf,
}

impl UnixSocketWireGuardApplier {
    pub fn new(socket: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl WireGuardApplier for UnixSocketWireGuardApplier {
    async fn apply(&self, interface: WireGuardInterfaceApply) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::ApplyWireGuard {
            interfaces: vec![interface],
        })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("WireGuard apply request exceeds the privileged helper limit")
        }
        let mut stream = tokio::time::timeout(
            COMMAND_TIMEOUT,
            tokio::net::UnixStream::connect(&self.socket),
        )
        .await
        .map_err(|_| anyhow!("connect to privileged WireGuard helper timed out"))??;
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        let mut response = Vec::new();
        stream
            .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
            .read_to_end(&mut response)
            .await?;
        match serde_json::from_slice(&response)? {
            PrivilegedResponse::Applied => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged WireGuard apply rejected: {message}")
            }
            _ => bail!("privileged WireGuard helper returned an unexpected response"),
        }
    }

    async fn remove(&self, name: String) -> Result<()> {
        let request =
            serde_json::to_vec(&PrivilegedRequest::RemoveWireGuard { names: vec![name] })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("WireGuard removal request exceeds the privileged helper limit")
        }
        let mut stream = tokio::time::timeout(
            COMMAND_TIMEOUT,
            tokio::net::UnixStream::connect(&self.socket),
        )
        .await
        .map_err(|_| anyhow!("connect to privileged WireGuard helper timed out"))??;
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        let mut response = Vec::new();
        stream
            .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
            .read_to_end(&mut response)
            .await?;
        match serde_json::from_slice(&response)? {
            PrivilegedResponse::Applied => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged WireGuard removal rejected: {message}")
            }
            _ => bail!("privileged WireGuard helper returned an unexpected response"),
        }
    }
}

impl WireGuardPlugin {
    pub fn with_secret_store(secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            state: RwLock::default(),
            secrets: Some(secrets),
            applier: None,
        }
    }
    pub fn with_secret_store_and_applier(
        secrets: Arc<dyn SecretStore>,
        applier: Arc<dyn WireGuardApplier>,
    ) -> Self {
        Self {
            state: RwLock::default(),
            secrets: Some(secrets),
            applier: Some(applier),
        }
    }
    pub fn is_available() -> bool {
        Path::new(WG_BINARY).is_file()
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("WireGuard state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("WireGuard plugin is not initialized"))
    }

    fn list_plans(&self) -> Result<Vec<WireGuardInterfacePlan>> {
        let mut plans: Vec<WireGuardInterfacePlan> = self
            .store()?
            .list(CONFIG_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        plans.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(plans)
    }

    async fn private_key_ready(&self, name: &str) -> Result<bool> {
        interface_name(name)?;
        let plan: WireGuardInterfacePlan = self
            .store()?
            .get(CONFIG_NAMESPACE, name)?
            .ok_or_else(|| anyhow!("WireGuard interface plan does not exist"))
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
        let secrets = self.secrets.as_ref().ok_or_else(|| anyhow!(
            "WireGuard secret access is unavailable; configure the trusted provider at daemon startup"
        ))?;
        Ok(secrets
            .get("vpn.wireguard", &plan.private_key_secret_key)
            .await?
            .is_some())
    }

    async fn apply_plan(&self, name: &str) -> Result<()> {
        interface_name(name)?;
        let state = self.store()?;
        let plan: WireGuardInterfacePlan = state
            .get(CONFIG_NAMESPACE, name)?
            .ok_or_else(|| anyhow!("WireGuard interface plan does not exist"))
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
        validate_plan(&plan)?;
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| anyhow!("WireGuard secret access is unavailable"))?;
        let private_key = secrets
            .get("vpn.wireguard", &plan.private_key_secret_key)
            .await?
            .ok_or_else(|| anyhow!("WireGuard private key is not present in SecretStore"))?;
        let private_key = String::from_utf8(private_key)
            .map_err(|_| anyhow!("WireGuard private key is not valid UTF-8"))?;
        let assignments = load_assignments(&state)?;
        let dns_assignments = assignments
            .into_iter()
            .filter(|assignment| {
                assignment.transport == VpnDnsTransport::Wireguard
                    && assignment.interface_id.as_deref() == Some(plan.name.as_str())
            })
            .collect::<Vec<_>>();
        let dns_resolvers = dns_assignments
            .iter()
            .flat_map(|assignment| assignment.resolvers.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let dns_domains = dns_assignments
            .iter()
            .map(|assignment| assignment.domain.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let applier = self
            .applier
            .as_ref()
            .ok_or_else(|| anyhow!("WireGuard privileged apply is unavailable"))?;
        let interface_name = plan.name.clone();
        applier
            .apply(WireGuardInterfaceApply {
                name: plan.name,
                addresses: plan.addresses,
                listen_port: plan.listen_port,
                private_key,
                peers: plan
                    .peers
                    .into_iter()
                    .map(|peer| WireGuardPeerApply {
                        public_key: peer.public_key,
                        allowed_ips: peer.allowed_ips,
                        endpoint: peer.endpoint,
                    })
                    .collect(),
                dns_resolvers,
                dns_domains,
            })
            .await?;
        record_transport_delivery(
            &state,
            VpnDnsTransport::Wireguard,
            &interface_name,
            &dns_assignments,
        )
    }
}

fn interface_name(value: &str) -> Result<&str> {
    if value.is_empty()
        || value.len() > 15
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("WireGuard returned an invalid interface name")
    }
    Ok(value)
}

fn public_key(value: &str) -> Result<&str> {
    // WireGuard public keys are canonical base64 and always 44 bytes including padding.
    if value.len() != 44
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    {
        bail!("WireGuard returned an invalid public key")
    }
    Ok(value)
}

fn portable_id(value: &str, maximum_length: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum_length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_secret_key_reference(value: &str) -> bool {
    portable_id(value, 128)
}

fn valid_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    if address.parse::<IpAddr>().is_err()
        || prefix.is_empty()
        || !prefix.bytes().all(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => prefix <= 32,
        Ok(IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

fn valid_endpoint(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

pub fn validate_plan(plan: &WireGuardInterfacePlan) -> Result<()> {
    interface_name(&plan.name)?;
    if plan.listen_port == 0 || !valid_secret_key_reference(&plan.private_key_secret_key) {
        bail!("WireGuard interface listen port or secret reference is invalid")
    }
    if plan.addresses.is_empty()
        || plan.addresses.len() > 16
        || plan.addresses.iter().any(|cidr| !valid_cidr(cidr))
    {
        bail!("WireGuard interface addresses are invalid")
    }
    let unique_addresses: BTreeSet<_> = plan.addresses.iter().collect();
    if unique_addresses.len() != plan.addresses.len() {
        bail!("WireGuard interface addresses must be unique")
    }
    if plan.peers.len() > MAX_PEERS_PER_INTERFACE {
        bail!("WireGuard interface has too many peers")
    }
    let mut peer_ids = BTreeSet::new();
    let mut peer_keys = BTreeSet::new();
    for peer in &plan.peers {
        if !portable_id(&peer.id, 96) || public_key(&peer.public_key).is_err() {
            bail!("WireGuard peer identifier or public key is invalid")
        }
        if !peer_ids.insert(&peer.id) || !peer_keys.insert(&peer.public_key) {
            bail!("WireGuard peer identifiers and public keys must be unique")
        }
        if peer.allowed_ips.is_empty()
            || peer.allowed_ips.len() > 64
            || peer.allowed_ips.iter().any(|cidr| !valid_cidr(cidr))
            || peer
                .allowed_ips
                .iter()
                .any(|cidr| matches!(cidr.as_str(), "0.0.0.0/0" | "::/0"))
        {
            bail!("WireGuard peer allowed IPs are invalid")
        }
        let unique_ips: BTreeSet<_> = peer.allowed_ips.iter().collect();
        if unique_ips.len() != peer.allowed_ips.len()
            || peer
                .endpoint
                .as_deref()
                .is_some_and(|endpoint| !valid_endpoint(endpoint))
        {
            bail!("WireGuard peer endpoint or allowed IPs are duplicated or invalid")
        }
    }
    Ok(())
}

fn parse_interfaces(output: &str) -> Result<BTreeMap<String, Vec<WireGuardPeer>>> {
    let mut interfaces = BTreeMap::new();
    for name in output.split_whitespace() {
        let name = interface_name(name)?;
        if interfaces.insert(name.into(), Vec::new()).is_some() {
            bail!("WireGuard returned duplicate interfaces")
        }
    }
    Ok(interfaces)
}

fn add_handshakes(
    interfaces: &mut BTreeMap<String, Vec<WireGuardPeer>>,
    output: &str,
) -> Result<()> {
    for line in output.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() != 3 {
            bail!("WireGuard returned an invalid handshake row")
        }
        let interface = interface_name(fields[0])?;
        let peer = WireGuardPeer {
            public_key: public_key(fields[1])?.into(),
            latest_handshake_unix_seconds: fields[2]
                .parse()
                .map_err(|_| anyhow!("WireGuard returned an invalid handshake timestamp"))?,
        };
        let peers = interfaces
            .get_mut(interface)
            .ok_or_else(|| anyhow!("WireGuard reported a peer for an unknown interface"))?;
        if peers
            .iter()
            .any(|existing| existing.public_key == peer.public_key)
        {
            bail!("WireGuard returned a duplicate peer")
        }
        peers.push(peer);
    }
    for peers in interfaces.values_mut() {
        peers.sort_by(|left, right| left.public_key.cmp(&right.public_key));
    }
    Ok(())
}

async fn run(arguments: &[&str]) -> Result<String> {
    let output = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(WG_BINARY);
        command
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .kill_on_drop(true);
        Ok::<_, anyhow::Error>(command.output().await?)
    })
    .await
    .map_err(|_| anyhow!("WireGuard status command timed out"))??;
    if !output.status.success() {
        bail!("WireGuard status command failed with {}", output.status)
    }
    if output.stdout.len() > MAX_OUTPUT_BYTES {
        bail!("WireGuard status output exceeds its limit")
    }
    Ok(String::from_utf8(output.stdout)?)
}

/// This intentionally uses the two secret-free `wg show` views. In particular it never calls
/// `wg show all dump`, because that output includes private interface keys.
async fn inventory() -> Result<Vec<WireGuardInterface>> {
    let mut interfaces = parse_interfaces(&run(&["show", "interfaces"]).await?)?;
    add_handshakes(
        &mut interfaces,
        &run(&["show", "all", "latest-handshakes"]).await?,
    )?;
    Ok(interfaces
        .into_iter()
        .map(|(name, peers)| WireGuardInterface { name, peers })
        .collect())
}

#[async_trait]
impl Plugin for WireGuardPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.wireguard".into(),
            name: "WireGuard".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("WireGuard state lock poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/wireguard".into(),
            title: "WireGuard".into(),
            icon: "network".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation { id: "list_interfaces".into(), title: "List WireGuard interfaces".into(), description: "Read WireGuard interface and handshake state on demand without reading private keys or changing interfaces.".into(), kind: OperationKind::Query, capability: "vpn.wireguard.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "list_plans".into(), title: "List WireGuard interface plans".into(), description: "List validated desired WireGuard configurations. Private keys are represented only by SecretStore references; this operation does not apply a network change.".into(), kind: OperationKind::Query, capability: "vpn.wireguard.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "upsert_plan".into(), title: "Create or update WireGuard interface plan".into(), description: "Persist a validated configuration plan with local interface CIDRs and a SecretStore key reference. Apply it later through the explicit privileged provider.".into(), kind: OperationKind::Command, capability: "vpn.wireguard.manage".into(), input_example: serde_json::json!({"name":"wg-home","addresses":["10.7.0.1/24"],"listen_port":51820,"private_key_secret_key":"vpn.wireguard.wg-home.private-key","peers":[{"id":"laptop","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.7.0.2/32"],"endpoint":null}]}) },
            PluginOperation { id: "private_key_ready".into(), title: "Check WireGuard private key readiness".into(), description: "Check only whether the planned SecretStore key exists. It never returns, logs, or persists private-key material.".into(), kind: OperationKind::Query, capability: "vpn.wireguard.manage".into(), input_example: serde_json::json!({"name":"wg-home"}) },
            PluginOperation { id: "apply_plan".into(), title: "Apply WireGuard interface plan".into(), description: "Create or safely replace a helper-owned WireGuard interface from a validated plan. Interfaces created by another administrator or provider are never taken over; a failed replacement restores the prior live configuration.".into(), kind: OperationKind::Command, capability: "vpn.wireguard.manage".into(), input_example: serde_json::json!({"name":"wg-home"}) },
            PluginOperation { id: "stop_interface".into(), title: "Stop WireGuard interface".into(), description: "Stop and remove a live interface only when it was created and recorded by the privileged HomeKhelper helper. The desired plan is retained.".into(), kind: OperationKind::Command, capability: "vpn.wireguard.manage".into(), input_example: serde_json::json!({"name":"wg-home"}) },
            PluginOperation { id: "remove_plan".into(), title: "Remove WireGuard interface plan".into(), description: "Remove one desired plan. This does not alter a live interface.".into(), kind: OperationKind::Command, capability: "vpn.wireguard.manage".into(), input_example: serde_json::json!({"name":"wg-home"}) },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list_interfaces" | "list_plans" if input == &serde_json::json!({}) => {
                Ok("plugin:vpn.wireguard".into())
            }
            "upsert_plan" => {
                let plan: WireGuardInterfacePlan = serde_json::from_value(input.clone())?;
                validate_plan(&plan)?;
                Ok(format!("vpn:wireguard:{}", plan.name))
            }
            "remove_plan" | "apply_plan" | "stop_interface" => {
                let name = input
                    .get("name")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("name is required"))?;
                interface_name(name)?;
                Ok(format!("vpn:wireguard:{name}"))
            }
            "private_key_ready" => {
                let name = input
                    .get("name")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("name is required"))?;
                interface_name(name)?;
                Ok(format!("vpn:wireguard:{name}"))
            }
            _ => bail!("unknown WireGuard operation or invalid input"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list_interfaces" if input == serde_json::json!({}) => {
                Ok(serde_json::to_value(inventory().await?)?)
            }
            "list_plans" if input == serde_json::json!({}) => {
                Ok(serde_json::to_value(self.list_plans()?)?)
            }
            "upsert_plan" => {
                let plan: WireGuardInterfacePlan = serde_json::from_value(input)?;
                validate_plan(&plan)?;
                if self.list_plans()?.len() >= MAX_INTERFACES
                    && self.store()?.get(CONFIG_NAMESPACE, &plan.name)?.is_none()
                {
                    bail!("WireGuard interface plan limit reached")
                }
                self.store()?
                    .put(CONFIG_NAMESPACE, &plan.name, &serde_json::to_string(&plan)?)?;
                Ok(serde_json::to_value(plan)?)
            }
            "remove_plan" => {
                let name = input
                    .get("name")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("name is required"))?;
                interface_name(name)?;
                self.store()?.delete(CONFIG_NAMESPACE, name)?;
                Ok(serde_json::json!({"removed": name}))
            }
            "private_key_ready" => {
                let name = input
                    .get("name")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("name is required"))?;
                Ok(serde_json::json!({"ready": self.private_key_ready(name).await?}))
            }
            "apply_plan" => {
                let name = input
                    .get("name")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("name is required"))?;
                self.apply_plan(name).await?;
                Ok(serde_json::json!({"applied": name}))
            }
            "stop_interface" => {
                let name = input
                    .get("name")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("name is required"))?;
                interface_name(name)?;
                self.applier
                    .as_ref()
                    .ok_or_else(|| anyhow!("WireGuard runtime apply is not configured"))?
                    .remove(name.to_owned())
                    .await?;
                clear_transport_delivery(&self.store()?, VpnDnsTransport::Wireguard, name)?;
                Ok(serde_json::json!({"stopped": name}))
            }
            _ => bail!("unknown WireGuard operation or invalid input"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use homekhelper_events::EventBus;
    use homekhelper_secrets::SecretBackendKind;
    use std::{collections::BTreeMap, net::IpAddr, sync::Mutex};

    #[derive(Default)]
    struct TestSecrets(Mutex<BTreeMap<(String, String), Vec<u8>>>);

    #[async_trait]
    impl SecretStore for TestSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }
        async fn put(&self, namespace: &str, key: &str, value: &[u8]) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((namespace.into(), key.into()), value.into());
            Ok(())
        }
        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(namespace.into(), key.into()))
                .cloned())
        }
        async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .remove(&(namespace.into(), key.into()));
            Ok(())
        }
    }

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[derive(Default)]
    struct TestApplier {
        calls: Mutex<Vec<String>>,
        dns: Mutex<Vec<(Vec<IpAddr>, Vec<String>)>>,
    }

    #[async_trait]
    impl WireGuardApplier for TestApplier {
        async fn apply(&self, interface: WireGuardInterfaceApply) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("apply:{}", interface.name));
            self.dns
                .lock()
                .unwrap()
                .push((interface.dns_resolvers, interface.dns_domains));
            Ok(())
        }

        async fn remove(&self, name: String) -> Result<()> {
            self.calls.lock().unwrap().push(format!("remove:{name}"));
            Ok(())
        }
    }

    fn plan() -> WireGuardInterfacePlan {
        WireGuardInterfacePlan {
            name: "wg-home".into(),
            addresses: vec!["10.7.0.1/24".into()],
            listen_port: 51820,
            private_key_secret_key: "vpn.wireguard.wg-home.private-key".into(),
            peers: vec![WireGuardPeerPlan {
                id: "laptop".into(),
                public_key: KEY.into(),
                allowed_ips: vec!["10.7.0.2/32".into()],
                endpoint: None,
            }],
        }
    }

    #[test]
    fn secret_free_wireguard_status_is_strictly_parsed() {
        let mut interfaces = super::parse_interfaces("wg0 wg1\n").unwrap();
        super::add_handshakes(&mut interfaces, &format!("wg0 {KEY} 42\n")).unwrap();
        assert_eq!(interfaces["wg0"][0].latest_handshake_unix_seconds, 42);
        assert!(super::parse_interfaces("wg0 wg0").is_err());
        assert!(super::add_handshakes(&mut interfaces, "wg0 private-key 1\n").is_err());
        assert!(super::add_handshakes(&mut interfaces, &format!("unknown {KEY} 1\n")).is_err());
    }

    #[test]
    fn interface_plans_keep_private_keys_as_references_and_validate_routes() {
        validate_plan(&plan()).unwrap();
        let mut invalid = plan();
        invalid.private_key_secret_key = "../../private-key".into();
        assert!(validate_plan(&invalid).is_err());
        let mut invalid = plan();
        invalid.peers[0].allowed_ips = vec!["10.7.0.2/99".into()];
        assert!(validate_plan(&invalid).is_err());
        let mut invalid = plan();
        invalid.peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
        assert!(validate_plan(&invalid).is_err());
        let mut invalid = plan();
        invalid.addresses = vec!["10.7.0.1/24".into(), "10.7.0.1/24".into()];
        assert!(validate_plan(&invalid).is_err());
        let mut invalid = plan();
        invalid.peers.push(invalid.peers[0].clone());
        assert!(validate_plan(&invalid).is_err());
    }

    #[tokio::test]
    async fn persists_validated_interface_plans_without_a_live_apply() {
        let plugin = WireGuardPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        let plans = plugin
            .invoke("list_plans", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(plans[0]["name"], "wg-home");
        assert_eq!(
            plans[0]["private_key_secret_key"],
            "vpn.wireguard.wg-home.private-key"
        );
    }

    #[tokio::test]
    async fn key_readiness_exposes_only_presence_not_private_material() {
        let secrets = Arc::new(TestSecrets::default());
        let plugin = WireGuardPlugin::with_secret_store(secrets.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        assert!(
            !plugin
                .invoke("private_key_ready", serde_json::json!({"name":"wg-home"}))
                .await
                .unwrap()["ready"]
                .as_bool()
                .unwrap()
        );
        secrets
            .put(
                "vpn.wireguard",
                "vpn.wireguard.wg-home.private-key",
                b"private-key",
            )
            .await
            .unwrap();
        assert!(
            plugin
                .invoke("private_key_ready", serde_json::json!({"name":"wg-home"}))
                .await
                .unwrap()["ready"]
                .as_bool()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn stopping_a_plan_uses_the_typed_helper_removal_without_deleting_the_plan() {
        let secrets = Arc::new(TestSecrets::default());
        let applier = Arc::new(TestApplier::default());
        let plugin = WireGuardPlugin::with_secret_store_and_applier(secrets, applier.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        plugin
            .invoke("stop_interface", serde_json::json!({"name":"wg-home"}))
            .await
            .unwrap();
        assert_eq!(applier.calls.lock().unwrap().as_slice(), ["remove:wg-home"]);
        assert_eq!(plugin.list_plans().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn applying_a_wireguard_plan_consumes_only_dns_bound_to_that_interface() {
        let secrets = Arc::new(TestSecrets::default());
        let applier = Arc::new(TestApplier::default());
        let plugin =
            WireGuardPlugin::with_secret_store_and_applier(secrets.clone(), applier.clone());
        let state = StateStore::open(":memory:").unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert_plan", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        secrets
            .put(
                "vpn.wireguard",
                "vpn.wireguard.wg-home.private-key",
                KEY.as_bytes(),
            )
            .await
            .unwrap();
        secrets
            .put(
                "vpn.wireguard",
                "vpn.wireguard.wg-other.private-key",
                KEY.as_bytes(),
            )
            .await
            .unwrap();

        for (id, interface_id, transport, resolver, domain) in [
            (
                "home",
                Some("wg-home"),
                VpnDnsTransport::Wireguard,
                "100.64.0.53",
                "home.example.test",
            ),
            (
                "other",
                Some("wg-other"),
                VpnDnsTransport::Wireguard,
                "100.64.0.54",
                "other.example.test",
            ),
            (
                "pending-openvpn",
                None,
                VpnDnsTransport::Openvpn,
                "100.64.0.55",
                "pending.example.test",
            ),
        ] {
            state
                .put(
                    "vpn.dns.assignments",
                    id,
                    &serde_json::to_string(&homekhelper_module_vpn_dns::VpnDnsAssignment {
                        id: id.into(),
                        domain: domain.into(),
                        resolvers: vec![resolver.parse().unwrap()],
                        transport,
                        interface_id: interface_id.map(str::to_owned),
                    })
                    .unwrap(),
                )
                .unwrap();
        }

        plugin
            .invoke("apply_plan", serde_json::json!({"name":"wg-home"}))
            .await
            .unwrap();
        let mut other_plan = plan();
        other_plan.name = "wg-other".into();
        other_plan.private_key_secret_key = "vpn.wireguard.wg-other.private-key".into();
        plugin
            .invoke("upsert_plan", serde_json::to_value(other_plan).unwrap())
            .await
            .unwrap();
        plugin
            .invoke("apply_plan", serde_json::json!({"name":"wg-other"}))
            .await
            .unwrap();

        for assignment_id in ["home", "other"] {
            let applied: serde_json::Value = serde_json::from_str(
                &state
                    .get("vpn.dns.applied-assignments", assignment_id)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(applied["transport"], "wireguard");
        }
        assert!(
            state
                .get("vpn.dns.applied-assignments", "pending-openvpn")
                .unwrap()
                .is_none()
        );

        assert_eq!(
            applier.dns.lock().unwrap().as_slice(),
            &[
                (
                    vec!["100.64.0.53".parse::<IpAddr>().unwrap()],
                    vec!["home.example.test".to_owned()],
                ),
                (
                    vec!["100.64.0.54".parse::<IpAddr>().unwrap()],
                    vec!["other.example.test".to_owned()],
                ),
            ]
        );
    }
}
