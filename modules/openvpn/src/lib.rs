use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_vpn_dns::{
    VpnDnsAssignment, VpnDnsTransport, clear_transport_delivery, load_assignments,
    record_transport_delivery,
};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    OpenVpnClientApply, OpenVpnServerApply, PrivilegedRequest, PrivilegedResponse,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const MANAGEMENT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MANAGEMENT_RESPONSE_BYTES: usize = 256 * 1024;
const PLAN_NAMESPACE: &str = "vpn.openvpn.servers";
const CLIENT_PLAN_NAMESPACE: &str = "vpn.openvpn.clients";

/// Desired OpenVPN endpoint. Secret material is always an opaque SecretStore reference; this
/// model is intentionally useful before a privileged provider is enabled.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnServerPlan {
    pub id: String,
    pub bind_address: String,
    pub port: u16,
    pub network: String,
    pub ca_secret_key: String,
    pub certificate_secret_key: String,
    pub private_key_secret_key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnClientPlan {
    pub id: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub ca_secret_key: String,
    pub certificate_secret_key: String,
    pub private_key_secret_key: String,
}

pub fn validate_server_plan(plan: &OpenVpnServerPlan) -> Result<()> {
    if plan.id.is_empty()
        || plan.id.len() > 63
        || !plan
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        bail!("OpenVPN server identifier is invalid")
    }
    if plan.port == 0 || plan.bind_address.parse::<std::net::IpAddr>().is_err() {
        bail!("OpenVPN bind address or port is invalid")
    }
    let network = plan
        .network
        .parse::<ipnet::IpNet>()
        .map_err(|_| anyhow!("OpenVPN network is invalid"))?;
    if network.prefix_len() > 30 || !network.addr().is_ipv4() {
        bail!("OpenVPN server network must be an IPv4 network no smaller than /30")
    }
    for key in [
        &plan.ca_secret_key,
        &plan.certificate_secret_key,
        &plan.private_key_secret_key,
    ] {
        if key.is_empty()
            || key.len() > 128
            || !key.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-' || byte == b'_'
            })
        {
            bail!("OpenVPN secret reference is invalid")
        }
    }
    Ok(())
}

pub fn validate_client_plan(plan: &OpenVpnClientPlan) -> Result<()> {
    validate_id(&plan.id)?;
    if plan.remote_port == 0
        || plan.remote_host.is_empty()
        || plan.remote_host.len() > 253
        || !plan
            .remote_host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
    {
        bail!("OpenVPN remote endpoint is invalid")
    }
    for key in [
        &plan.ca_secret_key,
        &plan.certificate_secret_key,
        &plan.private_key_secret_key,
    ] {
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        {
            bail!("OpenVPN secret reference is invalid")
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OpenVpnClient {
    pub common_name: String,
    pub virtual_address: String,
    pub connected_since_unix_seconds: u64,
}

pub struct OpenVpnPlugin {
    socket: PathBuf,
    state: RwLock<Option<StateStore>>,
    secrets: Option<Arc<dyn SecretStore>>,
    applier: Option<Arc<dyn OpenVpnApplier>>,
}

#[async_trait]
pub trait OpenVpnApplier: Send + Sync {
    async fn apply(&self, server: OpenVpnServerApply) -> Result<()>;
    async fn remove(&self, id: String) -> Result<()>;
    async fn apply_client(&self, client: OpenVpnClientApply) -> Result<()>;
    async fn remove_client(&self, id: String) -> Result<()>;
    async fn apply_client_dns(
        &self,
        id: String,
        resolvers: Vec<std::net::IpAddr>,
        domains: Vec<String>,
    ) -> Result<()>;
    async fn clear_client_dns(&self, id: String) -> Result<()>;
}

pub struct UnixSocketOpenVpnApplier {
    socket: PathBuf,
}

impl UnixSocketOpenVpnApplier {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
    async fn request(&self, request: PrivilegedRequest) -> Result<()> {
        let request = serde_json::to_vec(&request)?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("OpenVPN request exceeds the privileged helper limit")
        }
        let mut stream = timeout(MANAGEMENT_TIMEOUT, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| anyhow!("connect to privileged OpenVPN helper timed out"))??;
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        let mut response = Vec::new();
        stream
            .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
            .read_to_end(&mut response)
            .await?;
        if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("privileged OpenVPN response exceeds its limit")
        }
        match serde_json::from_slice(&response)? {
            PrivilegedResponse::Applied => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged OpenVPN apply rejected: {message}")
            }
            _ => bail!("privileged OpenVPN helper returned an unexpected response"),
        }
    }
}

#[async_trait]
impl OpenVpnApplier for UnixSocketOpenVpnApplier {
    async fn apply(&self, server: OpenVpnServerApply) -> Result<()> {
        self.request(PrivilegedRequest::ApplyOpenVpn {
            servers: vec![server],
        })
        .await
    }
    async fn remove(&self, id: String) -> Result<()> {
        self.request(PrivilegedRequest::RemoveOpenVpn { ids: vec![id] })
            .await
    }
    async fn apply_client(&self, client: OpenVpnClientApply) -> Result<()> {
        self.request(PrivilegedRequest::ApplyOpenVpnClients {
            clients: vec![client],
        })
        .await
    }
    async fn remove_client(&self, id: String) -> Result<()> {
        self.request(PrivilegedRequest::RemoveOpenVpnClients { ids: vec![id] })
            .await
    }
    async fn apply_client_dns(
        &self,
        id: String,
        resolvers: Vec<std::net::IpAddr>,
        domains: Vec<String>,
    ) -> Result<()> {
        self.request(PrivilegedRequest::ApplyOpenVpnClientDns {
            id,
            resolvers,
            domains,
        })
        .await
    }
    async fn clear_client_dns(&self, id: String) -> Result<()> {
        self.request(PrivilegedRequest::ClearOpenVpnClientDns { id })
            .await
    }
}

impl OpenVpnPlugin {
    pub fn new(socket: impl Into<PathBuf>) -> Result<Self> {
        let socket = socket.into();
        if !socket.is_absolute() {
            bail!("OpenVPN management socket must be absolute")
        }
        Ok(Self {
            socket,
            state: RwLock::new(None),
            secrets: None,
            applier: None,
        })
    }

    pub fn with_secret_store_and_applier(
        socket: impl Into<PathBuf>,
        secrets: Arc<dyn SecretStore>,
        applier: Arc<dyn OpenVpnApplier>,
    ) -> Result<Self> {
        let mut plugin = Self::new(socket)?;
        plugin.secrets = Some(secrets);
        plugin.applier = Some(applier);
        Ok(plugin)
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("OpenVPN state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("OpenVPN plugin is not initialized"))
    }

    fn plan(&self, id: &str) -> Result<OpenVpnServerPlan> {
        validate_id(id)?;
        self.store()?
            .get(PLAN_NAMESPACE, id)?
            .ok_or_else(|| anyhow!("OpenVPN server plan does not exist"))
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    async fn apply_plan(&self, id: &str) -> Result<()> {
        let plan = self.plan(id)?;
        validate_server_plan(&plan)?;
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| anyhow!("OpenVPN secret access is unavailable"))?;
        let ca_certificate = secrets
            .get("vpn.openvpn", &plan.ca_secret_key)
            .await?
            .ok_or_else(|| anyhow!("OpenVPN CA certificate is not present in SecretStore"))?;
        let certificate = secrets
            .get("vpn.openvpn", &plan.certificate_secret_key)
            .await?
            .ok_or_else(|| anyhow!("OpenVPN certificate is not present in SecretStore"))?;
        let private_key = secrets
            .get("vpn.openvpn", &plan.private_key_secret_key)
            .await?
            .ok_or_else(|| anyhow!("OpenVPN private key is not present in SecretStore"))?;
        self.applier
            .as_ref()
            .ok_or_else(|| anyhow!("OpenVPN privileged apply is unavailable"))?
            .apply(OpenVpnServerApply {
                id: plan.id,
                bind_address: plan
                    .bind_address
                    .parse()
                    .map_err(|_| anyhow!("OpenVPN bind address is invalid"))?,
                port: plan.port,
                network: plan.network,
                ca_certificate: String::from_utf8(ca_certificate)
                    .map_err(|_| anyhow!("OpenVPN CA certificate is not valid UTF-8"))?,
                certificate: String::from_utf8(certificate)
                    .map_err(|_| anyhow!("OpenVPN certificate is not valid UTF-8"))?,
                private_key: String::from_utf8(private_key)
                    .map_err(|_| anyhow!("OpenVPN private key is not valid UTF-8"))?,
            })
            .await
    }

    async fn stop_server(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        self.applier
            .as_ref()
            .ok_or_else(|| anyhow!("OpenVPN privileged apply is unavailable"))?
            .remove(id.into())
            .await
    }

    async fn stop_client(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        self.applier
            .as_ref()
            .ok_or_else(|| anyhow!("OpenVPN privileged apply is unavailable"))?
            .remove_client(id.into())
            .await?;
        clear_transport_delivery(&self.store()?, VpnDnsTransport::Openvpn, id)
    }

    async fn apply_client_dns(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        let state = self.store()?;
        let assignments = load_assignments(&state)?;
        let scoped: Vec<VpnDnsAssignment> = assignments
            .into_iter()
            .filter(|assignment| {
                assignment.transport == VpnDnsTransport::Openvpn
                    && assignment.interface_id.as_deref() == Some(id)
            })
            .collect();
        if scoped.is_empty() {
            self.applier
                .as_ref()
                .ok_or_else(|| anyhow!("OpenVPN privileged apply is unavailable"))?
                .clear_client_dns(id.to_owned())
                .await?;
            return record_transport_delivery(&state, VpnDnsTransport::Openvpn, id, &scoped);
        }
        let mut resolvers = Vec::new();
        let mut domains = Vec::new();
        for assignment in &scoped {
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
        self.applier
            .as_ref()
            .ok_or_else(|| anyhow!("OpenVPN privileged apply is unavailable"))?
            .apply_client_dns(id.to_owned(), resolvers, domains)
            .await?;
        record_transport_delivery(&state, VpnDnsTransport::Openvpn, id, &scoped)
    }

    async fn apply_client_plan(&self, id: &str) -> Result<()> {
        validate_id(id)?;
        let plan: OpenVpnClientPlan = self
            .store()?
            .get(CLIENT_PLAN_NAMESPACE, id)?
            .ok_or_else(|| anyhow!("OpenVPN client plan does not exist"))
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
        validate_client_plan(&plan)?;
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| anyhow!("OpenVPN secret access is unavailable"))?;
        let ca_certificate = secrets
            .get("vpn.openvpn", &plan.ca_secret_key)
            .await?
            .ok_or_else(|| anyhow!("OpenVPN CA certificate is not present in SecretStore"))?;
        let certificate = secrets
            .get("vpn.openvpn", &plan.certificate_secret_key)
            .await?
            .ok_or_else(|| anyhow!("OpenVPN certificate is not present in SecretStore"))?;
        let private_key = secrets
            .get("vpn.openvpn", &plan.private_key_secret_key)
            .await?
            .ok_or_else(|| anyhow!("OpenVPN private key is not present in SecretStore"))?;
        self.applier
            .as_ref()
            .ok_or_else(|| anyhow!("OpenVPN privileged apply is unavailable"))?
            .apply_client(OpenVpnClientApply {
                id: plan.id,
                remote_host: plan.remote_host,
                remote_port: plan.remote_port,
                ca_certificate: String::from_utf8(ca_certificate)
                    .map_err(|_| anyhow!("OpenVPN CA certificate is not valid UTF-8"))?,
                certificate: String::from_utf8(certificate)
                    .map_err(|_| anyhow!("OpenVPN certificate is not valid UTF-8"))?,
                private_key: String::from_utf8(private_key)
                    .map_err(|_| anyhow!("OpenVPN private key is not valid UTF-8"))?,
            })
            .await
    }
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 63
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        bail!("OpenVPN server identifier is invalid")
    }
    Ok(())
}

fn display_field(value: &str, label: &str) -> Result<String> {
    if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
        bail!("OpenVPN returned an invalid {label}")
    }
    Ok(value.into())
}

fn parse_clients(response: &str) -> Result<Vec<OpenVpnClient>> {
    let mut clients = Vec::new();
    let mut saw_end = false;
    for line in response.lines() {
        if line == "END" {
            saw_end = true;
            break;
        }
        if !line.starts_with("CLIENT_LIST,") {
            continue;
        }
        let fields: Vec<_> = line.split(',').collect();
        // status version 3 supplies at least common name, remote address, virtual address, byte
        // counters, human timestamp, and Unix timestamp. We use only the safe fields below.
        if fields.len() < 9 {
            bail!("OpenVPN returned a truncated client row")
        }
        let connected_since_unix_seconds = fields[8]
            .parse::<u64>()
            .map_err(|_| anyhow!("OpenVPN returned an invalid connection timestamp"))?;
        clients.push(OpenVpnClient {
            common_name: display_field(fields[1], "client name")?,
            virtual_address: display_field(fields[3], "virtual address")?,
            connected_since_unix_seconds,
        });
    }
    if !saw_end {
        bail!("OpenVPN management response has no END marker")
    }
    clients.sort_by(|left, right| {
        left.common_name
            .cmp(&right.common_name)
            .then(left.virtual_address.cmp(&right.virtual_address))
    });
    if clients.windows(2).any(|pair| {
        pair[0].common_name == pair[1].common_name
            && pair[0].virtual_address == pair[1].virtual_address
    }) {
        bail!("OpenVPN returned duplicate client rows")
    }
    Ok(clients)
}

async fn clients(socket: &Path) -> Result<Vec<OpenVpnClient>> {
    let bytes = timeout(MANAGEMENT_TIMEOUT, async {
        let mut stream = UnixStream::connect(socket).await?;
        // The OpenVPN management protocol is local and this command is intentionally fixed. No
        // username, password, client-supplied command, or configuration data crosses this socket.
        stream.write_all(b"status 3\nquit\n").await?;
        stream.shutdown().await?;
        let mut bytes = Vec::new();
        stream
            .take(MAX_MANAGEMENT_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > MAX_MANAGEMENT_RESPONSE_BYTES {
            bail!("OpenVPN management response exceeds its limit")
        }
        Ok::<_, anyhow::Error>(bytes)
    })
    .await
    .map_err(|_| anyhow!("OpenVPN management request timed out"))??;
    parse_clients(std::str::from_utf8(&bytes).context("OpenVPN response is not UTF-8")?)
}

#[async_trait]
impl Plugin for OpenVpnPlugin {
    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("OpenVPN state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.openvpn".into(),
            name: "OpenVPN".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/openvpn".into(),
            title: "OpenVPN".into(),
            icon: "network".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list_clients".into(),
                title: "List OpenVPN clients".into(),
                description: "Read connected OpenVPN clients from the configured local management socket.".into(),
                kind: OperationKind::Query,
                capability: "vpn.openvpn.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert_server_plan".into(),
                title: "Create or update OpenVPN server plan".into(),
                description: "Persist a validated OpenVPN server plan with SecretStore references; this does not start OpenVPN.".into(),
                kind: OperationKind::Command,
                capability: "vpn.openvpn.manage".into(),
                input_example: serde_json::json!({"id":"home","bind_address":"127.0.0.1","port":1194,"network":"10.8.0.0/24","ca_secret_key":"ca","certificate_secret_key":"cert","private_key_secret_key":"key"}),
            },
            PluginOperation {
                id: "apply_server_plan".into(),
                title: "Apply OpenVPN server plan".into(),
                description: "Read credentials transiently from SecretStore and activate the typed OpenVPN server through the privileged helper.".into(),
                kind: OperationKind::Command,
                capability: "vpn.openvpn.manage".into(),
                input_example: serde_json::json!({"id":"home"}),
            },
            PluginOperation {
                id: "stop_server".into(),
                title: "Stop OpenVPN server".into(),
                description: "Stop only a helper-managed OpenVPN server and erase its volatile credentials.".into(),
                kind: OperationKind::Command,
                capability: "vpn.openvpn.manage".into(),
                input_example: serde_json::json!({"id":"home"}),
            },
            PluginOperation {
                id: "upsert_client_plan".into(),
                title: "Create or update OpenVPN client plan".into(),
                description: "Persist a validated client plan with opaque SecretStore references.".into(),
                kind: OperationKind::Command,
                capability: "vpn.openvpn.manage".into(),
                input_example: serde_json::json!({"id":"laptop","remote_host":"vpn.example.test","remote_port":1194,"ca_secret_key":"ca","certificate_secret_key":"cert","private_key_secret_key":"key"}),
            },
            PluginOperation {
                id: "apply_client_plan".into(),
                title: "Apply OpenVPN client plan".into(),
                description: "Activate a typed OpenVPN client with transient SecretStore credentials.".into(),
                kind: OperationKind::Command,
                capability: "vpn.openvpn.manage".into(),
                input_example: serde_json::json!({"id":"laptop"}),
            },
            PluginOperation {
                id: "stop_client".into(),
                title: "Stop OpenVPN client".into(),
                description: "Stop only the helper-managed OpenVPN client and erase its volatile credentials.".into(),
                kind: OperationKind::Command,
                capability: "vpn.openvpn.manage".into(),
                input_example: serde_json::json!({"id":"laptop"}),
            },
            PluginOperation {
                id: "apply_client_dns".into(),
                title: "Apply OpenVPN split DNS".into(),
                description: "Apply only vpn.dns assignments bound to this HomeKhelper OpenVPN client, using its dedicated tunnel link. No system-wide resolver settings are changed.".into(),
                kind: OperationKind::Command,
                capability: "vpn.openvpn.manage".into(),
                input_example: serde_json::json!({"id":"laptop"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_clients" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:vpn.openvpn".into())
        } else if operation == "upsert_server_plan" {
            let plan: OpenVpnServerPlan = serde_json::from_value(input.clone())?;
            validate_server_plan(&plan)?;
            Ok(format!("vpn:openvpn:{}", plan.id))
        } else if operation == "upsert_client_plan" {
            let plan: OpenVpnClientPlan = serde_json::from_value(input.clone())?;
            validate_client_plan(&plan)?;
            Ok(format!("vpn:openvpn-client:{}", plan.id))
        } else if matches!(
            operation,
            "apply_server_plan"
                | "stop_server"
                | "apply_client_plan"
                | "stop_client"
                | "apply_client_dns"
        ) {
            let id = input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("OpenVPN server id is required"))?;
            validate_id(id)?;
            Ok(
                if matches!(
                    operation,
                    "apply_client_plan" | "stop_client" | "apply_client_dns"
                ) {
                    format!("vpn:openvpn-client:{id}")
                } else {
                    format!("vpn:openvpn:{id}")
                },
            )
        } else {
            bail!("unknown OpenVPN operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        match operation {
            "list_clients" => Ok(serde_json::to_value(clients(&self.socket).await?)?),
            "upsert_server_plan" => {
                let plan: OpenVpnServerPlan = serde_json::from_value(input)?;
                self.store()?
                    .put(PLAN_NAMESPACE, &plan.id, &serde_json::to_string(&plan)?)?;
                Ok(serde_json::to_value(plan)?)
            }
            "apply_server_plan" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .expect("validated OpenVPN server id");
                self.apply_plan(id).await?;
                Ok(serde_json::json!({"applied": true}))
            }
            "upsert_client_plan" => {
                let plan: OpenVpnClientPlan = serde_json::from_value(input)?;
                self.store()?.put(
                    CLIENT_PLAN_NAMESPACE,
                    &plan.id,
                    &serde_json::to_string(&plan)?,
                )?;
                Ok(serde_json::to_value(plan)?)
            }
            "apply_client_plan" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .expect("validated OpenVPN client id");
                self.apply_client_plan(id).await?;
                Ok(serde_json::json!({"applied": true}))
            }
            "stop_server" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .expect("validated OpenVPN server id");
                self.stop_server(id).await?;
                Ok(serde_json::json!({"stopped": true}))
            }
            "stop_client" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .expect("validated OpenVPN client id");
                self.stop_client(id).await?;
                Ok(serde_json::json!({"stopped": true}))
            }
            "apply_client_dns" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("OpenVPN client id is required"))?;
                self.apply_client_dns(id).await?;
                Ok(serde_json::json!({"applied": true, "interface_id": id}))
            }
            _ => bail!("unknown OpenVPN operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_secrets::SecretBackendKind;
    use std::{collections::BTreeMap, sync::Mutex};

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

    #[derive(Debug, PartialEq, Eq)]
    struct ClientDnsApply {
        id: String,
        resolvers: Vec<std::net::IpAddr>,
        domains: Vec<String>,
    }

    #[derive(Default)]
    struct TestApplier {
        servers: Mutex<Vec<OpenVpnServerApply>>,
        clients: Mutex<Vec<OpenVpnClientApply>>,
        client_dns: Mutex<Vec<ClientDnsApply>>,
        removed_servers: Mutex<Vec<String>>,
        removed_clients: Mutex<Vec<String>>,
        cleared_client_dns: Mutex<Vec<String>>,
    }
    #[async_trait]
    impl OpenVpnApplier for TestApplier {
        async fn apply(&self, server: OpenVpnServerApply) -> Result<()> {
            self.servers.lock().unwrap().push(server);
            Ok(())
        }
        async fn remove(&self, id: String) -> Result<()> {
            self.removed_servers.lock().unwrap().push(id);
            Ok(())
        }
        async fn apply_client(&self, client: OpenVpnClientApply) -> Result<()> {
            self.clients.lock().unwrap().push(client);
            Ok(())
        }
        async fn remove_client(&self, id: String) -> Result<()> {
            self.removed_clients.lock().unwrap().push(id);
            Ok(())
        }
        async fn apply_client_dns(
            &self,
            id: String,
            resolvers: Vec<std::net::IpAddr>,
            domains: Vec<String>,
        ) -> Result<()> {
            self.client_dns.lock().unwrap().push(ClientDnsApply {
                id,
                resolvers,
                domains,
            });
            Ok(())
        }
        async fn clear_client_dns(&self, id: String) -> Result<()> {
            self.cleared_client_dns.lock().unwrap().push(id);
            Ok(())
        }
    }

    fn plan() -> OpenVpnServerPlan {
        OpenVpnServerPlan {
            id: "home".into(),
            bind_address: "127.0.0.1".into(),
            port: 1194,
            network: "10.8.0.0/24".into(),
            ca_secret_key: "ca".into(),
            certificate_secret_key: "certificate".into(),
            private_key_secret_key: "private-key".into(),
        }
    }
    #[test]
    fn openvpn_status_rows_are_bounded_and_complete() {
        let clients = super::parse_clients(
            "TITLE,OpenVPN 2.6\nCLIENT_LIST,alice,198.51.100.1:1,10.8.0.2,,1,2,now,1700000000,,1,1\nEND\n",
        )
        .unwrap();
        assert_eq!(clients[0].common_name, "alice");
        assert_eq!(clients[0].virtual_address, "10.8.0.2");
        assert_eq!(clients[0].connected_since_unix_seconds, 1_700_000_000);
        assert!(super::parse_clients("CLIENT_LIST,a,b,c\nEND\n").is_err());
        assert!(super::parse_clients("CLIENT_LIST,a,b,c,d,e,f,g,nope\nEND\n").is_err());
        assert!(super::parse_clients("CLIENT_LIST,a,b,c,d,e,f,g,1\n").is_err());
    }

    #[test]
    fn management_socket_must_be_absolute() {
        assert!(super::OpenVpnPlugin::new("run/openvpn.sock").is_err());
        assert!(super::OpenVpnPlugin::new("/run/openvpn.sock").is_ok());
    }

    #[test]
    fn server_plans_reject_unsafe_networks_and_secret_references() {
        let plan = plan();
        validate_server_plan(&plan).unwrap();
        let mut invalid = plan;
        invalid.private_key_secret_key = "../key".into();
        assert!(validate_server_plan(&invalid).is_err());
    }

    #[tokio::test]
    async fn apply_reads_secrets_only_transiently_and_never_persists_them() {
        let secrets = Arc::new(TestSecrets::default());
        let applier = Arc::new(TestApplier::default());
        let plugin = OpenVpnPlugin::with_secret_store_and_applier(
            "/run/openvpn.sock",
            secrets.clone(),
            applier.clone(),
        )
        .unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert_server_plan", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        for (key, value) in [
            ("ca", b"ca-pem".as_slice()),
            ("certificate", b"certificate-pem"),
            ("private-key", b"private-pem"),
        ] {
            secrets.put("vpn.openvpn", key, value).await.unwrap();
        }
        plugin
            .invoke("apply_server_plan", serde_json::json!({"id":"home"}))
            .await
            .unwrap();
        let applied = applier.servers.lock().unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].private_key, "private-pem");
        let persisted = plugin
            .store()
            .unwrap()
            .get(PLAN_NAMESPACE, "home")
            .unwrap()
            .unwrap();
        assert!(!persisted.contains("private-pem"));
        assert!(!persisted.contains("certificate-pem"));
    }

    #[tokio::test]
    async fn client_apply_uses_the_same_transient_secret_boundary() {
        let secrets = Arc::new(TestSecrets::default());
        let applier = Arc::new(TestApplier::default());
        let plugin = OpenVpnPlugin::with_secret_store_and_applier(
            "/run/openvpn.sock",
            secrets.clone(),
            applier.clone(),
        )
        .unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        let client = OpenVpnClientPlan {
            id: "laptop".into(),
            remote_host: "vpn.example.test".into(),
            remote_port: 1194,
            ca_secret_key: "ca".into(),
            certificate_secret_key: "certificate".into(),
            private_key_secret_key: "private-key".into(),
        };
        plugin
            .invoke("upsert_client_plan", serde_json::to_value(&client).unwrap())
            .await
            .unwrap();
        for (key, value) in [
            ("ca", b"ca-pem".as_slice()),
            ("certificate", b"certificate-pem"),
            ("private-key", b"private-pem"),
        ] {
            secrets.put("vpn.openvpn", key, value).await.unwrap();
        }
        plugin
            .invoke("apply_client_plan", serde_json::json!({"id":"laptop"}))
            .await
            .unwrap();
        plugin
            .invoke("stop_client", serde_json::json!({"id":"laptop"}))
            .await
            .unwrap();
        assert_eq!(
            applier.clients.lock().unwrap()[0].remote_host,
            "vpn.example.test"
        );
        let persisted = plugin
            .store()
            .unwrap()
            .get(CLIENT_PLAN_NAMESPACE, "laptop")
            .unwrap()
            .unwrap();
        assert!(!persisted.contains("private-pem"));
        assert_eq!(
            applier.removed_clients.lock().unwrap().as_slice(),
            ["laptop"]
        );
    }

    #[tokio::test]
    async fn client_dns_consumes_only_assignments_bound_to_that_openvpn_client() {
        let applier = Arc::new(TestApplier::default());
        let plugin = OpenVpnPlugin::with_secret_store_and_applier(
            "/run/openvpn.sock",
            Arc::new(TestSecrets::default()),
            applier.clone(),
        )
        .unwrap();
        let state = StateStore::open(":memory:").unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let assignment = VpnDnsAssignment {
            id: "family-zone".into(),
            domain: "family.example.test".into(),
            resolvers: vec!["10.8.0.53".parse().unwrap()],
            transport: VpnDnsTransport::Openvpn,
            interface_id: Some("laptop".into()),
        };
        state
            .put(
                "vpn.dns.assignments",
                &assignment.id,
                &serde_json::to_string(&assignment).unwrap(),
            )
            .unwrap();

        plugin
            .invoke("apply_client_dns", serde_json::json!({"id":"laptop"}))
            .await
            .unwrap();
        plugin
            .invoke("apply_client_dns", serde_json::json!({"id":"phone"}))
            .await
            .unwrap();

        let applied: serde_json::Value = serde_json::from_str(
            &state
                .get("vpn.dns.applied-assignments", "family-zone")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(applied["transport"], "openvpn");
        assert_eq!(applied["interface_id"], "laptop");
        assert_eq!(applied["assignment"]["domain"], "family.example.test");

        assert_eq!(
            applier.client_dns.lock().unwrap().as_slice(),
            &[ClientDnsApply {
                id: "laptop".into(),
                resolvers: vec!["10.8.0.53".parse().unwrap()],
                domains: vec!["~family.example.test".into()],
            }]
        );
        assert_eq!(
            applier.cleared_client_dns.lock().unwrap().as_slice(),
            ["phone"]
        );
    }

    #[tokio::test]
    async fn stopping_client_with_same_id_does_not_remove_server_plan_or_runtime() {
        let secrets = Arc::new(TestSecrets::default());
        let applier = Arc::new(TestApplier::default());
        let state = StateStore::open(":memory:").unwrap();
        let plugin = OpenVpnPlugin::with_secret_store_and_applier(
            "/run/openvpn.sock",
            secrets.clone(),
            applier.clone(),
        )
        .unwrap();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let server = plan();
        let client = OpenVpnClientPlan {
            id: server.id.clone(),
            remote_host: "vpn.example.test".into(),
            remote_port: 1194,
            ca_secret_key: server.ca_secret_key.clone(),
            certificate_secret_key: server.certificate_secret_key.clone(),
            private_key_secret_key: server.private_key_secret_key.clone(),
        };
        plugin
            .invoke("upsert_server_plan", serde_json::to_value(&server).unwrap())
            .await
            .unwrap();
        plugin
            .invoke("upsert_client_plan", serde_json::to_value(&client).unwrap())
            .await
            .unwrap();
        for (key, value) in [
            ("ca", b"ca-pem".as_slice()),
            ("certificate", b"certificate-pem"),
            ("private-key", b"private-pem"),
        ] {
            secrets.put("vpn.openvpn", key, value).await.unwrap();
        }
        plugin
            .invoke("apply_server_plan", serde_json::json!({"id":"home"}))
            .await
            .unwrap();
        plugin
            .invoke("apply_client_plan", serde_json::json!({"id":"home"}))
            .await
            .unwrap();
        let assignment = VpnDnsAssignment {
            id: "home-dns".into(),
            domain: "home.example.test".into(),
            resolvers: vec!["10.8.0.53".parse().unwrap()],
            transport: VpnDnsTransport::Openvpn,
            interface_id: Some("home".into()),
        };
        state
            .put(
                "vpn.dns.assignments",
                &assignment.id,
                &serde_json::to_string(&assignment).unwrap(),
            )
            .unwrap();
        plugin
            .invoke("apply_client_dns", serde_json::json!({"id":"home"}))
            .await
            .unwrap();
        assert!(
            state
                .get("vpn.dns.applied-assignments", "home-dns")
                .unwrap()
                .is_some()
        );

        plugin
            .invoke("stop_client", serde_json::json!({"id":"home"}))
            .await
            .unwrap();

        assert_eq!(applier.servers.lock().unwrap().len(), 1);
        assert_eq!(applier.clients.lock().unwrap().len(), 1);
        assert!(applier.removed_servers.lock().unwrap().is_empty());
        assert_eq!(applier.removed_clients.lock().unwrap().as_slice(), ["home"]);
        assert_eq!(plugin.plan("home").unwrap().id, "home");
        assert!(
            state
                .get("vpn.dns.applied-assignments", "home-dns")
                .unwrap()
                .is_none()
        );
    }
}
