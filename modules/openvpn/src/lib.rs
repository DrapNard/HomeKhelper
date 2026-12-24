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
mod tests;
