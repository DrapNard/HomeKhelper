use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const MANAGEMENT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MANAGEMENT_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OpenVpnClient {
    pub common_name: String,
    pub virtual_address: String,
    pub connected_since_unix_seconds: u64,
}

pub struct OpenVpnPlugin {
    socket: PathBuf,
}

impl OpenVpnPlugin {
    pub fn new(socket: impl Into<PathBuf>) -> Result<Self> {
        let socket = socket.into();
        if !socket.is_absolute() {
            bail!("OpenVPN management socket must be absolute")
        }
        Ok(Self { socket })
    }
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
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "network.openvpn".into(),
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
        vec![PluginOperation {
            id: "list_clients".into(),
            title: "List OpenVPN clients".into(),
            description:
                "Read connected OpenVPN clients from the configured local management socket.".into(),
            kind: OperationKind::Query,
            capability: "network.openvpn.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_clients" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:network.openvpn".into())
        } else {
            bail!("unknown OpenVPN operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::to_value(clients(&self.socket).await?)?)
    }
}

#[cfg(test)]
mod tests {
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
}
