use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;
use std::{collections::BTreeMap, path::Path, time::Duration};
use tokio::process::Command;

const WG_BINARY: &str = "/usr/bin/wg";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;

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

pub struct WireGuardPlugin;

impl WireGuardPlugin {
    pub fn is_available() -> bool {
        Path::new(WG_BINARY).is_file()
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
            id: "network.wireguard".into(),
            name: "WireGuard".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/wireguard".into(),
            title: "WireGuard".into(),
            icon: "network".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list_interfaces".into(),
            title: "List WireGuard interfaces".into(),
            description: "Read WireGuard interface and handshake state on demand without reading private keys or changing interfaces."
                .into(),
            kind: OperationKind::Query,
            capability: "network.wireguard.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_interfaces" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:network.wireguard".into())
        } else {
            bail!("unknown WireGuard operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::to_value(inventory().await?)?)
    }
}

#[cfg(test)]
mod tests {
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn secret_free_wireguard_status_is_strictly_parsed() {
        let mut interfaces = super::parse_interfaces("wg0 wg1\n").unwrap();
        super::add_handshakes(&mut interfaces, &format!("wg0 {KEY} 42\n")).unwrap();
        assert_eq!(interfaces["wg0"][0].latest_handshake_unix_seconds, 42);
        assert!(super::parse_interfaces("wg0 wg0").is_err());
        assert!(super::add_handshakes(&mut interfaces, "wg0 private-key 1\n").is_err());
        assert!(super::add_handshakes(&mut interfaces, &format!("unknown {KEY} 1\n")).is_err());
    }
}
