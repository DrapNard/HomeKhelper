use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;

/// Read-only network link information. Address assignment, routing, firewall, VPN, and service
/// configuration remain explicit privileged provider plugins rather than daemon capabilities.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct NetworkInterface {
    pub name: String,
    pub state: String,
    pub mtu: u32,
    pub mac_address: Option<String>,
}

pub struct NetworkPlugin;

#[cfg(target_os = "linux")]
fn parse_mtu(value: &str) -> Result<u32> {
    let mtu = value.trim().parse::<u32>()?;
    if mtu == 0 {
        bail!("network interface MTU must be nonzero")
    }
    Ok(mtu)
}

#[cfg(target_os = "linux")]
fn valid_interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(target_os = "linux")]
fn inventory() -> Result<Vec<NetworkInterface>> {
    let mut interfaces = Vec::new();
    for entry in std::fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !valid_interface_name(&name) {
            continue;
        }
        let root = entry.path();
        let state = std::fs::read_to_string(root.join("operstate"))?
            .trim()
            .to_owned();
        let mtu = parse_mtu(&std::fs::read_to_string(root.join("mtu"))?)?;
        let mac_address = std::fs::read_to_string(root.join("address"))
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty() && value != "00:00:00:00:00:00");
        interfaces.push(NetworkInterface {
            name,
            state,
            mtu,
            mac_address,
        });
    }
    interfaces.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(interfaces)
}

#[async_trait]
impl Plugin for NetworkPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "network.core".into(),
            name: "Network".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network".into(),
            title: "Network".into(),
            icon: "network".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list_interfaces".into(),
            title: "List network interfaces".into(),
            description: "Read the live Linux network-link inventory on demand without changing network configuration."
                .into(),
            kind: OperationKind::Query,
            capability: "network.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_interfaces" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:network.core".into())
        } else {
            bail!("unknown network operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        #[cfg(target_os = "linux")]
        {
            Ok(serde_json::to_value(inventory()?)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("network inventory is not implemented on this platform")
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn interface_values_are_strictly_validated() {
        assert_eq!(super::parse_mtu("1500\n").unwrap(), 1500);
        assert!(super::parse_mtu("0").is_err());
        assert!(super::parse_mtu("not-a-number").is_err());
        assert!(super::valid_interface_name("enp0s3"));
        assert!(super::valid_interface_name("br-home"));
        assert!(!super::valid_interface_name("../../bad"));
        assert!(!super::valid_interface_name(""));
    }
}
