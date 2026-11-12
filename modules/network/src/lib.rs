use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;
#[cfg(target_os = "macos")]
use std::time::Duration;
#[cfg(target_os = "macos")]
use tokio::io::AsyncReadExt;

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

fn parse_mtu(value: &str) -> Result<u32> {
    let mtu = value.trim().parse::<u32>()?;
    if mtu == 0 {
        bail!("network interface MTU must be nonzero")
    }
    Ok(mtu)
}

fn valid_interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(any(target_os = "macos", test))]
fn parse_ifconfig(input: &str) -> Result<Vec<NetworkInterface>> {
    let mut interfaces = Vec::new();
    let mut current: Option<NetworkInterface> = None;

    for line in input.lines() {
        let is_indented = line.chars().next().is_some_and(char::is_whitespace);
        if !is_indented {
            if let Some(interface) = current.take() {
                interfaces.push(interface);
            }
            let Some((name, details)) = line.split_once(':') else {
                continue;
            };
            if !valid_interface_name(name) {
                continue;
            }
            let flags = details
                .split_once('<')
                .and_then(|(_, rest)| rest.split_once('>'))
                .map(|(flags, _)| flags.split(',').collect::<Vec<_>>())
                .ok_or_else(|| anyhow::anyhow!("ifconfig interface header has invalid flags"))?;
            let mtu = details
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .find(|fields| fields[0] == "mtu")
                .map(|fields| parse_mtu(fields[1]))
                .transpose()?
                .ok_or_else(|| anyhow::anyhow!("ifconfig interface header has no MTU"))?;
            current = Some(NetworkInterface {
                name: name.to_owned(),
                state: if flags.contains(&"UP") {
                    "up".into()
                } else {
                    "down".into()
                },
                mtu,
                mac_address: None,
            });
            continue;
        }

        let Some(interface) = current.as_mut() else {
            continue;
        };
        if let Some(address) = line
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|fields| fields[0] == "ether")
            .map(|fields| fields[1].to_ascii_lowercase())
            .filter(|address| {
                address.len() == 17
                    && address.split(':').all(|octet| {
                        octet.len() == 2 && octet.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                    && address
                        .split(':')
                        .next()
                        .and_then(|octet| u8::from_str_radix(octet, 16).ok())
                        .is_some_and(|first_octet| first_octet & 1 == 0)
                    && address != "00:00:00:00:00:00"
            })
        {
            interface.mac_address = Some(address);
        }
    }
    if let Some(interface) = current {
        interfaces.push(interface);
    }
    interfaces.sort_by(|left, right| left.name.cmp(&right.name));
    if interfaces
        .windows(2)
        .any(|pair| pair[0].name == pair[1].name)
    {
        bail!("ifconfig returned duplicate interface names")
    }
    Ok(interfaces)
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

#[cfg(target_os = "macos")]
async fn macos_inventory() -> Result<Vec<NetworkInterface>> {
    use std::process::Stdio;
    use tokio::process::Command;

    const OUTPUT_LIMIT: u64 = 1024 * 1024;
    let mut child = Command::new("/sbin/ifconfig")
        .arg("-a")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("ifconfig stdout was not captured"))?;
    let read_output = async {
        let mut output = Vec::with_capacity(16 * 1024);
        stdout
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut output)
            .await?;
        if output.len() as u64 > OUTPUT_LIMIT {
            child.kill().await?;
            let _ = child.wait().await;
            bail!("ifconfig output exceeds its size limit")
        }
        let status = child.wait().await?;
        if !status.success() {
            bail!("ifconfig exited unsuccessfully")
        }
        Ok::<_, anyhow::Error>(output)
    };
    let output = match tokio::time::timeout(Duration::from_secs(3), read_output).await {
        Ok(result) => result?,
        Err(_) => {
            child.kill().await?;
            let _ = child.wait().await;
            bail!("ifconfig timed out")
        }
    };
    parse_ifconfig(std::str::from_utf8(&output)?)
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
            platforms: vec!["linux".into(), "macos".into()],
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
            description: "Read the live network-link inventory on demand without changing network configuration."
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
        #[cfg(target_os = "macos")]
        {
            Ok(serde_json::to_value(macos_inventory().await?)?)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            bail!("network inventory is not implemented on this platform")
        }
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn macos_ifconfig_inventory_is_parsed_and_sorted_without_exposing_invalid_addresses() {
        let interfaces = super::parse_ifconfig(
            "en1: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n\tether AA:BB:CC:DD:EE:FF\n\tinet 192.0.2.10 netmask 0xffffff00\nlo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nutun3: flags=8051<UP,POINTOPOINT,RUNNING> mtu 1280\n",
        )
        .unwrap();

        assert_eq!(interfaces.len(), 3);
        assert_eq!(interfaces[0].name, "en1");
        assert_eq!(interfaces[0].state, "up");
        assert_eq!(interfaces[0].mtu, 1500);
        assert_eq!(
            interfaces[0].mac_address.as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(interfaces[1].name, "lo0");
        assert_eq!(interfaces[1].mtu, 16384);
        assert_eq!(interfaces[2].name, "utun3");
        assert_eq!(interfaces[2].state, "up");
        assert_eq!(interfaces[2].mac_address, None);
    }

    #[test]
    fn malformed_macos_interface_data_is_rejected() {
        assert!(super::parse_ifconfig("en0: flags=UP mtu 1500\n").is_err());
        assert!(super::parse_ifconfig("en0: flags=<UP> mtu 0\n").is_err());
        assert!(
            super::parse_ifconfig("en0: flags=<UP> mtu 1500\nen0: flags=<UP> mtu 1500\n").is_err()
        );
        let interfaces =
            super::parse_ifconfig("en0: flags=<UP> mtu 1500\n\tether 01:00:5e:00:00:01\n").unwrap();
        assert_eq!(interfaces[0].mac_address, None);
    }
}
