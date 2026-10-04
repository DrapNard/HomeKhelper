use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct UsbDevice {
    pub id: String,
    pub vendor_id: String,
    pub product_id: String,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PciDevice {
    /// Linux PCI domain:bus:device.function identifier, never a user supplied path.
    pub address: String,
    pub vendor_id: String,
    pub device_id: String,
    pub class: String,
    pub driver: Option<String>,
}

pub struct DevicesPlugin;

#[cfg(any(target_os = "linux", test))]
fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(any(target_os = "linux", test))]
fn hexadecimal_id(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() != 4 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("USB identifier is not four hexadecimal digits")
    }
    Ok(value.to_ascii_lowercase())
}

#[cfg(any(target_os = "linux", test))]
fn pci_hexadecimal_id(value: &str, digits: usize, label: &str) -> Result<String> {
    let value = value.trim().strip_prefix("0x").unwrap_or(value.trim());
    if value.len() != digits || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("PCI {label} is not {digits} hexadecimal digits")
    }
    Ok(value.to_ascii_lowercase())
}

#[cfg(any(target_os = "linux", test))]
fn pci_address(value: &str) -> Result<&str> {
    let bytes = value.as_bytes();
    if bytes.len() != 12
        || !bytes[0..4].iter().all(u8::is_ascii_hexdigit)
        || bytes[4] != b':'
        || !bytes[5..7].iter().all(u8::is_ascii_hexdigit)
        || bytes[7] != b':'
        || !bytes[8..10].iter().all(u8::is_ascii_hexdigit)
        || bytes[10] != b'.'
        || !bytes[11].is_ascii_hexdigit()
    {
        bail!("PCI address is invalid")
    }
    Ok(value)
}

#[cfg(any(target_os = "linux", test))]
fn display_value(value: Result<String, std::io::Error>) -> Option<String> {
    let value = value.ok()?;
    let value = value.trim();
    (!value.is_empty()
        && value.len() <= 256
        && value.chars().all(|character| !character.is_control()))
    .then(|| value.into())
}

#[cfg(target_os = "linux")]
fn inventory() -> Result<Vec<UsbDevice>> {
    let mut devices = Vec::new();
    for entry in std::fs::read_dir("/sys/bus/usb/devices")? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if !portable_identifier(&id) {
            continue;
        }
        let root = entry.path();
        let Ok(vendor) = std::fs::read_to_string(root.join("idVendor")) else {
            continue;
        };
        let Ok(product) = std::fs::read_to_string(root.join("idProduct")) else {
            continue;
        };
        devices.push(UsbDevice {
            id,
            vendor_id: hexadecimal_id(&vendor)?,
            product_id: hexadecimal_id(&product)?,
            manufacturer: display_value(std::fs::read_to_string(root.join("manufacturer"))),
            product: display_value(std::fs::read_to_string(root.join("product"))),
        });
    }
    devices.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(devices)
}

#[cfg(target_os = "linux")]
fn pci_inventory_at(root: &std::path::Path) -> Result<Vec<PciDevice>> {
    let mut devices = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let address = entry.file_name().to_string_lossy().into_owned();
        if pci_address(&address).is_err() {
            continue;
        }
        let path = entry.path();
        let Ok(vendor) = std::fs::read_to_string(path.join("vendor")) else {
            continue;
        };
        let Ok(device) = std::fs::read_to_string(path.join("device")) else {
            continue;
        };
        let Ok(class) = std::fs::read_to_string(path.join("class")) else {
            continue;
        };
        let driver = std::fs::read_link(path.join("driver"))
            .ok()
            .and_then(|driver| {
                driver
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .filter(|driver| portable_identifier(driver));
        devices.push(PciDevice {
            address,
            vendor_id: pci_hexadecimal_id(&vendor, 4, "vendor identifier")?,
            device_id: pci_hexadecimal_id(&device, 4, "device identifier")?,
            class: pci_hexadecimal_id(&class, 6, "class")?,
            driver,
        });
    }
    devices.sort_by(|left, right| left.address.cmp(&right.address));
    Ok(devices)
}

#[cfg(target_os = "linux")]
fn pci_inventory() -> Result<Vec<PciDevice>> {
    pci_inventory_at(std::path::Path::new("/sys/bus/pci/devices"))
}

#[async_trait]
impl Plugin for DevicesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "devices.core".into(),
            name: "Devices".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/devices".into(),
            title: "Devices".into(),
            icon: "usb".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list_usb".into(),
                title: "List USB devices".into(),
                description: "Read the live Linux USB inventory on demand without changing device state.".into(),
                kind: OperationKind::Query,
                capability: "devices.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "list_pci".into(),
                title: "List PCI devices".into(),
                description: "Read the live Linux PCI/PCIe inventory on demand without binding drivers or changing device state.".into(),
                kind: OperationKind::Query,
                capability: "devices.view".into(),
                input_example: serde_json::json!({}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if matches!(operation, "list_usb" | "list_pci")
            && (input.is_null() || input == &serde_json::json!({}))
        {
            Ok("plugin:devices.core".into())
        } else {
            bail!("unknown devices operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        #[cfg(target_os = "linux")]
        {
            match operation {
                "list_usb" => Ok(serde_json::to_value(inventory()?)?),
                "list_pci" => Ok(serde_json::to_value(pci_inventory()?)?),
                _ => unreachable!("operation resource validation accepts only known operations"),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("device inventory is not implemented on this platform")
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn usb_identifiers_and_display_strings_are_bounded() {
        assert!(super::portable_identifier("usb-1_2.3"));
        assert!(!super::portable_identifier("../../etc"));
        assert_eq!(super::hexadecimal_id("1A2b\n").unwrap(), "1a2b");
        assert!(super::hexadecimal_id("123").is_err());
        assert!(super::hexadecimal_id("zzzz").is_err());
        assert_eq!(
            super::display_value(Ok("ACME USB Hub\n".into())),
            Some("ACME USB Hub".into())
        );
        assert_eq!(super::display_value(Ok("bad\u{0000}name".into())), None);
        assert_eq!(
            super::display_value(Err(std::io::Error::other("missing"))),
            None
        );
    }

    #[test]
    fn pci_identifiers_and_addresses_are_strict() {
        assert_eq!(super::pci_address("0000:0a:1f.0").unwrap(), "0000:0a:1f.0");
        assert!(super::pci_address("../../etc").is_err());
        assert_eq!(
            super::pci_hexadecimal_id("0x8086\n", 4, "vendor").unwrap(),
            "8086"
        );
        assert!(super::pci_hexadecimal_id("0x123", 4, "vendor").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pci_inventory_parses_only_valid_sysfs_entries() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("homekhelper-pci-{nonce}"));
        let device = root.join("0000:00:1f.0");
        fs::create_dir_all(&device).unwrap();
        fs::write(device.join("vendor"), "0x8086\n").unwrap();
        fs::write(device.join("device"), "0x1234\n").unwrap();
        fs::write(device.join("class"), "0x010601\n").unwrap();
        assert_eq!(super::pci_inventory_at(&root).unwrap()[0].class, "010601");
        fs::remove_dir_all(root).unwrap();
    }
}
