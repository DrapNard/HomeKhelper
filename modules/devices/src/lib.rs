use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(any(target_os = "macos", test))]
const MAX_SYSTEM_PROFILER_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
#[cfg(any(target_os = "macos", test))]
const MAX_SYSTEM_PROFILER_DEVICES: usize = 4096;
#[cfg(any(target_os = "macos", test))]
const MAX_SYSTEM_PROFILER_DEPTH: usize = 32;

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

/// Parse the stable keys emitted by `system_profiler -json SPUSBDataType`. Serial numbers are
/// deliberately ignored: the inventory needs a per-boot location identifier, not a persistent
/// device tracking identifier.
#[cfg(any(target_os = "macos", test))]
fn macos_usb_inventory_from_json(bytes: &[u8]) -> Result<Vec<UsbDevice>> {
    if bytes.len() > MAX_SYSTEM_PROFILER_OUTPUT_BYTES {
        bail!("macOS USB inventory exceeds its output limit")
    }
    let document: serde_json::Value = serde_json::from_slice(bytes)?;
    let root = document
        .get("SPUSBDataType")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("macOS USB inventory has no SPUSBDataType array"))?;
    let mut devices = Vec::new();
    for (index, item) in root.iter().enumerate() {
        collect_macos_usb_items(item, &format!("usb-{index}"), 0, &mut devices)?;
    }
    devices.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(devices)
}

#[cfg(any(target_os = "macos", test))]
fn collect_macos_usb_items(
    item: &serde_json::Value,
    path: &str,
    depth: usize,
    devices: &mut Vec<UsbDevice>,
) -> Result<()> {
    if depth > MAX_SYSTEM_PROFILER_DEPTH {
        bail!("macOS USB inventory nesting exceeds its limit")
    }
    let object = item
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("macOS USB inventory entry is not an object"))?;
    let field = |name: &str| {
        object
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
    };
    let vendor = field("vendor_id");
    let product_id = field("product_id");
    match (vendor, product_id) {
        (Some(vendor), Some(product_id)) => {
            if devices.len() >= MAX_SYSTEM_PROFILER_DEVICES {
                bail!("macOS USB inventory contains too many devices")
            }
            let location = field("location_id")
                .map(parse_macos_usb_location)
                .transpose()?;
            let id = location.unwrap_or_else(|| path.to_owned());
            if devices.iter().any(|device| device.id == id) {
                bail!("macOS USB inventory contains duplicate device locations")
            }
            devices.push(UsbDevice {
                id,
                vendor_id: parse_macos_usb_identifier(vendor, "vendor")?,
                product_id: parse_macos_usb_identifier(product_id, "product")?,
                manufacturer: field("manufacturer").and_then(clean_macos_display_value),
                product: field("_name").and_then(clean_macos_display_value),
            });
        }
        (None, None) => {}
        _ => bail!("macOS USB inventory entry has an incomplete vendor/product identity"),
    }

    if let Some(children) = object.get("_items") {
        let children = children
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("macOS USB inventory _items field is not an array"))?;
        for (index, child) in children.iter().enumerate() {
            collect_macos_usb_items(child, &format!("{path}-{index}"), depth + 1, devices)?;
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_usb_identifier(value: &str, label: &str) -> Result<String> {
    let value = value
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default()
        .strip_prefix("0x")
        .ok_or_else(|| anyhow::anyhow!("macOS USB {label} identifier is not hexadecimal"))?;
    if value.len() != 4 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("macOS USB {label} identifier is not four hexadecimal digits")
    }
    Ok(value.to_ascii_lowercase())
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_usb_location(value: &str) -> Result<String> {
    let value = value
        .strip_prefix("0x")
        .ok_or_else(|| anyhow::anyhow!("macOS USB location is not hexadecimal"))?;
    if value.is_empty() || value.len() > 8 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("macOS USB location is invalid")
    }
    Ok(format!("usb@{}", value.to_ascii_lowercase()))
}

#[cfg(any(target_os = "macos", test))]
fn clean_macos_display_value(value: &str) -> Option<String> {
    (!value.is_empty()
        && value.len() <= 256
        && value.chars().all(|character| !character.is_control()))
    .then(|| value.to_owned())
}

#[cfg(target_os = "macos")]
async fn macos_usb_inventory() -> Result<Vec<UsbDevice>> {
    use tokio::io::AsyncReadExt;

    let mut child = tokio::process::Command::new("/usr/sbin/system_profiler")
        .args(["-json", "SPUSBDataType"])
        .env_clear()
        .env("LANG", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("system_profiler stdout was not captured"))?;
    let output = tokio::time::timeout(Duration::from_secs(15), async {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_SYSTEM_PROFILER_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > MAX_SYSTEM_PROFILER_OUTPUT_BYTES {
            let _ = child.kill().await;
            bail!("macOS USB inventory exceeds its output limit")
        }
        let status = child.wait().await?;
        if !status.success() {
            bail!("system_profiler failed with status {status}")
        }
        macos_usb_inventory_from_json(&bytes)
    })
    .await
    .map_err(|_| anyhow::anyhow!("macOS USB inventory timed out"))??;
    Ok(output)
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
            platforms: vec!["linux".into(), "macos".into()],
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
        let mut operations = vec![PluginOperation {
            id: "list_usb".into(),
            title: "List USB devices".into(),
            description: "Read the live USB inventory on demand without changing device state."
                .into(),
            kind: OperationKind::Query,
            capability: "devices.view".into(),
            input_example: serde_json::json!({}),
        }];
        #[cfg(target_os = "linux")]
        operations.push(PluginOperation {
                id: "list_pci".into(),
                title: "List PCI devices".into(),
                description: "Read the live Linux PCI/PCIe inventory on demand without binding drivers or changing device state.".into(),
                kind: OperationKind::Query,
                capability: "devices.view".into(),
                input_example: serde_json::json!({}),
            });
        operations
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if (operation == "list_usb" || (cfg!(target_os = "linux") && operation == "list_pci"))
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
        #[cfg(target_os = "macos")]
        {
            if operation == "list_usb" {
                return serde_json::to_value(macos_usb_inventory().await?);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("device inventory operation is not implemented on this platform")
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn macos_usb_inventory_parses_nested_devices_without_serial_numbers() {
        let fixture = json!({
            "SPUSBDataType": [{
                "_name": "USB Bus",
                "_items": [
                    {
                        "_name": "Storage Device",
                        "vendor_id": "0x05AC (Apple Inc.)",
                        "product_id": "0x1234 (Storage Device)",
                        "location_id": "0x00100000",
                        "manufacturer": "Apple Inc.",
                        "serial_num": "must-not-be-exposed"
                    },
                    {
                        "_name": "Nested Hub",
                        "_items": [{
                            "_name": "Camera",
                            "vendor_id": "0x046D (Logitech Inc.)",
                            "product_id": "0x0825 (Webcam)",
                            "location_id": "0x00200000"
                        }]
                    }
                ]
            }]
        })
        .to_string();

        let devices = super::macos_usb_inventory_from_json(fixture.as_bytes()).unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].id, "usb@00100000");
        assert_eq!(devices[0].vendor_id, "05ac");
        assert_eq!(devices[0].product_id, "1234");
        assert_eq!(devices[0].product.as_deref(), Some("Storage Device"));
        assert!(devices[0].id != "must-not-be-exposed");
        assert_eq!(devices[1].id, "usb@00200000");
        assert_eq!(devices[1].manufacturer, None);
    }

    #[test]
    fn macos_usb_inventory_rejects_malformed_or_ambiguous_entries() {
        assert!(super::macos_usb_inventory_from_json(br#"{"Other":[]}"#).is_err());
        assert!(
            super::macos_usb_inventory_from_json(br#"{"SPUSBDataType":[{"vendor_id":"0x1234"}]}"#)
                .is_err()
        );
        assert!(
            super::macos_usb_inventory_from_json(
                br#"{"SPUSBDataType":[{"vendor_id":"oops","product_id":"0x1234"}]}"#
            )
            .is_err()
        );
        assert!(
            super::macos_usb_inventory_from_json(br#"{"SPUSBDataType":[{"_items":{}}]}"#).is_err()
        );
        let duplicate = br#"{"SPUSBDataType":[{"vendor_id":"0x1234","product_id":"0x5678","location_id":"0x1"},{"vendor_id":"0x1234","product_id":"0x5678","location_id":"0x1"}]}"#;
        assert!(super::macos_usb_inventory_from_json(duplicate).is_err());
        assert!(super::parse_macos_usb_location("0x0123456789").is_err());
    }

    #[test]
    fn macos_usb_inventory_enforces_the_output_limit() {
        let oversized = vec![b' '; super::MAX_SYSTEM_PROFILER_OUTPUT_BYTES + 1];
        assert!(super::macos_usb_inventory_from_json(&oversized).is_err());
    }

    #[test]
    fn macos_usb_inventory_enforces_nesting_and_device_count_limits() {
        let mut nested = json!({});
        for _ in 0..=super::MAX_SYSTEM_PROFILER_DEPTH {
            nested = json!({"_items": [nested]});
        }
        let nested_fixture = json!({"SPUSBDataType": [nested]}).to_string();
        assert!(super::macos_usb_inventory_from_json(nested_fixture.as_bytes()).is_err());

        let too_many_devices: Vec<_> = (0..=super::MAX_SYSTEM_PROFILER_DEVICES)
            .map(|index| {
                json!({
                    "vendor_id": "0x1234 (Vendor)",
                    "product_id": "0x5678 (Product)",
                    "location_id": format!("0x{index:08x}")
                })
            })
            .collect();
        let count_fixture = json!({"SPUSBDataType": too_many_devices}).to_string();
        assert!(super::macos_usb_inventory_from_json(count_fixture.as_bytes()).is_err());
    }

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
