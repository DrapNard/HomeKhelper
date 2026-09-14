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

pub struct DevicesPlugin;

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn hexadecimal_id(value: &str) -> Result<String> {
    let value = value.trim();
    if value.len() != 4 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("USB identifier is not four hexadecimal digits")
    }
    Ok(value.to_ascii_lowercase())
}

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
        vec![PluginOperation {
            id: "list_usb".into(),
            title: "List USB devices".into(),
            description:
                "Read the live Linux USB inventory on demand without changing device state.".into(),
            kind: OperationKind::Query,
            capability: "devices.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_usb" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:devices.core".into())
        } else {
            bail!("unknown devices operation or invalid input")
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
            bail!("device inventory is not implemented on this platform")
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn usb_identifiers_and_display_strings_are_bounded() {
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
}
