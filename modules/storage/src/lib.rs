use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StorageDevice {
    pub id: String,
    pub size_bytes: u64,
    pub rotational: Option<bool>,
}

/// Read-only, on-demand device inventory. Storage mutation, pools, RAID, and ZFS remain
/// separate privileged provider plugins; the core daemon never treats persisted metadata as
/// evidence that a device is currently attached.
pub struct StoragePlugin;

#[cfg(target_os = "linux")]
fn parse_sectors(value: &str) -> Result<u64> {
    let sectors = value.trim().parse::<u64>()?;
    sectors
        .checked_mul(512)
        .ok_or_else(|| anyhow::anyhow!("device size overflows u64"))
}

#[cfg(target_os = "linux")]
fn inventory() -> Result<Vec<StorageDevice>> {
    let mut devices = Vec::new();
    for entry in std::fs::read_dir("/sys/block")? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if id.is_empty()
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            continue;
        }
        let root = entry.path();
        let size_bytes = parse_sectors(&std::fs::read_to_string(root.join("size"))?)?;
        let rotational = std::fs::read_to_string(root.join("queue/rotational"))
            .ok()
            .and_then(|value| match value.trim() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            });
        devices.push(StorageDevice {
            id,
            size_bytes,
            rotational,
        });
    }
    devices.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(devices)
}

#[cfg(not(target_os = "linux"))]
fn inventory() -> Result<Vec<StorageDevice>> {
    bail!("storage inventory is not implemented on this platform")
}

#[async_trait]
impl Plugin for StoragePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.core".into(),
            name: "Storage".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage".into(),
            title: "Storage".into(),
            icon: "drive".into(),
        }]
    }

    fn status(&self) -> serde_json::Value {
        match inventory() {
            Ok(devices) => serde_json::json!({"state":"healthy","devices":devices.len()}),
            Err(_) => serde_json::json!({"state":"unsupported"}),
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list".into(),
            title: "List storage devices".into(),
            description: "Read the live operating-system device inventory on demand.".into(),
            kind: OperationKind::Query,
            capability: "storage.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:storage.core".into())
        } else {
            bail!("unknown storage operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::to_value(inventory()?)?)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn sector_count_is_bounded_and_converted_to_bytes() {
        assert_eq!(super::parse_sectors("2\n").unwrap(), 1024);
        assert!(super::parse_sectors("not-a-number").is_err());
        assert!(super::parse_sectors(&u64::MAX.to_string()).is_err());
    }
}
