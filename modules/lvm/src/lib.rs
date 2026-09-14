use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use tokio::process::Command;

const LVS_BINARY: &str = "/usr/sbin/lvs";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct LogicalVolume {
    pub volume_group: String,
    pub name: String,
    pub size_bytes: u64,
    pub attributes: String,
}

#[derive(Deserialize)]
struct Report {
    report: Vec<ReportEntry>,
}
#[derive(Deserialize)]
struct ReportEntry {
    lv: Vec<RawVolume>,
}
#[derive(Deserialize)]
struct RawVolume {
    vg_name: String,
    lv_name: String,
    lv_size: String,
    lv_attr: String,
}

pub struct LvmPlugin;
impl LvmPlugin {
    pub fn is_available() -> bool {
        Path::new(LVS_BINARY).is_file()
    }
}

fn identifier(value: &str, label: &str) -> Result<String> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
    {
        bail!("LVM {label} is invalid")
    }
    Ok(value.into())
}

fn attributes(value: &str) -> Result<String> {
    if value.is_empty() || value.len() > 64 || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        bail!("LVM attributes are invalid")
    }
    Ok(value.into())
}

fn parse_volumes(output: &[u8]) -> Result<Vec<LogicalVolume>> {
    if output.len() > MAX_OUTPUT_BYTES {
        bail!("lvs output exceeds its limit")
    }
    let report: Report =
        serde_json::from_slice(output).map_err(|_| anyhow!("lvs returned invalid JSON"))?;
    let mut volumes = Vec::new();
    for entry in report.report {
        for raw in entry.lv {
            let size_bytes = raw
                .lv_size
                .trim()
                .parse()
                .map_err(|_| anyhow!("lvs returned an invalid size"))?;
            volumes.push(LogicalVolume {
                volume_group: identifier(raw.vg_name.trim(), "volume group")?,
                name: identifier(raw.lv_name.trim(), "logical volume")?,
                size_bytes,
                attributes: attributes(raw.lv_attr.trim())?,
            });
        }
    }
    volumes.sort_by(|left, right| {
        left.volume_group
            .cmp(&right.volume_group)
            .then(left.name.cmp(&right.name))
    });
    if volumes
        .windows(2)
        .any(|pair| pair[0].volume_group == pair[1].volume_group && pair[0].name == pair[1].name)
    {
        bail!("lvs returned duplicate logical volumes")
    }
    Ok(volumes)
}

async fn list_volumes() -> Result<Vec<LogicalVolume>> {
    let output = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(LVS_BINARY);
        command
            .args([
                "--reportformat",
                "json",
                "--units",
                "b",
                "--nosuffix",
                "--options",
                "vg_name,lv_name,lv_size,lv_attr",
            ])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/bin")
            .env("LANG", "C")
            .kill_on_drop(true);
        Ok::<_, anyhow::Error>(command.output().await?)
    })
    .await
    .map_err(|_| anyhow!("lvs command timed out"))??;
    if !output.status.success() {
        bail!("lvs inventory failed with {}", output.status)
    }
    parse_volumes(&output.stdout)
}

#[async_trait]
impl Plugin for LvmPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.lvm".into(),
            name: "LVM storage".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/lvm".into(),
            title: "LVM".into(),
            icon: "drive".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation { id: "list_volumes".into(), title: "List logical volumes".into(), description: "Read LVM logical volume inventory on demand without activating, creating, resizing, or deleting volumes.".into(), kind: OperationKind::Query, capability: "storage.lvm.view".into(), input_example: serde_json::json!({}) }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_volumes" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:storage.lvm".into())
        } else {
            bail!("unknown LVM operation or invalid input")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::to_value(list_volumes().await?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lvm_json_is_strictly_parsed() {
        let volumes = parse_volumes(br#"{"report":[{"lv":[{"vg_name":"system","lv_name":"root","lv_size":"1073741824","lv_attr":"-wi-a-----"}]}]}"#).unwrap();
        assert_eq!(volumes[0].size_bytes, 1_073_741_824);
        assert!(parse_volumes(br#"{"report":[{"lv":[{"vg_name":"../bad","lv_name":"root","lv_size":"1","lv_attr":"a"}]}]}"#).is_err());
        assert!(parse_volumes(br#"{"report":[{"lv":[{"vg_name":"system","lv_name":"root","lv_size":"bad","lv_attr":"a"}]}]}"#).is_err());
    }
}
