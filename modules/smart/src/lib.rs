use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::process::Command;

const SMARTCTL_BINARY: &str = "/usr/sbin/smartctl";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SmartDeviceHealth {
    pub device: String,
    pub passed: bool,
    pub temperature_celsius: Option<u32>,
    pub power_on_hours: Option<u64>,
}

#[derive(Deserialize)]
struct SmartctlDocument {
    smart_status: Option<SmartStatus>,
    temperature: Option<Temperature>,
    power_on_time: Option<PowerOnTime>,
}
#[derive(Deserialize)]
struct SmartStatus {
    passed: bool,
}
#[derive(Deserialize)]
struct Temperature {
    current: Option<u32>,
}
#[derive(Deserialize)]
struct PowerOnTime {
    hours: Option<u64>,
}

pub struct SmartPlugin {
    devices: Vec<PathBuf>,
}
impl SmartPlugin {
    pub fn new(devices: Vec<PathBuf>) -> Self {
        Self { devices }
    }
    pub fn is_available() -> bool {
        Path::new(SMARTCTL_BINARY).is_file()
    }
}

fn validate_device(path: &Path) -> Result<&str> {
    let name = path.file_name().and_then(|name| name.to_str());
    if !path.is_absolute()
        || path.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
    {
        bail!("SMART device must be a direct portable /dev path")
    }
    Ok(name.expect("validated device name"))
}

fn parse_health(device: &Path, output: &[u8]) -> Result<SmartDeviceHealth> {
    if output.len() > MAX_OUTPUT_BYTES {
        bail!("smartctl output exceeds its limit")
    }
    let document: SmartctlDocument =
        serde_json::from_slice(output).map_err(|_| anyhow!("smartctl returned invalid JSON"))?;
    Ok(SmartDeviceHealth {
        device: validate_device(device)?.into(),
        passed: document
            .smart_status
            .context("smartctl did not report overall health")?
            .passed,
        temperature_celsius: document
            .temperature
            .and_then(|temperature| temperature.current),
        power_on_hours: document.power_on_time.and_then(|time| time.hours),
    })
}

async fn read_health(device: PathBuf) -> Result<SmartDeviceHealth> {
    validate_device(&device)?;
    let output = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(SMARTCTL_BINARY);
        command
            .args([
                "--json=c",
                "--health",
                "--attributes",
                "--log=error",
                device.to_str().expect("validated UTF-8 device"),
            ])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/bin")
            .env("LANG", "C")
            .kill_on_drop(true);
        Ok::<_, anyhow::Error>(command.output().await?)
    })
    .await
    .map_err(|_| anyhow!("smartctl command timed out"))??;
    if !output.status.success() {
        bail!("smartctl health query failed with {}", output.status)
    }
    parse_health(&device, &output.stdout)
}

#[async_trait]
impl Plugin for SmartPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.smart".into(),
            name: "SMART health".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/smart".into(),
            title: "SMART health".into(),
            icon: "drive".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation { id: "snapshot".into(), title: "Read SMART health".into(), description: "Read configured SMART device health on demand; this operation cannot modify disks or SMART settings.".into(), kind: OperationKind::Query, capability: "storage.smart.view".into(), input_example: serde_json::json!({}) }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "snapshot" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:storage.smart".into())
        } else {
            bail!("unknown SMART operation or invalid input")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        let mut health = Vec::with_capacity(self.devices.len());
        for device in &self.devices {
            health.push(read_health(device.clone()).await?);
        }
        Ok(serde_json::to_value(health)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parser_is_read_only_and_strict() {
        let health = parse_health(Path::new("/dev/sda"), br#"{"smart_status":{"passed":true},"temperature":{"current":33},"power_on_time":{"hours":42}}"#).unwrap();
        assert!(health.passed);
        assert_eq!(health.temperature_celsius, Some(33));
        assert_eq!(health.power_on_hours, Some(42));
        assert!(
            parse_health(
                Path::new("/dev/../sda"),
                br#"{"smart_status":{"passed":true}}"#
            )
            .is_err()
        );
        assert!(parse_health(Path::new("/dev/sda"), br#"{}"#).is_err());
    }
}
