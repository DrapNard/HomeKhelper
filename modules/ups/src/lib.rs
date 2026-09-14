use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;
use std::{collections::BTreeMap, path::Path, time::Duration};
use tokio::process::Command;

const UPSC_BINARY: &str = "/usr/bin/upsc";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct UpsSnapshot {
    pub status: String,
    pub battery_charge_percent: Option<u8>,
    pub load_percent: Option<u8>,
}

pub struct UpsPlugin {
    target: String,
}

impl UpsPlugin {
    pub fn new(target: impl Into<String>) -> Result<Self> {
        let target = target.into();
        validate_target(&target)?;
        Ok(Self { target })
    }

    /// Discovery is opt-in and the NUT client is checked at a fixed location to avoid a
    /// configurable executable becoming a host-command execution primitive.
    pub fn is_available() -> bool {
        Path::new(UPSC_BINARY).is_file()
    }
}

fn validate_target(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-' | b'@' | b':' | b'[' | b']')
        })
    {
        bail!("UPS target is not portable")
    }
    Ok(())
}

fn percentage(values: &BTreeMap<String, String>, key: &str) -> Result<Option<u8>> {
    let Some(value) = values.get(key) else {
        return Ok(None);
    };
    let percentage = value
        .parse::<u8>()
        .map_err(|_| anyhow!("NUT returned an invalid {key}"))?;
    if percentage > 100 {
        bail!("NUT returned an out-of-range {key}")
    }
    Ok(Some(percentage))
}

fn parse_snapshot(output: &str) -> Result<UpsSnapshot> {
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for line in output.lines() {
        let Some((key, value)) = line.split_once(": ") else {
            bail!("NUT returned an invalid status line")
        };
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'))
            || value.is_empty()
            || value.len() > 512
        {
            bail!("NUT returned an invalid status field")
        }
        if values.insert(key.into(), value.into()).is_some() {
            bail!("NUT returned a duplicate status field")
        }
    }
    let status = values
        .get("ups.status")
        .filter(|status| {
            status
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte == b' ')
        })
        .cloned()
        .ok_or_else(|| anyhow!("NUT returned no valid ups.status"))?;
    Ok(UpsSnapshot {
        status,
        battery_charge_percent: percentage(&values, "battery.charge")?,
        load_percent: percentage(&values, "ups.load")?,
    })
}

async fn snapshot(target: &str) -> Result<UpsSnapshot> {
    let output = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(UPSC_BINARY);
        command
            .arg(target)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .kill_on_drop(true);
        Ok::<_, anyhow::Error>(command.output().await?)
    })
    .await
    .map_err(|_| anyhow!("NUT status command timed out"))??;
    if !output.status.success() {
        bail!("NUT status command failed with {}", output.status)
    }
    if output.stdout.len() > MAX_OUTPUT_BYTES {
        bail!("NUT status output exceeds its limit")
    }
    parse_snapshot(std::str::from_utf8(&output.stdout)?)
}

#[async_trait]
impl Plugin for UpsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "power.ups".into(),
            name: "UPS".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Widget {
            id: "ups.status".into(),
            title: "UPS".into(),
            kind: "status".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "snapshot".into(),
            title: "Read UPS status".into(),
            description:
                "Read the configured NUT UPS status once on demand; no UPS command is issued."
                    .into(),
            kind: OperationKind::Query,
            capability: "ups.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "snapshot" && (input.is_null() || input == &serde_json::json!({})) {
            Ok(format!("ups:{}", self.target))
        } else {
            bail!("unknown UPS operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::to_value(snapshot(&self.target).await?)?)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn nut_snapshot_is_strictly_parsed() {
        let snapshot =
            super::parse_snapshot("battery.charge: 88\nups.load: 10\nups.status: OL CHRG\n")
                .unwrap();
        assert_eq!(snapshot.status, "OL CHRG");
        assert_eq!(snapshot.battery_charge_percent, Some(88));
        assert_eq!(snapshot.load_percent, Some(10));
        assert!(super::parse_snapshot("ups.status: OL\nups.load: 101\n").is_err());
        assert!(super::parse_snapshot("ups.status: lower\n").is_err());
        assert!(super::parse_snapshot("ups.status: OL\nups.status: OB\n").is_err());
    }

    #[test]
    fn target_cannot_inject_command_arguments() {
        assert!(super::UpsPlugin::new("ups@127.0.0.1").is_ok());
        assert!(super::UpsPlugin::new("ups;shutdown").is_err());
        assert!(super::UpsPlugin::new("ups name").is_err());
    }
}
