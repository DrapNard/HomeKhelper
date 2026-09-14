use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;

/// A deliberately small, point-in-time system reading. It is only collected when an authorized
/// client explicitly invokes `snapshot`; this plugin starts no sampler, timer, or worker.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct MonitoringSnapshot {
    pub uptime_seconds: f64,
    pub load_1: f64,
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
}

pub struct MonitoringPlugin;

#[cfg(target_os = "linux")]
fn parse_snapshot(loadavg: &str, meminfo: &str, uptime: &str) -> Result<MonitoringSnapshot> {
    let load_1 = loadavg
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("/proc/loadavg is empty"))?
        .parse::<f64>()?;
    if !load_1.is_finite() || load_1 < 0.0 {
        bail!("/proc/loadavg contains an invalid one-minute load")
    }

    let uptime_seconds = uptime
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("/proc/uptime is empty"))?
        .parse::<f64>()?;
    if !uptime_seconds.is_finite() || uptime_seconds < 0.0 {
        bail!("/proc/uptime contains an invalid uptime")
    }

    let mut total = None;
    let mut available = None;
    for line in meminfo.lines() {
        let mut fields = line.split_whitespace();
        let Some(label) = fields.next() else {
            continue;
        };
        let Some(value) = fields.next() else {
            continue;
        };
        let bytes = value
            .parse::<u64>()?
            .checked_mul(1024)
            .ok_or_else(|| anyhow::anyhow!("/proc/meminfo value overflows u64"))?;
        match label {
            "MemTotal:" => total = Some(bytes),
            "MemAvailable:" => available = Some(bytes),
            _ => {}
        }
    }
    let memory_total_bytes = total.ok_or_else(|| anyhow::anyhow!("MemTotal is missing"))?;
    let memory_available_bytes =
        available.ok_or_else(|| anyhow::anyhow!("MemAvailable is missing"))?;
    if memory_available_bytes > memory_total_bytes {
        bail!("MemAvailable exceeds MemTotal")
    }
    Ok(MonitoringSnapshot {
        uptime_seconds,
        load_1,
        memory_total_bytes,
        memory_available_bytes,
    })
}

#[cfg(target_os = "linux")]
fn snapshot() -> Result<MonitoringSnapshot> {
    parse_snapshot(
        &std::fs::read_to_string("/proc/loadavg")?,
        &std::fs::read_to_string("/proc/meminfo")?,
        &std::fs::read_to_string("/proc/uptime")?,
    )
}

#[async_trait]
impl Plugin for MonitoringPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "monitoring.core".into(),
            name: "Monitoring".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![
            UiContribution::Page {
                route: "/monitoring".into(),
                title: "Monitoring".into(),
                icon: "activity".into(),
            },
            UiContribution::Widget {
                id: "monitoring.snapshot".into(),
                title: "System status".into(),
                kind: "metrics".into(),
            },
        ]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "snapshot".into(),
            title: "Read system snapshot".into(),
            description: "Read Linux load, memory, and uptime once on demand; no metrics are collected while idle."
                .into(),
            kind: OperationKind::Query,
            capability: "monitoring.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "snapshot" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:monitoring.core".into())
        } else {
            bail!("unknown monitoring operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        #[cfg(target_os = "linux")]
        {
            Ok(serde_json::to_value(snapshot()?)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("monitoring is not implemented on this platform")
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn proc_snapshot_is_parsed_without_live_system_access() {
        let snapshot = super::parse_snapshot(
            "0.25 0.50 0.75 1/2 3\n",
            "MemTotal:       8192 kB\nMemAvailable:   2048 kB\n",
            "12.5 3.0\n",
        )
        .unwrap();
        assert_eq!(snapshot.memory_total_bytes, 8 * 1024 * 1024);
        assert_eq!(snapshot.memory_available_bytes, 2 * 1024 * 1024);
        assert_eq!(snapshot.load_1, 0.25);
        assert_eq!(snapshot.uptime_seconds, 12.5);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn malformed_or_inconsistent_proc_values_are_rejected() {
        assert!(super::parse_snapshot("bad", "", "1 0").is_err());
        assert!(super::parse_snapshot("1 0", "MemTotal: 1 kB\n", "1 0").is_err());
        assert!(
            super::parse_snapshot("1 0", "MemTotal: 1 kB\nMemAvailable: 2 kB\n", "1 0").is_err()
        );
    }
}
