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

#[cfg(any(target_os = "macos", test))]
fn parse_macos_snapshot(
    sysctl: &str,
    vm_stat: &str,
    now_unix_seconds: u64,
) -> Result<MonitoringSnapshot> {
    let mut sysctl_lines = sysctl.lines();
    let memory_total_bytes = sysctl_lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("sysctl did not return physical memory size"))?
        .trim()
        .parse::<u64>()?;
    if memory_total_bytes == 0 {
        bail!("sysctl returned zero physical memory")
    }

    let boot_line = sysctl_lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("sysctl did not return boot time"))?;
    let boot_seconds = boot_line
        .split_once("sec =")
        .and_then(|(_, value)| {
            value
                .trim()
                .split(|character: char| !character.is_ascii_digit())
                .next()
        })
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("sysctl returned invalid boot time"))?
        .parse::<u64>()?;
    let uptime_seconds = now_unix_seconds
        .checked_sub(boot_seconds)
        .ok_or_else(|| anyhow::anyhow!("system boot time is in the future"))?
        as f64;

    let load_line = sysctl_lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("sysctl did not return load averages"))?;
    let load_1 = load_line
        .trim_matches(|character| matches!(character, '{' | '}' | ' '))
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("sysctl returned no load averages"))?
        .parse::<f64>()?;
    if !load_1.is_finite() || load_1 < 0.0 {
        bail!("sysctl returned an invalid one-minute load")
    }

    let page_size = vm_stat
        .lines()
        .next()
        .and_then(|line| line.split_once("page size of ").map(|(_, size)| size))
        .and_then(|size| size.split_whitespace().next())
        .ok_or_else(|| anyhow::anyhow!("vm_stat did not report its page size"))?
        .parse::<u64>()?;
    if page_size == 0 {
        bail!("vm_stat returned a zero page size")
    }

    let mut free_pages = None;
    let mut inactive_pages = None;
    for line in vm_stat.lines().skip(1) {
        let Some((label, value)) = line.split_once(':') else {
            continue;
        };
        let parsed = value.trim().trim_end_matches('.').parse::<u64>()?;
        match label.trim() {
            "Pages free" => free_pages = Some(parsed),
            "Pages inactive" => inactive_pages = Some(parsed),
            _ => {}
        }
    }
    // macOS's speculative pages are already included in the free-page count. Inactive pages
    // are reclaimable; this intentionally conservative estimate excludes purgeable pages.
    let available_pages = free_pages
        .ok_or_else(|| anyhow::anyhow!("vm_stat omitted free pages"))?
        .checked_add(
            inactive_pages.ok_or_else(|| anyhow::anyhow!("vm_stat omitted inactive pages"))?,
        )
        .ok_or_else(|| anyhow::anyhow!("vm_stat available page count overflows"))?;
    let memory_available_bytes = available_pages
        .checked_mul(page_size)
        .ok_or_else(|| anyhow::anyhow!("vm_stat available byte count overflows"))?
        .min(memory_total_bytes);

    Ok(MonitoringSnapshot {
        uptime_seconds,
        load_1,
        memory_total_bytes,
        memory_available_bytes,
    })
}

#[cfg(target_os = "macos")]
async fn run_bounded(program: &str, arguments: &[&str]) -> Result<String> {
    use std::process::Stdio;
    use tokio::process::Command;

    const OUTPUT_LIMIT: u64 = 64 * 1024;
    let mut child = Command::new(program)
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("monitoring command stdout was not captured"))?;
    let read_output = async {
        let mut output = Vec::with_capacity(1024);
        stdout
            .take(OUTPUT_LIMIT + 1)
            .read_to_end(&mut output)
            .await?;
        if output.len() as u64 > OUTPUT_LIMIT {
            child.kill().await?;
            let _ = child.wait().await;
            bail!("monitoring command output exceeds its limit")
        }
        let status = child.wait().await?;
        if !status.success() {
            bail!("monitoring system command exited unsuccessfully")
        }
        Ok::<_, anyhow::Error>(output)
    };
    let output = match tokio::time::timeout(Duration::from_secs(3), read_output).await {
        Ok(result) => result?,
        Err(_) => {
            child.kill().await?;
            let _ = child.wait().await;
            bail!("monitoring system command timed out")
        }
    };
    Ok(std::str::from_utf8(&output)?.to_owned())
}

#[cfg(target_os = "macos")]
async fn macos_snapshot() -> Result<MonitoringSnapshot> {
    let system = run_bounded(
        "/usr/sbin/sysctl",
        &["-n", "hw.memsize", "kern.boottime", "vm.loadavg"],
    )
    .await?;
    let memory = run_bounded("/usr/bin/vm_stat", &[]).await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    parse_macos_snapshot(&system, &memory, now)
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
            platforms: vec!["linux".into(), "macos".into()],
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
            description: "Read system load, memory, and uptime once on demand; no metrics are collected while idle."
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
        #[cfg(target_os = "macos")]
        {
            Ok(serde_json::to_value(macos_snapshot().await?)?)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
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

    #[test]
    fn macos_snapshot_uses_conservative_reclaimable_memory_and_sysctl_values() {
        let snapshot = super::parse_macos_snapshot(
            "17179869184\n{ sec = 1000, usec = 0 }\n { 1.25 0.75 0.50 }\n",
            "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 100.\nPages active: 200.\nPages inactive: 50.\nPages speculative: 10.\nPages wired down: 25.\nPages purgeable: 5.\n",
            1123,
        )
        .unwrap();

        assert_eq!(snapshot.uptime_seconds, 123.0);
        assert_eq!(snapshot.load_1, 1.25);
        assert_eq!(snapshot.memory_total_bytes, 16 * 1024 * 1024 * 1024);
        assert_eq!(snapshot.memory_available_bytes, 150 * 16 * 1024);
    }

    #[test]
    fn malformed_macos_snapshot_values_fail_closed() {
        let vm_stat = "Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 1.\nPages inactive: 1.\n";
        assert!(
            super::parse_macos_snapshot("1\n{ sec = 10, usec = 0 }\n{ bad }\n", vm_stat, 20)
                .is_err()
        );
        assert!(
            super::parse_macos_snapshot("1\n{ sec = 21, usec = 0 }\n{ 1 2 3 }\n", vm_stat, 20)
                .is_err()
        );
        assert!(
            super::parse_macos_snapshot("1\n{ sec = 10, usec = 0 }\n{ 1 2 3 }\n", "bad", 20)
                .is_err()
        );
    }
}
