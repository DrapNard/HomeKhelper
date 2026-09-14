use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;
use std::{path::Path, time::Duration};
use tokio::process::Command;

const ZPOOL_BINARY: &str = "/usr/sbin/zpool";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_OUTPUT_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ZfsPool {
    pub name: String,
    pub health: String,
    pub size_bytes: u64,
    pub allocated_bytes: u64,
}

pub struct ZfsPlugin;

impl ZfsPlugin {
    /// Explicit enablement and this fixed-path availability check are both required before the
    /// daemon registers this optional provider, keeping it out of discovery and the web UI.
    pub fn is_available() -> bool {
        Path::new(ZPOOL_BINARY).is_file()
    }
}

fn pool_name(value: &str) -> Result<&str> {
    if value.is_empty()
        || value.len() > 255
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("zpool returned an unsafe pool name")
    }
    Ok(value)
}

fn parse_pools(output: &str) -> Result<Vec<ZfsPool>> {
    let mut pools = Vec::new();
    for line in output.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() != 4 {
            bail!("zpool returned an invalid pool row")
        }
        let pool = ZfsPool {
            name: pool_name(fields[0])?.into(),
            health: fields[1].into(),
            size_bytes: fields[2]
                .parse()
                .map_err(|_| anyhow!("zpool returned an invalid pool size"))?,
            allocated_bytes: fields[3]
                .parse()
                .map_err(|_| anyhow!("zpool returned an invalid allocation"))?,
        };
        if pool.allocated_bytes > pool.size_bytes {
            bail!("zpool allocation exceeds pool size")
        }
        pools.push(pool);
    }
    pools.sort_by(|left, right| left.name.cmp(&right.name));
    if pools.windows(2).any(|pair| pair[0].name == pair[1].name) {
        bail!("zpool returned duplicate pool names")
    }
    Ok(pools)
}

async fn list_pools() -> Result<Vec<ZfsPool>> {
    let output = tokio::time::timeout(COMMAND_TIMEOUT, async {
        let mut command = Command::new(ZPOOL_BINARY);
        command
            .args(["list", "-H", "-p", "-o", "name,health,size,alloc"])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/bin")
            .env("LANG", "C")
            .kill_on_drop(true);
        Ok::<_, anyhow::Error>(command.output().await?)
    })
    .await
    .map_err(|_| anyhow!("zpool command timed out"))??;
    if !output.status.success() {
        bail!("zpool list failed with {}", output.status)
    }
    if output.stdout.len() > MAX_OUTPUT_BYTES {
        bail!("zpool output exceeds its limit")
    }
    parse_pools(std::str::from_utf8(&output.stdout)?)
}

#[async_trait]
impl Plugin for ZfsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.zfs".into(),
            name: "ZFS storage".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/zfs".into(),
            title: "ZFS".into(),
            icon: "drive".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list_pools".into(),
            title: "List ZFS pools".into(),
            description: "Read ZFS pool state on demand. This operation cannot alter pools, datasets, or disks."
                .into(),
            kind: OperationKind::Query,
            capability: "storage.zfs.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_pools" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:storage.zfs".into())
        } else {
            bail!("unknown ZFS operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::to_value(list_pools().await?)?)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pool_output_is_strictly_parsed() {
        let pools = super::parse_pools("tank ONLINE 1000 250\nfast ONLINE 10 0\n").unwrap();
        assert_eq!(pools[0].name, "fast");
        assert_eq!(pools[1].allocated_bytes, 250);
        assert!(super::parse_pools("tank ONLINE 1 2\n").is_err());
        assert!(super::parse_pools("../tank ONLINE 1 1\n").is_err());
        assert!(super::parse_pools("tank ONLINE 1\n").is_err());
    }
}
