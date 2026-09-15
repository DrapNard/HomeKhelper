//! Optional host-filesystem integration. Privileged transport is intentionally not enabled until
//! its typed helper protocol and browser elevation validation are connected.

use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};

pub struct HostFilesPlugin;

#[async_trait]
impl Plugin for HostFilesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "files.host".into(),
            name: "Host files".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/host-files".into(),
            title: "System files".into(),
            icon: "folder".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list".into(),
            title: "List host directory".into(),
            description:
                "Requires host filesystem ACL and temporary browser elevation for sensitive paths."
                    .into(),
            kind: OperationKind::Query,
            capability: "filesystem.host.read".into(),
            input_example: serde_json::json!({"path":"/"}),
        }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation != "list" {
            bail!("unknown host filesystem operation")
        }
        let path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("path is required"))?;
        if !path.starts_with('/') || path.contains('\0') {
            bail!("host filesystem path is invalid")
        }
        Ok(format!("host-file:{path}"))
    }
    async fn invoke(&self, _: &str, _: serde_json::Value) -> Result<serde_json::Value> {
        bail!("host filesystem transport is not configured")
    }
}
