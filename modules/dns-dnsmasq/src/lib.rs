//! Optional dnsmasq adapter. The privileged helper will own rendering and service reloads.

use anyhow::Result;
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};

pub struct DnsmasqPlugin;

#[async_trait]
impl Plugin for DnsmasqPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "dns.dnsmasq".into(),
            name: "dnsmasq DNS provider".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/dns/dnsmasq".into(),
            title: "dnsmasq".into(),
            icon: "globe".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "apply".into(),
            title: "Apply dnsmasq configuration".into(),
            description: "Render and apply desired DNS state through the privileged helper.".into(),
            kind: OperationKind::Command,
            capability: "dns.manage".into(),
            input_example: serde_json::json!({}),
        }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "apply" && input == &serde_json::json!({}) {
            Ok("plugin:dns.dnsmasq".into())
        } else {
            anyhow::bail!("unknown dnsmasq operation")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        anyhow::bail!("dnsmasq privileged provider is not configured")
    }
}
