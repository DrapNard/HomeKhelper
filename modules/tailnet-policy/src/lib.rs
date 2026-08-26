use anyhow::Result;
use async_trait::async_trait;
use homekhelper_auth::Subject;
use homekhelper_core::{PolicyDecision, PolicyProvider, PolicyRequest};
use homekhelper_plugin_api::{Plugin, PluginMetadata, PluginTier, UiContribution};
#[derive(Default)]
pub struct TailnetPolicyPlugin;
#[async_trait]
impl PolicyProvider for TailnetPolicyPlugin {
    fn id(&self) -> &str {
        "network.tailnet-policy"
    }
    async fn evaluate(&self, _: &Subject, r: &PolicyRequest) -> Result<Option<PolicyDecision>> {
        let Some(tags) = r.context.get("tailnet_tags") else {
            return Ok(None);
        };
        if tags.split(',').any(|x| x.trim() == "tag:admin") {
            return Ok(Some(PolicyDecision {
                allowed: true,
                reason: "tailnet tag:admin policy".into(),
                obligations: vec![],
            }));
        }
        Ok(None)
    }
}
#[async_trait]
impl Plugin for TailnetPolicyPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "network.tailnet-policy".into(),
            name: "Tailnet policy bridge".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/tailnet-policy".into(),
            title: "Tailnet ACL".into(),
            icon: "network".into(),
        }]
    }
}
