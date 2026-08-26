use async_trait::async_trait;
use homekhelper_plugin_api::{Plugin, PluginMetadata, PluginTier, UiContribution};
#[derive(Default)]
pub struct AuditPlugin;
#[async_trait]
impl Plugin for AuditPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "audit.core".into(),
            name: "Audit log".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/audit".into(),
            title: "Audit".into(),
            icon: "shield".into(),
        }]
    }
}
