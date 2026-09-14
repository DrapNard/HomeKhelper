use anyhow::Result;
use async_trait::async_trait;
use homekhelper_platform::Platform;
use homekhelper_plugin_api::{Plugin, PluginMetadata, PluginTier};
use std::sync::Arc;

pub struct SystemPlugin {
    platform: Arc<dyn Platform>,
}
impl SystemPlugin {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self { platform }
    }
}

#[async_trait]
impl Plugin for SystemPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "system.core".into(),
            name: "System".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","platform":self.platform.info()})
    }
}
