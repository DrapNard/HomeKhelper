use anyhow::Result;
use async_trait::async_trait;
use homekhelper_events::EventBus;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PluginTier { CompileTime, Native, Wasm }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub tier: PluginTier,
    pub platforms: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag="type", rename_all="snake_case")]
pub enum UiContribution {
    Page { route: String, title: String, icon: String },
    Widget { id: String, title: String, kind: String },
}

pub struct PluginContext { pub events: EventBus }

#[async_trait]
pub trait Plugin: Send + Sync {
    fn metadata(&self) -> PluginMetadata;
    async fn init(&self, _ctx: PluginContext) -> Result<()> { Ok(()) }
    async fn start(&self) -> Result<()> { Ok(()) }
    async fn stop(&self) -> Result<()> { Ok(()) }
    fn status(&self) -> serde_json::Value { serde_json::json!({"state":"healthy"}) }
    fn ui(&self) -> Vec<UiContribution> { Vec::new() }
}
