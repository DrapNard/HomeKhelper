use anyhow::{Result, anyhow};
use async_trait::async_trait;
use homekhelper_events::EventBus;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PluginTier {
    CompileTime,
    Native,
    Wasm,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub tier: PluginTier,
    pub platforms: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Query,
    Command,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginOperation {
    pub id: String,
    pub title: String,
    pub description: String,
    pub kind: OperationKind,
    pub capability: String,
    #[serde(default)]
    pub input_example: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiContribution {
    Page {
        route: String,
        title: String,
        icon: String,
    },
    Widget {
        id: String,
        title: String,
        kind: String,
    },
}

#[derive(Clone)]
pub struct PluginContext {
    pub events: EventBus,
    pub state: StateStore,
}

#[async_trait]
pub trait Plugin: Send + Sync {
    fn metadata(&self) -> PluginMetadata;
    async fn init(&self, _ctx: PluginContext) -> Result<()> {
        Ok(())
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn stop(&self) -> Result<()> {
        Ok(())
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy"})
    }
    fn ui(&self) -> Vec<UiContribution> {
        Vec::new()
    }
    fn operations(&self) -> Vec<PluginOperation> {
        Vec::new()
    }
    async fn invoke(
        &self,
        operation: &str,
        _input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        Err(anyhow!("unknown operation {operation}"))
    }
}
