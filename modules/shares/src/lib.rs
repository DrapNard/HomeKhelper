use async_trait::async_trait;
use homekhelper_plugin_api::{Plugin, PluginMetadata, PluginTier, UiContribution};
use serde::{Deserialize, Serialize};
use std::sync::RwLock;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Share {
    pub id: String,
    pub name: String,
    pub path: String,
    pub protocol: String,
    pub read_only: bool,
}
#[derive(Default)]
pub struct SharesPlugin {
    shares: RwLock<Vec<Share>>,
}
impl SharesPlugin {
    pub fn list(&self) -> Vec<Share> {
        self.shares.read().unwrap().clone()
    }
    pub fn add(&self, s: Share) {
        self.shares.write().unwrap().push(s)
    }
}
#[async_trait]
impl Plugin for SharesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "shares.core".into(),
            name: "Shares".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/shares".into(),
            title: "Shares".into(),
            icon: "folder".into(),
        }]
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","shares":self.shares.read().unwrap().len()})
    }
}
