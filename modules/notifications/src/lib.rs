use async_trait::async_trait;
use homekhelper_plugin_api::{Plugin, PluginMetadata, PluginTier, UiContribution};
use serde::{Deserialize, Serialize};
use std::sync::RwLock;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notification {
    pub level: String,
    pub title: String,
    pub body: String,
}
#[derive(Default)]
pub struct NotificationsPlugin {
    items: RwLock<Vec<Notification>>,
}
impl NotificationsPlugin {
    pub fn push(&self, n: Notification) {
        let mut x = self.items.write().unwrap();
        x.push(n);
        if x.len() > 64 {
            x.remove(0);
        }
    }
    pub fn list(&self) -> Vec<Notification> {
        self.items.read().unwrap().clone()
    }
}
#[async_trait]
impl Plugin for NotificationsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "notifications.core".into(),
            name: "Notifications".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Widget {
            id: "notifications".into(),
            title: "Notifications".into(),
            kind: "notifications".into(),
        }]
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","count":self.items.read().unwrap().len()})
    }
}
