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
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_buffer_is_bounded_and_keeps_recent_entries() {
        let plugin = NotificationsPlugin::default();
        for index in 0..65 {
            plugin.push(Notification {
                level: "info".into(),
                title: index.to_string(),
                body: String::new(),
            });
        }
        let notifications = plugin.list();
        assert_eq!(notifications.len(), 64);
        assert_eq!(notifications.first().unwrap().title, "1");
        assert_eq!(notifications.last().unwrap().title, "64");
    }
}
