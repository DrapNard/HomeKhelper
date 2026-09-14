use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

const MAX_NOTIFICATIONS: usize = 64;
const MAX_NOTIFICATION_TEXT_BYTES: usize = 2048;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Notification {
    pub level: String,
    pub title: String,
    pub body: String,
    /// A local HomeKhelper username. `None` is a system notification visible only to subjects
    /// with the dedicated global notifications capability.
    #[serde(default)]
    pub recipient: Option<String>,
}
#[derive(Default)]
pub struct NotificationsPlugin {
    items: RwLock<Vec<Notification>>,
}
impl NotificationsPlugin {
    pub fn push(&self, n: Notification) -> Result<()> {
        validate_notification(&n)?;
        let mut x = self.items.write().unwrap();
        x.push(n);
        if x.len() > MAX_NOTIFICATIONS {
            x.remove(0);
        }
        Ok(())
    }
    pub fn list(&self) -> Vec<Notification> {
        self.items.read().unwrap().clone()
    }
}

fn validate_notification(notification: &Notification) -> Result<()> {
    if !matches!(
        notification.level.as_str(),
        "info" | "success" | "warning" | "error"
    ) {
        bail!("notification level is invalid")
    }
    for (label, value) in [("title", &notification.title), ("body", &notification.body)] {
        if value.trim().is_empty()
            || value.len() > MAX_NOTIFICATION_TEXT_BYTES
            || value.chars().any(char::is_control)
        {
            bail!("notification {label} is invalid")
        }
    }
    if let Some(recipient) = &notification.recipient
        && (recipient.is_empty()
            || recipient.len() > 96
            || !recipient
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')))
    {
        bail!("notification recipient is invalid")
    }
    Ok(())
}

fn notification_resource(input: &serde_json::Value) -> Result<String> {
    let recipient = input
        .get("recipient")
        .and_then(serde_json::Value::as_str)
        .filter(|recipient| !recipient.is_empty())
        .ok_or_else(|| anyhow!("notification recipient is required"))?;
    if !recipient
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("notification recipient is invalid")
    }
    Ok(format!("user:{recipient}"))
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
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List notifications".into(),
                description: "List notifications addressed to the current user. System notifications require a separate global capability.".into(),
                kind: OperationKind::Query,
                capability: "notifications.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "push".into(),
                title: "Create notification".into(),
                description: "Create one bounded in-memory notification for a HomeKhelper user.".into(),
                kind: OperationKind::Command,
                capability: "notifications.manage".into(),
                input_example: serde_json::json!({"level":"info","title":"Backup finished","body":"Documents backup completed.","recipient":"alice"}),
            },
            PluginOperation {
                id: "clear_mine".into(),
                title: "Clear my notifications".into(),
                description: "Clear notifications addressed to the current user only.".into(),
                kind: OperationKind::Command,
                capability: "notifications.manage_own".into(),
                input_example: serde_json::json!({}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "clear_mine" if input.is_null() || input == &serde_json::json!({}) => {
                Ok("plugin:notifications.core".into())
            }
            "push" => notification_resource(input),
            _ => bail!("unknown notifications operation or invalid input"),
        }
    }
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        match operation {
            "list" => {
                let can_view_system = context
                    .can("plugin:notifications.core", "notifications.view_system")
                    .await?;
                Ok(serde_json::to_value(
                    self.list()
                        .into_iter()
                        .filter(|notification| {
                            notification.recipient.as_deref() == Some(&context.subject.username)
                                || (notification.recipient.is_none() && can_view_system)
                        })
                        .collect::<Vec<_>>(),
                )?)
            }
            "clear_mine" => {
                let mut notifications = self
                    .items
                    .write()
                    .map_err(|_| anyhow!("notification state lock is poisoned"))?;
                let before = notifications.len();
                notifications.retain(|notification| {
                    notification.recipient.as_deref() != Some(&context.subject.username)
                });
                Ok(serde_json::json!({"removed": before - notifications.len()}))
            }
            _ => self.invoke(operation, input).await,
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "push" => {
                let notification: Notification = serde_json::from_value(input)?;
                self.push(notification.clone())?;
                Ok(serde_json::to_value(notification)?)
            }
            _ => bail!("notifications operation requires an invocation context"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_auth::Subject;
    use homekhelper_plugin_api::InvocationAuthorizer;
    use std::sync::Arc;

    struct TestAuthorizer {
        view_system: bool,
    }

    #[async_trait]
    impl InvocationAuthorizer for TestAuthorizer {
        async fn can(&self, _: &str, action: &str) -> Result<bool> {
            Ok(action == "notifications.view_system" && self.view_system)
        }
    }

    fn context(username: &str, view_system: bool) -> InvocationContext {
        InvocationContext::new(
            Subject {
                id: uuid::Uuid::nil(),
                username: username.into(),
                groups: Default::default(),
                roles: Default::default(),
                capabilities: Default::default(),
            },
            Arc::new(TestAuthorizer { view_system }),
        )
    }

    #[test]
    fn notification_buffer_is_bounded_and_keeps_recent_entries() {
        let plugin = NotificationsPlugin::default();
        for index in 0..65 {
            plugin
                .push(Notification {
                    level: "info".into(),
                    title: index.to_string(),
                    body: "notification".into(),
                    recipient: Some("alice".into()),
                })
                .unwrap();
        }
        let notifications = plugin.list();
        assert_eq!(notifications.len(), 64);
        assert_eq!(notifications.first().unwrap().title, "1");
        assert_eq!(notifications.last().unwrap().title, "64");
    }

    #[test]
    fn notification_input_is_bounded_and_recipient_is_portable() {
        let plugin = NotificationsPlugin::default();
        assert!(
            plugin
                .push(Notification {
                    level: "invalid".into(),
                    title: "test".into(),
                    body: "body".into(),
                    recipient: Some("alice".into())
                })
                .is_err()
        );
        assert!(
            plugin
                .push(Notification {
                    level: "info".into(),
                    title: "test".into(),
                    body: "body".into(),
                    recipient: Some("../root".into())
                })
                .is_err()
        );
        assert_eq!(
            notification_resource(&serde_json::json!({"recipient":"alice"})).unwrap(),
            "user:alice"
        );
    }

    #[tokio::test]
    async fn notification_listing_and_clearing_are_recipient_isolated() {
        let plugin = NotificationsPlugin::default();
        for (title, recipient) in [
            ("alice", Some("alice")),
            ("bob", Some("bob")),
            ("system", None),
        ] {
            plugin
                .push(Notification {
                    level: "info".into(),
                    title: title.into(),
                    body: "body".into(),
                    recipient: recipient.map(str::to_owned),
                })
                .unwrap();
        }
        let alice = plugin
            .invoke_with_context("list", serde_json::json!({}), context("alice", false))
            .await
            .unwrap();
        assert_eq!(alice.as_array().unwrap().len(), 1);
        assert_eq!(alice[0]["title"], "alice");

        let admin = plugin
            .invoke_with_context("list", serde_json::json!({}), context("admin", true))
            .await
            .unwrap();
        assert_eq!(admin.as_array().unwrap().len(), 1);
        assert_eq!(admin[0]["title"], "system");

        plugin
            .invoke_with_context("clear_mine", serde_json::json!({}), context("alice", false))
            .await
            .unwrap();
        assert_eq!(plugin.list().len(), 2);
        assert_eq!(plugin.list()[0].title, "bob");
    }
}
