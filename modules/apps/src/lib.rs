use anyhow::{Result, anyhow};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub id: String,
    pub name: String,
    pub url: String,
    pub embed_url: Option<String>,
    pub icon: Option<String>,
    pub enabled: bool,
}

#[derive(Default)]
pub struct AppsPlugin {
    state: RwLock<Option<StateStore>>,
}

impl AppsPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow!("plugin not initialized"))
    }
    fn list(&self) -> Result<Vec<App>> {
        self.store()?
            .list("apps")?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect()
    }
}

#[async_trait]
impl Plugin for AppsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "apps.core".into(),
            name: "Apps".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    async fn init(&self, ctx: PluginContext) -> Result<()> {
        *self.state.write().unwrap() = Some(ctx.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![
            UiContribution::Page {
                route: "/apps".into(),
                title: "Apps".into(),
                icon: "grid".into(),
            },
            UiContribution::Widget {
                id: "apps".into(),
                title: "Applications".into(),
                kind: "apps".into(),
            },
        ]
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","apps":self.list().map(|x|x.len()).unwrap_or(0)})
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List applications".into(),
                description: "List configured applications.".into(),
                kind: OperationKind::Query,
                capability: "app.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Add or update application".into(),
                description: "Persist an application launcher entry.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","name":"Jellyfin","url":"https://media.example","embed_url":null,"icon":null,"enabled":true}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove application".into(),
                description: "Remove an application entry.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
        ]
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let app: App = serde_json::from_value(input)?;
                self.store()?
                    .put("apps", &app.id, &serde_json::to_string(&app)?)?;
                Ok(serde_json::to_value(app)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                self.store()?.delete("apps", id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            _ => Err(anyhow!("unknown operation {operation}")),
        }
    }
}
