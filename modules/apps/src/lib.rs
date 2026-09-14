use anyhow::{Result, anyhow};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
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
        let mut apps: Vec<App> = self
            .store()?
            .list("apps")?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        apps.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(apps)
    }
    fn validate(app: &App) -> Result<()> {
        if !portable_identifier(&app.id) {
            return Err(anyhow!("app id must be a portable identifier"));
        }
        if app.name.trim().is_empty() || app.name.len() > 128 {
            return Err(anyhow!(
                "app name must contain between 1 and 128 characters"
            ));
        }
        validate_url(&app.url)?;
        if let Some(embed_url) = &app.embed_url {
            validate_url(embed_url)?;
        }
        Ok(())
    }
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_url(value: &str) -> Result<()> {
    let parsed = url::Url::parse(value).map_err(|_| anyhow!("app URL is invalid"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(anyhow!(
            "app URLs must be absolute http or https URLs without credentials"
        ));
    }
    Ok(())
}

#[async_trait]
impl Plugin for AppsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "apps.core".into(),
            name: "Apps".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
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
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:apps.core".into()),
            "upsert" | "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                Ok(format!("app:{id}"))
            }
            _ => Err(anyhow!("unknown operation {operation}")),
        }
    }
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation != "list" {
            return self.invoke(operation, input).await;
        }
        let mut visible = Vec::new();
        for app in self.list()? {
            if !app.enabled {
                continue;
            }
            if context.can(&format!("app:{}", app.id), "app.view").await? {
                visible.push(app);
            }
        }
        Ok(serde_json::to_value(visible)?)
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let app: App = serde_json::from_value(input)?;
                Self::validate(&app)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn app(url: &str) -> App {
        App {
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            url: url.into(),
            embed_url: None,
            icon: None,
            enabled: true,
        }
    }

    #[test]
    fn launcher_urls_must_use_safe_web_schemes() {
        for url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://media.example path",
            "https://?missing-host",
            "https://alice:password@media.example",
        ] {
            assert!(
                AppsPlugin::validate(&app(url)).is_err(),
                "{url} must be rejected"
            );
        }
        assert!(AppsPlugin::validate(&app("https://media.example")).is_ok());
        assert!(AppsPlugin::validate(&app("http://127.0.0.1:8096")).is_ok());
    }

    #[test]
    fn launcher_ids_must_not_contain_path_components() {
        let mut invalid = app("https://media.example");
        invalid.id = "../jellyfin".into();
        assert!(AppsPlugin::validate(&invalid).is_err());
    }

    #[test]
    fn mutations_target_the_individual_application_resource() {
        let plugin = AppsPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"jellyfin"}))
                .unwrap(),
            "app:jellyfin"
        );
        assert!(
            plugin
                .operation_resource("remove", &serde_json::json!({"id":"../unsafe"}))
                .is_err()
        );
    }
}
