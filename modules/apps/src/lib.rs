use anyhow::{Result, anyhow};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

const APPS_NAMESPACE: &str = "apps";
const CATALOG_NAMESPACE: &str = "apps.catalog";
pub const APP_MANIFEST_VERSION: u32 = 1;
pub const APP_PACKAGE_FORMAT_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub id: String,
    pub name: String,
    pub url: String,
    pub embed_url: Option<String>,
    pub icon: Option<String>,
    pub enabled: bool,
}

/// Metadata-only catalog record. A catalog entry is not an installed application and may never
/// grant HomeKhelper plugin capabilities. Runtime providers consume this versioned contract later.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppCatalogEntry {
    pub manifest_version: u32,
    pub id: String,
    pub name: String,
    pub runtime: String,
    pub description: String,
    /// Optional immutable workload source. Catalog-only entries remain supported so an
    /// administrator can maintain launchers independently of a runtime provider.
    #[serde(default)]
    pub package: Option<AppPackage>,
}

/// Versioned runtime payload metadata. It is not an instruction to execute a command: a matching
/// runtime provider must later consume this declared package through its own typed contract.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AppPackage {
    pub format_version: u32,
    /// OCI image reference pinned to a SHA-256 digest, never a mutable tag.
    pub image: String,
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
            .list(APPS_NAMESPACE)?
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
    fn catalog(&self) -> Result<Vec<AppCatalogEntry>> {
        let mut entries: Vec<AppCatalogEntry> = self
            .store()?
            .list(CATALOG_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        entries.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(entries)
    }
    fn validate_catalog(entry: &AppCatalogEntry) -> Result<()> {
        if entry.manifest_version != APP_MANIFEST_VERSION || !portable_identifier(&entry.id) {
            return Err(anyhow!(
                "app catalog manifest is incompatible or has an invalid id"
            ));
        }
        if entry.name.trim().is_empty()
            || entry.name.len() > 128
            || entry.description.len() > 2048
            || !matches!(
                entry.runtime.as_str(),
                "docker" | "podman" | "native" | "system_service" | "vm"
            )
        {
            return Err(anyhow!("app catalog entry has invalid metadata"));
        }
        if let Some(package) = &entry.package {
            if !matches!(entry.runtime.as_str(), "docker" | "podman") {
                return Err(anyhow!(
                    "only container runtime catalog entries may declare an image package"
                ));
            }
            validate_app_package(package)?;
        }
        Ok(())
    }
}

fn validate_app_package(package: &AppPackage) -> Result<()> {
    if package.format_version != APP_PACKAGE_FORMAT_VERSION {
        return Err(anyhow!("app package format is incompatible"));
    }
    let Some((repository, digest)) = package.image.split_once("@sha256:") else {
        return Err(anyhow!(
            "app package image must be pinned to a SHA-256 digest"
        ));
    };
    if repository.is_empty()
        || repository.len() > 512
        || repository.contains("..")
        || repository.starts_with('/')
        || repository.ends_with('/')
        || !repository.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(anyhow!("app package image reference is invalid"));
    }
    Ok(())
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
                id: "list_catalog".into(),
                title: "List application catalog".into(),
                description:
                    "List versioned application metadata; entries are not installed workloads."
                        .into(),
                kind: OperationKind::Query,
                capability: "app.catalog.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert_catalog".into(),
                title: "Add or update catalog entry".into(),
                description:
                    "Persist a versioned application catalog record without installing it.".into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"id":"jellyfin","name":"Jellyfin","runtime":"docker","description":"Media server","package":{"format_version":1,"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}),
            },
            PluginOperation {
                id: "remove_catalog".into(),
                title: "Remove application catalog entry".into(),
                description: "Remove catalog metadata without changing any installed workload."
                    .into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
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
            "list" | "list_catalog" => Ok("plugin:apps.core".into()),
            "upsert" | "remove" | "upsert_catalog" | "remove_catalog" => {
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
                    .put(APPS_NAMESPACE, &app.id, &serde_json::to_string(&app)?)?;
                Ok(serde_json::to_value(app)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                self.store()?.delete(APPS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "list_catalog" => Ok(serde_json::to_value(self.catalog()?)?),
            "upsert_catalog" => {
                let entry: AppCatalogEntry = serde_json::from_value(input)?;
                Self::validate_catalog(&entry)?;
                self.store()?.put(
                    CATALOG_NAMESPACE,
                    &entry.id,
                    &serde_json::to_string(&entry)?,
                )?;
                Ok(serde_json::to_value(entry)?)
            }
            "remove_catalog" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("catalog id is required"))?;
                self.store()?.delete(CATALOG_NAMESPACE, id)?;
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

    #[test]
    fn catalog_schema_is_versioned_and_rejects_unknown_runtimes() {
        let valid = AppCatalogEntry {
            manifest_version: APP_MANIFEST_VERSION,
            id: "jellyfin".into(),
            name: "Jellyfin".into(),
            runtime: "docker".into(),
            description: "Media server".into(),
            package: None,
        };
        assert!(AppsPlugin::validate_catalog(&valid).is_ok());
        let mut incompatible = valid.clone();
        incompatible.manifest_version += 1;
        assert!(AppsPlugin::validate_catalog(&incompatible).is_err());
        incompatible.manifest_version = APP_MANIFEST_VERSION;
        incompatible.runtime = "shell".into();
        assert!(AppsPlugin::validate_catalog(&incompatible).is_err());
    }

    #[test]
    fn container_catalog_packages_require_immutable_digest_references() {
        let package = AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
        };
        assert!(validate_app_package(&package).is_ok());
        let mut mutable = package.clone();
        mutable.image = "registry.example/jellyfin:latest".into();
        assert!(validate_app_package(&mutable).is_err());
        let mut incompatible = package;
        incompatible.format_version += 1;
        assert!(validate_app_package(&incompatible).is_err());
    }

    #[test]
    fn catalog_removal_uses_the_catalog_capability_and_individual_resource() {
        let plugin = AppsPlugin::default();
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "remove_catalog")
            .expect("catalog removal operation");
        assert_eq!(operation.capability, "app.catalog.manage");
        assert_eq!(
            plugin
                .operation_resource("remove_catalog", &serde_json::json!({"id":"jellyfin"}))
                .unwrap(),
            "app:jellyfin"
        );
        assert!(
            plugin
                .operation_resource("remove_catalog", &serde_json::json!({"id":"../unsafe"}))
                .is_err()
        );
    }
}
