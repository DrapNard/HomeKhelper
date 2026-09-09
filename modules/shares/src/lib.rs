use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Component, Path, PathBuf},
    sync::RwLock,
};

const SHARES_NAMESPACE: &str = "shares";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareProtocol {
    Smb,
    Nfs,
    Webdav,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Share {
    pub id: String,
    pub name: String,
    /// A relative directory below HomeKhelper's managed share root.
    pub path: String,
    pub protocol: ShareProtocol,
    pub read_only: bool,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
}

pub struct SharesPlugin {
    root: PathBuf,
    state: RwLock<Option<StateStore>>,
}

impl Default for SharesPlugin {
    fn default() -> Self {
        Self::new("data/shares")
    }
}

impl SharesPlugin {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            state: RwLock::new(None),
        }
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .expect("shares state lock poisoned")
            .clone()
            .ok_or_else(|| anyhow!("plugin not initialized"))
    }

    fn list(&self) -> Result<Vec<Share>> {
        let mut shares: Vec<Share> = self
            .store()?
            .list(SHARES_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        shares.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(shares)
    }

    fn managed_path(&self, value: &str) -> Result<PathBuf> {
        let relative = Path::new(value);
        if value.is_empty()
            || relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            bail!("share path must be a relative path inside the managed share root")
        }
        fs::create_dir_all(&self.root)?;
        let root = fs::canonicalize(&self.root)?;
        let candidate = root.join(relative);
        if !candidate.exists() {
            bail!("share path does not exist")
        }
        let canonical = fs::canonicalize(candidate)?;
        if !canonical.starts_with(&root) || !canonical.is_dir() {
            bail!("share path escapes the managed share root or is not a directory")
        }
        Ok(canonical)
    }

    fn validate(share: &Share) -> Result<()> {
        if !portable_identifier(&share.id) {
            bail!("share id must be a portable identifier")
        }
        if share.name.trim().is_empty()
            || share.name.len() > 80
            || share.name.contains(['\n', '\r', '[', ']', '"'])
        {
            bail!("share name contains unsafe characters")
        }
        for client in &share.allowed_clients {
            validate_client(&share.protocol, client)?;
        }
        if matches!(share.protocol, ShareProtocol::Nfs) && share.allowed_clients.is_empty() {
            bail!("NFS shares require at least one explicit client")
        }
        Ok(())
    }

    fn upsert(&self, share: Share) -> Result<Share> {
        Self::validate(&share)?;
        self.managed_path(&share.path)?;
        self.store()?
            .put(SHARES_NAMESPACE, &share.id, &serde_json::to_string(&share)?)?;
        Ok(share)
    }
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_client(protocol: &ShareProtocol, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'/' | b'-'))
    {
        bail!("share client is not a safe hostname or CIDR")
    }
    if matches!(protocol, ShareProtocol::Nfs) && matches!(value, "*" | "0.0.0.0/0" | "::/0") {
        bail!("broad NFS exports are refused by default")
    }
    Ok(())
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

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self.state.write().expect("shares state lock poisoned") = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/shares".into(),
            title: "Shares".into(),
            icon: "folder".into(),
        }]
    }

    fn status(&self) -> serde_json::Value {
        // Definitions are deliberately separate from transport providers. Until the privileged
        // deployment path and SMB/NFS/WebDAV providers are installed, reporting this module as
        // healthy would falsely imply that a configured share is actually being served.
        serde_json::json!({
            "state":"configuration_only",
            "shares":self.list().map(|shares| shares.len()).unwrap_or(0),
            "reason":"no share transport provider is deployed",
        })
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List shares".into(),
                description: "List configured HomeKhelper shares.".into(),
                kind: OperationKind::Query,
                capability: "share.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Add or update share".into(),
                description: "Validate and persist a managed share definition.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"id":"family-media","name":"Family Media","path":"family-media","protocol":"smb","read_only":false,"allowed_clients":[]}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove share".into(),
                description: "Remove a share definition; this does not delete its files.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"id":"family-media"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:shares.core".into()),
            "upsert" | "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("share id is required"))?;
                Ok(format!("share:{id}"))
            }
            _ => bail!("unknown operation {operation}"),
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
        for share in self.list()? {
            if context
                .can(&format!("share:{}", share.id), "share.view")
                .await?
            {
                visible.push(share);
            }
        }
        Ok(serde_json::to_value(visible)?)
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => Ok(serde_json::to_value(
                self.upsert(serde_json::from_value(input)?)?,
            )?),
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("share id is required"))?;
                self.store()?.delete(SHARES_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            _ => bail!("unknown operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_auth::Subject;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::InvocationAuthorizer;
    use std::{
        sync::Arc,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct FamilyOnly;

    #[async_trait]
    impl InvocationAuthorizer for FamilyOnly {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource == "share:family-media" && action == "share.view")
        }
    }

    fn root() -> PathBuf {
        std::env::temp_dir().join(format!(
            "homekhelper-shares-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn share(protocol: ShareProtocol) -> Share {
        Share {
            id: "family-media".into(),
            name: "Family Media".into(),
            path: "media".into(),
            protocol,
            read_only: false,
            allowed_clients: vec![],
        }
    }

    #[test]
    fn rejects_share_name_and_client_injection() {
        let mut item = share(ShareProtocol::Smb);
        item.name = "media]\ninclude = /etc/passwd".into();
        assert!(SharesPlugin::validate(&item).is_err());
        item = share(ShareProtocol::Smb);
        item.allowed_clients = vec!["host;rm".into()];
        assert!(SharesPlugin::validate(&item).is_err());
    }

    #[test]
    fn rejects_unsafe_nfs_wildcard_exports() {
        for client in ["*", "0.0.0.0/0", "::/0"] {
            assert!(validate_client(&ShareProtocol::Nfs, client).is_err());
        }
        assert!(SharesPlugin::validate(&share(ShareProtocol::Nfs)).is_err());
    }

    #[test]
    fn mutations_target_the_individual_share_resource() {
        let plugin = SharesPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"family-media"}))
                .unwrap(),
            "share:family-media"
        );
        assert!(
            plugin
                .operation_resource("remove", &serde_json::json!({"id":"../unsafe"}))
                .is_err()
        );
    }

    #[test]
    fn share_path_cannot_escape_the_managed_root() {
        let root = root();
        let plugin = SharesPlugin::new(&root);
        for path in ["../outside", "/etc", "nested/../../outside"] {
            assert!(plugin.managed_path(path).is_err());
        }
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn list_filters_share_definitions_through_central_policy() {
        let state = StateStore::open(":memory:").unwrap();
        let plugin = SharesPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let family = share(ShareProtocol::Smb);
        let other = Share {
            id: "private-documents".into(),
            name: "Private Documents".into(),
            path: "documents".into(),
            protocol: ShareProtocol::Smb,
            read_only: true,
            allowed_clients: vec![],
        };
        state
            .put(
                SHARES_NAMESPACE,
                &family.id,
                &serde_json::to_string(&family).unwrap(),
            )
            .unwrap();
        state
            .put(
                SHARES_NAMESPACE,
                &other.id,
                &serde_json::to_string(&other).unwrap(),
            )
            .unwrap();
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "family-user".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        let visible = plugin
            .invoke_with_context(
                "list",
                serde_json::json!({}),
                InvocationContext::new(subject, Arc::new(FamilyOnly)),
            )
            .await
            .unwrap();
        assert_eq!(visible, serde_json::json!([family]));
    }

    #[test]
    fn status_does_not_claim_uninstalled_transport_providers_are_healthy() {
        let status = SharesPlugin::default().status();
        assert_eq!(status["state"], "configuration_only");
        assert_eq!(status["reason"], "no share transport provider is deployed");
    }
}
