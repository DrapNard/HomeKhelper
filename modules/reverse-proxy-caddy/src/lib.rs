//! Caddy provider for `vpn.reverse-proxy` desired state. It is opt-in and only delegates a typed
//! complete configuration to the privileged helper; neither the daemon nor this plugin edits a
//! Caddyfile or executes Caddy directly.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_reverse_proxy::{
    ExposureMode, Publication, load_publications_for_provider, validate,
};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{CaddyPublication, PrivilegedRequest, PrivilegedResponse};
use homekhelper_state::StateStore;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const PROVIDER_ID: &str = "vpn.reverse-proxy.caddy";

#[async_trait]
pub trait CaddyApplier: Send + Sync {
    async fn apply(&self, publications: Vec<Publication>) -> Result<()>;
}

pub struct UnixSocketCaddyApplier {
    socket: PathBuf,
}
impl UnixSocketCaddyApplier {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl CaddyApplier for UnixSocketCaddyApplier {
    async fn apply(&self, publications: Vec<Publication>) -> Result<()> {
        let publications: Vec<CaddyPublication> = publications
            .into_iter()
            .map(|publication| {
                validate(&publication)?;
                Ok(CaddyPublication {
                    id: publication.id,
                    hostname: publication.hostname,
                    bind_address: publication
                        .bind_address
                        .parse()
                        .map_err(|_| anyhow!("proxy bind address is invalid"))?,
                    upstream_port: publication.upstream_port,
                    external_tls: publication.mode == ExposureMode::ExternalTls,
                })
            })
            .collect::<Result<_>>()?;
        let request = serde_json::to_vec(&PrivilegedRequest::ApplyCaddy { publications })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("Caddy apply request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .context("connect to privileged Caddy helper")?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged Caddy response exceeds 1 MiB")
            }
            match serde_json::from_slice(&response).context("invalid privileged Caddy response")? {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged Caddy apply rejected: {message}")
                }
                _ => bail!("privileged Caddy helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged Caddy helper did not respond within five seconds")?
    }
}

pub struct CaddyPlugin {
    state: RwLock<Option<StateStore>>,
    applier: Arc<dyn CaddyApplier>,
}
impl CaddyPlugin {
    pub fn new(applier: Arc<dyn CaddyApplier>) -> Self {
        Self {
            state: RwLock::new(None),
            applier,
        }
    }
    fn publications(&self) -> Result<Vec<Publication>> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("Caddy state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("Caddy plugin is not initialized"))?;
        load_publications_for_provider(&state, PROVIDER_ID, Some(PROVIDER_ID))
    }
}

#[async_trait]
impl Plugin for CaddyPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.reverse-proxy.caddy".into(),
            name: "Caddy reverse proxy".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("Caddy state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::WorkspacePage {
            workspace_id: "network-access".into(),
            workspace_title: "Network & access".into(),
            workspace_icon: "network".into(),
            route: "/network/publish/caddy".into(),
            title: "Caddy provider".into(),
            icon: "network".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation { id:"preflight_apply".into(), title:"Validate Caddy publications".into(), description:"Validate the saved Caddy routes and check permission to apply them. This does not contact or reload Caddy.".into(), kind:OperationKind::Query, capability:"proxy.apply".into(), input_example:serde_json::json!({}) },
            PluginOperation { id:"apply".into(), title:"Apply Caddy publications".into(), description:"Validate and atomically apply all proxy publications through the privileged helper.".into(), kind:OperationKind::Command, capability:"proxy.apply".into(), input_example:serde_json::json!({}) }
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if matches!(operation, "apply" | "preflight_apply") && input == &serde_json::json!({}) {
            Ok("plugin:vpn.reverse-proxy.caddy".into())
        } else {
            bail!("unknown Caddy operation")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation == "preflight_apply" && input == serde_json::json!({}) {
            let state = self
                .state
                .read()
                .map_err(|_| anyhow!("Caddy state lock poisoned"))?
                .clone()
                .ok_or_else(|| anyhow!("Caddy plugin is not initialized"))?;
            return state
                .operation_coordinator()
                .run_exclusive(async {
                    let publications = self.publications()?;
                    Ok(serde_json::json!({
                        "validated": true,
                        "publication_count": publications.len()
                    }))
                })
                .await;
        }
        if operation != "apply" || input != serde_json::json!({}) {
            bail!("unknown Caddy operation")
        };
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("Caddy state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("Caddy plugin is not initialized"))?;
        state
            .operation_coordinator()
            .run_exclusive(async {
                let publications = self.publications()?;
                self.applier.apply(publications).await?;
                Ok(serde_json::json!({"applied":true}))
            })
            .await
    }
}

pub fn caddy_available() -> bool {
    Path::new("/usr/bin/caddy").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_module_reverse_proxy::ReverseProxyPlugin;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingApplier(Mutex<Vec<Publication>>);

    #[async_trait]
    impl CaddyApplier for RecordingApplier {
        async fn apply(&self, publications: Vec<Publication>) -> Result<()> {
            *self.0.lock().unwrap() = publications;
            Ok(())
        }
    }

    #[tokio::test]
    async fn applies_the_complete_validated_publication_set() {
        let state = StateStore::open(":memory:").unwrap();
        let core = ReverseProxyPlugin::default();
        core.init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
        core.invoke("upsert", serde_json::json!({"id":"vpn","app_id":"app","provider_id":"vpn.reverse-proxy.caddy","hostname":"app.example.test","bind_address":"100.64.0.2","upstream_port":8080,"mode":"vpn_only"})).await.unwrap();
        core.invoke("upsert", serde_json::json!({"id":"other-proxy","app_id":"other","provider_id":"vpn.reverse-proxy.traefik","hostname":"other.example.test","bind_address":"100.64.0.3","upstream_port":8081,"mode":"vpn_only"})).await.unwrap();
        let applier = Arc::new(RecordingApplier::default());
        let plugin = CaddyPlugin::new(applier.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        plugin.invoke("apply", serde_json::json!({})).await.unwrap();
        assert_eq!(
            applier
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|publication| publication.id.as_str())
                .collect::<Vec<_>>(),
            ["vpn"]
        );

        core.invoke("remove", serde_json::json!({"id":"vpn"}))
            .await
            .unwrap();
        plugin.invoke("apply", serde_json::json!({})).await.unwrap();
        assert!(applier.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn preflight_validates_saved_routes_without_contacting_caddy() {
        let state = StateStore::open(":memory:").unwrap();
        let core = ReverseProxyPlugin::default();
        core.init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
        core.invoke("upsert", serde_json::json!({"id":"vpn","app_id":"app","hostname":"app.example.test","bind_address":"100.64.0.2","upstream_port":8080,"mode":"vpn_only"})).await.unwrap();
        let applier = Arc::new(RecordingApplier::default());
        let plugin = CaddyPlugin::new(applier.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();

        let result = plugin
            .invoke("preflight_apply", serde_json::json!({}))
            .await
            .unwrap();

        assert_eq!(result["validated"], true);
        assert_eq!(result["publication_count"], 1);
        assert!(applier.0.lock().unwrap().is_empty());
    }
}
