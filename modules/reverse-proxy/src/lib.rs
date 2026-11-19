//! Declarative reverse-proxy publications. This module deliberately owns no socket and no proxy
//! process; a reviewed privileged provider consumes the validated records later.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

pub const NAMESPACE: &str = "reverse-proxy.publications";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExposureMode {
    VpnOnly,
    ExternalTls,
}

/// One hostname is one independently revocable exposure. A service can therefore be published
/// both to a Tailnet address and externally without either setting widening the other route.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Publication {
    pub id: String,
    pub app_id: String,
    /// Optional for compatibility with publications written before provider ownership was
    /// recorded. New UI-created publications always identify the adapter that applies them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    pub hostname: String,
    pub bind_address: String,
    pub upstream_port: u16,
    pub mode: ExposureMode,
}

#[derive(Default)]
pub struct ReverseProxyPlugin {
    state: RwLock<Option<StateStore>>,
}

fn portable_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.parse::<std::net::IpAddr>().is_err()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
}

pub fn validate(publication: &Publication) -> Result<()> {
    if !portable_id(&publication.id) || !portable_id(&publication.app_id) {
        bail!("proxy publication identifier is invalid")
    }
    if publication
        .provider_id
        .as_deref()
        .is_some_and(|provider| !portable_id(provider))
    {
        bail!("proxy provider identifier is invalid")
    }
    if !valid_hostname(&publication.hostname) {
        bail!("proxy publication hostname is invalid")
    }
    if publication.upstream_port == 0 {
        bail!("proxy publication upstream port is invalid")
    }
    let address: std::net::IpAddr = publication
        .bind_address
        .parse()
        .map_err(|_| anyhow!("proxy bind address is invalid"))?;
    if matches!(publication.mode, ExposureMode::ExternalTls) && address.is_loopback() {
        bail!("external TLS publication cannot bind loopback")
    }
    let private_or_loopback = match address {
        std::net::IpAddr::V4(address) => {
            address.is_private()
                || address.is_loopback()
                // Tailscale and Headscale use the CGNAT range, which Rust correctly does not
                // classify as RFC1918 private but is an intended VPN bind target.
                || (address.octets()[0] == 100 && (64..=127).contains(&address.octets()[1]))
        }
        std::net::IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
    };
    if matches!(publication.mode, ExposureMode::VpnOnly) && !private_or_loopback {
        bail!("VPN publication bind address must be private")
    }
    Ok(())
}

impl ReverseProxyPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("proxy state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("reverse proxy plugin is not initialized"))
    }
    fn list(&self) -> Result<Vec<Publication>> {
        load_publications(&self.store()?)
    }
}

/// Read complete desired state for a provider. The provider still validates every field again at
/// its own boundary; this function intentionally has no socket, process, or filesystem effect.
pub fn load_publications(state: &StateStore) -> Result<Vec<Publication>> {
    let mut publications: Vec<Publication> = state
        .list(NAMESPACE)?
        .into_iter()
        .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
        .collect::<Result<_>>()?;
    for publication in &publications {
        validate(publication)?;
    }
    publications.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(publications)
}

/// Read a provider's complete desired route snapshot. A provider must not receive another
/// provider's routes: both adapters may be installed at once and will otherwise claim the same
/// hostname or remove routes from each other's generated configuration. Publications predating
/// provider selection can be assigned to one explicit legacy fallback (Caddy currently owns that
/// compatibility path); callers pass `None` to reject the fallback.
pub fn load_publications_for_provider(
    state: &StateStore,
    provider_id: &str,
    legacy_provider_id: Option<&str>,
) -> Result<Vec<Publication>> {
    Ok(load_publications(state)?
        .into_iter()
        .filter(|publication| match publication.provider_id.as_deref() {
            Some(owner) => owner == provider_id,
            None => legacy_provider_id == Some(provider_id),
        })
        .collect())
}

#[async_trait]
impl Plugin for ReverseProxyPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.reverse-proxy".into(),
            name: "VPN reverse proxy core".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            // Provider intent and ACL validation are portable. Platform-specific Caddy,
            // Traefik, or launchd/systemd application remains delegated to adapters.
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("proxy state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::WorkspacePage {
            workspace_id: "network-access".into(),
            workspace_title: "Network & access".into(),
            workspace_icon: "network".into(),
            route: "/network/publish".into(),
            title: "Published services".into(),
            icon: "network".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
        PluginOperation { id:"list".into(), title:"List publications".into(), description:"List separately authorized VPN and external TLS publications.".into(), kind:OperationKind::Query, capability:"proxy.view".into(), input_example:serde_json::json!({}) },
        PluginOperation { id:"preflight_upsert".into(), title:"Check publication update access".into(), description:"Authorize a typed route update without changing the publication.".into(), kind:OperationKind::Query, capability:"proxy.manage".into(), input_example:serde_json::json!({"id":"jellyfin-external","app_id":"jellyfin","hostname":"jellyfin.example.test","bind_address":"0.0.0.0","upstream_port":8096,"mode":"external_tls"}) },
        PluginOperation { id:"upsert".into(), title:"Create or update publication".into(), description:"Persist one validated declarative proxy route; provider application remains separately privileged.".into(), kind:OperationKind::Command, capability:"proxy.manage".into(), input_example:serde_json::json!({"id":"jellyfin-vpn","app_id":"jellyfin","hostname":"jellyfin.tailnet.example","bind_address":"100.64.0.2","upstream_port":8096,"mode":"vpn_only"}) },
        PluginOperation { id:"remove".into(), title:"Remove publication".into(), description:"Remove one declarative publication.".into(), kind:OperationKind::Command, capability:"proxy.manage".into(), input_example:serde_json::json!({"id":"jellyfin-vpn"}) },
    ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" if input == &serde_json::json!({}) => Ok("plugin:vpn.reverse-proxy".into()),
            "upsert" | "preflight_upsert" => {
                let p: Publication = serde_json::from_value(input.clone())?;
                validate(&p)?;
                Ok(format!("proxy:{}", p.id))
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) {
                    bail!("proxy publication identifier is invalid")
                };
                Ok(format!("proxy:{id}"))
            }
            _ => bail!("unknown proxy operation"),
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let store = self.store()?;
        store
            .operation_coordinator()
            .run_exclusive(async {
                match operation {
                    "preflight_upsert" => {
                        let p: Publication = serde_json::from_value(input.clone())?;
                        validate(&p)?;
                        Ok(serde_json::json!({"authorized":true,"id":p.id}))
                    }
                    "list" => Ok(serde_json::to_value(self.list()?)?),
                    "upsert" => {
                        let p: Publication = serde_json::from_value(input)?;
                        validate(&p)?;
                        self.store()?
                            .put(NAMESPACE, &p.id, &serde_json::to_string(&p)?)?;
                        Ok(serde_json::to_value(p)?)
                    }
                    "remove" => {
                        let id = input
                            .get("id")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| anyhow!("id is required"))?;
                        if !portable_id(id) {
                            bail!("proxy publication identifier is invalid")
                        };
                        self.store()?.delete(NAMESPACE, id)?;
                        Ok(serde_json::json!({"removed":id}))
                    }
                    _ => bail!("unknown proxy operation"),
                }
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    #[test]
    fn rejects_ssrf_and_public_vpn_inputs() {
        let mut p = Publication {
            id: "a".into(),
            app_id: "app".into(),
            provider_id: Some("vpn.reverse-proxy.caddy".into()),
            hostname: "safe.example".into(),
            bind_address: "100.64.0.2".into(),
            upstream_port: 8080,
            mode: ExposureMode::VpnOnly,
        };
        assert!(validate(&p).is_ok());
        p.hostname = "http://evil".into();
        assert!(validate(&p).is_err());
        p.hostname = "safe.example".into();
        p.bind_address = "8.8.8.8".into();
        assert!(validate(&p).is_err());
        p.bind_address = "100.64.0.2".into();
        p.hostname = "127.0.0.1".into();
        assert!(validate(&p).is_err());
    }

    #[test]
    fn legacy_publications_without_provider_remain_readable() {
        let publication: Publication = serde_json::from_value(serde_json::json!({
            "id": "legacy-vpn",
            "app_id": "media",
            "hostname": "media.tailnet.example",
            "bind_address": "100.64.0.2",
            "upstream_port": 8096,
            "mode": "vpn_only"
        }))
        .unwrap();
        assert_eq!(publication.provider_id, None);
        assert!(validate(&publication).is_ok());
    }

    #[test]
    fn provider_identifier_is_validated_as_a_plugin_identifier() {
        let mut publication: Publication = serde_json::from_value(serde_json::json!({
            "id": "vpn",
            "app_id": "media",
            "provider_id": "vpn.reverse-proxy.caddy",
            "hostname": "media.tailnet.example",
            "bind_address": "100.64.0.2",
            "upstream_port": 8096,
            "mode": "vpn_only"
        }))
        .unwrap();
        assert!(validate(&publication).is_ok());
        publication.provider_id = Some("../unsafe".into());
        assert!(validate(&publication).is_err());
    }

    #[tokio::test]
    async fn provider_snapshot_excludes_other_providers_and_has_one_legacy_fallback() {
        let state = StateStore::open(":memory:").unwrap();
        let core = ReverseProxyPlugin::default();
        core.init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
        for (id, provider_id) in [
            ("legacy", None),
            ("caddy-route", Some("vpn.reverse-proxy.caddy")),
            ("traefik-route", Some("vpn.reverse-proxy.traefik")),
        ] {
            let mut input = serde_json::json!({
                "id": id,
                "app_id": "app",
                "hostname": format!("{id}.example.test"),
                "bind_address": "100.64.0.2",
                "upstream_port": 8080,
                "mode": "vpn_only"
            });
            if let Some(provider_id) = provider_id {
                input["provider_id"] = serde_json::json!(provider_id);
            }
            core.invoke("upsert", input).await.unwrap();
        }

        let caddy = load_publications_for_provider(
            &state,
            "vpn.reverse-proxy.caddy",
            Some("vpn.reverse-proxy.caddy"),
        )
        .unwrap();
        let traefik =
            load_publications_for_provider(&state, "vpn.reverse-proxy.traefik", None).unwrap();

        assert_eq!(
            caddy
                .iter()
                .map(|route| route.id.as_str())
                .collect::<Vec<_>>(),
            ["caddy-route", "legacy"]
        );
        assert_eq!(
            traefik
                .iter()
                .map(|route| route.id.as_str())
                .collect::<Vec<_>>(),
            ["traefik-route"]
        );
    }

    #[tokio::test]
    async fn publication_is_persisted() {
        let plugin = ReverseProxyPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin.invoke("upsert",serde_json::json!({"id":"vpn","app_id":"app","hostname":"app.tailnet.example","bind_address":"100.64.0.2","upstream_port":8080,"mode":"vpn_only"})).await.unwrap();
        assert_eq!(
            plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["id"],
            "vpn"
        );
    }
}
