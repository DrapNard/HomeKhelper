//! Declarative reverse-proxy publications. This module deliberately owns no socket and no proxy
//! process; a reviewed privileged provider consumes the validated records later.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use rusqlite::OptionalExtension;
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

/// Atomically replace or remove one publication only if the exact state observed by a
/// Compose reconciliation is still current. `next: None` means delete; `expected: None` means
/// create only when the identifier is unused. Replaying an already completed transition is safe.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct PublicationCompareAndSwap {
    expected: Option<Publication>,
    next: Option<Publication>,
}

fn validate_compare_and_swap(request: &PublicationCompareAndSwap) -> Result<&str> {
    let publication_id = request
        .next
        .as_ref()
        .or(request.expected.as_ref())
        .map(|publication| publication.id.as_str())
        .ok_or_else(|| {
            anyhow!("publication compare-and-swap requires an expected or next route")
        })?;
    if request
        .expected
        .as_ref()
        .is_some_and(|publication| publication.id != publication_id)
        || request
            .next
            .as_ref()
            .is_some_and(|publication| publication.id != publication_id)
    {
        bail!("proxy publication compare-and-swap cannot change route identity")
    }
    if let Some(publication) = &request.expected {
        validate(publication)?;
    }
    if let Some(publication) = &request.next {
        validate(publication)?;
    }
    Ok(publication_id)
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

    fn preflight_replace_if_unchanged(
        &self,
        request: &PublicationCompareAndSwap,
    ) -> Result<serde_json::Value> {
        let publication_id = validate_compare_and_swap(request)?;
        let current = self
            .store()?
            .get(NAMESPACE, publication_id)?
            .as_deref()
            .map(serde_json::from_str::<Publication>)
            .transpose()?;
        if current != request.expected && current != request.next {
            bail!("proxy publication changed since the Compose plan; refusing stale update")
        }
        Ok(serde_json::json!({
            "ready": true,
            "id": publication_id,
            "already_applied": current == request.next,
        }))
    }

    fn replace_if_unchanged(
        &self,
        request: PublicationCompareAndSwap,
    ) -> Result<serde_json::Value> {
        let publication_id = validate_compare_and_swap(&request)?;

        let state = self.store()?;
        state.transaction(|transaction| {
            let current_json: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (NAMESPACE, publication_id),
                    |row| row.get(0),
                )
                .optional()?;
            let current = current_json
                .as_deref()
                .map(serde_json::from_str::<Publication>)
                .transpose()?;

            // A client can lose the reply after the commit. Treat a replay of the desired state
            // as success while refusing any third-party edit that no longer matches `expected`.
            if current == request.next {
                return Ok(serde_json::json!({
                    "id": publication_id,
                    "applied": false,
                    "current": current,
                }));
            }
            if current != request.expected {
                bail!("proxy publication changed since the Compose plan; refusing stale update")
            }

            match &request.next {
                Some(publication) => {
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                        (NAMESPACE, publication_id, serde_json::to_string(publication)?),
                    )?;
                }
                None => {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (NAMESPACE, publication_id),
                    )?;
                }
            }
            Ok(serde_json::json!({
                "id": publication_id,
                "applied": true,
                "current": request.next,
            }))
        })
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
            workspace_id: "published".into(),
            workspace_title: "Published services".into(),
            workspace_icon: "globe".into(),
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
        PluginOperation { id:"replace_if_unchanged".into(), title:"Conditionally replace a publication".into(), description:"Atomically create, replace, or remove one route only if its stored value still matches the Compose plan; exact retries are idempotent.".into(), kind:OperationKind::Command, capability:"proxy.manage".into(), input_example:serde_json::json!({"expected":{"id":"jellyfin-vpn","app_id":"jellyfin","provider_id":"vpn.reverse-proxy.caddy","hostname":"jellyfin.tailnet.example","bind_address":"100.64.0.2","upstream_port":8096,"mode":"vpn_only"},"next":{"id":"jellyfin-vpn","app_id":"jellyfin","provider_id":"vpn.reverse-proxy.caddy","hostname":"jellyfin.tailnet.example","bind_address":"100.64.0.2","upstream_port":8097,"mode":"vpn_only"}}) },
        PluginOperation { id:"preflight_replace_if_unchanged".into(), title:"Check a conditional publication change".into(), description:"Authorize a typed Compose route change and reject plans that are already stale before workload replacement begins.".into(), kind:OperationKind::Query, capability:"proxy.manage".into(), input_example:serde_json::json!({"expected":{"id":"jellyfin-vpn","app_id":"jellyfin","provider_id":"vpn.reverse-proxy.caddy","hostname":"jellyfin.tailnet.example","bind_address":"100.64.0.2","upstream_port":8096,"mode":"vpn_only"},"next":{"id":"jellyfin-vpn","app_id":"jellyfin","provider_id":"vpn.reverse-proxy.caddy","hostname":"jellyfin.tailnet.example","bind_address":"100.64.0.2","upstream_port":8097,"mode":"vpn_only"}}) },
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
            "replace_if_unchanged" | "preflight_replace_if_unchanged" => {
                if input.as_object().is_none_or(|object| {
                    object.len() != 2
                        || !object.contains_key("expected")
                        || !object.contains_key("next")
                }) {
                    bail!("proxy compare-and-swap requires exactly expected and next fields")
                }
                let request: PublicationCompareAndSwap = serde_json::from_value(input.clone())?;
                let id = validate_compare_and_swap(&request)?;
                Ok(format!("proxy:{id}"))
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
                    "preflight_replace_if_unchanged" => {
                        if input.as_object().is_none_or(|object| {
                            object.len() != 2
                                || !object.contains_key("expected")
                                || !object.contains_key("next")
                        }) {
                            bail!(
                                "proxy compare-and-swap requires exactly expected and next fields"
                            )
                        }
                        let request: PublicationCompareAndSwap = serde_json::from_value(input)?;
                        self.preflight_replace_if_unchanged(&request)
                    }
                    "list" => Ok(serde_json::to_value(self.list()?)?),
                    "upsert" => {
                        let p: Publication = serde_json::from_value(input)?;
                        validate(&p)?;
                        self.store()?
                            .put(NAMESPACE, &p.id, &serde_json::to_string(&p)?)?;
                        Ok(serde_json::to_value(p)?)
                    }
                    "replace_if_unchanged" => {
                        if input.as_object().is_none_or(|object| {
                            object.len() != 2
                                || !object.contains_key("expected")
                                || !object.contains_key("next")
                        }) {
                            bail!(
                                "proxy compare-and-swap requires exactly expected and next fields"
                            )
                        }
                        let request: PublicationCompareAndSwap = serde_json::from_value(input)?;
                        self.replace_if_unchanged(request)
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
mod tests;
