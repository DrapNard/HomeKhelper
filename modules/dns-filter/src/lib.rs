//! Provider-neutral DNS filtering rules. Downloading lists and serving DNS remain optional
//! provider responsibilities, so disabled filtering has no runtime cost.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

const NAMESPACE: &str = "dns.filter.rules";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct FilterRule {
    pub domain: String,
    pub allow: bool,
}

fn domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Load filter desired state for an explicitly enabled DNS provider. The provider must repeat
/// validation before rendering; corrupted SQLite state must never become configuration text.
pub fn load_rules(state: &StateStore) -> Result<Vec<FilterRule>> {
    let mut rules: Vec<FilterRule> = state
        .list(NAMESPACE)?
        .into_iter()
        .map(|(_, raw)| serde_json::from_str(&raw).map_err(Into::into))
        .collect::<Result<_>>()?;
    for rule in &rules {
        if !domain(&rule.domain) {
            bail!("stored DNS filter domain is invalid")
        }
    }
    rules.sort_by(|left, right| left.domain.cmp(&right.domain));
    Ok(rules)
}

#[derive(Default)]
pub struct DnsFilterPlugin {
    state: RwLock<Option<StateStore>>,
}
impl DnsFilterPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("DNS filter state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("DNS filter is not initialized"))
    }
}

#[async_trait]
impl Plugin for DnsFilterPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "dns.filter".into(),
            name: "DNS filter".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("DNS filter state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation{id:"upsert_rule".into(),title:"Add DNS filter rule".into(),description:"Persist an allow or deny rule; no DNS server is changed until a provider applies it.".into(),kind:OperationKind::Command,capability:"dns.filter.manage".into(),input_example:serde_json::json!({"domain":"ads.example.test","allow":false})}]
    }
    fn operation_resource(&self, op: &str, input: &serde_json::Value) -> Result<String> {
        if op == "upsert_rule" {
            let r: FilterRule = serde_json::from_value(input.clone())?;
            if !domain(&r.domain) {
                bail!("DNS filter domain is invalid")
            }
            Ok(format!("dns-filter:{}", r.domain))
        } else {
            bail!("unknown DNS filter operation")
        }
    }
    async fn invoke(&self, op: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(op, &input)?;
        let r: FilterRule = serde_json::from_value(input)?;
        self.store()?
            .put(NAMESPACE, &r.domain, &serde_json::to_string(&r)?)?;
        Ok(serde_json::to_value(r)?)
    }
}
