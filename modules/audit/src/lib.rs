use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::RwLock;

const AUDIT_NAMESPACE: &str = "audit.records";
const MAX_QUERY_LIMIT: usize = 500;

/// Read-only projection of a core audit record. The core remains the only writer, so a plugin
/// cannot forge audit history through this interface.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AuditRecord {
    pub id: String,
    pub timestamp_unix: u64,
    pub subject: String,
    pub resource: String,
    pub action: String,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Default)]
pub struct AuditPlugin {
    state: RwLock<Option<StateStore>>,
}

impl AuditPlugin {
    fn list(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("audit state lock is poisoned"))?
            .clone()
            .context("audit plugin is not initialized")?;
        let mut records: Vec<AuditRecord> = state
            .list(AUDIT_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        records.sort_by(|left, right| {
            right
                .timestamp_unix
                .cmp(&left.timestamp_unix)
                .then(right.id.cmp(&left.id))
        });
        records.truncate(limit);
        Ok(records)
    }
}
#[async_trait]
impl Plugin for AuditPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "audit.core".into(),
            name: "Audit log".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("audit state lock is poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/audit".into(),
            title: "Audit".into(),
            icon: "shield".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list".into(),
            title: "List audit records".into(),
            description: "Read bounded security audit history. Audit records cannot be created, edited, or deleted through this plugin."
                .into(),
            kind: OperationKind::Query,
            capability: "audit.view".into(),
            input_example: serde_json::json!({"limit":100}),
        }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list" && parse_limit(input).is_ok() {
            Ok("audit".into())
        } else {
            bail!("unknown audit operation or invalid input")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::to_value(self.list(parse_limit(&input)?)?)?)
    }
}

fn parse_limit(input: &serde_json::Value) -> Result<usize> {
    let Some(limit) = input.get("limit") else {
        if input.is_null() || input == &serde_json::json!({}) {
            return Ok(100);
        }
        bail!("audit query accepts only a limit")
    };
    let limit = limit
        .as_u64()
        .ok_or_else(|| anyhow!("audit limit must be a positive integer"))?;
    if limit == 0
        || limit > MAX_QUERY_LIMIT as u64
        || input.as_object().is_none_or(|object| object.len() != 1)
    {
        bail!("audit limit must be between 1 and {MAX_QUERY_LIMIT}")
    }
    Ok(limit as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;

    #[tokio::test]
    async fn audit_records_are_sorted_and_query_limit_is_bounded() {
        let state = StateStore::open(":memory:").unwrap();
        state.put(AUDIT_NAMESPACE, "00000000000000000001-a", r#"{"id":"a","timestamp_unix":1,"subject":"alice","resource":"app:jellyfin","action":"app.open","allowed":true,"reason":"allow"}"#).unwrap();
        state.put(AUDIT_NAMESPACE, "00000000000000000002-b", r#"{"id":"b","timestamp_unix":2,"subject":"bob","resource":"app:jellyfin","action":"app.open","allowed":false,"reason":"deny"}"#).unwrap();
        let plugin = AuditPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        let records = plugin
            .invoke("list", serde_json::json!({"limit":1}))
            .await
            .unwrap();
        assert_eq!(records[0]["id"], "b");
        assert!(parse_limit(&serde_json::json!({"limit":501})).is_err());
        assert!(parse_limit(&serde_json::json!({"limit":1,"extra":true})).is_err());
    }
}
