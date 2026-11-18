//! Provider-neutral DNS records. This core stores only validated desired state; an opt-in DNS
//! provider owns credentials, remote API calls, and any privileged resolver configuration.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::RwLock};

const NAMESPACE: &str = "dns.records";
const MAX_RECORDS: usize = 4096;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsRecord {
    /// Stable provider-neutral identifier; never a shell fragment or a zone-file key.
    pub id: String,
    /// Fully-qualified owner name without a trailing dot.
    pub name: String,
    pub record_type: RecordType,
    pub value: String,
    pub ttl_seconds: u32,
}

#[derive(Default)]
pub struct DnsCorePlugin {
    state: RwLock<Option<StateStore>>,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Strict portable DNS name validation. Provider-specific IDNs can be represented as ASCII
/// punycode, keeping every downstream renderer and API invocation unambiguous.
pub fn valid_name(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

pub fn validate_record(record: &DnsRecord) -> Result<()> {
    if !valid_id(&record.id) || !valid_name(&record.name) {
        bail!("DNS record identifier or name is invalid")
    }
    if !(30..=86_400).contains(&record.ttl_seconds) {
        bail!("DNS TTL must be between 30 seconds and one day")
    }
    match record.record_type {
        RecordType::A => match record.value.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => {}
            _ => bail!("A record value must be an IPv4 address"),
        },
        RecordType::Aaaa => match record.value.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => {}
            _ => bail!("AAAA record value must be an IPv6 address"),
        },
        RecordType::Cname => {
            if !valid_name(&record.value) {
                bail!("CNAME target is invalid")
            }
        }
        RecordType::Txt => {
            if record.value.is_empty() || record.value.len() > 1024 || record.value.contains('\0') {
                bail!("TXT value is invalid")
            }
        }
    }
    Ok(())
}

/// Load the full validated desired state for an opt-in provider. This does not perform any DNS
/// activity itself, keeping `dns.core` portable and inert when no provider is enabled.
pub fn load_records(state: &StateStore) -> Result<Vec<DnsRecord>> {
    let mut records: Vec<DnsRecord> = state
        .list(NAMESPACE)?
        .into_iter()
        .map(|(_, raw)| serde_json::from_str(&raw).map_err(Into::into))
        .collect::<Result<_>>()?;
    for record in &records {
        validate_record(record)?;
    }
    records.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(records)
}

impl DnsCorePlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("DNS state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("DNS core is not initialized"))
    }

    fn list(&self) -> Result<Vec<DnsRecord>> {
        load_records(&self.store()?)
    }
}

#[async_trait]
impl Plugin for DnsCorePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "dns.core".into(),
            name: "DNS core".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            // Desired-state validation and UI are portable; each real provider advertises its
            // own supported platforms before it can be installed or enabled.
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("DNS state lock poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/dns".into(),
            title: "DNS records".into(),
            icon: "globe".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation { id: "list".into(), title: "List DNS records".into(), description: "List provider-neutral desired DNS records.".into(), kind: OperationKind::Query, capability: "dns.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "upsert".into(), title: "Create or update DNS record".into(), description: "Persist a validated record; no provider is contacted until a separately enabled provider applies it.".into(), kind: OperationKind::Command, capability: "dns.manage".into(), input_example: serde_json::json!({"id":"home-a","name":"home.example.test","record_type":"A","value":"192.168.1.10","ttl_seconds":300}) },
            PluginOperation { id: "remove".into(), title: "Remove DNS record".into(), description: "Remove one desired DNS record.".into(), kind: OperationKind::Command, capability: "dns.manage".into(), input_example: serde_json::json!({"id":"home-a"}) },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" if input == &serde_json::json!({}) => Ok("plugin:dns.core".into()),
            "upsert" => {
                let record: DnsRecord = serde_json::from_value(input.clone())?;
                validate_record(&record)?;
                Ok(format!("dns:{}", record.id))
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !valid_id(id) {
                    bail!("DNS record identifier is invalid")
                }
                Ok(format!("dns:{id}"))
            }
            _ => bail!("unknown DNS operation"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let state = self.store()?;
        state
            .operation_coordinator()
            .run_exclusive(async move {
                match operation {
                    "list" => Ok(serde_json::to_value(self.list()?)?),
                    "upsert" => {
                        let record: DnsRecord = serde_json::from_value(input)?;
                        validate_record(&record)?;
                        if self.list()?.len() >= MAX_RECORDS
                            && self.store()?.get(NAMESPACE, &record.id)?.is_none()
                        {
                            bail!("DNS record limit reached")
                        }
                        self.store()?.put(
                            NAMESPACE,
                            &record.id,
                            &serde_json::to_string(&record)?,
                        )?;
                        Ok(serde_json::to_value(record)?)
                    }
                    "remove" => {
                        let id = input
                            .get("id")
                            .and_then(|value| value.as_str())
                            .ok_or_else(|| anyhow!("id is required"))?;
                        if !valid_id(id) {
                            bail!("DNS record identifier is invalid")
                        }
                        self.store()?.delete(NAMESPACE, id)?;
                        Ok(serde_json::json!({"removed": id}))
                    }
                    _ => bail!("unknown DNS operation"),
                }
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;

    fn record(record_type: RecordType, value: &str) -> DnsRecord {
        DnsRecord {
            id: "home".into(),
            name: "home.example.test".into(),
            record_type,
            value: value.into(),
            ttl_seconds: 300,
        }
    }

    #[test]
    fn validates_each_supported_record_type() {
        assert!(validate_record(&record(RecordType::A, "192.168.1.2")).is_ok());
        assert!(validate_record(&record(RecordType::Aaaa, "fd7a:115c:a1e0::2")).is_ok());
        assert!(validate_record(&record(RecordType::Cname, "server.example.test")).is_ok());
        assert!(validate_record(&record(RecordType::Txt, "ownership=homekhelper")).is_ok());
        assert!(validate_record(&record(RecordType::A, "not-an-address")).is_err());
        assert!(validate_record(&record(RecordType::Cname, "https://bad")).is_err());
    }

    #[tokio::test]
    async fn persists_validated_desired_state_only() {
        let plugin = DnsCorePlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke(
                "upsert",
                serde_json::to_value(record(RecordType::A, "192.168.1.2")).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["name"],
            "home.example.test"
        );
    }
}
