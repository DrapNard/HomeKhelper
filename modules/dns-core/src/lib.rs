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

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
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

/// Validate desired records as DNS RRsets, not just as individual JSON rows. DNS names are
/// case-insensitive, CNAMEs must stand alone at an owner, and all records in an RRset share a TTL.
fn validate_record_set(records: &[DnsRecord]) -> Result<()> {
    let mut rrsets: std::collections::BTreeMap<(String, RecordType), (u32, Vec<String>)> =
        std::collections::BTreeMap::new();
    let mut cname_owners = std::collections::BTreeSet::new();
    let mut other_owners = std::collections::BTreeSet::new();

    for record in records {
        validate_record(record)?;
        let owner = record.name.to_ascii_lowercase();
        match record.record_type {
            RecordType::Cname => {
                if !cname_owners.insert(owner.clone()) {
                    bail!("only one CNAME record is allowed for a DNS name")
                }
            }
            _ => {
                other_owners.insert(owner.clone());
            }
        }

        let rrset = rrsets
            .entry((owner, record.record_type))
            .or_insert_with(|| (record.ttl_seconds, Vec::new()));
        if rrset.0 != record.ttl_seconds {
            bail!("records in the same DNS RRset must use one TTL")
        }
        let value = match record.record_type {
            RecordType::Cname => record.value.to_ascii_lowercase(),
            _ => record.value.clone(),
        };
        if rrset.1.contains(&value) {
            bail!("duplicate DNS record value")
        }
        rrset.1.push(value);
    }

    if cname_owners
        .iter()
        .any(|owner| other_owners.contains(owner))
    {
        bail!("a DNS name with a CNAME cannot have other record types")
    }
    Ok(())
}

fn canonicalize_record(record: &mut DnsRecord) {
    record.name.make_ascii_lowercase();
    if record.record_type == RecordType::Cname {
        record.value.make_ascii_lowercase();
    }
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
    validate_record_set(&records)?;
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
                        let mut record: DnsRecord = serde_json::from_value(input)?;
                        canonicalize_record(&mut record);
                        validate_record(&record)?;
                        let mut records = self.list()?;
                        if records.len() >= MAX_RECORDS
                            && self.store()?.get(NAMESPACE, &record.id)?.is_none()
                        {
                            bail!("DNS record limit reached")
                        }
                        records.retain(|existing| existing.id != record.id);
                        records.push(record.clone());
                        validate_record_set(&records)?;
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

    #[tokio::test]
    async fn canonicalizes_names_and_rejects_invalid_rrsets_atomically() {
        let plugin = DnsCorePlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();

        let cname = DnsRecord {
            id: "www-cname".into(),
            name: "WWW.Example.Test".into(),
            record_type: RecordType::Cname,
            value: "Target.Example.Test".into(),
            ttl_seconds: 300,
        };
        plugin
            .invoke("upsert", serde_json::to_value(cname).unwrap())
            .await
            .unwrap();

        let saved = plugin.invoke("list", serde_json::json!({})).await.unwrap();
        assert_eq!(saved[0]["name"], "www.example.test");
        assert_eq!(saved[0]["value"], "target.example.test");

        let conflicting_a = DnsRecord {
            id: "www-a".into(),
            name: "www.example.test".into(),
            record_type: RecordType::A,
            value: "192.0.2.10".into(),
            ttl_seconds: 300,
        };
        assert!(
            plugin
                .invoke("upsert", serde_json::to_value(conflicting_a).unwrap())
                .await
                .is_err()
        );
        assert_eq!(
            plugin
                .invoke("list", serde_json::json!({}))
                .await
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn rrset_records_share_a_ttl_and_have_unique_values() {
        let first = DnsRecord {
            id: "a-one".into(),
            name: "home.example.test".into(),
            record_type: RecordType::A,
            value: "192.0.2.10".into(),
            ttl_seconds: 300,
        };
        let mut second = first.clone();
        second.id = "a-two".into();
        second.value = "192.0.2.11".into();
        assert!(validate_record_set(&[first.clone(), second.clone()]).is_ok());

        second.ttl_seconds = 600;
        assert!(validate_record_set(&[first.clone(), second.clone()]).is_err());

        second.ttl_seconds = first.ttl_seconds;
        second.value = first.value.clone();
        assert!(validate_record_set(&[first, second]).is_err());
    }
}
