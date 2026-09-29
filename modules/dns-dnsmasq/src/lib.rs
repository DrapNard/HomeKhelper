//! Optional dnsmasq adapter. Desired records and filter rules stay in provider-neutral cores;
//! this plugin only transports a typed complete snapshot to the restricted helper.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_dns_core::{DnsRecord, RecordType, load_records};
use homekhelper_module_dns_filter::{FilterRule, load_rules};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    DnsmasqFilterRule, DnsmasqRecord, DnsmasqRecordType, PrivilegedRequest, PrivilegedResponse,
};
use homekhelper_state::StateStore;
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[async_trait]
pub trait DnsmasqApplier: Send + Sync {
    async fn apply(&self, records: Vec<DnsRecord>, rules: Vec<FilterRule>) -> Result<()>;
}

pub struct UnixSocketDnsmasqApplier {
    socket: PathBuf,
}

impl UnixSocketDnsmasqApplier {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl DnsmasqApplier for UnixSocketDnsmasqApplier {
    async fn apply(&self, records: Vec<DnsRecord>, rules: Vec<FilterRule>) -> Result<()> {
        let records = records
            .into_iter()
            .map(convert_record)
            .collect::<Result<Vec<_>>>()?;
        let filter_rules = rules
            .into_iter()
            .map(|rule| DnsmasqFilterRule {
                domain: rule.domain,
                allow: rule.allow,
            })
            .collect();
        let request = serde_json::to_vec(&PrivilegedRequest::ApplyDnsmasq {
            records,
            filter_rules,
        })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("dnsmasq apply request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .context("connect to privileged dnsmasq helper")?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged dnsmasq response exceeds 1 MiB")
            }
            match serde_json::from_slice(&response)
                .context("invalid privileged dnsmasq response")?
            {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged dnsmasq apply rejected: {message}")
                }
                _ => bail!("privileged dnsmasq helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged dnsmasq helper did not respond within five seconds")?
    }
}

fn convert_record(record: DnsRecord) -> Result<DnsmasqRecord> {
    let record_type = match record.record_type {
        RecordType::A => DnsmasqRecordType::A,
        RecordType::Aaaa => DnsmasqRecordType::Aaaa,
        RecordType::Cname => DnsmasqRecordType::Cname,
        RecordType::Txt => DnsmasqRecordType::Txt,
    };
    Ok(DnsmasqRecord {
        name: record.name,
        record_type,
        value: record.value,
    })
}

pub struct DnsmasqPlugin {
    state: RwLock<Option<StateStore>>,
    applier: Arc<dyn DnsmasqApplier>,
}

impl DnsmasqPlugin {
    pub fn new(applier: Arc<dyn DnsmasqApplier>) -> Self {
        Self {
            state: RwLock::new(None),
            applier,
        }
    }

    fn desired_state(&self) -> Result<(Vec<DnsRecord>, Vec<FilterRule>)> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("dnsmasq state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("dnsmasq plugin is not initialized"))?;
        Ok((load_records(&state)?, load_rules(&state)?))
    }
}

#[async_trait]
impl Plugin for DnsmasqPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "dns.dnsmasq".into(),
            name: "dnsmasq DNS provider".into(),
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
            .map_err(|_| anyhow!("dnsmasq state lock poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/dns/dnsmasq".into(),
            title: "dnsmasq".into(),
            icon: "globe".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "apply".into(),
            title: "Apply dnsmasq configuration".into(),
            description:
                "Render and atomically apply DNS records and filter rules through the privileged helper."
                    .into(),
            kind: OperationKind::Command,
            capability: "dns.manage".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "apply" && input == &serde_json::json!({}) {
            Ok("plugin:dns.dnsmasq".into())
        } else {
            bail!("unknown dnsmasq operation")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        let (records, rules) = self.desired_state()?;
        self.applier.apply(records, rules).await?;
        Ok(serde_json::json!({"applied": true}))
    }
}

pub fn dnsmasq_available() -> bool {
    std::path::Path::new("/usr/sbin/dnsmasq").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_module_dns_core::DnsCorePlugin;
    use homekhelper_module_dns_filter::DnsFilterPlugin;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingApplier(Mutex<(usize, usize)>);

    #[async_trait]
    impl DnsmasqApplier for RecordingApplier {
        async fn apply(&self, records: Vec<DnsRecord>, rules: Vec<FilterRule>) -> Result<()> {
            *self.0.lock().unwrap() = (records.len(), rules.len());
            Ok(())
        }
    }

    #[tokio::test]
    async fn applies_complete_desired_state() {
        let state = StateStore::open(":memory:").unwrap();
        let context = PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        };
        let core = DnsCorePlugin::default();
        core.init(context.clone()).await.unwrap();
        core.invoke("upsert", serde_json::json!({"id":"home","name":"home.example.test","record_type":"A","value":"192.168.1.10","ttl_seconds":300})).await.unwrap();
        let filter = DnsFilterPlugin::default();
        filter.init(context).await.unwrap();
        filter
            .invoke(
                "upsert_rule",
                serde_json::json!({"domain":"ads.example.test","allow":false}),
            )
            .await
            .unwrap();
        let applier = Arc::new(RecordingApplier::default());
        let plugin = DnsmasqPlugin::new(applier.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        plugin.invoke("apply", serde_json::json!({})).await.unwrap();
        assert_eq!(*applier.0.lock().unwrap(), (1, 1));
    }
}
