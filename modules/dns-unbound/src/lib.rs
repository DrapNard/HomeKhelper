//! Optional Unbound adapter. It consumes the provider-neutral desired DNS state and sends a
//! narrow typed snapshot to the privileged helper. It never changes listeners, global resolver
//! configuration, root hints, DNSSEC settings, or arbitrary Unbound directives.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_dns_core::{DnsRecord, RecordType, load_records};
use homekhelper_module_dns_filter::{FilterRule, load_rules};
use homekhelper_module_vpn_dns::{VpnDnsAssignment, VpnDnsTransport, load_assignments};
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    PrivilegedRequest, PrivilegedResponse, UnboundFilterRule, UnboundForwardZone, UnboundRecord,
    UnboundRecordType,
};
use homekhelper_state::StateStore;
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[async_trait]
pub trait UnboundApplier: Send + Sync {
    async fn apply(
        &self,
        records: Vec<DnsRecord>,
        rules: Vec<FilterRule>,
        assignments: Vec<VpnDnsAssignment>,
    ) -> Result<()>;
}

pub struct UnixSocketUnboundApplier {
    socket: PathBuf,
}

fn convert_forward_zones(assignments: Vec<VpnDnsAssignment>) -> Vec<UnboundForwardZone> {
    // A local resolver cannot tell which VPN transport a query arrived through. Applying a
    // transport-specific assignment here would leak split-DNS policy onto every local query.
    // WireGuard-specific assignments are applied by the selected interface's link resolver.
    assignments
        .into_iter()
        .filter(|assignment| assignment.transport == VpnDnsTransport::Any)
        .map(|assignment| UnboundForwardZone {
            domain: assignment.domain,
            resolvers: assignment.resolvers,
        })
        .collect()
}

impl UnixSocketUnboundApplier {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl UnboundApplier for UnixSocketUnboundApplier {
    async fn apply(
        &self,
        records: Vec<DnsRecord>,
        rules: Vec<FilterRule>,
        assignments: Vec<VpnDnsAssignment>,
    ) -> Result<()> {
        let records = records
            .into_iter()
            .map(convert_record)
            .collect::<Result<Vec<_>>>()?;
        let filter_rules = rules
            .into_iter()
            .map(|rule| UnboundFilterRule {
                domain: rule.domain,
                allow: rule.allow,
            })
            .collect();
        let forward_zones = convert_forward_zones(assignments);
        let request = serde_json::to_vec(&PrivilegedRequest::ApplyUnbound {
            records,
            filter_rules,
            forward_zones,
        })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("Unbound apply request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .context("connect to privileged Unbound helper")?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged Unbound response exceeds 1 MiB")
            }
            match serde_json::from_slice(&response)
                .context("invalid privileged Unbound response")?
            {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged Unbound apply rejected: {message}")
                }
                _ => bail!("privileged Unbound helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged Unbound helper did not respond within five seconds")?
    }
}

fn convert_record(record: DnsRecord) -> Result<UnboundRecord> {
    let record_type = match record.record_type {
        RecordType::A => UnboundRecordType::A,
        RecordType::Aaaa => UnboundRecordType::Aaaa,
        RecordType::Cname => UnboundRecordType::Cname,
        RecordType::Txt => UnboundRecordType::Txt,
    };
    Ok(UnboundRecord {
        name: record.name,
        record_type,
        value: record.value,
    })
}

pub struct UnboundPlugin {
    state: RwLock<Option<StateStore>>,
    applier: Arc<dyn UnboundApplier>,
}

impl UnboundPlugin {
    pub fn new(applier: Arc<dyn UnboundApplier>) -> Self {
        Self {
            state: RwLock::new(None),
            applier,
        }
    }
    fn desired_state(&self) -> Result<(Vec<DnsRecord>, Vec<FilterRule>, Vec<VpnDnsAssignment>)> {
        let state = self
            .state
            .read()
            .map_err(|_| anyhow!("Unbound state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("Unbound plugin is not initialized"))?;
        Ok((
            load_records(&state)?,
            load_rules(&state)?,
            load_assignments(&state)?,
        ))
    }
}

#[async_trait]
impl Plugin for UnboundPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "dns.unbound".into(),
            name: "Unbound DNS provider".into(),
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
            .map_err(|_| anyhow!("Unbound state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/dns/unbound".into(),
            title: "Unbound".into(),
            icon: "shield".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation { id: "apply".into(), title: "Apply Unbound configuration".into(), description: "Atomically apply records, filtering and provider-neutral VPN split-DNS through the privileged helper.".into(), kind: OperationKind::Command, capability: "dns.manage".into(), input_example: serde_json::json!({}) }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "apply" && input == &serde_json::json!({}) {
            Ok("plugin:dns.unbound".into())
        } else {
            bail!("unknown Unbound operation")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        let (records, rules, assignments) = self.desired_state()?;
        self.applier.apply(records, rules, assignments).await?;
        Ok(serde_json::json!({"applied": true}))
    }
}

pub fn unbound_available() -> bool {
    std::path::Path::new("/usr/sbin/unbound-checkconf").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_module_dns_core::DnsCorePlugin;
    use homekhelper_module_dns_filter::DnsFilterPlugin;
    use homekhelper_module_vpn_dns::VpnDnsPlugin;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingApplier(Mutex<(usize, usize, Vec<String>)>);
    #[async_trait]
    impl UnboundApplier for RecordingApplier {
        async fn apply(
            &self,
            records: Vec<DnsRecord>,
            rules: Vec<FilterRule>,
            assignments: Vec<VpnDnsAssignment>,
        ) -> Result<()> {
            *self.0.lock().unwrap() = (
                records.len(),
                rules.len(),
                assignments
                    .into_iter()
                    .filter(|item| item.transport == VpnDnsTransport::Any)
                    .map(|item| item.domain)
                    .collect(),
            );
            Ok(())
        }
    }
    #[tokio::test]
    async fn applies_desired_state_and_keeps_transport_scoped_intent_out_of_local_resolver() {
        let state = StateStore::open(":memory:").unwrap();
        let context = PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        };
        let core = DnsCorePlugin::default();
        core.init(context.clone()).await.unwrap();
        core.invoke("upsert", serde_json::json!({"id":"home","name":"home.example.test","record_type":"A","value":"192.168.1.10","ttl_seconds":300})).await.unwrap();
        let filter = DnsFilterPlugin::default();
        filter.init(context.clone()).await.unwrap();
        filter
            .invoke(
                "upsert_rule",
                serde_json::json!({"domain":"ads.example.test","allow":false}),
            )
            .await
            .unwrap();
        let vpn = VpnDnsPlugin::default();
        vpn.init(context).await.unwrap();
        for (id, transport) in [
            ("any", "any"),
            ("tailnet", "tailnet"),
            ("wireguard", "wireguard"),
            ("openvpn", "openvpn"),
        ] {
            vpn.invoke("upsert", serde_json::json!({"id":id,"domain":format!("{id}.example.test"),"resolvers":["100.64.0.53"],"transport":transport})).await.unwrap();
        }
        let applier = Arc::new(RecordingApplier::default());
        let plugin = UnboundPlugin::new(applier.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state,
            })
            .await
            .unwrap();
        plugin.invoke("apply", serde_json::json!({})).await.unwrap();
        assert_eq!(
            *applier.0.lock().unwrap(),
            (1, 1, vec!["any.example.test".to_owned()])
        );
    }

    #[test]
    fn local_forward_zones_only_include_provider_neutral_assignments() {
        let assignments = [
            ("any", VpnDnsTransport::Any),
            ("tailnet", VpnDnsTransport::Tailnet),
            ("wireguard", VpnDnsTransport::Wireguard),
            ("openvpn", VpnDnsTransport::Openvpn),
        ]
        .into_iter()
        .map(|(name, transport)| VpnDnsAssignment {
            id: name.into(),
            domain: format!("{name}.example.test"),
            resolvers: vec!["100.64.0.53".parse().unwrap()],
            transport,
            interface_id: None,
        })
        .collect();

        assert_eq!(
            convert_forward_zones(assignments),
            vec![UnboundForwardZone {
                domain: "any.example.test".into(),
                resolvers: vec!["100.64.0.53".parse().unwrap()],
            }]
        );
    }
}
