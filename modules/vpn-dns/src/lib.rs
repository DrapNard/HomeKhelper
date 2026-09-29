//! Private-DNS intent for VPN transports. This is deliberately not a resolver daemon: it stores
//! strictly validated, ACL-controlled desired assignments that a separately enabled Tailnet,
//! WireGuard, OpenVPN, or DNS provider can consume.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr, sync::RwLock};

const NAMESPACE: &str = "vpn.dns.assignments";
const MAX_ASSIGNMENTS: usize = 256;
const MAX_RESOLVERS: usize = 8;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnDnsTransport {
    Any,
    Tailnet,
    Wireguard,
    Openvpn,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VpnDnsAssignment {
    /// Stable portable identifier, used as the ACL resource suffix.
    pub id: String,
    /// Split-DNS suffix. Names are stored without a trailing dot.
    pub domain: String,
    /// Private resolver addresses advertised only by an explicit transport provider.
    pub resolvers: Vec<IpAddr>,
    /// The transport this intent is scoped to; `any` is useful for a provider-neutral policy.
    pub transport: VpnDnsTransport,
}

#[derive(Default)]
pub struct VpnDnsPlugin {
    state: RwLock<Option<StateStore>>,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_domain(value: &str) -> bool {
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

pub fn validate_assignment(assignment: &VpnDnsAssignment) -> Result<()> {
    if !valid_id(&assignment.id) || !valid_domain(&assignment.domain) {
        bail!("VPN DNS assignment identifier or domain is invalid")
    }
    if assignment.resolvers.is_empty() || assignment.resolvers.len() > MAX_RESOLVERS {
        bail!("VPN DNS assignments require between one and {MAX_RESOLVERS} resolvers")
    }
    let resolvers: BTreeSet<_> = assignment.resolvers.iter().copied().collect();
    if assignment.resolvers.iter().any(IpAddr::is_unspecified)
        || resolvers.len() != assignment.resolvers.len()
    {
        bail!("VPN DNS resolvers must be unique concrete addresses")
    }
    Ok(())
}

/// Load the complete validated VPN DNS intent for an explicit provider. A provider must decide
/// which transport scopes it can honour; it must never turn transport-scoped intent into global
/// resolver configuration by accident.
pub fn load_assignments(state: &StateStore) -> Result<Vec<VpnDnsAssignment>> {
    let mut assignments: Vec<VpnDnsAssignment> = state
        .list(NAMESPACE)?
        .into_iter()
        .map(|(_, raw)| serde_json::from_str(&raw).map_err(Into::into))
        .collect::<Result<_>>()?;
    for assignment in &assignments {
        validate_assignment(assignment)?;
    }
    assignments.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(assignments)
}

impl VpnDnsPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("VPN DNS state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("VPN DNS plugin is not initialized"))
    }

    fn list(&self) -> Result<Vec<VpnDnsAssignment>> {
        load_assignments(&self.store()?)
    }
}

#[async_trait]
impl Plugin for VpnDnsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.dns".into(),
            name: "VPN DNS bridge".into(),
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
            .map_err(|_| anyhow!("VPN DNS state lock poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/vpn/dns".into(),
            title: "VPN DNS".into(),
            icon: "globe".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation { id: "list".into(), title: "List VPN DNS assignments".into(), description: "List desired private split-DNS assignments. This does not run a resolver or modify system DNS.".into(), kind: OperationKind::Query, capability: "vpn.dns.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "upsert".into(), title: "Create or update VPN DNS assignment".into(), description: "Persist validated private-DNS intent. A separately enabled VPN/DNS provider must explicitly apply it.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({"id":"home","domain":"home.example.test","resolvers":["100.64.0.53"],"transport":"tailnet"}) },
            PluginOperation { id: "remove".into(), title: "Remove VPN DNS assignment".into(), description: "Remove one desired private-DNS assignment.".into(), kind: OperationKind::Command, capability: "vpn.dns.manage".into(), input_example: serde_json::json!({"id":"home"}) },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" if input == &serde_json::json!({}) => Ok("plugin:vpn.dns".into()),
            "upsert" => {
                let assignment: VpnDnsAssignment = serde_json::from_value(input.clone())?;
                validate_assignment(&assignment)?;
                Ok(format!("vpn-dns:{}", assignment.id))
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !valid_id(id) {
                    bail!("VPN DNS assignment identifier is invalid")
                }
                Ok(format!("vpn-dns:{id}"))
            }
            _ => bail!("unknown VPN DNS operation"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" if input == serde_json::json!({}) => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let assignment: VpnDnsAssignment = serde_json::from_value(input)?;
                validate_assignment(&assignment)?;
                if self.list()?.len() >= MAX_ASSIGNMENTS
                    && self.store()?.get(NAMESPACE, &assignment.id)?.is_none()
                {
                    bail!("VPN DNS assignment limit reached")
                }
                self.store()?.put(
                    NAMESPACE,
                    &assignment.id,
                    &serde_json::to_string(&assignment)?,
                )?;
                Ok(serde_json::to_value(assignment)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !valid_id(id) {
                    bail!("VPN DNS assignment identifier is invalid")
                }
                self.store()?.delete(NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            _ => bail!("unknown VPN DNS operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;

    fn assignment() -> VpnDnsAssignment {
        VpnDnsAssignment {
            id: "home".into(),
            domain: "home.example.test".into(),
            resolvers: vec!["100.64.0.53".parse().unwrap()],
            transport: VpnDnsTransport::Tailnet,
        }
    }

    #[test]
    fn rejects_unsafe_dns_assignments() {
        let mut value = assignment();
        value.domain = ".example.test".into();
        assert!(validate_assignment(&value).is_err());
        let mut value = assignment();
        value.resolvers = vec!["0.0.0.0".parse().unwrap()];
        assert!(validate_assignment(&value).is_err());
        let mut value = assignment();
        value.resolvers.push("100.64.0.53".parse().unwrap());
        assert!(validate_assignment(&value).is_err());
        let mut value = assignment();
        value.resolvers.extend([
            "100.64.0.54".parse::<IpAddr>().unwrap(),
            "100.64.0.53".parse::<IpAddr>().unwrap(),
        ]);
        assert!(validate_assignment(&value).is_err());
    }

    #[tokio::test]
    async fn persists_only_validated_intent() {
        let plugin = VpnDnsPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(assignment()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["id"],
            "home"
        );
        assert!(plugin
            .operation_resource(
                "upsert",
                &serde_json::json!({"id":"bad value","domain":"home.example.test","resolvers":["100.64.0.53"],"transport":"tailnet"}),
            )
            .is_err());
    }
}
