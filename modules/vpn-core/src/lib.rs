//! Provider-neutral VPN contract surface. This module deliberately does not create a tunnel or
//! carry credentials: individual transport providers remain independently installable.

use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;

/// Stable metadata used by UI and future transport adapters. It communicates the provider's
/// security boundary rather than granting access; every resource access still crosses central ACL.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct VpnProviderContract {
    pub id: &'static str,
    pub title: &'static str,
    pub credential_owner: &'static str,
    pub supports_network_identity: bool,
    pub supports_tunnel_configuration: bool,
}

pub const PROVIDERS: &[VpnProviderContract] = &[
    VpnProviderContract {
        id: "vpn.tailnet",
        title: "Tailscale / Headscale",
        credential_owner: "tailscale_or_headscale",
        supports_network_identity: true,
        supports_tunnel_configuration: false,
    },
    VpnProviderContract {
        id: "vpn.wireguard",
        title: "WireGuard",
        credential_owner: "wireguard_provider",
        supports_network_identity: false,
        supports_tunnel_configuration: true,
    },
    VpnProviderContract {
        id: "vpn.openvpn",
        title: "OpenVPN",
        credential_owner: "openvpn_provider",
        supports_network_identity: false,
        supports_tunnel_configuration: true,
    },
    VpnProviderContract {
        id: "vpn.dns",
        title: "VPN DNS bridge",
        credential_owner: "dns_provider",
        supports_network_identity: false,
        supports_tunnel_configuration: false,
    },
    VpnProviderContract {
        id: "vpn.reverse-proxy",
        title: "Reverse proxy publications",
        credential_owner: "reverse_proxy_provider",
        supports_network_identity: false,
        supports_tunnel_configuration: false,
    },
];

#[derive(Default)]
pub struct VpnCorePlugin;

#[async_trait]
impl Plugin for VpnCorePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "vpn.core".into(),
            name: "VPN core".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/network/vpn".into(),
            title: "VPN".into(),
            icon: "shield".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation { id:"providers".into(), title:"List VPN provider contracts".into(), description:"List installed-format provider contracts. This has no tunnel, credential, or network side effect.".into(), kind:OperationKind::Query, capability:"vpn.view".into(), input_example:serde_json::json!({}) }]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "providers" && input == &serde_json::json!({}) {
            Ok("plugin:vpn.core".into())
        } else {
            bail!("unknown VPN core operation")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation == "providers" && input == serde_json::json!({}) {
            Ok(serde_json::to_value(PROVIDERS)?)
        } else {
            bail!("unknown VPN core operation")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_contracts_have_unique_namespaced_identifiers() {
        let mut ids: Vec<_> = PROVIDERS.iter().map(|provider| provider.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), PROVIDERS.len());
        assert!(ids.iter().all(|id| id.starts_with("vpn.")));
    }
}
