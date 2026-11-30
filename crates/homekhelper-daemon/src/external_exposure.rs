use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_core::Core;
use homekhelper_module_dns_core::{DnsRecord, RecordType};
use homekhelper_module_external_exposure::{
    ExternalExposure, ExternalExposureIntegration, FirewallProvider, NatProvider, PortForward,
};
use homekhelper_module_reverse_proxy::{ExposureMode, Publication};
use homekhelper_plugin_api::{InvocationContext, Plugin};
use homekhelper_privileged::ExternalFirewallBinding;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

const SNAPSHOT_NAMESPACE: &str = "network.external-exposures.dns-snapshots";
const PROXY_PLUGIN: &str = "vpn.reverse-proxy";
#[cfg(test)]
const CADDY_PLUGIN: &str = "vpn.reverse-proxy.caddy";
#[cfg(test)]
const TRAEFIK_PLUGIN: &str = "vpn.reverse-proxy.traefik";
const DNS_PLUGIN: &str = "dns.core";
const PUBLIC_DNS_CAPABILITY: &str = "dns.public.publish";

#[derive(Clone)]
pub struct CoreExternalExposureIntegration {
    core: Arc<Core>,
    nat: Arc<dyn NatProvider>,
    firewall: Arc<dyn FirewallProvider>,
    nat_enabled: bool,
    public_dns_provider: Option<String>,
}

impl CoreExternalExposureIntegration {
    pub fn with_public_dns_provider(
        core: Arc<Core>,
        nat: Arc<dyn NatProvider>,
        firewall: Arc<dyn FirewallProvider>,
        nat_enabled: bool,
        public_dns_provider: Option<String>,
    ) -> Self {
        Self {
            core,
            nat,
            firewall,
            nat_enabled,
            public_dns_provider,
        }
    }

    fn plugin_operation(
        &self,
        plugin_id: &str,
        operation_id: &str,
    ) -> Result<(Arc<dyn Plugin>, String)> {
        let plugin = self.core.plugins.get(plugin_id).ok_or_else(|| {
            anyhow!("required external exposure provider `{plugin_id}` is not installed")
        })?;
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == operation_id)
            .ok_or_else(|| {
                anyhow!("required operation `{plugin_id}.{operation_id}` is unavailable")
            })?;
        Ok((plugin, operation.capability))
    }

    async fn authorize(
        &self,
        plugin_id: &str,
        operation_id: &str,
        input: &Value,
        context: &InvocationContext,
    ) -> Result<(Arc<dyn Plugin>, String)> {
        let (plugin, capability) = self.plugin_operation(plugin_id, operation_id)?;
        let resource = plugin.operation_resource(operation_id, input)?;
        if !context.can(&resource, &capability).await? {
            bail!("not authorized for {plugin_id}.{operation_id}")
        }
        Ok((plugin, resource))
    }

    async fn invoke(
        &self,
        plugin_id: &str,
        operation_id: &str,
        input: Value,
        context: &InvocationContext,
    ) -> Result<Value> {
        let (plugin, _) = self
            .authorize(plugin_id, operation_id, &input, context)
            .await?;
        plugin
            .invoke_with_context(operation_id, input, context.clone())
            .await
            .with_context(|| format!("invoke {plugin_id}.{operation_id}"))
    }

    async fn preflight(
        &self,
        operations: &[(&str, &str, Value)],
        context: &InvocationContext,
    ) -> Result<()> {
        for (plugin_id, operation_id, input) in operations {
            let (plugin, _) = self
                .authorize(plugin_id, operation_id, input, context)
                .await?;
            if self.public_dns_provider.as_deref() == Some(plugin_id) {
                let capability = plugin
                    .operations()
                    .into_iter()
                    .find(|operation| operation.id == *operation_id)
                    .map(|operation| operation.capability)
                    .ok_or_else(|| anyhow!("public DNS provider operation disappeared"))?;
                if capability != PUBLIC_DNS_CAPABILITY {
                    bail!("selected public DNS provider does not implement {PUBLIC_DNS_CAPABILITY}")
                }
            }
        }
        Ok(())
    }

    fn selected_public_dns_provider(&self) -> Result<&str> {
        self.public_dns_provider.as_deref().ok_or_else(|| {
            anyhow!("public DNS publication is disabled; select a provider explicitly")
        })
    }

    async fn publication(&self, id: &str, context: &InvocationContext) -> Result<Publication> {
        let value = self
            .invoke(PROXY_PLUGIN, "list", json!({}), context)
            .await?;
        let publications: Vec<Publication> =
            serde_json::from_value(value).context("decode reverse-proxy publications")?;
        publications
            .into_iter()
            .find(|publication| publication.id == id)
            .ok_or_else(|| anyhow!("reverse-proxy publication `{id}` is not installed"))
    }

    async fn dns_record(&self, id: &str, context: &InvocationContext) -> Result<Option<DnsRecord>> {
        let value = self.invoke(DNS_PLUGIN, "list", json!({}), context).await?;
        let records: Vec<DnsRecord> =
            serde_json::from_value(value).context("decode DNS records")?;
        Ok(records.into_iter().find(|record| record.id == id))
    }

    fn snapshot(&self, exposure_id: &str) -> Result<Option<DnsSnapshot>> {
        self.core
            .state
            .get(SNAPSHOT_NAMESPACE, exposure_id)?
            .map(|raw| serde_json::from_str(&raw).context("decode external DNS ownership snapshot"))
            .transpose()
    }

    fn put_snapshot(&self, exposure_id: &str, snapshot: &DnsSnapshot) -> Result<()> {
        self.core.state.put(
            SNAPSHOT_NAMESPACE,
            exposure_id,
            &serde_json::to_string(snapshot)?,
        )
    }

    fn delete_snapshot(&self, exposure_id: &str) -> Result<()> {
        self.core.state.delete(SNAPSHOT_NAMESPACE, exposure_id)
    }

    fn restore_snapshot(&self, exposure_id: &str, previous: Option<&DnsSnapshot>) -> Result<()> {
        match previous {
            Some(snapshot) => self.put_snapshot(exposure_id, snapshot),
            None => self.delete_snapshot(exposure_id),
        }
    }

    fn owned_dns_id(exposure: &ExternalExposure) -> String {
        exposure.id.clone()
    }

    fn desired_dns(exposure: &ExternalExposure) -> DnsRecord {
        DnsRecord {
            id: Self::owned_dns_id(exposure),
            name: exposure.hostname.clone(),
            record_type: if exposure.public_address.is_ipv4() {
                RecordType::A
            } else {
                RecordType::Aaaa
            },
            value: exposure.public_address.to_string(),
            ttl_seconds: 300,
        }
    }

    fn validate_publication(exposure: &ExternalExposure, publication: &Publication) -> Result<()> {
        let bind_address = publication.bind_address.parse::<std::net::IpAddr>()?;
        let exact_external_bind = bind_address == exposure.proxy_address
            && (publication.mode != ExposureMode::VpnOnly || !exposure.public_address.is_ipv6());
        let exact_vpn_fallback = exposure.public_address.is_ipv6()
            && publication.mode == ExposureMode::VpnOnly
            && exposure.vpn_bind_address == Some(bind_address);
        if publication.id != exposure.publication_id
            || publication.hostname != exposure.hostname
            || !(exact_external_bind || exact_vpn_fallback)
            || publication.upstream_port == 0
        {
            bail!("external exposure no longer matches its reverse-proxy publication")
        }
        Ok(())
    }

    fn external_publication(exposure: &ExternalExposure, publication: &Publication) -> Publication {
        Publication {
            mode: ExposureMode::ExternalTls,
            bind_address: exposure.proxy_address.to_string(),
            ..publication.clone()
        }
    }

    fn vpn_only_publication(
        exposure: &ExternalExposure,
        publication: &Publication,
    ) -> Result<Publication> {
        let bind_address = if exposure.public_address.is_ipv6() {
            exposure
                .vpn_bind_address
                .context("disabling direct IPv6 exposure requires an explicit VPN bind address")?
        } else {
            exposure.proxy_address
        };
        Ok(Publication {
            mode: ExposureMode::VpnOnly,
            bind_address: bind_address.to_string(),
            ..publication.clone()
        })
    }

    fn proxy_provider(publication: &Publication) -> Result<&str> {
        let provider = publication.provider_id.as_deref().ok_or_else(|| {
            anyhow!("external exposure publication has no configured reverse-proxy provider")
        })?;
        if !provider.starts_with("vpn.reverse-proxy.")
            || provider.len() > 96
            || !provider
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("external exposure references an invalid reverse-proxy provider")
        }
        Ok(provider)
    }

    fn validate_proxy_provider_contract(&self, provider_id: &str) -> Result<()> {
        for operation_id in ["preflight_apply", "apply"] {
            let (_, capability) = self.plugin_operation(provider_id, operation_id)?;
            if capability != "proxy.apply" {
                bail!(
                    "reverse-proxy provider `{provider_id}` must authorize `{operation_id}` with proxy.apply"
                )
            }
        }
        Ok(())
    }

    fn rollback_error(primary: anyhow::Error, failures: Vec<String>) -> anyhow::Error {
        if failures.is_empty() {
            primary
        } else {
            primary.context(format!(
                "compensating rollback also failed: {}",
                failures.join("; ")
            ))
        }
    }

    async fn restore(&self, state: RestoreState<'_>, context: &InvocationContext) -> Vec<String> {
        let mut failures = Vec::new();
        if state.firewall_attempted
            && let Err(error) = self.firewall.apply(state.firewall_previous.to_vec()).await
        {
            failures.push(format!("restore prior host firewall bindings: {error:#}"));
        }
        if state.restore_dns_before_proxy && state.dns_touched {
            self.restore_dns(state, context, &mut failures).await;
        }
        if state.nat_enabled
            && state.nat_attempted
            && let Err(error) = self.nat.compensate(state.nat_previous.to_vec()).await
        {
            failures.push(format!("restore prior router NAT mappings: {error:#}"));
        }
        if state.proxy_touched {
            let restored = match serde_json::to_value(state.publication) {
                Ok(input) => self
                    .invoke(PROXY_PLUGIN, "upsert", input, context)
                    .await
                    .map(|_| ()),
                Err(error) => Err(error.into()),
            };
            if let Err(error) = restored {
                failures.push(format!("restore reverse-proxy state: {error:#}"));
            } else if let Err(error) = self
                .invoke(state.proxy_provider, "apply", json!({}), context)
                .await
            {
                failures.push(format!("reapply restored reverse-proxy state: {error:#}"));
            }
        }
        if !state.restore_dns_before_proxy && state.dns_touched {
            self.restore_dns(state, context, &mut failures).await;
        }
        failures
    }

    async fn restore_dns(
        &self,
        state: RestoreState<'_>,
        context: &InvocationContext,
        failures: &mut Vec<String>,
    ) {
        let restore = match state.dns {
            Some(record) => match serde_json::to_value(record) {
                Ok(input) => self
                    .invoke(DNS_PLUGIN, "upsert", input, context)
                    .await
                    .map(|_| ()),
                Err(error) => Err(error.into()),
            },
            None => self
                .invoke(DNS_PLUGIN, "remove", json!({"id":state.dns_id}), context)
                .await
                .map(|_| ()),
        };
        if let Err(error) = restore {
            failures.push(format!("restore DNS desired state: {error:#}"));
        } else if let Err(error) = self
            .invoke(state.dns_provider, "apply", json!({}), context)
            .await
        {
            failures.push(format!("reapply restored DNS state: {error:#}"));
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DnsSnapshot {
    managed: Option<DnsRecord>,
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    pending: Option<PendingExposureReconcile>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum PendingExposureReconcile {
    Apply { desired_dns: DnsRecord },
    Disable { expected_dns: Option<DnsRecord> },
}

impl DnsSnapshot {
    /// An interrupted apply accepts either the last stable DNS value (`managed`) or exactly its
    /// journaled `desired_dns`. An interrupted disable accepts either the last stable value, the
    /// value present when disable began, or absence. Any third value is treated as an out-of-band
    /// edit and remains fail-closed.
    fn accepts_current_dns(&self, current: Option<&DnsRecord>) -> bool {
        if self.managed.as_ref() == current {
            return true;
        }
        match self.pending.as_ref() {
            Some(PendingExposureReconcile::Apply { desired_dns }) => current == Some(desired_dns),
            Some(PendingExposureReconcile::Disable { expected_dns }) => {
                current.is_none() || current == expected_dns.as_ref()
            }
            None => false,
        }
    }
}

#[derive(Clone, Copy)]
struct RestoreState<'a> {
    publication: &'a Publication,
    proxy_provider: &'a str,
    dns_id: &'a str,
    dns: Option<&'a DnsRecord>,
    dns_provider: &'a str,
    nat_previous: &'a [PortForward],
    firewall_previous: &'a [ExternalFirewallBinding],
    proxy_touched: bool,
    nat_enabled: bool,
    nat_attempted: bool,
    firewall_attempted: bool,
    dns_touched: bool,
    // Disable removes proxy, NAT, then DNS, so compensation restores them in reverse order.
    restore_dns_before_proxy: bool,
}

#[async_trait]
impl ExternalExposureIntegration for CoreExternalExposureIntegration {
    fn public_dns_provider_id(&self) -> Option<String> {
        self.public_dns_provider.clone()
    }

    async fn preflight(
        &self,
        exposure: &ExternalExposure,
        publication: &Publication,
        desired_forwards: Vec<PortForward>,
        desired_firewall: Vec<ExternalFirewallBinding>,
        context: InvocationContext,
    ) -> Result<()> {
        let public_dns_provider = self.selected_public_dns_provider()?;
        Self::validate_publication(exposure, publication)?;
        let proxy_provider = Self::proxy_provider(publication)?;
        let dns_id = Self::owned_dns_id(exposure);
        let current_dns = self.dns_record(&dns_id, &context).await?;
        let snapshot = self.snapshot(&exposure.id)?;
        if snapshot.is_none() && current_dns.is_some() {
            bail!("DNS record identifier is already in use outside this external exposure")
        }
        if snapshot
            .as_ref()
            .is_some_and(|snapshot| !snapshot.accepts_current_dns(current_dns.as_ref()))
        {
            bail!("managed DNS record changed outside this external exposure")
        }
        if snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.provider_id.as_deref())
            .is_some_and(|provider| provider != public_dns_provider)
        {
            bail!("external exposure is owned by a different public DNS provider")
        }
        let operations = [
            (
                DNS_PLUGIN,
                "upsert",
                serde_json::to_value(Self::desired_dns(exposure))?,
            ),
            (public_dns_provider, "apply", json!({})),
            (
                PROXY_PLUGIN,
                "upsert",
                serde_json::to_value(Self::external_publication(exposure, publication))?,
            ),
            (proxy_provider, "apply", json!({})),
        ];
        self.preflight_proxy_provider(proxy_provider, context.clone())
            .await?;
        self.preflight(&operations, &context).await?;
        if self.nat_enabled {
            self.nat.prepare(&desired_forwards)?;
        }
        self.firewall.preflight(&desired_firewall).await?;
        Ok(())
    }

    async fn preflight_disable(
        &self,
        exposure: &ExternalExposure,
        desired_forwards: Vec<PortForward>,
        desired_firewall: Vec<ExternalFirewallBinding>,
        context: InvocationContext,
    ) -> Result<()> {
        let publication = self.publication(&exposure.publication_id, &context).await?;
        Self::validate_publication(exposure, &publication)?;
        let proxy_provider = Self::proxy_provider(&publication)?;
        let public_dns_provider = self.selected_public_dns_provider()?;
        let dns_id = Self::owned_dns_id(exposure);
        let current_dns = self.dns_record(&dns_id, &context).await?;
        let snapshot = self.snapshot(&exposure.id)?;
        if snapshot.is_none() && current_dns.is_some() {
            bail!("DNS record identifier is not owned by this external exposure")
        }
        if snapshot
            .as_ref()
            .is_some_and(|snapshot| !snapshot.accepts_current_dns(current_dns.as_ref()))
        {
            bail!("managed DNS record changed outside this external exposure")
        }
        if snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.provider_id.as_deref())
            .is_some_and(|provider| provider != public_dns_provider)
        {
            bail!("external exposure is owned by a different public DNS provider")
        }
        let disabled_publication = Self::vpn_only_publication(exposure, &publication)?;
        let mut operations = vec![
            (
                PROXY_PLUGIN,
                "upsert",
                serde_json::to_value(&disabled_publication)?,
            ),
            (proxy_provider, "apply", json!({})),
        ];
        if current_dns.is_some() {
            operations.push((DNS_PLUGIN, "remove", json!({"id":dns_id})));
        }
        operations.push((public_dns_provider, "apply", json!({})));
        self.preflight_proxy_provider(proxy_provider, context.clone())
            .await?;
        self.preflight(&operations, &context).await?;
        if self.nat_enabled {
            self.nat.prepare(&desired_forwards)?;
        }
        self.firewall.preflight(&desired_firewall).await?;
        Ok(())
    }

    async fn apply_proxy_provider(
        &self,
        provider_id: &str,
        context: InvocationContext,
    ) -> Result<()> {
        self.validate_proxy_provider_contract(provider_id)?;
        self.invoke(provider_id, "apply", json!({}), &context)
            .await?;
        Ok(())
    }

    async fn preflight_proxy_provider(
        &self,
        provider_id: &str,
        context: InvocationContext,
    ) -> Result<()> {
        self.validate_proxy_provider_contract(provider_id)?;
        self.invoke(provider_id, "preflight_apply", json!({}), &context)
            .await?;
        Ok(())
    }

    async fn apply(
        &self,
        exposure: &ExternalExposure,
        previous_forwards: Vec<PortForward>,
        desired_forwards: Vec<PortForward>,
        previous_firewall: Vec<ExternalFirewallBinding>,
        desired_firewall: Vec<ExternalFirewallBinding>,
        context: InvocationContext,
    ) -> Result<()> {
        let publication = self.publication(&exposure.publication_id, &context).await?;
        Self::validate_publication(exposure, &publication)?;
        let proxy_provider = Self::proxy_provider(&publication)?;
        let public_dns_provider = self.selected_public_dns_provider()?;
        let dns_id = Self::owned_dns_id(exposure);
        let current_dns = self.dns_record(&dns_id, &context).await?;
        let existing_snapshot = self.snapshot(&exposure.id)?;
        if existing_snapshot.is_none() && current_dns.is_some() {
            bail!("DNS record identifier is already in use outside this external exposure")
        }
        if existing_snapshot
            .as_ref()
            .is_some_and(|snapshot| !snapshot.accepts_current_dns(current_dns.as_ref()))
        {
            bail!("managed DNS record changed outside this external exposure")
        }
        if existing_snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.provider_id.as_deref())
            .is_some_and(|provider| provider != public_dns_provider)
        {
            bail!("external exposure is owned by a different public DNS provider")
        }
        let mut snapshot = existing_snapshot.clone().unwrap_or(DnsSnapshot {
            managed: None,
            provider_id: Some(public_dns_provider.to_owned()),
            pending: None,
        });
        snapshot.provider_id = Some(public_dns_provider.to_owned());
        let desired_publication = Self::external_publication(exposure, &publication);
        let desired_dns = Self::desired_dns(exposure);
        let operations = [
            (DNS_PLUGIN, "upsert", serde_json::to_value(&desired_dns)?),
            (public_dns_provider, "apply", json!({})),
            (
                PROXY_PLUGIN,
                "upsert",
                serde_json::to_value(&desired_publication)?,
            ),
            (proxy_provider, "apply", json!({})),
        ];
        self.preflight_proxy_provider(proxy_provider, context.clone())
            .await?;
        self.preflight(&operations, &context).await?;
        if self.nat_enabled {
            self.nat.prepare(&desired_forwards)?;
        }
        self.firewall.preflight(&desired_firewall).await?;
        snapshot.pending = Some(PendingExposureReconcile::Apply {
            desired_dns: desired_dns.clone(),
        });
        self.put_snapshot(&exposure.id, &snapshot)?;
        let mut proxy_touched = false;
        let mut nat_attempted = false;
        let mut firewall_attempted = false;
        let mut dns_touched = false;
        let result = async {
            // Publish DNS first, then make the external proxy route reachable. If the proxy
            // provider fails, restore only this exposure's previous DNS record and sync it.
            dns_touched = true;
            self.invoke(
                DNS_PLUGIN,
                "upsert",
                serde_json::to_value(&desired_dns)?,
                &context,
            )
            .await?;
            self.invoke(public_dns_provider, "apply", json!({}), &context)
                .await?;
            proxy_touched = true;
            self.invoke(
                PROXY_PLUGIN,
                "upsert",
                serde_json::to_value(&desired_publication)?,
                &context,
            )
            .await?;
            self.invoke(proxy_provider, "apply", json!({}), &context)
                .await?;
            if self.nat_enabled {
                nat_attempted = true;
                self.nat.apply(desired_forwards.clone()).await?;
            }
            firewall_attempted = true;
            self.firewall.apply(desired_firewall.clone()).await?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            let mut failures = self
                .restore(
                    RestoreState {
                        publication: &publication,
                        proxy_provider,
                        dns_id: &dns_id,
                        dns: current_dns.as_ref(),
                        dns_provider: public_dns_provider,
                        nat_previous: &previous_forwards,
                        firewall_previous: &previous_firewall,
                        proxy_touched,
                        nat_enabled: self.nat_enabled,
                        nat_attempted,
                        firewall_attempted,
                        dns_touched,
                        restore_dns_before_proxy: false,
                    },
                    &context,
                )
                .await;
            if failures.is_empty()
                && let Err(snapshot_error) =
                    self.restore_snapshot(&exposure.id, existing_snapshot.as_ref())
            {
                failures.push(format!(
                    "restore external exposure operation journal: {snapshot_error:#}"
                ));
            }
            return Err(Self::rollback_error(error, failures));
        }
        snapshot.managed = Some(desired_dns);
        snapshot.pending = None;
        if let Err(error) = self.put_snapshot(&exposure.id, &snapshot) {
            let mut failures = self
                .restore(
                    RestoreState {
                        publication: &publication,
                        proxy_provider,
                        dns_id: &dns_id,
                        dns: current_dns.as_ref(),
                        dns_provider: public_dns_provider,
                        nat_previous: &previous_forwards,
                        firewall_previous: &previous_firewall,
                        proxy_touched,
                        nat_enabled: self.nat_enabled,
                        nat_attempted,
                        firewall_attempted,
                        dns_touched: true,
                        restore_dns_before_proxy: false,
                    },
                    &context,
                )
                .await;
            if failures.is_empty()
                && let Err(snapshot_error) =
                    self.restore_snapshot(&exposure.id, existing_snapshot.as_ref())
            {
                failures.push(format!(
                    "restore external exposure operation journal: {snapshot_error:#}"
                ));
            }
            return Err(Self::rollback_error(error, failures));
        }
        Ok(())
    }

    async fn disable(
        &self,
        exposure: &ExternalExposure,
        previous_forwards: Vec<PortForward>,
        desired_forwards: Vec<PortForward>,
        previous_firewall: Vec<ExternalFirewallBinding>,
        desired_firewall: Vec<ExternalFirewallBinding>,
        context: InvocationContext,
    ) -> Result<()> {
        let publication = self.publication(&exposure.publication_id, &context).await?;
        Self::validate_publication(exposure, &publication)?;
        let proxy_provider = Self::proxy_provider(&publication)?;
        let public_dns_provider = self.selected_public_dns_provider()?;
        let dns_id = Self::owned_dns_id(exposure);
        let current_dns = self.dns_record(&dns_id, &context).await?;
        let snapshot = self.snapshot(&exposure.id)?;
        if snapshot.is_none() && current_dns.is_some() {
            bail!("DNS record identifier is not owned by this external exposure")
        }
        if snapshot
            .as_ref()
            .is_some_and(|snapshot| !snapshot.accepts_current_dns(current_dns.as_ref()))
        {
            bail!("managed DNS record changed outside this external exposure")
        }
        if snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.provider_id.as_deref())
            .is_some_and(|provider| provider != public_dns_provider)
        {
            bail!("external exposure is owned by a different public DNS provider")
        }
        let disabled_publication = Self::vpn_only_publication(exposure, &publication)?;
        let mut operations = vec![
            (
                PROXY_PLUGIN,
                "upsert",
                serde_json::to_value(&disabled_publication)?,
            ),
            (proxy_provider, "apply", json!({})),
        ];
        if current_dns.is_some() {
            operations.push((DNS_PLUGIN, "remove", json!({"id":dns_id})));
        }
        operations.push((public_dns_provider, "apply", json!({})));
        self.preflight_proxy_provider(proxy_provider, context.clone())
            .await?;
        self.preflight(&operations, &context).await?;
        if self.nat_enabled {
            self.nat.prepare(&desired_forwards)?;
        }
        self.firewall.preflight(&desired_firewall).await?;
        let mut pending_snapshot = snapshot.clone().unwrap_or(DnsSnapshot {
            managed: current_dns.clone(),
            provider_id: Some(public_dns_provider.to_owned()),
            pending: None,
        });
        pending_snapshot.pending = Some(PendingExposureReconcile::Disable {
            expected_dns: current_dns.clone(),
        });
        self.put_snapshot(&exposure.id, &pending_snapshot)?;
        let mut proxy_touched = false;
        let mut nat_attempted = false;
        let mut firewall_attempted = false;
        let mut dns_touched = false;
        let result = async {
            // A provider may complete the mutation and then lose its response. Mark the
            // operation touched before calling it so compensation covers that ambiguous case.
            proxy_touched = true;
            self.invoke(
                PROXY_PLUGIN,
                "upsert",
                serde_json::to_value(&disabled_publication)?,
                &context,
            )
            .await?;
            self.invoke(proxy_provider, "apply", json!({}), &context)
                .await?;
            if self.nat_enabled {
                nat_attempted = true;
                self.nat.disable(desired_forwards.clone()).await?;
            }
            if current_dns.is_some() {
                // `remove` may commit its state and lose the acknowledgement. Restore the
                // previous record even when the invocation returns an error.
                dns_touched = true;
                self.invoke(DNS_PLUGIN, "remove", json!({"id":dns_id}), &context)
                    .await?;
            }
            self.invoke(public_dns_provider, "apply", json!({}), &context)
                .await?;
            firewall_attempted = true;
            self.firewall.apply(desired_firewall.clone()).await?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            let mut failures = self
                .restore(
                    RestoreState {
                        publication: &publication,
                        proxy_provider,
                        dns_id: &dns_id,
                        dns: current_dns.as_ref(),
                        dns_provider: public_dns_provider,
                        nat_previous: &previous_forwards,
                        firewall_previous: &previous_firewall,
                        proxy_touched,
                        nat_enabled: self.nat_enabled,
                        nat_attempted,
                        firewall_attempted,
                        dns_touched,
                        restore_dns_before_proxy: true,
                    },
                    &context,
                )
                .await;
            if failures.is_empty()
                && let Err(snapshot_error) = self.restore_snapshot(&exposure.id, snapshot.as_ref())
            {
                failures.push(format!(
                    "restore external exposure operation journal: {snapshot_error:#}"
                ));
            }
            return Err(Self::rollback_error(error, failures));
        }
        if let Err(error) = self.delete_snapshot(&exposure.id) {
            let failures = self
                .restore(
                    RestoreState {
                        publication: &publication,
                        proxy_provider,
                        dns_id: &dns_id,
                        dns: current_dns.as_ref(),
                        dns_provider: public_dns_provider,
                        nat_previous: &previous_forwards,
                        firewall_previous: &previous_firewall,
                        proxy_touched,
                        nat_enabled: self.nat_enabled,
                        nat_attempted,
                        firewall_attempted,
                        dns_touched,
                        restore_dns_before_proxy: true,
                    },
                    &context,
                )
                .await;
            let mut failures = failures;
            if let Err(snapshot_error) = self.restore_snapshot(&exposure.id, snapshot.as_ref()) {
                failures.push(format!(
                    "restore external exposure ownership snapshot: {snapshot_error:#}"
                ));
            }
            return Err(Self::rollback_error(error, failures));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use homekhelper_auth::Subject;
    use homekhelper_core::Core;
    use homekhelper_plugin_api::{
        InvocationAuthorizer, OperationKind, PluginMetadata, PluginOperation, PluginTier,
    };
    use homekhelper_state::StateStore;
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    };

    const FIXTURE_PUBLIC_DNS_PLUGIN: &str = "dns.test-public";
    const CUSTOM_PROXY_PLUGIN: &str = "vpn.reverse-proxy.test-adapter";
    const BAD_CAPABILITY_PROXY_PLUGIN: &str = "vpn.reverse-proxy.bad-adapter";

    #[test]
    fn pending_exposure_journal_rejects_unexpected_dns_values() {
        let managed = DnsRecord {
            id: "photos".into(),
            name: "photos.example.test".into(),
            record_type: RecordType::A,
            value: "8.8.8.8".into(),
            ttl_seconds: 300,
        };
        let desired = DnsRecord {
            value: "8.8.4.4".into(),
            ..managed.clone()
        };
        let foreign = DnsRecord {
            value: "9.9.9.9".into(),
            ..managed.clone()
        };
        let applying = DnsSnapshot {
            managed: Some(managed.clone()),
            provider_id: Some(FIXTURE_PUBLIC_DNS_PLUGIN.into()),
            pending: Some(PendingExposureReconcile::Apply {
                desired_dns: desired.clone(),
            }),
        };
        assert!(applying.accepts_current_dns(Some(&managed)));
        assert!(applying.accepts_current_dns(Some(&desired)));
        assert!(!applying.accepts_current_dns(Some(&foreign)));
        assert!(!applying.accepts_current_dns(None));

        let disabling = DnsSnapshot {
            managed: Some(managed.clone()),
            provider_id: Some(FIXTURE_PUBLIC_DNS_PLUGIN.into()),
            pending: Some(PendingExposureReconcile::Disable {
                expected_dns: Some(managed.clone()),
            }),
        };
        assert!(disabling.accepts_current_dns(Some(&managed)));
        assert!(disabling.accepts_current_dns(None));
        assert!(!disabling.accepts_current_dns(Some(&desired)));
        assert!(!disabling.accepts_current_dns(Some(&foreign)));
    }

    #[derive(Default)]
    struct Fixture {
        publication: Mutex<Option<Publication>>,
        dns: Mutex<Vec<DnsRecord>>,
        fail_dns_upsert_once: AtomicBool,
        fail_dns_once: AtomicBool,
        proxy_preflights: Mutex<usize>,
        proxy_applies: Mutex<usize>,
        events: Mutex<Vec<&'static str>>,
        fail_proxy_once: AtomicBool,
        fail_proxy_rollback_once: AtomicBool,
        lose_proxy_upsert_response_once: AtomicBool,
        lose_dns_remove_response_once: AtomicBool,
        dns_applies: Mutex<usize>,
        nat_mappings: Mutex<Vec<PortForward>>,
        nat_calls: Mutex<Vec<&'static str>>,
        fail_nat_once: AtomicBool,
        lose_nat_response_once: AtomicBool,
        firewall_bindings: Mutex<Vec<ExternalFirewallBinding>>,
        fail_firewall_once: AtomicBool,
        lose_firewall_response_once: AtomicBool,
    }

    struct FixtureNat(Arc<Fixture>);

    struct FixtureFirewall(Arc<Fixture>);

    #[async_trait]
    impl FirewallProvider for FixtureFirewall {
        async fn apply(&self, bindings: Vec<ExternalFirewallBinding>) -> Result<()> {
            self.0.events.lock().unwrap().push("firewall-apply");
            if self
                .0
                .lose_firewall_response_once
                .swap(false, Ordering::SeqCst)
            {
                *self.0.firewall_bindings.lock().unwrap() = bindings;
                bail!("fixture firewall applied bindings but its acknowledgement was lost")
            }
            if self.0.fail_firewall_once.swap(false, Ordering::SeqCst) {
                *self.0.firewall_bindings.lock().unwrap() = bindings.into_iter().take(1).collect();
                bail!("fixture firewall apply failed after partial update")
            }
            *self.0.firewall_bindings.lock().unwrap() = bindings;
            Ok(())
        }

        fn id(&self) -> &'static str {
            "test.firewall"
        }
    }

    #[async_trait]
    impl NatProvider for FixtureNat {
        fn prepare(&self, forwards: &[PortForward]) -> Result<()> {
            if forwards.iter().any(|forward| {
                forward.protocol != homekhelper_module_external_exposure::TransportProtocol::Tcp
                    || forward.external_port != 443
                    || forward.internal_port != 443
            }) {
                bail!("invalid fixture PCP mapping")
            }
            self.0.nat_calls.lock().unwrap().push("prepare");
            Ok(())
        }

        async fn apply(&self, forwards: Vec<PortForward>) -> Result<()> {
            self.0.nat_calls.lock().unwrap().push("apply");
            self.0.events.lock().unwrap().push("nat-apply");
            if self.0.lose_nat_response_once.swap(false, Ordering::SeqCst) {
                *self.0.nat_mappings.lock().unwrap() = forwards;
                bail!("fixture PCP applied mappings but its acknowledgement was lost")
            }
            if self.0.fail_nat_once.swap(false, Ordering::SeqCst) {
                *self.0.nat_mappings.lock().unwrap() = forwards.into_iter().take(1).collect();
                bail!("fixture PCP apply failed after one mapping")
            }
            *self.0.nat_mappings.lock().unwrap() = forwards;
            Ok(())
        }

        async fn disable(&self, desired_forwards: Vec<PortForward>) -> Result<()> {
            self.0.nat_calls.lock().unwrap().push("disable");
            self.0.events.lock().unwrap().push("nat-disable");
            self.apply(desired_forwards).await
        }

        async fn compensate(&self, previous_forwards: Vec<PortForward>) -> Result<()> {
            self.0.nat_calls.lock().unwrap().push("compensate");
            self.apply(previous_forwards).await
        }

        fn id(&self) -> &'static str {
            "router.pcp"
        }
    }

    struct FixturePlugin {
        id: &'static str,
        fixture: Arc<Fixture>,
    }

    #[async_trait]
    impl Plugin for FixturePlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: self.id.into(),
                name: "External exposure loopback fixture".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec!["linux".into(), "macos".into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            let entries: &[(&str, &str)] = match self.id {
                PROXY_PLUGIN => &[("list", "proxy.view"), ("upsert", "proxy.manage")],
                CADDY_PLUGIN | TRAEFIK_PLUGIN | CUSTOM_PROXY_PLUGIN => {
                    &[("preflight_apply", "proxy.apply"), ("apply", "proxy.apply")]
                }
                BAD_CAPABILITY_PROXY_PLUGIN => &[
                    ("preflight_apply", "system.power"),
                    ("apply", "system.power"),
                ],
                DNS_PLUGIN => &[
                    ("list", "dns.view"),
                    ("upsert", "dns.manage"),
                    ("remove", "dns.manage"),
                ],
                FIXTURE_PUBLIC_DNS_PLUGIN => &[("apply", PUBLIC_DNS_CAPABILITY)],
                _ => &[],
            };
            entries
                .iter()
                .map(|(id, capability)| PluginOperation {
                    id: (*id).into(),
                    title: (*id).into(),
                    description: "fixture operation".into(),
                    kind: if *id == "list" {
                        OperationKind::Query
                    } else {
                        OperationKind::Command
                    },
                    capability: (*capability).into(),
                    input_example: json!({}),
                })
                .collect()
        }

        fn operation_resource(&self, operation: &str, input: &Value) -> Result<String> {
            if !self
                .operations()
                .iter()
                .any(|candidate| candidate.id == operation)
            {
                bail!("unknown fixture operation")
            }
            let key = input.get("id").and_then(Value::as_str);
            Ok(key.map_or_else(
                || format!("plugin:{}", self.id),
                |key| format!("fixture:{key}"),
            ))
        }

        async fn invoke(&self, operation: &str, input: Value) -> Result<Value> {
            match (self.id, operation) {
                (PROXY_PLUGIN, "list") => Ok(json!([self
                    .fixture
                    .publication
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap()])),
                (PROXY_PLUGIN, "upsert") => {
                    self.fixture.events.lock().unwrap().push("proxy-upsert");
                    *self.fixture.publication.lock().unwrap() =
                        Some(serde_json::from_value(input)?);
                    if self
                        .fixture
                        .lose_proxy_upsert_response_once
                        .swap(false, Ordering::SeqCst)
                    {
                        bail!("loopback proxy applied publication but its acknowledgement was lost")
                    }
                    Ok(json!({"applied":true}))
                }
                (CADDY_PLUGIN | TRAEFIK_PLUGIN | CUSTOM_PROXY_PLUGIN, "preflight_apply") => {
                    *self.fixture.proxy_preflights.lock().unwrap() += 1;
                    Ok(json!({"ready":true}))
                }
                (CADDY_PLUGIN | TRAEFIK_PLUGIN | CUSTOM_PROXY_PLUGIN, "apply") => {
                    self.fixture.events.lock().unwrap().push("proxy-apply");
                    *self.fixture.proxy_applies.lock().unwrap() += 1;
                    if self.fixture.fail_proxy_once.swap(false, Ordering::SeqCst)
                        || self
                            .fixture
                            .fail_proxy_rollback_once
                            .swap(false, Ordering::SeqCst)
                    {
                        bail!("loopback proxy fixture failure")
                    }
                    Ok(json!({"applied":true}))
                }
                (DNS_PLUGIN, "list") => Ok(serde_json::to_value(
                    self.fixture.dns.lock().unwrap().clone(),
                )?),
                (DNS_PLUGIN, "upsert") => {
                    self.fixture.events.lock().unwrap().push("dns-upsert");
                    if self
                        .fixture
                        .fail_dns_upsert_once
                        .swap(false, Ordering::SeqCst)
                    {
                        bail!("loopback DNS desired-state write failed before mutation")
                    }
                    let record: DnsRecord = serde_json::from_value(input)?;
                    let mut records = self.fixture.dns.lock().unwrap();
                    records.retain(|item| item.id != record.id);
                    records.push(record);
                    Ok(json!({"applied":true}))
                }
                (DNS_PLUGIN, "remove") => {
                    self.fixture.events.lock().unwrap().push("dns-remove");
                    let id = input.get("id").and_then(Value::as_str).unwrap_or_default();
                    self.fixture
                        .dns
                        .lock()
                        .unwrap()
                        .retain(|item| item.id != id);
                    if self
                        .fixture
                        .lose_dns_remove_response_once
                        .swap(false, Ordering::SeqCst)
                    {
                        bail!("loopback DNS removed the record but its acknowledgement was lost")
                    }
                    Ok(json!({"removed":id}))
                }
                (FIXTURE_PUBLIC_DNS_PLUGIN, "apply") => {
                    self.fixture.events.lock().unwrap().push("dns-apply");
                    *self.fixture.dns_applies.lock().unwrap() += 1;
                    if self.fixture.fail_dns_once.swap(false, Ordering::SeqCst) {
                        bail!("loopback DNS fixture failure")
                    }
                    Ok(json!({"applied":true}))
                }
                _ => bail!("unknown fixture operation"),
            }
        }
    }

    struct AllowFixture;

    #[async_trait]
    impl InvocationAuthorizer for AllowFixture {
        async fn can(&self, _: &str, _: &str) -> Result<bool> {
            Ok(true)
        }
    }

    struct DenyCapability(&'static str);

    #[async_trait]
    impl InvocationAuthorizer for DenyCapability {
        async fn can(&self, _: &str, action: &str) -> Result<bool> {
            Ok(action != self.0)
        }
    }

    fn fixture_publication() -> Publication {
        Publication {
            id: "photos-public".into(),
            app_id: "photos".into(),
            provider_id: Some(CADDY_PLUGIN.into()),
            hostname: "photos.example.test".into(),
            bind_address: "192.168.1.10".into(),
            upstream_port: 8080,
            mode: ExposureMode::VpnOnly,
        }
    }

    fn fixture_exposure(address: &str) -> ExternalExposure {
        ExternalExposure {
            id: "photos".into(),
            publication_id: "photos-public".into(),
            hostname: "photos.example.test".into(),
            public_address: address.parse().unwrap(),
            proxy_address: "192.168.1.10".parse().unwrap(),
            vpn_bind_address: None,
            external_port: 443,
            proxy_port: 443,
            protocol: homekhelper_module_external_exposure::TransportProtocol::Tcp,
        }
    }

    fn fixture_ipv6_exposure() -> (ExternalExposure, Publication, ExternalFirewallBinding) {
        let address: std::net::IpAddr = "2606:4700::20".parse().unwrap();
        let exposure = ExternalExposure {
            id: "photos".into(),
            publication_id: "photos-public".into(),
            hostname: "photos.example.test".into(),
            public_address: address,
            proxy_address: address,
            vpn_bind_address: Some("fd00::10".parse().unwrap()),
            external_port: 443,
            proxy_port: 443,
            protocol: homekhelper_module_external_exposure::TransportProtocol::Tcp,
        };
        let publication = Publication {
            bind_address: "fd00::10".into(),
            ..fixture_publication()
        };
        let firewall = ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address,
            port: 443,
        };
        (exposure, publication, firewall)
    }

    fn fixture_forward() -> PortForward {
        PortForward {
            exposure_id: "photos".into(),
            protocol: homekhelper_module_external_exposure::TransportProtocol::Tcp,
            public_address: "8.8.8.8".parse().unwrap(),
            external_port: 443,
            internal_address: "192.168.1.10".parse().unwrap(),
            internal_port: 443,
        }
    }

    fn fixture_firewall_binding() -> ExternalFirewallBinding {
        ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        }
    }

    fn unrelated_firewall_binding() -> ExternalFirewallBinding {
        ExternalFirewallBinding {
            exposure_id: "other-app".into(),
            address: "192.168.1.20".parse().unwrap(),
            port: 443,
        }
    }

    #[test]
    fn direct_ipv6_exposure_uses_an_aaaa_record() {
        let mut exposure = fixture_exposure("2606:4700::20");
        exposure.proxy_address = exposure.public_address;
        let record = CoreExternalExposureIntegration::desired_dns(&exposure);
        assert_eq!(record.record_type, RecordType::Aaaa);
        assert_eq!(record.value, "2606:4700::20");
    }

    #[tokio::test]
    async fn exposure_preflight_and_apply_accept_installed_proxy_adapters() {
        let (integration, fixture, context) = setup(true, false).await;
        let publication = Publication {
            provider_id: Some(CUSTOM_PROXY_PLUGIN.into()),
            ..fixture_publication()
        };
        *fixture.publication.lock().unwrap() = Some(publication.clone());
        let exposure = fixture_exposure("8.8.8.8");

        ExternalExposureIntegration::preflight(
            &integration,
            &exposure,
            &publication,
            Vec::new(),
            vec![fixture_firewall_binding()],
            context.clone(),
        )
        .await
        .unwrap();
        assert!(
            *fixture.proxy_preflights.lock().unwrap() > 0,
            "external exposure preflight must run the selected proxy adapter's validation"
        );

        integration
            .apply(
                &exposure,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![fixture_firewall_binding()],
                context,
            )
            .await
            .unwrap();
        assert!(
            fixture
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| **event == "proxy-apply")
                .count()
                >= 1
        );
    }

    #[tokio::test]
    async fn proxy_adapter_must_bind_apply_operations_to_proxy_capability() {
        let (integration, fixture, context) = setup(true, false).await;
        integration
            .core
            .plugins
            .register(Arc::new(FixturePlugin {
                id: BAD_CAPABILITY_PROXY_PLUGIN,
                fixture: fixture.clone(),
            }))
            .await
            .unwrap();

        let error = integration
            .apply_proxy_provider(BAD_CAPABILITY_PROXY_PLUGIN, context)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("must authorize `preflight_apply` with proxy.apply"));
        assert!(!fixture.events.lock().unwrap().contains(&"proxy-apply"));
    }

    async fn setup(
        with_public_dns: bool,
        nat_enabled: bool,
    ) -> (
        CoreExternalExposureIntegration,
        Arc<Fixture>,
        InvocationContext,
    ) {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let fixture = Arc::new(Fixture::default());
        *fixture.publication.lock().unwrap() = Some(fixture_publication());
        for id in [PROXY_PLUGIN, CADDY_PLUGIN, CUSTOM_PROXY_PLUGIN, DNS_PLUGIN] {
            core.plugins
                .register(Arc::new(FixturePlugin {
                    id,
                    fixture: fixture.clone(),
                }))
                .await
                .unwrap();
        }
        if with_public_dns {
            core.plugins
                .register(Arc::new(FixturePlugin {
                    id: FIXTURE_PUBLIC_DNS_PLUGIN,
                    fixture: fixture.clone(),
                }))
                .await
                .unwrap();
        }
        let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFixture));
        (
            CoreExternalExposureIntegration::with_public_dns_provider(
                core,
                Arc::new(FixtureNat(fixture.clone())),
                Arc::new(FixtureFirewall(fixture.clone())),
                nat_enabled,
                with_public_dns.then(|| FIXTURE_PUBLIC_DNS_PLUGIN.to_owned()),
            ),
            fixture,
            context,
        )
    }

    #[tokio::test]
    async fn missing_nat_provider_rejects_external_preflight_before_provider_mutations() {
        let (configured, fixture, context) = setup(true, false).await;
        let integration = CoreExternalExposureIntegration::with_public_dns_provider(
            configured.core.clone(),
            Arc::new(homekhelper_module_external_exposure::ReadOnlyNatProvider),
            configured.firewall.clone(),
            true,
            Some(FIXTURE_PUBLIC_DNS_PLUGIN.into()),
        );

        let error = ExternalExposureIntegration::preflight(
            &integration,
            &fixture_exposure("8.8.8.8"),
            &fixture_publication(),
            vec![fixture_forward()],
            vec![fixture_firewall_binding()],
            context,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("no router NAT provider is configured"));
        assert!(fixture.events.lock().unwrap().is_empty());
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert_eq!(*fixture.dns_applies.lock().unwrap(), 0);
        assert_eq!(*fixture.proxy_applies.lock().unwrap(), 0);
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
    }

    #[tokio::test]
    async fn missing_firewall_provider_rejects_external_preflight_before_provider_mutations() {
        let (configured, fixture, context) = setup(true, false).await;
        let integration = CoreExternalExposureIntegration::with_public_dns_provider(
            configured.core.clone(),
            configured.nat.clone(),
            Arc::new(homekhelper_module_external_exposure::ReadOnlyFirewallProvider),
            false,
            Some(FIXTURE_PUBLIC_DNS_PLUGIN.into()),
        );

        let error = ExternalExposureIntegration::preflight(
            &integration,
            &fixture_exposure("8.8.8.8"),
            &fixture_publication(),
            Vec::new(),
            vec![fixture_firewall_binding()],
            context,
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(error.contains("external HTTPS needs a host firewall provider"));
        assert!(fixture.events.lock().unwrap().is_empty());
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert_eq!(*fixture.dns_applies.lock().unwrap(), 0);
        assert_eq!(*fixture.proxy_applies.lock().unwrap(), 0);
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
    }

    #[tokio::test]
    async fn apply_disable_and_provider_failure_compensate_through_plugins() {
        let (integration, fixture, context) = setup(true, false).await;
        let exposure = fixture_exposure("8.8.8.8");
        integration
            .apply(
                &exposure,
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");
        assert_eq!(
            &fixture.events.lock().unwrap()[..4],
            ["dns-upsert", "dns-apply", "proxy-upsert", "proxy-apply"]
        );

        fixture.fail_dns_once.store(true, Ordering::SeqCst);
        let changed = fixture_exposure("8.8.4.4");
        assert!(
            integration
                .apply(
                    &changed,
                    vec![fixture_forward()],
                    vec![fixture_forward()],
                    vec![fixture_firewall_binding()],
                    vec![fixture_firewall_binding()],
                    context.clone(),
                )
                .await
                .is_err()
        );
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );

        integration
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context,
            )
            .await
            .unwrap();
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.nat_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn direct_ipv6_apply_uses_aaaa_and_disables_without_nat_forwarding() {
        let (integration, fixture, context) = setup(true, true).await;
        let (exposure, publication, firewall) = fixture_ipv6_exposure();
        *fixture.publication.lock().unwrap() = Some(publication);

        ExternalExposureIntegration::apply(
            &integration,
            &exposure,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![firewall.clone()],
            context.clone(),
        )
        .await
        .unwrap();

        let managed_dns = fixture.dns.lock().unwrap().clone();
        assert_eq!(managed_dns.len(), 1);
        assert_eq!(managed_dns[0].record_type, RecordType::Aaaa);
        assert_eq!(managed_dns[0].value, "2606:4700::20");
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert_eq!(
            fixture.firewall_bindings.lock().unwrap().as_slice(),
            std::slice::from_ref(&firewall)
        );
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );
        assert_eq!(
            fixture
                .publication
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .bind_address,
            "2606:4700::20"
        );
        homekhelper_module_reverse_proxy::validate(
            fixture.publication.lock().unwrap().as_ref().unwrap(),
        )
        .unwrap();

        ExternalExposureIntegration::disable(
            &integration,
            &exposure,
            Vec::new(),
            Vec::new(),
            vec![firewall.clone()],
            Vec::new(),
            context.clone(),
        )
        .await
        .unwrap();
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.firewall_bindings.lock().unwrap().is_empty());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert_eq!(
            fixture
                .publication
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .bind_address,
            "fd00::10"
        );
        homekhelper_module_reverse_proxy::validate(
            fixture.publication.lock().unwrap().as_ref().unwrap(),
        )
        .unwrap();
        ExternalExposureIntegration::apply(
            &integration,
            &exposure,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![firewall.clone()],
            context.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            fixture
                .publication
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .bind_address,
            "2606:4700::20"
        );
        ExternalExposureIntegration::disable(
            &integration,
            &exposure,
            Vec::new(),
            Vec::new(),
            vec![firewall],
            Vec::new(),
            context,
        )
        .await
        .unwrap();
        assert_eq!(
            fixture
                .publication
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .bind_address,
            "fd00::10"
        );
    }

    #[tokio::test]
    async fn direct_ipv6_partial_firewall_failure_restores_dns_proxy_and_empty_nat_state() {
        let (integration, fixture, context) = setup(true, true).await;
        let (exposure, publication, firewall) = fixture_ipv6_exposure();
        *fixture.publication.lock().unwrap() = Some(publication);
        fixture.fail_firewall_once.store(true, Ordering::SeqCst);

        let error = ExternalExposureIntegration::apply(
            &integration,
            &exposure,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![firewall],
            context,
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("fixture firewall apply failed"));
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.nat_calls.lock().unwrap().contains(&"compensate"));
        assert!(fixture.firewall_bindings.lock().unwrap().is_empty());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert_eq!(
            fixture
                .publication
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .bind_address,
            "fd00::10"
        );
        homekhelper_module_reverse_proxy::validate(
            fixture.publication.lock().unwrap().as_ref().unwrap(),
        )
        .unwrap();
        assert!(integration.snapshot(&exposure.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn loopback_apply_and_disable_cover_the_complete_dns_proxy_nat_firewall_saga() {
        let (integration, fixture, context) = setup(true, true).await;
        let exposure = fixture_exposure("8.8.8.8");
        let forward = fixture_forward();
        let firewall = fixture_firewall_binding();

        integration
            .apply(
                &exposure,
                Vec::new(),
                vec![forward.clone()],
                Vec::new(),
                vec![firewall.clone()],
                context.clone(),
            )
            .await
            .unwrap();

        assert_eq!(
            fixture.events.lock().unwrap().as_slice(),
            [
                "dns-upsert",
                "dns-apply",
                "proxy-upsert",
                "proxy-apply",
                "nat-apply",
                "firewall-apply",
            ]
        );
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");
        assert_eq!(
            fixture.nat_mappings.lock().unwrap().as_slice(),
            std::slice::from_ref(&forward)
        );
        assert_eq!(
            fixture.firewall_bindings.lock().unwrap().as_slice(),
            std::slice::from_ref(&firewall)
        );

        integration
            .disable(
                &exposure,
                vec![forward],
                Vec::new(),
                vec![firewall],
                Vec::new(),
                context,
            )
            .await
            .unwrap();

        assert_eq!(
            fixture.events.lock().unwrap().as_slice(),
            [
                "dns-upsert",
                "dns-apply",
                "proxy-upsert",
                "proxy-apply",
                "nat-apply",
                "firewall-apply",
                "proxy-upsert",
                "proxy-apply",
                "nat-disable",
                "nat-apply",
                "dns-remove",
                "dns-apply",
                "firewall-apply",
            ]
        );
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.firewall_bindings.lock().unwrap().is_empty());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
    }

    #[tokio::test]
    async fn disable_restores_state_when_proxy_or_dns_ack_is_lost_after_mutation() {
        let (integration, fixture, context) = setup(true, true).await;
        let exposure = fixture_exposure("8.8.8.8");
        integration
            .apply(
                &exposure,
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();

        fixture
            .lose_proxy_upsert_response_once
            .store(true, Ordering::SeqCst);
        integration
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context.clone(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");

        fixture.events.lock().unwrap().clear();
        fixture
            .lose_dns_remove_response_once
            .store(true, Ordering::SeqCst);
        integration
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context,
            )
            .await
            .unwrap_err();
        assert_eq!(
            &fixture.events.lock().unwrap()[..],
            [
                "proxy-upsert",
                "proxy-apply",
                "nat-disable",
                "nat-apply",
                "dns-remove",
                "dns-upsert",
                "dns-apply",
                "nat-apply",
                "proxy-upsert",
                "proxy-apply",
            ]
        );
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");
    }

    #[tokio::test]
    async fn disable_retry_reconciles_after_dns_removal_and_failed_compensation() {
        let (integration, fixture, context) = setup(true, true).await;
        let exposure = fixture_exposure("8.8.8.8");
        integration
            .apply(
                &exposure,
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();

        fixture
            .lose_dns_remove_response_once
            .store(true, Ordering::SeqCst);
        fixture.fail_dns_upsert_once.store(true, Ordering::SeqCst);
        let error = integration
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context.clone(),
            )
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("compensating rollback also failed"));
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert_eq!(
            integration.snapshot(&exposure.id).unwrap().unwrap().pending,
            Some(PendingExposureReconcile::Disable {
                expected_dns: Some(CoreExternalExposureIntegration::desired_dns(&exposure)),
            })
        );
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );
        assert_eq!(*fixture.nat_mappings.lock().unwrap(), [fixture_forward()]);

        integration
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context,
            )
            .await
            .unwrap();
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.firewall_bindings.lock().unwrap().is_empty());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert!(integration.snapshot(&exposure.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn disable_reconciles_durable_pending_state_after_integration_restart() {
        let (integration, fixture, context) = setup(true, true).await;
        let exposure = fixture_exposure("8.8.8.8");
        integration
            .apply(
                &exposure,
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();

        let mut journal = integration.snapshot(&exposure.id).unwrap().unwrap();
        journal.pending = Some(PendingExposureReconcile::Disable {
            expected_dns: Some(CoreExternalExposureIntegration::desired_dns(&exposure)),
        });
        integration.put_snapshot(&exposure.id, &journal).unwrap();

        // Simulate a process stopping after the public DNS record and proxy publication changed,
        // before the NAT/firewall reconciliation and journal deletion completed.
        fixture.dns.lock().unwrap().clear();
        let current_publication = fixture.publication.lock().unwrap().clone().unwrap();
        *fixture.publication.lock().unwrap() = Some(
            CoreExternalExposureIntegration::vpn_only_publication(&exposure, &current_publication)
                .unwrap(),
        );

        let restarted = CoreExternalExposureIntegration::with_public_dns_provider(
            Arc::clone(&integration.core),
            Arc::clone(&integration.nat),
            Arc::clone(&integration.firewall),
            integration.nat_enabled,
            Some(FIXTURE_PUBLIC_DNS_PLUGIN.to_owned()),
        );
        restarted
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context,
            )
            .await
            .unwrap();

        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.firewall_bindings.lock().unwrap().is_empty());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert!(restarted.snapshot(&exposure.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn disable_restores_providers_when_ownership_snapshot_delete_fails() {
        let (integration, fixture, context) = setup(true, true).await;
        let exposure = fixture_exposure("8.8.8.8");
        integration
            .apply(
                &exposure,
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();
        let owned_snapshot = integration.snapshot(&exposure.id).unwrap().unwrap();

        integration
            .core
            .state
            .transaction(|transaction| {
                transaction.execute_batch(
                    "CREATE TRIGGER reject_exposure_snapshot_delete \
                     BEFORE DELETE ON kv \
                     WHEN OLD.namespace = 'network.external-exposures.dns-snapshots' \
                       AND OLD.key = 'photos' \
                     BEGIN SELECT RAISE(ABORT, 'fixture snapshot deletion failure'); END;",
                )?;
                Ok(())
            })
            .unwrap();

        let error = integration
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context,
            )
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("fixture snapshot deletion failure"),
            "failure did not originate from the injected snapshot-delete fault: {error:#}"
        );

        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");
        assert_eq!(
            *fixture.firewall_bindings.lock().unwrap(),
            [fixture_firewall_binding()]
        );
        assert_eq!(*fixture.nat_mappings.lock().unwrap(), [fixture_forward()]);
        assert_eq!(
            serde_json::to_value(integration.snapshot(&exposure.id).unwrap().unwrap()).unwrap(),
            serde_json::to_value(owned_snapshot).unwrap(),
        );
    }

    #[tokio::test]
    async fn firewall_partial_apply_restores_prior_bindings_and_external_state() {
        let (integration, fixture, context) = setup(true, true).await;
        let previous_firewall = vec![unrelated_firewall_binding()];
        *fixture.firewall_bindings.lock().unwrap() = previous_firewall.clone();
        fixture.fail_firewall_once.store(true, Ordering::SeqCst);

        let error = integration
            .apply(
                &fixture_exposure("8.8.8.8"),
                Vec::new(),
                vec![fixture_forward()],
                previous_firewall.clone(),
                vec![unrelated_firewall_binding(), fixture_firewall_binding()],
                context,
            )
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("fixture firewall apply failed"));
        assert_eq!(
            *fixture.firewall_bindings.lock().unwrap(),
            previous_firewall
        );
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
    }

    #[tokio::test]
    async fn lost_firewall_ack_after_apply_restores_previous_provider_and_dns_state() {
        let (integration, fixture, context) = setup(true, false).await;
        let previous = fixture_exposure("8.8.8.8");
        integration
            .apply(
                &previous,
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();

        fixture
            .lose_firewall_response_once
            .store(true, Ordering::SeqCst);
        let changed = fixture_exposure("8.8.4.4");
        let error = integration
            .apply(
                &changed,
                vec![fixture_forward()],
                vec![PortForward {
                    public_address: "8.8.4.4".parse().unwrap(),
                    ..fixture_forward()
                }],
                vec![fixture_firewall_binding()],
                vec![fixture_firewall_binding()],
                context,
            )
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("acknowledgement was lost"));
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");
        assert_eq!(
            *fixture.firewall_bindings.lock().unwrap(),
            [fixture_firewall_binding()]
        );
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::ExternalTls
        );
    }

    #[tokio::test]
    async fn proxy_failure_compensates_dns_and_preserves_unrelated_dns_records() {
        let (integration, fixture, context) = setup(true, false).await;
        let unrelated = DnsRecord {
            id: "unrelated-record".into(),
            name: "other.example.test".into(),
            record_type: RecordType::A,
            value: "9.9.9.9".into(),
            ttl_seconds: 300,
        };
        fixture.dns.lock().unwrap().push(unrelated.clone());
        fixture.fail_proxy_once.store(true, Ordering::SeqCst);
        let result = integration
            .apply(
                &fixture_exposure("8.8.8.8"),
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context,
            )
            .await;
        assert!(result.is_err());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert_eq!(*fixture.dns.lock().unwrap(), [unrelated]);
        let events = fixture.events.lock().unwrap().clone();
        assert!(
            events.iter().position(|event| *event == "dns-apply")
                < events.iter().position(|event| *event == "proxy-apply")
        );
        assert_eq!(
            events.iter().filter(|event| **event == "dns-apply").count(),
            2
        );
    }

    #[tokio::test]
    async fn proxy_and_compensation_failure_reports_rollback_error_and_restores_dns() {
        let (integration, fixture, context) = setup(true, false).await;
        fixture.fail_proxy_once.store(true, Ordering::SeqCst);
        fixture
            .fail_proxy_rollback_once
            .store(true, Ordering::SeqCst);
        let error = integration
            .apply(
                &fixture_exposure("8.8.8.8"),
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("compensating rollback also failed"));
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
    }

    #[tokio::test]
    async fn missing_dns_provider_fails_before_proxy_or_dns_changes() {
        let (integration, fixture, context) = setup(false, false).await;
        assert!(
            integration
                .apply(
                    &fixture_exposure("8.8.8.8"),
                    Vec::new(),
                    vec![fixture_forward()],
                    Vec::new(),
                    vec![fixture_firewall_binding()],
                    context,
                )
                .await
                .is_err()
        );
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert_eq!(*fixture.proxy_applies.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn preflight_validates_proposed_proxy_and_providers_before_route_exists() {
        let (integration, fixture, context) = setup(true, true).await;
        *fixture.publication.lock().unwrap() = None;
        let exposure = fixture_exposure("8.8.8.8");
        let proposed_publication = fixture_publication();
        ExternalExposureIntegration::preflight(
            &integration,
            &exposure,
            &proposed_publication,
            vec![fixture_forward()],
            vec![fixture_firewall_binding()],
            context,
        )
        .await
        .unwrap();
        assert!(fixture.events.lock().unwrap().is_empty());
        assert_eq!(*fixture.dns_applies.lock().unwrap(), 0);
        assert_eq!(*fixture.proxy_applies.lock().unwrap(), 0);
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.nat_calls.lock().unwrap().contains(&"prepare"));
    }

    #[tokio::test]
    async fn sibling_provider_acl_is_checked_before_any_change() {
        let (integration, fixture, _) = setup(true, false).await;
        let denied = InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(DenyCapability("proxy.apply")),
        );
        assert!(
            integration
                .apply(
                    &fixture_exposure("8.8.8.8"),
                    Vec::new(),
                    vec![fixture_forward()],
                    Vec::new(),
                    vec![fixture_firewall_binding()],
                    denied,
                )
                .await
                .is_err()
        );
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert_eq!(*fixture.proxy_applies.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn public_dns_acl_denial_precedes_dns_and_proxy_changes() {
        let (integration, fixture, _) = setup(true, false).await;
        let denied = InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(DenyCapability(PUBLIC_DNS_CAPABILITY)),
        );
        assert!(
            integration
                .apply(
                    &fixture_exposure("8.8.8.8"),
                    Vec::new(),
                    vec![fixture_forward()],
                    Vec::new(),
                    vec![fixture_firewall_binding()],
                    denied,
                )
                .await
                .is_err()
        );
        assert_eq!(
            fixture.publication.lock().unwrap().as_ref().unwrap().mode,
            ExposureMode::VpnOnly
        );
        assert!(fixture.dns.lock().unwrap().is_empty());
        assert!(fixture.events.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn configured_nat_is_applied_and_disabled_with_the_exposure() {
        let (integration, fixture, context) = setup(true, true).await;
        let exposure = fixture_exposure("8.8.8.8");
        integration
            .apply(
                &exposure,
                Vec::new(),
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            *fixture.nat_mappings.lock().unwrap(),
            vec![fixture_forward()]
        );
        integration
            .disable(
                &exposure,
                vec![fixture_forward()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                Vec::new(),
                context,
            )
            .await
            .unwrap();
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        let calls = fixture.nat_calls.lock().unwrap().clone();
        assert!(calls.contains(&"prepare"));
        assert!(calls.contains(&"apply"));
        assert!(calls.contains(&"disable"));
    }

    #[tokio::test]
    async fn partial_nat_and_later_dns_failures_compensate_to_previous_mapping_set() {
        let (integration, fixture, context) = setup(true, true).await;
        fixture.fail_nat_once.store(true, Ordering::SeqCst);
        let exposure = fixture_exposure("8.8.8.8");
        assert!(
            integration
                .apply(
                    &exposure,
                    Vec::new(),
                    vec![fixture_forward()],
                    Vec::new(),
                    vec![fixture_firewall_binding()],
                    context.clone()
                )
                .await
                .is_err()
        );
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.nat_calls.lock().unwrap().contains(&"compensate"));
        assert!(fixture.dns.lock().unwrap().is_empty());

        fixture.fail_dns_once.store(true, Ordering::SeqCst);
        assert!(
            integration
                .apply(
                    &exposure,
                    Vec::new(),
                    vec![fixture_forward()],
                    Vec::new(),
                    vec![fixture_firewall_binding()],
                    context,
                )
                .await
                .is_err()
        );
        assert!(fixture.nat_mappings.lock().unwrap().is_empty());
        assert!(fixture.dns.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn lost_pcp_ack_after_mapping_apply_restores_previous_complete_mapping_set() {
        let (integration, fixture, context) = setup(true, true).await;
        let previous_exposure = fixture_exposure("8.8.8.8");
        let previous_forward = fixture_forward();
        integration
            .apply(
                &previous_exposure,
                Vec::new(),
                vec![previous_forward.clone()],
                Vec::new(),
                vec![fixture_firewall_binding()],
                context.clone(),
            )
            .await
            .unwrap();

        fixture.lose_nat_response_once.store(true, Ordering::SeqCst);
        let changed_exposure = fixture_exposure("8.8.4.4");
        let changed_forward = PortForward {
            public_address: changed_exposure.public_address,
            ..fixture_forward()
        };
        let error = integration
            .apply(
                &changed_exposure,
                vec![previous_forward.clone()],
                vec![changed_forward],
                vec![fixture_firewall_binding()],
                vec![fixture_firewall_binding()],
                context,
            )
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("acknowledgement was lost"));
        assert_eq!(*fixture.nat_mappings.lock().unwrap(), [previous_forward]);
        assert_eq!(fixture.dns.lock().unwrap()[0].value, "8.8.8.8");
        assert!(fixture.nat_calls.lock().unwrap().contains(&"compensate"));
    }
}
