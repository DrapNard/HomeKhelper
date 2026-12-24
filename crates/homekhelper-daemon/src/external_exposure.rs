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
mod tests;
