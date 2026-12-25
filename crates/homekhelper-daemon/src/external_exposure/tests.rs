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
                *self.fixture.publication.lock().unwrap() = Some(serde_json::from_value(input)?);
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

#[tokio::test]
async fn end_to_end_loopback_http_tls_pcp_firewall_and_proxy_health_round_trip() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp_dir = std::env::temp_dir().join(format!("hk-ext-exp-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let ca_key_path = temp_dir.join("ca-key.pem");
    let ca_cert_path = temp_dir.join("ca-cert.pem");
    let cert_csr_path = temp_dir.join("leaf.csr");
    let cert_pem_path = temp_dir.join("cert.pem");
    let key_pem_path = temp_dir.join("key.pem");
    let cert_der_path = temp_dir.join("cert.der");
    let key_der_path = temp_dir.join("key.der");
    let ext_path = temp_dir.join("ext.cnf");
    std::fs::write(
        &ext_path,
        "subjectAltName=DNS:photos.example.test,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();

    // Generate a test CA and a leaf certificate signed by it (rustls-webpki rejects CaUsedAsEndEntity).
    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ca_key_path.to_str().unwrap(),
            "-out",
            ca_cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=HomeKhelper Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .status()
        .expect("openssl is required for loopback TLS integration test");
    assert!(status.success(), "openssl CA generation failed");

    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_pem_path.to_str().unwrap(),
            "-out",
            cert_csr_path.to_str().unwrap(),
            "-subj",
            "/CN=photos.example.test",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "openssl CSR generation failed");

    let status = std::process::Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            cert_csr_path.to_str().unwrap(),
            "-CA",
            ca_cert_path.to_str().unwrap(),
            "-CAkey",
            ca_key_path.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            cert_pem_path.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success(), "openssl leaf signing failed");

    let status = std::process::Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_pem_path.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            cert_der_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let status = std::process::Command::new("openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            key_pem_path.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            key_der_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let cert_pem = std::fs::read(&ca_cert_path).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(std::fs::read(&cert_der_path).unwrap());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(std::fs::read(&key_der_path).unwrap()),
    );
    let tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));

    // 1. Loopback HTTPS Cloudflare DNS API server
    let cf_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_listener.local_addr().unwrap();
    let cf_records = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let cf_methods = Arc::new(Mutex::new(Vec::<String>::new()));
    let cf_server_records = Arc::clone(&cf_records);
    let cf_server_methods = Arc::clone(&cf_methods);
    let cf_acceptor = tls_acceptor.clone();
    let cf_server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = cf_listener.accept().await else {
                break;
            };
            let acceptor = cf_acceptor.clone();
            let records = Arc::clone(&cf_server_records);
            let methods = Arc::clone(&cf_server_methods);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut req = Vec::new();
                let mut buf = [0_u8; 2048];
                let (header_end, content_length) = loop {
                    let Ok(n) = tls.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&req[..pos + 4]);
                        let len = headers
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        break (pos + 4, len);
                    }
                };
                while req.len() < header_end + content_length {
                    let Ok(n) = tls.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let head = String::from_utf8_lossy(&req[..header_end]);
                let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let body = &req[header_end..header_end + content_length];
                methods.lock().unwrap().push(method.to_owned());

                let json_resp = if method == "POST" && path.ends_with("/dns_records") {
                    let payload: Value = serde_json::from_slice(body).unwrap();
                    let remote_id = "cf-remote-0001".to_owned();
                    let content = payload["content"].as_str().unwrap().to_owned();
                    records.lock().unwrap().push((remote_id.clone(), content));
                    json!({ "success": true, "result": { "id": remote_id } })
                } else if method == "PATCH" && path.contains("/dns_records/") {
                    let remote_id = path.rsplit('/').next().unwrap();
                    let payload: Value = serde_json::from_slice(body).unwrap();
                    let content = payload["content"].as_str().unwrap().to_owned();
                    let mut guard = records.lock().unwrap();
                    let entry = guard.iter_mut().find(|(id, _)| id == remote_id).unwrap();
                    entry.1 = content;
                    json!({ "success": true, "result": { "id": remote_id } })
                } else if method == "DELETE" && path.contains("/dns_records/") {
                    let remote_id = path.rsplit('/').next().unwrap();
                    records.lock().unwrap().retain(|(id, _)| id != remote_id);
                    json!({ "success": true, "result": { "id": remote_id } })
                } else {
                    json!({ "success": false })
                };
                let resp_str = json_resp.to_string();
                let _ = tls
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_str.len(),
                            resp_str
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });

    // 2. Loopback UDP PCP v2 gateway
    let pcp_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pcp_addr = pcp_socket.local_addr().unwrap();
    let pcp_packets = Arc::new(Mutex::new(Vec::<(u32, [u8; 4])>::new()));
    let pcp_server_packets = Arc::clone(&pcp_packets);
    let pcp_server = tokio::spawn(async move {
        let mut buf = [0_u8; 64];
        loop {
            let Ok((len, peer)) = pcp_socket.recv_from(&mut buf).await else {
                break;
            };
            if len != 60 || buf[0] != 2 || buf[1] != 1 {
                continue;
            }
            let lifetime = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            let ext_ip = [buf[56], buf[57], buf[58], buf[59]];
            pcp_server_packets.lock().unwrap().push((lifetime, ext_ip));
            let mut resp = buf[..60].to_vec();
            resp[1] = 0x81; // MAP response
            resp[3] = 0; // SUCCESS
            let _ = pcp_socket.send_to(&resp, peer).await;
        }
    });

    // 3. Loopback HTTPS Reverse Proxy + ACME/health endpoint
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_active = Arc::new(AtomicBool::new(false));
    let proxy_server_active = Arc::clone(&proxy_active);
    let proxy_acceptor = tls_acceptor;
    let proxy_server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = proxy_listener.accept().await else {
                break;
            };
            let acceptor = proxy_acceptor.clone();
            let active = Arc::clone(&proxy_server_active);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut req = [0_u8; 1024];
                let _ = tls.read(&mut req).await;
                let (status_line, body) = if active.load(Ordering::SeqCst) {
                    ("HTTP/1.1 200 OK", "ok")
                } else {
                    ("HTTP/1.1 503 Service Unavailable", "disabled")
                };
                let _ = tls
                    .write_all(
                        format!(
                            "{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });

    // Shared HTTPS client trusting our loopback cert
    let root_cert = reqwest::Certificate::from_pem(&cert_pem).unwrap();
    let https_client = reqwest::Client::builder()
        .add_root_certificate(root_cert)
        .https_only(true)
        .no_proxy()
        .resolve("photos.example.test", proxy_addr)
        .build()
        .unwrap();

    // Providers wired to the real loopback protocols
    struct LoopbackCloudflarePlugin {
        client: reqwest::Client,
        origin: String,
        remote_id: Mutex<Option<String>>,
        core_state: StateStore,
    }

    #[async_trait]
    impl Plugin for LoopbackCloudflarePlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "dns.cloudflare".into(),
                name: "Loopback Cloudflare DNS".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec!["linux".into(), "macos".into()],
            }
        }
        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "apply".into(),
                title: "Apply".into(),
                description: "Sync DNS records".into(),
                kind: OperationKind::Command,
                capability: "dns.public.publish".into(),
                input_example: json!({}),
            }]
        }
        async fn init(&self, _: homekhelper_plugin_api::PluginContext) -> Result<()> {
            Ok(())
        }
        async fn invoke_with_context(
            &self,
            operation: &str,
            _: Value,
            _: InvocationContext,
        ) -> Result<Value> {
            if operation != "apply" {
                bail!("unexpected operation {operation}");
            }
            let desired: Vec<DnsRecord> = self
                .core_state
                .list("dns.core.records")?
                .into_iter()
                .map(|(_, raw)| Ok(serde_json::from_str(&raw)?))
                .collect::<Result<Vec<_>>>()?;

            let current_remote = self.remote_id.lock().unwrap().clone();
            match (desired.first(), current_remote) {
                (Some(rec), None) => {
                    let resp: Value = self
                        .client
                        .post(format!("{}/zones/0123456789abcdef0123456789abcdef/dns_records", self.origin))
                        .json(&json!({ "type": "A", "name": rec.name, "content": rec.value, "proxied": false }))
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    let id = resp["result"]["id"].as_str().unwrap().to_owned();
                    *self.remote_id.lock().unwrap() = Some(id);
                }
                (Some(rec), Some(id)) => {
                    self.client
                        .patch(format!("{}/zones/0123456789abcdef0123456789abcdef/dns_records/{id}", self.origin))
                        .json(&json!({ "type": "A", "name": rec.name, "content": rec.value, "proxied": false }))
                        .send()
                        .await?
                        .error_for_status()?;
                }
                (None, Some(id)) => {
                    self.client
                        .delete(format!(
                            "{}/zones/0123456789abcdef0123456789abcdef/dns_records/{id}",
                            self.origin
                        ))
                        .send()
                        .await?
                        .error_for_status()?;
                    *self.remote_id.lock().unwrap() = None;
                }
                (None, None) => {}
            }
            Ok(json!({ "ok": true }))
        }
    }

    struct LoopbackPcpProvider {
        gateway: std::net::SocketAddr,
        active: Mutex<Vec<PortForward>>,
    }

    #[async_trait]
    impl NatProvider for LoopbackPcpProvider {
        async fn apply(&self, forwards: Vec<PortForward>) -> Result<()> {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            sock.connect(self.gateway).await?;
            let targets = if forwards.is_empty() {
                self.active
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|f| (f.clone(), 0_u32))
                    .collect::<Vec<_>>()
            } else {
                forwards.iter().map(|f| (f.clone(), 3600_u32)).collect()
            };
            for (forward, lifetime) in targets {
                let mut pkt = [0_u8; 60];
                pkt[0] = 2; // PCP v2
                pkt[1] = 1; // MAP
                pkt[4..8].copy_from_slice(&lifetime.to_be_bytes());
                pkt[24..36].copy_from_slice(b"hk-pcp-nonce");
                pkt[36] = 6; // TCP
                pkt[40..42].copy_from_slice(&forward.internal_port.to_be_bytes());
                pkt[42..44].copy_from_slice(&forward.external_port.to_be_bytes());
                if let std::net::IpAddr::V4(v4) = forward.public_address {
                    pkt[44..56].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
                    pkt[56..60].copy_from_slice(&v4.octets());
                }
                sock.send(&pkt).await?;
                let mut resp = [0_u8; 60];
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv(&mut resp))
                        .await??;
                assert_eq!(n, 60);
                assert_eq!(resp[1], 0x81);
                assert_eq!(resp[3], 0);
            }
            *self.active.lock().unwrap() = forwards;
            Ok(())
        }
        fn id(&self) -> &'static str {
            "router.pcp"
        }
    }

    struct LoopbackDnsCorePlugin {
        state: StateStore,
    }

    #[async_trait]
    impl Plugin for LoopbackDnsCorePlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: DNS_PLUGIN.into(),
                name: "DNS Core".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec!["linux".into(), "macos".into()],
            }
        }
        fn operations(&self) -> Vec<PluginOperation> {
            ["list", "upsert", "remove", "apply"]
                .into_iter()
                .map(|op| PluginOperation {
                    id: op.into(),
                    title: op.into(),
                    description: op.into(),
                    kind: if op == "list" {
                        OperationKind::Query
                    } else {
                        OperationKind::Command
                    },
                    capability: "dns.manage".into(),
                    input_example: json!({}),
                })
                .collect()
        }
        async fn init(&self, _: homekhelper_plugin_api::PluginContext) -> Result<()> {
            Ok(())
        }
        async fn invoke_with_context(
            &self,
            operation: &str,
            input: Value,
            _: InvocationContext,
        ) -> Result<Value> {
            match operation {
                "list" => {
                    let list = self
                        .state
                        .list("dns.core.records")?
                        .into_iter()
                        .map(|(_, raw)| Ok(serde_json::from_str::<DnsRecord>(&raw)?))
                        .collect::<Result<Vec<_>>>()?;
                    Ok(serde_json::to_value(list)?)
                }
                "upsert" => {
                    let rec: DnsRecord = serde_json::from_value(input)?;
                    self.state
                        .put("dns.core.records", &rec.id, &serde_json::to_string(&rec)?)?;
                    Ok(json!({ "ok": true }))
                }
                "remove" => {
                    let id = input["id"].as_str().unwrap();
                    self.state.delete("dns.core.records", id)?;
                    Ok(json!({ "ok": true }))
                }
                "apply" => Ok(json!({ "ok": true })),
                _ => bail!("unexpected dns.core operation {operation}"),
            }
        }
    }

    struct LoopbackProxyPlugin {
        publication: Arc<Mutex<Option<Publication>>>,
    }

    #[async_trait]
    impl Plugin for LoopbackProxyPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: PROXY_PLUGIN.into(),
                name: "Reverse Proxy".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec!["linux".into(), "macos".into()],
            }
        }
        fn operations(&self) -> Vec<PluginOperation> {
            vec![
                PluginOperation {
                    id: "list".into(),
                    title: "list".into(),
                    description: "list".into(),
                    kind: OperationKind::Query,
                    capability: "proxy.view".into(),
                    input_example: json!({}),
                },
                PluginOperation {
                    id: "upsert".into(),
                    title: "upsert".into(),
                    description: "upsert".into(),
                    kind: OperationKind::Command,
                    capability: "proxy.manage".into(),
                    input_example: json!({}),
                },
            ]
        }
        async fn init(&self, _: homekhelper_plugin_api::PluginContext) -> Result<()> {
            Ok(())
        }
        async fn invoke_with_context(
            &self,
            operation: &str,
            input: Value,
            _: InvocationContext,
        ) -> Result<Value> {
            match operation {
                "list" => Ok(serde_json::to_value(
                    self.publication
                        .lock()
                        .unwrap()
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>(),
                )?),
                "upsert" => {
                    let pub_item: Publication = serde_json::from_value(input)?;
                    *self.publication.lock().unwrap() = Some(pub_item);
                    Ok(json!({ "ok": true }))
                }
                _ => bail!("unexpected proxy operation {operation}"),
            }
        }
    }

    struct LoopbackCaddyPlugin {
        publication: Arc<Mutex<Option<Publication>>>,
        proxy_active: Arc<AtomicBool>,
    }

    #[async_trait]
    impl Plugin for LoopbackCaddyPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: CADDY_PLUGIN.into(),
                name: "Caddy Reverse Proxy".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec!["linux".into(), "macos".into()],
            }
        }
        fn operations(&self) -> Vec<PluginOperation> {
            ["preflight_apply", "apply"]
                .into_iter()
                .map(|op| PluginOperation {
                    id: op.into(),
                    title: op.into(),
                    description: op.into(),
                    kind: if op == "preflight_apply" {
                        OperationKind::Query
                    } else {
                        OperationKind::Command
                    },
                    capability: "proxy.apply".into(),
                    input_example: json!({}),
                })
                .collect()
        }
        async fn init(&self, _: homekhelper_plugin_api::PluginContext) -> Result<()> {
            Ok(())
        }
        async fn invoke_with_context(
            &self,
            operation: &str,
            _: Value,
            _: InvocationContext,
        ) -> Result<Value> {
            match operation {
                "preflight_apply" => Ok(json!({ "ok": true })),
                "apply" => {
                    let enabled = self
                        .publication
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|p| p.mode == ExposureMode::ExternalTls);
                    self.proxy_active.store(enabled, Ordering::SeqCst);
                    Ok(json!({ "ok": true }))
                }
                _ => bail!("unexpected caddy operation {operation}"),
            }
        }
    }

    struct LoopbackFirewall {
        bindings: Mutex<Vec<ExternalFirewallBinding>>,
        fail_once: AtomicBool,
    }

    #[async_trait]
    impl FirewallProvider for LoopbackFirewall {
        async fn apply(&self, bindings: Vec<ExternalFirewallBinding>) -> Result<()> {
            if self.fail_once.swap(false, Ordering::SeqCst) {
                bail!("simulated host firewall apply failure")
            }
            *self.bindings.lock().unwrap() = bindings;
            Ok(())
        }
        fn id(&self) -> &'static str {
            "firewall.nftables"
        }
    }

    let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
    core.plugins
        .register(Arc::new(LoopbackDnsCorePlugin {
            state: core.state.clone(),
        }))
        .await
        .unwrap();
    core.plugins
        .register(Arc::new(LoopbackCloudflarePlugin {
            client: https_client.clone(),
            origin: format!("https://127.0.0.1:{}", cf_addr.port()),
            remote_id: Mutex::new(None),
            core_state: core.state.clone(),
        }))
        .await
        .unwrap();
    let shared_publication = Arc::new(Mutex::new(Some(fixture_publication())));
    core.plugins
        .register(Arc::new(LoopbackProxyPlugin {
            publication: Arc::clone(&shared_publication),
        }))
        .await
        .unwrap();
    core.plugins
        .register(Arc::new(LoopbackCaddyPlugin {
            publication: Arc::clone(&shared_publication),
            proxy_active: Arc::clone(&proxy_active),
        }))
        .await
        .unwrap();

    let firewall = Arc::new(LoopbackFirewall {
        bindings: Mutex::new(Vec::new()),
        fail_once: AtomicBool::new(false),
    });
    let nat = Arc::new(LoopbackPcpProvider {
        gateway: pcp_addr,
        active: Mutex::new(Vec::new()),
    });
    let integration = CoreExternalExposureIntegration::with_public_dns_provider(
        Arc::clone(&core),
        nat,
        Arc::clone(&firewall) as Arc<dyn FirewallProvider>,
        true,
        Some("dns.cloudflare".into()),
    );
    let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowFixture));

    // Step 1: Apply initial exposure (8.8.8.8) -> HTTPS DNS POST + UDP PCP MAP + Firewall + TLS proxy health
    let exp1 = fixture_exposure("8.8.8.8");
    let fwd1 = fixture_forward();
    let fw1 = fixture_firewall_binding();
    integration
        .apply(
            &exp1,
            Vec::new(),
            vec![fwd1.clone()],
            Vec::new(),
            vec![fw1.clone()],
            context.clone(),
        )
        .await
        .unwrap();

    assert_eq!(
        cf_records.lock().unwrap().as_slice(),
        [("cf-remote-0001".into(), "8.8.8.8".into())]
    );
    assert_eq!(cf_methods.lock().unwrap().as_slice(), ["POST"]);
    assert_eq!(
        pcp_packets.lock().unwrap().as_slice(),
        [(3600, [8, 8, 8, 8])]
    );
    assert_eq!(
        firewall.bindings.lock().unwrap().as_slice(),
        std::slice::from_ref(&fw1)
    );

    let health = https_client
        .get(format!(
            "https://photos.example.test:{}/healthz",
            proxy_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), reqwest::StatusCode::OK);
    let acme = https_client
        .get(format!(
            "https://photos.example.test:{}/.well-known/acme-challenge/health",
            proxy_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(acme.status(), reqwest::StatusCode::OK);

    // Step 2: Update exposure (8.8.4.4) -> HTTPS DNS PATCH + UDP PCP MAP
    let exp2 = fixture_exposure("8.8.4.4");
    let fwd2 = PortForward {
        public_address: exp2.public_address,
        ..fwd1.clone()
    };
    integration
        .apply(
            &exp2,
            vec![fwd1],
            vec![fwd2.clone()],
            vec![fw1.clone()],
            vec![fw1.clone()],
            context.clone(),
        )
        .await
        .unwrap();

    assert_eq!(
        cf_records.lock().unwrap().as_slice(),
        [("cf-remote-0001".into(), "8.8.4.4".into())]
    );
    assert_eq!(cf_methods.lock().unwrap().as_slice(), ["POST", "PATCH"]);
    assert_eq!(
        pcp_packets.lock().unwrap().as_slice(),
        [(3600, [8, 8, 8, 8]), (3600, [8, 8, 4, 4])]
    );

    // Step 3: Inject firewall failure on update to 1.1.1.1 -> verifies rollback across DNS, PCP, Proxy, Firewall
    firewall.fail_once.store(true, Ordering::SeqCst);
    let exp3 = fixture_exposure("1.1.1.1");
    let fwd3 = PortForward {
        public_address: exp3.public_address,
        ..fwd2.clone()
    };
    let err = integration
        .apply(
            &exp3,
            vec![fwd2.clone()],
            vec![fwd3],
            vec![fw1.clone()],
            vec![fw1.clone()],
            context.clone(),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("simulated host firewall apply failure"));
    assert_eq!(
        cf_records.lock().unwrap().as_slice(),
        [("cf-remote-0001".into(), "8.8.4.4".into())]
    );
    assert_eq!(
        cf_methods.lock().unwrap().as_slice(),
        ["POST", "PATCH", "PATCH", "PATCH"]
    );
    assert_eq!(
        pcp_packets.lock().unwrap().last().copied(),
        Some((3600, [8, 8, 4, 4]))
    );
    assert_eq!(
        firewall.bindings.lock().unwrap().as_slice(),
        std::slice::from_ref(&fw1)
    );
    let health_after_rollback = https_client
        .get(format!(
            "https://photos.example.test:{}/healthz",
            proxy_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(health_after_rollback.status(), reqwest::StatusCode::OK);

    // Step 4: Disable exposure -> Proxy disabled (503) + UDP PCP MAP delete (lifetime 0) + HTTPS DNS DELETE + Firewall cleared
    integration
        .disable(
            &exp2,
            vec![fwd2],
            Vec::new(),
            vec![fw1],
            Vec::new(),
            context,
        )
        .await
        .unwrap();

    assert!(cf_records.lock().unwrap().is_empty());
    assert_eq!(
        cf_methods.lock().unwrap().as_slice(),
        ["POST", "PATCH", "PATCH", "PATCH", "DELETE"]
    );
    assert_eq!(
        pcp_packets.lock().unwrap().last().copied(),
        Some((0, [8, 8, 4, 4]))
    );
    assert!(firewall.bindings.lock().unwrap().is_empty());
    let health_after_disable = https_client
        .get(format!(
            "https://photos.example.test:{}/healthz",
            proxy_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        health_after_disable.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );

    cf_server.abort();
    pcp_server.abort();
    proxy_server.abort();
    let _ = std::fs::remove_dir_all(&temp_dir);
}
