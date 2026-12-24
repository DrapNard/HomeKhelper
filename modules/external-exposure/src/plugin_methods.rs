//! Plugin methods.

use super::*;

pub struct ExternalExposurePlugin {
    pub(crate) state: RwLock<Option<StateStore>>,
    /// Serializes changes to exposure intent with multi-provider apply/disable transactions.
    /// Without this gate, two concurrent requests could each compute a complete NAT/firewall
    /// plan from the same old state and the later provider call would silently drop the other's
    /// exposure.
    pub(crate) operation_gate: tokio::sync::Mutex<()>,
    pub(crate) nat: Arc<dyn NatProvider>,
    pub(crate) firewall: Arc<dyn FirewallProvider>,
    pub(crate) integration: Arc<dyn ExternalExposureIntegration>,
}

impl Default for ExternalExposurePlugin {
    fn default() -> Self {
        Self::new(Arc::new(ReadOnlyNatProvider))
    }
}

impl ExternalExposurePlugin {
    pub fn new(nat: Arc<dyn NatProvider>) -> Self {
        Self {
            state: RwLock::new(None),
            operation_gate: tokio::sync::Mutex::new(()),
            nat,
            firewall: Arc::new(ReadOnlyFirewallProvider),
            integration: Arc::new(UnavailableIntegration),
        }
    }

    pub fn with_firewall(nat: Arc<dyn NatProvider>, firewall: Arc<dyn FirewallProvider>) -> Self {
        Self {
            state: RwLock::new(None),
            operation_gate: tokio::sync::Mutex::new(()),
            nat,
            firewall,
            integration: Arc::new(UnavailableIntegration),
        }
    }

    pub fn with_integration(mut self, integration: Arc<dyn ExternalExposureIntegration>) -> Self {
        self.integration = integration;
        self
    }

    pub(crate) fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("external exposure state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("external exposure plugin is not initialized"))
    }

    pub(crate) fn invalidate_firewall_reconciliation(&self) -> Result<()> {
        self.store()?.delete(
            FIREWALL_RECONCILIATION_NAMESPACE,
            FIREWALL_RECONCILIATION_KEY,
        )?;
        Ok(())
    }

    pub(crate) fn mark_firewall_reconciled_empty(&self) -> Result<()> {
        let provider = self.firewall.id();
        if !matches!(provider, "linux.iptables" | "linux.nftables") {
            return Ok(());
        }
        self.store()?.put(
            FIREWALL_RECONCILIATION_NAMESPACE,
            FIREWALL_RECONCILIATION_KEY,
            provider,
        )?;
        Ok(())
    }

    pub(crate) fn list(&self) -> Result<Vec<ExternalExposure>> {
        let mut entries: Vec<_> = self
            .store()?
            .list(NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        for entry in &entries {
            validate(entry)?;
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(entries)
    }

    pub(crate) fn auto_renew_consent(
        &self,
        exposure_id: &str,
    ) -> Result<Option<PcpAutoRenewConsent>> {
        self.store()?
            .get(PCP_AUTO_RENEW_NAMESPACE, exposure_id)?
            .map(|raw| {
                let consent: PcpAutoRenewConsent =
                    serde_json::from_str(&raw).context("decode PCP auto-renew consent")?;
                if consent.version != PCP_AUTO_RENEW_VERSION
                    || consent.mapping.exposure_id != exposure_id
                    || !portable_id(exposure_id)
                    || consent.owner_id.is_empty()
                    || consent.owner_id.len() > 64
                    || consent.provider_scope.is_empty()
                    || consent.provider_scope.len() > 256
                    || (consent.state == PcpAutoRenewalState::Scheduled
                        && consent.scheduled_job_id.is_empty())
                    || consent.scheduled_job_id.len() > 128
                    || consent
                        .attention
                        .as_ref()
                        .is_some_and(|text| text.len() > 256)
                {
                    bail!("stored PCP auto-renew consent is invalid")
                }
                Ok(consent)
            })
            .transpose()
    }

    pub(crate) fn save_auto_renew_consent(
        &self,
        exposure_id: &str,
        consent: &PcpAutoRenewConsent,
    ) -> Result<()> {
        self.store()?.put(
            PCP_AUTO_RENEW_NAMESPACE,
            exposure_id,
            &serde_json::to_string(consent)?,
        )
    }

    pub(crate) fn delete_auto_renew_consent(&self, exposure_id: &str) -> Result<()> {
        self.store()?.delete(PCP_AUTO_RENEW_NAMESPACE, exposure_id)
    }

    pub(crate) fn mark_auto_renew_attention(&self, exposure_id: &str, reason: &str) -> Result<()> {
        if let Some(mut consent) = self.auto_renew_consent(exposure_id)? {
            consent.state = PcpAutoRenewalState::NeedsAttention;
            consent.attention = Some(reason.chars().take(256).collect());
            consent.scheduled_at_unix = 0;
            consent.scheduled_job_id.clear();
            self.save_auto_renew_consent(exposure_id, &consent)?;
        }
        Ok(())
    }

    pub(crate) fn has_auto_renew_consents(&self) -> Result<bool> {
        Ok(!self.store()?.list(PCP_AUTO_RENEW_NAMESPACE)?.is_empty())
    }

    pub(crate) fn auto_renew_statuses(&self) -> Result<Vec<PcpAutoRenewalStatus>> {
        let entries = self.store()?.list(PCP_AUTO_RENEW_NAMESPACE)?;
        if entries.len() > MAX_EXPOSURES {
            bail!("PCP auto-renew consent inventory exceeds its limit")
        }
        let now = unix_time_seconds();
        let mut statuses = entries
            .into_iter()
            .map(|(exposure_id, raw)| {
                let consent: PcpAutoRenewConsent =
                    serde_json::from_str(&raw).context("decode PCP auto-renew consent")?;
                if consent.version != PCP_AUTO_RENEW_VERSION
                    || consent.mapping.exposure_id != exposure_id
                    || !portable_id(&exposure_id)
                {
                    bail!("stored PCP auto-renew consent is invalid")
                }
                Ok(PcpAutoRenewalStatus {
                    exposure_id,
                    lease_expires_at_unix: consent.lease_expires_at_unix,
                    consent_expires_at_unix: consent.consent_expires_at_unix,
                    scheduled_at_unix: consent.scheduled_at_unix,
                    state: if consent.state == PcpAutoRenewalState::NeedsAttention {
                        PcpAutoRenewalState::NeedsAttention
                    } else if consent.consent_expires_at_unix > now {
                        consent.state
                    } else {
                        PcpAutoRenewalState::ConsentExpired
                    },
                    attention: consent.attention,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        statuses.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        Ok(statuses)
    }

    pub(crate) fn confirmed_lease_expiration(&self, exposure_id: &str) -> Result<u64> {
        self.nat
            .lease_status()?
            .into_iter()
            .find(|status| status.exposure_id == exposure_id)
            .filter(|status| status.state == NatLeaseState::Active)
            .and_then(|status| status.expires_at_unix)
            .ok_or_else(|| anyhow!("PCP lease is not active with a confirmed expiry"))
    }

    pub(crate) fn renewal_time(
        lease_expiry: u64,
        consent_expiry: u64,
        now: u64,
    ) -> Result<Option<u64>> {
        let remaining = lease_expiry.saturating_sub(now);
        if !(MIN_PCP_AUTO_RENEW_LEASE_SECONDS..=MAX_PCP_LEASE_SECONDS).contains(&remaining) {
            bail!("PCP lease expiry is outside the automatic renewal window")
        }
        let run_at = lease_expiry
            .saturating_sub(PCP_RENEWAL_LEAD_SECONDS)
            .max(now.saturating_add(MIN_PCP_RENEWAL_DELAY_SECONDS));
        Ok((run_at < consent_expiry).then_some(run_at))
    }

    pub(crate) async fn enable_pcp_auto_renew(
        &self,
        input: serde_json::Value,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let request: PcpAutoRenewRequest = serde_json::from_value(input)?;
        if self.nat.id() != "router.pcp" {
            bail!("scheduled renewal is available only for the PCP provider")
        }
        if self.auto_renew_consent(&request.id)?.is_some() {
            bail!("PCP auto-renewal is already enabled for this exposure")
        }
        let mapping = self.current_active_forward(&request.id)?;
        let lease_expiry = self.confirmed_lease_expiration(&request.id)?;
        let now = unix_time_seconds();
        let consent_expiry = now.saturating_add(request.consent_seconds);
        let run_at = Self::renewal_time(lease_expiry, consent_expiry, now)?
            .ok_or_else(|| anyhow!("PCP lease does not expire before this consent ends"))?;
        let job_id = context
            .schedule_plugin_operation(PluginOperationScheduleRequest {
                plugin_id: "network.external-exposure".into(),
                operation_id: "renew_pcp".into(),
                input: serde_json::to_value(PcpAutoRenewJobInput {
                    id: request.id.clone(),
                    provider_scope: self.nat.renewal_scope(),
                    mapping: mapping.clone(),
                    lease_expires_at_unix: lease_expiry,
                    consent_expires_at_unix: consent_expiry,
                })?,
                run_at_unix: run_at,
            })
            .await?;
        let consent = PcpAutoRenewConsent {
            version: PCP_AUTO_RENEW_VERSION,
            owner_id: context.subject.id.to_string(),
            provider_scope: self.nat.renewal_scope(),
            mapping,
            lease_expires_at_unix: lease_expiry,
            consent_expires_at_unix: consent_expiry,
            scheduled_at_unix: run_at,
            scheduled_job_id: job_id.clone(),
            state: PcpAutoRenewalState::Scheduled,
            attention: None,
        };
        if let Err(error) = self.save_auto_renew_consent(&request.id, &consent) {
            let _ = context.cancel_scheduled_plugin_operation(&job_id).await;
            return Err(error);
        }
        Ok(serde_json::json!({
            "enabled": true,
            "id": request.id,
            "lease_expires_at_unix": lease_expiry,
            "consent_expires_at_unix": consent_expiry,
        }))
    }

    pub(crate) async fn disable_pcp_auto_renew(
        &self,
        input: serde_json::Value,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("id is required"))?;
        let consent = self
            .auto_renew_consent(id)?
            .ok_or_else(|| anyhow!("PCP auto-renew consent does not exist"))?;
        if consent.owner_id != context.subject.id.to_string() {
            bail!("only the user who granted PCP auto-renew consent may revoke it")
        }
        // Delete durable consent first: a worker racing with cancellation will fail closed before
        // it contacts the router.
        self.delete_auto_renew_consent(id)?;
        let cancelled = !consent.scheduled_job_id.is_empty()
            && context
                .cancel_scheduled_plugin_operation(&consent.scheduled_job_id)
                .await
                .is_ok();
        Ok(serde_json::json!({"revoked":true,"job_cancelled":cancelled}))
    }

    pub(crate) async fn renew_pcp(
        &self,
        input: serde_json::Value,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let request: PcpAutoRenewJobInput = serde_json::from_value(input)?;
        let Some(mut consent) = self.auto_renew_consent(&request.id)? else {
            bail!("PCP renewal consent was revoked")
        };
        let now = unix_time_seconds();
        if consent.owner_id != context.subject.id.to_string() {
            bail!("scheduled PCP renewal owner does not match its consent")
        }
        if consent.state != PcpAutoRenewalState::Scheduled {
            bail!("PCP renewal consent is not in the scheduled state")
        }
        if now >= consent.consent_expires_at_unix {
            consent.state = PcpAutoRenewalState::ConsentExpired;
            consent.scheduled_at_unix = 0;
            consent.scheduled_job_id.clear();
            self.save_auto_renew_consent(&request.id, &consent)?;
            bail!("PCP renewal consent has expired")
        }
        if self.nat.id() != "router.pcp"
            || consent.provider_scope != self.nat.renewal_scope()
            || consent.provider_scope != request.provider_scope
            || consent.mapping != request.mapping
            || consent.lease_expires_at_unix != request.lease_expires_at_unix
            || consent.consent_expires_at_unix != request.consent_expires_at_unix
        {
            self.mark_auto_renew_attention(&request.id, "Provider or scheduled consent changed")?;
            bail!("PCP renewal consent no longer matches this job")
        }
        let current_mapping = match self.current_active_forward(&request.id) {
            Ok(mapping) => mapping,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "Published mapping is no longer active",
                )?;
                return Err(error.context("PCP publication changed; renewal consent revoked"));
            }
        };
        let current_expiry = match self.confirmed_lease_expiration(&request.id) {
            Ok(expiry) => expiry,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "PCP lease state is no longer confirmed",
                )?;
                return Err(
                    error.context("PCP lease state is no longer confirmed; consent revoked")
                );
            }
        };
        if current_mapping != consent.mapping || current_expiry != consent.lease_expires_at_unix {
            self.mark_auto_renew_attention(&request.id, "Mapping or confirmed lease changed")?;
            bail!("PCP mapping or lease changed; automatic renewal consent was revoked")
        }
        let allowed = context
            .can(
                &format!("external-exposure:{}", request.id),
                "network.exposure.apply",
            )
            .await;
        if !matches!(allowed, Ok(true)) {
            self.mark_auto_renew_attention(&request.id, "Current policy denied renewal")?;
            bail!("current policy denies PCP renewal")
        }
        let renewed = match self.nat.renew_one(consent.mapping.clone()).await {
            Ok(renewed) => renewed,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "PCP renewal failed; lease needs reconciliation",
                )?;
                return Err(error.context("PCP renewal failed; automatic renewal consent revoked"));
            }
        };
        if renewed.exposure_id != request.id
            || renewed.state != NatLeaseState::Active
            || renewed.expires_at_unix.is_none()
        {
            self.mark_auto_renew_attention(&request.id, "Provider returned an unconfirmed lease")?;
            bail!("PCP provider returned an invalid renewed lease; consent was revoked")
        }
        let new_expiry = renewed.expires_at_unix.expect("validated as present");
        let next_run = match Self::renewal_time(
            new_expiry,
            consent.consent_expires_at_unix,
            unix_time_seconds(),
        ) {
            Ok(next_run) => next_run,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "Renewed lease is outside policy bounds",
                )?;
                return Err(error.context("renewed PCP lease is outside policy; consent revoked"));
            }
        };
        let Some(next_run) = next_run else {
            consent.state = PcpAutoRenewalState::ConsentExpired;
            consent.scheduled_at_unix = 0;
            consent.scheduled_job_id.clear();
            self.save_auto_renew_consent(&request.id, &consent)?;
            return Ok(serde_json::json!({"renewed":true,"scheduled":false}));
        };
        consent.lease_expires_at_unix = new_expiry;
        let next_job_id = match context
            .schedule_plugin_operation(PluginOperationScheduleRequest {
                plugin_id: "network.external-exposure".into(),
                operation_id: "renew_pcp".into(),
                input: serde_json::to_value(PcpAutoRenewJobInput {
                    id: request.id.clone(),
                    provider_scope: consent.provider_scope.clone(),
                    mapping: consent.mapping.clone(),
                    lease_expires_at_unix: new_expiry,
                    consent_expires_at_unix: consent.consent_expires_at_unix,
                })?,
                run_at_unix: next_run,
            })
            .await
        {
            Ok(job_id) => job_id,
            Err(error) => {
                self.mark_auto_renew_attention(
                    &request.id,
                    "Could not schedule the next PCP renewal",
                )?;
                return Err(error.context("could not schedule next PCP renewal; consent revoked"));
            }
        };
        consent.scheduled_job_id = next_job_id.clone();
        consent.scheduled_at_unix = next_run;
        consent.state = PcpAutoRenewalState::Scheduled;
        consent.attention = None;
        if let Err(error) = self.save_auto_renew_consent(&request.id, &consent) {
            let _ = context
                .cancel_scheduled_plugin_operation(&next_job_id)
                .await;
            let _ = self.mark_auto_renew_attention(
                &request.id,
                "Could not persist the next PCP renewal job",
            );
            return Err(error);
        }
        Ok(serde_json::json!({
            "renewed": true,
            "scheduled": true,
            "lease_expires_at_unix": new_expiry,
        }))
    }

    pub(crate) fn current_active_forward(&self, exposure_id: &str) -> Result<PortForward> {
        self.plan()?
            .port_forwards
            .into_iter()
            .find(|forward| forward.exposure_id == exposure_id)
            .ok_or_else(|| anyhow!("exposure is not currently active for external HTTPS"))
    }

    pub(crate) fn preflight_target(
        &self,
        input: &serde_json::Value,
    ) -> Result<(ExternalExposure, Publication)> {
        let object = input
            .as_object()
            .ok_or_else(|| anyhow!("external exposure input must be an object"))?;
        if object.len() == 1 && object.contains_key("id") {
            let id = input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("id is required"))?;
            if !portable_id(id) {
                bail!("external exposure identifier is invalid")
            }
            let exposure = self
                .list()?
                .into_iter()
                .find(|item| item.id == id)
                .ok_or_else(|| anyhow!("external exposure does not exist"))?;
            let publication = load_publications(&self.store()?)?
                .into_iter()
                .find(|item| item.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            return Ok((exposure, publication));
        }
        let request: ExternalExposurePreflight = serde_json::from_value(input.clone())?;
        validate(&request.exposure)?;
        if !portable_id(&request.publication.id)
            || request.publication.id != request.exposure.publication_id
            || request.publication.hostname != request.exposure.hostname
            || !publication_binding_matches(&request.exposure, &request.publication)?
            || request.publication.upstream_port == 0
            || !matches!(
                request.publication.provider_id.as_deref(),
                Some("vpn.reverse-proxy.caddy" | "vpn.reverse-proxy.traefik")
            )
        {
            bail!("external exposure preflight does not match a supported proxy publication")
        }
        Ok((request.exposure, request.publication))
    }

    pub(crate) async fn replace_compose_proxy_state(
        &self,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let mut request: ComposeProxyStateReplacement = serde_json::from_value(input)?;
        validate_compose_proxy_state_replacement(&mut request)?;

        // One operation resource is checked by the API dispatcher. Recheck every route and
        // exposure in the batch here so the atomic state transaction never broadens ACLs from
        // one authorized route to its siblings.
        let _operation_guard = self.operation_gate.lock().await;
        let route_ids = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for id in route_ids {
            if !context
                .revalidate(&format!("proxy:{id}"), "proxy.manage")
                .await?
            {
                bail!("proxy route {id} is not authorized for Compose reconciliation")
            }
        }
        let exposure_ids = request
            .expected_exposures
            .iter()
            .chain(&request.exposures)
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for id in exposure_ids {
            if !context
                .revalidate(
                    &format!("external-exposure:{id}"),
                    "network.exposure.manage",
                )
                .await?
            {
                bail!("external exposure {id} is not authorized for Compose reconciliation")
            }
        }

        if !request.expected_publications.is_empty() || !request.expected_exposures.is_empty() {
            return self
                .replace_existing_compose_proxy_state(request, context)
                .await;
        }
        let vpn_only_routes = request.exposures.is_empty();
        let exposure_publications = request
            .exposures
            .iter()
            .map(|exposure| exposure.publication_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let route_providers = request
            .publications
            .iter()
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let exposure_providers = request
            .publications
            .iter()
            .filter(|publication| exposure_publications.contains(publication.id.as_str()))
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose exposure route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        if !vpn_only_routes && route_providers != exposure_providers {
            bail!(
                "each Compose proxy provider must own at least one external exposure in this coordinated apply"
            )
        }
        if request
            .publications
            .iter()
            .any(|publication| publication.mode != ExposureMode::VpnOnly)
        {
            bail!("new Compose routes must start VPN-only before provider activation")
        }

        let state = self.store()?;
        let recovery = ComposeRecoveryRecord {
            version: 1,
            phase: "prepared".into(),
            request: request.clone(),
        };
        // Write ahead before the route/exposure state transaction. If the daemon exits at any
        // subsequent point, the next administrator session can inspect and compensate the exact
        // request instead of assuming the providers and SQLite committed together.
        write_compose_recovery(&state, &recovery)?;
        replace_compose_proxy_state_transaction(
            &state,
            &request.app_id,
            &request.expected_publications,
            &request.publications,
            &request.expected_exposures,
            &request.exposures,
        )?;
        update_compose_recovery(&state, "state_saved")?;

        // Build one plan for the entire exposure set, then validate every provider against that
        // same plan before the first external side effect. The stored routes are still VPN-only.
        let external_exposure_ids = request
            .exposures
            .iter()
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let preflight = async {
            if vpn_only_routes {
                for provider in &route_providers {
                    self.integration
                        .preflight_proxy_provider(provider, context.clone())
                        .await?;
                }
                return Ok::<_, anyhow::Error>((Vec::new(), Vec::new()));
            }
            let (desired_forwards, desired_firewall) =
                self.provider_plan_with_enabled_exposures(&external_exposure_ids)?;
            self.firewall.preflight(&desired_firewall).await?;
            for exposure in &request.exposures {
                let publication = request
                    .publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
                    .ok_or_else(|| {
                        anyhow!("Compose exposure does not reference a requested route")
                    })?;
                let desired_publication = external_publication(exposure, publication);
                self.integration
                    .preflight(
                        exposure,
                        &desired_publication,
                        desired_forwards.clone(),
                        desired_firewall.clone(),
                        context.clone(),
                    )
                    .await?;
            }
            Ok::<_, anyhow::Error>((desired_forwards, desired_firewall))
        }
        .await;
        let (desired_forwards, desired_firewall) = match preflight {
            Ok(plan) => plan,
            Err(preflight_error) => {
                if let Err(rollback_error) = replace_compose_proxy_state_transaction(
                    &state,
                    &request.app_id,
                    &request.publications,
                    &request.expected_publications,
                    &request.exposures,
                    &request.expected_exposures,
                ) {
                    let _ = update_compose_recovery(&state, "needs_recovery");
                    bail!(
                        "Compose provider preflight failed: {preflight_error:#}; conditional state rollback failed: {rollback_error:#}"
                    )
                }
                clear_compose_recovery(&state, &recovery)?;
                return Err(preflight_error);
            }
        };

        update_compose_recovery(&state, "provider_apply_started")?;
        let mut attempted = Vec::new();
        let mut apply_error = None;
        if vpn_only_routes {
            for provider in &route_providers {
                update_compose_recovery(&state, &format!("applying:{provider}"))?;
                let result = self
                    .integration
                    .apply_proxy_provider(provider, context.clone())
                    .await;
                if let Err(error) = result {
                    apply_error = Some(error);
                    break;
                }
            }
        } else {
            for exposure in &request.exposures {
                update_compose_recovery(&state, &format!("applying:{}", exposure.id))?;
                attempted.push(exposure.clone());
                let result = async {
                    let previous_forwards = self.nat_forwards(None)?;
                    let previous_firewall = self.plan()?.firewall_bindings;
                    self.integration
                        .apply(
                            exposure,
                            previous_forwards,
                            desired_forwards.clone(),
                            previous_firewall,
                            desired_firewall.clone(),
                            context.clone(),
                        )
                        .await
                }
                .await;
                if let Err(error) = result {
                    apply_error = Some(error);
                    break;
                }
            }
        }

        if let Some(apply_error) = apply_error {
            update_compose_recovery(&state, "compensating")?;
            let mut rollback_errors = Vec::new();
            for exposure in attempted.iter().rev() {
                let result = async {
                    let previous_forwards = self.nat_forwards(None)?;
                    let previous_firewall = self.plan()?.firewall_bindings;
                    let desired_forwards = self.nat_forwards(Some((exposure, false)))?;
                    let desired_firewall = self.firewall_bindings_with_override(exposure, false)?;
                    self.integration
                        .disable(
                            exposure,
                            previous_forwards,
                            desired_forwards,
                            previous_firewall,
                            desired_firewall,
                            context.clone(),
                        )
                        .await
                }
                .await;
                if let Err(error) = result {
                    rollback_errors.push(format!("disable {}: {error:#}", exposure.id));
                }
            }
            if rollback_errors.is_empty() {
                if let Err(error) = replace_compose_proxy_state_transaction(
                    &state,
                    &request.app_id,
                    &request.publications,
                    &request.expected_publications,
                    &request.exposures,
                    &request.expected_exposures,
                ) {
                    rollback_errors.push(format!("conditional state rollback: {error:#}"));
                } else if let Err(error) = update_compose_recovery(&state, "state_rolled_back") {
                    rollback_errors.push(format!("journal state update: {error:#}"));
                }
            }
            if rollback_errors.is_empty() {
                for provider in route_providers {
                    if let Err(error) = self
                        .integration
                        .apply_proxy_provider(provider, context.clone())
                        .await
                    {
                        rollback_errors.push(format!("restore provider {provider}: {error:#}"));
                    }
                }
            }
            if rollback_errors.is_empty() {
                clear_compose_recovery(&state, &recovery)?;
                return Err(apply_error);
            }
            let _ = update_compose_recovery(&state, "needs_recovery");
            bail!(
                "Compose provider apply failed: {apply_error:#}; compensation incomplete: {}",
                rollback_errors.join("; ")
            )
        }

        let active_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        update_compose_recovery(&state, "providers_applied")?;
        clear_compose_recovery(&state, &recovery)?;
        Ok(serde_json::json!({
            "app_id": request.app_id,
            "publications": active_publications,
            "exposures": request.exposures,
            "providers_applied": true,
        }))
    }

    pub(crate) async fn replace_existing_compose_proxy_state(
        &self,
        request: ComposeProxyStateReplacement,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let state = self.store()?;
        let staged_publications = staged_compose_publications(&request)?;
        let expected_active_ids = request
            .expected_exposures
            .iter()
            .filter(|exposure| {
                request.expected_publications.iter().any(|publication| {
                    publication.id == exposure.publication_id
                        && publication.mode == ExposureMode::ExternalTls
                })
            })
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if expected_active_ids.len() != request.expected_exposures.len() {
            bail!("Compose expected exposures must match active external proxy routes")
        }
        let desired_route_providers = request
            .publications
            .iter()
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let desired_exposure_providers = request
            .exposures
            .iter()
            .map(|exposure| {
                request
                    .publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
                    .and_then(|publication| publication.provider_id.as_deref())
                    .ok_or_else(|| anyhow!("Compose exposure route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        if !request.exposures.is_empty() && desired_route_providers != desired_exposure_providers {
            bail!(
                "each Compose proxy provider must own an external exposure in this coordinated replacement"
            )
        }
        let desired_active_ids = request
            .exposures
            .iter()
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let provider_ids = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .map(|publication| {
                publication
                    .provider_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Compose route must name its proxy provider"))
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;

        // Preflight both halves before changing the stored route snapshot. Old public routes are
        // explicitly checked for disable, while new publications are checked for their final
        // external state. No DNS/NAT/firewall mutation happens in these calls.
        for provider in &provider_ids {
            self.integration
                .preflight_proxy_provider(provider, context.clone())
                .await?;
        }
        let (disabled_forwards, disabled_firewall) = self.provider_plan_for_compose_state(
            &request.app_id,
            &request.expected_publications,
            &request.expected_exposures,
            &std::collections::BTreeSet::new(),
        )?;
        for exposure in &request.expected_exposures {
            self.integration
                .preflight_disable(
                    exposure,
                    disabled_forwards.clone(),
                    disabled_firewall.clone(),
                    context.clone(),
                )
                .await?;
        }
        if !request.exposures.is_empty() {
            let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.publications,
                &request.exposures,
                &desired_active_ids,
            )?;
            self.firewall.preflight(&desired_firewall).await?;
            for exposure in &request.exposures {
                let publication = request
                    .publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
                    .ok_or_else(|| {
                        anyhow!("Compose exposure does not reference a requested route")
                    })?;
                self.integration
                    .preflight(
                        exposure,
                        &external_publication(exposure, publication),
                        desired_forwards.clone(),
                        desired_firewall.clone(),
                        context.clone(),
                    )
                    .await?;
            }
        }
        preflight_compose_replacement_constraints(&state, &request)?;

        let recovery = ComposeRecoveryRecord {
            version: 1,
            phase: "prepared".into(),
            request: request.clone(),
        };
        write_compose_recovery(&state, &recovery)?;
        if let Err(error) = replace_compose_proxy_state_transaction(
            &state,
            &request.app_id,
            &request.expected_publications,
            &staged_publications,
            &request.expected_exposures,
            &request.expected_exposures,
        ) {
            clear_compose_recovery(&state, &recovery)?;
            return Err(error);
        }
        update_compose_recovery(&state, "state_staged")?;

        let apply_result = async {
            let mut disabled_ids = std::collections::BTreeSet::new();
            for exposure in request.expected_exposures.iter().rev() {
                update_compose_recovery(&state, &format!("disabling:{}", exposure.id))?;
                let previous_ids = expected_active_ids
                    .difference(&disabled_ids)
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                let mut desired_ids = previous_ids.clone();
                desired_ids.remove(exposure.id.as_str());
                let (previous_forwards, previous_firewall) = self.provider_plan_for_compose_state(
                    &request.app_id,
                    &request.expected_publications,
                    &request.expected_exposures,
                    &previous_ids,
                )?;
                let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                    &request.app_id,
                    &request.expected_publications,
                    &request.expected_exposures,
                    &desired_ids,
                )?;
                disabled_ids.insert(exposure.id.as_str());
                self.integration
                    .disable(
                        exposure,
                        previous_forwards,
                        desired_forwards,
                        previous_firewall,
                        desired_firewall,
                        context.clone(),
                    )
                    .await?;
            }

            replace_compose_proxy_state_transaction(
                &state,
                &request.app_id,
                &staged_publications,
                &request.publications,
                &request.expected_exposures,
                &request.exposures,
            )?;
            update_compose_recovery(&state, "state_replaced")?;

            let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.publications,
                &request.exposures,
                &desired_active_ids,
            )?;
            let mut applied_ids = std::collections::BTreeSet::new();
            for exposure in &request.exposures {
                update_compose_recovery(&state, &format!("applying:{}", exposure.id))?;
                let (previous_forwards, previous_firewall) = self.provider_plan_for_compose_state(
                    &request.app_id,
                    &request.publications,
                    &request.exposures,
                    &applied_ids,
                )?;
                applied_ids.insert(exposure.id.as_str());
                self.integration
                    .apply(
                        exposure,
                        previous_forwards,
                        desired_forwards.clone(),
                        previous_firewall,
                        desired_firewall.clone(),
                        context.clone(),
                    )
                    .await?;
            }
            // Reconcile every adapter from the final complete route set. This clears staged
            // VPN-only copies from a removed route's former provider when an app switches from,
            // for example, Caddy to Traefik.
            for provider in &provider_ids {
                self.integration
                    .apply_proxy_provider(provider, context.clone())
                    .await?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;

        if let Err(error) = apply_result {
            let rollback = self
                .restore_compose_proxy_replacement(&recovery, &context)
                .await;
            return match rollback {
                Ok(()) => Err(error),
                Err(rollback_error) => {
                    let _ = update_compose_recovery(&state, "needs_recovery");
                    bail!(
                        "Compose replacement failed: {error:#}; compensation incomplete: {rollback_error:#}"
                    )
                }
            };
        }

        let active_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        update_compose_recovery(&state, "providers_applied")?;
        clear_compose_recovery(&state, &recovery)?;
        Ok(serde_json::json!({
            "app_id": request.app_id,
            "publications": active_publications,
            "exposures": request.exposures,
            "providers_applied": true,
            "replaced": true,
        }))
    }

    pub(crate) async fn restore_compose_proxy_replacement(
        &self,
        recovery: &ComposeRecoveryRecord,
        context: &InvocationContext,
    ) -> Result<()> {
        let request = &recovery.request;
        let state = self.store()?;
        let staged = staged_compose_publications(request)?;
        let scoped_ids = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let current_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        let current_exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| scoped_ids.contains(exposure.publication_id.as_str()))
            .collect::<Vec<_>>();
        let is_expected = current_publications == request.expected_publications
            && current_exposures == request.expected_exposures;
        let is_staged =
            current_publications == staged && current_exposures == request.expected_exposures;
        let is_desired = current_exposures == request.exposures
            && compose_desired_state_matches(
                &current_publications,
                &request.publications,
                &request.exposures,
            );
        if !is_expected && !is_staged && !is_desired {
            bail!("Compose replacement recovery is blocked because route or exposure state changed")
        }

        if is_desired {
            for exposure in request.exposures.iter().rev() {
                let current = load_publications(&state)?;
                let is_active = current.iter().any(|publication| {
                    publication.id == exposure.publication_id
                        && publication.mode == ExposureMode::ExternalTls
                });
                if !is_active {
                    continue;
                }
                let previous_forwards = self.nat_forwards(None)?;
                let previous_firewall = self.plan()?.firewall_bindings;
                let desired_forwards = self.nat_forwards(Some((exposure, false)))?;
                let desired_firewall = self.firewall_bindings_with_override(exposure, false)?;
                self.integration
                    .disable(
                        exposure,
                        previous_forwards,
                        desired_forwards,
                        previous_firewall,
                        desired_firewall,
                        context.clone(),
                    )
                    .await?;
            }
        }

        let current_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == request.app_id)
            .collect::<Vec<_>>();
        let current_exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| scoped_ids.contains(exposure.publication_id.as_str()))
            .collect::<Vec<_>>();
        if current_publications != request.expected_publications
            || current_exposures != request.expected_exposures
        {
            let expected_current = if is_staged {
                &staged
            } else {
                &request.publications
            };
            let current_exposure_snapshot = if is_staged {
                &request.expected_exposures
            } else {
                &request.exposures
            };
            replace_compose_proxy_state_transaction(
                &state,
                &request.app_id,
                expected_current,
                &request.expected_publications,
                current_exposure_snapshot,
                &request.expected_exposures,
            )?;
        }

        let expected_active_ids = request
            .expected_exposures
            .iter()
            .filter(|exposure| {
                request.expected_publications.iter().any(|publication| {
                    publication.id == exposure.publication_id
                        && publication.mode == ExposureMode::ExternalTls
                })
            })
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let mut restored_ids = std::collections::BTreeSet::new();
        for exposure in &request.expected_exposures {
            if !expected_active_ids.contains(exposure.id.as_str()) {
                continue;
            }
            let mut next_ids = restored_ids.clone();
            next_ids.insert(exposure.id.as_str());
            let (previous_forwards, previous_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.expected_publications,
                &request.expected_exposures,
                &restored_ids,
            )?;
            let (desired_forwards, desired_firewall) = self.provider_plan_for_compose_state(
                &request.app_id,
                &request.expected_publications,
                &request.expected_exposures,
                &next_ids,
            )?;
            self.integration
                .apply(
                    exposure,
                    previous_forwards,
                    desired_forwards,
                    previous_firewall,
                    desired_firewall,
                    context.clone(),
                )
                .await?;
            restored_ids = next_ids;
        }
        let providers = request
            .expected_publications
            .iter()
            .chain(&request.publications)
            .filter_map(|publication| publication.provider_id.as_deref())
            .collect::<std::collections::BTreeSet<_>>();
        for provider in providers {
            self.integration
                .apply_proxy_provider(provider, context.clone())
                .await?;
        }
        clear_compose_recovery(&state, recovery)
    }

    pub(crate) async fn recover_compose_proxy_state(
        &self,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let _operation_guard = self.operation_gate.lock().await;
        let state = self.store()?;
        let mut recovery = load_compose_recovery(&state)?
            .ok_or_else(|| anyhow!("there is no pending Compose provider recovery"))?;
        for id in recovery
            .request
            .expected_publications
            .iter()
            .chain(&recovery.request.publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if !context
                .revalidate(&format!("proxy:{id}"), "proxy.manage")
                .await?
            {
                bail!("proxy route {id} is not authorized for Compose recovery")
            }
        }
        for id in recovery
            .request
            .expected_exposures
            .iter()
            .chain(&recovery.request.exposures)
            .map(|exposure| exposure.id.as_str())
            .collect::<std::collections::BTreeSet<_>>()
        {
            if !context
                .revalidate(
                    &format!("external-exposure:{id}"),
                    "network.exposure.manage",
                )
                .await?
            {
                bail!("external exposure {id} is not authorized for Compose recovery")
            }
        }

        if !recovery.request.expected_publications.is_empty()
            || !recovery.request.expected_exposures.is_empty()
        {
            let phase = recovery.phase.clone();
            self.restore_compose_proxy_replacement(&recovery, context)
                .await?;
            return Ok(serde_json::json!({
                "app_id": recovery.request.app_id,
                "recovered": true,
                "phase": phase,
                "state_restored": true,
            }));
        }

        let current_publications = load_publications(&state)?
            .into_iter()
            .filter(|publication| publication.app_id == recovery.request.app_id)
            .collect::<Vec<_>>();
        let scoped_publication_ids = recovery
            .request
            .publications
            .iter()
            .chain(&recovery.request.expected_publications)
            .map(|publication| publication.id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let current_exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| scoped_publication_ids.contains(exposure.publication_id.as_str()))
            .collect::<Vec<_>>();
        let desired_state_is_current = current_publications == recovery.request.publications
            && current_exposures == recovery.request.exposures;
        let previous_state_is_current = current_publications
            == recovery.request.expected_publications
            && current_exposures == recovery.request.expected_exposures;
        if !desired_state_is_current && !previous_state_is_current {
            recovery.phase = "needs_operator_review_state_changed".into();
            state.put(
                COMPOSE_RECOVERY_NAMESPACE,
                COMPOSE_RECOVERY_KEY,
                &serde_json::to_string(&recovery)?,
            )?;
            bail!(
                "Compose recovery is blocked because routes or exposures changed after the journal was written"
            )
        }

        recovery.phase = "recovering".into();
        state.put(
            COMPOSE_RECOVERY_NAMESPACE,
            COMPOSE_RECOVERY_KEY,
            &serde_json::to_string(&recovery)?,
        )?;
        if desired_state_is_current {
            for exposure in recovery.request.exposures.iter().rev() {
                let previous_forwards = self.nat_forwards(None)?;
                let previous_firewall = self.plan()?.firewall_bindings;
                let desired_forwards = self.nat_forwards(Some((exposure, false)))?;
                let desired_firewall = self.firewall_bindings_with_override(exposure, false)?;
                self.integration
                    .disable(
                        exposure,
                        previous_forwards,
                        desired_forwards,
                        previous_firewall,
                        desired_firewall,
                        context.clone(),
                    )
                    .await?;
            }
            replace_compose_proxy_state_transaction(
                &state,
                &recovery.request.app_id,
                &recovery.request.publications,
                &recovery.request.expected_publications,
                &recovery.request.exposures,
                &recovery.request.expected_exposures,
            )?;
        }

        let providers = recovery
            .request
            .publications
            .iter()
            .chain(&recovery.request.expected_publications)
            .filter_map(|publication| publication.provider_id.as_deref())
            .collect::<std::collections::BTreeSet<_>>();
        for provider in providers {
            self.integration
                .apply_proxy_provider(provider, context.clone())
                .await?;
        }
        clear_compose_recovery(&state, &recovery)?;
        Ok(serde_json::json!({
            "app_id": recovery.request.app_id,
            "recovered": true,
            "phase": recovery.phase,
            "state_restored": desired_state_is_current,
        }))
    }

    pub(crate) fn nat_forwards(
        &self,
        override_exposure: Option<(&ExternalExposure, bool)>,
    ) -> Result<Vec<PortForward>> {
        self.nat_forwards_with_publication(override_exposure, None)
    }

    pub(crate) fn nat_forwards_with_publication(
        &self,
        override_exposure: Option<(&ExternalExposure, bool)>,
        proposed_publication: Option<&Publication>,
    ) -> Result<Vec<PortForward>> {
        let mut exposures = self.list()?;
        if let Some((selected, _)) = override_exposure
            && !exposures.iter().any(|exposure| exposure.id == selected.id)
        {
            exposures.push(selected.clone());
        }
        let publications = load_publications(&self.store()?)?;
        let mut forwards = Vec::new();
        for exposure in exposures {
            let selected = override_exposure.filter(|(selected, _)| selected.id == exposure.id);
            let publication = if selected.is_some()
                && proposed_publication.is_some_and(|item| item.id == exposure.publication_id)
            {
                proposed_publication
            } else {
                publications
                    .iter()
                    .find(|publication| publication.id == exposure.publication_id)
            };
            let enabled = selected.map_or_else(
                || publication.is_some_and(|item| item.mode == ExposureMode::ExternalTls),
                |(_, enabled)| enabled,
            );
            if !enabled {
                continue;
            }
            let publication = publication.ok_or_else(|| {
                anyhow!("external exposure references a missing proxy publication")
            })?;
            let effective_publication = if selected.is_some() {
                external_publication(&exposure, publication)
            } else {
                publication.clone()
            };
            validate_matches(&exposure, &effective_publication)?;
            // IPv6 is routed directly to the assigned host address; PCP is IPv4-only and must
            // never be asked to create an IPv6 mapping.
            if exposure.public_address.is_ipv6() {
                continue;
            }
            forwards.push(PortForward {
                exposure_id: exposure.id,
                protocol: exposure.protocol,
                public_address: exposure.public_address,
                external_port: exposure.external_port,
                internal_address: exposure.proxy_address,
                internal_port: exposure.proxy_port,
            });
        }
        Ok(forwards)
    }

    pub(crate) fn plan(&self) -> Result<ExposurePlan> {
        let exposures = self.list()?;
        if exposures.len() > MAX_EXPOSURES {
            bail!("external exposure plan exceeds 128 entries")
        }
        let publications = load_publications(&self.store()?)?;
        let mut forwards = Vec::with_capacity(exposures.len());
        let mut firewall_bindings = Vec::with_capacity(exposures.len());
        let mut dns = Vec::with_capacity(exposures.len());
        let mut vpn_only_intents = 0;
        for exposure in exposures {
            let publication = publications
                .iter()
                .find(|p| p.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            // An exposure intent is configuration only. Keep VPN-only publications out of the
            // public NAT, firewall and DNS plan until the user explicitly applies the exposure.
            if publication.mode != ExposureMode::ExternalTls {
                vpn_only_intents += 1;
                continue;
            }
            validate_matches(&exposure, publication)?;
            if exposure.public_address.is_ipv4() {
                forwards.push(PortForward {
                    exposure_id: exposure.id.clone(),
                    protocol: exposure.protocol.clone(),
                    public_address: exposure.public_address,
                    external_port: exposure.external_port,
                    internal_address: exposure.proxy_address,
                    internal_port: exposure.proxy_port,
                });
            }
            firewall_bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
            dns.push(DnsTarget {
                hostname: exposure.hostname,
                record_type: if exposure.public_address.is_ipv4() {
                    "A"
                } else {
                    "AAAA"
                }
                .into(),
                value: exposure.public_address.to_string(),
            });
        }
        let mut notes = vec![
            "IPv4 exposures require the listed TCP HTTPS router forward; PCP applies IPv4 mappings only when explicitly enabled, otherwise configure them manually. IPv6 exposures bind the exact global address directly and never create NAT mappings.".into(),
            "The explicit apply operation writes the listed A/AAAA records to dns.core and synchronizes them through the configured public DNS provider.".into(),
            "Apply the matching host firewall rules only after confirming the proxy provider and exact destination address are configured.".into(),
            "An optional iptables or nftables provider stores only its managed rule set and the privileged helper restores it after distro firewall services on boot.".into(),
            "This plan does not open a host firewall port or change DNS by itself.".into(),
        ];
        if vpn_only_intents > 0 {
            notes.push(format!(
                "{vpn_only_intents} VPN-only exposure intent(s) are excluded from public NAT, firewall and DNS targets until explicitly applied."
            ));
        }
        Ok(ExposurePlan {
            nat_provider: self.nat.id().into(),
            firewall_provider: self.firewall.id().into(),
            public_dns_provider: self
                .integration
                .public_dns_provider_id()
                .unwrap_or_else(|| "dns.unconfigured".into()),
            nat_lease_status: self.nat.lease_status()?,
            pcp_auto_renewals: self.auto_renew_statuses()?,
            port_forwards: forwards,
            firewall_bindings,
            dns_targets: dns,
            notes,
        })
    }

    pub(crate) async fn plan_with_context(
        &self,
        context: &InvocationContext,
    ) -> Result<ExposurePlan> {
        let plan = self.plan()?;
        let now = unix_time_seconds();
        for status in &plan.pcp_auto_renewals {
            if status.state != PcpAutoRenewalState::Scheduled
                || status.scheduled_at_unix == 0
                || now
                    <= status
                        .scheduled_at_unix
                        .saturating_add(PCP_RENEWAL_COMPLETION_GRACE_SECONDS)
            {
                continue;
            }
            let Some(consent) = self.auto_renew_consent(&status.exposure_id)? else {
                continue;
            };
            if consent.owner_id != context.subject.id.to_string()
                || consent.state != PcpAutoRenewalState::Scheduled
                || consent.scheduled_job_id.is_empty()
            {
                continue;
            }
            let job_status = context
                .scheduled_plugin_operation_status(&consent.scheduled_job_id)
                .await?;
            let attention = match job_status {
                Some(
                    ScheduledPluginOperationStatus::Pending
                    | ScheduledPluginOperationStatus::Running,
                ) => None,
                Some(ScheduledPluginOperationStatus::Failed) => {
                    Some("Scheduled PCP renewal failed; reconcile the lease and re-enable consent")
                }
                Some(ScheduledPluginOperationStatus::Interrupted) => Some(
                    "Scheduled PCP renewal was interrupted; reconcile the lease and re-enable consent",
                ),
                Some(ScheduledPluginOperationStatus::Succeeded) => Some(
                    "Scheduled PCP renewal completed without updating its consent; reconcile and re-enable",
                ),
                None => Some(
                    "Scheduled PCP renewal is missing; reconcile the lease and re-enable consent",
                ),
            };
            if let Some(reason) = attention {
                self.mark_auto_renew_attention(&status.exposure_id, reason)?;
            }
        }
        let mut plan = self.plan()?;
        let owner_id = context.subject.id.to_string();
        let mut own_renewals = Vec::new();
        for status in plan.pcp_auto_renewals {
            if self
                .auto_renew_consent(&status.exposure_id)?
                .is_some_and(|consent| consent.owner_id == owner_id)
            {
                own_renewals.push(status);
            }
        }
        plan.pcp_auto_renewals = own_renewals;
        Ok(plan)
    }

    pub(crate) fn firewall_bindings_with_override(
        &self,
        exposure: &ExternalExposure,
        enabled: bool,
    ) -> Result<Vec<ExternalFirewallBinding>> {
        let mut bindings = self.plan()?.firewall_bindings;
        bindings.retain(|binding| binding.exposure_id != exposure.id);
        if enabled {
            bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
        }
        bindings.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        homekhelper_privileged::validate_external_firewall_bindings(&bindings)?;
        Ok(bindings)
    }

    pub(crate) fn provider_plan_with_enabled_exposures(
        &self,
        enabled_exposure_ids: &std::collections::BTreeSet<&str>,
    ) -> Result<(Vec<PortForward>, Vec<ExternalFirewallBinding>)> {
        let exposures = self.list()?;
        let publications = load_publications(&self.store()?)?;
        let mut forwards = Vec::new();
        let mut firewall_bindings = Vec::new();
        for exposure in exposures {
            let publication = publications
                .iter()
                .find(|publication| publication.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            let enabled = enabled_exposure_ids.contains(exposure.id.as_str())
                || publication.mode == ExposureMode::ExternalTls;
            if !enabled {
                continue;
            }
            let effective_publication = if enabled_exposure_ids.contains(exposure.id.as_str()) {
                external_publication(&exposure, publication)
            } else {
                publication.clone()
            };
            validate_matches(&exposure, &effective_publication)?;
            firewall_bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
            if exposure.public_address.is_ipv4() {
                forwards.push(PortForward {
                    exposure_id: exposure.id,
                    protocol: exposure.protocol,
                    public_address: exposure.public_address,
                    external_port: exposure.external_port,
                    internal_address: exposure.proxy_address,
                    internal_port: exposure.proxy_port,
                });
            }
        }
        forwards.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        firewall_bindings.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        homekhelper_privileged::validate_external_firewall_bindings(&firewall_bindings)?;
        Ok((forwards, firewall_bindings))
    }

    pub(crate) fn provider_plan_for_compose_state(
        &self,
        app_id: &str,
        app_publications: &[Publication],
        app_exposures: &[ExternalExposure],
        enabled_app_exposure_ids: &std::collections::BTreeSet<&str>,
    ) -> Result<(Vec<PortForward>, Vec<ExternalFirewallBinding>)> {
        let store = self.store()?;
        let app_route_ids = load_publications(&store)?
            .into_iter()
            .filter(|publication| publication.app_id == app_id)
            .chain(app_publications.iter().cloned())
            .map(|publication| publication.id)
            .collect::<std::collections::BTreeSet<_>>();
        let mut publications = load_publications(&store)?
            .into_iter()
            .filter(|publication| publication.app_id != app_id)
            .collect::<Vec<_>>();
        publications.extend(app_publications.iter().cloned());
        let mut exposures = self
            .list()?
            .into_iter()
            .filter(|exposure| !app_route_ids.contains(&exposure.publication_id))
            .collect::<Vec<_>>();
        exposures.extend(app_exposures.iter().cloned());

        let mut forwards = Vec::new();
        let mut firewall_bindings = Vec::new();
        for exposure in exposures {
            let publication = publications
                .iter()
                .find(|publication| publication.id == exposure.publication_id)
                .ok_or_else(|| {
                    anyhow!("external exposure references a missing proxy publication")
                })?;
            let app_owned = publication.app_id == app_id;
            let enabled = if app_owned {
                enabled_app_exposure_ids.contains(exposure.id.as_str())
            } else {
                publication.mode == ExposureMode::ExternalTls
            };
            if !enabled {
                continue;
            }
            let effective_publication = if app_owned {
                external_publication(&exposure, publication)
            } else {
                publication.clone()
            };
            validate_matches(&exposure, &effective_publication)?;
            firewall_bindings.push(ExternalFirewallBinding {
                exposure_id: exposure.id.clone(),
                address: exposure.proxy_address,
                port: exposure.proxy_port,
            });
            if exposure.public_address.is_ipv4() {
                forwards.push(PortForward {
                    exposure_id: exposure.id,
                    protocol: exposure.protocol,
                    public_address: exposure.public_address,
                    external_port: exposure.external_port,
                    internal_address: exposure.proxy_address,
                    internal_port: exposure.proxy_port,
                });
            }
        }
        forwards.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        firewall_bindings.sort_by(|left, right| left.exposure_id.cmp(&right.exposure_id));
        homekhelper_privileged::validate_external_firewall_bindings(&firewall_bindings)?;
        Ok((forwards, firewall_bindings))
    }
}
