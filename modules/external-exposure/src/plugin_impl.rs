//! Plugin impl.

use super::*;

#[async_trait]
impl Plugin for ExternalExposurePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "network.external-exposure".into(),
            name: "External exposure".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        if self.firewall.environment_override() {
            let selection = match self.firewall.id() {
                "linux.iptables" => FirewallProviderSelection::Iptables,
                "linux.nftables" => FirewallProviderSelection::Nftables,
                _ => bail!("environment override selected an unknown firewall provider"),
            };
            // Preserve the active backend as the starting point when an operator later removes
            // the environment override. Backend changes still require a successful empty-set
            // reconciliation recorded by rollback_firewall.
            context.state.put(
                FIREWALL_PROVIDER_NAMESPACE,
                FIREWALL_PROVIDER_KEY,
                selection.config_value(),
            )?;
        }
        *self
            .state
            .write()
            .map_err(|_| anyhow!("external exposure state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::WorkspacePage {
            workspace_id: "external".into(),
            workspace_title: "External access plan".into(),
            workspace_icon: "network".into(),
            route: "/network/external-exposure".into(),
            title: "External access plan".into(),
            icon: "globe".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation { id: "list".into(), title: "List external exposures".into(), description: "List reviewed external HTTPS exposure intents.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "list_compose_recoveries".into(), title: "Inspect interrupted Compose changes".into(), description: "Show any provider reconciliation left incomplete by a daemon restart. Pending changes block further external-access mutations until recovered.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "recover_compose_state".into(), title: "Recover interrupted Compose change".into(), description: "Revalidate route and exposure ACLs, disable the recorded external publication, restore the prior route set, and reapply its proxy provider.".into(), kind: OperationKind::Command, capability: "proxy.manage".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "replace_compose_state".into(), title: "Create Compose proxy state".into(), description: "Atomically save new VPN-only routes or publish new external HTTPS routes with write-ahead recovery and conditional provider compensation.".into(), kind: OperationKind::Command, capability: "proxy.manage".into(), input_example: serde_json::json!({"app_id":"photos","expected_publications":[],"publications":[{"id":"photos-public","app_id":"photos","provider_id":"vpn.reverse-proxy.caddy","hostname":"photos.example.net","bind_address":"192.168.1.10","upstream_port":2283,"mode":"vpn_only"}],"expected_exposures":[],"exposures":[]}) },
            PluginOperation { id: "upsert".into(), title: "Configure external exposure".into(), description: "Save an IPv4 router-forward or direct IPv6 HTTPS exposure. IPv6 requires its exact proxy address and a separate VPN fallback bind.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"8.8.8.8","proxy_address":"192.168.1.10","vpn_bind_address":null,"external_port":443,"proxy_port":443,"protocol":"tcp"}) },
            PluginOperation { id: "preflight_upsert".into(), title: "Check external exposure intent".into(), description: "Validate an external exposure intent without storing or publishing it.".into(), kind: OperationKind::Query, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"2606:4700::20","proxy_address":"2606:4700::20","vpn_bind_address":"fd00::10","external_port":443,"proxy_port":443,"protocol":"tcp"}) },
            PluginOperation { id: "remove".into(), title: "Remove external exposure".into(), description: "Remove one exposure intent.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "plan".into(), title: "Preview external exposure plan".into(), description: "Show IPv4 router forwards, direct IPv6 listener addresses, exact public DNS targets, and firewall bindings.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply_nat".into(), title: "Reconcile router mappings".into(), description: "Manually reconcile the complete reviewed port-forward set. PCP renewal can be scheduled only through a separate, bounded per-exposure consent.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "enable_pcp_auto_renew".into(), title: "Enable scheduled PCP renewal".into(), description: "Grant a bounded, exposure-specific consent for automatic PCP lease renewal. Requires fresh administrator step-up.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos","consent_seconds":86400}) },
            PluginOperation { id: "disable_pcp_auto_renew".into(), title: "Revoke scheduled PCP renewal".into(), description: "Revoke your consent and cancel its pending one-shot renewal job.".into(), kind: OperationKind::Command, capability: "network.exposure.manage".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "renew_pcp".into(), title: "Renew one PCP mapping".into(), description: "Renew exactly one previously consented PCP mapping; the scheduler rechecks current ACL and consent.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos","provider_scope":"router.pcp|gateway=192.168.1.1|client=192.168.1.20|owner=homekhelper","mapping":{"exposure_id":"photos","protocol":"tcp","public_address":"8.8.8.8","external_port":443,"internal_address":"192.168.1.10","internal_port":443},"lease_expires_at_unix":1893456000,"consent_expires_at_unix":1896048000}) },
            PluginOperation { id: "firewall_status".into(), title: "Host firewall provider".into(), description: "Show which Linux firewall provider is selected. Selecting a provider does not change host rules; use the separately elevated apply action after reviewing the plan.".into(), kind: OperationKind::Query, capability: "network.exposure.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "configure_firewall".into(), title: "Select host firewall provider".into(), description: "Choose disabled, iptables, or nftables for future external HTTPS rules. This saves the selection only. Before switching from an active backend, disable external publications and successfully reconcile its managed rules to empty.".into(), kind: OperationKind::Command, capability: "network.firewall.manage".into(), input_example: serde_json::json!({"provider":"nftables"}) },
            PluginOperation { id: "apply_firewall".into(), title: "Apply host firewall rules".into(), description: "Apply the exact private-address TCP 443 rules through the explicitly enabled Linux firewall provider.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "rollback_firewall".into(), title: "Remove managed host firewall rules".into(), description: "Remove only HomeKhelper-managed external HTTPS host firewall rules; administrator-owned rules remain untouched.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "apply".into(), title: "Publish external service".into(), description: "Apply the selected reverse-proxy publication, optional PCP mapping, and public DNS record through configured providers.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos"}) },
            PluginOperation { id: "preflight_apply".into(), title: "Check external publication access".into(), description: "Authorize and validate DNS, proxy, host firewall, and optional PCP providers before workload changes. External HTTPS is refused when its firewall provider is unavailable.".into(), kind: OperationKind::Query, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"exposure":{"id":"photos","publication_id":"photos-public","hostname":"photos.example.net","public_address":"8.8.8.8","proxy_address":"192.168.1.10","external_port":443,"proxy_port":443,"protocol":"tcp"},"publication":{"id":"photos-public","app_id":"photos","provider_id":"vpn.reverse-proxy.caddy","hostname":"photos.example.net","bind_address":"192.168.1.10","upstream_port":8080,"mode":"vpn_only"}}) },
            PluginOperation { id: "disable".into(), title: "Disable external service".into(), description: "Remove its optional PCP mapping and managed public DNS record, then return the proxy publication to VPN-only mode.".into(), kind: OperationKind::Command, capability: "network.exposure.apply".into(), input_example: serde_json::json!({"id":"photos"}) },
        ]
    }
    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        (operation == "configure_firewall").then(|| {
            serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["provider"],
                "properties": {
                    "provider": {
                        "type": "string",
                        "enum": ["disabled", "iptables", "nftables"],
                        "description": "Linux host firewall backend for HomeKhelper-managed external HTTPS rules."
                    }
                }
            })
        })
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "plan" | "firewall_status" | "apply_nat" | "apply_firewall"
            | "rollback_firewall"
                if input == &serde_json::json!({}) =>
            {
                Ok("plugin:network.external-exposure".into())
            }
            "configure_firewall" => {
                let provider = input
                    .get("provider")
                    .and_then(serde_json::Value::as_str)
                    .context("firewall provider is required")?;
                FirewallProviderSelection::parse(provider)?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("firewall provider selection contains unsupported fields")
                }
                Ok("plugin:network.external-exposure".into())
            }
            "list_compose_recoveries" if input == &serde_json::json!({}) => {
                Ok("plugin:network.external-exposure".into())
            }
            "recover_compose_state" if input == &serde_json::json!({}) => {
                let recovery = load_compose_recovery(&self.store()?)?
                    .ok_or_else(|| anyhow!("there is no pending Compose provider recovery"))?;
                recovery
                    .request
                    .publications
                    .first()
                    .or_else(|| recovery.request.expected_publications.first())
                    .map(|publication| format!("proxy:{}", publication.id))
                    .ok_or_else(|| anyhow!("Compose recovery journal contains no proxy route"))
            }
            "replace_compose_state" => {
                let mut request: ComposeProxyStateReplacement =
                    serde_json::from_value(input.clone())?;
                validate_compose_proxy_state_replacement(&mut request)?;
                request
                    .expected_publications
                    .first()
                    .or_else(|| request.publications.first())
                    .map(|publication| format!("proxy:{}", publication.id))
                    .ok_or_else(|| anyhow!("Compose proxy reconciliation must include at least one current or desired route"))
            }
            "enable_pcp_auto_renew" => {
                let request: PcpAutoRenewRequest = serde_json::from_value(input.clone())?;
                if !portable_id(&request.id)
                    || input.as_object().is_none_or(|object| object.len() != 2)
                    || !(MIN_PCP_AUTO_RENEW_CONSENT_SECONDS..=MAX_PCP_AUTO_RENEW_CONSENT_SECONDS)
                        .contains(&request.consent_seconds)
                {
                    bail!("PCP auto-renew consent request is invalid")
                }
                Ok(format!("external-exposure:{}", request.id))
            }
            "disable_pcp_auto_renew" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) || input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("PCP auto-renew exposure identifier is invalid")
                }
                Ok(format!("external-exposure:{id}"))
            }
            "renew_pcp" => {
                let request: PcpAutoRenewJobInput = serde_json::from_value(input.clone())?;
                if !portable_id(&request.id)
                    || request.provider_scope.is_empty()
                    || request.provider_scope.len() > 256
                    || !request.provider_scope.is_ascii()
                    || request
                        .provider_scope
                        .bytes()
                        .any(|byte| byte.is_ascii_control())
                    || request.mapping.exposure_id != request.id
                    || input.as_object().is_none_or(|object| object.len() != 5)
                {
                    bail!("PCP renewal job input is invalid")
                }
                Ok(format!("external-exposure:{}", request.id))
            }
            "apply" | "disable" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) || input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("external exposure identifier is invalid")
                }
                Ok(format!("external-exposure:{id}"))
            }
            "preflight_apply" => {
                if let Some(id) = input.get("id").and_then(|value| value.as_str())
                    && input.as_object().is_some_and(|object| object.len() == 1)
                {
                    if !portable_id(id) {
                        bail!("external exposure identifier is invalid")
                    }
                    return Ok(format!("external-exposure:{id}"));
                }
                let request: ExternalExposurePreflight = serde_json::from_value(input.clone())?;
                validate(&request.exposure)?;
                if !portable_id(&request.publication.id)
                    || request.publication.id != request.exposure.publication_id
                {
                    bail!("external exposure preflight does not match its proxy publication")
                }
                Ok(format!("external-exposure:{}", request.exposure.id))
            }
            "upsert" | "preflight_upsert" => {
                let item: ExternalExposure = serde_json::from_value(input.clone())?;
                validate(&item)?;
                Ok(format!("external-exposure:{}", item.id))
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) {
                    bail!("external exposure identifier is invalid")
                }
                Ok(format!("external-exposure:{id}"))
            }
            _ => bail!("unknown external exposure operation"),
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let coordinator = self.store()?.operation_coordinator();
        coordinator
            .run_exclusive(async move {
                if load_compose_recovery(&self.store()?)?.is_some()
                    && operation != "list"
                    && operation != "plan"
                    && operation != "list_compose_recoveries"
                {
                    bail!("an interrupted Compose provider change must be inspected and recovered before other mutations")
                }
                if operation == "recover_compose_state" {
                    bail!("Compose recovery requires the central invocation context")
                }
                if operation == "replace_compose_state" {
                    bail!("Compose proxy reconciliation requires the central invocation context")
                }
        let _operation_guard = match operation {
            "upsert"
            | "remove"
            | "apply_nat"
            | "enable_pcp_auto_renew"
            | "disable_pcp_auto_renew"
            | "renew_pcp"
            | "configure_firewall"
            | "apply_firewall"
            | "rollback_firewall" => Some(self.operation_gate.lock().await),
            _ => None,
        };
        match operation {
            "list" if input == serde_json::json!({}) => Ok(serde_json::to_value(self.list()?)?),
            "firewall_status" if input == serde_json::json!({}) => Ok(serde_json::json!({
                "provider": self.firewall.id(),
                "configurable": self.firewall.can_configure(),
                "environment_override": self.firewall.environment_override(),
                "selection_only": true
            })),
            "list_compose_recoveries" if input == serde_json::json!({}) => Ok(
                serde_json::json!({
                    "pending": load_compose_recovery(&self.store()?)?,
                }),
            ),
            "plan" if input == serde_json::json!({}) => Ok(serde_json::to_value(self.plan()?)?),
            "apply_nat" if input == serde_json::json!({}) => {
                if self.has_auto_renew_consents()? {
                    bail!("revoke PCP auto-renew consent before reconciling all router mappings")
                }
                let plan = self.plan()?;
                self.nat.prepare(&plan.port_forwards)?;
                self.nat.apply(plan.port_forwards).await?;
                Ok(serde_json::json!({"applied":true,"provider":self.nat.id()}))
            }
            "apply_firewall" if input == serde_json::json!({}) => {
                let plan = self.plan()?;
                self.invalidate_firewall_reconciliation()?;
                self.firewall.preflight(&plan.firewall_bindings).await?;
                self.firewall.apply(plan.firewall_bindings).await?;
                if self.plan()?.firewall_bindings.is_empty() {
                    self.mark_firewall_reconciled_empty()?;
                }
                Ok(serde_json::json!({"applied":true,"provider":self.firewall.id()}))
            }
            "rollback_firewall" if input == serde_json::json!({}) => {
                self.invalidate_firewall_reconciliation()?;
                self.firewall.preflight(&[]).await?;
                self.firewall.apply(Vec::new()).await?;
                self.mark_firewall_reconciled_empty()?;
                Ok(serde_json::json!({"rolled_back":true,"provider":self.firewall.id()}))
            }
            "configure_firewall" => {
                bail!("firewall provider selection requires the central administrator invocation context")
            }
            "preflight_upsert" => {
                let item: ExternalExposure = serde_json::from_value(input)?;
                validate(&item)?;
                Ok(serde_json::to_value(item)?)
            }
            "upsert" => {
                let item: ExternalExposure = serde_json::from_value(input)?;
                validate(&item)?;
                if self.auto_renew_consent(&item.id)?.is_some() {
                    bail!("revoke PCP auto-renew consent before changing this exposure")
                }
                if self
                    .store()?
                    .get(DNS_SNAPSHOT_NAMESPACE, &item.id)?
                    .is_some()
                {
                    bail!("disable this exposure before changing its configuration")
                }
                self.store()?
                    .put(NAMESPACE, &item.id, &serde_json::to_string(&item)?)?;
                Ok(serde_json::to_value(item)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) {
                    bail!("external exposure identifier is invalid")
                };
                if self.auto_renew_consent(id)?.is_some() {
                    bail!("revoke PCP auto-renew consent before removing this exposure")
                }
                if self.store()?.get(DNS_SNAPSHOT_NAMESPACE, id)?.is_some() {
                    bail!("disable this exposure before removing its configuration")
                }
                self.store()?.delete(NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            _ => bail!("unknown external exposure operation"),
        }
            })
            .await
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let coordinator = self.store()?.operation_coordinator();
        coordinator
            .run_exclusive(async move {
                if load_compose_recovery(&self.store()?)?.is_some()
                    && !matches!(
                        operation,
                        "list"
                            | "plan"
                            | "firewall_status"
                            | "preflight_apply"
                            | "preflight_upsert"
                            | "list_compose_recoveries"
                            | "recover_compose_state"
                    )
                {
                    bail!("an interrupted Compose provider change must be inspected and recovered before other mutations")
                }
                if operation == "list_compose_recoveries" {
                    if input != serde_json::json!({}) {
                        bail!("Compose recovery listing takes no input")
                    }
                    return Ok(serde_json::json!({
                        "pending": load_compose_recovery(&self.store()?)?,
                    }));
                }
                if operation == "recover_compose_state" {
                    if input != serde_json::json!({}) {
                        bail!("Compose recovery takes no input")
                    }
                    self.invalidate_firewall_reconciliation()?;
                    return self.recover_compose_proxy_state(&context).await;
                }
                if operation == "replace_compose_state" {
                    self.invalidate_firewall_reconciliation()?;
                    return self.replace_compose_proxy_state(input, context).await;
                }
                if operation == "plan" && input == serde_json::json!({}) {
                    let _operation_guard = self.operation_gate.lock().await;
                    return Ok(serde_json::to_value(
                        self.plan_with_context(&context).await?,
                    )?);
                }
                if operation == "enable_pcp_auto_renew" {
                    let _operation_guard = self.operation_gate.lock().await;
                    return self.enable_pcp_auto_renew(input, &context).await;
                }
                if operation == "disable_pcp_auto_renew" {
                    let _operation_guard = self.operation_gate.lock().await;
                    return self.disable_pcp_auto_renew(input, &context).await;
                }
                if operation == "renew_pcp" {
                    let _operation_guard = self.operation_gate.lock().await;
                    return self.renew_pcp(input, &context).await;
                }
                if operation == "configure_firewall" {
                    let _operation_guard = self.operation_gate.lock().await;
                    if !context.subject.roles.contains("administrator") {
                        bail!("firewall provider settings require an administrator")
                    }
                    if !context
                        .revalidate("plugin:network.external-exposure", "network.firewall.manage")
                        .await?
                    {
                        bail!("not authorized to configure the host firewall provider")
                    }
                    if !self.firewall.can_configure() {
                        bail!("the daemon environment overrides host firewall provider settings")
                    }
                    let provider = input
                        .get("provider")
                        .and_then(serde_json::Value::as_str)
                        .context("firewall provider is required")?;
                    if input.as_object().is_none_or(|object| object.len() != 1) {
                        bail!("firewall provider selection contains unsupported fields")
                    }
                    let selection = FirewallProviderSelection::parse(provider)?;
                    let previous_provider = self.firewall.id();
                    if previous_provider != selection.id()
                        && matches!(previous_provider, "linux.iptables" | "linux.nftables")
                    {
                        let reconciled = self
                            .store()?
                            .get(
                                FIREWALL_RECONCILIATION_NAMESPACE,
                                FIREWALL_RECONCILIATION_KEY,
                            )?;
                        if reconciled.as_deref() != Some(previous_provider) {
                            bail!("reconcile the current firewall provider to an empty rule set with Roll back managed firewall rules before switching providers")
                        }
                    }
                    if !self.plan()?.firewall_bindings.is_empty() {
                        bail!("disable all external HTTPS publications before switching the firewall backend")
                    }
                    let store = self.store()?;
                    store.put(
                        FIREWALL_PROVIDER_NAMESPACE,
                        FIREWALL_PROVIDER_KEY,
                        selection.config_value(),
                    )?;
                    self.firewall.configure(selection)?;
                    if previous_provider != selection.id() {
                        self.invalidate_firewall_reconciliation()?;
                    }
                    return Ok(serde_json::json!({
                        "provider": selection.id(),
                        "configured": true,
                        "rules_applied": false
                    }));
                }
                if operation == "preflight_apply" {
                    let (exposure, publication) = self.preflight_target(&input)?;
                    let id = exposure.id.as_str();
                    let desired_forwards = self.nat_forwards_with_publication(
                        Some((&exposure, true)),
                        Some(&publication),
                    )?;
                    let firewall_bindings =
                        self.firewall_bindings_with_override(&exposure, true)?;
                    self.firewall.preflight(&firewall_bindings).await?;
                    self.integration
                        .preflight(
                            &exposure,
                            &publication,
                            desired_forwards,
                            firewall_bindings,
                            context,
                        )
                        .await?;
                    return Ok(serde_json::json!({"ready":true,"id":id}));
                }
                if operation != "apply" && operation != "disable" {
                    return self.invoke(operation, input).await;
                }
                let _operation_guard = self.operation_gate.lock().await;
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                if !portable_id(id) || input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("external exposure identifier is invalid")
                }
                let exposure = self
                    .list()?
                    .into_iter()
                    .find(|item| item.id == id)
                    .ok_or_else(|| anyhow!("external exposure does not exist"))?;
                if self.auto_renew_consent(id)?.is_some() {
                    bail!("revoke PCP auto-renew consent before changing this publication")
                }
                let previous_forwards = self.nat_forwards(None)?;
                let previous_firewall = self.plan()?.firewall_bindings;
                if operation == "apply" {
                    let desired_forwards = self.nat_forwards(Some((&exposure, true)))?;
                    let desired_firewall = self.firewall_bindings_with_override(&exposure, true)?;
                    self.invalidate_firewall_reconciliation()?;
                    self.integration
                        .apply(
                            &exposure,
                            previous_forwards,
                            desired_forwards,
                            previous_firewall,
                            desired_firewall,
                            context,
                        )
                        .await?;
                    Ok(serde_json::json!({"applied":true,"id":id}))
                } else {
                    let desired_forwards = self.nat_forwards(Some((&exposure, false)))?;
                    let desired_firewall =
                        self.firewall_bindings_with_override(&exposure, false)?;
                    self.invalidate_firewall_reconciliation()?;
                    self.integration
                        .disable(
                            &exposure,
                            previous_forwards,
                            desired_forwards,
                            previous_firewall,
                            desired_firewall,
                            context,
                        )
                        .await?;
                    Ok(serde_json::json!({"disabled":true,"id":id}))
                }
            })
            .await
    }

    fn allows_scheduled_operation(&self, operation: &str) -> bool {
        operation == "renew_pcp"
    }
}

pub(crate) fn unix_time_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
