//! Central invocation authorizer for plugin operations.

use super::*;

/// Construct the central, server-side policy authorizer for a trusted internal invocation such
/// as the scheduled-operation dispatcher. Callers must supply a locally resolved subject; this
/// authorizer reloads the enabled account before scheduling and evaluates current ACL policy.
pub fn core_invocation_authorizer(
    core: Arc<Core>,
    subject: Subject,
) -> Arc<dyn InvocationAuthorizer> {
    Arc::new(ApiInvocationAuthorizer { core, subject })
}

#[async_trait]
impl InvocationAuthorizer for ApiInvocationAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> anyhow::Result<bool> {
        self.can_with_context(resource, action, &TrustedPolicyContext::default())
            .await
    }

    async fn can_with_context(
        &self,
        resource: &str,
        action: &str,
        context: &TrustedPolicyContext,
    ) -> anyhow::Result<bool> {
        Ok(self
            .core
            .policy
            .evaluate(
                &self.subject,
                &PolicyRequest {
                    resource: resource.into(),
                    action: action.into(),
                    context: context.as_map().clone(),
                },
            )
            .await
            .allowed)
    }

    async fn schedule_plugin_operation(
        &self,
        request: PluginOperationScheduleRequest,
    ) -> anyhow::Result<String> {
        let user = self.core.auth.user_by_id(self.subject.id)?;
        anyhow::ensure!(user.enabled, "disabled users cannot schedule operations");
        anyhow::ensure!(
            request.run_at_unix > scheduler_now_unix()
                && request.run_at_unix
                    <= scheduler_now_unix().saturating_add(MAX_SCHEDULE_AHEAD_SECONDS),
            "scheduled time must be in the future and within one year"
        );
        anyhow::ensure!(
            request.plugin_id.len() <= 128
                && request.operation_id.len() <= 128
                && !request.plugin_id.is_empty()
                && !request.operation_id.is_empty()
                && request.plugin_id.is_ascii()
                && request.operation_id.is_ascii()
                && !request
                    .plugin_id
                    .bytes()
                    .any(|byte| byte.is_ascii_control())
                && !request
                    .operation_id
                    .bytes()
                    .any(|byte| byte.is_ascii_control()),
            "scheduled operation identifier is invalid"
        );
        let plugin = self
            .core
            .plugins
            .get(&request.plugin_id)
            .ok_or_else(|| anyhow::anyhow!("scheduled plugin is unavailable"))?;
        anyhow::ensure!(
            plugin.allows_scheduled_operation(&request.operation_id),
            "plugin operation has not opted into scheduling"
        );
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == request.operation_id)
            .ok_or_else(|| anyhow::anyhow!("scheduled operation is unavailable"))?;
        anyhow::ensure!(
            matches!(operation.kind, OperationKind::Command),
            "only command operations can be scheduled"
        );
        if let Some(reason) =
            scheduled_operation_rejection(&request.plugin_id, &request.operation_id, &request.input)
        {
            anyhow::bail!(reason);
        }
        anyhow::ensure!(
            serde_json::to_vec(&request.input)?.len() <= MAX_SCHEDULED_OPERATION_INPUT_BYTES,
            "scheduled operation input exceeds its bound"
        );
        if let Some(schema) = plugin.operation_input_schema(&request.operation_id) {
            homekhelper_plugin_api::validate_operation_input(&schema, &request.input)?;
        }
        let resource = plugin.operation_resource(&request.operation_id, &request.input)?;
        anyhow::ensure!(
            resource.len() <= 512 && operation.capability.len() <= 128,
            "scheduled operation authorization scope is too large"
        );
        let subject = Subject {
            id: user.id,
            username: user.username.clone(),
            groups: user.groups,
            roles: user.roles,
            capabilities: user.capabilities,
        };
        let decision = self
            .core
            .policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: resource.clone(),
                    action: operation.capability.clone(),
                    context: BTreeMap::new(),
                },
            )
            .await;
        if !decision.allowed {
            let _ = self.core.audit.record(
                &subject.username,
                &resource,
                "scheduler.schedule",
                false,
                "current ACL denied scheduled operation",
            );
            anyhow::bail!("current ACL denies this scheduled operation")
        }
        let owner = subject.id.to_string();
        let owner_jobs = self
            .core
            .scheduler
            .jobs()?
            .iter()
            .filter(|job| {
                job.owner == owner
                    && matches!(
                        job.status,
                        ScheduledJobStatus::Pending | ScheduledJobStatus::Running
                    )
            })
            .count();
        anyhow::ensure!(
            owner_jobs < MAX_SCHEDULED_JOBS_PER_USER,
            "per-user scheduled job limit reached"
        );
        let id = uuid::Uuid::new_v4().to_string();
        let payload = ScheduledPluginOperation {
            version: ScheduledPluginOperation::VERSION,
            plugin_id: request.plugin_id,
            operation_id: request.operation_id,
            resource: resource.clone(),
            capability: operation.capability,
            input: request.input,
        };
        let job = ScheduledJob::pending(
            id.clone(),
            owner,
            request.run_at_unix,
            serde_json::to_value(payload)?,
        );
        self.core.audit.record(
            &subject.username,
            &resource,
            "scheduler.schedule.intent",
            true,
            "authorized schedule intent recorded before persistence",
        )?;
        if let Err(error) = self.core.scheduler.schedule(job) {
            self.core.audit.record(
                &subject.username,
                &resource,
                "scheduler.schedule.result",
                false,
                "scheduler rejected the authorized schedule request",
            )?;
            return Err(error).context("persist scheduled plugin operation");
        }
        self.core.audit.record(
            subject.username,
            resource,
            "scheduler.schedule.result",
            true,
            "user-authorized one-shot plugin operation persisted",
        )?;
        Ok(id)
    }

    async fn cancel_scheduled_plugin_operation(&self, job_id: &str) -> anyhow::Result<()> {
        let user = self.core.auth.user_by_id(self.subject.id)?;
        anyhow::ensure!(
            user.enabled,
            "disabled users cannot cancel scheduled operations"
        );
        let owner = user.id.to_string();
        let job = self
            .core
            .scheduler
            .jobs()?
            .into_iter()
            .find(|job| job.id == job_id)
            .ok_or_else(|| anyhow::anyhow!("scheduled job does not exist"))?;
        anyhow::ensure!(job.owner == owner, "scheduled job belongs to another user");
        let payload: ScheduledPluginOperation = serde_json::from_value(job.payload)?;
        anyhow::ensure!(
            payload.version == ScheduledPluginOperation::VERSION,
            "scheduled job payload version is unsupported"
        );
        self.core.audit.record(
            &user.username,
            &payload.resource,
            "scheduler.cancel.intent",
            true,
            "owner cancellation intent recorded before mutation",
        )?;
        if let Err(error) = self.core.scheduler.cancel(job_id) {
            self.core.audit.record(
                &user.username,
                &payload.resource,
                "scheduler.cancel.result",
                false,
                "scheduler rejected the cancellation request",
            )?;
            return Err(error).context("cancel scheduled plugin operation");
        }
        self.core.audit.record(
            user.username,
            payload.resource,
            "scheduler.cancel.result",
            true,
            "job cancelled by its owner",
        )?;
        Ok(())
    }

    async fn scheduled_plugin_operation_status(
        &self,
        job_id: &str,
    ) -> anyhow::Result<Option<ScheduledPluginOperationStatus>> {
        let user = self.core.auth.user_by_id(self.subject.id)?;
        anyhow::ensure!(
            user.enabled,
            "disabled users cannot inspect scheduled operations"
        );
        anyhow::ensure!(
            !job_id.is_empty()
                && job_id.len() <= 128
                && job_id.is_ascii()
                && !job_id.bytes().any(|byte| byte.is_ascii_control()),
            "scheduled job identifier is invalid"
        );
        let Some(job) = self
            .core
            .scheduler
            .jobs()?
            .into_iter()
            .find(|job| job.id == job_id)
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            job.owner == user.id.to_string(),
            "scheduled job belongs to another user"
        );
        let payload: ScheduledPluginOperation = serde_json::from_value(job.payload)?;
        anyhow::ensure!(
            payload.version == ScheduledPluginOperation::VERSION,
            "scheduled job payload version is unsupported"
        );
        let status = match job.status {
            ScheduledJobStatus::Pending => ScheduledPluginOperationStatus::Pending,
            ScheduledJobStatus::Running => ScheduledPluginOperationStatus::Running,
            ScheduledJobStatus::Succeeded => ScheduledPluginOperationStatus::Succeeded,
            ScheduledJobStatus::Failed => ScheduledPluginOperationStatus::Failed,
            ScheduledJobStatus::Interrupted => ScheduledPluginOperationStatus::Interrupted,
        };
        Ok(Some(status))
    }
}

pub(crate) fn scheduler_now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[derive(Debug)]
pub(crate) enum PluginAuthorizationPreflightError {
    Invalid(anyhow::Error),
    Denied(InvocationAuthorizationRequest),
    Provider(anyhow::Error),
}

pub(crate) async fn evaluate_plugin_authorization_requirements(
    context: &InvocationContext,
    requirements: Vec<InvocationAuthorizationRequest>,
) -> Result<Vec<InvocationAuthorizationDecision>, PluginAuthorizationPreflightError> {
    if requirements.len() > MAX_INVOCATION_AUTHORIZATION_REQUESTS {
        return Err(PluginAuthorizationPreflightError::Invalid(anyhow::anyhow!(
            "plugin requested too many resource permissions"
        )));
    }
    let mut decisions = Vec::with_capacity(requirements.len());
    let mut requested = std::collections::BTreeSet::new();
    for requirement in requirements {
        requirement
            .validate()
            .map_err(PluginAuthorizationPreflightError::Invalid)?;
        if !requested.insert((requirement.resource.clone(), requirement.action.clone())) {
            continue;
        }
        let allowed = context
            .can(&requirement.resource, &requirement.action)
            .await
            .map_err(PluginAuthorizationPreflightError::Provider)?;
        decisions.push(InvocationAuthorizationDecision {
            resource: requirement.resource.clone(),
            action: requirement.action.clone(),
            allowed,
        });
        if !allowed {
            return Err(PluginAuthorizationPreflightError::Denied(requirement));
        }
    }
    Ok(decisions)
}
