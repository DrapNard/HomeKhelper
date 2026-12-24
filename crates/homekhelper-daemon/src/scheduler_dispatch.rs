use anyhow::{Context, Result};
use homekhelper_auth::{Subject, UserRecord};
use homekhelper_core::{Core, ScheduledJob, ScheduledJobStatus};
use homekhelper_plugin_api::{
    InvocationAuthorizationDecision, InvocationContext, OperationKind, ScheduledPluginOperation,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::warn;
use uuid::Uuid;

const MAX_SCHEDULED_NESTED_AUTHORIZATION_REQUESTS: usize = 64;
const SCHEDULED_PLUGIN_OPERATION_TIMEOUT: Duration = Duration::from_secs(120);

pub async fn run(core: Arc<Core>) -> Result<()> {
    loop {
        core.scheduler.wait_for_due().await?;
        let now = unix_now();
        for job in core.scheduler.claim_due(now)? {
            if let Err(error) = dispatch_one(&core, job).await {
                warn!(error = %error, "scheduled plugin operation was rejected or failed");
            }
        }
    }
}

pub fn recover_abandoned(core: &Core) -> Result<()> {
    for job in core.scheduler.running_jobs()? {
        let resource = serde_json::from_value::<ScheduledPluginOperation>(job.payload.clone())
            .map(|payload| payload.resource)
            .unwrap_or_else(|_| "scheduler".into());
        // Audit first. If this write fails, startup stops and the job remains running so the next
        // startup can make the interruption durable before terminalizing it.
        core.audit.record(
            &job.owner,
            &resource,
            "scheduler.interrupted",
            false,
            "daemon restarted while the job was running; the operation will not be replayed",
        )?;
        core.scheduler.mark_interrupted(&job.id, unix_now())?;
    }
    Ok(())
}

async fn dispatch_one(core: &Arc<Core>, job: ScheduledJob) -> Result<()> {
    dispatch_one_with_timeout(core, job, SCHEDULED_PLUGIN_OPERATION_TIMEOUT).await
}

async fn dispatch_one_with_timeout(
    core: &Arc<Core>,
    job: ScheduledJob,
    operation_timeout: Duration,
) -> Result<()> {
    anyhow::ensure!(
        job.status == ScheduledJobStatus::Running
            && core.scheduler.jobs()?.iter().any(|stored| stored == &job),
        "scheduled operation must be durably claimed before dispatch"
    );
    let job_id = job.id.clone();
    let owner = job.owner.clone();
    let resource = serde_json::from_value::<ScheduledPluginOperation>(job.payload.clone())
        .map(|payload| payload.resource)
        .unwrap_or_else(|_| "scheduler".into());
    let execution = dispatch_one_inner_with_timeout(core, job, operation_timeout).await;
    let succeeded = execution.is_ok();
    // Keep a durable audit record before the terminal state transition. If audit is unavailable,
    // leave the job running so startup recovery records it as interrupted; never retry it.
    core.audit.record(
        &owner,
        &resource,
        "scheduler.terminal",
        succeeded,
        if succeeded {
            "scheduled operation reached a terminal success state"
        } else {
            "scheduled operation reached a terminal failure state; no retry will be attempted"
        },
    )?;
    core.scheduler.finish(
        &job_id,
        if succeeded {
            ScheduledJobStatus::Succeeded
        } else {
            ScheduledJobStatus::Failed
        },
        unix_now(),
    )?;
    execution
}

async fn dispatch_one_inner_with_timeout(
    core: &Arc<Core>,
    job: ScheduledJob,
    operation_timeout: Duration,
) -> Result<()> {
    let owner = Uuid::parse_str(&job.owner).context("scheduled job owner is not a user UUID")?;
    let user = core
        .auth
        .user_by_id(owner)
        .context("scheduled job owner no longer exists")?;
    if !user.enabled {
        return audit_failure(core, &user, "scheduled job owner is disabled");
    }
    let payload: ScheduledPluginOperation = match serde_json::from_value(job.payload) {
        Ok(payload) => payload,
        Err(_) => return audit_failure(core, &user, "scheduled job payload is invalid"),
    };
    if payload.version != ScheduledPluginOperation::VERSION {
        return audit_failure(core, &user, "scheduled job payload version is unsupported");
    }
    let Some(plugin) = core.plugins.get(&payload.plugin_id) else {
        return audit_failure(core, &user, "scheduled plugin is no longer installed");
    };
    let plugin_enabled = match super::external_plugin_is_enabled(core, &payload.plugin_id) {
        Ok(enabled) => enabled,
        Err(_) => {
            return audit_failure(core, &user, "scheduled plugin enabled state is unavailable");
        }
    };
    if !plugin_enabled {
        return audit_failure(core, &user, "scheduled plugin is disabled");
    }
    if !plugin.allows_scheduled_operation(&payload.operation_id) {
        return audit_failure(
            core,
            &user,
            "plugin no longer allows this operation to be scheduled",
        );
    }
    let Some(operation) = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == payload.operation_id)
    else {
        return audit_failure(
            core,
            &user,
            "scheduled plugin operation is no longer available",
        );
    };
    if !matches!(operation.kind, OperationKind::Command)
        || operation.capability != payload.capability
    {
        return audit_failure(core, &user, "scheduled operation contract changed");
    }
    if let Some(reason) = homekhelper_api::scheduled_operation_rejection(
        &payload.plugin_id,
        &payload.operation_id,
        &payload.input,
    ) {
        return audit_failure(core, &user, reason);
    }
    if let Some(schema) = plugin.operation_input_schema(&payload.operation_id)
        && homekhelper_plugin_api::validate_operation_input(&schema, &payload.input).is_err()
    {
        return audit_failure(core, &user, "scheduled operation input no longer validates");
    }
    let resource = match plugin.operation_resource(&payload.operation_id, &payload.input) {
        Ok(resource) if resource == payload.resource => resource,
        _ => return audit_failure(core, &user, "scheduled operation resource changed"),
    };

    let subject = subject_from_user(user.clone());
    let authorizer = homekhelper_api::core_invocation_authorizer(core.clone(), subject.clone());
    let context = InvocationContext::new(subject.clone(), authorizer);
    let operation_allowed = match context.can(&resource, &operation.capability).await {
        Ok(allowed) => allowed,
        Err(_) => return audit_failure(core, &user, "central authorization provider failed"),
    };
    if !operation_allowed {
        return audit_failure(core, &user, "current ACL denied scheduled operation");
    }
    let requirements = match plugin
        .authorization_requirements(&payload.operation_id, &payload.input)
        .await
    {
        Ok(requirements) => requirements,
        Err(_) => {
            return audit_failure(core, &user, "scheduled operation resource preflight failed");
        }
    };
    if requirements.len() > MAX_SCHEDULED_NESTED_AUTHORIZATION_REQUESTS {
        return audit_failure(
            core,
            &user,
            "scheduled operation requested too many permissions",
        );
    }
    let mut decisions = vec![InvocationAuthorizationDecision {
        resource: resource.clone(),
        action: operation.capability.clone(),
        allowed: true,
    }];
    for requirement in requirements {
        if requirement.validate().is_err() {
            return audit_failure(
                core,
                &user,
                "scheduled operation permission request is invalid",
            );
        }
        let allowed = match context
            .can(&requirement.resource, &requirement.action)
            .await
        {
            Ok(allowed) => allowed,
            Err(_) => {
                return audit_failure(core, &user, "central authorization provider failed");
            }
        };
        if !allowed {
            let _ = core.audit.record(
                &user.username,
                &requirement.resource,
                &requirement.action,
                false,
                "current ACL denied scheduled plugin resource",
            );
            anyhow::bail!("current ACL denied a scheduled operation resource")
        }
        decisions.push(InvocationAuthorizationDecision {
            resource: requirement.resource,
            action: requirement.action,
            allowed: true,
        });
    }
    let context = match context.with_authorized_decisions(decisions) {
        Ok(context) => context,
        Err(_) => {
            return audit_failure(
                core,
                &user,
                "scheduled operation authorization table is invalid",
            );
        }
    };

    // Audit the authorized attempt before entering plugin code, so an audit-store failure fails
    // closed and no side effect can occur without a durable audit record.
    core.audit.record(
        &user.username,
        &resource,
        "scheduler.execute",
        true,
        "scheduled plugin command authorized at execution time",
    )?;
    match tokio::time::timeout(
        operation_timeout,
        plugin.invoke_with_context(&payload.operation_id, payload.input, context),
    )
    .await
    {
        Ok(Ok(_)) => core.audit.record(
            user.username,
            resource,
            "scheduler.result",
            true,
            "scheduled plugin command completed",
        ),
        Ok(Err(error)) => {
            let audit = core.audit.record(
                user.username,
                resource,
                "scheduler.result",
                false,
                "scheduled plugin command failed",
            );
            audit?;
            Err(error).context("scheduled plugin command failed")
        }
        Err(_) => {
            core.audit.record(
                user.username,
                resource,
                "scheduler.result",
                false,
                "scheduled plugin command timed out; no automatic retry will be attempted",
            )?;
            anyhow::bail!(
                "scheduled plugin command timed out; no automatic retry will be attempted"
            )
        }
    }
}

fn audit_failure(core: &Core, user: &UserRecord, reason: &str) -> Result<()> {
    core.audit.record(
        &user.username,
        "scheduler",
        "scheduler.execute",
        false,
        reason,
    )?;
    anyhow::bail!(reason.to_owned())
}

fn subject_from_user(user: UserRecord) -> Subject {
    Subject {
        id: user.id,
        username: user.username,
        groups: user.groups,
        roles: user.roles,
        capabilities: user.capabilities,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
