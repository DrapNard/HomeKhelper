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
    if homekhelper_api::operation_requires_administrator_elevation(
        &payload.plugin_id,
        &payload.operation_id,
        &payload.input,
    ) {
        return audit_failure(
            core,
            &user,
            "administrator-elevated operations cannot run from scheduled jobs",
        );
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
mod tests {
    use super::*;
    use async_trait::async_trait;
    use homekhelper_plugin_api::{
        Plugin, PluginMetadata, PluginOperation, PluginOperationScheduleRequest,
    };
    use homekhelper_state::StateStore;
    use serde_json::json;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct ScheduledTestPlugin(Arc<AtomicUsize>);

    #[async_trait]
    impl Plugin for ScheduledTestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "scheduler.test".into(),
                name: "Scheduler test".into(),
                version: "0.1.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: homekhelper_plugin_api::PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "run".into(),
                title: "Run".into(),
                description: "Run test operation".into(),
                kind: OperationKind::Command,
                capability: "scheduler.test.run".into(),
                input_example: json!({"value": "x"}),
            }]
        }

        fn allows_scheduled_operation(&self, operation: &str) -> bool {
            operation == "run"
        }

        async fn invoke(
            &self,
            operation: &str,
            input: serde_json::Value,
        ) -> Result<serde_json::Value> {
            anyhow::ensure!(operation == "run");
            self.0.fetch_add(1, Ordering::SeqCst);
            if input
                .get("slow")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(json!({"ok": true}))
        }

        async fn invoke_with_context(
            &self,
            operation: &str,
            input: serde_json::Value,
            context: InvocationContext,
        ) -> Result<serde_json::Value> {
            let should_reschedule = input
                .get("self_reschedule")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let result = self.invoke(operation, input).await?;
            if should_reschedule {
                context
                    .schedule_plugin_operation(PluginOperationScheduleRequest {
                        plugin_id: "scheduler.test".into(),
                        operation_id: "run".into(),
                        input: json!({"value": "renewed"}),
                        run_at_unix: unix_now() + 60,
                    })
                    .await?;
            }
            Ok(result)
        }
    }

    fn test_root() -> PathBuf {
        std::env::temp_dir().join(format!("homekhelper-scheduler-{}", Uuid::new_v4()))
    }

    #[tokio::test]
    async fn due_operation_runs_as_enabled_owner_and_denies_after_acl_change() {
        let root = test_root();
        std::fs::create_dir_all(&root).unwrap();
        let state = StateStore::open(root.join("state.sqlite")).unwrap();
        let core = Arc::new(Core::new(state));
        let user = core
            .auth
            .create_user(
                "scheduler-user",
                "Scheduler User",
                "valid-password-123",
                false,
            )
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        core.plugins
            .register(Arc::new(ScheduledTestPlugin(calls.clone())))
            .await
            .unwrap();
        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "scheduler-allow".into(),
                priority: 10,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: "plugin:scheduler.test".into(),
                action: "scheduler.test.run".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let job = ScheduledJob::pending(
            Uuid::new_v4().to_string(),
            user.id.to_string(),
            1,
            serde_json::to_value(ScheduledPluginOperation {
                version: ScheduledPluginOperation::VERSION,
                plugin_id: "scheduler.test".into(),
                operation_id: "run".into(),
                resource: "plugin:scheduler.test".into(),
                capability: "scheduler.test.run".into(),
                input: json!({"self_reschedule": true}),
            })
            .unwrap(),
        );
        core.scheduler.schedule(job.clone()).unwrap();
        let claimed = core.scheduler.claim_due(1).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, job.id);
        assert!(core.scheduler.claim_due(1).unwrap().is_empty());
        dispatch_one(&core, claimed.into_iter().next().unwrap())
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let jobs = core.scheduler.jobs().unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].status, ScheduledJobStatus::Succeeded);
        let next_run = jobs
            .iter()
            .find(|job| job.status == ScheduledJobStatus::Pending)
            .unwrap();
        assert_eq!(next_run.owner, user.id.to_string());
        assert!(next_run.run_at_unix > unix_now());

        core.policy
            .upsert_rule(&homekhelper_core::AclRule {
                id: "scheduler-deny".into(),
                priority: 20,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: "plugin:scheduler.test".into(),
                action: "scheduler.test.run".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        let claimed_denial = core.scheduler.claim_due(u64::MAX).unwrap();
        assert_eq!(claimed_denial.len(), 1);
        assert!(core.scheduler.claim_due(u64::MAX).unwrap().is_empty());
        assert!(
            dispatch_one(&core, claimed_denial.into_iter().next().unwrap())
                .await
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            core.scheduler
                .jobs()
                .unwrap()
                .iter()
                .any(|job| job.status == ScheduledJobStatus::Failed)
        );
        assert!(
            core.audit
                .list(10)
                .unwrap()
                .iter()
                .any(|record| { record.action == "scheduler.execute" && record.allowed })
        );
        assert!(
            core.audit
                .list(10)
                .unwrap()
                .iter()
                .any(|record| { record.action == "scheduler.result" && record.allowed })
        );
        assert!(
            core.audit
                .list(10)
                .unwrap()
                .iter()
                .any(|record| { record.action == "scheduler.execute" && !record.allowed })
        );

        core.policy.remove_rule("scheduler-deny").unwrap();
        let timeout_job = ScheduledJob::pending(
            Uuid::new_v4().to_string(),
            user.id.to_string(),
            1,
            serde_json::to_value(ScheduledPluginOperation {
                version: ScheduledPluginOperation::VERSION,
                plugin_id: "scheduler.test".into(),
                operation_id: "run".into(),
                resource: "plugin:scheduler.test".into(),
                capability: "scheduler.test.run".into(),
                input: json!({"slow": true}),
            })
            .unwrap(),
        );
        let timeout_job_id = timeout_job.id.clone();
        core.scheduler.schedule(timeout_job).unwrap();
        let claimed_timeout = core.scheduler.claim_due(1).unwrap();
        assert_eq!(claimed_timeout.len(), 1);
        assert!(core.scheduler.claim_due(1).unwrap().is_empty());
        assert!(
            dispatch_one_with_timeout(&core, claimed_timeout[0].clone(), Duration::from_millis(1))
                .await
                .is_err()
        );
        assert_eq!(
            core.scheduler
                .jobs()
                .unwrap()
                .into_iter()
                .find(|job| job.id == timeout_job_id)
                .unwrap()
                .status,
            ScheduledJobStatus::Failed
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(core.audit.list(10).unwrap().iter().any(|record| {
            record.action == "scheduler.result"
                && !record.allowed
                && record.reason.contains("timed out")
        }));
        core.plugins.shutdown().await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn startup_recovery_audits_and_marks_abandoned_jobs_interrupted() {
        let core = Core::new(StateStore::open(":memory:").unwrap());
        let job = ScheduledJob::pending(
            Uuid::new_v4().to_string(),
            "abandoned-owner",
            1,
            serde_json::to_value(ScheduledPluginOperation {
                version: ScheduledPluginOperation::VERSION,
                plugin_id: "scheduler.test".into(),
                operation_id: "run".into(),
                resource: "plugin:scheduler.test".into(),
                capability: "scheduler.test.run".into(),
                input: json!({}),
            })
            .unwrap(),
        );
        core.scheduler.schedule(job.clone()).unwrap();
        assert_eq!(core.scheduler.claim_due(1).unwrap().len(), 1);

        recover_abandoned(&core).unwrap();

        let recovered = core.scheduler.jobs().unwrap().pop().unwrap();
        assert_eq!(recovered.id, job.id);
        assert_eq!(recovered.status, ScheduledJobStatus::Interrupted);
        assert!(core.scheduler.claim_due(u64::MAX).unwrap().is_empty());
        assert!(
            core.audit
                .list(10)
                .unwrap()
                .iter()
                .any(|record| { record.action == "scheduler.interrupted" && !record.allowed })
        );
    }
}
