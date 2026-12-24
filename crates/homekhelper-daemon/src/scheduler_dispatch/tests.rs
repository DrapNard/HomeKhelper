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

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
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
