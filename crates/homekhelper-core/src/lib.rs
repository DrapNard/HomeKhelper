use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_auth::{AuthService, Subject};
use homekhelper_events::{Event, EventBus};
use homekhelper_platform::Platform;
use homekhelper_plugin_api::{
    PLUGIN_API_VERSION, Plugin, PluginContext, PluginMetadata, UiContribution,
    validate_plugin_package_version,
};
use homekhelper_state::StateStore;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::sync::Notify;
use uuid::Uuid;

const ACL_NAMESPACE: &str = "policy.acl";
const ACL_REVISION_NAMESPACE: &str = "policy.metadata";
const ACL_REVISION_KEY: &str = "revision";
// Stable node-authority state contract shared with modules/nodes. Keeping the check in the
// central policy writer means HTTP, CLI, and plugin callers cannot bypass secondary read-only
// policy mode by avoiding the Nodes operation API.
const NODE_CONFIGURATION_NAMESPACE: &str = "nodes.config";
const NODE_CONFIGURATION_KEY: &str = "current";
const NODE_POLICY_SYNC_NAMESPACE: &str = "nodes.policy-sync";
const NODE_POLICY_SNAPSHOT_STATE_NAMESPACE: &str = "nodes.policy-snapshot-state";
pub const NODE_AUTHORITY_STATE_NAMESPACE: &str = "nodes.authority";
pub const NODE_AUTHORITY_STATE_KEY: &str = "current";
const NODE_PRIMARY_HANDOVER_NAMESPACE: &str = "nodes.primary-handover";
const NODE_PRIMARY_HANDOVER_PENDING_KEY: &str = "pending";
const NODE_PRIMARY_HANDOVER_MAX_AGE_SECONDS: u64 = 600;
const AUDIT_NAMESPACE: &str = "audit.records";
const AUDIT_RETENTION: usize = 10_000;
const MAX_AUDIT_SUBJECT_CHARS: usize = 128;
const MAX_AUDIT_RESOURCE_CHARS: usize = 512;
const MAX_AUDIT_ACTION_CHARS: usize = 128;
const MAX_AUDIT_REASON_CHARS: usize = 1_024;
const SCHEDULED_JOBS_NAMESPACE: &str = "scheduler.jobs";
const MAX_SCHEDULED_JOBS: usize = 4_096;
const MAX_SCHEDULED_JOB_PAYLOAD_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AclSubject {
    User(String),
    Group(String),
    Role(String),
    Everyone,
    /// A verified identity supplied by an optional network identity provider.
    NetworkLogin(String),
    /// A verified network node identifier supplied by an optional network identity provider.
    NetworkNode(String),
    /// A verified network tag. A request may carry several tags.
    NetworkTag(String),
    /// A value in a trusted invocation context. API handlers must never populate this from a
    /// caller-controlled request body or header without independently verifying the value.
    Context {
        key: String,
        value: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AclEffect {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AclRule {
    pub id: String,
    pub priority: i32,
    pub subject: AclSubject,
    pub resource: String,
    pub action: String,
    pub effect: AclEffect,
}

/// Last locally accepted authority lease for policy writes. The node provider writes this only
/// after validating a quorum provider's signed/verified lease. A guard still revalidates the
/// current lease and fencing state inside the policy mutation transaction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuthorityState {
    pub version: u32,
    pub cluster_id: String,
    pub local_node_id: String,
    pub authority_epoch: u64,
    pub lease_expires_at_unix_seconds: u64,
    pub provider_id: String,
    /// Provider-authenticated certificate/proof; never accepted from a user API request.
    pub provider_proof: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyReplicaAuthority<'a> {
    pub authority_node_id: &'a str,
    pub lease: Option<&'a PolicyAuthorityState>,
}

/// Immutable authority facts read in the same SQLite transaction as an ACL mutation. Providers
/// must reject expired/stale leases and nodes they have persistently fenced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMutationAuthorityContext {
    pub mode: String,
    pub local_node_id: String,
    pub primary_node_id: String,
    /// Node whose authority is being exercised. For local ACL edits this is the local primary;
    /// for a replicated policy snapshot this is the snapshot's configured source primary.
    pub authority_node_id: String,
    pub replicated_snapshot: bool,
    pub lease: Option<PolicyAuthorityState>,
}

/// Synchronous hook for a verified quorum/fencing registry. It runs in the policy transaction,
/// so the authority state cannot change between validation and commit. With no provisioned
/// authority provider, the existing fixed-primary behavior is retained.
pub trait PolicyMutationAuthorityGuard: Send + Sync {
    fn id(&self) -> &str;
    fn check_policy_mutation(&self, context: &PolicyMutationAuthorityContext) -> Result<()>;
}

/// Authority facts passed to synchronous guards before the policy engine returns an
/// authorization decision. This is an admission check for the central API policy path; services
/// that perform effects outside that path still need their own epoch-aware commit gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEvaluationAuthorityContext {
    pub mode: String,
    pub local_node_id: String,
    pub primary_node_id: String,
    pub lease: Option<PolicyAuthorityState>,
}

/// Synchronous fail-closed gate for policy decisions in a configured clustered authority model.
pub trait PolicyEvaluationAuthorityGuard: Send + Sync {
    fn id(&self) -> &str;
    fn check_policy_evaluation(&self, context: &PolicyEvaluationAuthorityContext) -> Result<()>;
}

/// Performance budgets are architectural targets, not release guarantees.
/// Keeping them in code makes regressions visible to tooling and the API.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct PerformanceBudget {
    pub daemon_idle_rss_mib: u32,
    pub startup_ms: u32,
    pub idle_cpu_percent: f32,
    pub web_initial_compressed_kib: u32,
}

pub const PERFORMANCE_BUDGET: PerformanceBudget = PerformanceBudget {
    daemon_idle_rss_mib: 50,
    startup_ms: 500,
    idle_cpu_percent: 0.5,
    web_initial_compressed_kib: 500,
};

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeFootprint {
    pub plugin_count: usize,
    pub event_subscribers: usize,
    pub background_metric_pollers: usize,
    pub budget: PerformanceBudget,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyRequest {
    pub resource: String,
    pub action: String,
    #[serde(default)]
    /// Trusted request attributes resolved by the daemon or an authorized identity provider.
    /// This is not a place for raw client-supplied data: `Context` ACL subjects rely on it.
    pub context: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub reason: String,
    #[serde(default)]
    pub obligations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: String,
    pub timestamp_unix: u64,
    pub subject: String,
    pub resource: String,
    pub action: String,
    pub allowed: bool,
    pub reason: String,
}

#[derive(Clone)]
pub struct AuditLog {
    state: StateStore,
}

impl AuditLog {
    pub fn new(state: StateStore) -> Self {
        Self { state }
    }

    pub fn record(
        &self,
        subject: impl Into<String>,
        resource: impl Into<String>,
        action: impl Into<String>,
        allowed: bool,
        reason: impl Into<String>,
    ) -> Result<()> {
        let record = AuditRecord {
            id: Uuid::new_v4().to_string(),
            timestamp_unix: current_unix(),
            subject: bounded_audit_text(subject.into(), MAX_AUDIT_SUBJECT_CHARS),
            resource: bounded_audit_text(resource.into(), MAX_AUDIT_RESOURCE_CHARS),
            action: bounded_audit_text(action.into(), MAX_AUDIT_ACTION_CHARS),
            allowed,
            reason: bounded_audit_text(reason.into(), MAX_AUDIT_REASON_CHARS),
        };
        self.state.put(
            AUDIT_NAMESPACE,
            &format!("{:020}-{}", record.timestamp_unix, record.id),
            &serde_json::to_string(&record)?,
        )?;
        let records = self.state.list(AUDIT_NAMESPACE)?;
        if records.len() > AUDIT_RETENTION {
            let excess = records.len() - AUDIT_RETENTION;
            for (key, _) in records.into_iter().take(excess) {
                self.state.delete(AUDIT_NAMESPACE, &key)?;
            }
        }
        Ok(())
    }

    pub fn list(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        let mut records: Vec<AuditRecord> = self
            .state
            .list(AUDIT_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        records.sort_by(|left, right| {
            right
                .timestamp_unix
                .cmp(&left.timestamp_unix)
                .then_with(|| right.id.cmp(&left.id))
        });
        records.truncate(limit.min(AUDIT_RETENTION));
        Ok(records)
    }
}

fn bounded_audit_text(value: String, maximum_chars: usize) -> String {
    let mut characters = value.chars();
    let bounded: String = characters.by_ref().take(maximum_chars).collect();
    if characters.next().is_some() {
        format!("{bounded}…")
    } else {
        bounded
    }
}

fn current_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledJobStatus {
    #[default]
    Pending,
    Running,
    Succeeded,
    Failed,
    Interrupted,
}

/// A durable, one-shot job owned by a core service or plugin. Recurrence is intentionally not
/// represented here: it needs explicit missed-run and time-zone semantics rather than a hidden
/// periodic polling loop. Jobs persist their state so a daemon restart cannot silently lose a
/// claimed command or replay an operation with uncertain side effects.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ScheduledJob {
    pub id: String,
    pub owner: String,
    pub run_at_unix: u64,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub status: ScheduledJobStatus,
    #[serde(default)]
    pub started_at_unix: Option<u64>,
    #[serde(default)]
    pub finished_at_unix: Option<u64>,
}

impl ScheduledJob {
    pub fn pending(
        id: impl Into<String>,
        owner: impl Into<String>,
        run_at_unix: u64,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            owner: owner.into(),
            run_at_unix,
            payload,
            status: ScheduledJobStatus::Pending,
            started_at_unix: None,
            finished_at_unix: None,
        }
    }
}

/// Persistent, event-driven scheduling primitive. It starts no task or thread itself; a service
/// that owns executable jobs calls `wait_for_due` and then atomically `claim_due`. Claimed jobs
/// remain durable in `running` state until the executor calls `finish`; abandoned running jobs
/// can be marked `interrupted` during startup and are never replayed automatically.
#[derive(Clone)]
pub struct Scheduler {
    state: StateStore,
    changed: Arc<Notify>,
}

impl Scheduler {
    pub fn new(state: StateStore) -> Self {
        Self {
            state,
            changed: Arc::new(Notify::new()),
        }
    }

    pub fn schedule(&self, job: ScheduledJob) -> Result<()> {
        validate_scheduled_job(&job)?;
        anyhow::ensure!(
            job.status == ScheduledJobStatus::Pending,
            "new scheduled jobs must start pending"
        );
        self.state.transaction(|transaction| {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([SCHEDULED_JOBS_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut count = 0_usize;
            let mut terminal = Vec::new();
            for row in rows {
                let (key, value) = row?;
                if key == job.id {
                    anyhow::bail!("scheduled job identifier already exists")
                }
                let stored: ScheduledJob = serde_json::from_str(&value)?;
                if stored.id != key {
                    anyhow::bail!("scheduled job state key does not match its identifier")
                }
                validate_scheduled_job(&stored)?;
                count += 1;
                if matches!(
                    stored.status,
                    ScheduledJobStatus::Succeeded
                        | ScheduledJobStatus::Failed
                        | ScheduledJobStatus::Interrupted
                ) {
                    terminal.push((stored.finished_at_unix.unwrap_or_default(), key));
                }
            }
            drop(statement);
            terminal.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
            for (_, key) in terminal {
                if count < MAX_SCHEDULED_JOBS {
                    break;
                }
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (SCHEDULED_JOBS_NAMESPACE, key),
                )?;
                count -= 1;
            }
            if count >= MAX_SCHEDULED_JOBS {
                anyhow::bail!("scheduled job limit reached")
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    SCHEDULED_JOBS_NAMESPACE,
                    &job.id,
                    serde_json::to_string(&job)?,
                ),
            )?;
            Ok(())
        })?;
        self.changed.notify_one();
        Ok(())
    }

    pub fn cancel(&self, id: &str) -> Result<()> {
        validate_scheduled_identifier("scheduled job id", id)?;
        self.state.transaction(|transaction| {
            let stored: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (SCHEDULED_JOBS_NAMESPACE, id),
                    |row| row.get(0),
                )
                .optional()?;
            let Some(stored) = stored else {
                return Ok(());
            };
            let job: ScheduledJob = serde_json::from_str(&stored)?;
            validate_scheduled_job(&job)?;
            anyhow::ensure!(
                job.status == ScheduledJobStatus::Pending,
                "only pending scheduled jobs can be cancelled"
            );
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (SCHEDULED_JOBS_NAMESPACE, id),
            )?;
            Ok(())
        })?;
        self.changed.notify_one();
        Ok(())
    }

    pub fn jobs(&self) -> Result<Vec<ScheduledJob>> {
        let mut jobs = self
            .state
            .list(SCHEDULED_JOBS_NAMESPACE)?
            .into_iter()
            .map(|(key, value)| {
                let job: ScheduledJob = serde_json::from_str(&value)?;
                if job.id != key {
                    anyhow::bail!("scheduled job state key does not match its identifier")
                }
                validate_scheduled_job(&job)?;
                Ok(job)
            })
            .collect::<Result<Vec<ScheduledJob>>>()?;
        jobs.sort_by(|left, right| {
            left.run_at_unix
                .cmp(&right.run_at_unix)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(jobs)
    }

    /// Atomically transition every due pending job to `running` and return it. Running state is
    /// persisted before plugin code executes; a second worker cannot claim the same job.
    pub fn claim_due(&self, now_unix: u64) -> Result<Vec<ScheduledJob>> {
        let due = self.state.transaction(|transaction| {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([SCHEDULED_JOBS_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut due = Vec::new();
            for row in rows {
                let (key, value) = row?;
                let job: ScheduledJob = serde_json::from_str(&value)?;
                if job.id != key {
                    anyhow::bail!("scheduled job state key does not match its identifier")
                }
                validate_scheduled_job(&job)?;
                if job.status == ScheduledJobStatus::Pending && job.run_at_unix <= now_unix {
                    let mut running = job;
                    running.status = ScheduledJobStatus::Running;
                    running.started_at_unix = Some(now_unix);
                    running.finished_at_unix = None;
                    validate_scheduled_job(&running)?;
                    due.push(running);
                }
            }
            drop(statement);
            for job in &due {
                transaction.execute(
                    "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                    (
                        SCHEDULED_JOBS_NAMESPACE,
                        &job.id,
                        serde_json::to_string(job)?,
                    ),
                )?;
            }
            due.sort_by(|left, right| {
                left.run_at_unix
                    .cmp(&right.run_at_unix)
                    .then_with(|| left.id.cmp(&right.id))
            });
            Ok(due)
        })?;
        if !due.is_empty() {
            self.changed.notify_one();
        }
        Ok(due)
    }

    /// Persist a terminal result for a job that is currently running. Jobs are not retried after
    /// either terminal outcome; a caller that crashes before this transition leaves a recoverable
    /// running record which startup marks interrupted.
    pub fn finish(
        &self,
        id: &str,
        status: ScheduledJobStatus,
        finished_at_unix: u64,
    ) -> Result<ScheduledJob> {
        anyhow::ensure!(
            matches!(
                status,
                ScheduledJobStatus::Succeeded | ScheduledJobStatus::Failed
            ),
            "scheduled job finish state must be succeeded or failed"
        );
        validate_scheduled_identifier("scheduled job id", id)?;
        let job = self.state.transaction(|transaction| {
            let stored: String = transaction.query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (SCHEDULED_JOBS_NAMESPACE, id),
                |row| row.get(0),
            )?;
            let mut job: ScheduledJob = serde_json::from_str(&stored)?;
            if job.id != id {
                anyhow::bail!("scheduled job state key does not match its identifier")
            }
            validate_scheduled_job(&job)?;
            anyhow::ensure!(
                job.status == ScheduledJobStatus::Running,
                "only running scheduled jobs can be finished"
            );
            job.status = status;
            job.finished_at_unix = Some(finished_at_unix);
            validate_scheduled_job(&job)?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (SCHEDULED_JOBS_NAMESPACE, id, serde_json::to_string(&job)?),
            )?;
            Ok(job)
        })?;
        self.changed.notify_one();
        Ok(job)
    }

    pub fn running_jobs(&self) -> Result<Vec<ScheduledJob>> {
        Ok(self
            .jobs()?
            .into_iter()
            .filter(|job| job.status == ScheduledJobStatus::Running)
            .collect())
    }

    /// Mark one abandoned running job interrupted after its startup audit record has been stored.
    /// This state is terminal and is never eligible for `claim_due`.
    pub fn mark_interrupted(&self, id: &str, finished_at_unix: u64) -> Result<ScheduledJob> {
        validate_scheduled_identifier("scheduled job id", id)?;
        let job = self.state.transaction(|transaction| {
            let stored: String = transaction.query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (SCHEDULED_JOBS_NAMESPACE, id),
                |row| row.get(0),
            )?;
            let mut job: ScheduledJob = serde_json::from_str(&stored)?;
            if job.id != id {
                anyhow::bail!("scheduled job state key does not match its identifier")
            }
            validate_scheduled_job(&job)?;
            anyhow::ensure!(
                job.status == ScheduledJobStatus::Running,
                "only running scheduled jobs can be marked interrupted"
            );
            job.status = ScheduledJobStatus::Interrupted;
            job.finished_at_unix = Some(finished_at_unix);
            validate_scheduled_job(&job)?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (SCHEDULED_JOBS_NAMESPACE, id, serde_json::to_string(&job)?),
            )?;
            Ok(job)
        })?;
        self.changed.notify_one();
        Ok(job)
    }

    /// Sleep only until the earliest pending job, or wake immediately when schedule/cancel
    /// changes it. The caller then chooses when to claim and execute due jobs.
    pub async fn wait_for_due(&self) -> Result<()> {
        loop {
            // Create the waiter before reading state so an update between the read and await
            // leaves a Notify permit and cannot strand the scheduler.
            let changed = self.changed.notified();
            let next_due = self
                .jobs()?
                .into_iter()
                .filter(|job| job.status == ScheduledJobStatus::Pending)
                .map(|job| job.run_at_unix)
                .min();
            let now = current_unix();
            match next_due {
                Some(run_at) if run_at <= now => return Ok(()),
                Some(run_at) => {
                    let delay = Duration::from_secs(run_at.saturating_sub(now));
                    tokio::select! {
                        _ = changed => {}
                        _ = tokio::time::sleep(delay) => {}
                    }
                }
                None => changed.await,
            }
        }
    }
}

fn validate_scheduled_identifier(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
    {
        anyhow::bail!("{label} must be a portable identifier")
    }
    Ok(())
}

fn validate_scheduled_job(job: &ScheduledJob) -> Result<()> {
    validate_scheduled_identifier("scheduled job id", &job.id)?;
    validate_scheduled_identifier("scheduled job owner", &job.owner)?;
    if serde_json::to_vec(&job.payload)?.len() > MAX_SCHEDULED_JOB_PAYLOAD_BYTES {
        anyhow::bail!("scheduled job payload exceeds its bound")
    }
    let timestamps_valid = match job.status {
        ScheduledJobStatus::Pending => {
            job.started_at_unix.is_none() && job.finished_at_unix.is_none()
        }
        ScheduledJobStatus::Running => {
            job.started_at_unix.is_some() && job.finished_at_unix.is_none()
        }
        ScheduledJobStatus::Succeeded
        | ScheduledJobStatus::Failed
        | ScheduledJobStatus::Interrupted => {
            job.started_at_unix.is_some() && job.finished_at_unix.is_some()
        }
    };
    if !timestamps_valid {
        anyhow::bail!("scheduled job lifecycle timestamps do not match its state")
    }
    Ok(())
}

#[async_trait]
pub trait PolicyProvider: Send + Sync {
    fn id(&self) -> &str;
    /// Add verified attributes to a policy request before persistent ACL rules are evaluated.
    /// Implementations must never copy caller-controlled headers or request-body values into this
    /// context without independently authenticating them.
    async fn enrich_context(&self, _subject: &Subject, _request: &mut PolicyRequest) -> Result<()> {
        Ok(())
    }
    async fn evaluate(
        &self,
        subject: &Subject,
        request: &PolicyRequest,
    ) -> Result<Option<PolicyDecision>>;
}

pub struct PolicyEngine {
    // Policy providers are registered rarely and read frequently. A std RwLock keeps
    // the idle footprint smaller than a concurrent map and no lock is held over await.
    providers: RwLock<HashMap<String, Arc<dyn PolicyProvider>>>,
    mutation_authority_guards: RwLock<HashMap<String, Arc<dyn PolicyMutationAuthorityGuard>>>,
    evaluation_authority_guards: RwLock<HashMap<String, Arc<dyn PolicyEvaluationAuthorityGuard>>>,
    state: StateStore,
    events: EventBus,
}

/// Primary-secondary replicas may evaluate their last authenticated policy snapshot while the
/// primary is unreachable, but they must never create a competing policy authority. This check
/// runs inside the same SQLite transaction as each ordinary ACL mutation, so a concurrent node
/// mode change cannot race a write through the guard. Signed snapshots use the dedicated atomic
/// replacement API after the Nodes provider verifies their authority and sequence.
fn ensure_policy_mutation_authority(
    transaction: &rusqlite::Transaction<'_>,
    guards: &[Arc<dyn PolicyMutationAuthorityGuard>],
    replica_authority: Option<(&str, Option<&PolicyAuthorityState>)>,
) -> Result<()> {
    let configuration: Option<String> = transaction
        .query_row(
            "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
            (NODE_CONFIGURATION_NAMESPACE, NODE_CONFIGURATION_KEY),
            |row| row.get(0),
        )
        .optional()?;
    let Some(configuration) = configuration else {
        let authority_lease_exists = transaction
            .query_row(
                "SELECT 1 FROM kv WHERE namespace=?1 AND key=?2",
                (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if authority_lease_exists || replica_authority.is_some_and(|(_, lease)| lease.is_some()) {
            return Err(anyhow!(
                "replicated authority or lease exists without a valid Nodes configuration; ACL writes are disabled"
            ));
        }
        let context = PolicyMutationAuthorityContext {
            mode: "unconfigured".into(),
            local_node_id: String::new(),
            primary_node_id: String::new(),
            authority_node_id: String::new(),
            replicated_snapshot: false,
            lease: None,
        };
        for guard in guards {
            guard.check_policy_mutation(&context).with_context(|| {
                format!(
                    "policy mutation authority guard `{}` denied the write",
                    guard.id()
                )
            })?;
        }
        return Ok(());
    };
    // A unanimous voluntary handover freezes ACL writes on members that durably prepared. This
    // read is in the same SQLite transaction as the ACL mutation, so a racing write cannot slip
    // between a member's prepare record and the later authority commit. An abandoned prepare
    // expires after the same bounded window enforced by nodes.core, otherwise one unreachable
    // peer could freeze replicated policy updates forever.
    let handover_journal: Option<String> = transaction
        .query_row(
            "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
            (
                NODE_PRIMARY_HANDOVER_NAMESPACE,
                NODE_PRIMARY_HANDOVER_PENDING_KEY,
            ),
            |row| row.get(0),
        )
        .optional()?;
    if let Some(journal) = handover_journal {
        let journal: serde_json::Value = serde_json::from_str(&journal)
            .context("stored primary handover journal is invalid; ACL writes are disabled")?;
        if journal.get("commit").is_none_or(serde_json::Value::is_null) {
            let issued_at = journal
                .pointer("/prepare/issued_at_unix_seconds")
                .and_then(serde_json::Value::as_u64)
                .context("stored handover prepare timestamp is invalid; ACL writes are disabled")?;
            let now = current_unix();
            if issued_at > now.saturating_add(30)
                || now.saturating_sub(issued_at) <= NODE_PRIMARY_HANDOVER_MAX_AGE_SECONDS
            {
                bail!("ACL writes are frozen while a unanimous primary handover is prepared")
            }
        }
    }
    let configuration: serde_json::Value = serde_json::from_str(&configuration)
        .context("stored Nodes authority configuration is invalid; ACL writes are disabled")?;
    let mode = configuration
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .context("stored Nodes mode is invalid; ACL writes are disabled")?;
    match mode {
        "mesh" if replica_authority.is_none() => Ok(()),
        "mesh" => Err(anyhow!(
            "primary-secondary policy snapshots cannot be imported in mesh mode"
        )),
        "master_slave" => {
            let local_node_id = configuration
                .get("local_node_id")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .context("stored local node identity is invalid; ACL writes are disabled")?;
            let primary_node_id = configuration
                .get("master_node_id")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .context("stored primary node identity is invalid; ACL writes are disabled")?;
            let (authority_node_id, lease, replicated_snapshot) = match replica_authority {
                Some((authority_node_id, lease)) => {
                    if local_node_id == primary_node_id {
                        bail!("the primary node must not import a remote policy snapshot")
                    }
                    if authority_node_id != primary_node_id {
                        bail!("policy snapshot authority is not the configured primary")
                    }
                    if lease.is_none() {
                        let authority_lease_exists = transaction
                            .query_row(
                                "SELECT 1 FROM kv WHERE namespace=?1 AND key=?2",
                                (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
                                |_| Ok(()),
                            )
                            .optional()?
                            .is_some();
                        if authority_lease_exists {
                            bail!("policy snapshot is missing its current authority epoch proof")
                        }
                    }
                    (authority_node_id.to_owned(), lease.cloned(), true)
                }
                None if local_node_id == primary_node_id => {
                    let lease = transaction
                        .query_row(
                            "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                            (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
                            |row| row.get::<_, String>(0),
                        )
                        .optional()?
                        .map(|value| {
                            serde_json::from_str::<PolicyAuthorityState>(&value).context(
                                "stored node authority lease is invalid; ACL writes are disabled",
                            )
                        })
                        .transpose()?;
                    (local_node_id.to_owned(), lease, false)
                }
                None => {
                    return Err(anyhow!(
                        "ACL policy is read-only on secondary node {local_node_id}; configured primary {primary_node_id} is the sole policy authority"
                    ));
                }
            };
            let context = PolicyMutationAuthorityContext {
                mode: mode.to_owned(),
                local_node_id: local_node_id.to_owned(),
                primary_node_id: primary_node_id.to_owned(),
                authority_node_id,
                replicated_snapshot,
                lease,
            };
            if context.lease.as_ref().is_some_and(|lease| {
                lease.version != 1
                    || lease.cluster_id.is_empty()
                    || lease.local_node_id != context.authority_node_id
                    || lease.authority_epoch == 0
                    || lease.lease_expires_at_unix_seconds <= unix_time_now()
                    || lease.provider_id.is_empty()
                    || lease.provider_proof.is_empty()
            }) {
                return Err(anyhow!(
                    "policy authority lease is stale or does not match its authority node; ACL writes are disabled"
                ));
            }
            if context.lease.is_some() && guards.is_empty() {
                return Err(anyhow!(
                    "node authority lease exists but no quorum/fencing guard is registered; ACL writes are disabled"
                ));
            }
            for guard in guards {
                guard.check_policy_mutation(&context).with_context(|| {
                    format!(
                        "policy mutation authority guard `{}` denied the write",
                        guard.id()
                    )
                })?;
            }
            Ok(())
        }
        _ => Err(anyhow!(
            "stored Nodes mode is unsupported; ACL writes are disabled"
        )),
    }
}

fn unix_time_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

impl PolicyEngine {
    pub fn new(state: StateStore) -> Self {
        Self::with_events(state, EventBus::default())
    }

    pub fn with_events(state: StateStore, events: EventBus) -> Self {
        Self {
            providers: RwLock::new(HashMap::new()),
            mutation_authority_guards: RwLock::new(HashMap::new()),
            evaluation_authority_guards: RwLock::new(HashMap::new()),
            state,
            events,
        }
    }

    /// Register a provider-backed policy mutation guard. Guards are consulted inside the same
    /// SQLite transaction that commits ACL changes. Duplicate provider ids fail closed.
    pub fn register_mutation_authority_guard(
        &self,
        guard: Arc<dyn PolicyMutationAuthorityGuard>,
    ) -> Result<()> {
        let id = guard.id();
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(anyhow!("policy mutation authority guard id is invalid"));
        }
        let mut guards = self
            .mutation_authority_guards
            .write()
            .map_err(|_| anyhow!("policy mutation authority guard registry is poisoned"))?;
        if guards.contains_key(id) {
            return Err(anyhow!(
                "policy mutation authority guard `{id}` is already registered"
            ));
        }
        guards.insert(id.to_owned(), guard);
        Ok(())
    }

    fn mutation_authority_guards(&self) -> Result<Vec<Arc<dyn PolicyMutationAuthorityGuard>>> {
        let guards = self
            .mutation_authority_guards
            .read()
            .map_err(|_| anyhow!("policy mutation authority guard registry is poisoned"))?;
        let mut guards: Vec<_> = guards.values().cloned().collect();
        guards.sort_by(|left, right| left.id().cmp(right.id()));
        Ok(guards)
    }

    /// Register an authority guard that runs before policy decisions. Duplicate ids fail closed.
    pub fn register_evaluation_authority_guard(
        &self,
        guard: Arc<dyn PolicyEvaluationAuthorityGuard>,
    ) -> Result<()> {
        let id = guard.id();
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(anyhow!("policy evaluation authority guard id is invalid"));
        }
        let mut guards = self
            .evaluation_authority_guards
            .write()
            .map_err(|_| anyhow!("policy evaluation authority guard registry is poisoned"))?;
        if guards.contains_key(id) {
            return Err(anyhow!(
                "policy evaluation authority guard `{id}` is already registered"
            ));
        }
        guards.insert(id.to_owned(), guard);
        Ok(())
    }

    fn evaluation_authority_guards(&self) -> Result<Vec<Arc<dyn PolicyEvaluationAuthorityGuard>>> {
        let guards = self
            .evaluation_authority_guards
            .read()
            .map_err(|_| anyhow!("policy evaluation authority guard registry is poisoned"))?;
        let mut guards: Vec<_> = guards.values().cloned().collect();
        guards.sort_by(|left, right| left.id().cmp(right.id()));
        Ok(guards)
    }

    fn evaluation_authority_context(&self) -> Result<PolicyEvaluationAuthorityContext> {
        self.state.transaction(|transaction| {
            let configuration: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (NODE_CONFIGURATION_NAMESPACE, NODE_CONFIGURATION_KEY),
                    |row| row.get(0),
                )
                .optional()?;
            let serialized_lease: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
                    |row| row.get(0),
                )
                .optional()?;
            let lease = serialized_lease
                .map(|value| {
                    serde_json::from_str(&value).context("stored node authority lease is invalid")
                })
                .transpose()?;
            let Some(configuration) = configuration else {
                if lease.is_some() {
                    bail!("node authority lease exists without Nodes configuration")
                }
                return Ok(PolicyEvaluationAuthorityContext {
                    mode: "unconfigured".into(),
                    local_node_id: String::new(),
                    primary_node_id: String::new(),
                    lease: None,
                });
            };
            let configuration: serde_json::Value = serde_json::from_str(&configuration)
                .context("stored Nodes authority configuration is invalid")?;
            let mode = configuration
                .get("mode")
                .and_then(serde_json::Value::as_str)
                .context("stored Nodes mode is invalid")?;
            let local_node_id = configuration
                .get("local_node_id")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .context("stored local node identity is invalid")?;
            let primary_node_id = match mode {
                "mesh" => {
                    if lease.is_some() {
                        bail!("mesh configuration has a primary authority lease")
                    }
                    "".to_owned()
                }
                "master_slave" => configuration
                    .get("master_node_id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|value| !value.is_empty())
                    .context("stored primary node identity is invalid")?
                    .to_owned(),
                _ => bail!("stored Nodes mode is unsupported"),
            };
            Ok(PolicyEvaluationAuthorityContext {
                mode: mode.to_owned(),
                local_node_id: local_node_id.to_owned(),
                primary_node_id,
                lease,
            })
        })
    }

    pub fn upsert_rule(&self, rule: &AclRule) -> Result<()> {
        validate_acl_rule(rule)?;
        let serialized = serde_json::to_string(rule)?;
        let guards = self.mutation_authority_guards()?;
        let revision = self.state.transaction(|transaction| {
            ensure_policy_mutation_authority(transaction, &guards, None)?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (ACL_NAMESPACE, &rule.id, serialized),
            )?;
            let previous = transaction
                .query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                    (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY),
                    |row| row.get::<_, String>(0),
                )?;
            let revision = previous
                .parse::<u64>()
                .map_err(|_| anyhow!("stored ACL policy revision is invalid"))?
                .checked_add(1)
                .ok_or_else(|| anyhow!("ACL policy revision is exhausted"))?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY, revision.to_string()),
            )?;
            Ok(revision)
        })?;
        self.publish_policy_changed(revision);
        Ok(())
    }

    pub fn remove_rule(&self, id: &str) -> Result<()> {
        let guards = self.mutation_authority_guards()?;
        let revision = self.state.transaction(|transaction| {
            ensure_policy_mutation_authority(transaction, &guards, None)?;
            let changed = transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (ACL_NAMESPACE, id),
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let previous = transaction
                .query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                    (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY),
                    |row| row.get::<_, String>(0),
                )?;
            let revision = previous
                .parse::<u64>()
                .map_err(|_| anyhow!("stored ACL policy revision is invalid"))?
                .checked_add(1)
                .ok_or_else(|| anyhow!("ACL policy revision is exhausted"))?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY, revision.to_string()),
            )?;
            Ok(Some(revision))
        })?;
        if let Some(revision) = revision {
            self.publish_policy_changed(revision);
        }
        Ok(())
    }

    /// Revoke or remove the configured primary as a trusted policy authority on a secondary.
    /// This narrow recovery action can only delete the fixed `node-policy.` rule namespace and
    /// authority checkpoints; it cannot insert or modify rules. Peer state and replicated policy
    /// are changed in the same SQLite transaction so revocation cannot leave stale ACL grants.
    pub fn remove_replicated_policy_authority(
        &self,
        authority_node_id: &str,
        remove_peer: bool,
    ) -> Result<()> {
        validate_node_policy_authority_id(authority_node_id)?;
        let changed_revision = self.state.transaction(|transaction| {
            let configuration: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (NODE_CONFIGURATION_NAMESPACE, NODE_CONFIGURATION_KEY),
                    |row| row.get(0),
                )
                .context("Nodes configuration is required to remove a policy authority")?;
            let configuration: serde_json::Value = serde_json::from_str(&configuration)
                .context("stored Nodes configuration is invalid")?;
            let mode = configuration
                .get("mode")
                .and_then(serde_json::Value::as_str)
                .context("stored Nodes mode is invalid")?;
            let local_node_id = configuration
                .get("local_node_id")
                .and_then(serde_json::Value::as_str)
                .context("stored local node identity is invalid")?;
            let primary_node_id = configuration
                .get("master_node_id")
                .and_then(serde_json::Value::as_str)
                .context("stored primary node identity is invalid")?;
            if mode != "master_slave"
                || local_node_id == authority_node_id
                || primary_node_id != authority_node_id
            {
                bail!("requested node is not the configured remote policy authority")
            }

            let peer_value: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace='nodes.peers' AND key=?1",
                    [authority_node_id],
                    |row| row.get(0),
                )
                .optional()?;
            if remove_peer {
                if peer_value.is_some() {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace='nodes.peers' AND key=?1",
                        [authority_node_id],
                    )?;
                }
            } else {
                let peer_value = peer_value
                    .context("configured policy authority peer is missing")?;
                let mut peer: serde_json::Value = serde_json::from_str(&peer_value)
                    .context("stored policy authority peer is invalid")?;
                if peer.get("node_id").and_then(serde_json::Value::as_str)
                    != Some(authority_node_id)
                {
                    bail!("stored peer identity does not match the policy authority")
                }
                let revoked = peer
                    .get("revoked")
                    .and_then(serde_json::Value::as_bool)
                    .context("stored peer revocation state is invalid")?;
                if revoked {
                    // Already revoked; this remains an idempotent cleanup operation.
                } else {
                    peer.as_object_mut()
                        .context("stored peer record is invalid")?
                        .insert("revoked".into(), serde_json::Value::Bool(true));
                    transaction.execute(
                        "UPDATE kv SET value=?1 WHERE namespace='nodes.peers' AND key=?2",
                        (serde_json::to_string(&peer)?, authority_node_id),
                    )?;
                }
            };

            let removed_rules = transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND substr(key,1,12)='node-policy.'",
                [ACL_NAMESPACE],
            )?;
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (NODE_POLICY_SYNC_NAMESPACE, authority_node_id),
            )?;
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
            )?;
            for suffix in ["digest", "pending", "quarantine"] {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (
                        NODE_POLICY_SNAPSHOT_STATE_NAMESPACE,
                        format!("{authority_node_id}:{suffix}"),
                    ),
                )?;
            }
            if removed_rules == 0 {
                return Ok(None);
            }
            let previous = transaction.query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY),
                |row| row.get::<_, String>(0),
            )?;
            let revision = previous
                .parse::<u64>()
                .context("stored ACL policy revision is invalid")?
                .checked_add(1)
                .context("ACL policy revision is exhausted")?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY, revision.to_string()),
            )?;
            Ok(Some(revision))
        })?;
        if let Some(revision) = changed_revision {
            self.publish_policy_changed(revision);
        }
        Ok(())
    }

    fn publish_policy_changed(&self, revision: u64) {
        self.events.publish(Event::new(
            "policy.changed",
            "homekhelper-core",
            serde_json::json!({"revision": revision}),
        ));
    }

    pub fn revision(&self) -> Result<u64> {
        self.state
            .get(ACL_REVISION_NAMESPACE, ACL_REVISION_KEY)?
            .map_or(Ok(0), |revision| {
                revision
                    .parse::<u64>()
                    .map_err(|_| anyhow!("stored ACL policy revision is invalid"))
            })
    }

    /// Atomically replace a complete set of rules owned by one namespaced provider. Every
    /// incoming rule is validated before the transaction starts; then old matching rules are
    /// removed and the new set is written in one SQLite commit. This prevents a failed policy
    /// synchronization from exposing a partially-applied ACL snapshot.
    pub fn replace_rules_with_id_prefix(&self, prefix: &str, rules: &[AclRule]) -> Result<()> {
        self.replace_rules_with_id_prefix_and_revision_inner(prefix, rules, None, None)
    }

    /// Atomically replace a provider-owned rule set and persist a monotonic source revision.
    /// The revision check and ACL replacement share one transaction, preventing concurrent
    /// snapshots from both passing a stale pre-check and then applying out of order.
    pub fn replace_rules_with_id_prefix_at_revision(
        &self,
        prefix: &str,
        rules: &[AclRule],
        revision_namespace: &str,
        revision_key: &str,
        revision: u64,
    ) -> Result<()> {
        validate_policy_revision_key(revision_namespace, revision_key)?;
        self.replace_rules_with_id_prefix_and_revision_inner(
            prefix,
            rules,
            Some((revision_namespace, revision_key, revision)),
            None,
        )
    }

    pub fn replace_rules_with_id_prefix_at_revision_from_authority(
        &self,
        prefix: &str,
        rules: &[AclRule],
        revision_namespace: &str,
        revision_key: &str,
        revision: u64,
        authority: PolicyReplicaAuthority<'_>,
    ) -> Result<()> {
        validate_policy_revision_key(revision_namespace, revision_key)?;
        validate_node_policy_authority_id(authority.authority_node_id)?;
        self.replace_rules_with_id_prefix_and_revision_inner(
            prefix,
            rules,
            Some((revision_namespace, revision_key, revision)),
            Some((authority.authority_node_id, authority.lease)),
        )
    }

    fn replace_rules_with_id_prefix_and_revision_inner(
        &self,
        prefix: &str,
        rules: &[AclRule],
        revision_checkpoint: Option<(&str, &str, u64)>,
        replica_authority: Option<(&str, Option<&PolicyAuthorityState>)>,
    ) -> Result<()> {
        if prefix.is_empty()
            || prefix.len() > 128
            || !prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(anyhow!("ACL rule prefix must be a portable identifier"));
        }

        let mut serialized_rules = Vec::with_capacity(rules.len());
        let mut ids = std::collections::BTreeSet::new();
        for rule in rules {
            validate_acl_rule(rule)?;
            if !rule.id.starts_with(prefix) {
                return Err(anyhow!(
                    "replacement ACL rule is outside the requested prefix"
                ));
            }
            if !ids.insert(rule.id.as_str()) {
                return Err(anyhow!("replacement ACL set contains duplicate rule ids"));
            }
            serialized_rules.push((rule.id.clone(), serde_json::to_string(rule)?));
        }

        let guards = self.mutation_authority_guards()?;
        let changed_revision = self.state.transaction(|transaction| {
            let implicit_replica_authority = revision_checkpoint
                .map(|(_, revision_key, _)| (revision_key, None));
            ensure_policy_mutation_authority(
                transaction,
                &guards,
                replica_authority.or(implicit_replica_authority),
            )?;
            if let Some((namespace, key, revision)) = revision_checkpoint {
                let previous_revision = {
                    let mut statement = transaction
                        .prepare("SELECT value FROM kv WHERE namespace=?1 AND key=?2")?;
                    let mut rows = statement.query((namespace, key))?;
                    match rows.next()? {
                        Some(row) => {
                            let value: String = row.get(0)?;
                            value
                                .parse::<u64>()
                                .map_err(|_| anyhow!("stored policy revision is invalid"))?
                        }
                        None => 0,
                    }
                };
                if revision <= previous_revision {
                    return Err(anyhow!(
                        "policy snapshot revision is not newer than the applied revision"
                    ));
                }
            }

            if let Some((_, Some(lease))) = replica_authority {
                let previous: Option<String> = transaction
                    .query_row(
                        "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                        (NODE_AUTHORITY_STATE_NAMESPACE, NODE_AUTHORITY_STATE_KEY),
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(previous) = previous {
                    let previous: PolicyAuthorityState = serde_json::from_str(&previous)
                        .context("stored authority lease is invalid")?;
                    if previous.cluster_id != lease.cluster_id
                        || previous.local_node_id != lease.local_node_id
                        || lease.authority_epoch < previous.authority_epoch
                        || (lease.authority_epoch == previous.authority_epoch
                            && lease.lease_expires_at_unix_seconds
                                < previous.lease_expires_at_unix_seconds)
                    {
                        bail!("replicated authority lease regresses persisted authority state")
                    }
                }
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (
                        NODE_AUTHORITY_STATE_NAMESPACE,
                        NODE_AUTHORITY_STATE_KEY,
                        serde_json::to_string(lease)?,
                    ),
                )?;
            }

            let existing = {
                let mut statement = transaction
                    .prepare("SELECT key,value FROM kv WHERE namespace=?1 AND substr(key,1,?2)=?3 ORDER BY key")?;
                let rows = statement
                    .query_map((ACL_NAMESPACE, prefix.len() as i64, prefix), |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            let mut desired = serialized_rules.clone();
            desired.sort_by(|left, right| left.0.cmp(&right.0));
            let changed = existing != desired;
            for (key, _) in existing {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ACL_NAMESPACE, key),
                )?;
            }
            for (id, value) in &serialized_rules {
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                    (ACL_NAMESPACE, id, value),
                )?;
            }
            if let Some((namespace, key, revision)) = revision_checkpoint {
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (namespace, key, revision.to_string()),
                )?;
            }
            if !changed {
                return Ok(None);
            }
            let previous = transaction
                .query_row(
                    "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                    (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY),
                    |row| row.get::<_, String>(0),
                )?;
            let revision = previous
                .parse::<u64>()
                .map_err(|_| anyhow!("stored ACL policy revision is invalid"))?
                .checked_add(1)
                .ok_or_else(|| anyhow!("ACL policy revision is exhausted"))?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (ACL_REVISION_NAMESPACE, ACL_REVISION_KEY, revision.to_string()),
            )?;
            Ok(Some(revision))
        })?;
        if let Some(revision) = changed_revision {
            self.publish_policy_changed(revision);
        }
        Ok(())
    }

    pub fn rules(&self) -> Result<Vec<AclRule>> {
        let mut rules: Vec<AclRule> = self
            .state
            .list(ACL_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        rules.sort_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| {
                    matches!(left.effect, AclEffect::Allow)
                        .cmp(&matches!(right.effect, AclEffect::Allow))
                })
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(rules)
    }

    pub fn register(&self, provider: Arc<dyn PolicyProvider>) {
        self.providers
            .write()
            .expect("policy provider lock poisoned")
            .insert(provider.id().to_owned(), provider);
    }

    pub async fn evaluate(&self, subject: &Subject, request: &PolicyRequest) -> PolicyDecision {
        let evaluation_guards = match self.evaluation_authority_guards() {
            Ok(guards) => guards,
            Err(error) => {
                return PolicyDecision {
                    allowed: false,
                    reason: format!("policy evaluation authority unavailable: {error}"),
                    obligations: vec![],
                };
            }
        };
        let evaluation_context = if evaluation_guards.is_empty() {
            None
        } else {
            let context = match self.evaluation_authority_context() {
                Ok(context) => context,
                Err(error) => {
                    return PolicyDecision {
                        allowed: false,
                        reason: format!("policy evaluation authority state unavailable: {error}"),
                        obligations: vec![],
                    };
                }
            };
            for guard in &evaluation_guards {
                if let Err(error) = guard.check_policy_evaluation(&context) {
                    return PolicyDecision {
                        allowed: false,
                        reason: format!(
                            "policy evaluation authority guard `{}` denied the decision: {error}",
                            guard.id()
                        ),
                        obligations: vec![],
                    };
                }
            }
            Some(context)
        };

        let providers: Vec<_> = self
            .providers
            .read()
            .expect("policy provider lock poisoned")
            .iter()
            .map(|(id, provider)| (id.clone(), Arc::clone(provider)))
            .collect();
        let mut request = request.clone();
        for (provider_id, provider) in &providers {
            if let Err(error) = provider.enrich_context(subject, &mut request).await {
                return PolicyDecision {
                    allowed: false,
                    reason: format!(
                        "policy provider {provider_id} context resolution failed: {error}"
                    ),
                    obligations: vec![],
                };
            }
        }
        // Context enrichment may await external identity providers. Re-check the local lease and
        // fencing state immediately before using any ACL/capability result so a lease that
        // expires during that wait does not authorize the request.
        if let Some(context) = evaluation_context.as_ref() {
            for guard in &evaluation_guards {
                if let Err(error) = guard.check_policy_evaluation(context) {
                    return PolicyDecision {
                        allowed: false,
                        reason: format!(
                            "policy evaluation authority guard `{}` denied the decision: {error}",
                            guard.id()
                        ),
                        obligations: vec![],
                    };
                }
            }
        }
        match self.rules() {
            Ok(rules) => {
                for rule in rules {
                    if rule_matches(&rule, subject, &request) {
                        return PolicyDecision {
                            allowed: rule.effect == AclEffect::Allow,
                            reason: format!("ACL rule {}", rule.id),
                            obligations: vec![],
                        };
                    }
                }
            }
            Err(error) => {
                return PolicyDecision {
                    allowed: false,
                    reason: format!("ACL state unavailable: {error}"),
                    obligations: vec![],
                };
            }
        }
        if subject.roles.contains("administrator")
            || subject.capabilities.allows("*")
            || subject.capabilities.allows(&request.action)
        {
            return PolicyDecision {
                allowed: true,
                reason: "local policy allowed".into(),
                obligations: vec![],
            };
        }

        // Every authenticated user needs a small set of read-only shell endpoints to reach an
        // authorized workspace. A plugin-specific `plugin.view` is deliberately *not* included:
        // it controls page visibility and must remain ACL-driven per plugin.
        if matches!(
            request.action.as_str(),
            "system.performance.view" | "ui.preferences.manage"
        ) || (request.action == "plugin.view"
            && matches!(request.resource.as_str(), "plugins" | "plugins.ui"))
        {
            return PolicyDecision {
                allowed: true,
                reason: "authenticated shell access".into(),
                obligations: vec![],
            };
        }

        for (provider_id, provider) in providers {
            match provider.evaluate(subject, &request).await {
                Ok(Some(decision)) => return decision,
                Ok(None) => {}
                Err(error) => {
                    return PolicyDecision {
                        allowed: false,
                        reason: format!("policy provider {provider_id} failed: {error}"),
                        obligations: vec![],
                    };
                }
            }
        }

        PolicyDecision {
            allowed: false,
            reason: "no policy allowed this action".into(),
            obligations: vec![],
        }
    }
}

fn validate_policy_revision_key(revision_namespace: &str, revision_key: &str) -> Result<()> {
    for (label, value) in [
        ("revision namespace", revision_namespace),
        ("revision key", revision_key),
    ] {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(anyhow!("{label} must be a portable identifier"));
        }
    }
    Ok(())
}

fn validate_node_policy_authority_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(anyhow!("policy snapshot authority id is invalid"));
    }
    Ok(())
}

fn validate_acl_rule(rule: &AclRule) -> Result<()> {
    if rule.id.is_empty()
        || rule.id.len() > 128
        || !rule
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(anyhow!("ACL rule id must be a portable identifier"));
    }
    for (label, pattern) in [("resource", &rule.resource), ("action", &rule.action)] {
        if pattern.is_empty()
            || pattern.len() > 256
            || pattern
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || pattern.matches('*').count() > 1
        {
            return Err(anyhow!("ACL {label} pattern is invalid"));
        }
    }
    match &rule.subject {
        AclSubject::Everyone => {}
        AclSubject::User(value)
        | AclSubject::Group(value)
        | AclSubject::Role(value)
        | AclSubject::NetworkLogin(value)
        | AclSubject::NetworkNode(value)
        | AclSubject::NetworkTag(value) => validate_acl_subject_component("subject", value)?,
        AclSubject::Context { key, value } => {
            validate_acl_subject_component("context key", key)?;
            validate_acl_subject_component("context value", value)?;
        }
    }
    Ok(())
}

fn validate_acl_subject_component(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':' | b'@')
        })
    {
        return Err(anyhow!("ACL {label} must be a portable identifier"));
    }
    Ok(())
}

fn rule_matches(rule: &AclRule, subject: &Subject, request: &PolicyRequest) -> bool {
    let subject_matches = match &rule.subject {
        AclSubject::User(username) => username == &subject.username,
        AclSubject::Group(group) => subject.groups.contains(group),
        AclSubject::Role(role) => subject.roles.contains(role),
        AclSubject::Everyone => true,
        AclSubject::NetworkLogin(login) => request
            .context
            .get("network_login")
            .is_some_and(|value| value == login),
        AclSubject::NetworkNode(node) => request
            .context
            .get("network_node")
            .is_some_and(|value| value == node),
        AclSubject::NetworkTag(tag) => request
            .context
            .get("network_tags")
            .is_some_and(|tags| tags.split(',').any(|candidate| candidate.trim() == tag)),
        AclSubject::Context { key, value } => request
            .context
            .get(key)
            .is_some_and(|actual| actual == value),
    };
    subject_matches
        && pattern_matches(&rule.resource, &request.resource)
        && pattern_matches(&rule.action, &request.action)
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        Some((prefix, suffix)) => value.starts_with(prefix) && value.ends_with(suffix),
        None => pattern == value,
    }
}

pub struct PluginManager {
    // Plugin registration is an administrative operation, not a hot path.
    plugins: RwLock<HashMap<String, Arc<dyn Plugin>>>,
    builtin_plugin_allowlist: RwLock<Option<HashSet<String>>>,
    events: EventBus,
    state: StateStore,
    host_os: String,
}

impl PluginManager {
    pub fn new(events: EventBus, state: StateStore) -> Self {
        Self::new_for_platform(events, state, std::env::consts::OS)
    }

    pub fn new_for_platform(
        events: EventBus,
        state: StateStore,
        host_os: impl Into<String>,
    ) -> Self {
        Self {
            plugins: RwLock::new(HashMap::new()),
            builtin_plugin_allowlist: RwLock::new(None),
            events,
            state,
            host_os: host_os.into(),
        }
    }

    /// Restrict built-in modules registered after this call. External generation plugins use
    /// `register_external` and remain independent of the installation profile.
    pub fn set_builtin_plugin_allowlist(&self, plugin_ids: impl IntoIterator<Item = String>) {
        *self
            .builtin_plugin_allowlist
            .write()
            .expect("plugin profile lock poisoned") = Some(plugin_ids.into_iter().collect());
    }

    pub async fn register(&self, plugin: Arc<dyn Plugin>) -> Result<()> {
        self.register_with_profile(plugin, false).await
    }

    /// Register an independently installed plugin, regardless of the built-in installation
    /// profile. The caller must enforce the generation's own integrity and dependency checks.
    pub async fn register_external(&self, plugin: Arc<dyn Plugin>) -> Result<()> {
        self.register_with_profile(plugin, true).await
    }

    async fn register_with_profile(&self, plugin: Arc<dyn Plugin>, external: bool) -> Result<()> {
        let meta = plugin.metadata();
        if !external
            && self
                .builtin_plugin_allowlist
                .read()
                .expect("plugin profile lock poisoned")
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(&meta.id))
        {
            return Ok(());
        }
        if meta.plugin_api_version != PLUGIN_API_VERSION {
            return Err(anyhow!(
                "plugin {} requires unsupported host API version {}",
                meta.id,
                meta.plugin_api_version
            ));
        }
        validate_plugin_package_version(&meta.version)
            .with_context(|| format!("plugin {} has an invalid package version", meta.id))?;
        validate_ui_contributions(plugin.as_ref())
            .with_context(|| format!("plugin {} has invalid UI contributions", meta.id))?;
        if !meta
            .platforms
            .iter()
            .any(|platform| platform == &self.host_os)
        {
            return Err(anyhow!(
                "plugin {} does not support host platform {}",
                meta.id,
                self.host_os
            ));
        }
        {
            let plugins = self.plugins.read().expect("plugin lock poisoned");
            if plugins.contains_key(&meta.id) {
                return Err(anyhow!("plugin {} already registered", meta.id));
            }
        }

        // Never hold the registry lock while calling plugin code.
        plugin
            .init(PluginContext {
                events: self.events.clone(),
                state: self.state.clone(),
            })
            .await?;
        if let Err(start_error) = plugin.start().await {
            return match plugin.stop().await {
                Ok(()) => Err(start_error.context("plugin start failed; cleanup completed")),
                Err(cleanup_error) => Err(start_error.context(format!(
                    "plugin start failed; cleanup also failed: {cleanup_error:#}"
                ))),
            };
        }

        self.plugins
            .write()
            .expect("plugin lock poisoned")
            .insert(meta.id.clone(), plugin);

        // EventBus drops the event immediately when nobody is listening.
        self.events.publish(Event::new(
            "plugin.started",
            "core",
            serde_json::to_value(meta)?,
        ));
        Ok(())
    }

    /// Stop and remove a plugin. A failed stop leaves it registered so callers never believe a
    /// still-running plugin has been disabled. Plugin code is called outside the registry lock.
    pub async fn unregister(&self, id: &str) -> Result<()> {
        let plugin = self
            .get(id)
            .with_context(|| format!("plugin {id} is not registered"))?;
        let metadata = plugin.metadata();
        plugin.stop().await?;
        let removed = self
            .plugins
            .write()
            .expect("plugin lock poisoned")
            .remove(id)
            .context("plugin disappeared while it was stopping")?;
        if !Arc::ptr_eq(&plugin, &removed) {
            return Err(anyhow!("plugin {id} changed while it was stopping"));
        }
        self.events.publish(Event::new(
            "plugin.stopped",
            "core",
            serde_json::to_value(metadata)?,
        ));
        Ok(())
    }

    /// Stop every registered plugin during daemon shutdown. All plugins receive a stop request
    /// even when one fails; the caller receives a concise aggregate error after cleanup.
    pub async fn shutdown(&self) -> Result<()> {
        let ids: Vec<_> = self
            .plugins
            .read()
            .expect("plugin lock poisoned")
            .keys()
            .cloned()
            .collect();
        let mut failures = Vec::new();
        for id in ids {
            if let Err(error) = self.unregister(&id).await {
                failures.push(format!("{id}: {error:#}"));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!("plugin shutdown failures: {}", failures.join("; ")))
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<dyn Plugin>> {
        self.plugins
            .read()
            .expect("plugin lock poisoned")
            .get(id)
            .cloned()
    }

    pub fn operations(&self, id: &str) -> Option<Vec<homekhelper_plugin_api::PluginOperation>> {
        self.get(id).map(|plugin| plugin.operations())
    }

    pub fn list(&self) -> Vec<PluginMetadata> {
        let mut list: Vec<_> = self
            .plugins
            .read()
            .expect("plugin lock poisoned")
            .values()
            .map(|plugin| plugin.metadata())
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    pub fn ui_contributions(&self) -> Vec<(String, UiContribution)> {
        let plugins = self.plugins.read().expect("plugin lock poisoned");
        let mut out = Vec::new();
        for (id, plugin) in plugins.iter() {
            out.extend(plugin.ui().into_iter().map(|ui| (id.clone(), ui)));
        }
        out
    }

    pub fn statuses(&self) -> Vec<(PluginMetadata, serde_json::Value)> {
        self.plugins
            .read()
            .expect("plugin lock poisoned")
            .values()
            .map(|p| (p.metadata(), p.status()))
            .collect()
    }
    pub fn len(&self) -> usize {
        self.plugins.read().expect("plugin lock poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.plugins
            .read()
            .expect("plugin lock poisoned")
            .is_empty()
    }
}

fn validate_ui_contributions(plugin: &dyn Plugin) -> Result<()> {
    let operations = plugin.operations();
    for contribution in plugin.ui() {
        match &contribution {
            UiContribution::WorkspacePage {
                workspace_id,
                workspace_title,
                workspace_icon,
                route,
                title,
                icon,
            } if !portable_ui_identifier(workspace_id)
                || workspace_title.is_empty()
                || workspace_title.len() > 96
                || workspace_icon.is_empty()
                || workspace_icon.len() > 64
                || route.is_empty()
                || route.len() > 256
                || title.is_empty()
                || title.len() > 128
                || icon.is_empty()
                || icon.len() > 64 =>
            {
                return Err(anyhow!("workspace page contribution is invalid"));
            }
            _ => {}
        }
        let (
            id,
            targets,
            extensions,
            directories,
            operation,
            title,
            description,
            is_opener,
            download_result_field,
        ) = match &contribution {
            UiContribution::FileOpener {
                id,
                targets,
                extensions,
                operation,
                title,
                description,
                ..
            } => (
                id,
                targets,
                extensions,
                false,
                operation,
                title,
                description,
                true,
                &None,
            ),
            UiContribution::FileAction {
                id,
                targets,
                extensions,
                directories,
                download_result_field,
                operation,
                title,
                description,
                ..
            } => (
                id,
                targets,
                extensions,
                *directories,
                operation,
                title,
                description,
                false,
                download_result_field,
            ),
            _ => continue,
        };
        if id.is_empty()
            || id.len() > 96
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(anyhow!("file contribution id is not portable"));
        }
        if title.is_empty() || title.len() > 128 || description.len() > 512 {
            return Err(anyhow!("file contribution title or description is invalid"));
        }
        if download_result_field.as_ref().is_some_and(|field| {
            field.is_empty()
                || field.len() > 64
                || !field
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }) {
            return Err(anyhow!("file action download result field is invalid"));
        }
        if targets.is_empty()
            || extensions.len() > 64
            || (is_opener && extensions.is_empty())
            || (!is_opener && !directories && extensions.is_empty())
        {
            return Err(anyhow!(
                "file contribution must declare bounded targets and scope"
            ));
        }
        if extensions.iter().any(|extension| {
            extension.is_empty()
                || extension.len() > 32
                || !extension
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.')
        }) {
            return Err(anyhow!("file opener extension is invalid"));
        }
        if !operations
            .iter()
            .any(|candidate| candidate.id == *operation)
        {
            return Err(anyhow!("file contribution references an unknown operation"));
        }
    }
    Ok(())
}

fn portable_ui_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[derive(Clone)]
pub struct Core {
    pub audit: Arc<AuditLog>,
    pub auth: Arc<AuthService>,
    pub events: EventBus,
    pub plugins: Arc<PluginManager>,
    pub policy: Arc<PolicyEngine>,
    pub platform: Arc<dyn Platform>,
    pub scheduler: Arc<Scheduler>,
    pub state: StateStore,
}

impl Core {
    pub fn new(state: StateStore) -> Self {
        let events = EventBus::default();
        let platform = homekhelper_platform::current();
        let host_os = platform.info().os;
        Self {
            audit: Arc::new(AuditLog::new(state.clone())),
            auth: Arc::new(AuthService::new(state.clone())),
            plugins: Arc::new(PluginManager::new_for_platform(
                events.clone(),
                state.clone(),
                host_os,
            )),
            policy: Arc::new(PolicyEngine::with_events(state.clone(), events.clone())),
            platform,
            scheduler: Arc::new(Scheduler::new(state.clone())),
            events,
            state,
        }
    }

    pub fn runtime_footprint(&self) -> RuntimeFootprint {
        RuntimeFootprint {
            plugin_count: self.plugins.len(),
            event_subscribers: self.events.subscriber_count(),
            // HomeKhelper does not run a core metrics polling loop. Metric collectors
            // are expected to be demand/event driven by their owning modules.
            background_metric_pollers: 0,
            budget: PERFORMANCE_BUDGET,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    struct TestMutationAuthorityGuard {
        epoch: u64,
        fenced: bool,
    }

    impl PolicyMutationAuthorityGuard for TestMutationAuthorityGuard {
        fn id(&self) -> &str {
            "test.authority"
        }

        fn check_policy_mutation(&self, context: &PolicyMutationAuthorityContext) -> Result<()> {
            let lease = context
                .lease
                .as_ref()
                .ok_or_else(|| anyhow!("missing lease"))?;
            if lease.authority_epoch != self.epoch {
                return Err(anyhow!("stale authority epoch"));
            }
            if self.fenced {
                return Err(anyhow!("local node is fenced"));
            }
            Ok(())
        }
    }

    fn primary_authority_state(epoch: u64) -> PolicyAuthorityState {
        PolicyAuthorityState {
            version: 1,
            cluster_id: "family-home".into(),
            local_node_id: "node-a".into(),
            authority_epoch: epoch,
            lease_expires_at_unix_seconds: unix_time_now() + 60,
            provider_id: "quorum.test".into(),
            provider_proof: "signed-quorum-lease".into(),
        }
    }

    fn configure_local_primary(state: &StateStore) {
        state
            .put(
                NODE_CONFIGURATION_NAMESPACE,
                NODE_CONFIGURATION_KEY,
                r#"{"mode":"master_slave","local_node_id":"node-a","master_node_id":"node-a"}"#,
            )
            .unwrap();
    }

    fn mutation_test_rule(id: &str) -> AclRule {
        AclRule {
            id: id.into(),
            priority: 10,
            subject: AclSubject::Everyone,
            resource: "app:media".into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        }
    }

    #[test]
    fn primary_policy_writes_keep_legacy_behavior_until_authority_is_provisioned() {
        let state = StateStore::open(":memory:").unwrap();
        configure_local_primary(&state);
        let policy = PolicyEngine::new(state);
        policy
            .upsert_rule(&mutation_test_rule("legacy-primary-write"))
            .unwrap();
        assert_eq!(policy.revision().unwrap(), 1);
    }

    #[test]
    fn policy_writes_reject_stale_epochs_fenced_nodes_and_missing_guards() {
        let state = StateStore::open(":memory:").unwrap();
        configure_local_primary(&state);
        state
            .put(
                NODE_AUTHORITY_STATE_NAMESPACE,
                NODE_AUTHORITY_STATE_KEY,
                &serde_json::to_string(&primary_authority_state(3)).unwrap(),
            )
            .unwrap();
        let policy = PolicyEngine::new(state.clone());
        let rule = mutation_test_rule("guarded-primary-write");

        assert!(policy.upsert_rule(&rule).is_err());
        assert_eq!(policy.revision().unwrap(), 0);

        policy
            .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
                epoch: 4,
                fenced: false,
            }))
            .unwrap();
        assert!(policy.upsert_rule(&rule).is_err());
        assert_eq!(policy.revision().unwrap(), 0);

        state
            .put(
                NODE_AUTHORITY_STATE_NAMESPACE,
                NODE_AUTHORITY_STATE_KEY,
                &serde_json::to_string(&primary_authority_state(4)).unwrap(),
            )
            .unwrap();
        let fenced_policy = PolicyEngine::new(state.clone());
        fenced_policy
            .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
                epoch: 4,
                fenced: true,
            }))
            .unwrap();
        assert!(fenced_policy.upsert_rule(&rule).is_err());
        assert_eq!(fenced_policy.revision().unwrap(), 0);

        let live_policy = PolicyEngine::new(state);
        live_policy
            .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
                epoch: 4,
                fenced: false,
            }))
            .unwrap();
        live_policy.upsert_rule(&rule).unwrap();
        assert_eq!(live_policy.revision().unwrap(), 1);
    }

    #[test]
    fn replicated_policy_snapshots_require_primary_epoch_evidence_when_guarded() {
        let state = StateStore::open(":memory:").unwrap();
        state
            .put(
                NODE_CONFIGURATION_NAMESPACE,
                NODE_CONFIGURATION_KEY,
                r#"{"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"}"#,
            )
            .unwrap();
        let policy = PolicyEngine::new(state);
        policy
            .register_mutation_authority_guard(Arc::new(TestMutationAuthorityGuard {
                epoch: 9,
                fenced: false,
            }))
            .unwrap();
        let rule = mutation_test_rule("node-policy.replica");

        // The old sequence-only path remains usable only before authority guards are provisioned.
        assert!(
            policy
                .replace_rules_with_id_prefix_at_revision(
                    "node-policy.",
                    std::slice::from_ref(&rule),
                    "nodes.policy-sync",
                    "node-a",
                    1,
                )
                .is_err()
        );
        assert_eq!(policy.revision().unwrap(), 0);

        let stale_lease = primary_authority_state(8);
        assert!(
            policy
                .replace_rules_with_id_prefix_at_revision_from_authority(
                    "node-policy.",
                    std::slice::from_ref(&rule),
                    "nodes.policy-sync",
                    "node-a",
                    1,
                    PolicyReplicaAuthority {
                        authority_node_id: "node-a",
                        lease: Some(&stale_lease),
                    },
                )
                .is_err()
        );
        assert_eq!(policy.revision().unwrap(), 0);

        let current_lease = primary_authority_state(9);
        policy
            .replace_rules_with_id_prefix_at_revision_from_authority(
                "node-policy.",
                std::slice::from_ref(&rule),
                "nodes.policy-sync",
                "node-a",
                1,
                PolicyReplicaAuthority {
                    authority_node_id: "node-a",
                    lease: Some(&current_lease),
                },
            )
            .unwrap();
        assert_eq!(policy.revision().unwrap(), 1);
        assert_eq!(policy.rules().unwrap()[0].id, rule.id);
    }

    #[tokio::test]
    async fn acl_mutations_advance_durable_revision_and_publish_after_commit() {
        let state = StateStore::open(":memory:").unwrap();
        let events = EventBus::default();
        let mut receiver = events.subscribe();
        let policy = PolicyEngine::with_events(state, events);

        assert_eq!(policy.revision().unwrap(), 0);
        let rule = AclRule {
            id: "revision-test".into(),
            priority: 10,
            subject: AclSubject::Everyone,
            resource: "app:media".into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        };
        policy.upsert_rule(&rule).unwrap();
        let first = receiver.recv().await.unwrap();
        assert_eq!(first.topic, "policy.changed");
        assert_eq!(first.payload["revision"], 1);
        assert_eq!(policy.revision().unwrap(), 1);

        policy.remove_rule("missing-rule").unwrap();
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
        assert_eq!(policy.revision().unwrap(), 1);

        policy.remove_rule("revision-test").unwrap();
        let second = receiver.recv().await.unwrap();
        assert_eq!(second.payload["revision"], 2);
        assert_eq!(policy.revision().unwrap(), 2);
    }

    #[test]
    fn secondary_keeps_replica_policy_but_rejects_local_acl_mutations() {
        let state = StateStore::open(":memory:").unwrap();
        let policy = PolicyEngine::new(state.clone());
        let primary_rule = AclRule {
            id: "node-policy.primary-allow".into(),
            priority: 100,
            subject: AclSubject::Group("family".into()),
            resource: "app:photos".into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        };
        // Seed policy before the node is configured as a secondary, as if it had received the
        // last valid signed snapshot while the primary was online.
        policy.upsert_rule(&primary_rule).unwrap();
        let previous_revision = policy.revision().unwrap();
        state
            .put(
                NODE_CONFIGURATION_NAMESPACE,
                NODE_CONFIGURATION_KEY,
                r#"{"mode":"master_slave","local_node_id":"node-b","master_node_id":"node-a"}"#,
            )
            .unwrap();

        let local_write = AclRule {
            id: "local-secondary-allow".into(),
            priority: 200,
            subject: AclSubject::Everyone,
            resource: "app:private".into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        };
        assert!(policy.upsert_rule(&local_write).is_err());
        assert!(policy.remove_rule(&primary_rule.id).is_err());
        assert!(
            policy
                .replace_rules_with_id_prefix("local-", std::slice::from_ref(&local_write))
                .is_err()
        );
        assert_eq!(policy.revision().unwrap(), previous_revision);
        let retained = policy.rules().unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].id, primary_rule.id);

        // A verified, monotonic primary snapshot remains the only way to update replica ACLs.
        let replacement = AclRule {
            id: "node-policy.primary-deny".into(),
            priority: 100,
            subject: AclSubject::Group("family".into()),
            resource: "app:photos".into(),
            action: "app.view".into(),
            effect: AclEffect::Deny,
        };
        policy
            .replace_rules_with_id_prefix_at_revision(
                "node-policy.",
                std::slice::from_ref(&replacement),
                "nodes.policy-sync",
                "node-a",
                1,
            )
            .unwrap();
        let updated = policy.rules().unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].id, replacement.id);

        // Corrupt/unknown authority state cannot silently reopen the policy writer.
        state
            .put(NODE_CONFIGURATION_NAMESPACE, NODE_CONFIGURATION_KEY, "{}")
            .unwrap();
        assert!(policy.upsert_rule(&local_write).is_err());
    }

    struct TestPlugin {
        id: String,
        version: String,
        init_calls: Arc<AtomicUsize>,
        start_calls: Arc<AtomicUsize>,
        stop_calls: Arc<AtomicUsize>,
        fail_init: bool,
        fail_start: AtomicBool,
        fail_stop: AtomicBool,
    }

    #[async_trait]
    impl Plugin for TestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: self.id.clone(),
                name: "Test plugin".into(),
                version: self.version.clone(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: homekhelper_plugin_api::PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        async fn init(&self, context: PluginContext) -> Result<()> {
            self.init_calls.fetch_add(1, Ordering::SeqCst);
            context.state.put("plugin-tests", &self.id, "initialized")?;
            if self.fail_init {
                return Err(anyhow!("test init failure"));
            }
            Ok(())
        }

        async fn start(&self) -> Result<()> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_start.load(Ordering::SeqCst) {
                return Err(anyhow!("test start failure"));
            }
            Ok(())
        }

        async fn stop(&self) -> Result<()> {
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_stop.load(Ordering::SeqCst) {
                return Err(anyhow!("test stop failure"));
            }
            Ok(())
        }
    }

    struct FileOpenerPlugin {
        opener_operation: String,
        download_result_field: String,
    }

    #[async_trait]
    impl Plugin for FileOpenerPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "test.file-opener".into(),
                name: "Test file opener".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: homekhelper_plugin_api::PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn ui(&self) -> Vec<UiContribution> {
            vec![
                UiContribution::FileOpener {
                    id: "archive.open".into(),
                    title: "Archive viewer".into(),
                    description: "Open supported archives in a controlled workspace.".into(),
                    targets: vec![homekhelper_plugin_api::FileOpenTarget::Managed],
                    access: homekhelper_plugin_api::FileOpenAccess::ReadOnly,
                    extensions: vec!["zip".into(), "tar.gz".into()],
                    operation: self.opener_operation.clone(),
                },
                UiContribution::FileAction {
                    id: "archive.create".into(),
                    title: "Create archive".into(),
                    description: "Create a new archive from this folder.".into(),
                    targets: vec![homekhelper_plugin_api::FileOpenTarget::Managed],
                    extensions: vec![],
                    directories: true,
                    download_result_field: Some(self.download_result_field.clone()),
                    operation: self.opener_operation.clone(),
                },
            ]
        }

        fn operations(&self) -> Vec<homekhelper_plugin_api::PluginOperation> {
            vec![homekhelper_plugin_api::PluginOperation {
                id: "open".into(),
                title: "Open archive".into(),
                description: "Test operation".into(),
                kind: homekhelper_plugin_api::OperationKind::Query,
                capability: "archive.read".into(),
                input_example: serde_json::json!({}),
            }]
        }
    }

    struct WorkspacePagePlugin {
        workspace_id: String,
    }

    #[async_trait]
    impl Plugin for WorkspacePagePlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "test.workspace-page".into(),
                name: "Test workspace page".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: homekhelper_plugin_api::PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn ui(&self) -> Vec<UiContribution> {
            vec![UiContribution::WorkspacePage {
                workspace_id: self.workspace_id.clone(),
                workspace_title: "Network & access".into(),
                workspace_icon: "network".into(),
                route: "/network/test".into(),
                title: "Test provider".into(),
                icon: "plug".into(),
            }]
        }
    }

    fn test_plugin(
        id: &str,
        fail_init: bool,
    ) -> (
        Arc<TestPlugin>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        test_plugin_with_version(id, "1.0.0", fail_init)
    }

    fn test_plugin_with_version(
        id: &str,
        version: &str,
        fail_init: bool,
    ) -> (
        Arc<TestPlugin>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        let init_calls = Arc::new(AtomicUsize::new(0));
        let start_calls = Arc::new(AtomicUsize::new(0));
        let stop_calls = Arc::new(AtomicUsize::new(0));
        let plugin = Arc::new(TestPlugin {
            id: id.into(),
            version: version.into(),
            init_calls: Arc::clone(&init_calls),
            start_calls: Arc::clone(&start_calls),
            stop_calls: Arc::clone(&stop_calls),
            fail_init,
            fail_start: AtomicBool::new(false),
            fail_stop: AtomicBool::new(false),
        });
        (plugin, init_calls, start_calls, stop_calls)
    }

    #[tokio::test]
    async fn plugin_registration_initializes_starts_and_publishes_an_event() {
        let state = StateStore::open(":memory:").unwrap();
        let events = EventBus::new(4);
        let mut receiver = events.subscribe();
        let manager = PluginManager::new(events, state.clone());
        let (plugin, init_calls, start_calls, _) = test_plugin("test.lifecycle", false);

        manager.register(plugin).await.unwrap();

        assert_eq!(init_calls.load(Ordering::SeqCst), 1);
        assert_eq!(start_calls.load(Ordering::SeqCst), 1);
        assert!(manager.get("test.lifecycle").is_some());
        assert_eq!(
            state
                .get("plugin-tests", "test.lifecycle")
                .unwrap()
                .as_deref(),
            Some("initialized")
        );
        let event = receiver.recv().await.unwrap();
        assert_eq!(event.topic, "plugin.started");
        assert_eq!(event.payload["id"], "test.lifecycle");
    }

    #[tokio::test]
    async fn unsupported_platform_is_rejected_before_plugin_lifecycle_runs() {
        let state = StateStore::open(":memory:").unwrap();
        let manager = PluginManager::new_for_platform(EventBus::new(4), state, "windows");
        let (plugin, init_calls, start_calls, stop_calls) = test_plugin("test.linux-only", false);

        let error = manager.register(plugin).await.unwrap_err().to_string();
        assert!(error.contains("does not support host platform windows"));
        assert_eq!(init_calls.load(Ordering::SeqCst), 0);
        assert_eq!(start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(stop_calls.load(Ordering::SeqCst), 0);
        assert!(manager.is_empty());
    }

    #[tokio::test]
    async fn invalid_package_version_is_rejected_before_plugin_lifecycle_runs() {
        let state = StateStore::open(":memory:").unwrap();
        let manager = PluginManager::new(EventBus::new(4), state);
        let (plugin, init_calls, start_calls, stop_calls) =
            test_plugin_with_version("test.version", "not-semver", false);

        let error = manager.register(plugin).await.unwrap_err().to_string();
        assert!(error.contains("invalid package version"));
        assert_eq!(init_calls.load(Ordering::SeqCst), 0);
        assert_eq!(start_calls.load(Ordering::SeqCst), 0);
        assert_eq!(stop_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn duplicate_and_failed_plugins_are_not_registered() {
        let state = StateStore::open(":memory:").unwrap();
        let manager = PluginManager::new(EventBus::new(4), state);
        let (first, _, _, _) = test_plugin("test.duplicate", false);
        manager.register(first).await.unwrap();
        let (duplicate, duplicate_init, duplicate_start, _) = test_plugin("test.duplicate", false);
        assert!(manager.register(duplicate).await.is_err());
        assert_eq!(duplicate_init.load(Ordering::SeqCst), 0);
        assert_eq!(duplicate_start.load(Ordering::SeqCst), 0);

        let (failed, failed_init, failed_start, _) = test_plugin("test.failed", true);
        assert!(manager.register(failed).await.is_err());
        assert_eq!(failed_init.load(Ordering::SeqCst), 1);
        assert_eq!(failed_start.load(Ordering::SeqCst), 0);
        assert!(manager.get("test.failed").is_none());
    }

    #[tokio::test]
    async fn plugin_unregistration_stops_before_removing_and_publishes_an_event() {
        let state = StateStore::open(":memory:").unwrap();
        let events = EventBus::new(4);
        let mut receiver = events.subscribe();
        let manager = PluginManager::new(events, state);
        let (plugin, _, _, stop_calls) = test_plugin("test.stop", false);
        manager.register(plugin).await.unwrap();
        let _ = receiver.recv().await.unwrap();

        manager.unregister("test.stop").await.unwrap();
        assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
        assert!(manager.get("test.stop").is_none());
        let event = receiver.recv().await.unwrap();
        assert_eq!(event.topic, "plugin.stopped");
        assert_eq!(event.payload["id"], "test.stop");
    }

    #[tokio::test]
    async fn failed_plugin_stop_keeps_the_plugin_registered() {
        let state = StateStore::open(":memory:").unwrap();
        let manager = PluginManager::new(EventBus::new(4), state);
        let (plugin, _, _, stop_calls) = test_plugin("test.stop-failure", false);
        plugin.fail_stop.store(true, Ordering::SeqCst);
        manager.register(plugin).await.unwrap();
        assert!(manager.unregister("test.stop-failure").await.is_err());
        assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
        assert!(manager.get("test.stop-failure").is_some());
    }

    #[tokio::test]
    async fn failed_plugin_start_is_compensated_with_stop_and_never_registered() {
        let state = StateStore::open(":memory:").unwrap();
        let manager = PluginManager::new(EventBus::new(4), state);
        let (plugin, _, start_calls, stop_calls) = test_plugin("test.start-failure", false);
        plugin.fail_start.store(true, Ordering::SeqCst);

        assert!(manager.register(plugin).await.is_err());
        assert_eq!(start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
        assert!(manager.get("test.start-failure").is_none());
    }

    #[tokio::test]
    async fn plugin_shutdown_stops_every_plugin_before_reporting_failures() {
        let state = StateStore::open(":memory:").unwrap();
        let manager = PluginManager::new(EventBus::new(8), state);
        let (healthy, _, _, healthy_stops) = test_plugin("test.shutdown-healthy", false);
        let (failing, _, _, failing_stops) = test_plugin("test.shutdown-failing", false);
        failing.fail_stop.store(true, Ordering::SeqCst);
        manager.register(healthy).await.unwrap();
        manager.register(failing).await.unwrap();

        assert!(manager.shutdown().await.is_err());
        assert_eq!(healthy_stops.load(Ordering::SeqCst), 1);
        assert_eq!(failing_stops.load(Ordering::SeqCst), 1);
        assert!(manager.get("test.shutdown-healthy").is_none());
        assert!(manager.get("test.shutdown-failing").is_some());
    }

    #[tokio::test]
    async fn acl_deny_wins_at_the_same_priority() {
        let state = StateStore::open(":memory:").unwrap();
        let policy = PolicyEngine::new(state);
        policy
            .upsert_rule(&AclRule {
                id: "allow".into(),
                priority: 10,
                subject: AclSubject::Everyone,
                resource: "app:*".into(),
                action: "app.view".into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
        policy
            .upsert_rule(&AclRule {
                id: "deny".into(),
                priority: 10,
                subject: AclSubject::User("alice".into()),
                resource: "app:jellyfin".into(),
                action: "app.view".into(),
                effect: AclEffect::Deny,
            })
            .unwrap();
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "alice".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        assert!(
            !policy
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "app:jellyfin".into(),
                        action: "app.view".into(),
                        context: Default::default()
                    }
                )
                .await
                .allowed
        );
    }

    #[test]
    fn acl_patterns_reject_ambiguous_wildcards_and_unsafe_ids() {
        let mut rule = AclRule {
            id: "valid-rule".into(),
            priority: 1,
            subject: AclSubject::Everyone,
            resource: "app:*".into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        };
        assert!(validate_acl_rule(&rule).is_ok());
        rule.resource = "app:*:more*".into();
        assert!(validate_acl_rule(&rule).is_err());
        rule.resource = "app:*".into();
        rule.id = "unsafe id".into();
        assert!(validate_acl_rule(&rule).is_err());
        rule.id = "valid-rule".into();
        rule.subject = AclSubject::NetworkTag("tag:family".into());
        assert!(validate_acl_rule(&rule).is_ok());
        rule.subject = AclSubject::Context {
            key: "source_ip".into(),
            value: "192.168.1.20".into(),
        };
        assert!(validate_acl_rule(&rule).is_ok());
        rule.subject = AclSubject::NetworkNode("not a node id".into());
        assert!(validate_acl_rule(&rule).is_err());
    }

    #[test]
    fn replacing_provider_acl_rules_is_atomic_and_preserves_local_rules() {
        let state = StateStore::open(":memory:").unwrap();
        let policy = PolicyEngine::new(state.clone());
        let rule = |id: &str, resource: &str| AclRule {
            id: id.into(),
            priority: 10,
            subject: AclSubject::Everyone,
            resource: resource.into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        };

        policy
            .upsert_rule(&rule("local-family", "app:photos"))
            .unwrap();
        policy
            .upsert_rule(&rule("node-policy.old", "app:old"))
            .unwrap();
        policy
            .replace_rules_with_id_prefix("node-policy.", &[rule("node-policy.new", "app:new")])
            .unwrap();
        let active = policy.rules().unwrap();
        assert!(active.iter().any(|entry| entry.id == "local-family"));
        assert!(active.iter().any(|entry| entry.id == "node-policy.new"));
        assert!(!active.iter().any(|entry| entry.id == "node-policy.old"));

        // Invalid replacement input is rejected before the transaction, leaving the active
        // provider rules intact rather than partially removing the old snapshot.
        assert!(
            policy
                .replace_rules_with_id_prefix(
                    "node-policy.",
                    &[rule("unowned-rule", "app:invalid")],
                )
                .is_err()
        );
        let after_failure = policy.rules().unwrap();
        assert!(
            after_failure
                .iter()
                .any(|entry| entry.id == "node-policy.new")
        );
        assert!(after_failure.iter().any(|entry| entry.id == "local-family"));
    }

    #[test]
    fn provider_acl_revision_and_replacement_commit_as_one_monotonic_transition() {
        let state = StateStore::open(":memory:").unwrap();
        let policy = PolicyEngine::new(state.clone());
        let local = AclRule {
            id: "local-break-glass".into(),
            priority: 100,
            subject: AclSubject::Role("administrator".into()),
            resource: "*".into(),
            action: "*".into(),
            effect: AclEffect::Allow,
        };
        let imported = AclRule {
            id: "node-policy.primary-rule".into(),
            priority: 10,
            subject: AclSubject::Everyone,
            resource: "app:media".into(),
            action: "app.view".into(),
            effect: AclEffect::Allow,
        };
        policy.upsert_rule(&local).unwrap();
        policy
            .replace_rules_with_id_prefix_at_revision(
                "node-policy.",
                std::slice::from_ref(&imported),
                "nodes.policy-sync",
                "primary",
                4,
            )
            .unwrap();

        // A stale snapshot cannot clear rules or advance the stored checkpoint.
        assert!(
            policy
                .replace_rules_with_id_prefix_at_revision(
                    "node-policy.",
                    &[],
                    "nodes.policy-sync",
                    "primary",
                    4,
                )
                .is_err()
        );
        assert!(
            policy
                .rules()
                .unwrap()
                .iter()
                .any(|rule| rule.id == imported.id)
        );
        assert_eq!(
            state.get("nodes.policy-sync", "primary").unwrap(),
            Some("4".into())
        );

        // A genuinely newer empty snapshot clears only the provider-owned ACL set.
        policy
            .replace_rules_with_id_prefix_at_revision(
                "node-policy.",
                &[],
                "nodes.policy-sync",
                "primary",
                5,
            )
            .unwrap();
        let rules = policy.rules().unwrap();
        assert!(rules.iter().any(|rule| rule.id == local.id));
        assert!(
            rules
                .iter()
                .all(|rule| !rule.id.starts_with("node-policy."))
        );
        assert_eq!(
            state.get("nodes.policy-sync", "primary").unwrap(),
            Some("5".into())
        );
    }

    #[tokio::test]
    async fn network_and_context_subjects_require_matching_trusted_context() {
        let state = StateStore::open(":memory:").unwrap();
        let policy = PolicyEngine::new(state.clone());
        policy
            .upsert_rule(&AclRule {
                id: "family-network".into(),
                priority: 10,
                subject: AclSubject::NetworkTag("tag:family".into()),
                resource: "share:photos".into(),
                action: "share.connect".into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
        policy
            .upsert_rule(&AclRule {
                id: "deny-guest-node".into(),
                priority: 10,
                subject: AclSubject::NetworkNode("node:guest-laptop".into()),
                resource: "share:photos".into(),
                action: "share.connect".into(),
                effect: AclEffect::Deny,
            })
            .unwrap();
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "guest".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        let request = PolicyRequest {
            resource: "share:photos".into(),
            action: "share.connect".into(),
            context: [
                ("network_tags".into(), "tag:family,tag:media".into()),
                ("network_node".into(), "node:guest-laptop".into()),
            ]
            .into_iter()
            .collect(),
        };
        assert!(!policy.evaluate(&subject, &request).await.allowed);

        let request = PolicyRequest {
            context: [("network_tags".into(), "tag:family".into())]
                .into_iter()
                .collect(),
            ..request
        };
        assert!(policy.evaluate(&subject, &request).await.allowed);

        let reloaded = PolicyEngine::new(state);
        assert!(reloaded.evaluate(&subject, &request).await.allowed);
        assert!(
            !reloaded
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "share:photos".into(),
                        action: "share.connect".into(),
                        context: Default::default(),
                    }
                )
                .await
                .allowed
        );
    }

    struct NetworkContextProvider;

    #[async_trait]
    impl PolicyProvider for NetworkContextProvider {
        fn id(&self) -> &str {
            "test.network-context"
        }

        async fn enrich_context(&self, _: &Subject, request: &mut PolicyRequest) -> Result<()> {
            request
                .context
                .insert("network_node".into(), "node:verified".into());
            Ok(())
        }

        async fn evaluate(&self, _: &Subject, _: &PolicyRequest) -> Result<Option<PolicyDecision>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn provider_enrichment_precedes_persistent_acl_evaluation() {
        let policy = PolicyEngine::new(StateStore::open(":memory:").unwrap());
        policy.register(Arc::new(NetworkContextProvider));
        policy
            .upsert_rule(&AclRule {
                id: "verified-network-node".into(),
                priority: 1,
                subject: AclSubject::NetworkNode("node:verified".into()),
                resource: "share:photos".into(),
                action: "share.connect".into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "guest".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        assert!(
            policy
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "share:photos".into(),
                        action: "share.connect".into(),
                        context: Default::default(),
                    }
                )
                .await
                .allowed
        );
    }

    #[tokio::test]
    async fn higher_priority_rule_overrides_lower_priority_rule() {
        let state = StateStore::open(":memory:").unwrap();
        let policy = PolicyEngine::new(state);
        policy
            .upsert_rule(&AclRule {
                id: "allow".into(),
                priority: 20,
                subject: AclSubject::Everyone,
                resource: "file:*".into(),
                action: "files.read".into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
        policy
            .upsert_rule(&AclRule {
                id: "deny".into(),
                priority: 10,
                subject: AclSubject::Everyone,
                resource: "file:private/*".into(),
                action: "files.read".into(),
                effect: AclEffect::Deny,
            })
            .unwrap();
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "alice".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        assert!(
            policy
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "file:private/notes.txt".into(),
                        action: "files.read".into(),
                        context: Default::default()
                    }
                )
                .await
                .allowed
        );
    }

    #[tokio::test]
    async fn unmatched_subject_is_not_granted_access() {
        let state = StateStore::open(":memory:").unwrap();
        let policy = PolicyEngine::new(state);
        policy
            .upsert_rule(&AclRule {
                id: "family".into(),
                priority: 1,
                subject: AclSubject::Group("family".into()),
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                effect: AclEffect::Allow,
            })
            .unwrap();
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "guest".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        assert!(
            !policy
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "app:jellyfin".into(),
                        action: "app.open".into(),
                        context: Default::default()
                    }
                )
                .await
                .allowed
        );
    }

    #[tokio::test]
    async fn authenticated_shell_access_does_not_grant_every_app() {
        let policy = PolicyEngine::new(StateStore::open(":memory:").unwrap());
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "guest".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        assert!(
            !policy
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "plugin:apps.core".into(),
                        action: "plugin.view".into(),
                        context: Default::default(),
                    },
                )
                .await
                .allowed
        );
        assert!(
            policy
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "plugins".into(),
                        action: "plugin.view".into(),
                        context: Default::default(),
                    },
                )
                .await
                .allowed
        );
        assert!(
            !policy
                .evaluate(
                    &subject,
                    &PolicyRequest {
                        resource: "app:jellyfin".into(),
                        action: "app.view".into(),
                        context: Default::default(),
                    },
                )
                .await
                .allowed
        );
    }

    #[test]
    fn audit_log_persists_security_records() {
        let audit = AuditLog::new(StateStore::open(":memory:").unwrap());
        audit
            .record(
                "alice",
                "share:family",
                "share.manage",
                false,
                "ACL rule deny",
            )
            .unwrap();
        let records = audit.list(10).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].subject, "alice");
        assert!(!records[0].allowed);
    }

    #[test]
    fn file_contributions_must_reference_a_real_plugin_operation() {
        let valid = Arc::new(FileOpenerPlugin {
            opener_operation: "open".into(),
            download_result_field: "created".into(),
        });
        assert!(validate_ui_contributions(valid.as_ref()).is_ok());
        let invalid = Arc::new(FileOpenerPlugin {
            opener_operation: "not-registered".into(),
            download_result_field: "created".into(),
        });
        assert!(validate_ui_contributions(invalid.as_ref()).is_err());
        let invalid_download_field = Arc::new(FileOpenerPlugin {
            opener_operation: "open".into(),
            download_result_field: "../path".into(),
        });
        assert!(validate_ui_contributions(invalid_download_field.as_ref()).is_err());
    }

    #[test]
    fn workspace_pages_require_a_portable_workspace_identifier() {
        let valid = WorkspacePagePlugin {
            workspace_id: "network-access".into(),
        };
        assert!(validate_ui_contributions(&valid).is_ok());
        let invalid = WorkspacePagePlugin {
            workspace_id: "../../host".into(),
        };
        assert!(validate_ui_contributions(&invalid).is_err());
    }

    #[test]
    fn audit_records_bound_untrusted_field_lengths() {
        let audit = AuditLog::new(StateStore::open(":memory:").unwrap());
        audit
            .record(
                "s".repeat(MAX_AUDIT_SUBJECT_CHARS + 1),
                "r".repeat(MAX_AUDIT_RESOURCE_CHARS + 1),
                "a".repeat(MAX_AUDIT_ACTION_CHARS + 1),
                false,
                "x".repeat(MAX_AUDIT_REASON_CHARS + 1),
            )
            .unwrap();
        let record = audit.list(1).unwrap().pop().unwrap();
        assert_eq!(record.subject.chars().count(), MAX_AUDIT_SUBJECT_CHARS + 1);
        assert_eq!(
            record.resource.chars().count(),
            MAX_AUDIT_RESOURCE_CHARS + 1
        );
        assert_eq!(record.action.chars().count(), MAX_AUDIT_ACTION_CHARS + 1);
        assert_eq!(record.reason.chars().count(), MAX_AUDIT_REASON_CHARS + 1);
        assert!(record.reason.ends_with('…'));
    }

    #[test]
    fn scheduler_persists_orders_and_atomically_claims_due_jobs() {
        let state = StateStore::open(":memory:").unwrap();
        let scheduler = Scheduler::new(state.clone());
        scheduler
            .schedule(ScheduledJob::pending(
                "later",
                "backup.core",
                200,
                serde_json::json!({"destination":"usb"}),
            ))
            .unwrap();
        scheduler
            .schedule(ScheduledJob::pending(
                "first",
                "backup.core",
                100,
                serde_json::Value::Null,
            ))
            .unwrap();
        let reloaded = Scheduler::new(state);
        assert_eq!(
            reloaded
                .jobs()
                .unwrap()
                .iter()
                .map(|job| job.id.as_str())
                .collect::<Vec<_>>(),
            ["first", "later"]
        );
        assert_eq!(
            reloaded
                .claim_due(100)
                .unwrap()
                .iter()
                .map(|job| job.id.as_str())
                .collect::<Vec<_>>(),
            ["first"]
        );
        assert!(reloaded.claim_due(100).unwrap().is_empty());
        assert_eq!(reloaded.jobs().unwrap()[0].id, "first");
        assert_eq!(
            reloaded.jobs().unwrap()[0].status,
            ScheduledJobStatus::Running
        );
        assert_eq!(reloaded.jobs().unwrap()[1].id, "later");
        reloaded
            .finish("first", ScheduledJobStatus::Succeeded, 150)
            .unwrap();
        assert_eq!(
            reloaded.jobs().unwrap()[0].status,
            ScheduledJobStatus::Succeeded
        );
    }

    #[test]
    fn scheduler_restart_marks_abandoned_work_interrupted_without_replay() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-scheduler-restart-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let database = root.join("state.sqlite");
        let state = StateStore::open(&database).unwrap();
        let scheduler = Scheduler::new(state.clone());
        scheduler
            .schedule(ScheduledJob::pending(
                "restart-job",
                "user-id",
                10,
                serde_json::Value::Null,
            ))
            .unwrap();
        assert_eq!(scheduler.claim_due(10).unwrap().len(), 1);

        drop(scheduler);
        drop(state);

        let restarted_state = StateStore::open(&database).unwrap();
        let restarted = Scheduler::new(restarted_state.clone());
        let running = restarted.running_jobs().unwrap();
        assert_eq!(running.len(), 1);
        assert_eq!(running[0].status, ScheduledJobStatus::Running);
        restarted.mark_interrupted("restart-job", 20).unwrap();

        drop(restarted);
        drop(restarted_state);

        let recovered_state = StateStore::open(&database).unwrap();
        let recovered = Scheduler::new(recovered_state);
        let job = recovered.jobs().unwrap().pop().unwrap();
        assert_eq!(job.status, ScheduledJobStatus::Interrupted);
        assert_eq!(job.started_at_unix, Some(10));
        assert_eq!(job.finished_at_unix, Some(20));
        assert!(recovered.claim_due(u64::MAX).unwrap().is_empty());
        drop(recovered);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scheduler_migrates_jobs_without_lifecycle_fields_to_pending() {
        let state = StateStore::open(":memory:").unwrap();
        state
            .put(
                SCHEDULED_JOBS_NAMESPACE,
                "legacy-job",
                r#"{"id":"legacy-job","owner":"backup.core","run_at_unix":5,"payload":null}"#,
            )
            .unwrap();
        let scheduler = Scheduler::new(state);
        let legacy = scheduler.jobs().unwrap().pop().unwrap();
        assert_eq!(legacy.status, ScheduledJobStatus::Pending);
        assert_eq!(legacy.started_at_unix, None);
        assert_eq!(legacy.finished_at_unix, None);
        assert_eq!(scheduler.claim_due(5).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn scheduler_waits_for_notification_without_a_polling_timer() {
        let scheduler = Scheduler::new(StateStore::open(":memory:").unwrap());
        let waiter = scheduler.clone();
        let task = tokio::spawn(async move { waiter.wait_for_due().await });
        tokio::task::yield_now().await;
        scheduler
            .schedule(ScheduledJob::pending(
                "immediate",
                "test.core",
                current_unix(),
                serde_json::Value::Null,
            ))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("scheduled change must wake the waiter")
            .unwrap()
            .unwrap();
    }

    #[test]
    fn scheduler_rejects_unsafe_identifiers_and_oversized_payloads() {
        let scheduler = Scheduler::new(StateStore::open(":memory:").unwrap());
        assert!(
            scheduler
                .schedule(ScheduledJob {
                    id: "../escape".into(),
                    owner: "test.core".into(),
                    run_at_unix: 1,
                    payload: serde_json::Value::Null,
                    status: ScheduledJobStatus::Pending,
                    started_at_unix: None,
                    finished_at_unix: None,
                })
                .is_err()
        );
        assert!(
            scheduler
                .schedule(ScheduledJob {
                    id: "large".into(),
                    owner: "test.core".into(),
                    run_at_unix: 1,
                    payload: serde_json::Value::String("x".repeat(MAX_SCHEDULED_JOB_PAYLOAD_BYTES)),
                    status: ScheduledJobStatus::Pending,
                    started_at_unix: None,
                    finished_at_unix: None,
                })
                .is_err()
        );
    }
}
