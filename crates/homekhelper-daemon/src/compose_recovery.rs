use anyhow::{Context, Result, anyhow, bail};
use homekhelper_api::core_invocation_authorizer;
use homekhelper_auth::{Subject, UserRecord};
use homekhelper_core::Core;
use homekhelper_plugin_api::{InvocationAuthorizationDecision, InvocationContext};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tracing::{info, warn};
use uuid::Uuid;

const RECOVERY_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RECOVERED_JOURNALS_PER_BOOT: usize = 128;

#[derive(Debug, Deserialize)]
struct MigrationJournal {
    id: Uuid,
    stack_id: String,
    runtime: String,
    phase: String,
    revision: u64,
    #[serde(default)]
    initiated_by: Option<Uuid>,
    recovery: Value,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct MigrationRecovery {
    #[serde(default)]
    private_backups: Vec<RuntimeBackup>,
    #[serde(default)]
    private_copy_attempts: Vec<VolumeCopy>,
    #[serde(default)]
    private_copy_receipts: Vec<Value>,
    #[serde(default)]
    shared_copy_attempts: Vec<VolumeCopy>,
    #[serde(default)]
    shared_copy_receipts: Vec<Value>,
    #[serde(default)]
    stopped_consumers: Vec<StoppedConsumer>,
}

#[derive(Clone, Debug, Deserialize)]
struct RuntimeBackup {
    id: String,
    backup_id: String,
    runtime_id: String,
    was_running: bool,
    /// Runtime-facing name restored after rollback. Missing means the legacy name equals `id`.
    #[serde(default)]
    runtime_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct StoppedConsumer {
    id: String,
    runtime_id: String,
    /// Runtime-facing name used to stop/start this stable workload identity.
    #[serde(default)]
    runtime_name: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct VolumeCopy {
    runtime: String,
    container: String,
    volume: String,
    source_root: String,
    target_root: String,
    #[serde(default)]
    shared_scope: Option<String>,
}

#[derive(Clone, Debug)]
struct RuntimeIdentity {
    id: String,
    state: RuntimeState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuntimeState {
    Running,
    Stopped,
}

/// Recover only the pre-apply phase of interrupted Compose migrations. Applying journals can
/// already have changed app metadata or proxy providers and remain available for explicit review.
/// No timer is kept: this is a single startup reconciliation, gated by the original user's current
/// ACL and exact saved runtime/storage identities.
pub async fn recover_pending(core: Arc<Core>) -> Result<()> {
    let users = core.auth.list_users()?;
    let mut recovered = 0usize;
    for user in users.into_iter().filter(|user| user.enabled) {
        let subject = subject_from_user(user);
        let journals = match invoke_as_user(
            &core,
            &subject,
            "apps.core",
            "list_compose_migrations",
            json!({}),
        )
        .await
        {
            Ok(value) => serde_json::from_value::<Vec<MigrationJournal>>(value)
                .context("apps.core returned malformed migration journals")?,
            // Users without the global stack-management capability simply have no recovery work.
            Err(error) if error.to_string().contains("denied") => continue,
            Err(error) => {
                warn!(user = %subject.username, error = %error, "Compose recovery journal inventory failed");
                continue;
            }
        };
        for journal in journals {
            if !journal_is_recoverable_for(&journal, subject.id) {
                continue;
            }
            recovered += 1;
            if recovered > MAX_RECOVERED_JOURNALS_PER_BOOT {
                warn!(
                    limit = MAX_RECOVERED_JOURNALS_PER_BOOT,
                    "Compose recovery boot budget reached; remaining journals are retained"
                );
                return Ok(());
            }
            match recover_one(&core, &subject, journal).await {
                Ok(()) => {
                    info!(user = %subject.username, "interrupted Compose staging was restored to its saved runtime state")
                }
                Err(error) => {
                    warn!(user = %subject.username, error = %error, "Compose recovery remains pending for administrator review")
                }
            }
        }
    }
    Ok(())
}

async fn recover_one(
    core: &Arc<Core>,
    subject: &Subject,
    mut journal: MigrationJournal,
) -> Result<()> {
    let recovery: MigrationRecovery = serde_json::from_value(journal.recovery.clone())
        .context("Compose recovery journal has malformed runtime or volume intents")?;
    validate_journal_scope(&journal, &recovery)?;
    let app_resource = format!("app:{}", journal.stack_id);
    ensure_allowed(core, subject, &app_resource, "app.stack.manage").await?;

    // Claim with the persisted revision before touching a runtime or storage provider. If another
    // recovery or an administrator changed the record after inventory, this compare-and-swap
    // fails before side effects begin.
    let claimed = invoke_as_user(
        core,
        subject,
        "apps.core",
        "checkpoint_compose_migration",
        json!({
            "id": journal.id,
            "expected_revision": journal.revision,
            "phase": "recovering",
            "recovery": journal.recovery,
        }),
    )
    .await?;
    journal.revision = claimed_revision(&claimed)?;

    let mut failures = Vec::new();
    let mut copies = recovery.private_copy_attempts.clone();
    copies.extend(recovery.shared_copy_attempts.clone());

    // The journal is an independent durable record of a completed publication. Never infer
    // "no destination" from an empty helper ledger when the application already checkpointed a
    // receipt: retain the workload backups and require the explicit elevated recovery flow.
    let (mut published_copy_needs_elevation, journal_receipt_failures) =
        inspect_journaled_copy_receipts(&recovery, &copies);
    failures.extend(journal_receipt_failures);

    // First remove only unpublished receive/snapshot staging. The privileged helper validates
    // managed-root IDs and refuses any final-volume or source deletion.
    let mut staging_targets = BTreeSet::new();
    for copy in &copies {
        let key = volume_copy_recovery_target(copy);
        if !staging_targets.insert(key) {
            continue;
        }
        let input = volume_copy_recovery_input(copy);
        if let Err(error) = invoke_as_user(
            core,
            subject,
            "storage.core",
            "recover_managed_volume_copies",
            input,
        )
        .await
        {
            failures.push(format!(
                "{}/{} staging: {error:#}",
                copy.container, copy.volume
            ));
        }
    }

    // Resolve copy responses that the old browser may have lost. A receipt is accepted only when
    // every identity field matches the durable write-ahead intent; the helper repeats the UUID and
    // source-presence checks before deleting the destination.
    for copy in &copies {
        match invoke_as_user(
            core,
            subject,
            "storage.core",
            "list_managed_volume_copies",
            json!({"container": copy.container}),
        )
        .await
        {
            Ok(value) => {
                let current: Vec<Value> = match serde_json::from_value(value) {
                    Ok(receipts) => receipts,
                    Err(error) => {
                        failures.push(format!(
                            "{}/{} receipts: invalid response ({error})",
                            copy.container, copy.volume
                        ));
                        continue;
                    }
                };
                for receipt in current {
                    if receipt_identity_matches(&receipt, copy) {
                        let uuid_is_canonical = receipt
                            .get("target_subvolume_uuid")
                            .and_then(Value::as_str)
                            .is_some_and(|uuid| {
                                Uuid::parse_str(uuid).is_ok_and(|parsed| parsed.to_string() == uuid)
                            });
                        if !uuid_is_canonical || !receipt_is_live(&receipt) {
                            published_copy_needs_elevation = true;
                            failures.push(format!(
                                "{}/{} destination or source identity is no longer verified",
                                copy.container, copy.volume
                            ));
                            continue;
                        }
                        published_copy_needs_elevation = true;
                    }
                }
            }
            Err(error) => {
                published_copy_needs_elevation = true;
                failures.push(format!(
                    "{}/{} receipts: {error:#}",
                    copy.container, copy.volume
                ));
            }
        }
    }
    if published_copy_needs_elevation && failures.is_empty() {
        failures.push(
            "a published destination copy was preserved for fresh administrator-elevated recovery"
                .into(),
        );
    }

    let runtime_plugin = match journal.runtime.as_str() {
        "docker" => "containers.docker",
        "podman" => "containers.podman",
        _ => bail!(
            "Compose recovery journal has unsupported runtime {}",
            journal.runtime
        ),
    };
    let backup_ids: BTreeSet<_> = recovery
        .private_backups
        .iter()
        .map(|backup| backup.id.as_str())
        .collect();
    // Final copied data is never removed during unattended restart recovery. Keep affected
    // workloads quiesced and leave the journal for the existing UI flow, which requires fresh
    // administrator elevation before UUID-bound destination rollback.
    for backup in recovery.private_backups.iter().rev() {
        if published_copy_needs_elevation || !failures.is_empty() {
            break;
        }
        match runtime_inventory(core, subject, runtime_plugin).await {
            Ok(inventory) => {
                let backup_identity = match runtime_identity(
                    &inventory,
                    &backup.id,
                    Some(&backup.backup_id),
                    backup.runtime_name.is_some(),
                ) {
                    Ok(identity) => identity,
                    Err(error) => {
                        failures.push(format!("{} backup identity: {error:#}", backup.id));
                        continue;
                    }
                };
                if let Some(identity) = backup_identity {
                    if identity.id != backup.runtime_id || identity.state != RuntimeState::Stopped {
                        failures.push(format!(
                            "{} backup identity or state changed; left untouched",
                            backup.id
                        ));
                        continue;
                    }
                    if let Err(error) = invoke_as_user(
                        core,
                        subject,
                        runtime_plugin,
                        "rename",
                        json!({
                            "id": backup.id,
                            "runtime_name": backup.backup_id,
                            "new_id": backup.runtime_name.as_deref().unwrap_or(&backup.id),
                            "expected_runtime_id": backup.runtime_id,
                            "expected_runtime_state": "stopped",
                        }),
                    )
                    .await
                    {
                        failures.push(format!("{} restore rename: {error:#}", backup.id));
                        continue;
                    }
                } else if runtime_identity(
                    &inventory,
                    &backup.id,
                    backup.runtime_name.as_deref(),
                    backup.runtime_name.is_some(),
                )
                .ok()
                .flatten()
                .is_none_or(|identity| identity.id != backup.runtime_id)
                {
                    failures.push(format!(
                        "{} original runtime identity is missing or changed",
                        backup.id
                    ));
                    continue;
                }
                if backup.was_running {
                    match runtime_inventory(core, subject, runtime_plugin)
                        .await
                        .and_then(|inventory| {
                            runtime_identity(
                                &inventory,
                                &backup.id,
                                backup.runtime_name.as_deref(),
                                backup.runtime_name.is_some(),
                            )
                        })
                    {
                        Ok(Some(identity)) if identity.id == backup.runtime_id => {
                            if identity.state == RuntimeState::Stopped
                                && let Err(error) = invoke_as_user(
                                    core,
                                    subject,
                                    runtime_plugin,
                                    "start",
                                    json!({
                                        "id": backup.id,
                                        "runtime_name": backup.runtime_name.as_deref().unwrap_or(&backup.id),
                                        "expected_runtime_id": backup.runtime_id,
                                        "expected_runtime_state": "stopped",
                                    }),
                                )
                                .await
                            {
                                failures.push(format!("{} restore start: {error:#}", backup.id));
                            }
                        }
                        Ok(_) => failures.push(format!(
                            "{} runtime identity changed before restart",
                            backup.id
                        )),
                        Err(error) => failures.push(format!(
                            "{} runtime inventory failed before restart: {error:#}",
                            backup.id
                        )),
                    }
                }
            }
            Err(error) => failures.push(format!("{} runtime inventory: {error:#}", backup.id)),
        }
    }

    for consumer in recovery.stopped_consumers.iter().rev() {
        if published_copy_needs_elevation || !failures.is_empty() {
            break;
        }
        if backup_ids.contains(consumer.id.as_str()) {
            continue;
        }
        match runtime_inventory(core, subject, runtime_plugin)
            .await
            .and_then(|inventory| {
                runtime_identity(
                    &inventory,
                    &consumer.id,
                    consumer.runtime_name.as_deref(),
                    consumer.runtime_name.is_some(),
                )
            }) {
            Ok(Some(identity)) if identity.id == consumer.runtime_id => {
                if identity.state == RuntimeState::Stopped
                    && let Err(error) = invoke_as_user(
                        core,
                        subject,
                        runtime_plugin,
                        "start",
                        json!({
                            "id": consumer.id,
                            "runtime_name": consumer.runtime_name.as_deref().unwrap_or(&consumer.id),
                            "expected_runtime_id": consumer.runtime_id,
                            "expected_runtime_state": "stopped",
                        }),
                    )
                    .await
                {
                    failures.push(format!("{} restart: {error:#}", consumer.id));
                }
            }
            Ok(_) => failures.push(format!(
                "{} stopped-consumer identity changed; left untouched",
                consumer.id
            )),
            Err(error) => failures.push(format!(
                "{} stopped-consumer inventory: {error:#}",
                consumer.id
            )),
        }
    }

    let next_phase = if failures.is_empty() {
        "rolled_back"
    } else {
        "needs_attention"
    };
    let result = invoke_as_user(
        core,
        subject,
        "apps.core",
        "checkpoint_compose_migration",
        json!({
            "id": journal.id,
            "expected_revision": journal.revision,
            "phase": next_phase,
            "recovery": journal.recovery,
        }),
    )
    .await?;
    if !failures.is_empty() {
        bail!(
            "Compose recovery remains incomplete ({}): {}",
            result["phase"],
            failures.join("; ")
        )
    }
    Ok(())
}

fn volume_copy_recovery_input(copy: &VolumeCopy) -> Value {
    let mut confirmation = format!(
        "RECOVER MANAGED VOLUME COPIES {} FROM {} TO {}",
        copy.container, copy.source_root, copy.target_root
    );
    if let Some(shared_scope) = &copy.shared_scope {
        confirmation.push_str(&format!(" SHARED SCOPE {shared_scope}"));
    }
    json!({
        "runtime": copy.runtime,
        "container": copy.container,
        "shared_scope": copy.shared_scope,
        "source_root": copy.source_root,
        "target_root": copy.target_root,
        "confirmation": confirmation,
    })
}

fn volume_copy_recovery_target(copy: &VolumeCopy) -> (&str, &str, &str, &str, Option<&str>) {
    (
        &copy.runtime,
        &copy.container,
        &copy.source_root,
        &copy.target_root,
        copy.shared_scope.as_deref(),
    )
}

fn receipt_identity_matches(receipt: &Value, copy: &VolumeCopy) -> bool {
    receipt.get("container").and_then(Value::as_str) == Some(copy.container.as_str())
        && receipt.get("volume").and_then(Value::as_str) == Some(copy.volume.as_str())
        && receipt.get("source_root").and_then(Value::as_str) == Some(copy.source_root.as_str())
        && receipt.get("target_root").and_then(Value::as_str) == Some(copy.target_root.as_str())
        && receipt.get("shared_scope").and_then(Value::as_str) == copy.shared_scope.as_deref()
}

fn inspect_journaled_copy_receipts(
    recovery: &MigrationRecovery,
    copies: &[VolumeCopy],
) -> (bool, Vec<String>) {
    let receipts = recovery
        .private_copy_receipts
        .iter()
        .chain(&recovery.shared_copy_receipts);
    let mut has_published_copy = false;
    let mut failures = Vec::new();

    for receipt in receipts {
        // A durable receipt means publication may already have happened, even if its fields are
        // damaged or the privileged helper's own receipt ledger is unavailable.
        has_published_copy = true;
        let matching_copies: Vec<_> = copies
            .iter()
            .filter(|copy| receipt_identity_matches(receipt, copy))
            .collect();
        if matching_copies.len() != 1 {
            failures.push(
                "a journaled volume-copy receipt does not match exactly one saved copy intent"
                    .into(),
            );
            continue;
        }

        let uuid_is_canonical = receipt
            .get("target_subvolume_uuid")
            .and_then(Value::as_str)
            .is_some_and(|uuid| {
                Uuid::parse_str(uuid)
                    .is_ok_and(|parsed| !parsed.is_nil() && parsed.to_string() == uuid)
            });
        if !uuid_is_canonical {
            failures.push(format!(
                "{}/{} journaled destination UUID is invalid",
                matching_copies[0].container, matching_copies[0].volume
            ));
        }
    }

    (has_published_copy, failures)
}

fn journal_is_recoverable_for(journal: &MigrationJournal, user_id: Uuid) -> bool {
    journal.initiated_by == Some(user_id)
        && matches!(
            journal.phase.as_str(),
            "preparing" | "staging" | "recovering"
        )
}

fn claimed_revision(claimed: &Value) -> Result<u64> {
    claimed["revision"]
        .as_u64()
        .ok_or_else(|| anyhow!("recovery claim returned an invalid journal revision"))
}

fn validate_journal_scope(journal: &MigrationJournal, recovery: &MigrationRecovery) -> Result<()> {
    if !matches!(journal.runtime.as_str(), "docker" | "podman")
        || !portable_identifier(&journal.stack_id)
    {
        bail!("Compose recovery journal has an invalid stack or runtime")
    }
    for copy in recovery
        .private_copy_attempts
        .iter()
        .chain(&recovery.shared_copy_attempts)
    {
        let stack_container = copy.container == journal.stack_id
            || copy
                .container
                .starts_with(&format!("{}-", journal.stack_id));
        if copy.runtime != journal.runtime || !stack_container {
            bail!("Compose copy intent does not belong to its saved stack and runtime")
        }
    }
    for backup in &recovery.private_backups {
        if !backup.id.starts_with(&format!("{}-", journal.stack_id))
            || !backup.backup_id.starts_with("hk-rb-")
            || !valid_runtime_id(&backup.runtime_id)
            || backup
                .runtime_name
                .as_deref()
                .is_some_and(|name| !portable_identifier(name))
        {
            bail!("Compose runtime backup does not belong to its saved stack")
        }
    }
    for consumer in &recovery.stopped_consumers {
        if !consumer.id.starts_with(&format!("{}-", journal.stack_id))
            || !valid_runtime_id(&consumer.runtime_id)
            || consumer
                .runtime_name
                .as_deref()
                .is_some_and(|name| !portable_identifier(name))
        {
            bail!("Compose stopped consumer does not belong to its saved stack")
        }
    }
    Ok(())
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_runtime_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn receipt_is_live(receipt: &Value) -> bool {
    receipt.get("destination_verified").and_then(Value::as_bool) == Some(true)
        && receipt.get("source_present").and_then(Value::as_bool) == Some(true)
}

async fn runtime_inventory(
    core: &Arc<Core>,
    subject: &Subject,
    runtime_plugin: &str,
) -> Result<Value> {
    invoke_as_user(core, subject, runtime_plugin, "list", json!({})).await
}

fn runtime_identity(
    inventory: &Value,
    workload_id: &str,
    runtime_name: Option<&str>,
    require_workload_label: bool,
) -> Result<Option<RuntimeIdentity>> {
    let records = runtime_records(inventory)?;
    let mut matches = Vec::new();
    let runtime_name = runtime_name.unwrap_or(workload_id);
    for record in records {
        let raw_names = record
            .get("Names")
            .or_else(|| record.get("Name"))
            .or_else(|| record.get("name"))
            .or_else(|| record.get("names"));
        let names: Vec<String> = match raw_names {
            Some(Value::Array(names)) => names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(Value::String(names)) => names.split(',').map(str::to_owned).collect(),
            _ => bail!("runtime returned a container without names"),
        };
        if !names
            .iter()
            .map(|name| name.trim_start_matches('/'))
            .any(|name| name == runtime_name)
        {
            continue;
        }
        let recorded_workload_id = runtime_workload_id_label(&record)?;
        if require_workload_label && recorded_workload_id != Some(workload_id) {
            bail!("runtime name {runtime_name} is not bound to workload {workload_id}");
        }
        if let Some(recorded_workload_id) = recorded_workload_id
            && recorded_workload_id != workload_id
        {
            bail!("runtime name {runtime_name} is owned by a different workload");
        }
        let ids: Vec<&str> = ["ID", "Id", "id"]
            .iter()
            .filter_map(|key| record.get(*key).and_then(Value::as_str))
            .collect();
        if ids.is_empty()
            || ids
                .iter()
                .any(|id| id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()))
            || ids.iter().any(|id| !id.eq_ignore_ascii_case(ids[0]))
        {
            bail!("runtime identity for {workload_id} is missing or ambiguous");
        }
        let state_value = record
            .get("State")
            .or_else(|| record.get("state"))
            .or_else(|| record.get("Status"))
            .or_else(|| record.get("status"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("runtime state for {workload_id} is missing"))?
            .to_ascii_lowercase();
        let state = if ["running", "up", "started"]
            .iter()
            .any(|word| state_value == *word || state_value.starts_with(&format!("{word} ")))
        {
            RuntimeState::Running
        } else if ["created", "exited", "stopped", "dead"]
            .iter()
            .any(|word| state_value == *word || state_value.starts_with(&format!("{word} ")))
        {
            RuntimeState::Stopped
        } else {
            bail!("runtime state for {workload_id} is not safely understood")
        };
        matches.push(RuntimeIdentity {
            id: ids[0].to_ascii_lowercase(),
            state,
        });
    }
    if matches.len() > 1 {
        bail!("runtime inventory has multiple identities for {workload_id}")
    }
    Ok(matches.pop())
}

fn runtime_workload_id_label(record: &Value) -> Result<Option<&str>> {
    const LABEL: &str = "io.homekhelper.workload-id";
    let labels = record.get("Labels").or_else(|| record.get("labels"));
    match labels {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(labels)) => labels
            .get(LABEL)
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| anyhow!("runtime workload identity label is not a string"))
            })
            .transpose(),
        Some(Value::String(labels)) => {
            let mut matching = labels
                .split(',')
                .filter_map(|label| label.trim().split_once('='))
                .filter(|(key, _)| *key == LABEL)
                .map(|(_, value)| value);
            let value = matching.next();
            if matching.next().is_some() {
                bail!("runtime workload identity label is duplicated")
            }
            Ok(value)
        }
        Some(_) => bail!("runtime returned workload labels in an unsupported shape"),
    }
}

fn runtime_records(inventory: &Value) -> Result<Vec<Value>> {
    let output = inventory
        .get("output")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("runtime list response has no serialized inventory"))?;
    if output.trim().is_empty() {
        return Ok(Vec::new());
    }
    match serde_json::from_str::<Value>(output) {
        Ok(Value::Array(records)) => Ok(records),
        Ok(object @ Value::Object(_)) => Ok(vec![object]),
        Ok(_) => bail!("runtime inventory has an unsupported shape"),
        Err(_) => output
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let record: Value =
                    serde_json::from_str(line).context("runtime inventory JSONL is invalid")?;
                if !record.is_object() {
                    bail!("runtime inventory JSONL record is not an object")
                }
                Ok(record)
            })
            .collect(),
    }
}

async fn ensure_allowed(
    core: &Arc<Core>,
    subject: &Subject,
    resource: &str,
    action: &str,
) -> Result<()> {
    let authorizer = core_invocation_authorizer(Arc::clone(core), subject.clone());
    let context = InvocationContext::new(subject.clone(), authorizer);
    if context.can(resource, action).await? {
        Ok(())
    } else {
        bail!("current policy denies {action} on {resource}")
    }
}

async fn invoke_as_user(
    core: &Arc<Core>,
    subject: &Subject,
    plugin_id: &str,
    operation_id: &str,
    input: Value,
) -> Result<Value> {
    let plugin = core
        .plugins
        .get(plugin_id)
        .with_context(|| format!("plugin {plugin_id} is not available"))?;
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == operation_id)
        .with_context(|| format!("operation {plugin_id}/{operation_id} is not available"))?;
    if let Some(schema) = plugin.operation_input_schema(operation_id) {
        homekhelper_plugin_api::validate_operation_input(&schema, &input)
            .context("recovery operation input is invalid")?;
    }
    let resource = plugin.operation_resource(operation_id, &input)?;
    let authorizer = core_invocation_authorizer(Arc::clone(core), subject.clone());
    let mut context = InvocationContext::new(subject.clone(), authorizer);
    if !context.can(&resource, &operation.capability).await? {
        bail!("policy denied {} on {}", operation.capability, resource)
    }
    let requirements = plugin
        .authorization_requirements(operation_id, &input)
        .await?;
    if requirements.len() > 64 {
        bail!("plugin requested too many recovery authorization checks")
    }
    let mut decisions = vec![InvocationAuthorizationDecision {
        resource: resource.clone(),
        action: operation.capability.clone(),
        allowed: true,
    }];
    for request in requirements {
        request.validate()?;
        if !context.can(&request.resource, &request.action).await? {
            bail!("policy denied {} on {}", request.action, request.resource)
        }
        decisions.push(InvocationAuthorizationDecision {
            resource: request.resource,
            action: request.action,
            allowed: true,
        });
    }
    context = context.with_authorized_decisions(decisions)?;
    core.audit.record(
        &subject.username,
        &resource,
        "compose.recovery.operation",
        true,
        "durable Compose recovery operation authorized against current policy",
    )?;
    match tokio::time::timeout(
        RECOVERY_TIMEOUT,
        plugin.invoke_with_context(operation_id, input, context),
    )
    .await
    {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => {
            core.audit.record(
                &subject.username,
                &resource,
                "compose.recovery.operation",
                false,
                "durable Compose recovery operation failed",
            )?;
            Err(error).context("durable Compose recovery operation failed")
        }
        Err(_) => {
            core.audit.record(
                &subject.username,
                &resource,
                "compose.recovery.operation",
                false,
                "durable Compose recovery operation timed out; journal remains recoverable",
            )?;
            bail!("durable Compose recovery operation timed out")
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn journal(initiated_by: Option<Uuid>, phase: &str, recovery: Value) -> MigrationJournal {
        MigrationJournal {
            id: Uuid::new_v4(),
            stack_id: "demo".into(),
            runtime: "podman".into(),
            phase: phase.into(),
            revision: 1,
            initiated_by,
            recovery,
        }
    }

    fn valid_runtime_id() -> String {
        "a".repeat(64)
    }

    fn copy_intent() -> Value {
        json!({
            "private_copy_attempts": [{
                "runtime": "podman",
                "container": "demo-web",
                "volume": "web-data",
                "source_root": "volume-source-1",
                "target_root": "volume-target-1"
            }]
        })
    }

    fn copy_intent_record() -> VolumeCopy {
        serde_json::from_value(json!({
            "runtime": "podman",
            "container": "demo-web",
            "volume": "web-data",
            "source_root": "volume-source-1",
            "target_root": "volume-target-1"
        }))
        .expect("valid copy intent")
    }

    #[test]
    fn shared_volume_recovery_request_binds_scope_in_confirmation() {
        let mut copy = copy_intent_record();
        copy.shared_scope = Some("demo-web".into());

        let request = volume_copy_recovery_input(&copy);
        assert_eq!(
            request["confirmation"],
            "RECOVER MANAGED VOLUME COPIES demo-web FROM volume-source-1 TO volume-target-1 SHARED SCOPE demo-web"
        );
        assert_eq!(request["shared_scope"], "demo-web");

        let parsed: homekhelper_privileged::ManagedVolumeCopyRecovery =
            serde_json::from_value(request.clone()).expect("typed volume recovery request");
        homekhelper_privileged::validate_managed_volume_copy_recovery(&parsed)
            .expect("shared recovery scope must pass helper validation");

        let private_copy = copy_intent_record();
        let mut targets = BTreeSet::new();
        assert!(targets.insert(volume_copy_recovery_target(&private_copy)));
        assert!(targets.insert(volume_copy_recovery_target(&copy)));
    }

    fn published_copy_receipt() -> Value {
        json!({
            "container": "demo-web",
            "volume": "web-data",
            "source_root": "volume-source-1",
            "target_root": "volume-target-1",
            "target_subvolume_uuid": "123e4567-e89b-42d3-a456-426614174000",
            "destination_verified": true,
            "source_present": true
        })
    }

    #[test]
    fn only_pre_apply_journals_for_the_initiating_user_are_recoverable() {
        let user_id = Uuid::new_v4();
        for phase in ["preparing", "staging", "recovering"] {
            let candidate = journal(Some(user_id), phase, json!({}));
            assert!(journal_is_recoverable_for(&candidate, user_id), "{phase}");
        }
        for phase in ["applying", "published", "rolled_back", "needs_attention"] {
            let candidate = journal(Some(user_id), phase, json!({}));
            assert!(!journal_is_recoverable_for(&candidate, user_id), "{phase}");
        }
        let other_user = journal(Some(Uuid::new_v4()), "staging", json!({}));
        assert!(!journal_is_recoverable_for(&other_user, user_id));
        let legacy_without_initiator = journal(None, "staging", json!({}));
        assert!(!journal_is_recoverable_for(
            &legacy_without_initiator,
            user_id
        ));
    }

    #[test]
    fn recovery_claim_must_return_a_nonnegative_integer_revision() {
        assert_eq!(claimed_revision(&json!({"revision": 2})).unwrap(), 2);
        for malformed in [json!({}), json!({"revision": "2"}), json!({"revision": -1})] {
            assert!(claimed_revision(&malformed).is_err(), "{malformed}");
        }
    }

    #[test]
    fn journaled_published_receipt_requires_review_even_without_helper_ledger_evidence() {
        let recovery: MigrationRecovery = serde_json::from_value(json!({
            "private_copy_attempts": [copy_intent()["private_copy_attempts"][0].clone()],
            "private_copy_receipts": [published_copy_receipt()]
        }))
        .expect("valid recovery receipt");

        let (requires_elevation, failures) =
            inspect_journaled_copy_receipts(&recovery, &[copy_intent_record()]);

        assert!(requires_elevation);
        assert!(failures.is_empty());
    }

    #[test]
    fn malformed_or_unmatched_journaled_receipts_still_block_automatic_restore() {
        let mut malformed = published_copy_receipt();
        malformed["target_subvolume_uuid"] = json!("not-a-uuid");
        let recovery: MigrationRecovery = serde_json::from_value(json!({
            "private_copy_receipts": [malformed]
        }))
        .expect("receipt is retained for conservative review");
        let (requires_elevation, failures) =
            inspect_journaled_copy_receipts(&recovery, &[copy_intent_record()]);
        assert!(requires_elevation);
        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("UUID is invalid"))
        );

        let mismatched: MigrationRecovery = serde_json::from_value(json!({
            "shared_copy_receipts": [published_copy_receipt()]
        }))
        .expect("receipt is retained for conservative review");
        let (requires_elevation, failures) = inspect_journaled_copy_receipts(&mismatched, &[]);
        assert!(requires_elevation);
        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("does not match"))
        );
    }

    #[test]
    fn empty_journaled_receipts_do_not_block_prepublication_recovery() {
        let recovery = MigrationRecovery::default();
        let (requires_elevation, failures) =
            inspect_journaled_copy_receipts(&recovery, &[copy_intent_record()]);
        assert!(!requires_elevation);
        assert!(failures.is_empty());
    }

    #[test]
    fn copy_and_runtime_intents_must_stay_inside_the_saved_stack_and_runtime() {
        let mut recovery: MigrationRecovery =
            serde_json::from_value(copy_intent()).expect("valid copy fixture");
        validate_journal_scope(&journal(None, "staging", copy_intent()), &recovery).unwrap();

        recovery.private_copy_attempts[0].container = "other-web".into();
        assert!(validate_journal_scope(&journal(None, "staging", json!({})), &recovery).is_err());

        let wrong_runtime: MigrationRecovery = serde_json::from_value(json!({
            "private_copy_attempts": [{
                "runtime": "docker",
                "container": "demo-web",
                "volume": "web-data",
                "source_root": "volume-source-1",
                "target_root": "volume-target-1"
            }]
        }))
        .unwrap();
        assert!(
            validate_journal_scope(&journal(None, "staging", json!({})), &wrong_runtime).is_err()
        );
    }

    #[test]
    fn backup_and_stopped_consumer_identities_are_validated_before_recovery() {
        let valid = MigrationRecovery {
            private_backups: vec![RuntimeBackup {
                id: "demo-web".into(),
                backup_id: "hk-rb-demo-web".into(),
                runtime_id: valid_runtime_id(),
                was_running: true,
                runtime_name: None,
            }],
            stopped_consumers: vec![StoppedConsumer {
                id: "demo-db".into(),
                runtime_id: valid_runtime_id(),
                runtime_name: None,
            }],
            ..MigrationRecovery::default()
        };
        validate_journal_scope(&journal(None, "staging", json!({})), &valid).unwrap();

        let invalid_backup = MigrationRecovery {
            private_backups: vec![RuntimeBackup {
                id: "foreign-web".into(),
                backup_id: "untrusted-backup".into(),
                runtime_id: "short".into(),
                was_running: true,
                runtime_name: None,
            }],
            ..MigrationRecovery::default()
        };
        assert!(
            validate_journal_scope(&journal(None, "staging", json!({})), &invalid_backup).is_err()
        );

        let invalid_consumer = MigrationRecovery {
            stopped_consumers: vec![StoppedConsumer {
                id: "other-db".into(),
                runtime_id: valid_runtime_id(),
                runtime_name: None,
            }],
            ..MigrationRecovery::default()
        };
        assert!(
            validate_journal_scope(&journal(None, "staging", json!({})), &invalid_consumer)
                .is_err()
        );
    }

    #[test]
    fn legacy_journals_default_runtime_names_and_aliases_are_validated() {
        let legacy = serde_json::from_value::<MigrationRecovery>(json!({
            "private_backups": [{
                "id": "demo-web",
                "backup_id": "hk-rb-demo-web",
                "runtime_id": valid_runtime_id(),
                "was_running": true
            }],
            "stopped_consumers": [{
                "id": "demo-db",
                "runtime_id": valid_runtime_id()
            }]
        }))
        .unwrap();
        assert_eq!(legacy.private_backups[0].runtime_name, None);
        assert_eq!(legacy.stopped_consumers[0].runtime_name, None);
        validate_journal_scope(&journal(None, "staging", json!({})), &legacy).unwrap();

        let mut invalid_alias = legacy;
        invalid_alias.private_backups[0].runtime_name = Some("../foreign".into());
        assert!(
            validate_journal_scope(&journal(None, "staging", json!({})), &invalid_alias).is_err()
        );
    }

    #[test]
    fn runtime_identity_requires_full_unambiguous_identity_and_known_state() {
        let inventory = json!({"output": "[{\"Names\":[\"/hk-rb-abc\"],\"ID\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"State\":\"exited\"}]"});
        let identity = runtime_identity(&inventory, "hk-rb-abc", None, false)
            .unwrap()
            .unwrap();
        assert_eq!(identity.state, RuntimeState::Stopped);
        assert_eq!(identity.id, "a".repeat(64));

        let jsonl = json!({"output": "{\"Names\":[\"unrelated\"],\"ID\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"State\":\"running\"}\n{\"Names\":[\"hk-rb-abc\"],\"ID\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"State\":\"exited\"}\n"});
        assert_eq!(
            runtime_identity(&jsonl, "hk-rb-abc", None, false)
                .unwrap()
                .unwrap()
                .id,
            "a".repeat(64)
        );

        let malformed = json!({"output": "[{\"Names\":[\"hk-rb-abc\"],\"ID\":\"short\",\"State\":\"exited\"}]"});
        assert!(runtime_identity(&malformed, "hk-rb-abc", None, false).is_err());
        let unknown_state = json!({"output": "[{\"Names\":[\"hk-rb-abc\"],\"ID\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"State\":\"paused\"}]"});
        assert!(runtime_identity(&unknown_state, "hk-rb-abc", None, false).is_err());

        let duplicated = json!({"output": "[{\"Names\":[\"hk-rb-abc\"],\"ID\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"State\":\"exited\"},{\"Names\":[\"/hk-rb-abc\"],\"ID\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"State\":\"exited\"}]"});
        assert!(runtime_identity(&duplicated, "hk-rb-abc", None, false).is_err());

        let absent = json!({"output": "[]"});
        assert!(
            runtime_identity(&absent, "hk-rb-abc", None, false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn runtime_name_alias_requires_unique_matching_workload_label() {
        let runtime_id = "a".repeat(64);
        let matching_alias = json!({"output": format!(
            "[{{\"Names\":[\"public-web\"],\"Labels\":{{\"io.homekhelper.workload-id\":\"demo-web\"}},\"ID\":\"{runtime_id}\",\"State\":\"running\"}}]"
        )});
        let identity = runtime_identity(&matching_alias, "demo-web", Some("public-web"), true)
            .unwrap()
            .unwrap();
        assert_eq!(identity.id, runtime_id);
        assert_eq!(identity.state, RuntimeState::Running);

        let missing_label = json!({"output": format!(
            "[{{\"Names\":[\"public-web\"],\"ID\":\"{runtime_id}\",\"State\":\"running\"}}]"
        )});
        assert!(runtime_identity(&missing_label, "demo-web", Some("public-web"), true).is_err());

        let foreign_label = json!({"output": format!(
            "[{{\"Names\":[\"public-web\"],\"Labels\":\"io.homekhelper.workload-id=other-web\",\"ID\":\"{runtime_id}\",\"State\":\"running\"}}]"
        )});
        assert!(runtime_identity(&foreign_label, "demo-web", Some("public-web"), true).is_err());

        let duplicate_alias = json!({"output": format!(
            "[{{\"Names\":[\"public-web\"],\"Labels\":{{\"io.homekhelper.workload-id\":\"demo-web\"}},\"ID\":\"{runtime_id}\",\"State\":\"running\"}},{{\"Names\":[\"public-web\"],\"Labels\":{{\"io.homekhelper.workload-id\":\"demo-web\"}},\"ID\":\"{}\",\"State\":\"running\"}}]",
            "b".repeat(64)
        )});
        assert!(runtime_identity(&duplicate_alias, "demo-web", Some("public-web"), true).is_err());
    }
}
