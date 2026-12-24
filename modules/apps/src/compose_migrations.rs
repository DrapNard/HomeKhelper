//! Compose migrations.

use super::*;

pub(crate) const APPS_NAMESPACE: &str = "apps";
pub(crate) const CATALOG_NAMESPACE: &str = "apps.catalog";
pub(crate) const STACKS_NAMESPACE: &str = "apps.stacks";
pub(crate) const COMPOSE_MIGRATIONS_NAMESPACE: &str = "apps.compose_migrations";
pub(crate) const VOLUME_RETIREMENTS_NAMESPACE: &str = "apps.volume_retirements";
pub(crate) const COMPOSE_MIGRATION_VERSION: u32 = 2;
pub(crate) const COMPOSE_MIGRATION_CLEANUP_VERSION: u32 = 3;
pub(crate) const MAX_COMPOSE_MIGRATION_RECORD_BYTES: usize = 512 * 1024;
pub const APP_MANIFEST_VERSION: u32 = 1;
pub const APP_PACKAGE_FORMAT_VERSION: u32 = 1;
pub const APP_STACK_MANIFEST_VERSION: u32 = 1;
pub(crate) const MAX_DEPLOYMENT_PORTS: usize = 16;
pub(crate) const MAX_DEPLOYMENT_VOLUMES: usize = 32;
pub(crate) const MAX_DEPLOYMENT_NETWORKS: usize = 16;
pub(crate) const MAX_STACK_NETWORKS: usize = 32;
pub(crate) const MAX_DEPLOYMENT_SECRETS: usize = 32;
pub(crate) const MAX_DEPLOYMENT_DEPENDENCIES: usize = 64;
pub(crate) const MAX_DEPLOYMENT_COMMAND_ARGS: usize = 128;
pub(crate) const MAX_DEPLOYMENT_COMMAND_BYTES: usize = 64 * 1024;
pub(crate) const MAX_REQUESTED_CAPABILITIES: usize = 32;
pub(crate) const MAX_PRIVILEGED_ACCESS_REQUESTS: usize = 8;

pub(crate) fn compose_migration_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

pub(crate) fn compose_migration_transition_allowed(
    current: ComposeMigrationPhase,
    next: ComposeMigrationPhase,
) -> bool {
    matches!(
        (current, next),
        (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Preparing
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Staging
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Applying
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::Recovering
        ) | (
            ComposeMigrationPhase::Preparing,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::Staging
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::Applying
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::Recovering
        ) | (
            ComposeMigrationPhase::Staging,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::Applying
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::Committed
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::Applying,
            ComposeMigrationPhase::Superseded
        ) | (
            ComposeMigrationPhase::Recovering,
            ComposeMigrationPhase::Recovering
        ) | (
            ComposeMigrationPhase::Recovering,
            ComposeMigrationPhase::RolledBack
        ) | (
            ComposeMigrationPhase::Recovering,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::NeedsAttention,
            ComposeMigrationPhase::NeedsAttention
        ) | (
            ComposeMigrationPhase::NeedsAttention,
            ComposeMigrationPhase::RolledBack
        )
    )
}

pub(crate) fn serialize_compose_migration(journal: &ComposeMigrationJournal) -> Result<String> {
    if let Some(review_state) = &journal.review_state {
        validate_compose_migration_review_state(review_state, &journal.stack_id, &journal.runtime)?;
    }
    let serialized = serde_json::to_string(journal)?;
    if serialized.len() > MAX_COMPOSE_MIGRATION_RECORD_BYTES {
        bail!("Compose migration recovery journal exceeds its size limit")
    }
    Ok(serialized)
}

#[cfg(test)]
pub(crate) fn validate_compose_migration_resume(
    resume: &ComposeMigrationResume,
    stack_id: &str,
    runtime: &str,
) -> Result<()> {
    if resume.entries.is_empty()
        || resume.entries.len() > MAX_CATALOG_IMPORT_ENTRIES
        || !resume.removal_confirmation.is_empty()
            && resume.removal_confirmation != format!("REMOVE COMPOSE WORKLOADS {stack_id}")
    {
        bail!("saved Compose resume intent has an invalid workload set")
    }
    let mut ids = BTreeSet::new();
    for entry in &resume.entries {
        AppsPlugin::validate_catalog(entry)?;
        if entry.runtime != runtime
            || !entry.id.starts_with(&format!("{stack_id}-"))
            || !ids.insert(entry.id.as_str())
        {
            bail!("saved Compose entries do not match their stack and runtime")
        }
    }
    if resume.launcher_urls.len() > 256 || resume.display_names.len() > 256 {
        bail!("saved Compose resume intent exceeds its item limit")
    }
    for (id, url) in &resume.launcher_urls {
        if !portable_identifier(id) || url.len() > 2048 {
            bail!("saved Compose launcher URL is invalid")
        }
        validate_url(url)?;
    }
    for (id, name) in &resume.display_names {
        if !ids.contains(id.as_str()) || name.trim().is_empty() || name.len() > 128 {
            bail!("saved Compose application display name is invalid")
        }
    }
    let mut removals = BTreeSet::new();
    if resume.selected_removals.iter().any(|id| {
        !portable_identifier(id)
            || !id.starts_with(&format!("{stack_id}-"))
            || !removals.insert(id.as_str())
    }) {
        bail!("saved Compose removal selection is invalid")
    }
    Ok(())
}

pub(crate) fn validate_compose_migration_recovery(
    recovery: &ComposeMigrationRecovery,
) -> Result<()> {
    const MAX_BACKUPS: usize = 128;
    const MAX_COPIES: usize = 256;
    const MAX_CONSUMERS: usize = 256;
    if recovery.private_backups.len() > MAX_BACKUPS
        || recovery.private_copy_attempts.len() > MAX_COPIES
        || recovery.private_copy_receipts.len() > MAX_COPIES
        || recovery.shared_copy_attempts.len() > MAX_COPIES
        || recovery.shared_copy_receipts.len() > MAX_COPIES
        || recovery.stopped_consumers.len() > MAX_CONSUMERS
    {
        bail!("Compose migration recovery journal exceeds its item limit")
    }
    for backup in &recovery.private_backups {
        if !portable_identifier(&backup.id)
            || !portable_identifier(&backup.backup_id)
            || backup
                .runtime_name
                .as_deref()
                .is_some_and(|name| !portable_identifier(name))
            || backup.runtime_id.is_empty()
            || backup.runtime_id.len() > 256
            || backup.runtime_id.chars().any(char::is_control)
        {
            bail!("Compose migration contains an invalid runtime backup identity")
        }
    }
    for consumer in &recovery.stopped_consumers {
        if !portable_identifier(&consumer.id)
            || consumer
                .runtime_name
                .as_deref()
                .is_some_and(|name| !portable_identifier(name))
            || consumer.runtime_id.is_empty()
            || consumer.runtime_id.len() > 256
            || consumer.runtime_id.chars().any(char::is_control)
        {
            bail!("Compose migration contains an invalid stopped-consumer identity")
        }
    }
    for copy in recovery
        .private_copy_attempts
        .iter()
        .chain(&recovery.shared_copy_attempts)
    {
        if !matches!(copy.runtime.as_str(), "docker" | "podman")
            || !portable_identifier(&copy.container)
            || !portable_identifier(&copy.volume)
            || copy.source_root.is_empty()
            || copy.source_root.len() > 128
            || copy.target_root.is_empty()
            || copy.target_root.len() > 128
            || copy.confirmation.len() > 512
            || copy
                .shared_scope
                .as_ref()
                .is_some_and(|scope| !portable_identifier(scope))
            || copy
                .stopped_container
                .as_ref()
                .is_some_and(|id| !portable_identifier(id))
        {
            bail!("Compose migration contains an invalid managed-volume copy intent")
        }
    }
    if recovery
        .private_copy_receipts
        .iter()
        .chain(&recovery.shared_copy_receipts)
        .any(|receipt| !receipt.is_object())
    {
        bail!("Compose migration contains an invalid storage receipt")
    }
    Ok(())
}

pub(crate) fn validate_compose_migration_review_state(
    review_state: &ComposeMigrationReviewState,
    stack_id: &str,
    runtime: &str,
) -> Result<()> {
    const MAX_PROXY_ITEMS: usize = 512;
    let stacks = [
        review_state.base_stack.as_ref(),
        review_state.target_stack.as_ref(),
    ];
    for stack in stacks.into_iter().flatten() {
        AppsPlugin::validate_stack(stack)?;
        if stack.id != stack_id || format!("{:?}", stack.runtime).to_lowercase() != runtime {
            bail!("Compose review state contains a stack from another transaction")
        }
    }
    if review_state.catalog_entries_before.len() > MAX_CATALOG_IMPORT_ENTRIES
        || review_state.catalog_entries_after.len() > MAX_CATALOG_IMPORT_ENTRIES
    {
        bail!("Compose review state exceeds its workload item limit")
    }
    for entries in [
        &review_state.catalog_entries_before,
        &review_state.catalog_entries_after,
    ] {
        let mut catalog_ids = BTreeSet::new();
        for entry in entries {
            AppsPlugin::validate_catalog(entry)?;
            if entry.runtime != runtime
                || !entry.id.starts_with(&format!("{stack_id}-"))
                || !catalog_ids.insert(entry.id.as_str())
            {
                bail!("Compose review state contains a workload from another transaction")
            }
        }
    }
    let proxy_items = review_state
        .proxy_routes_before
        .iter()
        .chain(&review_state.proxy_routes_after)
        .chain(&review_state.proxy_exposures_before)
        .chain(&review_state.proxy_exposures_after);
    let item_count = review_state.proxy_routes_before.len()
        + review_state.proxy_routes_after.len()
        + review_state.proxy_exposures_before.len()
        + review_state.proxy_exposures_after.len();
    if item_count > MAX_PROXY_ITEMS {
        bail!("Compose review state exceeds its proxy item limit")
    }
    for item in proxy_items {
        let Some(object) = item.as_object() else {
            bail!("Compose review state contains a malformed proxy item")
        };
        let Some(id) = object.get("id").and_then(serde_json::Value::as_str) else {
            bail!("Compose review state contains a proxy item without an identifier")
        };
        if !portable_identifier(id) || object.len() > 16 {
            bail!("Compose review state contains an invalid proxy identifier")
        }
    }
    Ok(())
}

pub(crate) fn validate_append_only_compose_items<T: PartialEq>(
    previous: &[T],
    next: &[T],
    label: &str,
) -> Result<()> {
    if next.len() < previous.len() || next.get(..previous.len()) != Some(previous) {
        bail!("Compose migration checkpoint cannot remove or reorder saved {label}")
    }
    Ok(())
}

pub(crate) fn validate_monotone_compose_recovery(
    previous: &ComposeMigrationRecovery,
    next: &ComposeMigrationRecovery,
    cleanup_pending: bool,
    rollback_completed: bool,
) -> Result<()> {
    if rollback_completed && next.private_backups.iter().any(|backup| backup.renamed) {
        bail!("a rolled-back Compose migration cannot retain renamed workload backups")
    }
    let backup_by_id: BTreeMap<_, _> = next
        .private_backups
        .iter()
        .map(|backup| (backup.id.as_str(), backup))
        .collect();
    for old in &previous.private_backups {
        let Some(new) = backup_by_id.get(old.id.as_str()) else {
            bail!("Compose migration checkpoint cannot remove a saved runtime backup")
        };
        if old.backup_id != new.backup_id
            || old.runtime_id != new.runtime_id
            || old.runtime_name != new.runtime_name
            || old.was_running != new.was_running
            || (old.stopped && !new.stopped)
            || (!old.renamed && new.renamed && cleanup_pending)
            || (old.renamed && !new.renamed && !cleanup_pending && !rollback_completed)
        {
            bail!("Compose migration checkpoint cannot change a saved runtime identity")
        }
    }
    validate_append_only_compose_items(
        &previous.private_copy_attempts,
        &next.private_copy_attempts,
        "private copy intents",
    )?;
    validate_append_only_compose_items(
        &previous.private_copy_receipts,
        &next.private_copy_receipts,
        "private copy receipts",
    )?;
    validate_append_only_compose_items(
        &previous.shared_copy_attempts,
        &next.shared_copy_attempts,
        "shared copy intents",
    )?;
    validate_append_only_compose_items(
        &previous.shared_copy_receipts,
        &next.shared_copy_receipts,
        "shared copy receipts",
    )?;
    let stopped_by_id: BTreeMap<_, _> = next
        .stopped_consumers
        .iter()
        .map(|consumer| (consumer.id.as_str(), consumer))
        .collect();
    for old in &previous.stopped_consumers {
        if stopped_by_id.get(old.id.as_str()).copied() != Some(old) {
            bail!(
                "Compose migration checkpoint cannot remove or change a stopped-consumer identity"
            )
        }
    }
    Ok(())
}
