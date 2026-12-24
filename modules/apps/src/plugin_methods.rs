//! Plugin methods.

use super::*;

#[derive(Default)]
pub struct AppsPlugin {
    pub(crate) state: RwLock<Option<StateStore>>,
}

impl AppsPlugin {
    pub(crate) fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow!("plugin not initialized"))
    }

    pub(crate) fn begin_compose_migration(
        &self,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.begin_compose_migration_for(input, None)
    }

    pub(crate) fn begin_compose_migration_for(
        &self,
        input: serde_json::Value,
        initiated_by: Option<uuid::Uuid>,
    ) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            stack_id: String,
            runtime: String,
            #[serde(default)]
            resume_of: Option<uuid::Uuid>,
            #[serde(default)]
            document: Option<String>,
            #[serde(default)]
            launcher_urls: BTreeMap<String, String>,
            #[serde(default)]
            display_names: BTreeMap<String, String>,
            #[serde(default)]
            selected_removals: Vec<String>,
            #[serde(default)]
            removal_confirmation: String,
            #[serde(default)]
            has_proxy_configurations: bool,
            /// Legacy informational hint. This value never authorizes replay: all interrupted
            /// Compose operations that include a document require manual review.
            #[serde(default)]
            has_runtime_mutations: Option<bool>,
            /// When supplied by the Compose UI, atomically compare the stack read in preflight
            /// with the live row before opening the write-ahead journal.
            #[serde(default)]
            expected_stack_checked: bool,
            #[serde(default)]
            expected_stack: Option<AppStack>,
            #[serde(default)]
            review_state: Option<ComposeMigrationReviewState>,
        }
        let request: Request = serde_json::from_value(input)?;
        if !portable_identifier(&request.stack_id)
            || !matches!(request.runtime.as_str(), "docker" | "podman")
        {
            bail!("Compose migration requires a valid stack and Docker or Podman runtime")
        }
        if let Some(existing) = self
            .stacks()?
            .into_iter()
            .find(|stack| stack.id == request.stack_id)
            && format!("{:?}", existing.runtime).to_lowercase() != request.runtime
        {
            bail!("Compose migration runtime does not match its persisted stack")
        }
        let resume = if let Some(parent_id) = request.resume_of {
            if request.document.is_some()
                || !request.launcher_urls.is_empty()
                || !request.display_names.is_empty()
                || !request.selected_removals.is_empty()
                || !request.removal_confirmation.is_empty()
                || request.has_proxy_configurations
                || request.has_runtime_mutations.is_some()
                || request.expected_stack_checked
                || request.expected_stack.is_some()
                || request.review_state.is_some()
            {
                bail!("a Compose retry must reuse its server-stored target intent")
            }
            let parent_value = self
                .store()?
                .get(COMPOSE_MIGRATIONS_NAMESPACE, &parent_id.to_string())?
                .ok_or_else(|| anyhow!("Compose transaction being resumed is unavailable"))?;
            let parent: ComposeMigrationJournal = serde_json::from_str(&parent_value)?;
            if parent.phase != ComposeMigrationPhase::Applying
                || parent.stack_id != request.stack_id
                || parent.runtime != request.runtime
            {
                bail!("Compose transaction is no longer eligible for explicit resume")
            }
            bail!("automatic Compose replay is disabled; review the interrupted operation manually")
        } else if let Some(document) = request.document.as_deref() {
            if document.is_empty() || document.len() > 256 * 1024 {
                bail!("Compose resume input must be between 1 byte and 256 KiB")
            }
            // Compose changes can replace runtime objects and affect launcher/proxy state. The
            // journal's review snapshots originate in the client request, so they cannot prove
            // that replay is safe after a crash. Validate the document now, but keep recovery
            // manual until the server owns and authenticates every before/after snapshot.
            let _validated_entries =
                compose_catalog_entries(&request.runtime, &request.stack_id, document)?;
            None
        } else {
            None
        };
        if request.expected_stack_checked {
            if request
                .expected_stack
                .as_ref()
                .is_some_and(|stack| stack.id != request.stack_id)
            {
                bail!("Compose expected stack does not match its transaction identifier")
            }
            if let Some(review_state) = &request.review_state {
                validate_compose_migration_review_state(
                    review_state,
                    &request.stack_id,
                    &request.runtime,
                )?;
                if review_state.base_stack != request.expected_stack {
                    bail!("Compose review state does not match the expected stack snapshot")
                }
            }
        } else if request.expected_stack.is_some() || request.review_state.is_some() {
            bail!("Compose recovery snapshots require an expected stack check")
        }
        let now = compose_migration_now();
        let journal = ComposeMigrationJournal {
            version: COMPOSE_MIGRATION_VERSION,
            id: uuid::Uuid::new_v4(),
            stack_id: request.stack_id,
            runtime: request.runtime,
            phase: ComposeMigrationPhase::Preparing,
            revision: 0,
            created_at: now,
            updated_at: now,
            initiated_by,
            recovery: ComposeMigrationRecovery::default(),
            parent_id: request.resume_of,
            resume,
            review_state: request.review_state,
            resolution: None,
        };
        let serialized = serialize_compose_migration(&journal)?;
        self.store()?.transaction(|transaction| {
            if request.expected_stack_checked {
                let stored: Option<String> = transaction
                    .query_row(
                        "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                        (STACKS_NAMESPACE, &journal.stack_id),
                        |row| row.get(0),
                    )
                    .optional()?;
                let current = stored
                    .as_deref()
                    .map(serde_json::from_str::<AppStack>)
                    .transpose()?;
                if current != request.expected_stack {
                    bail!("Compose stack changed since preflight; preview and apply it again")
                }
            }
            // Bound journal growth without deleting recoverable work. Only completed records
            // older than 30 days are eligible; needs_attention is retained until an operator
            // explicitly resolves it.
            let completed = {
                let mut statement =
                    transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
                statement
                    .query_map([COMPOSE_MIGRATIONS_NAMESPACE], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let active: Vec<ComposeMigrationJournal> = completed
                .iter()
                .map(|(_, value)| serde_json::from_str(value).map_err(Into::into))
                .collect::<Result<_>>()?;
            if let Some(parent_id) = journal.parent_id {
                let parent = active
                    .iter()
                    .find(|record| record.id == parent_id)
                    .ok_or_else(|| anyhow!("Compose transaction being resumed is unavailable"))?;
                if parent.phase != ComposeMigrationPhase::Applying
                    || parent.stack_id != journal.stack_id
                    || parent.runtime != journal.runtime
                    || parent.resume != journal.resume
                {
                    bail!("Compose transaction is no longer eligible for explicit resume")
                }
                if active.iter().any(|record| {
                    record.parent_id == Some(parent_id) && !record.phase.is_terminal()
                }) {
                    bail!("Compose transaction already has an active resume attempt")
                }
            } else if active
                .iter()
                .any(|record| record.stack_id == journal.stack_id && !record.phase.is_terminal())
            {
                bail!("this stack already has an unfinished Compose transaction")
            }
            for (key, value) in completed {
                let old: ComposeMigrationJournal = serde_json::from_str(&value)?;
                if matches!(
                    old.phase,
                    ComposeMigrationPhase::Committed
                        | ComposeMigrationPhase::RolledBack
                        | ComposeMigrationPhase::Superseded
                        | ComposeMigrationPhase::Reviewed
                ) && now.saturating_sub(old.updated_at) > 30 * 24 * 60 * 60
                {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (COMPOSE_MIGRATIONS_NAMESPACE, key),
                    )?;
                }
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    COMPOSE_MIGRATIONS_NAMESPACE,
                    journal.id.to_string(),
                    serialized,
                ),
            )?;
            Ok(())
        })?;
        Ok(serde_json::to_value(journal)?)
    }

    pub(crate) fn checkpoint_compose_migration(
        &self,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            id: uuid::Uuid,
            expected_revision: u64,
            phase: ComposeMigrationPhase,
            recovery: ComposeMigrationRecovery,
            /// A transient checkpoint intent. Persisted journals keep the existing `applying`
            /// phase and schema; version 3 identifies the retryable post-verification cleanup.
            #[serde(default)]
            cleanup_pending: bool,
        }
        let request: Request = serde_json::from_value(input)?;
        validate_compose_migration_recovery(&request.recovery)?;
        let store = self.store()?;
        let journal = store.transaction(|transaction| {
            let key = request.id.to_string();
            let current: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (COMPOSE_MIGRATIONS_NAMESPACE, &key),
                    |row| row.get(0),
                )
                .map_err(|error| anyhow!("Compose migration journal is unavailable: {error}"))?;
            let mut journal: ComposeMigrationJournal = serde_json::from_str(&current)?;
            if journal.revision != request.expected_revision {
                bail!(
                    "Compose migration journal changed concurrently (expected revision {}, current {})",
                    request.expected_revision,
                    journal.revision
                )
            }
            if journal.phase.is_terminal() || !compose_migration_transition_allowed(journal.phase, request.phase) {
                bail!("Compose migration journal phase transition is invalid")
            }
            if request.cleanup_pending
                && (journal.phase != ComposeMigrationPhase::Applying
                    || request.phase != ComposeMigrationPhase::Applying
                    || request.recovery.private_backups.is_empty()
                    || request
                        .recovery
                        .private_backups
                        .iter()
                        .any(|backup| !backup.stopped))
            {
                bail!("Compose cleanup checkpoint requires an applying transaction with stopped rollback workloads")
            }
            validate_monotone_compose_recovery(
                &journal.recovery,
                &request.recovery,
                request.cleanup_pending,
                request.phase == ComposeMigrationPhase::RolledBack,
            )?;
            journal.phase = request.phase;
            if request.cleanup_pending {
                // Keep the phase and JSON shape readable by older generations. A downgrade sees
                // a known `applying` journal and can safely request operator review.
                journal.version = journal.version.max(COMPOSE_MIGRATION_CLEANUP_VERSION);
            }
            journal.revision = journal
                .revision
                .checked_add(1)
                .ok_or_else(|| anyhow!("Compose migration journal revision overflow"))?;
            journal.updated_at = compose_migration_now();
            journal.recovery = request.recovery;
            let serialized = serialize_compose_migration(&journal)?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (COMPOSE_MIGRATIONS_NAMESPACE, key, serialized),
            )?;
            if request.phase == ComposeMigrationPhase::Committed
                && let Some(mut parent_id) = journal.parent_id
            {
                // A completed retry supersedes every interrupted ancestor atomically.
                loop {
                    let parent_key = parent_id.to_string();
                    let parent_value: Option<String> = transaction
                        .query_row(
                            "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                            (COMPOSE_MIGRATIONS_NAMESPACE, &parent_key),
                            |row| row.get(0),
                        )
                        .optional()?;
                    let Some(parent_value) = parent_value else {
                        break;
                    };
                    let mut parent: ComposeMigrationJournal =
                        serde_json::from_str(&parent_value)?;
                    if parent.phase != ComposeMigrationPhase::Applying {
                        break;
                    }
                    let next_parent = parent.parent_id;
                    parent.phase = ComposeMigrationPhase::Superseded;
                    parent.revision = parent.revision.saturating_add(1);
                    parent.updated_at = compose_migration_now();
                    transaction.execute(
                        "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                        (
                            COMPOSE_MIGRATIONS_NAMESPACE,
                            parent_key,
                            serialize_compose_migration(&parent)?,
                        ),
                    )?;
                    let Some(next_parent) = next_parent else {
                        break;
                    };
                    parent_id = next_parent;
                }
            }
            Ok(journal)
        })?;
        Ok(serde_json::to_value(journal)?)
    }

    pub(crate) fn resolve_compose_migration_review(
        &self,
        input: serde_json::Value,
        reviewed_by: uuid::Uuid,
    ) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            id: uuid::Uuid,
            expected_revision: u64,
            confirmation: String,
            note: String,
        }
        let request: Request = serde_json::from_value(input)?;
        let note = request.note.trim();
        if !(16..=512).contains(&note.len()) || note.chars().any(char::is_control) {
            bail!("manual Compose review note must contain 16 to 512 printable characters")
        }
        let store = self.store()?;
        let journal = store.transaction(|transaction| {
            let key = request.id.to_string();
            let current: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (COMPOSE_MIGRATIONS_NAMESPACE, &key),
                    |row| row.get(0),
                )
                .map_err(|error| anyhow!("Compose migration journal is unavailable: {error}"))?;
            let mut journal: ComposeMigrationJournal = serde_json::from_str(&current)?;
            if journal.revision != request.expected_revision {
                bail!(
                    "Compose migration journal changed concurrently (expected revision {}, current {})",
                    request.expected_revision,
                    journal.revision
                )
            }
            if journal.phase != ComposeMigrationPhase::Applying {
                bail!("only an applying journal can be closed after manual review")
            }
            let expected = format!("ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION {}", journal.stack_id);
            if request.confirmation != expected {
                bail!("manual review confirmation does not match the Compose stack")
            }
            journal.phase = ComposeMigrationPhase::Reviewed;
            journal.revision = journal
                .revision
                .checked_add(1)
                .ok_or_else(|| anyhow!("Compose migration journal revision overflow"))?;
            journal.updated_at = compose_migration_now();
            journal.resolution = Some(ComposeMigrationResolution {
                reviewed_by,
                reviewed_at: journal.updated_at,
                note: note.to_owned(),
                operator_acknowledged_uncertainty: true,
                rollback_performed: false,
            });
            let serialized = serialize_compose_migration(&journal)?;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (COMPOSE_MIGRATIONS_NAMESPACE, key, serialized),
            )?;
            Ok(journal)
        })?;
        Ok(serde_json::to_value(journal)?)
    }

    pub(crate) fn list_compose_migrations(&self) -> Result<Vec<ComposeMigrationJournal>> {
        let mut records = self
            .store()?
            .list(COMPOSE_MIGRATIONS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| {
                serde_json::from_str::<ComposeMigrationJournal>(&value).map_err(Into::into)
            })
            .collect::<Result<Vec<_>>>()?;
        records.retain(|record| {
            !record.phase.is_terminal() || record.phase == ComposeMigrationPhase::Reviewed
        });
        let active_children: BTreeSet<_> = records
            .iter()
            .filter(|record| !record.phase.is_terminal())
            .filter_map(|record| record.parent_id)
            .collect();
        records.retain(|record| !active_children.contains(&record.id));
        records.sort_by_key(|record| record.created_at);
        Ok(records)
    }

    pub(crate) fn list(&self) -> Result<Vec<App>> {
        let mut apps: Vec<App> = self
            .store()?
            .list(APPS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        apps.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(apps)
    }
    pub(crate) fn validate(app: &App) -> Result<()> {
        if !portable_identifier(&app.id) {
            return Err(anyhow!("app id must be a portable identifier"));
        }
        if app.name.trim().is_empty() || app.name.len() > 128 {
            return Err(anyhow!(
                "app name must contain between 1 and 128 characters"
            ));
        }
        validate_url(&app.url)?;
        if let Some(embed_url) = &app.embed_url {
            validate_url(embed_url)?;
        }
        if let Some(icon) = &app.icon {
            if icon.contains("://") {
                validate_url(icon)?;
            } else if icon.is_empty() || icon.len() > 8 || icon.chars().any(char::is_control) {
                bail!("app icon must be a short label or an HTTP(S) favicon URL")
            }
        }
        Ok(())
    }
    pub(crate) fn catalog(&self) -> Result<Vec<AppCatalogEntry>> {
        let mut entries: Vec<AppCatalogEntry> = self
            .store()?
            .list(CATALOG_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        entries.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(entries)
    }

    /// Return volume IDs whose storage policy is new or changed in this catalog definition.
    /// These declarations determine which managed root/subvolume will receive workload data,
    /// so catalog authorization alone must not let a caller redirect or reconfigure it.
    pub(crate) fn changed_managed_volume_storage_policies(
        &self,
        next: &AppCatalogEntry,
    ) -> Result<Vec<(String, String)>> {
        let previous = self
            .catalog()?
            .into_iter()
            .find(|entry| entry.id == next.id);
        let previous_volumes: BTreeMap<_, _> = previous
            .as_ref()
            .and_then(|entry| entry.package.as_ref())
            .and_then(|package| package.deployment.as_ref())
            .map(|deployment| {
                deployment
                    .volumes
                    .iter()
                    .map(|volume| (volume.name.as_str(), volume))
                    .collect()
            })
            .unwrap_or_default();
        let next_volumes = next
            .package
            .as_ref()
            .and_then(|package| package.deployment.as_ref())
            .map(|deployment| deployment.volumes.as_slice())
            .unwrap_or_default();

        Ok(next_volumes
            .iter()
            .filter(|volume| {
                previous_volumes
                    .get(volume.name.as_str())
                    .is_none_or(|previous| {
                        previous.storage_root.as_deref().unwrap_or("default")
                            != volume.storage_root.as_deref().unwrap_or("default")
                            || previous.btrfs_compression != volume.btrfs_compression
                            || previous.owner_uid != volume.owner_uid
                            || previous.owner_gid != volume.owner_gid
                            || previous.apfs != volume.apfs
                    })
            })
            .map(|volume| {
                (
                    volume
                        .shared_scope
                        .clone()
                        .unwrap_or_else(|| next.id.clone()),
                    volume.name.clone(),
                )
            })
            .collect())
    }

    pub(crate) async fn authorize_managed_volume_storage_changes(
        &self,
        next: &AppCatalogEntry,
        context: &InvocationContext,
    ) -> Result<()> {
        for (scope, volume) in self.changed_managed_volume_storage_policies(next)? {
            let resource = format!("storage:workload-volume/{scope}/{volume}");
            if !context.can(&resource, "storage.manage").await? {
                bail!(
                    "storage.manage denied for managed workload volume {}/{}",
                    next.id,
                    volume
                )
            }
        }
        Ok(())
    }

    pub(crate) fn upsert_catalog_entry(&self, entry: AppCatalogEntry) -> Result<serde_json::Value> {
        Self::validate_catalog(&entry)?;
        let serialized = serde_json::to_string(&entry)?;
        self.store()?.transaction(|transaction| {
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            let mut catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;

            if let Some(previous) = catalog.iter().find(|current| current.id == entry.id) {
                let previous_volumes = previous
                    .package
                    .as_ref()
                    .and_then(|package| package.deployment.as_ref())
                    .map(|deployment| &deployment.volumes);
                let next_volumes = entry
                    .package
                    .as_ref()
                    .and_then(|package| package.deployment.as_ref())
                    .map(|deployment| &deployment.volumes);
                if let Some(previous_volumes) = previous_volumes {
                    for previous_volume in previous_volumes {
                        if !next_volumes.is_some_and(|volumes| {
                            volumes
                                .iter()
                                .any(|volume| {
                                    volume.name == previous_volume.name
                                        && volume.shared_scope == previous_volume.shared_scope
                                })
                        }) {
                            bail!(
                                "managed volume {} is still declared by app {}; use the helper-receipted retirement flow before removing its data declaration",
                                previous_volume.name,
                                entry.id
                            )
                        }
                    }
                }
            }

            if let Some(current) = catalog.iter_mut().find(|current| current.id == entry.id) {
                *current = entry.clone();
            } else {
                catalog.push(entry.clone());
            }
            for stack in stacks
                .iter()
                .filter(|stack| stack.app_ids.iter().any(|id| id == &entry.id))
            {
                Self::validate_stack_members(stack, &apps, &catalog)?;
            }

            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (CATALOG_NAMESPACE, &entry.id, &serialized),
            )?;
            Ok(())
        })?;
        Ok(serde_json::to_value(entry)?)
    }

    /// Internal final stage for the API-owned helper purge saga. This operation is intentionally
    /// absent from the public operation table and is rejected by `invoke_with_context`; the API
    /// calls it only after central ACL, step-up, and helper-receipt verification.
    pub(crate) fn commit_catalog_volume_retirement(
        &self,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            request_id: uuid::Uuid,
            actor_id: uuid::Uuid,
            app_id: String,
            volume_name: String,
            expected_revision: String,
            expected_entry: AppCatalogEntry,
            updated_entry: AppCatalogEntry,
            helper_receipt: serde_json::Value,
        }
        let request: Request = serde_json::from_value(input)?;
        if request.request_id.is_nil()
            || request.actor_id.is_nil()
            || !portable_identifier(&request.app_id)
            || !portable_identifier(&request.volume_name)
            || request.expected_entry.id != request.app_id
            || request.updated_entry.id != request.app_id
            || request.expected_revision.len() != 64
            || !request
                .expected_revision
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("managed-volume retirement identity is invalid")
        }
        Self::validate_catalog(&request.expected_entry)?;
        Self::validate_catalog(&request.updated_entry)?;
        let previous_volumes = request
            .expected_entry
            .package
            .as_ref()
            .and_then(|package| package.deployment.as_ref())
            .map(|deployment| &deployment.volumes)
            .context("catalog entry has no managed-volume declaration")?;
        let removed = previous_volumes
            .iter()
            .find(|volume| volume.name == request.volume_name)
            .context("target managed volume was not declared by this app")?;
        let mut expected_updated = request.expected_entry.clone();
        let Some(deployment) = expected_updated
            .package
            .as_mut()
            .and_then(|package| package.deployment.as_mut())
        else {
            bail!("catalog entry has no managed-volume declaration")
        };
        deployment
            .volumes
            .retain(|volume| volume.name != request.volume_name);
        if expected_updated != request.updated_entry {
            bail!("retirement may remove exactly the selected volume declaration")
        }
        let receipt = &request.helper_receipt;
        let receipt_volumes = receipt
            .get("volumes")
            .and_then(serde_json::Value::as_array)
            .context("helper purge receipt has no volume evidence")?;
        let state = receipt_volumes
            .first()
            .and_then(|volume| volume["state"].as_str());
        let identity_valid = match state {
            Some("already_absent") => true,
            Some("removed") => {
                receipt_volumes[0]["device"]
                    .as_u64()
                    .is_some_and(|value| value > 0)
                    && receipt_volumes[0]["inode"]
                        .as_u64()
                        .is_some_and(|value| value > 0)
                    && receipt_volumes[0]["subvolume_uuid"]
                        .as_str()
                        .is_none_or(|value| {
                            uuid::Uuid::parse_str(value)
                                .is_ok_and(|parsed| parsed.to_string() == value)
                        })
            }
            _ => false,
        };
        let evidence_matches = receipt_volumes.len() == 1
            && identity_valid
            && receipt["complete"] == serde_json::Value::Bool(true)
            && receipt["request_id"] == serde_json::Value::String(request.request_id.to_string())
            && receipt["container"] == serde_json::Value::String(request.app_id.clone())
            && receipt["runtime"]
                == serde_json::Value::String(request.expected_entry.runtime.clone())
            && receipt["receipt_id"]
                .as_str()
                .and_then(|id| uuid::Uuid::parse_str(id).ok())
                .is_some_and(|id| !id.is_nil())
            && receipt_volumes[0]["name"] == request.volume_name
            && receipt_volumes[0]["mount_path"] == removed.mount_path
            && receipt_volumes[0]["storage_root"] == serde_json::to_value(&removed.storage_root)?
            && receipt_volumes[0]["shared_scope"] == serde_json::to_value(&removed.shared_scope)?
            && matches!(state, Some("removed" | "already_absent"));
        if !evidence_matches {
            bail!("helper purge receipt does not match the selected catalog volume")
        }

        let serialized_updated = serde_json::to_string(&request.updated_entry)?;
        let journal = serde_json::json!({
            "request_id": request.request_id,
            "actor_id": request.actor_id,
            "app_id": request.app_id,
            "volume_name": request.volume_name,
            "expected_revision": request.expected_revision,
            "expected_entry": request.expected_entry,
            "updated_entry": request.updated_entry,
            "helper_receipt": request.helper_receipt,
            "phase": "catalog_updated"
        });
        let serialized_journal = serde_json::to_string(&journal)?;
        self.store()?.transaction(|transaction| {
            let existing_journal: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (VOLUME_RETIREMENTS_NAMESPACE, request.request_id.to_string()),
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(existing) = existing_journal {
                let existing: serde_json::Value = serde_json::from_str(&existing)?;
                if existing != journal {
                    bail!("managed-volume retirement request ID is already bound to different data")
                }
                return Ok(());
            }
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            if apps.iter().any(|app| app.id == request.app_id) {
                bail!("remove the workload before retiring its managed-volume declaration")
            }
            let current: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, &request.app_id),
                    |row| row.get(0),
                )
                .optional()?;
            let current = current.context("app catalog entry disappeared before retirement")?;
            let current_entry: AppCatalogEntry = serde_json::from_str(&current)?;
            if current_entry != request.updated_entry {
                let canonical_current = serde_json::to_value(&current_entry)?;
                let current_revision = hex::encode(sha2::Sha256::digest(serde_json::to_vec(
                    &canonical_current,
                )?));
                if current_revision != request.expected_revision
                    || current_entry != request.expected_entry
                {
                    bail!("app catalog changed while the volume retirement was in progress")
                }
                transaction.execute(
                    "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, &request.app_id, serialized_updated),
                )?;
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    VOLUME_RETIREMENTS_NAMESPACE,
                    request.request_id.to_string(),
                    serialized_journal,
                ),
            )?;
            Ok(())
        })?;
        Ok(journal)
    }

    /// Persist an imported Compose project as one all-or-nothing catalog transition.
    ///
    /// Compose import is deliberately an *import*, not a catalogue update mechanism. Repeating
    /// an identical import is safe after a lost API response, while a different definition under
    /// an existing ID is still rejected. The SQLite transaction means a collision or storage
    /// error cannot leave only part of a multi-service project available.
    pub(crate) fn insert_compose_catalog_entries(&self, entries: &[AppCatalogEntry]) -> Result<()> {
        let serialized = entries
            .iter()
            .map(|entry| Ok((entry.id.as_str(), serde_json::to_string(entry)?)))
            .collect::<Result<Vec<_>>>()?;
        self.store()?.transaction(|transaction| {
            for (id, value) in &serialized {
                let inserted = transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
                    (CATALOG_NAMESPACE, *id, value),
                )?;
                if inserted == 1 {
                    continue;
                }
                let current: String = transaction.query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, *id),
                    |row| row.get(0),
                )?;
                let current: AppCatalogEntry = serde_json::from_str(&current)
                    .map_err(|error| anyhow!("existing Compose catalog entry {id} is invalid: {error}"))?;
                let requested: AppCatalogEntry = serde_json::from_str(value)?;
                if current != requested {
                    bail!(
                        "Compose import conflicts with existing catalog entry {id}; choose a different identifier or remove it explicitly"
                    );
                }
            }
            Ok(())
        })
    }

    /// Insert a reviewed catalog bundle as one all-or-nothing transition. Existing identifiers
    /// are never overwritten: replacing a pinned image is an explicit `upsert_catalog` action
    /// which remains separately auditable.
    pub(crate) fn insert_catalog_entries_if_absent(
        &self,
        entries: &[AppCatalogEntry],
        source: &str,
    ) -> Result<()> {
        let serialized = entries
            .iter()
            .map(|entry| Ok((entry.id.as_str(), serde_json::to_string(entry)?)))
            .collect::<Result<Vec<_>>>()?;
        self.store()?.transaction(|transaction| {
            for (id, value) in &serialized {
                let inserted = transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
                    (CATALOG_NAMESPACE, *id, value),
                )?;
                if inserted != 1 {
                    bail!(
                        "{source} conflicts with existing catalog entry {id}; choose a different identifier or remove it explicitly"
                    );
                }
            }
            Ok(())
        })
    }

    pub(crate) fn import_catalog(&self, bundle: CatalogImport) -> Result<Vec<AppCatalogEntry>> {
        if bundle.manifest_version != APP_CATALOG_IMPORT_VERSION
            || bundle.entries.is_empty()
            || bundle.entries.len() > MAX_CATALOG_IMPORT_ENTRIES
        {
            bail!("catalog import manifest is incompatible or has an invalid entry count")
        }
        let mut ids = BTreeSet::new();
        for entry in &bundle.entries {
            Self::validate_catalog(entry)?;
            if !ids.insert(entry.id.as_str()) {
                bail!("catalog import contains duplicate entry {}", entry.id);
            }
        }
        self.insert_catalog_entries_if_absent(&bundle.entries, "Catalog import")?;
        Ok(bundle.entries)
    }
    pub(crate) fn stacks(&self) -> Result<Vec<AppStack>> {
        // Migrate persisted single-network records lazily on the first stack read. The old
        // stack-level network may not include secondary Compose networks, so reconstruct the
        // complete set from the still-authoritative workload catalog before writing new format.
        let mut stacks = self.store()?.transaction(|transaction| {
            let catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([STACKS_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let rows = rows.collect::<rusqlite::Result<Vec<_>>>()?;
            let mut stacks = Vec::with_capacity(rows.len());
            for (key, value) in rows {
                let mut stack: AppStack = serde_json::from_str(&value).map_err(|error| {
                    anyhow!("stored application stack {key} is invalid: {error}")
                })?;
                if key != stack.id {
                    bail!("stored application stack key does not match its identifier")
                }
                let mut networks: BTreeSet<String> = stack.networks.into_iter().collect();
                for entry in catalog
                    .iter()
                    .filter(|entry| stack.app_ids.contains(&entry.id))
                {
                    if let Some(deployment) = entry
                        .package
                        .as_ref()
                        .and_then(|package| package.deployment.as_ref())
                    {
                        networks.extend(
                            deployment
                                .networks
                                .iter()
                                .map(|network| network.name.clone()),
                        );
                    }
                }
                stack.networks = networks.into_iter().collect();
                Self::validate_stack(&stack)?;
                let normalized = serde_json::to_string(&stack)?;
                if normalized != value {
                    transaction.execute(
                        "UPDATE kv SET value=?1 WHERE namespace=?2 AND key=?3",
                        (&normalized, STACKS_NAMESPACE, &key),
                    )?;
                }
                stacks.push(stack);
            }
            Ok(stacks)
        })?;
        stacks.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(stacks)
    }

    /// Validate stack references and persist the metadata in one SQLite transaction.
    ///
    /// Reading launchers/catalog entries before the write allowed a concurrent workload
    /// retirement to remove a member after validation but before the stack was saved. Loading
    /// both namespaces while holding the state transaction lock makes the reference check and
    /// write one coherent transition.
    pub(crate) fn upsert_stack(&self, stack: &AppStack) -> Result<()> {
        Self::validate_stack(stack)?;
        let serialized = serde_json::to_string(stack)?;
        self.store()?.transaction(|transaction| {
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            let catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;
            if let Some((app_id, owning_stack)) = stacks
                .iter()
                .filter(|existing| existing.id != stack.id)
                .find_map(|existing| {
                    stack
                        .app_ids
                        .iter()
                        .find(|app_id| existing.app_ids.contains(app_id))
                        .map(|app_id| (app_id, &existing.id))
                })
            {
                bail!(
                    "application {app_id} is already managed by stack {owning_stack}; a workload can belong to only one stack"
                )
            }
            Self::validate_stack_members(stack, &apps, &catalog)?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (STACKS_NAMESPACE, &stack.id, &serialized),
            )?;
            Ok(())
        })
    }

    /// Delete a launcher only if no stack references it, checking and deleting under the same
    /// state transaction as `upsert_stack`. A separate preflight followed by `delete` lets a
    /// concurrent stack write commit between the check and removal.
    pub(crate) fn remove_unstacked_launcher(&self, app_id: &str) -> Result<()> {
        if !portable_identifier(app_id) {
            bail!("application id is invalid")
        }
        self.store()?.transaction(|transaction| {
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;
            if let Some(stack) = stacks
                .iter()
                .find(|stack| stack.app_ids.iter().any(|member| member == app_id))
            {
                bail!(
                    "application {app_id} is still referenced by stack {}; remove or update that stack first",
                    stack.id
                )
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (APPS_NAMESPACE, app_id),
            )?;
            Ok(())
        })
    }

    /// Remove catalog data only while it is both uninstalled and unreferenced by every stack.
    /// The checks share the write transaction with deletion to preserve stack referential
    /// integrity when a Compose import/update races catalog cleanup.
    pub(crate) fn remove_uninstalled_catalog_entry(&self, app_id: &str) -> Result<()> {
        if !portable_identifier(app_id) {
            bail!("catalog id is invalid")
        }
        self.store()?.transaction(|transaction| {
            let apps = read_transaction_namespace::<App>(transaction, APPS_NAMESPACE)?;
            if apps.iter().any(|app| app.id == app_id) {
                bail!("catalog entry {app_id} is installed; remove the workload and launcher first")
            }
            let current: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (CATALOG_NAMESPACE, app_id),
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(current) = current {
                let entry: AppCatalogEntry = serde_json::from_str(&current)?;
                let has_managed_volumes = entry
                    .package
                    .as_ref()
                    .and_then(|package| package.deployment.as_ref())
                    .is_some_and(|deployment| !deployment.volumes.is_empty());
                if has_managed_volumes {
                    bail!("catalog entry {app_id} still declares managed volumes; retire each volume before removing the entry")
                }
            }
            let stacks = read_transaction_namespace::<AppStack>(transaction, STACKS_NAMESPACE)?;
            if let Some(stack) = stacks
                .iter()
                .find(|stack| stack.app_ids.iter().any(|member| member == app_id))
            {
                bail!(
                    "application {app_id} is still referenced by stack {}; remove or update that stack first",
                    stack.id
                )
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (CATALOG_NAMESPACE, app_id),
            )?;
            Ok(())
        })
    }

    /// Atomically detach one already-stopped/removed runtime workload from every persisted stack
    /// and remove its launcher record. Runtime and optional volume teardown are performed by the
    /// selected provider before this metadata-only transaction.
    pub(crate) fn retire_workload_metadata(&self, app_id: &str) -> Result<serde_json::Value> {
        if !portable_identifier(app_id) {
            bail!("application id is invalid")
        }
        self.store()?.transaction(|transaction| {
            let app_exists: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM kv WHERE namespace=?1 AND key=?2",
                (APPS_NAMESPACE, app_id),
                |row| row.get(0),
            )?;
            let stack_rows = {
                let mut statement = transaction
                    .prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
                let rows = statement.query_map([STACKS_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let catalog =
                read_transaction_namespace::<AppCatalogEntry>(transaction, CATALOG_NAMESPACE)?;
            let mut updated_stack_ids = Vec::new();
            let mut removed_stack_ids = Vec::new();
            for (stack_id, serialized) in stack_rows {
                let mut stack: AppStack = serde_json::from_str(&serialized).map_err(|error| {
                    anyhow!("stored application stack {stack_id} is invalid: {error}")
                })?;
                if !stack.app_ids.iter().any(|member| member == app_id) {
                    continue;
                }
                stack.app_ids.retain(|member| member != app_id);
                if stack.app_ids.is_empty() {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (STACKS_NAMESPACE, &stack_id),
                    )?;
                    removed_stack_ids.push(stack_id);
                } else {
                    let mut networks: BTreeSet<String> = stack.networks.into_iter().collect();
                    for entry in catalog
                        .iter()
                        .filter(|entry| stack.app_ids.contains(&entry.id))
                    {
                        if let Some(deployment) = entry
                            .package
                            .as_ref()
                            .and_then(|package| package.deployment.as_ref())
                        {
                            networks.extend(
                                deployment
                                    .networks
                                    .iter()
                                    .map(|network| network.name.clone()),
                            );
                        }
                    }
                    stack.networks = networks.into_iter().collect();
                    Self::validate_stack(&stack)?;
                    transaction.execute(
                        "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                        (STACKS_NAMESPACE, &stack_id, serde_json::to_string(&stack)?),
                    )?;
                    updated_stack_ids.push(stack_id);
                }
            }
            if app_exists != 0 {
                let deleted = transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (APPS_NAMESPACE, app_id),
                )?;
                if deleted != 1 {
                    bail!("application metadata changed during workload retirement")
                }
            }
            Ok(serde_json::json!({
                "removed": app_id,
                "already_removed": app_exists == 0,
                "updated_stack_ids": updated_stack_ids,
                "removed_stack_ids": removed_stack_ids
            }))
        })
    }

    pub(crate) fn validate_catalog(entry: &AppCatalogEntry) -> Result<()> {
        if entry.manifest_version != APP_MANIFEST_VERSION || !portable_identifier(&entry.id) {
            return Err(anyhow!(
                "app catalog manifest is incompatible or has an invalid id"
            ));
        }
        if entry.name.trim().is_empty()
            || entry.name.len() > 128
            || entry.description.len() > 2048
            || !matches!(
                entry.runtime.as_str(),
                "docker" | "podman" | "apple_container" | "native" | "system_service" | "vm"
            )
        {
            return Err(anyhow!("app catalog entry has invalid metadata"));
        }
        if let Some(package) = &entry.package {
            if !matches!(
                entry.runtime.as_str(),
                "docker" | "podman" | "apple_container"
            ) {
                return Err(anyhow!(
                    "only container runtime catalog entries may declare an image package"
                ));
            }
            validate_app_package(package)?;
            if package
                .deployment
                .as_ref()
                .is_some_and(|deployment| deployment.depends_on.iter().any(|id| id == &entry.id))
            {
                bail!("an application cannot depend on itself");
            }
            if entry.runtime != "apple_container"
                && package.deployment.as_ref().is_some_and(|deployment| {
                    deployment
                        .volumes
                        .iter()
                        .any(|volume| volume.apfs.is_some())
                })
            {
                bail!("explicit APFS allocations currently require the Apple Container runtime")
            }
            if entry.runtime == "apple_container"
                && package.deployment.as_ref().is_some_and(|deployment| {
                    deployment
                        .volumes
                        .iter()
                        .any(|volume| volume.owner_uid.is_some() || volume.owner_gid.is_some())
                })
            {
                bail!("numeric host volume ownership is currently supported by Docker and Podman")
            }
        }
        Ok(())
    }
    pub(crate) fn validate_stack(stack: &AppStack) -> Result<()> {
        if stack.manifest_version != APP_STACK_MANIFEST_VERSION
            || !portable_identifier(&stack.id)
            || stack.networks.is_empty()
            || stack.networks.len() > MAX_STACK_NETWORKS
            || stack
                .networks
                .iter()
                .any(|network| !portable_identifier(network))
            || stack.networks.iter().collect::<BTreeSet<_>>().len() != stack.networks.len()
            || stack.name.trim().is_empty()
            || stack.name.len() > 128
            || stack.app_ids.is_empty()
            || stack.app_ids.len() > 64
            || stack.app_ids.iter().any(|id| !portable_identifier(id))
            || stack.app_ids.iter().collect::<BTreeSet<_>>().len() != stack.app_ids.len()
        {
            return Err(anyhow!("application stack has invalid metadata"));
        }
        Ok(())
    }

    pub(crate) fn validate_stack_members(
        stack: &AppStack,
        apps: &[App],
        catalog: &[AppCatalogEntry],
    ) -> Result<()> {
        let runtime = match stack.runtime {
            AppStackRuntime::Docker => "docker",
            AppStackRuntime::Podman => "podman",
            AppStackRuntime::AppleContainer => "apple_container",
        };
        if stack.app_ids.iter().any(|id| {
            let Some(entry) = catalog.iter().find(|entry| {
                entry.id == *id && entry.runtime == runtime && entry.package.is_some()
            }) else {
                return true;
            };
            !apps.iter().any(|app| app.id == *id)
                || matches!(stack.runtime, AppStackRuntime::AppleContainer)
                    && !entry
                        .package
                        .as_ref()
                        .and_then(|package| package.deployment.as_ref())
                        .is_some_and(|deployment| {
                            deployment.networks.iter().any(|network| {
                                stack
                                    .networks
                                    .iter()
                                    .any(|stack_network| stack_network == &network.name)
                            })
                        })
        }) {
            return Err(anyhow!(
                "every stack workload must be deployed and have a catalog package for the selected runtime; Apple Container workloads must declare the stack network before creation"
            ));
        }

        let members: BTreeSet<_> = stack.app_ids.iter().map(String::as_str).collect();
        let mut shared_volumes = BTreeMap::<&str, &ManagedVolume>::new();
        for id in &stack.app_ids {
            let Some(entry) = catalog.iter().find(|entry| entry.id == *id) else {
                continue;
            };
            let volumes = entry
                .package
                .as_ref()
                .and_then(|package| package.deployment.as_ref())
                .map(|deployment| deployment.volumes.as_slice())
                .unwrap_or_default();
            for volume in volumes {
                let Some(scope) = volume.shared_scope.as_deref() else {
                    continue;
                };
                if scope != stack.id {
                    bail!("shared volume scope must match its owning stack identifier")
                }
                if let Some(previous) = shared_volumes.insert(volume.name.as_str(), volume)
                    && (previous.storage_root != volume.storage_root
                        || previous.btrfs_compression != volume.btrfs_compression
                        || previous.owner_uid != volume.owner_uid
                        || previous.owner_gid != volume.owner_gid)
                {
                    bail!(
                        "shared volume {} has conflicting storage policies",
                        volume.name
                    )
                }
            }
        }
        for entry in catalog {
            if members.contains(entry.id.as_str()) {
                continue;
            }
            let volumes = entry
                .package
                .as_ref()
                .and_then(|package| package.deployment.as_ref())
                .map(|deployment| deployment.volumes.as_slice())
                .unwrap_or_default();
            if volumes.iter().any(|volume| {
                volume
                    .shared_scope
                    .as_deref()
                    .is_some_and(|scope| scope == stack.id)
            }) {
                bail!("shared stack volumes cannot be referenced outside their owning stack")
            }
        }
        let mut dependency_graph = BTreeMap::new();
        for id in &stack.app_ids {
            let entry = catalog
                .iter()
                .find(|entry| entry.id == *id && entry.runtime == runtime)
                .ok_or_else(|| {
                    anyhow!("application stack member {id} has no runtime catalog entry")
                })?;
            let dependencies = entry
                .package
                .as_ref()
                .and_then(|package| package.deployment.as_ref())
                .map(|deployment| deployment.depends_on.clone())
                .unwrap_or_default();
            if let Some(dependency) = dependencies
                .iter()
                .find(|dependency| !members.contains(dependency.as_str()))
            {
                bail!(
                    "application stack member {id} depends on {dependency}, which is not part of stack {}",
                    stack.id
                )
            }
            dependency_graph.insert(id.clone(), dependencies);
        }
        validate_dependency_graph(&dependency_graph)
            .map_err(|_| anyhow!("application stack workload dependencies contain a cycle"))?;
        Ok(())
    }
}
