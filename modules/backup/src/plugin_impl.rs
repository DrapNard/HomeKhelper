//! Plugin impl.

use super::*;

#[async_trait]
impl Plugin for BackupPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.core".into(),
            name: "Backups".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("backup state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/backups".into(),
            title: "Backups".into(),
            icon: "archive".into(),
        }]
    }

    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","jobs":self.list().map(|jobs| jobs.len()).unwrap_or(0)})
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let (source_description, source_example) = if self.snapshot_manager.is_some()
            && self.tree_snapshot_manager.is_some()
        {
            (
                "Persist a managed local backup job. Use snapshot-data/<path> or snapshot-files/<path> for a point-in-time Btrfs snapshot of the selected managed tree. Prefix files/<path> for a live file-explorer source. Use volumes/<root-id>/<container-id>/<volume-id> for a crash-consistent app-volume snapshot, or shared-volumes/<root-id>/<stack-id>/<volume-id> for a stack-shared volume snapshot. Graceful-stop volume forms stop one private-volume container before snapshotting. Snapshot requests fail when the required Btrfs helper is unavailable.",
                serde_json::json!({"id":"documents","name":"Documents","source":"volumes/default/media-server/config","destination":"documents","enabled":true,"keep_versions":7}),
            )
        } else if self.tree_snapshot_manager.is_some() {
            (
                "Persist a managed local backup job. Use snapshot-data/<path> or snapshot-files/<path> for a point-in-time Btrfs snapshot of the selected managed tree. Prefix files/<path> for a live file-explorer source. Snapshot requests fail when the required Btrfs helper is unavailable.",
                serde_json::json!({"id":"documents","name":"Documents","source":"snapshot-data/documents","destination":"documents","enabled":true,"keep_versions":7}),
            )
        } else if self.snapshot_manager.is_some() {
            (
                "Persist a managed local backup job. Prefix files/<path> to select the live file-explorer root. Use volumes/<root-id>/<container-id>/<volume-id> for a Btrfs app-volume snapshot; snapshot requests fail if the privileged Btrfs provider is unavailable.",
                serde_json::json!({"id":"documents","name":"Documents","source":"volumes/default/media-server/config","destination":"documents","enabled":true,"keep_versions":7}),
            )
        } else {
            (
                "Persist a managed local backup job. Prefix a source with files/ to select the file-explorer root; unprefixed paths use managed application data.",
                serde_json::json!({"id":"documents","name":"Documents","source":"files/documents","destination":"documents","enabled":true,"keep_versions":7}),
            )
        };
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List backup jobs".into(),
                description: "List local backup jobs.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Create or update backup job".into(),
                description: source_description.into(),
                kind: OperationKind::Command,
                capability: "backup.manage".into(),
                input_example: source_example,
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove backup job".into(),
                description: "Remove a backup job without deleting stored versions.".into(),
                kind: OperationKind::Command,
                capability: "backup.manage".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "run".into(),
                title: "Run backup".into(),
                description: "Create an immutable local backup version.".into(),
                kind: OperationKind::Command,
                capability: "backup.run".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "list_versions".into(),
                title: "List backup versions".into(),
                description: "List completed versions for a local backup job.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "list_staging".into(),
                title: "List interrupted backup attempts".into(),
                description: "Find staged versions left behind by an interrupted local backup and verify which ones are complete.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents"}),
            },
            PluginOperation {
                id: "recover_staging".into(),
                title: "Recover an interrupted backup".into(),
                description: "Publish a fully verified staged version or discard a partial staging directory after explicit confirmation.".into(),
                kind: OperationKind::Command,
                capability: "backup.manage".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","action":"publish","confirmation":"RECOVER BACKUP documents VERSION 00000000000000000001 ACTION PUBLISH"}),
            },
            PluginOperation {
                id: "verify".into(),
                title: "Verify backup version".into(),
                description: "Check the file inventory and SHA-256 hashes before restore.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001"}),
            },
            PluginOperation {
                id: "list_contents".into(),
                title: "Browse backup contents".into(),
                description: "Browse a bounded page of a backup inventory. File-backed sources are filtered through the central file.read ACL. This lists manifest names and metadata; run Verify before relying on content integrity.".into(),
                kind: OperationKind::Query,
                capability: "backup.view".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","prefix":"photos","offset":0,"limit":50}),
            },
            PluginOperation {
                id: "restore".into(),
                title: "Restore backup".into(),
                description: "Restore one verified version into a managed directory or replace an app volume through a protected Btrfs transaction. Shared Compose volumes are restored only after all Docker and Podman consumers are identified and coordinated. Volume replacement requires its exact confirmation phrase.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","version":"00000000000000000001","destination":"volume:default/jellyfin/config","runtime":"podman","confirmation":"RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME:default/jellyfin/config"}),
            },
            PluginOperation {
                id: "list_restore_staging".into(),
                title: "Inspect interrupted restores".into(),
                description: "List only restore attempts with a private HomeKhelper ownership receipt in this managed destination. Staging without a valid receipt is never listed or removed.".into(),
                kind: OperationKind::Query,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","destination":"files/restored-documents"}),
            },
            PluginOperation {
                id: "recover_restore_staging".into(),
                title: "Clean up an interrupted restore".into(),
                description: "After explicit confirmation, remove only the staging directory named by a valid HomeKhelper ownership receipt. It never deletes or changes the final destination; if publication already happened, only the stale receipt is removed.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","destination":"files/restored-documents","restore_id":"0123456789abcdef0123456789abcdef","confirmation":"DISCARD BACKUP RESTORE documents 0123456789abcdef0123456789abcdef files/restored-documents"}),
            },
            PluginOperation {
                id: "finalize_volume_restore".into(),
                title: "Finish a published volume restore".into(),
                description: "Remove the preserved original after a published restore. Use the restore ID returned if final cleanup was interrupted.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"documents","destination":"volume:default/jellyfin/config","runtime":"podman","restore_id":"01234567-89ab-cdef-0123-456789abcdef"}),
            },
            PluginOperation {
                id: "list_volume_restore_recoveries".into(),
                title: "Inspect interrupted volume restores".into(),
                description: "Show pending volume restores that you are authorized to manage, including the state of each original Docker or Podman consumer.".into(),
                kind: OperationKind::Query,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "resume_volume_restore".into(),
                title: "Resume volume restore".into(),
                description: "Retry stopping or restarting the exact container identities recorded by an interrupted restore. The original volume remains retained until finalization.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"destination":"volume-shared:fast/media-stack/database","runtime":"podman","restore_id":"01234567-89ab-cdef-0123-456789abcdef"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.core".into()),
            "list_volume_restore_recoveries" | "resume_volume_restore" => {
                Ok("plugin:backup.core".into())
            }
            "upsert"
            | "remove"
            | "run"
            | "list_versions"
            | "list_staging"
            | "recover_staging"
            | "verify"
            | "list_contents"
            | "restore"
            | "list_restore_staging"
            | "recover_restore_staging"
            | "finalize_volume_restore" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("backup job id is required")?;
                Ok(format!("backup:{id}"))
            }
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let job: BackupJob = serde_json::from_value(input)?;
                Self::validate(&job)?;
                let _lease = self.begin_data_operation()?;
                self.store()?.put(
                    BACKUP_JOBS_NAMESPACE,
                    &job.id,
                    &serde_json::to_string(&job)?,
                )?;
                Ok(serde_json::to_value(job)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                if !portable_identifier(id) {
                    bail!("backup job id is invalid")
                }
                let _lease = self.begin_data_operation()?;
                self.store()?.delete(BACKUP_JOBS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let lease = self.begin_data_operation()?;
                let job = self.job(id)?;
                if !job.enabled {
                    bail!("backup job is disabled")
                }
                let prepared = BackupSource::prepare_with_tree_snapshot(
                    &job.source,
                    &self.source_root,
                    self.files_root.as_deref(),
                    self.snapshot_manager.clone(),
                    self.tree_snapshot_manager.clone(),
                )
                .await?;
                let backup_root = self.backup_root.clone();
                let source = match prepared.source() {
                    BackupSource::AppVolume(_) => Ok(prepared.path().to_path_buf()),
                    BackupSource::SnapshotData { relative }
                    | BackupSource::SnapshotFiles { relative } => relative
                        .to_str()
                        .context("snapshot backup source path is not UTF-8")
                        .and_then(|relative| {
                            resolve_managed_source(
                                prepared.path(),
                                None,
                                relative,
                                "snapshot backup source",
                            )
                        }),
                    _ => resolve_managed_source(
                        &self.source_root,
                        self.files_root.as_deref(),
                        &job.source,
                        "backup source",
                    ),
                };
                let operation = match source {
                    Ok(source) => {
                        let operation_lease = lease;
                        tokio::task::spawn_blocking(move || {
                            let _operation_lease = operation_lease;
                            run_local_backup_from_source(source, backup_root, job)
                        })
                        .await
                        .map_err(|_| anyhow!("backup worker terminated unexpectedly"))
                        .and_then(|result| result)
                    }
                    Err(error) => Err(error),
                };
                prepared.finish(operation).await
            }
            "list_versions" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let job = self.job(id)?;
                let _lease = self.begin_data_operation()?;
                Ok(serde_json::to_value(list_versions(
                    &self.backup_root,
                    &job,
                )?)?)
            }
            "list_staging" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let job = self.job(id)?;
                let lease = self.begin_data_operation()?;
                tokio::task::spawn_blocking({
                    let backup_root = self.backup_root.clone();
                    move || {
                        let _lease = lease;
                        Ok(serde_json::to_value(list_staging_backups(
                            &backup_root,
                            &job,
                        )?)?)
                    }
                })
                .await
                .map_err(|_| anyhow!("backup staging inventory worker terminated unexpectedly"))?
            }
            "recover_staging" => {
                let recovery: StagingBackupRecovery = serde_json::from_value(input)?;
                if !portable_identifier(&recovery.id) {
                    bail!("backup job id is invalid")
                }
                let job = self.job(&recovery.id)?;
                let lease = self.begin_data_operation()?;
                tokio::task::spawn_blocking({
                    let backup_root = self.backup_root.clone();
                    move || {
                        let _lease = lease;
                        recover_staging_backup(&backup_root, &job, recovery)
                    }
                })
                .await
                .map_err(|_| anyhow!("backup staging recovery worker terminated unexpectedly"))?
            }
            "verify" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("backup job id is required")?;
                let version = input
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .context("backup version is required")?
                    .to_owned();
                let job = self.job(id)?;
                let lease = self.begin_data_operation()?;
                tokio::task::spawn_blocking({
                    let backup_root = self.backup_root.clone();
                    move || {
                        let _lease = lease;
                        let backup = backup_version_directory(&backup_root, &job, &version)?;
                        let manifest = verify_backup(&backup)?;
                        Ok(serde_json::json!({
                            "job_id": job.id,
                            "version": version,
                            "verified": true,
                            "files": manifest.files.len(),
                        }))
                    }
                })
                .await
                .map_err(|_| anyhow!("backup verification worker terminated unexpectedly"))?
            }
            "restore" => bail!("backup restore requires an invocation authorization context"),
            "list_restore_staging" | "recover_restore_staging" | "finalize_volume_restore" => {
                bail!("restore staging recovery requires an invocation authorization context")
            }
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if !matches!(
            operation,
            "list_contents"
                | "restore"
                | "list_restore_staging"
                | "recover_restore_staging"
                | "finalize_volume_restore"
                | "list_volume_restore_recoveries"
                | "resume_volume_restore"
        ) {
            return self.invoke(operation, input).await;
        }
        if matches!(
            operation,
            "list_volume_restore_recoveries" | "resume_volume_restore"
        ) && !context.can("plugin:backup.core", "backup.restore").await?
        {
            bail!("backup.restore denied for volume-restore recovery")
        }
        if operation == "list_volume_restore_recoveries" {
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            let mut visible = Vec::new();
            for restore in manager.list_pending().await? {
                let resource = volume_restore_acl_resource(&restore.target);
                if context.can(&resource, "storage.manage").await? {
                    visible.push(restore);
                }
            }
            return Ok(serde_json::to_value(visible)?);
        }
        if operation == "resume_volume_restore" {
            let destination = input
                .get("destination")
                .and_then(serde_json::Value::as_str)
                .context("restore destination is required")?;
            let target = parse_volume_restore_target(destination, input.get("runtime"), None)?;
            let target = target.context("volume restore destination is required")?;
            if target.shared_scope.is_none() {
                bail!("only shared Compose-volume restores can be resumed")
            }
            let restore_id = input
                .get("restore_id")
                .and_then(serde_json::Value::as_str)
                .context("volume restore ID is required")?;
            if !context
                .can(&volume_restore_acl_resource(&target), "storage.manage")
                .await?
            {
                bail!("storage.manage denied while resuming volume restore")
            }
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            manager.resume(&target, restore_id).await?;
            return Ok(serde_json::json!({"restore_id": restore_id, "resumed": true}));
        }
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .context("backup job id is required")?;
        if operation == "list_contents" {
            let version = input
                .get("version")
                .and_then(serde_json::Value::as_str)
                .context("backup version is required")?
                .to_owned();
            let prefix = input
                .get("prefix")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let offset = input
                .get("offset")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let limit = input
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(50);
            if offset > (MAX_BACKUP_MANIFEST_FILES + MAX_BACKUP_MANIFEST_DIRECTORIES) as u64
                || limit == 0
                || limit > MAX_BACKUP_CONTENT_PAGE_SIZE as u64
            {
                bail!("backup content pagination is outside the allowed limits")
            }
            let job = self.job(id)?;
            let source_relative = job.source.strip_prefix("files/").map(str::to_owned);
            let lease = self.begin_data_operation()?;
            let backup_root = self.backup_root.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _lease = lease;
                list_backup_contents(
                    &backup_root,
                    &job,
                    &version,
                    &prefix,
                    offset as usize,
                    limit as usize,
                )
            })
            .await
            .map_err(|_| anyhow!("backup content inventory worker terminated unexpectedly"))??;
            let Some(source_relative) = source_relative else {
                return Ok(result);
            };
            if !context
                .can(&format!("file:/{source_relative}"), "file.read")
                .await?
            {
                bail!("backup content inventory is not authorized for its Files source")
            }
            let mut visible_entries = Vec::new();
            if let Some(entries) = result.get("entries").and_then(serde_json::Value::as_array) {
                for entry in entries {
                    let relative = entry
                        .get("path")
                        .and_then(serde_json::Value::as_str)
                        .context("backup content entry has no path")?;
                    validate_manifest_relative_path(relative, "backup content entry")?;
                    let mut resource = format!("file:/{source_relative}");
                    let mut allowed = true;
                    for component in Path::new(relative).components() {
                        let Component::Normal(name) = component else {
                            bail!("backup content entry is not a safe relative path")
                        };
                        resource.push('/');
                        resource
                            .push_str(name.to_str().context("backup content path is not UTF-8")?);
                        if !context.can(&resource, "file.read").await? {
                            allowed = false;
                            break;
                        }
                    }
                    if allowed {
                        visible_entries.push(entry.clone());
                    }
                }
            }
            let mut filtered = result;
            filtered["entries"] = serde_json::Value::Array(visible_entries);
            return Ok(filtered);
        }
        let version = if operation == "restore" {
            input
                .get("version")
                .and_then(serde_json::Value::as_str)
                .context("backup version is required")?
                .to_owned()
        } else {
            String::new()
        };
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .context("restore destination is required")?
            .to_owned();
        let job = self.job(id)?;
        if operation == "finalize_volume_restore" {
            let target =
                parse_volume_restore_target(&destination, input.get("runtime"), Some(&job))?
                    .context("volume restore destination is required")?;
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            let restore_id = input
                .get("restore_id")
                .and_then(serde_json::Value::as_str)
                .context("volume restore id is required")?
                .to_owned();
            let resource = volume_restore_acl_resource(&target);
            let backup_resource = format!("backup:{}", job.id);
            if !context
                .revalidate(&backup_resource, "backup.restore")
                .await?
            {
                bail!("backup.restore denied while finalizing app-volume restore")
            }
            if !context.revalidate(&resource, "storage.manage").await? {
                bail!("storage.manage denied while finalizing app-volume restore")
            }
            manager.finalize(&target, &restore_id).await?;
            return Ok(serde_json::json!({"restore_id": restore_id, "finalized": true}));
        }
        let _lease = self.begin_data_operation()?;
        let source_root = self.source_root.clone();
        let files_root = self.files_root.clone();
        let backup_root = self.backup_root.clone();
        if let Some(target) =
            parse_volume_restore_target(&destination, input.get("runtime"), Some(&job))?
        {
            let manager = self
                .restore_manager
                .clone()
                .context("direct app-volume restore requires the privileged Btrfs helper")?;
            let resource = volume_restore_acl_resource(&target);
            let backup_resource = format!("backup:{}", job.id);
            if !context
                .revalidate(&backup_resource, "backup.restore")
                .await?
            {
                bail!("backup.restore denied for managed app-volume restore")
            }
            if !context.revalidate(&resource, "storage.manage").await? {
                bail!("storage.manage denied for managed app-volume restore")
            }
            let confirmation = input
                .get("confirmation")
                .and_then(serde_json::Value::as_str)
                .context("exact app-volume restore confirmation is required")?
                .to_owned();
            let destination_kind = if target.shared_scope.is_some() {
                "VOLUME-SHARED"
            } else {
                "VOLUME"
            };
            let expected_confirmation = format!(
                "RESTORE BACKUP {} VERSION {} TO {}:{}/{}/{}",
                job.id,
                version,
                destination_kind,
                target.storage_root_id,
                target.container,
                target.volume
            );
            if confirmation != expected_confirmation {
                bail!("app-volume restore confirmation does not match the target")
            }
            let verify_root = backup_root.clone();
            let verify_job = job.clone();
            let verify_version = version.clone();
            tokio::task::spawn_blocking(move || {
                let backup = backup_version_directory(&verify_root, &verify_job, &verify_version)?;
                let manifest = verify_backup(&backup)?;
                Ok::<usize, anyhow::Error>(manifest.files.len())
            })
            .await
            .map_err(|_| anyhow!("backup verification worker terminated unexpectedly"))??;

            // Authorization is checked before the privileged helper grants a writable staging
            // area. The helper returns only its own path, never a caller-supplied destination.
            let lease = manager.prepare(&target).await?;
            let stage_path = lease.staging_path.clone();
            let restore_root = backup_root.clone();
            let restore_job = job.clone();
            let restore_version = version.clone();
            let staged = tokio::task::spawn_blocking(move || -> Result<u64> {
                let backup =
                    backup_version_directory(&restore_root, &restore_job, &restore_version)?;
                let manifest =
                    verify_backup(&backup).context("verify backup before volume restore")?;
                let mut ignored_manifest = Vec::new();
                let count = copy_tree(
                    &backup,
                    &stage_path,
                    Path::new(""),
                    &mut ignored_manifest,
                    true,
                )?;
                verify_payload(&stage_path, &manifest)
                    .context("verify staged Btrfs restore before publication")?;
                sync_regular_tree_with(&stage_path, &mut |entry| {
                    fs::File::open(entry)
                        .with_context(|| format!("open staged restore entry {}", entry.display()))?
                        .sync_all()
                        .with_context(|| {
                            format!("synchronize staged restore entry {}", entry.display())
                        })
                })?;
                Ok(count)
            })
            .await;
            let staged = match staged {
                Ok(result) => result,
                Err(join_error) => {
                    let error = anyhow!(
                        "app-volume restore extraction worker terminated unexpectedly: {join_error}"
                    );
                    return match manager.abort(&target, &lease.restore_id).await {
                        Ok(()) => Err(error),
                        Err(abort_error) => Err(error).context(format!(
                            "restore staging lease {} needs helper recovery: {abort_error:#}",
                            lease.restore_id
                        )),
                    };
                }
            };
            let staged_files = match staged {
                Ok(files) => files,
                Err(error) => {
                    return match manager.abort(&target, &lease.restore_id).await {
                        Ok(()) => Err(error),
                        Err(abort_error) => Err(error).context(format!(
                            "restore staging lease {} needs helper recovery: {abort_error:#}",
                            lease.restore_id
                        )),
                    };
                }
            };
            for (permission_resource, action, denial_message) in [
                (
                    backup_resource.as_str(),
                    "backup.restore",
                    "backup.restore was revoked before app-volume restore publication",
                ),
                (
                    resource.as_str(),
                    "storage.manage",
                    "storage.manage was revoked before app-volume restore publication",
                ),
            ] {
                let revalidated = match context.revalidate(permission_resource, action).await {
                    Ok(allowed) => allowed,
                    Err(error) => {
                        return Err(abort_volume_restore_after_denial(
                            manager.as_ref(),
                            &target,
                            &lease.restore_id,
                            error,
                        )
                        .await);
                    }
                };
                if !revalidated {
                    return Err(abort_volume_restore_after_denial(
                        manager.as_ref(),
                        &target,
                        &lease.restore_id,
                        anyhow!(denial_message),
                    )
                    .await);
                }
            }
            if let Err(error) = manager
                .commit(&target, &lease.restore_id, &job.id, &version, &confirmation)
                .await
            {
                if target.shared_scope.is_some() {
                    return Err(error).context(format!(
                        "shared-volume restore {} remains recoverable; inspect and resume it with `list_volume_restore_recoveries` and `resume_volume_restore`",
                        lease.restore_id
                    ));
                }
                return match manager.abort(&target, &lease.restore_id).await {
                    Ok(()) => Err(error),
                    Err(abort_error) => Err(error).context(format!(
                        "restore publication failed and lease {} needs helper recovery: {abort_error:#}",
                        lease.restore_id
                    )),
                };
            }
            for (permission_resource, action, denial_message) in [
                (
                    backup_resource.as_str(),
                    "backup.restore",
                    "backup.restore was revoked after volume publication; the original is retained",
                ),
                (
                    resource.as_str(),
                    "storage.manage",
                    "storage.manage was revoked after volume publication; the original is retained",
                ),
            ] {
                let authorized = match context.revalidate(permission_resource, action).await {
                    Ok(authorized) => authorized,
                    Err(error) => {
                        return Err(error).context(format!(
                            "{denial_message}; restore ID {} remains recoverable",
                            lease.restore_id
                        ));
                    }
                };
                if !authorized {
                    bail!(
                        "{denial_message}; restore ID {} remains recoverable",
                        lease.restore_id
                    )
                }
            }
            manager.finalize(&target, &lease.restore_id).await.map_err(|error| {
                    error.context(format!(
                        "restore is published; original volume retained; retry finalize_volume_restore with restore_id {}",
                        lease.restore_id
                    ))
                })?;
            return Ok(serde_json::json!({
                "job_id": job.id,
                "version": version,
                "destination": destination,
                "verified": true,
                "files": staged_files,
                "restore_id": lease.restore_id,
                "published": true,
            }));
        }
        if operation == "list_restore_staging" {
            let parent_resource = restore_acl_resources(&destination, &[], &[])?;
            if !context.can(&parent_resource[0], "file.read").await? {
                bail!("restore staging inventory is not authorized for this destination")
            }
            let inventory_destination = destination.clone();
            let inventory = tokio::task::spawn_blocking(move || {
                list_restore_staging(
                    &source_root,
                    files_root.as_deref(),
                    &backup_root,
                    &job,
                    &inventory_destination,
                )
                .and_then(|staging| Ok(serde_json::to_value(staging)?))
            })
            .await
            .map_err(|_| anyhow!("restore staging inventory worker terminated unexpectedly"))??;
            if let Some(entries) = inventory.as_array() {
                for entry in entries {
                    let restore_id = entry
                        .get("restore_id")
                        .and_then(serde_json::Value::as_str)
                        .context("restore inventory entry has no id")?;
                    for resource in restore_staging_acl_resources(&destination, restore_id)?
                        .into_iter()
                        .skip(1)
                    {
                        if !context.can(&resource, "file.read").await? {
                            bail!("restore staging inventory is not authorized for this entry")
                        }
                    }
                }
            }
            return Ok(inventory);
        }
        if operation == "recover_restore_staging" {
            let restore_id = input
                .get("restore_id")
                .and_then(serde_json::Value::as_str)
                .context("restore staging id is required")?
                .to_owned();
            let confirmation = input
                .get("confirmation")
                .and_then(serde_json::Value::as_str)
                .context("restore staging confirmation is required")?
                .to_owned();
            for resource in restore_staging_acl_resources(&destination, &restore_id)? {
                if !context.can(&resource, "file.write").await? {
                    bail!("restore staging cleanup is not authorized for this destination")
                }
            }
            let recovery = RestoreStagingRecovery {
                id: id.to_owned(),
                restore_id,
                destination,
                confirmation,
            };
            return tokio::task::spawn_blocking(move || {
                recover_restore_staging(&source_root, files_root.as_deref(), &job, &recovery)
            })
            .await
            .map_err(|_| anyhow!("restore staging recovery worker terminated unexpectedly"))?;
        }
        let preflight_root = backup_root.clone();
        let preflight_source = source_root.clone();
        let preflight_files = files_root.clone();
        let preflight_job = job.clone();
        let preflight_version = version.clone();
        let preflight_destination = destination.clone();
        let resources = tokio::task::spawn_blocking(move || {
            let backup =
                backup_version_directory(&preflight_root, &preflight_job, &preflight_version)?;
            let manifest = verify_backup(&backup).context("verify backup before ACL checks")?;
            restore_target_with_files(
                &preflight_source,
                preflight_files.as_deref(),
                &preflight_destination,
            )?;
            restore_acl_resources_for_manifest(&preflight_destination, &backup, &manifest)
        })
        .await
        .map_err(|_| anyhow!("backup restore authorization worker terminated unexpectedly"))??;
        for resource in &resources {
            if !context.can(resource, "file.write").await? {
                bail!(
                    "backup restore is not authorized for its destination and every restored file"
                )
            }
        }
        let prepare_resources = resources.clone();
        let prepare_root = source_root.clone();
        let prepare_files = files_root.clone();
        let prepare_backup = backup_root.clone();
        let prepare_job = job.clone();
        let prepare_version = version.clone();
        let prepare_destination = destination.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            prepare_local_backup_restore(
                prepare_root,
                prepare_files,
                prepare_backup,
                prepare_job,
                &prepare_version,
                &prepare_destination,
                Some(&prepare_resources),
            )
        })
        .await
        .map_err(|_| anyhow!("backup restore staging worker terminated unexpectedly"))??;

        let backup_resource = format!("backup:{}", job.id);
        let mut authorization_error = match context
            .revalidate(&backup_resource, "backup.restore")
            .await
            .with_context(|| format!("revalidate backup restore permission for {backup_resource}"))
        {
            Ok(true) => None,
            Ok(false) => Some(anyhow!(
                "backup.restore permission was revoked before publication"
            )),
            Err(error) => Some(error),
        };
        for resource in &resources {
            if authorization_error.is_some() {
                break;
            }
            match context
                .revalidate(resource, "file.write")
                .await
                .with_context(|| format!("revalidate backup restore authorization for {resource}"))
            {
                Ok(true) => {}
                Ok(false) => {
                    authorization_error = Some(anyhow!(
                        "backup restore file.write permission was revoked before publication"
                    ));
                    break;
                }
                Err(error) => {
                    authorization_error = Some(error);
                    break;
                }
            }
        }
        if let Some(error) = authorization_error {
            let cleanup =
                tokio::task::spawn_blocking(move || discard_prepared_local_restore(prepared))
                    .await
                    .map_err(|_| {
                        anyhow!("backup restore cleanup worker terminated unexpectedly")
                    })?;
            return match cleanup {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(error.context(format!(
                    "backup restore authorization failed and staging cleanup also failed: {cleanup_error:#}"
                ))),
            };
        }

        tokio::task::spawn_blocking(move || publish_prepared_local_restore(prepared))
            .await
            .map_err(|_| anyhow!("backup restore publish worker terminated unexpectedly"))?
    }
}
