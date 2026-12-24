//! Plugin impl.

use super::*;

#[async_trait]
impl Plugin for AppsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "apps.core".into(),
            name: "Apps".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }
    async fn init(&self, ctx: PluginContext) -> Result<()> {
        *self.state.write().unwrap() = Some(ctx.state);
        Ok(())
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![
            UiContribution::Page {
                route: "/apps".into(),
                title: "Apps".into(),
                icon: "grid".into(),
            },
            UiContribution::Widget {
                id: "apps".into(),
                title: "Applications".into(),
                kind: "apps".into(),
            },
        ]
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","apps":self.list().map(|x|x.len()).unwrap_or(0)})
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List applications".into(),
                description: "List configured applications.".into(),
                kind: OperationKind::Query,
                // Listing enters the Apps workspace, while each result is subsequently filtered
                // against its own `app:<id> / app.view` rule in `invoke_with_context`.  Keeping
                // these two boundaries distinct lets an administrator grant access to one app
                // without accidentally exposing every configured launcher.
                capability: "plugin.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "list_managed".into(),
                title: "List manageable applications".into(),
                description: "List applications the caller may administer, including disabled launchers. The operation requires app.manage on the Apps administration resource and independently filters every result through app:<id> / app.manage.".into(),
                kind: OperationKind::Query,
                capability: "app.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "resolve_open".into(),
                title: "Resolve an application launcher".into(),
                description: "Return the configured URL for an app only after its app.open policy allows this user.".into(),
                kind: OperationKind::Query,
                capability: "app.open".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "list_catalog".into(),
                title: "List application catalog".into(),
                description:
                    "List versioned application metadata; entries are not installed workloads."
                        .into(),
                kind: OperationKind::Query,
                capability: "app.catalog.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert_catalog".into(),
                title: "Add or update catalog entry".into(),
                description:
                    "Persist a versioned application catalog record without installing it.".into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"id":"jellyfin","name":"Jellyfin","runtime":"docker","description":"Media server","package":{"format_version":1,"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}),
            },
            PluginOperation {
                id: "import_catalog".into(),
                title: "Import reviewed catalog bundle".into(),
                description: "Atomically import a bounded local catalog bundle. Existing entries are never replaced.".into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"entries":[{"manifest_version":1,"id":"jellyfin","name":"Jellyfin","runtime":"docker","description":"Media server","package":{"format_version":1,"image":"registry.example/jellyfin@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}]}),
            },
            PluginOperation {
                id: "remove_catalog".into(),
                title: "Remove application catalog entry".into(),
                description: "Remove catalog metadata without changing any installed workload."
                    .into(),
                kind: OperationKind::Command,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "list_stacks".into(),
                title: "List application stacks".into(),
                description: "List persisted Docker, Podman, or Apple Container stack metadata."
                    .into(),
                kind: OperationKind::Query,
                capability: "app.stack.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "list_compose_migrations".into(),
                title: "List interrupted Compose operations".into(),
                description: "List active Compose recovery journals and recently reviewed records for stacks the caller may manage. Applying operations with runtime replacements or proxy changes are kept for manual review instead of unsafe automatic replay.".into(),
                kind: OperationKind::Query,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "resolve_compose_migration_review".into(),
                title: "Close an unreplayable Compose review".into(),
                description: "After inspecting the live stack, record an administrator's explicit acknowledgement that an applying migration is uncertain and no rollback was performed. This does not change workloads or storage.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"00000000-0000-4000-8000-000000000000","expected_revision":7,"confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION media","note":"Reviewed live runtime, catalog, volumes, and proxy state; no rollback was performed."}),
            },
            PluginOperation {
                id: "begin_compose_migration".into(),
                title: "Begin durable Compose operation journal".into(),
                description: "Persist stack, workload, and proxy snapshots before Compose changes. Interrupted apply operations are never replayed automatically and require manual review.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"stack_id":"media","runtime":"podman","expected_stack_checked":true,"expected_stack":null,"has_runtime_mutations":true}),
            },
            PluginOperation {
                id: "checkpoint_compose_migration".into(),
                title: "Checkpoint Compose migration journal".into(),
                description: "Compare-and-swap the durable phase and compensation data before or after each external mutation.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"00000000-0000-4000-8000-000000000000","expected_revision":0,"phase":"staging","recovery":{}}),
            },
            PluginOperation {
                id: "preflight_stack".into(),
                title: "Check stack reconciliation access".into(),
                description: "Authorize a stack metadata update without changing its memberships.".into(),
                kind: OperationKind::Query,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"media"}),
            },
            PluginOperation {
                id: "upsert_stack".into(),
                title: "Add or update application stack".into(),
                description: "Persist a runtime-neutral application stack definition.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"manifest_version":1,"id":"media","name":"Media","runtime":"docker","app_ids":["jellyfin"],"networks":["media-private"],"enabled":true}),
            },
            PluginOperation {
                id: "remove_stack".into(),
                title: "Remove application stack metadata".into(),
                description: "Remove a stack definition without changing its workloads.".into(),
                kind: OperationKind::Command,
                capability: "app.stack.manage".into(),
                input_example: serde_json::json!({"id":"media"}),
            },
            PluginOperation {
                id: "plan_compose".into(),
                title: "Plan Compose workload reconciliation".into(),
                description: "Parse a bounded Compose document into typed workload definitions without changing the catalog or runtime.".into(),
                kind: OperationKind::Query,
                capability: "app.compose.import".into(),
                input_example: serde_json::json!({"runtime":"docker","prefix":"media","document":"services:\n  web:\n    image: registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "validate_compose".into(),
                title: "Validate Compose import".into(),
                description: "Validate a restricted Compose YAML document without invoking a container runtime.".into(),
                kind: OperationKind::Command,
                capability: "app.compose.import".into(),
                input_example: serde_json::json!({"document":"services:\n  web:\n    image: registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "import_compose".into(),
                title: "Import Compose catalog entries".into(),
                description: "Convert a restricted Compose document into versioned Docker, Podman, or Apple Container catalog entries without deploying workloads.".into(),
                kind: OperationKind::Command,
                capability: "app.compose.import".into(),
                input_example: serde_json::json!({"runtime":"docker","prefix":"media","document":"services:\n  web:\n    image: registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}),
            },
            PluginOperation {
                id: "preflight_workload".into(),
                title: "Check workload management access".into(),
                description: "Authorize a workload lifecycle plan without changing runtime or app state.".into(),
                kind: OperationKind::Query,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"media-web"}),
            },
            PluginOperation {
                id: "preflight_catalog".into(),
                title: "Check catalog management access".into(),
                description: "Authorize a workload catalog update without changing catalog state.".into(),
                kind: OperationKind::Query,
                capability: "app.catalog.manage".into(),
                input_example: serde_json::json!({"id":"media-web"}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Add or update application".into(),
                description: "Persist an application launcher entry.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin","name":"Jellyfin","url":"https://media.example","embed_url":null,"icon":null,"enabled":true}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove application".into(),
                description: "Remove an application entry.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
            PluginOperation {
                id: "retire_workload".into(),
                title: "Remove workload from its stack".into(),
                description: "After the runtime workload is removed and any optional managed-data purge completes, atomically remove its launcher and update every stack that references it. The operation is safe to retry after a lost response.".into(),
                kind: OperationKind::Command,
                capability: "app.manage".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "list_catalog" | "list_stacks" | "list_compose_migrations" => {
                Ok("plugin:apps.core".into())
            }
            "list_managed" => Ok("plugin:apps.core".into()),
            "resolve_open" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                Ok(format!("app:{id}"))
            }
            "validate_compose" | "plan_compose" | "import_compose" => Ok("plugin:apps.core".into()),
            "preflight_workload" | "preflight_catalog" | "preflight_stack" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                Ok(format!("app:{id}"))
            }
            "import_catalog" => Ok("plugin:apps.core".into()),
            "begin_compose_migration" => {
                let id = input
                    .get("stack_id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("stack id is required"))?;
                Ok(format!("app:{id}"))
            }
            "checkpoint_compose_migration" => {
                let id: uuid::Uuid = serde_json::from_value(
                    input
                        .get("id")
                        .cloned()
                        .ok_or_else(|| anyhow!("migration id is required"))?,
                )?;
                let journal = self
                    .store()?
                    .get(COMPOSE_MIGRATIONS_NAMESPACE, &id.to_string())?
                    .ok_or_else(|| anyhow!("Compose migration journal is unavailable"))?;
                let journal: ComposeMigrationJournal = serde_json::from_str(&journal)?;
                Ok(format!("app:{}", journal.stack_id))
            }
            "resolve_compose_migration_review" => {
                let id: uuid::Uuid = serde_json::from_value(
                    input
                        .get("id")
                        .cloned()
                        .ok_or_else(|| anyhow!("migration id is required"))?,
                )?;
                let journal = self
                    .store()?
                    .get(COMPOSE_MIGRATIONS_NAMESPACE, &id.to_string())?
                    .ok_or_else(|| anyhow!("Compose migration journal is unavailable"))?;
                let journal: ComposeMigrationJournal = serde_json::from_str(&journal)?;
                Ok(format!("app:{}", journal.stack_id))
            }
            "upsert" | "remove" | "retire_workload" | "upsert_catalog" | "remove_catalog"
            | "upsert_stack" | "remove_stack" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                Ok(format!("app:{id}"))
            }
            _ => Err(anyhow!("unknown operation {operation}")),
        }
    }
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation == "commit_catalog_volume_retirement" {
            bail!("catalog-volume retirement commit is an internal API operation")
        }
        if operation == "begin_compose_migration" {
            return self.begin_compose_migration_for(input, Some(context.subject.id));
        }
        if operation == "resolve_compose_migration_review" {
            return self.resolve_compose_migration_review(input, context.subject.id);
        }
        if operation == "list_stacks" {
            if input != serde_json::json!({}) {
                bail!("list_stacks does not accept input")
            }
            let mut visible = Vec::new();
            for stack in self.stacks()? {
                if context
                    .can(&format!("app:{}", stack.id), "app.stack.view")
                    .await?
                {
                    visible.push(stack);
                }
            }
            return Ok(serde_json::to_value(visible)?);
        }
        if operation == "list_compose_migrations" {
            if input != serde_json::json!({}) {
                bail!("list_compose_migrations does not accept input")
            }
            let mut visible = Vec::new();
            for journal in self.list_compose_migrations()? {
                if context
                    .can(&format!("app:{}", journal.stack_id), "app.stack.manage")
                    .await?
                {
                    visible.push(journal);
                }
            }
            return Ok(serde_json::to_value(visible)?);
        }
        if operation == "list_managed" {
            if input != serde_json::json!({}) {
                bail!("list_managed does not accept input")
            }
            let mut manageable = Vec::new();
            for app in self.list()? {
                if context
                    .can(&format!("app:{}", app.id), "app.manage")
                    .await?
                {
                    manageable.push(app);
                }
            }
            return Ok(serde_json::to_value(manageable)?);
        }
        if operation == "upsert_catalog" {
            let entry: AppCatalogEntry = serde_json::from_value(input)?;
            self.authorize_managed_volume_storage_changes(&entry, &context)
                .await?;
            return self.upsert_catalog_entry(entry);
        } else if operation == "import_catalog" {
            let bundle: CatalogImport = serde_json::from_value(input)?;
            for entry in &bundle.entries {
                self.authorize_managed_volume_storage_changes(entry, &context)
                    .await?;
            }
            return Ok(serde_json::to_value(self.import_catalog(bundle)?)?);
        }
        if operation == "resolve_open" {
            let id = input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .ok_or_else(|| anyhow!("app id is required"))?;
            let app = self
                .list()?
                .into_iter()
                .find(|app| app.id == id && app.enabled)
                .ok_or_else(|| anyhow!("application is unavailable"))?;
            if !context.can(&format!("app:{}", app.id), "app.open").await? {
                bail!("app.open denied for this application")
            }
            return Ok(serde_json::to_value(app)?);
        }
        if operation != "list" {
            return self.invoke(operation, input).await;
        }
        let mut visible = Vec::new();
        for app in self.list()? {
            if !app.enabled {
                continue;
            }
            if context.can(&format!("app:{}", app.id), "app.view").await? {
                visible.push(app);
            }
        }
        Ok(serde_json::to_value(visible)?)
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list_managed" => {
                bail!("list_managed requires an authorized invocation context")
            }
            "list_compose_migrations" => {
                bail!("list_compose_migrations requires an authorized invocation context")
            }
            "resolve_compose_migration_review" => {
                bail!("resolve_compose_migration_review requires an authorized invocation context")
            }
            "begin_compose_migration" => self.begin_compose_migration(input),
            "checkpoint_compose_migration" => self.checkpoint_compose_migration(input),
            "preflight_workload" | "preflight_catalog" | "preflight_stack" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                if input.as_object().is_some_and(|object| object.len() != 1) {
                    bail!("app preflight accepts only an id")
                }
                Ok(serde_json::json!({"authorized":true,"id":id}))
            }
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let app: App = serde_json::from_value(input)?;
                Self::validate(&app)?;
                self.store()?
                    .put(APPS_NAMESPACE, &app.id, &serde_json::to_string(&app)?)?;
                Ok(serde_json::to_value(app)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("id is required"))?;
                self.remove_unstacked_launcher(id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "retire_workload" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("app id is required"))?;
                self.retire_workload_metadata(id)
            }
            "list_catalog" => Ok(serde_json::to_value(self.catalog()?)?),
            "upsert_catalog" => {
                let entry: AppCatalogEntry = serde_json::from_value(input)?;
                if !self
                    .changed_managed_volume_storage_policies(&entry)?
                    .is_empty()
                {
                    bail!(
                        "managed volume storage policy changes require an authorized invocation context"
                    )
                }
                self.upsert_catalog_entry(entry)
            }
            "commit_catalog_volume_retirement" => self.commit_catalog_volume_retirement(input),
            "import_catalog" => {
                let bundle: CatalogImport = serde_json::from_value(input)?;
                for entry in &bundle.entries {
                    if !self
                        .changed_managed_volume_storage_policies(entry)?
                        .is_empty()
                    {
                        bail!(
                            "managed volume storage policy changes require an authorized invocation context"
                        )
                    }
                }
                Ok(serde_json::to_value(self.import_catalog(bundle)?)?)
            }
            "remove_catalog" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("catalog id is required"))?;
                self.remove_uninstalled_catalog_entry(id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            // Trusted in-process callers use this raw view for safety validation. HTTP and
            // plugin requests go through `invoke_with_context`, which filters per stack.
            "list_stacks" => Ok(serde_json::to_value(self.stacks()?)?),
            "upsert_stack" => {
                let stack: AppStack = serde_json::from_value(input)?;
                self.upsert_stack(&stack)?;
                Ok(serde_json::to_value(stack)?)
            }
            "remove_stack" => {
                let id = input
                    .get("id")
                    .and_then(|value| value.as_str())
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("stack id is required"))?;
                self.store()?.delete(STACKS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "validate_compose" | "plan_compose" => {
                let document = input
                    .get("document")
                    .and_then(serde_json::Value::as_str)
                    .filter(|document| !document.is_empty() && document.len() <= 256 * 1024)
                    .ok_or_else(|| anyhow!("Compose document must contain at most 256 KiB"))?;
                if operation == "validate_compose" {
                    Ok(serde_json::to_value(parse_compose_subset(document)?)?)
                } else {
                    let runtime = input
                        .get("runtime")
                        .and_then(serde_json::Value::as_str)
                        .filter(|runtime| matches!(*runtime, "docker" | "podman"))
                        .ok_or_else(|| {
                            anyhow!("Compose reconciliation requires docker or podman")
                        })?;
                    let prefix = input
                        .get("prefix")
                        .and_then(serde_json::Value::as_str)
                        .filter(|prefix| portable_identifier(prefix))
                        .ok_or_else(|| anyhow!("Compose import prefix is required"))?;
                    let entries = compose_catalog_entries(runtime, prefix, document)?;
                    Ok(serde_json::to_value(entries)?)
                }
            }
            "import_compose" => {
                let document = input
                    .get("document")
                    .and_then(serde_json::Value::as_str)
                    .filter(|document| !document.is_empty() && document.len() <= 256 * 1024)
                    .ok_or_else(|| anyhow!("Compose document must contain at most 256 KiB"))?;
                let runtime = input
                    .get("runtime")
                    .and_then(serde_json::Value::as_str)
                    .filter(|runtime| supported_compose_runtime(runtime))
                    .ok_or_else(|| {
                        anyhow!(
                            "Compose imports require docker, podman, or apple_container runtime"
                        )
                    })?;
                let prefix = input
                    .get("prefix")
                    .and_then(serde_json::Value::as_str)
                    .filter(|prefix| portable_identifier(prefix))
                    .ok_or_else(|| anyhow!("Compose import prefix is required"))?;
                let entries = compose_catalog_entries(runtime, prefix, document)?;
                self.insert_compose_catalog_entries(&entries)?;
                Ok(serde_json::to_value(entries)?)
            }
            _ => Err(anyhow!("unknown operation {operation}")),
        }
    }
}
