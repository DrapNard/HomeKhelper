use super::*;

#[test]
fn compose_migration_runtime_names_round_trip_and_legacy_checkpoints_default() {
    let legacy: ComposeMigrationRecovery = serde_json::from_value(serde_json::json!({
        "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","was_running":true}],
        "stopped_consumers":[{"id":"media-db","runtime_id":"runtime-db"}]
    }))
    .unwrap();
    assert_eq!(legacy.private_backups[0].runtime_name, None);
    assert_eq!(legacy.stopped_consumers[0].runtime_name, None);
    validate_compose_migration_recovery(&legacy).unwrap();

    let recovery: ComposeMigrationRecovery = serde_json::from_value(serde_json::json!({
        "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","runtime_name":"public-web","was_running":true}],
        "stopped_consumers":[{"id":"media-db","runtime_id":"runtime-db","runtime_name":"database"}]
    }))
    .unwrap();
    validate_compose_migration_recovery(&recovery).unwrap();
    let encoded = serde_json::to_value(&recovery).unwrap();
    let decoded: ComposeMigrationRecovery = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, recovery);

    let invalid: ComposeMigrationRecovery = serde_json::from_value(serde_json::json!({
        "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","runtime_name":"../public-web","was_running":true}]
    }))
    .unwrap();
    assert!(validate_compose_migration_recovery(&invalid).is_err());
}

#[test]
fn compose_migration_journal_rejects_stale_and_non_monotone_checkpoints() {
    let plugin = AppsPlugin {
        state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
    };
    let begun = plugin
        .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"podman"}))
        .unwrap();
    let id = begun["id"].as_str().unwrap();
    let recovery = serde_json::json!({
        "private_backups":[{"id":"media-web","backup_id":"hk-rb-123456789012345678901234","runtime_id":"runtime-123","runtime_name":"public-web","was_running":true,"stopped":true,"renamed":true}],
        "private_copy_attempts":[{"runtime":"podman","container":"media-web","volume":"config","source_root":"default","target_root":"fast","confirmation":"COPY MANAGED VOLUME media-web/config FROM default TO fast"}],
        "private_copy_receipts":[],
        "shared_copy_attempts":[],
        "shared_copy_receipts":[],
        "stopped_consumers":[{"id":"media-db","runtime_id":"runtime-db","runtime_name":"db-service"}]
    });
    let updated = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":0,"phase":"staging","recovery":recovery
        }))
        .unwrap();
    assert_eq!(updated["revision"], 1);
    assert!(
        plugin
            .store()
            .unwrap()
            .get(COMPOSE_MIGRATIONS_NAMESPACE, id)
            .unwrap()
            .is_some()
    );

    let stale = plugin.checkpoint_compose_migration(serde_json::json!({
        "id":id,"expected_revision":0,"phase":"staging","recovery":recovery
    }));
    assert!(
        stale
            .unwrap_err()
            .to_string()
            .contains("changed concurrently")
    );

    let mut dropped = recovery.clone();
    dropped["private_backups"] = serde_json::json!([]);
    let dropped = plugin.checkpoint_compose_migration(serde_json::json!({
        "id":id,"expected_revision":1,"phase":"staging","recovery":dropped
    }));
    assert!(dropped.unwrap_err().to_string().contains("cannot remove"));

    let mut changed_identity = recovery.clone();
    changed_identity["private_backups"][0]["runtime_id"] = serde_json::json!("other-runtime");
    let changed_identity = plugin.checkpoint_compose_migration(serde_json::json!({
        "id":id,"expected_revision":1,"phase":"staging","recovery":changed_identity
    }));
    assert!(
        changed_identity
            .unwrap_err()
            .to_string()
            .contains("identity")
    );

    let mut changed_runtime_name = recovery.clone();
    changed_runtime_name["private_backups"][0]["runtime_name"] = serde_json::json!("other-web");
    let changed_runtime_name = plugin.checkpoint_compose_migration(serde_json::json!({
        "id":id,"expected_revision":1,"phase":"staging","recovery":changed_runtime_name
    }));
    assert!(
        changed_runtime_name
            .unwrap_err()
            .to_string()
            .contains("identity")
    );

    let applying = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":1,"phase":"applying","recovery":recovery
        }))
        .unwrap();
    assert_eq!(applying["phase"], "applying");

    let mut cleanup_recovery = recovery.clone();
    cleanup_recovery["private_backups"][0]["renamed"] = serde_json::json!(false);
    let cleanup_pending = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":2,"phase":"applying","cleanup_pending":true,"recovery":cleanup_recovery
        }))
        .unwrap();
    assert_eq!(cleanup_pending["phase"], "applying");
    assert_eq!(
        cleanup_pending["version"],
        COMPOSE_MIGRATION_CLEANUP_VERSION
    );
    assert_eq!(
        cleanup_pending["recovery"]["private_backups"][0]["renamed"],
        false
    );

    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    #[allow(dead_code)]
    enum PreviousPhase {
        Preparing,
        Staging,
        Applying,
        Recovering,
        Committed,
        RolledBack,
        NeedsAttention,
        Superseded,
        Reviewed,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousBackup {
        id: String,
        backup_id: String,
        runtime_id: String,
        was_running: bool,
        #[serde(default)]
        stopped: bool,
        #[serde(default)]
        renamed: bool,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousRecovery {
        #[serde(default)]
        private_backups: Vec<PreviousBackup>,
        #[serde(default)]
        private_copy_attempts: Vec<serde_json::Value>,
        #[serde(default)]
        private_copy_receipts: Vec<serde_json::Value>,
        #[serde(default)]
        shared_copy_attempts: Vec<serde_json::Value>,
        #[serde(default)]
        shared_copy_receipts: Vec<serde_json::Value>,
        #[serde(default)]
        stopped_consumers: Vec<serde_json::Value>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousJournalSchema {
        version: u32,
        id: uuid::Uuid,
        stack_id: String,
        runtime: String,
        phase: PreviousPhase,
        revision: u64,
        created_at: u64,
        updated_at: u64,
        #[serde(default)]
        initiated_by: Option<uuid::Uuid>,
        recovery: PreviousRecovery,
        #[serde(default)]
        parent_id: Option<uuid::Uuid>,
        #[serde(default)]
        resume: Option<serde_json::Value>,
        #[serde(default)]
        review_state: Option<serde_json::Value>,
        #[serde(default)]
        resolution: Option<serde_json::Value>,
    }
    let mut previous_schema_fixture = cleanup_pending.clone();
    previous_schema_fixture["recovery"]["private_backups"][0]
        .as_object_mut()
        .unwrap()
        .remove("runtime_name");
    previous_schema_fixture["recovery"]["stopped_consumers"][0]
        .as_object_mut()
        .unwrap()
        .remove("runtime_name");
    let previous_reader: PreviousJournalSchema =
        serde_json::from_value(previous_schema_fixture).unwrap();
    assert_eq!(previous_reader.version, COMPOSE_MIGRATION_CLEANUP_VERSION);
    assert!(matches!(previous_reader.phase, PreviousPhase::Applying));
    assert!(!previous_reader.recovery.private_backups[0].renamed);
    let _known_old_fields = (
        previous_reader.id,
        previous_reader.stack_id,
        previous_reader.runtime,
        previous_reader.revision,
        previous_reader.created_at,
        previous_reader.updated_at,
        previous_reader.initiated_by,
        previous_reader.parent_id,
        previous_reader.resume,
        previous_reader.review_state,
        previous_reader.resolution,
        previous_reader.recovery.private_backups[0].id.clone(),
        previous_reader.recovery.private_backups[0]
            .backup_id
            .clone(),
        previous_reader.recovery.private_backups[0]
            .runtime_id
            .clone(),
        previous_reader.recovery.private_backups[0].was_running,
        previous_reader.recovery.private_backups[0].stopped,
        previous_reader.recovery.private_copy_attempts.len(),
        previous_reader.recovery.private_copy_receipts.len(),
        previous_reader.recovery.shared_copy_attempts.len(),
        previous_reader.recovery.shared_copy_receipts.len(),
        previous_reader.recovery.stopped_consumers.len(),
    );

    let reintroduced_backup = plugin.checkpoint_compose_migration(serde_json::json!({
        "id":id,"expected_revision":3,"phase":"applying","cleanup_pending":true,"recovery":recovery
    }));
    assert!(
        reintroduced_backup
            .unwrap_err()
            .to_string()
            .contains("identity")
    );

    let committed = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":3,"phase":"committed","recovery":cleanup_pending["recovery"]
        }))
        .unwrap();
    assert_eq!(committed["phase"], "committed");

    let regression = plugin.checkpoint_compose_migration(serde_json::json!({
        "id":id,"expected_revision":4,"phase":"staging","recovery":recovery
    }));
    assert!(
        regression
            .unwrap_err()
            .to_string()
            .contains("phase transition")
    );
}

#[test]
fn compose_migration_journal_never_replays_client_supplied_compose_targets() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let document = format!(
        "# COMMENT_SECRET_DO_NOT_PERSIST\nservices:\n  web:\n    image: example.invalid/web@sha256:{}\n",
        "a".repeat(64)
    );
    let safe_stack = AppStack {
        manifest_version: 1,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["media-web".into()],
        networks: vec!["media-default".into()],
        enabled: true,
    };
    let safe_entries = compose_catalog_entries("docker", "media", &document).unwrap();
    store
        .put(
            STACKS_NAMESPACE,
            &safe_stack.id,
            &serde_json::to_string(&safe_stack).unwrap(),
        )
        .unwrap();
    let begun = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"media",
            "runtime":"docker",
            "document":document,
            "has_proxy_configurations":false,
            "has_runtime_mutations":false,
            "expected_stack_checked":true,
            "expected_stack":safe_stack.clone(),
            "review_state":{
                "base_stack":safe_stack.clone(),
                "target_stack":safe_stack,
                "catalog_entries_before":safe_entries.clone(),
                "catalog_entries_after":safe_entries,
                "proxy_routes_before":[],
                "proxy_routes_after":[],
                "proxy_exposures_before":[],
                "proxy_exposures_after":[]
            }
        }))
        .unwrap();
    let id = begun["id"].as_str().unwrap();
    let stored = plugin
        .store()
        .unwrap()
        .get(COMPOSE_MIGRATIONS_NAMESPACE, id)
        .unwrap()
        .unwrap();
    assert!(!stored.contains("COMMENT_SECRET_DO_NOT_PERSIST"));
    assert!(!stored.contains("\"document\""));
    assert!(begun["resume"].is_null());

    let replacement = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"media-update",
            "runtime":"docker",
            "document":format!(
                "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                "c".repeat(64)
            ),
            "has_proxy_configurations":false,
            "has_runtime_mutations":true
        }))
        .unwrap();
    assert!(replacement["resume"].is_null());

    let falsified_document = format!(
        "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
        "d".repeat(64)
    );
    let falsified_entries =
        compose_catalog_entries("docker", "media-falsified", &falsified_document).unwrap();
    let falsified_target_stack = AppStack {
        manifest_version: 1,
        id: "media-falsified".into(),
        name: "Media falsified".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["media-falsified-web".into()],
        networks: vec!["media-falsified-default".into()],
        enabled: true,
    };
    let falsified = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"media-falsified",
            "runtime":"docker",
            "document":falsified_document,
            "has_proxy_configurations":false,
            "has_runtime_mutations":false,
            "expected_stack_checked":true,
            "expected_stack":null,
            "review_state":{
                "base_stack":null,
                "target_stack":falsified_target_stack,
                "catalog_entries_before":[],
                "catalog_entries_after":falsified_entries,
                "proxy_routes_before":[],
                "proxy_routes_after":[],
                "proxy_exposures_before":[],
                "proxy_exposures_after":[]
            }
        }))
        .unwrap();
    assert!(
        falsified["resume"].is_null(),
        "client-supplied snapshots cannot authorize automatic runtime replay"
    );

    let stack_change_id = "media-stack-change";
    let stack_change_entries =
        compose_catalog_entries("docker", stack_change_id, &falsified_document).unwrap();
    let base_stack = AppStack {
        manifest_version: 1,
        id: stack_change_id.into(),
        name: "Media stack".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec![format!("{stack_change_id}-web")],
        networks: vec![format!("{stack_change_id}-default")],
        enabled: true,
    };
    let target_stack = AppStack {
        name: "Disabled media stack".into(),
        enabled: false,
        ..base_stack.clone()
    };
    store
        .put(
            STACKS_NAMESPACE,
            &base_stack.id,
            &serde_json::to_string(&base_stack).unwrap(),
        )
        .unwrap();
    let stack_changed = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":stack_change_id,
            "runtime":"docker",
            "document":falsified_document,
            "has_proxy_configurations":false,
            "has_runtime_mutations":false,
            "expected_stack_checked":true,
            "expected_stack":base_stack.clone(),
            "review_state":{
                "base_stack":base_stack,
                "target_stack":target_stack,
                "catalog_entries_before":stack_change_entries.clone(),
                "catalog_entries_after":stack_change_entries,
                "proxy_routes_before":[],
                "proxy_routes_after":[],
                "proxy_exposures_before":[],
                "proxy_exposures_after":[]
            }
        }))
        .unwrap();
    assert!(
        stack_changed["resume"].is_null(),
        "a client-provided stack snapshot cannot authorize automatic replay"
    );

    let proxy_parent = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"media-proxy",
            "runtime":"docker",
            "document":format!(
                "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                "b".repeat(64)
            ),
            "has_proxy_configurations":true,
            "has_runtime_mutations":false
        }))
        .unwrap();
    let proxy_id = proxy_parent["id"].as_str().unwrap();
    plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":proxy_id,
            "expected_revision":0,
            "phase":"applying",
            "recovery":{}
        }))
        .unwrap();
    let retry = plugin.begin_compose_migration(serde_json::json!({
        "stack_id":"media-proxy",
        "runtime":"docker",
        "resume_of":proxy_id
    }));
    assert!(
        retry
            .unwrap_err()
            .to_string()
            .contains("automatic Compose replay is disabled")
    );

    let entries = compose_catalog_entries(
        "docker",
        "media",
        &format!(
            "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
            "c".repeat(64)
        ),
    )
    .unwrap();
    let invalid_removal = ComposeMigrationResume {
        entries,
        launcher_urls: BTreeMap::new(),
        display_names: BTreeMap::new(),
        selected_removals: vec!["unrelated-app".into()],
        removal_confirmation: "".into(),
    };
    assert!(validate_compose_migration_resume(&invalid_removal, "media", "docker").is_err());

    let fabricated = plugin.begin_compose_migration(serde_json::json!({
        "stack_id":"media-other",
        "runtime":"docker",
        "plan":{"actions":[]}
    }));
    assert!(
        fabricated.is_err(),
        "client-supplied plans must be rejected"
    );
}

#[test]
fn compose_write_ahead_journal_binds_stack_snapshot_and_proxy_recovery_state() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let base_stack = AppStack {
        manifest_version: 1,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Podman,
        app_ids: vec!["media-web".into()],
        networks: vec!["media-default".into()],
        enabled: true,
    };
    let target_stack = AppStack {
        name: "Updated media".into(),
        ..base_stack.clone()
    };
    store
        .put(
            STACKS_NAMESPACE,
            &base_stack.id,
            &serde_json::to_string(&base_stack).unwrap(),
        )
        .unwrap();
    let before = serde_json::json!({
        "id":"media-web-vpn",
        "app_id":"media-web",
        "provider_id":"vpn.reverse-proxy.caddy",
        "hostname":"media.home.test",
        "bind_address":"100.64.0.2",
        "upstream_port":8080,
        "mode":"vpn_only"
    });
    let after = serde_json::json!({
        "id":"media-web-vpn",
        "app_id":"media-web",
        "provider_id":"vpn.reverse-proxy.caddy",
        "hostname":"media.home.test",
        "bind_address":"100.64.0.2",
        "upstream_port":8181,
        "mode":"vpn_only"
    });
    let begun = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"media",
            "runtime":"podman",
            "expected_stack_checked":true,
            "expected_stack":base_stack,
            "review_state":{
                "base_stack":base_stack,
                "target_stack":target_stack,
                "proxy_routes_before":[before],
                "proxy_routes_after":[after],
                "proxy_exposures_before":[],
                "proxy_exposures_after":[]
            },
            "has_proxy_configurations":true
        }))
        .unwrap();
    assert_eq!(begun["revision"], 0);
    assert_eq!(begun["stack_id"], "media");
    assert_eq!(
        begun["review_state"]["proxy_routes_before"][0]["upstream_port"],
        8080
    );
    assert_eq!(
        begun["review_state"]["proxy_routes_after"][0]["upstream_port"],
        8181
    );

    let restarted_plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let journals = restarted_plugin.list_compose_migrations().unwrap();
    assert_eq!(journals[0].id.to_string(), begun["id"].as_str().unwrap());
    assert_eq!(
        journals[0].review_state.as_ref().unwrap().target_stack,
        Some(target_stack)
    );

    let changed_stack = AppStack {
        name: "Changed by another writer".into(),
        ..base_stack.clone()
    };
    store
        .put(
            STACKS_NAMESPACE,
            &changed_stack.id,
            &serde_json::to_string(&changed_stack).unwrap(),
        )
        .unwrap();
    let stale = restarted_plugin.begin_compose_migration(serde_json::json!({
        "stack_id":"media",
        "runtime":"podman",
        "expected_stack_checked":true,
        "expected_stack":base_stack,
        "has_proxy_configurations":true
    }));
    assert!(
        stale
            .unwrap_err()
            .to_string()
            .contains("changed since preflight")
    );
    assert_eq!(restarted_plugin.list_compose_migrations().unwrap().len(), 1);
}

#[test]
fn compose_volume_migration_journal_survives_database_reopen() {
    let database = std::env::temp_dir().join(format!(
        "homekhelper-compose-recovery-{}.sqlite",
        uuid::Uuid::new_v4()
    ));
    let migration_id;
    {
        let store = StateStore::open(&database).unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store)),
        };
        let begun = plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"media",
                "runtime":"podman"
            }))
            .unwrap();
        migration_id = begun["id"].as_str().unwrap().to_owned();
        let recovery = serde_json::json!({
            "private_backups":[{
                "id":"media-web",
                "backup_id":"hk-rb-123456789012345678901234",
                "runtime_id":"runtime-123",
                "was_running":true,
                "stopped":true,
                "renamed":true
            }],
            "private_copy_attempts":[{
                "runtime":"podman",
                "container":"media-web",
                "volume":"config",
                "source_root":"default",
                "target_root":"fast",
                "confirmation":"COPY MANAGED VOLUME media-web/config FROM default TO fast"
            }],
            "private_copy_receipts":[],
            "shared_copy_attempts":[],
            "shared_copy_receipts":[],
            "stopped_consumers":[{
                "id":"media-db",
                "runtime_id":"runtime-db"
            }]
        });
        plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":migration_id,
                "expected_revision":0,
                "phase":"staging",
                "recovery":recovery
            }))
            .unwrap();
    }

    {
        let store = StateStore::open(&database).unwrap();
        let plugin = AppsPlugin {
            state: RwLock::new(Some(store)),
        };
        let journals = plugin.list_compose_migrations().unwrap();
        assert_eq!(journals.len(), 1);
        assert_eq!(journals[0].id.to_string(), migration_id);
        assert_eq!(journals[0].phase, ComposeMigrationPhase::Staging);
        assert_eq!(journals[0].revision, 1);
        assert_eq!(journals[0].recovery.private_backups.len(), 1);
        assert_eq!(
            journals[0].recovery.private_backups[0].runtime_id,
            "runtime-123"
        );
        assert_eq!(journals[0].recovery.private_copy_attempts.len(), 1);
        assert_eq!(
            journals[0].recovery.private_copy_attempts[0].target_root,
            "fast"
        );
        assert_eq!(
            journals[0].recovery.stopped_consumers[0].runtime_id,
            "runtime-db"
        );

        let duplicate = plugin.begin_compose_migration(serde_json::json!({
            "stack_id":"media",
            "runtime":"podman"
        }));
        assert!(duplicate.unwrap_err().to_string().contains("unfinished"));
    }

    for suffix in ["", "-wal", "-shm"] {
        let mut path = database.as_os_str().to_owned();
        path.push(suffix);
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn compose_migration_attention_is_retained_until_rollback_is_confirmed() {
    let plugin = AppsPlugin {
        state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
    };
    let begun = plugin
        .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"docker"}))
        .unwrap();
    let id = begun["id"].as_str().unwrap();
    let attention = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":0,"phase":"needs_attention","recovery":{}
        }))
        .unwrap();
    assert_eq!(attention["phase"], "needs_attention");
    assert_eq!(plugin.list_compose_migrations().unwrap().len(), 1);
    plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":1,"phase":"rolled_back","recovery":{}
        }))
        .unwrap();
    assert!(plugin.list_compose_migrations().unwrap().is_empty());
}

#[test]
fn rollback_checkpoint_can_restore_original_workload_names() {
    let plugin = AppsPlugin {
        state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
    };
    let begun = plugin
        .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"podman"}))
        .unwrap();
    let id = begun["id"].as_str().unwrap();
    let recovery = serde_json::json!({
        "private_backups":[{
            "id":"media-web",
            "backup_id":"hk-rb-123456789012345678901234",
            "runtime_id":"original-runtime-id",
            "was_running":true,
            "stopped":true,
            "renamed":true
        }]
    });
    let staged = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,
            "expected_revision":0,
            "phase":"staging",
            "recovery":recovery.clone()
        }))
        .unwrap();

    let mut restored = recovery.clone();
    restored["private_backups"][0]["renamed"] = serde_json::json!(false);
    let rolled_back = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,
            "expected_revision":staged["revision"],
            "phase":"rolled_back",
            "recovery":restored
        }))
        .unwrap();

    assert_eq!(rolled_back["phase"], "rolled_back");
    assert_eq!(
        rolled_back["recovery"]["private_backups"][0]["renamed"],
        false
    );
    assert!(plugin.list_compose_migrations().unwrap().is_empty());

    let unfinished = AppsPlugin {
        state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
    };
    let begun = unfinished
        .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"podman"}))
        .unwrap();
    let rejected = unfinished.checkpoint_compose_migration(serde_json::json!({
        "id":begun["id"],
        "expected_revision":0,
        "phase":"rolled_back",
        "recovery":recovery
    }));
    assert!(
        rejected
            .unwrap_err()
            .to_string()
            .contains("cannot retain renamed workload backups")
    );
}

#[test]
fn applying_compose_migrations_can_be_closed_only_after_manual_review() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let uncertain = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"proxy-stack",
            "runtime":"podman",
            "has_proxy_configurations":true,
            "document":format!(
                "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                "a".repeat(64)
            )
        }))
        .unwrap();
    let uncertain_id = uncertain["id"].as_str().unwrap();
    plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":uncertain_id,"expected_revision":0,"phase":"applying","recovery":{}
        }))
        .unwrap();
    let reviewed_by = uuid::Uuid::new_v4();
    let confirmation = "ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION proxy-stack";
    let short_note = plugin.resolve_compose_migration_review(
        serde_json::json!({
            "id":uncertain_id,
            "expected_revision":1,
            "confirmation":confirmation,
            "note":"Checked"
        }),
        reviewed_by,
    );
    assert!(short_note.is_err());
    let missing_note = plugin.resolve_compose_migration_review(
        serde_json::json!({
            "id":uncertain_id,
            "expected_revision":1,
            "confirmation":confirmation
        }),
        reviewed_by,
    );
    assert!(missing_note.is_err());
    let wrong_confirmation = plugin.resolve_compose_migration_review(
        serde_json::json!({
            "id":uncertain_id,
            "expected_revision":1,
            "confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION other-stack",
            "note":"Inspected the workloads, volumes, and proxy state manually."
        }),
        reviewed_by,
    );
    assert!(wrong_confirmation.is_err());
    let stale = plugin.resolve_compose_migration_review(
        serde_json::json!({
            "id":uncertain_id,
            "expected_revision":0,
            "confirmation":confirmation,
            "note":"Inspected the workloads, volumes, and proxy state manually."
        }),
        reviewed_by,
    );
    assert!(
        stale
            .unwrap_err()
            .to_string()
            .contains("changed concurrently")
    );

    let reviewed = plugin
        .resolve_compose_migration_review(
            serde_json::json!({
                "id":uncertain_id,
                "expected_revision":1,
                "confirmation":confirmation,
                "note":"Inspected the workloads, volumes, and proxy state manually."
            }),
            reviewed_by,
        )
        .unwrap();
    assert_eq!(reviewed["phase"], "reviewed");
    assert_eq!(
        reviewed["resolution"]["reviewed_by"],
        reviewed_by.to_string()
    );
    assert_eq!(
        reviewed["resolution"]["note"],
        "Inspected the workloads, volumes, and proxy state manually."
    );
    assert!(reviewed["resolution"]["reviewed_at"].as_u64().is_some());
    assert_eq!(
        reviewed["resolution"]["operator_acknowledged_uncertainty"],
        true
    );
    assert_eq!(reviewed["resolution"]["rollback_performed"], false);
    assert_eq!(plugin.list_compose_migrations().unwrap().len(), 1);
    let reviewed_again = plugin.resolve_compose_migration_review(
        serde_json::json!({
            "id":uncertain_id,
            "expected_revision":reviewed["revision"],
            "confirmation":confirmation,
            "note":"Inspected the workloads, volumes, and proxy state manually."
        }),
        reviewed_by,
    );
    assert!(
        reviewed_again
            .unwrap_err()
            .to_string()
            .contains("only an applying journal"),
        "manual review is terminal and cannot re-open or replay the migration"
    );
    let retained_review = plugin.list_compose_migrations().unwrap();
    assert_eq!(retained_review.len(), 1);
    assert_eq!(retained_review[0].phase, ComposeMigrationPhase::Reviewed);
    assert_eq!(retained_review[0].revision, reviewed["revision"]);
    assert!(
        plugin
            .begin_compose_migration(serde_json::json!({
                "stack_id":"proxy-stack","runtime":"podman"
            }))
            .is_ok()
    );

    let replayable_document = format!(
        "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
        "b".repeat(64)
    );
    let replayable_entries =
        compose_catalog_entries("podman", "replayable-stack", &replayable_document).unwrap();
    let replayable_stack = AppStack {
        manifest_version: 1,
        id: "replayable-stack".into(),
        name: "Replayable stack".into(),
        runtime: AppStackRuntime::Podman,
        app_ids: vec!["replayable-stack-web".into()],
        networks: vec!["replayable-stack-default".into()],
        enabled: true,
    };
    store
        .put(
            STACKS_NAMESPACE,
            &replayable_stack.id,
            &serde_json::to_string(&replayable_stack).unwrap(),
        )
        .unwrap();
    let manual_review = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"replayable-stack",
            "runtime":"podman",
            "document":replayable_document,
            "has_proxy_configurations":false,
            "has_runtime_mutations":false,
            "expected_stack_checked":true,
            "expected_stack":replayable_stack.clone(),
            "review_state":{
                "base_stack":replayable_stack.clone(),
                "target_stack":replayable_stack,
                "catalog_entries_before":replayable_entries.clone(),
                "catalog_entries_after":replayable_entries,
                "proxy_routes_before":[],
                "proxy_routes_after":[],
                "proxy_exposures_before":[],
                "proxy_exposures_after":[]
            }
        }))
        .unwrap();
    assert!(
        manual_review["resume"].is_null(),
        "even matching client snapshots cannot authorize a saved runtime target"
    );
    plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":manual_review["id"],"expected_revision":0,"phase":"applying","recovery":{}
        }))
        .unwrap();
    let journal_id = manual_review["id"].as_str().unwrap();
    let mut legacy_journal: ComposeMigrationJournal = serde_json::from_str(
        &store
            .get(COMPOSE_MIGRATIONS_NAMESPACE, journal_id)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    legacy_journal.version = 1;
    legacy_journal.resume = Some(ComposeMigrationResume {
        entries: compose_catalog_entries(
            "podman",
            "replayable-stack",
            &format!(
                "services:\n  web:\n    image: example.invalid/web@sha256:{}\n",
                "b".repeat(64)
            ),
        )
        .unwrap(),
        launcher_urls: BTreeMap::new(),
        display_names: BTreeMap::new(),
        selected_removals: Vec::new(),
        removal_confirmation: String::new(),
    });
    store
        .put(
            COMPOSE_MIGRATIONS_NAMESPACE,
            journal_id,
            &serde_json::to_string(&legacy_journal).unwrap(),
        )
        .unwrap();
    assert_eq!(
        plugin
            .resolve_compose_migration_review(
                serde_json::json!({
                    "id":manual_review["id"],
                    "expected_revision":1,
                    "confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION replayable-stack",
                    "note":"Inspected the workloads, volumes, and proxy state manually."
                }),
                reviewed_by,
            )
            .unwrap()["phase"],
        "reviewed"
    );

    let not_applying = plugin
        .begin_compose_migration(serde_json::json!({
            "stack_id":"preparing-stack","runtime":"podman"
        }))
        .unwrap();
    assert!(
        plugin
            .resolve_compose_migration_review(
                serde_json::json!({
                    "id":not_applying["id"],
                    "expected_revision":0,
                    "confirmation":"ACKNOWLEDGE UNCERTAIN COMPOSE MIGRATION preparing-stack",
                    "note":"Inspected the workloads, volumes, and proxy state manually."
                }),
                reviewed_by,
            )
            .unwrap_err()
            .to_string()
            .contains("only an applying journal")
    );
}

#[test]
fn interrupted_compose_migrations_can_be_claimed_and_recovered_by_the_initiator() {
    let plugin = AppsPlugin {
        state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
    };
    let owner = uuid::Uuid::new_v4();
    let begun = plugin
        .begin_compose_migration_for(
            serde_json::json!({"stack_id":"media","runtime":"podman"}),
            Some(owner),
        )
        .unwrap();
    let id = begun["id"].as_str().unwrap();
    assert_eq!(begun["initiated_by"], owner.to_string());

    let staged = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":0,"phase":"staging","recovery":{}
        }))
        .unwrap();
    let claimed = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":1,"phase":"recovering","recovery":{}
        }))
        .unwrap();
    assert_eq!(claimed["phase"], "recovering");
    assert_eq!(claimed["revision"], 2);
    assert!(
        plugin
            .checkpoint_compose_migration(serde_json::json!({
                "id":id,"expected_revision":1,"phase":"recovering","recovery":{}
            }))
            .is_err()
    );
    let recovered = plugin
        .checkpoint_compose_migration(serde_json::json!({
            "id":id,"expected_revision":2,"phase":"rolled_back","recovery":{}
        }))
        .unwrap();
    assert_eq!(recovered["phase"], "rolled_back");
    assert!(plugin.list_compose_migrations().unwrap().is_empty());
    assert_eq!(staged["initiated_by"], owner.to_string());
}

#[test]
fn compose_migration_retention_only_prunes_old_terminal_records() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let old_completed = ComposeMigrationJournal {
        version: COMPOSE_MIGRATION_VERSION,
        id: uuid::Uuid::new_v4(),
        stack_id: "media".into(),
        runtime: "docker".into(),
        phase: ComposeMigrationPhase::Committed,
        revision: 3,
        created_at: 1,
        updated_at: 1,
        initiated_by: None,
        recovery: ComposeMigrationRecovery::default(),
        parent_id: None,
        resume: None,
        review_state: None,
        resolution: None,
    };
    let old_attention = ComposeMigrationJournal {
        id: uuid::Uuid::new_v4(),
        stack_id: "other-media".into(),
        phase: ComposeMigrationPhase::NeedsAttention,
        ..old_completed.clone()
    };
    store
        .put(
            COMPOSE_MIGRATIONS_NAMESPACE,
            &old_completed.id.to_string(),
            &serialize_compose_migration(&old_completed).unwrap(),
        )
        .unwrap();
    store
        .put(
            COMPOSE_MIGRATIONS_NAMESPACE,
            &old_attention.id.to_string(),
            &serialize_compose_migration(&old_attention).unwrap(),
        )
        .unwrap();

    plugin
        .begin_compose_migration(serde_json::json!({"stack_id":"media","runtime":"docker"}))
        .unwrap();

    assert!(
        store
            .get(COMPOSE_MIGRATIONS_NAMESPACE, &old_completed.id.to_string())
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get(COMPOSE_MIGRATIONS_NAMESPACE, &old_attention.id.to_string())
            .unwrap()
            .is_some()
    );
}
use homekhelper_auth::Subject;
use homekhelper_plugin_api::InvocationAuthorizer;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("AppsPlugin test future unexpectedly yielded"),
    }
}

fn app(url: &str) -> App {
    App {
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        url: url.into(),
        embed_url: None,
        icon: None,
        enabled: true,
    }
}

struct VolumeStorageAuthorizer(bool);

#[async_trait]
impl InvocationAuthorizer for VolumeStorageAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(self.0
            && resource == "storage:workload-volume/jellyfin/config"
            && action == "storage.manage")
    }
}

fn catalog_entry_with_volumes(volumes: Vec<ManagedVolume>) -> AppCatalogEntry {
    AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        runtime: "docker".into(),
        description: "Media server".into(),
        package: Some(AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
            deployment: Some(ContainerDeployment {
                runtime_name: None,
                command: Vec::new(),
                ports: Vec::new(),
                volumes,
                networks: Vec::new(),
                depends_on: Vec::new(),
                dependency_conditions: Vec::new(),
                secret_environment: Vec::new(),
                requested_capabilities: Vec::new(),
                privileged_access: Vec::new(),
                devices: Vec::new(),
                launcher: None,
            }),
        }),
    }
}

fn volume_storage_context(allow: bool) -> InvocationContext {
    InvocationContext::new(
        Subject::bootstrap_admin(),
        Arc::new(VolumeStorageAuthorizer(allow)),
    )
}

#[test]
fn launcher_urls_must_use_safe_web_schemes() {
    for url in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://media.example path",
        "https://?missing-host",
        "https://alice:password@media.example",
    ] {
        assert!(
            AppsPlugin::validate(&app(url)).is_err(),
            "{url} must be rejected"
        );
    }
    assert!(AppsPlugin::validate(&app("https://media.example")).is_ok());
    assert!(AppsPlugin::validate(&app("http://127.0.0.1:8096")).is_ok());
}

#[test]
fn launcher_ids_must_not_contain_path_components() {
    let mut invalid = app("https://media.example");
    invalid.id = "../jellyfin".into();
    assert!(AppsPlugin::validate(&invalid).is_err());
}

#[test]
fn mutations_target_the_individual_application_resource() {
    let plugin = AppsPlugin::default();
    assert_eq!(
        plugin
            .operation_resource("upsert", &serde_json::json!({"id":"jellyfin"}))
            .unwrap(),
        "app:jellyfin"
    );
    assert!(
        plugin
            .operation_resource("remove", &serde_json::json!({"id":"../unsafe"}))
            .is_err()
    );
}

#[test]
fn catalog_schema_is_versioned_and_rejects_unknown_runtimes() {
    let valid = AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        runtime: "docker".into(),
        description: "Media server".into(),
        package: None,
    };
    assert!(AppsPlugin::validate_catalog(&valid).is_ok());
    let mut incompatible = valid.clone();
    incompatible.manifest_version += 1;
    assert!(AppsPlugin::validate_catalog(&incompatible).is_err());
    incompatible.manifest_version = APP_MANIFEST_VERSION;
    incompatible.runtime = "shell".into();
    assert!(AppsPlugin::validate_catalog(&incompatible).is_err());
}

#[test]
fn container_catalog_packages_require_immutable_digest_references() {
    let package = AppPackage {
        format_version: APP_PACKAGE_FORMAT_VERSION,
        image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
        deployment: None,
    };
    assert!(validate_app_package(&package).is_ok());
    let mut mutable = package.clone();
    mutable.image = "registry.example/jellyfin:latest".into();
    assert!(validate_app_package(&mutable).is_err());
    let mut incompatible = package;
    incompatible.format_version += 1;
    assert!(validate_app_package(&incompatible).is_err());
}

#[test]
fn deployment_runtime_name_is_typed_serialized_and_kept_separate_from_catalog_name() {
    let package = AppPackage {
        format_version: APP_PACKAGE_FORMAT_VERSION,
        image: format!("registry.example/web@sha256:{}", "d".repeat(64)),
        deployment: Some(ContainerDeployment {
            runtime_name: Some("public-web".into()),
            command: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            networks: Vec::new(),
            depends_on: Vec::new(),
            dependency_conditions: Vec::new(),
            secret_environment: Vec::new(),
            requested_capabilities: Vec::new(),
            privileged_access: Vec::new(),
            devices: Vec::new(),
            launcher: None,
        }),
    };
    validate_app_package(&package).unwrap();
    let encoded = serde_json::to_value(&package).unwrap();
    assert_eq!(encoded["deployment"]["runtime_name"], "public-web");

    for invalid_name in ["../public-web", "-web", "_web", ".web"] {
        let mut invalid = package.clone();
        invalid.deployment.as_mut().unwrap().runtime_name = Some(invalid_name.into());
        assert!(
            validate_app_package(&invalid).is_err(),
            "invalid runtime name {invalid_name:?} must fail package validation"
        );
    }

    for valid_name in ["web-1", "web_name", "web.name", "1web"] {
        let mut valid = package.clone();
        valid.deployment.as_mut().unwrap().runtime_name = Some(valid_name.into());
        assert!(
            validate_app_package(&valid).is_ok(),
            "valid runtime name {valid_name:?} should be accepted"
        );
    }
}

#[test]
fn deployment_is_declarative_and_rejects_unsafe_mounts_or_secret_values() {
    let package = AppPackage {
        format_version: APP_PACKAGE_FORMAT_VERSION,
        image: format!("registry.example/app@sha256:{}", "b".repeat(64)),
        deployment: Some(ContainerDeployment {
            runtime_name: None,
            command: Vec::new(),
            ports: vec![PublishedPort {
                host_port: Some(8080),
                container_port: 8080,
                protocol: TransportProtocol::Tcp,
            }],
            volumes: vec![ManagedVolume {
                name: "app-data".into(),
                mount_path: "/var/lib/app".into(),
                shared_scope: None,
                read_only: false,
                storage_root: Some("fast-btrfs".into()),
                btrfs_compression: Some(BtrfsCompression::Zstd),
                owner_uid: None,
                owner_gid: None,
                apfs: None,
            }],
            networks: vec![AppNetwork {
                name: "private".into(),
                exposure: NetworkExposure::Internal,
            }],
            depends_on: Vec::new(),
            dependency_conditions: Vec::new(),
            secret_environment: vec![SecretEnvironment {
                environment: "DATABASE_PASSWORD".into(),
                secret_ref: "app-db-password".into(),
            }],
            requested_capabilities: vec!["files.read".into()],
            privileged_access: vec![PrivilegedContainerAccess::ManagedDeviceAccess],
            devices: vec![ManagedContainerDevice {
                host_path: "/dev/dri/renderD128".into(),
                read_only: true,
            }],
            launcher: Some(AppLauncher {
                container_port: 8080,
                path: "/".into(),
            }),
        }),
    };
    assert!(validate_app_package(&package).is_ok());
    assert!(package_requires_administrator_elevation(&package));
    let persisted =
        serde_json::from_str::<AppPackage>(&serde_json::to_string(&package).unwrap()).unwrap();
    assert_eq!(
        persisted, package,
        "device declarations must survive workload recipe updates/recreates"
    );

    let mut unsafe_package = package.clone();
    unsafe_package.deployment.as_mut().unwrap().volumes[0].mount_path = "/proc".into();
    assert!(validate_app_package(&unsafe_package).is_err());

    let mut colliding_volumes = package.clone();
    colliding_volumes
        .deployment
        .as_mut()
        .unwrap()
        .volumes
        .push(ManagedVolume {
            name: "app-state".into(),
            mount_path: "/var/lib/app".into(),
            shared_scope: None,
            read_only: false,
            storage_root: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            apfs: None,
        });
    assert!(validate_app_package(&colliding_volumes).is_err());
    assert!(!valid_container_path("/var/lib/app/"));
    assert!(!valid_container_path("/var/./lib/app"));

    unsafe_package = package;
    unsafe_package
        .deployment
        .as_mut()
        .unwrap()
        .secret_environment[0]
        .environment = "password=plaintext".into();
    assert!(validate_app_package(&unsafe_package).is_err());
}

#[test]
fn ordinary_deployments_do_not_require_administrator_elevation() {
    let package = AppPackage {
        format_version: APP_PACKAGE_FORMAT_VERSION,
        image: format!("registry.example/app@sha256:{}", "c".repeat(64)),
        deployment: Some(ContainerDeployment {
            runtime_name: None,
            command: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            networks: Vec::new(),
            depends_on: Vec::new(),
            dependency_conditions: Vec::new(),
            secret_environment: Vec::new(),
            requested_capabilities: Vec::new(),
            privileged_access: Vec::new(),
            devices: Vec::new(),
            launcher: None,
        }),
    };
    assert!(validate_app_package(&package).is_ok());
    assert!(!package_requires_administrator_elevation(&package));
}

#[test]
fn device_declarations_default_to_read_only_and_require_explicit_access_marker() {
    let device: ManagedContainerDevice =
        serde_json::from_str(r#"{"host_path":"/dev/dri/renderD128"}"#).unwrap();
    assert!(device.read_only);
    let mut deployment = ContainerDeployment {
        runtime_name: None,
        command: Vec::new(),
        ports: Vec::new(),
        volumes: Vec::new(),
        networks: Vec::new(),
        depends_on: Vec::new(),
        dependency_conditions: Vec::new(),
        secret_environment: Vec::new(),
        requested_capabilities: Vec::new(),
        privileged_access: Vec::new(),
        devices: vec![device],
        launcher: None,
    };
    assert!(validate_container_deployment(&deployment).is_err());
    deployment
        .privileged_access
        .push(PrivilegedContainerAccess::ManagedDeviceAccess);
    assert!(validate_container_deployment(&deployment).is_ok());
    deployment.devices[0].host_path = "/dev/../etc/passwd".into();
    assert!(validate_container_deployment(&deployment).is_err());
}

#[test]
fn dependency_conditions_must_match_declared_dependencies() {
    let mut deployment = ContainerDeployment {
        runtime_name: None,
        command: Vec::new(),
        ports: Vec::new(),
        volumes: Vec::new(),
        networks: Vec::new(),
        depends_on: vec!["database".into()],
        dependency_conditions: vec![WorkloadDependency {
            service: "database".into(),
            condition: DependencyCondition::ServiceHealthy,
        }],
        secret_environment: Vec::new(),
        requested_capabilities: Vec::new(),
        privileged_access: Vec::new(),
        devices: Vec::new(),
        launcher: None,
    };
    assert!(validate_container_deployment(&deployment).is_ok());
    deployment.dependency_conditions[0].service = "other".into();
    assert!(validate_container_deployment(&deployment).is_err());
    deployment.dependency_conditions[0].service = "database".into();
    deployment
        .dependency_conditions
        .push(deployment.dependency_conditions[0].clone());
    assert!(validate_container_deployment(&deployment).is_err());
}

#[test]
fn catalog_removal_uses_the_catalog_capability_and_individual_resource() {
    let plugin = AppsPlugin::default();
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "remove_catalog")
        .expect("catalog removal operation");
    assert_eq!(operation.capability, "app.catalog.manage");
    assert_eq!(
        plugin
            .operation_resource("remove_catalog", &serde_json::json!({"id":"jellyfin"}))
            .unwrap(),
        "app:jellyfin"
    );
    assert!(
        plugin
            .operation_resource("remove_catalog", &serde_json::json!({"id":"../unsafe"}))
            .is_err()
    );
}

#[test]
fn installed_catalog_updates_cannot_drop_managed_volume_declarations() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let app = app("https://media.example");
    store
        .put(
            APPS_NAMESPACE,
            &app.id,
            &serde_json::to_string(&app).unwrap(),
        )
        .unwrap();
    let entry = |volumes| AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        runtime: "docker".into(),
        description: "Media server".into(),
        package: Some(AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
            deployment: Some(ContainerDeployment {
                runtime_name: None,
                command: Vec::new(),
                ports: Vec::new(),
                volumes,
                networks: Vec::new(),
                depends_on: Vec::new(),
                dependency_conditions: Vec::new(),
                secret_environment: Vec::new(),
                requested_capabilities: Vec::new(),
                privileged_access: Vec::new(),
                devices: Vec::new(),
                launcher: None,
            }),
        }),
    };
    let data_volume = ManagedVolume {
        name: "config".into(),
        mount_path: "/config".into(),
        shared_scope: None,
        read_only: false,
        storage_root: Some("archive-ssd".into()),
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
        apfs: None,
    };
    let original = entry(vec![data_volume.clone()]);
    store
        .put(
            CATALOG_NAMESPACE,
            &original.id,
            &serde_json::to_string(&original).unwrap(),
        )
        .unwrap();

    let removed = entry(Vec::new());
    let error = plugin.upsert_catalog_entry(removed).unwrap_err();
    assert!(error.to_string().contains("config"));
    assert_eq!(plugin.catalog().unwrap(), vec![original]);

    let changed_mount = entry(vec![ManagedVolume {
        mount_path: "/etc/jellyfin".into(),
        ..data_volume
    }]);
    assert!(plugin.upsert_catalog_entry(changed_mount).is_ok());
}

#[test]
fn uninstalled_catalog_volume_removal_still_requires_receipted_retirement() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let original = catalog_entry_with_volumes(vec![ManagedVolume {
        name: "config".into(),
        mount_path: "/config".into(),
        shared_scope: None,
        read_only: false,
        storage_root: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
        apfs: None,
    }]);
    store
        .put(
            CATALOG_NAMESPACE,
            &original.id,
            &serde_json::to_string(&original).unwrap(),
        )
        .unwrap();
    let mut removed = original.clone();
    removed
        .package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .volumes
        .clear();
    assert!(plugin.upsert_catalog_entry(removed).is_err());
    assert!(
        plugin
            .remove_uninstalled_catalog_entry(&original.id)
            .is_err()
    );
    assert_eq!(plugin.catalog().unwrap(), vec![original]);
}

#[test]
fn managed_volume_retirement_commit_is_receipt_bound_atomic_and_idempotent() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let old = catalog_entry_with_volumes(vec![ManagedVolume {
        name: "config".into(),
        mount_path: "/config".into(),
        shared_scope: None,
        read_only: false,
        storage_root: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
        apfs: None,
    }]);
    store
        .put(
            CATALOG_NAMESPACE,
            &old.id,
            &serde_json::to_string(&old).unwrap(),
        )
        .unwrap();
    let revision = hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&serde_json::to_value(&old).unwrap()).unwrap(),
    ));
    let mut updated = old.clone();
    updated
        .package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .volumes
        .clear();
    let request_id = uuid::Uuid::new_v4();
    let input = serde_json::json!({
        "request_id":request_id,
        "actor_id":uuid::Uuid::new_v4(),
        "app_id":old.id,
        "volume_name":"config",
        "expected_revision":revision,
        "expected_entry":old,
        "updated_entry":updated,
        "helper_receipt":{
            "request_id":request_id,
            "receipt_id":uuid::Uuid::new_v4(),
            "runtime":"docker",
            "container":"jellyfin",
            "complete":true,
            "volumes":[{
                "name":"config","mount_path":"/config","shared_scope":null,
                "storage_root":null,"subvolume_uuid":null,"device":1,"inode":2,
                "state":"removed"
            }]
        }
    });
    let first = plugin
        .commit_catalog_volume_retirement(input.clone())
        .unwrap();
    let replay = plugin
        .commit_catalog_volume_retirement(input.clone())
        .unwrap();
    assert_eq!(first, replay);
    let concurrent_request_id = uuid::Uuid::new_v4();
    let mut concurrent = input;
    concurrent["request_id"] = serde_json::json!(concurrent_request_id);
    concurrent["actor_id"] = serde_json::json!(uuid::Uuid::new_v4());
    concurrent["helper_receipt"]["request_id"] = serde_json::json!(concurrent_request_id);
    concurrent["helper_receipt"]["receipt_id"] = serde_json::json!(uuid::Uuid::new_v4());
    concurrent["helper_receipt"]["volumes"][0]["state"] = serde_json::json!("already_absent");
    plugin.commit_catalog_volume_retirement(concurrent).unwrap();
    assert!(
        store
            .get(
                VOLUME_RETIREMENTS_NAMESPACE,
                &concurrent_request_id.to_string()
            )
            .unwrap()
            .is_some()
    );
    assert!(
        plugin.catalog().unwrap()[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .volumes
            .is_empty()
    );
    assert!(
        store
            .get(VOLUME_RETIREMENTS_NAMESPACE, &request_id.to_string())
            .unwrap()
            .is_some()
    );
}

#[test]
fn managed_volume_retirement_rejects_uninstalled_check_and_forged_receipt() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let old = catalog_entry_with_volumes(vec![ManagedVolume {
        name: "config".into(),
        mount_path: "/config".into(),
        shared_scope: None,
        read_only: false,
        storage_root: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
        apfs: None,
    }]);
    store
        .put(
            CATALOG_NAMESPACE,
            &old.id,
            &serde_json::to_string(&old).unwrap(),
        )
        .unwrap();
    let request_id = uuid::Uuid::new_v4();
    let mut updated = old.clone();
    updated
        .package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .volumes
        .clear();
    let receipt = serde_json::json!({
        "request_id":request_id,"receipt_id":uuid::Uuid::new_v4(),"runtime":"docker",
        "container":"jellyfin","complete":true,"volumes":[{
            "name":"wrong","mount_path":"/config","shared_scope":null,
            "storage_root":null,"state":"removed"
        }]
    });
    let request = serde_json::json!({
        "request_id":request_id,"actor_id":uuid::Uuid::new_v4(),"app_id":old.id,
        "volume_name":"config",
        "expected_revision":hex::encode(sha2::Sha256::digest(serde_json::to_vec(&serde_json::to_value(&old).unwrap()).unwrap())),
        "expected_entry":old,"updated_entry":updated,"helper_receipt":receipt
    });
    assert!(plugin.commit_catalog_volume_retirement(request).is_err());
    assert_eq!(
        plugin.catalog().unwrap()[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .volumes
            .len(),
        1
    );

    let installed = app("https://media.example");
    store
        .put(
            APPS_NAMESPACE,
            &installed.id,
            &serde_json::to_string(&installed).unwrap(),
        )
        .unwrap();
    let valid = serde_json::json!({
        "request_id":uuid::Uuid::new_v4(),"actor_id":uuid::Uuid::new_v4(),"app_id":"jellyfin",
        "volume_name":"config","expected_revision":"0".repeat(64),
        "expected_entry":plugin.catalog().unwrap()[0],"updated_entry":updated,
        "helper_receipt":{
            "request_id":request_id,"receipt_id":uuid::Uuid::new_v4(),"runtime":"docker",
            "container":"jellyfin","complete":true,"volumes":[{
                "name":"config","mount_path":"/config","shared_scope":null,
                "storage_root":null,"state":"removed"
            }]
        }
    });
    assert!(plugin.commit_catalog_volume_retirement(valid).is_err());
    assert_eq!(
        plugin.catalog().unwrap()[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .volumes
            .len(),
        1
    );
}

#[test]
fn catalog_volume_creation_and_storage_policy_changes_require_per_volume_storage_acl() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let initial = catalog_entry_with_volumes(vec![ManagedVolume {
        name: "config".into(),
        mount_path: "/config".into(),
        shared_scope: None,
        read_only: false,
        storage_root: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
        apfs: None,
    }]);
    let initial_json = serde_json::to_value(&initial).unwrap();
    let denied_creation = ready(plugin.invoke_with_context(
        "upsert_catalog",
        initial_json.clone(),
        volume_storage_context(false),
    ))
    .unwrap_err();
    assert!(
        denied_creation
            .to_string()
            .contains("storage.manage denied")
    );
    assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_none());
    ready(plugin.invoke_with_context("upsert_catalog", initial_json, volume_storage_context(true)))
        .unwrap();

    let initial_volume = initial
        .package
        .as_ref()
        .unwrap()
        .deployment
        .as_ref()
        .unwrap()
        .volumes[0]
        .clone();
    let owner_update = catalog_entry_with_volumes(vec![ManagedVolume {
        owner_uid: Some(1000),
        owner_gid: Some(1000),
        ..initial_volume.clone()
    }]);
    assert_eq!(
        plugin
            .changed_managed_volume_storage_policies(&owner_update)
            .unwrap(),
        vec![("jellyfin".into(), "config".into())]
    );
    let updated = catalog_entry_with_volumes(vec![ManagedVolume {
        storage_root: Some("archive-ssd".into()),
        btrfs_compression: Some(BtrfsCompression::Zstd),
        owner_uid: None,
        owner_gid: None,
        ..initial_volume
    }]);
    let updated_json = serde_json::to_value(&updated).unwrap();
    let denied_update = ready(plugin.invoke_with_context(
        "upsert_catalog",
        updated_json.clone(),
        volume_storage_context(false),
    ))
    .unwrap_err();
    assert!(denied_update.to_string().contains("storage.manage denied"));
    assert_eq!(plugin.catalog().unwrap(), vec![initial]);
    ready(plugin.invoke_with_context("upsert_catalog", updated_json, volume_storage_context(true)))
        .unwrap();
    assert_eq!(plugin.catalog().unwrap(), vec![updated]);
}

#[test]
fn apfs_volume_allocation_changes_require_per_volume_storage_acl() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let entry = |apfs| {
        let mut entry = catalog_entry_with_volumes(vec![ManagedVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            shared_scope: None,
            read_only: false,
            storage_root: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
            apfs,
        }]);
        entry.runtime = "apple_container".into();
        entry
    };
    let initial = entry(None);
    ready(plugin.invoke_with_context(
        "upsert_catalog",
        serde_json::to_value(&initial).unwrap(),
        volume_storage_context(true),
    ))
    .unwrap();

    let allocation = ApfsVolumeAllocation {
        id: uuid::Uuid::from_u128(1),
        container: uuid::Uuid::from_u128(2),
        quota_bytes: 1024 * 1024,
        reserve_bytes: 0,
    };
    let added = entry(Some(allocation.clone()));
    assert_eq!(
        plugin
            .changed_managed_volume_storage_policies(&added)
            .unwrap(),
        vec![("jellyfin".into(), "config".into())]
    );
    let denied = ready(plugin.invoke_with_context(
        "upsert_catalog",
        serde_json::to_value(&added).unwrap(),
        volume_storage_context(false),
    ))
    .unwrap_err();
    assert!(denied.to_string().contains("storage.manage denied"));
    assert_eq!(plugin.catalog().unwrap(), vec![initial]);
    ready(plugin.invoke_with_context(
        "upsert_catalog",
        serde_json::to_value(&added).unwrap(),
        volume_storage_context(true),
    ))
    .unwrap();

    let resized = entry(Some(ApfsVolumeAllocation {
        quota_bytes: 2 * 1024 * 1024,
        ..allocation
    }));
    let denied_resize = ready(plugin.invoke_with_context(
        "upsert_catalog",
        serde_json::to_value(&resized).unwrap(),
        volume_storage_context(false),
    ))
    .unwrap_err();
    assert!(denied_resize.to_string().contains("storage.manage denied"));
    assert_eq!(plugin.catalog().unwrap(), vec![added]);
}

#[test]
fn launcher_and_catalog_removal_preserve_stack_references_atomically() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let app = App {
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        url: "https://media.example".into(),
        embed_url: None,
        icon: None,
        enabled: true,
    };
    let catalog = catalog_entry_with_volumes(Vec::new());
    store
        .put(
            APPS_NAMESPACE,
            &app.id,
            &serde_json::to_string(&app).unwrap(),
        )
        .unwrap();
    store
        .put(
            CATALOG_NAMESPACE,
            &catalog.id,
            &serde_json::to_string(&catalog).unwrap(),
        )
        .unwrap();
    assert!(
        ready(plugin.invoke("remove_catalog", serde_json::json!({"id":"jellyfin"}))).is_err(),
        "catalog removal must refuse an installed launcher"
    );
    assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_some());

    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["jellyfin".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };
    store
        .put(
            STACKS_NAMESPACE,
            &stack.id,
            &serde_json::to_string(&stack).unwrap(),
        )
        .unwrap();
    assert!(
        ready(plugin.invoke("remove", serde_json::json!({"id":"jellyfin"}))).is_err(),
        "launcher removal must refuse a stack reference"
    );
    assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_some());
    assert!(ready(plugin.invoke("remove_catalog", serde_json::json!({"id":"jellyfin"}))).is_err());
    assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_some());

    store.delete(STACKS_NAMESPACE, "media").unwrap();
    ready(plugin.invoke("remove", serde_json::json!({"id":"jellyfin"}))).unwrap();
    ready(plugin.invoke("remove_catalog", serde_json::json!({"id":"jellyfin"}))).unwrap();
    assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_none());
    assert!(store.get(CATALOG_NAMESPACE, "jellyfin").unwrap().is_none());
}

#[test]
fn stacks_are_versioned_runtime_neutral_and_require_unique_applications() {
    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Podman,
        app_ids: vec!["jellyfin".into(), "prowlarr".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };
    assert!(AppsPlugin::validate_stack(&stack).is_ok());
    let mut duplicate = stack.clone();
    duplicate.app_ids.push("jellyfin".into());
    assert!(AppsPlugin::validate_stack(&duplicate).is_err());
    let mut invalid_network = stack;
    invalid_network.networks[0] = "../host".into();
    assert!(AppsPlugin::validate_stack(&invalid_network).is_err());
}

#[test]
fn workload_cannot_be_assigned_to_multiple_stacks() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let launcher = app("https://media.example");
    let catalog = catalog_entry_with_volumes(Vec::new());
    store
        .put(
            APPS_NAMESPACE,
            &launcher.id,
            &serde_json::to_string(&launcher).unwrap(),
        )
        .unwrap();
    store
        .put(
            CATALOG_NAMESPACE,
            &catalog.id,
            &serde_json::to_string(&catalog).unwrap(),
        )
        .unwrap();

    let stack = |id: &str| AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: id.into(),
        name: id.into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["jellyfin".into()],
        networks: vec![format!("{id}-private")],
        enabled: true,
    };
    let first = stack("media");
    ready(plugin.invoke("upsert_stack", serde_json::to_value(&first).unwrap())).unwrap();

    let duplicate = stack("media-copy");
    let error = ready(plugin.invoke("upsert_stack", serde_json::to_value(&duplicate).unwrap()))
        .unwrap_err();
    assert!(error.to_string().contains("already managed by stack media"));
    assert_eq!(plugin.stacks().unwrap(), vec![first]);
}

#[test]
fn legacy_single_network_stack_is_migrated_and_expanded_from_compose_members() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let mut entry = catalog_entry_with_volumes(Vec::new());
    entry
        .package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .networks = vec![
        AppNetwork {
            name: "media-private".into(),
            exposure: NetworkExposure::Internal,
        },
        AppNetwork {
            name: "media-database".into(),
            exposure: NetworkExposure::Internal,
        },
    ];
    store
        .put(
            CATALOG_NAMESPACE,
            &entry.id,
            &serde_json::to_string(&entry).unwrap(),
        )
        .unwrap();
    store
        .put(
            STACKS_NAMESPACE,
            "jellyfin",
            &serde_json::json!({
                "manifest_version": APP_STACK_MANIFEST_VERSION,
                "id": "jellyfin",
                "name": "Jellyfin",
                "runtime": "docker",
                "app_ids": ["jellyfin"],
                "network": "media-private",
                "enabled": true
            })
            .to_string(),
        )
        .unwrap();

    let stacks = plugin.stacks().unwrap();
    assert_eq!(stacks[0].networks, ["media-database", "media-private"]);
    let persisted = store.get(STACKS_NAMESPACE, "jellyfin").unwrap().unwrap();
    let persisted: serde_json::Value = serde_json::from_str(&persisted).unwrap();
    assert_eq!(
        persisted["networks"],
        serde_json::json!(["media-database", "media-private"])
    );
    assert!(persisted.get("network").is_none());
}

#[test]
fn stack_membership_validation_and_write_share_one_state_transaction() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let app = app("https://media.example");
    let catalog = catalog_entry_with_volumes(Vec::new());
    store
        .put(
            APPS_NAMESPACE,
            &app.id,
            &serde_json::to_string(&app).unwrap(),
        )
        .unwrap();
    store
        .put(
            CATALOG_NAMESPACE,
            &catalog.id,
            &serde_json::to_string(&catalog).unwrap(),
        )
        .unwrap();
    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["jellyfin".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };

    ready(plugin.invoke("upsert_stack", serde_json::to_value(&stack).unwrap())).unwrap();
    assert_eq!(
        store.get(STACKS_NAMESPACE, "media").unwrap().unwrap(),
        serde_json::to_string(&stack).unwrap(),
    );

    plugin.retire_workload_metadata("jellyfin").unwrap();
    let mut stale_stack = stack;
    stale_stack.name = "Stale media".into();
    assert!(
        ready(plugin.invoke("upsert_stack", serde_json::to_value(stale_stack).unwrap())).is_err()
    );
    assert!(
        store.get(STACKS_NAMESPACE, "media").unwrap().is_none(),
        "a failed stale-membership write does not resurrect a stack after workload retirement"
    );
}

#[test]
fn stack_membership_requires_closed_acyclic_workload_dependencies() {
    let workload = |id: &str, dependencies: Vec<&str>| {
        let mut entry = catalog_entry_with_volumes(Vec::new());
        entry.id = id.into();
        entry.name = id.into();
        entry
            .package
            .as_mut()
            .unwrap()
            .deployment
            .as_mut()
            .unwrap()
            .depends_on = dependencies.into_iter().map(str::to_owned).collect();
        entry
    };
    let application = |id: &str| App {
        id: id.into(),
        name: id.into(),
        url: format!("https://{id}.example"),
        embed_url: None,
        icon: None,
        enabled: true,
    };
    let mut stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "media-stack".into(),
        name: "Media stack".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["web".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };
    let web = workload("web", vec!["database"]);
    let database = workload("database", Vec::new());

    assert!(
        AppsPlugin::validate_stack_members(
            &stack,
            &[application("web")],
            std::slice::from_ref(&web),
        )
        .is_err(),
        "a stack cannot silently omit a declared dependency"
    );

    stack.app_ids.push("database".into());
    assert!(
        AppsPlugin::validate_stack_members(
            &stack,
            &[application("web"), application("database")],
            &[web.clone(), database.clone()],
        )
        .is_ok()
    );

    let mut cyclic_database = database;
    cyclic_database
        .package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .depends_on
        .push("web".into());
    assert!(
        AppsPlugin::validate_stack_members(
            &stack,
            &[application("web"), application("database")],
            &[web, cyclic_database],
        )
        .is_err(),
        "persisted workload dependencies must be acyclic"
    );
}

#[test]
fn installed_stack_catalog_update_cannot_break_dependency_graph() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let application = |id: &str| App {
        id: id.into(),
        name: id.into(),
        url: format!("https://{id}.example"),
        embed_url: None,
        icon: None,
        enabled: true,
    };
    let mut web = catalog_entry_with_volumes(Vec::new());
    web.id = "web".into();
    web.name = "Web".into();
    web.package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .depends_on
        .push("database".into());
    let mut database = catalog_entry_with_volumes(Vec::new());
    database.id = "database".into();
    database.name = "Database".into();
    for app in [application("web"), application("database")] {
        store
            .put(
                APPS_NAMESPACE,
                &app.id,
                &serde_json::to_string(&app).unwrap(),
            )
            .unwrap();
    }
    for entry in [web.clone(), database] {
        store
            .put(
                CATALOG_NAMESPACE,
                &entry.id,
                &serde_json::to_string(&entry).unwrap(),
            )
            .unwrap();
    }
    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "web-stack".into(),
        name: "Web stack".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["web".into(), "database".into()],
        networks: vec!["web-private".into()],
        enabled: true,
    };
    ready(plugin.invoke("upsert_stack", serde_json::to_value(&stack).unwrap())).unwrap();

    let mut invalid_update = web.clone();
    invalid_update
        .package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .depends_on = vec!["external-database".into()];
    assert!(
        ready(plugin.invoke(
            "upsert_catalog",
            serde_json::to_value(invalid_update).unwrap()
        ))
        .is_err()
    );
    let persisted: AppCatalogEntry =
        serde_json::from_str(&store.get(CATALOG_NAMESPACE, "web").unwrap().unwrap()).unwrap();
    assert_eq!(
        persisted.package.unwrap().deployment.unwrap().depends_on,
        vec!["database"]
    );
}

#[test]
fn workload_retirement_atomically_updates_stacks_and_is_retry_safe() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let app = App {
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        url: "https://media.example".into(),
        embed_url: None,
        icon: None,
        enabled: true,
    };
    store
        .put(
            APPS_NAMESPACE,
            &app.id,
            &serde_json::to_string(&app).unwrap(),
        )
        .unwrap();
    let stack = |id: &str, app_ids: Vec<&str>| AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: id.into(),
        name: id.into(),
        runtime: AppStackRuntime::Docker,
        app_ids: app_ids.into_iter().map(str::to_owned).collect(),
        networks: vec![format!("{id}-private")],
        enabled: true,
    };
    let shared = stack("media", vec!["jellyfin", "navidrome"]);
    let single = stack("single", vec!["jellyfin"]);
    for value in [&shared, &single] {
        store
            .put(
                STACKS_NAMESPACE,
                &value.id,
                &serde_json::to_string(value).unwrap(),
            )
            .unwrap();
    }

    let result = plugin.retire_workload_metadata("jellyfin").unwrap();
    assert_eq!(result["removed"], "jellyfin");
    assert_eq!(result["already_removed"], false);
    assert_eq!(result["updated_stack_ids"], serde_json::json!(["media"]));
    assert_eq!(result["removed_stack_ids"], serde_json::json!(["single"]));
    assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_none());
    let updated: AppStack =
        serde_json::from_str(&store.get(STACKS_NAMESPACE, "media").unwrap().unwrap()).unwrap();
    assert_eq!(updated.app_ids, ["navidrome"]);
    assert!(store.get(STACKS_NAMESPACE, "single").unwrap().is_none());

    let retry = plugin.retire_workload_metadata("jellyfin").unwrap();
    assert_eq!(retry["already_removed"], true);
    assert!(retry["updated_stack_ids"].as_array().unwrap().is_empty());
    assert!(retry["removed_stack_ids"].as_array().unwrap().is_empty());
}

#[test]
fn workload_retirement_repairs_a_missing_launcher_referenced_by_stacks() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["orphan-app".into(), "jellyfin".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };
    store
        .put(
            STACKS_NAMESPACE,
            &stack.id,
            &serde_json::to_string(&stack).unwrap(),
        )
        .unwrap();

    let result = plugin.retire_workload_metadata("orphan-app").unwrap();
    assert_eq!(result["already_removed"], true);
    assert_eq!(result["updated_stack_ids"], serde_json::json!(["media"]));
    assert_eq!(result["removed_stack_ids"], serde_json::json!([]));
    let remaining: AppStack =
        serde_json::from_str(&store.get(STACKS_NAMESPACE, "media").unwrap().unwrap()).unwrap();
    assert_eq!(remaining.app_ids, ["jellyfin"]);

    let retry = plugin.retire_workload_metadata("orphan-app").unwrap();
    assert!(retry["updated_stack_ids"].as_array().unwrap().is_empty());
    assert_eq!(
        serde_json::from_str::<AppStack>(&store.get(STACKS_NAMESPACE, "media").unwrap().unwrap())
            .unwrap(),
        remaining,
        "retrying stale membership cleanup does not mutate the repaired stack"
    );
}

#[test]
fn workload_retirement_rolls_back_if_any_referenced_stack_is_corrupt() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let app = App {
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        url: "https://media.example".into(),
        embed_url: None,
        icon: None,
        enabled: true,
    };
    store
        .put(
            APPS_NAMESPACE,
            &app.id,
            &serde_json::to_string(&app).unwrap(),
        )
        .unwrap();
    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "a-media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["jellyfin".into(), "navidrome".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };
    store
        .put(
            STACKS_NAMESPACE,
            &stack.id,
            &serde_json::to_string(&stack).unwrap(),
        )
        .unwrap();
    store
        .put(STACKS_NAMESPACE, "z-corrupt", "not-json")
        .unwrap();

    assert!(plugin.retire_workload_metadata("jellyfin").is_err());
    assert!(store.get(APPS_NAMESPACE, "jellyfin").unwrap().is_some());
    let unchanged: AppStack =
        serde_json::from_str(&store.get(STACKS_NAMESPACE, "a-media").unwrap().unwrap()).unwrap();
    assert_eq!(unchanged, stack);
}

#[test]
fn workload_retirement_uses_the_application_resource_and_manage_capability() {
    let plugin = AppsPlugin::default();
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "retire_workload")
        .expect("workload retirement operation");
    assert_eq!(operation.capability, "app.manage");
    assert_eq!(
        plugin
            .operation_resource("retire_workload", &serde_json::json!({"id":"jellyfin"}))
            .unwrap(),
        "app:jellyfin"
    );
    assert!(
        plugin
            .operation_resource("retire_workload", &serde_json::json!({"id":"../unsafe"}))
            .is_err()
    );
}

#[test]
fn stacks_cannot_assign_a_workload_to_the_wrong_runtime() {
    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::Docker,
        app_ids: vec!["jellyfin".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };
    let catalog = vec![AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        runtime: "podman".into(),
        description: "Media".into(),
        package: Some(AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
            deployment: None,
        }),
    }];
    assert!(AppsPlugin::validate_stack_members(&stack, &[], &catalog).is_err());
}

#[test]
fn apple_stacks_require_workloads_created_on_the_declared_network() {
    let stack = AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: "media".into(),
        name: "Media".into(),
        runtime: AppStackRuntime::AppleContainer,
        app_ids: vec!["jellyfin".into()],
        networks: vec!["media-private".into()],
        enabled: true,
    };
    let app = App {
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        url: "https://media.example".into(),
        embed_url: None,
        icon: None,
        enabled: true,
    };
    let mut entry = AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: "jellyfin".into(),
        name: "Jellyfin".into(),
        runtime: "apple_container".into(),
        description: "Media".into(),
        package: Some(AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/jellyfin@sha256:{}", "a".repeat(64)),
            deployment: Some(ContainerDeployment {
                runtime_name: None,
                command: Vec::new(),
                ports: Vec::new(),
                volumes: Vec::new(),
                networks: Vec::new(),
                depends_on: Vec::new(),
                dependency_conditions: Vec::new(),
                secret_environment: Vec::new(),
                requested_capabilities: Vec::new(),
                privileged_access: Vec::new(),
                devices: Vec::new(),
                launcher: None,
            }),
        }),
    };
    assert!(
        AppsPlugin::validate_stack_members(
            &stack,
            std::slice::from_ref(&app),
            std::slice::from_ref(&entry),
        )
        .is_err()
    );
    entry
        .package
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .networks
        .push(AppNetwork {
            name: "media-private".into(),
            exposure: NetworkExposure::Internal,
        });
    assert!(AppsPlugin::validate_stack_members(&stack, &[app], &[entry]).is_ok());
}

#[test]
fn compose_parser_rejects_ambiguous_and_resource_amplifying_documents() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let duplicate = format!("services:\n  web:\n    image: {image}\n    image: alpine:latest\n");
    assert!(parse_compose_subset(&duplicate).is_err());
    let oversized = " ".repeat(1024 * 1024 + 1);
    assert!(parse_compose_subset(&oversized).is_err());
    let nested = format!(
        "services:\n  web:\n    image: {image}\nnetworks:\n  private: {}0{}\n",
        "[".repeat(64),
        "]".repeat(64)
    );
    assert!(parse_compose_subset(&nested).is_err());
    let multiple = format!("services:\n  web:\n    image: {image}\n---\nservices: {{}}\n");
    assert!(parse_compose_subset(&multiple).is_err());
}

#[test]
fn compose_parser_accepts_standard_project_name_without_using_it_as_runtime_identity() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let document = format!("name: family-media\nservices:\n  web:\n    image: {image}\n");
    assert!(parse_compose_subset(&document).is_ok());

    let invalid = document.replace("family-media", "../family-media");
    assert!(
        parse_compose_subset(&invalid)
            .unwrap_err()
            .to_string()
            .contains("Compose project name")
    );
}

#[test]
fn compose_subset_rejects_privileged_escape_hatches() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let valid = format!(
        "services:\n  web:\n    image: {image}\n    networks: [private]\n    ports: [\"8080:80\"]\nnetworks:\n  private: {{}}\n"
    );
    let import = parse_compose_subset(&valid).unwrap();
    assert_eq!(import.services[0].ports[0].container_port, 80);
    assert_eq!(import.networks, vec!["private"]);

    let named_container = valid.replace("  web:\n", "  web:\n    container_name: custom-web\n");
    assert_eq!(
        parse_compose_subset(&named_container).unwrap().services[0]
            .container_name
            .as_deref(),
        Some("custom-web")
    );

    let mapped_network = format!(
        "services:\n  web:\n    image: {image}\n    networks:\n      private: {{}}\n  worker:\n    image: {image}\n    networks:\n      private: null\nnetworks:\n  private: {{}}\n"
    );
    let import = parse_compose_subset(&mapped_network).unwrap();
    assert_eq!(import.services[0].networks, vec!["private"]);
    assert_eq!(import.services[1].networks, vec!["private"]);

    let unsupported_network_option = mapped_network.replace(
        "      private: {}\n  worker:",
        "      private: { aliases: [web] }\n  worker:",
    );
    assert!(
        parse_compose_subset(&unsupported_network_option)
            .unwrap_err()
            .to_string()
            .contains("per-service network options are unsupported")
    );

    let dependent = format!(
        "services:\n  web:\n    image: {image}\n    depends_on: [db]\n  db:\n    image: {image}\n"
    );
    let import = parse_compose_subset(&dependent).unwrap();
    assert_eq!(import.services[1].id, "web");
    assert_eq!(import.services[1].depends_on, vec!["db"]);
    let conditional = dependent.replace(
        "depends_on: [db]",
        "depends_on:\n      db:\n        condition: service_started",
    );
    let import = parse_compose_subset(&conditional).unwrap();
    assert_eq!(import.services[1].depends_on, vec!["db"]);
    assert_eq!(
        import.services[1].dependency_conditions[0].condition,
        DependencyCondition::ServiceStarted
    );
    for (condition, expected) in [
        ("service_healthy", DependencyCondition::ServiceHealthy),
        (
            "service_completed_successfully",
            DependencyCondition::ServiceCompletedSuccessfully,
        ),
    ] {
        let conditional = dependent.replace(
            "depends_on: [db]",
            &format!("depends_on:\n      db:\n        condition: {condition}"),
        );
        let import = parse_compose_subset(&conditional).unwrap();
        assert_eq!(import.services[1].depends_on, vec!["db"]);
        assert_eq!(
            import.services[1].dependency_conditions[0].condition,
            expected
        );
    }
    let missing_condition = dependent.replace("depends_on: [db]", "depends_on:\n      db: {}");
    assert!(parse_compose_subset(&missing_condition).is_err());
    assert!(parse_compose_subset(&dependent.replace("[db]", "[missing]")).is_err());
    assert!(
        parse_compose_subset(&dependent.replace("depends_on: [db]", "depends_on: [db, web]"))
            .is_err()
    );
    assert!(
        parse_compose_subset(&dependent.replace("depends_on: [db]", "depends_on: [db, db]"))
            .is_err()
    );
    assert!(
        parse_compose_subset(&dependent.replace(
            "  db:\n    image:",
            "  db:\n    depends_on: [web]\n    image:"
        ))
        .is_err()
    );

    let managed_volume = format!(
        "services:\n  web:\n    image: {image}\n    volumes: [\"app-data:/var/lib/web:ro\"]\nvolumes:\n  app-data: {{}}\n"
    );
    let import = parse_compose_subset(&managed_volume).unwrap();
    assert_eq!(import.services[0].volumes[0].name, "app-data");
    assert!(import.services[0].volumes[0].read_only);
    let read_write = managed_volume.replace(":ro", ":rw");
    assert!(!parse_compose_subset(&read_write).unwrap().services[0].volumes[0].read_only);
    for unsupported_mode in [":z", ":Z", ":cached", ":ro:Z"] {
        let unsupported = managed_volume.replace(":ro", unsupported_mode);
        assert!(
            parse_compose_subset(&unsupported).is_err(),
            "unsupported mount mode {unsupported_mode} must not become part of the container path"
        );
    }
    let undeclared = managed_volume.replace("volumes:\n  app-data: {}\n", "");
    assert!(parse_compose_subset(&undeclared).is_err());
    let unused = managed_volume
        .replace("    volumes: [\"app-data:/var/lib/web:ro\"]\n", "")
        .replace(
            "app-data: {}",
            "app-data:\n    x-homekhelper:\n      btrfs_compression: zstd",
        );
    assert!(
        parse_compose_subset(&unused)
            .unwrap_err()
            .to_string()
            .contains("unused named volume")
    );
    let colliding_volumes = format!(
        "services:\n  web:\n    image: {image}\n    volumes: [\"config:/var/lib/web\", \"state:/var/lib/web\"]\nvolumes:\n  config: {{}}\n  state: {{}}\n"
    );
    assert!(parse_compose_subset(&colliding_volumes).is_err());

    let unsafe_document = format!("services:\n  web:\n    image: {image}\n    privileged: true\n");
    assert!(parse_compose_subset(&unsafe_document).is_err());
    let external_network = valid.replace("private: {}", "private: { external: true }");
    assert!(parse_compose_subset(&external_network).is_err());
    let custom_driver = valid.replace("private: {}", "private: { driver: bridge }");
    assert!(parse_compose_subset(&custom_driver).is_err());
    assert!(parse_compose_subset("services:\n  web:\n    image: alpine:latest\n").is_err());
}

#[test]
fn compose_restart_policy_refuses_runtime_autostart_that_bypasses_storage_and_acl_checks() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let base = format!("services:\n  web:\n    image: {image}\n");

    assert!(parse_compose_subset(&base).is_ok());
    assert!(parse_compose_subset(&base.replace("image:", "restart: no\n    image:")).is_ok());
    assert!(
        parse_compose_subset(&base.replace("image:", "restart: \"no\"\n    image:")).is_ok(),
        "explicit Compose no policy is safe because it does not start workloads outside HomeKhelper"
    );
    assert!(
        serde_json::from_value::<ContainerDeployment>(serde_json::json!({
            "restart_policy": "always"
        }))
        .is_err(),
        "the persisted workload contract must not accept a runtime-native restart policy"
    );

    for policy in ["always", "unless-stopped", "on-failure", "on-failure:3"] {
        let document = base.replace("image:", &format!("restart: {policy}\n    image:"));
        let error = parse_compose_subset(&document).unwrap_err().to_string();
        assert!(
            error.contains("Compose restart policy")
                && error.contains("managed storage mounts")
                && error.contains("central ACL"),
            "policy {policy:?} did not receive the targeted safe-start refusal: {error}"
        );
    }
}

#[test]
fn compose_homekhelper_description_is_preserved_and_bounded() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let document = format!(
        "services:\n  media:\n    image: {image}\n    x-homekhelper:\n      description: Family media server\n"
    );

    let parsed = parse_compose_subset(&document).unwrap();
    assert_eq!(
        parsed.services[0].description.as_deref(),
        Some("Family media server")
    );

    let entries = compose_catalog_entries("podman", "family", &document).unwrap();
    assert_eq!(entries[0].description, "Family media server");

    let invalid = format!(
        "services:\n  media:\n    image: {image}\n    x-homekhelper:\n      description: {}\n",
        "x".repeat(2049)
    );
    assert!(
        parse_compose_subset(&invalid)
            .unwrap_err()
            .to_string()
            .contains("description must contain 1 to 2048 bytes")
    );
}

#[test]
fn compose_device_extension_is_typed_and_requires_a_fresh_admin_grant() {
    let image = format!("registry.example/media@sha256:{}", "a".repeat(64));
    let document = format!(
        "services:\n  media:\n    image: {image}\n    x-homekhelper:\n      devices:\n        - host_path: /dev/dri/renderD128\n"
    );
    let parsed = parse_compose_subset(&document).unwrap();
    assert_eq!(parsed.services[0].devices.len(), 1);
    assert_eq!(
        parsed.services[0].devices[0].host_path,
        "/dev/dri/renderD128"
    );
    assert!(parsed.services[0].devices[0].read_only);

    let entries = compose_catalog_entries("docker", "media-stack", &document).unwrap();
    let package = entries[0].package.as_ref().unwrap();
    assert!(package_requires_administrator_elevation(package));
    let deployment = package.deployment.as_ref().unwrap();
    assert!(
        deployment
            .privileged_access
            .contains(&PrivilegedContainerAccess::ManagedDeviceAccess)
    );
    assert_eq!(deployment.devices, parsed.services[0].devices);
    let podman_entries = compose_catalog_entries("podman", "media-podman", &document).unwrap();
    assert_eq!(
        podman_entries[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .devices,
        parsed.services[0].devices
    );
    assert!(compose_catalog_entries("apple_container", "media-macos", &document).is_err());

    let writable = document.replace(
        "host_path: /dev/dri/renderD128",
        "host_path: /dev/dri/renderD128\n          read_only: false",
    );
    let writable = parse_compose_subset(&writable).unwrap();
    assert!(!writable.services[0].devices[0].read_only);

    let native_compose_device = document.replace(
        "    x-homekhelper:\n      devices:\n        - host_path: /dev/dri/renderD128\n",
        "    devices: [\"/dev/dri/renderD128:/dev/dri/renderD128\"]\n",
    );
    assert!(parse_compose_subset(&native_compose_device).is_err());
    for unsafe_path in ["/dev", "/dev/../etc/passwd", "/dev/dri//renderD128"] {
        let invalid = document.replace("/dev/dri/renderD128", unsafe_path);
        assert!(
            parse_compose_subset(&invalid).is_err(),
            "accepted {unsafe_path}"
        );
    }
}

#[test]
fn compose_ports_preserve_private_ports_and_udp_protocol() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let document = format!(
        "services:\n  dns:\n    image: {image}\n    ports: [\"8053:53/udp\", \"8080:80\"]\n    expose: [\"53/udp\", \"8053\"]\n"
    );
    let import = parse_compose_subset(&document).unwrap();
    assert_eq!(
        import.services[0].ports,
        vec![
            PublishedPort {
                host_port: Some(8053),
                container_port: 53,
                protocol: TransportProtocol::Udp,
            },
            PublishedPort {
                host_port: Some(8080),
                container_port: 80,
                protocol: TransportProtocol::Tcp,
            },
            PublishedPort {
                host_port: None,
                container_port: 53,
                protocol: TransportProtocol::Udp,
            },
            PublishedPort {
                host_port: None,
                container_port: 8053,
                protocol: TransportProtocol::Tcp,
            },
        ]
    );

    for unsupported in ["80/sctp", "127.0.0.1:8080:80", "80", "0:80", "8080:0"] {
        let invalid =
            format!("services:\n  web:\n    image: {image}\n    ports: [\"{unsupported}\"]\n");
        assert!(
            parse_compose_subset(&invalid).is_err(),
            "accepted {unsupported}"
        );
    }
    assert!(parse_compose_port("53:53/udp", true).is_err());
}

#[test]
fn compose_secret_environment_imports_only_secret_store_references() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let document = format!(
        "services:\n  web:\n    image: {image}\n    x-homekhelper:\n      secret_environment:\n        DATABASE_PASSWORD: database-password\n"
    );
    let entries = compose_catalog_entries("docker", "private", &document).unwrap();
    let deployment = entries[0]
        .package
        .as_ref()
        .unwrap()
        .deployment
        .as_ref()
        .unwrap();
    assert_eq!(
        deployment.secret_environment,
        vec![SecretEnvironment {
            environment: "DATABASE_PASSWORD".into(),
            secret_ref: "database-password".into(),
        }]
    );

    let plaintext = document.replace(
        "    x-homekhelper:\n      secret_environment:\n        DATABASE_PASSWORD: database-password\n",
        "    environment:\n      DATABASE_PASSWORD: plaintext-secret\n",
    );
    assert!(parse_compose_subset(&plaintext).is_err());

    let unsafe_reference = document.replace("database-password", "../database-password");
    assert!(parse_compose_subset(&unsafe_reference).is_err());
}

#[test]
fn compose_apfs_allocation_is_typed_and_preserves_quota_without_btrfs_fallback() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let document = format!(
        "services:\n  web:\n    image: {image}\n    volumes: [data:/data]\nvolumes:\n  data:\n    x-homekhelper:\n      apfs:\n        id: 00000000-0000-0000-0000-000000000001\n        container: 00000000-0000-0000-0000-000000000003\n        quota_bytes: 1048576\n        reserve_bytes: 0\n"
    );
    let entries = compose_catalog_entries("apple_container", "test", &document).unwrap();
    let allocation = entries[0]
        .package
        .as_ref()
        .unwrap()
        .deployment
        .as_ref()
        .unwrap()
        .volumes[0]
        .apfs
        .as_ref()
        .unwrap();
    assert_eq!(allocation.quota_bytes, 1048576);
    assert!(compose_catalog_entries("docker", "test", &document).is_err());
    assert!(
        compose_catalog_entries(
            "apple_container",
            "test",
            &document.replace("quota_bytes: 1048576", "quota_bytes: 100")
        )
        .is_err()
    );
    assert!(
        compose_catalog_entries(
            "apple_container",
            "test",
            &document.replace("      apfs:", "      btrfs_compression: zstd\n      apfs:")
        )
        .is_err()
    );
}

#[test]
fn compose_volume_policy_uses_only_registered_root_identifiers() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let document = format!(
        "services:\n  web:\n    image: {image}\n    volumes: [app-data:/var/lib/web]\nvolumes:\n  app-data:\n    x-homekhelper:\n      storage_root: fast-btrfs\n      btrfs_compression: zstd\n      owner_uid: 1000\n      owner_gid: 1000\n"
    );
    let imported = parse_compose_subset(&document).unwrap();
    let volume = &imported.services[0].volumes[0];
    assert_eq!(volume.storage_root.as_deref(), Some("fast-btrfs"));
    assert_eq!(volume.btrfs_compression, Some(BtrfsCompression::Zstd));
    assert_eq!(volume.owner_uid, Some(1000));
    assert_eq!(volume.owner_gid, Some(1000));

    let incomplete_owner = document.replace("      owner_gid: 1000\n", "");
    assert!(parse_compose_subset(&incomplete_owner).is_err());

    let unsafe_root = document.replace("fast-btrfs", "/srv/unsafe");
    assert!(parse_compose_subset(&unsafe_root).is_err());
    let unknown_key = document.replace("btrfs_compression: zstd", "host_path: /srv");
    assert!(parse_compose_subset(&unknown_key).is_err());
}

#[test]
fn compose_catalog_entries_namespace_networks_and_share_named_volumes_by_stack() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let dependencies = format!(
        "services:\n  web:\n    image: {image}\n    depends_on: [db]\n  db:\n    image: {image}\n"
    );
    let dependency_entries = compose_catalog_entries("docker", "media", &dependencies).unwrap();
    let web = dependency_entries
        .iter()
        .find(|entry| entry.id == "media-web")
        .unwrap();
    assert_eq!(
        web.package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .depends_on,
        vec!["media-db"]
    );
    let conditional = dependencies.replace(
        "depends_on: [db]",
        "depends_on:\n      db:\n        condition: service_healthy",
    );
    let conditional_entries = compose_catalog_entries("docker", "media", &conditional).unwrap();
    let conditional_web = conditional_entries
        .iter()
        .find(|entry| entry.id == "media-web")
        .unwrap();
    assert_eq!(
        conditional_web
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .dependency_conditions[0]
            .service,
        "media-db"
    );
    let isolated = format!(
        "services:\n  web:\n    image: {image}\n  worker:\n    image: {image}\n    networks: [private]\nnetworks:\n  private: {{}}\n"
    );
    let entries = compose_catalog_entries("docker", "media", &isolated).unwrap();
    let web_networks = &entries[0]
        .package
        .as_ref()
        .unwrap()
        .deployment
        .as_ref()
        .unwrap()
        .networks;
    assert_eq!(web_networks[0].name, "media-default");
    let worker_networks = &entries[1]
        .package
        .as_ref()
        .unwrap()
        .deployment
        .as_ref()
        .unwrap()
        .networks;
    assert_eq!(worker_networks[0].name, "media-private");

    let shared_volume = format!(
        "services:\n  web:\n    image: {image}\n    volumes: [data:/data]\n  worker:\n    image: {image}\n    volumes: [data:/data]\nvolumes:\n  data: {{}}\n"
    );
    let shared = compose_catalog_entries("docker", "media", &shared_volume).unwrap();
    for entry in shared {
        assert_eq!(
            entry.package.unwrap().deployment.unwrap().volumes[0]
                .shared_scope
                .as_deref(),
            Some("media")
        );
    }
    assert!(compose_catalog_entries("apple_container", "media", &shared_volume).is_err());

    let mismatched_scope = shared_volume.replace(
        "volumes:\n  data: {}",
        "volumes:\n  data:\n    x-homekhelper:\n      shared_scope: other-stack",
    );
    assert!(compose_catalog_entries("podman", "media", &mismatched_scope).is_err());
}

#[test]
fn compose_runtime_names_are_separate_unique_and_legacy_compatible() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let document = format!(
        "services:\n  web:\n    image: {image}\n    container_name: public-web\n  worker:\n    image: {image}\n"
    );

    for runtime in ["docker", "podman"] {
        let entries = compose_catalog_entries(runtime, "media", &document).unwrap();
        let web = entries
            .iter()
            .find(|entry| entry.id == "media-web")
            .unwrap();
        let worker = entries
            .iter()
            .find(|entry| entry.id == "media-worker")
            .unwrap();
        assert_eq!(
            web.name, "web",
            "runtime alias must not replace display name"
        );
        assert_eq!(
            web.package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .runtime_name
                .as_deref(),
            Some("public-web")
        );
        assert_eq!(worker.name, "worker");
        assert_eq!(
            worker
                .package
                .as_ref()
                .unwrap()
                .deployment
                .as_ref()
                .unwrap()
                .runtime_name,
            None
        );
    }

    let duplicate_aliases = document.replace("public-web", "media-worker");
    let error = compose_catalog_entries("docker", "media", &duplicate_aliases)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("duplicate runtime container name media-worker"),
        "{error}"
    );

    let duplicate_explicit_alias = format!(
        "services:\n  web:\n    image: {image}\n    container_name: same-name\n  worker:\n    image: {image}\n    container_name: same-name\n"
    );
    let error = compose_catalog_entries("podman", "media", &duplicate_explicit_alias)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("duplicate runtime container name same-name"),
        "{error}"
    );

    let legacy = format!("services:\n  web:\n    image: {image}\n");
    let legacy_entries = compose_catalog_entries("docker", "legacy", &legacy).unwrap();
    assert_eq!(legacy_entries[0].name, "web");
    assert_eq!(
        legacy_entries[0]
            .package
            .as_ref()
            .unwrap()
            .deployment
            .as_ref()
            .unwrap()
            .runtime_name,
        None
    );

    let apple_error = compose_catalog_entries("apple_container", "media", &document)
        .unwrap_err()
        .to_string();
    assert!(apple_error.contains("container_name is not supported by the Apple Container adapter"));
    assert!(compose_catalog_entries("apple_container", "legacy", &legacy).is_ok());

    for invalid_name in ["-web", "_web", ".web"] {
        let invalid = legacy.replace(
            "  web:\n",
            &format!("  web:\n    container_name: {invalid_name}\n"),
        );
        assert!(
            parse_compose_subset(&invalid).is_err(),
            "runtime-invalid container name {invalid_name:?} must fail during import"
        );
    }

    for valid_name in ["web-1", "web_name", "web.name", "1web"] {
        let valid = legacy.replace(
            "  web:\n",
            &format!("  web:\n    container_name: {valid_name}\n"),
        );
        assert!(
            parse_compose_subset(&valid).is_ok(),
            "portable runtime container name {valid_name:?} should be accepted"
        );
    }
}

#[test]
fn compose_catalog_import_supports_each_typed_container_runtime() {
    assert!(supported_compose_runtime("docker"));
    assert!(supported_compose_runtime("podman"));
    assert!(supported_compose_runtime("apple_container"));
    assert!(!supported_compose_runtime("native"));
    assert!(!supported_compose_runtime("shell"));
}

#[test]
fn compose_validation_is_an_explicit_import_capability() {
    let operation = AppsPlugin::default()
        .operations()
        .into_iter()
        .find(|operation| operation.id == "validate_compose")
        .unwrap();
    assert_eq!(operation.capability, "app.compose.import");
}

#[test]
fn compose_plan_is_a_read_only_query_and_preflights_are_app_scoped() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "plan_compose")
        .expect("Compose plan operation");
    assert!(matches!(operation.kind, OperationKind::Query));
    assert_eq!(operation.capability, "app.compose.import");
    assert_eq!(
        plugin
            .operation_resource("plan_compose", &serde_json::json!({"runtime":"docker"}))
            .unwrap(),
        "plugin:apps.core"
    );
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let planned = ready(plugin.invoke(
        "plan_compose",
        serde_json::json!({
            "runtime":"docker",
            "prefix":"demo",
            "document":format!("services:\n  web:\n    image: {image}\n")
        }),
    ))
    .unwrap();
    assert_eq!(planned.as_array().unwrap().len(), 1);
    assert!(store.list(CATALOG_NAMESPACE).unwrap().is_empty());

    for operation in ["preflight_workload", "preflight_catalog", "preflight_stack"] {
        assert_eq!(
            plugin
                .operation_resource(operation, &serde_json::json!({"id":"demo-web"}))
                .unwrap(),
            "app:demo-web"
        );
        assert!(
            plugin
                .operation_resource(operation, &serde_json::json!({"id":"../outside"}))
                .is_err()
        );
    }
    assert!(store.list(CATALOG_NAMESPACE).unwrap().is_empty());
}

#[test]
fn opening_one_launcher_is_an_app_scoped_app_open_operation() {
    let plugin = AppsPlugin::default();
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "resolve_open")
        .unwrap();
    assert_eq!(operation.capability, "app.open");
    assert_eq!(
        plugin
            .operation_resource("resolve_open", &serde_json::json!({"id":"jellyfin"}))
            .unwrap(),
        "app:jellyfin"
    );
    assert!(
        plugin
            .operation_resource("resolve_open", &serde_json::json!({"id":"../outside"}))
            .is_err()
    );
}

#[test]
fn app_listing_requires_workspace_visibility_before_per_app_filtering() {
    let operation = AppsPlugin::default()
        .operations()
        .into_iter()
        .find(|operation| operation.id == "list")
        .unwrap();
    assert_eq!(operation.capability, "plugin.view");
    assert_eq!(
        AppsPlugin::default()
            .operation_resource("list", &serde_json::json!({}))
            .unwrap(),
        "plugin:apps.core"
    );
}

struct ManagedAppsAuthorizer;

#[async_trait]
impl InvocationAuthorizer for ManagedAppsAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(action == "app.manage" && resource == "app:disabled-app")
    }
}

struct VisibleStackAuthorizer;

#[async_trait]
impl InvocationAuthorizer for VisibleStackAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(action == "app.stack.view" && resource == "app:visible-stack")
    }
}

#[test]
fn stack_listing_is_context_only_and_per_stack_authorized() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let stack = |id: &str| AppStack {
        manifest_version: APP_STACK_MANIFEST_VERSION,
        id: id.into(),
        name: format!("{id} stack"),
        runtime: AppStackRuntime::Podman,
        app_ids: vec![format!("{id}-app")],
        networks: vec![format!("{id}-network")],
        enabled: true,
    };
    let visible = stack("visible-stack");
    let hidden = stack("hidden-stack");
    for stack in [&visible, &hidden] {
        store
            .put(
                STACKS_NAMESPACE,
                &stack.id,
                &serde_json::to_string(stack).unwrap(),
            )
            .unwrap();
    }

    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "list_stacks")
        .unwrap();
    assert_eq!(operation.capability, "app.stack.view");

    let listed = ready(plugin.invoke_with_context(
        "list_stacks",
        serde_json::json!({}),
        InvocationContext::new(Subject::bootstrap_admin(), Arc::new(VisibleStackAuthorizer)),
    ))
    .unwrap();
    assert_eq!(listed, serde_json::json!([visible]));
}

#[test]
fn managed_app_listing_is_context_only_and_per_app_authorized() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let disabled = App {
        id: "disabled-app".into(),
        name: "Disabled app".into(),
        url: "https://disabled.example".into(),
        embed_url: None,
        icon: None,
        enabled: false,
    };
    let hidden = App {
        id: "hidden-app".into(),
        name: "Hidden app".into(),
        url: "https://hidden.example".into(),
        embed_url: None,
        icon: None,
        enabled: true,
    };
    for app in [&disabled, &hidden] {
        store
            .put(
                APPS_NAMESPACE,
                &app.id,
                &serde_json::to_string(app).unwrap(),
            )
            .unwrap();
    }

    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "list_managed")
        .unwrap();
    assert_eq!(operation.capability, "app.manage");
    assert_eq!(
        plugin
            .operation_resource("list_managed", &serde_json::json!({}))
            .unwrap(),
        "plugin:apps.core"
    );
    assert!(ready(plugin.invoke("list_managed", serde_json::json!({}))).is_err());

    let listed = ready(plugin.invoke_with_context(
        "list_managed",
        serde_json::json!({}),
        InvocationContext::new(Subject::bootstrap_admin(), Arc::new(ManagedAppsAuthorizer)),
    ))
    .unwrap();
    assert_eq!(listed, serde_json::json!([disabled]));
}

#[test]
fn compose_import_is_an_explicit_catalog_mutation() {
    let operation = AppsPlugin::default()
        .operations()
        .into_iter()
        .find(|operation| operation.id == "import_compose")
        .unwrap();
    assert_eq!(operation.capability, "app.compose.import");
    assert_eq!(
        AppsPlugin::default()
            .operation_resource("import_compose", &serde_json::json!({}))
            .unwrap(),
        "plugin:apps.core"
    );
}

#[test]
fn compose_catalog_import_is_idempotent_but_never_replaces_a_different_entry() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store.clone())),
    };
    let entry = |id: &str| AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: id.into(),
        name: id.into(),
        runtime: "docker".into(),
        description: "Imported test service".into(),
        package: Some(AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/{id}@sha256:{}", "a".repeat(64)),
            deployment: None,
        }),
    };

    plugin
        .insert_compose_catalog_entries(&[entry("project-web"), entry("project-db")])
        .unwrap();
    assert_eq!(store.list(CATALOG_NAMESPACE).unwrap().len(), 2);

    plugin
        .insert_compose_catalog_entries(&[entry("project-web"), entry("project-db")])
        .unwrap();
    assert_eq!(store.list(CATALOG_NAMESPACE).unwrap().len(), 2);

    let preserved = store
        .get(CATALOG_NAMESPACE, "project-web")
        .unwrap()
        .unwrap();
    let mut conflicting_entry = entry("project-web");
    conflicting_entry.description = "Different reviewed definition".into();
    assert!(
        plugin
            .insert_compose_catalog_entries(&[entry("project-api"), conflicting_entry,])
            .is_err()
    );
    assert_eq!(
        store
            .get(CATALOG_NAMESPACE, "project-web")
            .unwrap()
            .unwrap(),
        preserved
    );
    assert!(
        store
            .get(CATALOG_NAMESPACE, "project-api")
            .unwrap()
            .is_none()
    );
    assert_eq!(store.list(CATALOG_NAMESPACE).unwrap().len(), 2);
}

#[test]
fn reviewed_catalog_import_is_atomic_and_never_overwrites() {
    let store = StateStore::open(":memory:").unwrap();
    let plugin = AppsPlugin {
        state: RwLock::new(Some(store)),
    };
    let entry = |id: &str| AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: id.into(),
        name: id.into(),
        runtime: "docker".into(),
        description: "Reviewed catalog entry".into(),
        package: Some(AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: format!("registry.example/{id}@sha256:{}", "b".repeat(64)),
            deployment: None,
        }),
    };
    plugin
        .import_catalog(CatalogImport {
            manifest_version: APP_CATALOG_IMPORT_VERSION,
            entries: vec![entry("media"), entry("photos")],
        })
        .unwrap();
    assert_eq!(plugin.catalog().unwrap().len(), 2);

    let collision = plugin.import_catalog(CatalogImport {
        manifest_version: APP_CATALOG_IMPORT_VERSION,
        entries: vec![entry("media"), entry("music")],
    });
    assert!(collision.is_err());
    let ids = plugin
        .catalog()
        .unwrap()
        .into_iter()
        .map(|entry| entry.id)
        .collect::<BTreeSet<_>>();
    assert_eq!(ids, BTreeSet::from(["media".into(), "photos".into()]));
}

#[test]
fn catalog_import_rejects_duplicate_or_unversioned_bundles() {
    let entry = AppCatalogEntry {
        manifest_version: APP_MANIFEST_VERSION,
        id: "media".into(),
        name: "Media".into(),
        runtime: "docker".into(),
        description: "Reviewed catalog entry".into(),
        package: None,
    };
    let plugin = AppsPlugin {
        state: RwLock::new(Some(StateStore::open(":memory:").unwrap())),
    };
    assert!(
        plugin
            .import_catalog(CatalogImport {
                manifest_version: APP_CATALOG_IMPORT_VERSION + 1,
                entries: vec![entry.clone()],
            })
            .is_err()
    );
    assert!(
        plugin
            .import_catalog(CatalogImport {
                manifest_version: APP_CATALOG_IMPORT_VERSION,
                entries: vec![entry.clone(), entry],
            })
            .is_err()
    );
}
