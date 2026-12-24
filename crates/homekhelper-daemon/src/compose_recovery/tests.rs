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
    assert!(validate_journal_scope(&journal(None, "staging", json!({})), &wrong_runtime).is_err());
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
    assert!(validate_journal_scope(&journal(None, "staging", json!({})), &invalid_backup).is_err());

    let invalid_consumer = MigrationRecovery {
        stopped_consumers: vec![StoppedConsumer {
            id: "other-db".into(),
            runtime_id: valid_runtime_id(),
            runtime_name: None,
        }],
        ..MigrationRecovery::default()
    };
    assert!(
        validate_journal_scope(&journal(None, "staging", json!({})), &invalid_consumer).is_err()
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
    assert!(validate_journal_scope(&journal(None, "staging", json!({})), &invalid_alias).is_err());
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

    let malformed =
        json!({"output": "[{\"Names\":[\"hk-rb-abc\"],\"ID\":\"short\",\"State\":\"exited\"}]"});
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
