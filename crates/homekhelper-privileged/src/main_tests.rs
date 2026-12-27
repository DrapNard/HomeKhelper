use super::*;

#[test]
fn managed_volume_purge_ledger_prunes_only_acknowledged_receipts_at_capacity() {
    let mut ledger = ManagedVolumePurgeReceiptLedger::default();
    for index in 0..MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        let request_id = uuid::Uuid::new_v4();
        let receipt_id = uuid::Uuid::new_v4();
        ledger.receipts.insert(
            request_id.to_string(),
            ManagedVolumePurgeReceiptRecord {
                runtime: ContainerRuntime::Docker,
                request_id,
                container: format!("app-{index}"),
                requested_volumes: Vec::new(),
                receipt: ManagedVolumePurgeReceipt {
                    request_id,
                    receipt_id,
                    runtime: ContainerRuntime::Docker,
                    container: format!("app-{index}"),
                    complete: true,
                    volumes: Vec::new(),
                },
                acknowledged: index != 0,
            },
        );
    }
    make_room_for_managed_volume_purge_receipt(&mut ledger).unwrap();
    assert_eq!(ledger.receipts.len(), 1);
    assert!(!ledger.receipts.values().next().unwrap().acknowledged);
    make_room_for_managed_volume_purge_receipt(&mut ledger).unwrap();
    assert_eq!(ledger.receipts.len(), 1);
}

#[test]
fn managed_volume_purge_acknowledgement_is_idempotent_before_and_after_pruning() {
    let mut ledger = ManagedVolumePurgeReceiptLedger::default();
    let request_id = uuid::Uuid::new_v4();
    let receipt_id = uuid::Uuid::new_v4();
    ledger.receipts.insert(
        request_id.to_string(),
        ManagedVolumePurgeReceiptRecord {
            runtime: ContainerRuntime::Docker,
            request_id,
            container: "app".into(),
            requested_volumes: Vec::new(),
            receipt: ManagedVolumePurgeReceipt {
                request_id,
                receipt_id,
                runtime: ContainerRuntime::Docker,
                container: "app".into(),
                complete: true,
                volumes: Vec::new(),
            },
            acknowledged: false,
        },
    );
    assert!(mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id).unwrap());
    assert!(!mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id).unwrap());

    for index in 0..MAX_MANAGED_VOLUME_PURGE_RECEIPTS {
        let id = uuid::Uuid::new_v4();
        ledger
            .receipts
            .entry(id.to_string())
            .or_insert_with(|| ManagedVolumePurgeReceiptRecord {
                runtime: ContainerRuntime::Docker,
                request_id: id,
                container: "pending".into(),
                requested_volumes: Vec::new(),
                receipt: ManagedVolumePurgeReceipt {
                    request_id: id,
                    receipt_id: uuid::Uuid::new_v4(),
                    runtime: ContainerRuntime::Docker,
                    container: "pending".into(),
                    complete: false,
                    volumes: Vec::new(),
                },
                acknowledged: index == 0,
            });
    }
    make_room_for_managed_volume_purge_receipt(&mut ledger).unwrap();
    assert!(!ledger.receipts.contains_key(&request_id.to_string()));
    assert!(!mark_managed_volume_purge_acknowledged(&mut ledger, request_id, receipt_id).unwrap());
}

#[test]
fn managed_state_backup_export_keeps_only_the_selected_tree() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-state-export-{}",
        uuid::Uuid::new_v4()
    ));
    let snapshot = root.join("snapshot");
    fs::create_dir_all(snapshot.join("data")).unwrap();
    fs::create_dir_all(snapshot.join("files")).unwrap();
    fs::write(snapshot.join("homekhelper.db"), b"state must stay private").unwrap();
    fs::write(snapshot.join("data/document.txt"), b"selected data").unwrap();

    retain_managed_state_backup_tree(&snapshot, ManagedTreeBackupRoot::Data).unwrap();

    assert_eq!(
        fs::read_dir(&snapshot)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>(),
        vec![std::ffi::OsString::from("data")]
    );
    assert_eq!(
        fs::read(snapshot.join("data/document.txt")).unwrap(),
        b"selected data"
    );
    assert!(!snapshot.join("homekhelper.db").exists());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn immutable_image_pull_dispatches_exact_local_probe_and_skips_cached_pull() {
    use std::os::unix::fs::PermissionsExt;

    let image = format!("registry.example/media@sha256:{}", "a".repeat(64));
    for runtime in [ContainerRuntime::Docker, ContainerRuntime::Podman] {
        let probe = match runtime {
            ContainerRuntime::Docker => "image inspect",
            ContainerRuntime::Podman => "image exists",
        };
        for cache_hit in [true, false] {
            let directory = std::env::temp_dir().join(format!(
                "homekhelper-image-cache-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                if cache_hit { "hit" } else { "miss" }
            ));
            fs::create_dir(&directory).unwrap();
            let binary = directory.join("runtime");
            let calls = directory.join("calls");
            let calls_path = calls.display().to_string();
            assert!(!calls_path.contains('\''));
            let script = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{calls_path}'\n\
                 if [ \"$1 $2\" = '{probe}' ]; then exit {}; fi\n\
                 if [ \"$1 $2\" = 'image pull' ]; then printf 'pulled\\n'; exit 0; fi\n\
                 exit 90\n",
                if cache_hit { 0 } else { 1 }
            );
            fs::write(&binary, script).unwrap();
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();

            let display_name = match runtime {
                ContainerRuntime::Docker => "Docker",
                ContainerRuntime::Podman => "Podman",
            };
            let output = pull_container_image_if_missing(
                binary.to_str().unwrap(),
                &runtime,
                display_name,
                &image,
            )
            .unwrap();
            let expected_calls = if cache_hit {
                format!("{probe} {image}\n")
            } else {
                format!("{probe} {image}\nimage pull {image}\n")
            };
            assert_eq!(fs::read_to_string(&calls).unwrap(), expected_calls);
            if cache_hit {
                assert!(output.contains("already present locally"));
            } else {
                assert_eq!(output, "pulled\n");
            }
            fs::remove_dir_all(directory).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn restore_inspect_template_uses_the_runtime_specific_id_field() {
    assert_eq!(
        restore_runtime_inspect_template(&ContainerRuntime::Docker),
        r#"{"id":{{json .Id}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
    );
    assert_eq!(
        restore_runtime_inspect_template(&ContainerRuntime::Podman),
        r#"{"id":{{json .ID}},"name":{{json .Name}},"running":{{.State.Running}},"mounts":{{json .Mounts}}}"#
    );
}

#[cfg(unix)]
#[test]
fn compose_runtime_id_lookup_uses_each_runtimes_inspect_template() {
    use std::os::unix::fs::PermissionsExt;

    let runtime_id = "a".repeat(64);
    for (runtime, template) in [
        (ContainerRuntime::Docker, "{{.Id}}"),
        (ContainerRuntime::Podman, "{{.ID}}"),
    ] {
        let directory = std::env::temp_dir().join(format!(
            "homekhelper-runtime-id-template-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let binary = directory.join("runtime");
        let calls = directory.join("calls");
        let calls_path = calls.display().to_string();
        assert!(!calls_path.contains('\''));
        fs::write(
            &binary,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{calls_path}'\n\
                 case \"$3\" in\n\
                   '{template}') printf '%s\\n' '{runtime_id}' ;;\n\
                   '{{{{.State.Running}}}}') printf 'true\\n' ;;\n\
                   *) exit 90 ;;\n\
                 esac\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();

        verify_expected_container_state(
            binary.to_str().unwrap(),
            &runtime,
            "media-app",
            &runtime_id,
            &ContainerRuntimeState::Running,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            format!(
                "inspect --format {template} media-app\ninspect --format {{{{.State.Running}}}} {runtime_id}\n"
            )
        );
        fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn shared_volume_identity_is_stack_scoped_and_not_a_workload_path() {
    let root = Path::new("/srv/apps/containers");
    let (stack_root, shared_parent) =
        managed_volume_container_root(root, "media-web", Some("media"));
    assert_eq!(shared_parent, root.join(".homekhelper-shared"));
    assert_eq!(stack_root, root.join(".homekhelper-shared/media"));
    assert_eq!(
        stack_root.join("database"),
        root.join(".homekhelper-shared/media/database")
    );
    let (app_root, app_parent) = managed_volume_container_root(root, "media-web", None);
    assert_eq!(app_root, root.join("media-web"));
    assert_eq!(app_parent, root);
    assert_ne!(app_root.join("database"), stack_root.join("database"));
}

#[cfg(target_os = "linux")]
#[test]
fn restore_recovery_listing_includes_only_pending_shared_transactions() {
    let target = |shared_scope: Option<&str>| ManagedBackupVolumeRestore {
        runtime: ContainerRuntime::Docker,
        storage_root_id: "fast-btrfs".to_owned(),
        container: "media-stack".to_owned(),
        volume: "database".to_owned(),
        shared_scope: shared_scope.map(str::to_owned),
    };
    let consumer = ManagedBackupVolumeRestoreConsumerRecord {
        runtime: ContainerRuntime::Podman,
        container_id: "a".repeat(64),
        container_name: "media-stack-db".to_owned(),
        was_running: true,
        state: ManagedBackupVolumeRestoreConsumerState::StartIntent,
    };
    let record = |target, state, consumers| ManagedBackupVolumeRestoreRecord {
        target,
        staging_uuid: "11111111-1111-4111-8111-111111111111".to_owned(),
        original_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
        state,
        was_running: true,
        consumers,
    };
    let ledger = ManagedBackupVolumeRestoreLedger {
        version: 1,
        restores: BTreeMap::from([
            (
                "private-restore".to_owned(),
                record(
                    target(None),
                    ManagedBackupVolumeRestoreState::Prepared,
                    Vec::new(),
                ),
            ),
            (
                "pending-shared".to_owned(),
                record(
                    target(Some("media-stack")),
                    ManagedBackupVolumeRestoreState::RestartIncomplete,
                    vec![consumer],
                ),
            ),
            (
                "finalizing-shared".to_owned(),
                record(
                    target(Some("media-stack")),
                    ManagedBackupVolumeRestoreState::Finalizing,
                    Vec::new(),
                ),
            ),
            (
                "complete-shared".to_owned(),
                record(
                    target(Some("media-stack")),
                    ManagedBackupVolumeRestoreState::Committed,
                    Vec::new(),
                ),
            ),
        ]),
    };

    let summaries = summarize_managed_backup_volume_restores(ledger);
    assert_eq!(summaries.len(), 2);
    let pending = summaries
        .iter()
        .find(|summary| summary.restore_id == "pending-shared")
        .unwrap();
    assert_eq!(pending.state, "restart_incomplete");
    assert_eq!(pending.consumers.len(), 1);
    assert_eq!(pending.consumers[0].state, "start_intent");
    let finalizing = summaries
        .iter()
        .find(|summary| summary.restore_id == "finalizing-shared")
        .unwrap();
    assert_eq!(finalizing.state, "finalizing");
    let serialized = serde_json::to_string(pending).unwrap();
    assert!(!serialized.contains("/srv/"));
    assert!(!serialized.contains("/var/"));
}

#[cfg(target_os = "linux")]
#[test]
fn shared_restore_finalization_never_deletes_original_for_stopped_or_replaced_consumer() {
    let expected_id = "a".repeat(64);
    let consumer = ManagedBackupVolumeRestoreConsumerRecord {
        runtime: ContainerRuntime::Docker,
        container_id: expected_id.clone(),
        container_name: "media-stack-db".to_owned(),
        was_running: true,
        state: ManagedBackupVolumeRestoreConsumerState::Started,
    };

    for (actual_id, running) in [(expected_id.clone(), false), ("b".repeat(64), true)] {
        let deleted_original = Cell::new(false);
        let actual_id = actual_id.clone();
        let result = with_shared_restore_consumers_running(
            std::slice::from_ref(&consumer),
            |_| {
                Ok(RestoreRuntimeInspect {
                    id: actual_id.clone(),
                    name: "media-stack-db".to_owned(),
                    running,
                    mounts: Vec::new(),
                })
            },
            || {
                deleted_original.set(true);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!deleted_original.get());
    }
}

use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "linux")]
#[test]
fn supervised_unit_validation_accepts_only_exact_legacy_or_pinned_identity() {
    let id = "media-app";
    let runtime_id = "a".repeat(64);
    let legacy = format!(
        "# Managed by HomeKhelper. Do not edit.\nExecStart=/usr/bin/docker start {id}\nExecStop=/usr/bin/docker stop --time 10 {id}\n"
    );
    assert!(
        validate_supervised_runtime_content(
            id,
            &ContainerRuntime::Docker,
            &runtime_id,
            legacy.as_bytes(),
        )
        .is_ok()
    );
    let pinned = format!(
        "# Managed by HomeKhelper. Do not edit.\nExecStart=/usr/bin/docker start {runtime_id}\nExecStop=/usr/bin/docker stop --time 10 {runtime_id}\n"
    );
    assert!(
        validate_supervised_runtime_content(
            id,
            &ContainerRuntime::Docker,
            &runtime_id,
            pinned.as_bytes(),
        )
        .is_ok()
    );
    let replacement = "b".repeat(64);
    let incompatible = format!(
        "# Managed by HomeKhelper. Do not edit.\nExecStart=/usr/bin/docker start {replacement}\nExecStop=/usr/bin/docker stop --time 10 {replacement}\n"
    );
    assert!(
        validate_supervised_runtime_content(
            id,
            &ContainerRuntime::Docker,
            &runtime_id,
            incompatible.as_bytes(),
        )
        .is_err()
    );

    assert!(!should_restore_supervisor_after_failed_start(
        id,
        &ContainerRuntime::Docker,
        &replacement,
        &replacement,
        Some(pinned.as_bytes()),
    ));
    assert!(should_restore_supervisor_after_failed_start(
        id,
        &ContainerRuntime::Docker,
        &replacement,
        &runtime_id,
        Some(pinned.as_bytes()),
    ));
    assert!(should_restore_supervisor_after_failed_start(
        id,
        &ContainerRuntime::Docker,
        &replacement,
        &replacement,
        Some(legacy.as_bytes()),
    ));
    assert!(!should_restore_supervisor_after_failed_start(
        id,
        &ContainerRuntime::Docker,
        &replacement,
        &replacement,
        None,
    ));

    assert_eq!(
        container_supervisor_mount_units_for_existing_unit(
            id,
            &ContainerRuntime::Docker,
            Some(pinned.as_bytes()),
        )
        .unwrap(),
        Some(BTreeSet::new()),
        "a valid preexisting unit must remain supervised when the replacement has no managed mounts",
    );
    assert_eq!(
        container_supervisor_mount_units_for_existing_unit(id, &ContainerRuntime::Docker, None,)
            .unwrap(),
        None,
        "a workload without managed mounts and without an existing unit can use the runtime directly",
    );
    assert!(
        container_supervisor_mount_units_for_existing_unit(
            id,
            &ContainerRuntime::Docker,
            Some(b"[Service]\\nExecStart=/usr/bin/docker start unsafe\\n"),
        )
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn loaded_systemd_unit_must_start_the_exact_expected_runtime_id() {
    let id = "a".repeat(64);
    let loaded = format!(
        "{{ path=/usr/bin/podman ; argv[]=/usr/bin/podman start {id} ; ignore_errors=no ; }}\n"
    );
    assert!(validate_loaded_container_unit_target(&loaded, &ContainerRuntime::Podman, &id).is_ok());

    let replacement = "b".repeat(64);
    let wrong_identity = format!(
        "{{ path=/usr/bin/podman ; argv[]=/usr/bin/podman start {replacement} ; ignore_errors=no ; }}\n"
    );
    assert!(
        validate_loaded_container_unit_target(&wrong_identity, &ContainerRuntime::Podman, &id)
            .is_err()
    );
    assert!(
        validate_loaded_container_unit_target(&loaded, &ContainerRuntime::Docker, &id).is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn failed_supervisor_action_rolls_back_to_pinned_legacy_unit_and_keeps_dropins() {
    let id = "media-app";
    let runtime_id = "a".repeat(64);
    let service_path = PathBuf::from("/etc/systemd/system/homekhelper-container-media-app.service");
    let dropin_path = PathBuf::from(
        "/etc/systemd/system/mnt-homekhelper-storage-fast.mount.d/homekhelper-media-app.conf",
    );
    let original = vec![
        container_supervision::FileChange {
            path: service_path,
            content: Some(
                format!(
                    "# Managed by HomeKhelper. Do not edit.\n[Unit]\nBindsTo=mnt-homekhelper-storage-fast.mount\nAfter=mnt-homekhelper-storage-fast.mount\n[Service]\nExecStart=/usr/bin/podman start {id}\nExecStop=/usr/bin/podman stop --time 10 {id}\n"
                )
                .into_bytes(),
            ),
        },
        container_supervision::FileChange {
            path: dropin_path,
            content: Some(
                b"# existing managed mount link\n[Unit]\nWants=homekhelper-container-media-app.service\n"
                    .to_vec(),
            ),
        },
    ];
    let rollback = canonicalized_container_supervisor_snapshot(
        id,
        &ContainerRuntime::Podman,
        &runtime_id,
        &original,
    )
    .unwrap();
    let service = std::str::from_utf8(rollback[0].content.as_deref().unwrap()).unwrap();
    assert!(service.contains(&format!("ExecStart=/usr/bin/podman start {runtime_id}\n")));
    assert!(service.contains(&format!(
        "ExecStop=/usr/bin/podman stop --time 10 {runtime_id}\n"
    )));
    assert!(!service.contains(&format!("ExecStop=/usr/bin/podman stop --time 10 {id}\n")));
    assert_eq!(
        rollback[1], original[1],
        "pre-existing Wants drop-in is retained"
    );
}

#[test]
fn expected_runtime_identity_comparison_accepts_same_instance_and_rejects_replacement() {
    let expected = "a".repeat(64);
    assert!(verify_container_runtime_identity(&expected, &expected.to_ascii_uppercase()).is_ok());
    assert!(verify_container_runtime_identity(&expected, &"b".repeat(64)).is_err());
}

#[test]
fn runtime_name_alias_must_resolve_to_the_requested_stable_workload() {
    let labels = serde_json::json!({"io.homekhelper.workload-id":"media-app"});
    assert!(validate_container_runtime_workload_label(&labels, "media-app").is_ok());
    assert!(validate_container_runtime_workload_label(&labels, "other-app").is_err());
    assert!(
        validate_container_runtime_workload_label(&serde_json::json!({}), "media-app").is_err()
    );
}

#[test]
fn expected_container_runtime_state_rejects_stale_compose_plan() {
    assert!(
        validate_expected_container_running_state(&ContainerRuntimeState::Running, true,).is_ok()
    );
    assert!(
        validate_expected_container_running_state(&ContainerRuntimeState::Running, false,).is_err()
    );
    assert!(
        validate_expected_container_running_state(&ContainerRuntimeState::Stopped, false,).is_ok()
    );
    assert!(
        validate_expected_container_running_state(&ContainerRuntimeState::Stopped, true,).is_err()
    );
}

#[test]
fn stop_and_remove_presence_uses_full_identity_and_handles_absence() {
    let expected = "a".repeat(64);
    let present = target_presence_from_lookups(
        "media-app",
        Some(&expected),
        |_| panic!("a guarded mutation must not check presence by reusable name"),
        |runtime_id| runtime_id_list_contains(&expected, runtime_id),
    )
    .unwrap();
    assert!(present);
    let absent = target_presence_from_lookups(
        "media-app",
        Some(&expected),
        |_| panic!("a guarded mutation must not check presence by reusable name"),
        |_| runtime_id_list_contains(&"b".repeat(64), &expected),
    )
    .unwrap();
    assert!(!absent);
    let legacy_name_lookup = target_presence_from_lookups(
        "media-app",
        None,
        |name| Ok(name == "media-app"),
        |_| panic!("legacy lifecycle calls still use the logical name"),
    )
    .unwrap();
    assert!(legacy_name_lookup);
    assert!(runtime_id_list_contains("short-id", &expected).is_err());
}

#[test]
fn runtime_name_lookup_detects_alias_collisions_independently_of_workload_id() {
    let runtime_names = "media-stack-web\npublic-web\n";
    assert!(runtime_name_list_contains(runtime_names, "public-web"));
    assert!(!runtime_name_list_contains(
        runtime_names,
        "media-stack-api"
    ));
    assert!(!runtime_name_list_contains(runtime_names, "web"));
    assert_eq!(
        homekhelper_workload_label("media-stack-web").unwrap(),
        "io.homekhelper.workload-id=media-stack-web"
    );
    assert!(homekhelper_workload_label("../media-stack-web").is_err());
}

#[test]
fn network_lifecycle_targets_the_resolved_runtime_id_not_the_reusable_name() {
    let runtime_id = "a".repeat(64);
    assert_eq!(
        container_runtime_action_target("media-app", Some(&runtime_id)),
        runtime_id
    );
    assert_eq!(
        container_runtime_action_target("media-app", None),
        "media-app"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn podman_reply_eof_is_observed_before_restart_callback() {
    use std::io::Read;
    use std::sync::mpsc;

    let (mut helper, mut daemon) = UnixStream::pair().unwrap();
    let (reply_tx, reply_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut reply = Vec::new();
        daemon.read_to_end(&mut reply).unwrap();
        reply_tx.send(reply).unwrap();
    });

    let restarted = Cell::new(false);
    write_reply_then(&mut helper, &PrivilegedResponse::Applied, || {
        // A peer can observe the complete response and EOF only after the write half has
        // been shut down. The restart callback must run after that boundary.
        let reply = reply_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("helper reply EOF must precede restart");
        assert_eq!(reply, br#""applied""#);
        restarted.set(true);
    })
    .unwrap();

    reader.join().unwrap();
    assert!(restarted.get());
}

#[cfg(target_os = "linux")]
#[test]
fn podman_request_disconnect_still_finishes_prepared_transaction() {
    let (mut helper, daemon) = UnixStream::pair().unwrap();
    drop(daemon);
    let restarted = Cell::new(false);

    assert!(
        write_reply_then_or_restart(&mut helper, &PrivilegedResponse::Applied, || {
            restarted.set(true);
        })
        .is_err()
    );
    assert!(restarted.get());
}

#[cfg(target_os = "linux")]
fn test_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(target_os = "linux")]
fn write_test_fence_trust(path: &Path, signing_key: &ed25519_dalek::SigningKey) {
    use std::os::unix::fs::PermissionsExt;

    let public_key = test_hex(signing_key.verifying_key().as_bytes());
    fs::write(
        path,
        format!("{{\"threshold\":1,\"keys\":{{\"trusted-a\":\"{public_key}\"}}}}"),
    )
    .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(target_os = "linux")]
fn signed_test_fence_command(
    signing_key: &ed25519_dalek::SigningKey,
    node_id: &str,
    issued_at: u64,
    expires_at: u64,
) -> LibvirtFenceCommand {
    use ed25519_dalek::Signer;

    let claims = homekhelper_privileged::LibvirtFenceGrantClaims {
        version: 1,
        cluster_id: "cluster-a".into(),
        node_id: node_id.into(),
        authority_epoch: 2,
        operation_id: "transfer-2".into(),
        issued_at_unix_seconds: issued_at,
        expires_at_unix_seconds: expires_at,
    };
    let bytes = libvirt_grant_signing_bytes(&claims).unwrap();
    let signature = signing_key.sign(&bytes);
    LibvirtFenceCommand {
        cluster_id: claims.cluster_id.clone(),
        node_id: claims.node_id.clone(),
        authority_epoch: claims.authority_epoch,
        operation_id: claims.operation_id.clone(),
        grant: homekhelper_privileged::SignedLibvirtFenceGrant {
            claims,
            signatures: vec![homekhelper_privileged::LibvirtFenceGrantSignature {
                key_id: "trusted-a".into(),
                signature_hex: test_hex(&signature.to_bytes()),
            }],
        },
    }
}

#[cfg(target_os = "linux")]
#[test]
fn libvirt_grants_require_trusted_unexpired_signatures_bound_to_request() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-libvirt-grants-{nonce}"));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let trust = root.join("keys.json");
    let trusted_key = ed25519_dalek::SigningKey::from_bytes(&[21; 32]);
    let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[22; 32]);
    write_test_fence_trust(&trust, &trusted_key);
    let owner_uid = fs::metadata(&root).unwrap().uid();

    let valid = signed_test_fence_command(&trusted_key, "node-old", 1_000, 1_200);
    assert!(verify_libvirt_fence_grant_at(&valid, &trust, owner_uid, 1_100).is_ok());

    let mut tampered = valid.clone();
    tampered.grant.claims.operation_id = "transfer-tampered".into();
    tampered.operation_id = "transfer-tampered".into();
    assert!(verify_libvirt_fence_grant_at(&tampered, &trust, owner_uid, 1_100).is_err());

    let wrong_signer = signed_test_fence_command(&wrong_key, "node-old", 1_000, 1_200);
    assert!(verify_libvirt_fence_grant_at(&wrong_signer, &trust, owner_uid, 1_100).is_err());

    let expired = signed_test_fence_command(&trusted_key, "node-old", 900, 1_000);
    assert!(verify_libvirt_fence_grant_at(&expired, &trust, owner_uid, 1_001).is_err());

    let stale = signed_test_fence_command(&trusted_key, "node-old", 100, 500);
    assert!(verify_libvirt_fence_grant_at(&stale, &trust, owner_uid, 1_100).is_err());

    use ed25519_dalek::Signer;
    let quorum_key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
    let quorum_public = test_hex(quorum_key.verifying_key().as_bytes());
    let trusted_public = test_hex(trusted_key.verifying_key().as_bytes());
    fs::write(
        &trust,
        format!(
            "{{\"threshold\":2,\"keys\":{{\"trusted-a\":\"{trusted_public}\",\"trusted-b\":\"{quorum_public}\"}}}}"
        ),
    )
    .unwrap();
    fs::set_permissions(&trust, fs::Permissions::from_mode(0o600)).unwrap();
    let mut quorum_grant = valid.clone();
    let quorum_signature =
        quorum_key.sign(&libvirt_grant_signing_bytes(&valid.grant.claims).unwrap());
    quorum_grant
        .grant
        .signatures
        .push(homekhelper_privileged::LibvirtFenceGrantSignature {
            key_id: "trusted-b".into(),
            signature_hex: test_hex(&quorum_signature.to_bytes()),
        });
    assert!(verify_libvirt_fence_grant_at(&quorum_grant, &trust, owner_uid, 1_100).is_ok());
    quorum_grant.grant.signatures.pop();
    assert!(verify_libvirt_fence_grant_at(&quorum_grant, &trust, owner_uid, 1_100).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_libvirt_fence_receipts_restore_as_completed() {
    let ledger: LibvirtFenceLedger = serde_json::from_str(
        r#"{"fences":{"cluster-a:node-old":{"cluster_id":"cluster-a","node_id":"node-old","domain_uuid":"12345678-abcd-90ef-1234-567890abcdef","authority_epoch":4,"operation_id":"transfer-4"}}}"#,
    )
    .unwrap();

    assert_eq!(
        ledger.fences["cluster-a:node-old"].state,
        LibvirtFenceRecordState::Fenced
    );
}

#[cfg(target_os = "linux")]
#[test]
fn libvirt_fencing_recovers_pending_durable_intent_after_interrupted_stop() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-libvirt-fence-{nonce}"));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("config.json");
    let ledger = root.join("ledger.json");
    let lock = root.join("fencing.lock");
    let trust = root.join("keys.json");
    let virsh = root.join("virsh");
    let state = root.join("domain-state");
    let autostart = root.join("autostart-state");
    let log = root.join("virsh.log");
    let fail_once = root.join("fail-once");
    let domain_uuid = "12345678-abcd-90ef-1234-567890abcdef";
    let node_config =
        format!("{{\"clusters\":{{\"cluster-a\":{{\"node-old\":\"{domain_uuid}\"}}}}}}");
    fs::write(&config, node_config).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    write_test_fence_trust(&trust, &signing_key);
    fs::write(&state, "running\n").unwrap();
    fs::write(&autostart, "enable\n").unwrap();
    let script = format!(
        "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" = --connect ] && [ \"$2\" = qemu:///system ]\nshift 2\ncase \"$1\" in\n  autostart) [ \"$2\" = --disable ] && [ \"$3\" = '{domain_uuid}' ]; echo disable > '{}' ;;\n  domstate) [ \"$3\" = '{domain_uuid}' ]; if [ -e '{}' ]; then rm '{}'; exit 24; fi; cat '{}' ;;\n  destroy) [ \"$2\" = --domain ] && [ \"$3\" = '{domain_uuid}' ]; echo 'shut off' > '{}' ;;\n  dominfo) [ \"$2\" = --domain ] && [ \"$3\" = '{domain_uuid}' ]; printf 'Name: test\\nUUID: {domain_uuid}\\nAutostart: '; cat '{}' ;;\n  *) exit 23 ;;\nesac\n",
        log.display(),
        autostart.display(),
        fail_once.display(),
        fail_once.display(),
        state.display(),
        state.display(),
        autostart.display()
    );
    fs::write(&virsh, script).unwrap();
    fs::set_permissions(&virsh, fs::Permissions::from_mode(0o700)).unwrap();
    let owner_uid = fs::metadata(&root).unwrap().uid();
    let command = signed_test_fence_command(&signing_key, "node-old", 1_000, 1_200);
    let backend = LibvirtFenceBackend {
        config_path: &config,
        ledger_path: &ledger,
        lock_path: &lock,
        trust_path: &trust,
        virsh: &virsh,
        owner_uid,
        now_unix_seconds: 1_100,
    };

    let authority_check = LibvirtAuthorityCheckCommand {
        cluster_id: "cluster-a".into(),
        node_id: "node-old".into(),
        authority_epoch: 2,
    };
    check_libvirt_authority_with(&authority_check, &backend)
        .expect("running, autostart-enabled unfenced local VM may hold authority");
    fs::write(&fail_once, "fail next domstate query\n").unwrap();

    assert!(fence_libvirt_domain_with(&command, &backend).is_err());
    let pending_ledger: LibvirtFenceLedger =
        serde_json::from_slice(&fs::read(&ledger).unwrap()).unwrap();
    assert_eq!(
        pending_ledger
            .fences
            .get("cluster-a:node-old")
            .unwrap()
            .state,
        LibvirtFenceRecordState::Pending
    );
    assert!(verify_libvirt_fence_with(&command, &backend).is_err());
    assert!(check_libvirt_authority_with(&authority_check, &backend).is_err());

    // Retrying the exact signed operation completes the idempotent stop and advances the
    // already durable intent to a verified fence receipt.
    let receipt = fence_libvirt_domain_with(&command, &backend).unwrap();
    assert_eq!(receipt.domain_uuid, domain_uuid);
    assert_eq!(fs::read_to_string(&state).unwrap().trim(), "shut off");
    assert_eq!(fs::read_to_string(&autostart).unwrap().trim(), "disable");
    assert!(ledger.exists());
    let committed_ledger: LibvirtFenceLedger =
        serde_json::from_slice(&fs::read(&ledger).unwrap()).unwrap();
    assert_eq!(
        committed_ledger
            .fences
            .get("cluster-a:node-old")
            .unwrap()
            .state,
        LibvirtFenceRecordState::Fenced
    );
    assert_eq!(
        verify_libvirt_fence_with(&command, &backend).unwrap(),
        receipt
    );
    assert!(check_libvirt_authority_with(&authority_check, &backend).is_err());
    let calls = fs::read_to_string(&log).unwrap();
    assert!(calls.contains("--connect qemu:///system autostart --disable"));
    assert!(calls.contains("--connect qemu:///system destroy --domain"));
    assert!(calls.contains("--connect qemu:///system dominfo --domain"));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn libvirt_fencing_fails_closed_on_stale_epochs_locked_state_and_unallowlisted_nodes() {
    use std::os::unix::fs::PermissionsExt;

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-libvirt-deny-{nonce}"));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("config.json");
    let ledger = root.join("ledger.json");
    let lock = root.join("fencing.lock");
    let trust = root.join("keys.json");
    let virsh = root.join("virsh");
    let domain_uuid = "12345678-abcd-90ef-1234-567890abcdef";
    fs::write(
        &config,
        format!("{{\"clusters\":{{\"cluster-a\":{{\"node-old\":\"{domain_uuid}\"}}}}}}"),
    )
    .unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    write_test_fence_trust(&trust, &signing_key);
    // The fake provider refuses every command. These cases must be rejected before it runs.
    fs::write(&virsh, "#!/bin/sh\nexit 99\n").unwrap();
    fs::set_permissions(&virsh, fs::Permissions::from_mode(0o700)).unwrap();
    let owner_uid = fs::metadata(&root).unwrap().uid();
    let command = signed_test_fence_command(&signing_key, "node-other", 1_000, 1_200);
    let backend = LibvirtFenceBackend {
        config_path: &config,
        ledger_path: &ledger,
        lock_path: &lock,
        trust_path: &trust,
        virsh: &virsh,
        owner_uid,
        now_unix_seconds: 1_100,
    };
    assert!(fence_libvirt_domain_with(&command, &backend).is_err());
    assert!(!ledger.exists());
    fs::write(&lock, "stale lock\n").unwrap();
    assert!(fence_libvirt_domain_with(&command, &backend).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn named_tpm_credential_rejects_untrusted_names_before_spawning() {
    assert!(systemd_creds_tpm_named("encrypt", b"x", 4096, "../credential").is_err());
    assert!(systemd_creds_tpm_named("run", b"x", 4096, "homekhelper-luks-data").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn boot_unlock_provision_command_validates_on_linux() {
    let command = LuksBootUnlockProvisionCommand {
        id: "archive".into(),
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        mapper: "hkh-vdb".into(),
        secret_key: "archive-key".into(),
        key: LuksKeyMaterial(b"correct horse".to_vec()),
        mount: StorageMountCommand {
            id: "archive".into(),
            filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
            filesystem: ManagedStorageFilesystem::Btrfs,
        },
        confirmation: "ENABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT archive".into(),
    };
    assert!(command.validate().is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn md_raid_live_preflight_rejects_occupied_or_non_disk_members() {
    let safe = MdRaidDeviceFacts {
        device_type: "disk".into(),
        read_only: false,
        has_children: false,
        has_mounts: false,
        filesystem: None,
        partition_table: None,
        has_holders: false,
    };
    assert!(validate_md_raid_member_facts(&safe).is_ok());

    let mut invalid = safe.clone();
    invalid.device_type = "part".into();
    assert!(validate_md_raid_member_facts(&invalid).is_err());
    invalid = safe.clone();
    invalid.read_only = true;
    assert!(validate_md_raid_member_facts(&invalid).is_err());
    invalid = safe.clone();
    invalid.has_children = true;
    assert!(validate_md_raid_member_facts(&invalid).is_err());
    invalid = safe.clone();
    invalid.has_mounts = true;
    assert!(validate_md_raid_member_facts(&invalid).is_err());
    invalid = safe.clone();
    invalid.filesystem = Some("ext4".into());
    assert!(validate_md_raid_member_facts(&invalid).is_err());
    invalid = safe.clone();
    invalid.partition_table = Some("gpt".into());
    assert!(validate_md_raid_member_facts(&invalid).is_err());
    invalid = safe;
    invalid.has_holders = true;
    assert!(validate_md_raid_member_facts(&invalid).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn md_raid_assembly_preflight_allows_only_unmounted_verified_members() {
    let raid_member = MdRaidDeviceFacts {
        device_type: "disk".into(),
        read_only: false,
        has_children: false,
        has_mounts: false,
        filesystem: Some("linux_raid_member".into()),
        partition_table: None,
        has_holders: false,
    };
    assert!(validate_md_raid_assembly_member_facts(&raid_member).is_ok());

    let mut invalid = raid_member.clone();
    invalid.filesystem = Some("ext4".into());
    assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
    invalid = raid_member.clone();
    invalid.has_mounts = true;
    assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
    invalid = raid_member.clone();
    invalid.has_holders = true;
    assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
    invalid = raid_member;
    invalid.has_children = true;
    assert!(validate_md_raid_assembly_member_facts(&invalid).is_err());
    assert!(validate_md_raid_target_inactive(false, false).is_ok());
    assert!(validate_md_raid_target_inactive(true, false).is_err());
    assert!(validate_md_raid_target_inactive(false, true).is_err());
}

#[test]
fn retryable_container_lifecycle_actions_only_accept_their_converged_state() {
    assert!(container_action_already_satisfied(
        &ContainerAction::Start,
        true,
        true
    ));
    assert!(!container_action_already_satisfied(
        &ContainerAction::Start,
        true,
        false
    ));
    assert!(!container_action_already_satisfied(
        &ContainerAction::Start,
        false,
        false
    ));

    assert!(container_action_already_satisfied(
        &ContainerAction::Stop,
        false,
        false
    ));
    assert!(container_action_already_satisfied(
        &ContainerAction::Stop,
        true,
        false
    ));
    assert!(!container_action_already_satisfied(
        &ContainerAction::Stop,
        true,
        true
    ));

    assert!(container_action_already_satisfied(
        &ContainerAction::Remove,
        false,
        false
    ));
    assert!(!container_action_already_satisfied(
        &ContainerAction::Remove,
        true,
        false
    ));
    assert!(!container_action_already_satisfied(
        &ContainerAction::Create,
        true,
        true
    ));
    assert!(!container_action_already_satisfied(
        &ContainerAction::Rename,
        false,
        false
    ));
}

#[test]
fn container_network_ownership_requires_the_homekhelper_label() {
    assert_eq!(
        homekhelper_network_create_arguments("media-private"),
        [
            "network",
            "create",
            "--label",
            "io.homekhelper.managed=true",
            "media-private"
        ]
    );
    assert!(
        parse_homekhelper_managed_network_labels(br#"{"io.homekhelper.managed":"true"}"#).unwrap()
    );
    assert!(
        !parse_homekhelper_managed_network_labels(br#"{"io.homekhelper.managed":"false"}"#)
            .unwrap()
    );
    assert!(
        !parse_homekhelper_managed_network_labels(br#"{"com.example.owner":"homekhelper"}"#)
            .unwrap()
    );
    assert!(!parse_homekhelper_managed_network_labels(b"null").unwrap());
    assert!(parse_homekhelper_managed_network_labels(b"[]").is_err());
    assert!(parse_homekhelper_managed_network_labels(b"not-json").is_err());
}

#[test]
fn managed_directory_traverse_acl_allows_only_the_service_user_execute_bit() {
    let valid = "user::rwx\nuser:991:--x\ngroup::---\nmask::--x\nother::---\n";
    assert!(managed_directory_acl_is_only_homekhelper_traverse(
        valid, "991"
    ));
    assert!(!managed_directory_acl_is_only_homekhelper_traverse(
        valid, "992"
    ));
    assert!(!managed_directory_acl_is_only_homekhelper_traverse(
        &valid.replace("user:991:--x", "user:991:r-x"),
        "991"
    ));
    assert!(!managed_directory_acl_is_only_homekhelper_traverse(
        &valid.replace("group::---", "group:1000:--x\ngroup::---"),
        "991"
    ));
}

#[test]
fn openvscode_inspection_accepts_only_exact_docker_or_podman_names() {
    let expected = "hk-openvscode-12345678-1234-4234-8234-123456789abc";

    assert!(openvscode_inspected_name_matches(expected, expected));
    assert!(openvscode_inspected_name_matches(
        &format!("/{expected}"),
        expected
    ));
    assert!(!openvscode_inspected_name_matches(
        &format!("{expected}-attacker"),
        expected
    ));
    assert!(!openvscode_inspected_name_matches(
        &format!("{expected}/attacker"),
        expected
    ));
    assert!(!openvscode_inspected_name_matches(
        &format!("//{expected}"),
        expected
    ));
    assert!(!openvscode_inspected_name_matches(
        "hk-openvscode-other",
        expected
    ));
}

#[test]
fn openvscode_runtime_error_diagnostics_are_bounded_and_redacted() {
    let input = format!(
        "denied password=hunter2 Authorization: Bearer supersecret api_key=abc \"private_key\":\"private-secret\" SSH_KEY=ssh-secret client_secret:client-secret {}",
        "x".repeat(2048)
    );
    let output = redact_openvscode_diagnostic(&input);

    assert!(output.contains("password=<redacted>"));
    assert!(output.contains("Authorization: Bearer <redacted>"));
    assert!(output.contains("api_key=<redacted>"));
    assert!(output.contains("\"private_key\":<redacted>"));
    assert!(output.contains("SSH_KEY=<redacted>"));
    assert!(output.contains("client_secret:<redacted>"));
    assert!(!output.contains("hunter2"));
    assert!(!output.contains("supersecret"));
    assert!(!output.contains("abc"));
    assert!(!output.contains("private-secret"));
    assert!(!output.contains("ssh-secret"));
    assert!(!output.contains("client-secret"));
    assert!(output.chars().count() <= 1024);
}

#[test]
fn samba_removal_lookup_fails_closed_on_passdb_errors_and_truncation() {
    let listing = BoundedCapture {
        bytes: b"family:1000:Family\nfamily-friend:1001:Friend\n".to_vec(),
        exceeded: false,
    };

    assert!(samba_account_exists_in_listing(true, &listing, "family").unwrap());
    assert!(!samba_account_exists_in_listing(true, &listing, "famil").unwrap());
    assert!(!samba_account_exists_in_listing(true, &listing, "missing").unwrap());
    assert!(samba_account_exists_in_listing(false, &listing, "family").is_err());

    let truncated = BoundedCapture {
        bytes: listing.bytes.clone(),
        exceeded: true,
    };
    assert!(samba_account_exists_in_listing(true, &truncated, "family").is_err());
}

#[test]
fn samba_account_batch_checks_every_unix_user_before_mutating_passdb() {
    let accounts = vec![
        SambaAccountApply {
            username: "family".into(),
            password: "one-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
        SambaAccountApply {
            username: "guest".into(),
            password: "another-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
    ];
    let mut checked = Vec::new();
    let mut applied = Vec::new();

    let result = apply_samba_accounts_transactionally(
        &accounts,
        |username| {
            checked.push(username.to_owned());
            Ok(username == "family")
        },
        |_| panic!("passdb must not be inspected after Unix preflight failed"),
        |account, _| {
            applied.push(account.username.clone());
            Ok(())
        },
        |_, _| Ok(()),
    );

    assert!(result.is_err());
    assert_eq!(checked, ["family", "guest"]);
    assert!(applied.is_empty());
}

#[test]
fn samba_account_batch_applies_only_after_all_unix_users_are_present() {
    let accounts = vec![
        SambaAccountApply {
            username: "family".into(),
            password: "one-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
        SambaAccountApply {
            username: "guest".into(),
            password: "another-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
    ];
    let mut checked = Vec::new();
    let mut applied = Vec::new();

    apply_samba_accounts_transactionally(
        &accounts,
        |username| {
            checked.push(username.to_owned());
            Ok(true)
        },
        |_| Ok(false),
        |account, existed| {
            assert!(!existed);
            applied.push(account.username.clone());
            Ok(())
        },
        |_, _| Ok(()),
    )
    .unwrap();

    assert_eq!(checked, ["family", "guest"]);
    assert_eq!(applied, ["family", "guest"]);
}

#[test]
fn samba_batch_restores_prior_new_accounts_when_a_later_apply_fails() {
    let accounts = vec![
        SambaAccountApply {
            username: "family".into(),
            password: "one-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
        SambaAccountApply {
            username: "guest".into(),
            password: "another-secret".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
    ];
    let passdb = std::cell::RefCell::new(std::collections::BTreeMap::<String, String>::new());
    let mut rollback_order = Vec::new();

    let result = apply_samba_accounts_transactionally(
        &accounts,
        |_| Ok(true),
        |username| Ok(passdb.borrow().contains_key(username)),
        |account, existed| {
            assert!(!existed);
            if account.username == "guest" {
                bail!("injected failure while applying second account")
            }
            passdb
                .borrow_mut()
                .insert(account.username.clone(), account.password.clone());
            Ok(())
        },
        |account, existed| {
            assert!(!existed);
            rollback_order.push(account.username.clone());
            passdb.borrow_mut().remove(&account.username);
            Ok(())
        },
    );

    assert!(result.is_err());
    assert_eq!(rollback_order, ["family"]);
    assert!(passdb.borrow().is_empty());
}

#[test]
fn samba_batch_preflights_passdb_and_rolls_back_in_reverse_order() {
    let accounts = vec![
        SambaAccountApply {
            username: "first".into(),
            password: "next-first".into(),
            previous_password: Some("old-first".into()),
            enabled: true,
            previous_enabled: Some(true),
        },
        SambaAccountApply {
            username: "second".into(),
            password: "next-second".into(),
            previous_password: Some("old-second".into()),
            enabled: false,
            previous_enabled: Some(true),
        },
        SambaAccountApply {
            username: "third".into(),
            password: "next-third".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
    ];
    let passdb = std::cell::RefCell::new(std::collections::BTreeMap::from([
        ("first".to_owned(), "old-first".to_owned()),
        ("second".to_owned(), "old-second".to_owned()),
    ]));
    let mut checked_users = Vec::new();
    let mut checked_passdb = Vec::new();
    let mut rollback_order = Vec::new();

    let result = apply_samba_accounts_transactionally(
        &accounts,
        |username| {
            checked_users.push(username.to_owned());
            Ok(true)
        },
        |username| {
            checked_passdb.push(username.to_owned());
            Ok(passdb.borrow().contains_key(username))
        },
        |account, existed| {
            assert_eq!(existed, account.previous_password.is_some());
            if account.username == "third" {
                bail!("injected later apply failure")
            }
            passdb
                .borrow_mut()
                .insert(account.username.clone(), account.password.clone());
            Ok(())
        },
        |account, existed| {
            rollback_order.push(account.username.clone());
            if existed {
                passdb.borrow_mut().insert(
                    account.username.clone(),
                    account.previous_password.clone().unwrap(),
                );
            } else {
                passdb.borrow_mut().remove(&account.username);
            }
            Ok(())
        },
    );

    assert!(result.is_err());
    assert_eq!(checked_users, ["first", "second", "third"]);
    assert_eq!(checked_passdb, ["first", "second", "third"]);
    assert_eq!(rollback_order, ["second", "first"]);
    assert_eq!(passdb.borrow()["first"], "old-first");
    assert_eq!(passdb.borrow()["second"], "old-second");
}

#[test]
fn samba_batch_reports_rollback_failure_without_exposing_passwords() {
    let accounts = vec![
        SambaAccountApply {
            username: "first".into(),
            password: "new-secret-first".into(),
            previous_password: Some("old-secret-first".into()),
            enabled: true,
            previous_enabled: Some(true),
        },
        SambaAccountApply {
            username: "second".into(),
            password: "new-secret-second".into(),
            previous_password: None,
            enabled: true,
            previous_enabled: None,
        },
    ];

    let error = apply_samba_accounts_transactionally(
        &accounts,
        |_| Ok(true),
        |username| Ok(username == "first"),
        |account, _| {
            if account.username == "second" {
                bail!("injected apply failure")
            }
            Ok(())
        },
        |_, _| bail!("injected restore failure"),
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("rollback also failed"));
    assert!(error.contains("first: injected restore failure"));
    assert!(!error.contains("new-secret"));
    assert!(!error.contains("old-secret"));
}

#[test]
fn samba_new_account_is_removed_when_service_reload_fails() {
    let account = SambaAccountApply {
        username: "family".into(),
        password: "new-secret".into(),
        previous_password: None,
        enabled: true,
        previous_enabled: None,
    };
    let passdb = std::cell::RefCell::new(None::<String>);
    let reloads = Cell::new(0);
    let removes = Cell::new(0);

    let result = apply_samba_account_with_compensation(
        &account,
        false,
        |password, is_new| {
            assert!(is_new);
            *passdb.borrow_mut() = Some(password.to_owned());
            Ok(())
        },
        |_| Ok(()),
        || {
            let count = reloads.get() + 1;
            reloads.set(count);
            if count == 1 {
                bail!("injected smbd reload failure")
            }
            Ok(())
        },
        || {
            remove_new_samba_account_if_present(
                "family",
                |_| Ok(passdb.borrow().is_some()),
                |_| {
                    removes.set(removes.get() + 1);
                    *passdb.borrow_mut() = None;
                    Ok(())
                },
            )
        },
    );

    assert!(result.is_err());
    assert_eq!(*passdb.borrow(), None);
    assert_eq!(removes.get(), 1);
    assert_eq!(reloads.get(), 2);
}

#[test]
fn samba_password_failure_before_passdb_creation_skips_removal_and_reload() {
    let account = SambaAccountApply {
        username: "family".into(),
        password: "new-secret".into(),
        previous_password: None,
        enabled: true,
        previous_enabled: None,
    };
    let removals = Cell::new(0);
    let reloads = Cell::new(0);

    let result = apply_samba_account_with_compensation(
        &account,
        false,
        |_, is_new| {
            assert!(is_new);
            bail!("injected smbpasswd failure before passdb creation")
        },
        |_| panic!("account enable should not run after password creation failed"),
        || {
            reloads.set(reloads.get() + 1);
            Ok(())
        },
        || {
            remove_new_samba_account_if_present(
                "family",
                |_| Ok(false),
                |_| {
                    removals.set(removals.get() + 1);
                    Ok(())
                },
            )
        },
    );

    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("injected smbpasswd failure before passdb creation"));
    assert_eq!(removals.get(), 0);
    assert_eq!(reloads.get(), 0);
}

#[test]
fn samba_rotation_restores_prior_secret_and_enabled_state_after_reload_failure() {
    let account = SambaAccountApply {
        username: "family".into(),
        password: "new-secret".into(),
        previous_password: Some("old-secret".into()),
        enabled: false,
        previous_enabled: Some(true),
    };
    let passdb = std::cell::RefCell::new("old-secret".to_owned());
    let enabled = Cell::new(true);
    let reloads = Cell::new(0);

    let result = apply_samba_account_with_compensation(
        &account,
        true,
        |password, is_new| {
            assert!(!is_new);
            *passdb.borrow_mut() = password.to_owned();
            Ok(())
        },
        |state| {
            enabled.set(state);
            Ok(())
        },
        || {
            let count = reloads.get() + 1;
            reloads.set(count);
            if count == 1 {
                bail!("injected smbd reload failure")
            }
            Ok(())
        },
        || unreachable!("existing identities are restored, not removed"),
    );

    assert!(result.is_err());
    assert_eq!(*passdb.borrow(), "old-secret");
    assert!(enabled.get());
    assert_eq!(reloads.get(), 2);
}

#[test]
fn samba_disable_compensates_after_service_reload_failure() {
    let enabled = Cell::new(true);
    let reloads = Cell::new(0);
    let result = set_samba_account_enabled_with_compensation(
        true,
        false,
        |state| {
            enabled.set(state);
            Ok(())
        },
        || {
            let count = reloads.get() + 1;
            reloads.set(count);
            if count == 1 {
                bail!("injected smbd reload failure")
            }
            Ok(())
        },
    );
    assert!(result.is_err());
    assert!(enabled.get());
    assert_eq!(reloads.get(), 2);
}

#[test]
fn container_runtime_child_is_killed_and_reaped_after_timeout() {
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();

    let error = wait_for_child_with_timeout(
        &mut child,
        Duration::from_millis(50),
        "test container runtime command",
    )
    .unwrap_err();

    assert!(format!("{error:#}").contains("timed out after 0.050 seconds"));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(
        child.try_wait().unwrap().is_some(),
        "timed-out child was not reaped"
    );
}

#[test]
fn stalled_samba_account_command_is_killed_before_the_client_deadline() {
    let mut child = system_command("/bin/sleep")
        .arg("30")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();

    let error = wait_for_child_with_timeout(
        &mut child,
        SAMBA_ACCOUNT_COMMAND_TIMEOUT,
        "Samba account command",
    )
    .unwrap_err();

    assert!(format!("{error:#}").contains("Samba account command timed out"));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        child.try_wait().unwrap().is_some(),
        "timed-out Samba command was not reaped"
    );
}

#[test]
fn stalled_samba_service_command_is_bounded() {
    let mut command = system_command("/bin/sleep");
    command.arg("30");
    let started = Instant::now();

    let error = run_samba_command(&mut command, "Samba reload").unwrap_err();

    assert!(format!("{error:#}").contains("Samba reload timed out"));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn container_action_timeouts_allow_image_pulls_longer_than_local_queries() {
    assert!(
        homekhelper_privileged::container_action_timeout(&ContainerAction::PullImage)
            > homekhelper_privileged::container_action_timeout(&ContainerAction::List)
    );
    assert_eq!(
        homekhelper_privileged::container_action_timeout(&ContainerAction::List),
        Duration::from_secs(30)
    );
}

#[test]
fn managed_container_operation_lock_serializes_same_id_without_blocking_other_ids() {
    let parent = std::env::temp_dir().join(format!(
        "homekhelper-volume-lock-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&parent).unwrap();

    let held = managed_container_operation_lock_at(&parent, "media-app").unwrap();
    let unrelated = managed_container_operation_lock_at(&parent, "other-app").unwrap();
    drop(unrelated);

    let worker_parent = parent.clone();
    let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
    let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        waiting_tx.send(()).unwrap();
        let lock = managed_container_operation_lock_at(&worker_parent, "media-app").unwrap();
        acquired_tx.send(()).unwrap();
        drop(lock);
    });
    waiting_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(acquired_rx.recv_timeout(Duration::from_millis(50)).is_err());
    drop(held);
    acquired_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    worker.join().unwrap();

    assert!(managed_container_operation_lock_at(&parent, "../outside").is_err());
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn storage_topology_changes_serialize_with_workload_root_registration() {
    let parent = std::env::temp_dir().join(format!(
        "homekhelper-volume-root-lock-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&parent).unwrap();
    // Test through the same lock helper used by mount/unmount while matching the current
    // test runner's directory owner; production supplies UID 0 for the root-owned registry.
    let owner = fs::symlink_metadata(&parent).unwrap().uid();

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (created_tx, created_rx) = std::sync::mpsc::channel();
    let worker = with_managed_storage_topology_lock_at(&parent, owner, || {
        let worker_parent = parent.clone();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            with_container_volume_registry_lock_at(&worker_parent, owner, || {
                created_tx.send(()).unwrap();
                Ok(())
            })
            .unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(created_rx.recv_timeout(Duration::from_millis(50)).is_err());
        Ok(worker)
    })
    .unwrap();

    worker.join().unwrap();
    created_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn stopped_rollback_container_start_cannot_mutate_source_during_copy() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-copy-lock-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let lock_root = root.join("locks");
    fs::create_dir_all(&lock_root).unwrap();
    let source = root.join("source");
    let destination = root.join("destination");
    fs::write(&source, "stable source snapshot").unwrap();

    let copy_locks = managed_container_operation_locks_at(
        &lock_root,
        &["media-app", "hk-rb-0123456789abcdef01234567"],
    )
    .unwrap();
    let worker_lock_root = lock_root.clone();
    let worker_source = source.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let start_worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let _start_lock = managed_container_operation_locks_at(
            &worker_lock_root,
            &["hk-rb-0123456789abcdef01234567"],
        )
        .unwrap();
        fs::write(worker_source, "late concurrent write").unwrap();
        started_tx.send(()).unwrap();
    });
    ready_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(started_rx.recv_timeout(Duration::from_millis(50)).is_err());
    fs::write(&destination, fs::read(&source).unwrap()).unwrap();
    assert_eq!(
        fs::read_to_string(&source).unwrap(),
        "stable source snapshot"
    );
    assert_eq!(
        fs::read_to_string(&destination).unwrap(),
        "stable source snapshot"
    );
    drop(copy_locks);
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    start_worker.join().unwrap();
    assert_eq!(
        fs::read_to_string(&source).unwrap(),
        "late concurrent write"
    );
    assert_eq!(
        fs::read_to_string(&destination).unwrap(),
        "stable source snapshot",
        "the simulated concurrent start cannot alter the copied source snapshot"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn shared_volume_copy_holds_stack_lock_against_sibling_start() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-shared-volume-copy-lock-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let lock_root = root.join("locks");
    fs::create_dir_all(&lock_root).unwrap();
    let source = root.join("shared-volume");
    let destination = root.join("copied-volume");
    fs::write(&source, "stable shared source").unwrap();

    let copy_ids = managed_volume_operation_ids("media-web", Some("media-stack"));
    let copy_locks = managed_container_operation_locks_at(&lock_root, &copy_ids).unwrap();
    let worker_lock_root = lock_root.clone();
    let worker_source = source.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let sibling_start = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let _scope_lock =
            managed_container_operation_locks_at(&worker_lock_root, &["media-stack"]).unwrap();
        fs::write(worker_source, "late sibling write").unwrap();
        started_tx.send(()).unwrap();
    });
    ready_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(started_rx.recv_timeout(Duration::from_millis(50)).is_err());

    fs::write(&destination, fs::read(&source).unwrap()).unwrap();
    assert_eq!(
        fs::read_to_string(&destination).unwrap(),
        "stable shared source"
    );
    drop(copy_locks);
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    sibling_start.join().unwrap();
    assert_eq!(fs::read_to_string(&source).unwrap(), "late sibling write");
    assert_eq!(
        fs::read_to_string(&destination).unwrap(),
        "stable shared source"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn shared_volume_copy_retry_requires_a_fresh_consumer_quiescence_check() {
    let source = Path::new("/managed/.homekhelper-shared/media-stack/database");
    let mut inspected_source = None;
    let result = ensure_managed_volume_copy_source_quiescent(Some("media-stack"), source, |path| {
        inspected_source = Some(path.to_path_buf());
        bail!("a running container still uses this shared Compose volume")
    });
    assert!(result.is_err());
    assert_eq!(inspected_source.as_deref(), Some(source));

    let mut inspected_private_source = false;
    ensure_managed_volume_copy_source_quiescent(None, source, |_| {
        inspected_private_source = true;
        Ok(())
    })
    .unwrap();
    assert!(!inspected_private_source);
}

#[test]
fn managed_volume_source_mount_and_runtime_state_detect_nested_bind_mounts() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-mount-check-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    let expected = root.join("app").join("config");
    fs::create_dir_all(&expected).unwrap();
    let other = root.join("other");
    fs::create_dir_all(&other).unwrap();

    let matching_mount = serde_json::json!([{"Source": expected.to_string_lossy()}]);
    let other_mount = serde_json::json!([{"Source": other.to_string_lossy()}]);
    let parent_mount = serde_json::json!([{"Source": root.join("app").to_string_lossy()}]);
    let child_mount = serde_json::json!([{"Source": expected.join("nested").to_string_lossy()}]);
    assert!(
        container_runtime_mounts_include_source(&matching_mount.to_string(), &expected).unwrap()
    );
    assert!(
        container_runtime_mounts_include_source(&parent_mount.to_string(), &expected).unwrap(),
        "a parent bind mount can still write into the managed volume"
    );
    assert!(
        container_runtime_mounts_include_source(&child_mount.to_string(), &expected).unwrap(),
        "a child bind mount can still write into part of the managed volume"
    );
    assert!(!container_runtime_mounts_include_source(&other_mount.to_string(), &expected).unwrap());
    assert!(!container_runtime_mounts_include_source("null", &expected).unwrap());
    assert!(container_runtime_mounts_include_source("not-json", &expected).is_err());

    assert!(parse_container_runtime_running_state("true\n").unwrap());
    assert!(!parse_container_runtime_running_state("false\n").unwrap());
    assert!(parse_container_runtime_running_state("unknown").is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_mount_inventory_detects_parent_and_child_bind_mounts() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-mount-overlap-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let volume = root.join("app-a").join("config");
    fs::create_dir_all(&volume).unwrap();
    let nested_path = volume.join("future-subdirectory").join("data");
    let nested_mount = serde_json::json!([{
        "Source": nested_path.to_string_lossy()
    }]);
    let parent_mount = serde_json::json!([{
        "Source": root.to_string_lossy()
    }]);
    let sibling_mount = serde_json::json!([{
        "Source": root.join("other-app").join("config").to_string_lossy()
    }]);

    assert!(
        container_runtime_mounts_overlap_source(&nested_mount.to_string(), &volume).unwrap(),
        "a bind mount below the volume still uses data in the volume"
    );
    assert!(
        container_runtime_mounts_overlap_source(&parent_mount.to_string(), &volume).unwrap(),
        "a bind mount of a parent exposes the managed volume"
    );
    assert!(!container_runtime_mounts_overlap_source(&sibling_mount.to_string(), &volume).unwrap());
    assert!(container_runtime_mounts_overlap_source("not-json", &volume).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_mount_inventory_normalizes_missing_dotdot_suffix() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-mount-dotdot-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let expected = root.join("managed/app/config");
    fs::create_dir_all(&expected).unwrap();

    // A stopped runtime can retain a bind source whose directory was removed. The path is
    // syntactically `.../missing/../managed/...`, so appending a missing suffix without
    // normalization makes it appear unrelated even though recreating it resolves into the
    // selected managed volume.
    let stale_source = root.join("missing/../managed/app/config/recreated");
    assert!(
        container_runtime_mounts_overlap_source(
            &serde_json::json!([{"Source": stale_source.to_string_lossy()}]).to_string(),
            &expected,
        )
        .unwrap(),
        "a missing runtime source that normalizes into the managed volume must block purge"
    );

    let unrelated = root.join("unrelated");
    assert!(
        !container_runtime_mounts_overlap_source(
            &serde_json::json!([{"Source": unrelated.to_string_lossy()}]).to_string(),
            &expected,
        )
        .unwrap(),
        "normalizing a missing bind source must not claim an unrelated path"
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_retirement_allows_a_live_workload_only_after_it_leaves_the_source() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-retirement-mount-check-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let source = root.join("old-root/app/config");
    let target = root.join("new-root/app/config");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();

    let target_only = serde_json::json!([{"Source":target.to_string_lossy()}]).to_string();
    assert!(
        validate_managed_volume_retirement_mount_state(true, Some(&target_only), &source,).is_ok()
    );

    let still_on_source = serde_json::json!([{"Source":source.to_string_lossy()}]).to_string();
    let error =
        validate_managed_volume_retirement_mount_state(true, Some(&still_on_source), &source)
            .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("still mounts the old managed volume")
    );

    assert!(validate_managed_volume_retirement_mount_state(false, None, &source).is_ok());
    assert!(validate_managed_volume_retirement_mount_state(true, None, &source).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn workload_start_revalidates_only_managed_bind_mounts() {
    let default_root = PathBuf::from(DEFAULT_CONTAINER_VOLUME_ROOT);
    let removable_root = PathBuf::from("/mnt/archive/.homekhelper/containers");
    let roots = BTreeMap::from([
        ("default".to_owned(), default_root.clone()),
        ("archive".to_owned(), removable_root.clone()),
    ]);
    let output = serde_json::json!([
        {
            "Type": "bind",
            "Source": removable_root.join("media").join("library").to_string_lossy()
        },
        {
            "Type": "bind",
            "Source": "/srv/shared/config"
        },
        {
            "Type": "volume",
            "Source": "/var/lib/docker/volumes/anonymous/_data"
        }
    ]);
    let mut checked = Vec::new();
    let used_roots =
        managed_container_mount_paths_for_start(&output.to_string(), &roots, |root_id, source| {
            let root = roots.get(root_id).expect("registered managed root");
            checked.push((
                root_id.to_owned(),
                managed_volume_mount_identity(root, source)?,
            ));
            Ok(())
        })
        .unwrap();
    assert_eq!(used_roots, BTreeSet::from(["archive".to_owned()]));
    assert_eq!(
        checked,
        [("archive".to_owned(), ("media".into(), "library".into()))]
    );

    let invalid = serde_json::json!([{
        "Type": "bind",
        "Source": removable_root.join("media").to_string_lossy()
    }]);
    assert!(
        managed_container_mount_paths_for_start(&invalid.to_string(), &roots, |root_id, source| {
            managed_volume_mount_identity(roots.get(root_id).unwrap(), source).map(|_| ())
        })
        .is_err()
    );

    let default_mount = serde_json::json!([{
        "Type": "bind",
        "Source": default_root.join("media").join("config").to_string_lossy()
    }]);
    assert_eq!(
        managed_container_mount_paths_for_start(
            &default_mount.to_string(),
            &roots,
            |root_id, source| {
                managed_volume_mount_identity(roots.get(root_id).unwrap(), source).map(|_| ())
            }
        )
        .unwrap(),
        BTreeSet::from(["default".to_owned()])
    );

    let unknown_mount_type = serde_json::json!([{
        "Source": default_root.join("media").join("config").to_string_lossy()
    }]);
    assert!(
        managed_container_mount_paths_for_start(
            &unknown_mount_type.to_string(),
            &roots,
            |_, _| Ok(())
        )
        .is_err()
    );
    assert!(managed_container_mount_paths_for_start("not-json", &roots, |_, _| Ok(())).is_err());
}

struct FakeSnapshotContainer {
    running: std::cell::Cell<bool>,
    exit_code: i32,
    calls: std::cell::RefCell<Vec<&'static str>>,
}

impl SnapshotContainerControl for FakeSnapshotContainer {
    fn is_running(&self) -> Result<bool> {
        self.calls.borrow_mut().push("inspect");
        Ok(self.running.get())
    }

    fn stop_gracefully(&self) -> Result<()> {
        self.calls.borrow_mut().push("stop");
        self.running.set(false);
        Ok(())
    }

    fn last_exit_code(&self) -> Result<i32> {
        self.calls.borrow_mut().push("exit_code");
        Ok(self.exit_code)
    }

    fn start(&self) -> Result<()> {
        self.calls.borrow_mut().push("start");
        self.running.set(true);
        Ok(())
    }
}

fn fake_snapshot_container(running: bool, exit_code: i32) -> FakeSnapshotContainer {
    FakeSnapshotContainer {
        running: std::cell::Cell::new(running),
        exit_code,
        calls: std::cell::RefCell::new(Vec::new()),
    }
}

#[test]
fn snapshot_quiescence_journal_round_trips_and_clears_only_after_recovery() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-snapshot-quiescence-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let journal = root.join("quiescence.json");
    let record = ContainerSnapshotQuiescenceRecord {
        runtime: ContainerRuntime::Podman,
        container: "media-web".into(),
        runtime_id: "a".repeat(64),
    };

    write_container_snapshot_quiescence_record_at(&journal, &record, false).unwrap();
    assert_eq!(
        read_container_snapshot_quiescence_record_at(&journal, false).unwrap(),
        Some(record.clone())
    );
    clear_container_snapshot_quiescence_record_at(&journal, false).unwrap();
    assert_eq!(
        read_container_snapshot_quiescence_record_at(&journal, false).unwrap(),
        None
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn interrupted_snapshot_recovery_never_targets_a_different_or_unknown_runtime_identity() {
    let record = ContainerSnapshotQuiescenceRecord {
        runtime: ContainerRuntime::Docker,
        container: "media-web".into(),
        runtime_id: "a".repeat(64),
    };
    assert_eq!(
        snapshot_quiescence_recovery_action(&record, Some(&record.runtime_id), true).unwrap(),
        SnapshotQuiescenceRecoveryAction::ClearRecovered
    );
    assert_eq!(
        snapshot_quiescence_recovery_action(&record, Some(&record.runtime_id), false).unwrap(),
        SnapshotQuiescenceRecoveryAction::StartExactRuntimeId(record.runtime_id.clone())
    );
    assert!(snapshot_quiescence_recovery_action(&record, None, false).is_err());
    assert!(snapshot_quiescence_recovery_action(&record, Some(&"b".repeat(64)), false).is_err());
}

#[test]
fn malformed_snapshot_quiescence_journal_fails_closed() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-invalid-snapshot-quiescence-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let journal = root.join("quiescence.json");
    fs::write(&journal, br#"{"runtime":"podman","container":"media-web"}"#).unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_container_snapshot_quiescence_record_at(&journal, false).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn app_consistent_snapshot_restores_a_running_workload_after_success_or_failure() {
    let running = fake_snapshot_container(true, 0);
    let snapshot = with_container_gracefully_stopped(&running, || {
        assert!(!running.running.get());
        Ok("snapshot-lease")
    })
    .unwrap();
    assert_eq!(snapshot, "snapshot-lease");
    assert!(running.running.get());
    assert!(running.calls.borrow().contains(&"stop"));
    assert!(running.calls.borrow().contains(&"start"));

    let failed_snapshot = fake_snapshot_container(true, 0);
    assert!(
        with_container_gracefully_stopped(&failed_snapshot, || -> Result<()> {
            bail!("injected snapshot failure")
        })
        .is_err()
    );
    assert!(failed_snapshot.running.get());
    assert!(failed_snapshot.calls.borrow().contains(&"start"));
}

#[test]
fn app_consistent_snapshot_rejects_a_workload_restarted_during_snapshot_creation() {
    let restarted = fake_snapshot_container(true, 0);
    let error = with_container_gracefully_stopped(&restarted, || {
        assert!(!restarted.running.get());
        restarted.running.set(true);
        Ok("snapshot-lease")
    })
    .unwrap_err();

    assert!(format!("{error:#}").contains("restarted while its app-consistent snapshot"));
    assert!(restarted.running.get());
    assert!(!restarted.calls.borrow().contains(&"start"));
}

#[test]
fn app_consistent_snapshot_leaves_stopped_workloads_stopped_and_rejects_force_kill() {
    let stopped = fake_snapshot_container(false, 0);
    with_container_gracefully_stopped(&stopped, || Ok(())).unwrap();
    assert!(!stopped.calls.borrow().contains(&"stop"));
    assert!(!stopped.calls.borrow().contains(&"start"));

    let force_killed = fake_snapshot_container(true, 137);
    let error = with_container_gracefully_stopped(&force_killed, || Ok(())).unwrap_err();
    assert!(format!("{error:#}").contains("force kill"));
    assert!(force_killed.running.get());
}

#[test]
fn privileged_state_validation_rejects_symlink_parents_and_loose_files() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-priv-state-validation-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let secure = root.join("secure");
    fs::create_dir_all(&secure).unwrap();
    let path = secure.join("wireguard");
    fs::write(&path, "wg-home\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_owned_wireguard_interfaces_at(&path, false).unwrap(),
        BTreeSet::from(["wg-home".to_owned()])
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_owned_wireguard_interfaces_at(&path, false).is_err());
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(root.join("target"), &path).unwrap();
    assert!(open_checked_state_file(&path, false).is_err());

    let parent_link = root.join("linked-parent");
    std::os::unix::fs::symlink(&secure, &parent_link).unwrap();
    assert!(validate_privileged_state_parent(&parent_link.join("state"), false).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_privileged_state_migration_validates_intent_and_never_reimports() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-priv-state-migration-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let legacy_dir = root.join("legacy");
    let protected = root.join("protected");
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::create_dir_all(&protected).unwrap();
    let legacy_firewall = legacy_dir.join("firewall.json");
    let firewall = protected.join("firewall.json");
    let firewall_backup = protected.join("legacy-firewall.json");
    let legacy_wireguard = legacy_dir.join("wireguard");
    let wireguard = protected.join("wireguard");
    let wireguard_backup = protected.join("legacy-wireguard");
    let receipt = protected.join("migration-complete");
    let bindings = vec![ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    }];
    fs::write(&legacy_firewall, serde_json::to_vec(&bindings).unwrap()).unwrap();
    fs::write(&legacy_wireguard, "wg-home\n").unwrap();
    fs::set_permissions(&legacy_firewall, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&legacy_wireguard, fs::Permissions::from_mode(0o600)).unwrap();

    let paths = LegacyPrivilegedStatePaths {
        legacy_firewall: &legacy_firewall,
        firewall: &firewall,
        firewall_backup: &firewall_backup,
        legacy_wireguard: &legacy_wireguard,
        wireguard: &wireguard,
        wireguard_backup: &wireguard_backup,
        completion_receipt: &receipt,
    };
    migrate_legacy_privileged_state_at(&paths, false).unwrap();
    assert_eq!(
        read_persisted_firewall_bindings(&firewall, false).unwrap(),
        bindings
    );
    assert_eq!(
        read_owned_wireguard_interfaces_at(&wireguard, false).unwrap(),
        BTreeSet::from(["wg-home".to_owned()])
    );
    assert_eq!(
        fs::read(&firewall_backup).unwrap(),
        fs::read(&legacy_firewall).unwrap()
    );
    assert!(legacy_firewall.exists() && legacy_wireguard.exists());

    fs::remove_file(&firewall).unwrap();
    fs::write(&legacy_firewall, b"invalid untrusted replacement").unwrap();
    assert!(migrate_legacy_privileged_state_at(&paths, false).is_ok());
    assert!(
        !firewall.exists(),
        "completion receipt must prevent reimport from the legacy parent"
    );

    fs::remove_file(&receipt).unwrap();
    fs::set_permissions(&legacy_firewall, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(migrate_legacy_privileged_state_at(&paths, false).is_err());
    assert!(!firewall.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_privileged_state_migration_accepts_absent_legacy_parent() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-priv-state-no-legacy-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let protected = root.join("protected");
    fs::create_dir_all(&protected).unwrap();
    let absent_legacy = root.join("not-installed").join("var/lib/homekhelper");
    let firewall = protected.join("firewall.json");
    let wireguard = protected.join("wireguard");
    let paths = LegacyPrivilegedStatePaths {
        legacy_firewall: &absent_legacy.join("privileged-external-firewall.json"),
        firewall: &firewall,
        firewall_backup: &protected.join("legacy-firewall.json"),
        legacy_wireguard: &absent_legacy.join("privileged-wireguard-interfaces"),
        wireguard: &wireguard,
        wireguard_backup: &protected.join("legacy-wireguard"),
        completion_receipt: &protected.join("migration-complete"),
    };

    migrate_legacy_privileged_state_at(&paths, false).unwrap();

    assert!(!firewall.exists());
    assert!(!wireguard.exists());
    assert!(paths.completion_receipt.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn external_firewall_reconcile_restores_managed_rules_when_apply_fails() {
    let previous = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let requested = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.11".parse().unwrap(),
        port: 443,
    };
    let live = std::cell::RefCell::new(vec![previous.clone()]);
    let result = reconcile_firewall_rules(
        std::slice::from_ref(&previous),
        std::slice::from_ref(&requested),
        |rule| {
            let mut live = live.borrow_mut();
            let before = live.len();
            live.retain(|entry| entry != rule);
            if before == live.len() {
                bail!("rule is not installed")
            }
            Ok(())
        },
        |rule| {
            if rule == &requested {
                bail!("injected firewall apply failure")
            }
            live.borrow_mut().push(rule.clone());
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(*live.borrow(), [previous]);
}

#[test]
fn external_firewall_parser_only_accepts_exact_owned_rules() {
    let foreign_rule = "-A INPUT -p tcp --dport 443 -j ACCEPT";
    let owned_rule = "-A INPUT -d 192.168.1.10/32 -p tcp -m tcp --dport 443 -m comment --comment \"homekhelper-managed-exposure:photos\" -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT";
    let parsed = parse_owned_firewall_rules(
        "/usr/sbin/iptables",
        &format!("{foreign_rule}\n{owned_rule}\n"),
    )
    .unwrap();
    assert_eq!(
        parsed,
        [ExternalFirewallBinding {
            exposure_id: "photos".into(),
            address: "192.168.1.10".parse().unwrap(),
            port: 443,
        }]
    );
    assert!(
        parse_owned_firewall_rules("/usr/sbin/ip6tables", &format!("{owned_rule}\n"),).is_err()
    );
    let malformed_owned_rule = owned_rule.replace("NEW,ESTABLISHED", "NEW");
    assert!(
        parse_owned_firewall_rules("/usr/sbin/iptables", &format!("{malformed_owned_rule}\n"),)
            .is_err()
    );
}

#[test]
fn external_firewall_ipv6_requires_an_exact_stable_local_global_address() {
    let inventory = serde_json::json!([
        {
            "ifname": "eth-test",
            "addr_info": [
                {"family":"inet6","scope":"global","local":"2606:4700::20","flags":[]},
                {"family":"inet6","scope":"global","local":"2001:db8::20","flags":[]},
                {"family":"inet6","scope":"global","local":"2606:4700::21","flags":["temporary"]},
                {"family":"inet6","scope":"global","local":"2606:4700::22","flags":["dynamic"]},
                {"family":"inet6","scope":"link","local":"fe80::1","flags":[]}
            ]
        }
    ]);
    let local = parse_local_global_ipv6_addresses(&inventory).unwrap();
    let stable: std::net::Ipv6Addr = "2606:4700::20".parse().unwrap();
    assert_eq!(local, BTreeSet::from([stable]));

    validate_global_ipv6_destinations(&BTreeSet::from([stable]), &local).unwrap();
    let not_local: std::net::Ipv6Addr = "2606:4700::22".parse().unwrap();
    assert!(validate_global_ipv6_destinations(&BTreeSet::from([not_local]), &local).is_err());

    let binding = ExternalFirewallBinding {
        exposure_id: "v6-site".into(),
        address: stable.into(),
        port: 443,
    };
    assert!(homekhelper_privileged::validate_external_firewall_bindings(&[binding]).is_ok());
    assert!(is_global_unicast_ipv6("2606:4700::20".parse().unwrap()));
    for special_purpose in ["2001:db8::20", "3fff::1", "2002::1", "5f00::1"] {
        assert!(
            !is_global_unicast_ipv6(special_purpose.parse().unwrap()),
            "accepted non-global special-purpose IPv6 address {special_purpose}"
        );
    }
    assert!(!is_global_unicast_ipv6("fd00::20".parse().unwrap()));
    assert!(!is_global_unicast_ipv6("fe80::20".parse().unwrap()));
}

#[test]
fn nftables_parser_and_atomic_plan_accept_only_exact_owned_rules() {
    let binding = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let listing = format!(
        "table inet filter {{\n chain input {{\n  type filter hook input priority filter; policy accept;\n  tcp dport 22 accept # handle 8\n  {} # handle 12\n }}\n}}\n",
        nft_rule_listing(&binding)
    );
    let current = parse_owned_nft_rules(&listing).unwrap();
    assert_eq!(current, [(binding.clone(), 12)]);
    assert_eq!(
        render_nftables_reconcile_script(&current, std::slice::from_ref(&binding)).unwrap(),
        format!(
            "delete rule inet filter input handle 12\ninsert rule inet filter input {}\n",
            nft_rule_command(&binding)
        )
    );
    assert!(parse_owned_nft_rules(&listing.replace("tcp dport 443", "tcp dport 80")).is_err());
    assert!(parse_owned_nft_rules(&listing.replace("# handle 12", "# handle nope")).is_err());
    assert!(
        render_nftables_reconcile_script(
            &[],
            &[ExternalFirewallBinding {
                address: "8.8.8.8".parse().unwrap(),
                ..binding
            }]
        )
        .is_err()
    );
    let ipv6 = ExternalFirewallBinding {
        exposure_id: "photos-v6".into(),
        address: "2606:4700::20".parse().unwrap(),
        port: 443,
    };
    assert!(
        homekhelper_privileged::validate_external_firewall_bindings(std::slice::from_ref(&ipv6,))
            .is_ok()
    );
    assert!(nft_rule_command(&ipv6).starts_with("ip6 daddr 2606:4700::20 tcp dport 443"));
}

#[test]
fn nftables_persisted_apply_failure_restores_previous_typed_state() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-nftables-rollback-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let state_path = root.join("nftables.json");
    let previous = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let desired = ExternalFirewallBinding {
        exposure_id: "music".into(),
        address: "192.168.1.11".parse().unwrap(),
        port: 443,
    };
    let live = std::cell::RefCell::new(Vec::new());
    reconcile_persisted_firewall_bindings(
        &state_path,
        std::slice::from_ref(&previous),
        false,
        |bindings| {
            *live.borrow_mut() = bindings.to_vec();
            Ok(())
        },
    )
    .unwrap();
    let result = reconcile_persisted_firewall_bindings(
        &state_path,
        std::slice::from_ref(&desired),
        false,
        |bindings| {
            *live.borrow_mut() = bindings.to_vec();
            if bindings == std::slice::from_ref(&desired) {
                bail!("fake nftables transaction failed")
            }
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(live.borrow().as_slice(), std::slice::from_ref(&previous));
    assert_eq!(
        read_persisted_firewall_bindings(&state_path, false).unwrap(),
        [previous]
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn external_firewall_lost_apply_reply_restores_prior_persisted_and_live_state() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-firewall-state-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let state_path = root.join("managed.json");
    let first = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let second = ExternalFirewallBinding {
        exposure_id: "music".into(),
        address: "192.168.1.11".parse().unwrap(),
        port: 443,
    };
    let live = std::cell::RefCell::new(Vec::new());

    reconcile_persisted_firewall_bindings(
        &state_path,
        std::slice::from_ref(&first),
        false,
        |desired| {
            *live.borrow_mut() = desired.to_vec();
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        read_persisted_firewall_bindings(&state_path, false)
            .unwrap()
            .as_slice(),
        std::slice::from_ref(&first)
    );

    // This is the same typed replay used by the systemd startup command.
    let restored = read_persisted_firewall_bindings(&state_path, false).unwrap();
    *live.borrow_mut() = restored;
    assert_eq!(live.borrow().as_slice(), std::slice::from_ref(&first));

    fs::write(
        &state_path,
        serde_json::json!([{
            "exposure_id":"photos",
            "address":"192.168.1.10",
            "port":443,
            "unexpected":"must fail closed"
        }])
        .to_string(),
    )
    .unwrap();
    let command_called = std::cell::Cell::new(false);
    assert!(
        reconcile_persisted_firewall_bindings(&state_path, &[], false, |_| {
            command_called.set(true);
            Ok(())
        },)
        .is_err()
    );
    assert!(!command_called.get());
    write_persisted_firewall_bindings(&state_path, std::slice::from_ref(&first), false).unwrap();

    let result = reconcile_persisted_firewall_bindings(
        &state_path,
        std::slice::from_ref(&second),
        false,
        |desired| {
            if desired == std::slice::from_ref(&second) {
                // Model iptables having committed the full update while the caller loses
                // its acknowledgement. The helper's durable transaction must still restore
                // the prior rule set before reporting failure.
                *live.borrow_mut() = desired.to_vec();
                bail!("simulated firewall acknowledgement lost after applying rules")
            }
            *live.borrow_mut() = desired.to_vec();
            Ok(())
        },
    );
    assert!(result.is_err());
    assert_eq!(
        read_persisted_firewall_bindings(&state_path, false)
            .unwrap()
            .as_slice(),
        std::slice::from_ref(&first)
    );
    assert_eq!(live.borrow().as_slice(), std::slice::from_ref(&first));

    reconcile_persisted_firewall_bindings(&state_path, &[], false, |desired| {
        *live.borrow_mut() = desired.to_vec();
        Ok(())
    })
    .unwrap();
    assert!(
        read_persisted_firewall_bindings(&state_path, false)
            .unwrap()
            .is_empty()
    );
    assert!(live.borrow().is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn luks_keyslot_verification_distinguishes_removed_slots_from_failures() {
    assert!(classify_luks_keyslot_test(Some(0), b"").unwrap());
    assert!(!classify_luks_keyslot_test(Some(2), b"").unwrap());
    assert!(!classify_luks_keyslot_test(Some(1), b"No usable keyslot is available.\n").unwrap());
    assert!(classify_luks_keyslot_test(Some(1), b"I/O error\n").is_err());
    assert!(classify_luks_keyslot_test(Some(3), b"").is_err());
    assert!(classify_luks_keyslot_test(None, b"").is_err());
}

#[test]
fn mountinfo_parser_preserves_live_btrfs_mount_state() {
    let mounts = parse_mountinfo_mounts(
        "36 25 0:32 / /mnt/fast\\040disk rw,nosuid,nodev shared:4 - btrfs /dev/vdb rw,compress=zstd:3\n37 25 0:33 / /mnt/readonly ro,nosuid - btrfs /dev/vdc ro\n38 25 0:34 / /mnt/ext4 rw - ext4 /dev/vdd rw\n",
    );
    assert_eq!(mounts.len(), 3);
    assert_eq!(mounts[0].mount_path, Path::new("/mnt/fast disk"));
    assert_eq!(mounts[0].filesystem_type, "btrfs");
    assert!(!mounts[0].read_only);
    assert!(mounts[1].read_only);
    assert_eq!(mounts[2].filesystem_type, "ext4");
}

#[test]
fn managed_volume_root_rejects_nested_or_replaced_mounts() {
    let root = Path::new("/mnt/archive/.homekhelper/containers");
    let expected = Path::new("/mnt/archive");
    let safe =
        parse_mountinfo_mounts("36 25 0:32 / /mnt/archive rw,nosuid,nodev - btrfs /dev/vdb rw\n");
    assert!(validate_managed_volume_root_mount_layout(root, Some(expected), &safe).is_ok());

    let root_overmount = parse_mountinfo_mounts(
        "36 25 0:32 / /mnt/archive rw,nosuid,nodev - btrfs /dev/vdb rw\n\
         37 36 0:33 / /mnt/archive/.homekhelper/containers rw,nosuid,nodev - ext4 /dev/vdc rw\n",
    );
    assert!(
        validate_managed_volume_root_mount_layout(root, Some(expected), &root_overmount).is_err()
    );

    let child_overmount = parse_mountinfo_mounts(
        "36 25 0:32 / /mnt/archive rw,nosuid,nodev - btrfs /dev/vdb rw\n\
         37 36 0:33 / /mnt/archive/.homekhelper/containers/media/config rw - ext4 /dev/vdc rw\n",
    );
    assert!(
        validate_managed_volume_root_mount_layout(root, Some(expected), &child_overmount).is_err()
    );

    let replaced_parent =
        parse_mountinfo_mounts("36 25 0:32 / /mnt/archive rw,nosuid,nodev - ext4 /dev/vdb rw\n");
    assert!(
        validate_managed_volume_root_mount_layout(root, Some(expected), &replaced_parent).is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn workload_root_inventory_omits_offline_roots_but_rejects_replaced_mounts() {
    assert!(managed_volume_root_should_be_listed("default", false, false).unwrap());
    assert!(managed_volume_root_should_be_listed("archive", true, true).unwrap());
    assert!(!managed_volume_root_should_be_listed("archive", false, false).unwrap());
    assert!(managed_volume_root_should_be_listed("archive", false, true).is_err());
}

#[test]
fn host_mountinfo_parser_tracks_exact_path_device_and_filesystem() {
    let mounts = parse_host_mountinfo(
        "71 33 8:17 / /mnt/homekhelper/storage/media\\040disk rw,nosuid - ext4 /dev/sdb1 rw\n\
         72 33 8:18 / /mnt/homekhelper/storage/media-disk/child rw - btrfs /dev/sdc1 rw\n\
         malformed mountinfo line\n",
    );
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0].mount_major_minor, "8:17");
    assert_eq!(
        mounts[0].mount_path,
        Path::new("/mnt/homekhelper/storage/media disk")
    );
    assert_eq!(mounts[0].filesystem_type, "ext4");
    assert_eq!(mounts[1].mount_major_minor, "8:18");
    assert_eq!(mounts[1].filesystem_type, "btrfs");
}

#[test]
fn storage_mount_options_are_compared_as_fixed_sets() {
    assert_eq!(
        normalized_mount_options("rw,nosuid,nodev,noexec"),
        normalized_mount_options("noexec,nodev,rw,nosuid")
    );
    assert_ne!(
        normalized_mount_options("rw,nosuid,nodev,noexec"),
        normalized_mount_options("rw,exec,nodev,nosuid")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn startup_mount_reconciliation_is_typed_and_locked_devices_stay_closed() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-storage-reconcile-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();

    let mut healthy = storage_mount_test_record();
    healthy.id = "healthy".into();
    healthy.mount_path = root.join("healthy");
    healthy.description = storage_mount_description("healthy");

    let mut locked = storage_mount_test_record();
    locked.id = "encrypted-closed".into();
    locked.filesystem_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into();
    locked.device_source = PathBuf::from("/dev/mapper/hk-locked");
    locked.block_device_major_minor = Some("253:2".into());
    locked.mount_path = root.join("encrypted-closed");
    locked.description = storage_mount_description("encrypted-closed");

    let mut changed_target = healthy.clone();
    changed_target.id = "changed-target".into();
    changed_target.mount_path = root.join("some-other-target");
    changed_target.description = storage_mount_description("changed-target");

    let mounts = BTreeMap::from([
        (healthy.id.clone(), healthy.clone()),
        (locked.id.clone(), locked),
        (changed_target.id.clone(), changed_target),
    ]);
    let mut seen = Vec::new();
    let outcomes = reconcile_registered_storage_mounts(&mounts, &root, |command| {
        let value = serde_json::to_value(command)?;
        assert_eq!(value.as_object().unwrap().len(), 1);
        assert!(value.get("filesystem_uuid").is_none());
        assert!(value.get("device").is_none());
        assert!(value.get("mount_path").is_none());
        assert!(value.get("options").is_none());
        assert!(value.get("key").is_none());
        seen.push(command.id.clone());
        match command.id.as_str() {
            "healthy" => Ok((root.join("healthy"), false)),
            "encrypted-closed" => Err(anyhow::anyhow!(
                "filesystem UUID is unavailable while LUKS is closed"
            )),
            _ => panic!("invalid registry entry reached the recovery backend"),
        }
    });

    assert_eq!(seen, ["encrypted-closed", "healthy"]);
    assert_eq!(outcomes.len(), 3);
    assert!(outcomes[0].1.is_err());
    assert!(outcomes[1].1.is_err());
    assert_eq!(outcomes[2].1.as_ref().unwrap().0, root.join("healthy"));
    fs::remove_dir_all(root).unwrap();
}

fn storage_mount_test_record() -> StorageMountRecord {
    StorageMountRecord {
        id: "test-disk".into(),
        filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
        filesystem: ManagedStorageFilesystem::Ext4,
        mount_path: PathBuf::from("/mnt/homekhelper/storage/test-disk"),
        device_source: PathBuf::from("/dev/loop0"),
        description: storage_mount_description("test-disk"),
        legacy_mount_major_minor: None,
        block_device_major_minor: Some("7:0".into()),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn storage_mount_registry_cannot_alias_one_filesystem_under_multiple_ids() {
    let record = storage_mount_test_record();
    let mounts = BTreeMap::from([(record.id.clone(), record.clone())]);

    assert!(
        ensure_storage_uuid_is_unique(
            &mounts,
            "another-id",
            "12345678-ABCD-90EF-1234-567890ABCDEF"
        )
        .is_err()
    );
    assert!(ensure_storage_uuid_is_unique(&mounts, "test-disk", &record.filesystem_uuid).is_ok());
    assert!(
        ensure_storage_uuid_is_unique(
            &mounts,
            "another-id",
            "aaaaaaaa-abcd-90ef-1234-567890abcdef"
        )
        .is_ok()
    );
}

#[test]
fn storage_recovery_checks_uuid_filesystem_source_and_major_minor() {
    let record = storage_mount_test_record();
    let valid = serde_json::json!({"blockdevices":[{
        "name":"/dev/loop0",
        "maj:min":"7:0",
        "fstype":"ext4",
        "uuid":"12345678-abcd-90ef-1234-567890abcdef"
    }]});
    let identity = parse_storage_block_identity(&serde_json::to_vec(&valid).unwrap()).unwrap();
    validate_storage_block_identity(&identity, &record).unwrap();

    for (field, value) in [
        ("uuid", "aaaaaaaa-abcd-90ef-1234-567890abcdef"),
        ("fstype", "btrfs"),
        ("maj:min", "7:1"),
        ("name", "/dev/loop1"),
    ] {
        let mut changed = valid.clone();
        changed["blockdevices"][0][field] = serde_json::json!(value);
        let changed_identity = parse_storage_block_identity(&serde_json::to_vec(&changed).unwrap());
        assert!(
            changed_identity
                .and_then(|identity| validate_storage_block_identity(&identity, &record))
                .is_err(),
            "changed {field} must reject recovery"
        );
    }
    assert!(parse_storage_block_identity(b"{\"blockdevices\":[]}").is_err());
    assert!(parse_storage_block_identity(b"not-json").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn storage_mount_and_block_device_numbers_are_kept_in_separate_spaces() {
    let mut btrfs_record = storage_mount_test_record();
    btrfs_record.filesystem = ManagedStorageFilesystem::Btrfs;
    btrfs_record.block_device_major_minor = Some("7:0".into());

    let btrfs_mount = parse_host_mountinfo(
        "71 33 0:55 / /mnt/homekhelper/storage/test-disk rw,nosuid,nodev,noexec - btrfs /dev/loop0 rw\n",
    );
    assert_eq!(btrfs_mount.len(), 1);
    assert_eq!(btrfs_mount[0].mount_major_minor, "0:55");
    assert_eq!(btrfs_mount[0].source, "/dev/loop0");
    assert!(host_mount_matches_storage_record(
        &btrfs_mount[0],
        &btrfs_record
    ));

    let btrfs_block = serde_json::json!({"blockdevices":[{
        "name":"/dev/loop0",
        "maj:min":"7:0",
        "fstype":"btrfs",
        "uuid":"12345678-abcd-90ef-1234-567890abcdef"
    }]});
    let block_identity =
        parse_storage_block_identity(&serde_json::to_vec(&btrfs_block).unwrap()).unwrap();
    validate_storage_block_identity(&block_identity, &btrfs_record).unwrap();
    assert_ne!(
        btrfs_mount[0].mount_major_minor, block_identity.major_minor,
        "Btrfs mountinfo and block-device ids belong to distinct identity spaces"
    );
    let remounted_btrfs = parse_host_mountinfo(
        "71 33 0:73 / /mnt/homekhelper/storage/test-disk rw,nosuid,nodev,noexec - btrfs /dev/loop0 rw\n",
    );
    assert_eq!(remounted_btrfs.len(), 1);
    assert!(host_mount_matches_storage_record(
        &remounted_btrfs[0],
        &btrfs_record
    ));
    validate_storage_block_identity(&block_identity, &btrfs_record).unwrap();

    let mut ext4_record = storage_mount_test_record();
    ext4_record.block_device_major_minor = Some("8:17".into());
    let ext4_block = serde_json::json!({"blockdevices":[{
        "name":"/dev/loop0",
        "maj:min":"8:17",
        "fstype":"ext4",
        "uuid":"12345678-abcd-90ef-1234-567890abcdef"
    }]});
    let block_identity =
        parse_storage_block_identity(&serde_json::to_vec(&ext4_block).unwrap()).unwrap();
    validate_storage_block_identity(&block_identity, &ext4_record).unwrap();
    let ext4_mount = parse_host_mountinfo(
        "71 33 8:17 / /mnt/homekhelper/storage/test-disk rw,nosuid,nodev,noexec - ext4 /dev/loop0 rw\n",
    );
    assert_eq!(ext4_mount.len(), 1);
    assert_eq!(ext4_mount[0].mount_major_minor, block_identity.major_minor);
    assert!(host_mount_matches_storage_record(
        &ext4_mount[0],
        &ext4_record
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_storage_mount_registry_records_remain_readable_but_fail_closed_for_recovery() {
    let mut legacy = serde_json::to_value(storage_mount_test_record()).unwrap();
    let object = legacy.as_object_mut().unwrap();
    object.remove("legacy_mount_major_minor");
    object.remove("block_device_major_minor");
    object.insert("device_major_minor".into(), serde_json::json!("0:55"));

    let record: StorageMountRecord = serde_json::from_value(legacy).unwrap();
    assert_eq!(record.legacy_mount_major_minor.as_deref(), Some("0:55"));
    assert_eq!(record.block_device_major_minor, None);
    validate_storage_mount_record(&record.id, &record, Path::new("/mnt/homekhelper/storage"))
        .unwrap();
    let identity = StorageBlockIdentity {
        source: PathBuf::from("/dev/loop0"),
        major_minor: "7:0".into(),
        filesystem_type: "ext4".into(),
        filesystem_uuid: record.filesystem_uuid.clone(),
    };
    let error = validate_storage_block_identity(&identity, &record).unwrap_err();
    assert!(format!("{error:#}").contains("unmount and remount"));

    let current = serde_json::to_value(storage_mount_test_record()).unwrap();
    assert!(current.get("block_device_major_minor").is_some());
    assert!(current.get("legacy_mount_major_minor").is_none());
    assert!(current.get("device_major_minor").is_none());
}

#[test]
fn storage_recovery_requires_the_recorded_inactive_transient_unit_and_safe_options() {
    let record = storage_mount_test_record();
    let expected = BTreeMap::from([
        ("LoadState".into(), "loaded".into()),
        ("ActiveState".into(), "inactive".into()),
        ("Where".into(), record.mount_path.display().to_string()),
        ("What".into(), record.device_source.display().to_string()),
        ("Type".into(), "ext4".into()),
        ("Options".into(), "rw,nosuid,nodev,noexec".into()),
        ("Description".into(), record.description.clone()),
        (
            "FragmentPath".into(),
            "/run/systemd/transient/mnt-homekhelper-storage-test-disk.mount".into(),
        ),
    ]);
    validate_inactive_storage_mount_unit(&record, &expected).unwrap();
    validate_inactive_storage_mount_unit(
        &record,
        &BTreeMap::from([
            ("LoadState".into(), "not-found".into()),
            ("ActiveState".into(), "inactive".into()),
            (
                "Description".into(),
                "mnt-homekhelper-storage-test.mount".into(),
            ),
        ]),
    )
    .unwrap();

    for (key, value) in [
        ("Where", "/mnt/other"),
        ("What", "/dev/loop1"),
        ("Type", "btrfs"),
        ("Options", "rw,nosuid,nodev,noexec,bind"),
        ("Options", "ro,nosuid,nodev,noexec"),
        ("Description", "foreign mount"),
        ("FragmentPath", "/etc/systemd/system/fake.mount"),
    ] {
        let mut changed = expected.clone();
        changed.insert(key.into(), value.into());
        assert!(
            validate_inactive_storage_mount_unit(&record, &changed).is_err(),
            "changed {key} must reject recovery"
        );
    }
    let active = BTreeMap::from([
        ("LoadState".into(), "loaded".into()),
        ("ActiveState".into(), "active".into()),
    ]);
    assert!(validate_inactive_storage_mount_unit(&record, &active).is_err());
    let inconsistent_missing = BTreeMap::from([
        ("LoadState".into(), "not-found".into()),
        ("ActiveState".into(), "inactive".into()),
        ("What".into(), "/dev/loop0".into()),
    ]);
    assert!(validate_inactive_storage_mount_unit(&record, &inconsistent_missing).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn supervised_mount_parser_accepts_systemd_escaped_path_units() {
    let content = concat!(
        "# Managed by HomeKhelper. Do not edit.\n",
        "[Unit]\n",
        r"BindsTo=mnt-homekhelper-storage-test\x2ddisk.mount",
        "\n",
        r"After=mnt-homekhelper-storage-test\x2ddisk.mount",
        "\n",
    );
    let units = supervised_mount_units_from_content(content.as_bytes()).unwrap();
    assert_eq!(
        units,
        BTreeSet::from([r"mnt-homekhelper-storage-test\x2ddisk.mount".to_owned()])
    );

    for dependency in [
        r"mnt-homekhelper\q2dstorage.mount",
        "mnt-homekhelper\\xzzstorage.mount",
        "mnt-homekhelper\\\\x2dstorage.mount",
    ] {
        let invalid = format!("[Unit]\nBindsTo={dependency}\n");
        assert!(
            supervised_mount_units_from_content(invalid.as_bytes()).is_err(),
            "invalid systemd escape must be rejected: {dependency:?}"
        );
    }
}

#[test]
fn storage_recovery_refuses_an_occupied_target() {
    let target = PathBuf::from("/mnt/homekhelper/storage/test-disk");
    assert!(ensure_storage_recovery_target_unoccupied(&target, None).is_ok());
    let occupied = HostMountInfo {
        mount_major_minor: "7:0".into(),
        mount_path: target.clone(),
        filesystem_type: "ext4".into(),
        source: "/dev/loop0".into(),
    };
    assert!(ensure_storage_recovery_target_unoccupied(&target, Some(&occupied)).is_err());
    let child = HostMountInfo {
        mount_path: target.join("child"),
        ..occupied
    };
    assert!(ensure_storage_recovery_target_unoccupied(&target, Some(&child)).is_ok());
}

#[test]
fn storage_mount_verifier_accepts_only_safe_filesystem_specific_defaults() {
    let btrfs = normalized_mount_options(
        "rw,nosuid,nodev,noexec,relatime,discard=async,space_cache=v2,subvolid=5,subvol=/",
    );
    assert!(storage_mount_options_are_safe(
        &ManagedStorageFilesystem::Btrfs,
        &btrfs
    ));
    assert!(!storage_mount_options_are_safe(
        &ManagedStorageFilesystem::Ext4,
        &btrfs
    ));
    assert!(!valid_btrfs_subvolume_option("/subvol/../outside"));
    assert!(!valid_btrfs_subvolume_option("/subvol,exec"));

    let ntfs3 =
        normalized_mount_options("rw,nosuid,nodev,noexec,relatime,uid=0,gid=0,iocharset=utf8");
    assert!(storage_mount_options_are_safe(
        &ManagedStorageFilesystem::Ntfs3,
        &ntfs3
    ));
    assert!(!storage_mount_options_are_safe(
        &ManagedStorageFilesystem::Ntfs3,
        &normalized_mount_options("rw,nosuid,nodev,exec,uid=0")
    ));
    assert!(!storage_mount_options_are_safe(
        &ManagedStorageFilesystem::Ntfs3,
        &normalized_mount_options("rw,nosuid,nodev,noexec,uid=../../etc")
    ));
}

#[test]
fn registered_managed_roots_derive_only_the_fixed_external_mountpoint() {
    let mount_path = Path::new("/srv/apps");
    let managed_root = mount_path.join(".homekhelper/containers");
    assert_eq!(
        registered_managed_root_mount_path("fast", &managed_root).unwrap(),
        Some(mount_path.to_path_buf())
    );
    assert!(
        registered_managed_root_mount_path("fast", Path::new("/srv/apps/other/containers"))
            .is_err()
    );
    assert!(
        registered_managed_root_mount_path(
            "fast",
            Path::new("/srv/apps/.homekhelper/not-containers")
        )
        .is_err()
    );
    assert_eq!(
        registered_managed_root_mount_path("default", Path::new(DEFAULT_CONTAINER_VOLUME_ROOT))
            .unwrap(),
        None
    );
}

#[cfg(target_os = "linux")]
#[test]
fn workload_start_mount_discovery_selects_only_registered_external_roots() {
    let roots = BTreeMap::from([
        (
            "default".to_owned(),
            PathBuf::from(DEFAULT_CONTAINER_VOLUME_ROOT),
        ),
        (
            "fast".to_owned(),
            PathBuf::from("/srv/apps/.homekhelper/containers"),
        ),
    ]);
    let used_roots = BTreeSet::from(["default".to_owned(), "fast".to_owned()]);

    assert_eq!(
        managed_container_root_mount_paths(&used_roots, &roots).unwrap(),
        vec![("fast".to_owned(), PathBuf::from("/srv/apps"))]
    );
}

#[test]
fn external_managed_root_requires_an_exact_writable_btrfs_mount() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mount_path = std::env::temp_dir().join(format!(
        "homekhelper-offline-root-{}-{unique}",
        std::process::id()
    ));
    let fallback_root = mount_path.join(".homekhelper/containers");
    fs::create_dir_all(&fallback_root).unwrap();
    let sentinel = fallback_root.join("must-survive");
    fs::write(&sentinel, "underlying filesystem data").unwrap();

    let absent = validate_btrfs_mount_snapshot(&mount_path, None, false);
    assert!(absent.is_err());
    assert_eq!(
        fs::read_to_string(&sentinel).unwrap(),
        "underlying filesystem data"
    );

    let mount = LiveMount {
        mount_path: mount_path.clone(),
        filesystem_type: "btrfs".into(),
        read_only: false,
    };
    assert!(validate_btrfs_mount_snapshot(&mount_path, Some(&mount), true).is_ok());
    assert!(
        validate_btrfs_mount_snapshot(
            &mount_path,
            Some(&LiveMount {
                mount_path: mount_path.join("nested"),
                ..mount.clone()
            }),
            true,
        )
        .is_err()
    );
    assert!(
        validate_btrfs_mount_snapshot(
            &mount_path,
            Some(&LiveMount {
                filesystem_type: "ext4".into(),
                ..mount.clone()
            }),
            false,
        )
        .is_err()
    );
    assert!(
        validate_btrfs_mount_snapshot(
            &mount_path,
            Some(&LiveMount {
                read_only: true,
                ..mount
            }),
            true,
        )
        .is_err()
    );

    fs::remove_dir_all(mount_path).unwrap();
}

#[test]
fn btrfs_compression_verification_requires_one_exact_reported_policy() {
    for algorithm in ["zstd", "lzo", "zlib"] {
        assert!(verify_btrfs_compression(&format!("compression={algorithm}\n"), algorithm).is_ok());
    }
    assert!(verify_btrfs_compression("compression=zstd\n", "lzo").is_err());
    assert!(verify_btrfs_compression("compression=\n", "").is_ok());
    assert!(verify_btrfs_compression("", "").is_ok());
    assert!(verify_btrfs_compression(" \n", "").is_ok());
    assert!(verify_btrfs_compression("compression=zstd\ncompression=lzo\n", "zstd").is_err());
    assert!(verify_btrfs_compression("compression=\n", "zstd").is_err());
    assert!(verify_btrfs_compression("compression property unavailable\n", "zstd").is_err());
}

#[test]
fn managed_volume_creation_preserves_retained_compression_policy() {
    assert_eq!(
        managed_volume_compression_create_action(true, Some("zstd"), None).unwrap(),
        Some("zstd")
    );
    assert_eq!(
        managed_volume_compression_create_action(false, Some("zstd"), Some("compression=zstd\n"))
            .unwrap(),
        None,
        "a matching declared policy must not be rewritten on an existing subvolume"
    );
    assert_eq!(
        managed_volume_compression_create_action(false, None, Some("compression=lzo\n")).unwrap(),
        None,
        "an omitted policy must preserve the existing Btrfs property"
    );
    let mismatch =
        managed_volume_compression_create_action(false, Some("lzo"), Some("compression=zstd\n"))
            .unwrap_err();
    assert!(format!("{mismatch:#}").contains("set_managed_volume_compression"));
    assert!(managed_volume_compression_create_action(false, Some("zstd"), None).is_err());
}

#[test]
fn managed_volume_compression_requires_all_runtime_consumers_absent() {
    let path = Path::new("/managed/.homekhelper-shared/media-stack/database");
    let mut inspected = false;
    assert!(
        ensure_managed_volume_unmounted(path, |actual| {
            inspected = true;
            assert_eq!(actual, path);
            Ok(true)
        })
        .is_err()
    );
    assert!(
        inspected,
        "managed volumes must query the Docker and Podman inventories"
    );

    assert!(ensure_managed_volume_unmounted(path, |_| Ok(false)).is_ok());
    assert!(
        ensure_managed_volume_unmounted(path, |_| bail!("Podman inventory failed")).is_err(),
        "an unavailable runtime inventory must fail closed"
    );
}

#[test]
fn managed_volume_purge_checks_all_runtime_consumers_for_private_and_shared_volumes() {
    let private_path = Path::new("/managed/app-a/config");
    let mut inspected = false;
    assert!(
        ensure_managed_volume_unmounted(private_path, |actual| {
            inspected = true;
            assert_eq!(actual, private_path);
            Ok(true)
        })
        .is_err()
    );
    assert!(
        inspected,
        "private volume purge must inspect Docker and Podman mounts"
    );

    assert!(ensure_managed_volume_unmounted(private_path, |_| Ok(false)).is_ok());
    assert!(
        ensure_managed_volume_unmounted(private_path, |_| bail!("Podman inventory failed"))
            .is_err(),
        "an unavailable runtime inventory must fail closed before purge"
    );
}

#[test]
fn managed_volume_copy_retry_binds_compression_policy() {
    assert_eq!(requested_btrfs_compression_name(None), "");
    assert_eq!(
        requested_btrfs_compression_name(Some(&ContainerVolumeBtrfsCompression::Zstd)),
        "zstd"
    );
    assert_eq!(
        requested_btrfs_compression_name(Some(&ContainerVolumeBtrfsCompression::Lzo)),
        "lzo"
    );
    assert_eq!(
        requested_btrfs_compression_name(Some(&ContainerVolumeBtrfsCompression::Zlib)),
        "zlib"
    );

    assert!(verify_btrfs_compression("compression=zstd\n", "zstd").is_ok());
    assert!(verify_btrfs_compression("compression=zstd\n", "lzo").is_err());
    assert!(verify_btrfs_compression("", "").is_ok());
    assert!(verify_btrfs_compression("compression=zstd\n", "").is_err());
}

#[test]
fn mountinfo_parser_uses_visible_last_overmount() {
    let mounts = parse_mountinfo_mounts(
        "36 25 0:32 / /mnt/data rw - btrfs /dev/vdb rw\n37 25 0:33 / /mnt/data ro - btrfs /dev/vdc ro\n",
    );
    let visible = mounts
        .into_iter()
        .rfind(|mount| mount.mount_path == Path::new("/mnt/data"))
        .unwrap();
    assert_eq!(visible.filesystem_type, "btrfs");
    assert!(visible.read_only);
}

#[test]
fn system_commands_use_a_fixed_minimal_environment() {
    let command = system_command("testparm");
    let environment: Vec<_> = command
        .get_envs()
        .map(|(key, value)| {
            (
                key.to_string_lossy().into_owned(),
                value.map(|value| value.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        environment,
        vec![
            ("LANG".into(), Some("C".into())),
            ("PATH".into(), Some("/usr/sbin:/usr/bin:/sbin:/bin".into())),
        ]
    );
}

#[test]
fn openvscode_runtime_argv_enforces_the_fixed_isolation_profile() {
    let id = uuid::Uuid::new_v4();
    let workspace = PathBuf::from(format!(
        "/var/lib/homekhelper/files/openvscode/{id}/workspace"
    ));
    let argv = openvscode_create_argv(
        &openvscode_container_id(id),
        &openvscode_network_id(id),
        "registry.example/openvscode@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &workspace,
        1000,
        1000,
    )
    .into_iter()
    .map(|value| value.to_string_lossy().into_owned())
    .collect::<Vec<_>>();
    let joined = argv.join(" ");
    let network_argv = openvscode_network_create_argv(&openvscode_network_id(id))
        .into_iter()
        .map(|value| value.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(network_argv.contains("--driver bridge --internal"));
    assert!(network_argv.contains(&openvscode_network_id(id)));
    for required in [
        "--read-only",
        "--cap-drop ALL",
        "no-new-privileges:true",
        "--memory 2g",
        "--pids-limit 256",
        "--user 1000:1000",
        "HOME=/tmp/home",
        "/tmp:rw,nosuid,nodev,size=128m",
        "--network hk-openvscode-net-",
        "--mount type=bind,src=/var/lib/homekhelper/files/openvscode/",
        "dst=/workspace",
    ] {
        assert!(
            joined.contains(required),
            "missing {required} from {joined}"
        );
    }
    assert_eq!(
        argv.iter().filter(|arg| arg.as_str() == "--mount").count(),
        1
    );
    assert!(!joined.contains("/dev"));
    assert!(!joined.contains("0.0.0.0"));
    assert!(!joined.contains("--publish"));
    assert!(argv.last().unwrap().contains("@sha256:"));
}

#[test]
fn openvscode_runtime_failure_preserves_bounded_stderr_diagnostics() {
    let error = run_openvscode_argv(
        "/bin/sh",
        vec!["-c".into(), "printf 'runtime failed\\n' >&2; exit 7".into()],
    )
    .unwrap_err();

    let message = format!("{error:#}");
    assert!(message.contains("OpenVSCode runtime command failed with exit status: 7"));
    // Diagnostics deliberately collapse whitespace before returning it to the daemon.
    assert!(message.contains("runtime failed"));
}

#[test]
fn checked_openvscode_workspace_accepts_only_one_regular_file_under_root() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-editor-helper-{}",
        uuid::Uuid::new_v4()
    ));
    let id = uuid::Uuid::new_v4();
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let session = root.join(id.to_string());
    fs::create_dir(&session).unwrap();
    fs::set_permissions(&session, fs::Permissions::from_mode(0o700)).unwrap();
    let workspace = session.join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(workspace.join("readme.txt"), b"staged").unwrap();
    fs::set_permissions(
        workspace.join("readme.txt"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    // SAFETY: geteuid/getegid read the current process credentials and take no pointers.
    let daemon_uid = unsafe { libc::geteuid() };
    // SAFETY: geteuid/getegid read the current process credentials and take no pointers.
    let daemon_gid = unsafe { libc::getegid() };
    assert_eq!(
        checked_openvscode_workspace(&root, id, daemon_uid, daemon_gid).unwrap(),
        workspace
    );
    assert_eq!(
        fs::metadata(&session).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&workspace).unwrap().permissions().mode() & 0o777,
        0o700
    );
    fs::write(workspace.join("sibling.txt"), b"unexpected").unwrap();
    assert!(checked_openvscode_workspace(&root, id, daemon_uid, daemon_gid).is_err());
    fs::remove_file(workspace.join("sibling.txt")).unwrap();
    fs::set_permissions(&session, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(checked_openvscode_workspace(&root, id, daemon_uid, daemon_gid).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn openvpn_server_renders_cidr_as_network_and_netmask() {
    let directory = Path::new("/run/homekhelper/openvpn");
    let server = OpenVpnServerApply {
        id: "home".into(),
        bind_address: "127.0.0.1".parse().unwrap(),
        port: 1194,
        network: "10.24.0.0/24".into(),
        ca_certificate: "ca".into(),
        certificate: "certificate".into(),
        private_key: "private-key".into(),
    };
    let rendered = openvpn_server_config(&server, directory).unwrap();
    assert!(rendered.contains("server 10.24.0.0 255.255.255.0\n"));
    assert!(!rendered.contains("server 10.24.0.0/24\n"));
    assert!(rendered.contains("dev tun\n"));
    assert!(rendered.contains("dh none\n"));
}

#[test]
fn openvpn_client_runtime_is_separate_from_server_runtime() {
    let directory = Path::new("/run/homekhelper/openvpn/clients");
    let client = OpenVpnClientApply {
        id: "home".into(),
        remote_host: "vpn.example.test".into(),
        remote_port: 1194,
        ca_certificate: "ca".into(),
        certificate: "certificate".into(),
        private_key: "private-key".into(),
    };
    let rendered = openvpn_client_config(&client, directory);
    let interface = openvpn_client_device_name(&client.id);
    assert!(rendered.contains(&format!("dev {interface}\n")));
    assert!(interface.starts_with("hk"));
    assert!(interface.len() <= 15);
    assert!(rendered.contains("/run/homekhelper/openvpn/clients/home/ca.crt"));
    assert!(!rendered.contains("/run/homekhelper/openvpn/home/ca.crt"));
}

#[test]
fn openvpn_rollback_restores_backup_when_staged_activation_left_no_live_directory() {
    let runtime = std::env::temp_dir().join(format!(
        "homekhelper-openvpn-rollback-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let live = runtime.join("vpn");
    let backup = runtime.join(".vpn.old");
    let failed = runtime.join(".vpn.failed");
    fs::create_dir_all(&backup).unwrap();
    fs::write(backup.join("server.conf"), b"previous runtime").unwrap();

    let displaced = restore_openvpn_runtime_files(&live, &backup, &failed).unwrap();

    assert!(!displaced);
    assert_eq!(
        fs::read(live.join("server.conf")).unwrap(),
        b"previous runtime"
    );
    assert!(!backup.exists());
    fs::remove_dir_all(runtime).unwrap();
}

#[test]
fn failed_openvpn_apply_restores_every_previous_runtime_file() {
    let runtime = std::env::temp_dir().join(format!(
        "homekhelper-openvpn-apply-rollback-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let live = runtime.join("shared");
    fs::create_dir_all(&live).unwrap();
    let previous = [
        ("ca.crt", b"previous CA".as_slice()),
        ("server.crt", b"previous certificate"),
        ("server.key", b"previous private key"),
        ("server.conf", b"previous configuration"),
    ];
    for (name, contents) in previous {
        fs::write(live.join(name), contents).unwrap();
    }

    let restart_calls = std::cell::Cell::new(0);
    let result = apply_openvpn_runtime_with(
        OpenVpnRuntimeApply {
            id: "shared",
            config: "new configuration".into(),
            ca_certificate: "new CA",
            certificate: "new certificate",
            private_key: "new private key",
            runtime: &runtime,
            unit: "homekhelper-openvpn@shared.service",
        },
        |_| {
            let call = restart_calls.get() + 1;
            restart_calls.set(call);
            if call == 1 {
                bail!("injected service health failure")
            }
            Ok(())
        },
    );

    assert!(result.is_err());
    assert_eq!(restart_calls.get(), 2, "activation and restored service");
    for (name, contents) in previous {
        assert_eq!(fs::read(live.join(name)).unwrap(), contents);
    }
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 1);
    fs::remove_dir_all(runtime).unwrap();
}

#[test]
fn stopping_openvpn_client_cannot_remove_same_id_server_runtime() {
    let runtime = std::env::temp_dir().join(format!(
        "homekhelper-openvpn-stop-isolation-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let server = runtime.join("shared");
    let client_root = runtime.join("clients");
    let client = client_root.join("shared");
    fs::create_dir_all(&server).unwrap();
    fs::create_dir_all(&client).unwrap();
    fs::write(server.join("server.conf"), b"server").unwrap();
    fs::write(client.join("server.conf"), b"client").unwrap();
    let stopped = std::cell::RefCell::new(Vec::new());

    remove_openvpn_runtime_with(
        &["shared".into()],
        &client_root,
        "homekhelper-openvpn-client",
        |unit| {
            stopped.borrow_mut().push(unit.to_owned());
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(
        *stopped.borrow(),
        ["homekhelper-openvpn-client@shared.service"]
    );
    assert!(!client.exists());
    assert_eq!(fs::read(server.join("server.conf")).unwrap(), b"server");
    fs::remove_dir_all(runtime).unwrap();
}

#[test]
fn failed_wireguard_apply_restores_exact_previous_owned_state() {
    #[derive(Clone)]
    struct OwnedState {
        configuration: Vec<u8>,
        addresses: Vec<String>,
        routes: Vec<String>,
        was_up: bool,
        dns: WireGuardDnsSnapshot,
    }

    let previous = OwnedState {
        configuration: b"[Interface]\nPrivateKey = prior-secret\n".to_vec(),
        addresses: vec!["10.7.0.1/24".into(), "fd42::1/64".into()],
        routes: vec!["10.7.0.0/24".into(), "fd42::/64".into()],
        was_up: true,
        dns: WireGuardDnsSnapshot {
            resolvers: vec!["100.64.0.53".parse().unwrap()],
            domains: vec!["home.example.test".into()],
        },
    };
    let live = std::cell::RefCell::new(previous.clone());
    let apply_result = apply_with_rollback(
        || {
            let mut live = live.borrow_mut();
            live.configuration = b"[Interface]\nPrivateKey = partially-applied\n".to_vec();
            live.addresses = vec!["192.0.2.7/24".into()];
            live.routes = vec!["0.0.0.0/0".into()];
            live.was_up = false;
            live.dns = WireGuardDnsSnapshot {
                resolvers: vec!["192.0.2.53".parse().unwrap()],
                domains: vec![".".into()],
            };
            bail!("injected WireGuard network apply failure")
        },
        || {
            *live.borrow_mut() = previous.clone();
            Ok(())
        },
        "WireGuard rollback also failed",
    );

    assert!(apply_result.is_err());
    let live = live.borrow();
    assert_eq!(live.configuration, previous.configuration);
    assert_eq!(live.addresses, previous.addresses);
    assert_eq!(live.routes, previous.routes);
    assert_eq!(live.was_up, previous.was_up);
    assert_eq!(live.dns, previous.dns);
}

#[test]
fn wireguard_snapshot_routes_accept_only_concrete_cidrs() {
    assert!(valid_wireguard_cidr("10.44.0.2/32"));
    assert!(valid_wireguard_cidr("fd42::2/128"));
    assert!(!valid_wireguard_cidr("default"));
    assert!(!valid_wireguard_cidr("10.44.0.2/99"));
    assert!(!valid_wireguard_cidr("not-an-address/24"));
    assert_eq!(
        normalise_wireguard_route("10.44.0.2").as_deref(),
        Some("10.44.0.2/32")
    );
    assert_eq!(
        normalise_wireguard_route("fd42::2").as_deref(),
        Some("fd42::2/128")
    );
    assert!(normalise_wireguard_route("default").is_none());
}

#[derive(Default)]
struct FakeWireGuardDnsApplier {
    links: std::sync::Mutex<BTreeMap<String, WireGuardDnsSnapshot>>,
    events: std::sync::Mutex<Vec<String>>,
    fail_next_apply: std::sync::Mutex<bool>,
}

impl WireGuardDnsApplier for FakeWireGuardDnsApplier {
    fn snapshot(&self, interface: &str) -> Result<Option<WireGuardDnsSnapshot>> {
        Ok(self.links.lock().unwrap().get(interface).cloned())
    }

    fn apply(&self, interface: &str, snapshot: &WireGuardDnsSnapshot) -> Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("apply:{interface}"));
        if std::mem::take(&mut *self.fail_next_apply.lock().unwrap()) {
            self.links.lock().unwrap().insert(
                interface.into(),
                WireGuardDnsSnapshot {
                    resolvers: vec!["203.0.113.53".parse().unwrap()],
                    domains: vec!["~partial.example.test".into()],
                },
            );
            bail!("injected resolvectl apply failure")
        }
        self.links
            .lock()
            .unwrap()
            .insert(interface.into(), snapshot.clone());
        Ok(())
    }

    fn revert(&self, interface: &str) -> Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("revert:{interface}"));
        self.links.lock().unwrap().remove(interface);
        Ok(())
    }
}

#[test]
fn tailnet_status_requires_running_self_identity_and_tailnet_ip() {
    let valid = br#"{"BackendState":"Running","Self":{"ID":"node-123","TailscaleIPs":["100.90.0.12","fd7a:115c:a1e0::12"],"HostName":"server"},"Peer":null}"#;
    let identity = parse_tailnet_identity(valid).unwrap();
    assert_eq!(identity.self_id, "node-123");
    assert!(identity.ips.contains(&"100.90.0.12".parse().unwrap()));

    let stopped =
        br#"{"BackendState":"Stopped","Self":{"ID":"node-123","TailscaleIPs":["100.90.0.12"]}}"#;
    assert!(parse_tailnet_identity(stopped).is_err());
    let absent = br#"{"BackendState":"Running","Self":null}"#;
    assert!(parse_tailnet_identity(absent).is_err());
    let non_tailnet_ip =
        br#"{"BackendState":"Running","Self":{"ID":"node-123","TailscaleIPs":["192.168.1.2"]}}"#;
    assert!(parse_tailnet_identity(non_tailnet_ip).is_err());

    let opaque_id = br#"{"BackendState":"Running","Self":{"ID":"node:opaque/123+v2","TailscaleIPs":["100.90.0.13"]}}"#;
    assert_eq!(
        parse_tailnet_identity(opaque_id).unwrap().self_id,
        "node:opaque/123+v2"
    );
    let whitespace_id =
        br#"{"BackendState":"Running","Self":{"ID":"node id","TailscaleIPs":["100.90.0.13"]}}"#;
    assert!(parse_tailnet_identity(whitespace_id).is_err());
    let control_id =
        br#"{"BackendState":"Running","Self":{"ID":"node\nid","TailscaleIPs":["100.90.0.13"]}}"#;
    assert!(parse_tailnet_identity(control_id).is_err());
}

#[test]
fn tailnet_dns_apply_restores_exact_snapshot_and_refuses_external_drift() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-tailnet-dns-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let path = root.join("tailnet-dns.json");
    let applier = FakeWireGuardDnsApplier::default();
    let previous = WireGuardDnsSnapshot {
        resolvers: vec!["192.0.2.53".parse().unwrap()],
        domains: vec!["~admin.example.test".into()],
    };
    let desired = TailnetDnsApply {
        resolvers: vec!["100.64.0.53".parse().unwrap()],
        domains: vec!["home.example.test".into()],
    };
    applier
        .links
        .lock()
        .unwrap()
        .insert("tailscale0".into(), previous.clone());

    *applier.fail_next_apply.lock().unwrap() = true;
    assert!(apply_tailnet_dns_at(&path, false, "node-123", &desired, &applier).is_err());
    assert_eq!(
        applier.snapshot("tailscale0").unwrap(),
        Some(previous.clone())
    );
    assert!(read_tailnet_dns_state_at(&path, false).unwrap().is_none());

    apply_tailnet_dns_at(&path, false, "node-123", &desired, &applier).unwrap();
    let managed = applier.snapshot("tailscale0").unwrap().unwrap();
    assert_eq!(managed.resolvers, desired.resolvers);
    assert_eq!(managed.domains, ["~home.example.test"]);
    let ownership = read_tailnet_dns_state_at(&path, false).unwrap().unwrap();
    assert_eq!(ownership.tailnet_self_id, "node-123");
    assert_eq!(ownership.previous, previous);

    applier.links.lock().unwrap().insert(
        "tailscale0".into(),
        WireGuardDnsSnapshot {
            resolvers: vec!["192.0.2.54".parse().unwrap()],
            domains: vec!["~external.example.test".into()],
        },
    );
    assert!(clear_tailnet_dns_at(&path, false, "node-123", &applier).is_err());
    assert!(read_tailnet_dns_state_at(&path, false).unwrap().is_some());

    applier
        .links
        .lock()
        .unwrap()
        .insert("tailscale0".into(), managed);
    clear_tailnet_dns_at(&path, false, "node-123", &applier).unwrap();
    assert_eq!(applier.snapshot("tailscale0").unwrap(), Some(previous));
    assert!(read_tailnet_dns_state_at(&path, false).unwrap().is_none());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn wireguard_split_dns_write_rollback_and_remove_stay_on_the_owned_link() {
    let applier = FakeWireGuardDnsApplier::default();
    let previous = WireGuardDnsSnapshot {
        resolvers: vec!["192.0.2.53".parse().unwrap()],
        domains: vec!["old.example.test".into()],
    };
    let requested = WireGuardDnsSnapshot {
        resolvers: vec!["100.64.0.53".parse().unwrap()],
        domains: vec!["home.example.test".into()],
    };
    let unrelated = WireGuardDnsSnapshot {
        resolvers: vec!["192.0.2.54".parse().unwrap()],
        domains: vec!["other.example.test".into()],
    };
    applier
        .links
        .lock()
        .unwrap()
        .insert("wg-home".into(), previous.clone());
    applier
        .links
        .lock()
        .unwrap()
        .insert("wg-other".into(), unrelated.clone());

    let snapshot = applier.snapshot("wg-home").unwrap();
    apply_wireguard_dns(&applier, "wg-home", &requested).unwrap();
    assert_eq!(applier.snapshot("wg-home").unwrap(), Some(requested));
    restore_wireguard_dns(&applier, "wg-home", snapshot.as_ref()).unwrap();
    assert_eq!(applier.snapshot("wg-home").unwrap(), Some(previous));
    restore_wireguard_dns(&applier, "wg-home", None).unwrap();
    assert_eq!(applier.snapshot("wg-home").unwrap(), None);
    assert_eq!(applier.snapshot("wg-other").unwrap(), Some(unrelated));
    assert_eq!(
        *applier.events.lock().unwrap(),
        ["apply:wg-home", "apply:wg-home", "revert:wg-home"]
    );
}

#[test]
fn wireguard_dns_is_restored_if_owned_interface_removal_fails() {
    let applier = FakeWireGuardDnsApplier::default();
    let previous = WireGuardDnsSnapshot {
        resolvers: vec!["100.64.0.53".parse().unwrap()],
        domains: vec!["home.example.test".into()],
    };
    applier
        .links
        .lock()
        .unwrap()
        .insert("wg-home".into(), previous.clone());

    let result = remove_wireguard_interface_with_dns("wg-home", &applier, |_| {
        bail!("injected interface deletion failure")
    });

    assert!(result.is_err());
    assert_eq!(applier.snapshot("wg-home").unwrap(), Some(previous));
    assert_eq!(
        *applier.events.lock().unwrap(),
        ["revert:wg-home", "apply:wg-home"]
    );
}

#[test]
fn storage_format_preflight_detects_mounted_children() {
    let unmounted = serde_json::json!({
        "blockdevices": [{"path":"/dev/vdb", "mountpoints":[null], "children":[{"path":"/dev/vdb1", "mountpoints":[null]}]}]
    });
    let mounted_child = serde_json::json!({
        "blockdevices": [{"path":"/dev/vdb", "mountpoints":[null], "children":[{"path":"/dev/vdb1", "mountpoints":["/"]}]}]
    });
    assert!(!storage_mounts_present(&unmounted).unwrap());
    assert!(storage_mounts_present(&mounted_child).unwrap());
}

#[test]
fn storage_format_preflight_rejects_unknown_mountpoint_shapes() {
    for mountpoints in [
        serde_json::json!(42),
        serde_json::json!({"path":"/"}),
        serde_json::json!([null, false]),
        serde_json::json!([{"path":"/"}]),
    ] {
        let inventory = serde_json::json!({
            "blockdevices": [{"path":"/dev/vdb", "mountpoints": mountpoints}]
        });
        assert!(storage_mounts_present(&inventory).is_err());
    }
}

#[test]
fn storage_format_preflight_rejects_active_sysfs_holders_recursively() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-storage-holders-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let sysfs_devices = root.join("sys/dev/block");
    for device_number in ["252:16", "252:17"] {
        fs::create_dir_all(sysfs_devices.join(device_number).join("holders")).unwrap();
    }
    let inventory = serde_json::json!({
        "blockdevices": [{
            "path": "/dev/vdb",
            "maj:min": "252:16",
            "children": [{
                "path": "/dev/vdb1",
                "maj:min": "252:17",
                "children": []
            }]
        }]
    });

    assert!(ensure_storage_inventory_has_no_active_holders(&inventory, &sysfs_devices).is_ok());
    fs::write(
        sysfs_devices.join("252:17/holders/dm-0"),
        "active mapper holder",
    )
    .unwrap();
    let error =
        ensure_storage_inventory_has_no_active_holders(&inventory, &sysfs_devices).unwrap_err();
    assert!(error.to_string().contains("active block-device holders"));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn bounded_capture_drains_without_retaining_unbounded_runtime_output() {
    let output = drain_bounded(std::io::Cursor::new(vec![b'x'; 32]), 8).unwrap();
    assert!(output.exceeded);
    assert_eq!(output.bytes, vec![b'x'; 8]);

    let exact = drain_bounded(std::io::Cursor::new(vec![b'y'; 8]), 8).unwrap();
    assert!(!exact.exceeded);
    assert_eq!(exact.bytes, vec![b'y'; 8]);
}

#[test]
fn tpm_credential_plaintext_capture_is_discarded_on_timeout() {
    let partial_plaintext = zeroize::Zeroizing::new(b"partial-decrypted-secret".to_vec());
    let result = finish_tpm_credential_output(
        Ok(partial_plaintext),
        Err(anyhow::anyhow!("controlled TPM timeout")),
        homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES,
    );
    assert!(result.is_err());
}

#[test]
fn network_attachment_inspection_accepts_only_a_runtime_network_map() {
    assert!(network_map_contains(br#"{"private": {"NetworkID": "id"}}"#, "private").unwrap());
    assert!(!network_map_contains(br#"{"private": null}"#, "other").unwrap());
    assert!(network_map_contains(br#"[]"#, "private").is_ok());
    assert!(network_map_contains(b"not JSON", "private").is_err());
}

#[test]
fn webdav_sidecar_runs_only_for_typed_webdav_shares() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-webdav-config-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    let config = root.join("webdav.json");
    fs::write(&config, "[]").unwrap();
    assert!(!webdav_sidecar_should_run(&config).unwrap());
    let share = ShareDefinition {
        id: "family".into(),
        name: "Family".into(),
        path: PathBuf::from("/srv/homekhelper/shares/family"),
        provider: ShareProvider::Webdav,
        read_only: true,
        allowed_clients: vec![],
        allowed_users: vec![],
    };
    fs::write(&config, serde_json::to_vec(&vec![share]).unwrap()).unwrap();
    assert!(webdav_sidecar_should_run(&config).unwrap());
    fs::write(&config, "not JSON").unwrap();
    assert!(webdav_sidecar_should_run(&config).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn binding_refuses_to_replace_a_regular_file() {
    let path = std::env::temp_dir().join(format!(
        "homekhelper-privileged-socket-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::write(&path, "not a socket").unwrap();
    assert!(bind_socket(&path, 0).is_err());
    fs::remove_file(path).unwrap();
}

#[test]
fn failed_create_only_rolls_back_new_volume_when_runtime_confirms_absence() {
    assert!(container_absence_allows_volume_rollback(Ok(false)));
    assert!(!container_absence_allows_volume_rollback(Ok(true)));
    assert!(!container_absence_allows_volume_rollback(Err(
        anyhow::anyhow!("runtime inventory unavailable")
    )));
}

#[test]
fn failed_container_cleanup_removes_only_new_directory_volumes() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-rollback-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let new_volume = root.join("new");
    let existing_volume = root.join("existing");
    fs::create_dir_all(&new_volume).unwrap();
    fs::create_dir_all(&existing_volume).unwrap();
    fs::write(existing_volume.join("keep"), "application data").unwrap();

    rollback_newly_created_managed_volumes(&[NewlyCreatedManagedVolume {
        path: new_volume.clone(),
        is_btrfs_subvolume: false,
    }])
    .unwrap();

    assert!(!new_volume.exists());
    assert_eq!(
        fs::read_to_string(existing_volume.join("keep")).unwrap(),
        "application data"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_shared_volume_create_removes_only_its_new_empty_parent() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-shared-volume-rollback-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let shared_root = root.join(".homekhelper-shared");
    fs::create_dir_all(&shared_root).unwrap();
    let metadata = fs::symlink_metadata(&shared_root).unwrap();
    let identity = (metadata.dev(), metadata.ino());
    let owner_uid = metadata.uid();

    remove_created_empty_shared_volume_root(&shared_root, &root, identity, owner_uid).unwrap();
    assert!(!shared_root.exists());

    fs::create_dir(&shared_root).unwrap();
    let replacement = fs::symlink_metadata(&shared_root).unwrap();
    let replacement_identity = (replacement.dev(), replacement.ino());
    let stale_identity = (
        replacement_identity.0,
        replacement_identity.1.wrapping_add(1),
    );
    let error =
        remove_created_empty_shared_volume_root(&shared_root, &root, stale_identity, owner_uid)
            .unwrap_err();
    assert!(error.to_string().contains("no longer a real directory"));
    assert!(shared_root.is_dir());

    fs::write(shared_root.join("keep"), "retained shared volume").unwrap();
    remove_created_empty_shared_volume_root(&shared_root, &root, replacement_identity, owner_uid)
        .unwrap();
    assert_eq!(
        fs::read_to_string(shared_root.join("keep")).unwrap(),
        "retained shared volume"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_container_cleanup_reports_orphaned_paths_and_continues_in_reverse_order() {
    let paths = ["volume", "container"].map(|name| PathBuf::from(format!("/managed/app/{name}")));
    let volumes = paths
        .iter()
        .map(|path| NewlyCreatedManagedVolume {
            path: path.clone(),
            is_btrfs_subvolume: true,
        })
        .collect::<Vec<_>>();
    let mut attempted = Vec::new();

    let error = rollback_newly_created_managed_volumes_with(&volumes, |volume| {
        attempted.push(volume.path.clone());
        if volume.path == paths[0] {
            bail!("injected subvolume deletion failure")
        }
        Ok(())
    })
    .unwrap_err();

    assert_eq!(attempted, [paths[1].clone(), paths[0].clone()]);
    let message = format!("{error:#}");
    assert!(message.contains("/managed/app/volume"));
    assert!(message.contains("injected subvolume deletion failure"));
}

#[test]
fn managed_volume_retirement_removes_only_verified_source() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-retirement-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let source = root.join("old-root/app/config");
    let target = root.join("new-root/app/config");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(source.join("old"), "source data").unwrap();
    fs::write(target.join("new"), "verified destination data").unwrap();

    let receipt = "123e4567-e89b-42d3-a456-426614174000";
    let canonical_source = fs::canonicalize(&source).unwrap();
    let retired_path = std::cell::RefCell::new(None);
    retire_verified_managed_volume_source(&source, &target, receipt, receipt, |path| {
        *retired_path.borrow_mut() = Some(path.to_path_buf());
        fs::remove_dir_all(path)?;
        Ok(())
    })
    .unwrap();

    assert_eq!(retired_path.into_inner(), Some(canonical_source));
    assert!(!source.exists());
    assert_eq!(
        fs::read_to_string(target.join("new")).unwrap(),
        "verified destination data"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_retirement_retry_finishes_after_source_was_already_removed() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-retirement-retry-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let source_root = root.join("old-root");
    let target_container = root.join("new-root/app");
    let source = source_root.join("app/config");
    let target = target_container.join("config");
    fs::create_dir_all(&source_root).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("new"), "verified destination data").unwrap();

    let receipt = "123e4567-e89b-42d3-a456-426614174000";
    complete_idempotent_managed_volume_retirement(
        &source,
        None,
        &source_root,
        &target,
        &target_container,
        receipt,
        receipt,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(target.join("new")).unwrap(),
        "verified destination data"
    );

    let error = complete_idempotent_managed_volume_retirement(
        &source,
        None,
        &source_root,
        &target,
        &target_container,
        "123e4567-e89b-42d3-a456-426614174001",
        receipt,
    )
    .unwrap_err();
    assert!(error.to_string().contains("receipt does not match"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_retirement_rejects_replaced_destination_receipt() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-retirement-receipt-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let source = root.join("old-root/app/config");
    let target = root.join("new-root/app/config");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(source.join("keep"), "source must remain").unwrap();
    fs::write(target.join("new"), "replacement destination").unwrap();

    let mut delete_called = false;
    let error = retire_verified_managed_volume_source(
        &source,
        &target,
        "123e4567-e89b-42d3-a456-426614174000",
        "123e4567-e89b-42d3-a456-426614174001",
        |_| {
            delete_called = true;
            Ok(())
        },
    )
    .unwrap_err();

    assert!(error.to_string().contains("receipt does not match"));
    assert!(!delete_called);
    assert_eq!(
        fs::read_to_string(source.join("keep")).unwrap(),
        "source must remain"
    );
    assert_eq!(
        fs::read_to_string(target.join("new")).unwrap(),
        "replacement destination"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retrying_copy_rollback_removes_only_an_empty_orphan_container_root() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-copy-rollback-retry-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    let empty_container = root.join("media-app");
    fs::create_dir(&empty_container).unwrap();

    finish_idempotent_managed_volume_copy_rollback(&empty_container, &root).unwrap();
    assert!(!empty_container.exists());

    let retained_container = root.join("another-app");
    fs::create_dir(&retained_container).unwrap();
    fs::write(
        retained_container.join("other-volume"),
        "preserve sibling data",
    )
    .unwrap();
    finish_idempotent_managed_volume_copy_rollback(&retained_container, &root).unwrap();
    assert_eq!(
        fs::read_to_string(retained_container.join("other-volume")).unwrap(),
        "preserve sibling data"
    );

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn managed_volume_retirement_rejects_symlink_before_deleting() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-retirement-symlink-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let actual_source = root.join("actual-source");
    let source_alias = root.join("source-alias");
    let target = root.join("target");
    fs::create_dir_all(&actual_source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(actual_source.join("keep"), "must remain").unwrap();
    std::os::unix::fs::symlink(&actual_source, &source_alias).unwrap();

    let mut delete_called = false;
    assert!(
        retire_verified_managed_volume_source(
            &source_alias,
            &target,
            "123e4567-e89b-42d3-a456-426614174000",
            "123e4567-e89b-42d3-a456-426614174000",
            |_| {
                delete_called = true;
                Ok(())
            },
        )
        .is_err()
    );

    assert!(!delete_called);
    assert_eq!(
        fs::read_to_string(actual_source.join("keep")).unwrap(),
        "must remain"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn backup_snapshot_recovery_waits_a_full_day_and_rejects_future_timestamps() {
    const DAY: u64 = 24 * 60 * 60;
    assert!(!backup_snapshot_cleanup_age_allowed(1_000, 1_000 + DAY - 1));
    assert!(backup_snapshot_cleanup_age_allowed(1_000, 1_000 + DAY));
    assert!(!backup_snapshot_cleanup_age_allowed(1_001, 1_000 + DAY));
    assert!(backup_snapshot_cleanup_age_allowed(0, DAY));
    assert!(!backup_snapshot_orphan_cleanup_age_allowed(
        1_000,
        1_000 + DAY - 1
    ));
    assert!(backup_snapshot_orphan_cleanup_age_allowed(
        1_000,
        1_000 + DAY
    ));
    assert!(!backup_snapshot_orphan_cleanup_age_allowed(-1, 1_000 + DAY));
}

#[test]
fn managed_volume_root_unregistration_refuses_backup_leases_and_orphan_snapshots() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-root-unregister-backup-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mount_path = root.join("external-volume");
    fs::create_dir_all(mount_path.join(".homekhelper")).unwrap();

    let mut leases = BTreeMap::new();
    assert!(validate_managed_volume_root_backup_state("archive", &mount_path, &leases).is_ok());

    leases.insert(
        "123e4567-e89b-42d3-a456-426614174000".into(),
        BackupSnapshotLeaseRecord {
            source: ManagedBackupVolumeSource {
                storage_root_id: "archive".into(),
                app_id: "media-app".into(),
                volume_id: "config".into(),
                shared_scope: None,
                quiesce_runtime: None,
            },
            created_at_unix_seconds: 1,
        },
    );
    assert!(
        validate_managed_volume_root_backup_state("archive", &mount_path, &leases)
            .unwrap_err()
            .to_string()
            .contains("backup snapshot leases")
    );
    assert!(
        validate_managed_volume_root_backup_state("different-root", &mount_path, &leases).is_ok(),
        "a lease on another storage root must not pin this volume"
    );

    leases.clear();
    let snapshots = mount_path.join(".homekhelper/backup-snapshots");
    fs::create_dir(&snapshots).unwrap();
    fs::write(snapshots.join("untracked-snapshot"), "orphan marker").unwrap();
    assert!(
        validate_managed_volume_root_backup_state("archive", &mount_path, &leases)
            .unwrap_err()
            .to_string()
            .contains("not empty")
    );

    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn managed_volume_root_registry_is_published_after_directory_syncs() {
    use std::cell::{Cell, RefCell};

    let mount_path = Path::new("/mnt/archive");
    let reserved_parent = mount_path.join(".homekhelper");
    let events = RefCell::new(Vec::new());
    commit_managed_volume_root_registration(
        mount_path,
        &reserved_parent,
        |path| {
            events.borrow_mut().push(format!("sync:{}", path.display()));
            Ok(())
        },
        || {
            events.borrow_mut().push("publish-registry".into());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        events.into_inner(),
        [
            "sync:/mnt/archive",
            "sync:/mnt/archive/.homekhelper",
            "publish-registry"
        ]
    );

    let published = Cell::new(false);
    let error = commit_managed_volume_root_registration(
        mount_path,
        &reserved_parent,
        |path| {
            if path == reserved_parent.as_path() {
                bail!("injected directory sync failure")
            }
            Ok(())
        },
        || {
            published.set(true);
            Ok(())
        },
    )
    .unwrap_err();
    assert!(error.to_string().contains("sync managed storage directory"));
    assert!(
        !published.get(),
        "registry must not publish after a sync failure"
    );
}

#[test]
fn btrfs_copy_receipt_requires_one_canonical_non_nil_uuid() {
    let uuid = "123e4567-e89b-42d3-a456-426614174000";
    assert_eq!(
        parse_btrfs_subvolume_uuid(&format!("Name: config\nUUID: {uuid}\nParent UUID: -\n"))
            .unwrap(),
        uuid
    );
    assert!(parse_btrfs_subvolume_uuid("Name: config\nUUID: not-a-uuid\n").is_err());
    assert!(
        parse_btrfs_subvolume_uuid("Name: config\nUUID: 00000000-0000-0000-0000-000000000000\n")
            .is_err()
    );
    assert!(parse_btrfs_subvolume_uuid("Name: config\n").is_err());
}

#[test]
fn managed_copy_receipt_retry_is_idempotent_and_fails_closed_on_conflicts() {
    let receipt = ManagedVolumeCopyReceipt {
        source_root: "default".into(),
        target_root: "archive".into(),
        container: "media-app".into(),
        shared_scope: None,
        volume: "config".into(),
        token: "123e4567-e89b-42d3-a456-426614174000".into(),
        target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174001".into(),
        published: false,
    };

    assert_eq!(
        managed_volume_copy_retry_action(&receipt, None, Some(&receipt.target_subvolume_uuid),)
            .unwrap(),
        ManagedVolumeCopyRetryAction::PublishStaged,
    );
    assert_eq!(
        managed_volume_copy_retry_action(&receipt, Some(&receipt.target_subvolume_uuid), None,)
            .unwrap(),
        ManagedVolumeCopyRetryAction::CommitPublished,
    );

    let mut committed = receipt.clone();
    committed.published = true;
    assert_eq!(
        managed_volume_copy_retry_action(&committed, Some(&committed.target_subvolume_uuid), None,)
            .unwrap(),
        ManagedVolumeCopyRetryAction::ReturnCommitted,
    );
    assert!(managed_volume_copy_retry_action(&receipt, None, None).is_err());
    assert!(
        managed_volume_copy_retry_action(
            &receipt,
            Some("123e4567-e89b-42d3-a456-426614174002"),
            None,
        )
        .is_err()
    );
    assert!(
        managed_volume_copy_retry_action(
            &receipt,
            Some(&receipt.target_subvolume_uuid),
            Some(&receipt.target_subvolume_uuid),
        )
        .is_err()
    );
}

#[test]
fn legacy_managed_volume_receipts_keep_the_original_key_and_decode_without_scope() {
    let legacy_json = r#"{"source_root":"default","target_root":"archive","container":"media-app","volume":"config","token":"123e4567-e89b-42d3-a456-426614174000","target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174001","published":true}"#;
    let receipt: ManagedVolumeCopyReceipt = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(receipt.shared_scope, None);
    assert!(managed_volume_copy_receipt_matches_recovery(
        &receipt,
        "default",
        "archive",
        "media-app",
        None,
    ));
    assert!(!managed_volume_copy_receipt_matches_recovery(
        &receipt,
        "default",
        "archive",
        "media-app",
        Some("media-app"),
    ));
    assert_eq!(
        managed_volume_copy_receipt_key(
            &receipt.source_root,
            &receipt.target_root,
            &receipt.container,
            None,
            &receipt.volume,
        ),
        "default\u{1f}archive\u{1f}media-app\u{1f}config",
    );
    assert_ne!(
        managed_volume_copy_receipt_key("default", "archive", "media", None, "db"),
        managed_volume_copy_receipt_key("default", "archive", "media", Some("media"), "db"),
    );
}

#[test]
fn managed_volume_copy_retry_retries_source_snapshot_cleanup_when_root_registered() {
    assert!(managed_volume_copy_source_snapshot_cleanup_required(true, true).unwrap());
    assert!(managed_volume_copy_source_snapshot_cleanup_required(false, true).unwrap());
    assert!(!managed_volume_copy_source_snapshot_cleanup_required(true, false).unwrap());
    assert!(managed_volume_copy_source_snapshot_cleanup_required(false, false).is_err());
}

#[test]
fn destructive_volume_migration_requires_exact_published_receipt() {
    let mut receipt = ManagedVolumeCopyReceipt {
        source_root: "default".into(),
        target_root: "archive".into(),
        container: "media-app".into(),
        shared_scope: None,
        volume: "config".into(),
        token: "123e4567-e89b-42d3-a456-426614174000".into(),
        target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174001".into(),
        published: false,
    };
    let key = managed_volume_copy_receipt_key(
        &receipt.source_root,
        &receipt.target_root,
        &receipt.container,
        None,
        &receipt.volume,
    );
    let mut ledger = ManagedVolumeCopyReceiptLedger::default();

    assert!(
        require_published_managed_volume_copy_receipt(
            &ledger,
            "default",
            "archive",
            "media-app",
            None,
            "config",
            &receipt.target_subvolume_uuid,
        )
        .is_err()
    );

    ledger.receipts.insert(key.clone(), receipt.clone());
    assert!(
        require_published_managed_volume_copy_receipt(
            &ledger,
            "default",
            "archive",
            "media-app",
            None,
            "config",
            &receipt.target_subvolume_uuid,
        )
        .is_err()
    );

    receipt.published = true;
    ledger.receipts.insert(key, receipt.clone());
    assert!(
        require_published_managed_volume_copy_receipt(
            &ledger,
            "default",
            "archive",
            "media-app",
            None,
            "config",
            "123e4567-e89b-42d3-a456-426614174002",
        )
        .is_err()
    );
    assert!(
        require_published_managed_volume_copy_receipt(
            &ledger,
            "default",
            "archive",
            "media-app",
            None,
            "config",
            &receipt.target_subvolume_uuid,
        )
        .is_ok()
    );
    assert!(
        require_published_managed_volume_copy_receipt(
            &ledger,
            "default",
            "other-target",
            "media-app",
            None,
            "config",
            &receipt.target_subvolume_uuid,
        )
        .is_err()
    );
}

#[test]
fn nested_btrfs_subvolume_inventory_is_empty_or_rejected_fail_closed() {
    assert!(!btrfs_subvolume_listing_has_children("\n  \n").unwrap());
    assert!(
        btrfs_subvolume_listing_has_children("ID 257 gen 18 top level 5 path app/config/cache\n")
            .unwrap()
    );
    assert!(btrfs_subvolume_listing_has_children(
        "ID 257 gen 18 top level 5 path app/config/cache with spaces\nID 258 gen 19 top level 5 path app/config/db\n"
    )
    .unwrap());
    assert!(btrfs_subvolume_listing_has_children("unexpected listing output\n").is_err());
    assert!(
        btrfs_subvolume_listing_has_children(
            "ID 257 gen 18 top level 5 path app/config/cache\ntruncated second row\n"
        )
        .is_err()
    );
}

#[test]
fn managed_backup_snapshot_rejects_nested_volume_listing_before_mutation() {
    let nested_listing = "ID 257 gen 18 top level 5 path app/config/database\n";
    assert!(btrfs_subvolume_listing_has_children(nested_listing).unwrap());
    assert!(!btrfs_subvolume_listing_has_children("\n  \n").unwrap());
    assert!(btrfs_subvolume_listing_has_children("truncated listing\n").is_err());
}

#[test]
fn managed_volume_copy_roots_must_not_alias_or_nest() {
    assert!(
        validate_distinct_managed_volume_roots(
            Path::new("/mnt/one/.homekhelper/containers"),
            Path::new("/mnt/two/.homekhelper/containers"),
        )
        .is_ok()
    );
    assert!(
        validate_distinct_managed_volume_roots(
            Path::new("/mnt/one/.homekhelper/containers"),
            Path::new("/mnt/one/.homekhelper/containers"),
        )
        .is_err()
    );
    assert!(
        validate_distinct_managed_volume_roots(
            Path::new("/mnt/one"),
            Path::new("/mnt/one/nested"),
        )
        .is_err()
    );
}

#[test]
fn managed_volume_copy_preflight_rejects_existing_destination_without_mutation() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-copy-preflight-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    assert!(
        validate_managed_volume_copy_target_at_root(&root, "media-app", None, "config", |_| {
            Ok(())
        })
        .is_ok(),
        "an absent container directory can be created later by the copy operation"
    );

    let target_volume = root.join("media-app/config");
    fs::create_dir_all(&target_volume).unwrap();
    let marker = target_volume.join("keep");
    fs::write(&marker, "pre-existing destination data").unwrap();
    let error =
        validate_managed_volume_copy_target_at_root(&root, "media-app", None, "config", |_| Ok(()))
            .unwrap_err();
    assert!(error.to_string().contains("already exists"));
    assert_eq!(
        fs::read_to_string(&marker).unwrap(),
        "pre-existing destination data"
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_copy_cleanup_removes_only_a_new_empty_target_container_root() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-copy-cleanup-empty-root-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let storage_root = root.join("managed");
    let created_container = storage_root.join("new-container");
    fs::create_dir_all(&created_container).unwrap();

    let error = with_copy_cleanup(
        anyhow::anyhow!("injected migration failure"),
        &created_container.join("homekhelper-copy-source"),
        &created_container.join("homekhelper-copy-received"),
        Some((&created_container, &storage_root)),
        false,
    );
    assert!(format!("{error:#}").contains("injected migration failure"));
    assert!(!created_container.exists());

    let existing_container = storage_root.join("existing-container");
    fs::create_dir_all(&existing_container).unwrap();
    with_copy_cleanup(
        anyhow::anyhow!("injected migration failure"),
        &existing_container.join("homekhelper-copy-source"),
        &existing_container.join("homekhelper-copy-received"),
        None,
        false,
    );
    assert!(existing_container.is_dir());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_published_copy_sync_restores_source_and_removes_only_its_target() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-copy-publish-sync-failure-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let source = root.join("source/media-app/config");
    let target_container = root.join("target/media-app");
    let target = target_container.join("config");
    let received = target_container.join("homekhelper-copy-123e4567-e89b-42d3-a456-426614174000");
    let source_snapshot =
        root.join("source/media-app/homekhelper-copy-123e4567-e89b-42d3-a456-426614174000");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(source.join("keep"), "original source data").unwrap();
    fs::write(target.join("copied"), "received destination data").unwrap();

    let error = rollback_failed_copy_publication(
        anyhow::anyhow!("injected directory sync failure"),
        &target,
        &source_snapshot,
        &received,
        None,
        true,
        |path| match fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        },
    );

    assert!(format!("{error:#}").contains("injected directory sync failure"));
    assert_eq!(
        fs::read_to_string(source.join("keep")).unwrap(),
        "original source data"
    );
    assert!(!target.exists());
    assert!(!received.exists());
    assert!(target_container.is_dir());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn copy_rollback_receipt_removes_only_its_temp_destination() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-copy-rollback-receipt-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let source = root.join("source/app/config");
    let target = root.join("target/app/config");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&target).unwrap();
    fs::write(source.join("keep"), "original volume").unwrap();
    fs::write(target.join("copied"), "copy from this transaction").unwrap();

    let receipt = ManagedVolumeCopyReceipt {
        source_root: "default".into(),
        target_root: "archive".into(),
        container: "app".into(),
        shared_scope: None,
        volume: "config".into(),
        token: "123e4567-e89b-42d3-a456-426614174000".into(),
        target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174001".into(),
        published: true,
    };
    let key = managed_volume_copy_receipt_key(
        &receipt.source_root,
        &receipt.target_root,
        &receipt.container,
        None,
        &receipt.volume,
    );
    let empty_ledger = ManagedVolumeCopyReceiptLedger::default();

    assert!(
        remove_copy_destination_after_receipt(
            CopyDestinationRollbackRequest {
                ledger: &empty_ledger,
                source_root: "default",
                target_root: "archive",
                container: "app",
                shared_scope: None,
                volume: "config",
                source: &source,
                target: &target,
                expected_uuid: &receipt.target_subvolume_uuid,
                actual_uuid: "123e4567-e89b-42d3-a456-426614174001",
            },
            |path| fs::remove_dir_all(path).map_err(Into::into),
        )
        .is_err()
    );
    assert!(target.exists());

    let mut ledger = ManagedVolumeCopyReceiptLedger::default();
    ledger.receipts.insert(key, receipt.clone());
    assert!(
        remove_copy_destination_after_receipt(
            CopyDestinationRollbackRequest {
                ledger: &ledger,
                source_root: "default",
                target_root: "archive",
                container: "app",
                shared_scope: None,
                volume: "config",
                source: &source,
                target: &target,
                expected_uuid: &receipt.target_subvolume_uuid,
                actual_uuid: "123e4567-e89b-42d3-a456-426614174000",
            },
            |path| fs::remove_dir_all(path).map_err(Into::into),
        )
        .is_err()
    );
    assert!(target.exists());

    remove_copy_destination_after_receipt(
        CopyDestinationRollbackRequest {
            ledger: &ledger,
            source_root: "default",
            target_root: "archive",
            container: "app",
            shared_scope: None,
            volume: "config",
            source: &source,
            target: &target,
            expected_uuid: &receipt.target_subvolume_uuid,
            actual_uuid: &receipt.target_subvolume_uuid,
        },
        |path| fs::remove_dir_all(path).map_err(Into::into),
    )
    .unwrap();
    assert!(!target.exists());
    assert_eq!(
        fs::read_to_string(source.join("keep")).unwrap(),
        "original volume"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_purge_preflights_all_paths_before_any_deletion() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-purge-plan-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let container_root = root.join("media");
    let valid_volume = container_root.join("config");
    let external = root.join("external");
    fs::create_dir_all(&valid_volume).unwrap();
    fs::create_dir_all(&external).unwrap();
    fs::write(valid_volume.join("keep"), "persistent application data").unwrap();
    fs::write(external.join("keep"), "outside the managed root").unwrap();
    std::os::unix::fs::symlink(&external, container_root.join("cache")).unwrap();

    let volumes = [
        ContainerVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            read_only: false,
            storage_root: None,
            shared_scope: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        },
        ContainerVolume {
            name: "cache".into(),
            mount_path: "/cache".into(),
            read_only: false,
            storage_root: None,
            shared_scope: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        },
    ];
    let volume_refs = volumes.iter().collect::<Vec<_>>();

    assert!(plan_managed_volume_purge_at_root("media", &root, None, &volume_refs, false).is_err());
    assert_eq!(
        fs::read_to_string(valid_volume.join("keep")).unwrap(),
        "persistent application data"
    );
    assert_eq!(
        fs::read_to_string(external.join("keep")).unwrap(),
        "outside the managed root"
    );

    fs::remove_file(container_root.join("cache")).unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_owner_is_only_set_on_new_data_and_never_repaired_implicitly() {
    assert_eq!(
        requested_managed_volume_owner(true, (0, 0), Some((1000, 1000))).unwrap(),
        Some((1000, 1000))
    );
    assert_eq!(
        requested_managed_volume_owner(false, (1000, 1000), Some((1000, 1000))).unwrap(),
        None
    );
    assert!(
        requested_managed_volume_owner(false, (0, 0), Some((1000, 1000))).is_err(),
        "a changed owner must never chown retained application data implicitly"
    );
    assert_eq!(
        requested_managed_volume_owner(false, (0, 0), None).unwrap(),
        None
    );
}

#[test]
fn managed_volume_purge_plan_ignores_missing_named_volume_without_touching_siblings() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-purge-missing-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let sibling = root.join("media/other");
    fs::create_dir_all(&sibling).unwrap();
    fs::write(sibling.join("keep"), "preserved").unwrap();
    let missing = ContainerVolume {
        name: "missing".into(),
        mount_path: "/missing".into(),
        read_only: false,
        storage_root: None,
        shared_scope: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
    };

    let plan = plan_managed_volume_purge_at_root("media", &root, None, &[&missing], false).unwrap();
    assert!(plan.is_empty());
    assert_eq!(
        fs::read_to_string(sibling.join("keep")).unwrap(),
        "preserved"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_purge_removes_one_workload_and_preserves_all_other_volumes() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-purge-retention-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    // Docker and Podman reach the same typed managed-volume purge implementation. The
    // runtime-specific live-container check happens before this shared filesystem path.
    for runtime in [ContainerRuntime::Docker, ContainerRuntime::Podman] {
        let runtime_root = root.join(format!("{runtime:?}").to_lowercase());
        let media_library = runtime_root.join("media/library");
        let media_cache = runtime_root.join("media/cache");
        let photos_uploads = runtime_root.join("photos/uploads");
        for volume in [&media_library, &media_cache, &photos_uploads] {
            fs::create_dir_all(volume).unwrap();
            fs::write(
                volume.join("sentinel"),
                volume.file_name().unwrap().to_string_lossy().as_bytes(),
            )
            .unwrap();
        }

        let (workload, volume_names) = match runtime {
            ContainerRuntime::Docker => ("media", ["library", "cache"]),
            ContainerRuntime::Podman => ("media", ["library", "cache"]),
        };
        let volumes = volume_names.map(|name| ContainerVolume {
            name: name.into(),
            mount_path: format!("/{name}"),
            read_only: false,
            storage_root: None,
            shared_scope: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        });
        let volume_refs = volumes.iter().collect::<Vec<_>>();
        let targets =
            plan_managed_volume_purge_at_root(workload, &runtime_root, None, &volume_refs, false)
                .unwrap();
        execute_managed_volume_purge_targets(targets).unwrap();

        assert!(
            !media_library.exists(),
            "{runtime:?} purge removes its library"
        );
        assert!(!media_cache.exists(), "{runtime:?} purge removes its cache");
        assert!(photos_uploads.join("sentinel").exists());
        assert!(!runtime_root.join("media").exists());
        assert_eq!(
            fs::read_to_string(photos_uploads.join("sentinel")).unwrap(),
            "uploads"
        );
    }

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_purge_preserves_undeclared_volume_siblings() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-managed-volume-purge-declared-only-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let declared = root.join("media/config");
    let undeclared = root.join("media/cache");
    fs::create_dir_all(&declared).unwrap();
    fs::create_dir_all(&undeclared).unwrap();
    fs::write(declared.join("sentinel"), "declared").unwrap();
    fs::write(undeclared.join("sentinel"), "undeclared").unwrap();
    let volume = ContainerVolume {
        name: "config".into(),
        mount_path: "/config".into(),
        read_only: false,
        storage_root: None,
        shared_scope: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
    };

    let targets =
        plan_managed_volume_purge_at_root("media", &root, None, &[&volume], false).unwrap();
    execute_managed_volume_purge_targets(targets).unwrap();

    assert!(
        !declared.exists(),
        "the explicitly declared volume is purged"
    );
    assert_eq!(
        fs::read_to_string(undeclared.join("sentinel")).unwrap(),
        "undeclared",
        "a sibling volume absent from the request remains untouched"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_volume_recompression_uses_fixed_recursive_btrfs_arguments() {
    for algorithm in ["zstd", "lzo", "zlib"] {
        let arguments = managed_volume_recompression_arguments(
            Path::new("/srv/containers/.homekhelper/containers/jellyfin/config"),
            algorithm,
        )
        .unwrap();
        let arguments = arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            arguments,
            vec![
                "filesystem".to_owned(),
                "defragment".to_owned(),
                "-r".to_owned(),
                format!("-c{algorithm}"),
                "/srv/containers/.homekhelper/containers/jellyfin/config".to_owned(),
            ]
        );
    }
    assert!(managed_volume_recompression_arguments(Path::new("relative"), "zstd").is_err());
    assert!(managed_volume_recompression_arguments(Path::new("/volume"), "fast").is_err());
}

#[test]
fn managed_volume_migration_recompresses_only_explicit_policies() {
    let path = Path::new("/srv/containers/.homekhelper/containers/jellyfin/config");
    assert!(
        managed_volume_copy_recompression_arguments(path, None)
            .unwrap()
            .is_none()
    );

    for (compression, algorithm) in [
        (ContainerVolumeBtrfsCompression::Zstd, "zstd"),
        (ContainerVolumeBtrfsCompression::Lzo, "lzo"),
        (ContainerVolumeBtrfsCompression::Zlib, "zlib"),
    ] {
        let arguments = managed_volume_copy_recompression_arguments(path, Some(&compression))
            .unwrap()
            .unwrap();
        let arguments = arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            arguments,
            vec![
                "filesystem".to_owned(),
                "defragment".to_owned(),
                "-r".to_owned(),
                format!("-c{algorithm}"),
                path.to_str().unwrap().to_owned(),
            ]
        );
    }
    assert!(
        managed_volume_copy_recompression_arguments(
            Path::new("relative"),
            Some(&ContainerVolumeBtrfsCompression::Zstd)
        )
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn managed_volume_copy_filesystem_flush_fails_closed() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-volume-sync-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();

    // Inject the flush operation so this test never calls syncfs on the host filesystem.
    let sync_called = Cell::new(false);
    let error = sync_managed_filesystem_with(&root, |fd| {
        assert!(fd >= 0);
        sync_called.set(true);
        Err(std::io::Error::other("injected sync failure"))
    })
    .unwrap_err();
    assert!(sync_called.get());
    assert!(format!("{error:#}").contains("injected sync failure"));

    let link = root.with_extension("symlink");
    symlink(&root, &link).unwrap();
    let sync_called = Cell::new(false);
    assert!(
        sync_managed_filesystem_with(&link, |_| {
            sync_called.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!sync_called.get(), "sync must not follow a symlinked root");

    fs::remove_file(link).unwrap();
    fs::remove_dir(root).unwrap();
}

#[test]
fn configured_container_roots_require_opaque_ids_and_absolute_paths() {
    let defaults = BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]);
    let registry = ContainerVolumeRootRegistry {
        roots: BTreeMap::from([(
            "fast-btrfs".into(),
            PathBuf::from("/srv/.homekhelper/containers"),
        )]),
    };
    let merged = merge_configured_managed_volume_roots(defaults.clone(), registry).unwrap();
    assert_eq!(
        merged.get("fast-btrfs"),
        Some(&PathBuf::from("/srv/.homekhelper/containers"))
    );
    assert_eq!(
        merged.get("default"),
        Some(&PathBuf::from("/var/lib/homekhelper"))
    );

    let unsafe_id = ContainerVolumeRootRegistry {
        roots: BTreeMap::from([(
            "../../etc".into(),
            PathBuf::from("/srv/.homekhelper/containers"),
        )]),
    };
    assert!(merge_configured_managed_volume_roots(defaults.clone(), unsafe_id).is_err());
    let relative_path = ContainerVolumeRootRegistry {
        roots: BTreeMap::from([("fast-btrfs".into(), PathBuf::from("relative"))]),
    };
    assert!(merge_configured_managed_volume_roots(defaults, relative_path).is_err());
    let default_override = ContainerVolumeRootRegistry {
        roots: BTreeMap::from([("default".into(), PathBuf::from("/srv/containers"))]),
    };
    assert!(
        merge_configured_managed_volume_roots(
            BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]),
            default_override
        )
        .is_err()
    );

    let duplicate_path = ContainerVolumeRootRegistry {
        roots: BTreeMap::from([(
            "fast-btrfs".into(),
            PathBuf::from("/srv/.homekhelper/containers"),
        )]),
    };
    assert!(
        merge_configured_managed_volume_roots(
            BTreeMap::from([(
                "default".into(),
                PathBuf::from("/srv/.homekhelper/containers")
            )]),
            duplicate_path
        )
        .is_err()
    );

    for overlapping_path in [
        "/var/lib/homekhelper/child/.homekhelper/containers",
        "/var/lib/.homekhelper/containers",
    ] {
        let registry = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([("fast-btrfs".into(), PathBuf::from(overlapping_path))]),
        };
        assert!(
            merge_configured_managed_volume_roots(
                BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]),
                registry
            )
            .is_err(),
            "overlapping managed root should be rejected: {overlapping_path}"
        );
    }

    // The registered data directory is a sibling of `homekhelper`, but its inferred mount
    // point is `/var/lib`. That mount would hide the default managed root, so checking only
    // the registered data directories is insufficient.
    let parent_mount = ContainerVolumeRootRegistry {
        roots: BTreeMap::from([(
            "fast-btrfs".into(),
            PathBuf::from("/var/lib/.homekhelper/containers"),
        )]),
    };
    assert!(
        merge_configured_managed_volume_roots(
            BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]),
            parent_mount,
        )
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn only_the_configured_daemon_uid_is_authorized() {
    assert!(authorize_peer_identity(1000, 1000, 1000, 1000).is_ok());
    assert!(authorize_peer_identity(1001, 1000, 1000, 1000).is_err());
    assert!(authorize_peer_identity(1000, 1001, 1000, 1000).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_account_names_reject_nul_bytes() {
    assert!(uid_for_user("homekhelper\0other").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn recovery_rotation_rejects_any_slot_shared_with_a_retained_key() {
    let current = BTreeSet::from([0, 1]);
    let old = BTreeSet::from([2, 3]);
    let new = BTreeSet::from([4]);
    assert!(ensure_recovery_keyslot_sets_safe(&current, &old, &new).is_ok());
    assert!(ensure_recovery_keyslot_sets_safe(&current, &BTreeSet::from([1]), &new).is_err());
    assert!(ensure_recovery_keyslot_sets_safe(&current, &old, &BTreeSet::from([3])).is_err());
    assert!(ensure_recovery_keyslot_sets_safe(&current, &old, &BTreeSet::from([0])).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_daemon_account_does_not_create_a_listening_socket() {
    let path = std::env::temp_dir().join(format!(
        "homekhelper-privileged-invalid-account-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    assert!(serve(&path, "homekhelper-account-that-must-not-exist").is_err());
    assert!(!path.exists());
}

#[cfg(target_os = "linux")]
mod luks_boot_and_btrfs_rescue_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::os::unix::fs::PermissionsExt;

    struct FakeLuksBootBackend {
        owner_uid: u32,
        boot_dir: PathBuf,
        cred_dir: PathBuf,
        registry_path: PathBuf,
        mounts: BTreeMap<String, StorageMountRecord>,
        active_keys: RefCell<BTreeSet<Vec<u8>>>,
        enabled_units: RefCell<BTreeSet<String>>,
        events: RefCell<Vec<String>>,
        fail_enable: Cell<bool>,
        fail_disable: Cell<bool>,
        fail_encrypt: Cell<bool>,
        mounted_keys: RefCell<Vec<Vec<u8>>>,
    }

    impl FakeLuksBootBackend {
        fn new(root: &Path, initial_key: &[u8]) -> Self {
            let boot_dir = root.join("luks-boot");
            let cred_dir = boot_dir.join("credentials");
            let registry_path = boot_dir.join("registry.json");
            // SAFETY: `libc::geteuid` has no preconditions and reads the current process effective UID.
            let owner_uid = unsafe { libc::geteuid() };
            ensure_luks_boot_directories_at(root, &boot_dir, &cred_dir, owner_uid).unwrap();
            let mut mounts = BTreeMap::new();
            mounts.insert(
                "archive".into(),
                StorageMountRecord {
                    id: "archive".into(),
                    filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
                    filesystem: ManagedStorageFilesystem::Btrfs,
                    mount_path: PathBuf::from("/mnt/homekhelper/storage/archive"),
                    device_source: PathBuf::from("/dev/mapper/hkh-vdb"),
                    description: storage_mount_description("archive"),
                    legacy_mount_major_minor: None,
                    block_device_major_minor: None,
                },
            );
            Self {
                owner_uid,
                boot_dir,
                cred_dir,
                registry_path,
                mounts,
                active_keys: RefCell::new(BTreeSet::from([initial_key.to_vec()])),
                enabled_units: RefCell::new(BTreeSet::new()),
                events: RefCell::new(Vec::new()),
                fail_enable: Cell::new(false),
                fail_disable: Cell::new(false),
                fail_encrypt: Cell::new(false),
                mounted_keys: RefCell::new(Vec::new()),
            }
        }
    }

    impl LuksBootBackend for FakeLuksBootBackend {
        fn owner_uid(&self) -> u32 {
            self.owner_uid
        }
        fn boot_dir(&self) -> &Path {
            &self.boot_dir
        }
        fn cred_dir(&self) -> &Path {
            &self.cred_dir
        }
        fn registry_path(&self) -> &Path {
            &self.registry_path
        }
        fn verify_device_identity(&self, device: &Path, identity: &str) -> Result<()> {
            if device == Path::new("/dev/vdb") && identity == "252:16" {
                Ok(())
            } else {
                bail!("unexpected device identity")
            }
        }
        fn test_key(&self, _device: &Path, _identity: &str, key: &[u8]) -> Result<bool> {
            Ok(self.active_keys.borrow().contains(key))
        }
        fn add_key(
            &self,
            _device: &Path,
            _identity: &str,
            old_key: &[u8],
            new_key: &[u8],
        ) -> Result<()> {
            let mut keys = self.active_keys.borrow_mut();
            if !keys.contains(old_key) {
                bail!("old key rejected")
            }
            keys.insert(new_key.to_vec());
            self.events.borrow_mut().push("add-key".into());
            Ok(())
        }
        fn remove_key(&self, _device: &Path, _identity: &str, key: &[u8]) -> Result<()> {
            self.active_keys.borrow_mut().remove(key);
            self.events.borrow_mut().push("remove-key".into());
            Ok(())
        }
        fn ensure_unmounted(&self, _device: &Path) -> Result<()> {
            Ok(())
        }
        fn ensure_no_holders(&self, _device: &Path) -> Result<()> {
            Ok(())
        }
        fn read_storage_mounts(&self) -> Result<BTreeMap<String, StorageMountRecord>> {
            Ok(self.mounts.clone())
        }
        fn encrypt_boot_key(&self, id: &str, key: &[u8]) -> Result<Vec<u8>> {
            if self.fail_encrypt.get() {
                bail!("injected TPM encryption failure")
            }
            let mut out = format!("tpm:{id}:").into_bytes();
            out.extend_from_slice(key);
            Ok(out)
        }
        fn enable_boot_unit(&self, id: &str) -> Result<()> {
            self.events.borrow_mut().push(format!("enable:{id}"));
            if self.fail_enable.get() {
                bail!("injected systemd enable failure")
            }
            self.enabled_units.borrow_mut().insert(id.to_owned());
            Ok(())
        }
        fn disable_boot_unit(&self, id: &str) -> Result<()> {
            self.events.borrow_mut().push(format!("disable:{id}"));
            if self.fail_disable.get() {
                bail!("injected systemd disable failure")
            }
            self.enabled_units.borrow_mut().remove(id);
            Ok(())
        }
        fn open_and_mount(&self, command: &LuksOpenAndMountCommand) -> Result<()> {
            if !self.active_keys.borrow().contains(&command.key.0) {
                bail!("LUKS key does not unlock device")
            }
            self.mounted_keys.borrow_mut().push(command.key.0.clone());
            self.events
                .borrow_mut()
                .push(format!("mount:{}", command.mount.id));
            Ok(())
        }
    }

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn provision_cmd(secret_key: &str, key: &[u8]) -> LuksBootUnlockProvisionCommand {
        LuksBootUnlockProvisionCommand {
            id: "archive".into(),
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            mapper: "hkh-vdb".into(),
            secret_key: secret_key.into(),
            key: LuksKeyMaterial(key.to_vec()),
            mount: StorageMountCommand {
                id: "archive".into(),
                filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
                filesystem: ManagedStorageFilesystem::Btrfs,
            },
            confirmation: "ENABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT archive".into(),
        }
    }

    #[test]
    fn luks_boot_unlock_lifecycle_provisions_unlocks_rotates_and_revokes() {
        let root = temp_test_dir("homekhelper-luks-boot-lifecycle");
        let systemd_creds = root.join("systemd-creds");
        fs::create_dir(&systemd_creds).unwrap();
        fs::set_permissions(&systemd_creds, fs::Permissions::from_mode(0o700)).unwrap();

        let initial_key = b"initial-luks-passphrase";
        let rotated_key = b"rotated-luks-passphrase";
        let backend = FakeLuksBootBackend::new(&root, initial_key);

        // 1. Provision boot unlock.
        let cred_name =
            provision_luks_boot_unlock_with(&provision_cmd("archive-key", initial_key), &backend)
                .unwrap();
        assert_eq!(cred_name, "homekhelper-luks-archive");
        assert!(backend.enabled_units.borrow().contains("archive"));
        let cred_path = luks_boot_credential_path_in(backend.cred_dir(), "archive").unwrap();
        assert_eq!(
            fs::read(&cred_path).unwrap(),
            [b"tpm:archive:".as_slice(), initial_key].concat()
        );

        // 2. Unlock & verify via systemd credential directory.
        let decrypted_path = systemd_creds.join("homekhelper-luks-archive");
        fs::write(&decrypted_path, initial_key).unwrap();
        fs::set_permissions(&decrypted_path, fs::Permissions::from_mode(0o600)).unwrap();
        run_luks_boot_unlock_with("archive", &systemd_creds, &backend).unwrap();
        assert_eq!(backend.mounted_keys.borrow().as_slice(), [initial_key]);

        // Loose permissions on decrypted systemd credential must be rejected.
        fs::set_permissions(&decrypted_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(run_luks_boot_unlock_with("archive", &systemd_creds, &backend).is_err());
        fs::set_permissions(&decrypted_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 3. Key rotation synchronizes the boot credential and registry secret reference.
        let rotate_cmd = LuksRotateKeyCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            old_secret_key: "archive-key".into(),
            new_secret_key: "archive-key-v2".into(),
            old_key: LuksKeyMaterial(initial_key.to_vec()),
            new_key: LuksKeyMaterial(rotated_key.to_vec()),
            confirmation: "ROTATE LUKS KEY /dev/vdb".into(),
        };
        rotate_luks_key_with(&rotate_cmd, &backend).unwrap();
        assert_eq!(
            fs::read(&cred_path).unwrap(),
            [b"tpm:archive:".as_slice(), rotated_key].concat()
        );
        let registry =
            read_luks_boot_registry_at(backend.registry_path(), backend.owner_uid()).unwrap();
        assert_eq!(registry["archive"].secret_key, "archive-key-v2");

        // Unlock with the rotated key succeeds.
        fs::write(&decrypted_path, rotated_key).unwrap();
        run_luks_boot_unlock_with("archive", &systemd_creds, &backend).unwrap();
        assert_eq!(backend.mounted_keys.borrow().len(), 2);
        assert_eq!(backend.mounted_keys.borrow()[1], rotated_key);

        // 4. Revoke removes unit enablement, registry entry, and encrypted credential.
        let revoke_cmd = LuksBootUnlockRevokeCommand {
            id: "archive".into(),
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            mount_id: "archive".into(),
            confirmation: "DISABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT archive".into(),
        };
        revoke_luks_boot_unlock_with(&revoke_cmd, &backend).unwrap();
        assert!(!backend.enabled_units.borrow().contains("archive"));
        assert!(!cred_path.exists());
        assert!(
            read_luks_boot_registry_at(backend.registry_path(), backend.owner_uid())
                .unwrap()
                .is_empty()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn luks_boot_unlock_rollback_restores_prior_state_on_systemd_and_write_failures() {
        let root = temp_test_dir("homekhelper-luks-boot-rollback");
        let initial_key = b"initial-luks-passphrase";
        let updated_key = b"updated-luks-passphrase";
        let backend = FakeLuksBootBackend::new(&root, initial_key);
        backend
            .active_keys
            .borrow_mut()
            .insert(updated_key.to_vec());

        // Case A: Fresh provision fails at systemd enable -> removes credential & registry.
        backend.fail_enable.set(true);
        let err =
            provision_luks_boot_unlock_with(&provision_cmd("archive-key", initial_key), &backend)
                .unwrap_err();
        assert!(format!("{err:#}").contains("prior state restored"));
        let cred_path = luks_boot_credential_path_in(backend.cred_dir(), "archive").unwrap();
        assert!(!cred_path.exists());
        assert!(
            read_luks_boot_registry_at(backend.registry_path(), backend.owner_uid())
                .unwrap()
                .is_empty()
        );
        assert!(
            backend
                .events
                .borrow()
                .ends_with(&["enable:archive".into(), "disable:archive".into()])
        );

        // Now succeed so we have an existing enrollment to test update & revoke rollbacks.
        backend.fail_enable.set(false);
        provision_luks_boot_unlock_with(&provision_cmd("archive-key", initial_key), &backend)
            .unwrap();
        let original_cred_bytes = fs::read(&cred_path).unwrap();

        // Case B: Re-provision fails at systemd enable -> restores previous credential & record.
        backend.fail_enable.set(true);
        assert!(
            provision_luks_boot_unlock_with(
                &provision_cmd("archive-key-new", updated_key),
                &backend,
            )
            .is_err()
        );
        assert_eq!(fs::read(&cred_path).unwrap(), original_cred_bytes);
        let registry =
            read_luks_boot_registry_at(backend.registry_path(), backend.owner_uid()).unwrap();
        assert_eq!(registry["archive"].secret_key, "archive-key");
        backend.fail_enable.set(false);

        // Case C: Rotation credential sync fails on registry write -> restores old credential bytes.
        fs::set_permissions(backend.boot_dir(), fs::Permissions::from_mode(0o500)).unwrap();
        let rotate_cmd = LuksRotateKeyCommand {
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            old_secret_key: "archive-key".into(),
            new_secret_key: "archive-key-v2".into(),
            old_key: LuksKeyMaterial(initial_key.to_vec()),
            new_key: LuksKeyMaterial(updated_key.to_vec()),
            confirmation: "ROTATE LUKS KEY /dev/vdb".into(),
        };
        let err = sync_luks_boot_credentials_for_rotation_with(&rotate_cmd, &backend).unwrap_err();
        fs::set_permissions(backend.boot_dir(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(format!("{err:#}").contains("synchronize its TPM boot credential"));
        assert_eq!(fs::read(&cred_path).unwrap(), original_cred_bytes);
        let registry =
            read_luks_boot_registry_at(backend.registry_path(), backend.owner_uid()).unwrap();
        assert_eq!(registry["archive"].secret_key, "archive-key");

        // Case D: Revoke fails at systemd disable -> re-enables unit and keeps credential/registry.
        let revoke_cmd = LuksBootUnlockRevokeCommand {
            id: "archive".into(),
            device: PathBuf::from("/dev/vdb"),
            device_identity: "252:16".into(),
            mount_id: "archive".into(),
            confirmation: "DISABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT archive".into(),
        };
        backend.fail_disable.set(true);
        assert!(revoke_luks_boot_unlock_with(&revoke_cmd, &backend).is_err());
        assert!(backend.enabled_units.borrow().contains("archive"));
        assert_eq!(fs::read(&cred_path).unwrap(), original_cred_bytes);
        backend.fail_disable.set(false);

        // Case E: Revoke fails after disable when credential removal fails on a read-only cred_dir.
        fs::set_permissions(backend.cred_dir(), fs::Permissions::from_mode(0o500)).unwrap();
        let err = revoke_luks_boot_unlock_with(&revoke_cmd, &backend).unwrap_err();
        fs::set_permissions(backend.cred_dir(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(format!("{err:#}").contains("revocation failed"));
        assert!(format!("{err:#}").contains("state rollback also failed"));
        assert_eq!(fs::read(&cred_path).unwrap(), original_cred_bytes);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn btrfs_orphan_snapshot_cleanup_enforces_safety_and_age_gates() {
        use std::os::unix::fs::MetadataExt;

        let root = temp_test_dir("homekhelper-btrfs-orphan-rescue");
        let snapshot_root = root.join("backup-snapshots");
        fs::create_dir(&snapshot_root).unwrap();
        let lease_id = "123e4567-e89b-42d3-a456-426614174000";

        // 1. Missing orphan snapshot is idempotent.
        let mut deleted = false;
        let already_absent = cleanup_untracked_backup_snapshot_with(
            &snapshot_root,
            lease_id,
            u64::MAX,
            |_| Ok(()),
            |_| Ok(()),
            |_| {
                deleted = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(already_absent);
        assert!(!deleted);

        // 2. Symlink at snapshot path is rejected without deleting target.
        let outside = root.join("outside-target");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "data").unwrap();
        let snapshot_path = snapshot_root.join(lease_id);
        std::os::unix::fs::symlink(&outside, &snapshot_path).unwrap();
        assert!(
            cleanup_untracked_backup_snapshot_with(
                &snapshot_root,
                lease_id,
                u64::MAX,
                |_| Ok(()),
                |_| Ok(()),
                |_| {
                    deleted = true;
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(!deleted);
        assert_eq!(fs::read_to_string(outside.join("keep")).unwrap(), "data");
        fs::remove_file(&snapshot_path).unwrap();

        // 3. Regular file at snapshot path is rejected.
        fs::write(&snapshot_path, "not a subvolume").unwrap();
        assert!(
            cleanup_untracked_backup_snapshot_with(
                &snapshot_root,
                lease_id,
                u64::MAX,
                |_| Ok(()),
                |_| Ok(()),
                |_| {
                    deleted = true;
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(!deleted);
        fs::remove_file(&snapshot_path).unwrap();

        // 4. Snapshot failing Btrfs read-only/subvolume checks is rejected.
        fs::create_dir(&snapshot_path).unwrap();
        let ctime = u64::try_from(fs::symlink_metadata(&snapshot_path).unwrap().ctime()).unwrap();
        assert!(
            cleanup_untracked_backup_snapshot_with(
                &snapshot_root,
                lease_id,
                ctime + 48 * 60 * 60,
                |_| Ok(()),
                |_| bail!("snapshot is writable or has nested subvolumes"),
                |_| {
                    deleted = true;
                    Ok(())
                },
            )
            .is_err()
        );
        assert!(!deleted);

        // 5. Snapshot younger than 24 hours is rejected.
        let err = cleanup_untracked_backup_snapshot_with(
            &snapshot_root,
            lease_id,
            ctime + 3600,
            |_| Ok(()),
            |_| Ok(()),
            |_| {
                deleted = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("less than 24 hours old"));
        assert!(!deleted);

        // 6. Valid old read-only orphan snapshot is deleted and returns Ok(false).
        let mut deleted_path = None;
        let already_absent = cleanup_untracked_backup_snapshot_with(
            &snapshot_root,
            lease_id,
            ctime + 24 * 60 * 60,
            |_| Ok(()),
            |_| Ok(()),
            |path| {
                deleted_path = Some(path.to_path_buf());
                Ok(())
            },
        )
        .unwrap();
        assert!(!already_absent);
        assert_eq!(deleted_path.as_deref(), Some(snapshot_path.as_path()));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn btrfs_mount_rescue_rejects_symlinked_paths_and_aliases() {
        let root = temp_test_dir("homekhelper-btrfs-mount-rescue");
        let real_parent = root.join("real");
        let real_mount = real_parent.join("mnt");
        fs::create_dir_all(&real_mount).unwrap();
        let symlink_parent = root.join("alias");
        std::os::unix::fs::symlink(&real_parent, &symlink_parent).unwrap();

        assert!(validate_no_symlink_path_components(&real_mount).is_ok());
        assert!(validate_no_symlink_path_components(&symlink_parent.join("mnt")).is_err());

        fs::remove_dir_all(root).unwrap();
    }
}
