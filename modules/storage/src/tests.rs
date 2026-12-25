#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_root_inventory_filters_paths_by_root_acl() {
    use homekhelper_auth::Subject;
    use homekhelper_plugin_api::{
        InvocationAuthorizationDecision, InvocationAuthorizer, InvocationContext,
    };
    use std::sync::Arc;

    struct DenyAll;
    #[async_trait::async_trait]
    impl InvocationAuthorizer for DenyAll {
        async fn can(&self, _: &str, _: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
    }

    let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(DenyAll))
        .with_authorized_decisions([
            InvocationAuthorizationDecision {
                resource: "storage:workload-root:fast".into(),
                action: "storage.view".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "storage:workload-root:private".into(),
                action: "storage.view".into(),
                allowed: false,
            },
        ])
        .unwrap();
    let roots = vec![
        homekhelper_privileged::ManagedVolumeRoot {
            id: "fast".into(),
            mount_path: "/mnt/fast".into(),
            directory: "/mnt/fast/.homekhelper/containers".into(),
        },
        homekhelper_privileged::ManagedVolumeRoot {
            id: "private".into(),
            mount_path: "/mnt/private".into(),
            directory: "/mnt/private/.homekhelper/containers".into(),
        },
    ];

    let visible = super::filter_visible_workload_roots(roots, &context)
        .await
        .unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id, "fast");
    assert_eq!(visible[0].mount_path, std::path::PathBuf::from("/mnt/fast"));
}

#[test]
fn only_reserved_uuid_apfs_mount_paths_are_managed_workload_roots() {
    assert!(super::apfs_managed_mount_path(
        "/Library/Application Support/HomeKhelper/apfs/00000000-0000-0000-0000-000000000001"
    ));
    let managed_path =
        "/Library/Application Support/HomeKhelper/apfs/00000000-0000-0000-0000-000000000001";
    assert!(super::apfs_managed_workload(managed_path, &[]));
    assert!(!super::apfs_managed_workload(managed_path, &["System"]));
    assert!(!super::apfs_managed_workload(managed_path, &["Data"]));
    for path in [
        "/",
        "/System/Volumes/Data",
        "/Volumes/Family",
        "/Library/Application Support/HomeKhelper/apfs",
        "/Library/Application Support/HomeKhelper/apfs/not-a-uuid",
        "/Library/Application Support/HomeKhelper/apfs/00000000-0000-0000-0000-000000000001/nested",
        "/Library/Application Support/HomeKhelper/apfs/../other/00000000-0000-0000-0000-000000000001",
    ] {
        assert!(!super::apfs_managed_mount_path(path), "accepted {path}");
    }
}

#[test]
fn macos_inventory_preserves_live_disk_identity_and_capacity() {
    let devices = super::macos_devices(
        &serde_json::json!({"AllDisksAndPartitions":[{"DeviceIdentifier":"disk0","Size":4096}]}),
    )
    .unwrap();
    assert_eq!(devices[0].id, "disk0");
    assert_eq!(devices[0].size_bytes, 4096);
    assert!(devices[0].rotational.is_none());
    assert!(super::macos_devices(&serde_json::json!({"AllDisksAndPartitions":[{}]})).is_err());
}
#[cfg(target_os = "linux")]
#[test]
fn sector_count_is_bounded_and_converted_to_bytes() {
    assert_eq!(super::parse_sectors("2\n").unwrap(), 1024);
    assert!(super::parse_sectors("not-a-number").is_err());
    assert!(super::parse_sectors(&u64::MAX.to_string()).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn classifies_btrfs_and_compatibility_filesystems_from_live_format() {
    let inventory = super::filesystem_inventory_from_mountinfo(
        "31 22 0:28 / /srv/homekhelper rw,relatime - btrfs /dev/vdb rw,compress=zstd:3\n\
         32 22 0:29 / /media/exchange rw,relatime - ntfs3 /dev/sdc1 rw\n\
         33 22 0:30 / /var/lib/data rw,relatime - ext4 /dev/vda2 rw\n\
         34 22 0:31 / /srv/readonly ro,relatime - btrfs /dev/vdc ro\n",
    );
    assert_eq!(inventory.len(), 4);
    let btrfs = inventory
        .iter()
        .find(|filesystem| filesystem.filesystem_type == "btrfs")
        .unwrap();
    assert_eq!(btrfs.support, "recommended");
    assert!(btrfs.managed_workloads && btrfs.snapshots && btrfs.subvolumes);
    assert_eq!(btrfs.read_only, Some(false));
    assert_eq!(btrfs.active_mount_compression.as_deref(), Some("zstd:3"));
    assert_eq!(
        inventory
            .iter()
            .find(|filesystem| filesystem.filesystem_type == "ntfs3")
            .unwrap()
            .support,
        "compatibility"
    );
    let ext4 = inventory
        .iter()
        .find(|filesystem| filesystem.filesystem_type == "ext4")
        .unwrap();
    assert!(ext4.managed_workloads);
    assert!(!ext4.snapshots && !ext4.subvolumes);
    let readonly_target =
        super::inspect_managed_workload_target(&inventory, "/srv/readonly/apps/example/data")
            .unwrap();
    assert_eq!(readonly_target.mount_path, "/srv/readonly");
    assert!(!readonly_target.eligible);
    let btrfs_target =
        super::inspect_managed_workload_target(&inventory, "/srv/homekhelper/apps/example/data")
            .unwrap();
    assert!(btrfs_target.eligible);
    assert_eq!(btrfs_target.volume_strategy, "isolated_btrfs_subvolume");
    assert_eq!(btrfs_target.compression_support, "per_volume_btrfs_policy");
    assert!(btrfs_target.snapshots);
    assert!(super::inspect_managed_workload_target(&inventory, "srv/homekhelper/app").is_err());
    assert!(super::inspect_managed_workload_target(&inventory, "/srv/homekhelper/../etc").is_err());
    assert!(super::inspect_managed_workload_target(&inventory, "/srv/homekhelper2/data").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn reports_btrfs_compress_force_without_confusing_it_with_regular_compression() {
    let inventory = super::filesystem_inventory_from_mountinfo(
        "31 22 0:28 / /srv/forced rw,relatime - btrfs /dev/vdb rw,compress-force=zstd:3\n\
         32 22 0:29 / /srv/ordinary rw,relatime - btrfs /dev/vdc rw,compress=zstd:1\n",
    );

    assert_eq!(inventory.len(), 2);
    assert_eq!(
        inventory[0].active_mount_compression.as_deref(),
        Some("force:zstd:3")
    );
    assert_eq!(
        inventory[1].active_mount_compression.as_deref(),
        Some("zstd:1")
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_target_query_has_a_narrow_input_contract() {
    use homekhelper_plugin_api::Plugin;

    let plugin = super::StoragePlugin::default();
    assert_eq!(
        plugin
            .operation_resource(
                "inspect_workload_target",
                &serde_json::json!({"path":"/srv/apps"}),
            )
            .unwrap(),
        "plugin:storage.core/filesystems"
    );
    assert!(
        plugin
            .operation_resource(
                "inspect_workload_target",
                &serde_json::json!({"path":"/srv/apps","device":"/dev/sda"}),
            )
            .is_err()
    );
    assert!(
        plugin
            .operation_resource("inspect_workload_target", &serde_json::json!({"path":123}),)
            .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn workload_root_operations_are_opt_in_and_resource_scoped() {
    use homekhelper_plugin_api::Plugin;

    let disabled = super::StoragePlugin::default();
    assert!(
        disabled
            .operations()
            .iter()
            .all(|operation| operation.id != "register_workload_root")
    );

    let enabled =
        super::StoragePlugin::with_helper_socket(Some("/run/homekhelper/privileged.sock".into()));
    let operations = enabled.operations();
    assert!(operations.iter().any(|operation| {
        operation.id == "register_workload_root" && operation.capability == "storage.manage"
    }));
    assert!(operations.iter().any(|operation| {
        operation.id == "retire_managed_volume" && operation.capability == "storage.manage"
    }));
    assert_eq!(
        enabled
            .operation_resource(
                "register_workload_root",
                &serde_json::json!({"id":"fast-storage","mount_path":"/mnt/data"}),
            )
            .unwrap(),
        "storage:workload-root:fast-storage"
    );
    assert!(
        enabled
            .operation_resource(
                "register_workload_root",
                &serde_json::json!({"id":"default","mount_path":"/mnt/data"}),
            )
            .is_err()
    );
    let retirement = serde_json::json!({
        "runtime":"podman",
        "container":"media-server",
        "volume":"config",
        "source_root":"default",
        "target_root":"fast-storage",
        "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
        "confirmation":"RETIRE OLD MANAGED VOLUME media-server/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
    });
    assert_eq!(
        enabled
            .operation_resource("retire_managed_volume", &retirement)
            .unwrap(),
        "storage:workload-volume:media-server/config"
    );
    assert_eq!(
        enabled
            .operation_resource(
                "copy_managed_volume",
                &serde_json::json!({
                    "runtime":"docker",
                    "container":"media-server",
                    "stopped_container":"rollback-media-app",
                    "volume":"config",
                    "source_root":"default",
                    "target_root":"fast-storage",
                    "compression":"zstd",
                    "confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage WITH STOPPED CONTAINER rollback-media-app"
                }),
            )
            .unwrap(),
        "storage:workload-volume:media-server/config"
    );
    let rollback = serde_json::json!({
        "runtime":"podman",
        "container":"media-server",
        "volume":"config",
        "source_root":"default",
        "target_root":"fast-storage",
        "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
        "confirmation":"ROLL BACK MANAGED VOLUME COPY media-server/config FROM default TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
    });
    assert_eq!(
        enabled
            .operation_resource("rollback_managed_volume_copy", &rollback)
            .unwrap(),
        "storage:workload-volume:media-server/config"
    );
    assert_eq!(
        enabled
            .operation_resource("list_backup_snapshot_leases", &serde_json::json!({}))
            .unwrap(),
        "plugin:storage.core/backup-snapshots"
    );
    assert!(enabled.operations().iter().any(|operation| {
        operation.id == "list_untracked_backup_snapshots"
            && operation.capability == "storage.manage"
    }));
    assert_eq!(
        enabled
            .operation_resource("list_untracked_backup_snapshots", &serde_json::json!({}))
            .unwrap(),
        "plugin:storage.core/backup-snapshot-orphans"
    );
    assert_eq!(
        enabled
            .operation_resource(
                "cleanup_backup_snapshot_lease",
                &serde_json::json!({
                    "lease_id":"123e4567-e89b-42d3-a456-426614174000",
                    "confirmation":"CLEAN UP STALE BACKUP SNAPSHOT 123e4567-e89b-42d3-a456-426614174000"
                }),
            )
            .unwrap(),
        "plugin:storage.core/backup-snapshot:123e4567-e89b-42d3-a456-426614174000"
    );
    assert!(
        enabled
            .operation_resource(
                "retire_managed_volume",
                &serde_json::json!({
                    "runtime":"podman",
                    "container":"media-server",
                    "volume":"config",
                    "source_root":"default",
                    "target_root":"fast-storage",
                    "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
                    "confirmation":"RETIRE OLD MANAGED VOLUME media-server/config"
                }),
            )
            .is_err()
    );
    assert!(
        enabled
            .operation_resource(
                "register_workload_root",
                &serde_json::json!({"id":"fast-storage","mount_path":"/","device":"/dev/sda"}),
            )
            .is_err()
    );
    assert_eq!(
        enabled
            .operation_resource(
                "unregister_workload_root",
                &serde_json::json!({"id":"fast-storage"}),
            )
            .unwrap(),
        "storage:workload-root:fast-storage"
    );
    assert_eq!(
        enabled
            .operation_resource(
                "copy_managed_volume",
                &serde_json::json!({
                    "runtime":"docker",
                    "container":"media-server",
                    "volume":"config",
                    "source_root":"default",
                    "target_root":"fast-storage",
                    "compression":"zstd",
                    "confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage"
                }),
            )
            .unwrap(),
        "storage:workload-volume:media-server/config"
    );
    assert!(
        enabled
            .operation_resource(
                "copy_managed_volume",
                &serde_json::json!({
                    "runtime":"docker",
                    "container":"media-server",
                    "volume":"config",
                    "source_root":"default",
                    "target_root":"fast-storage",
                    "confirmation":"COPY MANAGED VOLUME wrong"
                }),
            )
            .is_err()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_volume_moves_require_source_and_destination_root_acl() {
    use homekhelper_plugin_api::Plugin;

    let plugin = super::StoragePlugin::default();
    let expected = vec![
        homekhelper_plugin_api::InvocationAuthorizationRequest {
            resource: "storage:workload-root:default".into(),
            action: "storage.manage".into(),
        },
        homekhelper_plugin_api::InvocationAuthorizationRequest {
            resource: "storage:workload-root:fast-storage".into(),
            action: "storage.manage".into(),
        },
    ];
    let copy = serde_json::json!({
        "runtime":"docker",
        "container":"media-server",
        "volume":"config",
        "source_root":"default",
        "target_root":"fast-storage",
        "compression":"zstd",
        "confirmation":"COPY MANAGED VOLUME media-server/config FROM default TO fast-storage"
    });

    for operation in ["preflight_managed_volume_copy", "copy_managed_volume"] {
        assert_eq!(
            plugin
                .authorization_requirements(operation, &copy)
                .await
                .unwrap(),
            expected,
            "{operation} must authorize both roots in addition to its per-volume resource"
        );
    }

    let rollback = serde_json::json!({
        "runtime":"docker",
        "container":"media-server",
        "volume":"config",
        "source_root":"default",
        "target_root":"fast-storage",
        "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
        "confirmation":"ROLL BACK MANAGED VOLUME COPY media-server/config FROM default TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
    });
    assert_eq!(
        plugin
            .authorization_requirements("rollback_managed_volume_copy", &rollback)
            .await
            .unwrap(),
        expected
    );

    let retirement = serde_json::json!({
        "runtime":"docker",
        "container":"media-server",
        "volume":"config",
        "source_root":"default",
        "target_root":"fast-storage",
        "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
        "confirmation":"RETIRE OLD MANAGED VOLUME media-server/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
    });
    assert_eq!(
        plugin
            .authorization_requirements("retire_managed_volume", &retirement)
            .await
            .unwrap(),
        expected
    );

    let recovery = serde_json::json!({
        "runtime":"docker",
        "container":"media-server",
        "source_root":"default",
        "target_root":"fast-storage",
        "confirmation":"RECOVER MANAGED VOLUME COPIES media-server FROM default TO fast-storage"
    });
    assert_eq!(
        plugin
            .authorization_requirements("recover_managed_volume_copies", &recovery)
            .await
            .unwrap(),
        expected
    );

    let malformed = serde_json::json!({
        "runtime":"docker",
        "container":"media-server",
        "volume":"config",
        "source_root":"default",
        "target_root":"../../etc",
        "confirmation":"anything"
    });
    assert!(
        plugin
            .authorization_requirements("copy_managed_volume", &malformed)
            .await
            .is_err(),
        "invalid root IDs must be rejected before becoming ACL resources"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_volume_copy_preflight_uses_read_only_helper_validation() {
    use homekhelper_plugin_api::Plugin;
    use homekhelper_privileged::{
        ContainerRuntime, ContainerVolumeBtrfsCompression, ManagedVolumeCopy, PrivilegedRequest,
        PrivilegedResponse,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let socket = std::path::Path::new("/tmp").join(format!(
        "hks-storage-preflight-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
            PrivilegedRequest::PreflightManagedVolumeCopy { copy } => {
                assert_eq!(copy.runtime, ContainerRuntime::Docker);
                assert_eq!(copy.container, "media-server");
                assert_eq!(copy.volume, "config");
                assert_eq!(copy.source_root, "default");
                assert_eq!(copy.target_root, "fast-storage");
                assert_eq!(
                    copy.compression,
                    Some(ContainerVolumeBtrfsCompression::Zstd)
                );
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopyPreflight {
                    container: "media-server".into(),
                    volume: "config".into(),
                    source_root: "default".into(),
                    target_root: "fast-storage".into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
    let result = plugin
        .invoke(
            "preflight_managed_volume_copy",
            serde_json::to_value(ManagedVolumeCopy {
                runtime: ContainerRuntime::Docker,
                container: "media-server".into(),
                shared_scope: None,
                stopped_container: None,
                volume: "config".into(),
                source_root: "default".into(),
                target_root: "fast-storage".into(),
                compression: Some(ContainerVolumeBtrfsCompression::Zstd),
                confirmation:
                    "COPY MANAGED VOLUME media-server/config FROM default TO fast-storage".into(),
            })
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        result,
        serde_json::json!({
            "ready":true,
            "container":"media-server",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-storage"
        })
    );
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_volume_copy_forwards_roots_compression_and_retained_source() {
    use homekhelper_plugin_api::Plugin;
    use homekhelper_privileged::{
        ContainerRuntime, ContainerVolumeBtrfsCompression, PrivilegedRequest, PrivilegedResponse,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let socket = std::path::Path::new("/tmp").join(format!(
        "hks-storage-copy-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
        match request {
            PrivilegedRequest::CopyManagedVolume { copy } => {
                assert_eq!(copy.runtime, ContainerRuntime::Podman);
                assert_eq!(copy.container, "media-app");
                assert_eq!(
                    copy.stopped_container.as_deref(),
                    Some("rollback-media-app")
                );
                assert_eq!(copy.volume, "config");
                assert_eq!(copy.source_root, "default");
                assert_eq!(copy.target_root, "fast-btrfs");
                assert_eq!(
                    copy.compression,
                    Some(ContainerVolumeBtrfsCompression::Zstd)
                );
                assert_eq!(
                    copy.confirmation,
                    "COPY MANAGED VOLUME media-app/config FROM default TO fast-btrfs WITH STOPPED CONTAINER rollback-media-app"
                );
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopied {
                    container: "media-app".into(),
                    volume: "config".into(),
                    source_root: "default".into(),
                    target_root: "fast-btrfs".into(),
                    target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174000".into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
    let result = plugin
        .invoke(
            "copy_managed_volume",
            serde_json::json!({
                "runtime":"podman",
                "container":"media-app",
                "stopped_container":"rollback-media-app",
                "volume":"config",
                "source_root":"default",
                "target_root":"fast-btrfs",
                "compression":"zstd",
                "confirmation":"COPY MANAGED VOLUME media-app/config FROM default TO fast-btrfs WITH STOPPED CONTAINER rollback-media-app"
            }),
        )
        .await
        .unwrap();

    assert_eq!(
        result,
        serde_json::json!({
            "container":"media-app",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-btrfs",
            "source_retained":true,
            "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000"
        })
    );
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_volume_copy_rollback_forwards_receipt_and_retains_source() {
    use homekhelper_plugin_api::Plugin;
    use homekhelper_privileged::{
        ContainerRuntime, ManagedVolumeCopyRollback, PrivilegedRequest, PrivilegedResponse,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let receipt = "123e4567-e89b-42d3-a456-426614174000";
    let socket = std::env::temp_dir().join(format!(
        "hks-storage-copy-rollback-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
            PrivilegedRequest::RollbackManagedVolumeCopy { rollback } => {
                assert_eq!(rollback.runtime, ContainerRuntime::Podman);
                assert_eq!(rollback.container, "media-app");
                assert_eq!(rollback.volume, "config");
                assert_eq!(rollback.source_root, "default");
                assert_eq!(rollback.target_root, "fast-btrfs");
                assert_eq!(rollback.target_subvolume_uuid, receipt);
                assert_eq!(
                    rollback.confirmation,
                    "ROLL BACK MANAGED VOLUME COPY media-app/config FROM default TO fast-btrfs UUID 123e4567-e89b-42d3-a456-426614174000"
                );
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopyRolledBack {
                    container: "media-app".into(),
                    volume: "config".into(),
                    source_root: "default".into(),
                    target_root: "fast-btrfs".into(),
                    already_rolled_back: false,
                })
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
    let result = plugin
        .invoke(
            "rollback_managed_volume_copy",
            serde_json::to_value(ManagedVolumeCopyRollback {
                runtime: ContainerRuntime::Podman,
                container: "media-app".into(),
                shared_scope: None,
                volume: "config".into(),
                source_root: "default".into(),
                target_root: "fast-btrfs".into(),
                target_subvolume_uuid: receipt.into(),
                confirmation: format!(
                    "ROLL BACK MANAGED VOLUME COPY media-app/config FROM default TO fast-btrfs UUID {receipt}"
                ),
            })
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        result,
        serde_json::json!({
            "container":"media-app",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-btrfs",
            "already_rolled_back":false,
            "source_retained":true
        })
    );
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_volume_retirement_sends_only_confirmed_source_identity() {
    use homekhelper_plugin_api::Plugin;
    use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let socket = std::env::temp_dir().join(format!(
        "hks-storage-retire-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
        match request {
            PrivilegedRequest::RetireManagedVolume { retirement } => {
                assert_eq!(retirement.runtime, ContainerRuntime::Podman);
                assert_eq!(retirement.container, "media-app");
                assert_eq!(retirement.volume, "config");
                assert_eq!(retirement.source_root, "default");
                assert_eq!(retirement.target_root, "fast-btrfs");
                assert_eq!(
                    retirement.target_subvolume_uuid,
                    "123e4567-e89b-42d3-a456-426614174000"
                );
                assert_eq!(
                    retirement.confirmation,
                    "RETIRE OLD MANAGED VOLUME media-app/config FROM default AFTER COPY TO fast-btrfs UUID 123e4567-e89b-42d3-a456-426614174000"
                );
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeRetired {
                    container: "media-app".into(),
                    volume: "config".into(),
                    source_root: "default".into(),
                    target_root: "fast-btrfs".into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
    let result = plugin
        .invoke(
            "retire_managed_volume",
            serde_json::json!({
                "runtime":"podman",
                "container":"media-app",
                "volume":"config",
                "source_root":"default",
                "target_root":"fast-btrfs",
                "target_subvolume_uuid":"123e4567-e89b-42d3-a456-426614174000",
                "confirmation":"RETIRE OLD MANAGED VOLUME media-app/config FROM default AFTER COPY TO fast-btrfs UUID 123e4567-e89b-42d3-a456-426614174000"
            }),
        )
        .await
        .unwrap();

    assert_eq!(
        result,
        serde_json::json!({
            "container":"media-app",
            "volume":"config",
            "source_root":"default",
            "target_root":"fast-btrfs",
            "source_retired":true,
            "target_retained":true
        })
    );
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn backup_snapshot_inventory_and_cleanup_use_typed_helper_requests() {
    use homekhelper_plugin_api::Plugin;
    use homekhelper_privileged::{
        ManagedBackupSnapshotCleanup, ManagedBackupSnapshotLeaseSummary,
        ManagedBackupSnapshotOrphanSummary, ManagedBackupVolumeSource, PrivilegedRequest,
        PrivilegedResponse,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let lease_id = "123e4567-e89b-42d3-a456-426614174000";
    let socket = std::env::temp_dir().join(format!(
        "hks-storage-snapshot-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert!(matches!(
            serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap(),
            PrivilegedRequest::ListManagedBackupSnapshots
        ));
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedBackupSnapshots {
                    leases: vec![ManagedBackupSnapshotLeaseSummary {
                        lease_id: lease_id.into(),
                        source: ManagedBackupVolumeSource {
                            storage_root_id: "fast-btrfs".into(),
                            shared_scope: None,
                            app_id: "media-server".into(),
                            volume_id: "config".into(),
                            quiesce_runtime: None,
                        },
                        created_at_unix_seconds: 1_800_000_000,
                    }],
                })
                .unwrap(),
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();

        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert!(matches!(
            serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap(),
            PrivilegedRequest::ListUntrackedManagedBackupSnapshots
        ));
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedBackupSnapshotOrphans {
                    snapshots: vec![ManagedBackupSnapshotOrphanSummary {
                        lease_id: "123e4567-e89b-42d3-a456-426614174001".into(),
                        storage_root_id: "fast-btrfs".into(),
                        changed_at_unix_seconds: 1_800_000_000,
                    }],
                })
                .unwrap(),
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();

        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
            PrivilegedRequest::CleanupManagedBackupSnapshot { cleanup } => {
                assert_eq!(cleanup.lease_id, lease_id);
                assert_eq!(
                    cleanup.confirmation,
                    "CLEAN UP STALE BACKUP SNAPSHOT 123e4567-e89b-42d3-a456-426614174000"
                );
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedBackupSnapshotCleaned {
                    lease_id: lease_id.into(),
                    already_released: false,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
    let inventory = plugin
        .invoke("list_backup_snapshot_leases", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(inventory[0]["lease_id"], lease_id);
    assert_eq!(inventory[0]["source"]["volume_id"], "config");
    assert_eq!(inventory[0]["created_at_unix_seconds"], 1_800_000_000_u64);
    assert!(inventory[0].get("snapshot_path").is_none());

    let orphans = plugin
        .invoke("list_untracked_backup_snapshots", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(
        orphans[0]["lease_id"],
        "123e4567-e89b-42d3-a456-426614174001"
    );
    assert_eq!(orphans[0]["storage_root_id"], "fast-btrfs");
    assert_eq!(orphans[0]["changed_at_unix_seconds"], 1_800_000_000_u64);
    assert!(orphans[0].get("snapshot_path").is_none());

    let cleanup = ManagedBackupSnapshotCleanup {
        lease_id: lease_id.into(),
        storage_root_id: None,
        confirmation: format!("CLEAN UP STALE BACKUP SNAPSHOT {lease_id}"),
    };
    let result = plugin
        .invoke(
            "cleanup_backup_snapshot_lease",
            serde_json::to_value(cleanup).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        result,
        serde_json::json!({"lease_id":lease_id,"already_released":false})
    );
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_volume_recovery_forwards_only_confirmed_root_pair() {
    use homekhelper_plugin_api::Plugin;
    use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let socket = std::path::Path::new("/tmp").join(format!(
        "hks-storage-recovery-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
        match request {
            PrivilegedRequest::RecoverManagedVolumeCopies { recovery } => {
                assert_eq!(recovery.runtime, ContainerRuntime::Docker);
                assert_eq!(recovery.container, "media-app");
                assert_eq!(recovery.source_root, "default");
                assert_eq!(recovery.target_root, "fast-btrfs");
                assert_eq!(
                    recovery.confirmation,
                    "RECOVER MANAGED VOLUME COPIES media-app FROM default TO fast-btrfs"
                );
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedVolumeCopiesRecovered {
                    container: "media-app".into(),
                    source_root: "default".into(),
                    target_root: "fast-btrfs".into(),
                    removed_subvolumes: 2,
                })
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
    let result = plugin
        .invoke(
            "recover_managed_volume_copies",
            serde_json::json!({
                "runtime":"docker",
                "container":"media-app",
                "source_root":"default",
                "target_root":"fast-btrfs",
                "confirmation":"RECOVER MANAGED VOLUME COPIES media-app FROM default TO fast-btrfs"
            }),
        )
        .await
        .unwrap();

    assert_eq!(
        result,
        serde_json::json!({
            "container":"media-app",
            "source_root":"default",
            "target_root":"fast-btrfs",
            "removed_subvolumes":2
        })
    );
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn orphan_backup_snapshot_cleanup_forwards_root_id_and_rejects_bad_inputs() {
    use homekhelper_plugin_api::Plugin;
    use homekhelper_privileged::{
        ManagedBackupSnapshotCleanup, PrivilegedRequest, PrivilegedResponse,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let lease_id = "123e4567-e89b-42d3-a456-426614174002";
    let socket = std::path::Path::new("/tmp").join(format!(
        "hks-storage-orphan-{}-{}.sock",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
            PrivilegedRequest::CleanupManagedBackupSnapshot { cleanup } => {
                assert_eq!(cleanup.lease_id, lease_id);
                assert_eq!(cleanup.storage_root_id.as_deref(), Some("fast-btrfs"));
                assert_eq!(
                    cleanup.confirmation,
                    format!("CLEAN UP STALE BACKUP SNAPSHOT {lease_id} ON ROOT fast-btrfs")
                );
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::ManagedBackupSnapshotCleaned {
                    lease_id: lease_id.into(),
                    already_released: false,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    let plugin = super::StoragePlugin::with_helper_socket(Some(socket.clone()));
    let bad_root = ManagedBackupSnapshotCleanup {
        lease_id: lease_id.into(),
        storage_root_id: Some("../outside".into()),
        confirmation: format!("CLEAN UP STALE BACKUP SNAPSHOT {lease_id}"),
    };
    assert!(
        plugin
            .invoke(
                "cleanup_backup_snapshot_lease",
                serde_json::to_value(bad_root).unwrap(),
            )
            .await
            .is_err()
    );

    let missing_root_confirmation = ManagedBackupSnapshotCleanup {
        lease_id: lease_id.into(),
        storage_root_id: Some("fast-btrfs".into()),
        confirmation: format!("CLEAN UP STALE BACKUP SNAPSHOT {lease_id}"),
    };
    assert!(
        plugin
            .invoke(
                "cleanup_backup_snapshot_lease",
                serde_json::to_value(missing_root_confirmation).unwrap(),
            )
            .await
            .is_err()
    );

    let valid = ManagedBackupSnapshotCleanup {
        lease_id: lease_id.into(),
        storage_root_id: Some("fast-btrfs".into()),
        confirmation: format!("CLEAN UP STALE BACKUP SNAPSHOT {lease_id} ON ROOT fast-btrfs"),
    };
    let result = plugin
        .invoke(
            "cleanup_backup_snapshot_lease",
            serde_json::to_value(valid).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        result,
        serde_json::json!({"lease_id": lease_id, "already_released": false})
    );

    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}
