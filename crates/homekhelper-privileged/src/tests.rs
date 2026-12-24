use super::*;
use std::{
    cell::Cell,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn unix_group_mapping_is_stable_and_handles_namespaced_groups() {
    let family = homekhelper_unix_group_name("family").unwrap();
    assert_eq!(family, "family");
    assert_eq!(family, homekhelper_unix_group_name("family").unwrap());
    assert!(family.len() <= 32);
    assert!(
        homekhelper_unix_group_name("sudo")
            .unwrap()
            .starts_with("hk-")
    );
    assert!(
        homekhelper_unix_group_name("admin")
            .unwrap()
            .starts_with("hk-")
    );
    assert!(
        homekhelper_unix_group_name("hk-family")
            .unwrap()
            .starts_with("hk-")
    );
    assert_ne!(
        family,
        homekhelper_unix_group_name("oidc:example:family").unwrap()
    );
    assert!(homekhelper_unix_group_name("../../root").is_err());
}

#[test]
fn external_unix_account_identity_validates_safe_local_names() {
    assert!(valid_unix_identity_username("alice"));
    assert!(!valid_unix_identity_username("root"));
    assert!(!valid_unix_identity_username("alice:admin"));
    assert!(!valid_unix_identity_username(&"a".repeat(33)));
    assert!(valid_unix_display_name("Alice Example"));
    assert!(!valid_unix_display_name("alice:admin"));
    assert!(!valid_unix_display_name("line\nbreak"));
}

#[test]
fn transient_unix_password_is_redacted_and_validated() {
    let account = UnixUserApply {
        username: "alice".into(),
        display_name: "Alice Example".into(),
        password: "a long secret password".into(),
    };
    assert!(validate_unix_user_apply(&account).is_ok());
    assert!(!format!("{account:?}").contains(&account.password));
    assert!(format!("{account:?}").contains("REDACTED"));
    assert!(
        validate_unix_user_apply(&UnixUserApply {
            username: "root".into(),
            display_name: "Root".into(),
            password: "secret".into(),
        })
        .is_err()
    );
    assert!(
        validate_unix_user_apply(&UnixUserApply {
            username: "alice".into(),
            display_name: "Alice".into(),
            password: "bad\npassword".into(),
        })
        .is_err()
    );
}

#[test]
fn system_package_inventory_pagination_is_bounded() {
    assert!(validate_system_package_query("samba", 0, 25).is_ok());
    assert!(validate_system_package_query("", 100_000, 100).is_ok());
    assert!(validate_system_package_query("samba", 100_001, 25).is_err());
    assert!(validate_system_package_query("samba", 0, 0).is_err());
    assert!(validate_system_package_query("samba", 0, 101).is_err());
    assert!(validate_system_package_query("--force", 0, 25).is_err());
}

#[test]
fn container_client_deadline_covers_helper_pull_and_create_budgets() {
    let legacy_timeout = Duration::from_secs(20);
    for action in [ContainerAction::PullImage, ContainerAction::Create] {
        assert!(container_action_timeout(&action) > legacy_timeout);
        assert!(container_client_timeout(&action) > container_action_timeout(&action));
    }
    assert_eq!(
        container_action_timeout(&ContainerAction::PullImage),
        Duration::from_secs(30 * 60)
    );
    assert_eq!(
        container_action_timeout(&ContainerAction::Create),
        Duration::from_secs(5 * 60)
    );
    assert_eq!(
        container_client_timeout(&ContainerAction::PullImage),
        Duration::from_secs(30 * 60 + 30)
    );
    assert_eq!(
        container_client_timeout(&ContainerAction::Create),
        Duration::from_secs(5 * 60 + 30)
    );
}

#[test]
fn podman_runtime_request_is_typed_and_rejects_extra_command_fields() {
    let request = PrivilegedRequest::SetPodmanRuntimeEnabled { enabled: true };
    let encoded = serde_json::to_value(&request).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({"set_podman_runtime_enabled":{"enabled":true}})
    );
    assert_eq!(
        serde_json::from_value::<PrivilegedRequest>(encoded).unwrap(),
        request
    );
    assert!(
        serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
            "set_podman_runtime_enabled": {
                "enabled": true,
                "command": "systemctl restart anything"
            }
        }))
        .is_err()
    );
}

#[test]
fn storage_mount_protocol_accepts_only_typed_identifiers() {
    let command = StorageMountCommand {
        id: "media-disk_1".into(),
        filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
        filesystem: ManagedStorageFilesystem::Btrfs,
    };
    assert!(command.validate().is_ok());
    assert_eq!(command.filesystem.systemd_type(), "btrfs");

    for id in [
        "",
        "../disk",
        "disk/name",
        "disk name",
        "x".repeat(49).as_str(),
    ] {
        let invalid = StorageMountCommand {
            id: id.into(),
            ..command.clone()
        };
        assert!(invalid.validate().is_err(), "accepted id {id:?}");
    }
    for uuid in ["", "../../etc", "1234", "abcd-", "bad uuid"] {
        let invalid = StorageMountCommand {
            filesystem_uuid: uuid.into(),
            ..command.clone()
        };
        assert!(invalid.validate().is_err(), "accepted UUID {uuid:?}");
    }
    assert!(
        StorageUnmountCommand {
            id: "../disk".into()
        }
        .validate()
        .is_err()
    );
    assert!(
        StorageUnmountCommand {
            id: "media-disk_1".into()
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn md_raid_command_validates_level_devices_and_exact_confirmation() {
    let command = MdRaidCreateCommand {
        array_device: "/dev/md0".into(),
        level: MdRaidLevel::Raid1,
        members: vec!["/dev/sdb".into(), "/dev/sdc".into()],
        confirmation: "CREATE MD RAID1 /dev/md0 FROM /dev/sdb,/dev/sdc".into(),
    };
    command.validate().unwrap();
    assert_eq!(
        md_raid_create_arguments(&command).unwrap(),
        [
            "--create",
            "--run",
            "--metadata=1.2",
            "--level=1",
            "--raid-devices=2",
            "--bitmap=internal",
            "/dev/md0",
            "/dev/sdb",
            "/dev/sdc",
        ]
    );
    assert!(
        md_raid_create_arguments(&command)
            .unwrap()
            .iter()
            .all(|argument| !argument.contains(';') && !argument.contains(' '))
    );

    let mut invalid = command.clone();
    invalid.array_device = "/dev/md/0".into();
    assert!(invalid.validate().is_err());
    invalid = command.clone();
    invalid.members[1] = "/dev/sdb".into();
    invalid.members.sort();
    invalid.confirmation = "CREATE MD RAID1 /dev/md0 FROM /dev/sdb,/dev/sdb".into();
    assert!(invalid.validate().is_err());
    invalid = command.clone();
    invalid.members.reverse();
    assert!(invalid.validate().is_err());
    invalid = command.clone();
    invalid.confirmation.push('!');
    assert!(invalid.validate().is_err());
}

#[test]
fn md_raid_levels_enforce_member_counts_and_raid10_pairing() {
    let cases = [
        (MdRaidLevel::Raid0, 2, true),
        (MdRaidLevel::Raid1, 2, true),
        (MdRaidLevel::Raid5, 3, true),
        (MdRaidLevel::Raid6, 4, true),
        (MdRaidLevel::Raid10, 4, true),
        (MdRaidLevel::Raid10, 3, false),
    ];
    for (level, count, valid) in cases {
        let members = (0..count)
            .map(|index| format!("/dev/sd{}", char::from(b'a' + index as u8)))
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        let mut command = MdRaidCreateCommand {
            array_device: "/dev/md2".into(),
            level,
            members,
            confirmation: String::new(),
        };
        command.confirmation = command.confirmation_phrase();
        assert_eq!(
            command.validate().is_ok(),
            valid,
            "{level:?} with {count} members"
        );
    }
    let mut too_many = MdRaidCreateCommand {
        array_device: "/dev/md2".into(),
        level: MdRaidLevel::Raid0,
        members: (0..9)
            .map(|index| format!("/dev/sd{}", char::from(b'a' + index as u8)))
            .map(PathBuf::from)
            .collect(),
        confirmation: String::new(),
    };
    too_many.confirmation = too_many.confirmation_phrase();
    assert!(too_many.validate().is_err());
}

#[test]
fn md_raid_assembly_requires_exact_uuid_member_identity_and_fixed_argv() {
    let mut command = MdRaidAssembleCommand {
        array_device: "/dev/md3".into(),
        level: MdRaidLevel::Raid1,
        array_uuid: "01234567:89abcdef:01234567:89abcdef".into(),
        members: vec![
            MdRaidAssemblyMember {
                device: "/dev/sdb".into(),
                member_uuid: "00000000:00000000:00000000:00000001".into(),
            },
            MdRaidAssemblyMember {
                device: "/dev/sdc".into(),
                member_uuid: "00000000:00000000:00000000:00000002".into(),
            },
        ],
        confirmation: String::new(),
    };
    command.confirmation = command.confirmation_phrase();
    command.validate().unwrap();
    assert_eq!(
        md_raid_assemble_arguments(&command).unwrap(),
        [
            "--assemble",
            "--run",
            "--uuid=01234567:89abcdef:01234567:89abcdef",
            "/dev/md3",
            "/dev/sdb",
            "/dev/sdc",
        ]
    );
    let mut invalid = command.clone();
    invalid.array_uuid = "bad-uuid".into();
    assert!(invalid.validate().is_err());
    invalid = command.clone();
    invalid.members[1].member_uuid = invalid.members[0].member_uuid.clone();
    invalid.confirmation = invalid.confirmation_phrase();
    assert!(invalid.validate().is_err());
    invalid = command.clone();
    invalid.members.reverse();
    assert!(invalid.validate().is_err());
    invalid = command.clone();
    invalid.confirmation.push('!');
    assert!(invalid.validate().is_err());
}

#[test]
fn md_raid_examine_parser_requires_stable_bounded_identity_fields() {
    let output = concat!(
        "MD_LEVEL=raid1\n",
        "MD_DEVICES=2\n",
        "MD_UUID=01234567:89abcdef:01234567:89abcdef\n",
        "MD_DEV_UUID=00000000:00000000:00000000:00000001\n",
        "MD_DEVICE=0\n",
    );
    let identity = parse_md_raid_member_identity(output).unwrap();
    assert_eq!(identity.level, MdRaidLevel::Raid1);
    assert_eq!(identity.device_count, 2);
    assert_eq!(identity.device_slot, 0);
    assert!(parse_md_raid_member_identity(&output.replace("MD_DEVICE=0", "MD_DEVICE=2")).is_err());
    assert!(
        parse_md_raid_member_identity(
            &output.replace("MD_UUID=01234567:89abcdef:01234567:89abcdef", "MD_UUID=bad")
        )
        .is_err()
    );
    assert!(
        parse_md_raid_member_identity(
            &(output.to_owned() + "MD_UUID=01234567:89abcdef:01234567:89abcdef\n")
        )
        .is_err()
    );
}

#[test]
fn md_raid_assembly_rejects_wrong_uuid_level_or_incomplete_slots() {
    let command = MdRaidAssembleCommand {
        array_device: "/dev/md3".into(),
        level: MdRaidLevel::Raid1,
        array_uuid: "01234567:89abcdef:01234567:89abcdef".into(),
        members: vec![
            MdRaidAssemblyMember {
                device: "/dev/sdb".into(),
                member_uuid: "00000000:00000000:00000000:00000001".into(),
            },
            MdRaidAssemblyMember {
                device: "/dev/sdc".into(),
                member_uuid: "00000000:00000000:00000000:00000002".into(),
            },
        ],
        confirmation: "ASSEMBLE MD RAID1 /dev/md3 UUID 01234567:89abcdef:01234567:89abcdef FROM /dev/sdb=00000000:00000000:00000000:00000001,/dev/sdc=00000000:00000000:00000000:00000002".into(),
    };
    let identity = |member_uuid: &str, device_slot| MdRaidMemberIdentity {
        array_uuid: command.array_uuid.clone(),
        member_uuid: member_uuid.into(),
        level: MdRaidLevel::Raid1,
        device_count: 2,
        device_slot,
    };
    let identities = vec![
        identity("00000000:00000000:00000000:00000001", 0),
        identity("00000000:00000000:00000000:00000002", 1),
    ];
    validate_md_raid_member_identities(&command, &identities).unwrap();
    assert!(validate_md_raid_member_identities(&command, &identities[..1]).is_err());
    let mut wrong_member = identities.clone();
    wrong_member[1].member_uuid = "00000000:00000000:00000000:00000003".into();
    assert!(validate_md_raid_member_identities(&command, &wrong_member).is_err());
    let mut duplicate_slot = identities.clone();
    duplicate_slot[1].device_slot = 0;
    assert!(validate_md_raid_member_identities(&command, &duplicate_slot).is_err());
    let mut wrong_level = identities.clone();
    wrong_level[1].level = MdRaidLevel::Raid0;
    assert!(validate_md_raid_member_identities(&command, &wrong_level).is_err());
    let mut wrong_array = identities;
    wrong_array[1].array_uuid = "fedcba98:76543210:fedcba98:76543210".into();
    assert!(validate_md_raid_member_identities(&command, &wrong_array).is_err());
}

fn paths(label: &str) -> HelperPaths {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-privileged-{label}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    let samba_include = root.join("samba.conf");
    let samba_main = root.join("smb.conf");
    let caddy_include = root.join("homekhelper.caddy");
    let caddy_main = root.join("Caddyfile");
    let traefik_dynamic = root.join("homekhelper.yml");
    let traefik_main = root.join("traefik.yml");
    let dnsmasq_include = root.join("dnsmasq.d/homekhelper.conf");
    let dnsmasq_main = root.join("dnsmasq.conf");
    let unbound_include = root.join("unbound/homekhelper.conf");
    let unbound_main = root.join("unbound.conf");
    fs::write(
        &samba_main,
        format!("[global]\ninclude = {}\n", samba_include.display()),
    )
    .unwrap();
    fs::write(&caddy_main, format!("import {}\n", caddy_include.display())).unwrap();
    fs::write(&traefik_main, format!("providers:\n  file:\n    filename: {}\nentryPoints:\n  websecure:\n    address: 100.64.0.2:443\n", traefik_dynamic.display())).unwrap();
    fs::write(
        &dnsmasq_main,
        format!(
            "conf-dir={},*.conf\n",
            dnsmasq_include.parent().unwrap().display()
        ),
    )
    .unwrap();
    fs::write(
        &unbound_main,
        format!("include: \"{}\"\n", unbound_include.display()),
    )
    .unwrap();
    HelperPaths {
        // The fixtures only render/apply temporary configuration files; `/tmp` is an
        // existing managed-root stand-in and no share service is started by these tests.
        managed_share_root: PathBuf::from("/tmp"),
        samba_include,
        samba_main,
        nfs_exports: root.join("exports"),
        webdav_config: root.join("webdav.json"),
        caddy_include,
        caddy_main,
        traefik_dynamic,
        traefik_main,
        dnsmasq_include,
        dnsmasq_main,
        unbound_include,
        unbound_main,
        openvpn_runtime_directory: root.join("openvpn"),
        backup_directory: root.join("backups"),
        openvscode_workspace_root: root.join("openvscode"),
        openvscode_uid: 1000,
        openvscode_gid: 1000,
    }
}

#[cfg(unix)]
#[test]
fn restore_backups_attempts_every_target_after_a_failure() {
    use std::os::unix::fs::symlink;

    let paths = paths("restore-all-config-backups");
    let blocked_target = paths.samba_include.clone();
    let outside_target = paths.samba_main.clone();
    symlink(&outside_target, &blocked_target).unwrap();
    let blocked_backup = paths.backup_directory.join("blocked.bak");
    let later_backup = paths.backup_directory.join("later.bak");
    fs::create_dir_all(&paths.backup_directory).unwrap();
    fs::write(&blocked_backup, "must not follow symlink").unwrap();
    fs::write(&later_backup, "previous NFS config").unwrap();
    fs::write(&paths.nfs_exports, "new NFS config").unwrap();

    let error = restore_backups(&[
        (blocked_target.clone(), Some(blocked_backup)),
        (paths.nfs_exports.clone(), Some(later_backup)),
    ])
    .unwrap_err();

    let message = format!("{error:#}");
    assert!(message.contains("could not restore all configuration backups"));
    assert!(message.contains(&blocked_target.display().to_string()));
    assert!(
        fs::symlink_metadata(&blocked_target)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(&outside_target).unwrap(),
        format!("[global]\ninclude = {}\n", blocked_target.display())
    );
    assert_eq!(
        fs::read_to_string(&paths.nfs_exports).unwrap(),
        "previous NFS config"
    );
    fs::remove_dir_all(blocked_target.parent().unwrap()).unwrap();
}

#[test]
fn managed_volume_root_requests_reject_reserved_ids_and_mount_aliases() {
    assert!(validate_managed_volume_root_id("ssd").is_ok());
    assert!(validate_managed_volume_root_id("default").is_err());
    assert!(validate_managed_volume_root_id(".").is_err());
    assert!(validate_managed_volume_root_id("..").is_err());
    assert!(validate_managed_volume_root_id("../ssd").is_err());
    assert!(validate_managed_volume_root_id("ssd;erase").is_err());

    assert!(validate_managed_volume_mount_path(Path::new("/mnt/data")).is_ok());
    for path in [
        "/",
        "relative",
        "/mnt/../etc",
        "/mnt//data",
        "/mnt/data,archive",
        "/mnt/./data",
        "/mnt/data/",
    ] {
        assert!(
            validate_managed_volume_mount_path(Path::new(path)).is_err(),
            "accepted unsafe mount path {path}"
        );
    }
}

#[test]
fn managed_volume_copy_requires_distinct_roots_and_exact_confirmation() {
    let mut copy = ManagedVolumeCopy {
        runtime: ContainerRuntime::Docker,
        container: "media-server".into(),
        shared_scope: None,
        stopped_container: None,
        volume: "config".into(),
        source_root: "default".into(),
        target_root: "fast-storage".into(),
        compression: Some(ContainerVolumeBtrfsCompression::Zstd),
        confirmation: "COPY MANAGED VOLUME media-server/config FROM default TO fast-storage".into(),
    };
    assert!(validate_managed_volume_copy(&copy).is_ok());

    copy.confirmation.push('!');
    assert!(validate_managed_volume_copy(&copy).is_err());
    copy.confirmation =
        "COPY MANAGED VOLUME media-server/config FROM default TO fast-storage".into();
    copy.target_root = "default".into();
    assert!(validate_managed_volume_copy(&copy).is_err());
    copy.target_root = "fast-storage".into();
    copy.container = "../etc".into();
    assert!(validate_managed_volume_copy(&copy).is_err());

    copy.container = "media-server".into();
    for invalid_container in [".", ".."] {
        copy.container = invalid_container.into();
        assert!(
            validate_managed_volume_copy(&copy).is_err(),
            "accepted unsafe container path component {invalid_container}"
        );
    }
    copy.container = "media-server".into();
    for invalid_volume in [
        ".",
        "..",
        "homekhelper-copy-123e4567-e89b-42d3-a456-426614174000",
    ] {
        copy.volume = invalid_volume.into();
        assert!(
            validate_managed_volume_copy(&copy).is_err(),
            "accepted unsafe managed-volume identity {invalid_volume}"
        );
    }
    copy.volume = "config".into();
    copy.stopped_container = Some("rollback-container".into());
    copy.confirmation
        .push_str(" WITH STOPPED CONTAINER rollback-container");
    assert!(validate_managed_volume_copy(&copy).is_ok());
    copy.confirmation.push('!');
    assert!(validate_managed_volume_copy(&copy).is_err());
    copy.confirmation.pop();
    copy.stopped_container = Some("media-server".into());
    assert!(validate_managed_volume_copy(&copy).is_err());
    for invalid_container in [".", ".."] {
        copy.stopped_container = Some(invalid_container.into());
        assert!(
            validate_managed_volume_copy(&copy).is_err(),
            "accepted unsafe stopped container path component {invalid_container}"
        );
    }
    copy.stopped_container = Some("../outside".into());
    assert!(validate_managed_volume_copy(&copy).is_err());

    let mut shared = ManagedVolumeCopy {
        runtime: ContainerRuntime::Docker,
        container: "media-stack".into(),
        shared_scope: Some("media-stack".into()),
        stopped_container: None,
        volume: "database".into(),
        source_root: "default".into(),
        target_root: "fast-storage".into(),
        compression: None,
        confirmation: "COPY MANAGED VOLUME media-stack/database FROM default TO fast-storage SHARED SCOPE media-stack".into(),
    };
    assert!(validate_managed_volume_copy(&shared).is_ok());
    shared.shared_scope = Some("another-stack".into());
    assert!(validate_managed_volume_copy(&shared).is_err());
}

#[test]
fn managed_volume_copy_rollback_requires_exact_btrfs_receipt_and_confirmation() {
    let receipt = "123e4567-e89b-42d3-a456-426614174000";
    let mut rollback = ManagedVolumeCopyRollback {
        runtime: ContainerRuntime::Docker,
        container: "media-server".into(),
        shared_scope: None,
        volume: "config".into(),
        source_root: "default".into(),
        target_root: "fast-storage".into(),
        target_subvolume_uuid: receipt.into(),
        confirmation: format!(
            "ROLL BACK MANAGED VOLUME COPY media-server/config FROM default TO fast-storage UUID {receipt}"
        ),
    };
    assert!(validate_managed_volume_copy_rollback(&rollback).is_ok());
    for invalid_receipt in [
        uuid::Uuid::nil().to_string(),
        receipt.to_ascii_uppercase(),
        "not-a-subvolume-uuid".to_owned(),
    ] {
        rollback.target_subvolume_uuid = invalid_receipt.clone();
        assert!(
            validate_managed_volume_copy_rollback(&rollback).is_err(),
            "rollback accepted a non-canonical or nil destination receipt: {invalid_receipt}"
        );
    }
    rollback.target_subvolume_uuid = receipt.into();
    for invalid_container in [".", ".."] {
        rollback.container = invalid_container.into();
        assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
    }
    rollback.container = "media-server".into();
    rollback.volume = "..".into();
    assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
    rollback.volume = "config".into();
    rollback.target_subvolume_uuid = "../outside".into();
    assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
    rollback.target_subvolume_uuid = receipt.into();
    rollback.confirmation = "ROLL BACK MANAGED VOLUME COPY".into();
    assert!(validate_managed_volume_copy_rollback(&rollback).is_err());
}

#[test]
fn managed_volume_retirement_requires_distinct_roots_and_exact_confirmation() {
    let mut retirement = ManagedVolumeRetirement {
        runtime: ContainerRuntime::Docker,
        container: "media-server".into(),
        shared_scope: None,
        volume: "config".into(),
        source_root: "default".into(),
        target_root: "fast-storage".into(),
        target_subvolume_uuid: "123e4567-e89b-42d3-a456-426614174000".into(),
        confirmation: "RETIRE OLD MANAGED VOLUME media-server/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000".into(),
    };
    assert!(validate_managed_volume_retirement(&retirement).is_ok());
    for invalid_receipt in [
        uuid::Uuid::nil().to_string(),
        "123E4567-E89B-42D3-A456-426614174000".to_owned(),
        "not-a-subvolume-uuid".to_owned(),
    ] {
        retirement.target_subvolume_uuid = invalid_receipt.clone();
        assert!(
            validate_managed_volume_retirement(&retirement).is_err(),
            "retirement accepted a non-canonical or nil destination receipt: {invalid_receipt}"
        );
    }
    retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174000".into();

    for invalid_container in [".", ".."] {
        retirement.container = invalid_container.into();
        assert!(validate_managed_volume_retirement(&retirement).is_err());
    }
    retirement.container = "media-server".into();
    retirement.volume = "..".into();
    assert!(validate_managed_volume_retirement(&retirement).is_err());
    retirement.volume = "config".into();
    retirement.target_subvolume_uuid = "../outside".into();
    assert!(validate_managed_volume_retirement(&retirement).is_err());
    retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174000".into();
    retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174001".into();
    assert!(validate_managed_volume_retirement(&retirement).is_err());
    retirement.target_subvolume_uuid = "123e4567-e89b-42d3-a456-426614174000".into();
    retirement.target_root = "default".into();
    assert!(validate_managed_volume_retirement(&retirement).is_err());
    retirement.target_root = "fast-storage".into();
    retirement.confirmation = "RETIRE MANAGED VOLUME".into();
    assert!(validate_managed_volume_retirement(&retirement).is_err());
    retirement.confirmation =
        "RETIRE OLD MANAGED VOLUME ../escape/config FROM default AFTER COPY TO fast-storage UUID 123e4567-e89b-42d3-a456-426614174000"
            .into();
    retirement.container = "../escape".into();
    assert!(validate_managed_volume_retirement(&retirement).is_err());
}

#[test]
fn managed_backup_snapshot_requires_an_exact_registered_volume_and_opaque_lease() {
    let source = ManagedBackupVolumeSource {
        storage_root_id: "fast-btrfs".into(),
        shared_scope: None,
        app_id: "media-server".into(),
        volume_id: "config".into(),
        quiesce_runtime: None,
    };
    assert!(validate_managed_backup_volume_source(&source).is_ok());
    let legacy_source: ManagedBackupVolumeSource = serde_json::from_value(serde_json::json!({
        "storage_root_id":"fast-btrfs",
        "app_id":"media-server",
        "volume_id":"config"
    }))
    .unwrap();
    assert_eq!(legacy_source.quiesce_runtime, None);
    assert_eq!(legacy_source.shared_scope, None);
    let shared_source = ManagedBackupVolumeSource {
        storage_root_id: "fast-btrfs".into(),
        shared_scope: Some("media-stack".into()),
        app_id: "media-stack".into(),
        volume_id: "config".into(),
        quiesce_runtime: None,
    };
    assert!(validate_managed_backup_volume_source(&shared_source).is_ok());
    assert!(
        validate_managed_backup_volume_source(&ManagedBackupVolumeSource {
            app_id: "other-stack".into(),
            ..shared_source.clone()
        })
        .is_err()
    );
    assert!(
        validate_managed_backup_volume_source(&ManagedBackupVolumeSource {
            quiesce_runtime: Some(ContainerRuntime::Podman),
            ..shared_source
        })
        .is_err()
    );
    for invalid in [
        ManagedBackupVolumeSource {
            storage_root_id: "../outside".into(),
            ..source.clone()
        },
        ManagedBackupVolumeSource {
            app_id: "../outside".into(),
            ..source.clone()
        },
        ManagedBackupVolumeSource {
            volume_id: "..".into(),
            ..source.clone()
        },
        ManagedBackupVolumeSource {
            volume_id: "homekhelper-copy-123e4567-e89b-42d3-a456-426614174000".into(),
            ..source.clone()
        },
    ] {
        assert!(validate_managed_backup_volume_source(&invalid).is_err());
    }

    let restore = ManagedBackupVolumeRestore {
        runtime: ContainerRuntime::Podman,
        storage_root_id: "fast-btrfs".into(),
        container: "media-server".into(),
        volume: "config".into(),
        shared_scope: None,
    };
    assert!(validate_managed_backup_volume_restore_target(&restore).is_ok());
    let confirmation = "RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME:fast-btrfs/media-server/config";
    assert!(
        validate_managed_backup_volume_restore_confirmation(
            &restore,
            "documents",
            "00000000000000000001",
            confirmation,
        )
        .is_ok()
    );
    assert!(validate_managed_backup_volume_restore_confirmation(
        &restore,
        "documents",
        "00000000000000000001",
        "RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME:fast-btrfs/other/config",
    )
    .is_err());
    let shared = ManagedBackupVolumeRestore {
        runtime: ContainerRuntime::Podman,
        storage_root_id: "fast-btrfs".into(),
        container: "media-stack".into(),
        volume: "database".into(),
        shared_scope: Some("media-stack".into()),
    };
    assert!(validate_managed_backup_volume_restore_target(&shared).is_ok());
    assert!(validate_managed_backup_volume_restore_confirmation(
        &shared,
        "documents",
        "00000000000000000001",
        "RESTORE BACKUP documents VERSION 00000000000000000001 TO VOLUME-SHARED:fast-btrfs/media-stack/database",
    ).is_ok());
    assert!(
        validate_managed_backup_volume_restore_target(&ManagedBackupVolumeRestore {
            shared_scope: Some("another-stack".into()),
            ..shared
        })
        .is_err()
    );
    assert!(
        validate_managed_backup_volume_restore_target(&ManagedBackupVolumeRestore {
            container: "../outside".into(),
            ..restore
        })
        .is_err()
    );

    assert!(
        validate_managed_backup_snapshot_lease_id("123e4567-e89b-42d3-a456-426614174000").is_ok()
    );
    for invalid in [
        "../etc/passwd",
        "123e4567-e89b-42d3-a456-426614174000/child",
        "123E4567-E89B-42D3-A456-426614174000",
        "123e4567-e89b-42d3-a456-42661417400g",
    ] {
        assert!(validate_managed_backup_snapshot_lease_id(invalid).is_err());
    }
}

#[test]
fn managed_backup_snapshot_cleanup_requires_the_exact_stale_lease_confirmation() {
    let mut cleanup = ManagedBackupSnapshotCleanup {
        lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
        storage_root_id: None,
        confirmation: "CLEAN UP STALE BACKUP SNAPSHOT 123e4567-e89b-42d3-a456-426614174000".into(),
    };
    assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_ok());
    cleanup.storage_root_id = Some("archive".into());
    cleanup.confirmation = format!(
        "CLEAN UP STALE BACKUP SNAPSHOT {} ON ROOT archive",
        cleanup.lease_id
    );
    assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_ok());
    cleanup.confirmation = format!("CLEAN UP STALE BACKUP SNAPSHOT {}", cleanup.lease_id);
    assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
    cleanup.storage_root_id = Some("../outside".into());
    assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
    cleanup.storage_root_id = None;
    cleanup.confirmation.push('!');
    assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
    cleanup.lease_id = "../outside".into();
    cleanup.confirmation = "CLEAN UP STALE BACKUP SNAPSHOT ../outside".into();
    assert!(validate_managed_backup_snapshot_cleanup(&cleanup).is_err());
}

#[test]
fn managed_volume_recovery_requires_exact_confirmation_and_distinct_roots() {
    let mut recovery = ManagedVolumeCopyRecovery {
        runtime: ContainerRuntime::Podman,
        container: "media-server".into(),
        shared_scope: None,
        source_root: "fast-storage".into(),
        target_root: "archive-storage".into(),
        confirmation:
            "RECOVER MANAGED VOLUME COPIES media-server FROM fast-storage TO archive-storage".into(),
    };
    assert!(validate_managed_volume_copy_recovery(&recovery).is_ok());
    recovery.confirmation.push('!');
    assert!(validate_managed_volume_copy_recovery(&recovery).is_err());
    recovery.confirmation =
        "RECOVER MANAGED VOLUME COPIES media-server FROM fast-storage TO archive-storage".into();
    recovery.target_root = recovery.source_root.clone();
    assert!(validate_managed_volume_copy_recovery(&recovery).is_err());
    recovery.target_root = "archive-storage".into();
    for invalid_container in [".", ".."] {
        recovery.container = invalid_container.into();
        assert!(validate_managed_volume_copy_recovery(&recovery).is_err());
    }
}

fn share(provider: ShareProvider) -> ShareDefinition {
    ShareDefinition {
        id: "family-media".into(),
        name: "Family Media".into(),
        path: PathBuf::from("/tmp"),
        provider,
        read_only: false,
        allowed_clients: vec!["192.168.1.0/24".into()],
        allowed_users: vec![],
    }
}

#[test]
fn samba_renderer_limits_access_to_validated_existing_accounts() {
    let mut smb = share(ShareProvider::Smb);
    smb.allowed_users = vec!["family".into()];
    let rendered = render_samba(&[&smb]);
    assert!(rendered.contains("valid users = family"));

    smb.allowed_users = vec!["family\ninclude = /etc/shadow".into()];
    let paths = paths("unsafe-samba-account");
    fs::create_dir_all(&paths.managed_share_root).unwrap();
    assert!(normalize_share(&smb, &paths).is_err());
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

fn caddy_publication(external_tls: bool) -> CaddyPublication {
    CaddyPublication {
        id: "jellyfin".into(),
        hostname: "jellyfin.example.test".into(),
        bind_address: if external_tls {
            "192.168.1.10".parse().unwrap()
        } else {
            "100.64.0.2".parse().unwrap()
        },
        upstream_port: 8096,
        external_tls,
    }
}

fn dnsmasq_records() -> Vec<DnsmasqRecord> {
    vec![
        DnsmasqRecord {
            name: "home.example.test".into(),
            record_type: DnsmasqRecordType::A,
            value: "192.168.1.10".into(),
        },
        DnsmasqRecord {
            name: "note.example.test".into(),
            record_type: DnsmasqRecordType::Txt,
            value: "a \"quoted\" value".into(),
        },
    ]
}

#[test]
fn dnsmasq_rendering_is_typed_and_deterministic() {
    let rendered = render_dnsmasq(
        &dnsmasq_records(),
        &[DnsmasqFilterRule {
            domain: "ads.example.test".into(),
            allow: false,
        }],
    )
    .unwrap();
    assert!(rendered.contains("address=/home.example.test/192.168.1.10"));
    assert!(rendered.contains("txt-record=note.example.test,\"a \\\"quoted\\\" value\""));
    assert!(rendered.contains("address=/ads.example.test/"));
    assert!(
        render_dnsmasq(
            &dnsmasq_records(),
            &[DnsmasqFilterRule {
                domain: "ads.example.test".into(),
                allow: true
            }]
        )
        .unwrap()
        .lines()
        .all(|line| line != "address=/ads.example.test/")
    );
}

#[test]
fn unbound_rendering_uses_fqdn_owner_without_corrupting_ip_data() {
    let rendered = render_unbound(
        &[
            UnboundRecord {
                name: "home.example.test".into(),
                record_type: UnboundRecordType::A,
                value: "192.0.2.56".into(),
            },
            UnboundRecord {
                name: "alias.example.test".into(),
                record_type: UnboundRecordType::Cname,
                value: "home.example.test".into(),
            },
        ],
        &[],
        &[],
    )
    .unwrap();

    assert!(rendered.contains("local-data: \"home.example.test. IN A 192.0.2.56\""));
    assert!(rendered.contains("local-data: \"alias.example.test. IN CNAME home.example.test.\""));
    assert!(!rendered.contains("192.0.2.56."));
}

#[test]
fn dnsmasq_apply_rolls_back_after_reload_failure() {
    let paths = paths("dnsmasq-rollback");
    fs::create_dir_all(paths.dnsmasq_include.parent().unwrap()).unwrap();
    fs::write(
        &paths.dnsmasq_include,
        "address=/old.example.test/127.0.0.1\n",
    )
    .unwrap();
    struct FailingDnsmasq(TestActions);
    impl SystemActions for FailingDnsmasq {
        fn validate_samba(&self, path: &Path) -> Result<()> {
            self.0.validate_samba(path)
        }
        fn reload_samba(&self) -> Result<()> {
            self.0.reload_samba()
        }
        fn reload_nfs(&self) -> Result<()> {
            self.0.reload_nfs()
        }
        fn manage_webdav(&self, path: &Path) -> Result<()> {
            self.0.manage_webdav(path)
        }
        fn validate_caddy(&self, path: &Path) -> Result<()> {
            self.0.validate_caddy(path)
        }
        fn reload_caddy(&self) -> Result<()> {
            self.0.reload_caddy()
        }
        fn validate_dnsmasq(&self, path: &Path) -> Result<()> {
            self.0.validate_dnsmasq(path)
        }
        fn reload_dnsmasq(&self) -> Result<()> {
            self.0.dnsmasq_reloads.set(self.0.dnsmasq_reloads.get() + 1);
            if self.0.dnsmasq_reloads.get() == 1 {
                bail!("intentional dnsmasq reload failure")
            }
            Ok(())
        }
        fn validate_unbound(&self, path: &Path) -> Result<()> {
            self.0.validate_unbound(path)
        }
        fn reload_unbound(&self) -> Result<()> {
            self.0.reload_unbound()
        }
        fn apply_wireguard(&self, v: &[WireGuardInterfaceApply]) -> Result<()> {
            self.0.apply_wireguard(v)
        }
        fn remove_wireguard(&self, v: &[String]) -> Result<()> {
            self.0.remove_wireguard(v)
        }
        fn apply_openvpn(&self, v: &[OpenVpnServerApply], p: &Path) -> Result<()> {
            self.0.apply_openvpn(v, p)
        }
        fn remove_openvpn(&self, v: &[String], p: &Path) -> Result<()> {
            self.0.remove_openvpn(v, p)
        }
        fn apply_openvpn_clients(&self, v: &[OpenVpnClientApply], p: &Path) -> Result<()> {
            self.0.apply_openvpn_clients(v, p)
        }
        fn remove_openvpn_clients(&self, v: &[String], p: &Path) -> Result<()> {
            self.0.remove_openvpn_clients(v, p)
        }
        fn apply_openvpn_client_dns(
            &self,
            request: &OpenVpnClientDnsApply,
            runtime: &Path,
        ) -> Result<()> {
            self.0.apply_openvpn_client_dns(request, runtime)
        }
        fn clear_openvpn_client_dns(&self, id: &str, runtime: &Path) -> Result<()> {
            self.0.clear_openvpn_client_dns(id, runtime)
        }
        fn manage_container(&self, v: ContainerCommand<'_>) -> Result<String> {
            self.0.manage_container(v)
        }
        fn list_host_directory(&self, p: &Path) -> Result<Vec<HostFilesystemEntry>> {
            self.0.list_host_directory(p)
        }
        fn write_host_text_file(&self, p: &Path, c: &str) -> Result<usize> {
            self.0.write_host_text_file(p, c)
        }
        fn format_storage(&self, c: &StorageFormatCommand) -> Result<()> {
            self.0.format_storage(c)
        }
    }
    let actions = FailingDnsmasq(TestActions::stable());
    assert!(apply_dnsmasq(&dnsmasq_records(), &[], &paths, &actions).is_err());
    assert_eq!(
        fs::read_to_string(&paths.dnsmasq_include).unwrap(),
        "address=/old.example.test/127.0.0.1\n"
    );
    assert_eq!(actions.0.dnsmasq_reloads.get(), 2);
    fs::remove_dir_all(paths.dnsmasq_main.parent().unwrap()).unwrap();
}

#[test]
fn unbound_apply_rolls_back_after_reload_failure() {
    let paths = paths("unbound-rollback");
    fs::create_dir_all(paths.unbound_include.parent().unwrap()).unwrap();
    fs::write(
        &paths.unbound_include,
        "local-data: \"old.example.test. IN A 127.0.0.1\"\n",
    )
    .unwrap();
    let actions = TestActions {
        fail_first_unbound_reload: Cell::new(true),
        ..TestActions::stable()
    };
    let records = [UnboundRecord {
        name: "home.example.test".into(),
        record_type: UnboundRecordType::A,
        value: "192.0.2.56".into(),
    }];

    assert!(apply_unbound(&records, &[], &[], &paths, &actions).is_err());
    assert_eq!(
        fs::read_to_string(&paths.unbound_include).unwrap(),
        "local-data: \"old.example.test. IN A 127.0.0.1\"\n"
    );
    assert_eq!(actions.unbound_reloads.get(), 2);
    fs::remove_dir_all(paths.unbound_include.parent().unwrap()).unwrap();
}

fn wireguard_interface() -> WireGuardInterfaceApply {
    WireGuardInterfaceApply {
        name: "wg-home".into(),
        addresses: vec!["10.7.0.1/24".into()],
        listen_port: 51820,
        private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        peers: vec![WireGuardPeerApply {
            public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
            allowed_ips: vec!["10.7.0.2/32".into()],
            endpoint: Some("peer.example.test:51820".into()),
        }],
        dns_resolvers: vec![],
        dns_domains: vec![],
    }
}

struct TestActions {
    samba_reloads: Cell<u8>,
    samba_account_checks: Cell<u8>,
    samba_account_present: Cell<bool>,
    fail_samba_account_lookup: Cell<bool>,
    samba_removals: Cell<u8>,
    samba_account_state_changes: Cell<u8>,
    nfs_reloads: Cell<u8>,
    webdav_updates: Cell<u8>,
    caddy_reloads: Cell<u8>,
    external_firewall_applies: Cell<u8>,
    external_firewall_checks: Cell<u8>,
    external_nftables_applies: Cell<u8>,
    external_nftables_checks: Cell<u8>,
    fail_first_external_firewall_apply: Cell<bool>,
    dnsmasq_reloads: Cell<u8>,
    unbound_reloads: Cell<u8>,
    fail_first_unbound_reload: Cell<bool>,
    samba_validation_failures: Cell<u8>,
    samba_validations: Cell<u8>,
    samba_reload_failures: Cell<u8>,
    fail_first_nfs_reload: Cell<bool>,
    fail_first_caddy_reload: Cell<bool>,
    power_requests: Cell<u8>,
    generation_jobs: Cell<u8>,
    core_release_refreshes: Cell<u8>,
    core_release_preparations: Cell<u8>,
}

impl TestActions {
    fn stable() -> Self {
        Self {
            samba_reloads: Cell::new(0),
            samba_account_checks: Cell::new(0),
            samba_account_present: Cell::new(false),
            fail_samba_account_lookup: Cell::new(false),
            samba_removals: Cell::new(0),
            samba_account_state_changes: Cell::new(0),
            nfs_reloads: Cell::new(0),
            webdav_updates: Cell::new(0),
            caddy_reloads: Cell::new(0),
            external_firewall_applies: Cell::new(0),
            external_firewall_checks: Cell::new(0),
            external_nftables_applies: Cell::new(0),
            external_nftables_checks: Cell::new(0),
            fail_first_external_firewall_apply: Cell::new(false),
            dnsmasq_reloads: Cell::new(0),
            unbound_reloads: Cell::new(0),
            fail_first_unbound_reload: Cell::new(false),
            samba_validation_failures: Cell::new(0),
            samba_validations: Cell::new(0),
            samba_reload_failures: Cell::new(0),
            fail_first_nfs_reload: Cell::new(false),
            fail_first_caddy_reload: Cell::new(false),
            power_requests: Cell::new(0),
            generation_jobs: Cell::new(0),
            core_release_refreshes: Cell::new(0),
            core_release_preparations: Cell::new(0),
        }
    }
}

impl SystemActions for TestActions {
    fn encrypt_tpm_credential(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut encrypted = b"sealed:".to_vec();
        encrypted.extend_from_slice(plaintext);
        Ok(encrypted)
    }

    fn decrypt_tpm_credential(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        ciphertext
            .strip_prefix(b"sealed:")
            .map(<[u8]>::to_vec)
            .context("test TPM payload is invalid")
    }

    fn validate_samba(&self, _: &Path) -> Result<()> {
        self.samba_validations.set(self.samba_validations.get() + 1);
        if self.samba_validation_failures.get() > 0 {
            self.samba_validation_failures
                .set(self.samba_validation_failures.get() - 1);
            bail!("intentional Samba configuration validation failure")
        }
        Ok(())
    }

    fn reload_samba(&self) -> Result<()> {
        self.samba_reloads.set(self.samba_reloads.get() + 1);
        if self.samba_reload_failures.get() > 0 {
            self.samba_reload_failures
                .set(self.samba_reload_failures.get() - 1);
            bail!("intentional Samba reload failure")
        }
        Ok(())
    }

    fn check_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        self.external_firewall_checks
            .set(self.external_firewall_checks.get() + 1);
        Ok(())
    }

    fn apply_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        self.external_nftables_applies
            .set(self.external_nftables_applies.get() + 1);
        Ok(())
    }

    fn check_external_nftables(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        self.external_nftables_checks
            .set(self.external_nftables_checks.get() + 1);
        Ok(())
    }

    fn samba_account_exists(&self, _: &str) -> Result<bool> {
        self.samba_account_checks
            .set(self.samba_account_checks.get() + 1);
        if self.fail_samba_account_lookup.get() {
            bail!("injected Samba passdb lookup failure")
        }
        Ok(self.samba_account_present.get())
    }

    fn remove_samba_accounts(&self, _: &[String]) -> Result<()> {
        self.samba_removals.set(self.samba_removals.get() + 1);
        Ok(())
    }

    fn set_samba_account_enabled(&self, _: &str, _: bool, _: bool) -> Result<()> {
        self.samba_account_state_changes
            .set(self.samba_account_state_changes.get() + 1);
        Ok(())
    }

    fn reload_nfs(&self) -> Result<()> {
        self.nfs_reloads.set(self.nfs_reloads.get() + 1);
        if self.fail_first_nfs_reload.replace(false) {
            bail!("intentional NFS reload failure")
        }
        Ok(())
    }

    fn manage_webdav(&self, _: &Path) -> Result<()> {
        self.webdav_updates.set(self.webdav_updates.get() + 1);
        Ok(())
    }

    fn validate_caddy(&self, _: &Path) -> Result<()> {
        Ok(())
    }

    fn reload_caddy(&self) -> Result<()> {
        self.caddy_reloads.set(self.caddy_reloads.get() + 1);
        if self.fail_first_caddy_reload.replace(false) {
            bail!("intentional Caddy reload failure")
        }
        Ok(())
    }

    fn apply_external_firewall(&self, _: &[ExternalFirewallBinding]) -> Result<()> {
        self.external_firewall_applies
            .set(self.external_firewall_applies.get() + 1);
        if self.fail_first_external_firewall_apply.replace(false) {
            bail!("intentional external firewall apply failure")
        }
        Ok(())
    }

    fn validate_traefik(&self, _: &Path) -> Result<()> {
        Ok(())
    }

    fn reload_traefik(&self) -> Result<()> {
        Ok(())
    }

    fn validate_dnsmasq(&self, _: &Path) -> Result<()> {
        Ok(())
    }

    fn reload_dnsmasq(&self) -> Result<()> {
        self.dnsmasq_reloads.set(self.dnsmasq_reloads.get() + 1);
        Ok(())
    }

    fn validate_unbound(&self, _: &Path) -> Result<()> {
        Ok(())
    }

    fn reload_unbound(&self) -> Result<()> {
        self.unbound_reloads.set(self.unbound_reloads.get() + 1);
        if self.fail_first_unbound_reload.replace(false) {
            bail!("intentional Unbound reload failure")
        }
        Ok(())
    }

    fn apply_wireguard(&self, _: &[WireGuardInterfaceApply]) -> Result<()> {
        Ok(())
    }

    fn remove_wireguard(&self, _: &[String]) -> Result<()> {
        Ok(())
    }

    fn apply_openvpn(&self, _: &[OpenVpnServerApply], _: &Path) -> Result<()> {
        Ok(())
    }

    fn remove_openvpn(&self, _: &[String], _: &Path) -> Result<()> {
        Ok(())
    }

    fn apply_openvpn_clients(&self, _: &[OpenVpnClientApply], _: &Path) -> Result<()> {
        Ok(())
    }

    fn remove_openvpn_clients(&self, _: &[String], _: &Path) -> Result<()> {
        Ok(())
    }

    fn apply_openvpn_client_dns(&self, _: &OpenVpnClientDnsApply, _: &Path) -> Result<()> {
        Ok(())
    }

    fn clear_openvpn_client_dns(&self, _: &str, _: &Path) -> Result<()> {
        Ok(())
    }

    fn manage_container(&self, _: ContainerCommand<'_>) -> Result<String> {
        bail!("container runtime is unavailable")
    }
    fn manage_openvscode(&self, _: OpenVsCodeCommand<'_>) -> Result<String> {
        bail!("OpenVSCode runtime is unavailable")
    }

    fn list_host_directory(&self, _: &Path) -> Result<Vec<HostFilesystemEntry>> {
        Ok(Vec::new())
    }

    fn read_host_text_file(&self, _: &Path) -> Result<String> {
        Ok("hello".into())
    }

    fn write_host_text_file(&self, _: &Path, content: &str) -> Result<usize> {
        Ok(content.len())
    }

    fn format_storage(&self, _: &StorageFormatCommand) -> Result<()> {
        Ok(())
    }

    fn power(&self, _: &PowerAction) -> Result<()> {
        self.power_requests.set(self.power_requests.get() + 1);
        Ok(())
    }

    fn run_generation_job(&self, _: Uuid) -> Result<()> {
        self.generation_jobs.set(self.generation_jobs.get() + 1);
        Ok(())
    }

    fn refresh_core_release(&self, _: &str, _: &str) -> Result<()> {
        self.core_release_refreshes
            .set(self.core_release_refreshes.get() + 1);
        Ok(())
    }

    fn prepare_core_release(&self, _: Uuid, _: &str, _: &str) -> Result<Uuid> {
        self.core_release_preparations
            .set(self.core_release_preparations.get() + 1);
        Ok(Uuid::new_v4())
    }
}

#[test]
fn wireguard_apply_protocol_validates_and_redacts_private_keys() {
    let mut interface = wireguard_interface();
    validate_wireguard_apply(std::slice::from_ref(&interface)).unwrap();
    let debug = format!("{interface:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));

    interface.dns_resolvers = vec!["100.64.0.53".parse().unwrap()];
    interface.dns_domains = vec!["home.example.test".into()];
    validate_wireguard_apply(std::slice::from_ref(&interface)).unwrap();
    interface.dns_domains.clear();
    assert!(validate_wireguard_apply(std::slice::from_ref(&interface)).is_err());
    interface.dns_domains = vec![".".into()];
    assert!(validate_wireguard_apply(std::slice::from_ref(&interface)).is_err());
    interface.dns_resolvers = vec!["127.0.0.1".parse().unwrap()];
    interface.dns_domains = vec!["home.example.test".into()];
    assert!(validate_wireguard_apply(std::slice::from_ref(&interface)).is_err());

    let mut invalid = wireguard_interface();
    invalid.addresses = vec!["10.7.0.1/99".into()];
    assert!(validate_wireguard_apply(&[invalid]).is_err());
    let mut invalid = wireguard_interface();
    invalid.peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
    assert!(validate_wireguard_apply(&[invalid]).is_err());
}

#[test]
fn power_request_requires_exact_confirmation_before_system_action() {
    let actions = TestActions::stable();
    let rejected = handle_request(
        &PrivilegedRequest::Power {
            action: PowerAction::Poweroff,
            confirmation: "power off this host".into(),
        },
        &HelperPaths::default(),
        &actions,
    );
    assert!(matches!(rejected, PrivilegedResponse::Rejected { .. }));
    assert_eq!(actions.power_requests.get(), 0);

    let accepted = handle_request(
        &PrivilegedRequest::Power {
            action: PowerAction::Poweroff,
            confirmation: "POWER OFF THIS HOST".into(),
        },
        &HelperPaths::default(),
        &actions,
    );
    assert_eq!(
        accepted,
        PrivilegedResponse::PowerScheduled {
            action: PowerAction::Poweroff
        }
    );
    assert_eq!(actions.power_requests.get(), 1);
}

#[test]
fn btrfs_inspection_protocol_accepts_only_an_opaque_registered_id() {
    let actions = TestActions::stable();
    let rejected = handle_request(
        &PrivilegedRequest::InspectBtrfsMount {
            id: "../root".into(),
        },
        &HelperPaths::default(),
        &actions,
    );
    assert!(matches!(rejected, PrivilegedResponse::Rejected { .. }));

    let malformed = serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
        "inspect_btrfs_mount": {"id":"volume-one", "path":"/"}
    }));
    assert!(malformed.is_err());
}

#[test]
fn generation_job_request_carries_only_an_opaque_identifier() {
    let actions = TestActions::stable();
    let job_id = Uuid::new_v4();
    let response = handle_request(
        &PrivilegedRequest::RunGenerationJob { job_id },
        &HelperPaths::default(),
        &actions,
    );
    assert_eq!(
        response,
        PrivilegedResponse::GenerationJobStarted { job_id }
    );
    assert_eq!(actions.generation_jobs.get(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn core_release_refresh_accepts_only_semver_and_has_no_url_fields() {
    let actions = TestActions::stable();
    let request = PrivilegedRequest::RefreshCoreRelease {
        tag: "v1.2.3-rc.1".into(),
    };
    let response = handle_request(&request, &HelperPaths::default(), &actions);
    let target = linux_core_release_target().expect("Linux architecture is supported");
    assert_eq!(
        response,
        PrivilegedResponse::CoreReleaseRefreshed {
            tag: "v1.2.3-rc.1".into(),
            target: target.into(),
        }
    );
    assert_eq!(actions.core_release_refreshes.get(), 1);

    let malformed = serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
        "refresh_core_release": {
            "tag": "v1.2.3",
            "repository": "attacker/example",
            "url": "https://attacker.invalid"
        }
    }));
    assert!(malformed.is_err());

    let invalid = handle_request(
        &PrivilegedRequest::RefreshCoreRelease {
            tag: "v1.2.3/../../etc".into(),
        },
        &HelperPaths::default(),
        &actions,
    );
    assert!(matches!(invalid, PrivilegedResponse::Rejected { .. }));
    assert_eq!(actions.core_release_refreshes.get(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn core_release_prepare_is_typed_to_existing_opaque_generation_job() {
    let actions = TestActions::stable();
    let job_id = Uuid::new_v4();
    let response = handle_request(
        &PrivilegedRequest::PrepareCoreRelease {
            job_id,
            tag: "v1.2.3".into(),
        },
        &HelperPaths::default(),
        &actions,
    );
    assert!(matches!(
        response,
        PrivilegedResponse::CoreReleaseCandidatePrepared {
            job_id: actual,
            ..
        } if actual == job_id
    ));
    assert_eq!(actions.core_release_preparations.get(), 1);

    let malformed = serde_json::from_value::<PrivilegedRequest>(serde_json::json!({
        "prepare_core_release": {
            "job_id": Uuid::new_v4(),
            "tag": "v1.2.3",
            "output": "/etc/passwd",
            "url": "https://attacker.invalid"
        }
    }));
    assert!(malformed.is_err());
}

#[test]
fn samba_account_protocol_redacts_and_rejects_unsafe_password_transport() {
    let account = SambaAccountApply {
        username: "family".into(),
        password: "correct horse battery staple".into(),
        previous_password: None,
        enabled: true,
        previous_enabled: None,
    };
    validate_samba_accounts(std::slice::from_ref(&account)).unwrap();
    let debug = format!("{account:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("correct horse battery staple"));

    let mut invalid = account;
    invalid.username = "family\ninclude".into();
    assert!(validate_samba_accounts(&[invalid]).is_err());
    let invalid = SambaAccountApply {
        username: "family".into(),
        password: "line\nbreak".into(),
        previous_password: None,
        enabled: true,
        previous_enabled: None,
    };
    let response = handle_request(
        &PrivilegedRequest::ApplySambaAccounts {
            accounts: vec![invalid],
        },
        &HelperPaths::default(),
        &TestActions::stable(),
    );
    let PrivilegedResponse::Rejected { message } = response else {
        panic!("unsafe Samba password should be rejected")
    };
    assert!(!message.contains("line"));
    assert!(!message.contains("break"));
}

#[test]
fn samba_account_removal_is_typed_bounded_and_validated_before_system_action() {
    let actions = TestActions::stable();
    let valid = PrivilegedRequest::RemoveSambaAccounts {
        usernames: vec!["family-user".into()],
    };
    let response = handle_request(&valid, &HelperPaths::default(), &actions);
    assert_eq!(response, PrivilegedResponse::Applied);
    assert_eq!(actions.samba_removals.get(), 1);

    for usernames in [
        vec![],
        vec!["family".into(), "family".into()],
        vec!["-x".into()],
        vec!["family\ninclude=/etc/shadow".into()],
    ] {
        let response = handle_request(
            &PrivilegedRequest::RemoveSambaAccounts { usernames },
            &HelperPaths::default(),
            &actions,
        );
        assert!(matches!(response, PrivilegedResponse::Rejected { .. }));
    }
    assert_eq!(actions.samba_removals.get(), 1);
}

#[test]
fn wireguard_removal_protocol_rejects_empty_duplicate_and_invalid_names() {
    validate_wireguard_remove(&["wg-home".into()]).unwrap();
    assert!(validate_wireguard_remove(&[]).is_err());
    assert!(validate_wireguard_remove(&["wg-home".into(), "wg-home".into()]).is_err());
    assert!(validate_wireguard_remove(&["../../eth0".into()]).is_err());
}

fn openvpn_server() -> OpenVpnServerApply {
    OpenVpnServerApply {
        id: "home".into(),
        bind_address: "127.0.0.1".parse().unwrap(),
        port: 1194,
        network: "10.8.0.0/24".into(),
        ca_certificate: "CA PRIVATE TEST MATERIAL".into(),
        certificate: "CERTIFICATE PRIVATE TEST MATERIAL".into(),
        private_key: "PRIVATE KEY TEST MATERIAL".into(),
    }
}

#[test]
fn openvpn_protocol_validates_and_redacts_credentials() {
    let server = openvpn_server();
    validate_openvpn_apply(std::slice::from_ref(&server)).unwrap();
    let debug = format!("{server:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("PRIVATE KEY TEST MATERIAL"));
    let mut invalid = server;
    invalid.network = "10.8.0.0/31".into();
    assert!(validate_openvpn_apply(&[invalid]).is_err());
    assert!(validate_openvpn_remove(&["home".into()]).is_ok());
    assert!(validate_openvpn_remove(&["home".into(), "home".into()]).is_err());
}

#[test]
fn openvpn_client_protocol_rejects_unsafe_remote_and_redacts_credentials() {
    let client = OpenVpnClientApply {
        id: "laptop".into(),
        remote_host: "vpn.example.test".into(),
        remote_port: 1194,
        ca_certificate: "CA".into(),
        certificate: "CERT".into(),
        private_key: "PRIVATE".into(),
    };
    validate_openvpn_clients(std::slice::from_ref(&client)).unwrap();
    assert!(!format!("{client:?}").contains("PRIVATE"));
    let mut invalid = client;
    invalid.remote_host = "host;inject".into();
    assert!(validate_openvpn_clients(&[invalid]).is_err());
}

#[test]
fn openvpn_client_split_dns_requires_bounded_concrete_scoped_inputs() {
    let request = OpenVpnClientDnsApply {
        id: "laptop".into(),
        resolvers: vec!["10.8.0.53".parse().unwrap()],
        domains: vec!["~family.example.test".into()],
    };
    validate_openvpn_client_dns(&request).unwrap();

    let mut invalid = request.clone();
    invalid.resolvers = vec!["0.0.0.0".parse().unwrap()];
    assert!(validate_openvpn_client_dns(&invalid).is_err());

    let mut invalid = request.clone();
    invalid.domains = vec!["~bad..example.test".into()];
    assert!(validate_openvpn_client_dns(&invalid).is_err());

    let mut invalid = request.clone();
    invalid.domains.push("family.example.test".into());
    assert!(validate_openvpn_client_dns(&invalid).is_err());

    let mut invalid = request;
    invalid.id = "../../eth0".into();
    assert!(validate_openvpn_client_dns(&invalid).is_err());
}

#[test]
fn caddy_apply_requires_explicit_import_and_renders_internal_vpn_tls() {
    let paths = paths("caddy-apply");
    let actions = TestActions::stable();
    apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();
    let rendered = fs::read_to_string(&paths.caddy_include).unwrap();
    assert!(rendered.contains("https://jellyfin.example.test"));
    assert!(rendered.contains("bind 100.64.0.2"));
    assert!(rendered.contains("tls internal"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&paths.caddy_include)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }
    fs::write(&paths.caddy_main, "# no import\n").unwrap();
    assert!(apply_caddy(&[caddy_publication(true)], &paths, &actions).is_err());
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn external_firewall_accepts_private_or_exact_global_ipv6_https_bindings() {
    let binding = ExternalFirewallBinding {
        exposure_id: "photos-public".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    assert!(validate_external_firewall_bindings(std::slice::from_ref(&binding)).is_ok());
    let duplicate_exposure_destination = ExternalFirewallBinding {
        address: "192.168.1.11".parse().unwrap(),
        ..binding.clone()
    };
    assert!(
        validate_external_firewall_bindings(&[binding.clone(), duplicate_exposure_destination,])
            .is_err()
    );
    let global_ipv6 = ExternalFirewallBinding {
        exposure_id: "photos-v6".into(),
        address: "2606:4700::20".parse().unwrap(),
        port: 443,
    };
    assert!(validate_external_firewall_bindings(std::slice::from_ref(&global_ipv6)).is_ok());
    let private_ipv6 = ExternalFirewallBinding {
        address: "fd00::1".parse().unwrap(),
        ..global_ipv6.clone()
    };
    assert!(validate_external_firewall_bindings(&[private_ipv6]).is_ok());
    for address in [
        "::",
        "::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::20",
        "3fff::1",
        "2002::1",
        "5f00::1",
    ] {
        let unsafe_address = ExternalFirewallBinding {
            address: address.parse().unwrap(),
            ..global_ipv6.clone()
        };
        assert!(
            validate_external_firewall_bindings(&[unsafe_address]).is_err(),
            "accepted non-global IPv6 address {address}"
        );
    }
    let actions = TestActions::stable();
    assert!(check_external_firewall(std::slice::from_ref(&binding), &actions).is_ok());
    assert_eq!(actions.external_firewall_checks.get(), 1);
    assert_eq!(actions.external_firewall_applies.get(), 0);
    assert!(apply_external_firewall(std::slice::from_ref(&binding), &actions).is_ok());
    assert_eq!(actions.external_firewall_applies.get(), 1);

    let request = PrivilegedRequest::ApplyExternalFirewall {
        bindings: vec![binding.clone()],
    };
    assert_eq!(
        handle_request(&request, &HelperPaths::default(), &actions),
        PrivilegedResponse::Applied
    );
    assert_eq!(actions.external_firewall_applies.get(), 2);

    let mut unsafe_binding = binding.clone();
    unsafe_binding.address = "8.8.8.8".parse().unwrap();
    assert!(validate_external_firewall_bindings(&[unsafe_binding.clone()]).is_err());
    assert!(matches!(
        handle_request(
            &PrivilegedRequest::ApplyExternalFirewall {
                bindings: vec![unsafe_binding],
            },
            &HelperPaths::default(),
            &actions,
        ),
        PrivilegedResponse::Rejected { .. }
    ));
    let mut unsafe_binding = binding;
    unsafe_binding.port = 22;
    assert!(validate_external_firewall_bindings(&[unsafe_binding.clone()]).is_err());
    assert!(matches!(
        handle_request(
            &PrivilegedRequest::ApplyExternalFirewall {
                bindings: vec![unsafe_binding],
            },
            &HelperPaths::default(),
            &actions,
        ),
        PrivilegedResponse::Rejected { .. }
    ));
    assert_eq!(actions.external_firewall_applies.get(), 2);
    assert!(matches!(
        handle_request(
            &PrivilegedRequest::CheckExternalFirewall {
                bindings: vec![ExternalFirewallBinding {
                    exposure_id: "photos-public".into(),
                    address: "192.168.1.10".parse().unwrap(),
                    port: 443,
                }],
            },
            &HelperPaths::default(),
            &actions,
        ),
        PrivilegedResponse::Applied
    ));
    assert_eq!(actions.external_firewall_checks.get(), 2);
    assert!(matches!(
        handle_request(
            &PrivilegedRequest::CheckExternalFirewall {
                bindings: vec![ExternalFirewallBinding {
                    exposure_id: "photos-public".into(),
                    address: "8.8.8.8".parse().unwrap(),
                    port: 443,
                }],
            },
            &HelperPaths::default(),
            &actions,
        ),
        PrivilegedResponse::Rejected { .. }
    ));
    assert_eq!(actions.external_firewall_checks.get(), 2);

    let forged = serde_json::json!({
        "apply_external_firewall": {
            "bindings": [{
                "exposure_id": "photos-public",
                "address": "192.168.1.10",
                "port": 443,
                "command": "/bin/sh"
            }]
        }
    });
    assert!(serde_json::from_value::<PrivilegedRequest>(forged).is_err());
    assert_eq!(actions.external_firewall_applies.get(), 2);

    // An empty complete desired set is the typed rollback operation.
    assert!(apply_external_firewall(&[], &actions).is_ok());
    assert_eq!(actions.external_firewall_applies.get(), 3);
}

#[test]
fn typed_nftables_requests_are_validated_and_dispatched_without_host_access() {
    let binding = ExternalFirewallBinding {
        exposure_id: "photos".into(),
        address: "192.168.1.10".parse().unwrap(),
        port: 443,
    };
    let actions = TestActions::stable();
    assert!(check_external_nftables(std::slice::from_ref(&binding), &actions).is_ok());
    assert_eq!(actions.external_nftables_checks.get(), 1);
    assert_eq!(actions.external_nftables_applies.get(), 0);
    assert!(matches!(
        handle_request(
            &PrivilegedRequest::ApplyExternalNftables {
                bindings: vec![binding.clone()],
            },
            &HelperPaths::default(),
            &actions,
        ),
        PrivilegedResponse::Applied
    ));
    assert_eq!(actions.external_nftables_applies.get(), 1);
    assert!(matches!(
        handle_request(
            &PrivilegedRequest::CheckExternalNftables {
                bindings: vec![ExternalFirewallBinding {
                    address: "8.8.8.8".parse().unwrap(),
                    ..binding
                }],
            },
            &HelperPaths::default(),
            &actions,
        ),
        PrivilegedResponse::Rejected { .. }
    ));
    assert_eq!(actions.external_nftables_checks.get(), 1);
}

#[test]
fn traefik_apply_requires_explicit_static_dynamic_file_and_bind() {
    let paths = paths("traefik-apply");
    let publication = caddy_publication(false);
    apply_traefik(
        std::slice::from_ref(&publication),
        &paths,
        &TestActions::stable(),
    )
    .unwrap();
    let rendered = fs::read_to_string(&paths.traefik_dynamic).unwrap();
    assert!(rendered.contains("Host(`jellyfin.example.test`)"));
    assert!(rendered.contains("http://127.0.0.1:8096"));
    fs::write(&paths.traefik_main, "providers: {}\n").unwrap();
    assert!(apply_traefik(&[publication], &paths, &TestActions::stable()).is_err());
    fs::remove_dir_all(paths.traefik_main.parent().unwrap()).unwrap();
}

#[test]
fn caddy_reload_failure_restores_the_previous_include_and_live_state() {
    let paths = paths("caddy-rollback");
    fs::write(&paths.caddy_include, "# prior include\n").unwrap();
    let actions = TestActions::stable();
    actions.fail_first_caddy_reload.set(true);
    assert!(apply_caddy(&[caddy_publication(false)], &paths, &actions).is_err());
    assert_eq!(
        fs::read_to_string(&paths.caddy_include).unwrap(),
        "# prior include\n"
    );
    assert_eq!(actions.caddy_reloads.get(), 2);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[cfg(unix)]
#[test]
fn caddy_apply_repairs_permissions_when_the_include_is_already_current() {
    use std::os::unix::fs::PermissionsExt;

    let paths = paths("caddy-permissions");
    let actions = TestActions::stable();
    apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();
    fs::set_permissions(&paths.caddy_include, fs::Permissions::from_mode(0o600)).unwrap();

    apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();

    assert_eq!(
        fs::metadata(&paths.caddy_include)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(actions.caddy_reloads.get(), 1);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn container_runtime_is_explicit_and_legacy_requests_default_to_docker() {
    let legacy: PrivilegedRequest =
        serde_json::from_str(r#"{"container":{"action":"list"}}"#).unwrap();
    assert!(matches!(
        legacy,
        PrivilegedRequest::Container {
            runtime: ContainerRuntime::Docker,
            action: ContainerAction::List,
            id: None,
            runtime_name: None,
            new_id: None,
            image: None,
            devices: _,
            ports: _,
            volumes: _,
            environment: _,
            seed_files: _,
            tmpfs_mounts: _,
            command: _,
            network: _,
            confirmation: _,
            expected_runtime_id: _,
            expected_runtime_state: _,
        }
    ));
    let podman = PrivilegedRequest::Container {
        runtime: ContainerRuntime::Podman,
        action: ContainerAction::List,
        id: None,
        runtime_name: None,
        new_id: None,
        image: None,
        devices: Vec::new(),
        ports: Vec::new(),
        volumes: Vec::new(),
        environment: Vec::new(),
        seed_files: Vec::new(),
        tmpfs_mounts: Vec::new(),
        command: Vec::new(),
        network: None,
        confirmation: None,
        expected_runtime_id: None,
        expected_runtime_state: None,
    };
    assert!(
        serde_json::to_string(&podman)
            .unwrap()
            .contains(r#""runtime":"podman""#)
    );
}

#[test]
fn workload_runtime_identity_keeps_legacy_default_and_allows_distinct_name() {
    assert_eq!(
        resolve_container_runtime_name(&ContainerAction::Create, Some("media-stack-web"), None,),
        Some("media-stack-web".into())
    );
    assert_eq!(
        resolve_container_runtime_name(
            &ContainerAction::Create,
            Some("media-stack-web"),
            Some("public-web"),
        ),
        Some("public-web".into())
    );
    assert_eq!(
        resolve_container_runtime_name(
            &ContainerAction::NetworkCreate,
            Some("media-private"),
            None,
        ),
        None
    );
    assert!(valid_container_identifier("public-web"));
    assert!(!valid_container_identifier("../public-web"));
}

#[test]
fn expected_container_runtime_identity_requires_a_full_hex_id() {
    assert!(validate_expected_container_runtime_id(&"a".repeat(64)).is_ok());
    assert!(validate_expected_container_runtime_id(&"A".repeat(64)).is_ok());
    assert!(validate_expected_container_runtime_id(&"a".repeat(63)).is_err());
    assert!(validate_expected_container_runtime_id(&format!("{}z", "a".repeat(63))).is_err());
}

#[test]
fn expected_container_state_is_limited_to_cas_lifecycle_actions() {
    let runtime_id = "a".repeat(64);
    let running = ContainerRuntimeState::Running;
    assert!(
        validate_container_runtime_state_precondition(
            &ContainerAction::Stop,
            Some(&runtime_id),
            Some(&running),
        )
        .is_ok()
    );
    assert!(
        validate_container_runtime_state_precondition(
            &ContainerAction::Remove,
            Some(&runtime_id),
            Some(&ContainerRuntimeState::Stopped),
        )
        .is_ok()
    );
    assert!(
        validate_container_runtime_state_precondition(
            &ContainerAction::Start,
            Some(&runtime_id),
            Some(&ContainerRuntimeState::Stopped),
        )
        .is_ok()
    );
    assert!(
        validate_container_runtime_state_precondition(
            &ContainerAction::Rename,
            None,
            Some(&running),
        )
        .is_err()
    );
}

#[test]
fn formatting_requires_a_direct_device_and_matching_erase_confirmation() {
    let command = StorageFormatCommand {
        device: PathBuf::from("/dev/vdb"),
        filesystem: StorageFilesystemFormat::Btrfs,
        label: Some("HomeKhelper data".into()),
        confirmation: "ERASE /dev/vdb".into(),
    };
    assert!(validate_storage_format(&command).is_ok());
    let mut unsafe_path = command.clone();
    unsafe_path.device = PathBuf::from("/dev/disk/by-id/unsafe");
    assert!(validate_storage_format(&unsafe_path).is_err());
    let mut bad_confirmation = command.clone();
    bad_confirmation.confirmation = "ERASE /dev/vda".into();
    assert!(validate_storage_format(&bad_confirmation).is_err());
    let mut unsafe_label = command;
    unsafe_label.label = Some("label\nargument".into());
    assert!(validate_storage_format(&unsafe_label).is_err());
}

#[test]
fn luks_requests_require_live_identity_reserved_mapper_and_exact_confirmation() {
    let command = LuksFormatCommand {
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        key: LuksKeyMaterial(b"correct horse".to_vec()),
        confirmation: "FORMAT LUKS /dev/vdb".into(),
    };
    assert!(validate_luks_format(&command).is_ok());
    let request_debug = format!(
        "{:?}",
        PrivilegedRequest::LuksFormat {
            command: command.clone()
        }
    );
    assert!(request_debug.contains("[REDACTED]"));
    assert!(!request_debug.contains("correct horse"));
    let serialized = serde_json::to_string(&PrivilegedRequest::LuksFormat {
        command: command.clone(),
    })
    .unwrap();
    let decoded: PrivilegedRequest = serde_json::from_str(&serialized).unwrap();
    assert_eq!(
        decoded,
        PrivilegedRequest::LuksFormat {
            command: command.clone()
        }
    );

    let mut invalid = command.clone();
    invalid.device = PathBuf::from("/dev/disk/by-id/disk");
    assert!(validate_luks_format(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.device_identity = "252:16:2".into();
    assert!(validate_luks_format(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.confirmation = "FORMAT LUKS /dev/vda".into();
    assert!(validate_luks_format(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.key = LuksKeyMaterial(b"short".to_vec());
    assert!(validate_luks_format(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.key = LuksKeyMaterial(b"nul\0bytepassphrase".to_vec());
    assert!(validate_luks_format(&invalid).is_err());

    let open = LuksOpenCommand {
        device: command.device.clone(),
        device_identity: command.device_identity.clone(),
        mapper: "hkh-vdb".into(),
        key: command.key.clone(),
    };
    assert!(validate_luks_open(&open).is_ok());
    let mut invalid = open;
    invalid.mapper = "root".into();
    assert!(validate_luks_open(&invalid).is_err());
}

#[test]
fn luks_open_and_mount_is_typed_to_one_mapper_and_managed_volume() {
    let command = LuksOpenAndMountCommand {
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        mapper: "hkh-vdb".into(),
        key: LuksKeyMaterial(b"correct horse".to_vec()),
        mount: StorageMountCommand {
            id: "encrypted-media".into(),
            filesystem_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
            filesystem: ManagedStorageFilesystem::Btrfs,
        },
    };
    assert!(validate_luks_open_and_mount(&command).is_ok());
    let request = PrivilegedRequest::LuksOpenAndMount {
        command: command.clone(),
    };
    let debug = format!("{request:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("correct horse"));
    assert_eq!(
        serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
            .unwrap(),
        request
    );

    let mut invalid = command.clone();
    invalid.mapper = "hkh-vda".into();
    assert!(validate_luks_open_and_mount(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.mount.id = "../outside".into();
    assert!(validate_luks_open_and_mount(&invalid).is_err());
    let mut invalid = command;
    invalid.mount.filesystem_uuid = "../../etc/passwd".into();
    assert!(validate_luks_open_and_mount(&invalid).is_err());
}

#[test]
fn luks_boot_enrollment_is_bound_to_a_fixed_credential_and_explicit_confirmation() {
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
    assert_eq!(
        command.credential_name().unwrap(),
        "homekhelper-luks-archive"
    );
    assert!(command.validate().is_ok());
    let request = PrivilegedRequest::EnableLuksBootUnlock {
        command: command.clone(),
    };
    assert!(!format!("{request:?}").contains("correct horse"));
    assert_eq!(
        serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
            .unwrap(),
        request
    );

    let mut invalid = command.clone();
    invalid.id = "../outside".into();
    assert!(invalid.validate().is_err());
    let mut invalid = command.clone();
    invalid.secret_key = "key;--name=attacker".into();
    assert!(invalid.validate().is_err());
    let mut invalid = command;
    invalid.confirmation = "ENABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT other".into();
    assert!(invalid.validate().is_err());

    let revoke = LuksBootUnlockRevokeCommand {
        id: "archive".into(),
        mount_id: "archive".into(),
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        confirmation: "DISABLE LUKS BOOT UNLOCK archive ON /dev/vdb MOUNT archive".into(),
    };
    assert!(revoke.validate().is_ok());
    let mut invalid = revoke;
    invalid.confirmation = "DISABLE LUKS BOOT UNLOCK archive ON /dev/vda MOUNT archive".into();
    assert!(invalid.validate().is_err());
}

#[test]
fn luks_key_rotation_requires_distinct_secrets_and_exact_confirmation() {
    let command = LuksRotateKeyCommand {
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        old_secret_key: "luks-old".into(),
        new_secret_key: "luks-new".into(),
        old_key: LuksKeyMaterial(b"old passphrase".to_vec()),
        new_key: LuksKeyMaterial(b"new passphrase".to_vec()),
        confirmation: "ROTATE LUKS KEY /dev/vdb".into(),
    };
    assert!(validate_luks_rotate_key(&command).is_ok());
    let request = PrivilegedRequest::LuksRotateKey {
        command: command.clone(),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("old passphrase"));
    assert!(!debug.contains("new passphrase"));
    assert_eq!(
        serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
            .unwrap(),
        request
    );

    let mut invalid = command.clone();
    invalid.new_key = invalid.old_key.clone();
    assert!(validate_luks_rotate_key(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.confirmation = "ROTATE LUKS KEY /dev/vda".into();
    assert!(validate_luks_rotate_key(&invalid).is_err());
    let mut invalid = command;
    invalid.device_identity = "252:16:9".into();
    assert!(validate_luks_rotate_key(&invalid).is_err());
}

#[test]
fn luks_recovery_enrollment_requires_distinct_secrets_and_exact_confirmation() {
    let command = LuksEnrollRecoveryKeyCommand {
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        current_key: LuksKeyMaterial(b"current passphrase".to_vec()),
        recovery_key: LuksKeyMaterial(b"recovery passphrase".to_vec()),
        confirmation: "ENROLL LUKS RECOVERY KEY /dev/vdb".into(),
    };
    assert!(validate_luks_recovery_enrollment(&command).is_ok());
    let request = PrivilegedRequest::LuksEnrollRecoveryKey {
        command: command.clone(),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("current passphrase"));
    assert!(!debug.contains("recovery passphrase"));
    assert_eq!(
        serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
            .unwrap(),
        request
    );

    let mut invalid = command.clone();
    invalid.recovery_key = invalid.current_key.clone();
    assert!(validate_luks_recovery_enrollment(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.confirmation = "ENROLL LUKS RECOVERY KEY /dev/vda".into();
    assert!(validate_luks_recovery_enrollment(&invalid).is_err());
    let mut invalid = command;
    invalid.device_identity = "252:16:9".into();
    assert!(validate_luks_recovery_enrollment(&invalid).is_err());
}

#[test]
fn luks_recovery_removal_requires_distinct_secrets_and_exact_confirmation() {
    let command = LuksRemoveRecoveryKeyCommand {
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        current_key: LuksKeyMaterial(b"current passphrase".to_vec()),
        recovery_key: LuksKeyMaterial(b"recovery passphrase".to_vec()),
        confirmation: "REMOVE LUKS RECOVERY KEY /dev/vdb".into(),
    };
    assert!(validate_luks_recovery_removal(&command).is_ok());
    let request = PrivilegedRequest::LuksRemoveRecoveryKey {
        command: command.clone(),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("current passphrase"));
    assert!(!debug.contains("recovery passphrase"));
    assert_eq!(
        serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
            .unwrap(),
        request
    );

    let mut invalid = command.clone();
    invalid.recovery_key = invalid.current_key.clone();
    assert!(validate_luks_recovery_removal(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.confirmation = "REMOVE LUKS RECOVERY KEY /dev/vda".into();
    assert!(validate_luks_recovery_removal(&invalid).is_err());
    let mut invalid = command;
    invalid.device_identity = "252:16:9".into();
    assert!(validate_luks_recovery_removal(&invalid).is_err());
}

#[test]
fn luks_recovery_rotation_requires_three_distinct_keys_and_exact_confirmation() {
    let command = LuksRotateRecoveryKeyCommand {
        device: PathBuf::from("/dev/vdb"),
        device_identity: "252:16".into(),
        current_key: LuksKeyMaterial(b"current passphrase".to_vec()),
        old_recovery_key: LuksKeyMaterial(b"old recovery phrase".to_vec()),
        new_recovery_key: LuksKeyMaterial(b"new recovery phrase".to_vec()),
        confirmation: "ROTATE LUKS RECOVERY KEY /dev/vdb".into(),
    };
    assert!(validate_luks_recovery_rotation(&command).is_ok());
    let request = PrivilegedRequest::LuksRotateRecoveryKey {
        command: command.clone(),
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("current passphrase"));
    assert!(!debug.contains("old recovery phrase"));
    assert!(!debug.contains("new recovery phrase"));
    assert_eq!(
        serde_json::from_str::<PrivilegedRequest>(&serde_json::to_string(&request).unwrap())
            .unwrap(),
        request
    );

    let mut invalid = command.clone();
    invalid.old_recovery_key = invalid.current_key.clone();
    assert!(validate_luks_recovery_rotation(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.new_recovery_key = invalid.old_recovery_key.clone();
    assert!(validate_luks_recovery_rotation(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.new_recovery_key = invalid.current_key.clone();
    assert!(validate_luks_recovery_rotation(&invalid).is_err());
    let mut invalid = command.clone();
    invalid.confirmation = "ROTATE LUKS RECOVERY KEY /dev/vda".into();
    assert!(validate_luks_recovery_rotation(&invalid).is_err());
    let mut invalid = command;
    invalid.device_identity = "252:16:9".into();
    assert!(validate_luks_recovery_rotation(&invalid).is_err());
}

#[test]
fn formatting_request_is_dispatched_only_after_validation() {
    let command = StorageFormatCommand {
        device: PathBuf::from("/dev/vdb"),
        filesystem: StorageFilesystemFormat::Ext4,
        label: None,
        confirmation: "ERASE /dev/vdb".into(),
    };
    assert_eq!(
        handle_request(
            &PrivilegedRequest::FormatStorage { command },
            &paths("format-storage"),
            &TestActions::stable(),
        ),
        PrivilegedResponse::StorageFormatted {
            device: PathBuf::from("/dev/vdb"),
            filesystem: StorageFilesystemFormat::Ext4,
        }
    );
}

#[test]
fn host_filesystem_request_rejects_traversal_and_kernel_virtual_paths() {
    let actions = TestActions::stable();
    let paths = paths("host-filesystem-validation");
    for path in [
        PathBuf::from("relative"),
        PathBuf::from("/srv/../etc"),
        PathBuf::from("/proc"),
    ] {
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::HostFilesystemList { path: path.clone() },
                &paths,
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::HostFilesystemWriteText {
                    path: path.clone(),
                    content: "test".into(),
                },
                &paths,
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::HostFilesystemReadText { path },
                &paths,
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
    }
}

#[test]
fn host_filesystem_text_read_dispatches_and_enforces_response_limit() {
    let actions = TestActions::stable();
    let paths = paths("host-filesystem-read");
    assert_eq!(
        handle_request(
            &PrivilegedRequest::HostFilesystemReadText {
                path: PathBuf::from("/tmp/example.txt"),
            },
            &paths,
            &actions,
        ),
        PrivilegedResponse::HostFilesystemText {
            content: "hello".into(),
            bytes: 5,
        }
    );
    let worst_case = PrivilegedResponse::HostFilesystemText {
        content: "\0".repeat(MAX_HOST_TEXT_READ_BYTES),
        bytes: MAX_HOST_TEXT_READ_BYTES,
    };
    assert!(serde_json::to_vec(&worst_case).unwrap().len() as u64 <= MAX_REQUEST_BYTES);
}

#[test]
fn host_filesystem_text_write_is_bounded_and_returns_written_bytes() {
    let actions = TestActions::stable();
    let paths = paths("host-filesystem-write");
    assert_eq!(
        handle_request(
            &PrivilegedRequest::HostFilesystemWriteText {
                path: PathBuf::from("/tmp/example.txt"),
                content: "hello".into(),
            },
            &paths,
            &actions,
        ),
        PrivilegedResponse::HostFilesystemWritten { bytes: 5 }
    );
    assert!(matches!(
        handle_request(
            &PrivilegedRequest::HostFilesystemWriteText {
                path: PathBuf::from("/tmp/example.txt"),
                content: "a".repeat(MAX_HOST_TEXT_WRITE_BYTES + 1),
            },
            &paths,
            &actions,
        ),
        PrivilegedResponse::Rejected { .. }
    ));
}

#[test]
fn container_creation_requires_an_immutable_existing_image_reference() {
    let image = format!("registry.example/app@sha256:{}", "a".repeat(64));
    assert!(
        validate_container_request(
            &ContainerAction::Create,
            Some("app"),
            Some(&image),
            &[],
            &[],
            &[],
            None
        )
        .is_ok()
    );
    assert!(
        validate_container_request(
            &ContainerAction::Create,
            Some("app"),
            Some("registry.example/app:latest"),
            &[],
            &[],
            &[],
            None,
        )
        .is_err()
    );
    assert!(
        validate_container_request(
            &ContainerAction::Create,
            Some("app"),
            None,
            &[],
            &[],
            &[],
            None,
        )
        .is_err()
    );
    assert!(
        validate_container_request(
            &ContainerAction::Start,
            Some("app"),
            Some(&image),
            &[],
            &[],
            &[],
            None
        )
        .is_err()
    );
    for invalid_container in [".", ".."] {
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some(invalid_container),
                Some(&image),
                &[],
                &[],
                &[],
                None,
            )
            .is_err(),
            "accepted unsafe container path component {invalid_container}"
        );
    }
}

#[test]
fn container_command_is_bounded_typed_argv_and_create_only() {
    assert!(validate_container_command(&["sleep".into(), "600".into()], true).is_ok());
    assert!(validate_container_command(&["sleep".into()], false).is_err());
    assert!(validate_container_command(&["".into()], true).is_err());
    assert!(validate_container_command(&["sleep\0now".into()], true).is_err());
    assert!(
        validate_container_command(
            &["x".repeat(MAX_CONTAINER_COMMAND_ARGUMENT_BYTES + 1)],
            true
        )
        .is_err()
    );
    assert!(
        validate_container_command(&vec!["x".into(); MAX_CONTAINER_COMMAND_ARGUMENTS + 1], true)
            .is_err()
    );
}

#[test]
fn container_inspection_is_a_read_only_typed_id_only_operation() {
    assert!(
        validate_container_request(
            &ContainerAction::Inspect,
            Some("media-db"),
            None,
            &[],
            &[],
            &[],
            None,
        )
        .is_ok()
    );
    for invalid_id in ["../etc", "media;shutdown"] {
        assert!(
            validate_container_request(
                &ContainerAction::Inspect,
                Some(invalid_id),
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
    }
}

#[test]
fn container_rename_requires_two_distinct_safe_identifiers() {
    let empty = (&[][..], &[][..], &[][..]);
    assert!(
        validate_container_request_with_new_id_and_confirmation(
            &ContainerAction::Rename,
            Some("app"),
            Some("hk-rollback-123"),
            None,
            empty.0,
            empty.1,
            empty.2,
            &[],
            None,
            None,
        )
        .is_ok()
    );
    assert!(
        validate_container_request_with_new_id_and_confirmation(
            &ContainerAction::Rename,
            Some("app"),
            Some("app"),
            None,
            empty.0,
            empty.1,
            empty.2,
            &[],
            None,
            None,
        )
        .is_err()
    );
    assert!(
        validate_container_request_with_new_id_and_confirmation(
            &ContainerAction::Rename,
            Some("app"),
            Some("../backup"),
            None,
            empty.0,
            empty.1,
            empty.2,
            &[],
            None,
            None,
        )
        .is_err()
    );
}

#[test]
fn managed_volume_purge_requires_declared_targets_and_exact_confirmation() {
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
    assert!(
        validate_container_request_with_confirmation(
            &ContainerAction::PurgeManagedVolumes,
            Some("jellyfin"),
            None,
            &[],
            &[],
            std::slice::from_ref(&volume),
            None,
            Some("PURGE MANAGED VOLUMES jellyfin"),
        )
        .is_err(),
        "legacy container-action purges must use the durable receipt protocol"
    );
    assert!(
        validate_container_request_with_confirmation(
            &ContainerAction::PurgeManagedVolumes,
            Some("jellyfin"),
            None,
            &[],
            &[],
            &[],
            None,
            Some("PURGE MANAGED VOLUMES jellyfin"),
        )
        .is_err(),
        "legacy container-action purges are rejected even with an exact confirmation"
    );
    for confirmation in [None, Some("PURGE MANAGED VOLUMES other"), Some("purge")] {
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::PurgeManagedVolumes,
                Some("jellyfin"),
                None,
                &[],
                &[],
                &[],
                None,
                confirmation,
            )
            .is_err()
        );
    }
    assert!(
        validate_container_request_with_confirmation(
            &ContainerAction::PurgeManagedVolumes,
            Some("jellyfin"),
            None,
            &[],
            &[],
            &[],
            Some("not-allowed"),
            Some("PURGE MANAGED VOLUMES jellyfin"),
        )
        .is_err()
    );
}

#[test]
fn managed_volume_compression_requires_one_btrfs_policy_and_exact_confirmation() {
    let volume = ContainerVolume {
        name: "config".into(),
        mount_path: "/config".into(),
        read_only: false,
        storage_root: Some("fast-btrfs".into()),
        shared_scope: None,
        btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
        owner_uid: None,
        owner_gid: None,
    };
    assert!(
        validate_container_request_with_confirmation(
            &ContainerAction::SetManagedVolumeCompression,
            Some("jellyfin"),
            None,
            &[],
            &[],
            std::slice::from_ref(&volume),
            None,
            Some("SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"),
        )
        .is_ok()
    );
    for confirmation in [
        None,
        Some("SET MANAGED VOLUME COMPRESSION jellyfin/config lzo"),
        Some("SET MANAGED VOLUME COMPRESSION other/config zstd"),
    ] {
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::SetManagedVolumeCompression,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&volume),
                None,
                confirmation,
            )
            .is_err()
        );
    }
    let no_policy = ContainerVolume {
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
        ..volume
    };
    assert!(
        validate_container_request_with_confirmation(
            &ContainerAction::SetManagedVolumeCompression,
            Some("jellyfin"),
            None,
            &[],
            &[],
            std::slice::from_ref(&no_policy),
            None,
            Some("SET MANAGED VOLUME COMPRESSION jellyfin/config default"),
        )
        .is_ok()
    );
    assert!(
        validate_container_request_with_confirmation(
            &ContainerAction::SetManagedVolumeCompression,
            Some("jellyfin"),
            None,
            &[],
            &[],
            std::slice::from_ref(&no_policy),
            None,
            Some("SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"),
        )
        .is_err()
    );
}

#[test]
fn image_pull_accepts_only_a_digest_without_any_runtime_arguments() {
    let image = format!("registry.example/app@sha256:{}", "b".repeat(64));
    assert!(
        validate_container_request(
            &ContainerAction::PullImage,
            None,
            Some(&image),
            &[],
            &[],
            &[],
            None,
        )
        .is_ok()
    );
    assert!(
        validate_container_request(
            &ContainerAction::PullImage,
            None,
            Some("registry.example/app:latest"),
            &[],
            &[],
            &[],
            None,
        )
        .is_err()
    );
    assert!(
        validate_container_request(
            &ContainerAction::PullImage,
            Some("not-allowed"),
            Some(&image),
            &[],
            &[],
            &[],
            None,
        )
        .is_err()
    );
}

#[test]
fn network_listing_has_no_identifier_or_runtime_argument_surface() {
    assert!(
        validate_container_request(
            &ContainerAction::NetworkList,
            None,
            None,
            &[],
            &[],
            &[],
            None,
        )
        .is_ok()
    );
    assert!(
        validate_container_request(
            &ContainerAction::NetworkList,
            Some("not-allowed"),
            None,
            &[],
            &[],
            &[],
            None,
        )
        .is_err()
    );
}

#[test]
fn container_devices_are_explicit_and_never_grant_all_of_dev() {
    let allowed_shape = [ContainerDevice {
        host_path: PathBuf::from("/dev/dri/renderD128"),
        read_only: false,
    }];
    assert!(validate_container_devices(&allowed_shape).is_ok());
    for path in [
        "/dev",
        "/dev/../etc/passwd",
        "/etc/shadow",
        "/dev/dri/renderD128/extra",
    ] {
        assert!(
            validate_container_devices(&[ContainerDevice {
                host_path: PathBuf::from(path),
                read_only: false,
            }])
            .is_err()
        );
    }
}

#[test]
fn managed_volume_recompression_requires_distinct_exact_confirmation() {
    let volume = ContainerVolume {
        name: "library".into(),
        mount_path: "/library".into(),
        read_only: false,
        storage_root: Some("archive-ssd".into()),
        shared_scope: None,
        btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
        owner_uid: None,
        owner_gid: None,
    };
    assert!(
        validate_container_request_with_confirmation(
            &ContainerAction::RecompressManagedVolume,
            Some("jellyfin"),
            None,
            &[],
            &[],
            std::slice::from_ref(&volume),
            None,
            Some("RECOMPRESS MANAGED VOLUME jellyfin/library zstd"),
        )
        .is_ok()
    );
    for confirmation in [
        Some("SET MANAGED VOLUME COMPRESSION jellyfin/library zstd"),
        Some("RECOMPRESS MANAGED VOLUME jellyfin/library lzo"),
        Some("RECOMPRESS MANAGED VOLUME another/library zstd"),
        None,
    ] {
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::RecompressManagedVolume,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&volume),
                None,
                confirmation,
            )
            .is_err()
        );
    }
}

#[test]
fn published_ports_are_bounded_and_unique_per_protocol() {
    let tcp = ContainerPort {
        host_port: 8080,
        container_port: 80,
        protocol: ContainerPortProtocol::Tcp,
        bind_address: ContainerPortBindAddress::AllInterfaces,
    };
    assert!(validate_container_ports(std::slice::from_ref(&tcp)).is_ok());
    assert_eq!(tcp.publish_argument(), "0.0.0.0:8080:80");
    let loopback = ContainerPort {
        bind_address: ContainerPortBindAddress::Loopback,
        ..tcp.clone()
    };
    assert_eq!(loopback.publish_argument(), "127.0.0.1:8080:80");
    let loopback_udp = ContainerPort {
        protocol: ContainerPortProtocol::Udp,
        ..loopback
    };
    assert_eq!(loopback_udp.publish_argument(), "127.0.0.1:8080:80/udp");
    assert!(validate_container_ports(&[tcp.clone(), tcp]).is_err());
    assert!(
        validate_container_ports(&[ContainerPort {
            host_port: 0,
            container_port: 80,
            protocol: ContainerPortProtocol::Tcp,
            bind_address: ContainerPortBindAddress::AllInterfaces,
        }])
        .is_err()
    );
}

#[test]
fn container_secret_environment_is_bounded_and_redacted() {
    let secret = ContainerEnvironment {
        name: "DATABASE_PASSWORD".into(),
        value: "do-not-log-this".into(),
    };
    assert!(validate_container_environment(std::slice::from_ref(&secret)).is_ok());
    assert!(!format!("{secret:?}").contains("do-not-log-this"));
    assert!(validate_container_environment(&[secret.clone(), secret]).is_err());
    assert!(
        validate_container_environment(&[ContainerEnvironment {
            name: "BAD=NAME".into(),
            value: "secret".into(),
        }])
        .is_err()
    );
    assert!(
        validate_container_environment(&[ContainerEnvironment {
            name: "BAD_VALUE".into(),
            value: "nul\0byte".into(),
        }])
        .is_err()
    );
    assert!(
        validate_container_environment(&[ContainerEnvironment {
            name: "LARGE".into(),
            value: "x".repeat(MAX_CONTAINER_ENVIRONMENT_BYTES),
        }])
        .is_err()
    );
}

#[test]
fn container_seed_file_debug_redacts_config_and_tmpfs_is_narrow() {
    let seed = ContainerSeedFile {
        volume_name: "config".into(),
        filename: "config.yaml".into(),
        contents: "sensitive-config-value".into(),
    };
    assert!(!format!("{seed:?}").contains("sensitive-config-value"));
    assert!(
        validate_container_tmpfs_mounts(
            &[ContainerTmpfs {
                mount_path: "/var/run/headscale".into(),
                size_mib: 16,
            }],
            true,
        )
        .is_ok()
    );
    for invalid in [
        ContainerTmpfs {
            mount_path: "/etc".into(),
            size_mib: 16,
        },
        ContainerTmpfs {
            mount_path: "/tmp".into(),
            size_mib: 0,
        },
        ContainerTmpfs {
            mount_path: "/tmp".into(),
            size_mib: 65,
        },
    ] {
        assert!(validate_container_tmpfs_mounts(&[invalid], true).is_err());
    }
    assert!(
        validate_container_tmpfs_mounts(
            &[ContainerTmpfs {
                mount_path: "/tmp".into(),
                size_mib: 16,
            }],
            false,
        )
        .is_err()
    );
}

#[test]
fn container_volumes_reject_unsupported_apfs_and_arbitrary_host_paths() {
    let valid = serde_json::json!({"name": "data", "mount_path": "/data"});
    assert!(serde_json::from_value::<ContainerVolume>(valid.clone()).is_ok());
    for (field, value) in [
        ("apfs", serde_json::json!({"id": "workload"})),
        ("host_path", serde_json::json!("/etc")),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        assert!(serde_json::from_value::<ContainerVolume>(invalid).is_err());
    }
}

#[test]
fn managed_volumes_reject_unsafe_mount_targets_and_duplicates() {
    let safe = ContainerVolume {
        name: "app-data".into(),
        mount_path: "/var/lib/app".into(),
        read_only: false,
        storage_root: Some("fast-btrfs".into()),
        shared_scope: None,
        btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
        owner_uid: None,
        owner_gid: None,
    };
    assert!(validate_container_volumes(std::slice::from_ref(&safe)).is_ok());
    assert!(
        validate_container_volumes(&[ContainerVolume {
            mount_path: "/var/lib/app,data".into(),
            ..safe.clone()
        }])
        .is_err()
    );
    let incomplete_owner = ContainerVolume {
        owner_uid: Some(1000),
        ..safe.clone()
    };
    assert!(validate_container_volumes(&[incomplete_owner]).is_err());
    assert!(validate_container_volumes(&[safe.clone(), safe]).is_err());
    assert!(
        validate_container_volumes(&[
            ContainerVolume {
                name: "config".into(),
                mount_path: "/var/lib/app".into(),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            },
            ContainerVolume {
                name: "state".into(),
                mount_path: "/var/lib/app".into(),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            },
        ])
        .is_err()
    );
    for invalid_name in [
        ".",
        "..",
        "homekhelper-copy-00000000-0000-0000-0000-000000000001",
    ] {
        assert!(
            validate_container_volumes(&[ContainerVolume {
                name: invalid_name.into(),
                mount_path: "/var/lib/app".into(),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            }])
            .is_err(),
            "accepted unsafe managed-volume name {invalid_name}"
        );
    }
    assert!(
        validate_container_volumes(&[ContainerVolume {
            name: "app-data".into(),
            mount_path: "/var/lib/app".into(),
            read_only: false,
            storage_root: Some("/etc".into()),
            shared_scope: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        }])
        .is_err()
    );
    assert!(
        validate_container_volumes(&[ContainerVolume {
            name: "app-data".into(),
            mount_path: "/var/../etc".into(),
            read_only: false,
            storage_root: None,
            shared_scope: None,
            btrfs_compression: None,
            owner_uid: None,
            owner_gid: None,
        }])
        .is_err()
    );
    for mount_path in ["/var/lib/app/", "/var/./lib/app"] {
        assert!(
            validate_container_volumes(&[ContainerVolume {
                name: "app-data".into(),
                mount_path: mount_path.into(),
                read_only: false,
                storage_root: None,
                shared_scope: None,
                btrfs_compression: None,
                owner_uid: None,
                owner_gid: None,
            }])
            .is_err()
        );
    }
}

#[test]
fn creation_accepts_only_a_portable_existing_network_name() {
    let image = format!("registry.example/app@sha256:{}", "c".repeat(64));
    assert!(
        validate_container_request(
            &ContainerAction::Create,
            Some("app"),
            Some(&image),
            &[],
            &[],
            &[],
            Some("media-private"),
        )
        .is_ok()
    );
    assert!(
        validate_container_request(
            &ContainerAction::Create,
            Some("app"),
            Some(&image),
            &[],
            &[],
            &[],
            Some("media;shutdown"),
        )
        .is_err()
    );
}

#[test]
fn openvscode_helper_protocol_is_typed_digest_pinned_and_bounded() {
    let id = Uuid::new_v4();
    let image = format!("registry.example/openvscode@sha256:{}", "d".repeat(64));
    let create = OpenVsCodeAction::Create {
        id,
        image: image.clone(),
    };
    assert!(validate_openvscode_action(&create).is_ok());
    assert!(validate_openvscode_action(&OpenVsCodeAction::Stop { id }).is_ok());
    assert!(validate_openvscode_action(&OpenVsCodeAction::Remove { id }).is_ok());
    assert!(
        validate_openvscode_action(&OpenVsCodeAction::Create {
            id,
            image: "registry.example/openvscode:latest".into(),
        })
        .is_err()
    );
    let request = PrivilegedRequest::OpenVsCode {
        runtime: ContainerRuntime::Podman,
        command: create,
    };
    let serialized = serde_json::to_string(&request).unwrap();
    assert!(serialized.contains("open_vs_code"));
    assert!(serialized.contains("podman"));
    let parsed: PrivilegedRequest = serde_json::from_str(&serialized).unwrap();
    assert_eq!(parsed, request);
    assert!(
        serde_json::from_str::<PrivilegedRequest>(
            &serialized.replace("\"image\":", "\"devices\":[],\"image\":")
        )
        .is_err()
    );
}

#[test]
fn openvscode_endpoint_is_bound_to_the_validated_container_and_private_bridge() {
    let id = Uuid::new_v4();
    let valid = OpenVsCodeEndpoint {
        container_id: format!("hk-openvscode-{id}"),
        address: "172.22.0.2:3000".parse().unwrap(),
    };
    assert!(validate_openvscode_endpoint(&valid, id).is_ok());

    for (container_id, address) in [
        (
            format!("hk-openvscode-{}", Uuid::new_v4()),
            "172.22.0.2:3000",
        ),
        (format!("hk-openvscode-{id}"), "8.8.8.8:3000"),
        (format!("hk-openvscode-{id}"), "127.0.0.1:3000"),
        (format!("hk-openvscode-{id}"), "172.22.0.2:80"),
    ] {
        let endpoint = OpenVsCodeEndpoint {
            container_id,
            address: address.parse().unwrap(),
        };
        assert!(validate_openvscode_endpoint(&endpoint, id).is_err());
    }

    let userinfo_payload = format!(
        r#"{{"container_id":"hk-openvscode-{id}","address":"172.22.0.2:3000","target":"http://169.254.169.254"}}"#
    );
    assert!(serde_json::from_str::<OpenVsCodeEndpoint>(&userinfo_payload).is_err());
}

#[test]
fn network_attachment_requires_a_valid_container_and_network() {
    assert!(
        validate_container_request(
            &ContainerAction::NetworkConnect,
            Some("app"),
            None,
            &[],
            &[],
            &[],
            Some("media-private"),
        )
        .is_ok()
    );
    assert!(
        validate_container_request(
            &ContainerAction::NetworkDisconnect,
            Some("app;shutdown"),
            None,
            &[],
            &[],
            &[],
            Some("media-private"),
        )
        .is_err()
    );
    assert!(
        validate_container_request(
            &ContainerAction::NetworkConnect,
            Some("app"),
            None,
            &[],
            &[],
            &[],
            Some("media;shutdown"),
        )
        .is_err()
    );
}

#[test]
fn rendering_uses_only_typed_share_values() {
    let plan = plan(
        &PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
        },
        &paths("render"),
    )
    .unwrap();
    assert!(plan.files[0].content.contains("[Family Media]"));
    assert!(
        plan.files[0]
            .content
            .contains("hosts allow = 192.168.1.0/24")
    );
    assert!(plan.files[1].content.contains("192.168.1.0/24(rw,sync)"));
}

#[test]
fn helper_response_messages_are_bounded_on_utf8_boundaries() {
    let message = bounded_response_message("é".repeat(MAX_RESPONSE_MESSAGE_BYTES));
    assert!(message.ends_with('…'));
    assert!(message.len() <= MAX_RESPONSE_MESSAGE_BYTES);
    assert_eq!(message.chars().last(), Some('…'));
}

#[test]
fn tpm_credential_protocol_round_trips_and_redacts_payloads() {
    let actions = TestActions::stable();
    let paths = HelperPaths::default();
    let secret = b"never-print-this-credential";
    let request = PrivilegedRequest::EncryptTpmCredential {
        plaintext: TpmCredentialPayload::from_bytes(secret),
    };
    assert!(!format!("{request:?}").contains("never-print-this-credential"));
    let encoded = serde_json::to_vec(&request).unwrap();
    let request: PrivilegedRequest = serde_json::from_slice(&encoded).unwrap();
    let PrivilegedResponse::TpmCredential { payload } = handle_request(&request, &paths, &actions)
    else {
        panic!("TPM encryption request did not return a typed credential")
    };
    let ciphertext = payload.decode(MAX_TPM_CIPHERTEXT_BYTES).unwrap();

    let request = PrivilegedRequest::DecryptTpmCredential {
        ciphertext: TpmCredentialPayload::from_bytes(&ciphertext),
    };
    let PrivilegedResponse::TpmCredential { payload } = handle_request(&request, &paths, &actions)
    else {
        panic!("TPM decryption request did not return a typed credential")
    };
    assert_eq!(payload.decode(MAX_TPM_CREDENTIAL_BYTES).unwrap(), secret);
}

#[test]
fn tpm_credential_protocol_rejects_malformed_and_oversized_payloads() {
    let actions = TestActions::stable();
    assert!(
        TpmCredentialPayload::from_bytes(b"secret")
            .decode(5)
            .is_err()
    );
    let oversized = PrivilegedRequest::EncryptTpmCredential {
        plaintext: TpmCredentialPayload::from_bytes(&vec![0_u8; MAX_TPM_CREDENTIAL_BYTES + 1]),
    };
    assert!(matches!(
        handle_request(&oversized, &HelperPaths::default(), &actions),
        PrivilegedResponse::Rejected { .. }
    ));

    let malformed: TpmCredentialPayload = serde_json::from_str("\"%%%\"").unwrap();
    let request = PrivilegedRequest::DecryptTpmCredential {
        ciphertext: malformed,
    };
    assert!(matches!(
        handle_request(&request, &HelperPaths::default(), &actions),
        PrivilegedResponse::Rejected { .. }
    ));
}

#[test]
fn helper_revalidates_injection_and_unsafe_nfs_inputs() {
    let mut invalid = share(ShareProvider::Smb);
    invalid.name = "bad]\ninclude = /etc/shadow".into();
    assert!(
        plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![invalid]
            },
            &paths("injection")
        )
        .is_err()
    );
    let mut nfs = share(ShareProvider::Nfs);
    nfs.allowed_clients = vec!["0.0.0.0/0".into()];
    assert!(
        plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![nfs.clone()],
            },
            &paths("nfs")
        )
        .is_err()
    );
    nfs.allowed_clients = vec![];
    assert!(
        plan(
            &PrivilegedRequest::ApplyShares { shares: vec![nfs] },
            &paths("nfs-without-client")
        )
        .is_err()
    );
    for client in [
        "192.0.2.0/999",
        "256.256.256.256",
        "bad..host",
        "-bad-host.example",
        "bad-host-.example",
        "bad_name.example",
    ] {
        assert!(
            validate_client(&ShareProvider::Nfs, client).is_err(),
            "invalid NFS client {client:?} should be rejected before export rendering"
        );
    }
    for client in [
        "127.0.0.1",
        "192.0.2.0/24",
        "2001:db8::1",
        "2001:db8::/64",
        "nas",
        "nas.example.test",
        "nas.example.test.",
    ] {
        assert!(
            validate_client(&ShareProvider::Nfs, client).is_ok(),
            "valid NFS client {client:?} should be accepted"
        );
    }
    let mut webdav = share(ShareProvider::Webdav);
    webdav.allowed_clients = vec!["files.example.test".into()];
    assert!(
        plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![webdav]
            },
            &paths("webdav-hostname")
        )
        .is_err()
    );
    let mut many_clients = share(ShareProvider::Smb);
    many_clients.allowed_clients = vec!["192.0.2.1".into(); 65];
    assert!(
        plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![many_clients]
            },
            &paths("too-many-clients")
        )
        .is_err()
    );
}

#[test]
fn helper_refuses_paths_outside_the_managed_share_root() {
    let paths = paths("outside-root");
    let mut definition = share(ShareProvider::Smb);
    definition.path = PathBuf::from("/");
    assert!(
        plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![definition],
            },
            &paths,
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn helper_refuses_a_symlink_that_escapes_the_managed_share_root() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!("homekhelper-share-root-{}", Uuid::new_v4()));
    let managed = root.join("managed");
    let outside = root.join("outside");
    fs::create_dir_all(&managed).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, managed.join("escape")).unwrap();
    let mut paths = paths("symlink-escape");
    paths.managed_share_root = managed.clone();
    let mut definition = share(ShareProvider::Smb);
    definition.path = managed.join("escape");
    assert!(
        plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![definition],
            },
            &paths,
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_samba_passdb_user_blocks_share_apply_before_any_config_or_reload() {
    let paths = paths("samba-missing-passdb-user");
    fs::write(&paths.samba_include, "previous managed Samba config\n").unwrap();
    let actions = TestActions::stable();
    let mut definition = share(ShareProvider::Smb);
    definition.allowed_users = vec!["family".into()];
    let request = PrivilegedRequest::ApplyShares {
        shares: vec![definition],
    };

    let error = apply(&request, &paths, &actions).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("Samba account family does not exist")
    );
    assert_eq!(actions.samba_account_checks.get(), 1);
    assert_eq!(actions.samba_validations.get(), 0);
    assert_eq!(actions.samba_reloads.get(), 0);
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "previous managed Samba config\n"
    );
    assert!(!paths.nfs_exports.exists());
    assert!(!paths.webdav_config.exists());

    // Invalid restrictions are rejected by the pure plan validator before invoking the
    // passdb lookup, and still cannot touch provider files.
    let mut malformed = share(ShareProvider::Smb);
    malformed.allowed_users = vec!["family\ninclude = /etc/shadow".into()];
    assert!(
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![malformed],
            },
            &paths,
            &actions,
        )
        .is_err()
    );
    assert_eq!(actions.samba_account_checks.get(), 1);
    assert_eq!(actions.samba_validations.get(), 0);
    assert_eq!(actions.samba_reloads.get(), 0);
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "previous managed Samba config\n"
    );

    // A failed passdb inspection is an error, never permission to publish `valid users` based
    // on stale or unverifiable account state.
    actions.fail_samba_account_lookup.set(true);
    let mut lookup_failure = share(ShareProvider::Smb);
    lookup_failure.allowed_users = vec!["family".into()];
    let error = apply(
        &PrivilegedRequest::ApplyShares {
            shares: vec![lookup_failure],
        },
        &paths,
        &actions,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected Samba passdb lookup failure")
    );
    assert_eq!(actions.samba_account_checks.get(), 2);
    assert_eq!(actions.samba_validations.get(), 0);
    assert_eq!(actions.samba_reloads.get(), 0);
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "previous managed Samba config\n"
    );
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn apply_restores_files_and_live_providers_after_a_reload_failure() {
    let paths = paths("rollback");
    fs::create_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    fs::create_dir_all(paths.nfs_exports.parent().unwrap()).unwrap();
    fs::create_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
    fs::write(&paths.samba_include, "old samba").unwrap();
    fs::write(&paths.nfs_exports, "old nfs").unwrap();
    fs::write(&paths.webdav_config, "old webdav").unwrap();
    let actions = TestActions {
        fail_first_nfs_reload: Cell::new(true),
        ..TestActions::stable()
    };
    let request = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
    };
    assert!(apply(&request, &paths, &actions).is_err());
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "old samba"
    );
    assert_eq!(fs::read_to_string(&paths.nfs_exports).unwrap(), "old nfs");
    assert_eq!(
        fs::read_to_string(&paths.webdav_config).unwrap(),
        "old webdav"
    );
    assert_eq!(actions.samba_reloads.get(), 2);
    assert_eq!(actions.nfs_reloads.get(), 2);
    // The previous WebDAV configuration existed, so a failed provider apply must reconcile
    // the sidecar with that restored file as well as restoring SMB/NFS.
    assert_eq!(actions.webdav_updates.get(), 1);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn share_plan_fails_closed_when_samba_main_cannot_be_inspected() {
    let paths = paths("samba-main-read-failure");
    let request = PrivilegedRequest::ApplyShares { shares: vec![] };

    fs::remove_file(&paths.samba_main).unwrap();
    assert!(plan(&request, &paths).unwrap().files.is_empty());

    fs::create_dir(&paths.samba_main).unwrap();
    let error = plan(&request, &paths).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("read administrator-owned Samba configuration"));

    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn provider_rollback_attempts_all_changed_providers_after_samba_failure() {
    let paths = paths("provider-rollback-continues-after-samba-failure");
    let actions = TestActions {
        samba_reload_failures: Cell::new(1),
        fail_first_nfs_reload: Cell::new(true),
        ..TestActions::stable()
    };

    let error = restore_live_provider_state(&actions, &paths, true, true, true)
        .unwrap_err()
        .to_string();

    assert!(error.contains("reload restored Samba configuration"));
    assert!(error.contains("reload restored NFS configuration"));
    assert_eq!(actions.samba_reloads.get(), 1);
    assert_eq!(actions.nfs_reloads.get(), 1);
    assert_eq!(actions.webdav_updates.get(), 1);
}

#[test]
fn samba_reload_failure_restores_previous_configuration_and_reloads_it() {
    let paths = paths("samba-reload-rollback");
    fs::write(&paths.samba_include, "old samba configuration\n").unwrap();
    let actions = TestActions {
        samba_reload_failures: Cell::new(1),
        ..TestActions::stable()
    };
    let request = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Smb)],
    };

    let error = apply(&request, &paths, &actions).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("intentional Samba reload failure")
    );
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "old samba configuration\n"
    );
    assert_eq!(actions.samba_reloads.get(), 2);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn samba_validation_failure_keeps_all_provider_files_and_services_untouched() {
    let paths = paths("samba-validation-failure");
    fs::create_dir_all(paths.nfs_exports.parent().unwrap()).unwrap();
    fs::create_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
    fs::write(&paths.samba_include, "old samba configuration\n").unwrap();
    fs::write(&paths.nfs_exports, "old nfs configuration\n").unwrap();
    fs::write(&paths.webdav_config, "old webdav configuration\n").unwrap();
    let actions = TestActions {
        samba_validation_failures: Cell::new(1),
        ..TestActions::stable()
    };
    let request = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
    };

    let error = apply(&request, &paths, &actions).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("intentional Samba configuration validation failure")
    );
    assert_eq!(actions.samba_validations.get(), 1);
    assert_eq!(actions.samba_reloads.get(), 0);
    assert_eq!(actions.nfs_reloads.get(), 0);
    assert_eq!(actions.webdav_updates.get(), 0);
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "old samba configuration\n"
    );
    assert_eq!(
        fs::read_to_string(&paths.nfs_exports).unwrap(),
        "old nfs configuration\n"
    );
    assert_eq!(
        fs::read_to_string(&paths.webdav_config).unwrap(),
        "old webdav configuration\n"
    );
    assert!(
        fs::read_dir(paths.samba_include.parent().unwrap())
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".validate"))
    );
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn samba_rollback_reload_failure_is_reported_with_the_original_failure() {
    let paths = paths("samba-rollback-reload-failure");
    fs::write(&paths.samba_include, "old samba configuration\n").unwrap();
    let actions = TestActions {
        samba_reload_failures: Cell::new(2),
        ..TestActions::stable()
    };
    let request = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Smb)],
    };

    let error = apply(&request, &paths, &actions).unwrap_err();
    let message = format!("{error:#}");

    assert!(message.contains("share apply failed and rollback also failed"));
    assert!(message.matches("intentional Samba reload failure").count() >= 2);
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "old samba configuration\n"
    );
    assert_eq!(actions.samba_reloads.get(), 2);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn apply_skips_service_actions_when_rendered_configuration_is_unchanged() {
    let paths = paths("unchanged");
    let actions = TestActions::stable();
    let request = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Smb)],
    };
    apply(&request, &paths, &actions).unwrap();
    let calls = (
        actions.samba_reloads.get(),
        actions.nfs_reloads.get(),
        actions.webdav_updates.get(),
    );
    apply(&request, &paths, &actions).unwrap();
    assert_eq!(
        (
            actions.samba_reloads.get(),
            actions.nfs_reloads.get(),
            actions.webdav_updates.get(),
        ),
        calls
    );
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn smb_apply_does_not_require_an_uninstalled_webdav_sidecar() {
    struct NoWebdav(TestActions);
    impl SystemActions for NoWebdav {
        fn validate_samba(&self, configuration: &Path) -> Result<()> {
            self.0.validate_samba(configuration)
        }
        fn reload_samba(&self) -> Result<()> {
            self.0.reload_samba()
        }
        fn reload_nfs(&self) -> Result<()> {
            self.0.reload_nfs()
        }
        fn manage_webdav(&self, _: &Path) -> Result<()> {
            bail!("WebDAV sidecar is unavailable")
        }
        fn validate_caddy(&self, path: &Path) -> Result<()> {
            self.0.validate_caddy(path)
        }
        fn reload_caddy(&self) -> Result<()> {
            self.0.reload_caddy()
        }
        fn validate_dnsmasq(&self, path: &Path) -> Result<()> {
            self.0.validate_dnsmasq(path)
        }
        fn reload_dnsmasq(&self) -> Result<()> {
            self.0.reload_dnsmasq()
        }
        fn validate_unbound(&self, path: &Path) -> Result<()> {
            self.0.validate_unbound(path)
        }
        fn reload_unbound(&self) -> Result<()> {
            self.0.reload_unbound()
        }
        fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
            self.0.apply_wireguard(interfaces)
        }
        fn remove_wireguard(&self, names: &[String]) -> Result<()> {
            self.0.remove_wireguard(names)
        }
        fn apply_openvpn(&self, servers: &[OpenVpnServerApply], runtime: &Path) -> Result<()> {
            self.0.apply_openvpn(servers, runtime)
        }
        fn remove_openvpn(&self, ids: &[String], runtime: &Path) -> Result<()> {
            self.0.remove_openvpn(ids, runtime)
        }
        fn apply_openvpn_clients(
            &self,
            clients: &[OpenVpnClientApply],
            runtime: &Path,
        ) -> Result<()> {
            self.0.apply_openvpn_clients(clients, runtime)
        }
        fn remove_openvpn_clients(&self, ids: &[String], runtime: &Path) -> Result<()> {
            self.0.remove_openvpn_clients(ids, runtime)
        }
        fn apply_openvpn_client_dns(
            &self,
            request: &OpenVpnClientDnsApply,
            runtime: &Path,
        ) -> Result<()> {
            self.0.apply_openvpn_client_dns(request, runtime)
        }
        fn clear_openvpn_client_dns(&self, id: &str, runtime: &Path) -> Result<()> {
            self.0.clear_openvpn_client_dns(id, runtime)
        }
        fn manage_container(&self, command: ContainerCommand<'_>) -> Result<String> {
            self.0.manage_container(command)
        }
        fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
            self.0.list_host_directory(path)
        }

        fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
            self.0.write_host_text_file(path, content)
        }

        fn format_storage(&self, command: &StorageFormatCommand) -> Result<()> {
            self.0.format_storage(command)
        }
    }

    let paths = paths("smb-without-webdav");
    let actions = NoWebdav(TestActions::stable());
    apply(
        &PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        },
        &paths,
        &actions,
    )
    .unwrap();
    assert_eq!(actions.0.samba_reloads.get(), 1);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn smb_apply_requires_an_administrator_configured_include() {
    let paths = paths("missing-samba-include");
    fs::write(&paths.samba_main, "[global]\n").unwrap();
    let actions = TestActions::stable();
    assert!(
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Smb)],
            },
            &paths,
            &actions,
        )
        .is_err()
    );
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn webdav_apply_does_not_require_a_samba_configuration() {
    let paths = paths("webdav-without-samba");
    fs::remove_file(&paths.samba_main).unwrap();
    let actions = TestActions::stable();
    apply(
        &PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Webdav)],
        },
        &paths,
        &actions,
    )
    .unwrap();
    assert_eq!(actions.webdav_updates.get(), 1);
    assert!(!paths.samba_include.exists());
    assert!(!paths.nfs_exports.exists());
    fs::remove_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
}

#[test]
fn stale_samba_include_does_not_block_an_unrelated_webdav_apply() {
    let paths = paths("webdav-with-stale-samba-include");
    fs::write(&paths.samba_main, "[global]\n").unwrap();
    fs::write(&paths.samba_include, "# stale generated file\n").unwrap();
    let actions = TestActions::stable();
    apply(
        &PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Webdav)],
        },
        &paths,
        &actions,
    )
    .unwrap();
    assert_eq!(actions.webdav_updates.get(), 1);
    assert_eq!(
        fs::read_to_string(&paths.samba_include).unwrap(),
        "# stale generated file\n"
    );
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn removing_the_final_provider_share_reloads_the_provider_with_an_empty_config() {
    let paths = paths("remove-final-share");
    let actions = TestActions::stable();
    let smb = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Smb)],
    };
    apply(&smb, &paths, &actions).unwrap();
    assert_eq!(actions.samba_reloads.get(), 1);

    apply(
        &PrivilegedRequest::ApplyShares { shares: vec![] },
        &paths,
        &actions,
    )
    .unwrap();

    assert_eq!(fs::read_to_string(&paths.samba_include).unwrap(), "");
    assert_eq!(actions.samba_reloads.get(), 2);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[test]
fn removing_the_final_webdav_share_notifies_an_existing_sidecar() {
    let paths = paths("remove-final-webdav");
    let actions = TestActions::stable();
    let webdav = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Webdav)],
    };
    apply(&webdav, &paths, &actions).unwrap();
    assert_eq!(actions.webdav_updates.get(), 1);

    apply(
        &PrivilegedRequest::ApplyShares { shares: vec![] },
        &paths,
        &actions,
    )
    .unwrap();

    assert_eq!(fs::read_to_string(&paths.webdav_config).unwrap(), "[]");
    assert_eq!(actions.webdav_updates.get(), 2);
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}

#[cfg(unix)]
#[test]
fn apply_refuses_symbolic_configuration_targets() {
    use std::os::unix::fs::symlink;

    let paths = paths("symlink");
    fs::create_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    symlink("/tmp/not-homekhelper", &paths.samba_include).unwrap();
    let actions = TestActions::stable();
    let request = PrivilegedRequest::ApplyShares {
        shares: vec![share(ShareProvider::Smb)],
    };
    assert!(apply(&request, &paths, &actions).is_err());
    fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
}
