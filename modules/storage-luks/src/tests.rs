use super::*;
use homekhelper_secrets::SecretBackendKind;
use std::sync::Mutex;

struct TestSecrets {
    value: Vec<u8>,
    gets: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl SecretStore for TestSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::Unavailable
    }

    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        bail!("unused")
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(namespace, SECRET_NAMESPACE);
        let value = match key {
            "disk-key" => self.value.clone(),
            "old-key" => b"old test passphrase".to_vec(),
            "new-key" => b"new test passphrase".to_vec(),
            "recovery-key" => b"recovery test passphrase".to_vec(),
            "old-recovery-key" => b"old recovery passphrase".to_vec(),
            "new-recovery-key" => b"new recovery passphrase".to_vec(),
            "duplicate-key" => b"old test passphrase".to_vec(),
            _ => return Ok(None),
        };
        Ok(Some(value))
    }

    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        bail!("unused")
    }
}

#[derive(Default)]
struct TestManager(Mutex<Vec<String>>);

struct AllowSecretUse(bool);

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for AllowSecretUse {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(self.0
            && matches!(
                resource,
                "secret:storage.luks/disk-key"
                    | "secret:storage.luks/old-key"
                    | "secret:storage.luks/new-key"
                    | "secret:storage.luks/recovery-key"
                    | "secret:storage.luks/old-recovery-key"
                    | "secret:storage.luks/new-recovery-key"
                    | "secret:storage.luks/duplicate-key"
            )
            && action == "secret.use")
    }
}

struct AllowOnlyOldKey;

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for AllowOnlyOldKey {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(resource == "secret:storage.luks/old-key" && action == "secret.use")
    }
}

fn context(allow: bool) -> InvocationContext {
    InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(AllowSecretUse(allow)),
    )
}

fn context_allowing_old_key_only() -> InvocationContext {
    InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(AllowOnlyOldKey),
    )
}

fn context_allowing_current_and_old_recovery_only() -> InvocationContext {
    struct AllowTwoRecoveryKeys;
    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for AllowTwoRecoveryKeys {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(matches!(
                resource,
                "secret:storage.luks/old-key" | "secret:storage.luks/old-recovery-key"
            ) && action == "secret.use")
        }
    }
    InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(AllowTwoRecoveryKeys),
    )
}

#[async_trait]
impl LuksManager for TestManager {
    async fn format(&self, command: LuksFormatCommand) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("format:{}", command.device.display()));
        assert_eq!(command.key.0, b"test passphrase");
        assert!(!format!("{command:?}").contains("test passphrase"));
        Ok(())
    }

    async fn open(&self, command: LuksOpenCommand) -> Result<bool> {
        self.0.lock().unwrap().push("open".into());
        assert_eq!(command.key.0, b"test passphrase");
        assert!(!format!("{command:?}").contains("test passphrase"));
        Ok(true)
    }

    async fn open_and_mount(
        &self,
        command: LuksOpenAndMountCommand,
    ) -> Result<(PathBuf, bool, bool)> {
        self.0.lock().unwrap().push("open-and-mount".into());
        assert_eq!(command.key.0, b"test passphrase");
        assert!(!format!("{command:?}").contains("test passphrase"));
        assert_eq!(command.mount.id, "encrypted-media");
        assert_eq!(
            command.mount.filesystem_uuid,
            "12345678-abcd-90ef-1234-567890abcdef"
        );
        Ok((
            PathBuf::from("/mnt/homekhelper/storage/encrypted-media"),
            false,
            false,
        ))
    }

    async fn close(&self, _: LuksCloseCommand) -> Result<bool> {
        self.0.lock().unwrap().push("close".into());
        Ok(true)
    }

    async fn status(&self, _: LuksStatusCommand) -> Result<bool> {
        self.0.lock().unwrap().push("status".into());
        Ok(false)
    }

    async fn rotate_key(&self, command: LuksRotateKeyCommand) -> Result<()> {
        self.0.lock().unwrap().push("rotate".into());
        assert_eq!(command.old_key.0, b"old test passphrase");
        assert_eq!(command.new_key.0, b"new test passphrase");
        assert!(!format!("{command:?}").contains("old test passphrase"));
        assert!(!format!("{command:?}").contains("new test passphrase"));
        Ok(())
    }

    async fn provision_boot_unlock(&self, command: LuksBootUnlockProvisionCommand) -> Result<()> {
        self.0.lock().unwrap().push("enable-boot-unlock".into());
        assert_eq!(command.key.0, b"test passphrase");
        assert_eq!(command.secret_key, "disk-key");
        assert_eq!(command.mount.id, "encrypted-media");
        assert!(!format!("{command:?}").contains("test passphrase"));
        Ok(())
    }

    async fn revoke_boot_unlock(&self, command: LuksBootUnlockRevokeCommand) -> Result<()> {
        self.0.lock().unwrap().push("disable-boot-unlock".into());
        assert_eq!(command.mount_id, "encrypted-media");
        Ok(())
    }

    async fn enroll_recovery_key(&self, command: LuksEnrollRecoveryKeyCommand) -> Result<()> {
        self.0.lock().unwrap().push("enroll-recovery".into());
        assert_eq!(command.current_key.0, b"old test passphrase");
        assert_eq!(command.recovery_key.0, b"recovery test passphrase");
        assert!(!format!("{command:?}").contains("recovery test passphrase"));
        Ok(())
    }

    async fn remove_recovery_key(&self, command: LuksRemoveRecoveryKeyCommand) -> Result<()> {
        self.0.lock().unwrap().push("remove-recovery".into());
        assert_eq!(command.current_key.0, b"old test passphrase");
        assert_eq!(command.recovery_key.0, b"recovery test passphrase");
        assert!(!format!("{command:?}").contains("recovery test passphrase"));
        Ok(())
    }

    async fn rotate_recovery_key(&self, command: LuksRotateRecoveryKeyCommand) -> Result<()> {
        self.0.lock().unwrap().push("rotate-recovery".into());
        assert_eq!(command.current_key.0, b"old test passphrase");
        assert_eq!(command.old_recovery_key.0, b"old recovery passphrase");
        assert_eq!(command.new_recovery_key.0, b"new recovery passphrase");
        assert!(!format!("{command:?}").contains("old recovery passphrase"));
        assert!(!format!("{command:?}").contains("new recovery passphrase"));
        Ok(())
    }
}

fn input(operation: &str) -> serde_json::Value {
    let mut input = serde_json::json!({
        "device":"/dev/vdb",
        "device_identity":"252:16"
    });
    if matches!(operation, "format" | "open" | "open_and_mount") {
        input["secret_key"] = serde_json::json!("disk-key");
    }
    if operation == "open_and_mount" {
        input["mount_id"] = serde_json::json!("encrypted-media");
        input["filesystem_uuid"] = serde_json::json!("12345678-abcd-90ef-1234-567890abcdef");
        input["filesystem"] = serde_json::json!("btrfs");
    }
    if operation == "format" {
        input["confirmation"] = serde_json::json!("FORMAT LUKS /dev/vdb");
    }
    input
}

fn boot_unlock_input(enable: bool) -> serde_json::Value {
    serde_json::json!({
        "device":"/dev/vdb",
        "device_identity":"252:16",
        "secret_key":"disk-key",
        "mount_id":"encrypted-media",
        "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
        "filesystem":"btrfs",
        "confirmation": if enable {
            "ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media"
        } else {
            "DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media"
        }
    })
}

fn rotation_input() -> serde_json::Value {
    serde_json::json!({
        "device":"/dev/vdb",
        "device_identity":"252:16",
        "old_secret_key":"old-key",
        "new_secret_key":"new-key",
        "confirmation":"ROTATE LUKS KEY /dev/vdb"
    })
}

fn recovery_input() -> serde_json::Value {
    serde_json::json!({
        "device":"/dev/vdb",
        "device_identity":"252:16",
        "current_secret_key":"old-key",
        "recovery_secret_key":"recovery-key",
        "confirmation":"ENROLL LUKS RECOVERY KEY /dev/vdb"
    })
}

fn recovery_removal_input() -> serde_json::Value {
    serde_json::json!({
        "device":"/dev/vdb",
        "device_identity":"252:16",
        "current_secret_key":"old-key",
        "recovery_secret_key":"recovery-key",
        "confirmation":"REMOVE LUKS RECOVERY KEY /dev/vdb"
    })
}

fn recovery_rotation_input() -> serde_json::Value {
    serde_json::json!({
        "device":"/dev/vdb",
        "device_identity":"252:16",
        "current_secret_key":"old-key",
        "old_recovery_secret_key":"old-recovery-key",
        "new_recovery_secret_key":"new-recovery-key",
        "confirmation":"ROTATE LUKS RECOVERY KEY /dev/vdb"
    })
}

#[test]
fn selected_device_rejects_arbitrary_paths_and_stale_identity_shapes() {
    assert!(
        StorageLuksPlugin::selected_device(&serde_json::json!({
            "device":"/dev/disk/by-id/drive", "device_identity":"252:16"
        }))
        .is_err()
    );
    assert!(
        StorageLuksPlugin::selected_device(&serde_json::json!({
            "device":"/dev/vdb", "device_identity":"252:16:1"
        }))
        .is_err()
    );
    assert!(
        StorageLuksPlugin::selected_device(&serde_json::json!({
            "device":"/dev/../sda", "device_identity":"8:0"
        }))
        .is_err()
    );
}

#[tokio::test]
async fn secrets_are_resolved_transiently_and_sent_only_for_key_operations() {
    let manager = Arc::new(TestManager::default());
    let secrets = Arc::new(TestSecrets {
        value: b"test passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
    for operation in ["format", "open", "close", "status"] {
        plugin
            .invoke_with_context(operation, input(operation), context(true))
            .await
            .unwrap();
    }
    assert_eq!(
        *manager.0.lock().unwrap(),
        ["format:/dev/vdb", "open", "close", "status"]
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(format!("{:?}", LuksKeyMaterial(b"test passphrase".to_vec())).contains("REDACTED"));
}

#[tokio::test]
async fn unlock_mount_requires_secret_use_and_scopes_storage_manage_to_mount_id() {
    let manager = Arc::new(TestManager::default());
    let secrets = Arc::new(TestSecrets {
        value: b"test passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
    let input = input("open_and_mount");

    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "open_and_mount")
        .expect("unlock-and-mount operation is registered");
    assert_eq!(operation.capability, "storage.manage");
    assert_eq!(
        plugin.operation_resource("open_and_mount", &input).unwrap(),
        "storage:volume:encrypted-media"
    );
    assert!(
        plugin
            .invoke("open_and_mount", input.clone())
            .await
            .is_err()
    );
    let mut invalid_mount = input.clone();
    invalid_mount["mount_id"] = serde_json::json!("../outside");
    assert!(
        plugin
            .operation_resource("open_and_mount", &invalid_mount)
            .is_err()
    );
    let mut unsupported_filesystem = input.clone();
    unsupported_filesystem["filesystem"] = serde_json::json!("xfs");
    assert!(
        plugin
            .operation_resource("open_and_mount", &unsupported_filesystem)
            .is_err()
    );
    let mut unexpected_field = input.clone();
    unexpected_field["mount_path"] = serde_json::json!("/etc");
    assert!(
        plugin
            .operation_resource("open_and_mount", &unexpected_field)
            .is_err()
    );
    let denied = plugin
        .invoke_with_context(
            "open_and_mount",
            input.clone(),
            context_allowing_old_key_only(),
        )
        .await;
    assert!(denied.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let result = plugin
        .invoke_with_context("open_and_mount", input, context(true))
        .await
        .unwrap();
    assert_eq!(result["mounted"], true);
    assert_eq!(result["already_open"], false);
    assert_eq!(result["already_mounted"], false);
    assert_eq!(
        result["mount_path"],
        "/mnt/homekhelper/storage/encrypted-media"
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(*manager.0.lock().unwrap(), ["open-and-mount"]);
}

#[tokio::test]
async fn boot_unlock_operations_are_volume_scoped_secret_checked_and_step_up_ready() {
    let manager = Arc::new(TestManager::default());
    let secrets = Arc::new(TestSecrets {
        value: b"test passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
    let operations = plugin.operations();
    let enable = operations
        .iter()
        .find(|operation| operation.id == "enable_boot_unlock")
        .unwrap();
    let disable = operations
        .iter()
        .find(|operation| operation.id == "disable_boot_unlock")
        .unwrap();
    assert_eq!(enable.capability, "storage.manage");
    assert_eq!(disable.capability, "storage.manage");
    assert!(
        plugin
            .operation_input_schema("enable_boot_unlock")
            .is_some()
    );
    assert!(
        plugin
            .operation_input_schema("disable_boot_unlock")
            .is_some()
    );

    let input = boot_unlock_input(true);
    assert_eq!(
        plugin
            .operation_resource("enable_boot_unlock", &input)
            .unwrap(),
        "storage:volume:encrypted-media"
    );
    let mut invalid_confirmation = input.clone();
    invalid_confirmation["confirmation"] =
        serde_json::json!("ENABLE LUKS BOOT UNLOCK other ON /dev/vdb MOUNT other");
    assert!(
        plugin
            .operation_resource("enable_boot_unlock", &invalid_confirmation)
            .is_err()
    );
    let denied = plugin
        .invoke_with_context(
            "enable_boot_unlock",
            input.clone(),
            context_allowing_old_key_only(),
        )
        .await;
    assert!(denied.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    plugin
        .invoke_with_context("enable_boot_unlock", input, context(true))
        .await
        .unwrap();
    let mut disable_input = boot_unlock_input(false);
    disable_input.as_object_mut().unwrap().remove("secret_key");
    disable_input
        .as_object_mut()
        .unwrap()
        .remove("filesystem_uuid");
    disable_input.as_object_mut().unwrap().remove("filesystem");
    assert_eq!(
        plugin
            .operation_resource("disable_boot_unlock", &disable_input)
            .unwrap(),
        "storage:volume:encrypted-media"
    );
    plugin
        .invoke_with_context("disable_boot_unlock", disable_input, context(true))
        .await
        .unwrap();
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        *manager.0.lock().unwrap(),
        ["enable-boot-unlock", "disable-boot-unlock"]
    );
}

#[tokio::test]
async fn recovery_enrollment_checks_both_acl_rules_before_secret_lookup() {
    let manager = Arc::new(TestManager::default());
    let secrets = Arc::new(TestSecrets {
        value: b"test passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());

    let mut same_reference = recovery_input();
    same_reference["recovery_secret_key"] = serde_json::json!("old-key");
    assert!(
        plugin
            .operation_resource("enroll_recovery_key", &same_reference)
            .is_err()
    );

    let mut bad_confirmation = recovery_input();
    bad_confirmation["confirmation"] = serde_json::json!("ENROLL RECOVERY KEY /dev/vdb");
    assert!(
        plugin
            .invoke_with_context("enroll_recovery_key", bad_confirmation, context(true))
            .await
            .is_err()
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let denied = plugin
        .invoke_with_context(
            "enroll_recovery_key",
            recovery_input(),
            context_allowing_old_key_only(),
        )
        .await;
    assert!(denied.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    plugin
        .invoke_with_context("enroll_recovery_key", recovery_input(), context(true))
        .await
        .unwrap();
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(*manager.0.lock().unwrap(), ["enroll-recovery"]);
}

#[tokio::test]
async fn recovery_removal_checks_both_acl_rules_and_confirmation_before_secret_lookup() {
    let manager = Arc::new(TestManager::default());
    let secrets = Arc::new(TestSecrets {
        value: b"recovery test passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());

    let removal_example = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "remove_recovery_key")
        .expect("recovery removal operation should be declared")
        .input_example;
    assert_eq!(removal_example["confirmation"], "");

    let mut same_reference = recovery_removal_input();
    same_reference["recovery_secret_key"] = serde_json::json!("old-key");
    assert!(
        plugin
            .operation_resource("remove_recovery_key", &same_reference)
            .is_err()
    );

    assert!(
        plugin
            .invoke("remove_recovery_key", recovery_removal_input())
            .await
            .is_err()
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let mut bad_confirmation = recovery_removal_input();
    bad_confirmation["confirmation"] = serde_json::json!("REMOVE RECOVERY KEY /dev/vdb");
    assert!(
        plugin
            .invoke_with_context("remove_recovery_key", bad_confirmation, context(true))
            .await
            .is_err()
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let denied = plugin
        .invoke_with_context(
            "remove_recovery_key",
            recovery_removal_input(),
            context_allowing_old_key_only(),
        )
        .await;
    assert!(denied.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let result = plugin
        .invoke_with_context(
            "remove_recovery_key",
            recovery_removal_input(),
            context(true),
        )
        .await
        .unwrap();
    assert_eq!(result["recovery_key_removed"], true);
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(*manager.0.lock().unwrap(), ["remove-recovery"]);
}

#[tokio::test]
async fn recovery_rotation_checks_three_acl_rules_and_confirmation_before_secret_lookup() {
    let manager = Arc::new(TestManager::default());
    let secrets = Arc::new(TestSecrets {
        value: b"unused passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());

    let rotation_example = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "rotate_recovery_key")
        .expect("recovery rotation operation should be declared")
        .input_example;
    assert_eq!(
        rotation_example["confirmation"],
        "ROTATE LUKS RECOVERY KEY /dev/vdb"
    );

    let mut same_reference = recovery_rotation_input();
    same_reference["new_recovery_secret_key"] = serde_json::json!("old-key");
    assert!(
        plugin
            .operation_resource("rotate_recovery_key", &same_reference)
            .is_err()
    );

    assert!(
        plugin
            .invoke("rotate_recovery_key", recovery_rotation_input())
            .await
            .is_err()
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let mut bad_confirmation = recovery_rotation_input();
    bad_confirmation["confirmation"] = serde_json::json!("ROTATE RECOVERY KEY /dev/vdb");
    assert!(
        plugin
            .invoke_with_context("rotate_recovery_key", bad_confirmation, context(true))
            .await
            .is_err()
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let denied = plugin
        .invoke_with_context(
            "rotate_recovery_key",
            recovery_rotation_input(),
            context_allowing_current_and_old_recovery_only(),
        )
        .await;
    assert!(denied.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let result = plugin
        .invoke_with_context(
            "rotate_recovery_key",
            recovery_rotation_input(),
            context(true),
        )
        .await
        .unwrap();
    assert_eq!(result["recovery_key_rotated"], true);
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(*manager.0.lock().unwrap(), ["rotate-recovery"]);
}

#[tokio::test]
async fn recovery_rotation_rejects_distinct_references_with_duplicate_key_bytes() {
    let manager = Arc::new(TestManager::default());
    let secrets = Arc::new(TestSecrets {
        value: b"unused passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
    let mut input = recovery_rotation_input();
    input["new_recovery_secret_key"] = serde_json::json!("duplicate-key");

    assert!(
        plugin
            .invoke_with_context("rotate_recovery_key", input, context(true))
            .await
            .is_err()
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert!(manager.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn format_requires_exact_confirmation_and_a_secret_store_reference() {
    let secrets = Arc::new(TestSecrets {
        value: b"test passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), Arc::new(TestManager::default()));
    let mut bad_confirmation = input("format");
    bad_confirmation["confirmation"] = serde_json::json!("FORMAT /dev/vdb");
    assert!(
        plugin
            .operation_resource("format", &bad_confirmation)
            .is_ok()
    );
    assert!(
        plugin
            .invoke_with_context("format", bad_confirmation, context(true))
            .await
            .is_err()
    );
    let denied = plugin
        .invoke_with_context("open", input("open"), context(false))
        .await;
    assert!(denied.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);
    let mut no_secret = input("format");
    no_secret.as_object_mut().unwrap().remove("secret_key");
    assert!(plugin.operation_resource("format", &no_secret).is_err());
}

#[tokio::test]
async fn key_rotation_authorizes_both_secrets_before_read_and_forwards_typed_request() {
    let secrets = Arc::new(TestSecrets {
        value: b"unused passphrase".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let manager = Arc::new(TestManager::default());
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
    let input = rotation_input();

    let denied = plugin
        .invoke_with_context("rotate_key", input.clone(), context(false))
        .await;
    assert!(denied.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let denied_new = plugin
        .invoke_with_context("rotate_key", input.clone(), context_allowing_old_key_only())
        .await;
    assert!(denied_new.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    assert!(plugin.invoke("rotate_key", input.clone()).await.is_err());
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let result = plugin
        .invoke_with_context("rotate_key", input, context(true))
        .await
        .unwrap();
    assert_eq!(result["rotated"], true);
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(*manager.0.lock().unwrap(), ["rotate"]);
}

#[tokio::test]
async fn boot_unlock_lifecycle_rotates_and_propagates_manager_failures_without_leaking_keys() {
    struct FailingBootManager {
        fail_provision: std::sync::atomic::AtomicBool,
        fail_revoke: std::sync::atomic::AtomicBool,
        events: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl LuksManager for FailingBootManager {
        async fn format(&self, _: LuksFormatCommand) -> Result<()> {
            Ok(())
        }
        async fn open(&self, _: LuksOpenCommand) -> Result<bool> {
            Ok(false)
        }
        async fn open_and_mount(
            &self,
            _: LuksOpenAndMountCommand,
        ) -> Result<(PathBuf, bool, bool)> {
            Ok((
                PathBuf::from("/mnt/homekhelper/storage/encrypted-media"),
                false,
                false,
            ))
        }
        async fn close(&self, _: LuksCloseCommand) -> Result<bool> {
            Ok(false)
        }
        async fn status(&self, _: LuksStatusCommand) -> Result<bool> {
            Ok(false)
        }
        async fn rotate_key(&self, command: LuksRotateKeyCommand) -> Result<()> {
            self.events.lock().unwrap().push(format!(
                "rotate:{}->{}",
                command.old_secret_key, command.new_secret_key
            ));
            Ok(())
        }
        async fn provision_boot_unlock(
            &self,
            command: LuksBootUnlockProvisionCommand,
        ) -> Result<()> {
            if self
                .fail_provision
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                bail!("systemd enable failed during boot unlock provision")
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("provision:{}:{}", command.id, command.secret_key));
            Ok(())
        }
        async fn revoke_boot_unlock(&self, command: LuksBootUnlockRevokeCommand) -> Result<()> {
            if self.fail_revoke.load(std::sync::atomic::Ordering::SeqCst) {
                bail!("systemd disable failed during boot unlock revoke")
            }
            self.events
                .lock()
                .unwrap()
                .push(format!("revoke:{}", command.id));
            Ok(())
        }
        async fn enroll_recovery_key(&self, _: LuksEnrollRecoveryKeyCommand) -> Result<()> {
            Ok(())
        }
        async fn remove_recovery_key(&self, _: LuksRemoveRecoveryKeyCommand) -> Result<()> {
            Ok(())
        }
        async fn rotate_recovery_key(&self, _: LuksRotateRecoveryKeyCommand) -> Result<()> {
            Ok(())
        }
    }

    let manager = Arc::new(FailingBootManager {
        fail_provision: std::sync::atomic::AtomicBool::new(true),
        fail_revoke: std::sync::atomic::AtomicBool::new(true),
        events: Mutex::new(Vec::new()),
    });
    let secrets = Arc::new(TestSecrets {
        value: b"boot-passphrase-material".to_vec(),
        gets: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());

    let mut invalid_mount = boot_unlock_input(true);
    invalid_mount["mount_id"] = serde_json::json!("../bad");
    assert!(
        plugin
            .invoke_with_context("enable_boot_unlock", invalid_mount, context(true))
            .await
            .is_err()
    );
    assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

    let err = plugin
        .invoke_with_context("enable_boot_unlock", boot_unlock_input(true), context(true))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("systemd enable failed"));
    assert!(!err.to_string().contains("boot-passphrase-material"));

    manager
        .fail_provision
        .store(false, std::sync::atomic::Ordering::SeqCst);
    plugin
        .invoke_with_context("enable_boot_unlock", boot_unlock_input(true), context(true))
        .await
        .unwrap();
    plugin
        .invoke_with_context("rotate_key", rotation_input(), context(true))
        .await
        .unwrap();

    let mut disable_input = boot_unlock_input(false);
    disable_input.as_object_mut().unwrap().remove("secret_key");
    disable_input
        .as_object_mut()
        .unwrap()
        .remove("filesystem_uuid");
    disable_input.as_object_mut().unwrap().remove("filesystem");

    let err = plugin
        .invoke_with_context("disable_boot_unlock", disable_input.clone(), context(true))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("systemd disable failed"));

    manager
        .fail_revoke
        .store(false, std::sync::atomic::Ordering::SeqCst);
    plugin
        .invoke_with_context("disable_boot_unlock", disable_input, context(true))
        .await
        .unwrap();

    assert_eq!(
        *manager.events.lock().unwrap(),
        [
            "provision:encrypted-media:disk-key",
            "rotate:old-key->new-key",
            "revoke:encrypted-media",
        ]
    );
}
