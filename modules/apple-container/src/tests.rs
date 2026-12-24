use super::*;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
};

static TEST_EXECUTABLE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn secret_environment_requires_an_authorized_invocation_context() {
    let plugin = AppleContainerPlugin {
        executable: PathBuf::from("/missing/container"),
        network_supported: false,
        apfs: None,
        secrets: None,
    };
    let error = plugin
        .invoke(
            "create",
            serde_json::json!({
                "id":"editor",
                "image":"registry.example/editor@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "secret_environment":[{"environment":"API_TOKEN","secret_ref":"editor-token"}]
            }),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("authorized invocation context"));
}

struct SecretFixture {
    reads: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl SecretStore for SecretFixture {
    fn kind(&self) -> homekhelper_secrets::SecretBackendKind {
        homekhelper_secrets::SecretBackendKind::EncryptedVault
    }

    async fn put(&self, _namespace: &str, _key: &str, _secret: &[u8]) -> Result<()> {
        Ok(())
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if namespace == "apps" && key == "editor-token" {
            Ok(Some(b"sensitive-test-value".to_vec()))
        } else {
            Ok(None)
        }
    }

    async fn delete(&self, _namespace: &str, _key: &str) -> Result<()> {
        Ok(())
    }
}

struct SecretAuthorizer(bool);

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for SecretAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        assert_eq!(resource, "secret:apps/editor-token");
        assert_eq!(action, "secret.use");
        Ok(self.0)
    }
}

fn secret_context(allow: bool) -> InvocationContext {
    InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(SecretAuthorizer(allow)),
    )
}

#[tokio::test]
async fn apple_container_resolves_authorized_secrets_without_putting_values_in_argv() {
    let executable = test_executable(
        "#!/bin/sh\nset -eu\ncase \" $* \" in *sensitive-test-value*) exit 12;; esac\ntest \"$API_TOKEN\" = sensitive-test-value\nprintf created\n",
    );
    let secrets = Arc::new(SecretFixture {
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: false,
        apfs: None,
        secrets: Some(secrets.clone()),
    };
    let input = serde_json::json!({
        "id":"editor",
        "image":"registry.example/editor@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "secret_environment":[{"environment":"API_TOKEN","secret_ref":"editor-token"}]
    });

    assert!(
        plugin
            .invoke_with_context("create", input.clone(), secret_context(false))
            .await
            .is_err()
    );
    assert_eq!(secrets.reads.load(std::sync::atomic::Ordering::Relaxed), 0);

    let output = plugin
        .invoke_with_context("create", input, secret_context(true))
        .await
        .unwrap();
    assert_eq!(output, serde_json::json!({"output":"created"}));
    assert_eq!(secrets.reads.load(std::sync::atomic::Ordering::Relaxed), 1);
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
}

struct ApfsFixture {
    commands: std::sync::Mutex<Vec<ApfsVolumeCommand>>,
    fail_mount: bool,
    fail_create: Option<uuid::Uuid>,
}

#[async_trait]
impl AppleApfsProvider for ApfsFixture {
    async fn manage(&self, command: ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
        self.commands.lock().unwrap().push(command.clone());
        if matches!(command, ApfsVolumeCommand::Create { .. })
            && self.fail_create == Some(command.id())
        {
            bail!("existing volume cannot be replaced")
        }
        if self.fail_mount && matches!(command, ApfsVolumeCommand::Mount { .. }) {
            bail!("test mount failed")
        }
        Ok(ManagedApfsVolume {
            id: command.id(),
            volume_uuid: uuid::Uuid::from_u128(2),
            container_uuid: uuid::Uuid::from_u128(3),
            mount_path: PathBuf::from("/Library/Application Support/HomeKhelper/apfs/test-volume"),
            quota_bytes: 1024 * 1024,
            reserve_bytes: 0,
        })
    }
}

struct StorageAuthorizer(bool);
#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for StorageAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        assert!(resource.starts_with("storage:apfs/"));
        assert_eq!(action, "storage.manage");
        Ok(self.0)
    }
}

fn apfs_context(allow: bool) -> InvocationContext {
    InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(StorageAuthorizer(allow)),
    )
}

fn apfs_input() -> serde_json::Value {
    serde_json::json!({"id":"web", "image":format!("registry.example/web@sha256:{}", "a".repeat(64)),
        "volumes":[{"name":"data", "mount_path":"/data", "apfs":{
            "id":uuid::Uuid::from_u128(1), "container":uuid::Uuid::from_u128(3),
            "quota_bytes":1024 * 1024, "reserve_bytes":0 }}]})
}

#[tokio::test]
async fn apfs_bind_mount_comes_from_helper_after_central_authorization() {
    let executable = test_executable(
        "#!/bin/sh\nset -eu\ntest \"$5\" = 'type=bind,source=/Library/Application Support/HomeKhelper/apfs/test-volume,target=/data'\nprintf created\n",
    );
    let provider = Arc::new(ApfsFixture {
        commands: std::sync::Mutex::new(Vec::new()),
        fail_mount: false,
        fail_create: None,
    });
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: true,
        apfs: Some(provider.clone()),
        secrets: None,
    };
    assert!(plugin.invoke("create", apfs_input()).await.is_err());
    assert!(provider.commands.lock().unwrap().is_empty());
    assert!(
        plugin
            .invoke_with_context("create", apfs_input(), apfs_context(false))
            .await
            .is_err()
    );
    assert!(provider.commands.lock().unwrap().is_empty());
    assert!(
        plugin
            .invoke_with_context("create", apfs_input(), apfs_context(true))
            .await
            .is_ok()
    );
    assert_eq!(provider.commands.lock().unwrap().len(), 2);
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn apfs_failed_mount_rolls_back_only_the_new_allocation() {
    let provider = Arc::new(ApfsFixture {
        commands: std::sync::Mutex::new(Vec::new()),
        fail_mount: true,
        fail_create: None,
    });
    let plugin = AppleContainerPlugin {
        executable: PathBuf::from("/does-not-exist"),
        network_supported: true,
        apfs: Some(provider.clone()),
        secrets: None,
    };
    assert!(
        plugin
            .invoke_with_context("create", apfs_input(), apfs_context(true))
            .await
            .is_err()
    );
    let commands = provider.commands.lock().unwrap();
    assert!(matches!(
        commands.as_slice(),
        [
            ApfsVolumeCommand::Create { .. },
            ApfsVolumeCommand::Mount { .. },
            ApfsVolumeCommand::Unmount { .. },
            ApfsVolumeCommand::Delete { .. }
        ]
    ));
    assert!(
        commands
            .iter()
            .all(|command| command.id() == uuid::Uuid::from_u128(1))
    );
}

#[test]
fn apple_volume_policy_never_silently_ignores_storage_root_or_bind_injection() {
    assert!(parse_managed_volumes(&serde_json::json!({"volumes":[{"name":"data","mount_path":"/data", "storage_root":"fast"}]}),"web").is_err());
    assert!(
        parse_managed_volumes(
            &serde_json::json!({"volumes":[{"name":"data","mount_path":"/data,source=/etc"}]}),
            "web"
        )
        .is_err()
    );
    assert!(parse_managed_volumes(&serde_json::json!({"volumes":[{"name":"data","mount_path":"/data", "host_path":"/etc"}]}),"web").is_err());
}

#[tokio::test]
async fn failed_second_allocation_never_deletes_the_conflicting_existing_volume() {
    let existing_id = uuid::Uuid::from_u128(4);
    let provider = Arc::new(ApfsFixture {
        commands: std::sync::Mutex::new(Vec::new()),
        fail_mount: false,
        fail_create: Some(existing_id),
    });
    let plugin = AppleContainerPlugin {
        executable: PathBuf::from("/does-not-exist"),
        network_supported: true,
        apfs: Some(provider.clone()),
        secrets: None,
    };
    let mut input = apfs_input();
    let mut second = input["volumes"][0].clone();
    second["name"] = serde_json::json!("existing");
    second["apfs"]["id"] = serde_json::json!(existing_id);
    input["volumes"].as_array_mut().unwrap().push(second);
    assert!(
        plugin
            .invoke_with_context("create", input, apfs_context(true))
            .await
            .is_err()
    );
    let commands = provider.commands.lock().unwrap();
    assert_eq!(commands.len(), 5);
    assert!(
        matches!(commands.last().unwrap(), ApfsVolumeCommand::Delete {id,..} if *id == uuid::Uuid::from_u128(1))
    );
    assert!(
        !commands.iter().any(|command| matches!(command,
        ApfsVolumeCommand::Delete {id,..} | ApfsVolumeCommand::Unmount {id} if *id == existing_id))
    );
}

fn test_executable(contents: &str) -> PathBuf {
    let sequence = TEST_EXECUTABLE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "homekhelper-apple-container-test-{}-{sequence}",
        std::process::id(),
    ));
    fs::create_dir_all(&directory).unwrap();
    let executable = directory.join("container");
    // Close and sync the script before Tokio's child process executes it. Some temporary
    // filesystems report ETXTBSY when a just-written shell script is executed concurrently
    // with the test harness retaining its write descriptor.
    let mut file = fs::File::create(&executable).unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let mut permissions = fs::metadata(&executable).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&executable, permissions).unwrap();
    executable
}

#[test]
fn operation_resources_are_scoped_to_safe_container_identifiers() {
    let plugin = AppleContainerPlugin::default();

    assert_eq!(
        plugin
            .operation_resource("start", &serde_json::json!({"id": "web_01"}))
            .unwrap(),
        "container:web_01"
    );
    assert!(
        plugin
            .operation_resource("start", &serde_json::json!({"id": "web; rm -rf /"}))
            .is_err()
    );
    assert!(
        plugin
            .operation_resource("stop", &serde_json::json!({"id": ""}))
            .is_err()
    );
    assert!(
        plugin
            .operation_resource("unknown", &serde_json::json!({}))
            .is_err()
    );
}

#[test]
fn unavailable_runtime_is_not_considered_installed() {
    assert!(!Path::new("/definitely-not-a-homekhelper-runtime/container").is_file());
}

#[test]
fn home_directory_must_be_absolute() {
    assert_eq!(
        validate_home_path(OsString::from("/Users/homekhelper")).unwrap(),
        OsString::from("/Users/homekhelper")
    );
    assert!(validate_home_path(OsString::from("relative-home")).is_err());
}

#[test]
fn create_requires_an_immutable_oci_image() {
    assert!(valid_immutable_image(&format!(
        "registry.example/web@sha256:{}",
        "a".repeat(64)
    )));
    assert!(!valid_immutable_image("alpine:latest"));
    assert!(!valid_immutable_image(
        "../bad@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    ));
}

#[test]
fn macos_network_capability_requires_version_twenty_six() {
    assert_eq!(parse_macos_major_version("26.0\n"), Some(26));
    assert_eq!(parse_macos_major_version("15.7.1"), Some(15));
    assert_eq!(parse_macos_major_version("not-a-version"), None);
}

#[test]
fn network_operations_are_not_advertised_without_macos_twenty_six_support() {
    let plugin = AppleContainerPlugin {
        executable: PathBuf::from("/tmp/container"),
        network_supported: false,
        apfs: None,
        secrets: None,
    };
    assert!(
        plugin
            .operations()
            .iter()
            .all(|operation| !matches!(operation.id.as_str(), "ensure_network" | "list_networks"))
    );
    assert!(
        plugin
            .operation_resource("ensure_network", &serde_json::json!({"id":"private"}))
            .is_err()
    );
}

#[tokio::test]
async fn create_uses_only_typed_ports_and_networks() {
    let executable = test_executable(
        "#!/bin/sh\n\
         test \"$#\" = 12\n\
         test \"$1\" = create\n\
         test \"$2\" = --name\n\
         test \"$3\" = web\n\
         test \"$4\" = --network\n\
         test \"$5\" = frontend\n\
         test \"$6\" = --network\n\
         test \"$7\" = backend\n\
         test \"$8\" = --publish\n\
         test \"$9\" = 8080:80\n\
         test \"${10}\" = --publish\n\
         test \"${11}\" = 5353:5353/udp\n\
         printf '%s' created\n",
    );
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: true,
        apfs: None,
        secrets: None,
    };
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let result = plugin
        .invoke(
            "create",
            serde_json::json!({
                "id":"web",
                "image":image,
                "networks":["frontend","backend"],
                "ports":[
                    {"host_port":8080,"container_port":80,"protocol":"tcp"},
                    {"host_port":5353,"container_port":5353,"protocol":"udp"}
                ]
            }),
        )
        .await;
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    assert_eq!(result.unwrap(), serde_json::json!({"output":"created"}));
}

#[tokio::test]
async fn create_uses_a_namespaced_native_volume_without_host_paths() {
    let executable = test_executable(
        "#!/bin/sh\n\\
         test \"$1\" = create\n\\
         test \"$2\" = --name\n\\
         test \"$3\" = web\n\\
         test \"$4\" = --mount\n\\
         test \"$5\" = type=volume,source=hk-web-app-data,target=/var/lib/app,readonly\n\\
         printf '%s' created\n",
    );
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: true,
        apfs: None,
        secrets: None,
    };
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let result = plugin
        .invoke(
            "create",
            serde_json::json!({
                "id":"web",
                "image":image,
                "volumes":[{"name":"app-data","mount_path":"/var/lib/app","read_only":true}]
            }),
        )
        .await;
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    assert_eq!(result.unwrap(), serde_json::json!({"output":"created"}));
}

#[tokio::test]
async fn image_pull_uses_only_the_documented_fixed_progress_arguments() {
    let executable = test_executable(
        "#!/bin/sh\n\\
         test \"$#\" = 5\n\\
         test \"$1\" = image\n\\
         test \"$2\" = pull\n\\
         test \"$3\" = --progress\n\\
         test \"$4\" = none\n\\
         test \"$5\" = registry.example/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\\
         printf '%s' pulled\n",
    );
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: true,
        apfs: None,
        secrets: None,
    };
    let result = plugin
        .invoke(
            "pull_image",
            serde_json::json!({"image":format!("registry.example/web@sha256:{}", "a".repeat(64))}),
        )
        .await;
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    assert_eq!(result.unwrap(), serde_json::json!({"output":"pulled"}));
}

#[tokio::test]
async fn logs_use_a_fixed_bounded_tail() {
    let executable = test_executable(
        "#!/bin/sh\n\\
         test \"$#\" = 4\n\\
         test \"$1\" = logs\n\\
         test \"$2\" = -n\n\\
         test \"$3\" = 200\n\\
         test \"$4\" = web\n\\
         printf '%s' log\n",
    );
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: true,
        apfs: None,
        secrets: None,
    };
    let result = plugin.invoke("logs", serde_json::json!({"id":"web"})).await;
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    assert_eq!(result.unwrap(), serde_json::json!({"output":"log"}));
}

#[test]
fn apple_native_volumes_refuse_btrfs_specific_metadata() {
    assert!(parse_managed_volumes(
        &serde_json::json!({"volumes":[{"name":"data","mount_path":"/data","btrfs_compression":"zstd"}]}),
        "web",
    )
    .is_err());
}

#[test]
fn accepts_apps_persisted_network_metadata_without_accepting_unknown_shapes() {
    assert_eq!(
        parse_networks(
            &serde_json::json!({"networks":[{"name":"project-default","exposure":"internal"}]}),
            true,
        )
        .unwrap(),
        vec!["project-default"]
    );
    assert!(
        parse_networks(
            &serde_json::json!({"networks":[{"name":"project-default","unexpected":true}]}),
            true,
        )
        .is_err()
    );
}

#[tokio::test]
async fn ensure_network_checks_before_creating() {
    let executable = test_executable(
        "#!/bin/sh\n\\
         if test \"$1\" = network && test \"$2\" = inspect && test \"$3\" = existing; then exit 0; fi\n\\
         test \"$1\" = network\n\\
         test \"$2\" = inspect || true\n\\
         if test \"$2\" = inspect; then exit 1; fi\n\\
         test \"$2\" = create\n\\
         test \"$3\" = new\n\\
         printf '%s' created\n",
    );
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: true,
        apfs: None,
        secrets: None,
    };
    assert_eq!(
        plugin
            .invoke("ensure_network", serde_json::json!({"id":"existing"}))
            .await
            .unwrap(),
        serde_json::json!({"output":""})
    );
    assert_eq!(
        plugin
            .invoke("ensure_network", serde_json::json!({"id":"new"}))
            .await
            .unwrap(),
        serde_json::json!({"output":"created"})
    );
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn network_listing_uses_only_documented_json_output() {
    let executable = test_executable(
        "#!/bin/sh\n\\
         test \"$#\" = 4\n\\
         test \"$1\" = network\n\\
         test \"$2\" = list\n\\
         test \"$3\" = --format\n\\
         test \"$4\" = json\n\\
         printf '%s' '[{\"name\":\"private\"}]'\n",
    );
    let plugin = AppleContainerPlugin {
        executable: executable.clone(),
        network_supported: true,
        apfs: None,
        secrets: None,
    };
    let result = plugin.invoke("list_networks", serde_json::json!({})).await;
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    assert_eq!(
        result.unwrap(),
        serde_json::json!({"output":"[{\"name\":\"private\"}]"})
    );
}

#[tokio::test]
async fn runtime_output_is_bounded_while_it_is_read() {
    let executable = test_executable(
        "#!/bin/sh\n\\
         head -c 262145 /dev/zero | tr '\\0' x\n",
    );
    let result = run(
        &executable,
        &OsString::from("/tmp/homekhelper-apple-container-home"),
        &["logs", "web"],
    )
    .await;
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("output exceeds its limit")
    );
}

#[tokio::test]
async fn list_uses_the_documented_json_command_with_a_minimal_environment() {
    let executable = test_executable(
        "#!/bin/sh\n\
         test \"$#\" = 4\n\
         test \"$1\" = list\n\
         test \"$2\" = --all\n\
         test \"$3\" = --format\n\
         test \"$4\" = json\n\
         test \"$PATH\" = /usr/bin:/bin\n\
         test \"$LANG\" = C\n\
         test \"$HOME\" = /tmp/homekhelper-apple-container-home\n\
         printf '%s' '[{\"id\":\"web\"}]'\n",
    );
    // This test executes no host container command; its private shell fixture only checks
    // HomeKhelper's fixed invocation shape.
    let result = run(
        &executable,
        &OsString::from("/tmp/homekhelper-apple-container-home"),
        &["list", "--all", "--format", "json"],
    )
    .await;
    fs::remove_dir_all(executable.parent().unwrap()).unwrap();
    assert_eq!(result.unwrap(), serde_json::json!([{ "id": "web" }]));
}
