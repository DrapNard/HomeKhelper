use super::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn create_rejects_unmodeled_runtime_options_before_helper_dispatch() {
    let plugin = PodmanPlugin::new("/nonexistent/podman-helper.sock");
    for operation in ["create", "preflight_create"] {
        let error = plugin
            .invoke(
                operation,
                serde_json::json!({
                    "id":"media-app",
                    "image":"registry.example/demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "privileged":true
                }),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unsupported fields"));
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[tokio::test]
async fn compose_mutations_forward_expected_runtime_identity_and_state() {
    use homekhelper_privileged::{
        ContainerRuntime, ContainerRuntimeState, PrivilegedRequest, PrivilegedResponse,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let runtime_id = "b".repeat(64);
    for operation in [
        "start",
        "stop",
        "remove",
        "rename",
        "connect_network",
        "disconnect_network",
    ] {
        let expected_name = if matches!(operation, "start" | "rename") {
            Some("public-web")
        } else {
            None
        };
        let expected_state = match operation {
            "start" => Some(ContainerRuntimeState::Stopped),
            "stop" | "remove" | "rename" => Some(ContainerRuntimeState::Running),
            _ => None,
        };
        let socket = std::env::temp_dir().join(format!(
            "hk-podman-identity-{}-{}-{operation}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let expected_id = runtime_id.clone();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            let request_debug = format!("{request:?}");
            assert!(
                matches!(
                        request,
                        PrivilegedRequest::Container {
                            runtime: ContainerRuntime::Podman,
                        runtime_name,
                            expected_runtime_id: Some(id),
                            expected_runtime_state,
                            ..
                } if runtime_name.as_deref() == expected_name && id == expected_id && expected_runtime_state == expected_state
                    ),
                "unexpected helper request for {operation}: {request_debug}"
            );
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::Containers {
                        output: String::new(),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });
        let plugin = PodmanPlugin::new(&socket);
        plugin
            .invoke(
                operation,
                match operation {
                    "start" => serde_json::json!({
                        "id":"media-app",
                        "runtime_name":"public-web",
                        "expected_runtime_id":runtime_id,
                        "expected_runtime_state":"stopped"
                    }),
                    "rename" => serde_json::json!({
                        "id":"media-app",
                        "runtime_name":"public-web",
                        "new_id":"media-app-old",
                        "expected_runtime_id":runtime_id,
                        "expected_runtime_state":"running"
                    }),
                    "connect_network" | "disconnect_network" => serde_json::json!({
                        "id":"media-app",
                        "network":"media-secondary",
                        "expected_runtime_id":runtime_id
                    }),
                    _ => serde_json::json!({
                        "id":"media-app",
                        "expected_runtime_id":runtime_id,
                        "expected_runtime_state":if operation == "start" { "stopped" } else { "running" }
                    }),
                },
            )
            .await
            .unwrap();
        helper.await.unwrap();
        std::fs::remove_file(socket).unwrap();
    }
}

#[tokio::test]
async fn compose_runtime_state_guards_reject_malformed_or_unscoped_values() {
    let plugin = PodmanPlugin::new("/no-such-socket");
    for (operation, input) in [
        (
            "stop",
            serde_json::json!({"id":"media-app","expected_runtime_state":17}),
        ),
        (
            "stop",
            serde_json::json!({"id":"media-app","expected_runtime_state":"restarting"}),
        ),
        (
            "stop",
            serde_json::json!({"id":"media-app","expected_runtime_state":"running"}),
        ),
        (
            "list",
            serde_json::json!({"expected_runtime_id":"b".repeat(64),"expected_runtime_state":"running"}),
        ),
        (
            "connect_network",
            serde_json::json!({"id":"media-app","network":"media-private","expected_runtime_id":"short"}),
        ),
    ] {
        assert!(plugin.invoke(operation, input).await.is_err());
    }
}

#[test]
fn guarded_network_attachment_keeps_the_logical_acl_resource() {
    let plugin = PodmanPlugin::new("/no-such-socket");
    assert_eq!(
        plugin
            .operation_resource(
                "connect_network",
                &serde_json::json!({
                    "id":"media-app",
                    "network":"media-secondary",
                    "expected_runtime_id":"b".repeat(64)
                }),
            )
            .unwrap(),
        "container:media-app"
    );
}

#[test]
fn existing_volume_recompression_is_explicit_and_scoped_to_the_container() {
    let plugin = PodmanPlugin::new("/run/homekhelper/privileged.sock");
    let operation = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "recompress_managed_volume")
        .expect("recompression operation is declared");
    assert!(operation.description.contains("reflink/shared-extent"));
    assert_eq!(
        operation.input_example["confirmation"],
        "RECOMPRESS MANAGED VOLUME jellyfin/config zstd"
    );
    assert_eq!(
        plugin
            .operation_resource("recompress_managed_volume", &operation.input_example)
            .unwrap(),
        "container:jellyfin"
    );
}

#[cfg(all(unix, not(target_os = "macos")))]
#[tokio::test]
async fn pull_and_create_wait_for_a_delayed_privileged_helper_reply() {
    use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    for action in [ContainerAction::PullImage, ContainerAction::Create] {
        let socket = std::env::temp_dir().join(format!(
            "hk-podman-slow-{}-{}.sock",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&socket).unwrap();
        let expected_action = action.clone();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
            assert!(matches!(
                request,
                PrivilegedRequest::Container {
                    runtime: ContainerRuntime::Podman,
                    action,
                    ..
                } if action == expected_action
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream
                .write_all(
                    &serde_json::to_vec(&PrivilegedResponse::Containers {
                        output: "completed".into(),
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        });

        let plugin = PodmanPlugin::new(&socket);
        let result = plugin
            .call(
                action.clone(),
                matches!(action, ContainerAction::Create).then(|| "demo-app".into()),
                matches!(action, ContainerAction::Create).then(|| {
                    "registry.example/demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()
                }),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(result["output"], "completed");
        helper.await.unwrap();
        tokio::fs::remove_file(socket).await.unwrap();
    }
}

struct TestSecrets;

#[async_trait]
impl SecretStore for TestSecrets {
    fn kind(&self) -> homekhelper_secrets::SecretBackendKind {
        homekhelper_secrets::SecretBackendKind::EncryptedVault
    }

    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        Ok(())
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        Ok((namespace == "apps" && key == "database-password")
            .then(|| b"transient-secret-value".to_vec()))
    }

    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

struct TestAuthorizer(bool);

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for TestAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(self.0
            && ((resource.starts_with("container:") && action == "containers.manage")
                || (resource == "secret:apps/database-password" && action == "secret.use")
                || (resource.starts_with("storage:workload-volume/")
                    && action == "storage.manage")))
    }
}

struct AllowContainerDenyStorageAuthorizer;

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for AllowContainerDenyStorageAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(resource.starts_with("container:") && action == "containers.manage")
    }
}

fn invocation_context(allow: bool) -> InvocationContext {
    InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(TestAuthorizer(allow)),
    )
}

fn revoked_after_preflight_context(resource: &str, action: &str) -> InvocationContext {
    InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(TestAuthorizer(false)),
    )
    .with_authorized_decisions([homekhelper_plugin_api::InvocationAuthorizationDecision {
        resource: resource.into(),
        action: action.into(),
        allowed: true,
    }])
    .unwrap()
}

#[test]
fn resources_are_scoped_to_safe_container_identifiers() {
    let plugin = PodmanPlugin::new("/run/homekhelper/helper.sock");
    assert_eq!(
        plugin
            .operation_resource("restart", &serde_json::json!({"id": "media-server"}))
            .unwrap(),
        "container:media-server"
    );
    assert_eq!(
        plugin
            .operation_resource("inspect", &serde_json::json!({"id": "media-server"}))
            .unwrap(),
        "container:media-server"
    );
    assert_eq!(
        plugin
            .operation_resource(
                "rename",
                &serde_json::json!({"id":"media-server","new_id":"hk-rollback-1"}),
            )
            .unwrap(),
        "container:media-server"
    );
    assert_eq!(
        plugin
            .operation_resource(
                "purge_managed_volumes",
                &serde_json::json!({"id": "media-server"}),
            )
            .unwrap(),
        "container:media-server"
    );
    assert!(
        plugin
            .operation_resource("start", &serde_json::json!({"id": "bad; id"}))
            .is_err()
    );
}

#[tokio::test]
async fn revoked_authority_after_preflight_blocks_podman_helper_dispatch() {
    let plugin = PodmanPlugin::new("/path/that/must/not/be/contacted");
    let error = plugin
        .invoke_with_context(
            "restart",
            serde_json::json!({"id":"media-app"}),
            revoked_after_preflight_context("container:media-app", "containers.manage"),
        )
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("authorization was revoked before helper dispatch")
    );
}

#[tokio::test]
async fn revoked_volume_authority_after_preflight_blocks_podman_helper_dispatch() {
    let plugin = PodmanPlugin::new("/path/that/must/not/be/contacted");
    let context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(AllowContainerDenyStorageAuthorizer),
    )
    .with_authorized_decisions([
        homekhelper_plugin_api::InvocationAuthorizationDecision {
            resource: "container:media-app".into(),
            action: "containers.manage".into(),
            allowed: true,
        },
        homekhelper_plugin_api::InvocationAuthorizationDecision {
            resource: "storage:workload-volume/media-app/config".into(),
            action: "storage.manage".into(),
            allowed: true,
        },
    ])
    .unwrap();
    let error = plugin
        .invoke_with_context(
            "create",
            serde_json::json!({"id":"media-app","volumes":[{"name":"config","mount_path":"/config","storage_root":"default"}]}),
            context,
        )
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("managed volume authorization was revoked")
    );
}

#[test]
fn missing_runtime_is_not_available() {
    assert!(!runtime_is_available_at(Path::new(
        "/not-a-homekhelper-runtime/podman"
    )));
}

#[cfg(unix)]
#[test]
fn non_executable_runtime_file_is_not_considered_installed() {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::temp_dir().join(format!(
        "homekhelper-podman-runtime-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, b"fixture").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!runtime_is_available_at(&path));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(runtime_is_available_at(&path));
    std::fs::remove_file(path).unwrap();
}

#[cfg(all(unix, not(target_os = "macos")))]
#[tokio::test]
async fn purge_forwards_declared_volume_roots_to_the_privileged_helper() {
    use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let socket = Path::new("/tmp").join(format!(
        "hkp{}{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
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
            PrivilegedRequest::PurgeManagedVolumes {
                runtime: ContainerRuntime::Podman,
                request_id,
                container: id,
                volumes,
                confirmation,
            } => {
                assert_eq!(id, "media-app");
                assert_eq!(
                    request_id,
                    uuid::Uuid::parse_str("7d036cc7-c4cf-4374-ac05-14bb299cd532").unwrap()
                );
                assert_eq!(confirmation, "PURGE MANAGED VOLUMES media-app");
                assert_eq!(volumes.len(), 1);
                assert_eq!(volumes[0].name, "data");
                assert_eq!(volumes[0].storage_root.as_deref(), Some("archive-ssd"));
                stream
                    .write_all(&serde_json::to_vec(&PrivilegedResponse::ManagedVolumesPurged {
                        receipt: homekhelper_privileged::ManagedVolumePurgeReceipt {
                            request_id,
                            receipt_id: uuid::Uuid::parse_str("a0dc992d-a852-48f1-b493-9f8c7210d679").unwrap(),
                            runtime: ContainerRuntime::Podman,
                            container: "media-app".into(),
                            complete: true,
                            volumes: vec![homekhelper_privileged::ManagedVolumePurgeReceiptEntry {
                                name: "data".into(), mount_path: "/data".into(), shared_scope: None,
                                storage_root: Some("archive-ssd".into()), subvolume_uuid: None,
                                device: 1, inode: 2,
                                state: homekhelper_privileged::ManagedVolumePurgeState::Removed,
                            }],
                        },
                    }).unwrap())
                    .await
                    .unwrap();
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
    });

    let plugin = PodmanPlugin::new(&socket);
    let input = serde_json::json!({
        "id":"media-app",
        "request_id":"7d036cc7-c4cf-4374-ac05-14bb299cd532",
        "volumes":[{"name":"data","mount_path":"/data","storage_root":"archive-ssd"}],
        "confirmation":"PURGE MANAGED VOLUMES media-app"
    });
    let denied = plugin
        .invoke_with_context(
            "purge_managed_volumes",
            input.clone(),
            invocation_context(false),
        )
        .await
        .unwrap_err();
    assert!(denied.to_string().contains("storage.manage denied"));
    assert!(
        plugin
            .invoke("purge_managed_volumes", input.clone())
            .await
            .is_err()
    );
    let legacy = serde_json::json!({
        "id":"media-app",
        "volumes":[{"name":"data","mount_path":"/data","storage_root":"archive-ssd"}],
        "confirmation":"PURGE MANAGED VOLUMES media-app"
    });
    let legacy_error = plugin
        .invoke_with_context("purge_managed_volumes", legacy, invocation_context(true))
        .await
        .unwrap_err();
    assert!(
        legacy_error
            .to_string()
            .contains("durable purge request_id is required")
    );
    let result = plugin
        .invoke_with_context("purge_managed_volumes", input, invocation_context(true))
        .await
        .unwrap();
    assert_eq!(
        result["receipt"]["request_id"],
        "7d036cc7-c4cf-4374-ac05-14bb299cd532"
    );
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(all(unix, not(target_os = "macos")))]
#[tokio::test]
async fn rename_sends_a_typed_container_request_to_the_helper() {
    let socket = Path::new("/tmp").join(format!(
        "hkp-rename-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        match serde_json::from_slice::<PrivilegedRequest>(&bytes).unwrap() {
            PrivilegedRequest::Container {
                runtime: ContainerRuntime::Podman,
                action: ContainerAction::Rename,
                id: Some(id),
                new_id: Some(new_id),
                image: None,
                ..
            } => {
                assert_eq!(id, "media-app");
                assert_eq!(new_id, "hk-rollback-transaction");
            }
            request => panic!("unexpected privileged request: {request:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::Containers {
                    output: "renamed".into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
    });

    PodmanPlugin::new(&socket)
        .invoke(
            "rename",
            serde_json::json!({"id":"media-app","new_id":"hk-rollback-transaction"}),
        )
        .await
        .unwrap();
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}

#[cfg(all(unix, not(target_os = "macos")))]
#[tokio::test]
async fn container_secret_is_acl_checked_and_forwarded_without_debug_leak() {
    use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let socket = Path::new("/tmp").join(format!(
        "hkp-secret-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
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
            PrivilegedRequest::Container {
                runtime: ContainerRuntime::Podman,
                action: ContainerAction::Create,
                environment,
                command,
                ..
            } => {
                assert_eq!(environment.len(), 1);
                assert_eq!(environment[0].name, "DATABASE_PASSWORD");
                assert_eq!(environment[0].value, "transient-secret-value");
                assert!(!format!("{environment:?}").contains("transient-secret-value"));
                assert_eq!(command, ["sleep", "600"]);
            }
            other => panic!("unexpected privileged request: {other:?}"),
        }
        stream
            .write_all(
                &serde_json::to_vec(&PrivilegedResponse::Containers {
                    output: "created".into(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let plugin = PodmanPlugin::with_secret_store(&socket, Arc::new(TestSecrets));
    let input = serde_json::json!({
        "id":"media-app",
        "image":"registry.example/media@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "command":["sleep","600"],
        "secret_environment":[{"environment":"DATABASE_PASSWORD","secret_ref":"database-password"}]
    });
    let error = plugin
        .invoke_with_context("create", input.clone(), invocation_context(false))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not authorized"));
    assert!(!error.to_string().contains("transient-secret-value"));
    assert!(plugin.invoke("create", input.clone()).await.is_err());
    let result = plugin
        .invoke_with_context("create", input, invocation_context(true))
        .await
        .unwrap();
    assert_eq!(result, serde_json::json!({"output":"created"}));
    helper.await.unwrap();
    std::fs::remove_file(socket).unwrap();
}
