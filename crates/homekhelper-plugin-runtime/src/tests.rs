use super::*;
#[cfg(target_os = "linux")]
use std::{
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

unsafe extern "C" fn lifecycle_success() -> i32 {
    0
}

unsafe extern "C" fn lifecycle_failure() -> i32 {
    7
}

static COUNTED_START_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

unsafe extern "C" fn lifecycle_counted_start() -> i32 {
    COUNTED_START_CALLS.fetch_add(1, Ordering::SeqCst);
    std::thread::sleep(std::time::Duration::from_millis(20));
    0
}

fn call_native_log(message: &[u8]) -> i32 {
    // SAFETY: the callback receives the pointer and exact length of a live slice, and it
    // cannot retain that borrowed pointer after returning.
    unsafe { native_plugin_log_v1(4, message.as_ptr(), message.len()) }
}

#[test]
fn native_log_callback_is_callback_scoped_and_bounded_per_invocation() {
    let message = vec![b'x'; MAX_NATIVE_PLUGIN_LOG_BYTES];
    // Even though the function pointer is static for ABI compatibility, a saved callback
    // cannot be used outside an active native operation callback.
    assert_eq!(call_native_log(&message), -1);

    let scope = NativePluginLogScope::begin();
    for _ in 0..MAX_NATIVE_PLUGIN_LOG_BYTES_PER_INVOCATION / message.len() {
        assert_eq!(call_native_log(&message), 0);
    }
    assert_eq!(call_native_log(&message), -1);
    drop(scope);

    let empty = [];
    let _scope = NativePluginLogScope::begin();
    for _ in 0..MAX_NATIVE_PLUGIN_LOG_MESSAGES_PER_INVOCATION {
        assert_eq!(call_native_log(&empty), 0);
    }
    assert_eq!(call_native_log(&empty), -1);
}

#[test]
fn native_plugins_without_generation_provenance_are_refused_by_default() {
    assert!(
        RejectUnverifiedNativePlugins
            .verify(Path::new("plugin.so"))
            .is_err()
    );
}

#[test]
fn trusted_digest_verifier_rejects_unknown_plugins() {
    let verifier = TrustedDigestVerifier::new(BTreeMap::new());
    assert!(verifier.verify(Path::new("missing-plugin.so")).is_err());
}

#[test]
fn lifecycle_callbacks_require_success_status() {
    assert!(call_lifecycle_callback("start", Some(lifecycle_success)).is_ok());
    assert!(call_lifecycle_callback("start", Some(lifecycle_failure)).is_err());
    assert!(call_lifecycle_callback("start", None).is_err());
}

#[test]
fn native_lifecycle_serializes_duplicate_starts_and_keeps_failed_stops_retryable() {
    let started = std::sync::Arc::new(AtomicBool::new(false));
    let needs_stop = std::sync::Arc::new(AtomicBool::new(false));
    let lifecycle_lock = std::sync::Arc::new(std::sync::Mutex::new(()));

    assert!(
        transition_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Start,
            Some(lifecycle_failure),
            &started,
            &needs_stop,
            &lifecycle_lock,
        )
        .is_err()
    );
    assert!(!started.load(Ordering::Acquire));
    assert!(needs_stop.load(Ordering::Acquire));
    assert!(
        transition_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Stop,
            Some(lifecycle_failure),
            &started,
            &needs_stop,
            &lifecycle_lock,
        )
        .is_err()
    );
    assert!(needs_stop.load(Ordering::Acquire));
    transition_native_plugin_lifecycle(
        NativePluginLifecyclePhase::Stop,
        Some(lifecycle_success),
        &started,
        &needs_stop,
        &lifecycle_lock,
    )
    .unwrap();
    assert!(!needs_stop.load(Ordering::Acquire));

    COUNTED_START_CALLS.store(0, Ordering::SeqCst);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            let started = std::sync::Arc::clone(&started);
            let needs_stop = std::sync::Arc::clone(&needs_stop);
            let lifecycle_lock = std::sync::Arc::clone(&lifecycle_lock);
            scope.spawn(move || {
                transition_native_plugin_lifecycle(
                    NativePluginLifecyclePhase::Start,
                    Some(lifecycle_counted_start),
                    &started,
                    &needs_stop,
                    &lifecycle_lock,
                )
                .unwrap();
            });
        }
    });
    assert_eq!(COUNTED_START_CALLS.load(Ordering::SeqCst), 1);
    assert!(started.load(Ordering::Acquire));

    assert!(
        transition_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Stop,
            Some(lifecycle_failure),
            &started,
            &needs_stop,
            &lifecycle_lock,
        )
        .is_err()
    );
    assert!(started.load(Ordering::Acquire));
    assert!(needs_stop.load(Ordering::Acquire));

    transition_native_plugin_lifecycle(
        NativePluginLifecyclePhase::Stop,
        Some(lifecycle_success),
        &started,
        &needs_stop,
        &lifecycle_lock,
    )
    .unwrap();
    assert!(!started.load(Ordering::Acquire));
    assert!(!needs_stop.load(Ordering::Acquire));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn loads_a_digest_verified_c_abi_example_and_runs_its_lifecycle() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("homekhelper-native-plugin-{nonce}"));
    fs::create_dir_all(&directory).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo.c");
    #[cfg(target_os = "macos")]
    let library = directory.join("plugin.dylib");
    #[cfg(not(target_os = "macos"))]
    let library = directory.join("plugin.so");
    let include_directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let mut compiler = Command::new("cc");
    compiler.arg("-I").arg(include_directory);
    #[cfg(target_os = "macos")]
    compiler.args(["-dynamiclib", "-o"]);
    #[cfg(not(target_os = "macos"))]
    compiler.args(["-shared", "-fPIC", "-o"]);
    let output = compiler.arg(&library).arg(&source).output().unwrap();
    assert!(
        output.status.success(),
        "compile native plugin fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let library = fs::canonicalize(library).unwrap();
    let mut trusted = BTreeMap::new();
    trusted.insert(
        library.clone(),
        format!("{:x}", Sha256::digest(fs::read(&library).unwrap())),
    );
    let plugin = NativePluginLoader::load(&library, &TrustedDigestVerifier::new(trusted))
        .expect("load a verified C ABI plugin");
    assert_eq!(plugin.metadata().id, "example.native-echo");
    plugin.init().unwrap();
    plugin.start().unwrap();
    let mut output = [0_u8; 8];
    let response = plugin
        .invoke_operation("echo", b"pong", &mut output)
        .unwrap();
    assert_eq!(response.status, 0);
    assert_eq!(&output[..response.payload_len], b"pong");
    plugin.stop().unwrap();
    drop(plugin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn invokes_v2_operations_with_the_versioned_host_table() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("homekhelper-native-v2-{nonce}"));
    fs::create_dir_all(&directory).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo_v2.c");
    #[cfg(target_os = "macos")]
    let library_path = directory.join("plugin.dylib");
    #[cfg(not(target_os = "macos"))]
    let library_path = directory.join("plugin.so");
    let include_directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let mut compiler = Command::new("cc");
    compiler.arg("-I").arg(include_directory);
    #[cfg(target_os = "macos")]
    compiler.args(["-dynamiclib", "-o"]);
    #[cfg(not(target_os = "macos"))]
    compiler.args(["-shared", "-fPIC", "-o"]);
    let output = compiler.arg(&library_path).arg(&source).output().unwrap();
    assert!(
        output.status.success(),
        "compile V2 native plugin fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let library_path = fs::canonicalize(library_path).unwrap();
    let mut trusted = BTreeMap::new();
    trusted.insert(
        library_path.clone(),
        format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
    );
    let plugin = NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted))
        .expect("load a digest-verified V2 C ABI plugin");
    assert_eq!(plugin.metadata().id, "example.native-v2-echo");
    let mut output = [0_u8; 8];
    let response = plugin
        .invoke_operation("echo", b"pong", &mut output)
        .unwrap();
    assert_eq!(response.status, 0);
    assert_eq!(&output[..response.payload_len], b"pong");
    drop(plugin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn rejects_v2_abi_mismatch_without_invoking_plugin_callback() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("homekhelper-native-bad-v2-{nonce}"));
    fs::create_dir_all(&directory).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_bad_operations_v2.c");
    #[cfg(target_os = "macos")]
    let library_path = directory.join("plugin.dylib");
    #[cfg(not(target_os = "macos"))]
    let library_path = directory.join("plugin.so");
    let include_directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let mut compiler = Command::new("cc");
    compiler.arg("-I").arg(include_directory);
    #[cfg(target_os = "macos")]
    compiler.args(["-dynamiclib", "-o"]);
    #[cfg(not(target_os = "macos"))]
    compiler.args(["-shared", "-fPIC", "-o"]);
    let output = compiler.arg(&library_path).arg(&source).output().unwrap();
    assert!(
        output.status.success(),
        "compile incompatible V2 plugin fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let library_path = fs::canonicalize(library_path).unwrap();
    let mut trusted = BTreeMap::new();
    trusted.insert(
        library_path.clone(),
        format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
    );
    // Keep a second handle open so the fixture's counter remains readable after the loader
    // rejects its incompatible table and drops its own handle.
    // SAFETY: the test compiled this fixture and calls only its documented counter export.
    let probe_library = unsafe { Library::new(&library_path) }.unwrap();
    assert!(NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted)).is_err());
    // SAFETY: this known test symbol has the declared no-argument C signature and the library
    // handle remains alive for the duration of the call.
    let invocation_count = unsafe {
        let probe = probe_library
            .get::<unsafe extern "C" fn() -> i32>(b"homekhelper_plugin_test_invocation_count\0")
            .unwrap();
        probe()
    };
    assert_eq!(invocation_count, 0);
    drop(probe_library);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn invokes_v3_operations_with_negotiated_host_capabilities() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("homekhelper-native-v3-{nonce}"));
    fs::create_dir_all(&directory).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo_v3.c");
    #[cfg(target_os = "macos")]
    let library_path = directory.join("plugin.dylib");
    #[cfg(not(target_os = "macos"))]
    let library_path = directory.join("plugin.so");
    let include_directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let mut compiler = Command::new("cc");
    compiler.arg("-I").arg(include_directory);
    #[cfg(target_os = "macos")]
    compiler.args(["-dynamiclib", "-o"]);
    #[cfg(not(target_os = "macos"))]
    compiler.args(["-shared", "-fPIC", "-o"]);
    let output = compiler.arg(&library_path).arg(&source).output().unwrap();
    assert!(
        output.status.success(),
        "compile V3 native plugin fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let library_path = fs::canonicalize(library_path).unwrap();
    let mut trusted = BTreeMap::new();
    trusted.insert(
        library_path.clone(),
        format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
    );
    let plugin = NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted))
        .expect("load a digest-verified V3 C ABI plugin");
    assert_eq!(plugin.metadata().id, "example.native-v3-echo");
    plugin.init().unwrap();
    plugin.start().unwrap();
    let mut output = [0_u8; 8];
    let response = plugin
        .invoke_operation("echo", b"pong", &mut output)
        .unwrap();
    assert_eq!(response.status, 0);
    assert_eq!(&output[..response.payload_len], b"pong");
    plugin.stop().unwrap();
    drop(plugin);
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_adapter_binds_requirements_and_passes_only_prepared_v4_decisions() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!("homekhelper-native-v4-{nonce}"));
    fs::create_dir_all(&directory).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo_v4.c");
    let library_path = directory.join("plugin.so");
    let include_directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let output = Command::new("cc")
        .arg("-I")
        .arg(include_directory)
        .args(["-shared", "-fPIC", "-o"])
        .arg(&library_path)
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "compile V4 policy fixture: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let library_path = fs::canonicalize(library_path).unwrap();
    let trusted = BTreeMap::from([(
        library_path.clone(),
        format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
    )]);
    let loaded =
        NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted)).unwrap();
    loaded.init().unwrap();
    loaded.start().unwrap();
    let input = serde_json::json!({"resource":"worker", "target":"private"});
    let adapter = NativePluginAdapter::new(
        std::sync::Arc::new(loaded),
        vec![
            NativePluginOperationContract {
                operation: PluginOperation {
                    id: "check".into(),
                    title: "Check policy".into(),
                    description: "Return only prepared central policy decisions.".into(),
                    kind: homekhelper_plugin_api::OperationKind::Query,
                    capability: "app.open".into(),
                    input_example: input.clone(),
                },
                host_capabilities: vec![],
                primary_resource: Some(NativePluginResourceBinding {
                    json_pointer: "/resource".into(),
                    resource_prefix: "app:".into(),
                    action: "app.open".into(),
                }),
                authorization_requirements: vec![NativePluginResourceBinding {
                    json_pointer: "/target".into(),
                    resource_prefix: "file:/".into(),
                    action: "file.read".into(),
                }],
            },
            NativePluginOperationContract {
                operation: PluginOperation {
                    id: "check-log".into(),
                    title: "Check with logging".into(),
                    description: "Receive only the signed logging capability.".into(),
                    kind: homekhelper_plugin_api::OperationKind::Query,
                    capability: "app.open".into(),
                    input_example: input.clone(),
                },
                host_capabilities: vec![NativePluginHostCapability::Log],
                primary_resource: Some(NativePluginResourceBinding {
                    json_pointer: "/resource".into(),
                    resource_prefix: "app:".into(),
                    action: "app.open".into(),
                }),
                authorization_requirements: vec![NativePluginResourceBinding {
                    json_pointer: "/target".into(),
                    resource_prefix: "file:/".into(),
                    action: "file.read".into(),
                }],
            },
        ],
    )
    .unwrap();
    assert_eq!(
        adapter.operation_resource("check", &input).unwrap(),
        "app:worker"
    );
    assert_eq!(
        adapter
            .authorization_requirements("check", &input)
            .await
            .unwrap(),
        vec![InvocationAuthorizationRequest {
            resource: "file:/private".into(),
            action: "file.read".into(),
        }]
    );

    let context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        std::sync::Arc::new(DenyUnpreparedAuthorizer),
    )
    .with_authorized_decisions([
        InvocationAuthorizationDecision {
            resource: "app:worker".into(),
            action: "app.open".into(),
            allowed: true,
        },
        InvocationAuthorizationDecision {
            resource: "file:/private".into(),
            action: "file.read".into(),
            allowed: true,
        },
    ])
    .unwrap();
    let response = adapter
        .invoke_with_context("check", input.clone(), context)
        .await
        .unwrap();
    assert_eq!(
        response,
        serde_json::json!({"allowed":true,"missing":false})
    );

    let log_context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        std::sync::Arc::new(DenyUnpreparedAuthorizer),
    )
    .with_authorized_decisions([
        InvocationAuthorizationDecision {
            resource: "app:worker".into(),
            action: "app.open".into(),
            allowed: true,
        },
        InvocationAuthorizationDecision {
            resource: "file:/private".into(),
            action: "file.read".into(),
            allowed: true,
        },
    ])
    .unwrap();
    let logged_response = adapter
        .invoke_with_context("check-log", input.clone(), log_context)
        .await
        .unwrap();
    assert_eq!(
        logged_response,
        serde_json::json!({"allowed":true,"missing":false,"logged":false})
    );

    let granted_log_context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        std::sync::Arc::new(AllowNativeLogAuthorizer),
    )
    .with_authorized_decisions([
        InvocationAuthorizationDecision {
            resource: "app:worker".into(),
            action: "app.open".into(),
            allowed: true,
        },
        InvocationAuthorizationDecision {
            resource: "file:/private".into(),
            action: "file.read".into(),
            allowed: true,
        },
    ])
    .unwrap();
    let granted_log_response = adapter
        .invoke_with_context("check-log", input.clone(), granted_log_context)
        .await
        .unwrap();
    assert_eq!(
        granted_log_response,
        serde_json::json!({"allowed":true,"missing":false,"logged":true})
    );

    let unavailable_policy_context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        std::sync::Arc::new(UnavailableNativeHostAuthorizer),
    )
    .with_authorized_decisions([
        InvocationAuthorizationDecision {
            resource: "app:worker".into(),
            action: "app.open".into(),
            allowed: true,
        },
        InvocationAuthorizationDecision {
            resource: "file:/private".into(),
            action: "file.read".into(),
            allowed: true,
        },
    ])
    .unwrap();
    assert!(
        adapter
            .invoke_with_context("check-log", input.clone(), unavailable_policy_context)
            .await
            .is_err()
    );

    let missing_decision = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        std::sync::Arc::new(DenyUnpreparedAuthorizer),
    )
    .with_authorized_decisions([InvocationAuthorizationDecision {
        resource: "app:worker".into(),
        action: "app.open".into(),
        allowed: true,
    }])
    .unwrap();
    assert!(
        adapter
            .invoke_with_context("check", input, missing_decision)
            .await
            .is_err()
    );
    adapter.plugin.stop().unwrap();
    drop(adapter);
    fs::remove_dir_all(directory).unwrap();
}

struct DenyUnpreparedAuthorizer;

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for DenyUnpreparedAuthorizer {
    async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
        Ok(false)
    }
}

struct AllowNativeLogAuthorizer;

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for AllowNativeLogAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(resource == "plugin:example.native-v4-policy" && action == "plugin.host.log")
    }
}

struct UnavailableNativeHostAuthorizer;

#[async_trait]
impl homekhelper_plugin_api::InvocationAuthorizer for UnavailableNativeHostAuthorizer {
    async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
        Err(anyhow::anyhow!("central policy is unavailable"))
    }
}
