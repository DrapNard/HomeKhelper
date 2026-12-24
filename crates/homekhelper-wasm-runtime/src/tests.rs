use super::*;

fn wasm(source: &str) -> Vec<u8> {
    wat::parse_str(source).unwrap()
}

#[test]
fn source_wit_declares_the_flattened_state_imports_provided_by_the_runtime() {
    let wit = include_str!("../../homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
    for import in [
        "state-get: func(\n        key-pointer: s32,\n        key-length: s32,\n        value-pointer: s32,\n        value-capacity: s32,\n    ) -> s32;",
        "state-set: func(\n        key-pointer: s32,\n        key-length: s32,\n        value-pointer: s32,\n        value-length: s32,\n    ) -> s32;",
        "state-delete: func(key-pointer: s32, key-length: s32) -> s32;",
    ] {
        assert!(wit.contains(import), "WIT contract is missing {import}");
    }
}

#[tokio::test]
async fn wasm_can_uses_invocation_authority_and_fails_closed_without_it() {
    #[derive(Clone)]
    struct TestAuthorizer {
        answer: std::result::Result<bool, &'static str>,
        calls: Arc<Mutex<Vec<(String, String)>>>,
    }

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for TestAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            self.calls
                .lock()
                .unwrap()
                .push((resource.to_owned(), action.to_owned()));
            match self.answer {
                Ok(answer) => Ok(answer),
                Err(error) => anyhow::bail!("policy provider failed: {error}"),
            }
        }
    }

    let plugin = WasmPlugin::new_with_options(
        "example.central-can",
        "Central authorization query",
        "1.0.0",
        wasm(
            r#"(module
              (import "homekhelper" "can"
                (func $can (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "file:/private")
              (data (i32.const 32) "file.read")
              (data (i32.const 64) "true")
              (data (i32.const 80) "false")
              (func (export "alloc") (param i32) (result i32) i32.const 128)
              (func (export "run") (param i32 i32) (result i64)
                i32.const 0 i32.const 13 i32.const 32 i32.const 9 call $can
                i32.const 1 i32.eq
                if (result i64)
                  i64.const 17179869248
                else
                  i64.const 21474836560
                end))"#,
        ),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            ..WasmPluginOptions::default()
        },
    )
    .unwrap();

    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut subject = homekhelper_auth::Subject::bootstrap_admin();
    subject.username = "alice".into();
    let invoke = |answer| {
        let authorizer = Arc::new(TestAuthorizer {
            answer,
            calls: calls.clone(),
        });
        homekhelper_plugin_api::InvocationContext::new(subject.clone(), authorizer)
    };
    assert_eq!(
        Plugin::invoke_with_context(&plugin, "run", serde_json::json!({}), invoke(Ok(true)),)
            .await
            .unwrap(),
        serde_json::json!(true)
    );
    assert_eq!(
        Plugin::invoke_with_context(&plugin, "run", serde_json::json!({}), invoke(Ok(false)),)
            .await
            .unwrap(),
        serde_json::json!(false)
    );
    assert_eq!(
        Plugin::invoke_with_context(
            &plugin,
            "run",
            serde_json::json!({}),
            invoke(Err("database offline")),
        )
        .await
        .unwrap(),
        serde_json::json!(false),
        "authorizer errors must never become an allow"
    );
    assert_eq!(
        plugin.invoke("run", serde_json::json!({})).await.unwrap(),
        serde_json::json!(false),
        "invocation without host authority must fail closed"
    );
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &[
            ("file:/private".into(), "file.read".into()),
            ("file:/private".into(), "file.read".into()),
            ("file:/private".into(), "file.read".into()),
        ]
    );
}

#[test]
fn wasm_authorization_contract_is_bounded_and_does_not_accept_a_guest_subject() {
    let request =
        |resource: String, action: String| InvocationAuthorizationRequest { resource, action };
    assert!(
        request("file:/photos".into(), "file.read".into())
            .validate()
            .is_ok()
    );
    assert!(
        request(
            "r".repeat(WASM_GUEST_MAX_AUTHORIZATION_RESOURCE_BYTES + 1),
            "file.read".into()
        )
        .validate()
        .is_err()
    );
    assert!(
        request(
            "file:/photos".into(),
            "a".repeat(WASM_GUEST_MAX_AUTHORIZATION_ACTION_BYTES + 1)
        )
        .validate()
        .is_err()
    );
    let wit = include_str!("../../homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
    assert!(wit.contains("can: func(target-resource: string, action: string)"));
    assert!(!wit.contains("can: func(subject:"));
    assert_eq!(
        WASM_GUEST_MAX_AUTHORIZATION_CALLS,
        homekhelper_plugin_api::MAX_INVOCATION_AUTHORIZATION_REQUESTS
    );
}

#[test]
fn invokes_a_small_import_free_plugin() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    runtime
        .invoke(&wasm("(module (func (export \"run\")))"), "run")
        .unwrap();
}

#[tokio::test]
async fn wasm_resource_bindings_resolve_targets_for_central_api_authorization() {
    let plugin = WasmPlugin::new_with_options(
        "example.resource-scope",
        "Resource scope",
        "1.0.0",
        wasm("(module (func (export \"run\")))"),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            ..WasmPluginOptions::default()
        },
    )
    .unwrap()
    .with_authorization_requirements(vec![WasmPluginResourceBinding {
        json_pointer: "/target/id".into(),
        resource_prefix: "app:".into(),
        action: "app.view".into(),
    }])
    .unwrap();
    let input = serde_json::json!({"target":{"id":"media"}});

    assert_eq!(
        plugin
            .authorization_requirements("run", &input)
            .await
            .unwrap(),
        vec![InvocationAuthorizationRequest {
            resource: "app:media".into(),
            action: "app.view".into(),
        }]
    );
    assert!(
        plugin
            .authorization_requirements("run", &serde_json::json!({"target":{}}))
            .await
            .is_err()
    );
}

#[test]
fn wasm_resource_bindings_reject_ambiguous_or_unbounded_contracts() {
    let plugin = || {
        WasmPlugin::new_with_options(
            "example.resource-scope",
            "Resource scope",
            "1.0.0",
            wasm("(module (func (export \"run\")))"),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
        )
        .unwrap()
    };
    let valid = WasmPluginResourceBinding {
        json_pointer: "/target".into(),
        resource_prefix: "share:".into(),
        action: "share.connect".into(),
    };
    assert!(
        plugin()
            .with_authorization_requirements(vec![valid.clone(), valid.clone()])
            .is_err()
    );
    assert!(
        plugin()
            .with_authorization_requirements(vec![WasmPluginResourceBinding {
                json_pointer: "/target/~2bad".into(),
                ..valid.clone()
            }])
            .is_err()
    );
    assert!(
        plugin()
            .with_authorization_requirements(vec![WasmPluginResourceBinding {
                action: "share.connect\n".into(),
                ..valid.clone()
            }])
            .is_err()
    );
    let oversized = (0..=WASM_MAX_AUTHORIZATION_REQUIREMENTS)
        .map(|index| WasmPluginResourceBinding {
            json_pointer: format!("/target-{index}"),
            ..valid.clone()
        })
        .collect();
    assert!(plugin().with_authorization_requirements(oversized).is_err());
    let legacy = WasmPlugin::new_with_options(
        "example.legacy-resource-scope",
        "Legacy resource scope",
        "1.0.0",
        wasm("(module (func (export \"run\")))"),
        "run",
        WasmPluginOptions::default(),
    )
    .unwrap();
    assert!(legacy.with_authorization_requirements(vec![valid]).is_err());
}

#[test]
fn rust_sdk_minimal_guest_example_uses_the_bounded_json_abi() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let module = wasm(include_str!(
        "../../homekhelper-wasm-sdk/examples/minimal_guest.wat"
    ));
    let result = runtime
        .invoke_json_with_capabilities(
            &module,
            "run",
            br#"{"payload":"status"}"#,
            &WasmCapabilities::default(),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&result).unwrap(),
        serde_json::json!({"ok": true, "plugin_state_available": false})
    );
}

#[test]
fn bounded_guest_logging_requires_a_grant_and_rejects_invalid_buffers() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let module = wasm(
        r#"(module
          (import "homekhelper" "log"
            (func $log (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 10) "status-ready")
          (data (i32.const 100) "{\22logged\22:true}")
          (data (i32.const 128) "{\22logged\22:false}")
          (func (export "alloc") (param i32) (result i32) i32.const 32)
          (func (export "run") (param i32 i32) (result i64)
            i32.const 3 i32.const 10 i32.const 12 call $log
            i32.eqz
            if (result i64)
              i64.const 15 i64.const 32 i64.shl i64.const 100 i64.or
            else
              i64.const 16 i64.const 32 i64.shl i64.const 128 i64.or
            end))"#,
    );
    let input = br#"{"payload":"test"}"#;
    let denied = runtime
        .invoke_json_with_capabilities(&module, "run", input, &WasmCapabilities::default())
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&denied).unwrap(),
        serde_json::json!({"logged": false})
    );
    let allowed = runtime
        .invoke_json_with_capabilities(
            &module,
            "run",
            input,
            &WasmCapabilities::new([WasmCapability::Logging]),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&allowed).unwrap(),
        serde_json::json!({"logged": true})
    );

    let oversized = wasm(
        r#"(module
          (import "homekhelper" "log" (func $log (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 100) "{\22accepted\22:true}")
          (data (i32.const 128) "{\22accepted\22:false}")
          (func (export "alloc") (param i32) (result i32) i32.const 32)
          (func (export "run") (param i32 i32) (result i64)
            i32.const 3 i32.const 0 i32.const 4097 call $log
            i32.eqz
            if (result i64)
              i64.const 17 i64.const 32 i64.shl i64.const 100 i64.or
            else
              i64.const 18 i64.const 32 i64.shl i64.const 128 i64.or
            end))"#,
    );
    let rejected = runtime
        .invoke_json_with_capabilities(
            &oversized,
            "run",
            input,
            &WasmCapabilities::new([WasmCapability::Logging]),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&rejected).unwrap(),
        serde_json::json!({"accepted": false})
    );
}

#[test]
fn plugin_state_is_persistent_and_namespaced_by_plugin_operation() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let store = StateStore::open(":memory:").unwrap();
    let state = |namespace: &str| WasmPluginState {
        store: store.clone(),
        namespace: namespace.to_owned(),
        user_prefix: "user-1:".to_owned(),
        mutation_lock: Arc::new(Mutex::new(())),
        read_allowed: true,
        write_allowed: true,
        delete_allowed: true,
    };
    let capabilities = WasmCapabilities::new([WasmCapability::PluginState]);
    let set_module = wasm(
        r#"(module
          (import "homekhelper" "state_set"
            (func $set (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "name")
          (data (i32.const 16) "\22v1\22")
          (data (i32.const 64) "null")
          (func (export "alloc") (param i32) (result i32) i32.const 256)
          (func (export "run") (param i32 i32) (result i64)
            i32.const 0 i32.const 4 i32.const 16 i32.const 4 call $set
            if (result i64)
              unreachable
            else
              i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
            end))"#,
    );
    let get_module = wasm(
        r#"(module
          (import "homekhelper" "state_get"
            (func $get (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "name")
          (data (i32.const 64) "null")
          (func (export "alloc") (param i32) (result i32) i32.const 256)
          (func (export "run") (param i32 i32) (result i64)
            (local $length i32)
            i32.const 0 i32.const 4 i32.const 64 i32.const 32 call $get
            local.tee $length
            i32.const -2
            i32.eq
            if (result i64)
              i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
            else
              local.get $length
              i64.extend_i32_u
              i64.const 32
              i64.shl
              i64.const 64
              i64.or
            end))"#,
    );
    let input = br#"{}"#;
    assert_eq!(
        runtime
            .invoke_json_with_state(
                &set_module,
                "run",
                input,
                &capabilities,
                Some(state("wasm.plugin.example.one")),
            )
            .unwrap(),
        b"null"
    );
    let stored = runtime
        .invoke_json_with_state(
            &get_module,
            "run",
            input,
            &capabilities,
            Some(state("wasm.plugin.example.one")),
        )
        .unwrap();
    assert_eq!(stored, br#""v1""#);
    let isolated = runtime
        .invoke_json_with_state(
            &get_module,
            "run",
            input,
            &capabilities,
            Some(state("wasm.plugin.example.two")),
        )
        .unwrap();
    assert_eq!(isolated, b"null");
}

#[tokio::test]
async fn registered_plugin_state_is_isolated_by_authenticated_user() {
    struct AllowAll;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for AllowAll {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Ok(true)
        }
    }

    let options = || WasmPluginOptions {
        invocation_abi_version: 2,
        capabilities: WasmCapabilities::new([WasmCapability::PluginState]),
        ..WasmPluginOptions::default()
    };
    let writer = WasmPlugin::new_with_options(
        "example.user-state",
        "User state",
        "1.0.0",
        wasm(
            r#"(module
              (import "homekhelper" "state_set"
                (func $set (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "name")
              (data (i32.const 16) "\22alice\22")
              (data (i32.const 64) "null")
              (func (export "alloc") (param i32) (result i32) i32.const 256)
              (func (export "run") (param i32 i32) (result i64)
                i32.const 0 i32.const 4 i32.const 16 i32.const 7 call $set
                if (result i64)
                  unreachable
                else
                  i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
                end))"#,
        ),
        "run",
        options(),
    )
    .unwrap();
    let reader = WasmPlugin::new_with_options(
        "example.user-state",
        "User state",
        "1.0.0",
        wasm(
            r#"(module
              (import "homekhelper" "state_get"
                (func $get (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "name")
              (data (i32.const 64) "null")
              (func (export "alloc") (param i32) (result i32) i32.const 256)
              (func (export "run") (param i32 i32) (result i64)
                (local $length i32)
                i32.const 0 i32.const 4 i32.const 64 i32.const 32 call $get
                local.tee $length
                i32.const -2
                i32.eq
                if (result i64)
                  i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
                else
                  local.get $length
                  i64.extend_i32_u
                  i64.const 32
                  i64.shl
                  i64.const 64
                  i64.or
                end))"#,
        ),
        "run",
        options(),
    )
    .unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let context = homekhelper_plugin_api::PluginContext {
        events: homekhelper_events::EventBus::default(),
        state,
    };
    Plugin::init(&writer, context.clone()).await.unwrap();
    Plugin::init(&reader, context).await.unwrap();

    let mut alice = homekhelper_auth::Subject::bootstrap_admin();
    alice.id = uuid::Uuid::from_u128(1);
    let mut bob = homekhelper_auth::Subject::bootstrap_admin();
    bob.id = uuid::Uuid::from_u128(2);
    let alice_context =
        || homekhelper_plugin_api::InvocationContext::new(alice.clone(), Arc::new(AllowAll));
    let bob_context =
        || homekhelper_plugin_api::InvocationContext::new(bob.clone(), Arc::new(AllowAll));

    Plugin::invoke_with_context(&writer, "run", serde_json::json!({}), alice_context())
        .await
        .unwrap();
    let alice_value =
        Plugin::invoke_with_context(&reader, "run", serde_json::json!({}), alice_context())
            .await
            .unwrap();
    let bob_value =
        Plugin::invoke_with_context(&reader, "run", serde_json::json!({}), bob_context())
            .await
            .unwrap();
    assert_eq!(alice_value, serde_json::json!("alice"));
    assert_eq!(bob_value, serde_json::Value::Null);
}

#[tokio::test]
async fn plugin_state_host_calls_require_daemon_acl_for_plugin_and_operation() {
    struct DenyState;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for DenyState {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Ok(false)
        }
    }

    let plugin = WasmPlugin::new_with_options(
        "example.acl-state",
        "ACL state",
        "1.0.0",
        wasm(
            r#"(module
              (import "homekhelper" "state_set"
                (func $set (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "key")
              (data (i32.const 16) "value")
              (data (i32.const 64) "null")
              (func (export "alloc") (param i32) (result i32) i32.const 256)
              (func (export "run") (param i32 i32) (result i64)
                i32.const 0 i32.const 3 i32.const 16 i32.const 5 call $set
                i32.eqz
                if unreachable end
                i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or))"#,
        ),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            capabilities: WasmCapabilities::new([WasmCapability::PluginState]),
            ..WasmPluginOptions::default()
        },
    )
    .unwrap();
    let state = StateStore::open(":memory:").unwrap();
    Plugin::init(
        &plugin,
        homekhelper_plugin_api::PluginContext {
            events: homekhelper_events::EventBus::default(),
            state: state.clone(),
        },
    )
    .await
    .unwrap();
    let context = homekhelper_plugin_api::InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        Arc::new(DenyState),
    );
    let result = Plugin::invoke_with_context(&plugin, "run", serde_json::json!({}), context)
        .await
        .unwrap();
    assert_eq!(result, serde_json::Value::Null);
    assert!(
        state
            .list("wasm.plugin.example.acl-state.run")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn plugin_state_host_calls_fail_closed_without_grant_or_registered_state() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let module = wasm(
        r#"(module
          (import "homekhelper" "state_set"
            (func $set (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "x")
          (data (i32.const 8) "v")
          (func (export "run")
            i32.const 0 i32.const 1 i32.const 8 i32.const 1 call $set
            i32.const -1
            i32.ne
            if unreachable end))"#,
    );
    runtime
        .invoke_with_capabilities(&module, "run", &WasmCapabilities::default())
        .unwrap();
    runtime
        .invoke_with_capabilities(
            &module,
            "run",
            &WasmCapabilities::new([WasmCapability::PluginState]),
        )
        .unwrap();
}

#[test]
fn plugin_state_enforces_key_value_and_namespace_quotas() {
    let store = StateStore::open(":memory:").unwrap();
    let access = WasmPluginState {
        store: store.clone(),
        namespace: "wasm.plugin.quota".into(),
        user_prefix: "user-1:".into(),
        mutation_lock: Arc::new(Mutex::new(())),
        read_allowed: true,
        write_allowed: true,
        delete_allowed: true,
    };
    for index in 0..WASM_GUEST_MAX_STATE_ENTRIES {
        plugin_state_write(&access, &format!("key-{index}"), "x").unwrap();
    }
    assert!(plugin_state_write(&access, "overflow", "x").is_err());
    plugin_state_write(&access, "key-0", "updated").unwrap();
    assert!(plugin_state_write(&access, "../escape", "x").is_err());
    assert!(plugin_state_write(&access, "too-large", &"x".repeat(4097)).is_err());
    plugin_state_delete(&access, "key-1").unwrap();
    plugin_state_write(&access, "replacement", "x").unwrap();

    let full = "x".repeat(WASM_GUEST_MAX_STATE_VALUE_BYTES);
    let byte_limited = WasmPluginState {
        store: StateStore::open(":memory:").unwrap(),
        namespace: "wasm.plugin.bytes".into(),
        user_prefix: "user-1:".into(),
        mutation_lock: Arc::new(Mutex::new(())),
        read_allowed: true,
        write_allowed: true,
        delete_allowed: true,
    };
    for index in 0..WASM_GUEST_MAX_STATE_TOTAL_BYTES / WASM_GUEST_MAX_STATE_VALUE_BYTES {
        plugin_state_write(&byte_limited, &format!("chunk-{index}"), &full).unwrap();
    }
    assert!(plugin_state_write(&byte_limited, "extra", "x").is_err());
    assert_eq!(
        store.list("wasm.plugin.quota").unwrap().len(),
        WASM_GUEST_MAX_STATE_ENTRIES
    );

    let global_limit_store = StateStore::open(":memory:").unwrap();
    for index in 0..WASM_GUEST_MAX_PLUGIN_STATE_ENTRIES {
        global_limit_store
            .put(
                "wasm.plugin.global-count",
                &format!("old-user-{index}:key"),
                "x",
            )
            .unwrap();
    }
    let global_limit_access = WasmPluginState {
        store: global_limit_store,
        namespace: "wasm.plugin.global-count".into(),
        user_prefix: "new-user:".into(),
        mutation_lock: Arc::new(Mutex::new(())),
        read_allowed: true,
        write_allowed: true,
        delete_allowed: true,
    };
    assert!(plugin_state_write(&global_limit_access, "key", "x").is_err());

    let global_bytes_store = StateStore::open(":memory:").unwrap();
    for index in 0..WASM_GUEST_MAX_PLUGIN_STATE_TOTAL_BYTES / 1024 {
        global_bytes_store
            .put(
                "wasm.plugin.global-bytes",
                &format!("old-user-{}:key-{index}", index % 64),
                &"x".repeat(1024),
            )
            .unwrap();
    }
    let global_bytes_access = WasmPluginState {
        store: global_bytes_store,
        namespace: "wasm.plugin.global-bytes".into(),
        user_prefix: "new-user:".into(),
        mutation_lock: Arc::new(Mutex::new(())),
        read_allowed: true,
        write_allowed: true,
        delete_allowed: true,
    };
    assert!(plugin_state_write(&global_bytes_access, "key", "x").is_err());
}

#[test]
fn component_state_delta_is_validated_and_committed_atomically_in_its_operation_scope() {
    let store = StateStore::open(":memory:").unwrap();
    let access = WasmPluginState {
        store: store.clone(),
        namespace: "wasm.plugin.example.one.run".into(),
        user_prefix: "user-1:".into(),
        mutation_lock: Arc::new(Mutex::new(())),
        read_allowed: true,
        write_allowed: true,
        delete_allowed: true,
    };
    component_plugin_state_commit(
        &access,
        &[component_worker::PluginStateMutation {
            key: "token".into(),
            value: Some("bounded".into()),
        }],
    )
    .unwrap();
    assert_eq!(
        store.get(&access.namespace, "user-1:token").unwrap(),
        Some("bounded".into())
    );
    assert!(
        store
            .list("wasm.plugin.example.one.other")
            .unwrap()
            .is_empty()
    );

    let invalid_batch = [
        component_worker::PluginStateMutation {
            key: "safe".into(),
            value: Some("staged".into()),
        },
        component_worker::PluginStateMutation {
            key: "../escape".into(),
            value: Some("bad".into()),
        },
    ];
    assert!(component_plugin_state_commit(&access, &invalid_batch).is_err());
    assert_eq!(store.get(&access.namespace, "user-1:safe").unwrap(), None);

    let denied = WasmPluginState {
        write_allowed: false,
        ..access.clone()
    };
    assert!(
        component_plugin_state_commit(
            &denied,
            &[component_worker::PluginStateMutation {
                key: "new".into(),
                value: Some("blocked".into()),
            }]
        )
        .is_err()
    );
    assert_eq!(store.get(&access.namespace, "user-1:new").unwrap(), None);
}

#[test]
fn wasi_and_other_ambient_imports_are_rejected() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let module = wasm(
        "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)) (func (export \"run\")))",
    );
    assert!(runtime.invoke(&module, "run").is_err());
}

#[test]
fn component_binaries_require_the_selected_fixed_wit_contract() {
    let component_header = b"\0asm\x0d\0\x01\0";
    let v1 = WasmPlugin::new(
        "component.v1",
        "Component v1",
        "1.0.0",
        component_header.to_vec(),
        "run",
        WasmCapabilities::default(),
        WasmLimits::default(),
    );
    assert!(v1.is_err());

    let wrong_export = WasmPlugin::new_with_options(
        "component.export",
        "Component export",
        "1.0.0",
        component_header.to_vec(),
        "query",
        WasmPluginOptions {
            invocation_abi_version: 2,
            ..WasmPluginOptions::default()
        },
    );
    assert!(wrong_export.is_err());

    let supported = WasmPlugin::new_with_options(
        "component.v2",
        "Component v2",
        "1.0.0",
        component_header.to_vec(),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            ..WasmPluginOptions::default()
        },
    )
    .unwrap();
    assert!(supported.component_model);

    let wrong_v3_export = WasmPlugin::new_with_options(
        "component.ui.export",
        "Typed UI component",
        "1.0.0",
        component_header.to_vec(),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 3,
            ..WasmPluginOptions::default()
        },
    );
    assert!(wrong_v3_export.is_err());

    let typed_ui = WasmPlugin::new_with_options(
        "component.ui",
        "Typed UI component",
        "1.0.0",
        component_header.to_vec(),
        "run-ui",
        WasmPluginOptions {
            invocation_abi_version: 3,
            ..WasmPluginOptions::default()
        },
    )
    .unwrap();
    assert!(typed_ui.component_model);

    let component_state = WasmPlugin::new_with_options(
        "component.state",
        "Component state",
        "1.0.0",
        component_header.to_vec(),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            capabilities: WasmCapabilities::new([WasmCapability::PluginState]),
            ..WasmPluginOptions::default()
        },
    );
    assert!(component_state.unwrap().component_model);
}

#[test]
fn guest_can_negotiate_the_versioned_host_contract() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let module = wasm(
        "(module
            (import \"homekhelper\" \"host_api_version\" (func $version (result i32)))
            (func (export \"run\")
                call $version
                i32.const 1
                i32.ne
                if (loop br 0 end)))",
    );
    runtime.invoke(&module, "run").unwrap();
}

#[test]
fn json_guest_example_matches_the_bounded_operation_contract() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let module = wasm(include_str!(
        "../../homekhelper-wasm-sdk/examples/json_echo_guest.wat"
    ));
    let input = br#"{"file":"notes.txt","action":"inspect"}"#;
    let output = runtime
        .invoke_json_with_capabilities(&module, "run", input, &WasmCapabilities::default())
        .unwrap();
    assert_eq!(output, input);

    let wit = include_str!("../../homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
    assert!(wit.contains("host-api-version: func() -> s32"));
    assert!(wit.contains("capability-granted: func(capability: s32) -> s32"));
    assert!(wit.contains("invocation-abi-version: func() -> s32"));
    assert!(wit.contains("export alloc: func(size: s32) -> s32"));
    assert!(wit.contains("export run: func(input-pointer: s32, input-length: s32) -> u64"));

    let component_wit =
        include_str!("../../homekhelper-wasm-component-worker/wit/plugin-component.wit");
    assert!(component_wit.contains("world plugin {"));
    assert!(component_wit.contains("world plugin-ui {"));
    assert!(component_wit.contains("export run-ui: func(input: string) -> component-tree"));
}

#[tokio::test]
async fn signed_operation_schema_is_enforced_before_guest_execution() {
    let plugin = WasmPlugin::new_with_input_schema(
        "example.schema",
        "Schema Example",
        "1.0.0",
        wasm(include_str!(
            "../../homekhelper-wasm-sdk/examples/json_echo_guest.wat"
        )),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            ..WasmPluginOptions::default()
        },
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["enabled"],
            "properties": {"enabled": {"type": "boolean"}}
        }),
    )
    .unwrap();

    assert!(
        plugin
            .invoke("run", serde_json::json!({"enabled":"yes"}))
            .await
            .is_err()
    );
    assert!(
        plugin
            .invoke("run", serde_json::json!({"enabled":true,"extra":1}))
            .await
            .is_err()
    );
    let input = serde_json::json!({"enabled":true});
    assert_eq!(plugin.invoke("run", input.clone()).await.unwrap(), input);
    assert!(plugin.operation_input_schema("run").is_some());
}

#[tokio::test]
async fn component_input_schema_rejects_invalid_requests_before_worker_startup() {
    let plugin = WasmPlugin::new_with_input_schema(
        "component.schema",
        "Component Schema",
        "1.0.0",
        b"\0asm\x0d\0\x01\0".to_vec(),
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            ..WasmPluginOptions::default()
        },
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["query"],
            "properties": {"query": {"type": "string"}}
        }),
    )
    .unwrap();

    let error = plugin
        .invoke("run", serde_json::json!({"query": 7}))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("schema"));
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_component_client_sends_bounded_request_and_decodes_worker_response() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let path = std::env::temp_dir().join(format!(
        "homekhelper-component-client-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let worker = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let mut frame = Vec::new();
        reader.read_until(b'\n', &mut frame).await.unwrap();
        assert!(frame.len() <= component_worker::MAX_REQUEST_BYTES);
        let request: serde_json::Value = serde_json::from_slice(&frame[..frame.len() - 1]).unwrap();
        assert_eq!(request["component_base64"], "AGFzbQ0AAQA=");
        assert_eq!(request["invocation_abi_version"], 2);
        assert_eq!(request["input"], serde_json::json!({"query":"status"}));
        assert_eq!(request["fuel"], 1234);
        assert_eq!(request["max_memory_bytes"], 64 * 1024);
        assert_eq!(request["capabilities"], serde_json::json!([1, 2]));
        write
            .write_all(b"{\"result\":{\"healthy\":true},\"error\":null}\n")
            .await
            .unwrap();
    });

    let result = component_worker::invoke_at(
        &path,
        component_worker::ComponentInvocation {
            component: b"\0asm\x0d\0\x01\0",
            input: b"{\"query\":\"status\"}",
            invocation_abi_version: 2,
            fuel: 1234,
            max_memory_bytes: 64 * 1024,
            capabilities: vec![1, 2],
            plugin_state: None,
            authorization: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(result, serde_json::json!({"healthy":true}));
    worker.await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[test]
fn json_guest_rejects_oversized_input_and_output() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let module = wasm(include_str!(
        "../../homekhelper-wasm-sdk/examples/json_echo_guest.wat"
    ));
    let oversized_input = vec![b' '; WASM_MAX_INVOCATION_BYTES + 1];
    assert!(
        runtime
            .invoke_json_with_capabilities(
                &module,
                "run",
                &oversized_input,
                &WasmCapabilities::default(),
            )
            .is_err()
    );

    let oversized_output = wasm(
        "(module
            (memory (export \"memory\") 1)
            (func (export \"alloc\") (param i32) (result i32) i32.const 0)
            (func (export \"run\") (param i32 i32) (result i64)
                i64.const 281479271677952))",
    );
    assert!(
        runtime
            .invoke_json_with_capabilities(
                &oversized_output,
                "run",
                b"null",
                &WasmCapabilities::default(),
            )
            .unwrap_err()
            .to_string()
            .contains("output exceeds")
    );
}

#[test]
fn json_guest_rejects_out_of_bounds_and_non_json_results() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let out_of_bounds = wasm(
        "(module
            (memory (export \"memory\") 1)
            (func (export \"alloc\") (param i32) (result i32) i32.const 0)
            (func (export \"run\") (param i32 i32) (result i64)
                i64.const 8
                i64.const 32
                i64.shl
                i64.const 65530
                i64.or))",
    );
    assert!(
        runtime
            .invoke_json_with_capabilities(
                &out_of_bounds,
                "run",
                b"null",
                &WasmCapabilities::default(),
            )
            .unwrap_err()
            .to_string()
            .contains("outside linear memory")
    );

    let invalid_json = wasm(
        "(module
            (memory (export \"memory\") 1)
            (data (i32.const 32) \"nope\")
            (func (export \"alloc\") (param i32) (result i32) i32.const 0)
            (func (export \"run\") (param i32 i32) (result i64)
                i64.const 4
                i64.const 32
                i64.shl
                i64.const 32
                i64.or))",
    );
    assert!(
        runtime
            .invoke_json_with_capabilities(
                &invalid_json,
                "run",
                b"null",
                &WasmCapabilities::default(),
            )
            .unwrap_err()
            .to_string()
            .contains("valid JSON")
    );
}

#[test]
fn guest_cannot_change_the_signature_or_expand_the_host_contract() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let wrong_signature = wasm(
        "(module
            (import \"homekhelper\" \"host_api_version\" (func (param i32) (result i32)))
            (func (export \"run\")))",
    );
    assert!(runtime.invoke(&wrong_signature, "run").is_err());

    let undeclared_import = wasm(
        "(module
            (import \"homekhelper\" \"read_file\" (func))
            (func (export \"run\")))",
    );
    assert!(runtime.invoke(&undeclared_import, "run").is_err());
}

#[test]
fn guest_sees_only_explicitly_granted_capabilities() {
    let runtime = WasmRuntime::new(WasmLimits {
        fuel: 1_000,
        max_memory_bytes: 64 * 1024,
        ..WasmLimits::default()
    })
    .unwrap();
    let module = wasm(
        "(module
            (import \"homekhelper\" \"capability_granted\" (func $granted (param i32) (result i32)))
            (func (export \"run\")
                i32.const 1
                call $granted
                i32.eqz
                if (loop br 0 end)))",
    );
    runtime
        .invoke_with_capabilities(
            &module,
            "run",
            &WasmCapabilities::new([WasmCapability::PluginState]),
        )
        .unwrap();
    assert!(runtime.invoke(&module, "run").is_err());
}

#[test]
fn unknown_capability_codes_are_denied() {
    let runtime = WasmRuntime::new(WasmLimits {
        fuel: 1_000,
        max_memory_bytes: 64 * 1024,
        ..WasmLimits::default()
    })
    .unwrap();
    let module = wasm(
        "(module
            (import \"homekhelper\" \"capability_granted\" (func $granted (param i32) (result i32)))
            (func (export \"run\")
                i32.const 999
                call $granted
                i32.eqz
                if (loop br 0 end)))",
    );
    assert!(
        runtime
            .invoke_with_capabilities(
                &module,
                "run",
                &WasmCapabilities::new([WasmCapability::Notifications]),
            )
            .is_err()
    );
}

#[test]
fn reserved_notification_grant_stays_manifest_compatible_but_is_not_advertised() {
    let runtime = WasmRuntime::new(WasmLimits {
        fuel: 1_000,
        max_memory_bytes: 64 * 1024,
        ..WasmLimits::default()
    })
    .unwrap();
    let module = wasm(
        "(module
            (import \"homekhelper\" \"capability_granted\" (func $granted (param i32) (result i32)))
            (func (export \"run\")
                i32.const 2
                call $granted
                if (loop br 0 end)))",
    );

    // Existing signed manifests containing this recognized grant still load; until the
    // host has a real notification operation, guest discovery must fail closed.
    runtime
        .invoke_with_capabilities(
            &module,
            "run",
            &WasmCapabilities::new([WasmCapability::Notifications]),
        )
        .expect("reserved notification capability is not advertised to the guest");
}

#[test]
fn runaway_guest_code_exhausts_fuel() {
    let runtime = WasmRuntime::new(WasmLimits {
        fuel: 1_000,
        max_memory_bytes: 64 * 1024,
        ..WasmLimits::default()
    })
    .unwrap();
    let module = wasm("(module (func (export \"run\") (loop br 0)))");
    assert!(runtime.invoke(&module, "run").is_err());
}

#[test]
fn runtime_rejects_too_small_memory_limit() {
    assert!(
        WasmRuntime::new(WasmLimits {
            fuel: 1,
            max_memory_bytes: 1024,
            ..WasmLimits::default()
        })
        .is_err()
    );
}

#[test]
fn runtime_rejects_memory_and_module_limits_above_process_budget() {
    assert!(
        WasmRuntime::new(WasmLimits {
            max_memory_bytes: WASM_MAX_MEMORY_BYTES + 1,
            ..WasmLimits::default()
        })
        .is_err()
    );
    assert!(
        WasmRuntime::new(WasmLimits {
            max_module_bytes: WASM_MAX_MODULE_BYTES + 1,
            ..WasmLimits::default()
        })
        .is_err()
    );
}

#[test]
fn guest_memory_cannot_exceed_the_configured_limit() {
    let runtime = WasmRuntime::new(WasmLimits {
        fuel: 1_000,
        max_memory_bytes: 64 * 1024,
        ..WasmLimits::default()
    })
    .unwrap();
    let module = wasm("(module (memory 2) (func (export \"run\")))");
    assert!(runtime.invoke(&module, "run").is_err());
}

#[test]
fn guest_cannot_multiply_memory_budget_with_multiple_memories() {
    let runtime = WasmRuntime::new(WasmLimits {
        max_memory_bytes: 2 * 64 * 1024,
        ..WasmLimits::default()
    })
    .unwrap();
    let module = wasm(
        "(module
            (memory 1)
            (memory 1)
            (func (export \"run\")))",
    );
    assert!(runtime.invoke(&module, "run").is_err());
}

#[test]
fn guest_tables_are_bounded_in_count_and_size() {
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let multiple_tables = wasm(
        "(module
            (table 1 funcref)
            (table 1 funcref)
            (func (export \"run\")))",
    );
    assert!(runtime.invoke(&multiple_tables, "run").is_err());

    let oversized_table = wasm(
        "(module
            (table 10001 funcref)
            (func (export \"run\")))",
    );
    assert!(runtime.invoke(&oversized_table, "run").is_err());
}

#[test]
fn oversized_modules_are_rejected_before_parsing() {
    let runtime = WasmRuntime::new(WasmLimits {
        max_module_bytes: 8,
        ..WasmLimits::default()
    })
    .unwrap();
    assert!(runtime.invoke(&[0; 9], "run").is_err());
}

#[tokio::test]
async fn plugin_adapter_is_lazy_and_runs_only_its_declared_operation() {
    let module = wasm(
        "(module
            (memory (export \"memory\") 1)
            (func (export \"alloc\") (param i32) (result i32) i32.const 32)
            (func (export \"run\") (param $pointer i32) (param $length i32) (result i64)
                local.get $length
                i64.extend_i32_u
                i64.const 32
                i64.shl
                local.get $pointer
                i64.extend_i32_u
                i64.or))",
    );
    let plugin = WasmPlugin::new_with_options(
        "example.wasm",
        "Example WASM",
        "1.0.0",
        module,
        "run",
        WasmPluginOptions {
            invocation_abi_version: 2,
            ..WasmPluginOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(plugin.metadata().tier, PluginTier::Wasm));
    assert_eq!(plugin.operations()[0].id, "run");
    assert_eq!(
        plugin.operations()[0].input_example,
        serde_json::json!({"payload":""})
    );
    let input = serde_json::json!({"message":"hello from the host"});
    assert_eq!(plugin.invoke("run", input.clone()).await.unwrap(), input);
    assert!(
        plugin
            .invoke("other", serde_json::Value::Null)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn legacy_v1_plugin_contract_remains_available() {
    let plugin = WasmPlugin::new(
        "legacy.wasm",
        "Legacy WASM",
        "1.0.0",
        wasm("(module (func (export \"run\")))"),
        "run",
        WasmCapabilities::default(),
        WasmLimits::default(),
    )
    .unwrap();
    assert!(plugin.operations()[0].input_example.is_null());
    assert_eq!(
        plugin.invoke("run", serde_json::Value::Null).await.unwrap(),
        serde_json::json!({"status":"completed"})
    );
    assert!(
        plugin
            .invoke("run", serde_json::json!({"payload":"not supported"}))
            .await
            .is_err()
    );
}

#[test]
fn plugin_adapter_rejects_unbounded_display_metadata() {
    let module = wasm("(module (func (export \"run\")))");
    assert!(
        WasmPlugin::new(
            "example.wasm",
            "n".repeat(129),
            "1.0.0",
            module.clone(),
            "run",
            WasmCapabilities::default(),
            WasmLimits::default(),
        )
        .is_err()
    );
    assert!(
        WasmPlugin::new(
            "example.wasm",
            "Example",
            "v".repeat(65),
            module,
            "run",
            WasmCapabilities::default(),
            WasmLimits::default(),
        )
        .is_err()
    );
    assert!(
        WasmPlugin::new(
            "example.wasm",
            "Example",
            "not-semver",
            wasm("(module (func (export \"run\")))"),
            "run",
            WasmCapabilities::default(),
            WasmLimits::default(),
        )
        .is_err()
    );
    assert!(
        WasmPlugin::new(
            "example.wasm",
            "Example",
            "1.0.0",
            wasm("(module (func (export \"run\")))"),
            "run/path",
            WasmCapabilities::default(),
            WasmLimits::default(),
        )
        .is_err()
    );
}

#[test]
fn example_wasm_rust_v2_manifest_and_dist_roundtrip() {
    let example_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/wasm-rust-v2");
    let manifest_raw = std::fs::read_to_string(example_dir.join("plugin.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest["id"], "example.wasm-rust-v2-notes");
    assert_eq!(manifest["kind"], "wasm");
    assert_eq!(manifest["export"], "run");
    assert_eq!(manifest["invocation_abi_version"], 2);

    let wasm_path = std::env::var_os("HOMEKHELPER_EXAMPLE_WASM_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| example_dir.join("dist/homekhelper_wasm_rust_v2_example.wasm"));
    if !wasm_path.exists() {
        return;
    }

    let bytes = std::fs::read(&wasm_path).unwrap();
    let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
    let store = StateStore::open(":memory:").unwrap();
    let make_state = || WasmPluginState {
        store: store.clone(),
        namespace: "example.wasm-rust-v2-notes".to_owned(),
        user_prefix: "user-1:".to_owned(),
        mutation_lock: Arc::new(Mutex::new(())),
        read_allowed: true,
        write_allowed: true,
        delete_allowed: true,
    };
    let capabilities =
        WasmCapabilities::new([WasmCapability::PluginState, WasmCapability::Logging]);

    let first = runtime
        .invoke_json_with_state(
            &bytes,
            "run",
            br#"{"key":"greeting","note":"hello from wasm"}"#,
            &capabilities,
            Some(make_state()),
        )
        .unwrap();
    let first_json: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(first_json["key"], "greeting");
    assert_eq!(first_json["note"], "hello from wasm");
    assert!(first_json["previous"].is_null());
    assert_eq!(first_json["state_enabled"], true);

    let second = runtime
        .invoke_json_with_state(
            &bytes,
            "run",
            br#"{"key":"greeting","note":"updated"}"#,
            &capabilities,
            Some(make_state()),
        )
        .unwrap();
    let second_json: serde_json::Value = serde_json::from_slice(&second).unwrap();
    assert_eq!(second_json["previous"], "hello from wasm");
    assert_eq!(second_json["note"], "updated");
}
