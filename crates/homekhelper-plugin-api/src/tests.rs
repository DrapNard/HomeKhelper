use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

static V2_INVOKE_CALLS: AtomicUsize = AtomicUsize::new(0);

struct RustSdkEcho;

impl RustNativePluginV1 for RustSdkEcho {
    const ID: &'static str = "example.rust-echo";
    const NAME: &'static str = "Rust SDK Echo";
    const VERSION: &'static str = "1.0.0";

    fn invoke(operation: &str, payload: &[u8], output: &mut [u8]) -> NativePluginOutputV1 {
        if operation != "echo" || payload.len() > output.len() {
            return NativePluginOutputV1 {
                status: 1,
                payload_len: 0,
            };
        }
        output[..payload.len()].copy_from_slice(payload);
        NativePluginOutputV1 {
            status: 0,
            payload_len: payload.len(),
        }
    }
}

crate::export_native_plugin_v1!(RustSdkEcho);

unsafe extern "C" fn lifecycle_success() -> i32 {
    0
}

unsafe extern "C" fn operation_success(
    _: *const NativePluginRequestV1,
    response: *mut NativePluginResponseV1,
    _: *mut u8,
    _: usize,
) -> i32 {
    // SAFETY: the test passes a valid response pointer for the callback duration.
    unsafe {
        (*response).struct_size = std::mem::size_of::<NativePluginResponseV1>() as u32;
        (*response).status = 0;
        (*response).payload_len = 2;
    }
    0
}

unsafe extern "C" fn operation_v2_counted(
    _: *const NativePluginHostFunctionsV1,
    _: *const NativePluginRequestV1,
    _: *mut NativePluginResponseV1,
    _: *mut u8,
    _: usize,
) -> i32 {
    V2_INVOKE_CALLS.fetch_add(1, Ordering::SeqCst);
    0
}

unsafe extern "C" fn operation_v3_counted(
    _: *const NativePluginHostFunctionsV2,
    _: *const NativePluginRequestV1,
    _: *mut NativePluginResponseV1,
    _: *mut u8,
    _: usize,
) -> i32 {
    V2_INVOKE_CALLS.fetch_add(1, Ordering::SeqCst);
    0
}

fn descriptor() -> NativePluginDescriptorV1 {
    NativePluginDescriptorV1 {
        abi_version: NATIVE_PLUGIN_ABI_V1,
        struct_size: std::mem::size_of::<NativePluginDescriptorV1>() as u32,
        id: NativeAbiString::from_static("storage.zfs"),
        name: NativeAbiString::from_static("ZFS Storage"),
        version: NativeAbiString::from_static("1.0.0"),
        lifecycle: NativePluginLifecycleV1 {
            init: Some(lifecycle_success),
            start: Some(lifecycle_success),
            stop: Some(lifecycle_success),
        },
    }
}

#[test]
fn native_abi_helpers_keep_borrowed_views_and_initialize_exact_sizes() {
    assert_eq!(NATIVE_PLUGIN_CALLBACK_OK_V1, 0);
    assert_ne!(
        NATIVE_PLUGIN_CALLBACK_ERROR_V1,
        NATIVE_PLUGIN_CALLBACK_OK_V1
    );
    assert_ne!(
        NATIVE_PLUGIN_CALLBACK_PANIC_V1,
        NATIVE_PLUGIN_CALLBACK_OK_V1
    );

    let operation = String::from("status");
    let payload = [1_u8, 2, 3];
    let request = NativePluginRequestV1::new(&operation, &payload);
    assert_eq!(
        request.struct_size as usize,
        std::mem::size_of_val(&request)
    );
    assert_eq!(request.operation.ptr, operation.as_ptr());
    assert_eq!(request.operation.len, operation.len());
    assert_eq!(request.payload.ptr, payload.as_ptr());
    assert_eq!(request.payload.len, payload.len());

    let response = NativePluginResponseV1::new();
    assert_eq!(
        response.struct_size as usize,
        std::mem::size_of_val(&response)
    );
    assert_eq!(response.status, 0);
    assert_eq!(response.payload_len, 0);
    assert_eq!(
        NativePluginResponseV1::default().struct_size,
        response.struct_size
    );
}

#[test]
fn native_descriptor_uses_a_validated_c_abi() {
    let descriptor = descriptor();
    // SAFETY: the descriptor and its static strings remain valid for this call.
    let parsed = unsafe { validate_native_plugin_descriptor_v1(&descriptor) }.unwrap();
    assert_eq!(parsed.id, "storage.zfs");
    assert_eq!(parsed.version, "1.0.0");
}

#[test]
fn rust_sdk_macro_exports_v1_descriptor_and_bounded_operation_wrapper() {
    // SAFETY: the SDK macro returns static descriptors owned by this test library.
    let descriptor =
        unsafe { validate_native_plugin_descriptor_v1(homekhelper_plugin_descriptor_v1()) }
            .unwrap();
    assert_eq!(descriptor.id, "example.rust-echo");
    assert_eq!(descriptor.name, "Rust SDK Echo");
    assert_eq!(descriptor.version, "1.0.0");
    // SAFETY: the descriptor's lifecycle callbacks point into the loaded test library and
    // have the exact no-argument v1 ABI validated above.
    assert_eq!(unsafe { descriptor.lifecycle.init.unwrap()() }, 0);
    // SAFETY: same validated callback table and lifetime as the init callback above.
    assert_eq!(unsafe { descriptor.lifecycle.start.unwrap()() }, 0);
    // SAFETY: same validated callback table and lifetime as the init callback above.
    assert_eq!(unsafe { descriptor.lifecycle.stop.unwrap()() }, 0);

    // SAFETY: the operations table is static and exported by the SDK macro.
    let operations =
        unsafe { validate_native_plugin_operations_v1(homekhelper_plugin_operations_v1()) }
            .unwrap();
    let operation = b"echo";
    let payload = b"safe-rust-wrapper";
    let request = NativePluginRequestV1 {
        struct_size: std::mem::size_of::<NativePluginRequestV1>() as u32,
        operation: NativeAbiString {
            ptr: operation.as_ptr(),
            len: operation.len(),
        },
        payload: NativeAbiBytes {
            ptr: payload.as_ptr(),
            len: payload.len(),
        },
    };
    let mut response = NativePluginResponseV1 {
        struct_size: std::mem::size_of::<NativePluginResponseV1>() as u32,
        status: -1,
        payload_len: 0,
    };
    let mut output = [0; 32];
    // SAFETY: all pointers reference correctly sized, live buffers for this call.
    let status =
        unsafe { (operations.invoke)(&request, &mut response, output.as_mut_ptr(), output.len()) };
    assert_eq!(status, 0);
    assert_eq!(response.status, 0);
    assert_eq!(&output[..response.payload_len], payload);

    let mut invalid_request = request;
    invalid_request.operation = NativeAbiString {
        ptr: std::ptr::null(),
        len: operation.len(),
    };
    // SAFETY: the request/response objects are valid; the null text is intentionally invalid.
    let status = unsafe {
        (operations.invoke)(
            &invalid_request,
            &mut response,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_ne!(status, 0);

    let mut invalid_request = request;
    invalid_request.struct_size -= 1;
    // SAFETY: request/response objects remain valid; only the declared ABI size is invalid.
    let status = unsafe {
        (operations.invoke)(
            &invalid_request,
            &mut response,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_ne!(status, 0);

    let mut invalid_request = request;
    invalid_request.payload.len = MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1;
    // SAFETY: the wrapper rejects the excessive length before dereferencing the payload.
    let status = unsafe {
        (operations.invoke)(
            &invalid_request,
            &mut response,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_ne!(status, 0);

    // SAFETY: all call pointers are live; the output capacity exceeds the ABI cap and is
    // rejected before the output pointer is dereferenced.
    let status = unsafe {
        (operations.invoke)(
            &request,
            &mut response,
            output.as_mut_ptr(),
            MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1,
        )
    };
    assert_ne!(status, 0);
}

#[test]
fn native_descriptor_rejects_abi_mismatch_and_invalid_ids() {
    let mut incompatible = descriptor();
    incompatible.abi_version += 1;
    // SAFETY: the local descriptor remains valid for this call.
    assert!(unsafe { validate_native_plugin_descriptor_v1(&incompatible) }.is_err());

    let mut invalid_id = descriptor();
    invalid_id.id = NativeAbiString::from_static("../../unsafe");
    // SAFETY: the local descriptor remains valid for this call.
    assert!(unsafe { validate_native_plugin_descriptor_v1(&invalid_id) }.is_err());
}

#[test]
fn native_descriptor_rejects_null_and_oversized_strings() {
    // SAFETY: the function explicitly supports a null pointer to test rejection.
    assert!(unsafe { validate_native_plugin_descriptor_v1(std::ptr::null()) }.is_err());

    let mut null_empty = descriptor();
    null_empty.name = NativeAbiString {
        ptr: std::ptr::null(),
        len: 0,
    };
    // SAFETY: all non-null fields point to valid static/local memory; the malformed
    // null/empty ABI string must be rejected before constructing a Rust slice.
    assert!(unsafe { validate_native_plugin_descriptor_v1(&null_empty) }.is_err());

    let mut oversized = descriptor();
    oversized.name = NativeAbiString {
        ptr: b"x".as_ptr(),
        len: MAX_NATIVE_ABI_STRING_BYTES + 1,
    };
    // SAFETY: the local descriptor remains valid for this call.
    assert!(unsafe { validate_native_plugin_descriptor_v1(&oversized) }.is_err());
}

#[test]
fn native_descriptor_requires_a_complete_lifecycle_table() {
    let mut descriptor = descriptor();
    descriptor.lifecycle.stop = None;
    // SAFETY: the local descriptor remains valid for this call.
    assert!(unsafe { validate_native_plugin_descriptor_v1(&descriptor) }.is_err());
}

#[test]
fn native_operation_table_requires_an_exact_c_layout() {
    let table = NativePluginOperationsV1 {
        abi_version: NATIVE_PLUGIN_ABI_V1,
        struct_size: std::mem::size_of::<NativePluginOperationsV1>() as u32,
        invoke: Some(operation_success),
    };
    // SAFETY: this local table remains valid for the validation call.
    assert!(unsafe { validate_native_plugin_operations_v1(&table) }.is_ok());

    let incompatible = NativePluginOperationsV1 {
        abi_version: NATIVE_PLUGIN_ABI_V1 + 1,
        ..table
    };
    // SAFETY: this local table remains valid for the validation call.
    assert!(unsafe { validate_native_plugin_operations_v1(&incompatible) }.is_err());

    let incomplete = NativePluginOperationsV1 {
        invoke: None,
        ..table
    };
    // SAFETY: this local table remains valid for the validation call.
    assert!(unsafe { validate_native_plugin_operations_v1(&incomplete) }.is_err());
}

#[test]
fn native_v2_abi_mismatch_is_rejected_before_invoke() {
    V2_INVOKE_CALLS.store(0, Ordering::SeqCst);
    let table = NativePluginOperationsV2 {
        abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V2 + 1,
        struct_size: std::mem::size_of::<NativePluginOperationsV2>() as u32,
        invoke: Some(operation_v2_counted),
    };
    // SAFETY: the local table is readable for the validator call.
    assert!(unsafe { validate_native_plugin_operations_v2(&table) }.is_err());
    assert_eq!(V2_INVOKE_CALLS.load(Ordering::SeqCst), 0);

    let valid = NativePluginOperationsV2 {
        abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V2,
        ..table
    };
    // SAFETY: the local table is readable for the validator call.
    let validated = unsafe { validate_native_plugin_operations_v2(&valid) }.unwrap();
    // SAFETY: callback is a test function and the arguments match its contract.
    unsafe {
        (validated.invoke)(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        );
    }
    assert_eq!(V2_INVOKE_CALLS.load(Ordering::SeqCst), 1);
}

#[test]
fn native_v3_operation_table_checks_version_size_and_entrypoint() {
    let valid = NativePluginOperationsV3 {
        abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V3,
        struct_size: std::mem::size_of::<NativePluginOperationsV3>() as u32,
        invoke: Some(operation_v3_counted),
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_operations_v3(&valid) }.is_ok());

    let wrong_version = NativePluginOperationsV3 {
        abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V3 + 1,
        ..valid
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_operations_v3(&wrong_version) }.is_err());

    let wrong_size = NativePluginOperationsV3 {
        struct_size: valid.struct_size - 1,
        ..valid
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_operations_v3(&wrong_size) }.is_err());

    let missing_entrypoint = NativePluginOperationsV3 {
        invoke: None,
        ..valid
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_operations_v3(&missing_entrypoint) }.is_err());
}

#[test]
fn host_function_table_requires_matching_version_size_and_callbacks() {
    let valid = NativePluginHostFunctionsV1 {
        abi_version: NATIVE_PLUGIN_HOST_ABI_V1,
        struct_size: std::mem::size_of::<NativePluginHostFunctionsV1>() as u32,
        log: Some(native_test_host_log),
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v1(&valid) }.is_ok());
    let wrong_version = NativePluginHostFunctionsV1 {
        abi_version: NATIVE_PLUGIN_HOST_ABI_V1 + 1,
        ..valid
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v1(&wrong_version) }.is_err());
    let missing_callback = NativePluginHostFunctionsV1 { log: None, ..valid };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v1(&missing_callback) }.is_err());
}

#[test]
fn native_v3_host_table_negotiates_known_capabilities_and_rejects_mismatch() {
    let valid = NativePluginHostFunctionsV2 {
        abi_version: NATIVE_PLUGIN_HOST_ABI_V2,
        struct_size: std::mem::size_of::<NativePluginHostFunctionsV2>() as u32,
        capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME,
        log: Some(native_test_host_log),
        unix_time_ms: Some(native_test_unix_time_ms),
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v2(&valid) }.is_ok());

    let missing_time = NativePluginHostFunctionsV2 {
        capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG,
        unix_time_ms: None,
        ..valid
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v2(&missing_time) }.is_ok());

    let unknown_capability = NativePluginHostFunctionsV2 {
        capabilities: valid.capabilities | (1 << 63),
        ..valid
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v2(&unknown_capability) }.is_err());

    let inconsistent = NativePluginHostFunctionsV2 {
        unix_time_ms: None,
        ..valid
    };
    // SAFETY: local table is readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v2(&inconsistent) }.is_err());
}

#[test]
fn native_v3_policy_table_allows_only_explicit_optional_host_services() {
    let authorization = NativePluginAuthorizationTableV1 {
        abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
        struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
        decision_count: 0,
        decisions: std::ptr::null(),
    };
    let auth_only = NativePluginHostFunctionsV3 {
        abi_version: NATIVE_PLUGIN_HOST_ABI_V3,
        struct_size: std::mem::size_of::<NativePluginHostFunctionsV3>() as u32,
        capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS,
        log: None,
        unix_time_ms: None,
        authorization: &authorization,
    };
    // SAFETY: both tables remain readable for the synchronous validation and wrapper.
    let host = unsafe { NativePluginHostApiV3::from_abi(&auth_only) }.unwrap();
    assert!(!host.supports_log());
    assert!(!host.supports_unix_time());
    assert!(host.log(NativePluginLogLevel::Info, "not granted").is_err());
    assert!(host.unix_time_ms().is_err());

    let undeclared_callback = NativePluginHostFunctionsV3 {
        log: Some(native_test_host_log),
        ..auth_only
    };
    // SAFETY: local tables remain readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v3(&undeclared_callback) }.is_err());

    let unknown_capability = NativePluginHostFunctionsV3 {
        capabilities: auth_only.capabilities | (1 << 63),
        ..auth_only
    };
    // SAFETY: local tables remain readable during validation.
    assert!(unsafe { validate_native_plugin_host_functions_v3(&unknown_capability) }.is_err());
}

unsafe extern "C" fn native_test_unix_time_ms(output: *mut u64) -> i32 {
    if output.is_null() {
        return -1;
    }
    // SAFETY: the caller provides a writable u64 for this synchronous test callback.
    unsafe { *output = 123 };
    0
}

unsafe extern "C" fn native_test_host_log(_: u32, _: *const u8, _: usize) -> i32 {
    0
}

#[test]
fn native_operation_response_stays_within_host_buffer() {
    let valid = NativePluginResponseV1 {
        struct_size: std::mem::size_of::<NativePluginResponseV1>() as u32,
        status: 0,
        payload_len: 2,
    };
    assert_eq!(validate_native_plugin_response_v1(valid, 2).unwrap(), 2);
    assert!(validate_native_plugin_response_v1(valid, 1).is_err());
    assert!(
        validate_native_plugin_response_v1(
            NativePluginResponseV1 {
                struct_size: 0,
                ..valid
            },
            2,
        )
        .is_err()
    );
}

#[test]
fn native_json_helpers_round_trip_typed_payloads_within_abi_bounds() {
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Request {
        enabled: bool,
        retries: u32,
    }

    let request: Request = decode_native_json_input(br#"{"enabled":true,"retries":3}"#)
        .expect("decode bounded typed request");
    assert_eq!(
        request,
        Request {
            enabled: true,
            retries: 3,
        }
    );

    let mut output = [0_u8; 64];
    let length = encode_native_json_output(&request, &mut output).unwrap();
    assert_eq!(&output[..length], br#"{"enabled":true,"retries":3}"#);
}

#[test]
fn native_json_operation_helper_runs_typed_handler_within_abi_bounds() {
    #[derive(Deserialize)]
    struct Request {
        value: u32,
    }

    #[derive(Serialize)]
    struct Response {
        doubled: u32,
    }

    let mut output = [0_u8; 32];
    let length =
        invoke_native_json::<Request, Response, _>(br#"{"value":21}"#, &mut output, |request| {
            Ok(Response {
                doubled: request.value * 2,
            })
        })
        .expect("typed native operation should succeed");
    assert_eq!(&output[..length], br#"{"doubled":42}"#);

    let mut short_output = [0_u8; 4];
    assert!(
        invoke_native_json::<Request, Response, _>(
            br#"{"value":21}"#,
            &mut short_output,
            |request| Ok(Response {
                doubled: request.value * 2,
            }),
        )
        .is_err()
    );

    assert!(
        invoke_native_json::<Request, Response, _>(b"invalid", &mut output, |_request| Ok(
            Response { doubled: 0 }
        ),)
        .is_err()
    );
}

#[test]
fn native_json_helpers_reject_invalid_or_oversized_input_and_output() {
    #[derive(Deserialize)]
    struct Request {
        _value: String,
    }

    assert!(decode_native_json_input::<Request>(b"not json").is_err());
    let oversized_input = vec![b' '; MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1];
    assert!(decode_native_json_input::<serde_json::Value>(&oversized_input).is_err());

    let mut too_small = [0_u8; 4];
    assert!(encode_native_json_output(&"response", &mut too_small).is_err());

    let large_response = "x".repeat(MAX_NATIVE_PLUGIN_OPERATION_BYTES);
    let mut maximum_output = vec![0_u8; MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1];
    assert!(encode_native_json_output(&large_response, &mut maximum_output).is_err());
}

#[test]
fn metadata_exposes_package_and_host_api_versions_separately() {
    let metadata = PluginMetadata {
        id: "example.plugin".into(),
        name: "Example".into(),
        version: "2.4.1".into(),
        plugin_api_version: PLUGIN_API_VERSION,
        tier: PluginTier::CompileTime,
        platforms: vec!["linux".into()],
    };
    let value = serde_json::to_value(metadata).unwrap();
    assert_eq!(value["version"], "2.4.1");
    assert_eq!(value["plugin_api_version"], PLUGIN_API_VERSION);
}

#[test]
fn package_versions_require_unambiguous_semver() {
    for version in ["0.0.1", "1.2.3-alpha.1", "1.2.3+build.42"] {
        assert!(
            validate_plugin_package_version(version).is_ok(),
            "{version}"
        );
    }
    for version in ["1", "1.2", "01.2.3", "1.2.3-", "1.2.3+bad space"] {
        assert!(
            validate_plugin_package_version(version).is_err(),
            "{version}"
        );
    }
}

#[test]
fn declared_operation_schema_accepts_valid_json_and_rejects_adversarial_inputs() {
    let schema = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "enabled"],
        "properties": {
            "name": {"type": "string"},
            "enabled": {"type": "boolean"},
            "attempts": {"type": "integer"},
            "labels": {"type": "array", "items": {"type": "string"}}
        }
    });
    validate_operation_input_schema(&schema).unwrap();
    validate_operation_input(
        &schema,
        &serde_json::json!({"name":"guest","enabled":true,"attempts":3,"labels":["one"]}),
    )
    .unwrap();
    for input in [
        serde_json::json!({"name":"guest"}),
        serde_json::json!({"name":"guest","enabled":"true"}),
        serde_json::json!({"name":"guest","enabled":true,"extra":1}),
        serde_json::json!({"name":"guest","enabled":true,"labels":"not-an-array"}),
    ] {
        assert!(
            validate_operation_input(&schema, &input).is_err(),
            "{input}"
        );
    }
}

#[test]
fn declared_integer_formats_enforce_signedness_and_wit_widths() {
    let schema = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "signed": {"type": "integer", "format": "int8"},
            "unsigned": {"type": "integer", "format": "uint32"},
            "wide": {"type": "integer", "format": "uint64"},
            "default_signed": {"type": "integer"}
        }
    });
    validate_operation_input_schema(&schema).unwrap();
    for input in [
        serde_json::json!({"signed": -128, "unsigned": 0, "wide": u64::MAX}),
        serde_json::json!({"signed": 127, "unsigned": 4_294_967_295u64, "wide": 9}),
    ] {
        validate_operation_input(&schema, &input).unwrap();
    }
    for input in [
        serde_json::json!({"signed": -129}),
        serde_json::json!({"signed": 128}),
        serde_json::json!({"unsigned": -1}),
        serde_json::json!({"unsigned": 4_294_967_296u64}),
        serde_json::json!({"wide": -1}),
        serde_json::json!({"default_signed": 9_223_372_036_854_775_808u64}),
    ] {
        assert!(
            validate_operation_input(&schema, &input).is_err(),
            "{input}"
        );
    }
    let invalid_format = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {"name": {"type": "string", "format": "int32"}}
    });
    assert!(validate_operation_input_schema(&invalid_format).is_err());
}

#[test]
fn declared_float32_format_rejects_values_outside_the_wit_range() {
    let schema = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "value": {"type": "number", "format": "float32"}
        }
    });
    validate_operation_input_schema(&schema).unwrap();
    validate_operation_input(&schema, &serde_json::json!({"value": f32::MAX})).unwrap();
    validate_operation_input(&schema, &serde_json::json!({"value": -f32::MAX})).unwrap();
    assert!(validate_operation_input(&schema, &serde_json::json!({"value": 3.5e38})).is_err());
    assert!(
        validate_operation_input_schema(&serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"value": {"type": "number", "format": "float16"}}
        }))
        .is_err()
    );
}

#[test]
fn declared_operation_schema_validates_bounded_nested_objects() {
    let schema = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["endpoint"],
        "properties": {
            "endpoint": {
                "type": "object",
                "additionalProperties": false,
                "required": ["host"],
                "properties": {
                    "host": {"type": "string"},
                    "port": {"type": "integer"}
                }
            }
        }
    });
    validate_operation_input_schema(&schema).unwrap();
    validate_operation_input(
        &schema,
        &serde_json::json!({"endpoint":{"host":"node.local","port":443}}),
    )
    .unwrap();
    for input in [
        serde_json::json!({}),
        serde_json::json!({"endpoint":{"port":443}}),
        serde_json::json!({"endpoint":{"host":"node.local","unknown":true}}),
        serde_json::json!({"endpoint":{"host":false}}),
    ] {
        assert!(
            validate_operation_input(&schema, &input).is_err(),
            "{input}"
        );
    }
    let open_nested_object = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "endpoint": {
                "type": "object",
                "properties": {"host": {"type": "string"}}
            }
        }
    });
    assert!(validate_operation_input_schema(&open_nested_object).is_err());
}

#[test]
fn declared_operation_schema_enforces_shared_nested_object_limits() {
    fn nested_schema(depth: usize) -> serde_json::Value {
        if depth == 0 {
            serde_json::json!({"type":"string"})
        } else {
            serde_json::json!({
                "type":"object",
                "additionalProperties":false,
                "required":["child"],
                "properties":{"child":nested_schema(depth - 1)}
            })
        }
    }

    let schema_at_depth = |depth| {
        serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "required":["nested"],
            "properties":{"nested":nested_schema(depth)}
        })
    };
    validate_operation_input_schema(&schema_at_depth(MAX_OPERATION_INPUT_OBJECT_DEPTH)).unwrap();
    assert!(
        validate_operation_input_schema(&schema_at_depth(MAX_OPERATION_INPUT_OBJECT_DEPTH + 1))
            .is_err()
    );

    let too_many_properties = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "properties": (0..=MAX_OPERATION_INPUT_OBJECT_PROPERTIES)
            .map(|index| (format!("field_{index}"), serde_json::json!({"type":"string"})))
            .collect::<serde_json::Map<_, _>>()
    });
    assert!(validate_operation_input_schema(&too_many_properties).is_err());
}

#[test]
fn declared_operation_string_enum_is_bounded_and_rejects_unknown_values() {
    let schema = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "required":["mode"],
        "properties":{"mode":{"type":"string","enum":["read-only","read-write"]}}
    });
    validate_operation_input_schema(&schema).unwrap();
    validate_operation_input(&schema, &serde_json::json!({"mode":"read-only"})).unwrap();
    assert!(validate_operation_input(&schema, &serde_json::json!({"mode":"root"})).is_err());
    for values in [
        serde_json::json!([]),
        serde_json::json!(["same", "same"]),
        serde_json::json!(["x".repeat(129)]),
        serde_json::json!((0..33).map(|i| format!("v{i}")).collect::<Vec<_>>()),
        serde_json::json!(["string", 1]),
    ] {
        let schema = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{"mode":{"type":"string","enum":values}}
        });
        assert!(
            validate_operation_input_schema(&schema).is_err(),
            "{schema}"
        );
    }
    let invalid = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "properties":{"mode":{"type":"integer","enum":["one"]}}
    });
    assert!(validate_operation_input_schema(&invalid).is_err());
}

#[test]
fn declared_operation_schema_rejects_open_or_unbounded_schema_constructs() {
    for schema in [
        serde_json::json!({"type":"object","properties":{},"additionalProperties":true}),
        serde_json::json!({"type":"object","properties":{"nested":{"type":"object"}},"additionalProperties":false}),
        serde_json::json!({"type":"object","properties":{"text":{"type":"string","pattern":".*"}},"additionalProperties":false}),
        serde_json::json!({"type":"object","properties":{},"additionalProperties":false,"$ref":"#/definitions/anything"}),
    ] {
        assert!(
            validate_operation_input_schema(&schema).is_err(),
            "{schema}"
        );
    }
}

#[test]
fn declared_operation_schema_bounds_strings_arrays_and_schema_size() {
    let schema = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "properties":{
            "text":{"type":"string"},
            "items":{"type":"array","items":{"type":"integer"}}
        }
    });
    assert!(
        validate_operation_input(&schema, &serde_json::json!({"text":"x".repeat(65_537)})).is_err()
    );
    assert!(
        validate_operation_input(&schema, &serde_json::json!({"items":vec![1; 4097]})).is_err()
    );

    let oversized_schema = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "properties":{"x":{"type":"string","description":"x".repeat(65_537)}}
    });
    assert!(validate_operation_input_schema(&oversized_schema).is_err());
}

#[test]
fn declared_operation_schema_accepts_one_bounded_nested_array_level() {
    let schema = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "required":["matrix"],
        "properties":{"matrix":{"type":"array","items":{"type":"array","items":{"type":"integer","format":"uint16"}}}}
    });
    validate_operation_input_schema(&schema).unwrap();
    validate_operation_input(
        &schema,
        &serde_json::json!({"matrix":[[0, 65535], [], [4]]}),
    )
    .unwrap();
    assert!(validate_operation_input(&schema, &serde_json::json!({"matrix":[[65536]]})).is_err());
    assert!(
        validate_operation_input(&schema, &serde_json::json!({"matrix":[["not-a-number"]]}))
            .is_err()
    );

    let too_deep = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "properties":{"matrix":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"integer"}}}}}
    });
    assert!(validate_operation_input_schema(&too_deep).is_err());
}

#[test]
fn declared_operation_schema_supports_arrays_of_closed_objects() {
    let schema = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "required":["endpoints"],
        "properties":{
            "endpoints":{
                "type":"array",
                "items":{
                    "type":"object",
                    "additionalProperties":false,
                    "required":["host", "port"],
                    "properties":{
                        "host":{"type":"string"},
                        "port":{"type":"integer", "format":"uint16"}
                    }
                }
            }
        }
    });
    validate_operation_input_schema(&schema).unwrap();
    validate_operation_input(
        &schema,
        &serde_json::json!({"endpoints":[{"host":"nas.local", "port":8443}]}),
    )
    .unwrap();
    for invalid in [
        serde_json::json!({"endpoints":[{"host":"nas.local"}]}),
        serde_json::json!({"endpoints":[{"host":"nas.local", "port":8443, "admin":true}]}),
    ] {
        assert!(validate_operation_input(&schema, &invalid).is_err());
    }

    let open_item = serde_json::json!({
        "type":"object",
        "additionalProperties":true,
        "properties":{"host":{"type":"string"}}
    });
    let open_array_schema = serde_json::json!({
        "type":"object",
        "additionalProperties":false,
        "properties":{"endpoints":{"type":"array", "items":open_item}}
    });
    assert!(validate_operation_input_schema(&open_array_schema).is_err());
}

#[test]
fn invocation_authorization_table_is_bounded_and_rejects_conflicts() {
    let decisions =
        (0..MAX_INVOCATION_AUTHORIZATION_DECISIONS).map(|index| InvocationAuthorizationDecision {
            resource: format!("app:{index}"),
            action: "app.view".into(),
            allowed: index % 2 == 0,
        });
    let context = InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowNoneAuthorizer))
        .with_authorized_decisions(decisions)
        .unwrap();
    assert_eq!(
        context.authorized_decisions().len(),
        MAX_INVOCATION_AUTHORIZATION_DECISIONS
    );

    let too_many =
        (0..=MAX_INVOCATION_AUTHORIZATION_DECISIONS).map(|index| InvocationAuthorizationDecision {
            resource: format!("app:{index}"),
            action: "app.view".into(),
            allowed: true,
        });
    assert!(context.clone().with_authorized_decisions(too_many).is_err());

    let conflicting = [
        InvocationAuthorizationDecision {
            resource: "app:media".into(),
            action: "app.view".into(),
            allowed: true,
        },
        InvocationAuthorizationDecision {
            resource: "app:media".into(),
            action: "app.view".into(),
            allowed: false,
        },
    ];
    assert!(context.with_authorized_decisions(conflicting).is_err());
}

#[test]
fn wasm_resource_bindings_reject_bad_json_pointers_and_duplicates() {
    let valid = WasmPluginResourceBinding {
        json_pointer: "/share_id".into(),
        resource_prefix: "share:".into(),
        action: "share.connect".into(),
    };
    assert!(validate_wasm_resource_bindings(std::slice::from_ref(&valid)).is_ok());

    let mut invalid_pointer = valid.clone();
    invalid_pointer.json_pointer = "/bad~escape".into();
    assert!(validate_wasm_resource_bindings(&[invalid_pointer]).is_err());

    assert!(validate_wasm_resource_bindings(&[valid.clone(), valid]).is_err());
}

#[test]
fn native_operation_contracts_reject_bad_json_pointers() {
    let contract = NativePluginOperationContract {
        operation: PluginOperation {
            id: "inspect".into(),
            title: "Inspect".into(),
            description: "Inspect an app".into(),
            kind: OperationKind::Query,
            capability: "app.view".into(),
            input_example: serde_json::json!({"app_id": "media"}),
        },
        host_capabilities: Vec::new(),
        primary_resource: Some(NativePluginResourceBinding {
            json_pointer: "/bad~escape".into(),
            resource_prefix: "app:".into(),
            action: "app.view".into(),
        }),
        authorization_requirements: Vec::new(),
    };

    assert!(validate_native_plugin_operation_contracts(&[contract]).is_err());
}

struct AllowNoneAuthorizer;

#[async_trait]
impl InvocationAuthorizer for AllowNoneAuthorizer {
    async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
        Ok(false)
    }
}

#[test]
fn native_authorization_abi_table_validates_and_preserves_unicode_resources() {
    let resource = "file:/media/été";
    let action = "file.read";
    let decision = NativePluginAuthorizationDecisionV1 {
        resource: NativeAbiString::borrowed_utf8(resource),
        action: NativeAbiString::borrowed_utf8(action),
        allowed: 1,
    };
    let table = NativePluginAuthorizationTableV1 {
        abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
        struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
        decision_count: 1,
        decisions: &decision,
    };
    // SAFETY: every table pointer references live stack storage for the duration of validation.
    let decoded = unsafe { validate_native_plugin_authorization_table_v1(&table) }.unwrap();
    assert_eq!(decoded[0].resource, resource);
    assert!(decoded[0].allowed);

    let invalid = NativePluginAuthorizationDecisionV1 {
        allowed: 2,
        ..decision
    };
    let invalid_table = NativePluginAuthorizationTableV1 {
        decisions: &invalid,
        ..table
    };
    // SAFETY: the invalid-value case still points to a live, readable stack entry.
    assert!(unsafe { validate_native_plugin_authorization_table_v1(&invalid_table) }.is_err());

    let empty = NativePluginAuthorizationTableV1 {
        decision_count: 0,
        decisions: std::ptr::null(),
        ..table
    };
    assert!(
        // SAFETY: the empty table has no decision pointers to dereference.
        unsafe { validate_native_plugin_authorization_table_v1(&empty) }
            .unwrap()
            .is_empty()
    );
}

#[test]
fn native_v3_sdk_lookup_denies_absent_and_explicitly_denied_resources() {
    unsafe extern "C" fn log_noop(_: u32, _: *const u8, _: usize) -> i32 {
        NATIVE_PLUGIN_CALLBACK_OK_V1
    }
    unsafe extern "C" fn time_noop(output: *mut u64) -> i32 {
        if output.is_null() {
            return NATIVE_PLUGIN_CALLBACK_ERROR_V1;
        }
        // SAFETY: the callback contract guarantees a writable output pointer.
        unsafe { *output = 1 };
        NATIVE_PLUGIN_CALLBACK_OK_V1
    }

    let resource = "app:media";
    let action = "app.view";
    let denied_resource = "share:private";
    let denied_action = "share.connect";
    let entries = [
        NativePluginAuthorizationDecisionV1 {
            resource: NativeAbiString::borrowed_utf8(resource),
            action: NativeAbiString::borrowed_utf8(action),
            allowed: 1,
        },
        NativePluginAuthorizationDecisionV1 {
            resource: NativeAbiString::borrowed_utf8(denied_resource),
            action: NativeAbiString::borrowed_utf8(denied_action),
            allowed: 0,
        },
    ];
    let authorization = NativePluginAuthorizationTableV1 {
        abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
        struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
        decision_count: entries.len() as u32,
        decisions: entries.as_ptr(),
    };
    let host = NativePluginHostFunctionsV3 {
        abi_version: NATIVE_PLUGIN_HOST_ABI_V3,
        struct_size: std::mem::size_of::<NativePluginHostFunctionsV3>() as u32,
        capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG
            | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME
            | NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS,
        log: Some(log_noop),
        unix_time_ms: Some(time_noop),
        authorization: &authorization,
    };
    // SAFETY: host, strings, entries and nested byte ranges remain alive for this callback.
    let api = unsafe { NativePluginHostApiV3::from_abi(&host) }.unwrap();
    assert!(api.can(resource, action));
    assert!(!api.can(denied_resource, denied_action));
    assert!(!api.can("app:unlisted", action));
}
