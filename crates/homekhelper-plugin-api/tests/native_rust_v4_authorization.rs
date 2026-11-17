use homekhelper_plugin_api::{
    NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1, NATIVE_PLUGIN_HOST_ABI_V3,
    NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS, NATIVE_PLUGIN_OPERATIONS_ABI_V4,
    NativeAbiString, NativePluginAuthorizationDecisionV1, NativePluginAuthorizationTableV1,
    NativePluginHostApiV3, NativePluginHostFunctionsV3, NativePluginOutputV1,
    NativePluginRequestV1, NativePluginResponseV1, RustNativePluginV4, export_native_plugin_v4,
    validate_native_plugin_descriptor_v1, validate_native_plugin_operations_v4,
};

struct AuthorizationAwarePlugin;

impl RustNativePluginV4 for AuthorizationAwarePlugin {
    const ID: &'static str = "example.authorization-aware";
    const NAME: &'static str = "Authorization Aware";
    const VERSION: &'static str = "1.0.0";

    fn invoke(
        host: &NativePluginHostApiV3<'_>,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> NativePluginOutputV1 {
        if operation != "inspect" {
            return NativePluginOutputV1 {
                status: 1,
                payload_len: 0,
            };
        }
        let Ok(resource) = std::str::from_utf8(payload) else {
            return NativePluginOutputV1 {
                status: 1,
                payload_len: 0,
            };
        };
        let result = if host.can(resource, "share.read") {
            b"allowed".as_slice()
        } else {
            b"denied".as_slice()
        };
        if result.len() > output.len() {
            return NativePluginOutputV1 {
                status: 1,
                payload_len: 0,
            };
        }
        output[..result.len()].copy_from_slice(result);
        NativePluginOutputV1 {
            status: 0,
            payload_len: result.len(),
        }
    }
}

export_native_plugin_v4!(AuthorizationAwarePlugin);

fn invoke(
    host: &NativePluginHostFunctionsV3,
    payload: &[u8],
    output: &mut [u8],
) -> (i32, NativePluginResponseV1) {
    let request = NativePluginRequestV1::new("inspect", payload);
    let mut response = NativePluginResponseV1::new();
    // SAFETY: all ABI tables and buffers are local and remain valid through this synchronous call.
    let operations =
        unsafe { validate_native_plugin_operations_v4(homekhelper_plugin_operations_v4()) }
            .unwrap();
    // SAFETY: every pointer references the bounded, local request, response, and output objects.
    let status = unsafe {
        (operations.invoke)(
            host,
            &request,
            &mut response,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    (status, response)
}

#[test]
fn rust_v4_sdk_exposes_only_callback_scoped_prechecked_authorization() {
    let decisions = [
        NativePluginAuthorizationDecisionV1 {
            resource: NativeAbiString::from_static("share:photos"),
            action: NativeAbiString::from_static("share.read"),
            allowed: 1,
        },
        NativePluginAuthorizationDecisionV1 {
            resource: NativeAbiString::from_static("share:private"),
            action: NativeAbiString::from_static("share.read"),
            allowed: 0,
        },
    ];
    let authorization = NativePluginAuthorizationTableV1 {
        abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
        struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
        decision_count: decisions.len() as u32,
        decisions: decisions.as_ptr(),
    };
    let host = NativePluginHostFunctionsV3 {
        abi_version: NATIVE_PLUGIN_HOST_ABI_V3,
        struct_size: std::mem::size_of::<NativePluginHostFunctionsV3>() as u32,
        capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS,
        log: None,
        unix_time_ms: None,
        authorization: &authorization,
    };

    // SAFETY: `host` and its nested table/string buffers remain alive and immutable until return.
    let wrapped = unsafe { NativePluginHostApiV3::from_abi(&host) }.unwrap();
    assert!(wrapped.can("share:photos", "share.read"));
    assert!(!wrapped.can("share:private", "share.read"));
    assert!(!wrapped.can("share:missing", "share.read"));

    // SAFETY: the descriptor returned by the macro is static and valid for the process lifetime.
    let descriptor = unsafe {
        validate_native_plugin_descriptor_v1(homekhelper_plugin_descriptor_v1()).unwrap()
    };
    assert_eq!(descriptor.id, "example.authorization-aware");

    // SAFETY: the operation table returned by the macro is static for the process lifetime.
    let operations = unsafe { &*homekhelper_plugin_operations_v4() };
    assert_eq!(operations.abi_version, NATIVE_PLUGIN_OPERATIONS_ABI_V4);
    let mut output = [0; 16];
    let (status, response) = invoke(&host, b"share:photos", &mut output);
    assert_eq!(status, 0);
    assert_eq!(&output[..response.payload_len], b"allowed");

    let (status, response) = invoke(&host, b"share:private", &mut output);
    assert_eq!(status, 0);
    assert_eq!(&output[..response.payload_len], b"denied");

    let mut tiny_output = [0; 1];
    let (callback_status, response) = invoke(&host, b"share:photos", &mut tiny_output);
    assert_eq!(callback_status, 0);
    assert_eq!(response.status, 1);
    assert_eq!(response.payload_len, 0);
}
