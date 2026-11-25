use homekhelper_plugin_api::{
    NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1, NATIVE_PLUGIN_HOST_ABI_V3,
    NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS, NativeAbiString,
    NativePluginAuthorizationDecisionV1, NativePluginAuthorizationTableV1,
    NativePluginHostFunctionsV3, NativePluginRequestV1, NativePluginResponseV1,
    validate_native_plugin_descriptor_v1, validate_native_plugin_operations_v4,
};
use homekhelper_sdk::{
    export_native_plugin_v4,
    native::{NativePluginHostApiV3, NativePluginOutputV1, RustNativePluginV4, respond_json},
};
use serde::{Deserialize, Serialize};

struct SdkAuthorizationPlugin;

#[derive(Deserialize)]
struct InspectRequest {
    resource: String,
}

#[derive(Deserialize, Serialize)]
struct InspectResponse {
    allowed: bool,
}

impl RustNativePluginV4 for SdkAuthorizationPlugin {
    const ID: &'static str = "example.sdk-v4";
    const NAME: &'static str = "SDK V4 Authorization";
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
        respond_json(payload, output, |request: InspectRequest| {
            Ok(InspectResponse {
                allowed: host.can(&request.resource, "share.read"),
            })
        })
    }
}

export_native_plugin_v4!(SdkAuthorizationPlugin);

#[test]
fn sdk_v4_adapter_combines_typed_json_with_callback_scoped_authorization() {
    let decisions = [NativePluginAuthorizationDecisionV1 {
        resource: NativeAbiString::from_static("share:photos"),
        action: NativeAbiString::from_static("share.read"),
        allowed: 1,
    }];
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
    // SAFETY: the macro returns static metadata for this integration-test plugin.
    let descriptor =
        unsafe { validate_native_plugin_descriptor_v1(homekhelper_plugin_descriptor_v1()) }
            .unwrap();
    assert_eq!(descriptor.id, "example.sdk-v4");

    let request = NativePluginRequestV1::new("inspect", br#"{"resource":"share:photos"}"#);
    let mut response = NativePluginResponseV1::new();
    let mut output = [0_u8; 64];
    // SAFETY: tables and request/output buffers are local and live for the synchronous callback.
    let operations =
        unsafe { validate_native_plugin_operations_v4(homekhelper_plugin_operations_v4()) }
            .unwrap();
    // SAFETY: all callback pointer arguments refer to live, bounded values above.
    let status = unsafe {
        (operations.invoke)(
            &host,
            &request,
            &mut response,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_eq!(status, 0);
    assert_eq!(response.status, 0);
    assert_eq!(&output[..response.payload_len], br#"{"allowed":true}"#);

    let denied = NativePluginRequestV1::new("inspect", br#"{"resource":"share:private"}"#);
    // SAFETY: the same local tables and output remain valid for this synchronous callback.
    let status = unsafe {
        (operations.invoke)(
            &host,
            &denied,
            &mut response,
            output.as_mut_ptr(),
            output.len(),
        )
    };
    assert_eq!(status, 0);
    assert_eq!(response.status, 0);
    assert_eq!(&output[..response.payload_len], br#"{"allowed":false}"#);
}
