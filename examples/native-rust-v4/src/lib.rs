use homekhelper_sdk::{
    NativePluginHostApiV3, NativePluginOutputV1, RustNativePluginV4, export_native_plugin_v4,
};

struct EchoPlugin;

impl RustNativePluginV4 for EchoPlugin {
    const ID: &'static str = "example.native-rust-v4-echo";
    const NAME: &'static str = "Rust V4 Echo";
    const VERSION: &'static str = "1.0.0";

    fn invoke(
        _host: &NativePluginHostApiV3<'_>,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> NativePluginOutputV1 {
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

export_native_plugin_v4!(EchoPlugin);

#[cfg(test)]
mod tests {
    use super::{homekhelper_plugin_descriptor_v1, homekhelper_plugin_operations_v4};
    use homekhelper_plugin_api::{
        NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1, NATIVE_PLUGIN_HOST_ABI_V3,
        NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS, NativePluginAuthorizationTableV1,
        NativePluginHostFunctionsV3, NativePluginRequestV1, NativePluginResponseV1,
        validate_native_plugin_descriptor_v1, validate_native_plugin_operations_v4,
    };
    use serde_json::Value;

    #[test]
    fn package_manifest_matches_exported_v4_descriptor_and_operation() {
        let manifest: Value = serde_json::from_str(include_str!("../plugin.json")).unwrap();
        let descriptor =
            unsafe { validate_native_plugin_descriptor_v1(homekhelper_plugin_descriptor_v1()) }
                .unwrap();
        assert_eq!(manifest["format_version"], 1);
        assert_eq!(manifest["kind"], "native");
        assert_eq!(manifest["id"], descriptor.id);
        assert_eq!(manifest["name"], descriptor.name);
        assert_eq!(manifest["version"], descriptor.version);
        assert_eq!(
            manifest["payload"],
            "libhomekhelper_native_rust_v4_example.so"
        );

        let operation = manifest["operations"][0]["operation"].clone();
        let operation: homekhelper_plugin_api::PluginOperation =
            serde_json::from_value(operation).unwrap();
        assert_eq!(operation.id, "echo");
        assert_eq!(operation.capability, "app.open");

        let table =
            unsafe { validate_native_plugin_operations_v4(homekhelper_plugin_operations_v4()) }
                .unwrap();
        let authorization = NativePluginAuthorizationTableV1 {
            abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
            decision_count: 0,
            decisions: std::ptr::null(),
        };
        let host = NativePluginHostFunctionsV3 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V3,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV3>() as u32,
            capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS,
            log: None,
            unix_time_ms: None,
            authorization: &authorization,
        };
        let request = NativePluginRequestV1::new("echo", br#"{"message":"hello"}"#);
        let mut response = NativePluginResponseV1::new();
        let mut output = [0_u8; 64];
        let status = unsafe {
            (table.invoke)(
                &host,
                &request,
                &mut response,
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert_eq!(status, 0);
        assert_eq!(response.status, 0);
        assert_eq!(&output[..response.payload_len], br#"{"message":"hello"}"#);
    }
}
