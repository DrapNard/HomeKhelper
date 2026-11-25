pub use homekhelper_capabilities::{Capability, CapabilitySet};
pub use homekhelper_events::{Event, EventBus};
pub use homekhelper_plugin_api::{Plugin, PluginContext, PluginMetadata, PluginTier};
pub use homekhelper_plugin_api::{
    export_native_plugin_v1, export_native_plugin_v2, export_native_plugin_v3,
    export_native_plugin_v4,
};
pub use native::{
    NativePluginHostApi, NativePluginHostApiV2, NativePluginHostApiV3, NativePluginLogLevel,
    NativePluginOutputV1, RustNativePluginV1, RustNativePluginV2, RustNativePluginV3,
    RustNativePluginV4,
};

/// Ergonomic native-plugin helpers that preserve HomeKhelper's fixed C ABI at the boundary.
///
/// Native plugins remain trusted, in-process code. The helpers here do not grant additional host
/// access: V2/V3/V4 host APIs are callback-scoped and V4 authorization results are precomputed
/// by the core policy engine.
pub mod native {
    use anyhow::Result;
    use serde::{Serialize, de::DeserializeOwned};

    pub use homekhelper_plugin_api::{
        NativePluginHostApi, NativePluginHostApiV2, NativePluginHostApiV3, NativePluginLogLevel,
        NativePluginOutputV1, RustNativePluginV1, RustNativePluginV2, RustNativePluginV3,
        RustNativePluginV4,
    };

    /// Run a typed JSON handler within the host-owned native response buffer.
    ///
    /// Both decoding and encoding remain inside the plugin process; no Rust allocation or type
    /// crosses the C ABI. Invalid JSON, handler failures, serialization errors, and insufficient
    /// output capacity become a documented plugin-defined failure response (`status = 1`).
    pub fn respond_json<I, O, F>(
        payload: &[u8],
        output: &mut [u8],
        handler: F,
    ) -> NativePluginOutputV1
    where
        I: DeserializeOwned,
        O: Serialize,
        F: FnOnce(I) -> Result<O>,
    {
        match homekhelper_plugin_api::invoke_native_json(payload, output, handler) {
            Ok(payload_len) => NativePluginOutputV1 {
                status: 0,
                payload_len,
            },
            Err(_) => NativePluginOutputV1 {
                status: 1,
                payload_len: 0,
            },
        }
    }
}

pub mod ui {
    #[derive(Clone, Debug)]
    pub enum Component {
        Heading(String),
        Text(String),
        Stat { label: String, value: String },
        Action { id: String, label: String },
    }

    #[derive(Clone, Debug, Default)]
    pub struct Page {
        pub title: String,
        pub components: Vec<Component>,
    }

    impl Page {
        pub fn new(title: impl Into<String>) -> Self {
            Self {
                title: title.into(),
                components: vec![],
            }
        }
        pub fn stat(mut self, label: impl Into<String>, value: impl Into<String>) -> Self {
            self.components.push(Component::Stat {
                label: label.into(),
                value: value.into(),
            });
            self
        }
        pub fn action(mut self, id: impl Into<String>, label: impl Into<String>) -> Self {
            self.components.push(Component::Action {
                id: id.into(),
                label: label.into(),
            });
            self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_plugin_api::{
        NATIVE_PLUGIN_HOST_ABI_V2, NATIVE_PLUGIN_HOST_CAPABILITY_LOG,
        NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME, NativePluginHostFunctionsV2,
        NativePluginRequestV1, NativePluginResponseV1, validate_native_plugin_descriptor_v1,
        validate_native_plugin_operations_v3,
    };
    use serde::{Deserialize, Serialize};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static HOST_LOG_CALLS: AtomicUsize = AtomicUsize::new(0);
    static HOST_TIME_CALLS: AtomicUsize = AtomicUsize::new(0);

    struct RustSdkV3Echo;

    impl RustNativePluginV3 for RustSdkV3Echo {
        const ID: &'static str = "example.sdk-v3-echo";
        const NAME: &'static str = "SDK V3 Echo";
        const VERSION: &'static str = "1.0.0";

        fn invoke(
            host: &NativePluginHostApiV2<'_>,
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
            assert!(host.supports_log());
            assert!(host.supports_unix_time());
            assert!(host.unix_time_ms().unwrap() > 0);
            host.log(NativePluginLogLevel::Info, "SDK V3 echo invoked")
                .unwrap();
            output[..payload.len()].copy_from_slice(payload);
            NativePluginOutputV1 {
                status: 0,
                payload_len: payload.len(),
            }
        }
    }

    export_native_plugin_v3!(RustSdkV3Echo);

    unsafe extern "C" fn capture_log(level: u32, message: *const u8, len: usize) -> i32 {
        if level != 3 || len != b"SDK V3 echo invoked".len() || message.is_null() {
            return -1;
        }
        // SAFETY: the SDK invokes this test callback synchronously with a valid borrowed message.
        let message = unsafe { std::slice::from_raw_parts(message, len) };
        if message != b"SDK V3 echo invoked" {
            return -1;
        }
        HOST_LOG_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn capture_unix_time(output: *mut u64) -> i32 {
        if output.is_null() {
            return -1;
        }
        // SAFETY: the SDK calls synchronously with a writable u64 output pointer.
        unsafe { *output = 1_800_000_000_000 };
        HOST_TIME_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    #[test]
    fn sdk_v3_adapter_keeps_c_abi_at_the_boundary_and_wraps_negotiated_host_services() {
        HOST_LOG_CALLS.store(0, Ordering::SeqCst);
        HOST_TIME_CALLS.store(0, Ordering::SeqCst);
        let table = NativePluginHostFunctionsV2 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V2,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV2>() as u32,
            capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG
                | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME,
            log: Some(capture_log),
            unix_time_ms: Some(capture_unix_time),
        };
        // SAFETY: generated descriptor metadata and callbacks remain static in this test library.
        let descriptor =
            unsafe { validate_native_plugin_descriptor_v1(homekhelper_plugin_descriptor_v1()) }
                .unwrap();
        // SAFETY: the SDK macro generated these valid no-argument lifecycle callbacks.
        unsafe {
            assert_eq!((descriptor.lifecycle.init.unwrap())(), 0);
            assert_eq!((descriptor.lifecycle.start.unwrap())(), 0);
        }
        // SAFETY: this generated table remains valid for the duration of the test callback.
        let operations =
            unsafe { validate_native_plugin_operations_v3(homekhelper_plugin_operations_v3()) }
                .unwrap();
        let request = NativePluginRequestV1::new("echo", b"pong");
        let mut response = NativePluginResponseV1::new();
        let mut output = [0_u8; 8];
        // SAFETY: all pointers reference live stack buffers, and `table` remains valid for the
        // entire synchronous operation callback.
        let status = unsafe {
            (operations.invoke)(
                &table,
                &request,
                &mut response,
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert_eq!(status, 0);
        assert_eq!(response.payload_len, 4);
        assert_eq!(&output[..response.payload_len], b"pong");
        assert_eq!(HOST_LOG_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(HOST_TIME_CALLS.load(Ordering::SeqCst), 1);
        // SAFETY: the same generated static lifecycle callback remains valid until test exit.
        unsafe { assert_eq!((descriptor.lifecycle.stop.unwrap())(), 0) };
    }

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct EchoRequest {
        text: String,
    }

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct EchoResponse {
        echoed: String,
    }

    #[test]
    fn native_json_response_helper_keeps_typed_values_inside_the_plugin_boundary() {
        let mut output = [0_u8; 128];
        let response = native::respond_json(
            br#"{"text":"hello"}"#,
            &mut output,
            |request: EchoRequest| {
                Ok(EchoResponse {
                    echoed: request.text,
                })
            },
        );
        assert_eq!(response.status, 0);
        assert_eq!(
            serde_json::from_slice::<EchoResponse>(&output[..response.payload_len]).unwrap(),
            EchoResponse {
                echoed: "hello".into()
            }
        );

        let failure = native::respond_json(b"not-json", &mut output, |_: EchoRequest| {
            Ok(EchoResponse {
                echoed: "unreachable".into(),
            })
        });
        assert_eq!(failure.status, 1);
        assert_eq!(failure.payload_len, 0);
    }
}
