pub use homekhelper_capabilities::{Capability, CapabilitySet};
pub use homekhelper_events::{Event, EventBus};
pub use homekhelper_plugin_api::export_native_plugin_v2;
pub use homekhelper_plugin_api::{
    NativePluginHostApi, NativePluginLogLevel, NativePluginOutputV1, RustNativePluginV2,
};
pub use homekhelper_plugin_api::{Plugin, PluginContext, PluginMetadata, PluginTier};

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
        NATIVE_PLUGIN_HOST_ABI_V1, NativePluginHostFunctionsV1, NativePluginRequestV1,
        NativePluginResponseV1, validate_native_plugin_operations_v2,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    static HOST_LOG_CALLS: AtomicUsize = AtomicUsize::new(0);

    struct RustSdkV2Echo;

    impl RustNativePluginV2 for RustSdkV2Echo {
        const ID: &'static str = "example.sdk-v2-echo";
        const NAME: &'static str = "SDK V2 Echo";
        const VERSION: &'static str = "1.0.0";

        fn invoke(
            host: &NativePluginHostApi<'_>,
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
            host.log(NativePluginLogLevel::Info, "SDK V2 echo invoked")
                .unwrap();
            output[..payload.len()].copy_from_slice(payload);
            NativePluginOutputV1 {
                status: 0,
                payload_len: payload.len(),
            }
        }
    }

    export_native_plugin_v2!(RustSdkV2Echo);

    unsafe extern "C" fn capture_log(level: u32, message: *const u8, len: usize) -> i32 {
        if level != 3 || len != b"SDK V2 echo invoked".len() || message.is_null() {
            return -1;
        }
        // SAFETY: the SDK invokes this test callback synchronously with a valid borrowed message.
        let message = unsafe { std::slice::from_raw_parts(message, len) };
        if message != b"SDK V2 echo invoked" {
            return -1;
        }
        HOST_LOG_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    #[test]
    fn sdk_v2_adapter_keeps_c_abi_at_the_boundary_and_wraps_host_services() {
        HOST_LOG_CALLS.store(0, Ordering::SeqCst);
        let table = NativePluginHostFunctionsV1 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV1>() as u32,
            log: Some(capture_log),
        };
        // SAFETY: this generated table remains static/valid for the duration of the test callback.
        let operations =
            unsafe { validate_native_plugin_operations_v2(homekhelper_plugin_operations_v2()) }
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
    }
}
