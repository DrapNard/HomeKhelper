use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use std::path::Path;

const KVM_DEVICE: &str = "/dev/kvm";

pub struct KvmPlugin;

impl KvmPlugin {
    /// Presence is checked without opening the device. VM creation and lifecycle operations are
    /// intentionally deferred to a typed privileged provider rather than this discovery module.
    pub fn is_available() -> bool {
        device_is_character(Path::new(KVM_DEVICE))
    }
}

#[cfg(target_os = "linux")]
fn device_is_character(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_char_device())
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn device_is_character(_: &Path) -> bool {
    false
}

#[async_trait]
impl Plugin for KvmPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "virtualization.kvm".into(),
            name: "KVM".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/virtualization/kvm".into(),
            title: "Virtual machines".into(),
            icon: "server".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "status".into(),
            title: "Read KVM availability".into(),
            description: "Read whether the Linux KVM character device is available; no VM or host configuration is changed."
                .into(),
            kind: OperationKind::Query,
            capability: "virtualization.kvm.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "status" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:virtualization.kvm".into())
        } else {
            bail!("unknown KVM operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        Ok(serde_json::json!({"available": Self::is_available()}))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_device_is_not_available() {
        assert!(!super::device_is_character(std::path::Path::new(
            "/definitely-not-a-homekhelper-kvm-device"
        )));
    }
}
