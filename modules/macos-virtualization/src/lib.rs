use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use std::path::Path;

const VIRTUALIZATION_FRAMEWORK: &str = "/System/Library/Frameworks/Virtualization.framework";

pub struct MacosVirtualizationPlugin;

impl MacosVirtualizationPlugin {
    /// Availability deliberately means only that the documented framework is present. Creating
    /// and managing VMs requires a separate typed provider and is never implied by discovery.
    pub fn is_available() -> bool {
        framework_is_directory(Path::new(VIRTUALIZATION_FRAMEWORK))
    }
}

#[cfg(target_os = "macos")]
fn framework_is_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_dir())
        .unwrap_or(false)
}

#[cfg(not(target_os = "macos"))]
fn framework_is_directory(_: &Path) -> bool {
    false
}

#[async_trait]
impl Plugin for MacosVirtualizationPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "virtualization.macos".into(),
            name: "macOS Virtualization".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["macos".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/virtualization/macos".into(),
            title: "Virtual machines".into(),
            icon: "server".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "status".into(),
            title: "Read macOS virtualization availability".into(),
            description: "Read whether Apple's documented Virtualization framework is available; no VM or host configuration is changed.".into(),
            kind: OperationKind::Query,
            capability: "virtualization.macos.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "status" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:virtualization.macos".into())
        } else {
            bail!("unknown macOS virtualization operation or invalid input")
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
    fn missing_framework_is_not_available() {
        assert!(!super::framework_is_directory(std::path::Path::new(
            "/definitely-not-a-homekhelper-virtualization-framework"
        )));
    }
}
