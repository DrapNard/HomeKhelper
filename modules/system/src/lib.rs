use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_platform::Platform;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use std::sync::Arc;

pub struct SystemPlugin {
    platform: Arc<dyn Platform>,
}
impl SystemPlugin {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self { platform }
    }
}

#[async_trait]
impl Plugin for SystemPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "system.core".into(),
            name: "System".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy","platform":self.platform.info()})
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/server".into(),
            title: "Server".into(),
            icon: "server".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "info".into(),
                title: "Read platform information".into(),
                description:
                    "Read the detected OS, architecture, and reviewed platform capabilities.".into(),
                kind: OperationKind::Query,
                capability: "system.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "hostname".into(),
                title: "Read server hostname".into(),
                description:
                    "Read the current platform hostname without changing system configuration."
                        .into(),
                kind: OperationKind::Query,
                capability: "system.view".into(),
                input_example: serde_json::json!({}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if matches!(operation, "info" | "hostname")
            && (input.is_null() || input == &serde_json::json!({}))
        {
            Ok("system".into())
        } else {
            bail!("unknown system operation or invalid input")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        match operation {
            "info" => Ok(serde_json::to_value(self.platform.info())?),
            "hostname" => Ok(serde_json::json!({"hostname": self.platform.hostname().await?})),
            _ => unreachable!("operation resource validation accepts only known operations"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_platform::{PlatformCapabilities, PlatformInfo, PlatformSupportLevel};

    struct TestPlatform;
    #[async_trait]
    impl Platform for TestPlatform {
        fn info(&self) -> PlatformInfo {
            PlatformInfo {
                os: "windows".into(),
                architecture: "x86_64".into(),
                support_level: PlatformSupportLevel::Future,
                snapshot_fs: "unsupported",
                secret_store: "unsupported",
                capabilities: PlatformCapabilities {
                    snapshot_fs: false,
                    platform_secret_store: false,
                    privileged_helper: false,
                },
            }
        }
        async fn hostname(&self) -> Result<String> {
            Ok("homekhelper-test".into())
        }
    }

    #[tokio::test]
    async fn system_queries_report_platform_capabilities_without_mutation() {
        let plugin = SystemPlugin::new(Arc::new(TestPlatform));
        assert_eq!(
            plugin
                .operation_resource("info", &serde_json::json!({}))
                .unwrap(),
            "system"
        );
        assert!(
            plugin
                .operation_resource("info", &serde_json::json!({"extra":true}))
                .is_err()
        );
        let info = plugin.invoke("info", serde_json::json!({})).await.unwrap();
        assert_eq!(info["support_level"], "future");
        let hostname = plugin
            .invoke("hostname", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(hostname["hostname"], "homekhelper-test");
    }
}
