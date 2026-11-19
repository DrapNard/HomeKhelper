use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_platform::Platform;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{PowerAction, PrivilegedRequest, PrivilegedResponse};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HELPER_RESPONSE_BYTES: u64 = 64 * 1024;

/// Narrow daemon-side boundary for host power. It has no command execution API.
#[async_trait]
pub trait PowerController: Send + Sync {
    async fn request(&self, action: PowerAction, confirmation: String) -> Result<()>;
}

/// Explicit Linux opt-in for the optional Podman provider. The controller accepts only a boolean
/// and delegates the fixed systemd drop-in/restart transaction to the privileged helper.
#[async_trait]
pub trait PodmanRuntimeController: Send + Sync {
    fn status(&self) -> Value;
    async fn configure(&self, enabled: bool) -> Result<()>;
}

pub struct UnixSocketPowerController {
    socket: PathBuf,
}

impl UnixSocketPowerController {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl PowerController for UnixSocketPowerController {
    async fn request(&self, action: PowerAction, confirmation: String) -> Result<()> {
        let expected_action = action.clone();
        let payload = serde_json::to_vec(&PrivilegedRequest::Power {
            action,
            confirmation,
        })?;
        let socket = self.socket.clone();
        tokio::time::timeout(HELPER_TIMEOUT, async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .with_context(|| format!("connect privileged helper {}", socket.display()))?;
            stream.write_all(&payload).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(MAX_HELPER_RESPONSE_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > MAX_HELPER_RESPONSE_BYTES {
                bail!("privileged helper response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::PowerScheduled { action } if action == expected_action => {
                    Ok(())
                }
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged power request rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected power response"),
            }
        })
        .await
        .context("privileged power request timed out")?
    }
}

pub struct UnixSocketPodmanRuntimeController {
    socket: PathBuf,
    enabled: bool,
    installed: bool,
}

impl UnixSocketPodmanRuntimeController {
    pub fn new(socket: impl Into<PathBuf>, enabled: bool, installed: bool) -> Self {
        Self {
            socket: socket.into(),
            enabled,
            installed,
        }
    }
}

#[async_trait]
impl PodmanRuntimeController for UnixSocketPodmanRuntimeController {
    fn status(&self) -> Value {
        serde_json::json!({"enabled":self.enabled,"installed":self.installed})
    }

    async fn configure(&self, enabled: bool) -> Result<()> {
        let payload = serde_json::to_vec(&PrivilegedRequest::SetPodmanRuntimeEnabled { enabled })?;
        let socket = self.socket.clone();
        tokio::time::timeout(Duration::from_secs(45), async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .with_context(|| format!("connect privileged helper {}", socket.display()))?;
            stream.write_all(&payload).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(MAX_HELPER_RESPONSE_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > MAX_HELPER_RESPONSE_BYTES {
                bail!("privileged helper response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("Podman runtime change was rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected Podman response"),
            }
        })
        .await
        .context("Podman runtime configuration timed out")?
    }
}

pub struct SystemPlugin {
    platform: Arc<dyn Platform>,
    power: Option<Arc<dyn PowerController>>,
    podman: Option<Arc<dyn PodmanRuntimeController>>,
}
impl SystemPlugin {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            platform,
            power: None,
            podman: None,
        }
    }

    pub fn with_power_controller(
        platform: Arc<dyn Platform>,
        power: Arc<dyn PowerController>,
    ) -> Self {
        Self {
            platform,
            power: Some(power),
            podman: None,
        }
    }

    pub fn with_podman_controller(mut self, podman: Arc<dyn PodmanRuntimeController>) -> Self {
        self.podman = Some(podman);
        self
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
        let mut operations = vec![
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
        ];
        if self.power.is_some() {
            operations.extend([
                PluginOperation {
                    id: "poweroff".into(),
                    title: "Power off server".into(),
                    description: "Schedule a controlled host power-off after exact confirmation."
                        .into(),
                    kind: OperationKind::Command,
                    capability: "power.shutdown".into(),
                    input_example: serde_json::json!({"confirmation":"POWER OFF THIS HOST"}),
                },
                PluginOperation {
                    id: "reboot".into(),
                    title: "Restart server".into(),
                    description: "Schedule a controlled host restart after exact confirmation."
                        .into(),
                    kind: OperationKind::Command,
                    capability: "power.reboot".into(),
                    input_example: serde_json::json!({"confirmation":"REBOOT THIS HOST"}),
                },
            ]);
        }
        if self.podman.is_some() {
            operations.extend([
                PluginOperation {
                    id: "podman.status".into(),
                    title: "Read Podman runtime status".into(),
                    description: "Read whether the optional Podman provider is installed and enabled for HomeKhelper.".into(),
                    kind: OperationKind::Query,
                    capability: "system.view".into(),
                    input_example: serde_json::json!({}),
                },
                PluginOperation {
                    id: "podman.configure".into(),
                    title: "Configure Podman runtime".into(),
                    description: "Enable or disable the optional Podman provider and restart HomeKhelper using a fixed privileged systemd transaction.".into(),
                    kind: OperationKind::Command,
                    capability: "system.runtime.manage".into(),
                    input_example: serde_json::json!({"enabled":true}),
                },
            ]);
        }
        operations
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if matches!(operation, "info" | "hostname")
            && (input.is_null() || input == &serde_json::json!({}))
        {
            Ok("system".into())
        } else if self.power.is_some() && matches!(operation, "poweroff" | "reboot") {
            let expected = if operation == "poweroff" {
                "POWER OFF THIS HOST"
            } else {
                "REBOOT THIS HOST"
            };
            if input == &serde_json::json!({"confirmation": expected}) {
                Ok("host:power".into())
            } else {
                bail!("power action requires its exact confirmation")
            }
        } else if self.podman.is_some()
            && operation == "podman.status"
            && input == &serde_json::json!({})
        {
            Ok("host:runtime:podman".into())
        } else if self.podman.is_some() && operation == "podman.configure" {
            if input.as_object().is_some_and(|object| object.len() == 1)
                && input.get("enabled").and_then(Value::as_bool).is_some()
            {
                Ok("host:runtime:podman".into())
            } else {
                bail!("Podman configuration requires exactly one boolean enabled field")
            }
        } else {
            bail!("unknown system operation or invalid input")
        }
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        match operation {
            "info" => Ok(serde_json::to_value(self.platform.info())?),
            "hostname" => Ok(serde_json::json!({"hostname": self.platform.hostname().await?})),
            "poweroff" => {
                self.power
                    .as_ref()
                    .expect("validated power operation")
                    .request(PowerAction::Poweroff, "POWER OFF THIS HOST".into())
                    .await?;
                Ok(serde_json::json!({"scheduled":"poweroff"}))
            }
            "reboot" => {
                self.power
                    .as_ref()
                    .expect("validated power operation")
                    .request(PowerAction::Reboot, "REBOOT THIS HOST".into())
                    .await?;
                Ok(serde_json::json!({"scheduled":"reboot"}))
            }
            "podman.status" => Ok(self
                .podman
                .as_ref()
                .expect("validated Podman status operation")
                .status()),
            "podman.configure" => {
                let enabled = input["enabled"].as_bool().expect("validated boolean");
                self.podman
                    .as_ref()
                    .expect("validated Podman configuration operation")
                    .configure(enabled)
                    .await?;
                Ok(serde_json::json!({"enabled":enabled,"applied":true}))
            }
            _ => unreachable!("operation resource validation accepts only known operations"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_platform::{PlatformCapabilities, PlatformInfo, PlatformSupportLevel};
    use std::sync::Mutex;

    struct TestPlatform;

    #[derive(Default)]
    struct TestPodmanController {
        requests: Mutex<Vec<bool>>,
    }

    #[async_trait]
    impl PodmanRuntimeController for TestPodmanController {
        fn status(&self) -> Value {
            serde_json::json!({"enabled":false,"installed":true})
        }

        async fn configure(&self, enabled: bool) -> Result<()> {
            self.requests.lock().unwrap().push(enabled);
            Ok(())
        }
    }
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

    #[tokio::test]
    async fn podman_configuration_is_explicit_strict_and_host_scoped() {
        let controller = Arc::new(TestPodmanController::default());
        let plugin =
            SystemPlugin::new(Arc::new(TestPlatform)).with_podman_controller(controller.clone());
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "podman.configure")
            .unwrap();
        assert_eq!(operation.capability, "system.runtime.manage");
        assert_eq!(
            plugin
                .operation_resource("podman.configure", &serde_json::json!({"enabled":true}))
                .unwrap(),
            "host:runtime:podman"
        );
        assert_eq!(
            plugin
                .operation_resource("podman.status", &serde_json::json!({}))
                .unwrap(),
            "host:runtime:podman"
        );
        for invalid in [
            serde_json::json!({}),
            serde_json::json!({"enabled":"true"}),
            serde_json::json!({"enabled":true,"command":"systemctl"}),
        ] {
            assert!(
                plugin
                    .operation_resource("podman.configure", &invalid)
                    .is_err()
            );
        }
        assert_eq!(
            plugin
                .invoke("podman.status", serde_json::json!({}))
                .await
                .unwrap(),
            serde_json::json!({"enabled":false,"installed":true})
        );
        assert_eq!(
            plugin
                .invoke("podman.configure", serde_json::json!({"enabled":true}))
                .await
                .unwrap(),
            serde_json::json!({"enabled":true,"applied":true})
        );
        assert_eq!(*controller.requests.lock().unwrap(), vec![true]);
    }

    #[test]
    fn power_operations_are_absent_until_a_controller_is_explicitly_enabled() {
        let plugin = SystemPlugin::new(Arc::new(TestPlatform));
        assert!(
            plugin
                .operations()
                .iter()
                .all(|operation| operation.id != "poweroff")
        );
        assert!(
            plugin
                .operation_resource(
                    "poweroff",
                    &serde_json::json!({"confirmation":"POWER OFF THIS HOST"})
                )
                .is_err()
        );
    }
}
