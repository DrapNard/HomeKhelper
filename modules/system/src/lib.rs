use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_platform::Platform;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{
    PowerAction, PrivilegedRequest, PrivilegedResponse, SystemPackageAction, SystemPackageInfo,
    SystemPackageLog, SystemPackageSet, SystemPackageSetStatus, system_package_confirmation,
    system_package_names_confirmation, validate_system_package_names,
    validate_system_package_query,
};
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

/// Provider-neutral package boundary exposed by `system.core`. The current Linux backend is
/// Debian-only; Fedora and Arch can add providers without changing the plugin operations.
#[async_trait]
pub trait SystemPackageController: Send + Sync {
    async fn list(&self, query: String, offset: u32, limit: u16) -> Result<Vec<SystemPackageInfo>>;
    async fn read_log(&self, operation_id: uuid::Uuid) -> Result<SystemPackageLog>;
    async fn inspect(
        &self,
        package_sets: Vec<SystemPackageSet>,
    ) -> Result<Vec<SystemPackageSetStatus>>;
    async fn apply(
        &self,
        action: SystemPackageAction,
        package_sets: Vec<SystemPackageSet>,
        confirmation: String,
    ) -> Result<()>;
    async fn apply_names(
        &self,
        action: SystemPackageAction,
        operation_id: uuid::Uuid,
        packages: Vec<String>,
        confirmation: String,
    ) -> Result<()>;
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

pub struct UnixSocketSystemPackageController {
    socket: PathBuf,
}

impl UnixSocketSystemPackageController {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn request(&self, request: PrivilegedRequest) -> Result<PrivilegedResponse> {
        let payload = serde_json::to_vec(&request)?;
        let socket = self.socket.clone();
        tokio::time::timeout(Duration::from_secs(30 * 60), async move {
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
                bail!("privileged package response exceeds limit")
            }
            serde_json::from_slice(&response).context("decode privileged package response")
        })
        .await
        .context("privileged package operation timed out")?
    }
}

#[async_trait]
impl SystemPackageController for UnixSocketSystemPackageController {
    async fn list(&self, query: String, offset: u32, limit: u16) -> Result<Vec<SystemPackageInfo>> {
        match self
            .request(PrivilegedRequest::ListSystemPackages {
                query,
                offset,
                limit,
            })
            .await?
        {
            PrivilegedResponse::SystemPackageInventory { packages } => Ok(packages),
            PrivilegedResponse::Rejected { message } => {
                bail!("system package inventory rejected: {message}")
            }
            _ => bail!("privileged helper returned an unexpected package inventory response"),
        }
    }

    async fn read_log(&self, operation_id: uuid::Uuid) -> Result<SystemPackageLog> {
        use std::os::unix::fs::MetadataExt;

        if operation_id.is_nil() {
            bail!("system package operation id is invalid")
        }
        let log_root = PathBuf::from("/run/homekhelper/package-operations");
        let root_metadata = match tokio::fs::symlink_metadata(&log_root).await {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SystemPackageLog {
                    output: String::new(),
                    finished: false,
                    succeeded: None,
                });
            }
            Err(error) => return Err(error).context("inspect package log directory"),
        };
        if !root_metadata.is_dir()
            || root_metadata.file_type().is_symlink()
            || root_metadata.uid() != 0
            || root_metadata.mode() & 0o027 != 0
        {
            bail!("system package log directory permissions are unsafe")
        }
        let path = log_root.join(format!("{operation_id}.log"));
        let metadata = match tokio::fs::symlink_metadata(&path).await {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SystemPackageLog {
                    output: String::new(),
                    finished: false,
                    succeeded: None,
                });
            }
            Err(error) => return Err(error).context("inspect package operation log"),
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.gid() != root_metadata.gid()
            || metadata.mode() & 0o777 != 0o640
            || metadata.len() > 512 * 1024 + 128
        {
            bail!("system package operation log is invalid")
        }
        let output = tokio::fs::read_to_string(path)
            .await
            .context("read package operation log")?;
        let succeeded = if output.contains("[HomeKhelper operation complete: success]") {
            Some(true)
        } else if output.contains("[HomeKhelper operation complete: failure]") {
            Some(false)
        } else {
            None
        };
        Ok(SystemPackageLog {
            output,
            finished: succeeded.is_some(),
            succeeded,
        })
    }

    async fn inspect(
        &self,
        package_sets: Vec<SystemPackageSet>,
    ) -> Result<Vec<SystemPackageSetStatus>> {
        match self
            .request(PrivilegedRequest::InspectSystemPackages { package_sets })
            .await?
        {
            PrivilegedResponse::SystemPackages { package_sets } => Ok(package_sets),
            PrivilegedResponse::Rejected { message } => {
                bail!("system package inspection rejected: {message}")
            }
            _ => bail!("privileged helper returned an unexpected package response"),
        }
    }

    async fn apply(
        &self,
        action: SystemPackageAction,
        package_sets: Vec<SystemPackageSet>,
        confirmation: String,
    ) -> Result<()> {
        match self
            .request(PrivilegedRequest::ApplySystemPackages {
                action,
                package_sets,
                confirmation,
            })
            .await?
        {
            PrivilegedResponse::Applied => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("system package operation rejected: {message}")
            }
            _ => bail!("privileged helper returned an unexpected package response"),
        }
    }

    async fn apply_names(
        &self,
        action: SystemPackageAction,
        operation_id: uuid::Uuid,
        packages: Vec<String>,
        confirmation: String,
    ) -> Result<()> {
        match self
            .request(PrivilegedRequest::ApplySystemPackageNames {
                action,
                operation_id,
                packages,
                confirmation,
            })
            .await?
        {
            PrivilegedResponse::Applied => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("system package operation rejected: {message}")
            }
            _ => bail!("privileged helper returned an unexpected package response"),
        }
    }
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
    packages: Option<Arc<dyn SystemPackageController>>,
}
impl SystemPlugin {
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            platform,
            power: None,
            podman: None,
            packages: None,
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
            packages: None,
        }
    }

    pub fn with_podman_controller(mut self, podman: Arc<dyn PodmanRuntimeController>) -> Self {
        self.podman = Some(podman);
        self
    }

    pub fn with_package_controller(mut self, packages: Arc<dyn SystemPackageController>) -> Self {
        self.packages = Some(packages);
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
        // Core system controls are embedded in Server settings and the Apps workspace. The
        // infrastructure plugin does not create a separate navigation page.
        Vec::new()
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
        if self.packages.is_some() {
            operations.extend([
                PluginOperation {
                    id: "packages.status".into(),
                    title: "Check system package status".into(),
                    description: "Check the reviewed HomeKhelper package sets supported by this Debian host.".into(),
                    kind: OperationKind::Query,
                    capability: "system.package.view".into(),
                    input_example: serde_json::json!({"package_sets":["docker","podman","wireguard","openvpn","dnsmasq","unbound","samba","nfs_server","btrfs","luks"]}),
                },
                PluginOperation {
                    id: "packages.list".into(),
                    title: "Browse Debian packages".into(),
                    description: "List installed packages or search the configured APT indexes.".into(),
                    kind: OperationKind::Query,
                    capability: "system.package.view".into(),
                    input_example: serde_json::json!({"query":"samba","offset":0,"limit":50}),
                },
                PluginOperation {
                    id: "packages.log".into(),
                    title: "Read package operation output".into(),
                    description: "Read the bounded output log for an APT operation initiated in this server session.".into(),
                    kind: OperationKind::Query,
                    capability: "system.package.view".into(),
                    input_example: serde_json::json!({"operation_id":"00000000-0000-4000-8000-000000000001"}),
                },
                PluginOperation {
                    id: "packages.install".into(),
                    title: "Install system packages".into(),
                    description: "Install selected, fixed Debian package sets through the privileged helper after administrator elevation and exact plan confirmation.".into(),
                    kind: OperationKind::Command,
                    capability: "system.package.manage".into(),
                    input_example: serde_json::json!({"package_sets":["podman"],"confirmation":"INSTALL HOMEKHELPER DEBIAN PACKAGES podman"}),
                },
                PluginOperation {
                    id: "packages.remove".into(),
                    title: "Remove system packages".into(),
                    description: "Remove selected, fixed Debian package sets through APT after administrator elevation and exact plan confirmation. Package removal may stop related services.".into(),
                    kind: OperationKind::Command,
                    capability: "system.package.manage".into(),
                    input_example: serde_json::json!({"package_sets":["podman"],"confirmation":"REMOVE HOMEKHELPER DEBIAN PACKAGES podman"}),
                },
                PluginOperation {
                    id: "packages.install_names".into(),
                    title: "Install Debian packages".into(),
                    description: "Install administrator-selected package names from the configured APT sources after elevation and exact confirmation.".into(),
                    kind: OperationKind::Command,
                    capability: "system.package.manage".into(),
                    input_example: serde_json::json!({"operation_id":"00000000-0000-4000-8000-000000000001","packages":["samba"],"confirmation":"INSTALL HOMEKHELPER DEBIAN PACKAGES samba"}),
                },
                PluginOperation {
                    id: "packages.remove_names".into(),
                    title: "Remove Debian packages".into(),
                    description: "Remove administrator-selected package names after elevation and exact confirmation.".into(),
                    kind: OperationKind::Command,
                    capability: "system.package.manage".into(),
                    input_example: serde_json::json!({"operation_id":"00000000-0000-4000-8000-000000000001","packages":["samba"],"confirmation":"REMOVE HOMEKHELPER DEBIAN PACKAGES samba"}),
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
        } else if self.packages.is_some() && operation == "packages.status" {
            let package_sets = parse_package_sets(input, false)?;
            if package_sets.is_empty() {
                bail!("select at least one system package set")
            }
            Ok("host:packages".into())
        } else if self.packages.is_some() && operation == "packages.list" {
            let object = input
                .as_object()
                .context("package listing input must be an object")?;
            if object.len() != 3 {
                bail!("package listing input has missing or unexpected fields")
            }
            let query = input
                .get("query")
                .and_then(Value::as_str)
                .context("package query must be a string")?;
            let limit = input
                .get("limit")
                .and_then(Value::as_u64)
                .and_then(|value| u16::try_from(value).ok())
                .context("package result limit must be an integer")?;
            let offset = input
                .get("offset")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .context("package result offset must be an integer")?;
            validate_system_package_query(query, offset, limit)?;
            Ok("host:packages".into())
        } else if self.packages.is_some() && operation == "packages.log" {
            let object = input
                .as_object()
                .context("package log input must be an object")?;
            if object.len() != 1 {
                bail!("package log input has missing or unexpected fields")
            }
            let operation_id = input
                .get("operation_id")
                .and_then(Value::as_str)
                .and_then(|value| uuid::Uuid::parse_str(value).ok())
                .filter(|value| !value.is_nil())
                .context("package operation id is invalid")?;
            let _ = operation_id;
            Ok("host:packages".into())
        } else if self.packages.is_some()
            && matches!(operation, "packages.install" | "packages.remove")
        {
            let package_sets = parse_package_sets(input, true)?;
            if package_sets.is_empty() {
                bail!("select at least one system package set")
            }
            let action = if operation == "packages.install" {
                SystemPackageAction::Install
            } else {
                SystemPackageAction::Remove
            };
            let expected = system_package_confirmation(action, &package_sets);
            if input.get("confirmation").and_then(Value::as_str) != Some(expected.as_str()) {
                bail!("system package operation requires its exact reviewed confirmation")
            }
            Ok("host:packages".into())
        } else if self.packages.is_some()
            && matches!(
                operation,
                "packages.install_names" | "packages.remove_names"
            )
        {
            let (operation_id, packages, confirmation) = parse_package_names(input)?;
            let action = if operation == "packages.install_names" {
                SystemPackageAction::Install
            } else {
                SystemPackageAction::Remove
            };
            let expected = system_package_names_confirmation(action, &packages);
            if confirmation != expected {
                bail!("system package operation requires its exact reviewed confirmation")
            }
            let _ = operation_id;
            Ok("host:packages".into())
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
            "packages.status" => {
                let package_sets = parse_package_sets(&input, false)?;
                let statuses = self
                    .packages
                    .as_ref()
                    .expect("validated package status operation")
                    .inspect(package_sets)
                    .await?;
                Ok(serde_json::to_value(statuses)?)
            }
            "packages.list" => {
                let query = input["query"].as_str().expect("validated package query");
                let limit = input["limit"].as_u64().expect("validated package limit") as u16;
                let offset = input["offset"].as_u64().expect("validated package offset") as u32;
                let packages = self
                    .packages
                    .as_ref()
                    .expect("validated package inventory operation")
                    .list(query.to_owned(), offset, limit)
                    .await?;
                Ok(serde_json::to_value(packages)?)
            }
            "packages.log" => {
                let operation_id = input["operation_id"]
                    .as_str()
                    .and_then(|value| uuid::Uuid::parse_str(value).ok())
                    .expect("validated package operation id");
                let log = self
                    .packages
                    .as_ref()
                    .expect("validated package log operation")
                    .read_log(operation_id)
                    .await?;
                Ok(serde_json::to_value(log)?)
            }
            "packages.install" | "packages.remove" => {
                let package_sets = parse_package_sets(&input, true)?;
                let action = if operation == "packages.install" {
                    SystemPackageAction::Install
                } else {
                    SystemPackageAction::Remove
                };
                let confirmation = input["confirmation"]
                    .as_str()
                    .expect("validated package confirmation")
                    .to_owned();
                self.packages
                    .as_ref()
                    .expect("validated package operation")
                    .apply(action, package_sets, confirmation)
                    .await?;
                Ok(serde_json::json!({"applied":true}))
            }
            "packages.install_names" | "packages.remove_names" => {
                let (operation_id, packages, confirmation) = parse_package_names(&input)?;
                let action = if operation == "packages.install_names" {
                    SystemPackageAction::Install
                } else {
                    SystemPackageAction::Remove
                };
                self.packages
                    .as_ref()
                    .expect("validated package operation")
                    .apply_names(action, operation_id, packages, confirmation)
                    .await?;
                Ok(serde_json::json!({"applied":true}))
            }
            _ => unreachable!("operation resource validation accepts only known operations"),
        }
    }
}

fn parse_package_sets(input: &Value, with_confirmation: bool) -> Result<Vec<SystemPackageSet>> {
    let object = input
        .as_object()
        .context("system package input must be an object")?;
    let expected_fields = if with_confirmation { 2 } else { 1 };
    if object.len() != expected_fields
        || (with_confirmation && !object.contains_key("confirmation"))
    {
        bail!("system package input contains missing or unexpected fields")
    }
    let raw = input
        .get("package_sets")
        .and_then(Value::as_array)
        .context("package_sets must be an array")?;
    if raw.is_empty() || raw.len() > 12 {
        bail!("select between one and twelve system package sets")
    }
    let sets = raw
        .iter()
        .cloned()
        .map(serde_json::from_value)
        .collect::<std::result::Result<Vec<SystemPackageSet>, _>>()
        .context("unknown system package set")?;
    let unique = sets
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    if unique.len() != sets.len() {
        bail!("system package sets must be unique")
    }
    Ok(sets)
}

fn parse_package_names(input: &Value) -> Result<(uuid::Uuid, Vec<String>, String)> {
    let object = input
        .as_object()
        .context("system package input must be an object")?;
    if object.len() != 3 || !object.contains_key("confirmation") {
        bail!("system package input contains missing or unexpected fields")
    }
    let operation_id = input
        .get("operation_id")
        .and_then(Value::as_str)
        .and_then(|value| uuid::Uuid::parse_str(value).ok())
        .filter(|value| !value.is_nil())
        .context("package operation id is invalid")?;
    let packages = input
        .get("packages")
        .and_then(Value::as_array)
        .context("packages must be an array")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .context("each package name must be a string")
        })
        .collect::<Result<Vec<_>>>()?;
    validate_system_package_names(&packages)?;
    let confirmation = input
        .get("confirmation")
        .and_then(Value::as_str)
        .filter(|value| value.len() <= 2048)
        .context("package confirmation must be a bounded string")?
        .to_owned();
    Ok((operation_id, packages, confirmation))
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
