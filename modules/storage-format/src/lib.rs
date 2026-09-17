//! Optional destructive storage provider. It has no inventory loop and only ever delegates a
//! reviewed typed request to `homekhelper-privileged`; the daemon cannot supply an arbitrary
//! command, filesystem argument, or target path.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{
    PrivilegedRequest, PrivilegedResponse, StorageFilesystemFormat, StorageFormatCommand,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_TIMEOUT: Duration = Duration::from_secs(30);

#[async_trait]
pub trait StorageFormatter: Send + Sync {
    async fn format(&self, command: StorageFormatCommand) -> Result<()>;
}

pub struct UnixSocketStorageFormatter {
    socket: PathBuf,
}

impl UnixSocketStorageFormatter {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl StorageFormatter for UnixSocketStorageFormatter {
    async fn format(&self, command: StorageFormatCommand) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::FormatStorage { command })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("storage formatting request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| anyhow!("connect to privileged storage helper: {error}"))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged storage helper response exceeds 1 MiB")
            }
            match serde_json::from_slice(&response)
                .map_err(|error| anyhow!("invalid privileged storage helper response: {error}"))?
            {
                PrivilegedResponse::StorageFormatted { .. } => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged storage format request rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected storage response"),
            }
        })
        .await
        .context("privileged storage helper did not respond within thirty seconds")?
    }
}

pub struct StorageFormatPlugin {
    formatter: Arc<dyn StorageFormatter>,
}

impl StorageFormatPlugin {
    pub fn with_formatter(formatter: Arc<dyn StorageFormatter>) -> Self {
        Self { formatter }
    }
}

fn device_path(value: &str) -> Result<PathBuf> {
    let path = PathBuf::from(value);
    let name = path.file_name().and_then(|part| part.to_str());
    if !path.is_absolute()
        || path.parent() != Some(std::path::Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("device must be one direct portable /dev path")
    }
    Ok(path)
}

fn command_from_input(input: serde_json::Value) -> Result<StorageFormatCommand> {
    let device = input
        .get("device")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("device is required"))?;
    let filesystem = input
        .get("filesystem")
        .ok_or_else(|| anyhow!("filesystem is required"))?
        .clone();
    let filesystem: StorageFilesystemFormat = serde_json::from_value(filesystem)?;
    let label = input
        .get("label")
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("label must be a string"))
        })
        .transpose()?;
    let confirmation = input
        .get("confirmation")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("confirmation is required"))?
        .to_owned();
    let device = device_path(device)?;
    Ok(StorageFormatCommand {
        device,
        filesystem,
        label,
        confirmation,
    })
}

#[async_trait]
impl Plugin for StorageFormatPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.format".into(),
            name: "Disk formatting".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/format".into(),
            title: "Format disk".into(),
            icon: "drive".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "format".into(),
            title: "Erase and format disk".into(),
            description: "Destructively format one unmounted direct block device after fresh administrator elevation and an exact erase confirmation.".into(),
            kind: OperationKind::Command,
            capability: "storage.format".into(),
            input_example: serde_json::json!({
                "device":"/dev/vdb",
                "filesystem":"btrfs",
                "label":"HomeKhelper data",
                "confirmation":"ERASE /dev/vdb"
            }),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation != "format" {
            bail!("unknown storage formatting operation")
        }
        let command = command_from_input(input.clone())?;
        Ok(format!("storage-device:{}", command.device.display()))
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation != "format" {
            bail!("unknown storage formatting operation")
        }
        let command = command_from_input(input)?;
        let device = command.device.clone();
        let filesystem = command.filesystem.clone();
        self.formatter.format(command).await?;
        Ok(serde_json::json!({
            "device": device,
            "filesystem": filesystem,
            "formatted": true
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct TestFormatter(Mutex<Vec<StorageFormatCommand>>);

    #[async_trait]
    impl StorageFormatter for TestFormatter {
        async fn format(&self, command: StorageFormatCommand) -> Result<()> {
            self.0.lock().unwrap().push(command);
            Ok(())
        }
    }

    #[test]
    fn only_direct_portable_device_names_are_accepted() {
        assert_eq!(device_path("/dev/vdb").unwrap(), PathBuf::from("/dev/vdb"));
        assert!(device_path("/dev/disk/by-id/drive").is_err());
        assert!(device_path("/dev/../sda").is_err());
        assert!(device_path("relative").is_err());
    }

    #[tokio::test]
    async fn format_operation_passes_a_typed_confirmed_request() {
        let formatter = Arc::new(TestFormatter(Mutex::new(Vec::new())));
        let plugin = StorageFormatPlugin::with_formatter(formatter.clone());
        let input = serde_json::json!({
            "device":"/dev/vdb", "filesystem":"ext4", "confirmation":"ERASE /dev/vdb"
        });
        assert_eq!(
            plugin.operation_resource("format", &input).unwrap(),
            "storage-device:/dev/vdb"
        );
        let output = plugin.invoke("format", input).await.unwrap();
        assert_eq!(output["formatted"], true);
        assert_eq!(
            formatter.0.lock().unwrap()[0].filesystem,
            StorageFilesystemFormat::Ext4
        );
    }
}
