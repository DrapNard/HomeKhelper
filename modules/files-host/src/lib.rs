//! Optional host-filesystem integration. Its typed helper transport is enabled only after the API
//! has verified a short-lived, browser-session-bound administrator elevation credential.
//! Linux and macOS share descriptor-based helper access: filesystem symlinks are listed but
//! never followed, keeping the authorized resource path stable through the privileged boundary.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{HostFilesystemEntry, PrivilegedRequest, PrivilegedResponse};
use std::{path::PathBuf, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[async_trait]
pub trait HostFilesystemApplier: Send + Sync {
    async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>>;
    async fn write_text(&self, path: PathBuf, content: String) -> Result<usize>;
}

pub struct UnixSocketHostFilesystemApplier {
    socket: PathBuf,
}

impl UnixSocketHostFilesystemApplier {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl HostFilesystemApplier for UnixSocketHostFilesystemApplier {
    async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>> {
        let request = serde_json::to_vec(&PrivilegedRequest::HostFilesystemList { path })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("host filesystem request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| {
                    anyhow!("connect to privileged host filesystem helper: {error}")
                })?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged helper response exceeds 1 MiB")
            }
            match serde_json::from_slice(&response)
                .map_err(|error| anyhow!("invalid privileged helper response: {error}"))?
            {
                PrivilegedResponse::HostFilesystemEntries { entries } => Ok(entries),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged host filesystem request rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged host filesystem helper did not respond within five seconds")?
    }

    async fn write_text(&self, path: PathBuf, content: String) -> Result<usize> {
        let request =
            serde_json::to_vec(&PrivilegedRequest::HostFilesystemWriteText { path, content })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("host filesystem request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| {
                    anyhow!("connect to privileged host filesystem helper: {error}")
                })?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            match serde_json::from_slice(&response)? {
                PrivilegedResponse::HostFilesystemWritten { bytes } => Ok(bytes),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged host filesystem request rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged host filesystem helper did not respond within five seconds")?
    }
}

pub struct HostFilesPlugin {
    applier: Arc<dyn HostFilesystemApplier>,
}

impl HostFilesPlugin {
    pub fn with_applier(applier: Arc<dyn HostFilesystemApplier>) -> Self {
        Self { applier }
    }
}

fn host_resource(path: &str) -> Result<String> {
    let path = std::path::Path::new(path);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        bail!("host filesystem path is invalid")
    }
    let normalized = path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    Ok(if normalized.is_empty() {
        "host-file:/".into()
    } else {
        format!("host-file:/{normalized}")
    })
}

#[async_trait]
impl Plugin for HostFilesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "files.host".into(),
            name: "Host files".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/host-files".into(),
            title: "System files".into(),
            icon: "folder".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List host directory".into(),
                description:
                    "Read-only host directory listing protected by the central filesystem ACL."
                        .into(),
                kind: OperationKind::Query,
                capability: "filesystem.host.read".into(),
                input_example: serde_json::json!({"path":"/"}),
            },
            PluginOperation {
                id: "write_text".into(),
                title: "Write host text file".into(),
                description: "Create or replace a bounded text file after administrator elevation."
                    .into(),
                kind: OperationKind::Command,
                capability: "filesystem.host.write".into(),
                input_example: serde_json::json!({"path":"/root/example.txt","content":"Hello from HomeKhelper"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation != "list" && operation != "write_text" {
            bail!("unknown host filesystem operation")
        }
        let path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("path is required"))?;
        if path.contains('\0') {
            return Err(anyhow!("host filesystem path is invalid"));
        }
        host_resource(path)
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation != "list" && operation != "write_text" {
            bail!("unknown host filesystem operation")
        }
        let path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        let resource = host_resource(path)?;
        let path = resource
            .strip_prefix("host-file:")
            .expect("constructed host resource");
        match operation {
            "list" => {
                Ok(serde_json::json!({ "entries": self.applier.list(PathBuf::from(path)).await? }))
            }
            "write_text" => {
                let content = input
                    .get("content")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("content is required"))?;
                Ok(
                    serde_json::json!({ "bytes": self.applier.write_text(PathBuf::from(path), content.to_owned()).await? }),
                )
            }
            _ => unreachable!("validated host operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct TestApplier {
        requested: Mutex<Vec<PathBuf>>,
    }

    #[async_trait]
    impl HostFilesystemApplier for TestApplier {
        async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>> {
            self.requested.lock().unwrap().push(path);
            Ok(vec![HostFilesystemEntry {
                name: "home".into(),
                path: PathBuf::from("/home"),
                kind: homekhelper_privileged::HostFilesystemEntryKind::Directory,
            }])
        }

        async fn write_text(&self, path: PathBuf, _: String) -> Result<usize> {
            self.requested.lock().unwrap().push(path);
            Ok(1)
        }
    }

    #[test]
    fn host_paths_are_absolute_and_cannot_traverse() {
        assert_eq!(super::host_resource("/").unwrap(), "host-file:/");
        assert_eq!(
            super::host_resource("/srv/media").unwrap(),
            "host-file:/srv/media"
        );
        assert!(super::host_resource("srv/media").is_err());
        assert!(super::host_resource("/srv/../etc").is_err());
    }

    #[tokio::test]
    async fn list_invocation_uses_the_validated_host_path_and_returns_entries() {
        let applier = Arc::new(TestApplier {
            requested: Mutex::new(Vec::new()),
        });
        let plugin = HostFilesPlugin::with_applier(applier.clone());
        let output = plugin
            .invoke("list", serde_json::json!({"path":"/srv"}))
            .await
            .unwrap();
        assert_eq!(
            applier.requested.lock().unwrap().as_slice(),
            [PathBuf::from("/srv")]
        );
        assert_eq!(output["entries"][0]["name"], "home");
        assert!(
            plugin
                .invoke("list", serde_json::json!({"path":"/srv/../etc"}))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn text_write_uses_the_validated_host_path() {
        let applier = Arc::new(TestApplier {
            requested: Mutex::new(Vec::new()),
        });
        let plugin = HostFilesPlugin::with_applier(applier.clone());
        let output = plugin
            .invoke(
                "write_text",
                serde_json::json!({"path":"/tmp/note.txt", "content":"hello"}),
            )
            .await
            .unwrap();
        assert_eq!(
            applier.requested.lock().unwrap().as_slice(),
            [PathBuf::from("/tmp/note.txt")]
        );
        assert_eq!(output["bytes"], 1);
        assert!(
            plugin
                .invoke(
                    "write_text",
                    serde_json::json!({"path":"/tmp/../etc/passwd", "content":"no"}),
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke("write_text", serde_json::json!({"path":"/tmp/note.txt"}))
                .await
                .is_err()
        );
    }
}
