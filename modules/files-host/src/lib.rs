//! Optional host-filesystem integration. Its typed helper transport is enabled only after the API
//! has verified a short-lived, browser-session-bound administrator elevation credential.
//! Linux and macOS share descriptor-based helper access: filesystem symlinks are listed but
//! never followed, keeping the authorized resource path stable through the privileged boundary.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationAuthorizationRequest, InvocationContext, MAX_INVOCATION_AUTHORIZATION_REQUESTS,
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_privileged::{HostFilesystemEntry, PrivilegedRequest, PrivilegedResponse};
use std::{
    collections::{BTreeSet, VecDeque},
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELPER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[async_trait]
pub trait HostFilesystemApplier: Send + Sync {
    async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>>;
    async fn read_text(&self, _: PathBuf) -> Result<String> {
        bail!("host text file reading is unavailable")
    }
    async fn write_text(&self, path: PathBuf, content: String) -> Result<usize>;
    async fn create_archive(
        &self,
        request: homekhelper_privileged::HostFilesystemArchiveRequest,
    ) -> Result<(usize, u64)>;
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

    async fn read_text(&self, path: PathBuf) -> Result<String> {
        let request = serde_json::to_vec(&PrivilegedRequest::HostFilesystemReadText { path })?;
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
            match serde_json::from_slice(&response)? {
                PrivilegedResponse::HostFilesystemText { content, bytes }
                    if content.len() == bytes
                        && bytes <= homekhelper_privileged::MAX_HOST_TEXT_READ_BYTES =>
                {
                    Ok(content)
                }
                PrivilegedResponse::HostFilesystemText { .. } => {
                    bail!("privileged helper returned an invalid host text response")
                }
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

    async fn create_archive(
        &self,
        request: homekhelper_privileged::HostFilesystemArchiveRequest,
    ) -> Result<(usize, u64)> {
        request.validate()?;
        let request =
            serde_json::to_vec(&PrivilegedRequest::HostFilesystemCreateArchive { request })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("host archive request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| anyhow!("connect to privileged host archive helper: {error}"))?;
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
            match serde_json::from_slice(&response)? {
                PrivilegedResponse::HostFilesystemArchiveCreated { entries, bytes } => {
                    Ok((entries, bytes))
                }
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged host archive request rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected archive response"),
            }
        })
        .await
        .context("privileged host archive helper did not respond within five seconds")?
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
    if path.contains('\0') {
        bail!("host filesystem path is invalid")
    }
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

fn relative_archive_path(value: &str) -> Result<PathBuf> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 1024
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || path.components().count() > 64
    {
        bail!("archive paths must be bounded, non-empty relative paths without traversal")
    }
    Ok(path.to_path_buf())
}

fn archive_input(
    input: &serde_json::Value,
) -> Result<homekhelper_privileged::HostFilesystemArchiveRequest> {
    let root = input
        .get("root")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("root is required"))?;
    let root_resource = host_resource(root)?;
    let root = PathBuf::from(
        root_resource
            .strip_prefix("host-file:")
            .expect("host resource"),
    );
    let entries = input
        .get("entries")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow!("entries must be an array"))?;
    let entries = entries
        .iter()
        .map(|entry| {
            relative_archive_path(
                entry
                    .as_str()
                    .ok_or_else(|| anyhow!("archive entry paths must be strings"))?,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let destination = relative_archive_path(
        input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("destination is required"))?,
    )?;
    let request = homekhelper_privileged::HostFilesystemArchiveRequest {
        root,
        entries,
        destination,
    };
    request.validate()?;
    Ok(request)
}

fn archive_child_resource(parent: &Path, entry: &HostFilesystemEntry) -> Result<String> {
    if !matches!(
        entry.kind,
        homekhelper_privileged::HostFilesystemEntryKind::Directory
            | homekhelper_privileged::HostFilesystemEntryKind::File
    ) {
        bail!("archives refuse symbolic links and special files")
    }
    let expected = parent.join(&entry.name);
    if entry.path != expected {
        bail!("host filesystem provider returned an entry outside its requested directory")
    }
    host_resource(
        expected
            .to_str()
            .ok_or_else(|| anyhow!("host archive path is not UTF-8"))?,
    )
}

async fn archive_authorization_requirements(
    applier: &dyn HostFilesystemApplier,
    request: &homekhelper_privileged::HostFilesystemArchiveRequest,
) -> Result<Vec<InvocationAuthorizationRequest>> {
    let mut requirements = BTreeSet::new();
    let root_string = request
        .root
        .to_str()
        .ok_or_else(|| anyhow!("host archive root is not UTF-8"))?;
    requirements.insert(InvocationAuthorizationRequest {
        resource: host_resource(root_string)?,
        action: "filesystem.host.read".into(),
    });
    for source in &request.entries {
        let mut parent = request.root.clone();
        let parts = source.components().collect::<Vec<_>>();
        for (index, component) in parts.iter().enumerate() {
            let Component::Normal(name) = component else {
                bail!("archive source path is invalid")
            };
            let name = name
                .to_str()
                .ok_or_else(|| anyhow!("host archive path is not UTF-8"))?;
            let children = applier.list(parent.clone()).await?;
            let child = children
                .iter()
                .find(|child| child.name == name)
                .ok_or_else(|| anyhow!("archive source is not present in the host directory"))?;
            let resource = archive_child_resource(&parent, child)?;
            requirements.insert(InvocationAuthorizationRequest {
                resource,
                action: "filesystem.host.read".into(),
            });
            parent = parent.join(name);
            if index + 1 == parts.len() {
                let mut pending = VecDeque::new();
                if child.kind == homekhelper_privileged::HostFilesystemEntryKind::Directory {
                    pending.push_back(parent.clone());
                }
                while let Some(directory) = pending.pop_front() {
                    for descendant in applier.list(directory.clone()).await? {
                        let resource = archive_child_resource(&directory, &descendant)?;
                        requirements.insert(InvocationAuthorizationRequest {
                            resource,
                            action: "filesystem.host.read".into(),
                        });
                        if descendant.kind
                            == homekhelper_privileged::HostFilesystemEntryKind::Directory
                        {
                            pending.push_back(descendant.path);
                        }
                        if requirements.len() > MAX_INVOCATION_AUTHORIZATION_REQUESTS {
                            bail!("archive tree exceeds the central authorization item limit")
                        }
                    }
                }
            }
            if requirements.len() > MAX_INVOCATION_AUTHORIZATION_REQUESTS {
                bail!("archive tree exceeds the central authorization item limit")
            }
        }
    }
    Ok(requirements.into_iter().collect())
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
                id: "read_text".into(),
                title: "Read host text file".into(),
                description: format!("Read a UTF-8 regular file up to {} KiB after administrator elevation; symlinks and kernel filesystems are refused.", homekhelper_privileged::MAX_HOST_TEXT_READ_BYTES / 1024),
                kind: OperationKind::Query,
                capability: "filesystem.host.read".into(),
                input_example: serde_json::json!({"path":"/etc/hosts"}),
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
            PluginOperation {
                id: "create_archive".into(),
                title: "Create ZIP archive".into(),
                description: "Create a bounded ZIP from selected host files without following symlinks or replacing an existing archive.".into(),
                kind: OperationKind::Command,
                capability: "filesystem.host.write".into(),
                input_example: serde_json::json!({"root":"/home/alice","entries":["Documents","notes.txt"],"destination":"Documents.zip"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "create_archive" {
            let request = archive_input(input)?;
            let destination = request.root.join(&request.destination);
            return host_resource(
                destination
                    .to_str()
                    .ok_or_else(|| anyhow!("archive destination is not UTF-8"))?,
            );
        }
        if operation != "list" && operation != "read_text" && operation != "write_text" {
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
    async fn authorization_requirements(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        if operation != "create_archive" {
            return Ok(Vec::new());
        }
        let request = archive_input(input)?;
        archive_authorization_requirements(self.applier.as_ref(), &request).await
    }
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation != "list" {
            return self.invoke(operation, input).await;
        }

        let requested_path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        let requested_resource = host_resource(requested_path)?;
        let directory = PathBuf::from(
            requested_resource
                .strip_prefix("host-file:")
                .expect("constructed host resource"),
        );
        let entries = self.applier.list(directory.clone()).await?;
        let mut visible = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.name.is_empty()
                || matches!(entry.name.as_str(), "." | "..")
                || entry.name.contains('/')
                || entry.name.chars().any(char::is_control)
                || entry.path != directory.join(&entry.name)
            {
                bail!("host filesystem provider returned an invalid child entry")
            }
            let Some(path) = entry.path.to_str() else {
                // The browser cannot safely navigate non-UTF-8 paths, so do not reveal an entry
                // that no later API request can address unambiguously.
                continue;
            };
            let resource = host_resource(path)?;
            if context.can(&resource, "filesystem.host.read").await? {
                visible.push(entry);
            }
        }
        Ok(serde_json::json!({"entries": visible}))
    }
    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation == "create_archive" {
            let (entries, bytes) = self.applier.create_archive(archive_input(&input)?).await?;
            return Ok(serde_json::json!({"entries": entries, "bytes": bytes}));
        }
        if operation != "list" && operation != "read_text" && operation != "write_text" {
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
            "read_text" => {
                let content = self.applier.read_text(PathBuf::from(path)).await?;
                let bytes = content.len();
                if bytes > homekhelper_privileged::MAX_HOST_TEXT_READ_BYTES {
                    bail!("host text file exceeds its read limit")
                }
                Ok(serde_json::json!({ "content": content, "bytes": bytes }))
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
    use homekhelper_plugin_api::InvocationAuthorizer;
    use std::collections::BTreeSet;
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

        async fn read_text(&self, path: PathBuf) -> Result<String> {
            self.requested.lock().unwrap().push(path);
            Ok("existing text".into())
        }

        async fn write_text(&self, path: PathBuf, _: String) -> Result<usize> {
            self.requested.lock().unwrap().push(path);
            Ok(1)
        }

        async fn create_archive(
            &self,
            request: homekhelper_privileged::HostFilesystemArchiveRequest,
        ) -> Result<(usize, u64)> {
            self.requested
                .lock()
                .unwrap()
                .push(request.root.join(&request.destination));
            Ok((request.entries.len(), 9))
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
    async fn text_read_uses_the_validated_resource_and_returns_content() {
        let applier = Arc::new(TestApplier {
            requested: Mutex::new(Vec::new()),
        });
        let plugin = HostFilesPlugin::with_applier(applier.clone());
        assert_eq!(
            plugin
                .operation_resource("read_text", &serde_json::json!({"path":"/etc/hosts"}))
                .unwrap(),
            "host-file:/etc/hosts"
        );
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "read_text")
            .unwrap();
        assert_eq!(operation.capability, "filesystem.host.read");

        let output = plugin
            .invoke("read_text", serde_json::json!({"path":"/etc/hosts"}))
            .await
            .unwrap();
        assert_eq!(output["content"], "existing text");
        assert_eq!(output["bytes"], "existing text".len());
        assert_eq!(
            applier.requested.lock().unwrap().as_slice(),
            [PathBuf::from("/etc/hosts")]
        );
        assert!(
            plugin
                .invoke("read_text", serde_json::json!({"path":"/etc/../shadow"}))
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke("read_text", serde_json::json!({"path":"/etc/hosts"}))
                .await
                .is_ok()
        );
    }

    struct AclListingApplier;

    #[async_trait]
    impl HostFilesystemApplier for AclListingApplier {
        async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>> {
            assert_eq!(path, Path::new("/srv"));
            Ok(vec![
                HostFilesystemEntry {
                    name: "public.txt".into(),
                    path: PathBuf::from("/srv/public.txt"),
                    kind: homekhelper_privileged::HostFilesystemEntryKind::File,
                },
                HostFilesystemEntry {
                    name: "private".into(),
                    path: PathBuf::from("/srv/private"),
                    kind: homekhelper_privileged::HostFilesystemEntryKind::Directory,
                },
            ])
        }

        async fn write_text(&self, _: PathBuf, _: String) -> Result<usize> {
            unreachable!("this test only lists a directory")
        }

        async fn create_archive(
            &self,
            _: homekhelper_privileged::HostFilesystemArchiveRequest,
        ) -> Result<(usize, u64)> {
            unreachable!("this test only lists a directory")
        }
    }

    struct PathAuthorizer {
        allowed: BTreeSet<String>,
        checked: Mutex<Vec<(String, String)>>,
    }

    #[async_trait]
    impl InvocationAuthorizer for PathAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            self.checked
                .lock()
                .unwrap()
                .push((resource.to_owned(), action.to_owned()));
            Ok(self.allowed.contains(resource))
        }
    }

    #[tokio::test]
    async fn list_filters_children_using_the_central_acl() {
        let plugin = HostFilesPlugin::with_applier(Arc::new(AclListingApplier));
        let authorizer = Arc::new(PathAuthorizer {
            allowed: BTreeSet::from(["host-file:/srv/public.txt".to_owned()]),
            checked: Mutex::new(Vec::new()),
        });
        let context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            authorizer.clone(),
        );

        let output = plugin
            .invoke_with_context("list", serde_json::json!({"path":"/srv"}), context)
            .await
            .unwrap();

        assert_eq!(output["entries"].as_array().unwrap().len(), 1);
        assert_eq!(output["entries"][0]["name"], "public.txt");
        assert_eq!(
            *authorizer.checked.lock().unwrap(),
            vec![
                (
                    "host-file:/srv/public.txt".into(),
                    "filesystem.host.read".into()
                ),
                (
                    "host-file:/srv/private".into(),
                    "filesystem.host.read".into()
                ),
            ]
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

    struct ArchiveApplier;

    #[async_trait]
    impl HostFilesystemApplier for ArchiveApplier {
        async fn list(&self, path: PathBuf) -> Result<Vec<HostFilesystemEntry>> {
            let entries = if path == Path::new("/srv") {
                vec![HostFilesystemEntry {
                    name: "docs".into(),
                    path: PathBuf::from("/srv/docs"),
                    kind: homekhelper_privileged::HostFilesystemEntryKind::Directory,
                }]
            } else if path == Path::new("/srv/docs") {
                vec![HostFilesystemEntry {
                    name: "note.txt".into(),
                    path: PathBuf::from("/srv/docs/note.txt"),
                    kind: homekhelper_privileged::HostFilesystemEntryKind::File,
                }]
            } else {
                Vec::new()
            };
            Ok(entries)
        }

        async fn write_text(&self, _: PathBuf, _: String) -> Result<usize> {
            unreachable!("archive authorization does not write text")
        }

        async fn create_archive(
            &self,
            _: homekhelper_privileged::HostFilesystemArchiveRequest,
        ) -> Result<(usize, u64)> {
            Ok((2, 12))
        }
    }

    #[tokio::test]
    async fn archive_checks_read_acl_for_root_directory_and_each_nested_file() {
        let plugin = HostFilesPlugin::with_applier(Arc::new(ArchiveApplier));
        let requirements = plugin
            .authorization_requirements(
                "create_archive",
                &serde_json::json!({
                    "root":"/srv",
                    "entries":["docs"],
                    "destination":"docs.zip"
                }),
            )
            .await
            .unwrap();
        let resources = requirements
            .iter()
            .map(|requirement| requirement.resource.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            resources,
            BTreeSet::from([
                "host-file:/srv",
                "host-file:/srv/docs",
                "host-file:/srv/docs/note.txt",
            ])
        );
        assert!(
            requirements
                .iter()
                .all(|requirement| requirement.action == "filesystem.host.read")
        );
        assert_eq!(
            plugin
                .operation_resource(
                    "create_archive",
                    &serde_json::json!({"root":"/srv","entries":["docs"],"destination":"docs.zip"})
                )
                .unwrap(),
            "host-file:/srv/docs.zip"
        );
    }

    #[tokio::test]
    async fn archive_request_rejects_traversal_and_reports_creation() {
        let plugin = HostFilesPlugin::with_applier(Arc::new(ArchiveApplier));
        assert!(
            plugin
                .operation_resource(
                    "create_archive",
                    &serde_json::json!({"root":"/srv","entries":["../secret"],"destination":"out.zip"})
                )
                .is_err()
        );
        assert!(
            plugin
                .invoke(
                    "create_archive",
                    serde_json::json!({"root":"/srv","entries":["docs"],"destination":"../out.zip"})
                )
                .await
                .is_err()
        );
        let response = plugin
            .invoke(
                "create_archive",
                serde_json::json!({"root":"/srv","entries":["docs"],"destination":"out.zip"}),
            )
            .await
            .unwrap();
        assert_eq!(response["entries"], 2);
        assert_eq!(response["bytes"], 12);
    }
}
