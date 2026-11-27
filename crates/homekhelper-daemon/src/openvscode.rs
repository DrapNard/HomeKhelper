//! Security contract for disposable OpenVSCode sessions.
//!
//! This module intentionally does not use the generic application proxy: editor HTML and
//! JavaScript must never be served from the dashboard origin. The adapter contract below is
//! narrower than a general container API and makes the editor's required isolation explicit.
//! A concrete adapter must reject any launch request that it cannot enforce.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{InvocationAuthorizer, TrustedPolicyContext};
use homekhelper_privileged::{
    ContainerRuntime, OPENVSCODE_HELPER_RPC_TIMEOUT, OpenVsCodeAction, OpenVsCodeEndpoint,
    PrivilegedRequest, PrivilegedResponse, validate_openvscode_endpoint,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use uuid::Uuid;

/// The fixed loopback publication permits only one concurrently active editor session.
pub const MAX_SESSIONS: usize = 1;
pub const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(60 * 60);
pub const MAX_SESSION_IDLE: Duration = Duration::from_secs(5 * 60);
pub const CONTAINER_PORT: u16 = 3000;
const WORKSPACE_MOUNT: &str = "/workspace";
const UPSTREAM_READY_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_RETRY_INTERVAL: Duration = Duration::from_millis(250);
pub const MAX_WORKSPACE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Exact editor container settings. No caller-controlled argv, devices, environment, network,
/// additional mounts, or port bindings are representable in this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenVsCodeLaunch {
    pub id: String,
    pub session_id: Uuid,
    pub image: String,
    pub workspace: PathBuf,
    pub container_port: u16,
    pub workspace_mount: &'static str,
    pub workspace_read_only: bool,
    pub root_filesystem_read_only: bool,
    pub drop_all_capabilities: bool,
    pub no_new_privileges: bool,
    pub memory_limit_bytes: u64,
    pub process_limit: u32,
    pub no_external_egress: bool,
    pub devices: Vec<PathBuf>,
}

impl OpenVsCodeLaunch {
    fn new(id: Uuid, image: &str, workspace: PathBuf) -> Result<Self> {
        validate_digest_image(image)?;
        Ok(Self {
            id: format!("hk-openvscode-{id}"),
            session_id: id,
            image: image.to_owned(),
            workspace,
            container_port: CONTAINER_PORT,
            workspace_mount: WORKSPACE_MOUNT,
            workspace_read_only: false,
            root_filesystem_read_only: true,
            drop_all_capabilities: true,
            no_new_privileges: true,
            memory_limit_bytes: 2 * 1024 * 1024 * 1024,
            process_limit: 256,
            no_external_egress: true,
            devices: Vec::new(),
        })
    }
}

/// The provider must implement these controls as runtime-enforced settings, not as advisory
/// metadata. Implementations should be backed by HomeKhelper's typed container/helper boundary.
#[async_trait]
pub trait OpenVsCodeContainerProvider: Send + Sync {
    /// On error, implementations must remove any partially created runtime state.
    async fn create_and_start(&self, launch: &OpenVsCodeLaunch) -> Result<OpenVsCodeEndpoint>;
    async fn stop_and_remove(&self, id: &str) -> Result<()>;
}

/// Linux adapter to the privileged helper's editor-specific typed protocol. The generic Docker
/// and Podman plugin contracts are intentionally not used for this fixed-profile workload.
pub struct UnixSocketOpenVsCodeProvider {
    socket: PathBuf,
    runtime: ContainerRuntime,
    workspace_root: PathBuf,
    readiness_timeout: Duration,
}

impl UnixSocketOpenVsCodeProvider {
    pub fn new(
        socket: impl Into<PathBuf>,
        runtime: ContainerRuntime,
        workspace_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            socket: socket.into(),
            runtime,
            workspace_root: workspace_root.into(),
            readiness_timeout: UPSTREAM_READY_TIMEOUT,
        }
    }

    pub fn for_workspace_store(
        socket: impl Into<PathBuf>,
        runtime: ContainerRuntime,
        workspaces: &ManagedOpenVsCodeWorkspaceStore,
    ) -> Self {
        Self::new(socket, runtime, workspaces.workspace_root().to_path_buf())
    }

    #[cfg(test)]
    fn with_readiness_timeout(mut self, timeout: Duration) -> Self {
        self.readiness_timeout = timeout;
        self
    }

    async fn call(&self, command: OpenVsCodeAction) -> Result<String> {
        self.call_with_timeout(command, OPENVSCODE_HELPER_RPC_TIMEOUT)
            .await
    }

    async fn call_with_timeout(
        &self,
        command: OpenVsCodeAction,
        timeout: Duration,
    ) -> Result<String> {
        let request = serde_json::to_vec(&PrivilegedRequest::OpenVsCode {
            runtime: self.runtime.clone(),
            command,
        })?;
        let response = tokio::time::timeout(timeout, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket).await?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut bytes = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .await?;
            if bytes.len() > homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES {
                bail!("OpenVSCode helper response exceeds its limit")
            }
            Ok::<_, anyhow::Error>(serde_json::from_slice::<PrivilegedResponse>(&bytes)?)
        })
        .await
        .context("OpenVSCode helper timed out")??;
        match response {
            PrivilegedResponse::Containers { output } => Ok(output),
            PrivilegedResponse::Applied => Ok(String::new()),
            PrivilegedResponse::Rejected { message } => {
                bail!("OpenVSCode helper rejected lifecycle request: {message}")
            }
            _ => bail!("unexpected OpenVSCode helper response"),
        }
    }
}

#[async_trait]
impl OpenVsCodeContainerProvider for UnixSocketOpenVsCodeProvider {
    async fn create_and_start(&self, launch: &OpenVsCodeLaunch) -> Result<OpenVsCodeEndpoint> {
        let expected_id = format!("hk-openvscode-{}", launch.session_id);
        let expected_workspace = tokio::fs::canonicalize(
            self.workspace_root
                .join(launch.session_id.to_string())
                .join("workspace"),
        )
        .await
        .context("resolve expected OpenVSCode workspace for helper request")?;
        if launch.id != expected_id
            || launch.workspace != expected_workspace
            || launch.workspace_mount != WORKSPACE_MOUNT
            || launch.workspace_read_only
            || !launch.root_filesystem_read_only
            || !launch.drop_all_capabilities
            || !launch.no_new_privileges
            || !launch.no_external_egress
            || !launch.devices.is_empty()
            || launch.memory_limit_bytes != 2 * 1024 * 1024 * 1024
            || launch.process_limit != 256
        {
            bail!("OpenVSCode launch request does not match the fixed isolation profile")
        }
        let helper_started_at = Instant::now();
        let response = match self
            .call(OpenVsCodeAction::Create {
                id: launch.session_id,
                image: launch.image.clone(),
            })
            .await
        {
            Ok(response) => {
                tracing::info!(
                    elapsed_ms = helper_started_at.elapsed().as_millis() as u64,
                    outcome = "success",
                    "OpenVSCode provider helper response finished"
                );
                response
            }
            Err(error) => {
                tracing::warn!(
                    elapsed_ms = helper_started_at.elapsed().as_millis() as u64,
                    outcome = "error",
                    "OpenVSCode provider helper response finished"
                );
                return Err(error);
            }
        };
        let endpoint = match parse_openvscode_endpoint(&response, launch) {
            Ok(endpoint) => endpoint,
            Err(startup_error) => {
                self.call(OpenVsCodeAction::Remove {
                    id: launch.session_id,
                })
                .await
                .context("remove OpenVSCode container with invalid endpoint")?;
                return Err(startup_error).context("validate OpenVSCode container endpoint");
            }
        };
        let readiness_started_at = Instant::now();
        let readiness_result =
            wait_for_private_upstream(endpoint.address, self.readiness_timeout).await;
        tracing::info!(
            elapsed_ms = readiness_started_at.elapsed().as_millis() as u64,
            outcome = if readiness_result.is_ok() {
                "success"
            } else {
                "error"
            },
            "OpenVSCode private upstream readiness finished"
        );
        if let Err(startup_error) = readiness_result {
            match self
                .call(OpenVsCodeAction::Remove {
                    id: launch.session_id,
                })
                .await
            {
                Ok(_) => {
                    return Err(startup_error).context("OpenVSCode container did not become ready");
                }
                Err(cleanup_error) => {
                    bail!(
                        "OpenVSCode container did not become ready ({startup_error:#}); cleanup also failed ({cleanup_error:#})"
                    )
                }
            }
        }
        Ok(endpoint)
    }

    async fn stop_and_remove(&self, id: &str) -> Result<()> {
        let session_id = id
            .strip_prefix("hk-openvscode-")
            .and_then(|value| Uuid::parse_str(value).ok())
            .context("invalid managed OpenVSCode container id")?;
        self.call(OpenVsCodeAction::Remove { id: session_id })
            .await
            .map(|_| ())
    }
}

fn parse_openvscode_endpoint(
    output: &str,
    launch: &OpenVsCodeLaunch,
) -> Result<OpenVsCodeEndpoint> {
    let endpoint: OpenVsCodeEndpoint =
        serde_json::from_str(output.trim()).context("decode OpenVSCode helper endpoint")?;
    validate_openvscode_endpoint(&endpoint, launch.session_id)?;
    if endpoint.container_id != launch.id || endpoint.address.port() != launch.container_port {
        bail!("OpenVSCode helper endpoint does not match the launch profile")
    }
    Ok(endpoint)
}

fn is_private_bridge_address(address: SocketAddr) -> bool {
    let std::net::IpAddr::V4(ip) = address.ip() else {
        return false;
    };
    let octets = ip.octets();
    (octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168))
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
}

/// Wait for the editor root to return HTML through its exact private bridge address. The proxy
/// environment is disabled and RFC1918 plus the fixed container port are checked before the
/// request, so this endpoint cannot be used as a general network probe.
async fn wait_for_private_upstream(target: SocketAddr, timeout: Duration) -> Result<()> {
    if !is_private_bridge_address(target) || target.port() != CONTAINER_PORT {
        bail!("OpenVSCode readiness target is outside its private container endpoint")
    }
    wait_for_upstream_response(target, timeout).await
}

#[cfg(test)]
async fn wait_for_loopback_upstream(target: SocketAddr, timeout: Duration) -> Result<()> {
    if !target.ip().is_loopback() || target.port() == 0 {
        bail!("test editor readiness target must be a nonzero loopback socket")
    }
    wait_for_upstream_response(target, timeout).await
}

async fn wait_for_upstream_response(target: SocketAddr, timeout: Duration) -> Result<()> {
    let request_timeout = timeout.min(Duration::from_secs(2));
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(request_timeout)
        .build()
        .context("build private-bridge OpenVSCode health client")?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_error = None;
    loop {
        match tokio::time::timeout_at(deadline, client.get(format!("http://{target}/")).send())
            .await
        {
            Ok(Ok(response)) if response.status().is_success() => {
                let content_type = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                if content_type
                    .split(';')
                    .next()
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/html"))
                {
                    return Ok(());
                }
                last_error = Some(anyhow::anyhow!(
                    "editor root returned non-HTML content type {content_type:?}"
                ));
            }
            Ok(Ok(response)) => {
                last_error = Some(anyhow::anyhow!(
                    "editor root returned HTTP status {}",
                    response.status()
                ));
            }
            Ok(Err(error)) => last_error = Some(anyhow::anyhow!("{error}")),
            Err(_) => {
                bail!(
                    "OpenVSCode private bridge endpoint {target} did not become ready: {}",
                    last_error
                        .map(|error| format!("{error:#}"))
                        .unwrap_or_else(|| "readiness deadline elapsed".into())
                )
            }
        }
        tokio::time::sleep_until(std::cmp::min(
            deadline,
            tokio::time::Instant::now() + UPSTREAM_RETRY_INTERVAL,
        ))
        .await;
    }
}

/// Workspace staging is deliberately limited to one selected managed file. This prevents a
/// directory bind mount from exposing siblings whose ACLs were never checked. The implementation
/// must make a private per-session copy and return its canonical path beneath its managed root.
#[async_trait]
pub trait OpenVsCodeWorkspaceStore: Send + Sync {
    /// Canonical managed root dedicated to disposable editor workspaces.
    fn root(&self) -> &Path;
    async fn stage_one_file(&self, session: Uuid, selected_file: &str) -> Result<PathBuf>;
    /// Atomically publish only the originally staged file. `false` means the source changed
    /// after session start and the caller must surface a conflict.
    async fn commit(
        &self,
        _session: Uuid,
        _authorizer: &dyn InvocationAuthorizer,
        _context: &TrustedPolicyContext,
    ) -> Result<WorkspaceCommitResult> {
        bail!("OpenVSCode workspace publication is unavailable")
    }
    async fn remove(&self, session: Uuid) -> Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceCommitResult {
    Saved,
    Conflict,
    Denied,
}

struct StagedWorkspace {
    selected_file: String,
    original_sha256: [u8; 32],
    original_mode: u32,
}

/// Concrete per-session workspace store. It copies exactly one ACL-selected managed file to a
/// new private directory beneath the daemon's managed files root; no shared files-root bind mount
/// or caller-selected host path crosses into the privileged helper.
pub struct ManagedOpenVsCodeWorkspaceStore {
    files_root: PathBuf,
    workspace_root: PathBuf,
    staged: Mutex<HashMap<Uuid, StagedWorkspace>>,
}

impl ManagedOpenVsCodeWorkspaceStore {
    pub fn new(files_root: impl Into<PathBuf>) -> Self {
        let files_root = files_root.into();
        Self {
            workspace_root: files_root.join("openvscode"),
            files_root,
            staged: Mutex::new(HashMap::new()),
        }
    }

    /// Root shared with the privileged container provider for this dedicated feature.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }
}

#[async_trait]
impl OpenVsCodeWorkspaceStore for ManagedOpenVsCodeWorkspaceStore {
    fn root(&self) -> &Path {
        // The root is a fixed child of the central managed files root, not caller input.
        // `openvscode` is intentionally not mounted by other generic app paths.
        &self.workspace_root
    }

    async fn stage_one_file(&self, session: Uuid, selected_file: &str) -> Result<PathBuf> {
        validate_managed_path(selected_file)?;
        let files_root = tokio::fs::canonicalize(&self.files_root)
            .await
            .context("resolve central managed files root")?;
        let source = files_root.join(selected_file);
        let metadata = tokio::fs::symlink_metadata(&source)
            .await
            .context("inspect selected managed editor file")?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            bail!("OpenVSCode can only stage one regular managed file")
        }
        if metadata.len() > MAX_WORKSPACE_FILE_BYTES {
            bail!("selected editor file exceeds its 64 MiB workspace limit")
        }
        let canonical_source = tokio::fs::canonicalize(&source)
            .await
            .context("resolve selected managed editor file")?;
        if canonical_source != source || !canonical_source.starts_with(&files_root) {
            bail!("selected managed editor file escaped its files root")
        }
        let name = Path::new(selected_file)
            .file_name()
            .context("selected editor file has no filename")?;
        let workspace_root = files_root.join("openvscode");
        match tokio::fs::symlink_metadata(&workspace_root).await {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                bail!("dedicated editor workspace root is not a real directory")
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tokio::fs::create_dir(&workspace_root)
                    .await
                    .context("create dedicated editor workspace root")?;
            }
            Err(error) => return Err(error).context("inspect dedicated editor workspace root"),
        }
        tokio::fs::set_permissions(&workspace_root, std::fs::Permissions::from_mode(0o700)).await?;
        let session_root = workspace_root.join(session.to_string());
        tokio::fs::create_dir(&session_root)
            .await
            .context("create per-session editor directory")?;
        tokio::fs::set_permissions(&session_root, std::fs::Permissions::from_mode(0o700)).await?;
        let workspace = session_root.join("workspace");
        tokio::fs::create_dir(&workspace)
            .await
            .context("create per-session editor workspace")?;
        // The privileged helper runs the container with the authenticated daemon's exact
        // UID/GID. Keep the mount owner-only; the container can write as that identity while
        // unrelated local users cannot traverse the 0700 session parent.
        tokio::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).await?;
        let destination = workspace.join(name);
        let source_file = tokio::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&source)
            .await
            .context("open selected managed editor file without following links")?;
        let mut source_bytes = Vec::new();
        source_file
            .take(MAX_WORKSPACE_FILE_BYTES + 1)
            .read_to_end(&mut source_bytes)
            .await
            .context("read selected managed editor file")?;
        if source_bytes.len() as u64 > MAX_WORKSPACE_FILE_BYTES {
            let _ = tokio::fs::remove_dir_all(&session_root).await;
            bail!("selected editor file grew beyond its workspace size limit")
        }
        let original_sha256: [u8; 32] = Sha256::digest(&source_bytes).into();
        let original_mode = metadata.permissions().mode() & 0o777;
        let mut destination_file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&destination)
            .await
            .context("create isolated editor copy")?;
        destination_file.write_all(&source_bytes).await?;
        destination_file.flush().await?;
        tokio::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600)).await?;
        self.staged.lock().await.insert(
            session,
            StagedWorkspace {
                selected_file: selected_file.to_owned(),
                original_sha256,
                original_mode,
            },
        );
        Ok(workspace)
    }

    async fn commit(
        &self,
        session: Uuid,
        authorizer: &dyn InvocationAuthorizer,
        context: &TrustedPolicyContext,
    ) -> Result<WorkspaceCommitResult> {
        let mut staged = self.staged.lock().await;
        let state = staged
            .get_mut(&session)
            .context("OpenVSCode session workspace is unavailable")?;
        let files_root = tokio::fs::canonicalize(&self.files_root)
            .await
            .context("resolve central managed files root")?;
        let source = files_root.join(&state.selected_file);
        let source_metadata = tokio::fs::symlink_metadata(&source)
            .await
            .context("inspect managed editor source before save")?;
        if source_metadata.file_type().is_symlink() || !source_metadata.is_file() {
            bail!("managed editor source is no longer a regular file")
        }
        if source_metadata.nlink() != 1 {
            bail!("managed editor source has an ambiguous hard-link alias")
        }
        if source_metadata.permissions().mode() & 0o777 != state.original_mode {
            return Ok(WorkspaceCommitResult::Conflict);
        }
        let canonical_source = tokio::fs::canonicalize(&source)
            .await
            .context("resolve managed editor source before save")?;
        if canonical_source != source || !canonical_source.starts_with(&files_root) {
            bail!("managed editor source escaped its files root")
        }
        let current_bytes = read_bounded_nofollow(&source).await?;
        if <[u8; 32]>::from(Sha256::digest(&current_bytes)) != state.original_sha256 {
            return Ok(WorkspaceCommitResult::Conflict);
        }

        let workspace = self
            .workspace_root
            .join(session.to_string())
            .join("workspace");
        let filename = Path::new(&state.selected_file)
            .file_name()
            .context("managed editor source has no filename")?;
        let edited_file = workspace.join(filename);
        let edited_metadata = tokio::fs::symlink_metadata(&edited_file)
            .await
            .context("inspect edited workspace file")?;
        if edited_metadata.file_type().is_symlink() || !edited_metadata.is_file() {
            bail!("edited workspace file is not a regular file")
        }
        let edited_bytes = read_bounded_nofollow(&edited_file).await?;
        let parent = source
            .parent()
            .context("managed editor source has no parent directory")?;
        let temporary = parent.join(format!(".homekhelper-editor-{}.tmp", Uuid::new_v4()));
        let mut temporary_file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(state.original_mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .await
            .context("create atomic editor save file")?;
        let publish = async {
            temporary_file.write_all(&edited_bytes).await?;
            temporary_file.flush().await?;
            temporary_file.sync_all().await?;
            tokio::fs::set_permissions(
                &temporary,
                std::fs::Permissions::from_mode(state.original_mode),
            )
            .await?;
            let latest = read_bounded_nofollow(&source).await?;
            let latest_metadata = tokio::fs::symlink_metadata(&source).await?;
            if <[u8; 32]>::from(Sha256::digest(&latest)) != state.original_sha256
                || latest_metadata.permissions().mode() & 0o777 != state.original_mode
            {
                return Ok::<WorkspaceCommitResult, anyhow::Error>(WorkspaceCommitResult::Conflict);
            }
            if !authorizer
                .can_with_context(
                    &format!("file:/{}", state.selected_file),
                    "file.write",
                    context,
                )
                .await?
            {
                return Ok(WorkspaceCommitResult::Denied);
            }
            tokio::fs::rename(&temporary, &source)
                .await
                .context("atomically publish edited managed file")?;
            Ok(WorkspaceCommitResult::Saved)
        }
        .await;
        if !matches!(&publish, Ok(WorkspaceCommitResult::Saved)) {
            let _ = tokio::fs::remove_file(&temporary).await;
        }
        match publish {
            Ok(WorkspaceCommitResult::Saved) => {
                state.original_sha256 = Sha256::digest(&edited_bytes).into();
                Ok(WorkspaceCommitResult::Saved)
            }
            Ok(result) => Ok(result),
            Err(error) => Err(error),
        }
    }

    async fn remove(&self, session: Uuid) -> Result<()> {
        let root = self.root();
        let session_root = root.join(session.to_string());
        match tokio::fs::symlink_metadata(&session_root).await {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                bail!("OpenVSCode session workspace is not a real directory")
            }
            Ok(_) => {
                tokio::fs::remove_dir_all(session_root)
                    .await
                    .context("remove isolated editor workspace")?;
                self.staged.lock().await.remove(&session);
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.staged.lock().await.remove(&session);
                Ok(())
            }
            Err(error) => Err(error).context("inspect isolated editor workspace"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenVsCodeSession {
    pub id: Uuid,
    /// An opaque, separately configured HTTPS origin such as
    /// `https://<session>.editor.example:8081`. It must not share the dashboard hostname.
    pub origin: String,
    /// One-time ticket. The gateway must exchange it for a host-only HttpOnly cookie and redirect
    /// to the clean editor URL before it proxies any editor content.
    pub launch_token: String,
    pub expires_in_seconds: u64,
}

struct SessionEntry {
    subject: String,
    selected_file: String,
    authorizer: Arc<dyn InvocationAuthorizer>,
    trusted_policy_context: TrustedPolicyContext,
    container_id: String,
    origin: String,
    launch_token: Option<String>,
    proxy_cookie: Option<String>,
    upstream: SocketAddr,
    expires_at: Instant,
    last_activity: Arc<StdMutex<Instant>>,
    active_sockets: Arc<AtomicUsize>,
    shutdown_sockets: tokio::sync::watch::Sender<bool>,
    container_removed: bool,
}

/// In-memory lifecycle manager: sessions are intentionally disposable and are not restored after
/// a daemon restart. Cleanup stops the runtime first, then removes the only staged file tree.
pub struct OpenVsCodeSessions {
    provider: Arc<dyn OpenVsCodeContainerProvider>,
    workspaces: Arc<dyn OpenVsCodeWorkspaceStore>,
    image: String,
    editor_origin_suffix: String,
    proxy_port: u16,
    sessions: Mutex<HashMap<Uuid, SessionEntry>>,
}

impl OpenVsCodeSessions {
    pub fn new(
        provider: Arc<dyn OpenVsCodeContainerProvider>,
        workspaces: Arc<dyn OpenVsCodeWorkspaceStore>,
        image: impl Into<String>,
        editor_origin_suffix: impl Into<String>,
        proxy_port: u16,
    ) -> Result<Self> {
        let image = image.into();
        validate_digest_image(&image)?;
        let editor_origin_suffix = editor_origin_suffix.into();
        validate_origin_suffix(&editor_origin_suffix)?;
        if proxy_port == 0 {
            bail!("editor proxy port must be nonzero")
        }
        Ok(Self {
            provider,
            workspaces,
            image,
            editor_origin_suffix,
            proxy_port,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Start only after both exact-file ACL checks succeed. `selected_file` is an API-validated
    /// relative managed path; callers cannot supply a host path.
    pub async fn start(
        &self,
        subject: &str,
        selected_file: &str,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> Result<OpenVsCodeSession> {
        validate_managed_path(selected_file)?;
        if subject.is_empty() || subject.len() > 256 {
            bail!("editor subject is invalid")
        }
        let resource = format!("file:/{selected_file}");
        for action in ["file.read", "file.write"] {
            if !authorizer
                .can_with_context(&resource, action, &context)
                .await
                .with_context(|| format!("authorize editor workspace {action}"))?
            {
                bail!("editor workspace access denied")
            }
        }

        let mut sessions = self.sessions.lock().await;
        self.reap_expired_locked(&mut sessions).await;
        if sessions.len() >= MAX_SESSIONS {
            bail!("editor session limit reached")
        }
        let id = Uuid::new_v4();
        let launch_token = opaque_token();
        let workspace = match self.workspaces.stage_one_file(id, selected_file).await {
            Ok(workspace) => workspace,
            Err(error) => {
                let _ = self.workspaces.remove(id).await;
                return Err(error).context("stage isolated editor workspace");
            }
        };
        let canonical_root = match tokio::fs::canonicalize(self.workspaces.root()).await {
            Ok(root) => root,
            Err(error) => {
                let _ = self.workspaces.remove(id).await;
                return Err(error).context("resolve managed editor workspace root");
            }
        };
        let canonical_workspace = match tokio::fs::canonicalize(&workspace).await {
            Ok(workspace) => workspace,
            Err(error) => {
                let _ = self.workspaces.remove(id).await;
                return Err(error).context("resolve staged editor workspace");
            }
        };
        if !canonical_workspace.starts_with(&canonical_root)
            || !canonical_workspace.is_dir()
            || canonical_workspace
                .components()
                .any(|part| matches!(part, Component::ParentDir))
        {
            let _ = self.workspaces.remove(id).await;
            bail!("staged editor workspace is outside its managed root")
        }
        let container_id = format!("hk-openvscode-{id}");
        let launch = match OpenVsCodeLaunch::new(id, &self.image, canonical_workspace) {
            Ok(launch) => launch,
            Err(error) => {
                let _ = self.workspaces.remove(id).await;
                return Err(error).context("validate isolated editor launch profile");
            }
        };
        let endpoint = match self.provider.create_and_start(&launch).await {
            Ok(endpoint) => endpoint,
            Err(error) => {
                let _ = self.workspaces.remove(id).await;
                return Err(error).context("start isolated editor container");
            }
        };
        if validate_openvscode_endpoint(&endpoint, id).is_err()
            || endpoint.container_id != container_id
            || endpoint.address.port() != CONTAINER_PORT
        {
            let _ = self.provider.stop_and_remove(&container_id).await;
            let _ = self.workspaces.remove(id).await;
            bail!("OpenVSCode provider returned a mismatched private endpoint")
        }
        let authority = if self.proxy_port == 443 {
            format!("{id}.{}", self.editor_origin_suffix)
        } else {
            format!("{id}.{}:{}", self.editor_origin_suffix, self.proxy_port)
        };
        let origin = format!("https://{authority}");
        let (shutdown_sockets, _) = tokio::sync::watch::channel(false);
        sessions.insert(
            id,
            SessionEntry {
                subject: subject.to_owned(),
                selected_file: selected_file.to_owned(),
                authorizer,
                trusted_policy_context: context,
                container_id,
                origin: origin.clone(),
                launch_token: Some(launch_token.clone()),
                proxy_cookie: None,
                upstream: endpoint.address,
                expires_at: Instant::now() + MAX_SESSION_LIFETIME,
                last_activity: Arc::new(StdMutex::new(Instant::now())),
                active_sockets: Arc::new(AtomicUsize::new(0)),
                shutdown_sockets,
                container_removed: false,
            },
        );
        Ok(OpenVsCodeSession {
            id,
            origin,
            launch_token,
            expires_in_seconds: MAX_SESSION_LIFETIME.as_secs(),
        })
    }

    pub async fn stop(&self, id: Uuid, subject: &str) -> Result<bool> {
        let mut sessions = self.sessions.lock().await;
        let Some(entry) = sessions.get(&id) else {
            return Ok(false);
        };
        if entry.subject != subject {
            bail!("editor session belongs to another subject")
        }
        self.stop_locked(&mut sessions, id).await?;
        Ok(true)
    }

    /// Graceful daemon shutdown owns the live session table and removes every disposable runtime
    /// and workspace. A failed cleanup leaves its entry intact while other sessions are attempted.
    pub async fn shutdown_all(&self) -> Result<()> {
        let mut sessions = self.sessions.lock().await;
        let ids = sessions.keys().copied().collect::<Vec<_>>();
        let mut failures = Vec::new();
        for id in ids {
            if let Err(error) = self.stop_locked(&mut sessions, id).await {
                failures.push(format!("{id}: {error:#}"));
            }
        }
        if !failures.is_empty() {
            bail!(
                "failed to clean up OpenVSCode sessions: {}",
                failures.join("; ")
            )
        }
        Ok(())
    }

    /// Reissue a single-use editor launch ticket after the user returns to the dashboard. This
    /// binds the ticket to the same owner and rechecks both file permissions using the new
    /// request context before any ticket is created.
    pub async fn relaunch(
        &self,
        id: Uuid,
        subject: &str,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> Result<OpenVsCodeSession> {
        let selected_file = {
            let sessions = self.sessions.lock().await;
            let entry = sessions
                .get(&id)
                .context("OpenVSCode session is unavailable")?;
            if entry.subject != subject
                || entry.container_removed
                || Instant::now() >= entry.expires_at
            {
                bail!("OpenVSCode session is unavailable")
            }
            entry.selected_file.clone()
        };
        let resource = format!("file:/{selected_file}");
        for action in ["file.read", "file.write"] {
            if !authorizer
                .can_with_context(&resource, action, &context)
                .await
                .with_context(|| format!("authorize OpenVSCode relaunch {action}"))?
            {
                bail!("OpenVSCode file access is unavailable")
            }
        }

        let mut sessions = self.sessions.lock().await;
        let entry = sessions
            .get_mut(&id)
            .context("OpenVSCode session is unavailable")?;
        if entry.subject != subject
            || entry.container_removed
            || Instant::now() >= entry.expires_at
            || entry.selected_file != selected_file
        {
            bail!("OpenVSCode session is unavailable")
        }
        let launch_token = opaque_token();
        let expires_in_seconds = entry
            .expires_at
            .saturating_duration_since(Instant::now())
            .as_secs();
        entry.authorizer = authorizer;
        entry.trusted_policy_context = context;
        entry.launch_token = Some(launch_token.clone());
        Ok(OpenVsCodeSession {
            id,
            origin: entry.origin.clone(),
            launch_token,
            expires_in_seconds,
        })
    }

    pub async fn commit(
        &self,
        id: Uuid,
        subject: &str,
        authorizer: &dyn InvocationAuthorizer,
        context: &TrustedPolicyContext,
    ) -> std::result::Result<bool, OpenVsCodeCommitError> {
        let sessions = self.sessions.lock().await;
        let entry = sessions.get(&id).ok_or(OpenVsCodeCommitError::Denied)?;
        if entry.subject != subject || entry.container_removed || Instant::now() >= entry.expires_at
        {
            return Err(OpenVsCodeCommitError::Denied);
        }
        let resource = format!("file:/{}", entry.selected_file);
        if !authorizer
            .can_with_context(&resource, "file.write", context)
            .await
            .map_err(OpenVsCodeCommitError::Failed)?
        {
            return Err(OpenVsCodeCommitError::Denied);
        }
        self.workspaces
            .commit(id, authorizer, context)
            .await
            .map_err(OpenVsCodeCommitError::Failed)
            .and_then(|outcome| match outcome {
                WorkspaceCommitResult::Saved => Ok(true),
                WorkspaceCommitResult::Conflict => Ok(false),
                WorkspaceCommitResult::Denied => Err(OpenVsCodeCommitError::Denied),
            })
    }

    /// Consume the one-time launch ticket and bind a fresh cookie to this exact isolated origin.
    /// The gateway sets it Secure, HttpOnly, SameSite=Strict and Path=/, then redirects to the
    /// clean origin so the ticket does not remain in navigation history or referrers.
    pub async fn exchange_proxy_ticket(
        &self,
        id: Uuid,
        host: &str,
        origin: &str,
        ticket: &str,
    ) -> Option<(String, SocketAddr)> {
        let mut sessions = self.sessions.lock().await;
        let entry = sessions.get_mut(&id)?;
        let expected_host = entry.origin.strip_prefix("https://")?;
        if host != expected_host
            || origin != entry.origin
            || Instant::now() >= entry.expires_at
            || entry.container_removed
            || !entry
                .launch_token
                .as_deref()
                .is_some_and(|expected| constant_time_eq(ticket.as_bytes(), expected.as_bytes()))
        {
            return None;
        }
        entry.launch_token.take()?;
        let cookie = opaque_token();
        entry.proxy_cookie = Some(cookie.clone());
        *entry
            .last_activity
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Instant::now();
        Some((cookie, entry.upstream))
    }

    /// Authorize every HTTP request and WebSocket handshake at the gateway. It must pass only
    /// the dedicated editor cookie, never the dashboard session cookie or bearer token.
    pub async fn authorize_proxy(
        &self,
        id: Uuid,
        host: &str,
        origin: &str,
        cookie: &str,
    ) -> Option<SocketAddr> {
        let (resource, authorizer, context) = {
            let sessions = self.sessions.lock().await;
            let entry = sessions.get(&id)?;
            let expected_host = entry.origin.strip_prefix("https://")?;
            if host != expected_host
                || origin != entry.origin
                || Instant::now() >= entry.expires_at
                || entry.container_removed
                || !entry.proxy_cookie.as_deref().is_some_and(|expected| {
                    constant_time_eq(cookie.as_bytes(), expected.as_bytes())
                })
            {
                return None;
            }
            (
                format!("file:/{}", entry.selected_file),
                Arc::clone(&entry.authorizer),
                entry.trusted_policy_context.clone(),
            )
        };
        let permitted = match authorizer
            .can_with_context(&resource, "file.read", &context)
            .await
        {
            Ok(true) => authorizer
                .can_with_context(&resource, "file.write", &context)
                .await
                .unwrap_or(false),
            Ok(false) | Err(_) => false,
        };
        let mut sessions = self.sessions.lock().await;
        let entry = sessions.get_mut(&id)?;
        let expected_host = entry.origin.strip_prefix("https://")?;
        if host != expected_host
            || origin != entry.origin
            || Instant::now() >= entry.expires_at
            || entry.container_removed
            || !entry
                .proxy_cookie
                .as_deref()
                .is_some_and(|expected| constant_time_eq(cookie.as_bytes(), expected.as_bytes()))
        {
            return None;
        }
        if !permitted {
            // Revoke the live editor session as soon as its current file ACL no longer permits
            // the editor. This stops the container and discards the private working copy.
            let _ = self.stop_locked(&mut sessions, id).await;
            return None;
        }
        *entry
            .last_activity
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Instant::now();
        Some(entry.upstream)
    }

    async fn reap_expired_locked(&self, sessions: &mut HashMap<Uuid, SessionEntry>) {
        let expired = sessions
            .iter()
            .filter_map(|(id, entry)| {
                let now = Instant::now();
                let last_activity = *entry
                    .last_activity
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                (now >= entry.expires_at
                    || (entry.active_sockets.load(Ordering::Acquire) == 0
                        && now.duration_since(last_activity) >= MAX_SESSION_IDLE))
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in expired {
            let _ = self.stop_locked(sessions, id).await;
        }
    }

    /// Recheck live editor grants periodically, including sessions whose WebSocket is already
    /// open. The gateway validates every request and handshake, but an established WebSocket no
    /// longer produces requests that pass through that check. Revocation stops the private
    /// container and removes its staged workspace; closing the upstream container connection
    /// terminates any active editor sockets. The reaper cadence bounds this revocation window.
    async fn reap_and_revalidate(&self) {
        let candidates = {
            let mut sessions = self.sessions.lock().await;
            self.reap_expired_locked(&mut sessions).await;
            sessions
                .iter()
                .map(|(id, entry)| {
                    (
                        *id,
                        format!("file:/{}", entry.selected_file),
                        Arc::clone(&entry.authorizer),
                        entry.trusted_policy_context.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };

        let mut denied = Vec::new();
        for (id, resource, authorizer, context) in candidates {
            let mut permitted = true;
            for action in ["file.read", "file.write"] {
                match authorizer
                    .can_with_context(&resource, action, &context)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        permitted = false;
                        break;
                    }
                }
            }
            if !permitted {
                denied.push(id);
            }
        }

        if denied.is_empty() {
            return;
        }
        let mut sessions = self.sessions.lock().await;
        for id in denied {
            if sessions.contains_key(&id) {
                let _ = self.stop_locked(&mut sessions, id).await;
            }
        }
    }

    async fn stop_locked(
        &self,
        sessions: &mut HashMap<Uuid, SessionEntry>,
        id: Uuid,
    ) -> Result<()> {
        let entry = sessions.get_mut(&id).expect("entry checked by caller");
        if !entry.container_removed {
            self.provider
                .stop_and_remove(&entry.container_id)
                .await
                .context("stop and remove editor container")?;
            entry.container_removed = true;
        }
        entry.shutdown_sockets.send_replace(true);
        self.workspaces
            .remove(id)
            .await
            .context("remove staged editor workspace")?;
        sessions.remove(&id);
        Ok(())
    }

    /// Reap expired runtime/workspace state even when the user never opens another editor.
    /// The daemon should retain the returned task until shutdown.
    pub fn spawn_expiry_reaper(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let sessions = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                sessions.reap_and_revalidate().await;
            }
        })
    }
}

#[async_trait]
impl homekhelper_api::OpenVsCodeApiController for OpenVsCodeSessions {
    async fn start(
        &self,
        subject: &str,
        selected_file: &str,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> Result<homekhelper_api::OpenVsCodeApiSession> {
        let session =
            OpenVsCodeSessions::start(self, subject, selected_file, authorizer, context).await?;
        Ok(homekhelper_api::OpenVsCodeApiSession {
            id: session.id.to_string(),
            launch_url: format!("{}/?__hk_ticket={}", session.origin, session.launch_token),
            origin: session.origin,
            launch_token: session.launch_token,
            expires_in_seconds: session.expires_in_seconds,
        })
    }

    async fn relaunch(
        &self,
        id: &str,
        subject: &str,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> Result<homekhelper_api::OpenVsCodeApiSession> {
        let id = Uuid::parse_str(id).context("invalid OpenVSCode session id")?;
        let session = OpenVsCodeSessions::relaunch(self, id, subject, authorizer, context).await?;
        Ok(homekhelper_api::OpenVsCodeApiSession {
            id: session.id.to_string(),
            launch_url: format!("{}/?__hk_ticket={}", session.origin, session.launch_token),
            origin: session.origin,
            launch_token: session.launch_token,
            expires_in_seconds: session.expires_in_seconds,
        })
    }

    async fn stop(&self, id: &str, subject: &str) -> Result<bool> {
        let id = Uuid::parse_str(id).context("invalid OpenVSCode session id")?;
        OpenVsCodeSessions::stop(self, id, subject).await
    }

    async fn commit(
        &self,
        id: &str,
        subject: &str,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> std::result::Result<
        homekhelper_api::OpenVsCodeCommitOutcome,
        homekhelper_api::OpenVsCodeCommitError,
    > {
        let id = Uuid::parse_str(id).map_err(|_| homekhelper_api::OpenVsCodeCommitError::Denied)?;
        match OpenVsCodeSessions::commit(self, id, subject, authorizer.as_ref(), &context).await {
            Ok(true) => Ok(homekhelper_api::OpenVsCodeCommitOutcome::Saved),
            Ok(false) => Ok(homekhelper_api::OpenVsCodeCommitOutcome::Conflict),
            Err(OpenVsCodeCommitError::Denied) => {
                Err(homekhelper_api::OpenVsCodeCommitError::Denied)
            }
            Err(OpenVsCodeCommitError::Failed(_)) => {
                Err(homekhelper_api::OpenVsCodeCommitError::Failed)
            }
        }
    }
}

#[derive(Debug)]
pub enum OpenVsCodeCommitError {
    Denied,
    Failed(anyhow::Error),
}

impl fmt::Display for OpenVsCodeCommitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied => {
                formatter.write_str("editor session is unavailable or file.write was denied")
            }
            Self::Failed(error) => write!(formatter, "{error:#}"),
        }
    }
}

impl std::error::Error for OpenVsCodeCommitError {}

#[async_trait]
impl crate::openvscode_gateway::OpenVsCodeGatewaySessions for OpenVsCodeSessions {
    async fn exchange_proxy_ticket(
        &self,
        id: Uuid,
        host: &str,
        origin: &str,
        ticket: &str,
    ) -> Option<(String, SocketAddr)> {
        OpenVsCodeSessions::exchange_proxy_ticket(self, id, host, origin, ticket).await
    }

    async fn authorize_proxy(
        &self,
        id: Uuid,
        host: &str,
        origin: &str,
        cookie: &str,
    ) -> Option<SocketAddr> {
        OpenVsCodeSessions::authorize_proxy(self, id, host, origin, cookie).await
    }

    async fn lease_proxy_websocket(
        &self,
        id: Uuid,
    ) -> Option<crate::openvscode_gateway::ProxySocketLease> {
        let mut sessions = self.sessions.lock().await;
        let entry = sessions.get_mut(&id)?;
        if entry.container_removed || Instant::now() >= entry.expires_at {
            return None;
        }
        entry.active_sockets.fetch_add(1, Ordering::AcqRel);
        *entry
            .last_activity
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Instant::now();
        let active_sockets = Arc::clone(&entry.active_sockets);
        let last_activity = Arc::clone(&entry.last_activity);
        Some(crate::openvscode_gateway::ProxySocketLease::with_shutdown(
            entry.shutdown_sockets.subscribe(),
            move || {
                active_sockets.fetch_sub(1, Ordering::AcqRel);
                *last_activity
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner()) = Instant::now();
            },
        ))
    }
}

fn validate_managed_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.len() > 4096
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        bail!("managed editor file path is invalid")
    }
    Ok(())
}

async fn read_bounded_nofollow(path: &Path) -> Result<Vec<u8>> {
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .await
        .context("open editor file without following symlinks")?;
    let mut bytes = Vec::new();
    file.take(MAX_WORKSPACE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .context("read editor file")?;
    if bytes.len() as u64 > MAX_WORKSPACE_FILE_BYTES {
        bail!("editor file exceeds its 64 MiB limit")
    }
    Ok(bytes)
}

fn validate_digest_image(image: &str) -> Result<()> {
    let (name, digest) = image
        .split_once("@sha256:")
        .context("OpenVSCode image must be pinned by SHA-256 digest")?;
    if name.is_empty()
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        || image.contains(char::is_whitespace)
    {
        bail!("OpenVSCode image digest is invalid")
    }
    Ok(())
}

fn validate_origin_suffix(suffix: &str) -> Result<()> {
    if suffix.len() < 16
        || suffix.len() > 200
        || suffix.starts_with('.')
        || suffix.contains('/')
        || suffix.contains('@')
        || suffix.contains('#')
        || suffix.contains('?')
        || suffix
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')))
        || suffix.ends_with("localhost")
    {
        bail!("editor origin suffix must be a separately controlled non-localhost hostname")
    }
    Ok(())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

fn opaque_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    async fn fake_http_upstream(
        status: &'static str,
        content_type: &'static str,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 2048];
            let _ = stream.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        (address, task)
    }

    struct AllowAll;

    #[async_trait]
    impl InvocationAuthorizer for AllowAll {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Ok(true)
        }
    }

    struct DenyWrite;

    #[async_trait]
    impl InvocationAuthorizer for DenyWrite {
        async fn can(&self, _resource: &str, action: &str) -> Result<bool> {
            Ok(action != "file.write")
        }
    }

    struct RevocableFileAccess(AtomicBool);

    #[async_trait]
    impl InvocationAuthorizer for RevocableFileAccess {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Ok(self.0.load(Ordering::SeqCst))
        }
    }

    struct Provider {
        starts: AtomicUsize,
        stops: AtomicUsize,
    }

    #[async_trait]
    impl OpenVsCodeContainerProvider for Provider {
        async fn create_and_start(&self, launch: &OpenVsCodeLaunch) -> Result<OpenVsCodeEndpoint> {
            assert!(launch.root_filesystem_read_only && launch.drop_all_capabilities);
            assert!(launch.no_new_privileges && launch.no_external_egress);
            assert!(launch.devices.is_empty());
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(OpenVsCodeEndpoint {
                container_id: launch.id.clone(),
                address: "172.22.0.2:3000".parse().unwrap(),
            })
        }

        async fn stop_and_remove(&self, id: &str) -> Result<()> {
            assert!(id.starts_with("hk-openvscode-"));
            self.stops.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct Workspaces {
        root: PathBuf,
        removes: AtomicUsize,
    }

    struct MissingWorkspace {
        root: PathBuf,
        removes: AtomicUsize,
    }

    struct ReadinessFailureProvider {
        upstream: SocketAddr,
        starts: AtomicUsize,
        rollbacks: AtomicUsize,
    }

    #[async_trait]
    impl OpenVsCodeContainerProvider for ReadinessFailureProvider {
        async fn create_and_start(&self, launch: &OpenVsCodeLaunch) -> Result<OpenVsCodeEndpoint> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            if let Err(error) =
                wait_for_loopback_upstream(self.upstream, Duration::from_millis(40)).await
            {
                self.rollbacks.fetch_add(1, Ordering::SeqCst);
                return Err(error).context("fake runtime rollback after failed health check");
            }
            Ok(OpenVsCodeEndpoint {
                container_id: launch.id.clone(),
                address: "172.22.0.2:3000".parse().unwrap(),
            })
        }

        async fn stop_and_remove(&self, _id: &str) -> Result<()> {
            Ok(())
        }
    }

    #[async_trait]
    impl OpenVsCodeWorkspaceStore for Workspaces {
        fn root(&self) -> &Path {
            &self.root
        }
        async fn stage_one_file(&self, session: Uuid, selected_file: &str) -> Result<PathBuf> {
            assert_eq!(selected_file, "docs/readme.md");
            let workspace = self.root.join(session.to_string()).join("workspace");
            tokio::fs::create_dir_all(&workspace).await?;
            Ok(workspace)
        }
        async fn remove(&self, _session: Uuid) -> Result<()> {
            self.removes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[async_trait]
    impl OpenVsCodeWorkspaceStore for MissingWorkspace {
        fn root(&self) -> &Path {
            &self.root
        }

        async fn stage_one_file(&self, session: Uuid, _selected_file: &str) -> Result<PathBuf> {
            Ok(self.root.join(session.to_string()).join("workspace"))
        }

        async fn remove(&self, _session: Uuid) -> Result<()> {
            self.removes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn launch_plan_is_private_bridge_only_and_least_privilege() {
        let plan = OpenVsCodeLaunch::new(
            Uuid::new_v4(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            PathBuf::from("/srv/editor/session"),
        )
        .unwrap();
        assert_eq!(plan.workspace_mount, "/workspace");
        assert!(!plan.workspace_read_only);
        assert!(plan.root_filesystem_read_only);
        assert!(plan.drop_all_capabilities && plan.no_new_privileges);
        assert!(plan.no_external_egress && plan.devices.is_empty());
        assert!(
            OpenVsCodeLaunch::new(
                Uuid::new_v4(),
                "example/editor:latest",
                PathBuf::from("/tmp")
            )
            .is_err()
        );
    }

    #[test]
    fn helper_endpoint_is_bound_to_its_uuid_and_cannot_select_arbitrary_targets() {
        let id = Uuid::new_v4();
        let launch = OpenVsCodeLaunch::new(
            id,
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            PathBuf::from("/srv/editor/session"),
        )
        .unwrap();
        let valid = serde_json::json!({
            "container_id": launch.id.clone(),
            "address": "172.22.0.2:3000"
        });
        assert!(parse_openvscode_endpoint(&valid.to_string(), &launch).is_ok());

        for endpoint in [
            serde_json::json!({"container_id":"hk-openvscode-other","address":"172.22.0.2:3000"}),
            serde_json::json!({"container_id":launch.id.clone(),"address":"169.254.169.254:3000"}),
            serde_json::json!({"container_id":launch.id.clone(),"address":"8.8.8.8:3000"}),
            serde_json::json!({"container_id":launch.id.clone(),"address":"172.22.0.2:80"}),
            serde_json::json!({"container_id":launch.id.clone(),"address":"172.22.0.2:3000","url":"http://169.254.169.254"}),
        ] {
            assert!(parse_openvscode_endpoint(&endpoint.to_string(), &launch).is_err());
        }
    }

    #[tokio::test]
    async fn readiness_probe_requires_successful_html_from_loopback() {
        let (address, response) = fake_http_upstream("200 OK", "text/html; charset=utf-8").await;
        wait_for_loopback_upstream(address, Duration::from_secs(1))
            .await
            .unwrap();
        response.await.unwrap();

        let (address, response) = fake_http_upstream("200 OK", "application/json").await;
        assert!(
            wait_for_loopback_upstream(address, Duration::from_millis(40))
                .await
                .is_err(),
            "a generic TCP/HTTP service is not the editor HTML readiness signal"
        );
        response.await.unwrap();

        assert!(
            wait_for_loopback_upstream(
                "192.0.2.1:3000".parse().unwrap(),
                Duration::from_millis(1),
            )
            .await
            .is_err(),
            "non-loopback addresses must be rejected before any connect attempt"
        );
    }

    #[tokio::test]
    async fn unix_provider_removes_container_when_editor_http_health_fails() {
        let files_root =
            std::env::temp_dir().join(format!("homekhelper-editor-provider-{}", Uuid::new_v4()));
        let id = Uuid::new_v4();
        let workspace = files_root
            .join("openvscode")
            .join(id.to_string())
            .join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let socket_path = files_root.join("helper.sock");
        let helper = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let actions = Arc::new(StdMutex::new(Vec::<&'static str>::new()));
        let recorded_actions = Arc::clone(&actions);
        let helper_task = tokio::spawn(async move {
            for expected in ["create", "remove"] {
                let (mut stream, _) = helper.accept().await.unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await.unwrap();
                let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
                let PrivilegedRequest::OpenVsCode { command, .. } = request else {
                    panic!("unexpected helper request")
                };
                let response = match command {
                    OpenVsCodeAction::Create { id, .. } if expected == "create" => {
                        PrivilegedResponse::Containers {
                            output: serde_json::to_string(&OpenVsCodeEndpoint {
                                container_id: format!("hk-openvscode-{id}"),
                                address: "172.22.0.2:3000".parse().unwrap(),
                            })
                            .unwrap(),
                        }
                    }
                    OpenVsCodeAction::Remove { .. } if expected == "remove" => {
                        PrivilegedResponse::Applied
                    }
                    other => panic!("unexpected OpenVSCode helper action: {other:?}"),
                };
                recorded_actions.lock().unwrap().push(expected);
                stream
                    .write_all(&serde_json::to_vec(&response).unwrap())
                    .await
                    .unwrap();
            }
        });
        let provider = UnixSocketOpenVsCodeProvider::new(
            &socket_path,
            ContainerRuntime::Docker,
            files_root.join("openvscode"),
        )
        .with_readiness_timeout(Duration::from_millis(40));
        let launch = OpenVsCodeLaunch::new(
            id,
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            workspace,
        )
        .unwrap();
        let error = provider.create_and_start(&launch).await.unwrap_err();
        assert!(format!("{error:#}").contains("did not become ready"));
        helper_task.await.unwrap();
        assert_eq!(*actions.lock().unwrap(), ["create", "remove"]);
        std::fs::remove_dir_all(files_root).unwrap();
    }

    #[tokio::test]
    async fn manager_discards_staged_workspace_when_fake_runtime_health_fails() {
        let (upstream, response) = fake_http_upstream("503 Service Unavailable", "text/html").await;
        let workspace_root =
            std::env::temp_dir().join(format!("homekhelper-editor-health-fail-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&workspace_root).unwrap();
        let provider = Arc::new(ReadinessFailureProvider {
            upstream,
            starts: AtomicUsize::new(0),
            rollbacks: AtomicUsize::new(0),
        });
        let workspaces = Arc::new(Workspaces {
            root: workspace_root.clone(),
            removes: AtomicUsize::new(0),
        });
        let manager = OpenVsCodeSessions::new(
            provider.clone(),
            workspaces.clone(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "editor.homekhelper.example",
            8443,
        )
        .unwrap();
        let error = manager
            .start(
                "user-1",
                "docs/readme.md",
                Arc::new(AllowAll),
                TrustedPolicyContext::default(),
            )
            .await
            .unwrap_err();
        response.await.unwrap();
        assert!(format!("{error:#}").contains("failed health check"));
        assert_eq!(provider.starts.load(Ordering::SeqCst), 1);
        assert_eq!(provider.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
        assert!(manager.sessions.lock().await.is_empty());
        std::fs::remove_dir_all(workspace_root).unwrap();
    }

    #[tokio::test]
    async fn manager_removes_workspace_when_startup_path_validation_fails() {
        let workspace_root =
            std::env::temp_dir().join(format!("homekhelper-editor-missing-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&workspace_root).unwrap();
        let provider = Arc::new(Provider {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let workspaces = Arc::new(MissingWorkspace {
            root: workspace_root.clone(),
            removes: AtomicUsize::new(0),
        });
        let manager = OpenVsCodeSessions::new(
            provider.clone(),
            workspaces.clone(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "editor.homekhelper.example",
            8443,
        )
        .unwrap();

        assert!(
            manager
                .start(
                    "user-1",
                    "docs/readme.md",
                    Arc::new(AllowAll),
                    TrustedPolicyContext::default(),
                )
                .await
                .is_err()
        );
        assert_eq!(provider.starts.load(Ordering::SeqCst), 0);
        assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
        assert!(manager.sessions.lock().await.is_empty());
        std::fs::remove_dir_all(workspace_root).unwrap();
    }

    #[tokio::test]
    async fn lifecycle_stages_only_after_acl_checks_and_cleans_up() {
        let workspace_root =
            std::env::temp_dir().join(format!("homekhelper-editor-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&workspace_root).unwrap();
        let provider = Arc::new(Provider {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let workspaces = Arc::new(Workspaces {
            root: workspace_root.clone(),
            removes: AtomicUsize::new(0),
        });
        let manager = OpenVsCodeSessions::new(
            provider.clone(),
            workspaces.clone(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "editor.homekhelper.example",
            8443,
        )
        .unwrap();
        assert!(
            manager
                .start(
                    "user-1",
                    "docs/readme.md",
                    Arc::new(DenyWrite),
                    TrustedPolicyContext::default(),
                )
                .await
                .is_err(),
            "both file.read and file.write ACLs are required"
        );
        assert_eq!(provider.starts.load(Ordering::SeqCst), 0);
        let session = manager
            .start(
                "user-1",
                "docs/readme.md",
                Arc::new(AllowAll),
                TrustedPolicyContext::default(),
            )
            .await
            .unwrap();
        assert!(
            manager
                .start(
                    "user-1",
                    "docs/readme.md",
                    Arc::new(AllowAll),
                    TrustedPolicyContext::default(),
                )
                .await
                .is_err(),
            "single-session provider must reject a concurrent session"
        );
        assert!(session.origin.starts_with("https://"));
        assert!(
            manager
                .relaunch(
                    session.id,
                    "another-user",
                    Arc::new(AllowAll),
                    TrustedPolicyContext::default(),
                )
                .await
                .is_err(),
            "a different account cannot receive a launch ticket for this private workspace"
        );
        assert!(
            manager
                .relaunch(
                    session.id,
                    "user-1",
                    Arc::new(DenyWrite),
                    TrustedPolicyContext::default(),
                )
                .await
                .is_err(),
            "the current file.write permission is checked before a fresh ticket is issued"
        );
        let relaunched = manager
            .relaunch(
                session.id,
                "user-1",
                Arc::new(AllowAll),
                TrustedPolicyContext::default(),
            )
            .await
            .unwrap();
        assert_ne!(session.launch_token, relaunched.launch_token);
        let editor_host = format!("{}.editor.homekhelper.example:8443", session.id);
        assert!(
            manager
                .exchange_proxy_ticket(
                    session.id,
                    &editor_host,
                    &session.origin,
                    &session.launch_token,
                )
                .await
                .is_none(),
            "relaunch invalidates the previous unconsumed launch ticket"
        );
        let (cookie, upstream) = manager
            .exchange_proxy_ticket(
                session.id,
                &editor_host,
                &relaunched.origin,
                &relaunched.launch_token,
            )
            .await
            .unwrap();
        assert_eq!(upstream, "172.22.0.2:3000".parse().unwrap());
        assert!(
            manager
                .exchange_proxy_ticket(
                    session.id,
                    &editor_host,
                    &session.origin,
                    &session.launch_token,
                )
                .await
                .is_none(),
            "launch tickets are one-use"
        );
        assert_eq!(
            manager
                .authorize_proxy(session.id, &editor_host, &session.origin, &cookie)
                .await,
            Some(upstream)
        );
        assert!(
            manager
                .authorize_proxy(
                    session.id,
                    "dashboard.example:8443",
                    &session.origin,
                    &cookie
                )
                .await
                .is_none()
        );
        assert!(
            manager
                .authorize_proxy(
                    session.id,
                    &editor_host,
                    &session.origin,
                    &session.launch_token
                )
                .await
                .is_none()
        );
        let socket_lease =
            crate::openvscode_gateway::OpenVsCodeGatewaySessions::lease_proxy_websocket(
                &manager, session.id,
            )
            .await
            .unwrap();
        {
            let mut live = manager.sessions.lock().await;
            let entry = live.get_mut(&session.id).unwrap();
            *entry
                .last_activity
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()) =
                Instant::now() - MAX_SESSION_IDLE - Duration::from_secs(1);
            manager.reap_expired_locked(&mut live).await;
            assert!(
                live.contains_key(&session.id),
                "an active websocket is a lease"
            );
        }
        drop(socket_lease);
        {
            let mut live = manager.sessions.lock().await;
            let entry = live.get_mut(&session.id).unwrap();
            *entry
                .last_activity
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()) =
                Instant::now() - MAX_SESSION_IDLE - Duration::from_secs(1);
            manager.reap_expired_locked(&mut live).await;
            assert!(
                !live.contains_key(&session.id),
                "idle session should be cleaned up"
            );
        }
        assert!(!manager.stop(session.id, "user-1").await.unwrap());
        assert_eq!(provider.starts.load(Ordering::SeqCst), 1);
        assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
        assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(workspace_root).unwrap();
    }

    #[tokio::test]
    async fn proxy_revokes_editor_session_when_file_acl_is_removed() {
        let workspace_root =
            std::env::temp_dir().join(format!("homekhelper-editor-acl-revoke-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&workspace_root).unwrap();
        let provider = Arc::new(Provider {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let workspaces = Arc::new(Workspaces {
            root: workspace_root.clone(),
            removes: AtomicUsize::new(0),
        });
        let manager = OpenVsCodeSessions::new(
            provider.clone(),
            workspaces.clone(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "editor.homekhelper.example",
            8443,
        )
        .unwrap();
        let access = Arc::new(RevocableFileAccess(AtomicBool::new(true)));
        let session = manager
            .start(
                "user-1",
                "docs/readme.md",
                access.clone(),
                TrustedPolicyContext::default(),
            )
            .await
            .unwrap();
        let host = format!("{}.editor.homekhelper.example:8443", session.id);
        let (cookie, _) = manager
            .exchange_proxy_ticket(session.id, &host, &session.origin, &session.launch_token)
            .await
            .expect("one-use editor ticket is exchanged");
        assert!(
            manager
                .authorize_proxy(session.id, &host, &session.origin, &cookie)
                .await
                .is_some()
        );
        let mut socket_lease =
            crate::openvscode_gateway::OpenVsCodeGatewaySessions::lease_proxy_websocket(
                &manager, session.id,
            )
            .await
            .expect("authorized editor websocket holds its runtime lease");

        access.0.store(false, Ordering::SeqCst);
        manager.reap_and_revalidate().await;
        tokio::time::timeout(Duration::from_secs(1), socket_lease.wait_for_shutdown())
            .await
            .expect("file ACL revocation signals every active editor WebSocket");
        assert!(!manager.sessions.lock().await.contains_key(&session.id));
        drop(socket_lease);
        assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
        assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(workspace_root).unwrap();
    }

    #[tokio::test]
    async fn authenticated_api_to_https_editor_ticket_publish_vertical_uses_local_fixtures() {
        use homekhelper_core::{AclEffect, AclRule, AclSubject, Core};
        use homekhelper_state::StateStore;
        use std::process::Command;

        let root =
            std::env::temp_dir().join(format!("homekhelper-editor-vertical-{}", Uuid::new_v4()));
        let files_root = root.join("files");
        std::fs::create_dir_all(files_root.join("notes")).unwrap();
        let source_file = files_root.join("notes/e2e.txt");
        std::fs::write(&source_file, "original from managed files").unwrap();

        let certificate_pem = root.join("editor.crt.pem");
        let key_pem = root.join("editor.key.pem");
        let certificate_der = root.join("editor.crt.der");
        let key_der = root.join("editor.key.der");
        let generated = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout",
            ])
            .arg(&key_pem)
            .args(["-out"])
            .arg(&certificate_pem)
            .args([
                "-subj",
                "/CN=editor.example.test",
                "-addext",
                "subjectAltName=DNS:*.editor.example.test",
            ])
            .output()
            .expect("OpenSSL is required for the local HTTPS fixture");
        assert!(
            generated.status.success(),
            "could not create local editor certificate: {}",
            String::from_utf8_lossy(&generated.stderr)
        );
        for (args, input, output) in [
            (vec!["x509", "-in"], &certificate_pem, &certificate_der),
            (vec!["pkey", "-in"], &key_pem, &key_der),
        ] {
            let result = Command::new("openssl")
                .args(args)
                .arg(input)
                .args(["-outform", "DER", "-out"])
                .arg(output)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "could not convert local TLS fixture: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_app = axum::Router::new().route(
            "/",
            axum::routing::get(|| async {
                axum::response::Html(
                    "<!doctype html><title>Editor fixture</title><p>EDITOR_FIXTURE_LOADED</p>",
                )
            }),
        );
        let upstream_task = tokio::spawn(async move {
            axum::serve(upstream, upstream_app).await.unwrap();
        });

        let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_address = tls_listener.local_addr().unwrap();
        let gateway_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_address = gateway_listener.local_addr().unwrap();
        let workspace_store = Arc::new(ManagedOpenVsCodeWorkspaceStore::new(&files_root));
        let provider = Arc::new(Provider {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let sessions = Arc::new(
            OpenVsCodeSessions::new(
                provider.clone(),
                workspace_store.clone(),
                "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "editor.example.test",
                tls_address.port(),
            )
            .unwrap(),
        );
        let gateway_sessions: Arc<dyn crate::openvscode_gateway::OpenVsCodeGatewaySessions> =
            sessions.clone();
        let gateway_task = tokio::spawn(async move {
            axum::serve(
                gateway_listener,
                crate::openvscode_gateway::OpenVsCodeGateway::new(
                    "editor.example.test",
                    tls_address.port(),
                    gateway_sessions,
                )
                .unwrap()
                .router(),
            )
            .await
            .unwrap();
        });

        let certificate =
            rustls::pki_types::CertificateDer::from(std::fs::read(&certificate_der).unwrap());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(std::fs::read(&key_der).unwrap()),
        );
        let tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
        let tls_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tls_listener.accept().await else {
                    break;
                };
                let acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Ok(mut gateway_stream) =
                        tokio::net::TcpStream::connect(gateway_address).await
                    else {
                        return;
                    };
                    let _ =
                        tokio::io::copy_bidirectional(&mut tls_stream, &mut gateway_stream).await;
                });
            }
        });

        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "editor-e2e-user",
                "Editor E2E User",
                "editor-e2e-password-long-enough",
                false,
            )
            .unwrap();
        for (id, resource, action) in [
            ("editor-start", "openvscode", "openvscode.start"),
            ("editor-stop", "openvscode", "openvscode.stop"),
            ("editor-commit", "openvscode", "openvscode.commit"),
            ("editor-file-read", "file:/notes/e2e.txt", "file.read"),
            ("editor-file-write", "file:/notes/e2e.txt", "file.write"),
        ] {
            core.policy
                .upsert_rule(&AclRule {
                    id: id.into(),
                    priority: 100,
                    subject: AclSubject::User(user.username.clone()),
                    resource: resource.into(),
                    action: action.into(),
                    effect: AclEffect::Allow,
                })
                .unwrap();
        }
        let api_state =
            homekhelper_api::ApiState::new(core, false, false).with_openvscode(sessions.clone());
        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_address = api_listener.local_addr().unwrap();
        let api_task = tokio::spawn(async move {
            axum::serve(api_listener, homekhelper_api::router(api_state))
                .await
                .unwrap();
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .build()
            .unwrap();

        let unauthenticated = client
            .post(format!("http://{api_address}/api/v1/openvscode/sessions"))
            .json(&serde_json::json!({"selected_file":"notes/e2e.txt"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            unauthenticated.status(),
            axum::http::StatusCode::UNAUTHORIZED
        );

        let login = client
            .post(format!("http://{api_address}/api/v1/auth/login"))
            .json(&serde_json::json!({
                "username":"editor-e2e-user",
                "password":"editor-e2e-password-long-enough"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), axum::http::StatusCode::OK);
        let cookie = login.headers()[axum::http::header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let session: serde_json::Value = login.json().await.unwrap();
        let csrf = session["csrf_token"].as_str().unwrap();

        let no_csrf = client
            .post(format!("http://{api_address}/api/v1/openvscode/sessions"))
            .header(axum::http::header::COOKIE, &cookie)
            .json(&serde_json::json!({"selected_file":"notes/e2e.txt"}))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), axum::http::StatusCode::FORBIDDEN);
        assert_eq!(provider.starts.load(Ordering::SeqCst), 0);

        let start = client
            .post(format!("http://{api_address}/api/v1/openvscode/sessions"))
            .header(axum::http::header::COOKIE, &cookie)
            .header("x-csrf-token", csrf)
            .json(&serde_json::json!({"selected_file":"notes/e2e.txt"}))
            .send()
            .await
            .unwrap();
        assert_eq!(start.status(), axum::http::StatusCode::OK);
        let session: serde_json::Value = start.json().await.unwrap();
        let session_id = Uuid::parse_str(session["id"].as_str().unwrap()).unwrap();
        let launch_url = url::Url::parse(session["launch_url"].as_str().unwrap()).unwrap();
        assert_eq!(launch_url.scheme(), "https");
        assert_eq!(
            launch_url.host_str(),
            Some(format!("{session_id}.editor.example.test").as_str())
        );
        assert_eq!(provider.starts.load(Ordering::SeqCst), 1);

        // The fake provider returns the private address enforced by the production API contract.
        // Redirect only the test manager to a loopback HTTP fixture; no container is started.
        sessions
            .sessions
            .lock()
            .await
            .get_mut(&session_id)
            .unwrap()
            .upstream = upstream_address;
        let host = format!("{}:{}", launch_url.host_str().unwrap(), tls_address.port());
        let local_launch = format!(
            "https://127.0.0.1:{}{}?{}",
            tls_address.port(),
            launch_url.path(),
            launch_url.query().unwrap()
        );
        let exchange = client
            .get(&local_launch)
            .header(axum::http::header::HOST, &host)
            .send()
            .await
            .unwrap();
        assert_eq!(exchange.status(), axum::http::StatusCode::SEE_OTHER);
        assert_eq!(exchange.headers()[axum::http::header::LOCATION], "/");
        let editor_cookie = exchange.headers()[axum::http::header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let replay = client
            .get(&local_launch)
            .header(axum::http::header::HOST, &host)
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), axum::http::StatusCode::FORBIDDEN);
        let editor_page = client
            .get(format!("https://127.0.0.1:{}/", tls_address.port()))
            .header(axum::http::header::HOST, &host)
            .header(axum::http::header::COOKIE, &editor_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(editor_page.status(), axum::http::StatusCode::OK);
        assert!(
            editor_page
                .text()
                .await
                .unwrap()
                .contains("EDITOR_FIXTURE_LOADED")
        );

        let staged_file = workspace_store
            .workspace_root()
            .join(session_id.to_string())
            .join("workspace/e2e.txt");
        tokio::fs::write(&staged_file, "published through authenticated API")
            .await
            .unwrap();
        let commit = client
            .post(format!(
                "http://{api_address}/api/v1/openvscode/sessions/{session_id}/commit"
            ))
            .header(axum::http::header::COOKIE, &cookie)
            .header("x-csrf-token", csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(commit.status(), axum::http::StatusCode::OK);
        let commit: serde_json::Value = commit.json().await.unwrap();
        assert_eq!(commit["saved"], true);
        assert_eq!(
            tokio::fs::read_to_string(&source_file).await.unwrap(),
            "published through authenticated API"
        );

        let stop = client
            .delete(format!(
                "http://{api_address}/api/v1/openvscode/sessions/{session_id}"
            ))
            .header(axum::http::header::COOKIE, &cookie)
            .header("x-csrf-token", csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(stop.status(), axum::http::StatusCode::OK);
        assert_eq!(
            stop.json::<serde_json::Value>().await.unwrap()["stopped"],
            true
        );
        assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
        assert!(!staged_file.parent().unwrap().parent().unwrap().exists());

        api_task.abort();
        gateway_task.abort();
        tls_task.abort();
        upstream_task.abort();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn graceful_shutdown_removes_every_live_editor_runtime() {
        let workspace_root =
            std::env::temp_dir().join(format!("homekhelper-editor-shutdown-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&workspace_root).unwrap();
        let provider = Arc::new(Provider {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        });
        let workspaces = Arc::new(Workspaces {
            root: workspace_root.clone(),
            removes: AtomicUsize::new(0),
        });
        let manager = OpenVsCodeSessions::new(
            provider.clone(),
            workspaces.clone(),
            "ghcr.io/linuxserver/openvscode-server@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "editor.homekhelper.example",
            8443,
        )
        .unwrap();
        let session = manager
            .start(
                "user-1",
                "docs/readme.md",
                Arc::new(AllowAll),
                TrustedPolicyContext::default(),
            )
            .await
            .unwrap();
        assert!(manager.sessions.lock().await.contains_key(&session.id));

        manager.shutdown_all().await.unwrap();
        assert!(manager.sessions.lock().await.is_empty());
        assert_eq!(provider.starts.load(Ordering::SeqCst), 1);
        assert_eq!(provider.stops.load(Ordering::SeqCst), 1);
        assert_eq!(workspaces.removes.load(Ordering::SeqCst), 1);
        std::fs::remove_dir_all(workspace_root).unwrap();
    }

    #[tokio::test]
    async fn managed_workspace_store_copies_only_the_selected_file_and_removes_it() {
        let files_root =
            std::env::temp_dir().join(format!("homekhelper-files-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(files_root.join("docs")).unwrap();
        std::fs::write(files_root.join("docs/readme.md"), b"selected").unwrap();
        std::fs::write(files_root.join("docs/sibling.md"), b"not mounted").unwrap();
        let store = ManagedOpenVsCodeWorkspaceStore::new(&files_root);
        let session = Uuid::new_v4();
        let workspace = store
            .stage_one_file(session, "docs/readme.md")
            .await
            .unwrap();
        assert_eq!(
            tokio::fs::read(workspace.join("readme.md")).await.unwrap(),
            b"selected"
        );
        assert_eq!(
            tokio::fs::read_dir(&workspace)
                .await
                .unwrap()
                .next_entry()
                .await
                .unwrap()
                .unwrap()
                .file_name(),
            "readme.md"
        );
        tokio::fs::write(workspace.join("readme.md"), b"edited")
            .await
            .unwrap();
        assert_eq!(
            tokio::fs::read(workspace.join("readme.md")).await.unwrap(),
            b"edited"
        );
        store.remove(session).await.unwrap();
        assert!(!workspace.exists());
        std::fs::remove_dir_all(files_root).unwrap();
    }

    #[test]
    fn openvscode_provider_uses_the_managed_workspace_store_root() {
        let files_root = std::env::temp_dir().join(format!(
            "homekhelper-openvscode-root-test-{}",
            Uuid::new_v4()
        ));
        let workspaces = ManagedOpenVsCodeWorkspaceStore::new(&files_root);
        let provider = UnixSocketOpenVsCodeProvider::for_workspace_store(
            "/run/homekhelper/privileged.sock",
            ContainerRuntime::Docker,
            &workspaces,
        );

        assert_eq!(workspaces.workspace_root(), workspaces.root());
        assert_eq!(provider.workspace_root, files_root.join("openvscode"));
        assert_eq!(provider.workspace_root, workspaces.workspace_root());
    }

    #[test]
    fn openvscode_helper_rpc_deadline_exceeds_the_runtime_command_deadline() {
        assert!(
            OPENVSCODE_HELPER_RPC_TIMEOUT
                > homekhelper_privileged::OPENVSCODE_HELPER_ACTION_TIMEOUT
        );
        assert_eq!(OPENVSCODE_HELPER_RPC_TIMEOUT, Duration::from_secs(600));
    }

    #[tokio::test]
    async fn openvscode_client_waits_for_a_delayed_helper_response_within_its_deadline() {
        let socket_path = std::env::temp_dir().join(format!(
            "homekhelper-openvscode-helper-test-{}.sock",
            Uuid::new_v4()
        ));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let helper = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            stream
                .write_all(&serde_json::to_vec(&PrivilegedResponse::Applied).unwrap())
                .await
                .unwrap();
        });
        let provider = UnixSocketOpenVsCodeProvider::new(
            &socket_path,
            ContainerRuntime::Docker,
            "/var/lib/homekhelper/files/openvscode",
        );

        let response = provider
            .call_with_timeout(
                OpenVsCodeAction::Stop { id: Uuid::new_v4() },
                Duration::from_millis(500),
            )
            .await
            .unwrap();
        helper.await.unwrap();
        std::fs::remove_file(socket_path).unwrap();
        assert!(response.is_empty());
    }

    #[tokio::test]
    async fn managed_workspace_commit_rechecks_acl_and_rejects_source_conflicts() {
        let files_root =
            std::env::temp_dir().join(format!("homekhelper-editor-save-{}", Uuid::new_v4()));
        std::fs::create_dir_all(files_root.join("docs")).unwrap();
        let source = files_root.join("docs/readme.md");
        std::fs::write(&source, b"original").unwrap();
        let store = ManagedOpenVsCodeWorkspaceStore::new(&files_root);
        let session = Uuid::new_v4();
        let workspace = store
            .stage_one_file(session, "docs/readme.md")
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(workspace.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&workspace).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(workspace.join("readme.md"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let context = TrustedPolicyContext::default();

        tokio::fs::write(workspace.join("readme.md"), b"saved")
            .await
            .unwrap();
        assert_eq!(
            store.commit(session, &AllowAll, &context).await.unwrap(),
            WorkspaceCommitResult::Saved
        );
        assert_eq!(tokio::fs::read(&source).await.unwrap(), b"saved");

        tokio::fs::write(workspace.join("readme.md"), b"denied")
            .await
            .unwrap();
        assert_eq!(
            store.commit(session, &DenyWrite, &context).await.unwrap(),
            WorkspaceCommitResult::Denied
        );
        assert_eq!(tokio::fs::read(&source).await.unwrap(), b"saved");

        tokio::fs::write(&source, b"changed elsewhere")
            .await
            .unwrap();
        assert_eq!(
            store.commit(session, &AllowAll, &context).await.unwrap(),
            WorkspaceCommitResult::Conflict
        );
        assert_eq!(
            tokio::fs::read(&source).await.unwrap(),
            b"changed elsewhere"
        );
        store.remove(session).await.unwrap();
        std::fs::remove_dir_all(files_root).unwrap();
    }

    #[test]
    fn managed_path_and_origin_configuration_reject_ambiguous_inputs() {
        for path in ["/etc/passwd", "../secret", "a//b", "a\\b", "a/./b"] {
            assert!(validate_managed_path(path).is_err(), "{path}");
        }
        assert!(validate_origin_suffix(".localhost").is_err());
        assert!(validate_origin_suffix("editor.example.org").is_ok());
        assert!(validate_origin_suffix("homekhelper.example").is_ok());
    }
}
