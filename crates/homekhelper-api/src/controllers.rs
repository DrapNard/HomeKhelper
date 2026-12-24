//! Controller traits and status types implemented by the daemon.

use super::*;

/// Controls the lifecycle of externally packaged plugins. The API owns authorization while the
/// daemon supplies the generation-aware implementation, so no unsigned package path or loader
/// is exposed through HTTP.
#[async_trait]
pub trait ExternalPluginController: Send + Sync {
    fn list(&self) -> anyhow::Result<Vec<ExternalPluginStatus>>;
    fn contains(&self, id: &str) -> bool;
    async fn set_enabled(&self, id: &str, enabled: bool) -> anyhow::Result<()>;
    fn validate_removal(&self, _id: &str) -> anyhow::Result<()> {
        anyhow::bail!("safe plugin removal is unavailable")
    }
}

#[derive(Clone, Serialize)]
pub struct ExternalPluginStatus {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub enabled: bool,
    pub loaded: bool,
    /// Direct package dependencies declared by this plugin.
    pub dependencies: Vec<String>,
    /// Enabled packages that would be broken by disabling this plugin.
    pub enabled_dependents: Vec<String>,
    /// Whether every direct dependency is both enabled and loaded.
    pub dependencies_ready: bool,
}

#[derive(Serialize)]
pub(crate) struct PluginOperationDescriptor {
    #[serde(flatten)]
    pub(crate) operation: homekhelper_plugin_api::PluginOperation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) input_schema: Option<serde_json::Value>,
}

/// Status for an authenticated, staged signed-generation deployment. The artifact itself is not
/// trusted at this boundary: buildd/corec verify it only after copying it into root-owned staging.
#[derive(Clone, Serialize)]
pub struct GenerationJobStatus {
    pub id: String,
    pub activate: bool,
    /// Present only when this job was prepared from the root-pinned HomeKhelper GitHub release.
    pub core_release_tag: Option<String>,
    pub state: String,
    pub generation_id: Option<String>,
    /// Safe, actionable summary for failed deployments; never contains helper logs or secrets.
    pub message: Option<String>,
    /// Present only for typed plugin-builder jobs, allowing the UI to recover after a restart.
    pub plugin_id: Option<String>,
    pub version_requirement: Option<String>,
    /// `install` or `remove` for typed trusted-builder jobs.
    pub plugin_operation: Option<String>,
}

#[derive(Clone)]
pub struct GenerationArtifactFile {
    pub path: String,
    pub contents: Vec<u8>,
}

#[derive(Clone, Serialize)]
pub struct CoreReleaseRefreshResult {
    pub tag: String,
    pub target: String,
    pub state: String,
}

#[derive(Clone, Serialize)]
pub struct PluginCatalogPackageSummary {
    pub id: String,
    pub version: String,
    pub payload_sha256: String,
    pub payload_size_bytes: u64,
    pub source_repository: String,
    pub source_commit: String,
    pub source_release_tag: String,
    pub source_release_asset: String,
}

#[derive(Clone, Serialize)]
pub struct PluginCatalogSnapshot {
    pub sha256: String,
    pub generated_at_unix: u64,
    pub expires_at_unix: u64,
    pub packages: Vec<PluginCatalogPackageSummary>,
}

#[async_trait]
pub trait GenerationJobController: Send + Sync {
    fn list(&self) -> anyhow::Result<Vec<GenerationJobStatus>>;
    async fn prepare_core_release(
        &self,
        _job_id: &str,
        _tag: &str,
    ) -> anyhow::Result<GenerationJobStatus> {
        anyhow::bail!("HomeKhelper core release preparation is unavailable")
    }
    async fn refresh_core_release(&self, _tag: &str) -> anyhow::Result<CoreReleaseRefreshResult> {
        anyhow::bail!("HomeKhelper core release refresh is unavailable")
    }
    fn plugin_builder_configured(&self) -> bool {
        false
    }
    async fn plugin_catalog(&self) -> anyhow::Result<PluginCatalogSnapshot> {
        anyhow::bail!("verified plugin catalog is unavailable")
    }
    async fn install_plugin(
        &self,
        _job_id: &str,
        _plugin_id: &str,
        _version_requirement: &str,
    ) -> anyhow::Result<GenerationJobStatus> {
        anyhow::bail!("verified plugin build service is not configured")
    }
    async fn remove_plugin(
        &self,
        _job_id: &str,
        _plugin_id: &str,
    ) -> anyhow::Result<GenerationJobStatus> {
        anyhow::bail!("trusted plugin builder does not support removal")
    }
    async fn create(&self, activate: bool) -> anyhow::Result<GenerationJobStatus>;
    async fn stage(
        &self,
        id: &str,
        files: Vec<GenerationArtifactFile>,
    ) -> anyhow::Result<GenerationJobStatus>;
    async fn start(&self, id: &str) -> anyhow::Result<GenerationJobStatus>;
}

#[derive(Clone, Serialize)]
pub struct OpenVsCodeApiSession {
    pub id: String,
    pub origin: String,
    pub launch_url: String,
    pub launch_token: String,
    pub expires_in_seconds: u64,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenVsCodeCommitOutcome {
    Saved,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenVsCodeCommitError {
    Denied,
    Failed,
}

#[async_trait]
pub trait OpenVsCodeApiController: Send + Sync {
    async fn start(
        &self,
        subject: &str,
        selected_file: &str,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> anyhow::Result<OpenVsCodeApiSession>;
    async fn relaunch(
        &self,
        _id: &str,
        _subject: &str,
        _authorizer: Arc<dyn InvocationAuthorizer>,
        _context: TrustedPolicyContext,
    ) -> anyhow::Result<OpenVsCodeApiSession> {
        anyhow::bail!("OpenVSCode session relaunch is unavailable")
    }
    async fn stop(&self, id: &str, subject: &str) -> anyhow::Result<bool>;
    async fn commit(
        &self,
        id: &str,
        subject: &str,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> Result<OpenVsCodeCommitOutcome, OpenVsCodeCommitError>;
}

/// Streaming boundary for same-origin application proxying.
///
/// The API authenticates and authorizes browser requests before calling `proxy_browser_request`, removes
/// HomeKhelper's browser-session and CSRF credentials, and strips the API route prefix from the
/// request URI. The provider owns upstream selection, node tickets, peer authentication, and
/// upstream response streaming. `proxy_node_request` must authenticate a short-lived, audience-bound node
/// ticket itself; a browser session cookie is never a peer identity.
#[async_trait]
pub trait ApplicationProxyService: Send + Sync {
    async fn proxy_browser_request(
        &self,
        app_id: &str,
        subject: Subject,
        trusted_context: TrustedPolicyContext,
        request: Request,
    ) -> anyhow::Result<Response>;

    async fn proxy_node_request(&self, app_id: &str, request: Request) -> anyhow::Result<Response>;

    async fn prepare_browser_websocket(
        &self,
        _app_id: &str,
        _subject: Subject,
        _trusted_context: TrustedPolicyContext,
        _request: Request,
        _protocols: Vec<String>,
    ) -> anyhow::Result<Box<dyn PreparedApplicationWebSocket>> {
        anyhow::bail!("application WebSocket proxy is unavailable")
    }

    async fn prepare_node_websocket(
        &self,
        _app_id: &str,
        _request: Request,
        _protocols: Vec<String>,
    ) -> anyhow::Result<Box<dyn PreparedApplicationWebSocket>> {
        anyhow::bail!("node WebSocket proxy is unavailable")
    }
}

/// Digest of the fully buffered, size-limited request body prepared by the API boundary before
/// the application proxy service receives it. This is an internal request extension, never a
/// network header, so clients cannot supply or override it.
#[derive(Clone, Debug)]
pub struct ProxyRequestBodySha256 {
    pub digest: String,
    // Retain the bounded-buffer slot as long as a service or request body still owns these bytes.
    pub(crate) _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}

/// A fully authorized upstream WebSocket handshake, prepared before the browser receives 101.
/// Implementations own the remote socket so handshake failures can still be returned as HTTP.
#[async_trait]
pub trait PreparedApplicationWebSocket: Send {
    fn selected_protocol(&self) -> Option<&str>;
    async fn bridge(self: Box<Self>, browser: WebSocket);
}

/// A configured SSH destination. Its credential is deliberately never part of this public shape;
/// the daemon owns credentials in SecretStore and only returns connection metadata to the browser.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SshTerminalTarget {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub host_fingerprint: String,
}

#[async_trait]
pub trait SshTerminalConnection: Send {
    async fn read(&self, buffer: &mut [u8]) -> anyhow::Result<usize>;
    async fn write(&self, bytes: &[u8]) -> anyhow::Result<()>;
    async fn resize(&self, columns: u16, rows: u16) -> anyhow::Result<()>;
    async fn close(&self);
}

/// SSH provider boundary. Host-key pinning, credential storage, and the SSH client stay in the
/// daemon; API handlers enforce HomeKhelper identity and resource policy before calling it.
#[async_trait]
pub trait SshTerminalController: Send + Sync {
    async fn sync_local_user(
        &self,
        _username: &str,
        _display_name: &str,
        _password: Zeroizing<String>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("local Unix account synchronization is unavailable")
    }
    async fn ensure_local_user_identity(
        &self,
        _username: &str,
        _display_name: &str,
    ) -> anyhow::Result<()> {
        anyhow::bail!("local Unix account synchronization is unavailable")
    }
    async fn ensure_local_group(&self, _name: &str) -> anyhow::Result<()> {
        anyhow::bail!("local Unix group synchronization is unavailable")
    }
    async fn remove_local_group(&self, _name: &str) -> anyhow::Result<()> {
        anyhow::bail!("local Unix group removal is unavailable")
    }
    async fn set_local_group_membership(
        &self,
        _username: &str,
        _group: &str,
        _member: bool,
    ) -> anyhow::Result<()> {
        anyhow::bail!("local Unix group membership synchronization is unavailable")
    }
    fn validate_local_account(&self, _username: &str) -> anyhow::Result<()> {
        anyhow::bail!("local Unix shell sessions are unavailable")
    }
    async fn connect_local(
        &self,
        _username: &str,
        _subject: Subject,
        _authorizer: Arc<dyn InvocationAuthorizer>,
    ) -> anyhow::Result<Box<dyn SshTerminalConnection>> {
        anyhow::bail!("local Unix shell sessions are unavailable")
    }
    fn list_targets(&self) -> anyhow::Result<Vec<SshTerminalTarget>>;
    async fn save_target(
        &self,
        target: SshTerminalTarget,
        private_key: Zeroizing<Vec<u8>>,
    ) -> anyhow::Result<()>;
    async fn remove_target(&self, target_id: &str) -> anyhow::Result<()>;
    async fn connect(
        &self,
        target_id: &str,
        subject: Subject,
        authorizer: Arc<dyn InvocationAuthorizer>,
        context: TrustedPolicyContext,
    ) -> anyhow::Result<Box<dyn SshTerminalConnection>>;
}
