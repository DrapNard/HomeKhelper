use anyhow::Context;
use async_trait::async_trait;
use axum::{
    Form, Json, Router,
    body::Body,
    extract::{
        ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, Request, State,
        WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header::CACHE_CONTROL},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, delete, get, patch, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use homekhelper_auth::{
    AuthService, BrowserSession, HostAccessPolicy, HostAccessToken, SecondFactorRequirement,
    Session, Subject, UserUpdate,
};
use homekhelper_core::{
    AclRule, AclSubject, Core, PolicyRequest, ScheduledJob, ScheduledJobStatus,
};
use homekhelper_oidc::{OidcHttpClient, OidcProviderConfig, OidcService};
use homekhelper_oidc_provider::{
    AuthorizationRequest as ProviderAuthorizationRequest, OidcProviderService, RegisterClient,
    TokenRequest as ProviderTokenRequest,
};
use homekhelper_plugin_api::{
    FileOpenAccess, FileOpenTarget, InvocationAuthorizationDecision,
    InvocationAuthorizationRequest, InvocationAuthorizer, InvocationContext,
    MAX_INVOCATION_AUTHORIZATION_REQUESTS, OperationKind, Plugin, PluginOperationScheduleRequest,
    ScheduledPluginOperation, ScheduledPluginOperationStatus, TrustedPolicyContext, UiContribution,
};
use homekhelper_webauthn::PasskeyService;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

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
struct PluginOperationDescriptor {
    #[serde(flatten)]
    operation: homekhelper_plugin_api::PluginOperation,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_schema: Option<serde_json::Value>,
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
    _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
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

#[derive(Clone)]
pub struct ApiState {
    pub core: Arc<Core>,
    pub dev_bootstrap_auth: bool,
    pub secure_cookies: bool,
    trusted_proxy_ips: Arc<Vec<IpAddr>>,
    login_throttle: Arc<LoginThrottle>,
    identity_acl_lock: Arc<tokio::sync::Mutex<()>>,
    host_access_policy: Arc<Mutex<HostAccessPolicy>>,
    oidc: Option<Arc<OidcApiConfiguration>>,
    oidc_provider: Option<Arc<OidcProviderApiConfiguration>>,
    passkeys: Option<Arc<PasskeyApiConfiguration>>,
    container_device_access: Arc<Mutex<ContainerDeviceAccessState>>,
    external_plugins: Option<Arc<dyn ExternalPluginController>>,
    generation_jobs: Option<Arc<dyn GenerationJobController>>,
    application_proxy: Option<Arc<dyn ApplicationProxyService>>,
    openvscode: Option<Arc<dyn OpenVsCodeApiController>>,
    ssh_terminal: Option<Arc<dyn SshTerminalController>>,
}

#[derive(Clone)]
pub struct OidcApiConfiguration {
    pub service: Arc<OidcService>,
    pub provider: OidcProviderConfig,
    pub http: Arc<dyn OidcHttpClient>,
}

/// Configuration for HomeKhelper acting as an OIDC authorization server. This stays distinct
/// from `OidcApiConfiguration`, which is HomeKhelper acting as a relying party to an optional
/// external provider such as Authentik.
#[derive(Clone)]
pub struct OidcProviderApiConfiguration {
    pub service: Arc<OidcProviderService>,
}

#[derive(Clone)]
pub struct PasskeyApiConfiguration {
    pub service: Arc<PasskeyService>,
}

impl ApiState {
    pub fn new(core: Arc<Core>, dev_bootstrap_auth: bool, secure_cookies: bool) -> Self {
        Self {
            core,
            dev_bootstrap_auth,
            secure_cookies,
            trusted_proxy_ips: Arc::new(Vec::new()),
            login_throttle: Arc::new(LoginThrottle::default()),
            identity_acl_lock: Arc::new(tokio::sync::Mutex::new(())),
            host_access_policy: Arc::new(Mutex::new(HostAccessPolicy::default())),
            oidc: None,
            oidc_provider: None,
            passkeys: None,
            container_device_access: Arc::new(Mutex::new(ContainerDeviceAccessState::default())),
            external_plugins: None,
            generation_jobs: None,
            application_proxy: None,
            openvscode: None,
            ssh_terminal: None,
        }
    }

    pub fn with_trusted_proxy_ips(mut self, addresses: Vec<IpAddr>) -> Self {
        self.trusted_proxy_ips = Arc::new(addresses);
        self
    }

    pub fn with_oidc(mut self, oidc: OidcApiConfiguration) -> Self {
        self.oidc = Some(Arc::new(oidc));
        self
    }

    pub fn with_oidc_provider(mut self, provider: OidcProviderApiConfiguration) -> Self {
        self.oidc_provider = Some(Arc::new(provider));
        self
    }

    pub fn with_passkeys(mut self, passkeys: PasskeyApiConfiguration) -> Self {
        self.passkeys = Some(Arc::new(passkeys));
        self
    }

    pub fn with_host_access_policy(mut self, policy: HostAccessPolicy) -> Self {
        self.host_access_policy = Arc::new(Mutex::new(policy));
        self
    }

    /// Apply the last administrator-saved host elevation policy on top of the startup baseline.
    /// Corrupt persisted settings fail startup rather than silently weakening the baseline.
    pub fn with_persisted_host_access_policy(self) -> anyhow::Result<Self> {
        if let Some(value) = self.core.state.get(
            AuthService::HOST_ACCESS_POLICY_NAMESPACE,
            AuthService::HOST_ACCESS_POLICY_KEY,
        )? {
            let stored: StoredHostAccessPolicy =
                serde_json::from_str(&value).context("stored host access policy is invalid")?;
            if stored.version != HOST_ACCESS_POLICY_VERSION {
                anyhow::bail!("stored host access policy version is unsupported")
            }
            let policy = stored.policy()?;
            *self
                .host_access_policy
                .lock()
                .map_err(|_| anyhow::anyhow!("host access policy lock is poisoned"))? = policy;
        }
        Ok(self)
    }

    fn current_host_access_policy(&self) -> anyhow::Result<HostAccessPolicy> {
        self.host_access_policy
            .lock()
            .map(|policy| *policy)
            .map_err(|_| anyhow::anyhow!("host access policy lock is poisoned"))
    }

    /// Serialize the final policy check and token creation with policy updates. Without this
    /// critical section, a challenge that read an older policy could mint a token after an update
    /// had already revoked all tokens issued under that policy.
    fn issue_host_access_token(
        &self,
        user_id: uuid::Uuid,
        session_token: &str,
        second_factor_verified: bool,
    ) -> std::result::Result<HostAccessToken, HostAccessTokenIssueError> {
        let policy = self
            .host_access_policy
            .lock()
            .map_err(|_| HostAccessTokenIssueError::Internal)?;
        if policy.second_factor() == SecondFactorRequirement::Required && !second_factor_verified {
            return Err(HostAccessTokenIssueError::SecondFactorRequired);
        }
        self.core
            .auth
            .issue_host_access_token_with_lifetime(
                user_id,
                session_token,
                policy.lifetime_seconds(),
            )
            .map_err(|_| HostAccessTokenIssueError::Internal)
    }

    pub fn with_external_plugins(
        mut self,
        external_plugins: Arc<dyn ExternalPluginController>,
    ) -> Self {
        self.external_plugins = Some(external_plugins);
        self
    }

    pub fn with_generation_jobs(
        mut self,
        generation_jobs: Arc<dyn GenerationJobController>,
    ) -> Self {
        self.generation_jobs = Some(generation_jobs);
        self
    }

    pub fn with_application_proxy(
        mut self,
        application_proxy: Arc<dyn ApplicationProxyService>,
    ) -> Self {
        self.application_proxy = Some(application_proxy);
        self
    }

    pub fn with_openvscode(mut self, controller: Arc<dyn OpenVsCodeApiController>) -> Self {
        self.openvscode = Some(controller);
        self
    }

    pub fn with_ssh_terminal(mut self, controller: Arc<dyn SshTerminalController>) -> Self {
        self.ssh_terminal = Some(controller);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostAccessTokenIssueError {
    SecondFactorRequired,
    Internal,
}

const LOGIN_FAILURE_LIMIT: u8 = 5;
const LOGIN_THROTTLE_DELAY: Duration = Duration::from_secs(30);
const MAX_LOGIN_THROTTLE_ENTRIES: usize = 1024;
/// Ordinary JSON APIs are intentionally small. Signed-generation intake has its own route limit:
/// its independently checked 64 MiB raw payload needs room for base64 and JSON framing.
const MAX_REQUEST_BODY_BYTES: usize = 17 * 1024 * 1024;
const MAX_GENERATION_REQUEST_BODY_BYTES: usize = 90 * 1024 * 1024;
const UI_PREFERENCES_NAMESPACE: &str = "ui.preferences";
const GLOBAL_THEMES_NAMESPACE: &str = "ui.global-themes";
const HOST_ACCESS_POLICY_VERSION: u8 = 1;
const MAX_GLOBAL_THEME_BYTES: usize = 1024 * 1024;
const MAX_GROUP_PHOTO_BYTES: usize = 180 * 1024;
const MAX_GENERATION_ARTIFACT_FILES: usize = 4096;
const MAX_GENERATION_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
const MAX_PROXY_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONCURRENT_PROXY_BODY_BUFFERS: usize = 2;
static PROXY_BODY_BUFFER_SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        Arc::new(tokio::sync::Semaphore::const_new(
            MAX_CONCURRENT_PROXY_BODY_BUFFERS,
        ))
    });
const MAX_APP_WEBSOCKET_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROXY_HEADER_COUNT: usize = 64;
const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
const PROXY_SERVICE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_SCHEDULED_JOBS_PER_USER: usize = 64;
const MAX_SCHEDULE_AHEAD_SECONDS: u64 = 366 * 24 * 60 * 60;
const MAX_SCHEDULED_OPERATION_INPUT_BYTES: usize = 8 * 1024;
// This header is stripped and rebuilt by `trusted_request_context` for every routed request. It
// is never accepted from the network as evidence of client identity.
const TRUSTED_SOURCE_IP_HEADER: &str = "x-homekhelper-trusted-source-ip";
// Request middleware rebuilds this from the transport socket for transport-only decisions. It is
// not forwarded into policy context and is never accepted from a client-supplied header.
const VERIFIED_PEER_IP_HEADER: &str = "x-homekhelper-verified-peer-ip";

#[derive(Default)]
struct LoginThrottle {
    entries: Mutex<HashMap<String, LoginThrottleEntry>>,
    overflow_blocked_until: Mutex<Option<Instant>>,
}

struct LoginThrottleEntry {
    failures: u8,
    blocked_until: Option<Instant>,
}

#[derive(Clone)]
struct ApiInvocationAuthorizer {
    core: Arc<Core>,
    subject: Subject,
}

/// Construct the central, server-side policy authorizer for a trusted internal invocation such
/// as the scheduled-operation dispatcher. Callers must supply a locally resolved subject; this
/// authorizer reloads the enabled account before scheduling and evaluates current ACL policy.
pub fn core_invocation_authorizer(
    core: Arc<Core>,
    subject: Subject,
) -> Arc<dyn InvocationAuthorizer> {
    Arc::new(ApiInvocationAuthorizer { core, subject })
}

#[async_trait]
impl InvocationAuthorizer for ApiInvocationAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> anyhow::Result<bool> {
        self.can_with_context(resource, action, &TrustedPolicyContext::default())
            .await
    }

    async fn can_with_context(
        &self,
        resource: &str,
        action: &str,
        context: &TrustedPolicyContext,
    ) -> anyhow::Result<bool> {
        Ok(self
            .core
            .policy
            .evaluate(
                &self.subject,
                &PolicyRequest {
                    resource: resource.into(),
                    action: action.into(),
                    context: context.as_map().clone(),
                },
            )
            .await
            .allowed)
    }

    async fn schedule_plugin_operation(
        &self,
        request: PluginOperationScheduleRequest,
    ) -> anyhow::Result<String> {
        let user = self.core.auth.user_by_id(self.subject.id)?;
        anyhow::ensure!(user.enabled, "disabled users cannot schedule operations");
        anyhow::ensure!(
            request.run_at_unix > scheduler_now_unix()
                && request.run_at_unix
                    <= scheduler_now_unix().saturating_add(MAX_SCHEDULE_AHEAD_SECONDS),
            "scheduled time must be in the future and within one year"
        );
        anyhow::ensure!(
            request.plugin_id.len() <= 128
                && request.operation_id.len() <= 128
                && !request.plugin_id.is_empty()
                && !request.operation_id.is_empty()
                && request.plugin_id.is_ascii()
                && request.operation_id.is_ascii()
                && !request
                    .plugin_id
                    .bytes()
                    .any(|byte| byte.is_ascii_control())
                && !request
                    .operation_id
                    .bytes()
                    .any(|byte| byte.is_ascii_control()),
            "scheduled operation identifier is invalid"
        );
        let plugin = self
            .core
            .plugins
            .get(&request.plugin_id)
            .ok_or_else(|| anyhow::anyhow!("scheduled plugin is unavailable"))?;
        anyhow::ensure!(
            plugin.allows_scheduled_operation(&request.operation_id),
            "plugin operation has not opted into scheduling"
        );
        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == request.operation_id)
            .ok_or_else(|| anyhow::anyhow!("scheduled operation is unavailable"))?;
        anyhow::ensure!(
            matches!(operation.kind, OperationKind::Command),
            "only command operations can be scheduled"
        );
        if let Some(reason) =
            scheduled_operation_rejection(&request.plugin_id, &request.operation_id, &request.input)
        {
            anyhow::bail!(reason);
        }
        anyhow::ensure!(
            serde_json::to_vec(&request.input)?.len() <= MAX_SCHEDULED_OPERATION_INPUT_BYTES,
            "scheduled operation input exceeds its bound"
        );
        if let Some(schema) = plugin.operation_input_schema(&request.operation_id) {
            homekhelper_plugin_api::validate_operation_input(&schema, &request.input)?;
        }
        let resource = plugin.operation_resource(&request.operation_id, &request.input)?;
        anyhow::ensure!(
            resource.len() <= 512 && operation.capability.len() <= 128,
            "scheduled operation authorization scope is too large"
        );
        let subject = Subject {
            id: user.id,
            username: user.username.clone(),
            groups: user.groups,
            roles: user.roles,
            capabilities: user.capabilities,
        };
        let decision = self
            .core
            .policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: resource.clone(),
                    action: operation.capability.clone(),
                    context: BTreeMap::new(),
                },
            )
            .await;
        if !decision.allowed {
            let _ = self.core.audit.record(
                &subject.username,
                &resource,
                "scheduler.schedule",
                false,
                "current ACL denied scheduled operation",
            );
            anyhow::bail!("current ACL denies this scheduled operation")
        }
        let owner = subject.id.to_string();
        let owner_jobs = self
            .core
            .scheduler
            .jobs()?
            .iter()
            .filter(|job| {
                job.owner == owner
                    && matches!(
                        job.status,
                        ScheduledJobStatus::Pending | ScheduledJobStatus::Running
                    )
            })
            .count();
        anyhow::ensure!(
            owner_jobs < MAX_SCHEDULED_JOBS_PER_USER,
            "per-user scheduled job limit reached"
        );
        let id = uuid::Uuid::new_v4().to_string();
        let payload = ScheduledPluginOperation {
            version: ScheduledPluginOperation::VERSION,
            plugin_id: request.plugin_id,
            operation_id: request.operation_id,
            resource: resource.clone(),
            capability: operation.capability,
            input: request.input,
        };
        let job = ScheduledJob::pending(
            id.clone(),
            owner,
            request.run_at_unix,
            serde_json::to_value(payload)?,
        );
        self.core.audit.record(
            &subject.username,
            &resource,
            "scheduler.schedule.intent",
            true,
            "authorized schedule intent recorded before persistence",
        )?;
        if let Err(error) = self.core.scheduler.schedule(job) {
            self.core.audit.record(
                &subject.username,
                &resource,
                "scheduler.schedule.result",
                false,
                "scheduler rejected the authorized schedule request",
            )?;
            return Err(error).context("persist scheduled plugin operation");
        }
        self.core.audit.record(
            subject.username,
            resource,
            "scheduler.schedule.result",
            true,
            "user-authorized one-shot plugin operation persisted",
        )?;
        Ok(id)
    }

    async fn cancel_scheduled_plugin_operation(&self, job_id: &str) -> anyhow::Result<()> {
        let user = self.core.auth.user_by_id(self.subject.id)?;
        anyhow::ensure!(
            user.enabled,
            "disabled users cannot cancel scheduled operations"
        );
        let owner = user.id.to_string();
        let job = self
            .core
            .scheduler
            .jobs()?
            .into_iter()
            .find(|job| job.id == job_id)
            .ok_or_else(|| anyhow::anyhow!("scheduled job does not exist"))?;
        anyhow::ensure!(job.owner == owner, "scheduled job belongs to another user");
        let payload: ScheduledPluginOperation = serde_json::from_value(job.payload)?;
        anyhow::ensure!(
            payload.version == ScheduledPluginOperation::VERSION,
            "scheduled job payload version is unsupported"
        );
        self.core.audit.record(
            &user.username,
            &payload.resource,
            "scheduler.cancel.intent",
            true,
            "owner cancellation intent recorded before mutation",
        )?;
        if let Err(error) = self.core.scheduler.cancel(job_id) {
            self.core.audit.record(
                &user.username,
                &payload.resource,
                "scheduler.cancel.result",
                false,
                "scheduler rejected the cancellation request",
            )?;
            return Err(error).context("cancel scheduled plugin operation");
        }
        self.core.audit.record(
            user.username,
            payload.resource,
            "scheduler.cancel.result",
            true,
            "job cancelled by its owner",
        )?;
        Ok(())
    }

    async fn scheduled_plugin_operation_status(
        &self,
        job_id: &str,
    ) -> anyhow::Result<Option<ScheduledPluginOperationStatus>> {
        let user = self.core.auth.user_by_id(self.subject.id)?;
        anyhow::ensure!(
            user.enabled,
            "disabled users cannot inspect scheduled operations"
        );
        anyhow::ensure!(
            !job_id.is_empty()
                && job_id.len() <= 128
                && job_id.is_ascii()
                && !job_id.bytes().any(|byte| byte.is_ascii_control()),
            "scheduled job identifier is invalid"
        );
        let Some(job) = self
            .core
            .scheduler
            .jobs()?
            .into_iter()
            .find(|job| job.id == job_id)
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            job.owner == user.id.to_string(),
            "scheduled job belongs to another user"
        );
        let payload: ScheduledPluginOperation = serde_json::from_value(job.payload)?;
        anyhow::ensure!(
            payload.version == ScheduledPluginOperation::VERSION,
            "scheduled job payload version is unsupported"
        );
        let status = match job.status {
            ScheduledJobStatus::Pending => ScheduledPluginOperationStatus::Pending,
            ScheduledJobStatus::Running => ScheduledPluginOperationStatus::Running,
            ScheduledJobStatus::Succeeded => ScheduledPluginOperationStatus::Succeeded,
            ScheduledJobStatus::Failed => ScheduledPluginOperationStatus::Failed,
            ScheduledJobStatus::Interrupted => ScheduledPluginOperationStatus::Interrupted,
        };
        Ok(Some(status))
    }
}

fn scheduler_now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[derive(Debug)]
enum PluginAuthorizationPreflightError {
    Invalid(anyhow::Error),
    Denied(InvocationAuthorizationRequest),
    Provider(anyhow::Error),
}

async fn evaluate_plugin_authorization_requirements(
    context: &InvocationContext,
    requirements: Vec<InvocationAuthorizationRequest>,
) -> Result<Vec<InvocationAuthorizationDecision>, PluginAuthorizationPreflightError> {
    if requirements.len() > MAX_INVOCATION_AUTHORIZATION_REQUESTS {
        return Err(PluginAuthorizationPreflightError::Invalid(anyhow::anyhow!(
            "plugin requested too many resource permissions"
        )));
    }
    let mut decisions = Vec::with_capacity(requirements.len());
    let mut requested = std::collections::BTreeSet::new();
    for requirement in requirements {
        requirement
            .validate()
            .map_err(PluginAuthorizationPreflightError::Invalid)?;
        if !requested.insert((requirement.resource.clone(), requirement.action.clone())) {
            continue;
        }
        let allowed = context
            .can(&requirement.resource, &requirement.action)
            .await
            .map_err(PluginAuthorizationPreflightError::Provider)?;
        decisions.push(InvocationAuthorizationDecision {
            resource: requirement.resource.clone(),
            action: requirement.action.clone(),
            allowed,
        });
        if !allowed {
            return Err(PluginAuthorizationPreflightError::Denied(requirement));
        }
    }
    Ok(decisions)
}

impl LoginThrottle {
    fn key(username: &str) -> String {
        username
            .trim()
            .to_ascii_lowercase()
            .chars()
            .take(64)
            .collect()
    }

    fn allows(&self, username: &str) -> bool {
        let now = Instant::now();
        {
            let mut overflow = self
                .overflow_blocked_until
                .lock()
                .expect("login throttle overflow lock poisoned");
            if overflow.is_some_and(|until| until > now) {
                return false;
            }
            *overflow = None;
        }
        let mut entries = self.entries.lock().expect("login throttle lock poisoned");
        entries.retain(|_, entry| entry.blocked_until.is_none_or(|until| until > now));
        entries
            .get(&Self::key(username))
            .and_then(|entry| entry.blocked_until)
            .is_none_or(|until| until <= now)
    }

    fn record_failure(&self, username: &str) {
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("login throttle lock poisoned");
        entries.retain(|_, entry| entry.blocked_until.is_none_or(|until| until > now));
        let key = Self::key(username);
        if entries.len() >= MAX_LOGIN_THROTTLE_ENTRIES && !entries.contains_key(&key) {
            // Never evict an active account lockout to make room for a sprayed identifier. If
            // every bounded slot is locked, fail closed briefly instead of silently dropping a
            // throttle record and allowing unlimited attempts for an untracked account.
            let evictable = entries
                .iter()
                .filter(|(_, entry)| entry.blocked_until.is_none_or(|until| until <= now))
                .map(|(key, _)| key)
                .min()
                .cloned();
            if let Some(evictable) = evictable {
                entries.remove(&evictable);
            } else {
                drop(entries);
                *self
                    .overflow_blocked_until
                    .lock()
                    .expect("login throttle overflow lock poisoned") =
                    Some(now + LOGIN_THROTTLE_DELAY);
                return;
            }
        }
        let entry = entries.entry(key).or_insert(LoginThrottleEntry {
            failures: 0,
            blocked_until: None,
        });
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= LOGIN_FAILURE_LIMIT {
            entry.failures = 0;
            entry.blocked_until = Some(now + LOGIN_THROTTLE_DELAY);
        }
    }

    fn clear(&self, username: &str) {
        self.entries
            .lock()
            .expect("login throttle lock poisoned")
            .remove(&Self::key(username));
    }
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

#[derive(Deserialize)]
struct BootstrapRequest {
    username: String,
    display_name: String,
    password: String,
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeOwnPasswordRequest {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize)]
struct BrowserRecoveryRequest {
    username: String,
    recovery_code: String,
    new_password: String,
}

#[derive(Deserialize)]
struct BrowserRecoveryChallengeRequest {
    username: String,
    recovery_code: String,
}

#[derive(Deserialize)]
struct HostAccessChallengeRequest {
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainerDeviceGrantChallengeRequest {
    password: String,
    app_id: String,
    devices: Vec<ScopedContainerDevice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainerDeviceGrantFinishRequest {
    ceremony_id: String,
    app_id: String,
    devices: Vec<ScopedContainerDevice>,
    credential: webauthn_rs::prelude::PublicKeyCredential,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct ScopedContainerDevice {
    host_path: String,
    #[serde(default = "device_read_only_default")]
    read_only: bool,
}

fn device_read_only_default() -> bool {
    true
}

#[derive(Clone)]
struct PendingContainerDeviceChallenge {
    user_id: uuid::Uuid,
    session_hash: String,
    app_id: String,
    device_plan_hash: String,
    expires_at: Instant,
}

#[derive(Clone)]
struct ContainerDeviceGrant {
    user_id: uuid::Uuid,
    session_hash: String,
    app_id: String,
    device_plan_hash: String,
    expires_at: Instant,
}

#[derive(Default)]
struct ContainerDeviceAccessState {
    challenges: HashMap<String, PendingContainerDeviceChallenge>,
    grants: HashMap<String, ContainerDeviceGrant>,
    scoped_ceremonies: HashMap<String, Instant>,
}

#[derive(Serialize)]
struct HostAccessChallengeResponse {
    requires_passkey: bool,
    ceremony_id: Option<String>,
    public_key: Option<webauthn_rs::prelude::RequestChallengeResponse>,
    token: Option<String>,
    expires_at_unix: Option<u64>,
}

#[derive(Deserialize)]
struct AppOpenRedemptionForm {
    /// The signed, one-use handoff is submitted in the POST body and never placed in a URL.
    handoff: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeIdentityMappingRequest {
    issuer_node_id: String,
    source_subject_id: String,
    target_user_id: String,
}

#[derive(Deserialize)]
struct PasskeyLoginStartRequest {
    username: String,
}

#[derive(Deserialize)]
struct PasskeyRegistrationFinishRequest {
    ceremony_id: String,
    credential: webauthn_rs::prelude::RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
struct PasskeyLoginFinishRequest {
    ceremony_id: String,
    credential: webauthn_rs::prelude::PublicKeyCredential,
}

#[derive(Serialize)]
struct PasskeyCeremonyResponse<T> {
    ceremony_id: String,
    public_key: T,
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    display_name: String,
    password: String,
    #[serde(default)]
    administrator: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateUserRequest {
    display_name: Option<String>,
    enabled: Option<bool>,
    password: Option<String>,
    administrator: Option<bool>,
}
#[derive(Deserialize)]
struct CreateGroupRequest {
    name: String,
    display_name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateGroupRequest {
    display_name: String,
    icon: Option<String>,
    color: Option<String>,
    photo_data_url: Option<String>,
}
#[derive(Deserialize)]
struct MembershipRequest {
    username: String,
    member: bool,
}
#[derive(Deserialize)]
struct GroupsRequest {
    groups: std::collections::BTreeSet<String>,
}

#[derive(Serialize)]
struct SessionResponse {
    csrf_token: String,
    expires_at_unix: u64,
    subject: Subject,
}

#[derive(Serialize)]
struct ApiTokenResponse {
    token: String,
    expires_at_unix: u64,
}

#[derive(Serialize)]
struct HostAccessTokenResponse {
    token: String,
    expires_at_unix: u64,
}

#[derive(Serialize)]
struct AuthenticationStatus {
    has_users: bool,
    passkeys_configured: bool,
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct OidcProviderSummary {
    id: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct UiPreferences {
    nav: BTreeMap<String, bool>,
    #[serde(default = "default_nav_order")]
    nav_order: Vec<String>,
    widget_order: Vec<String>,
    #[serde(default = "default_widget_visibility")]
    widget_visibility: BTreeMap<String, bool>,
    theme: String,
    #[serde(default = "default_accent")]
    accent: String,
    /// Personal visual-motion preference. The browser's OS accessibility preference always
    /// remains the stronger restriction.
    #[serde(default = "default_motion")]
    motion: String,
    #[serde(default)]
    profile_photo: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredHostAccessPolicy {
    version: u8,
    elevation_ttl_seconds: u64,
    require_second_factor: bool,
}

impl StoredHostAccessPolicy {
    fn new(policy: HostAccessPolicy) -> Self {
        Self {
            version: HOST_ACCESS_POLICY_VERSION,
            elevation_ttl_seconds: policy.lifetime_seconds(),
            require_second_factor: policy.second_factor() == SecondFactorRequirement::Required,
        }
    }

    fn policy(&self) -> anyhow::Result<HostAccessPolicy> {
        HostAccessPolicy::new(
            self.elevation_ttl_seconds,
            if self.require_second_factor {
                SecondFactorRequirement::Required
            } else {
                SecondFactorRequirement::WhenAvailable
            },
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostAccessPolicyUpdateRequest {
    elevation_ttl_seconds: u64,
    require_second_factor: bool,
}

#[derive(Serialize)]
struct HostAccessPolicyResponse {
    elevation_ttl_seconds: u64,
    require_second_factor: bool,
    passkey_verifier_configured: bool,
}

impl HostAccessPolicyResponse {
    fn new(policy: HostAccessPolicy, passkey_verifier_configured: bool) -> Self {
        Self {
            elevation_ttl_seconds: policy.lifetime_seconds(),
            require_second_factor: policy.second_factor() == SecondFactorRequirement::Required,
            passkey_verifier_configured,
        }
    }
}

/// Deliberately data-only global theme package. CSS, JavaScript and remote URLs are never
/// accepted through this API; generation packages own executable/static theme assets.
#[derive(Clone, Deserialize, Serialize)]
struct GlobalThemePackage {
    id: String,
    name: String,
    #[serde(default)]
    colors: BTreeMap<String, String>,
    #[serde(default)]
    wallpaper_data_url: Option<String>,
}

fn default_accent() -> String {
    "violet".into()
}

fn default_motion() -> String {
    "full".into()
}

fn default_nav_order() -> Vec<String> {
    ["home", "network", "files", "apps", "management"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn default_widget_visibility() -> BTreeMap<String, bool> {
    ["load", "memory", "uptime", "platform"]
        .into_iter()
        .map(|widget| (widget.into(), true))
        .collect()
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            nav: BTreeMap::from([
                ("home".into(), true),
                ("network".into(), true),
                ("files".into(), true),
                ("apps".into(), true),
                ("management".into(), true),
            ]),
            nav_order: default_nav_order(),
            widget_order: vec![
                "load".into(),
                "memory".into(),
                "uptime".into(),
                "platform".into(),
            ],
            widget_visibility: default_widget_visibility(),
            theme: "light".into(),
            accent: default_accent(),
            motion: default_motion(),
            profile_photo: None,
        }
    }
}

struct ApiErrorResponse {
    status: StatusCode,
    error: String,
}

impl ApiErrorResponse {
    fn new(status: StatusCode, error: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
        }
    }
}

impl IntoResponse for ApiErrorResponse {
    fn into_response(self) -> Response {
        (self.status, Json(ApiError { error: self.error })).into_response()
    }
}

async fn security_headers(mut response: Response, external_tls: bool) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        "content-security-policy",
        // App embeds are created only from administrator-managed, HTTP(S)-validated launcher
        // records. The shell cannot execute their content because the iframe stays
        // cross-origin; plugin UIs still cannot inject arbitrary browser JavaScript.
        ("default-src 'self'; base-uri 'self'; connect-src 'self'; font-src 'self'; form-action 'self' https:; frame-ancestors 'self'; frame-src http: https:; img-src 'self' data: http: https:; object-src 'none'; script-src 'self'; style-src 'self'")
            .parse()
            .expect("static CSP header is valid"),
    );
    headers.insert(
        "permissions-policy",
        "camera=(), geolocation=(), microphone=()"
            .parse()
            .expect("static permissions policy header is valid"),
    );
    headers.insert(
        "referrer-policy",
        "same-origin"
            .parse()
            .expect("static referrer policy header is valid"),
    );
    headers.insert(
        "x-content-type-options",
        "nosniff".parse().expect("static nosniff header is valid"),
    );
    headers.insert(
        "x-frame-options",
        "SAMEORIGIN"
            .parse()
            .expect("static frame options header is valid"),
    );
    // The daemon accepts an externally terminated HTTPS deployment only when configuration has
    // explicitly enabled secure cookies. Advertise HSTS in that same mode, but never on the
    // loopback HTTP development listener where browsers would otherwise cache a false policy.
    if external_tls {
        headers.insert(
            "strict-transport-security",
            "max-age=15552000"
                .parse()
                .expect("static HSTS header is valid"),
        );
    }
    response
}

/// Authenticated JSON must never be stored by a browser cache or an intermediary. Static shell
/// assets intentionally retain normal cache behavior so this does not increase idle work.
async fn api_cache_control(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    if is_api {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Preserve a daemon-controlled source address. A client cannot supply this internal header. An
/// external TLS proxy is accepted only when its exact TCP peer address was configured, and only
/// when it supplies one unambiguous forwarded address.
async fn trusted_request_context(
    State(state): State<ApiState>,
    mut request: Request,
    next: Next,
) -> Response {
    request.headers_mut().remove(TRUSTED_SOURCE_IP_HEADER);
    request.headers_mut().remove(VERIFIED_PEER_IP_HEADER);
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| peer.ip());
    let source = peer.and_then(|peer| {
        trusted_source_from_peer(
            state.secure_cookies,
            &state.trusted_proxy_ips,
            peer,
            request
                .headers()
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok()),
        )
    });
    if let Some(peer) = peer
        && let Ok(value) = HeaderValue::from_str(&peer.to_string())
    {
        request.headers_mut().insert(VERIFIED_PEER_IP_HEADER, value);
    }
    if let Some(source) = source
        && let Ok(value) = HeaderValue::from_str(&source.to_string())
    {
        request
            .headers_mut()
            .insert(TRUSTED_SOURCE_IP_HEADER, value);
    }
    next.run(request).await
}

fn trusted_source_from_peer(
    external_tls: bool,
    trusted_proxies: &[IpAddr],
    peer: IpAddr,
    forwarded: Option<&str>,
) -> Option<IpAddr> {
    if !external_tls {
        return Some(peer);
    }
    trusted_proxies.contains(&peer).then(|| {
        forwarded
            .filter(|value| !value.contains(','))
            .and_then(|value| value.trim().parse::<IpAddr>().ok())
    })?
}

fn trusted_policy_context(headers: &HeaderMap) -> BTreeMap<String, String> {
    let Some(source_ip) = headers
        .get(TRUSTED_SOURCE_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<std::net::IpAddr>().ok())
    else {
        return BTreeMap::new();
    };
    [("source_ip".into(), source_ip.to_string())]
        .into_iter()
        .collect()
}

fn subject_from_headers(
    headers: &HeaderMap,
    dev_bootstrap_auth: bool,
    auth: &AuthService,
    require_csrf: bool,
) -> Result<Subject, ApiErrorResponse> {
    if let Some(bearer) = headers.get("authorization") {
        let bearer = bearer.to_str().map_err(|_| {
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid authorization header")
        })?;
        let token = bearer
            .strip_prefix("Bearer ")
            .filter(|token| !token.is_empty())
            .ok_or_else(|| {
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "Bearer authentication required")
            })?;
        return auth.authenticate_api_token(token).map_err(|_| {
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired API token")
        });
    }
    if headers.contains_key("cookie") {
        let cookie = browser_session_cookie(headers)?;
        if !require_csrf {
            return auth.authenticate_session(cookie).map_err(|_| {
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
            });
        }
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| ApiErrorResponse::new(StatusCode::FORBIDDEN, "CSRF token required"))?;
        return auth
            .authenticate_browser_session(cookie, csrf)
            .map_err(|_| {
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
            });
    }
    if dev_bootstrap_auth {
        return Ok(Subject::bootstrap_admin());
    }
    Err(ApiErrorResponse::new(
        StatusCode::UNAUTHORIZED,
        "authentication required",
    ))
}

fn browser_session_cookie(headers: &HeaderMap) -> Result<&str, ApiErrorResponse> {
    headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("homekhelper_session="))
        })
        .ok_or_else(|| ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "authentication required"))
}

fn browser_recovery_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("homekhelper_recovery="))
        })
}

async fn authorize(
    state: &ApiState,
    headers: &HeaderMap,
    resource: &str,
    action: &str,
) -> Result<Subject, ApiErrorResponse> {
    authorize_with_csrf(state, headers, resource, action, false).await
}

async fn authorize_mutating(
    state: &ApiState,
    headers: &HeaderMap,
    resource: &str,
    action: &str,
) -> Result<Subject, ApiErrorResponse> {
    // Cookies are sent automatically by browsers. Require the session-bound CSRF value for
    // every state-changing route, while safe reads and the WebSocket handshake need only the
    // authenticated session (browser WebSocket APIs cannot add an arbitrary CSRF header).
    authorize_with_csrf(state, headers, resource, action, true).await
}

async fn authorize_with_csrf(
    state: &ApiState,
    headers: &HeaderMap,
    resource: &str,
    action: &str,
    require_csrf: bool,
) -> Result<Subject, ApiErrorResponse> {
    let subject = match subject_from_headers(
        headers,
        state.dev_bootstrap_auth,
        &state.core.auth,
        require_csrf,
    ) {
        Ok(subject) => subject,
        Err(error) => {
            state
                .core
                .audit
                .record("anonymous", resource, action, false, &error.error)
                .map_err(|_| {
                    ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "could not record audit event",
                    )
                })?;
            return Err(error);
        }
    };
    let decision = state
        .core
        .policy
        .evaluate(
            &subject,
            &PolicyRequest {
                resource: resource.into(),
                action: action.into(),
                context: trusted_policy_context(headers),
            },
        )
        .await;
    state
        .core
        .audit
        .record(
            &subject.username,
            resource,
            action,
            decision.allowed,
            &decision.reason,
        )
        .map_err(|_| {
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not record audit event",
            )
        })?;
    if decision.allowed {
        Ok(subject)
    } else {
        Err(ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            decision.reason,
        ))
    }
}

fn record_operation_outcome(
    state: &ApiState,
    subject: &Subject,
    resource: &str,
    action: &str,
    completed: bool,
) -> Result<(), ApiErrorResponse> {
    state
        .core
        .audit
        .record(
            &subject.username,
            resource,
            action,
            completed,
            if completed { "completed" } else { "failed" },
        )
        .map_err(|_| {
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not record audit event",
            )
        })
}

async fn audit_records(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "audit", "audit.view").await {
        return error.into_response();
    }
    match state.core.audit.list(500) {
        Ok(records) => Json(records).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load audit log",
        )
        .into_response(),
    }
}

async fn health(State(state): State<ApiState>) -> Response {
    if state.core.state.check_ready().is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status":"unavailable"})),
        )
            .into_response();
    }
    Json(serde_json::json!({"status":"ok","platform":state.core.platform.info()})).into_response()
}

#[derive(Deserialize)]
struct OpenVsCodeStartRequest {
    selected_file: String,
}

async fn start_openvscode(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<OpenVsCodeStartRequest>,
) -> Response {
    let request_started_at = std::time::Instant::now();
    tracing::info!("OpenVSCode start handler entered");
    let Some(controller) = state.openvscode.clone() else {
        tracing::info!(
            elapsed_ms = request_started_at.elapsed().as_millis() as u64,
            outcome = "not_configured",
            "OpenVSCode start authorization finished"
        );
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OpenVSCode is not configured")
            .into_response();
    };
    let subject = match authorize_mutating(&state, &headers, "openvscode", "openvscode.start").await
    {
        Ok(subject) => subject,
        Err(error) => {
            tracing::warn!(
                elapsed_ms = request_started_at.elapsed().as_millis() as u64,
                outcome = "authorization_error",
                "OpenVSCode start authorization finished"
            );
            return error.into_response();
        }
    };
    tracing::info!(
        elapsed_ms = request_started_at.elapsed().as_millis() as u64,
        outcome = "authorized",
        "OpenVSCode start authorization finished"
    );
    let authorizer = Arc::new(ApiInvocationAuthorizer {
        core: Arc::clone(&state.core),
        subject: subject.clone(),
    });
    let context = TrustedPolicyContext::from_verified(trusted_policy_context(&headers));
    // These timing-only records distinguish a request that never reaches the controller from
    // one delayed by the privileged runtime. Do not log the selected path, identity, or error
    // chain: those may contain user data or filesystem details.
    let started_at = std::time::Instant::now();
    tracing::info!("OpenVSCode start controller call began");
    match controller
        .start(
            &subject.username,
            &request.selected_file,
            authorizer,
            context,
        )
        .await
    {
        Ok(session) => {
            tracing::info!(
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                outcome = "success",
                "OpenVSCode start controller call finished"
            );
            if let Err(error) =
                record_operation_outcome(&state, &subject, "openvscode", "openvscode.start", true)
            {
                // Starting OpenVSCode creates an isolated container and a one-time browser
                // ticket. If we cannot persist the outcome audit, compensate by stopping that
                // session so a failed API response does not leave an untracked editor running.
                if controller
                    .stop(&session.id, &subject.username)
                    .await
                    .is_err()
                {
                    tracing::error!(
                        outcome = "audit_compensation_failed",
                        "OpenVSCode session could not be stopped after audit failure"
                    );
                }
                return error.into_response();
            }
            Json(session).into_response()
        }
        Err(error) => {
            tracing::warn!(
                elapsed_ms = started_at.elapsed().as_millis() as u64,
                outcome = "controller_error",
                "OpenVSCode start controller call finished"
            );
            let _ =
                record_operation_outcome(&state, &subject, "openvscode", "openvscode.start", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, error.to_string()).into_response()
        }
    }
}

/// Report editor availability to the Files UI without exposing a launch route or bypassing the
/// normal user policy. The response only indicates whether this account may attempt a session;
/// the selected file's `file.read` and `file.write` ACLs are still checked on start.
async fn openvscode_status(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, false) {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    if state.openvscode.is_none() {
        return Json(serde_json::json!({
            "ready": false,
            "reason": "not_configured",
        }))
        .into_response();
    }
    let decision = state
        .core
        .policy
        .evaluate(
            &subject,
            &PolicyRequest {
                resource: "openvscode".into(),
                action: "openvscode.start".into(),
                context: trusted_policy_context(&headers),
            },
        )
        .await;
    Json(serde_json::json!({
        "ready": decision.allowed,
        "reason": if decision.allowed { "ready" } else { "permission_required" },
    }))
    .into_response()
}

async fn stop_openvscode(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(controller) = state.openvscode.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OpenVSCode is not configured")
            .into_response();
    };
    let subject = match authorize_mutating(&state, &headers, "openvscode", "openvscode.stop").await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    match controller.stop(&id, &subject.username).await {
        Ok(stopped) => {
            if let Err(error) =
                record_operation_outcome(&state, &subject, "openvscode", "openvscode.stop", stopped)
            {
                return error.into_response();
            }
            Json(serde_json::json!({"stopped": stopped})).into_response()
        }
        Err(error) => {
            ApiErrorResponse::new(StatusCode::FORBIDDEN, error.to_string()).into_response()
        }
    }
}

async fn relaunch_openvscode(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(controller) = state.openvscode.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OpenVSCode is not configured")
            .into_response();
    };
    let subject = match authorize_mutating(&state, &headers, "openvscode", "openvscode.start").await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let authorizer = Arc::new(ApiInvocationAuthorizer {
        core: Arc::clone(&state.core),
        subject: subject.clone(),
    });
    let context = TrustedPolicyContext::from_verified(trusted_policy_context(&headers));
    match controller
        .relaunch(&id, &subject.username, authorizer, context)
        .await
    {
        Ok(session) => {
            if let Err(error) =
                record_operation_outcome(&state, &subject, "openvscode", "openvscode.start", true)
            {
                return error.into_response();
            }
            Json(session).into_response()
        }
        Err(_) => {
            let _ =
                record_operation_outcome(&state, &subject, "openvscode", "openvscode.start", false);
            ApiErrorResponse::new(
                StatusCode::NOT_FOUND,
                "OpenVSCode session is unavailable or file access was revoked",
            )
            .into_response()
        }
    }
}

async fn commit_openvscode(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(controller) = state.openvscode.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OpenVSCode is not configured")
            .into_response();
    };
    let subject =
        match authorize_mutating(&state, &headers, "openvscode", "openvscode.commit").await {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    let authorizer: Arc<dyn InvocationAuthorizer> = Arc::new(ApiInvocationAuthorizer {
        core: Arc::clone(&state.core),
        subject: subject.clone(),
    });
    let context = TrustedPolicyContext::from_verified(trusted_policy_context(&headers));
    match controller
        .commit(&id, &subject.username, authorizer, context)
        .await
    {
        Ok(outcome) => {
            let successful = matches!(outcome, OpenVsCodeCommitOutcome::Saved);
            if let Err(error) = record_operation_outcome(
                &state,
                &subject,
                "openvscode",
                "openvscode.commit",
                successful,
            ) {
                return error.into_response();
            }
            Json(serde_json::json!({
                "saved": successful,
                "conflict": matches!(outcome, OpenVsCodeCommitOutcome::Conflict),
            }))
            .into_response()
        }
        Err(OpenVsCodeCommitError::Denied) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "openvscode",
                "openvscode.commit",
                false,
            );
            ApiErrorResponse::new(StatusCode::FORBIDDEN, "editor file.write access denied")
                .into_response()
        }
        Err(OpenVsCodeCommitError::Failed) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "openvscode",
                "openvscode.commit",
                false,
            );
            ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "editor save failed")
                .into_response()
        }
    }
}

fn validate_ui_preferences(preferences: &UiPreferences) -> Result<(), &'static str> {
    let expected_nav = ["home", "network", "files", "apps", "management"];
    if preferences.nav.len() != expected_nav.len()
        || expected_nav
            .iter()
            .any(|key| !preferences.nav.contains_key(*key))
    {
        return Err("navigation preferences are invalid");
    }
    if preferences.nav_order.len() != expected_nav.len()
        || preferences
            .nav_order
            .iter()
            .any(|page| !expected_nav.contains(&page.as_str()))
        || preferences
            .nav_order
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != expected_nav.len()
    {
        return Err("navigation order preferences are invalid");
    }
    let expected_widgets = ["load", "memory", "uptime", "platform"];
    if preferences.widget_order.len() != expected_widgets.len()
        || preferences
            .widget_order
            .iter()
            .any(|widget| !expected_widgets.contains(&widget.as_str()))
        || preferences
            .widget_order
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != expected_widgets.len()
    {
        return Err("widget preferences are invalid");
    }
    if preferences.widget_visibility.len() != expected_widgets.len()
        || expected_widgets
            .iter()
            .any(|widget| !preferences.widget_visibility.contains_key(*widget))
    {
        return Err("widget visibility preferences are invalid");
    }
    if !matches!(preferences.theme.as_str(), "light" | "dark") {
        return Err("theme preference is invalid");
    }
    if !matches!(
        preferences.accent.as_str(),
        "violet" | "blue" | "emerald" | "rose" | "amber"
    ) {
        return Err("accent preference is invalid");
    }
    if !matches!(preferences.motion.as_str(), "full" | "reduced" | "off") {
        return Err("motion preference is invalid");
    }
    if let Some(photo) = &preferences.profile_photo {
        let encoded = photo
            .strip_prefix("data:image/jpeg;base64,")
            .ok_or("profile photo format is invalid")?;
        let decoded = BASE64
            .decode(encoded)
            .map_err(|_| "profile photo encoding is invalid")?;
        if decoded.is_empty() || decoded.len() > 128 * 1024 {
            return Err("profile photo exceeds the size limit");
        }
    }
    Ok(())
}

fn migrate_ui_preferences(previous: UiPreferences) -> UiPreferences {
    let mut current = UiPreferences::default();
    for (name, value) in previous.nav {
        if current.nav.contains_key(&name) {
            current.nav.insert(name, value);
        }
    }
    let allowed_nav = current.nav_order.clone();
    let mut nav_order = previous
        .nav_order
        .into_iter()
        .filter(|item| allowed_nav.contains(item));
    current.nav_order = Vec::new();
    for item in nav_order.by_ref() {
        if !current.nav_order.contains(&item) {
            current.nav_order.push(item);
        }
    }
    for item in allowed_nav {
        if !current.nav_order.contains(&item) {
            current.nav_order.push(item);
        }
    }

    let allowed_widgets = current.widget_order.clone();
    current.widget_order = previous
        .widget_order
        .into_iter()
        .filter(|item| allowed_widgets.contains(item))
        .collect();
    for item in allowed_widgets {
        if !current.widget_order.contains(&item) {
            current.widget_order.push(item);
        }
    }
    for (name, value) in previous.widget_visibility {
        if current.widget_visibility.contains_key(&name) {
            current.widget_visibility.insert(name, value);
        }
    }
    if matches!(previous.theme.as_str(), "light" | "dark") {
        current.theme = previous.theme;
    }
    if matches!(
        previous.accent.as_str(),
        "violet" | "blue" | "emerald" | "rose" | "amber"
    ) {
        current.accent = previous.accent;
    }
    if matches!(previous.motion.as_str(), "full" | "reduced" | "off") {
        current.motion = previous.motion;
    }
    current.profile_photo = previous.profile_photo;
    current
}

fn host_access_policy_response(
    state: &ApiState,
    policy: HostAccessPolicy,
) -> HostAccessPolicyResponse {
    HostAccessPolicyResponse::new(policy, state.passkeys.is_some())
}

async fn get_host_access_policy(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(
        &state,
        &headers,
        "server:security:host-access",
        "server.security.host_access_policy.view",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if !subject.roles.contains("administrator") {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "server:security:host-access",
            "server.security.host_access_policy.view",
            false,
        );
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "administrator role required")
            .into_response();
    }
    match state.current_host_access_policy() {
        Ok(policy) => Json(host_access_policy_response(&state, policy)).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load host access policy",
        )
        .into_response(),
    }
}

async fn put_host_access_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<HostAccessPolicyUpdateRequest>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        "server:security:host-access",
        "server.security.host_access_policy.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if !subject.roles.contains("administrator") {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "server:security:host-access",
            "server.security.host_access_policy.manage",
            false,
        );
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "administrator role required")
            .into_response();
    }
    let policy = match HostAccessPolicy::new(
        request.elevation_ttl_seconds,
        if request.require_second_factor {
            SecondFactorRequirement::Required
        } else {
            SecondFactorRequirement::WhenAvailable
        },
    ) {
        Ok(policy) => policy,
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "server:security:host-access",
                "server.security.host_access_policy.manage",
                false,
            );
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "elevation duration must be between 30 and 900 seconds",
            )
            .into_response();
        }
    };
    let mut current = match state.host_access_policy.lock() {
        Ok(current) => current,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "host access policy lock is unavailable",
            )
            .into_response();
        }
    };
    let previous = *current;
    let serialized = match serde_json::to_string(&StoredHostAccessPolicy::new(policy)) {
        Ok(serialized) => serialized,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not encode host access policy",
            )
            .into_response();
        }
    };
    if state
        .core
        .auth
        .store_host_access_policy(&serialized, previous != policy)
        .is_err()
    {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "server:security:host-access",
            "server.security.host_access_policy.manage",
            false,
        );
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save policy and revoke previous host access elevations",
        )
        .into_response();
    }
    *current = policy;
    let previous_2fa = previous.second_factor() == SecondFactorRequirement::Required;
    let current_2fa = policy.second_factor() == SecondFactorRequirement::Required;
    let reason = format!(
        "host elevation policy changed: TTL {}s to {}s; second factor {} to {}",
        previous.lifetime_seconds(),
        policy.lifetime_seconds(),
        if previous_2fa {
            "required"
        } else {
            "when available"
        },
        if current_2fa {
            "required"
        } else {
            "when available"
        },
    );
    if state
        .core
        .audit
        .record(
            &subject.username,
            "server:security:host-access",
            "server.security.host_access_policy.manage",
            true,
            reason,
        )
        .is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "policy was saved, but its audit record could not be written",
        )
        .into_response();
    }
    Json(host_access_policy_response(&state, policy)).into_response()
}

async fn get_ui_preferences(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "ui.preferences", "ui.preferences.manage").await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    match state
        .core
        .state
        .get(UI_PREFERENCES_NAMESPACE, &subject.id.to_string())
    {
        Ok(Some(value)) => match serde_json::from_str::<UiPreferences>(&value) {
            Ok(preferences) if validate_ui_preferences(&preferences).is_ok() => {
                Json(preferences).into_response()
            }
            Ok(preferences) => {
                let migrated = migrate_ui_preferences(preferences);
                if state
                    .core
                    .state
                    .put(
                        UI_PREFERENCES_NAMESPACE,
                        &subject.id.to_string(),
                        &serde_json::to_string(&migrated).expect("UI preferences serialize"),
                    )
                    .is_err()
                {
                    return ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "could not migrate UI preferences",
                    )
                    .into_response();
                }
                Json(migrated).into_response()
            }
            Err(_) => ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored UI preferences are invalid",
            )
            .into_response(),
        },
        Ok(None) => Json(UiPreferences::default()).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load UI preferences",
        )
        .into_response(),
    }
}

async fn put_ui_preferences(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(preferences): Json<UiPreferences>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "ui.preferences", "ui.preferences.manage").await
        {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    if let Err(error) = validate_ui_preferences(&preferences) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, error).into_response();
    }
    match state.core.state.put(
        UI_PREFERENCES_NAMESPACE,
        &subject.id.to_string(),
        &serde_json::to_string(&preferences).expect("UI preferences serialize"),
    ) {
        Ok(()) => Json(preferences).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save UI preferences",
        )
        .into_response(),
    }
}

fn validate_global_theme(package: &GlobalThemePackage) -> Result<(), &'static str> {
    if package.id.is_empty()
        || package.id.len() > 64
        || !package
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || package.name.is_empty()
        || package.name.len() > 128
        || package.colors.len() > 8
    {
        return Err("global theme manifest is invalid");
    }
    if package.colors.values().any(|value| {
        value.len() != 7
            || !value.starts_with('#')
            || !value.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
    }) {
        return Err("global theme colors must use #RRGGBB values");
    }
    if package.wallpaper_data_url.as_ref().is_some_and(|value| {
        value.len() > MAX_GLOBAL_THEME_BYTES
            || !(value.starts_with("data:image/png;base64,")
                || value.starts_with("data:image/jpeg;base64,")
                || value.starts_with("data:image/webp;base64,"))
    }) {
        return Err("global theme wallpaper is invalid");
    }
    Ok(())
}

async fn global_themes(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(
        &state,
        &headers,
        "ui.global-themes",
        "ui.preferences.manage",
    )
    .await
    {
        return error.into_response();
    }
    match state.core.state.get(GLOBAL_THEMES_NAMESPACE, "packages") {
        Ok(Some(value)) => match serde_json::from_str::<Vec<GlobalThemePackage>>(&value) {
            Ok(packages) => Json(packages).into_response(),
            Err(_) => ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored global themes are invalid",
            )
            .into_response(),
        },
        Ok(None) => Json(Vec::<GlobalThemePackage>::new()).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load global themes",
        )
        .into_response(),
    }
}

async fn import_global_theme(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(package): Json<GlobalThemePackage>,
) -> Response {
    if let Err(error) = authorize_mutating(&state, &headers, "server:themes", "theme.manage").await
    {
        return error.into_response();
    }
    if let Err(error) = validate_global_theme(&package) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, error).into_response();
    }
    let mut packages = match state.core.state.get(GLOBAL_THEMES_NAMESPACE, "packages") {
        Ok(Some(value)) => match serde_json::from_str::<Vec<GlobalThemePackage>>(&value) {
            Ok(packages) => packages,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored global themes are invalid",
                )
                .into_response();
            }
        },
        Ok(None) => Vec::new(),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not load global themes",
            )
            .into_response();
        }
    };
    packages.retain(|existing| existing.id != package.id);
    packages.push(package);
    if packages.len() > 32 {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "global theme limit reached")
            .into_response();
    }
    match state.core.state.put(
        GLOBAL_THEMES_NAMESPACE,
        "packages",
        &serde_json::to_string(&packages).expect("global themes serialize"),
    ) {
        Ok(()) => Json(packages).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save global themes",
        )
        .into_response(),
    }
}

/// First-run status is intentionally limited to whether a local account exists. It lets the web
/// shell offer the one-time bootstrap flow without exposing usernames or authentication state.
async fn authentication_status(State(state): State<ApiState>) -> Response {
    match state.core.auth.has_users() {
        Ok(has_users) => Json(AuthenticationStatus {
            has_users,
            passkeys_configured: state.passkeys.is_some(),
        })
        .into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not determine authentication status",
        )
        .into_response(),
    }
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn favicon_svg() -> impl IntoResponse {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "image/svg+xml; charset=utf-8",
        )],
        include_str!("../../../web/favicon.svg"),
    )
}

async fn bootstrap(
    State(state): State<ApiState>,
    Json(request): Json<BootstrapRequest>,
) -> Response {
    match state.core.auth.bootstrap_administrator(
        &request.username,
        &request.display_name,
        &request.password,
    ) {
        Ok(user) => {
            if state
                .core
                .audit
                .record(
                    &user.username,
                    "users",
                    "users.bootstrap",
                    true,
                    "initial administrator created",
                )
                .is_err()
            {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not record audit event",
                )
                .into_response();
            }
            (StatusCode::CREATED, Json(user)).into_response()
        }
        Err(_) => {
            let _ = state.core.audit.record(
                "anonymous",
                "users",
                "users.bootstrap",
                false,
                "initial administrator creation rejected",
            );
            ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "could not create the initial administrator",
            )
            .into_response()
        }
    }
}

async fn login(State(state): State<ApiState>, Json(request): Json<LoginRequest>) -> Response {
    if !state.login_throttle.allows(&request.username) {
        let _ =
            state
                .core
                .audit
                .record("anonymous", "auth", "auth.login", false, "login throttled");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", LOGIN_THROTTLE_DELAY.as_secs().to_string())],
            Json(ApiError {
                error: "too many failed login attempts; retry later".into(),
            }),
        )
            .into_response();
    }
    match state
        .core
        .auth
        .authenticate_password(&request.username, &request.password)
    {
        Ok(session) => {
            state.login_throttle.clear(&request.username);
            if state
                .core
                .audit
                .record(
                    &session.subject.username,
                    "auth",
                    "auth.login",
                    true,
                    "password login",
                )
                .is_err()
            {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not record audit event",
                )
                .into_response();
            }
            let max_age = session.expires_at_unix.saturating_sub(current_unix());
            let cookie = session_cookie(&session.token, max_age, state.secure_cookies);
            (
                [(axum::http::header::SET_COOKIE, cookie)],
                Json(session_response(session)),
            )
                .into_response()
        }
        Err(_) => {
            state.login_throttle.record_failure(&request.username);
            let _ = state.core.audit.record(
                "anonymous",
                "auth",
                "auth.login",
                false,
                "invalid password login",
            );
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid username or password")
                .into_response()
        }
    }
}

/// Bind a root-issued recovery code to a short-lived HttpOnly browser cookie and CSRF token.
async fn begin_browser_recovery(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<BrowserRecoveryChallengeRequest>,
) -> Response {
    if !state.secure_cookies {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "browser recovery requires configured HTTPS; use homectl locally instead",
        )
        .into_response();
    }
    if !valid_same_origin(&state, &headers)
        || headers
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| !value.eq_ignore_ascii_case("same-origin"))
    {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "browser recovery requires a same-origin request",
        )
        .into_response();
    }
    if !state.login_throttle.allows(&request.username) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", LOGIN_THROTTLE_DELAY.as_secs().to_string())],
            Json(ApiError {
                error: "too many recovery attempts; retry later".into(),
            }),
        )
            .into_response();
    }

    // Record the security boundary before claiming the one-time recovery code. If the audit
    // store is unavailable, leave the code untouched so the operator can retry later.
    if state
        .core
        .audit
        .record(
            "anonymous",
            "auth",
            "auth.recovery.challenge.request",
            true,
            "same-origin HTTPS browser recovery challenge requested",
        )
        .is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "browser recovery is temporarily unavailable",
        )
        .into_response();
    }

    match state
        .core
        .auth
        .begin_browser_recovery(&request.username, &request.recovery_code)
    {
        Ok(recovery) => {
            state.login_throttle.clear(&request.username);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default();
            let max_age = recovery.expires_at_unix.saturating_sub(now);
            let cookie = format!(
                "homekhelper_recovery={}; HttpOnly; SameSite=Strict; Path=/api/v1/auth/recovery; Max-Age={max_age}; Secure",
                recovery.token
            );
            let _ = state.core.audit.record(
                "anonymous",
                "auth",
                "auth.recovery.challenge",
                true,
                "root-issued recovery code bound to a short-lived browser session",
            );
            (
                [(axum::http::header::SET_COOKIE, cookie)],
                Json(serde_json::json!({
                    "csrf_token": recovery.csrf_token,
                    "expires_at_unix": recovery.expires_at_unix,
                })),
            )
                .into_response()
        }
        Err(_) => {
            state.login_throttle.record_failure(&request.username);
            let _ = state.core.audit.record(
                "anonymous",
                "auth",
                "auth.recovery.challenge",
                false,
                "invalid or expired browser recovery challenge",
            );
            ApiErrorResponse::new(
                StatusCode::UNAUTHORIZED,
                "recovery code is invalid, expired, or already in use",
            )
            .into_response()
        }
    }
}

/// Complete an explicitly root-authorized recovery session. Password reset, code consumption,
/// and credential revocation happen atomically; the user must sign in afterward.
async fn recover_password(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<BrowserRecoveryRequest>,
) -> Response {
    if !state.secure_cookies {
        let _ = state.core.audit.record(
            "anonymous",
            "auth",
            "auth.recovery",
            false,
            "browser password recovery refused without configured HTTPS",
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "browser recovery requires configured HTTPS; use homectl locally instead",
        )
        .into_response();
    }
    if !valid_same_origin(&state, &headers)
        || headers
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| !value.eq_ignore_ascii_case("same-origin"))
    {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "browser recovery requires a same-origin request",
        )
        .into_response();
    }
    if !state.login_throttle.allows(&request.username) {
        let _ = state.core.audit.record(
            "anonymous",
            "auth",
            "auth.recovery",
            false,
            "browser password recovery throttled",
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", LOGIN_THROTTLE_DELAY.as_secs().to_string())],
            Json(ApiError {
                error: "too many recovery attempts; retry later".into(),
            }),
        )
            .into_response();
    }

    let recovery_cookie = match browser_recovery_cookie(&headers) {
        Some(cookie) => cookie,
        None => {
            return ApiErrorResponse::new(
                StatusCode::UNAUTHORIZED,
                "invalid or expired browser recovery session",
            )
            .into_response();
        }
    };
    let csrf = match csrf_header(&headers) {
        Some(csrf) => csrf,
        None => {
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "CSRF token required")
                .into_response();
        }
    };

    // Fail closed before the password, recovery code, sessions, API tokens, and elevation
    // credentials are mutated. A post-commit audit failure must not make the browser report that
    // the reset failed when the new password is already active.
    if state
        .core
        .audit
        .record(
            "anonymous",
            "auth",
            "auth.recovery.password_reset.request",
            true,
            "HTTPS, same-origin, recovery cookie and CSRF checks passed",
        )
        .is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "browser recovery is temporarily unavailable",
        )
        .into_response();
    }

    match state.core.auth.recover_password_with_browser_session(
        &request.username,
        &request.recovery_code,
        recovery_cookie,
        csrf,
        &request.new_password,
    ) {
        Ok(user) => {
            state.login_throttle.clear(&request.username);
            let _ = state.core.audit.record(
                &user.username,
                "auth",
                "auth.recovery",
                true,
                "root-issued one-time browser recovery code consumed; credentials revoked",
            );
            let clear_cookie = "homekhelper_recovery=; HttpOnly; SameSite=Strict; Path=/api/v1/auth/recovery; Max-Age=0; Secure";
            (
                [(axum::http::header::SET_COOKIE, clear_cookie)],
                Json(serde_json::json!({ "recovered": true })),
            )
                .into_response()
        }
        Err(_) => {
            state.login_throttle.record_failure(&request.username);
            let _ = state.core.audit.record(
                "anonymous",
                "auth",
                "auth.recovery",
                false,
                "invalid or expired browser recovery request",
            );
            ApiErrorResponse::new(
                StatusCode::UNAUTHORIZED,
                "recovery code is invalid, expired, or the password does not meet requirements",
            )
            .into_response()
        }
    }
}

/// Starts an authenticated registration ceremony. This uses the ordinary browser-session CSRF
/// boundary so another origin cannot attach a credential to a user's HomeKhelper account.
async fn passkey_registration_start(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let Some(passkeys) = &state.passkeys else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "passkeys are not configured")
            .into_response();
    };
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, true) {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    let response = state
        .core
        .auth
        .user_by_username(&subject.username)
        .and_then(|user| {
            passkeys
                .service
                .begin_registration(subject.id, &subject.username, &user.display_name)
        });
    match response {
        Ok((ceremony_id, public_key)) => Json(PasskeyCeremonyResponse {
            ceremony_id,
            public_key,
        })
        .into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not start passkey registration",
        )
        .into_response(),
    }
}

async fn passkey_registration_finish(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<PasskeyRegistrationFinishRequest>,
) -> Response {
    let Some(passkeys) = &state.passkeys else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "passkeys are not configured")
            .into_response();
    };
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, true) {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    match passkeys.service.finish_registration(
        &request.ceremony_id,
        subject.id,
        &request.credential,
    ) {
        Ok(()) => {
            let _ = state.core.audit.record(
                &subject.username,
                "auth",
                "auth.passkey.register",
                true,
                "passkey registered",
            );
            Json(serde_json::json!({"registered": true})).into_response()
        }
        Err(_) => {
            let _ = state.core.audit.record(
                &subject.username,
                "auth",
                "auth.passkey.register",
                false,
                "passkey registration rejected",
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "passkey registration was rejected")
                .into_response()
        }
    }
}

/// Uses a username-bound ceremony rather than discoverable credentials, so the server can keep
/// its local account mapping explicit. Start failures intentionally use one generic response to
/// avoid exposing whether an account has registered a passkey.
async fn passkey_login_start(
    State(state): State<ApiState>,
    Json(request): Json<PasskeyLoginStartRequest>,
) -> Response {
    let Some(passkeys) = &state.passkeys else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "passkeys are not configured")
            .into_response();
    };
    if !state.login_throttle.allows(&request.username) {
        return ApiErrorResponse::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed login attempts; retry later",
        )
        .into_response();
    }
    let response = state
        .core
        .auth
        .user_by_username(&request.username)
        .and_then(|user| {
            if !user.enabled {
                anyhow::bail!("disabled user")
            }
            passkeys.service.begin_authentication(user.id)
        })
        .map(|(ceremony_id, public_key)| PasskeyCeremonyResponse {
            ceremony_id,
            public_key,
        });
    match response {
        Ok(response) => Json(response).into_response(),
        Err(_) => {
            state.login_throttle.record_failure(&request.username);
            let _ = state.core.audit.record(
                "anonymous",
                "auth",
                "auth.passkey.login",
                false,
                "passkey login start rejected",
            );
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid passkey login").into_response()
        }
    }
}

async fn passkey_login_finish(
    State(state): State<ApiState>,
    Json(request): Json<PasskeyLoginFinishRequest>,
) -> Response {
    let Some(passkeys) = &state.passkeys else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "passkeys are not configured")
            .into_response();
    };
    let session = passkeys
        .service
        .finish_authentication(&request.ceremony_id, &request.credential)
        .and_then(|user_id| state.core.auth.authenticate_user_id(user_id));
    match session {
        Ok(session) => {
            state.login_throttle.clear(&session.subject.username);
            let _ = state.core.audit.record(
                &session.subject.username,
                "auth",
                "auth.passkey.login",
                true,
                "passkey login",
            );
            let max_age = session.expires_at_unix.saturating_sub(current_unix());
            let cookie = session_cookie(&session.token, max_age, state.secure_cookies);
            (
                [(axum::http::header::SET_COOKIE, cookie)],
                Json(session_response(session)),
            )
                .into_response()
        }
        Err(_) => {
            let _ = state.core.audit.record(
                "anonymous",
                "auth",
                "auth.passkey.login",
                false,
                "invalid passkey login",
            );
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid passkey login").into_response()
        }
    }
}

async fn passkeys(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let Some(passkeys) = &state.passkeys else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "passkeys are not configured")
            .into_response();
    };
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, false) {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    match passkeys.service.list_passkeys(subject.id) {
        Ok(passkeys) => Json(passkeys).into_response(),
        Err(_) => {
            ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "could not list passkeys")
                .into_response()
        }
    }
}

async fn delete_passkey(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(passkeys) = &state.passkeys else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "passkeys are not configured")
            .into_response();
    };
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, true) {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    match passkeys.service.delete_passkey(subject.id, &id) {
        Ok(()) => {
            let _ = state.core.audit.record(
                &subject.username,
                "auth",
                "auth.passkey.delete",
                true,
                "passkey removed",
            );
            Json(serde_json::json!({"removed": id})).into_response()
        }
        Err(_) => {
            let _ = state.core.audit.record(
                &subject.username,
                "auth",
                "auth.passkey.delete",
                false,
                "passkey removal rejected",
            );
            ApiErrorResponse::new(StatusCode::NOT_FOUND, "passkey not found").into_response()
        }
    }
}

/// Begin an authorization-code-with-PKCE flow for the explicitly configured provider. The state
/// is additionally bound to the initiating browser in a short-lived HttpOnly cookie, preventing
/// an attacker from pre-creating a valid state and forcing a victim to complete their login.
async fn oidc_start(State(state): State<ApiState>, Path(provider_id): Path<String>) -> Response {
    let Some(oidc) = &state.oidc else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC is not configured")
            .into_response();
    };
    if provider_id != oidc.provider.id {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider not found")
            .into_response();
    }
    match state.core.auth.has_users() {
        Ok(true) => {}
        Ok(false) => {
            return ApiErrorResponse::new(
                StatusCode::CONFLICT,
                "create a local administrator before enabling OIDC login",
            )
            .into_response();
        }
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not determine local authentication status",
            )
            .into_response();
        }
    }
    match oidc.service.begin_authorization(&oidc.provider).await {
        Ok(start) => {
            let mut response = Redirect::temporary(&start.authorization_url).into_response();
            let cookie =
                oidc_state_cookie(&start.state, start.expires_at_unix, state.secure_cookies);
            match HeaderValue::from_str(&cookie) {
                Ok(value) => {
                    response
                        .headers_mut()
                        .insert(axum::http::header::SET_COOKIE, value);
                    response
                }
                Err(_) => ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not create OIDC authorization state",
                )
                .into_response(),
            }
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not start OIDC authorization",
        )
        .into_response(),
    }
}

async fn oidc_providers(State(state): State<ApiState>) -> Response {
    let has_users = match state.core.auth.has_users() {
        Ok(has_users) => has_users,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not determine local authentication status",
            )
            .into_response();
        }
    };
    let providers = state
        .oidc
        .as_ref()
        .filter(|_| has_users)
        .map(|oidc| {
            vec![OidcProviderSummary {
                id: oidc.provider.id.clone(),
            }]
        })
        .unwrap_or_default();
    Json(providers).into_response()
}

/// Public discovery is intentionally available only when the local authorization-server module
/// was explicitly configured. It exposes metadata, never clients, users or policy state.
async fn oidc_provider_discovery(State(state): State<ApiState>) -> Response {
    match &state.oidc_provider {
        Some(provider) => Json(provider.service.discovery()).into_response(),
        None => ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response(),
    }
}

async fn oidc_provider_jwks(State(state): State<ApiState>) -> Response {
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.jwks().await {
        Ok(jwks) => Json(jwks).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "OIDC provider signing material is unavailable",
        )
        .into_response(),
    }
}

async fn oidc_provider_clients(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "oidc:provider", "oidc.client.manage").await {
        return error.into_response();
    }
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.list_clients() {
        Ok(clients) => Json(clients).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read OIDC clients",
        )
        .into_response(),
    }
}

async fn register_oidc_provider_client(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(input): Json<RegisterClient>,
) -> Response {
    if let Err(error) =
        authorize_mutating(&state, &headers, "oidc:provider", "oidc.client.manage").await
    {
        return error.into_response();
    }
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.register_client(input) {
        Ok(client) => Json(client).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::BAD_REQUEST, "OIDC client was rejected")
            .into_response(),
    }
}

async fn delete_oidc_provider_client(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    if let Err(error) =
        authorize_mutating(&state, &headers, "oidc:provider", "oidc.client.manage").await
    {
        return error.into_response();
    }
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.remove_client(&client_id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC client was not found")
            .into_response(),
    }
}

#[derive(Deserialize)]
struct OidcProviderConsentRequest {
    client_id: String,
    scope: String,
}

/// Consent is an authenticated, CSRF-protected local action. Its independent ACL resource makes
/// it possible to prohibit a user from delegating HomeKhelper access to a particular client.
async fn grant_oidc_provider_consent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(input): Json<OidcProviderConsentRequest>,
) -> Response {
    let resource = format!("oidc:client:{}", input.client_id);
    let subject = match authorize_mutating(&state, &headers, &resource, "oidc.consent.grant").await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    let scopes = input
        .scope
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    match provider
        .service
        .grant_consent(&subject, &input.client_id, scopes)
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::BAD_REQUEST, "OIDC consent was rejected")
            .into_response(),
    }
}

async fn list_oidc_provider_consents(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let subject = match authorize(&state, &headers, "oidc:provider", "oidc.consent.list").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.consents_for_subject(&subject) {
        Ok(consents) => Json(consents).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load OIDC account consents",
        )
        .into_response(),
    }
}

async fn revoke_oidc_provider_consent(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let resource = format!("oidc:client:{client_id}");
    let subject = match authorize_mutating(&state, &headers, &resource, "oidc.consent.revoke").await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.revoke_consent(&subject, &client_id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::BAD_REQUEST, "OIDC consent was rejected")
            .into_response(),
    }
}

/// OAuth redirects are GET by design. Issuing a code still passes through the central policy
/// engine; consent itself is obtained separately with a CSRF-protected local POST above.
async fn oidc_provider_authorize(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(request): Query<ProviderAuthorizationRequest>,
) -> Response {
    let resource = format!("oidc:client:{}", request.client_id);
    let subject = match authorize(&state, &headers, &resource, "oidc.authorize").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.authorize(&subject, request) {
        Ok(grant) => match oidc_grant_redirect(grant) {
            Ok(location) => Redirect::temporary(&location).into_response(),
            Err(_) => ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OIDC redirect construction failed",
            )
            .into_response(),
        },
        Err(_) => ApiErrorResponse::new(StatusCode::FORBIDDEN, "OIDC authorization was rejected")
            .into_response(),
    }
}

async fn oidc_provider_token(
    State(state): State<ApiState>,
    Form(request): Form<ProviderTokenRequest>,
) -> Response {
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.exchange(request).await {
        Ok(tokens) => Json(tokens).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "OIDC token exchange failed")
            .into_response(),
    }
}

fn oidc_grant_redirect(
    grant: homekhelper_oidc_provider::AuthorizationGrant,
) -> anyhow::Result<String> {
    let mut redirect = url::Url::parse(&grant.redirect_uri)?;
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("code", &grant.code);
        if let Some(state) = grant.state.as_deref() {
            pairs.append_pair("state", state);
        }
    }
    Ok(redirect.into())
}

/// Complete the provider redirect only through a signed ID token and the single-use state stored
/// by `oidc_start`. The resulting local browser session is the same opaque HttpOnly cookie used
/// for password login.
async fn oidc_callback(
    State(state): State<ApiState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    let Some(oidc) = &state.oidc else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC is not configured")
            .into_response();
    };
    if provider_id != oidc.provider.id {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider not found")
            .into_response();
    }
    if query.error.is_some() {
        return clear_oidc_state_cookie(
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "OIDC authorization was rejected")
                .into_response(),
            state.secure_cookies,
        );
    }
    let (Some(state_token), Some(code)) = (query.state, query.code) else {
        return clear_oidc_state_cookie(
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "OIDC callback is incomplete")
                .into_response(),
            state.secure_cookies,
        );
    };
    if cookie_value(&headers, "homekhelper_oidc_state") != Some(state_token.as_str()) {
        return clear_oidc_state_cookie(
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "OIDC callback state is invalid")
                .into_response(),
            state.secure_cookies,
        );
    };
    let identity = match oidc
        .service
        .complete_authorization(oidc.http.as_ref(), &oidc.provider, &state_token, &code)
        .await
    {
        Ok(identity) => identity,
        Err(error) => {
            // Keep the browser response deliberately generic, but retain the typed failure in
            // the server audit trail. This is essential for diagnosing provider outages without
            // exposing authorization codes, tokens, or provider internals to a browser.
            tracing::warn!(error = %error, provider_id = %oidc.provider.id, "OIDC authorization callback failed");
            return clear_oidc_state_cookie(
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "OIDC authentication failed")
                    .into_response(),
                state.secure_cookies,
            );
        }
    };
    let groups = identity.groups.into_iter().collect();
    let session = match state.core.auth.authenticate_external_identity(
        &identity.issuer,
        &identity.subject,
        identity.display_name.as_deref(),
        groups,
    ) {
        Ok(session) => session,
        Err(_) => {
            return clear_oidc_state_cookie(
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "OIDC account is unavailable")
                    .into_response(),
                state.secure_cookies,
            );
        }
    };
    if state
        .core
        .audit
        .record(
            &session.subject.username,
            "auth",
            "auth.oidc.login",
            true,
            "verified OIDC login",
        )
        .is_err()
    {
        return clear_oidc_state_cookie(
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not record OIDC login",
            )
            .into_response(),
            state.secure_cookies,
        );
    }
    let max_age = session.expires_at_unix.saturating_sub(current_unix());
    // This response is reached from an external identity provider. `SameSite=Strict` would
    // prevent Chromium from attaching the freshly issued session on the immediate top-level
    // return navigation, leaving a successful OIDC login appearing anonymous. Lax remains
    // protected by the session-bound CSRF token for unsafe requests.
    let cookie = oidc_session_cookie(&session.token, max_age, state.secure_cookies);
    let mut response = Redirect::to("/").into_response();
    match axum::http::HeaderValue::from_str(&cookie) {
        Ok(value) => {
            response
                .headers_mut()
                .insert(axum::http::header::SET_COOKIE, value);
            clear_oidc_state_cookie(response, state.secure_cookies)
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create OIDC session",
        )
        .into_response(),
    }
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix(&format!("{name}=")))
        })
}

fn oidc_state_cookie(state: &str, expires_at_unix: u64, secure: bool) -> String {
    let max_age = expires_at_unix.saturating_sub(current_unix());
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "homekhelper_oidc_state={state}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc/; Max-Age={max_age}{secure}"
    )
}

fn clear_oidc_state_cookie(mut response: Response, secure: bool) -> Response {
    let secure = if secure { "; Secure" } else { "" };
    let value = format!(
        "homekhelper_oidc_state=; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc/; Max-Age=0{secure}"
    );
    response.headers_mut().append(
        axum::http::header::SET_COOKIE,
        HeaderValue::from_str(&value).expect("static OIDC state cookie is valid"),
    );
    response
}

/// Restore the session-bound CSRF token after a browser reload. This endpoint only accepts the
/// HttpOnly same-origin cookie and never returns the opaque session token itself.
async fn browser_session(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let Ok(token) = browser_session_cookie(&headers) else {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "authentication required")
            .into_response();
    };
    match state.core.auth.browser_session(token) {
        Ok(session) => Json(browser_session_response(session)).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
            .into_response(),
    }
}

async fn logout(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, true) {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    let token = match browser_session_cookie(&headers) {
        Ok(token) => token,
        Err(error) => return error.into_response(),
    };
    if state.core.auth.revoke_session(token).is_err() {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
            .into_response();
    }
    let _ = state.core.audit.record(
        &subject.username,
        "auth",
        "auth.logout",
        true,
        "browser logout",
    );
    let secure = if state.secure_cookies { "; Secure" } else { "" };
    (
        [(
            axum::http::header::SET_COOKIE,
            format!("homekhelper_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}"),
        )],
        Json(serde_json::json!({"logged_out":true})),
    )
        .into_response()
}

/// Change the authenticated user's own local password. Requiring both the user's identity and
/// their current password prevents this convenience route from becoming an ACL bypass for
/// resetting somebody else's credentials. The auth service revokes all sessions and API tokens
/// as part of the password update.
async fn change_own_password(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<ChangeOwnPasswordRequest>,
) -> Response {
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, true) {
            Ok(subject) => subject,
            Err(error) => {
                let _ = state.core.audit.record(
                    "anonymous",
                    "auth.password",
                    "auth.password.change",
                    false,
                    &error.error,
                );
                return error.into_response();
            }
        };
    let resource = format!("user:{}", subject.username);
    let verified_user = match state
        .core
        .auth
        .verify_password(&subject.username, &request.current_password)
    {
        Ok(user) if user.id == subject.id => user,
        _ => {
            let _ = state.core.audit.record(
                &subject.username,
                &resource,
                "auth.password.change",
                false,
                "current password reauthentication failed",
            );
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "current password is incorrect or unavailable",
            )
            .into_response();
        }
    };
    if state
        .core
        .audit
        .record(
            &subject.username,
            &resource,
            "auth.password.change.intent",
            true,
            "user reauthenticated to change their own password",
        )
        .is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not record password change intent",
        )
        .into_response();
    }
    match state.core.auth.update_user(
        &verified_user.username,
        UserUpdate {
            password: Some(request.new_password),
            ..UserUpdate::default()
        },
    ) {
        Ok(_) => {
            if state
                .core
                .audit
                .record(
                    &subject.username,
                    &resource,
                    "auth.password.change",
                    true,
                    "local password changed; existing credentials revoked",
                )
                .is_err()
            {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "password changed but could not record the audit event",
                )
                .into_response();
            }
            Json(serde_json::json!({
                "password_changed": true,
                "sessions_revoked": true,
            }))
            .into_response()
        }
        Err(_) => {
            let _ = state.core.audit.record(
                &subject.username,
                &resource,
                "auth.password.change",
                false,
                "password update rejected by local account policy",
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not change password")
                .into_response()
        }
    }
}

/// Return a raw opaque credential exactly once for CLI/automation use. Browser authentication and
/// CSRF are mandatory to mint it; afterwards the bearer credential has no CSRF requirement.
async fn create_api_token(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject =
        match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth, true) {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    match state.core.auth.issue_api_token(subject.id) {
        Ok(session) => {
            let _ = state.core.audit.record(
                &subject.username,
                "auth:api-token",
                "auth.api_token.create",
                true,
                "opaque API token issued",
            );
            Json(ApiTokenResponse {
                token: session.token,
                expires_at_unix: session.expires_at_unix,
            })
            .into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not create API token")
            .into_response(),
    }
}

/// Begins the browser-only step-up flow for protected host operations. Password is always checked
/// freshly. When WebAuthn is configured, a session-bound passkey assertion is also mandatory.
/// Installations without WebAuthn retain password-only step-up until an administrator configures
/// a second factor.
async fn create_host_access_challenge(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<HostAccessChallengeRequest>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        "filesystem:host",
        "filesystem.host.elevate",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let cookie = match browser_session_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    if !subject.roles.contains("administrator") {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "host filesystem elevation requires administrator role",
        )
        .into_response();
    }
    if !state.login_throttle.allows(&subject.username) {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", LOGIN_THROTTLE_DELAY.as_secs().to_string())],
            Json(ApiError {
                error: "too many failed elevation attempts; retry later".into(),
            }),
        )
            .into_response();
    }
    if state
        .core
        .auth
        .verify_password(&subject.username, &request.password)
        .is_err()
    {
        let _ = state.core.audit.record(
            &subject.username,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
            "host filesystem elevation password verification rejected",
        );
        state.login_throttle.record_failure(&subject.username);
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "password verification failed")
            .into_response();
    }
    let host_access_policy = match state.current_host_access_policy() {
        Ok(policy) => policy,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "host access policy is unavailable",
            )
            .into_response();
        }
    };
    if host_access_policy.second_factor() == SecondFactorRequirement::Required
        && state.passkeys.is_none()
    {
        let _ = state.core.audit.record(
            &subject.username,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
            "host elevation requires a second factor but no verifier is configured",
        );
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "host elevation requires a configured second-factor verifier",
        )
        .into_response();
    }
    if let Some(passkeys) = &state.passkeys {
        match passkeys.service.list_passkeys(subject.id) {
            Ok(credentials) if credentials.is_empty() => {
                let _ = state.core.audit.record(
                    &subject.username,
                    "filesystem:host",
                    "filesystem.host.elevate.challenge",
                    false,
                    "WebAuthn elevation rejected because no passkey is registered",
                );
                return ApiErrorResponse::new(
                    StatusCode::PRECONDITION_REQUIRED,
                    "register a passkey before elevating protected access",
                )
                .into_response();
            }
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect WebAuthn credentials",
                )
                .into_response();
            }
            Ok(_) => {}
        }
        match passkeys
            .service
            .begin_elevation_authentication(subject.id, cookie)
        {
            Ok((ceremony_id, public_key)) => {
                let _ = state.core.audit.record(
                    &subject.username,
                    "filesystem:host",
                    "filesystem.host.elevate.challenge",
                    true,
                    "password verified; WebAuthn elevation challenge issued",
                );
                return Json(HostAccessChallengeResponse {
                    requires_passkey: true,
                    ceremony_id: Some(ceremony_id),
                    public_key: Some(public_key),
                    token: None,
                    expires_at_unix: None,
                })
                .into_response();
            }
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not start WebAuthn elevation",
                )
                .into_response();
            }
        }
    }
    match state.issue_host_access_token(subject.id, cookie, false) {
        Ok(token) => {
            state.login_throttle.clear(&subject.username);
            let _ = state.core.audit.record(
                &subject.username,
                "filesystem:host",
                "filesystem.host.elevate",
                true,
                "host filesystem elevation issued under server policy",
            );
            Json(HostAccessChallengeResponse {
                requires_passkey: false,
                ceremony_id: None,
                public_key: None,
                token: Some(token.token),
                expires_at_unix: Some(token.expires_at_unix),
            })
            .into_response()
        }
        Err(HostAccessTokenIssueError::SecondFactorRequired) => ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "host access policy now requires a passkey; restart the elevation flow",
        )
        .into_response(),
        Err(HostAccessTokenIssueError::Internal) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create host filesystem elevation",
        )
        .into_response(),
    }
}

/// Completes the passkey half of a host-operation step-up. The WebAuthn service binds the
/// challenge to the exact browser session used by the preceding fresh-password check.
async fn create_host_access_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<PasskeyLoginFinishRequest>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        "filesystem:host",
        "filesystem.host.elevate",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let cookie = match browser_session_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    if !subject.roles.contains("administrator") {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "host filesystem elevation requires administrator role",
        )
        .into_response();
    }
    if !state.login_throttle.allows(&subject.username) {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
        );
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", LOGIN_THROTTLE_DELAY.as_secs().to_string())],
            Json(ApiError {
                error: "too many failed elevation attempts; retry later".into(),
            }),
        )
            .into_response();
    }
    let Some(passkeys) = &state.passkeys else {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
        );
        return ApiErrorResponse::new(
            StatusCode::PRECONDITION_FAILED,
            "WebAuthn elevation is not configured",
        )
        .into_response();
    };
    if is_scoped_container_ceremony(&state, &request.ceremony_id) {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "this passkey ceremony is bound to container device access and cannot issue a general host-access token",
        )
        .into_response();
    }
    if passkeys
        .service
        .finish_elevation_authentication(
            &request.ceremony_id,
            subject.id,
            cookie,
            &request.credential,
        )
        .is_err()
    {
        let _ = state.core.audit.record(
            &subject.username,
            "filesystem:host",
            "filesystem.host.elevate.passkey",
            false,
            "WebAuthn elevation assertion rejected",
        );
        state.login_throttle.record_failure(&subject.username);
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "passkey verification failed")
            .into_response();
    }
    match state.issue_host_access_token(subject.id, cookie, true) {
        Ok(token) => {
            state.login_throttle.clear(&subject.username);
            let _ = state.core.audit.record(
                &subject.username,
                "filesystem:host",
                "filesystem.host.elevate",
                true,
                "password and WebAuthn host elevation issued under server policy",
            );
            Json(HostAccessTokenResponse {
                token: token.token,
                expires_at_unix: token.expires_at_unix,
            })
            .into_response()
        }
        Err(HostAccessTokenIssueError::SecondFactorRequired) => ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "host access policy changed; restart the elevation flow",
        )
        .into_response(),
        Err(HostAccessTokenIssueError::Internal) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create host filesystem elevation",
        )
        .into_response(),
    }
}

/// Locks host filesystem access without ending the authenticated browser session. The elevation
/// token is accepted only from its owning administrator session and is never returned by this API.
async fn revoke_host_access_token(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        "filesystem:host",
        "filesystem.host.elevation.lock",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let cookie = match browser_session_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    if !subject.roles.contains("administrator") {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "filesystem:host",
            "filesystem.host.elevation.lock",
            false,
        );
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "administrator role required")
            .into_response();
    }
    let Some(token) = headers
        .get("x-homekhelper-host-access-token")
        .and_then(|value| value.to_str().ok())
        .filter(|token| !token.is_empty() && token.len() <= 256)
    else {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "host filesystem elevation token required",
        )
        .into_response();
    };

    match state.core.auth.revoke_host_access_token(cookie, token) {
        Ok(()) => {
            if state
                .core
                .audit
                .record(
                    &subject.username,
                    "filesystem:host",
                    "filesystem.host.elevation.lock",
                    true,
                    "administrator explicitly locked host filesystem elevation",
                )
                .is_err()
            {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "elevation was revoked but its audit record could not be written",
                )
                .into_response();
            }
            Json(serde_json::json!({"revoked": true})).into_response()
        }
        Err(_) => {
            let _ = state.core.audit.record(
                &subject.username,
                "filesystem:host",
                "filesystem.host.elevation.lock",
                false,
                "host filesystem elevation revocation rejected",
            );
            ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "invalid or expired host filesystem elevation token",
            )
            .into_response()
        }
    }
}

const CONTAINER_DEVICE_CHALLENGE_TTL: Duration = Duration::from_secs(120);
const CONTAINER_DEVICE_GRANT_TTL: Duration = Duration::from_secs(60);
const CONTAINER_DEVICE_ACCESS_LIMIT: usize = 128;

async fn create_container_device_grant_challenge(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<ContainerDeviceGrantChallengeRequest>,
) -> Response {
    let cookie = match browser_session_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    let csrf = match csrf_header(&headers) {
        Some(csrf) => csrf,
        None => {
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "CSRF token required")
                .into_response();
        }
    };
    let subject = match state.core.auth.authenticate_browser_session(cookie, csrf) {
        Ok(subject) if subject.roles.contains("administrator") => subject,
        Ok(_) => {
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "administrator role required")
                .into_response();
        }
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
                .into_response();
        }
    };
    let (app_id, device_plan_hash) =
        match container_device_plan_hash(&request.app_id, &request.devices) {
            Ok(scope) => scope,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::BAD_REQUEST,
                    "invalid app or device scope",
                )
                .into_response();
            }
        };
    if !state.login_throttle.allows(&subject.username) {
        return ApiErrorResponse::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed elevation attempts; retry later",
        )
        .into_response();
    }
    if state
        .core
        .auth
        .verify_password(&subject.username, &request.password)
        .is_err()
    {
        state.login_throttle.record_failure(&subject.username);
        let _ = state.core.audit.record(
            &subject.username,
            format!("app:{app_id}"),
            "container.device_access.elevate",
            false,
            "fresh password check failed",
        );
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "password verification failed")
            .into_response();
    }
    let policy = match state.current_host_access_policy() {
        Ok(policy) => policy,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "host access policy is unavailable",
            )
            .into_response();
        }
    };
    if policy.second_factor() == SecondFactorRequirement::Required && state.passkeys.is_none() {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "container device access requires a configured passkey verifier",
        )
        .into_response();
    }
    let session_hash = secret_digest(cookie.as_bytes());
    if let Some(passkeys) = &state.passkeys {
        match passkeys.service.list_passkeys(subject.id) {
            Ok(credentials) if credentials.is_empty() => {
                return ApiErrorResponse::new(
                    StatusCode::PRECONDITION_REQUIRED,
                    "register a passkey before granting container device access",
                )
                .into_response();
            }
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect passkeys",
                )
                .into_response();
            }
            _ => {}
        }
        let (ceremony_id, public_key) = match passkeys
            .service
            .begin_elevation_authentication(subject.id, cookie)
        {
            Ok(challenge) => challenge,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not start passkey challenge",
                )
                .into_response();
            }
        };
        let mut access = match state.container_device_access.lock() {
            Ok(access) => access,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "device grant state unavailable",
                )
                .into_response();
            }
        };
        prune_container_device_state(&mut access);
        if access.challenges.len() >= CONTAINER_DEVICE_ACCESS_LIMIT
            || access.scoped_ceremonies.len() >= CONTAINER_DEVICE_ACCESS_LIMIT
        {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many pending device grant challenges",
            )
            .into_response();
        }
        access.challenges.insert(
            ceremony_id.clone(),
            PendingContainerDeviceChallenge {
                user_id: subject.id,
                session_hash,
                app_id: app_id.clone(),
                device_plan_hash,
                expires_at: Instant::now() + CONTAINER_DEVICE_CHALLENGE_TTL,
            },
        );
        access.scoped_ceremonies.insert(
            ceremony_id.clone(),
            Instant::now() + CONTAINER_DEVICE_CHALLENGE_TTL + Duration::from_secs(600),
        );
        state.login_throttle.clear(&subject.username);
        return Json(HostAccessChallengeResponse {
            requires_passkey: true,
            ceremony_id: Some(ceremony_id),
            public_key: Some(public_key),
            token: None,
            expires_at_unix: None,
        })
        .into_response();
    }
    match issue_container_device_grant(&state, &subject, &session_hash, &app_id, &device_plan_hash)
    {
        Ok((token, expires_at_unix)) => {
            state.login_throttle.clear(&subject.username);
            let _ = state.core.audit.record(
                &subject.username,
                format!("app:{app_id}"),
                "container.device_access.elevate",
                true,
                "short-lived device grant issued after fresh password",
            );
            Json(HostAccessChallengeResponse {
                requires_passkey: false,
                ceremony_id: None,
                public_key: None,
                token: Some(token),
                expires_at_unix: Some(expires_at_unix),
            })
            .into_response()
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "device grant storage is full or unavailable",
        )
        .into_response(),
    }
}

async fn finish_container_device_grant(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<ContainerDeviceGrantFinishRequest>,
) -> Response {
    let Some(passkeys) = &state.passkeys else {
        return ApiErrorResponse::new(
            StatusCode::PRECONDITION_FAILED,
            "passkey verification is not configured",
        )
        .into_response();
    };
    let cookie = match browser_session_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    let csrf = match csrf_header(&headers) {
        Some(csrf) => csrf,
        None => {
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "CSRF token required")
                .into_response();
        }
    };
    let subject = match state.core.auth.authenticate_browser_session(cookie, csrf) {
        Ok(subject) if subject.roles.contains("administrator") => subject,
        Ok(_) => {
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "administrator role required")
                .into_response();
        }
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
                .into_response();
        }
    };
    let (app_id, device_plan_hash) =
        match container_device_plan_hash(&request.app_id, &request.devices) {
            Ok(scope) => scope,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::BAD_REQUEST,
                    "invalid app or device scope",
                )
                .into_response();
            }
        };
    let session_hash = secret_digest(cookie.as_bytes());
    let challenge = {
        let mut access = match state.container_device_access.lock() {
            Ok(access) => access,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "device grant state unavailable",
                )
                .into_response();
            }
        };
        prune_container_device_state(&mut access);
        access.challenges.get(&request.ceremony_id).cloned()
    };
    let Some(challenge) = challenge else {
        return ApiErrorResponse::new(
            StatusCode::UNAUTHORIZED,
            "device grant challenge expired or already used",
        )
        .into_response();
    };
    if !container_device_challenge_matches(
        &challenge,
        subject.id,
        &session_hash,
        &app_id,
        &device_plan_hash,
    ) {
        if let Ok(mut access) = state.container_device_access.lock() {
            access.challenges.remove(&request.ceremony_id);
        }
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "device grant scope changed; request a new confirmation",
        )
        .into_response();
    }
    let passkey_result = passkeys.service.finish_elevation_authentication(
        &request.ceremony_id,
        subject.id,
        cookie,
        &request.credential,
    );
    if let Ok(mut access) = state.container_device_access.lock() {
        access.challenges.remove(&request.ceremony_id);
    }
    if passkey_result.is_err() {
        state.login_throttle.record_failure(&subject.username);
        let _ = state.core.audit.record(
            &subject.username,
            format!("app:{app_id}"),
            "container.device_access.passkey",
            false,
            "passkey assertion rejected",
        );
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "passkey verification failed")
            .into_response();
    }
    match issue_container_device_grant(&state, &subject, &session_hash, &app_id, &device_plan_hash)
    {
        Ok((token, expires_at_unix)) => Json(HostAccessTokenResponse {
            token,
            expires_at_unix,
        })
        .into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "device grant storage is full or unavailable",
        )
        .into_response(),
    }
}

fn issue_container_device_grant(
    state: &ApiState,
    subject: &Subject,
    session_hash: &str,
    app_id: &str,
    device_plan_hash: &str,
) -> anyhow::Result<(String, u64)> {
    let token = uuid::Uuid::new_v4().to_string();
    // Device grants are already much shorter-lived than the general host elevation. Keep that
    // stricter cap, while respecting an administrator-configured shorter step-up lifetime too.
    // The grant remains additionally sealed to the exact app, device plan, user, and session.
    let lifetime_seconds = state
        .current_host_access_policy()?
        .lifetime_seconds()
        .min(CONTAINER_DEVICE_GRANT_TTL.as_secs());
    let lifetime = Duration::from_secs(lifetime_seconds);
    let expires_at_unix = current_unix().saturating_add(lifetime_seconds);
    let mut access = state
        .container_device_access
        .lock()
        .map_err(|_| anyhow::anyhow!("device grant state lock poisoned"))?;
    prune_container_device_state(&mut access);
    if access.grants.len() >= CONTAINER_DEVICE_ACCESS_LIMIT {
        anyhow::bail!("device grant capacity reached")
    }
    access.grants.insert(
        secret_digest(token.as_bytes()),
        ContainerDeviceGrant {
            user_id: subject.id,
            session_hash: session_hash.to_owned(),
            app_id: app_id.to_owned(),
            device_plan_hash: device_plan_hash.to_owned(),
            expires_at: Instant::now() + lifetime,
        },
    );
    Ok((token, expires_at_unix))
}

fn prune_container_device_state(access: &mut ContainerDeviceAccessState) {
    let now = Instant::now();
    access
        .challenges
        .retain(|_, challenge| challenge.expires_at > now);
    access.grants.retain(|_, grant| grant.expires_at > now);
    access
        .scoped_ceremonies
        .retain(|_, expires_at| *expires_at > now);
}

fn container_device_challenge_matches(
    challenge: &PendingContainerDeviceChallenge,
    user_id: uuid::Uuid,
    session_hash: &str,
    app_id: &str,
    device_plan_hash: &str,
) -> bool {
    challenge.expires_at > Instant::now()
        && challenge.user_id == user_id
        && challenge.session_hash == session_hash
        && challenge.app_id == app_id
        && challenge.device_plan_hash == device_plan_hash
}

fn is_scoped_container_ceremony(state: &ApiState, ceremony_id: &str) -> bool {
    let Ok(mut access) = state.container_device_access.lock() else {
        return true;
    };
    prune_container_device_state(&mut access);
    access.scoped_ceremonies.contains_key(ceremony_id)
}

fn container_device_plan_hash(
    app_id: &str,
    devices: &[ScopedContainerDevice],
) -> anyhow::Result<(String, String)> {
    if app_id.is_empty()
        || app_id.len() > 128
        || !app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || devices.is_empty()
        || devices.len() > 16
    {
        anyhow::bail!("invalid app or device scope")
    }
    let mut canonical = devices.to_vec();
    for device in &canonical {
        let path = device.host_path.as_str();
        let relative = path.strip_prefix("/dev/");
        if relative.is_none()
            || path.len() > 256
            || relative
                .unwrap()
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        {
            anyhow::bail!("invalid device path")
        }
    }
    canonical.sort();
    if canonical
        .windows(2)
        .any(|pair| pair[0].host_path == pair[1].host_path)
    {
        anyhow::bail!("duplicate device path")
    }
    let bytes = serde_json::to_vec(&(app_id, canonical))?;
    Ok((app_id.to_owned(), secret_digest(&bytes)))
}

fn secret_digest(value: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(value))
}

fn csrf_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
}

fn consume_container_device_grant(
    state: &ApiState,
    token: &str,
    subject: &Subject,
    cookie: &str,
    app_id: &str,
    devices: &[ScopedContainerDevice],
) -> anyhow::Result<()> {
    let (app_id, device_plan_hash) = container_device_plan_hash(app_id, devices)?;
    let mut access = state
        .container_device_access
        .lock()
        .map_err(|_| anyhow::anyhow!("device grant state lock poisoned"))?;
    prune_container_device_state(&mut access);
    let grant = access
        .grants
        .remove(&secret_digest(token.as_bytes()))
        .ok_or_else(|| anyhow::anyhow!("device grant expired, unknown, or already consumed"))?;
    if grant.user_id != subject.id
        || grant.session_hash != secret_digest(cookie.as_bytes())
        || grant.app_id != app_id
        || grant.device_plan_hash != device_plan_hash
    {
        anyhow::bail!("device grant scope does not match this invocation")
    }
    Ok(())
}

/// Revoke the bearer credential currently presented by a CLI or automation client. This route
/// intentionally accepts only a bearer token: browser logout remains CSRF-protected separately.
async fn revoke_current_api_token(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let Some(value) = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
    else {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "Bearer authentication required")
            .into_response();
    };
    let Some(token) = value
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
    else {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "Bearer authentication required")
            .into_response();
    };
    let subject = match state.core.auth.authenticate_api_token(token) {
        Ok(subject) => subject,
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
                .into_response();
        }
    };
    match state.core.auth.revoke_api_token(token) {
        Ok(()) => {
            let _ = state.core.audit.record(
                &subject.username,
                "auth:api-token",
                "auth.api_token.revoke",
                true,
                "opaque API token revoked",
            );
            Json(serde_json::json!({"revoked": true})).into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
            .into_response(),
    }
}

async fn users(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "users", "users.manage").await {
        return error.into_response();
    }
    match state.core.auth.list_users() {
        Ok(users) => {
            let mut directory = Vec::with_capacity(users.len());
            for user in users {
                let profile_photo = match state
                    .core
                    .state
                    .get(UI_PREFERENCES_NAMESPACE, &user.id.to_string())
                {
                    Ok(Some(value)) => serde_json::from_str::<UiPreferences>(&value)
                        .ok()
                        .and_then(|preferences| preferences.profile_photo),
                    Ok(None) => None,
                    Err(_) => {
                        return ApiErrorResponse::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "could not load user profile photos",
                        )
                        .into_response();
                    }
                };
                let mut record = match serde_json::to_value(user) {
                    Ok(record) => record,
                    Err(_) => {
                        return ApiErrorResponse::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "could not serialize user directory",
                        )
                        .into_response();
                    }
                };
                if let Some(fields) = record.as_object_mut() {
                    fields.insert("profile_photo".into(), serde_json::json!(profile_photo));
                }
                directory.push(record);
            }
            Json(directory).into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "could not load users")
            .into_response(),
    }
}

fn acl_rules_for_subject(core: &Core, subject: &AclSubject) -> anyhow::Result<Vec<AclRule>> {
    Ok(core
        .policy
        .rules()?
        .into_iter()
        .filter(|rule| &rule.subject == subject)
        .collect())
}

fn group_grants_identity_administration(core: &Core, group: &str) -> anyhow::Result<bool> {
    let privileged_requests = [
        ("users", "users.manage"),
        ("users", "users.roles.manage"),
        ("user:identity-check", "users.manage"),
        ("groups", "groups.manage"),
        ("group:identity-check", "groups.manage"),
        ("policy", "policy.manage"),
    ];
    Ok(core.policy.rules()?.into_iter().any(|rule| {
        rule.effect == homekhelper_core::AclEffect::Allow
            && rule.subject == AclSubject::Group(group.to_owned())
            && privileged_requests.iter().any(|(resource, action)| {
                acl_pattern_matches(&rule.resource, resource)
                    && acl_pattern_matches(&rule.action, action)
            })
    }))
}

fn acl_pattern_matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        Some((prefix, suffix)) => value.starts_with(prefix) && value.ends_with(suffix),
        None => pattern == value,
    }
}

fn remove_acl_rules_for_subject(core: &Core, subject: &AclSubject) -> anyhow::Result<Vec<String>> {
    let rule_ids = acl_rules_for_subject(core, subject)?
        .into_iter()
        .map(|rule| rule.id)
        .collect::<Vec<_>>();
    for id in &rule_ids {
        core.policy
            .remove_rule(id)
            .with_context(|| format!("remove ACL rule for deleted identity: {id}"))?;
    }
    Ok(rule_ids)
}

async fn create_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<CreateUserRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(&state, &headers, "users", "users.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if request.administrator
        && let Err(error) =
            authorize_mutating(&state, &headers, "users", "users.roles.manage").await
    {
        return error.into_response();
    }
    let username = request.username.trim().to_ascii_lowercase();
    let existing_user = match state.core.auth.list_users() {
        Ok(users) => users.iter().any(|user| user.username == username),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not load users",
            )
            .into_response();
        }
    };
    if !existing_user {
        match acl_rules_for_subject(&state.core, &AclSubject::User(username.clone())) {
            Ok(rules) if !rules.is_empty() => {
                return ApiErrorResponse::new(
                    StatusCode::CONFLICT,
                    "this username still has access rules from a previous account; remove those rules before reusing the username",
                )
                .into_response();
            }
            Ok(_) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect account access rules",
                )
                .into_response();
            }
        }
    }
    match state.core.auth.create_user(
        &request.username,
        &request.display_name,
        &request.password,
        request.administrator,
    ) {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("user:{}", user.username),
            "users.create",
            true,
        ) {
            Ok(()) => (StatusCode::CREATED, Json(user)).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = record_operation_outcome(&state, &subject, "users", "users.create", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not create user").into_response()
        }
    }
}

async fn update_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<UpdateUserRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("user:{username}"),
        "users.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let canonical_username = username.trim().to_ascii_lowercase();
    let target_is_administrator = match state.core.auth.list_users() {
        Ok(users) => users
            .iter()
            .find(|user| user.username == canonical_username)
            .is_some_and(|user| user.roles.contains("administrator")),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not inspect user privileges",
            )
            .into_response();
        }
    };
    if (target_is_administrator || request.administrator.is_some())
        && let Err(error) =
            authorize_mutating(&state, &headers, "users", "users.roles.manage").await
    {
        return error.into_response();
    }
    match state.core.auth.update_user(
        &username,
        UserUpdate {
            display_name: request.display_name,
            enabled: request.enabled,
            password: request.password,
            administrator: request.administrator,
        },
    ) {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("user:{}", user.username),
            "users.update",
            true,
        ) {
            Ok(()) => Json(user).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "users.update",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update user").into_response()
        }
    }
}

async fn delete_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Response {
    let canonical_username = username.trim().to_ascii_lowercase();
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("user:{username}"),
        "users.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let target_is_administrator = match state.core.auth.list_users() {
        Ok(users) => users
            .iter()
            .find(|user| user.username == canonical_username)
            .is_some_and(|user| user.roles.contains("administrator")),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not inspect user privileges",
            )
            .into_response();
        }
    };
    if target_is_administrator
        && let Err(error) =
            authorize_mutating(&state, &headers, "users", "users.roles.manage").await
    {
        return error.into_response();
    }
    match state.core.auth.delete_user(&username) {
        Ok(()) => {
            let acl_cleanup =
                remove_acl_rules_for_subject(&state.core, &AclSubject::User(canonical_username));
            if acl_cleanup.is_err() {
                let _ = record_operation_outcome(
                    &state,
                    &subject,
                    &format!("user:{username}"),
                    "users.delete",
                    true,
                );
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "user was deleted, but old access rules could not be removed; remove them before reusing this username",
                )
                .into_response();
            }
            match record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "users.delete",
                true,
            ) {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "users.delete",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not delete user").into_response()
        }
    }
}

async fn groups(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "groups", "groups.manage").await {
        return error.into_response();
    }
    match state.core.auth.list_groups() {
        Ok(groups) => Json(groups).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "could not load groups")
            .into_response(),
    }
}

async fn create_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<CreateGroupRequest>,
) -> Response {
    let subject = match authorize_mutating(&state, &headers, "groups", "groups.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let group_name = request.name.trim().to_ascii_lowercase();
    let existing_group = match state.core.auth.list_groups() {
        Ok(groups) => groups.iter().any(|group| group.name == group_name),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not load groups",
            )
            .into_response();
        }
    };
    if !existing_group {
        match acl_rules_for_subject(&state.core, &AclSubject::Group(group_name.clone())) {
            Ok(rules) if !rules.is_empty() => {
                return ApiErrorResponse::new(
                    StatusCode::CONFLICT,
                    "this group name still has access rules from a previous group; remove those rules before reusing the name",
                )
                .into_response();
            }
            Ok(_) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect group access rules",
                )
                .into_response();
            }
        }
    }
    match state
        .core
        .auth
        .create_group(&request.name, &request.display_name)
    {
        Ok(group) => match record_operation_outcome(
            &state,
            &subject,
            &format!("group:{}", group.name),
            "groups.create",
            true,
        ) {
            Ok(()) => (StatusCode::CREATED, Json(group)).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = record_operation_outcome(&state, &subject, "groups", "groups.create", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not create group").into_response()
        }
    }
}

async fn delete_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(group): Path<String>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("group:{group}"),
        "groups.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    match state.core.auth.delete_group(&group) {
        Ok(()) => {
            let canonical_group = group.trim().to_ascii_lowercase();
            let acl_cleanup =
                remove_acl_rules_for_subject(&state.core, &AclSubject::Group(canonical_group));
            if acl_cleanup.is_err() {
                let _ = record_operation_outcome(
                    &state,
                    &subject,
                    &format!("group:{group}"),
                    "groups.delete",
                    true,
                );
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "group was deleted, but old access rules could not be removed; remove them before reusing this group name",
                )
                .into_response();
            }
            match record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.delete",
                true,
            ) {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.delete",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not delete group").into_response()
        }
    }
}

async fn update_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(group): Path<String>,
    Json(request): Json<UpdateGroupRequest>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("group:{group}"),
        "groups.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if request.icon.as_ref().is_some_and(|icon| {
        icon.len() > 32
            || !icon
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "group icon is invalid")
            .into_response();
    }
    if request.color.as_ref().is_some_and(|color| {
        !color.is_empty()
            && (color.len() != 7
                || !color.starts_with('#')
                || !color.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit))
    }) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "group color is invalid")
            .into_response();
    }
    if request.photo_data_url.as_ref().is_some_and(|photo| {
        photo.len() > MAX_GROUP_PHOTO_BYTES
            || !(photo.starts_with("data:image/jpeg;base64,")
                || photo.starts_with("data:image/png;base64,"))
    }) {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "group photo is invalid or too large",
        )
        .into_response();
    }
    let updated = match state.core.auth.update_group(&group, &request.display_name) {
        Ok(updated) => updated,
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.update",
                false,
            );
            return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update group")
                .into_response();
        }
    };
    let updated =
        if request.icon.is_some() || request.color.is_some() || request.photo_data_url.is_some() {
            match state.core.auth.update_group_appearance(
                &group,
                request.icon,
                request.color,
                request.photo_data_url,
            ) {
                Ok(updated) => updated,
                Err(_) => {
                    return ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "could not save group appearance",
                    )
                    .into_response();
                }
            }
        } else {
            updated
        };
    match record_operation_outcome(
        &state,
        &subject,
        &format!("group:{}", updated.name),
        "groups.update",
        true,
    ) {
        Ok(()) => Json(updated).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn set_membership(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(group): Path<String>,
    Json(request): Json<MembershipRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("group:{group}"),
        "groups.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let group_name = group.trim().to_ascii_lowercase();
    if request.member {
        match group_grants_identity_administration(&state.core, &group_name) {
            Ok(true) => {
                if let Err(error) = authorize_mutating(
                    &state,
                    &headers,
                    &format!("group:{group_name}"),
                    "groups.privileged-membership.manage",
                )
                .await
                {
                    return error.into_response();
                }
            }
            Ok(false) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect group privileges",
                )
                .into_response();
            }
        }
    }
    match state
        .core
        .auth
        .set_group_membership(&request.username, &group, request.member)
    {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("group:{group}"),
            "groups.membership.update",
            true,
        ) {
            Ok(()) => Json(user).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.membership.update",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update group membership")
                .into_response()
        }
    }
}

async fn set_user_groups(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<GroupsRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(&state, &headers, "groups", "groups.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let canonical_username = username.trim().to_ascii_lowercase();
    let current_groups = match state.core.auth.list_users() {
        Ok(users) => users
            .into_iter()
            .find(|user| user.username == canonical_username)
            .map(|user| user.groups)
            .unwrap_or_default(),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not inspect user memberships",
            )
            .into_response();
        }
    };
    for group in &request.groups {
        let group_name = group.trim().to_ascii_lowercase();
        if current_groups.contains(&group_name) {
            continue;
        }
        match group_grants_identity_administration(&state.core, &group_name) {
            Ok(true) => {
                if let Err(error) = authorize_mutating(
                    &state,
                    &headers,
                    &format!("group:{group_name}"),
                    "groups.privileged-membership.manage",
                )
                .await
                {
                    return error.into_response();
                }
            }
            Ok(false) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect group privileges",
                )
                .into_response();
            }
        }
    }
    match state.core.auth.set_user_groups(&username, request.groups) {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("user:{}", user.username),
            "groups.membership.replace",
            true,
        ) {
            Ok(()) => Json(user).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "groups.membership.replace",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update user groups")
                .into_response()
        }
    }
}

async fn acl_rules(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "policy", "policy.manage").await {
        return error.into_response();
    }
    match state.core.policy.rules() {
        Ok(rules) => Json(rules).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load ACL rules",
        )
        .into_response(),
    }
}

fn validate_acl_identity_subject(core: &Core, rule: &AclRule) -> anyhow::Result<bool> {
    match &rule.subject {
        AclSubject::User(username) => Ok(core
            .auth
            .list_users()?
            .iter()
            .any(|user| user.username == *username)),
        AclSubject::Group(name) if is_namespaced_oidc_group(name) => Ok(true),
        AclSubject::Group(name) => Ok(core
            .auth
            .list_groups()?
            .iter()
            .any(|group| group.name == *name)),
        _ => Ok(true),
    }
}

fn is_namespaced_oidc_group(value: &str) -> bool {
    if value.len() > 96 {
        return false;
    }
    let mut parts = value.split(':');
    let (Some("oidc"), Some(provider), Some(group), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let portable = |part: &str| {
        !part.is_empty()
            && part.len() <= 64
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
    };
    portable(provider) && portable(group)
}

fn reject_missing_acl_identity(core: &Core, rule: &AclRule) -> Option<Response> {
    match validate_acl_identity_subject(core, rule) {
        Ok(true) => None,
        Ok(false) => Some(
            ApiErrorResponse::new(
                StatusCode::CONFLICT,
                "ACL user or group subject must refer to an existing local identity",
            )
            .into_response(),
        ),
        Err(_) => Some(
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not validate ACL identity subject",
            )
            .into_response(),
        ),
    }
}

async fn upsert_acl_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(rule): Json<AclRule>,
) -> Response {
    let subject = match authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    if let Some(response) = reject_missing_acl_identity(&state.core, &rule) {
        return response;
    }
    let resource = format!("policy:{}", rule.id);
    match state.core.policy.upsert_rule(&rule) {
        Ok(()) => {
            match record_operation_outcome(&state, &subject, &resource, "policy.rule.upsert", true)
            {
                Ok(()) => Json(rule).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            let _ =
                record_operation_outcome(&state, &subject, &resource, "policy.rule.upsert", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not save ACL rule")
                .into_response()
        }
    }
}

async fn replace_acl_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(rule): Json<AclRule>,
) -> Response {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_whitespace) || rule.id != id {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid ACL rule id")
            .into_response();
    }
    let subject = match authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    if let Some(response) = reject_missing_acl_identity(&state.core, &rule) {
        return response;
    }
    let resource = format!("policy:{id}");
    match state.core.policy.upsert_rule(&rule) {
        Ok(()) => {
            match record_operation_outcome(&state, &subject, &resource, "policy.rule.update", true)
            {
                Ok(()) => Json(rule).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            let _ =
                record_operation_outcome(&state, &subject, &resource, "policy.rule.update", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update ACL rule")
                .into_response()
        }
    }
}

async fn delete_acl_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_whitespace) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid ACL rule id")
            .into_response();
    }
    let subject = match authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let resource = format!("policy:{id}");
    match state.core.policy.remove_rule(&id) {
        Ok(()) => {
            match record_operation_outcome(&state, &subject, &resource, "policy.rule.delete", true)
            {
                Ok(()) => Json(serde_json::json!({"removed": id})).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not remove ACL rule",
        )
        .into_response(),
    }
}

fn session_response(session: Session) -> SessionResponse {
    SessionResponse {
        csrf_token: session.csrf_token,
        expires_at_unix: session.expires_at_unix,
        subject: session.subject,
    }
}

fn session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "homekhelper_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    )
}

fn oidc_session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "homekhelper_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure}"
    )
}

fn browser_session_response(session: BrowserSession) -> SessionResponse {
    SessionResponse {
        csrf_token: session.csrf_token,
        expires_at_unix: session.expires_at_unix,
        subject: session.subject,
    }
}

fn current_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

async fn performance(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = authorize(
        &state,
        &headers,
        "system.performance",
        "system.performance.view",
    )
    .await
    {
        return r.into_response();
    }
    Json(state.core.runtime_footprint()).into_response()
}

async fn plugin_ui(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "plugins.ui", "plugin.view").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    Json(visible_plugin_ui(&state.core, &subject, trusted_policy_context(&headers)).await)
        .into_response()
}

async fn visible_plugin_ui(
    core: &Core,
    subject: &Subject,
    context: BTreeMap<String, String>,
) -> Vec<(String, homekhelper_plugin_api::UiContribution)> {
    let mut contributions = Vec::new();
    for (plugin_id, contribution) in core.plugins.ui_contributions() {
        if plugin_is_visible(core, subject, &plugin_id, &context).await {
            contributions.push((plugin_id, contribution));
        }
    }
    contributions
}

async fn visible_plugin_metadata(
    core: &Core,
    subject: &Subject,
    context: BTreeMap<String, String>,
) -> Vec<homekhelper_plugin_api::PluginMetadata> {
    let mut metadata = Vec::new();
    for plugin in core.plugins.list() {
        if plugin_is_visible(core, subject, &plugin.id, &context).await {
            metadata.push(plugin);
        }
    }
    metadata
}

async fn visible_plugin_statuses(
    core: &Core,
    subject: &Subject,
    context: BTreeMap<String, String>,
) -> Vec<(homekhelper_plugin_api::PluginMetadata, serde_json::Value)> {
    let mut statuses = Vec::new();
    for (metadata, status) in core.plugins.statuses() {
        if plugin_is_visible(core, subject, &metadata.id, &context).await {
            statuses.push((metadata, status));
        }
    }
    statuses
}

async fn plugin_is_visible(
    core: &Core,
    subject: &Subject,
    plugin_id: &str,
    context: &BTreeMap<String, String>,
) -> bool {
    core.policy
        .evaluate(
            subject,
            &PolicyRequest {
                resource: format!("plugin:{plugin_id}"),
                action: "plugin.view".into(),
                context: context.clone(),
            },
        )
        .await
        .allowed
}

async fn plugin_statuses(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "plugins", "plugin.view").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    Json(visible_plugin_statuses(&state.core, &subject, trusted_policy_context(&headers)).await)
        .into_response()
}

async fn plugins(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "plugins", "plugin.view").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    Json(visible_plugin_metadata(&state.core, &subject, trusted_policy_context(&headers)).await)
        .into_response()
}

async fn external_plugins(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers, "plugins", "plugin.manage").await {
        return response.into_response();
    }
    let Some(controller) = state.external_plugins.as_ref() else {
        return Json(Vec::<ExternalPluginStatus>::new()).into_response();
    };
    match controller.list() {
        Ok(plugins) => Json(plugins).into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "could not list external generation plugins");
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "external plugin status unavailable",
            )
            .into_response()
        }
    }
}

#[derive(Deserialize)]
struct CreateGenerationJobRequest {
    activate: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallPluginRequest {
    job_id: String,
    plugin_id: String,
    #[serde(default = "default_plugin_version_requirement")]
    version_requirement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemovePluginRequest {
    job_id: String,
    plugin_id: String,
    confirmation: String,
}

fn default_plugin_version_requirement() -> String {
    "*".to_owned()
}

#[derive(Deserialize)]
struct GenerationArtifactUpload {
    files: Vec<GenerationArtifactUploadFile>,
}

#[derive(Deserialize)]
struct GenerationArtifactUploadFile {
    path: String,
    data_base64: String,
}

fn decode_generation_artifact(
    upload: GenerationArtifactUpload,
) -> Result<Vec<GenerationArtifactFile>, ApiErrorResponse> {
    if upload.files.is_empty() || upload.files.len() > MAX_GENERATION_ARTIFACT_FILES {
        return Err(ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "invalid generation artifact file count",
        ));
    }
    let mut total = 0usize;
    let mut files = Vec::with_capacity(upload.files.len());
    for file in upload.files {
        let contents = BASE64.decode(file.data_base64).map_err(|_| {
            ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "generation artifact file is not base64",
            )
        })?;
        total = total.checked_add(contents.len()).ok_or_else(|| {
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "generation artifact is too large")
        })?;
        if total > MAX_GENERATION_ARTIFACT_BYTES {
            return Err(ApiErrorResponse::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "generation artifact is too large",
            ));
        }
        files.push(GenerationArtifactFile {
            path: file.path,
            contents,
        });
    }
    Ok(files)
}

async fn generation_jobs(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers, "generations", "generation.manage").await {
        return response.into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return Json(Vec::<GenerationJobStatus>::new()).into_response();
    };
    match controller.list() {
        Ok(jobs) => Json(jobs).into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "could not list generation jobs");
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "generation job status unavailable",
            )
            .into_response()
        }
    }
}

async fn available_core_releases(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "generations", "generation.manage").await {
        return error.into_response();
    }
    if !cfg!(target_os = "linux") {
        return ApiErrorResponse::new(
            StatusCode::NOT_IMPLEMENTED,
            "Linux HomeKhelper releases are not applicable to this server",
        )
        .into_response();
    }
    let target_arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => {
            return ApiErrorResponse::new(
                StatusCode::NOT_IMPLEMENTED,
                "HomeKhelper releases are not published for this architecture",
            )
            .into_response();
        }
    };
    let target = format!("linux-{target_arch}");
    static RELEASE_CACHE: OnceLock<Mutex<Option<(Instant, serde_json::Value)>>> = OnceLock::new();
    let cache = RELEASE_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(cache) = cache.lock()
        && let Some((created, snapshot)) = cache.as_ref()
        && created.elapsed() < Duration::from_secs(900)
    {
        return Json(snapshot.clone()).into_response();
    }
    let result = async {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .user_agent(concat!("HomeKhelper/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let response = client
            .get("https://api.github.com/repos/DrapNard/HomeKhelper/releases?per_page=30")
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await?
            .error_for_status()?;
        let bytes = response.bytes().await?;
        if bytes.len() > 2 * 1024 * 1024 {
            anyhow::bail!("GitHub release metadata exceeded its size limit")
        }
        let releases: serde_json::Value = serde_json::from_slice(&bytes)?;
        let rows = releases.as_array().ok_or_else(|| anyhow::anyhow!("invalid GitHub releases response"))?;
        let mut available = Vec::new();
        for release in rows {
            let Some(tag) = release.get("tag_name").and_then(serde_json::Value::as_str) else { continue };
            let Some(version) = tag.strip_prefix('v').and_then(|tag| semver::Version::parse(tag).ok()) else { continue };
            let expected_asset = format!("homekhelper-{tag}-{target}.tar");
            let Some(asset) = release
                .get("assets")
                .and_then(serde_json::Value::as_array)
                .and_then(|assets| assets.iter().find(|asset| asset.get("name").and_then(serde_json::Value::as_str) == Some(expected_asset.as_str())))
            else { continue };
            let digest = asset.get("digest").and_then(serde_json::Value::as_str).unwrap_or_default();
            if !digest.starts_with("sha256:") || digest.len() != 71 { continue; }
            available.push(serde_json::json!({
                "tag": tag,
                "version": version.to_string(),
                "published_at": release.get("published_at").and_then(serde_json::Value::as_str),
                "prerelease": release.get("prerelease").and_then(serde_json::Value::as_bool).unwrap_or(false),
                "asset": expected_asset,
                "digest": digest,
            }));
        }
        available.sort_by(|left, right| {
            let left_version = left.get("version").and_then(serde_json::Value::as_str).and_then(|value| semver::Version::parse(value).ok());
            let right_version = right.get("version").and_then(serde_json::Value::as_str).and_then(|value| semver::Version::parse(value).ok());
            right_version.cmp(&left_version)
        });
        Ok::<_, anyhow::Error>(serde_json::json!({
            "current_version": env!("CARGO_PKG_VERSION"),
            "target": target,
            "checked_at_unix": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
            "releases": available,
        }))
    }.await;
    match result {
        Ok(releases) => {
            if let Ok(mut cache) = cache.lock() {
                *cache = Some((Instant::now(), releases.clone()));
            }
            Json(releases).into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "could not refresh HomeKhelper GitHub release information");
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper release information is unavailable",
            )
            .into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshCoreReleaseRequest {
    tag: String,
}

async fn refresh_core_release(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<RefreshCoreReleaseRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let valid_tag = request.tag.len() <= 128
        && request.tag.strip_prefix('v').is_some_and(|version| {
            !version.contains('+') && semver::Version::parse(version).is_ok()
        });
    if !valid_tag {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "release tag must be a semantic version such as v1.2.3 (without build metadata)",
        )
        .into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "core release verification is unavailable",
        )
        .into_response();
    };
    match controller.refresh_core_release(&request.tag).await {
        Ok(result) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.refresh",
                true,
            );
            Json(result).into_response()
        }
        Err(error) => {
            tracing::warn!(tag = %request.tag, error = %error, "core release verification failed");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.refresh",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper GitHub release could not be verified",
            )
            .into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareCoreReleaseRequest {
    job_id: String,
    tag: String,
}

async fn prepare_core_release(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<PrepareCoreReleaseRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let version = request.tag.strip_prefix('v').unwrap_or_default();
    let valid_tag = request.tag.len() <= 128
        && !version.contains('+')
        && semver::Version::parse(version).is_ok();
    if uuid::Uuid::parse_str(&request.job_id).is_err() || !valid_tag {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "preparation requires an existing generation job ID and a semantic-version tag",
        )
        .into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "core release preparation is unavailable",
        )
        .into_response();
    };
    match controller
        .prepare_core_release(&request.job_id, &request.tag)
        .await
    {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.prepare",
                true,
            );
            Json(serde_json::json!({"tag": request.tag, "job": job})).into_response()
        }
        Err(error) => {
            tracing::warn!(tag = %request.tag, job_id = %request.job_id, error = %error, "core release candidate preparation failed");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.prepare",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper release could not be prepared as a generation candidate",
            )
            .into_response()
        }
    }
}

async fn plugin_builder_status(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers, "generations", "generation.manage").await {
        return response.into_response();
    }
    let configured = state
        .generation_jobs
        .as_ref()
        .is_some_and(|controller| controller.plugin_builder_configured());
    Json(serde_json::json!({
        "configured": configured,
        "install_available": configured,
        "reason": if configured { serde_json::Value::Null } else {
            serde_json::Value::String("Configure the local GitHub-verified plugin build service to install plugins.".into())
        }
    })).into_response()
}

async fn plugin_catalog(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "generations", "generation.manage").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    if !controller.plugin_builder_configured() {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verified plugin catalog is not configured",
        )
        .into_response();
    }
    match controller.plugin_catalog().await {
        Ok(catalog) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "plugin.catalog.list",
                true,
            );
            Json(catalog).into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "validated plugin catalog is unavailable");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "plugin.catalog.list",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper could not load its verified plugin catalog",
            )
            .into_response()
        }
    }
}

async fn install_plugin_from_builder(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<InstallPluginRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let valid_plugin_id = !request.plugin_id.is_empty()
        && request.plugin_id.len() <= 128
        && request
            .plugin_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid_plugin_id
        || uuid::Uuid::parse_str(&request.job_id).is_err()
        || request.version_requirement.is_empty()
        || request.version_requirement.len() > 128
        || semver::VersionReq::parse(&request.version_requirement).is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "plugin identifier or version requirement is invalid",
        )
        .into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    if !controller.plugin_builder_configured() {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verified plugin build service is not configured",
        )
        .into_response();
    }
    let resource = format!("plugin:{}", request.plugin_id);
    match controller
        .install_plugin(
            &request.job_id,
            &request.plugin_id,
            &request.version_requirement,
        )
        .await
    {
        Ok(job) => {
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.install", true);
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(plugin_id = %request.plugin_id, error = %error, "trusted builder plugin installation failed");
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.install", false);
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "plugin build service could not produce a verified generation",
            )
            .into_response()
        }
    }
}

async fn remove_plugin_from_builder(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<RemovePluginRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let valid_plugin_id = !request.plugin_id.is_empty()
        && request.plugin_id.len() <= 128
        && request
            .plugin_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid_plugin_id
        || uuid::Uuid::parse_str(&request.job_id).is_err()
        || request.confirmation != format!("REMOVE PLUGIN {}", request.plugin_id)
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "plugin removal request or confirmation is invalid",
        )
        .into_response();
    }
    let Some(plugins) = state.external_plugins.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "external plugin generation is unavailable",
        )
        .into_response();
    };
    if let Err(error) = plugins.validate_removal(&request.plugin_id) {
        tracing::info!(plugin_id = %request.plugin_id, error = %error, "plugin removal was not eligible");
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "plugin is absent or required by another installed plugin",
        )
        .into_response();
    }
    let Some(jobs) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    if !jobs.plugin_builder_configured() {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verified plugin build service is not configured",
        )
        .into_response();
    }
    let resource = format!("plugin:{}", request.plugin_id);
    match jobs
        .remove_plugin(&request.job_id, &request.plugin_id)
        .await
    {
        Ok(job) => {
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.remove", true);
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(plugin_id = %request.plugin_id, error = %error, "trusted builder plugin removal failed");
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.remove", false);
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "plugin build service could not produce a safe removal generation",
            )
            .into_response()
        }
    }
}

async fn create_generation_job(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<CreateGenerationJobRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    match controller.create(request.activate).await {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.create",
                true,
            );
            (StatusCode::CREATED, Json(job)).into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "could not create generation job");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.create",
                false,
            );
            ApiErrorResponse::new(StatusCode::CONFLICT, "could not create generation job")
                .into_response()
        }
    }
}

async fn stage_generation_artifact(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(upload): Json<GenerationArtifactUpload>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("generation:{id}"),
        "generation.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    let files = match decode_generation_artifact(upload) {
        Ok(files) => files,
        Err(response) => return response.into_response(),
    };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    match controller.stage(&id, files).await {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.stage",
                true,
            );
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(generation_job = %id, error = %error, "could not stage generation artifact");
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.stage",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "could not stage generation artifact",
            )
            .into_response()
        }
    }
}

async fn start_generation_job(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("generation:{id}"),
        "generation.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    match controller.start(&id).await {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.start",
                true,
            );
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(generation_job = %id, error = %error, "could not start generation job");
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.start",
                false,
            );
            ApiErrorResponse::new(StatusCode::CONFLICT, "could not start generation job")
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct ExternalPluginEnabledRequest {
    enabled: bool,
}

async fn set_external_plugin_enabled(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(plugin_id): Path<String>,
    Json(request): Json<ExternalPluginEnabledRequest>,
) -> Response {
    if let Err(response) = authorize(
        &state,
        &headers,
        &format!("plugin:{plugin_id}"),
        "plugin.manage",
    )
    .await
    {
        return response.into_response();
    }
    let Some(controller) = state.external_plugins.as_ref() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "external plugin not found")
            .into_response();
    };
    if !controller.contains(&plugin_id) {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "external plugin not found")
            .into_response();
    }
    match controller.set_enabled(&plugin_id, request.enabled).await {
        Ok(()) => {
            Json(serde_json::json!({"id": plugin_id, "enabled": request.enabled})).into_response()
        }
        Err(error) => {
            tracing::warn!(plugin = %plugin_id, enabled = request.enabled, error = %error, "external plugin lifecycle request failed");
            ApiErrorResponse::new(
                StatusCode::CONFLICT,
                "external plugin lifecycle change failed",
            )
            .into_response()
        }
    }
}

async fn plugin_operations(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(plugin_id): Path<String>,
) -> Response {
    if let Err(r) = authorize(
        &state,
        &headers,
        &format!("plugin:{plugin_id}"),
        "plugin.view",
    )
    .await
    {
        return r.into_response();
    }
    let Some(plugin) = state.core.plugins.get(&plugin_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "plugin not found".into(),
            }),
        )
            .into_response();
    };
    let mut descriptors = Vec::new();
    for operation in plugin.operations() {
        let input_schema = plugin.operation_input_schema(&operation.id);
        if let Some(schema) = input_schema.as_ref()
            && let Err(error) = homekhelper_plugin_api::validate_operation_input_schema(schema)
        {
            tracing::warn!(
                plugin = %plugin_id,
                operation = %operation.id,
                error = %error,
                "plugin declared an invalid operation input schema"
            );
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "plugin operation schema is invalid",
            )
            .into_response();
        }
        descriptors.push(PluginOperationDescriptor {
            operation,
            input_schema,
        });
    }
    Json(descriptors).into_response()
}

async fn plugin_invoke(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((plugin_id, operation_id)): Path<(String, String)>,
    Json(input): Json<serde_json::Value>,
) -> Response {
    let Some(plugin) = state.core.plugins.get(&plugin_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "plugin not found".into(),
            }),
        )
            .into_response();
    };
    let Some(operation) = plugin
        .operations()
        .into_iter()
        .find(|op| op.id == operation_id)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "operation not found".into(),
            }),
        )
            .into_response();
    };
    if let Some(schema) = plugin.operation_input_schema(&operation_id)
        && let Err(error) = homekhelper_plugin_api::validate_operation_input(&schema, &input)
    {
        tracing::debug!(plugin = %plugin_id, operation = %operation_id, error = %error, "plugin operation input rejected by declared schema");
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid operation input")
            .into_response();
    }
    if matches!(
        plugin_id.as_str(),
        "containers.docker" | "containers.podman"
    ) && operation_id == "purge_managed_volumes"
        && !input
            .get("request_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| uuid::Uuid::parse_str(value).ok())
            .is_some_and(|request_id| !request_id.is_nil())
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "managed-volume purge requires a stable, non-nil request_id",
        )
        .into_response();
    }
    let resource = match plugin.operation_resource(&operation_id, &input) {
        Ok(resource) => resource,
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid operation resource")
                .into_response();
        }
    };
    let subject = match authorize_mutating(&state, &headers, &resource, &operation.capability).await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let mut final_authorization_checks = vec![(resource.clone(), operation.capability.clone())];
    let mut decisions = vec![InvocationAuthorizationDecision {
        resource: resource.clone(),
        action: operation.capability.clone(),
        allowed: true,
    }];
    let additional_requirements =
        match additional_plugin_operation_acl_requirements(&plugin_id, &operation_id, &input) {
            Ok(requirements) => requirements,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::BAD_REQUEST,
                    "managed-volume purge must identify a valid app",
                )
                .into_response();
            }
        };
    for (app_resource, app_action) in additional_requirements {
        match authorize_mutating(&state, &headers, &app_resource, &app_action).await {
            Ok(app_subject) if app_subject.id == subject.id => {
                final_authorization_checks.push((app_resource, app_action));
            }
            Ok(_) => {
                return ApiErrorResponse::new(
                    StatusCode::FORBIDDEN,
                    "application permission belongs to a different session",
                )
                .into_response();
            }
            Err(error) => return error.into_response(),
        }
    }
    if plugin_id == "nodes.core" && operation_id == "map_remote_user" {
        let target_user_id = input
            .get("target_user_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| uuid::Uuid::parse_str(id).ok());
        if target_user_id
            .and_then(|id| state.core.auth.user_by_id(id).ok())
            .is_none_or(|user| !user.enabled)
        {
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "identity mapping target must be an enabled local user",
            )
            .into_response();
        }
    }
    // Device access uses a one-shot grant bound to this app and the canonical exact device plan.
    // The generic host-access token is intentionally never accepted as a substitute.
    if operation_requires_scoped_device_grant(&plugin_id, &operation_id, &input) {
        let Some(token) = headers
            .get("x-homekhelper-container-device-grant")
            .and_then(|value| value.to_str().ok())
        else {
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "fresh app- and device-scoped confirmation required; general host-access tokens cannot authorize devices").into_response();
        };
        let Some(app_id) = input.get("id").and_then(serde_json::Value::as_str) else {
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "device request must identify its app",
            )
            .into_response();
        };
        let devices: Vec<ScopedContainerDevice> = match input
            .get("devices")
            .cloned()
            .and_then(|value| serde_json::from_value(value).ok())
        {
            Some(devices) => devices,
            None => {
                return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid device request")
                    .into_response();
            }
        };
        let cookie = match browser_session_cookie(&headers) {
            Ok(cookie) => cookie,
            Err(error) => return error.into_response(),
        };
        if consume_container_device_grant(&state, token, &subject, cookie, app_id, &devices)
            .is_err()
        {
            let _ = state.core.audit.record(
                &subject.username,
                &resource,
                &operation.capability,
                false,
                "container device grant rejected: scope mismatch, expiry, or replay",
            );
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "device confirmation expired, was already used, or does not match this app and exact device plan").into_response();
        }
    }
    if matches!(
        plugin_id.as_str(),
        "containers.docker" | "containers.podman"
    ) && operation_id == "purge_managed_volumes"
        && let Err(error) =
            validate_declared_managed_volume_purge(&state.core, &plugin_id, &input).await
    {
        tracing::debug!(plugin = %plugin_id, error = %error, "managed-volume purge did not match the installed app declaration");
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "managed-volume purge must name volumes declared by the installed workload",
        )
        .into_response();
    }
    let file_opener_access = match managed_file_opener_resource(&plugin.ui(), &operation_id, &input)
    {
        Ok(access) => access,
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid managed file path")
                .into_response();
        }
    };
    let host_file_opener_access =
        match host_file_opener_resource(&plugin.ui(), &operation_id, &input) {
            Ok(access) => access,
            Err(_) => {
                return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid host file path")
                    .into_response();
            }
        };
    if let Some((file_resource, access)) = file_opener_access {
        let required_actions: &[&str] = match access {
            FileOpenAccess::ReadOnly => &["file.read"],
            FileOpenAccess::ReadWrite => &["file.read", "file.write"],
        };
        for action in required_actions {
            if let Err(error) = authorize(&state, &headers, &file_resource, action).await {
                return error.into_response();
            }
            final_authorization_checks.push((file_resource.clone(), (*action).to_owned()));
        }
    }
    let host_opener_requires_elevation = host_file_opener_access.is_some();
    if let Some((file_resource, access)) = host_file_opener_access {
        let required_actions: &[&str] = match access {
            FileOpenAccess::ReadOnly => &["filesystem.host.read"],
            FileOpenAccess::ReadWrite => &["filesystem.host.read", "filesystem.host.write"],
        };
        for action in required_actions {
            if let Err(error) = authorize(&state, &headers, &file_resource, action).await {
                return error.into_response();
            }
            final_authorization_checks.push((file_resource.clone(), (*action).to_owned()));
        }
    }
    if operation_requires_administrator_elevation(&plugin_id, &operation_id, &input)
        || host_opener_requires_elevation
    {
        let cookie = match browser_session_cookie(&headers) {
            Ok(cookie) => cookie,
            Err(error) => return error.into_response(),
        };
        let Some(token) = headers
            .get("x-homekhelper-host-access-token")
            .and_then(|value| value.to_str().ok())
        else {
            if plugin_id == "files.host" {
                let _ = record_operation_outcome(
                    &state,
                    &subject,
                    &resource,
                    &operation.capability,
                    false,
                );
            }
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "administrator elevation token required for protected operation",
            )
            .into_response();
        };
        let elevated = match state
            .core
            .auth
            .authenticate_host_access_token(cookie, token)
        {
            Ok(elevated) if elevated.roles.contains("administrator") => elevated,
            _ => {
                if plugin_id == "files.host" {
                    let _ = record_operation_outcome(
                        &state,
                        &subject,
                        &resource,
                        &operation.capability,
                        false,
                    );
                }
                return ApiErrorResponse::new(
                    StatusCode::FORBIDDEN,
                    "valid administrator elevation required for protected operation",
                )
                .into_response();
            }
        };
        if elevated.id != subject.id {
            if plugin_id == "files.host" {
                let _ = record_operation_outcome(
                    &state,
                    &subject,
                    &resource,
                    &operation.capability,
                    false,
                );
            }
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "administrator elevation belongs to a different session",
            )
            .into_response();
        }
    }
    let context = InvocationContext::with_trusted_context(
        subject.clone(),
        Arc::new(ApiInvocationAuthorizer {
            core: state.core.clone(),
            subject: subject.clone(),
        }),
        TrustedPolicyContext::from_verified(trusted_policy_context(&headers)),
    );
    let requirements = match plugin
        .authorization_requirements(&operation_id, &input)
        .await
    {
        Ok(requirements) if requirements.len() <= MAX_INVOCATION_AUTHORIZATION_REQUESTS => {
            requirements
        }
        Ok(_) => {
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "plugin requested too many resource permissions",
            )
            .into_response();
        }
        Err(error) => {
            tracing::warn!(plugin = %plugin_id, operation = %operation_id, error = %error, "plugin authorization preflight failed");
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "plugin resource permission request is invalid",
            )
            .into_response();
        }
    };
    match evaluate_plugin_authorization_requirements(&context, requirements).await {
        Ok(nested_decisions) => decisions.extend(nested_decisions),
        Err(PluginAuthorizationPreflightError::Invalid(error)) => {
            tracing::warn!(plugin = %plugin_id, operation = %operation_id, error = %error, "plugin authorization preflight returned invalid request");
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "plugin resource permission request is invalid",
            )
            .into_response();
        }
        Err(PluginAuthorizationPreflightError::Provider(error)) => {
            tracing::error!(plugin = %plugin_id, operation = %operation_id, error = %error, "central authorization provider failed for nested plugin resource");
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "resource authorization could not be evaluated",
            )
            .into_response();
        }
        Err(PluginAuthorizationPreflightError::Denied(requirement)) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &requirement.resource,
                &requirement.action,
                false,
            );
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "plugin resource permission denied",
            )
            .into_response();
        }
    }
    let context = match context.with_authorized_decisions(decisions) {
        Ok(context) => context,
        Err(error) => {
            tracing::error!(plugin = %plugin_id, operation = %operation_id, error = %error, "failed to construct bounded plugin authorization context");
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "resource authorization context could not be constructed",
            )
            .into_response();
        }
    };
    // Host filesystem reads are privileged data access too: listing /root or a protected
    // configuration directory must leave an audit trail just like a write. Other read-only
    // plugin queries stay unaudited to avoid turning ordinary dashboard refreshes into noise.
    let audit_plugin_operation =
        should_audit_plugin_operation(&plugin_id, &operation_id, &operation.kind);
    if audit_plugin_operation {
        let checks: std::collections::BTreeSet<_> = context
            .authorized_decisions()
            .into_iter()
            .map(|decision| (decision.resource, decision.action))
            .chain(final_authorization_checks)
            .collect();
        for (resource, action) in checks {
            match context.revalidate(&resource, &action).await {
                Ok(true) => {}
                Ok(false) => {
                    let _ = record_operation_outcome(&state, &subject, &resource, &action, false);
                    return ApiErrorResponse::new(
                        StatusCode::FORBIDDEN,
                        "authorization changed before the operation could run",
                    )
                    .into_response();
                }
                Err(error) => {
                    tracing::error!(plugin = %plugin_id, operation = %operation_id, resource = %resource, action = %action, error = %error, "final operation authorization check failed");
                    return ApiErrorResponse::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "current operation authority could not be verified",
                    )
                    .into_response();
                }
            }
        }
    }
    let invocation_result = if matches!(
        plugin_id.as_str(),
        "containers.docker" | "containers.podman"
    ) && operation_id == "purge_managed_volumes"
    {
        match invoke_durable_managed_volume_purge(
            &state,
            plugin.as_ref(),
            &plugin_id,
            &operation_id,
            input,
            context,
            subject.id,
        )
        .await
        {
            Ok(value) => Ok(value),
            Err(error) => {
                tracing::warn!(plugin = %plugin_id, error = %error, "managed-volume purge is pending recovery or helper acknowledgement");
                if audit_plugin_operation {
                    let audit_action =
                        plugin_operation_audit_action(&plugin_id, &operation.capability);
                    let _ =
                        record_operation_outcome(&state, &subject, &resource, audit_action, false);
                }
                return ApiErrorResponse::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "managed-volume purge is recoverable; retry with the same request ID",
                )
                .into_response();
            }
        }
    } else {
        plugin
            .invoke_with_context(&operation_id, input, context)
            .await
    };
    match invocation_result {
        Ok(value) if audit_plugin_operation => {
            let audit_action = plugin_operation_audit_action(&plugin_id, &operation.capability);
            match record_operation_outcome(&state, &subject, &resource, audit_action, true) {
                Ok(()) => Json(value).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Ok(value) => Json(value).into_response(),
        Err(error) => {
            if audit_plugin_operation {
                let audit_action = plugin_operation_audit_action(&plugin_id, &operation.capability);
                let _ = record_operation_outcome(&state, &subject, &resource, audit_action, false);
            }
            (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: error.to_string(),
                }),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireCatalogVolumeRequest {
    request_id: uuid::Uuid,
    expected_entry: serde_json::Value,
    confirmation: String,
}

const MANAGED_VOLUME_PURGE_API_NAMESPACE: &str = "api.managed_volume_purge_requests";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ManagedVolumePurgeApiJournal {
    request_id: uuid::Uuid,
    actor_id: uuid::Uuid,
    runtime_plugin: String,
    input_sha256: String,
    phase: String,
    response: Option<serde_json::Value>,
}

async fn invoke_durable_managed_volume_purge(
    state: &ApiState,
    plugin: &dyn Plugin,
    plugin_id: &str,
    operation_id: &str,
    input: serde_json::Value,
    context: InvocationContext,
    actor_id: uuid::Uuid,
) -> anyhow::Result<serde_json::Value> {
    let request_id: uuid::Uuid = serde_json::from_value(
        input
            .get("request_id")
            .cloned()
            .context("durable purge request_id is required")?,
    )?;
    anyhow::ensure!(!request_id.is_nil(), "purge request ID must not be nil");
    let input_sha256 = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&input)?));
    let key = request_id.to_string();
    let mut journal = match state
        .core
        .state
        .get(MANAGED_VOLUME_PURGE_API_NAMESPACE, &key)?
    {
        Some(value) => {
            let journal: ManagedVolumePurgeApiJournal = serde_json::from_str(&value)
                .context("managed-volume purge recovery record is invalid")?;
            anyhow::ensure!(
                journal.request_id == request_id
                    && journal.actor_id == actor_id
                    && journal.runtime_plugin == plugin_id
                    && journal.input_sha256 == input_sha256,
                "purge request ID is already bound to another actor or volume request"
            );
            journal
        }
        None => {
            let journal = ManagedVolumePurgeApiJournal {
                request_id,
                actor_id,
                runtime_plugin: plugin_id.to_owned(),
                input_sha256,
                phase: "prepared".into(),
                response: None,
            };
            state.core.state.put(
                MANAGED_VOLUME_PURGE_API_NAMESPACE,
                &key,
                &serde_json::to_string(&journal)?,
            )?;
            journal
        }
    };
    if journal.phase == "complete" {
        return journal
            .response
            .context("completed purge journal is missing its helper receipt");
    }
    if journal.phase == "prepared" {
        let response = plugin
            .invoke_with_context(operation_id, input, context)
            .await?;
        let receipt = response
            .get("receipt")
            .context("container helper returned no durable purge receipt")?;
        anyhow::ensure!(
            receipt
                .get("request_id")
                .and_then(serde_json::Value::as_str)
                == Some(request_id.to_string().as_str()),
            "container helper receipt belongs to a different purge request"
        );
        anyhow::ensure!(
            receipt
                .get("receipt_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|id| uuid::Uuid::parse_str(id).ok())
                .is_some(),
            "container helper receipt has no valid receipt ID"
        );
        journal.response = Some(response);
        journal.phase = "receipt_persisted".into();
        state.core.state.put(
            MANAGED_VOLUME_PURGE_API_NAMESPACE,
            &key,
            &serde_json::to_string(&journal)?,
        )?;
    }
    anyhow::ensure!(
        journal.phase == "receipt_persisted",
        "managed-volume purge recovery phase is invalid"
    );
    let receipt_id = journal
        .response
        .as_ref()
        .and_then(|response| response.get("receipt"))
        .and_then(|receipt| receipt.get("receipt_id"))
        .and_then(serde_json::Value::as_str)
        .context("persisted helper receipt has no receipt ID")?;
    let receipt_id = uuid::Uuid::parse_str(receipt_id)?;
    let runtime = state
        .core
        .plugins
        .get(plugin_id)
        .context("container runtime provider is unavailable for receipt acknowledgement")?;
    let acknowledgement = runtime
        .invoke(
            "acknowledge_managed_volume_purge",
            serde_json::json!({"request_id":request_id,"receipt_id":receipt_id}),
        )
        .await?;
    anyhow::ensure!(
        acknowledgement
            .get("acknowledged")
            .and_then(serde_json::Value::as_str)
            == Some(request_id.to_string().as_str()),
        "container helper did not confirm purge receipt acknowledgement"
    );
    journal.phase = "complete".into();
    state.core.state.put(
        MANAGED_VOLUME_PURGE_API_NAMESPACE,
        &key,
        &serde_json::to_string(&journal)?,
    )?;
    journal
        .response
        .context("completed purge journal is missing its helper receipt")
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CatalogVolumeRetirementJournal {
    request_id: uuid::Uuid,
    actor_id: uuid::Uuid,
    app_id: String,
    volume_name: String,
    expected_revision: String,
    expected_entry: serde_json::Value,
    updated_entry: serde_json::Value,
    declaration: serde_json::Value,
    runtime_plugin: String,
    phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    helper_receipt: Option<serde_json::Value>,
}

impl CatalogVolumeRetirementJournal {
    fn is_bound_to(
        &self,
        actor_id: uuid::Uuid,
        app_id: &str,
        volume_name: &str,
        expected_entry: &serde_json::Value,
    ) -> bool {
        self.actor_id == actor_id
            && self.app_id == app_id
            && self.volume_name == volume_name
            && self.expected_entry == *expected_entry
    }

    fn can_resume_catalog_commit(&self, current_catalog_entry: &serde_json::Value) -> bool {
        matches!(self.phase.as_str(), "purged" | "catalog_updated")
            && self.updated_entry == *current_catalog_entry
            && self.helper_receipt.is_some()
    }
}

async fn finish_catalog_volume_retirement(
    state: &ApiState,
    journal: &mut CatalogVolumeRetirementJournal,
) -> anyhow::Result<()> {
    let receipt = journal
        .helper_receipt
        .clone()
        .context("retirement journal is missing helper evidence")?;
    let apps = state
        .core
        .plugins
        .get("apps.core")
        .context("Apps service is unavailable")?;
    apps.invoke(
        "commit_catalog_volume_retirement",
        serde_json::json!({
            "request_id": journal.request_id,
            "actor_id": journal.actor_id,
            "app_id": journal.app_id,
            "volume_name": journal.volume_name,
            "expected_revision": journal.expected_revision,
            "expected_entry": journal.expected_entry,
            "updated_entry": journal.updated_entry,
            "helper_receipt": receipt
        }),
    )
    .await?;
    journal.phase = "catalog_updated".into();
    let namespace = "api.catalog_volume_retirements";
    let key = journal.request_id.to_string();
    state
        .core
        .state
        .put(namespace, &key, &serde_json::to_string(journal)?)?;

    let runtime = state
        .core
        .plugins
        .get(&journal.runtime_plugin)
        .context("container runtime provider is unavailable")?;
    let receipt_id = receipt
        .get("receipt_id")
        .and_then(serde_json::Value::as_str)
        .context("helper receipt identifier is invalid")?;
    runtime
        .invoke(
            "acknowledge_managed_volume_purge",
            serde_json::json!({"request_id":journal.request_id,"receipt_id":receipt_id}),
        )
        .await?;
    journal.phase = "complete".into();
    state
        .core
        .state
        .put(namespace, &key, &serde_json::to_string(journal)?)?;
    Ok(())
}

async fn retire_catalog_volume(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((app_id, volume_name)): Path<(String, String)>,
    Json(request): Json<RetireCatalogVolumeRequest>,
) -> Response {
    if request.request_id.is_nil()
        || !valid_app_route_id(&app_id)
        || !valid_app_route_id(&volume_name)
        || !request.expected_entry.is_object()
        || request
            .expected_entry
            .get("id")
            .and_then(serde_json::Value::as_str)
            != Some(app_id.as_str())
        || request.confirmation != format!("RETIRE MANAGED VOLUME {app_id}/{volume_name}")
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "retirement identity or confirmation is invalid",
        )
        .into_response();
    }
    let app_resource = format!("app:{app_id}");
    let subject = match authorize_mutating(&state, &headers, &app_resource, "app.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let Some(cookie) = headers
        .get("cookie")
        .and_then(|header| header.to_str().ok())
        .and_then(|header| {
            header
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("homekhelper_session="))
        })
    else {
        return ApiErrorResponse::new(
            StatusCode::UNAUTHORIZED,
            "browser session required for volume retirement",
        )
        .into_response();
    };
    let Some(token) = headers
        .get("x-homekhelper-host-access-token")
        .and_then(|header| header.to_str().ok())
    else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "fresh administrator elevation required to purge app data",
        )
        .into_response();
    };
    match state
        .core
        .auth
        .authenticate_host_access_token(cookie, token)
    {
        Ok(elevated) if elevated.id == subject.id && elevated.roles.contains("administrator") => {}
        _ => {
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "valid fresh administrator elevation required",
            )
            .into_response();
        }
    }

    let journal_namespace = "api.catalog_volume_retirements";
    let journal_key = request.request_id.to_string();
    let existing_journal = match state.core.state.get(journal_namespace, &journal_key) {
        Ok(Some(value)) => match serde_json::from_str::<CatalogVolumeRetirementJournal>(&value) {
            Ok(journal)
                if journal.is_bound_to(
                    subject.id,
                    &app_id,
                    &volume_name,
                    &request.expected_entry,
                ) =>
            {
                Some(journal)
            }
            _ => {
                return ApiErrorResponse::new(
                    StatusCode::CONFLICT,
                    "retirement request ID is already bound to different input",
                )
                .into_response();
            }
        },
        Ok(None) => None,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "retirement journal could not be read",
            )
            .into_response();
        }
    };
    if let Some(journal) = existing_journal.as_ref() {
        let scope = journal
            .declaration
            .get("shared_scope")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&journal.app_id);
        let resource = format!("storage:workload-volume/{scope}/{}", journal.volume_name);
        if let Err(error) = authorize_mutating(&state, &headers, &resource, "storage.manage").await
        {
            return error.into_response();
        }
        if journal.phase == "complete" {
            return Json(serde_json::json!({
                "request_id": request.request_id,
                "phase": journal.phase,
                "entry": journal.updated_entry
            }))
            .into_response();
        }
    }

    let Some(apps) = state.core.plugins.get("apps.core") else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Apps service is unavailable",
        )
        .into_response();
    };
    let catalog = match apps.invoke("list_catalog", serde_json::json!({})).await {
        Ok(value) => value,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "app catalog could not be read",
            )
            .into_response();
        }
    };
    let Some(mut entry) = catalog
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry.get("id").and_then(serde_json::Value::as_str) == Some(&app_id))
        })
        .cloned()
    else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "app catalog entry was not found")
            .into_response();
    };
    let old_revision = match serde_json::to_vec(&entry) {
        Ok(serialized) => hex::encode(sha2::Sha256::digest(serialized)),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "catalog entry could not be fingerprinted",
            )
            .into_response();
        }
    };
    if entry != request.expected_entry {
        if let Some(mut journal) = existing_journal.clone()
            && journal.can_resume_catalog_commit(&entry)
        {
            match finish_catalog_volume_retirement(&state, &mut journal).await {
                Ok(()) => return Json(serde_json::json!({"request_id":request.request_id,"phase":journal.phase,"entry":journal.updated_entry})).into_response(),
                Err(error) => {
                    tracing::warn!(request_id = %request.request_id, error = %error, "retirement replay could not finish catalog/receipt acknowledgement");
                    return ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "retirement is recoverable; retry with the same request ID").into_response();
                }
            }
        }
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "app catalog changed; reload before retiring this volume",
        )
        .into_response();
    }
    let expected_entry = entry.clone();
    let runtime = match entry.get("runtime").and_then(serde_json::Value::as_str) {
        Some("docker") => ("containers.docker", "docker"),
        Some("podman") => ("containers.podman", "podman"),
        _ => {
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "only Docker and Podman app volumes can be retired here",
            )
            .into_response();
        }
    };
    let Some(volumes) = entry
        .pointer_mut("/package/deployment/volumes")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "app has no managed volume declarations",
        )
        .into_response();
    };
    let Some(volume_index) = volumes.iter().position(|volume| {
        volume.get("name").and_then(serde_json::Value::as_str) == Some(&volume_name)
    }) else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "managed volume was not declared by this app",
        )
        .into_response();
    };
    let declaration = volumes[volume_index].clone();
    if declaration
        .get("apfs")
        .is_some_and(|value| !value.is_null())
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "this retirement flow supports Docker or Podman managed volumes only",
        )
        .into_response();
    }
    let scope = declaration
        .get("shared_scope")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(&app_id);
    let storage_resource = format!("storage:workload-volume/{scope}/{volume_name}");
    if let Err(error) =
        authorize_mutating(&state, &headers, &storage_resource, "storage.manage").await
    {
        return error.into_response();
    }
    let apps_list = match apps.invoke("list", serde_json::json!({})).await {
        Ok(value) => value,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "workload inventory could not be checked",
            )
            .into_response();
        }
    };
    if apps_list.as_array().is_some_and(|apps| {
        apps.iter()
            .any(|app| app.get("id").and_then(serde_json::Value::as_str) == Some(&app_id))
    }) {
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "remove the workload before retiring its data declaration",
        )
        .into_response();
    }
    // Do not delete a shared named volume while any catalog entry still declares it.
    if catalog.as_array().is_some_and(|entries| {
        entries.iter().any(|candidate| {
            candidate.get("id").and_then(serde_json::Value::as_str) != Some(&app_id)
                && candidate
                    .pointer("/package/deployment/volumes")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|other_volumes| {
                        other_volumes.iter().any(|other| {
                            other.get("name") == declaration.get("name")
                                && other.get("storage_root") == declaration.get("storage_root")
                                && other.get("shared_scope") == declaration.get("shared_scope")
                        })
                    })
        })
    }) {
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "another app catalog entry still declares this shared volume",
        )
        .into_response();
    }
    let updated = {
        let Some(volumes) = entry
            .pointer_mut("/package/deployment/volumes")
            .and_then(serde_json::Value::as_array_mut)
        else {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "validated catalog volume list disappeared",
            )
            .into_response();
        };
        volumes.remove(volume_index);
        entry
    };
    let mut journal = CatalogVolumeRetirementJournal {
        request_id: request.request_id,
        actor_id: subject.id,
        app_id: app_id.clone(),
        volume_name: volume_name.clone(),
        expected_revision: old_revision,
        expected_entry: expected_entry.clone(),
        updated_entry: updated.clone(),
        declaration: declaration.clone(),
        runtime_plugin: runtime.0.to_owned(),
        phase: "prepared".into(),
        helper_receipt: None,
    };
    match existing_journal {
        Some(existing)
            if existing.expected_entry == journal.expected_entry
                && existing.updated_entry == journal.updated_entry
                && existing.declaration == journal.declaration
                && existing.runtime_plugin == journal.runtime_plugin =>
        {
            journal = existing
        }
        Some(_) => {
            return ApiErrorResponse::new(
                StatusCode::CONFLICT,
                "retirement request ID is already bound to different volume data",
            )
            .into_response();
        }
        None => {
            let serialized = match serde_json::to_string(&journal) {
                Ok(serialized) => serialized,
                Err(_) => {
                    return ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "retirement journal could not be serialized",
                    )
                    .into_response();
                }
            };
            if state
                .core
                .state
                .put(journal_namespace, &journal_key, &serialized)
                .is_err()
            {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not persist retirement journal",
                )
                .into_response();
            }
        }
    }
    if journal.phase == "prepared" {
        let Some(runtime_plugin) = state.core.plugins.get(runtime.0) else {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "container runtime provider is unavailable",
            )
            .into_response();
        };
        let purge_input = serde_json::json!({
            "id": app_id,
            "volumes": [declaration],
            "confirmation": format!("PURGE MANAGED VOLUMES {app_id}"),
            "request_id": request.request_id
        });
        let context = InvocationContext::new(
            subject.clone(),
            core_invocation_authorizer(state.core.clone(), subject.clone()),
        );
        match runtime_plugin
            .invoke_with_context("purge_managed_volumes", purge_input, context)
            .await
        {
            Ok(result) => {
                let Some(receipt) = result.get("receipt").cloned() else {
                    return ApiErrorResponse::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "runtime helper returned no purge receipt",
                    )
                    .into_response();
                };
                journal.phase = "purged".into();
                journal.helper_receipt = Some(receipt);
                let serialized = match serde_json::to_string(&journal) {
                    Ok(serialized) => serialized,
                    Err(_) => {
                        return ApiErrorResponse::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "purge completed; recovery record could not be serialized",
                        )
                        .into_response();
                    }
                };
                if state
                    .core
                    .state
                    .put(journal_namespace, &journal_key, &serialized)
                    .is_err()
                {
                    return ApiErrorResponse::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "purge completed but its recovery record could not be saved",
                    )
                    .into_response();
                }
            }
            Err(error) => {
                tracing::warn!(app_id = %app_id, volume = %volume_name, error = %error, "managed-volume retirement purge did not complete");
                return ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "volume purge did not complete; declaration remains unchanged and retry with the same request ID").into_response();
            }
        }
    }
    if let Err(error) = authorize_mutating(&state, &headers, &app_resource, "app.manage").await {
        return error.into_response();
    }
    if let Err(error) =
        authorize_mutating(&state, &headers, &storage_resource, "storage.manage").await
    {
        return error.into_response();
    }
    match finish_catalog_volume_retirement(&state, &mut journal).await {
        Ok(()) => Json(serde_json::json!({"request_id": request.request_id, "phase": journal.phase, "entry": updated})).into_response(),
        Err(error) => {
            tracing::warn!(app_id = %app_id, volume = %volume_name, error = %error, "managed-volume retirement catalog commit did not complete");
            ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "retirement is recoverable; retry with the same request ID").into_response()
        }
    }
}

fn should_audit_plugin_operation(
    plugin_id: &str,
    operation_id: &str,
    kind: &OperationKind,
) -> bool {
    matches!(kind, OperationKind::Command) || (plugin_id == "files.host" && operation_id == "list")
}

fn additional_plugin_operation_acl_requirements(
    plugin_id: &str,
    operation_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<Vec<(String, String)>> {
    if matches!(plugin_id, "containers.docker" | "containers.podman")
        && operation_id == "purge_managed_volumes"
    {
        let app_id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| valid_app_route_id(id))
            .context("managed-volume purge must identify a valid app")?;
        let volumes = input
            .get("volumes")
            .and_then(serde_json::Value::as_array)
            .filter(|volumes| !volumes.is_empty())
            .context("managed-volume purge must identify declared volumes")?;
        let mut requirements = vec![(format!("app:{app_id}"), "app.manage".into())];
        for volume in volumes {
            let name = volume
                .get("name")
                .and_then(serde_json::Value::as_str)
                .filter(|name| valid_app_route_id(name))
                .context("managed-volume purge contains an invalid volume name")?;
            let scope = volume
                .get("shared_scope")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(app_id);
            anyhow::ensure!(
                valid_app_route_id(scope),
                "managed-volume purge contains an invalid volume scope"
            );
            requirements.push((
                format!("storage:workload-volume/{scope}/{name}"),
                "storage.manage".into(),
            ));
        }
        return Ok(requirements);
    }
    Ok(Vec::new())
}

fn plugin_operation_audit_action<'a>(plugin_id: &str, capability: &'a str) -> &'a str {
    if plugin_id == "files.host" {
        capability
    } else {
        "plugin.operation"
    }
}

async fn validate_declared_managed_volume_purge(
    core: &Core,
    runtime_plugin_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<()> {
    let apps = core
        .plugins
        .get("apps.core")
        .ok_or_else(|| anyhow::anyhow!("apps.core is unavailable"))?;
    let catalog = apps.invoke("list_catalog", serde_json::json!({})).await?;
    let stacks = apps.invoke("list_stacks", serde_json::json!({})).await?;
    validate_declared_managed_volume_purge_catalog(runtime_plugin_id, input, &catalog, &stacks)
}

fn validate_declared_managed_volume_purge_catalog(
    runtime_plugin_id: &str,
    input: &serde_json::Value,
    catalog: &serde_json::Value,
    stacks: &serde_json::Value,
) -> anyhow::Result<()> {
    let expected_runtime = match runtime_plugin_id {
        "containers.docker" => "docker",
        "containers.podman" => "podman",
        _ => anyhow::bail!("unsupported container runtime"),
    };
    let app_id = input
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow::anyhow!("workload id is required"))?;
    let requested = input
        .get("volumes")
        .and_then(serde_json::Value::as_array)
        .filter(|volumes| !volumes.is_empty() && volumes.len() <= 32)
        .ok_or_else(|| anyhow::anyhow!("purge must list declared managed volumes"))?;
    let entries = catalog
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("app catalog response is malformed"))?;
    let entry = entries
        .iter()
        .find(|entry| {
            entry.get("id").and_then(serde_json::Value::as_str) == Some(app_id)
                && entry.get("runtime").and_then(serde_json::Value::as_str)
                    == Some(expected_runtime)
        })
        .ok_or_else(|| anyhow::anyhow!("workload is not declared for this runtime"))?;
    let declared = entry
        .get("package")
        .and_then(|package| package.get("deployment"))
        .and_then(|deployment| deployment.get("volumes"))
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("workload has no valid managed-volume declarations"))?;
    let mut seen = std::collections::BTreeSet::new();
    for volume in requested {
        let name = volume
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("purge volume name is invalid"))?;
        let mount_path = volume
            .get("mount_path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("purge volume mount path is invalid"))?;
        let storage_root = match volume.get("storage_root") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("purge volume storage root is invalid"))?,
            ),
        };
        let shared_scope = match volume.get("shared_scope") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("purge shared volume scope is invalid"))?,
            ),
        };
        if volume.get("apfs").is_some_and(|value| !value.is_null()) || !seen.insert(name) {
            anyhow::bail!("purge volume is unsupported or duplicated")
        }
        let is_declared = declared.iter().any(|candidate| {
            candidate.get("name").and_then(serde_json::Value::as_str) == Some(name)
                && candidate
                    .get("mount_path")
                    .and_then(serde_json::Value::as_str)
                    == Some(mount_path)
                && candidate
                    .get("storage_root")
                    .and_then(serde_json::Value::as_str)
                    == storage_root
                && candidate
                    .get("shared_scope")
                    .and_then(serde_json::Value::as_str)
                    == shared_scope
                && candidate.get("apfs").is_none_or(serde_json::Value::is_null)
        });
        if !is_declared {
            anyhow::bail!("purge volume is not declared by the installed workload")
        }
        if let Some(shared_scope) = shared_scope {
            let stack_id = input
                .get("stack_id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| *id == shared_scope)
                .ok_or_else(|| {
                    anyhow::anyhow!("shared volumes can only be purged through their owning stack")
                })?;
            if input
                .get("stack_confirmation")
                .and_then(serde_json::Value::as_str)
                != Some(format!("PURGE STACK DATA {stack_id}").as_str())
            {
                anyhow::bail!("shared stack data purge confirmation does not match")
            }
            let stack = stacks
                .as_array()
                .and_then(|stacks| {
                    stacks.iter().find(|stack| {
                        stack.get("id").and_then(serde_json::Value::as_str) == Some(stack_id)
                    })
                })
                .ok_or_else(|| anyhow::anyhow!("owning stack metadata is unavailable"))?;
            let members = stack
                .get("app_ids")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| anyhow::anyhow!("owning stack membership is invalid"))?;
            if !members.iter().any(|member| member.as_str() == Some(app_id)) {
                anyhow::bail!("purge workload is not a member of the owning stack")
            }
            for other in entries {
                let other_id = other.get("id").and_then(serde_json::Value::as_str);
                let references_volume = other
                    .get("package")
                    .and_then(|package| package.get("deployment"))
                    .and_then(|deployment| deployment.get("volumes"))
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|volumes| {
                        volumes.iter().any(|candidate| {
                            candidate
                                .get("shared_scope")
                                .and_then(serde_json::Value::as_str)
                                == Some(shared_scope)
                                && candidate.get("name").and_then(serde_json::Value::as_str)
                                    == Some(name)
                                && candidate
                                    .get("storage_root")
                                    .and_then(serde_json::Value::as_str)
                                    == storage_root
                        })
                    });
                if references_volume && !members.iter().any(|member| member.as_str() == other_id) {
                    anyhow::bail!("shared volume is referenced outside its owning stack")
                }
            }
        }
    }
    Ok(())
}

async fn app_open(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(app_id): Path<String>,
) -> Response {
    if !valid_app_route_id(&app_id) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application id")
            .into_response();
    }
    let resource = format!("app:{app_id}");
    if let Err(error) = authorize_mutating(&state, &headers, &resource, "app.open").await {
        return error.into_response();
    }
    let app = match invoke_via_api_operation(
        state.clone(),
        headers.clone(),
        "apps.core",
        "resolve_open",
        serde_json::json!({"id":app_id}),
    )
    .await
    {
        Ok(app) => app,
        Err(response) => return response,
    };
    let Some(local_url) = app.get("url").and_then(serde_json::Value::as_str) else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application launcher has no usable URL",
        )
        .into_response();
    };

    let Some(_nodes) = state.core.plugins.get("nodes.core") else {
        return Json(serde_json::json!({"mode":"local","url":local_url})).into_response();
    };
    let selected = match invoke_via_api_operation(
        state.clone(),
        headers,
        "nodes.core",
        "select_authorized_app_endpoint",
        serde_json::json!({"resource":resource}),
    )
    .await
    {
        Ok(selected) => selected,
        Err(_) => {
            return Json(serde_json::json!({"mode":"local","url":local_url})).into_response();
        }
    };
    let Some(origin) = selected
        .get("node_api_origin")
        .and_then(serde_json::Value::as_str)
    else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "selected node has no browser redemption endpoint",
        )
        .into_response();
    };
    let Some(endpoint) = selected.get("endpoint").and_then(serde_json::Value::as_str) else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "selected node has no application endpoint",
        )
        .into_response();
    };
    let Some(handoff) = selected.get("handoff") else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "selected node returned no authorization handoff",
        )
        .into_response();
    };
    if handoff.get("resource").and_then(serde_json::Value::as_str) != Some(&resource)
        || handoff.get("endpoint").and_then(serde_json::Value::as_str) != Some(endpoint)
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "selected node handoff does not match the application route",
        )
        .into_response();
    }
    let redemption_url = match app_redemption_url(origin, &app_id) {
        Ok(url) => url,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "selected node redemption URL is invalid",
            )
            .into_response();
        }
    };
    Json(serde_json::json!({
        "mode":"handoff",
        "redemption_url":redemption_url,
        "handoff":handoff,
    }))
    .into_response()
}

async fn redeem_app_open(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(app_id): Path<String>,
    Form(form): Form<AppOpenRedemptionForm>,
) -> Response {
    if !state.secure_cookies {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "cross-node app routing requires configured HTTPS",
        )
        .into_response();
    }
    if !valid_app_route_id(&app_id) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application id")
            .into_response();
    }
    let handoff = match serde_json::from_str::<serde_json::Value>(&form.handoff) {
        Ok(handoff) => handoff,
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid app-open handoff")
                .into_response();
        }
    };
    let resource = format!("app:{app_id}");
    let Some(subject_username) = handoff
        .get("subject_username")
        .and_then(serde_json::Value::as_str)
    else {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid app-open handoff")
            .into_response();
    };
    if !valid_routing_username(subject_username) {
        let _ = state.core.audit.record(
            "anonymous",
            &resource,
            "app.open",
            false,
            "signed node handoff rejected",
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the app-open handoff",
        )
        .into_response();
    }
    if handoff.get("resource").and_then(serde_json::Value::as_str) != Some(&resource)
        || handoff.get("action").and_then(serde_json::Value::as_str) != Some("app.open")
    {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "app-open handoff does not match this application",
        )
        .into_response();
    }
    let user = match state.core.auth.user_by_username(subject_username) {
        Ok(user) if user.enabled && user.username == subject_username => user,
        _ => {
            let _ = state.core.audit.record(
                "anonymous",
                &resource,
                "app.open",
                false,
                "signed node handoff rejected",
            );
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "destination rejected the app-open handoff",
            )
            .into_response();
        }
    };
    let subject = user.subject();
    let node_plugin = match state.core.plugins.get("nodes.core") {
        Some(plugin) => plugin,
        None => {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "node routing is not installed on this destination",
            )
            .into_response();
        }
    };
    let validation_input = serde_json::json!({
        "handoff":handoff,
        "resource":resource,
        "action":"app.open",
    });
    let validation_resource =
        match node_plugin.operation_resource("validate_app_open_handoff", &validation_input) {
            Ok(resource) => resource,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::BAD_REQUEST,
                    "invalid app-open validation request",
                )
                .into_response();
            }
        };
    let operation = node_plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "validate_app_open_handoff");
    if validation_resource != resource
        || operation
            .as_ref()
            .is_none_or(|operation| operation.capability != "app.open")
    {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "node routing validation operation is unavailable",
        )
        .into_response();
    }
    let context = InvocationContext::with_trusted_context(
        subject.clone(),
        Arc::new(ApiInvocationAuthorizer {
            core: state.core.clone(),
            subject: subject.clone(),
        }),
        TrustedPolicyContext::from_verified(trusted_policy_context(&headers)),
    );
    let validated = match node_plugin
        .invoke_with_context("validate_app_open_handoff", validation_input, context)
        .await
    {
        Ok(value) if value.get("authorized").and_then(serde_json::Value::as_bool) == Some(true) => {
            value
        }
        _ => {
            let _ = state.core.audit.record(
                "anonymous",
                &resource,
                "app.open",
                false,
                "signed node handoff validation failed",
            );
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "destination rejected the app-open handoff",
            )
            .into_response();
        }
    };
    let Some(endpoint) = validated
        .get("endpoint")
        .and_then(serde_json::Value::as_str)
    else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "destination validated a handoff without an application endpoint",
        )
        .into_response();
    };
    if state
        .core
        .audit
        .record(
            &subject.username,
            &resource,
            "app.open",
            true,
            "signed node handoff validated and local ACL allowed",
        )
        .is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "authorization succeeded but audit could not be recorded",
        )
        .into_response();
    }
    Redirect::to(endpoint).into_response()
}

/// Receive a source-node-signed one-use power request. This dedicated endpoint deliberately
/// accepts no bearer token: the enrolled node signature authenticates the source, then an
/// administrator-approved UUID mapping resolves the source identity to an enabled local account.
async fn remote_power_handoff(
    State(state): State<ApiState>,
    Json(handoff): Json<serde_json::Value>,
) -> Response {
    if !state.secure_cookies {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "remote power control requires configured HTTPS",
        )
        .into_response();
    }
    let Some(nodes_plugin) = state.core.plugins.get("nodes.core") else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "node routing is not installed on this destination",
        )
        .into_response();
    };
    let claims = match nodes_plugin
        .invoke(
            "validate_remote_power_handoff_claims",
            serde_json::json!({"handoff":handoff.clone()}),
        )
        .await
    {
        Ok(claims) => claims,
        Err(_) => {
            let _ = state.core.audit.record(
                "anonymous",
                "node:unknown",
                "power.remote",
                false,
                "invalid signed remote power handoff claims",
            );
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "destination rejected the remote power handoff",
            )
            .into_response();
        }
    };
    let Some(username) = claims
        .get("subject_username")
        .and_then(serde_json::Value::as_str)
    else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the remote power handoff",
        )
        .into_response();
    };
    let Some(resource) = claims.get("resource").and_then(serde_json::Value::as_str) else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the remote power handoff",
        )
        .into_response();
    };
    let Some(action) = claims.get("action").and_then(serde_json::Value::as_str) else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the remote power handoff",
        )
        .into_response();
    };
    let Some(node_id) = claims
        .get("audience_node_id")
        .and_then(serde_json::Value::as_str)
    else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the remote power handoff",
        )
        .into_response();
    };
    let Some(request_id) = claims.get("request_id").and_then(serde_json::Value::as_str) else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the remote power handoff",
        )
        .into_response();
    };
    let Some(source_subject_id) = claims.get("subject_id").and_then(serde_json::Value::as_str)
    else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the remote power handoff",
        )
        .into_response();
    };
    let (system_operation, system_capability, local_confirmation, scheduled) = match action {
        "power.reboot" => ("reboot", "power.reboot", "REBOOT THIS HOST", "reboot"),
        "power.shutdown" => (
            "poweroff",
            "power.shutdown",
            "POWER OFF THIS HOST",
            "poweroff",
        ),
        _ => {
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "destination rejected the remote power handoff",
            )
            .into_response();
        }
    };
    if resource != format!("node:{node_id}") {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination rejected the remote power handoff",
        )
        .into_response();
    }
    let mapping = nodes_plugin
        .invoke(
            "resolve_remote_power_user",
            serde_json::json!({
                "issuer_node_id": claims["issuer_node_id"],
                "source_subject_id": source_subject_id,
            }),
        )
        .await;
    let local_user_id = mapping
        .ok()
        .and_then(|value| value.get("target_user_id").cloned())
        .and_then(|value| serde_json::from_value::<uuid::Uuid>(value).ok());
    let subject = match local_user_id
        .and_then(|user_id| mapped_remote_power_subject(&state.core, username, user_id).ok())
    {
        Some(subject) => subject,
        _ => {
            let _ = state.core.audit.record(
                username,
                resource,
                action,
                false,
                "remote power source identity has no mapping to an enabled local account",
            );
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "destination rejected the remote power handoff",
            )
            .into_response();
        }
    };
    let context = InvocationContext::new(
        subject.clone(),
        Arc::new(ApiInvocationAuthorizer {
            core: state.core.clone(),
            subject: subject.clone(),
        }),
    );
    let authorization = nodes_plugin
        .invoke_with_context(
            "authorize_remote_power_handoff",
            serde_json::json!({"handoff":handoff.clone()}),
            context.clone(),
        )
        .await;
    if authorization.is_err() {
        let _ = state.core.audit.record(
            &subject.username,
            resource,
            action,
            false,
            "remote power handoff rejected by destination identity or ACL checks",
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination denied the remote power handoff",
        )
        .into_response();
    }
    let Some(system_plugin) = state.core.plugins.get("system.core") else {
        let _ = state.core.audit.record(
            &subject.username,
            resource,
            action,
            false,
            "remote power provider is not installed on destination",
        );
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "power management is unavailable on this destination",
        )
        .into_response();
    };
    let system_input = serde_json::json!({"confirmation":local_confirmation});
    match system_plugin.operation_resource(system_operation, &system_input) {
        Ok(local_resource) if local_resource == "host:power" => {}
        _ => {
            let _ = state.core.audit.record(
                &subject.username,
                resource,
                action,
                false,
                "destination power operation is unavailable",
            );
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "power management is unavailable on this destination",
            )
            .into_response();
        }
    }
    if !system_plugin.operations().iter().any(|operation| {
        operation.id == system_operation && operation.capability == system_capability
    }) {
        let _ = state.core.audit.record(
            &subject.username,
            resource,
            action,
            false,
            "destination power operation capability mismatch",
        );
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "power management is unavailable on this destination",
        )
        .into_response();
    }
    if !state
        .core
        .auth
        .user_by_id(subject.id)
        .is_ok_and(|user| user.enabled)
    {
        let _ = state.core.audit.record(
            &subject.username,
            resource,
            action,
            false,
            "local user was disabled before remote power execution",
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination denied the remote power handoff",
        )
        .into_response();
    }
    if nodes_plugin
        .invoke_with_context(
            "consume_remote_power_handoff",
            serde_json::json!({"handoff":handoff}),
            context.clone(),
        )
        .await
        .is_err()
    {
        let _ = state.core.audit.record(
            &subject.username,
            resource,
            action,
            false,
            "remote power handoff replayed or authorization changed before execution",
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "destination denied the remote power handoff",
        )
        .into_response();
    }
    if state
        .core
        .audit
        .record(
            &subject.username,
            resource,
            action,
            true,
            format!("signed remote power request {request_id} authorized"),
        )
        .is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "remote power action could not be audited",
        )
        .into_response();
    }
    match system_plugin
        .invoke_with_context(system_operation, system_input, context)
        .await
    {
        Ok(_) => Json(
            serde_json::json!({"scheduled":scheduled,"node_id":node_id,"request_id":request_id}),
        )
        .into_response(),
        Err(_) => {
            let _ = state.core.audit.record(
                &subject.username,
                resource,
                action,
                false,
                format!("signed remote power request {request_id} failed to schedule"),
            );
            ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "destination could not schedule the remote power action",
            )
            .into_response()
        }
    }
}

fn mapped_remote_power_subject(
    core: &Core,
    _source_username: &str,
    mapped_target_user_id: uuid::Uuid,
) -> anyhow::Result<Subject> {
    let user = core.auth.user_by_id(mapped_target_user_id)?;
    if !user.enabled {
        anyhow::bail!("remote power identity mapping points to a disabled local account")
    }
    Ok(user.subject())
}

async fn create_node_identity_mapping(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<NodeIdentityMappingRequest>,
) -> Response {
    if validate_node_user_mapping_request(&request).is_err() {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid node identity mapping")
            .into_response();
    }
    let resource = format!("node:{}", request.issuer_node_id);
    let subject = match authorize_mutating(&state, &headers, &resource, "nodes.manage").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    let target_user_id = match uuid::Uuid::parse_str(&request.target_user_id) {
        Ok(id) => id,
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid local user id")
                .into_response();
        }
    };
    match state.core.auth.user_by_id(target_user_id) {
        Ok(user) if user.enabled => {}
        _ => {
            let _ = state.core.audit.record(
                &subject.username,
                &resource,
                "nodes.manage",
                false,
                "identity mapping target must be an enabled local user",
            );
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "identity mapping target must be an enabled local user",
            )
            .into_response();
        }
    }
    invoke_node_identity_mapping(
        &state,
        &subject,
        "map_remote_user",
        serde_json::json!({
            "issuer_node_id":request.issuer_node_id,
            "source_subject_id":request.source_subject_id,
            "target_user_id":request.target_user_id,
        }),
        &resource,
    )
    .await
}

async fn delete_node_identity_mapping(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((issuer_node_id, source_subject_id)): Path<(String, String)>,
) -> Response {
    if !valid_node_identifier(&issuer_node_id) || uuid::Uuid::parse_str(&source_subject_id).is_err()
    {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid node identity mapping")
            .into_response();
    }
    let resource = format!("node:{issuer_node_id}");
    let subject = match authorize_mutating(&state, &headers, &resource, "nodes.manage").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    invoke_node_identity_mapping(
        &state,
        &subject,
        "unmap_remote_user",
        serde_json::json!({
            "issuer_node_id":issuer_node_id,
            "source_subject_id":source_subject_id,
        }),
        &resource,
    )
    .await
}

fn validate_node_user_mapping_request(request: &NodeIdentityMappingRequest) -> anyhow::Result<()> {
    if !valid_node_identifier(&request.issuer_node_id)
        || uuid::Uuid::parse_str(&request.source_subject_id).is_err()
        || uuid::Uuid::parse_str(&request.target_user_id).is_err()
    {
        anyhow::bail!("node identity mapping fields are invalid")
    }
    Ok(())
}

fn valid_node_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

async fn invoke_node_identity_mapping(
    state: &ApiState,
    subject: &Subject,
    operation: &str,
    input: serde_json::Value,
    resource: &str,
) -> Response {
    let Some(plugin) = state.core.plugins.get("nodes.core") else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "node identity mapping requires nodes.core",
        )
        .into_response();
    };
    let context = InvocationContext::new(
        subject.clone(),
        Arc::new(ApiInvocationAuthorizer {
            core: state.core.clone(),
            subject: subject.clone(),
        }),
    );
    match plugin.invoke_with_context(operation, input, context).await {
        Ok(result) => {
            if state
                .core
                .audit
                .record(
                    &subject.username,
                    resource,
                    "nodes.manage",
                    true,
                    "remote node user mapping updated",
                )
                .is_err()
            {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "identity mapping changed but audit could not be written",
                )
                .into_response();
            }
            Json(result).into_response()
        }
        Err(_) => {
            let _ = state.core.audit.record(
                &subject.username,
                resource,
                "nodes.manage",
                false,
                "remote node user mapping rejected",
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "identity mapping was rejected")
                .into_response()
        }
    }
}

async fn invoke_via_api_operation(
    state: ApiState,
    headers: HeaderMap,
    plugin_id: &str,
    operation_id: &str,
    input: serde_json::Value,
) -> Result<serde_json::Value, Response> {
    let response = plugin_invoke(
        State(state),
        headers,
        Path((plugin_id.to_owned(), operation_id.to_owned())),
        Json(input),
    )
    .await;
    if !response.status().is_success() {
        return Err(response);
    }
    let body = axum::body::to_bytes(response.into_body(), MAX_REQUEST_BODY_BYTES)
        .await
        .map_err(|_| {
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "application route response invalid",
            )
            .into_response()
        })?;
    serde_json::from_slice(&body).map_err(|_| {
        ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "application route response invalid",
        )
        .into_response()
    })
}

fn app_redemption_url(origin: &str, app_id: &str) -> anyhow::Result<String> {
    let mut origin = url::Url::parse(origin)?;
    if origin.scheme() != "https"
        || origin.host_str().is_none()
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || !valid_app_route_id(app_id)
    {
        anyhow::bail!("node redemption origin or app id is invalid")
    }
    origin.set_path(&format!("/api/v1/apps/{app_id}/redeem"));
    Ok(origin.into())
}

fn valid_app_route_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 128
        && app_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_routing_username(username: &str) -> bool {
    (3..=64).contains(&username.len())
        && username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn managed_file_opener_resource(
    contributions: &[UiContribution],
    operation_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<Option<(String, FileOpenAccess)>> {
    let opener = contributions
        .iter()
        .find_map(|contribution| match contribution {
            UiContribution::FileOpener {
                operation,
                targets,
                access,
                extensions,
                ..
            } if operation == operation_id && targets.contains(&FileOpenTarget::Managed) => {
                Some((*access, extensions, targets.contains(&FileOpenTarget::Host)))
            }
            _ => None,
        });
    let Some((access, extensions, supports_host)) = opener else {
        return Ok(None);
    };

    let path = input
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("managed file opener path is required"))?;
    if path.starts_with('/') && supports_host {
        return Ok(None);
    }
    if path.is_empty()
        || path.len() > 4096
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        anyhow::bail!("managed file opener path is invalid");
    }
    ensure_file_opener_extension(path, extensions)?;
    Ok(Some((format!("file:/{path}"), access)))
}

fn host_file_opener_resource(
    contributions: &[UiContribution],
    operation_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<Option<(String, FileOpenAccess)>> {
    let opener = contributions
        .iter()
        .find_map(|contribution| match contribution {
            UiContribution::FileOpener {
                operation,
                targets,
                access,
                extensions,
                ..
            } if operation == operation_id && targets.contains(&FileOpenTarget::Host) => Some((
                *access,
                extensions,
                targets.contains(&FileOpenTarget::Managed),
            )),
            _ => None,
        });
    let Some((access, extensions, supports_managed)) = opener else {
        return Ok(None);
    };

    let path = input
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("host file opener path is required"))?;
    if !path.starts_with('/') && supports_managed {
        return Ok(None);
    }
    if path.is_empty()
        || path.len() > 4096
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        anyhow::bail!("host file opener path is invalid");
    }
    let host_path = std::path::Path::new(path);
    let raw_components = path.strip_prefix('/').unwrap_or(path).split('/');
    if !host_path.is_absolute()
        || raw_components
            .clone()
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
        || host_path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir
                    | std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        anyhow::bail!("host file opener path is not a normalized absolute path");
    }
    let normalized = host_path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if normalized.is_empty() {
        anyhow::bail!("host file opener cannot open the filesystem root");
    }
    ensure_file_opener_extension(&normalized, extensions)?;
    Ok(Some((format!("host-file:/{normalized}"), access)))
}

fn ensure_file_opener_extension(path: &str, extensions: &[String]) -> anyhow::Result<()> {
    let extension = path
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext);
    let allowed = extension.is_some_and(|extension| {
        extensions.iter().any(|allowed| {
            allowed
                .trim_start_matches('.')
                .eq_ignore_ascii_case(extension)
        })
    });
    if !allowed {
        anyhow::bail!("file opener does not support this extension");
    }
    Ok(())
}

pub fn operation_requires_administrator_elevation(
    plugin_id: &str,
    operation_id: &str,
    input: &serde_json::Value,
) -> bool {
    matches!(plugin_id, "files.host" | "storage.format")
        || (plugin_id == "system.core"
            && matches!(
                operation_id,
                "packages.install"
                    | "packages.remove"
                    | "packages.install_names"
                    | "packages.remove_names"
            ))
        || (plugin_id == "apps.core" && operation_id == "resolve_compose_migration_review")
        || (plugin_id == "storage.mount" && operation_id != "list")
        || (plugin_id == "storage.raid"
            && matches!(operation_id, "create_array" | "assemble_array"))
        || (plugin_id == "storage.core"
            && matches!(
                operation_id,
                "copy_managed_volume"
                    | "rollback_managed_volume_copy"
                    | "retire_managed_volume"
                    | "recover_managed_volume_copies"
                    | "cleanup_backup_snapshot_lease"
            ))
        || (plugin_id == "network.external-exposure"
            && matches!(
                operation_id,
                "apply_nat"
                    | "apply_firewall"
                    | "rollback_firewall"
                    | "apply"
                    | "disable"
                    | "enable_pcp_auto_renew"
            ))
        || (plugin_id == "vpn.wireguard" && matches!(operation_id, "apply_plan" | "stop_interface"))
        || (plugin_id == "vpn.openvpn"
            && matches!(
                operation_id,
                "apply_server_plan" | "stop_server" | "apply_client_plan" | "stop_client"
            ))
        || (plugin_id == "storage.luks" && operation_id != "status")
        || (plugin_id == "storage.apfs" && input.get("id").is_some())
        || (matches!(plugin_id, "containers.docker" | "containers.podman")
            && matches!(
                operation_id,
                "purge_managed_volumes"
                    | "set_managed_volume_compression"
                    | "recompress_managed_volume"
            ))
        || (plugin_id == "containers.apple"
            && input
                .get("volumes")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|volumes| {
                    volumes
                        .iter()
                        .any(|volume| volume.get("apfs").is_some_and(|value| !value.is_null()))
                }))
}

/// Return a durable-scheduler rejection reason for operations whose browser-bound step-up
/// authorizations cannot be replayed later by a background worker.
pub fn scheduled_operation_rejection(
    plugin_id: &str,
    operation_id: &str,
    input: &serde_json::Value,
) -> Option<&'static str> {
    if operation_requires_administrator_elevation(plugin_id, operation_id, input) {
        Some("administrator-elevated operations cannot be scheduled")
    } else if operation_requires_scoped_device_grant(plugin_id, operation_id, input) {
        Some(
            "container device access requires a fresh app- and device-scoped confirmation and cannot be scheduled",
        )
    } else {
        None
    }
}

pub fn operation_requires_scoped_device_grant(
    plugin_id: &str,
    _operation_id: &str,
    input: &serde_json::Value,
) -> bool {
    matches!(plugin_id, "containers.docker" | "containers.podman")
        && input
            .get("devices")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|devices| !devices.is_empty())
}

async fn policy_check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut request): Json<PolicyRequest>,
) -> Response {
    let subject = match authorize(&state, &headers, "policy", "policy.manage").await {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    // The request body is useful for selecting a resource and action, but it can never supply
    // trusted attributes such as a Tailnet identity or transport peer. Keep this diagnostic
    // endpoint consistent with actual API authorization.
    request.context = trusted_policy_context(&headers);
    Json(state.core.policy.evaluate(&subject, &request).await).into_response()
}

async fn events_ws(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !valid_same_origin(&state, &headers) {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "same-origin WebSocket required")
            .into_response();
    }
    if let Err(r) = authorize(&state, &headers, "events", "event.subscribe").await {
        return r.into_response();
    }
    ws.on_upgrade(move |socket| stream_events(socket, state))
        .into_response()
}

async fn stream_events(mut socket: WebSocket, state: ApiState) {
    let mut rx = state.core.events.subscribe();
    while let Ok(event) = rx.recv().await {
        let Ok(data) = serde_json::to_string(&event) else {
            continue;
        };
        if socket.send(Message::Text(data.into())).await.is_err() {
            break;
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshTerminalTargetRequest {
    target: SshTerminalTarget,
    private_key: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum SshTerminalControl {
    Input { data: String },
    Resize { columns: u16, rows: u16 },
}

async fn ssh_terminal_targets(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    if let Err(error) = authorize(&state, &headers, "ssh-targets", "ssh.target.view").await {
        return error.into_response();
    }
    match controller.list_targets() {
        Ok(targets) => Json(targets).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SSH target inventory is unavailable",
        )
        .into_response(),
    }
}

async fn ssh_terminal_xterm_js() -> Response {
    (
        [
            ("content-type", "text/javascript; charset=utf-8"),
            ("cache-control", "public, max-age=31536000, immutable"),
        ],
        include_str!("../../../web/vendor/xterm/xterm.js"),
    )
        .into_response()
}

async fn ssh_terminal_xterm_css() -> Response {
    (
        [
            ("content-type", "text/css; charset=utf-8"),
            ("cache-control", "public, max-age=31536000, immutable"),
        ],
        include_str!("../../../web/vendor/xterm/xterm.css"),
    )
        .into_response()
}

async fn save_ssh_terminal_target(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut request): Json<SshTerminalTargetRequest>,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    let subject =
        match authorize_mutating(&state, &headers, "ssh-targets", "ssh.target.manage").await {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    if !ssh_key_transport_allowed(state.secure_cookies, &state.trusted_proxy_ips, &headers) {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "Private keys can only be saved over HTTPS or from a loopback connection. Configure HTTPS first.",
        )
        .into_response();
    }
    let private_key = Zeroizing::new(std::mem::take(&mut request.private_key).into_bytes());
    let target_id = request.target.id.clone();
    if !valid_ssh_target_id(&request.target.id)
        || private_key.is_empty()
        || private_key.len() > 64 * 1024
        || private_key.contains(&0)
    {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target or key is invalid")
            .into_response();
    }
    match controller.save_target(request.target, private_key).await {
        Ok(()) => {
            if let Err(error) =
                record_operation_outcome(&state, &subject, "ssh-targets", "ssh.target.manage", true)
            {
                return error.into_response();
            }
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(error) => {
            tracing::warn!(
                target_id = %target_id,
                error = %error,
                "SSH terminal target registration failed"
            );
            let _ = record_operation_outcome(
                &state,
                &subject,
                "ssh-targets",
                "ssh.target.manage",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target could not be saved")
                .into_response()
        }
    }
}

fn ssh_key_transport_allowed(
    external_tls: bool,
    trusted_proxies: &[IpAddr],
    headers: &HeaderMap,
) -> bool {
    let trusted_source_ip = headers
        .get(TRUSTED_SOURCE_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<IpAddr>().ok());
    let verified_peer_ip = headers
        .get(VERIFIED_PEER_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<IpAddr>().ok());
    let trusted_tls_proxy = external_tls
        && headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
        && verified_peer_ip.is_some_and(|address| trusted_proxies.contains(&address))
        && trusted_source_ip.is_some();
    trusted_tls_proxy || verified_peer_ip.is_some_and(|address| address.is_loopback())
}

async fn remove_ssh_terminal_target(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    let subject =
        match authorize_mutating(&state, &headers, "ssh-targets", "ssh.target.manage").await {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    if !valid_ssh_target_id(&target_id) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target identifier is invalid")
            .into_response();
    }
    match controller.remove_target(&target_id).await {
        Ok(()) => {
            if let Err(error) =
                record_operation_outcome(&state, &subject, "ssh-targets", "ssh.target.manage", true)
            {
                return error.into_response();
            }
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target could not be removed")
            .into_response(),
    }
}

fn valid_ssh_target_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

async fn ssh_terminal_websocket(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    if !valid_same_origin(&state, &headers) {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "same-origin WebSocket required")
            .into_response();
    }
    if !valid_ssh_target_id(&target_id) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target identifier is invalid")
            .into_response();
    }
    let resource = format!("ssh-target:{target_id}");
    let subject = match authorize(&state, &headers, &resource, "ssh.connect").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let authorizer = core_invocation_authorizer(Arc::clone(&state.core), subject.clone());
    let context = TrustedPolicyContext::from_verified(trusted_policy_context(&headers));
    let connection = match controller
        .connect(&target_id, subject.clone(), authorizer, context)
        .await
    {
        Ok(connection) => connection,
        Err(_) => {
            let _ = record_operation_outcome(&state, &subject, &resource, "ssh.connect", false);
            return ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "SSH connection failed")
                .into_response();
        }
    };
    if let Err(error) = record_operation_outcome(&state, &subject, &resource, "ssh.connect", true) {
        let connection = connection;
        connection.close().await;
        return error.into_response();
    }
    ws.max_message_size(32 * 1024)
        .max_frame_size(32 * 1024)
        .on_upgrade(move |socket| bridge_ssh_terminal(socket, connection))
        .into_response()
}

async fn bridge_ssh_terminal(mut socket: WebSocket, connection: Box<dyn SshTerminalConnection>) {
    let mut buffer = [0_u8; 8192];
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) if bytes.len() <= 16 * 1024 => {
                        if connection.write(&bytes).await.is_err() { break; }
                    }
                    Some(Ok(Message::Text(text))) if text.len() <= 16 * 1024 => {
                        match serde_json::from_str::<SshTerminalControl>(&text) {
                            Ok(SshTerminalControl::Input { data }) if data.len() <= 16 * 1024 => {
                                if connection.write(data.as_bytes()).await.is_err() { break; }
                            }
                            Ok(SshTerminalControl::Resize { columns, rows })
                                if (1..=240).contains(&columns) && (1..=120).contains(&rows) =>
                            {
                                if connection.resize(columns, rows).await.is_err() { break; }
                            }
                            _ => {
                                let _ = socket.send(Message::Close(None)).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() { break; }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            read = connection.read(&mut buffer) => {
                match read {
                    Ok(0) => break,
                    Ok(count) => {
                        if socket.send(Message::Binary(buffer[..count].to_vec().into())).await.is_err() { break; }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    connection.close().await;
}

async fn web_index() -> impl IntoResponse {
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Html(include_str!("../../../web/index.html")),
    )
}

async fn web_js() -> impl IntoResponse {
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/javascript; charset=utf-8",
            ),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        include_str!("../../../web/app.js"),
    )
}

async fn web_css() -> impl IntoResponse {
    (
        [
            (axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
        ],
        include_str!("../../../web/style.css"),
    )
}

async fn app_proxy_browser_root(
    State(state): State<ApiState>,
    Path(app_id): Path<String>,
    request: Request,
) -> Response {
    app_proxy_browser(state, app_id, String::new(), request).await
}

async fn app_proxy_browser_path(
    State(state): State<ApiState>,
    Path((app_id, path)): Path<(String, String)>,
    request: Request,
) -> Response {
    app_proxy_browser(state, app_id, path, request).await
}

async fn app_proxy_browser(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
) -> Response {
    if is_websocket_request(&request) {
        let upgrade = match take_websocket_upgrade(&state, &mut request).await {
            Ok(Some(upgrade)) => upgrade,
            Ok(None) => unreachable!("WebSocket request lost its upgrade headers"),
            Err(response) => return response,
        };
        return app_proxy_browser_websocket(state, app_id, path, request, upgrade).await;
    }
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if !valid_proxy_method(request.method()) {
        return ApiErrorResponse::new(StatusCode::METHOD_NOT_ALLOWED, "method is not supported")
            .into_response();
    }

    let headers = request.headers();
    if proxy_headers_exceed_limits(headers) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    // Proxying is a browser feature. Do not let a bearer token or the development bootstrap
    // identity become an alternate credential for an endpoint that forwards browser traffic.
    if headers.contains_key(axum::http::header::AUTHORIZATION) {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "browser session cookie required")
            .into_response();
    }
    let cookie = match browser_session_cookie(headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    let _ = cookie;
    let resource = format!("app:{app_id}");
    let subject = match authorize_with_csrf(
        &state,
        headers,
        &resource,
        "app.open",
        !is_safe_proxy_method(request.method()),
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let policy_context = TrustedPolicyContext::from_verified(trusted_policy_context(headers));

    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    if proxy_content_length_exceeds_limit(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds proxy limit",
        )
        .into_response();
    }
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/apps/", &app_id, "/proxy", &path)
    {
        return error.into_response();
    }
    let (parts, body) = request.into_parts();
    let request = Request::from_parts(
        parts,
        Body::new(http_body_util::Limited::new(
            body,
            MAX_PROXY_REQUEST_BODY_BYTES,
        )),
    );
    let request = match buffer_proxy_request_body(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.proxy_browser_request(&app_id, subject, policy_context, request),
    )
    .await
    {
        Ok(Ok(response)) if !proxy_headers_exceed_limits(response.headers()) => response,
        Ok(Ok(_)) => ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "upstream response headers exceed proxy limits",
        )
        .into_response(),
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %error, "application proxy provider failed");
            ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "application proxy provider failed")
                .into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::GATEWAY_TIMEOUT, "application proxy timed out")
            .into_response(),
    }
}

async fn app_proxy_node_root(
    State(state): State<ApiState>,
    Path(app_id): Path<String>,
    request: Request,
) -> Response {
    app_proxy_node(state, app_id, String::new(), request).await
}

async fn app_proxy_node_path(
    State(state): State<ApiState>,
    Path((app_id, path)): Path<(String, String)>,
    request: Request,
) -> Response {
    app_proxy_node(state, app_id, path, request).await
}

async fn app_proxy_node(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
) -> Response {
    if is_websocket_request(&request) {
        let upgrade = match take_websocket_upgrade(&state, &mut request).await {
            Ok(Some(upgrade)) => upgrade,
            Ok(None) => unreachable!("WebSocket request lost its upgrade headers"),
            Err(response) => return response,
        };
        return app_proxy_node_websocket(state, app_id, path, request, upgrade).await;
    }
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if !valid_proxy_method(request.method()) {
        return ApiErrorResponse::new(StatusCode::METHOD_NOT_ALLOWED, "method is not supported")
            .into_response();
    }
    if proxy_headers_exceed_limits(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    if proxy_content_length_exceeds_limit(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds proxy limit",
        )
        .into_response();
    }
    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    // The peer provider receives only a normalized request. HomeKhelper browser credentials are
    // stripped; the provider must authenticate its own node ticket before contacting an app.
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/node-proxy/apps/", &app_id, "", &path)
    {
        return error.into_response();
    }
    let (parts, body) = request.into_parts();
    let request = Request::from_parts(
        parts,
        Body::new(http_body_util::Limited::new(
            body,
            MAX_PROXY_REQUEST_BODY_BYTES,
        )),
    );
    let request = match buffer_proxy_request_body(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.proxy_node_request(&app_id, request),
    )
    .await
    {
        Ok(Ok(response)) if !proxy_headers_exceed_limits(response.headers()) => response,
        Ok(Ok(_)) => ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "upstream response headers exceed proxy limits",
        )
        .into_response(),
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %error, "node application proxy provider failed");
            ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "node proxy provider failed")
                .into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::GATEWAY_TIMEOUT, "node proxy timed out")
            .into_response(),
    }
}

async fn buffer_proxy_request_body(request: Request) -> Result<Request, Response> {
    let permit = tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        Arc::clone(&PROXY_BODY_BUFFER_SLOTS).acquire_owned(),
    )
    .await
    .map_err(|_| {
        ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "proxy body buffer is busy")
            .into_response()
    })?
    .map_err(|_| {
        ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy body buffer is unavailable",
        )
        .into_response()
    })?;
    let (mut parts, body) = request.into_parts();
    let body = tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        axum::body::to_bytes(body, MAX_PROXY_REQUEST_BODY_BYTES),
    )
    .await
    .map_err(|_| {
        ApiErrorResponse::new(
            StatusCode::REQUEST_TIMEOUT,
            "request body buffering timed out",
        )
        .into_response()
    })?
    .map_err(|_| {
        ApiErrorResponse::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds proxy limit",
        )
        .into_response()
    })?;
    let digest = hex::encode(sha2::Sha256::digest(&body));
    parts.extensions.insert(ProxyRequestBodySha256 {
        digest,
        _permit: Arc::new(permit),
    });
    Ok(Request::from_parts(parts, Body::from(body)))
}

fn is_websocket_request(request: &Request) -> bool {
    request
        .headers()
        .get(axum::http::header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

async fn take_websocket_upgrade(
    state: &ApiState,
    request: &mut Request,
) -> Result<Option<WebSocketUpgrade>, Response> {
    if !is_websocket_request(request) {
        return Ok(None);
    }
    let (mut parts, body) = std::mem::replace(request, Request::new(Body::empty())).into_parts();
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, state).await {
        Ok(upgrade) => upgrade,
        Err(rejection) => return Err(rejection.into_response()),
    };
    *request = Request::from_parts(parts, body);
    Ok(Some(upgrade))
}

async fn app_proxy_browser_websocket(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
    upgrade: WebSocketUpgrade,
) -> Response {
    let upgrade = upgrade
        .max_message_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES)
        .max_frame_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES);
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if !valid_same_origin(&state, request.headers()) {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "same-origin WebSocket required")
            .into_response();
    }
    if proxy_headers_exceed_limits(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    if request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION)
    {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "browser session cookie required")
            .into_response();
    }
    if let Err(error) = browser_session_cookie(request.headers()) {
        return error.into_response();
    }
    let resource = format!("app:{app_id}");
    let subject =
        match authorize_with_csrf(&state, request.headers(), &resource, "app.open", false).await {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    let policy_context =
        TrustedPolicyContext::from_verified(trusted_policy_context(request.headers()));
    let protocols = upgrade
        .requested_protocols()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect::<Vec<_>>();
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/apps/", &app_id, "/proxy", &path)
    {
        return error.into_response();
    }
    let prepared = match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.prepare_browser_websocket(&app_id, subject, policy_context, request, protocols),
    )
    .await
    {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %format!("{error:#}"), "application WebSocket proxy preparation failed");
            return ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "application WebSocket unavailable",
            )
            .into_response();
        }
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::GATEWAY_TIMEOUT,
                "application WebSocket timed out",
            )
            .into_response();
        }
    };
    let Some(protocol) = prepared.selected_protocol().map(str::to_owned) else {
        return upgrade.on_upgrade(|socket| prepared.bridge(socket));
    };
    match HeaderValue::from_str(&protocol) {
        Ok(protocol) => {
            let mut upgrade = upgrade;
            upgrade.set_selected_protocol(protocol);
            upgrade.on_upgrade(|socket| prepared.bridge(socket))
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "invalid upstream WebSocket protocol",
        )
        .into_response(),
    }
}

async fn app_proxy_node_websocket(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
    upgrade: WebSocketUpgrade,
) -> Response {
    let upgrade = upgrade
        .max_message_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES)
        .max_frame_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES);
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if proxy_headers_exceed_limits(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    let protocols = upgrade
        .requested_protocols()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect::<Vec<_>>();
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/node-proxy/apps/", &app_id, "", &path)
    {
        return error.into_response();
    }
    let prepared = match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.prepare_node_websocket(&app_id, request, protocols),
    )
    .await
    {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %format!("{error:#}"), "node WebSocket proxy preparation failed");
            return ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "node WebSocket unavailable")
                .into_response();
        }
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::GATEWAY_TIMEOUT, "node WebSocket timed out")
                .into_response();
        }
    };
    if let Some(protocol) = prepared.selected_protocol() {
        let Ok(protocol) = HeaderValue::from_str(protocol) else {
            return ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket protocol",
            )
            .into_response();
        };
        let mut upgrade = upgrade;
        upgrade.set_selected_protocol(protocol);
        upgrade.on_upgrade(|socket| prepared.bridge(socket))
    } else {
        upgrade.on_upgrade(|socket| prepared.bridge(socket))
    }
}

fn valid_same_origin(state: &ApiState, headers: &HeaderMap) -> bool {
    if headers.get_all(axum::http::header::ORIGIN).iter().count() != 1
        || headers.get_all(axum::http::header::HOST).iter().count() != 1
    {
        return false;
    }
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Ok(origin) = url::Url::parse(origin) else {
        return false;
    };
    let expected_scheme = if state.secure_cookies {
        "https"
    } else {
        "http"
    };
    let Ok(expected) = url::Url::parse(&format!("{expected_scheme}://{host}")) else {
        return false;
    };
    origin.scheme() == expected_scheme
        && origin.origin().ascii_serialization() == expected.origin().ascii_serialization()
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.path() == "/"
        && origin.query().is_none()
        && origin.fragment().is_none()
}

fn valid_proxy_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 128
        && app_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_proxy_path(path: &str) -> bool {
    path.len() <= 4096
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.bytes().any(|byte| byte.is_ascii_control())
        && path
            .split('/')
            .all(|segment| segment != "." && segment != "..")
}

fn valid_proxy_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    )
}

fn is_safe_proxy_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn proxy_headers_exceed_limits(headers: &HeaderMap) -> bool {
    headers.iter().count() > MAX_PROXY_HEADER_COUNT
        || headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
            .sum::<usize>()
            > MAX_PROXY_HEADER_BYTES
}

fn proxy_content_length_exceeds_limit(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > MAX_PROXY_REQUEST_BODY_BYTES)
}

fn strip_homekhelper_credentials(headers: &mut HeaderMap) {
    headers.remove("x-csrf-token");
    let Some(cookie) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
    else {
        headers.remove(axum::http::header::COOKIE);
        return;
    };
    let remaining = cookie
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.starts_with("homekhelper_session="))
        .collect::<Vec<_>>();
    if remaining.is_empty() {
        headers.remove(axum::http::header::COOKIE);
    } else if let Ok(value) = HeaderValue::from_str(&remaining.join("; ")) {
        headers.insert(axum::http::header::COOKIE, value);
    } else {
        headers.remove(axum::http::header::COOKIE);
    }
}

fn prepare_proxy_request(
    request: &mut Request,
    prefix: &str,
    app_id: &str,
    suffix: &str,
    path: &str,
) -> Result<(), ApiErrorResponse> {
    let uri = request.uri();
    let query = uri
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    let expected_prefix = format!("{prefix}{app_id}{suffix}");
    if !uri.path().starts_with(&expected_prefix) {
        return Err(ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "invalid proxy route",
        ));
    }
    let target_path = if path.is_empty() {
        "/".to_owned()
    } else {
        format!("/{path}")
    };
    *request.uri_mut() = format!("{target_path}{query}")
        .parse()
        .map_err(|_| ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid proxy target"))?;
    Ok(())
}

pub fn router(state: ApiState) -> Router {
    let external_tls = state.secure_cookies;
    Router::new()
        .route("/", get(web_index))
        .route("/favicon.ico", get(favicon))
        .route("/favicon.svg", get(favicon_svg))
        .route("/app.js", get(web_js))
        .route("/style.css", get(web_css))
        .route("/api/v1/health", get(health))
        .route("/api/v1/auth/status", get(authentication_status))
        .route("/api/v1/auth/bootstrap", post(bootstrap))
        .route("/api/v1/auth/login", post(login))
        .route(
            "/api/v1/auth/recovery/challenge",
            post(begin_browser_recovery),
        )
        .route("/api/v1/auth/recovery/password", post(recover_password))
        .route(
            "/api/v1/auth/passkeys/register/start",
            post(passkey_registration_start),
        )
        .route(
            "/api/v1/auth/passkeys/register/finish",
            post(passkey_registration_finish),
        )
        .route(
            "/api/v1/auth/passkeys/login/start",
            post(passkey_login_start),
        )
        .route(
            "/api/v1/auth/passkeys/login/finish",
            post(passkey_login_finish),
        )
        .route("/api/v1/auth/passkeys", get(passkeys))
        .route("/api/v1/auth/passkeys/{id}", delete(delete_passkey))
        .route("/api/v1/auth/oidc/providers", get(oidc_providers))
        .route("/api/v1/auth/oidc/{provider_id}/start", get(oidc_start))
        .route(
            "/api/v1/auth/oidc/{provider_id}/callback",
            get(oidc_callback),
        )
        // The authorization-server endpoints are deliberately outside `/api/v1/auth/oidc`:
        // that namespace is HomeKhelper as an OIDC relying party.
        .route(
            "/.well-known/openid-configuration",
            get(oidc_provider_discovery),
        )
        .route("/.well-known/jwks.json", get(oidc_provider_jwks))
        .route("/oidc/authorize", get(oidc_provider_authorize))
        .route("/oidc/token", post(oidc_provider_token))
        .route(
            "/api/v1/oidc/provider/clients",
            get(oidc_provider_clients).post(register_oidc_provider_client),
        )
        .route(
            "/api/v1/oidc/provider/clients/{client_id}",
            delete(delete_oidc_provider_client),
        )
        .route(
            "/api/v1/oidc/provider/consents",
            get(list_oidc_provider_consents).post(grant_oidc_provider_consent),
        )
        .route(
            "/api/v1/oidc/provider/consents/{client_id}",
            delete(revoke_oidc_provider_consent),
        )
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/password", post(change_own_password))
        .route("/api/v1/auth/tokens", post(create_api_token))
        .route(
            "/api/v1/auth/host-access-token",
            post(create_host_access_token).delete(revoke_host_access_token),
        )
        .route(
            "/api/v1/auth/host-access-token/challenge",
            post(create_host_access_challenge),
        )
        .route(
            "/api/v1/auth/container-device-grant/challenge",
            post(create_container_device_grant_challenge),
        )
        .route(
            "/api/v1/auth/container-device-grant",
            post(finish_container_device_grant),
        )
        .route(
            "/api/v1/auth/tokens/current",
            delete(revoke_current_api_token),
        )
        .route(
            "/api/v1/ui/preferences",
            get(get_ui_preferences).put(put_ui_preferences),
        )
        .route(
            "/api/v1/server/settings/host-access",
            get(get_host_access_policy).put(put_host_access_policy),
        )
        .route(
            "/api/v1/themes/global",
            get(global_themes).post(import_global_theme),
        )
        .route("/api/v1/auth/session", get(browser_session))
        .route("/api/v1/users", get(users).post(create_user))
        .route(
            "/api/v1/users/{username}",
            patch(update_user).delete(delete_user),
        )
        .route("/api/v1/users/{username}/groups", put(set_user_groups))
        .route("/api/v1/groups", get(groups).post(create_group))
        .route(
            "/api/v1/groups/{group}",
            patch(update_group).delete(delete_group),
        )
        .route("/api/v1/groups/{group}/members", post(set_membership))
        .route("/api/v1/policy/rules", get(acl_rules).post(upsert_acl_rule))
        .route(
            "/api/v1/policy/rules/{id}",
            put(replace_acl_rule).delete(delete_acl_rule),
        )
        .route("/api/v1/plugins", get(plugins))
        .route(
            "/api/v1/generations/jobs",
            get(generation_jobs).post(create_generation_job),
        )
        .route(
            "/api/v1/generations/core-release/available",
            get(available_core_releases),
        )
        .route(
            "/api/v1/generations/core-release/refresh",
            post(refresh_core_release),
        )
        .route(
            "/api/v1/generations/core-release/prepare",
            post(prepare_core_release),
        )
        .route(
            "/api/v1/generations/plugin-builder",
            get(plugin_builder_status),
        )
        .route(
            "/api/v1/generations/plugins/catalog",
            get(plugin_catalog),
        )
        .route(
            "/api/v1/generations/plugins/install",
            post(install_plugin_from_builder),
        )
        .route(
            "/api/v1/generations/plugins/remove",
            post(remove_plugin_from_builder),
        )
        .route(
            "/api/v1/generations/jobs/{id}/artifact",
            put(stage_generation_artifact)
                // This exception is deliberately local: a release daemon may itself be larger
                // than the normal JSON limit. The decoded payload is still bounded below.
                .layer(DefaultBodyLimit::max(MAX_GENERATION_REQUEST_BODY_BYTES)),
        )
        .route(
            "/api/v1/generations/jobs/{id}/start",
            post(start_generation_job),
        )
        .route("/api/v1/plugins/external", get(external_plugins))
        .route(
            "/api/v1/plugins/{plugin_id}/enabled",
            put(set_external_plugin_enabled),
        )
        .route("/api/v1/plugins/status", get(plugin_statuses))
        .route(
            "/api/v1/plugins/{plugin_id}/operations",
            get(plugin_operations),
        )
        .route(
            "/api/v1/plugins/{plugin_id}/operations/{operation_id}",
            post(plugin_invoke),
        )
        .route("/api/v1/ui/contributions", get(plugin_ui))
        .route(
            "/api/v1/apps/catalog/{app_id}/volumes/{volume_name}/retire",
            post(retire_catalog_volume),
        )
        .route("/api/v1/apps/{app_id}/open", post(app_open))
        .route("/api/v1/openvscode/sessions", post(start_openvscode))
        .route("/api/v1/openvscode/status", get(openvscode_status))
        .route(
            "/api/v1/openvscode/sessions/{id}/launch",
            post(relaunch_openvscode),
        )
        .route("/api/v1/openvscode/sessions/{id}", delete(stop_openvscode))
        .route(
            "/api/v1/openvscode/sessions/{id}/commit",
            post(commit_openvscode),
        )
        .route("/api/v1/apps/{app_id}/redeem", post(redeem_app_open))
        .route("/api/v1/nodes/power/handoff", post(remote_power_handoff))
        .route(
            "/api/v1/nodes/identity-mappings",
            post(create_node_identity_mapping),
        )
        .route(
            "/api/v1/nodes/identity-mappings/{issuer_node_id}/{source_subject_id}",
            delete(delete_node_identity_mapping),
        )
        .route(
            "/api/v1/apps/{app_id}/proxy",
            any(app_proxy_browser_root),
        )
        .route(
            "/api/v1/apps/{app_id}/proxy/{*path}",
            any(app_proxy_browser_path),
        )
        .route(
            "/api/v1/node-proxy/apps/{app_id}",
            any(app_proxy_node_root),
        )
        .route(
            "/api/v1/node-proxy/apps/{app_id}/{*path}",
            any(app_proxy_node_path),
        )
        .route("/api/v1/performance", get(performance))
        .route("/api/v1/policy/check", post(policy_check))
        .route("/api/v1/audit", get(audit_records))
        .route("/api/v1/events", get(events_ws))
        .route("/assets/ssh/xterm.js", get(ssh_terminal_xterm_js))
        .route("/assets/ssh/xterm.css", get(ssh_terminal_xterm_css))
        .route(
            "/api/v1/ssh/targets",
            get(ssh_terminal_targets).post(save_ssh_terminal_target),
        )
        .route(
            "/api/v1/ssh/targets/{target_id}",
            delete(remove_ssh_terminal_target),
        )
        .route(
            "/api/v1/ssh/targets/{target_id}/terminal",
            get(ssh_terminal_websocket),
        )
        .layer(axum::middleware::map_response(move |response| {
            security_headers(response, external_tls)
        }))
        .layer(axum::middleware::from_fn(api_cache_control))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            trusted_request_context,
        ))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;
    use homekhelper_core::{PolicyEvaluationAuthorityContext, PolicyEvaluationAuthorityGuard};
    use homekhelper_module_files::FilesPlugin;
    use homekhelper_oidc::ReqwestOidcHttpClient;
    use homekhelper_plugin_api::{
        MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES, OperationKind, Plugin, PluginMetadata,
        PluginOperation, PluginTier,
    };
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct HostFilesAuditTestPlugin;

    #[async_trait::async_trait]
    impl Plugin for HostFilesAuditTestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "files.host".into(),
                name: "Host files test".into(),
                version: "0.1.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec!["linux".into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "list".into(),
                title: "List host directory".into(),
                description: "Test host filesystem listing audit.".into(),
                kind: OperationKind::Query,
                capability: "filesystem.host.read".into(),
                input_example: serde_json::json!({"path":"/"}),
            }]
        }

        fn operation_resource(
            &self,
            operation: &str,
            _input: &serde_json::Value,
        ) -> anyhow::Result<String> {
            anyhow::ensure!(operation == "list", "unknown test operation");
            Ok("host-file:/".into())
        }

        async fn invoke(
            &self,
            operation: &str,
            _input: serde_json::Value,
        ) -> anyhow::Result<serde_json::Value> {
            anyhow::ensure!(operation == "list", "unknown test operation");
            Ok(serde_json::json!({"entries":[]}))
        }
    }

    #[tokio::test]
    async fn host_files_listing_requires_session_elevation_and_is_audited() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let administrator = core
            .auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let elevation = core
            .auth
            .issue_host_access_token(administrator.id, &session.token)
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "host-files-audit-allow-read".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("admin".into()),
                resource: "host-file:*".into(),
                action: "filesystem.host.read".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.plugins
            .register(Arc::new(HostFilesAuditTestPlugin))
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let invoke = |headers| {
            plugin_invoke(
                State(ApiState::new(Arc::clone(&core), false, true)),
                headers,
                Path(("files.host".into(), "list".into())),
                Json(serde_json::json!({"path":"/"})),
            )
        };

        let locked = invoke(headers.clone()).await;
        assert_eq!(locked.status(), StatusCode::FORBIDDEN);
        assert!(core.audit.list(100).unwrap().iter().any(|record| {
            record.resource == "host-file:/"
                && record.action == "filesystem.host.read"
                && !record.allowed
        }));

        headers.insert(
            "x-homekhelper-host-access-token",
            HeaderValue::from_str(&elevation.token).unwrap(),
        );
        let response = invoke(headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(core.audit.list(100).unwrap().iter().any(|record| {
            record.resource == "host-file:/"
                && record.action == "filesystem.host.read"
                && record.allowed
                && record.reason == "completed"
        }));
    }

    #[tokio::test]
    async fn own_password_change_requires_csrf_and_current_password_then_revokes_credentials() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "password-owner",
                "Password Owner",
                "current password for owner",
                false,
            )
            .unwrap();
        let session = core
            .auth
            .authenticate_password("password-owner", "current password for owner")
            .unwrap();
        let api_token = core.auth.issue_api_token(user.id).unwrap();
        let state = State(ApiState::new(core.clone(), false, false));
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        let request = || {
            Json(ChangeOwnPasswordRequest {
                current_password: "current password for owner".into(),
                new_password: "replacement password for owner".into(),
            })
        };

        let missing_csrf = change_own_password(state.clone(), headers.clone(), request()).await;
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let wrong_current_password = change_own_password(
            state.clone(),
            headers.clone(),
            Json(ChangeOwnPasswordRequest {
                current_password: "wrong password for owner".into(),
                new_password: "replacement password for owner".into(),
            }),
        )
        .await;
        assert_eq!(wrong_current_password.status(), StatusCode::FORBIDDEN);
        assert!(core.auth.authenticate_session(&session.token).is_ok());

        let changed = change_own_password(state, headers, request()).await;
        assert_eq!(changed.status(), StatusCode::OK);
        let body = to_bytes(changed.into_body(), 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["password_changed"], true);
        assert_eq!(body["sessions_revoked"], true);
        assert!(core.auth.authenticate_session(&session.token).is_err());
        assert!(core.auth.authenticate_api_token(&api_token.token).is_err());
        assert!(
            core.auth
                .authenticate_password("password-owner", "current password for owner")
                .is_err()
        );
        assert!(
            core.auth
                .authenticate_password("password-owner", "replacement password for owner")
                .is_ok()
        );
    }

    #[test]
    fn remote_power_context_uses_mapped_local_uuid_not_source_username() {
        let core = Core::new(StateStore::open(":memory:").unwrap());
        let user = core
            .auth
            .create_user(
                "local-operator",
                "Local Operator",
                "local-operator-password-long-enough",
                false,
            )
            .unwrap();
        let subject = mapped_remote_power_subject(&core, "different-source-name", user.id).unwrap();
        assert_eq!(subject.id, user.id);
        assert_eq!(subject.username, "local-operator");
        assert!(
            mapped_remote_power_subject(&core, "local-operator", uuid::Uuid::new_v4(),).is_err(),
            "a matching username cannot substitute for a missing UUID mapping"
        );

        core.auth
            .update_user(
                "local-operator",
                UserUpdate {
                    enabled: Some(false),
                    ..UserUpdate::default()
                },
            )
            .unwrap();
        assert!(mapped_remote_power_subject(&core, "different-source-name", user.id).is_err());
    }

    #[tokio::test]
    async fn remote_power_handoff_api_checks_local_acls_audits_and_calls_only_mock_power() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "local-power-operator",
                "Local Power Operator",
                "local-power-operator-password-long-enough",
                false,
            )
            .unwrap();
        for (id, resource) in [
            ("remote-node-power", "node:node-b"),
            ("remote-host-power", "host:power"),
        ] {
            core.policy
                .upsert_rule(&AclRule {
                    id: id.into(),
                    priority: 100,
                    subject: homekhelper_core::AclSubject::User(user.username.clone()),
                    resource: resource.into(),
                    action: "power.reboot".into(),
                    effect: homekhelper_core::AclEffect::Allow,
                })
                .unwrap();
        }
        let source_key = SigningKey::from_bytes(&[141; 32]);
        let node_plugin = Arc::new(RemotePowerHandoffTestPlugin {
            local_user_id: user.id,
            trusted_issuer: homekhelper_module_nodes::NodePeer {
                node_id: "node-a".into(),
                identity_public_key: hex::encode(source_key.verifying_key().to_bytes()),
                revoked: false,
            },
            consumed: AtomicBool::new(false),
        });
        let power_plugin = Arc::new(MockSystemPowerPlugin {
            invocations: AtomicUsize::new(0),
        });
        core.plugins.register(node_plugin).await.unwrap();
        core.plugins.register(power_plugin.clone()).await.unwrap();

        let request_id = uuid::Uuid::new_v4();
        let handoff = signed_test_remote_power_handoff(&source_key, user.id, request_id);
        let state = State(ApiState::new(Arc::clone(&core), false, true));
        let response = remote_power_handoff(
            state.clone(),
            Json(serde_json::to_value(handoff.clone()).unwrap()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["scheduled"], "reboot");
        assert_eq!(payload["node_id"], "node-b");
        assert_eq!(payload["request_id"], request_id.to_string());
        assert_eq!(power_plugin.invocations.load(Ordering::SeqCst), 1);

        let replay =
            remote_power_handoff(state, Json(serde_json::to_value(handoff).unwrap())).await;
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            power_plugin.invocations.load(Ordering::SeqCst),
            1,
            "replay must not reach the power provider"
        );

        let audit = core.audit.list(20).unwrap();
        assert!(audit.iter().any(|record| {
            record.subject == user.username
                && record.resource == "node:node-b"
                && record.action == "power.reboot"
                && record.allowed
                && record.reason.contains(&request_id.to_string())
        }));
        assert!(audit.iter().any(|record| {
            record.subject == user.username
                && record.resource == "node:node-b"
                && record.action == "power.reboot"
                && !record.allowed
                && record.reason.contains("replayed")
        }));
    }

    #[tokio::test]
    async fn remote_power_handoff_uses_https_transport_and_api_with_peer_key_and_acl_checks() {
        use homekhelper_module_nodes::NodeTransport;
        use tokio_rustls::TlsAcceptor;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_root = std::env::temp_dir().join(format!(
            "homekhelper-remote-power-tls-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tls_root).unwrap();
        let certificate_pem = tls_root.join("localhost-ca.pem");
        let certificate_der = tls_root.join("localhost-cert.der");
        let private_key_pem = tls_root.join("localhost-key.pem");
        let private_key_der = tls_root.join("localhost-key.der");
        assert!(
            std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                    "-addext",
                    "basicConstraints=critical,CA:FALSE",
                    "-addext",
                    "extendedKeyUsage=serverAuth",
                    "-keyout",
                ])
                .arg(&private_key_pem)
                .arg("-out")
                .arg(&certificate_pem)
                .status()
                .unwrap()
                .success(),
            "openssl is required for the loopback TLS fixture"
        );
        assert!(
            std::process::Command::new("openssl")
                .args(["x509", "-in"])
                .arg(&certificate_pem)
                .args(["-outform", "DER", "-out"])
                .arg(&certificate_der)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            std::process::Command::new("openssl")
                .args(["pkcs8", "-topk8", "-nocrypt", "-in"])
                .arg(&private_key_pem)
                .args(["-outform", "DER", "-out"])
                .arg(&private_key_der)
                .status()
                .unwrap()
                .success()
        );

        let source_key = SigningKey::from_bytes(&[151; 32]);
        let local_subject_id = uuid::Uuid::new_v4();
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "loopback-power-operator",
                "Loopback Power Operator",
                "loopback-power-operator-password-long-enough",
                false,
            )
            .unwrap();
        for (id, resource) in [
            ("loopback-node-power", "node:node-b"),
            ("loopback-host-power", "host:power"),
        ] {
            core.policy
                .upsert_rule(&AclRule {
                    id: id.into(),
                    priority: 100,
                    subject: homekhelper_core::AclSubject::User(user.username.clone()),
                    resource: resource.into(),
                    action: "power.reboot".into(),
                    effect: homekhelper_core::AclEffect::Allow,
                })
                .unwrap();
        }
        let node_plugin = Arc::new(RemotePowerHandoffTestPlugin {
            local_user_id: user.id,
            trusted_issuer: homekhelper_module_nodes::NodePeer {
                node_id: "node-a".into(),
                identity_public_key: hex::encode(source_key.verifying_key().to_bytes()),
                revoked: false,
            },
            consumed: AtomicBool::new(false),
        });
        let power_plugin = Arc::new(MockSystemPowerPlugin {
            invocations: AtomicUsize::new(0),
        });
        core.plugins.register(node_plugin).await.unwrap();
        core.plugins.register(power_plugin.clone()).await.unwrap();

        let certificate =
            rustls::pki_types::CertificateDer::from(std::fs::read(&certificate_der).unwrap());
        let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(std::fs::read(&private_key_der).unwrap()),
        );
        let server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = router(ApiState::new(Arc::clone(&core), false, true));
        let server = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(socket).await else {
                        return;
                    };
                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
        let endpoint = url::Url::parse(&format!("https://{address}/")).unwrap();
        let transport = homekhelper_module_nodes::HttpsNodeTransport::new_with_custom_ca(Some(
            &certificate_pem,
        ))
        .unwrap();
        let make_handoff = |key: &SigningKey| {
            signed_test_remote_power_handoff(key, local_subject_id, uuid::Uuid::new_v4())
        };

        let successful_handoff = make_handoff(&source_key);
        let result = transport
            .deliver_remote_power_handoff(&endpoint, successful_handoff.clone())
            .await
            .unwrap();
        assert_eq!(result["scheduled"], "reboot");
        assert_eq!(result["node_id"], "node-b");
        assert_eq!(power_plugin.invocations.load(Ordering::SeqCst), 1);

        assert!(
            homekhelper_module_nodes::HttpsNodeTransport::new()
                .unwrap()
                .deliver_remote_power_handoff(&endpoint, make_handoff(&source_key))
                .await
                .is_err(),
            "TLS server certificate must be rooted in the configured peer CA"
        );

        let untrusted_key = SigningKey::from_bytes(&[152; 32]);
        assert!(
            transport
                .deliver_remote_power_handoff(&endpoint, make_handoff(&untrusted_key))
                .await
                .is_err(),
            "the enrolled source node key must sign the authorization"
        );

        assert!(
            transport
                .deliver_remote_power_handoff(&endpoint, successful_handoff)
                .await
                .is_err(),
            "the already-consumed request must be rejected as a replay"
        );

        core.policy.remove_rule("loopback-node-power").unwrap();
        assert!(
            transport
                .deliver_remote_power_handoff(&endpoint, make_handoff(&source_key))
                .await
                .is_err(),
            "the target node ACL must be checked locally"
        );
        core.policy.remove_rule("loopback-host-power").unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "loopback-node-power-restored".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: "node:node-b".into(),
                action: "power.reboot".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        assert!(
            transport
                .deliver_remote_power_handoff(&endpoint, make_handoff(&source_key))
                .await
                .is_err(),
            "the target host power ACL must also be checked locally"
        );
        assert_eq!(
            power_plugin.invocations.load(Ordering::SeqCst),
            1,
            "denials, untrusted keys, and replay must never invoke real host power"
        );

        server.abort();
        let _ = core.plugins.shutdown().await;
        std::fs::remove_dir_all(tls_root).unwrap();
    }

    fn signed_test_remote_power_handoff(
        source_key: &SigningKey,
        source_subject_id: uuid::Uuid,
        request_id: uuid::Uuid,
    ) -> homekhelper_module_nodes::RemotePowerAuthorizationHandoff {
        use ed25519_dalek::Signer;

        let issued_at_unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut handoff = homekhelper_module_nodes::RemotePowerAuthorizationHandoff {
            version: 1,
            issuer_node_id: "node-a".into(),
            audience_node_id: "node-b".into(),
            subject_id: source_subject_id.to_string(),
            subject_username: "source-account-name".into(),
            resource: "node:node-b".into(),
            action: "power.reboot".into(),
            confirmation: "REBOOT NODE node-b".into(),
            request_id: request_id.to_string(),
            issued_at_unix_seconds,
            expires_at_unix_seconds: issued_at_unix_seconds + 30,
            nonce: hex::encode(uuid::Uuid::new_v4().as_bytes()).repeat(2),
            signature: String::new(),
        };
        handoff.signature = hex::encode(
            source_key
                .sign(&homekhelper_module_nodes::remote_power_handoff_signing_bytes(&handoff))
                .to_bytes(),
        );
        handoff
    }

    #[derive(Default)]
    struct StaticInvocationAuthorizer {
        results: BTreeMap<(String, String), bool>,
        calls: Mutex<Vec<(String, String)>>,
    }

    struct SchedulerOptInFixture {
        plugin_id: &'static str,
        operation_id: &'static str,
        opted_in: bool,
    }

    #[async_trait]
    impl Plugin for SchedulerOptInFixture {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: self.plugin_id.into(),
                name: "Scheduler fixture".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: self.operation_id.into(),
                title: "Scheduled fixture operation".into(),
                description: "Test only".into(),
                kind: OperationKind::Command,
                capability: if self.plugin_id == "network.external-exposure" {
                    "network.exposure.apply".into()
                } else {
                    "scheduler.test.run".into()
                },
                input_example: serde_json::json!({}),
            }]
        }

        fn allows_scheduled_operation(&self, operation: &str) -> bool {
            self.opted_in && operation == self.operation_id
        }

        async fn invoke(
            &self,
            _operation: &str,
            _input: serde_json::Value,
        ) -> anyhow::Result<serde_json::Value> {
            Ok(serde_json::json!({"ok": true}))
        }
    }

    fn scheduler_authorizer(core: Arc<Core>, subject: Subject) -> ApiInvocationAuthorizer {
        ApiInvocationAuthorizer { core, subject }
    }

    fn scheduler_request(
        plugin_id: &str,
        operation_id: &str,
        run_at_unix: u64,
    ) -> PluginOperationScheduleRequest {
        PluginOperationScheduleRequest {
            plugin_id: plugin_id.into(),
            operation_id: operation_id.into(),
            input: serde_json::json!({}),
            run_at_unix,
        }
    }

    #[tokio::test]
    async fn scheduled_operation_creation_is_acl_bounded_opt_in_and_owner_scoped() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let owner = core
            .auth
            .create_user(
                "schedule-owner",
                "Schedule Owner",
                "owner password long enough",
                false,
            )
            .unwrap();
        let other = core
            .auth
            .create_user(
                "schedule-other",
                "Schedule Other",
                "other password long enough",
                false,
            )
            .unwrap();
        core.plugins
            .register(Arc::new(SchedulerOptInFixture {
                plugin_id: "scheduler.test",
                operation_id: "run",
                opted_in: true,
            }))
            .await
            .unwrap();
        core.plugins
            .register(Arc::new(SchedulerOptInFixture {
                plugin_id: "scheduler.unlisted",
                operation_id: "run",
                opted_in: false,
            }))
            .await
            .unwrap();
        core.plugins
            .register(Arc::new(SchedulerOptInFixture {
                plugin_id: "network.external-exposure",
                operation_id: "enable_pcp_auto_renew",
                opted_in: true,
            }))
            .await
            .unwrap();
        let owner_subject = Subject {
            id: owner.id,
            username: owner.username.clone(),
            groups: owner.groups.clone(),
            roles: owner.roles.clone(),
            capabilities: owner.capabilities.clone(),
        };
        let owner_api = scheduler_authorizer(core.clone(), owner_subject.clone());
        let other_api = scheduler_authorizer(
            core.clone(),
            Subject {
                id: other.id,
                username: other.username.clone(),
                groups: other.groups.clone(),
                roles: other.roles.clone(),
                capabilities: other.capabilities.clone(),
            },
        );
        let allow_rule = AclRule {
            id: "scheduler-test-allow".into(),
            priority: 10,
            subject: homekhelper_core::AclSubject::User(owner.username.clone()),
            resource: "plugin:scheduler.test".into(),
            action: "scheduler.test.run".into(),
            effect: homekhelper_core::AclEffect::Allow,
        };
        let deny_rule = AclRule {
            id: "scheduler-test-deny".into(),
            priority: 20,
            subject: homekhelper_core::AclSubject::User(owner.username.clone()),
            resource: "plugin:scheduler.test".into(),
            action: "scheduler.test.run".into(),
            effect: homekhelper_core::AclEffect::Deny,
        };
        core.policy.upsert_rule(&allow_rule).unwrap();
        core.policy.upsert_rule(&deny_rule).unwrap();
        let future = scheduler_now_unix() + 60;

        assert!(
            owner_api
                .schedule_plugin_operation(scheduler_request("scheduler.test", "run", future))
                .await
                .is_err()
        );
        assert!(core.scheduler.jobs().unwrap().is_empty());
        assert!(core.audit.list(50).unwrap().iter().any(|record| {
            record.subject == owner.username
                && record.action == "scheduler.schedule"
                && !record.allowed
        }));

        core.policy.remove_rule(&deny_rule.id).unwrap();
        assert!(
            owner_api
                .schedule_plugin_operation(scheduler_request("scheduler.unlisted", "run", future))
                .await
                .is_err()
        );
        assert!(
            owner_api
                .schedule_plugin_operation(scheduler_request(
                    "network.external-exposure",
                    "enable_pcp_auto_renew",
                    future,
                ))
                .await
                .is_err()
        );
        assert!(
            owner_api
                .schedule_plugin_operation(scheduler_request(
                    "scheduler.test",
                    "run",
                    scheduler_now_unix() - 1
                ))
                .await
                .is_err()
        );
        assert!(
            owner_api
                .schedule_plugin_operation(scheduler_request(
                    "scheduler.test",
                    "run",
                    scheduler_now_unix() + MAX_SCHEDULE_AHEAD_SECONDS + 1,
                ))
                .await
                .is_err()
        );
        let mut oversized_input = scheduler_request("scheduler.test", "run", future);
        oversized_input.input = serde_json::json!({
            "value": "x".repeat(MAX_SCHEDULED_OPERATION_INPUT_BYTES + 1)
        });
        assert!(
            owner_api
                .schedule_plugin_operation(oversized_input)
                .await
                .is_err()
        );
        assert!(core.scheduler.jobs().unwrap().is_empty());

        let job_id = owner_api
            .schedule_plugin_operation(scheduler_request("scheduler.test", "run", future))
            .await
            .unwrap();
        assert_eq!(
            owner_api
                .scheduled_plugin_operation_status(&job_id)
                .await
                .unwrap(),
            Some(ScheduledPluginOperationStatus::Pending)
        );
        assert!(
            other_api
                .scheduled_plugin_operation_status(&job_id)
                .await
                .is_err()
        );
        assert!(
            other_api
                .cancel_scheduled_plugin_operation(&job_id)
                .await
                .is_err()
        );
        assert_eq!(core.scheduler.jobs().unwrap().len(), 1);
        assert!(core.audit.list(50).unwrap().iter().any(|record| {
            record.subject == owner.username
                && record.action == "scheduler.schedule.result"
                && record.allowed
        }));
        let claimed = core.scheduler.claim_due(future).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, job_id);
        assert!(core.scheduler.claim_due(future).unwrap().is_empty());
        assert_eq!(
            owner_api
                .scheduled_plugin_operation_status(&job_id)
                .await
                .unwrap(),
            Some(ScheduledPluginOperationStatus::Running)
        );
        core.scheduler
            .finish(&job_id, ScheduledJobStatus::Succeeded, future + 1)
            .unwrap();
        assert_eq!(
            owner_api
                .scheduled_plugin_operation_status(&job_id)
                .await
                .unwrap(),
            Some(ScheduledPluginOperationStatus::Succeeded)
        );
        assert_eq!(
            owner_api
                .scheduled_plugin_operation_status("missing-job")
                .await
                .unwrap(),
            None
        );
        core.plugins.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn scheduled_job_mutations_fail_closed_when_intent_audit_fails() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        let owner = core
            .auth
            .create_user(
                "audit-owner",
                "Audit Owner",
                "owner password long enough",
                false,
            )
            .unwrap();
        core.plugins
            .register(Arc::new(SchedulerOptInFixture {
                plugin_id: "scheduler.test",
                operation_id: "run",
                opted_in: true,
            }))
            .await
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "scheduler-audit-allow".into(),
                priority: 10,
                subject: homekhelper_core::AclSubject::User(owner.username.clone()),
                resource: "plugin:scheduler.test".into(),
                action: "scheduler.test.run".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let authorizer = scheduler_authorizer(
            core.clone(),
            Subject {
                id: owner.id,
                username: owner.username.clone(),
                groups: owner.groups.clone(),
                roles: owner.roles.clone(),
                capabilities: owner.capabilities.clone(),
            },
        );
        store
            .transaction(|transaction| {
                transaction.execute_batch(
                    "CREATE TRIGGER reject_audit_writes BEFORE INSERT ON kv \
                     WHEN NEW.namespace = 'audit.records' \
                     BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
                )?;
                Ok(())
            })
            .unwrap();

        assert!(
            authorizer
                .schedule_plugin_operation(scheduler_request(
                    "scheduler.test",
                    "run",
                    scheduler_now_unix() + 60,
                ))
                .await
                .is_err()
        );
        assert!(core.scheduler.jobs().unwrap().is_empty());

        let id = uuid::Uuid::new_v4().to_string();
        core.scheduler
            .schedule(ScheduledJob::pending(
                id.clone(),
                owner.id.to_string(),
                scheduler_now_unix() + 60,
                serde_json::to_value(ScheduledPluginOperation {
                    version: ScheduledPluginOperation::VERSION,
                    plugin_id: "scheduler.test".into(),
                    operation_id: "run".into(),
                    resource: "plugin:scheduler.test".into(),
                    capability: "scheduler.test.run".into(),
                    input: serde_json::json!({}),
                })
                .unwrap(),
            ))
            .unwrap();
        assert!(
            authorizer
                .cancel_scheduled_plugin_operation(&id)
                .await
                .is_err()
        );
        assert_eq!(core.scheduler.jobs().unwrap().len(), 1);
        core.plugins.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn directory_display_name_edits_require_admin_csrf_and_are_audited() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user("member", "Member", "member password is long enough", false)
            .unwrap();
        core.auth.create_group("family", "Family").unwrap();
        let administrator = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let member = core
            .auth
            .authenticate_password("member", "member password is long enough")
            .unwrap();
        let headers_for = |session: &homekhelper_auth::Session, csrf: bool| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
            );
            if csrf {
                headers.insert(
                    "x-csrf-token",
                    HeaderValue::from_str(&session.csrf_token).unwrap(),
                );
            }
            headers
        };
        let state = State(ApiState::new(core.clone(), false, true));

        let missing_csrf = update_group(
            state.clone(),
            headers_for(&administrator, false),
            Path("family".into()),
            Json(UpdateGroupRequest {
                display_name: "Household".into(),
                icon: None,
                color: None,
                photo_data_url: None,
            }),
        )
        .await;
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

        let member_denied = update_user(
            state.clone(),
            headers_for(&member, true),
            Path("member".into()),
            Json(UpdateUserRequest {
                display_name: Some("Member Changed".into()),
                enabled: None,
                password: None,
                administrator: None,
            }),
        )
        .await;
        assert_eq!(member_denied.status(), StatusCode::FORBIDDEN);

        let group_response = update_group(
            state.clone(),
            headers_for(&administrator, true),
            Path("family".into()),
            Json(UpdateGroupRequest {
                display_name: "Household".into(),
                icon: None,
                color: None,
                photo_data_url: None,
            }),
        )
        .await;
        assert_eq!(group_response.status(), StatusCode::OK);
        let group_body = to_bytes(group_response.into_body(), 4096).await.unwrap();
        let group: homekhelper_auth::GroupRecord = serde_json::from_slice(&group_body).unwrap();
        assert_eq!(group.name, "family");
        assert_eq!(group.display_name, "Household");

        let user_response = update_user(
            state,
            headers_for(&administrator, true),
            Path("member".into()),
            Json(UpdateUserRequest {
                display_name: Some("Member Changed".into()),
                enabled: None,
                password: None,
                administrator: None,
            }),
        )
        .await;
        assert_eq!(user_response.status(), StatusCode::OK);
        let user_body = to_bytes(user_response.into_body(), 4096).await.unwrap();
        let user: homekhelper_auth::UserRecord = serde_json::from_slice(&user_body).unwrap();
        assert_eq!(user.username, "member");
        assert_eq!(user.display_name, "Member Changed");

        let records = core.audit.list(20).unwrap();
        assert!(records.iter().any(|record| {
            record.subject == "admin"
                && record.resource == "group:family"
                && record.action == "groups.update"
                && record.allowed
        }));
        assert!(records.iter().any(|record| {
            record.subject == "admin"
                && record.resource == "user:member"
                && record.action == "users.update"
                && record.allowed
        }));
    }

    #[tokio::test]
    async fn delegated_user_management_cannot_grant_or_take_over_administrator_accounts() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "administrator password is long")
            .unwrap();
        core.auth
            .create_user(
                "operator",
                "User operator",
                "operator password is long enough",
                false,
            )
            .unwrap();
        core.auth
            .create_user(
                "backup-admin",
                "Backup administrator",
                "backup password is long enough",
                true,
            )
            .unwrap();
        core.auth
            .create_group("role-admins", "Role administrators")
            .unwrap();
        for (id, resource) in [
            ("operator-users-manage", "users"),
            ("operator-user-records-manage", "user:*"),
            ("operator-groups-manage", "groups"),
        ] {
            core.policy
                .upsert_rule(&AclRule {
                    id: id.into(),
                    priority: 100,
                    subject: AclSubject::User("operator".into()),
                    resource: resource.into(),
                    action: if id == "operator-groups-manage" {
                        "groups.manage".into()
                    } else {
                        "users.manage".into()
                    },
                    effect: homekhelper_core::AclEffect::Allow,
                })
                .unwrap();
        }
        core.policy
            .upsert_rule(&AclRule {
                id: "role-admins-can-manage-account-roles".into(),
                priority: 100,
                subject: AclSubject::Group("role-admins".into()),
                resource: "users".into(),
                action: "users.roles.manage".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let operator = core
            .auth
            .authenticate_password("operator", "operator password is long enough")
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", operator.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&operator.csrf_token).unwrap(),
        );
        let state = State(ApiState::new(core.clone(), false, true));

        let admin_creation = create_user(
            state.clone(),
            headers.clone(),
            Json(CreateUserRequest {
                username: "sneaky-admin".into(),
                display_name: "Sneaky Administrator".into(),
                password: "sneaky administrator password".into(),
                administrator: true,
            }),
        )
        .await;
        assert_eq!(admin_creation.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .list_users()
                .unwrap()
                .iter()
                .all(|user| user.username != "sneaky-admin")
        );

        let self_promotion = update_user(
            state.clone(),
            headers.clone(),
            Path("operator".into()),
            Json(UpdateUserRequest {
                display_name: None,
                enabled: None,
                password: None,
                administrator: Some(true),
            }),
        )
        .await;
        assert_eq!(self_promotion.status(), StatusCode::FORBIDDEN);

        let admin_password_reset = update_user(
            state.clone(),
            headers.clone(),
            Path("backup-admin".into()),
            Json(UpdateUserRequest {
                display_name: None,
                enabled: None,
                password: Some("attacker reset password".into()),
                administrator: None,
            }),
        )
        .await;
        assert_eq!(admin_password_reset.status(), StatusCode::FORBIDDEN);

        let admin_deletion =
            delete_user(state.clone(), headers.clone(), Path("backup-admin".into())).await;
        assert_eq!(admin_deletion.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_password("backup-admin", "backup password is long enough")
                .is_ok()
        );

        let membership = set_membership(
            state.clone(),
            headers.clone(),
            Path("role-admins".into()),
            Json(MembershipRequest {
                username: "operator".into(),
                member: true,
            }),
        )
        .await;
        assert_eq!(membership.status(), StatusCode::FORBIDDEN);
        let membership_replace = set_user_groups(
            state.clone(),
            headers.clone(),
            Path("operator".into()),
            Json(GroupsRequest {
                groups: BTreeSet::from(["role-admins".into()]),
            }),
        )
        .await;
        assert_eq!(membership_replace.status(), StatusCode::FORBIDDEN);

        core.policy
            .upsert_rule(&AclRule {
                id: "operator-privileged-membership-management".into(),
                priority: 100,
                subject: AclSubject::User("operator".into()),
                resource: "group:role-admins".into(),
                action: "groups.privileged-membership.manage".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let authorized_membership = set_user_groups(
            state.clone(),
            headers.clone(),
            Path("operator".into()),
            Json(GroupsRequest {
                groups: BTreeSet::from(["role-admins".into()]),
            }),
        )
        .await;
        assert_eq!(authorized_membership.status(), StatusCode::OK);
        let delegated_promotion = update_user(
            state,
            headers,
            Path("operator".into()),
            Json(UpdateUserRequest {
                display_name: None,
                enabled: None,
                password: None,
                administrator: Some(true),
            }),
        )
        .await;
        assert_eq!(delegated_promotion.status(), StatusCode::OK);
        assert!(
            core.auth
                .list_users()
                .unwrap()
                .iter()
                .find(|user| user.username == "operator")
                .is_some_and(|user| user.roles.contains("administrator"))
        );
    }

    #[tokio::test]
    async fn deleting_user_and_group_clears_acl_before_identifier_can_be_reused() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user(
                "caseuser",
                "Case User",
                "case-user-password-is-long-enough",
                false,
            )
            .unwrap();
        core.auth.create_group("family", "Family").unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "deleted-user-file-access".into(),
                priority: 100,
                subject: AclSubject::User("caseuser".into()),
                resource: "file:/photos".into(),
                action: "file.read".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "deleted-group-app-access".into(),
                priority: 100,
                subject: AclSubject::Group("family".into()),
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();

        let administrator = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&administrator.csrf_token).unwrap(),
        );
        let state = State(ApiState::new(Arc::clone(&core), false, true));

        let user_delete =
            delete_user(state.clone(), headers.clone(), Path("CaseUser".into())).await;
        assert_eq!(user_delete.status(), StatusCode::NO_CONTENT);
        let group_delete =
            delete_group(state.clone(), headers.clone(), Path("family".into())).await;
        assert_eq!(group_delete.status(), StatusCode::NO_CONTENT);
        assert!(
            acl_rules_for_subject(&core, &AclSubject::User("caseuser".into()))
                .unwrap()
                .is_empty()
        );
        assert!(
            acl_rules_for_subject(&core, &AclSubject::Group("family".into()))
                .unwrap()
                .is_empty()
        );

        let user_recreated = create_user(
            state.clone(),
            headers.clone(),
            Json(CreateUserRequest {
                username: "caseuser".into(),
                display_name: "Recreated User".into(),
                password: "new-case-user-password-is-long-enough".into(),
                administrator: false,
            }),
        )
        .await;
        assert_eq!(user_recreated.status(), StatusCode::CREATED);
        let group_recreated = create_group(
            state.clone(),
            headers,
            Json(CreateGroupRequest {
                name: "family".into(),
                display_name: "Recreated Family".into(),
            }),
        )
        .await;
        assert_eq!(group_recreated.status(), StatusCode::CREATED);

        core.policy
            .upsert_rule(&AclRule {
                id: "legacy-orphaned-user-access".into(),
                priority: 100,
                subject: AclSubject::User("legacyuser".into()),
                resource: "file:/private".into(),
                action: "file.read".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "legacy-orphaned-group-access".into(),
                priority: 100,
                subject: AclSubject::Group("legacygroup".into()),
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let stale_user_rejected = create_user(
            state.clone(),
            {
                let mut headers = HeaderMap::new();
                headers.insert(
                    "cookie",
                    HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token))
                        .unwrap(),
                );
                headers.insert(
                    "x-csrf-token",
                    HeaderValue::from_str(&administrator.csrf_token).unwrap(),
                );
                headers
            },
            Json(CreateUserRequest {
                username: "legacyuser".into(),
                display_name: "Legacy User".into(),
                password: "legacy-user-password-is-long-enough".into(),
                administrator: false,
            }),
        )
        .await;
        assert_eq!(stale_user_rejected.status(), StatusCode::CONFLICT);
        let stale_group_rejected = create_group(
            state,
            {
                let mut headers = HeaderMap::new();
                headers.insert(
                    "cookie",
                    HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token))
                        .unwrap(),
                );
                headers.insert(
                    "x-csrf-token",
                    HeaderValue::from_str(&administrator.csrf_token).unwrap(),
                );
                headers
            },
            Json(CreateGroupRequest {
                name: "legacygroup".into(),
                display_name: "Legacy Group".into(),
            }),
        )
        .await;
        assert_eq!(stale_group_rejected.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn oidc_namespaced_group_can_receive_local_resource_acl() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let administrator = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&administrator.csrf_token).unwrap(),
        );
        let state = State(ApiState::new(Arc::clone(&core), false, true));
        let rule = AclRule {
            id: "authentik-family-jellyfin".into(),
            priority: 100,
            subject: AclSubject::Group("oidc:authentik:family".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        };
        let response = upsert_acl_rule(state, headers, Json(rule)).await;
        assert_eq!(response.status(), StatusCode::OK);

        let external_user = core
            .auth
            .authenticate_external_identity(
                "https://auth.example",
                "user-123",
                Some("Family User"),
                BTreeSet::from(["oidc:authentik:family".into()]),
            )
            .unwrap();
        let decision = core
            .policy
            .evaluate(
                &external_user.subject,
                &PolicyRequest {
                    resource: "app:jellyfin".into(),
                    action: "app.open".into(),
                    context: BTreeMap::new(),
                },
            )
            .await;
        assert!(decision.allowed, "{}", decision.reason);

        assert!(!is_namespaced_oidc_group("oidc:../admin"));
        assert!(!is_namespaced_oidc_group("oidc:provider:group:extra"));
        assert!(!is_namespaced_oidc_group("oidc:Provider:family"));
    }

    #[tokio::test]
    async fn concurrent_user_delete_and_acl_upsert_cannot_leave_a_future_grant() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user(
                "reusable",
                "Reusable",
                "reusable-user-password-is-long-enough",
                false,
            )
            .unwrap();
        let administrator = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", administrator.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&administrator.csrf_token).unwrap(),
        );
        let state = State(ApiState::new(Arc::clone(&core), false, true));
        let not_yet_created_rule = AclRule {
            id: "future-user-grant".into(),
            priority: 100,
            subject: AclSubject::User("futureuser".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        };
        let missing_subject =
            upsert_acl_rule(state.clone(), headers.clone(), Json(not_yet_created_rule)).await;
        assert_eq!(missing_subject.status(), StatusCode::CONFLICT);
        let future_user = create_user(
            state.clone(),
            headers.clone(),
            Json(CreateUserRequest {
                username: "futureuser".into(),
                display_name: "Future User".into(),
                password: "future-user-password-is-long-enough".into(),
                administrator: false,
            }),
        )
        .await;
        assert_eq!(future_user.status(), StatusCode::CREATED);
        assert!(
            acl_rules_for_subject(&core, &AclSubject::User("futureuser".into()))
                .unwrap()
                .is_empty()
        );

        let rule = AclRule {
            id: "concurrent-reusable-user-grant".into(),
            priority: 100,
            subject: AclSubject::User("reusable".into()),
            resource: "app:jellyfin".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        };
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let delete_barrier = Arc::clone(&barrier);
        let delete_state = state.clone();
        let delete_headers = headers.clone();
        let delete = tokio::spawn(async move {
            delete_barrier.wait().await;
            delete_user(delete_state, delete_headers, Path("reusable".into()))
                .await
                .status()
        });
        let upsert_barrier = Arc::clone(&barrier);
        let upsert_state = state.clone();
        let upsert_headers = headers.clone();
        let upsert = tokio::spawn(async move {
            upsert_barrier.wait().await;
            upsert_acl_rule(upsert_state, upsert_headers, Json(rule))
                .await
                .status()
        });
        barrier.wait().await;
        let delete_status = delete.await.unwrap();
        let upsert_status = upsert.await.unwrap();

        assert_eq!(delete_status, StatusCode::NO_CONTENT);
        assert!(matches!(
            upsert_status,
            StatusCode::OK | StatusCode::CONFLICT
        ));
        assert!(
            core.policy
                .rules()
                .unwrap()
                .iter()
                .all(|rule| rule.id != "concurrent-reusable-user-grant")
        );
        let recreated = core
            .auth
            .create_user(
                "reusable",
                "Recreated",
                "recreated-user-password-is-long-enough",
                false,
            )
            .unwrap();
        assert_eq!(recreated.username, "reusable");
        assert!(
            acl_rules_for_subject(&core, &AclSubject::User("reusable".into()))
                .unwrap()
                .is_empty()
        );
    }

    #[async_trait]
    impl InvocationAuthorizer for StaticInvocationAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> anyhow::Result<bool> {
            self.calls
                .lock()
                .unwrap()
                .push((resource.to_owned(), action.to_owned()));
            Ok(self
                .results
                .get(&(resource.to_owned(), action.to_owned()))
                .copied()
                .unwrap_or(false))
        }
    }

    #[tokio::test]
    async fn native_nested_authorization_requirements_use_central_policy_and_deny_missing() {
        let authorizer = Arc::new(StaticInvocationAuthorizer {
            results: BTreeMap::from([(("app:media".into(), "app.view".into()), true)]),
            calls: Mutex::new(Vec::new()),
        });
        let context = InvocationContext::new(Subject::bootstrap_admin(), authorizer.clone());
        let allowed = InvocationAuthorizationRequest {
            resource: "app:media".into(),
            action: "app.view".into(),
        };
        let decisions =
            evaluate_plugin_authorization_requirements(&context, vec![allowed.clone(), allowed])
                .await
                .unwrap();
        assert_eq!(decisions.len(), 1);
        assert!(decisions[0].allowed);
        assert_eq!(authorizer.calls.lock().unwrap().len(), 1);

        let missing = InvocationAuthorizationRequest {
            resource: "share:private".into(),
            action: "share.connect".into(),
        };
        let result =
            evaluate_plugin_authorization_requirements(&context, vec![missing.clone()]).await;
        assert!(matches!(
            result,
            Err(PluginAuthorizationPreflightError::Denied(denied)) if denied == missing
        ));

        let raid_members = vec![
            InvocationAuthorizationRequest {
                resource: "storage-device:/dev/sdb".into(),
                action: "storage.format".into(),
            },
            InvocationAuthorizationRequest {
                resource: "storage-device:/dev/sdc".into(),
                action: "storage.format".into(),
            },
        ];
        let raid_authorizer = Arc::new(StaticInvocationAuthorizer {
            results: BTreeMap::from([(
                ("storage-device:/dev/sdb".into(), "storage.format".into()),
                true,
            )]),
            calls: Mutex::new(Vec::new()),
        });
        let raid_context = InvocationContext::new(Subject::bootstrap_admin(), raid_authorizer);
        let raid_result =
            evaluate_plugin_authorization_requirements(&raid_context, raid_members.clone()).await;
        assert!(matches!(
            raid_result,
            Err(PluginAuthorizationPreflightError::Denied(denied))
                if denied == raid_members[1]
        ));

        let invalid = InvocationAuthorizationRequest {
            resource: "r".repeat(MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES + 1),
            action: "app.view".into(),
        };
        assert!(matches!(
            evaluate_plugin_authorization_requirements(&context, vec![invalid]).await,
            Err(PluginAuthorizationPreflightError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn files_rename_requires_central_write_authority_for_existing_and_new_destinations() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-api-files-rename-acl-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(root.join("private")).unwrap();
        std::fs::write(root.join("private/existing.txt"), b"protected destination").unwrap();
        let plugin = FilesPlugin::new(&root);

        for destination in ["private/existing.txt", "private/new.txt"] {
            let input = serde_json::json!({
                "path":"public/report.txt",
                "destination":destination
            });
            let source = plugin.operation_resource("rename", &input).unwrap();
            assert_eq!(source, "file:/public/report.txt");
            let requirements = plugin
                .authorization_requirements("rename", &input)
                .await
                .unwrap();
            assert_eq!(requirements.len(), 1);
            assert_eq!(requirements[0].resource, format!("file:/{destination}"));
            assert_eq!(requirements[0].action, "files.write");

            let authorizer = Arc::new(StaticInvocationAuthorizer {
                results: BTreeMap::from([(
                    (format!("file:/{destination}"), "files.write".into()),
                    false,
                )]),
                calls: Mutex::new(Vec::new()),
            });
            let context = InvocationContext::new(Subject::bootstrap_admin(), authorizer.clone());
            let result = evaluate_plugin_authorization_requirements(&context, requirements).await;
            assert!(matches!(
                result,
                Err(PluginAuthorizationPreflightError::Denied(denied))
                    if denied.resource == format!("file:/{destination}")
                        && denied.action == "files.write"
            ));
            assert_eq!(
                *authorizer.calls.lock().unwrap(),
                vec![(format!("file:/{destination}"), "files.write".into())]
            );
        }

        let new_destination = "private/allowed-new.txt";
        let allowed_requirements = plugin
            .authorization_requirements(
                "rename",
                &serde_json::json!({
                    "path":"public/report.txt",
                    "destination":new_destination
                }),
            )
            .await
            .unwrap();
        let allowed_authorizer = Arc::new(StaticInvocationAuthorizer {
            results: BTreeMap::from([(
                (format!("file:/{new_destination}"), "files.write".into()),
                true,
            )]),
            calls: Mutex::new(Vec::new()),
        });
        let allowed_context =
            InvocationContext::new(Subject::bootstrap_admin(), allowed_authorizer);
        let allowed =
            evaluate_plugin_authorization_requirements(&allowed_context, allowed_requirements)
                .await
                .unwrap();
        assert_eq!(allowed.len(), 1);
        assert!(allowed[0].allowed);

        std::fs::remove_dir_all(root).unwrap();
    }

    fn browser_recovery_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HOST,
            HeaderValue::from_static("home.test:8443"),
        );
        headers.insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_static("https://home.test:8443"),
        );
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        headers
    }

    async fn begin_browser_recovery_for_test(
        state: ApiState,
        mut headers: HeaderMap,
        username: &str,
        recovery_code: &str,
    ) -> (HeaderMap, StatusCode) {
        let response = begin_browser_recovery(
            State(state),
            headers.clone(),
            Json(BrowserRecoveryChallengeRequest {
                username: username.into(),
                recovery_code: recovery_code.into(),
            }),
        )
        .await;
        let status = response.status();
        if status.is_success() {
            let cookie = response
                .headers()
                .get(axum::http::header::SET_COOKIE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .expect("recovery session cookie")
                .to_owned();
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let challenge: serde_json::Value = serde_json::from_slice(&body).unwrap();
            headers.insert(
                axum::http::header::COOKIE,
                HeaderValue::from_str(&cookie).unwrap(),
            );
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(challenge["csrf_token"].as_str().unwrap()).unwrap(),
            );
        }
        (headers, status)
    }

    #[test]
    fn catalog_volume_retirement_journal_replays_only_bound_post_purge_phases() {
        let actor_id = uuid::Uuid::new_v4();
        let request_id = uuid::Uuid::new_v4();
        let old_entry = serde_json::json!({"id":"media","revision":3});
        let updated_entry = serde_json::json!({"id":"media","revision":4});
        let receipt =
            serde_json::json!({"request_id":request_id,"receipt_id":uuid::Uuid::new_v4()});
        let mut journal = CatalogVolumeRetirementJournal {
            request_id,
            actor_id,
            app_id: "media".into(),
            volume_name: "config".into(),
            expected_revision: "a".repeat(64),
            expected_entry: old_entry.clone(),
            updated_entry: updated_entry.clone(),
            declaration: serde_json::json!({"name":"config"}),
            runtime_plugin: "containers.docker".into(),
            phase: "prepared".into(),
            helper_receipt: None,
        };
        assert!(journal.is_bound_to(actor_id, "media", "config", &old_entry));
        assert!(!journal.is_bound_to(uuid::Uuid::new_v4(), "media", "config", &old_entry));
        assert!(!journal.can_resume_catalog_commit(&updated_entry));
        journal.phase = "purged".into();
        journal.helper_receipt = Some(receipt);
        assert!(journal.can_resume_catalog_commit(&updated_entry));
        assert!(
            !journal.can_resume_catalog_commit(&serde_json::json!({"id":"media","revision":5}))
        );
        journal.phase = "catalog_updated".into();
        assert!(journal.can_resume_catalog_commit(&updated_entry));
        journal.phase = "complete".into();
        assert!(!journal.can_resume_catalog_commit(&updated_entry));
    }

    #[test]
    fn generic_managed_volume_purge_also_requires_app_management_acl() {
        assert_eq!(
            additional_plugin_operation_acl_requirements(
                "containers.docker",
                "purge_managed_volumes",
                &serde_json::json!({"id":"media-app","volumes":[{"name":"config"}]}),
            )
            .unwrap(),
            vec![
                ("app:media-app".into(), "app.manage".into()),
                (
                    "storage:workload-volume/media-app/config".into(),
                    "storage.manage".into(),
                ),
            ]
        );
        assert_eq!(
            additional_plugin_operation_acl_requirements(
                "containers.podman",
                "purge_managed_volumes",
                &serde_json::json!({"id":"media-app","volumes":[{"name":"config"}]}),
            )
            .unwrap(),
            vec![
                ("app:media-app".into(), "app.manage".into()),
                (
                    "storage:workload-volume/media-app/config".into(),
                    "storage.manage".into(),
                ),
            ]
        );
        assert!(
            additional_plugin_operation_acl_requirements(
                "containers.docker",
                "purge_managed_volumes",
                &serde_json::json!({"id":"../etc"}),
            )
            .is_err()
        );
        assert!(
            additional_plugin_operation_acl_requirements(
                "containers.docker",
                "list",
                &serde_json::json!({}),
            )
            .unwrap()
            .is_empty()
        );
        for plugin in ["containers.docker", "containers.podman"] {
            assert!(operation_requires_administrator_elevation(
                plugin,
                "purge_managed_volumes",
                &serde_json::json!({"id":"media-app"}),
            ));
            assert!(!operation_requires_administrator_elevation(
                plugin,
                "list",
                &serde_json::json!({}),
            ));
        }
    }

    #[test]
    fn managed_volume_purge_requires_exact_catalog_declarations() {
        let catalog = serde_json::json!([{
            "id": "media",
            "runtime": "docker",
            "package": {
                "deployment": {
                    "volumes": [
                        {"name": "config", "mount_path": "/config"},
                        {"name": "library", "mount_path": "/library", "storage_root": "archive"}
                    ]
                }
            }
        }]);
        let input = |volumes| serde_json::json!({"id":"media", "volumes":volumes});

        assert!(
            validate_declared_managed_volume_purge_catalog(
                "containers.docker",
                &input(serde_json::json!([{"name":"config", "mount_path":"/config"}])),
                &catalog,
                &serde_json::json!([]),
            )
            .is_ok()
        );
        assert!(validate_declared_managed_volume_purge_catalog(
            "containers.docker",
            &input(serde_json::json!([{"name":"library", "mount_path":"/library", "storage_root":"archive"}])),
            &catalog,
            &serde_json::json!([]),
        )
        .is_ok());

        for (runtime, volumes) in [
            ("containers.docker", serde_json::json!([])),
            (
                "containers.podman",
                serde_json::json!([{"name":"config", "mount_path":"/config"}]),
            ),
            (
                "containers.docker",
                serde_json::json!([{"name":"cache", "mount_path":"/cache"}]),
            ),
            (
                "containers.docker",
                serde_json::json!([{"name":"config", "mount_path":"/elsewhere"}]),
            ),
            (
                "containers.docker",
                serde_json::json!([{"name":"library", "mount_path":"/library", "storage_root":"default"}]),
            ),
            (
                "containers.docker",
                serde_json::json!([
                    {"name":"config", "mount_path":"/config"},
                    {"name":"config", "mount_path":"/config"}
                ]),
            ),
        ] {
            assert!(
                validate_declared_managed_volume_purge_catalog(
                    runtime,
                    &input(volumes),
                    &catalog,
                    &serde_json::json!([]),
                )
                .is_err(),
                "undeclared, empty, duplicate, or wrong-runtime volume purge must be rejected"
            );
        }

        let apfs_catalog = serde_json::json!([{
            "id": "media",
            "runtime": "docker",
            "package": {
                "deployment": {
                    "volumes": [{
                        "name": "config",
                        "mount_path": "/config",
                        "apfs": {"volume_id":"managed-apfs"}
                    }]
                }
            }
        }]);
        assert!(
            validate_declared_managed_volume_purge_catalog(
                "containers.docker",
                &input(serde_json::json!([{"name":"config", "mount_path":"/config"}])),
                &apfs_catalog,
                &serde_json::json!([]),
            )
            .is_err()
        );

        let shared_catalog = serde_json::json!([
            {
                "id":"media-web", "runtime":"podman",
                "package":{"deployment":{"volumes":[{"name":"database","mount_path":"/data","storage_root":"fast","shared_scope":"media"}]}}
            },
            {
                "id":"media-db", "runtime":"podman",
                "package":{"deployment":{"volumes":[{"name":"database","mount_path":"/var/lib/db","storage_root":"fast","shared_scope":"media"}]}}
            }
        ]);
        let shared_stacks = serde_json::json!([
            {"id":"media", "app_ids":["media-web", "media-db"]}
        ]);
        let shared_input = serde_json::json!({
            "id":"media-web",
            "volumes":[{"name":"database", "mount_path":"/data", "storage_root":"fast", "shared_scope":"media"}],
            "stack_id":"media",
            "stack_confirmation":"PURGE STACK DATA media"
        });
        assert!(
            validate_declared_managed_volume_purge_catalog(
                "containers.podman",
                &shared_input,
                &shared_catalog,
                &shared_stacks,
            )
            .is_ok()
        );
        let mut missing_confirmation = shared_input.clone();
        missing_confirmation
            .as_object_mut()
            .unwrap()
            .remove("stack_confirmation");
        assert!(
            validate_declared_managed_volume_purge_catalog(
                "containers.podman",
                &missing_confirmation,
                &shared_catalog,
                &shared_stacks,
            )
            .is_err()
        );
        let external_reference = serde_json::json!([
            shared_catalog[0].clone(),
            shared_catalog[1].clone(),
            {"id":"other-app", "runtime":"podman", "package":{"deployment":{"volumes":[{"name":"database","mount_path":"/data","storage_root":"fast","shared_scope":"media"}]}}}
        ]);
        assert!(
            validate_declared_managed_volume_purge_catalog(
                "containers.podman",
                &shared_input,
                &external_reference,
                &shared_stacks,
            )
            .is_err()
        );
    }

    struct TestManagedFileOpener(Arc<AtomicBool>);
    struct RevokingCommandPlugin {
        core: Arc<Core>,
        invoked: Arc<AtomicBool>,
        revoke_authorization: bool,
    }
    struct AuthorityExpiryGuard(Arc<AtomicUsize>);

    struct NestedContextCheckPlugin;
    struct SchemaGuardTestPlugin(Arc<AtomicBool>);
    struct S3StagingAuthorizationTestPlugin(Arc<AtomicUsize>);
    struct AppOpenTestPlugin;
    struct NodeRoutingTestPlugin;
    struct OpenVsCodeControllerTestDouble {
        starts: AtomicUsize,
        stops: AtomicUsize,
        launches: AtomicUsize,
        commits: AtomicUsize,
        outcome: Mutex<OpenVsCodeCommitOutcome>,
    }

    #[async_trait]
    impl OpenVsCodeApiController for OpenVsCodeControllerTestDouble {
        async fn start(
            &self,
            _subject: &str,
            _selected_file: &str,
            _authorizer: Arc<dyn InvocationAuthorizer>,
            _context: TrustedPolicyContext,
        ) -> anyhow::Result<OpenVsCodeApiSession> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(OpenVsCodeApiSession {
                id: "00000000-0000-4000-8000-000000000001".into(),
                origin: "https://editor.example.test".into(),
                launch_url: "https://editor.example.test/launch/once".into(),
                launch_token: "one-time-token".into(),
                expires_in_seconds: 60,
            })
        }

        async fn stop(&self, _id: &str, _subject: &str) -> anyhow::Result<bool> {
            self.stops.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }

        async fn relaunch(
            &self,
            id: &str,
            _subject: &str,
            _authorizer: Arc<dyn InvocationAuthorizer>,
            _context: TrustedPolicyContext,
        ) -> anyhow::Result<OpenVsCodeApiSession> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Ok(OpenVsCodeApiSession {
                id: id.into(),
                origin: "https://editor.example.test".into(),
                launch_url: "https://editor.example.test/?__hk_ticket=reissued-token".into(),
                launch_token: "reissued-token".into(),
                expires_in_seconds: 60,
            })
        }

        async fn commit(
            &self,
            _id: &str,
            _subject: &str,
            _authorizer: Arc<dyn InvocationAuthorizer>,
            _context: TrustedPolicyContext,
        ) -> Result<OpenVsCodeCommitOutcome, OpenVsCodeCommitError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok(*self.outcome.lock().unwrap())
        }
    }

    #[derive(Clone)]
    struct RecordingApplicationProxy(Arc<Mutex<Vec<ProxyCall>>>);

    struct EchoPreparedWebSocket;

    #[derive(Clone, Debug)]
    struct ProxyCall {
        from_node: bool,
        app_id: String,
        subject: Option<String>,
        method: Method,
        uri: String,
        homekhelper_cookie: bool,
        csrf_header: bool,
        ticket_header: bool,
        body_sha256: Option<String>,
    }

    impl RecordingApplicationProxy {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(Vec::new())))
        }

        fn calls(&self) -> Vec<ProxyCall> {
            self.0.lock().unwrap().clone()
        }

        fn record(&self, from_node: bool, app_id: &str, subject: Option<String>, request: Request) {
            let call = ProxyCall {
                from_node,
                app_id: app_id.to_owned(),
                subject,
                method: request.method().clone(),
                uri: request.uri().to_string(),
                homekhelper_cookie: request
                    .headers()
                    .get(axum::http::header::COOKIE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.contains("homekhelper_session=")),
                csrf_header: request.headers().contains_key("x-csrf-token"),
                ticket_header: request.headers().contains_key("x-homekhelper-node-ticket"),
                body_sha256: request
                    .extensions()
                    .get::<ProxyRequestBodySha256>()
                    .map(|digest| digest.digest.clone()),
            };
            self.0.lock().unwrap().push(call);
        }
    }

    #[async_trait]
    impl ApplicationProxyService for RecordingApplicationProxy {
        async fn proxy_browser_request(
            &self,
            app_id: &str,
            subject: Subject,
            _trusted_context: TrustedPolicyContext,
            request: Request,
        ) -> anyhow::Result<Response> {
            self.record(false, app_id, Some(subject.username), request);
            Ok((StatusCode::OK, "browser proxy delegated").into_response())
        }

        async fn proxy_node_request(
            &self,
            app_id: &str,
            request: Request,
        ) -> anyhow::Result<Response> {
            self.record(true, app_id, None, request);
            Ok((StatusCode::OK, "node proxy delegated").into_response())
        }

        async fn prepare_browser_websocket(
            &self,
            app_id: &str,
            subject: Subject,
            _trusted_context: TrustedPolicyContext,
            request: Request,
            _protocols: Vec<String>,
        ) -> anyhow::Result<Box<dyn PreparedApplicationWebSocket>> {
            self.record(false, app_id, Some(subject.username), request);
            Ok(Box::new(EchoPreparedWebSocket))
        }
    }

    #[async_trait]
    impl PreparedApplicationWebSocket for EchoPreparedWebSocket {
        fn selected_protocol(&self) -> Option<&str> {
            None
        }

        async fn bridge(self: Box<Self>, mut browser: WebSocket) {
            while let Some(Ok(Message::Text(text))) = browser.recv().await {
                if browser.send(Message::Text(text)).await.is_err() {
                    break;
                }
            }
        }
    }

    #[async_trait]
    impl Plugin for NestedContextCheckPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "test.context-check".into(),
                name: "Nested context check".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "check".into(),
                title: "Check nested app permission".into(),
                description: "Ask the central authorizer using this request's verified context."
                    .into(),
                kind: OperationKind::Query,
                capability: "test.invoke".into(),
                input_example: serde_json::json!({}),
            }]
        }

        fn operation_resource(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> anyhow::Result<String> {
            if operation != "check" || input != &serde_json::json!({}) {
                anyhow::bail!("invalid nested context check request")
            }
            Ok("plugin:test.context-check".into())
        }

        async fn invoke_with_context(
            &self,
            operation: &str,
            input: serde_json::Value,
            context: InvocationContext,
        ) -> anyhow::Result<serde_json::Value> {
            if operation != "check" || input != serde_json::json!({}) {
                anyhow::bail!("invalid nested context check request")
            }
            Ok(serde_json::json!({
                "allowed": context.can("app:jellyfin", "app.open").await?
            }))
        }
    }

    #[async_trait]
    impl Plugin for SchemaGuardTestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "test.schema-guard".into(),
                name: "Schema guard test".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "run".into(),
                title: "Run schema test".into(),
                description: "Verify host-side schema rejection.".into(),
                kind: OperationKind::Query,
                capability: "test.invoke".into(),
                input_example: serde_json::json!({"name":"guest"}),
            }]
        }

        fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
            (operation == "run").then(|| {
                serde_json::json!({
                    "type":"object",
                    "additionalProperties":false,
                    "required":["name"],
                    "properties":{"name":{"type":"string"}}
                })
            })
        }

        fn operation_resource(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> anyhow::Result<String> {
            self.0.store(true, Ordering::Release);
            if operation != "run" || !input["name"].is_string() {
                anyhow::bail!("invalid operation resource input")
            }
            Ok("plugin:test.schema-guard".into())
        }

        async fn invoke(
            &self,
            operation: &str,
            input: serde_json::Value,
        ) -> anyhow::Result<serde_json::Value> {
            if operation == "run" {
                Ok(input)
            } else {
                anyhow::bail!("unknown operation")
            }
        }
    }

    #[async_trait]
    impl Plugin for S3StagingAuthorizationTestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "backup.s3".into(),
                name: "S3 staging authorization test".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![
                PluginOperation {
                    id: "staging_status".into(),
                    title: "Inspect interrupted restores".into(),
                    description: "Read staging status for one backup destination.".into(),
                    kind: OperationKind::Query,
                    capability: "backup.s3.view".into(),
                    input_example: serde_json::json!({"id":"offsite"}),
                },
                PluginOperation {
                    id: "discard_staging".into(),
                    title: "Discard interrupted restore".into(),
                    description: "Remove one confirmed restore staging directory.".into(),
                    kind: OperationKind::Command,
                    capability: "backup.s3.restore".into(),
                    input_example: serde_json::json!({"id":"offsite","staging_id":"0123456789abcdef0123456789abcdef","confirmation":"DISCARD S3 RESTORE STAGING 0123456789abcdef0123456789abcdef"}),
                },
            ]
        }

        fn operation_resource(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> anyhow::Result<String> {
            if !matches!(operation, "staging_status" | "discard_staging")
                || input.get("id").and_then(serde_json::Value::as_str) != Some("offsite")
            {
                anyhow::bail!("invalid S3 recovery operation resource")
            }
            Ok("backup.s3:offsite".into())
        }

        async fn invoke(
            &self,
            operation: &str,
            _input: serde_json::Value,
        ) -> anyhow::Result<serde_json::Value> {
            self.0.fetch_add(1, Ordering::SeqCst);
            match operation {
                "staging_status" => Ok(serde_json::json!([])),
                "discard_staging" => Ok(serde_json::json!({"discarded":true})),
                _ => anyhow::bail!("unknown S3 recovery operation"),
            }
        }
    }

    #[async_trait]
    impl Plugin for AppOpenTestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "apps.core".into(),
                name: "Apps test".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "resolve_open".into(),
                title: "Resolve app".into(),
                description: "Resolve a launcher for an authorized app.".into(),
                kind: OperationKind::Query,
                capability: "app.open".into(),
                input_example: serde_json::json!({"id":"jellyfin"}),
            }]
        }

        fn operation_resource(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> anyhow::Result<String> {
            if operation != "resolve_open"
                || input.get("id").and_then(serde_json::Value::as_str) != Some("jellyfin")
            {
                anyhow::bail!("invalid app resolve request");
            }
            Ok("app:jellyfin".into())
        }

        async fn invoke_with_context(
            &self,
            operation: &str,
            input: serde_json::Value,
            context: InvocationContext,
        ) -> anyhow::Result<serde_json::Value> {
            if operation != "resolve_open" || !context.can("app:jellyfin", "app.open").await? {
                anyhow::bail!("app.open denied");
            }
            Ok(serde_json::json!({
                "id":"jellyfin",
                "name":"Jellyfin",
                "url":"https://media.example.test/",
                "embed_url":null,
                "enabled":true,
                "input_id":input.get("id"),
            }))
        }
    }

    #[async_trait]
    impl Plugin for NodeRoutingTestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "nodes.core".into(),
                name: "Nodes test".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![
                PluginOperation {
                    id: "select_authorized_app_endpoint".into(),
                    title: "Select endpoint".into(),
                    description: "Select an endpoint and create a signed handoff.".into(),
                    kind: OperationKind::Command,
                    capability: "app.open".into(),
                    input_example: serde_json::json!({"resource":"app:jellyfin"}),
                },
                PluginOperation {
                    id: "validate_app_open_handoff".into(),
                    title: "Validate handoff".into(),
                    description: "Validate and authorize a local app handoff.".into(),
                    kind: OperationKind::Command,
                    capability: "app.open".into(),
                    input_example: serde_json::json!({}),
                },
            ]
        }

        fn operation_resource(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> anyhow::Result<String> {
            let resource = input
                .get("resource")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("resource required"))?;
            if !matches!(
                operation,
                "select_authorized_app_endpoint" | "validate_app_open_handoff"
            ) || resource != "app:jellyfin"
            {
                anyhow::bail!("invalid app route operation");
            }
            Ok(resource.into())
        }

        async fn invoke_with_context(
            &self,
            operation: &str,
            input: serde_json::Value,
            context: InvocationContext,
        ) -> anyhow::Result<serde_json::Value> {
            match operation {
                "select_authorized_app_endpoint" => {
                    if !context.can("app:jellyfin", "app.open").await? {
                        anyhow::bail!("app.open denied");
                    }
                    Ok(serde_json::json!({
                        "endpoint":"https://media-node.example.test/",
                        "node_id":"node-b",
                        "node_api_origin":"https://node-b.example.test/",
                        "handoff":{
                            "resource":"app:jellyfin",
                            "action":"app.open",
                            "endpoint":"https://media-node.example.test/",
                            "signature":"signed-by-the-node-plugin",
                            "nonce":"test-nonce",
                        }
                    }))
                }
                "validate_app_open_handoff" => {
                    if input["handoff"]["signature"] != "signed-by-the-node-plugin" {
                        anyhow::bail!("signature invalid");
                    }
                    if !context.can("app:jellyfin", "app.open").await? {
                        anyhow::bail!("app.open denied");
                    }
                    Ok(serde_json::json!({
                        "authorized":true,
                        "resource":"app:jellyfin",
                        "action":"app.open",
                        "endpoint":input["handoff"]["endpoint"],
                    }))
                }
                _ => anyhow::bail!("unknown app route operation"),
            }
        }
    }

    struct RemotePowerHandoffTestPlugin {
        local_user_id: uuid::Uuid,
        trusted_issuer: homekhelper_module_nodes::NodePeer,
        consumed: AtomicBool,
    }

    #[async_trait]
    impl Plugin for RemotePowerHandoffTestPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "nodes.core".into(),
                name: "Remote power API fixture".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            [
                ("validate_remote_power_handoff_claims", "nodes.view"),
                ("resolve_remote_power_user", "nodes.manage"),
                ("authorize_remote_power_handoff", "power.reboot"),
                ("consume_remote_power_handoff", "power.reboot"),
            ]
            .into_iter()
            .map(|(id, capability)| PluginOperation {
                id: id.into(),
                title: "Remote power fixture".into(),
                description: "API integration test only".into(),
                kind: OperationKind::Command,
                capability: capability.into(),
                input_example: serde_json::json!({}),
            })
            .collect()
        }

        async fn invoke(
            &self,
            operation: &str,
            input: serde_json::Value,
        ) -> anyhow::Result<serde_json::Value> {
            match operation {
                "validate_remote_power_handoff_claims" => {
                    let handoff: homekhelper_module_nodes::RemotePowerAuthorizationHandoff =
                        serde_json::from_value(
                            input
                                .get("handoff")
                                .cloned()
                                .ok_or_else(|| anyhow::anyhow!("handoff required"))?,
                        )?;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_secs();
                    homekhelper_module_nodes::validate_remote_power_handoff(
                        &handoff,
                        &self.trusted_issuer,
                        "node-b",
                        now,
                    )?;
                    Ok(serde_json::json!({
                        "issuer_node_id":handoff.issuer_node_id,
                        "audience_node_id":handoff.audience_node_id,
                        "subject_id":handoff.subject_id,
                        "subject_username":handoff.subject_username,
                        "resource":handoff.resource,
                        "action":handoff.action,
                        "request_id":handoff.request_id,
                        "confirmation":handoff.confirmation,
                    }))
                }
                "resolve_remote_power_user" => Ok(serde_json::json!({
                    "target_user_id":self.local_user_id,
                })),
                _ => anyhow::bail!("unknown remote power fixture operation"),
            }
        }

        async fn invoke_with_context(
            &self,
            operation: &str,
            input: serde_json::Value,
            context: InvocationContext,
        ) -> anyhow::Result<serde_json::Value> {
            anyhow::ensure!(context.subject.id == self.local_user_id);
            let handoff = input
                .get("handoff")
                .ok_or_else(|| anyhow::anyhow!("handoff required"))?;
            anyhow::ensure!(handoff["resource"] == "node:node-b");
            anyhow::ensure!(handoff["action"] == "power.reboot");
            anyhow::ensure!(context.can("node:node-b", "power.reboot").await?);
            anyhow::ensure!(context.can("host:power", "power.reboot").await?);
            match operation {
                "authorize_remote_power_handoff" => Ok(serde_json::json!({"authorized":true})),
                "consume_remote_power_handoff" => {
                    anyhow::ensure!(
                        !self.consumed.swap(true, Ordering::SeqCst),
                        "handoff replayed"
                    );
                    Ok(serde_json::json!({"authorized":true}))
                }
                _ => anyhow::bail!("unknown remote power fixture operation"),
            }
        }
    }

    struct MockSystemPowerPlugin {
        invocations: AtomicUsize,
    }

    #[async_trait]
    impl Plugin for MockSystemPowerPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "system.core".into(),
                name: "Mock system power provider".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            [("reboot", "power.reboot"), ("poweroff", "power.shutdown")]
                .into_iter()
                .map(|(id, capability)| PluginOperation {
                    id: id.into(),
                    title: "Mock host power action".into(),
                    description: "Never contacts the host in API tests".into(),
                    kind: OperationKind::Command,
                    capability: capability.into(),
                    input_example: serde_json::json!({"confirmation":"REBOOT THIS HOST"}),
                })
                .collect()
        }

        fn operation_resource(
            &self,
            operation: &str,
            input: &serde_json::Value,
        ) -> anyhow::Result<String> {
            let confirmation = match operation {
                "reboot" => "REBOOT THIS HOST",
                "poweroff" => "POWER OFF THIS HOST",
                _ => anyhow::bail!("unknown power operation"),
            };
            anyhow::ensure!(input["confirmation"] == confirmation);
            Ok("host:power".into())
        }

        async fn invoke_with_context(
            &self,
            operation: &str,
            input: serde_json::Value,
            context: InvocationContext,
        ) -> anyhow::Result<serde_json::Value> {
            let capability = match operation {
                "reboot" if input["confirmation"] == "REBOOT THIS HOST" => "power.reboot",
                "poweroff" if input["confirmation"] == "POWER OFF THIS HOST" => "power.shutdown",
                _ => anyhow::bail!("mock provider rejected untyped power request"),
            };
            anyhow::ensure!(context.can("host:power", capability).await?);
            self.invocations.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({"scheduled":operation}))
        }
    }

    #[async_trait]
    impl Plugin for TestManagedFileOpener {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "test.file-opener".into(),
                name: "Test file opener".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn ui(&self) -> Vec<UiContribution> {
            vec![UiContribution::FileOpener {
                id: "document.open".into(),
                title: "Open document".into(),
                description: "Open a managed document".into(),
                targets: vec![FileOpenTarget::Managed],
                access: FileOpenAccess::ReadWrite,
                extensions: vec!["pdf".into()],
                operation: "open".into(),
            }]
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "open".into(),
                title: "Open document".into(),
                description: "Open a managed document".into(),
                kind: OperationKind::Query,
                capability: "documents.open".into(),
                input_example: serde_json::json!({"path":"documents/report.pdf"}),
            }]
        }

        async fn invoke(
            &self,
            _operation: &str,
            _input: serde_json::Value,
        ) -> anyhow::Result<serde_json::Value> {
            self.0.store(true, Ordering::SeqCst);
            Ok(serde_json::json!({"opened":true}))
        }
    }

    #[async_trait]
    impl Plugin for RevokingCommandPlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                id: "test.revoking-command".into(),
                name: "Revoking command fixture".into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn operations(&self) -> Vec<PluginOperation> {
            vec![PluginOperation {
                id: "commit".into(),
                title: "Commit effect".into(),
                description: "Test command whose permission is revoked during preflight".into(),
                kind: OperationKind::Command,
                capability: "test.effect.commit".into(),
                input_example: serde_json::json!({}),
            }]
        }

        async fn authorization_requirements(
            &self,
            _operation: &str,
            _input: &serde_json::Value,
        ) -> anyhow::Result<Vec<InvocationAuthorizationRequest>> {
            if self.revoke_authorization {
                self.core.policy.remove_rule("test-effect-allow")?;
            }
            Ok(Vec::new())
        }

        async fn invoke(
            &self,
            _operation: &str,
            _input: serde_json::Value,
        ) -> anyhow::Result<serde_json::Value> {
            self.invoked.store(true, Ordering::SeqCst);
            Ok(serde_json::json!({"committed":true}))
        }
    }

    impl PolicyEvaluationAuthorityGuard for AuthorityExpiryGuard {
        fn id(&self) -> &str {
            "test.authority-expiry"
        }

        fn check_policy_evaluation(
            &self,
            _context: &PolicyEvaluationAuthorityContext,
        ) -> anyhow::Result<()> {
            if self.0.fetch_add(1, Ordering::SeqCst) >= 2 {
                anyhow::bail!("test quorum lease expired before effect dispatch")
            }
            Ok(())
        }
    }

    #[test]
    fn managed_file_openers_require_a_confined_path_and_derive_the_file_acl_resource() {
        let legacy_contribution: UiContribution = serde_json::from_value(serde_json::json!({
            "type":"file_opener",
            "id":"legacy.open",
            "title":"Legacy opener",
            "description":"Old read-only opener",
            "targets":["managed"],
            "extensions":["txt"],
            "operation":"open"
        }))
        .unwrap();
        assert!(matches!(
            legacy_contribution,
            UiContribution::FileOpener {
                access: FileOpenAccess::ReadOnly,
                ..
            }
        ));

        let opener = UiContribution::FileOpener {
            id: "document.open".into(),
            title: "Open document".into(),
            description: "Open a managed document".into(),
            targets: vec![FileOpenTarget::Managed],
            access: FileOpenAccess::ReadOnly,
            extensions: vec!["pdf".into()],
            operation: "open".into(),
        };
        assert_eq!(
            managed_file_opener_resource(
                std::slice::from_ref(&opener),
                "open",
                &serde_json::json!({"path":"documents/manual.pdf"}),
            )
            .unwrap(),
            Some((
                "file:/documents/manual.pdf".into(),
                FileOpenAccess::ReadOnly
            ))
        );
        for path in [
            "",
            "/etc/passwd",
            "../secret",
            "docs/../secret",
            "docs//secret",
        ] {
            assert!(
                managed_file_opener_resource(
                    std::slice::from_ref(&opener),
                    "open",
                    &serde_json::json!({"path":path}),
                )
                .is_err(),
                "unsafe opener path should be rejected: {path:?}"
            );
        }
        assert_eq!(
            managed_file_opener_resource(
                std::slice::from_ref(&opener),
                "other-operation",
                &serde_json::json!({}),
            )
            .unwrap(),
            None
        );

        let editable = UiContribution::FileOpener {
            id: "document.edit".into(),
            title: "Edit document".into(),
            description: "Edit a managed document".into(),
            targets: vec![FileOpenTarget::Managed],
            access: FileOpenAccess::ReadWrite,
            extensions: vec!["pdf".into()],
            operation: "open".into(),
        };
        assert_eq!(
            managed_file_opener_resource(
                &[editable],
                "open",
                &serde_json::json!({"path":"documents/manual.pdf"}),
            )
            .unwrap(),
            Some((
                "file:/documents/manual.pdf".into(),
                FileOpenAccess::ReadWrite
            ))
        );

        let dual_target = UiContribution::FileOpener {
            id: "document.open".into(),
            title: "Open document".into(),
            description: "Open on either file surface".into(),
            targets: vec![FileOpenTarget::Managed, FileOpenTarget::Host],
            access: FileOpenAccess::ReadOnly,
            extensions: vec!["pdf".into()],
            operation: "open".into(),
        };
        assert_eq!(
            managed_file_opener_resource(
                std::slice::from_ref(&dual_target),
                "open",
                &serde_json::json!({"path":"documents/manual.pdf"}),
            )
            .unwrap(),
            Some((
                "file:/documents/manual.pdf".into(),
                FileOpenAccess::ReadOnly
            ))
        );
        assert_eq!(
            host_file_opener_resource(
                std::slice::from_ref(&dual_target),
                "open",
                &serde_json::json!({"path":"documents/manual.pdf"}),
            )
            .unwrap(),
            None
        );
        assert_eq!(
            managed_file_opener_resource(
                std::slice::from_ref(&dual_target),
                "open",
                &serde_json::json!({"path":"/srv/documents/manual.pdf"}),
            )
            .unwrap(),
            None
        );
        assert_eq!(
            host_file_opener_resource(
                std::slice::from_ref(&dual_target),
                "open",
                &serde_json::json!({"path":"/srv/documents/manual.pdf"}),
            )
            .unwrap(),
            Some((
                "host-file:/srv/documents/manual.pdf".into(),
                FileOpenAccess::ReadOnly
            ))
        );
    }

    #[test]
    fn host_file_openers_require_normalized_absolute_paths_and_declared_extensions() {
        let opener = UiContribution::FileOpener {
            id: "document.open".into(),
            title: "Open document".into(),
            description: "Open a host document".into(),
            targets: vec![FileOpenTarget::Host],
            access: FileOpenAccess::ReadOnly,
            extensions: vec!["docx".into(), "pdf".into()],
            operation: "open".into(),
        };
        assert_eq!(
            host_file_opener_resource(
                std::slice::from_ref(&opener),
                "open",
                &serde_json::json!({"path":"/srv/documents/Guide.DOCX"}),
            )
            .unwrap(),
            Some((
                "host-file:/srv/documents/Guide.DOCX".into(),
                FileOpenAccess::ReadOnly
            ))
        );
        for path in [
            "",
            "documents/guide.docx",
            "/srv/documents/../secret.docx",
            "/srv/./documents/guide.docx",
            "/srv/documents/guide.txt",
            "/",
        ] {
            assert!(
                host_file_opener_resource(
                    std::slice::from_ref(&opener),
                    "open",
                    &serde_json::json!({"path":path}),
                )
                .is_err(),
                "unsafe or unsupported host opener path should be rejected: {path:?}"
            );
        }
        assert_eq!(
            host_file_opener_resource(
                std::slice::from_ref(&opener),
                "another-operation",
                &serde_json::json!({}),
            )
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn managed_file_opener_api_requires_file_read_and_write_acls_before_invocation() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let reader = core
            .auth
            .create_user(
                "document-reader",
                "Document Reader",
                "document-reader-password-is-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(reader.id).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        core.policy
            .upsert_rule(&AclRule {
                id: "document-opener-capability".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("document-reader".into()),
                resource: "plugin:test.file-opener".into(),
                action: "documents.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let invoked = Arc::new(AtomicBool::new(false));
        core.plugins
            .register(Arc::new(TestManagedFileOpener(Arc::clone(&invoked))))
            .await
            .unwrap();
        let state = State(ApiState::new(Arc::clone(&core), false, false));
        let headers_for_request = headers.clone();
        let invoke = || {
            plugin_invoke(
                state.clone(),
                headers_for_request.clone(),
                Path(("test.file-opener".into(), "open".into())),
                Json(serde_json::json!({"path":"documents/report.pdf"})),
            )
        };

        let denied_without_read = invoke().await;
        assert_eq!(denied_without_read.status(), StatusCode::FORBIDDEN);
        assert!(!invoked.load(Ordering::SeqCst));

        core.policy
            .upsert_rule(&AclRule {
                id: "document-file-read".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("document-reader".into()),
                resource: "file:/documents/report.pdf".into(),
                action: "file.read".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let denied_without_write = invoke().await;
        assert_eq!(denied_without_write.status(), StatusCode::FORBIDDEN);
        assert!(!invoked.load(Ordering::SeqCst));

        core.policy
            .upsert_rule(&AclRule {
                id: "document-file-write".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("document-reader".into()),
                resource: "file:/documents/report.pdf".into(),
                action: "file.write".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();

        core.policy
            .upsert_rule(&AclRule {
                id: "document-file-write-deny".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("document-reader".into()),
                resource: "file:/documents/report.pdf".into(),
                action: "file.write".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        let denied_by_explicit_rule = invoke().await;
        assert_eq!(denied_by_explicit_rule.status(), StatusCode::FORBIDDEN);
        assert!(!invoked.load(Ordering::SeqCst));

        core.policy.remove_rule("document-file-write-deny").unwrap();
        let allowed = invoke().await;
        assert_eq!(allowed.status(), StatusCode::OK);
        assert!(invoked.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn command_revalidates_authority_and_all_acl_decisions_after_async_preflight() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "commit-user",
                "Commit User",
                "commit-user-password-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        core.policy
            .upsert_rule(&AclRule {
                id: "test-effect-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("commit-user".into()),
                resource: "plugin:test.revoking-command".into(),
                action: "test.effect.commit".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let invoked = Arc::new(AtomicBool::new(false));
        core.plugins
            .register(Arc::new(RevokingCommandPlugin {
                core: Arc::clone(&core),
                invoked: Arc::clone(&invoked),
                revoke_authorization: true,
            }))
            .await
            .unwrap();
        let response = plugin_invoke(
            State(ApiState::new(Arc::clone(&core), false, false)),
            headers,
            Path(("test.revoking-command".into(), "commit".into())),
            Json(serde_json::json!({})),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!invoked.load(Ordering::SeqCst));
        core.plugins.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn command_rechecks_quorum_and_fence_guard_before_plugin_effect_dispatch() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "authority-user",
                "Authority User",
                "authority-user-password-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        core.policy
            .upsert_rule(&AclRule {
                id: "test-effect-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("authority-user".into()),
                resource: "plugin:test.revoking-command".into(),
                action: "test.effect.commit".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let checks = Arc::new(AtomicUsize::new(0));
        core.policy
            .register_evaluation_authority_guard(Arc::new(AuthorityExpiryGuard(Arc::clone(
                &checks,
            ))))
            .unwrap();
        let invoked = Arc::new(AtomicBool::new(false));
        core.plugins
            .register(Arc::new(RevokingCommandPlugin {
                core: Arc::clone(&core),
                invoked: Arc::clone(&invoked),
                revoke_authorization: false,
            }))
            .await
            .unwrap();
        let response = plugin_invoke(
            State(ApiState::new(Arc::clone(&core), false, false)),
            headers,
            Path(("test.revoking-command".into(), "commit".into())),
            Json(serde_json::json!({})),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(checks.load(Ordering::SeqCst), 3);
        assert!(!invoked.load(Ordering::SeqCst));
        core.plugins.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn openvscode_relaunch_requires_csrf_and_returns_a_fresh_single_use_url() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let _user = core
            .auth
            .create_user(
                "editor-user",
                "Editor User",
                "editor-user-password-long-enough",
                false,
            )
            .unwrap();
        let session = core
            .auth
            .authenticate_password("editor-user", "editor-user-password-long-enough")
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "editor-user-launch".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("editor-user".into()),
                resource: "openvscode".into(),
                action: "openvscode.start".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let controller = Arc::new(OpenVsCodeControllerTestDouble {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            launches: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            outcome: Mutex::new(OpenVsCodeCommitOutcome::Saved),
        });
        let state = State(ApiState::new(core, false, false).with_openvscode(controller.clone()));
        let id = "00000000-0000-4000-8000-000000000001".to_owned();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );

        let missing_csrf =
            relaunch_openvscode(state.clone(), Path(id.clone()), headers.clone()).await;
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(controller.launches.load(Ordering::SeqCst), 0);

        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let response = relaunch_openvscode(state, Path(id), headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            payload["launch_url"],
            "https://editor.example.test/?__hk_ticket=reissued-token"
        );
        assert_eq!(controller.launches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn openvscode_commit_requires_csrf_and_reports_conflicts() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "editor-user",
                "Editor User",
                "editor-user-password-long-enough",
                false,
            )
            .unwrap();
        let session = core
            .auth
            .authenticate_password("editor-user", "editor-user-password-long-enough")
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "editor-user-commit".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("editor-user".into()),
                resource: "openvscode".into(),
                action: "openvscode.commit".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let controller = Arc::new(OpenVsCodeControllerTestDouble {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            launches: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            outcome: Mutex::new(OpenVsCodeCommitOutcome::Conflict),
        });
        let state = State(ApiState::new(core, false, false).with_openvscode(controller.clone()));
        let id = uuid::Uuid::new_v4().to_string();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );
        let missing_csrf =
            commit_openvscode(state.clone(), Path(id.clone()), headers.clone()).await;
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(controller.commits.load(Ordering::SeqCst), 0);

        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let response = commit_openvscode(state, Path(id), headers).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["saved"], false);
        assert_eq!(body["conflict"], true);
        assert_eq!(controller.commits.load(Ordering::SeqCst), 1);
        let _ = user;
    }

    #[tokio::test]
    async fn openvscode_start_stops_session_when_outcome_audit_fails() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .create_user(
                "editor-start-user",
                "Editor Start User",
                "editor-start-password-long-enough",
                false,
            )
            .unwrap();
        let session = core
            .auth
            .authenticate_password("editor-start-user", "editor-start-password-long-enough")
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "editor-start-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("editor-start-user".into()),
                resource: "openvscode".into(),
                action: "openvscode.start".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let controller = Arc::new(OpenVsCodeControllerTestDouble {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            launches: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            outcome: Mutex::new(OpenVsCodeCommitOutcome::Saved),
        });
        let state = State(ApiState::new(core, false, false).with_openvscode(controller.clone()));
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        store
            .transaction(|transaction| {
                transaction.execute_batch(
                    "CREATE TRIGGER reject_openvscode_outcome BEFORE INSERT ON kv \
                     WHEN NEW.namespace = 'audit.records' AND \
                          (SELECT COUNT(*) FROM kv WHERE namespace = 'audit.records') >= 1 \
                     BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
                )?;
                Ok(())
            })
            .unwrap();

        let response = start_openvscode(
            state,
            headers,
            Json(OpenVsCodeStartRequest {
                selected_file: "notes/example.txt".into(),
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(controller.starts.load(Ordering::SeqCst), 1);
        assert_eq!(controller.stops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn openvscode_status_distinguishes_configuration_and_account_permission() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .create_user(
                "editor-status-user",
                "Editor Status User",
                "editor-status-password-long-enough",
                false,
            )
            .unwrap();
        let session = core
            .auth
            .authenticate_password("editor-status-user", "editor-status-password-long-enough")
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );

        let no_runtime = openvscode_status(
            State(ApiState::new(Arc::clone(&core), false, false)),
            headers.clone(),
        )
        .await;
        assert_eq!(no_runtime.status(), StatusCode::OK);
        let body = to_bytes(no_runtime.into_body(), 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ready"], false);
        assert_eq!(value["reason"], "not_configured");

        let controller = Arc::new(OpenVsCodeControllerTestDouble {
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            launches: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            outcome: Mutex::new(OpenVsCodeCommitOutcome::Saved),
        });
        let state = State(ApiState::new(core.clone(), false, false).with_openvscode(controller));
        let denied = openvscode_status(state.clone(), headers.clone()).await;
        let body = to_bytes(denied.into_body(), 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ready"], false);
        assert_eq!(value["reason"], "permission_required");

        core.policy
            .upsert_rule(&AclRule {
                id: "editor-status-start".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("editor-status-user".into()),
                resource: "openvscode".into(),
                action: "openvscode.start".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let ready = openvscode_status(state, headers).await;
        let body = to_bytes(ready.into_body(), 1024).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ready"], true);
        assert_eq!(value["reason"], "ready");
    }

    #[test]
    fn legacy_ui_preferences_default_all_widget_visibility_to_visible() {
        let preferences: UiPreferences = serde_json::from_value(serde_json::json!({
            "nav": {"home": true, "network": true, "files": true, "apps": true, "management": true},
            "widget_order": ["load", "memory", "uptime", "platform"],
            "theme": "light"
        }))
        .unwrap();
        assert!(validate_ui_preferences(&preferences).is_ok());
        assert_eq!(preferences.nav_order, default_nav_order());
        assert_eq!(preferences.accent, "violet");
        assert_eq!(preferences.motion, "full");
        assert!(
            preferences
                .widget_visibility
                .values()
                .all(|visible| *visible)
        );
        let invalid_accent = UiPreferences {
            accent: "unknown".into(),
            ..UiPreferences::default()
        };
        assert_eq!(
            validate_ui_preferences(&invalid_accent),
            Err("accent preference is invalid")
        );
        let invalid_motion = UiPreferences {
            motion: "always".into(),
            ..UiPreferences::default()
        };
        assert_eq!(
            validate_ui_preferences(&invalid_motion),
            Err("motion preference is invalid")
        );
    }

    #[test]
    fn generation_artifact_upload_is_bounded_and_base64_decoded() {
        let result = decode_generation_artifact(GenerationArtifactUpload {
            files: vec![GenerationArtifactUploadFile {
                path: "generation.json".into(),
                data_base64: BASE64.encode(b"{}"),
            }],
        });
        assert!(result.is_ok());
        let files = match result {
            Ok(files) => files,
            Err(_) => unreachable!(),
        };
        assert_eq!(files[0].path, "generation.json");
        assert_eq!(files[0].contents, b"{}");
        assert!(
            decode_generation_artifact(GenerationArtifactUpload {
                files: vec![GenerationArtifactUploadFile {
                    path: "generation.json".into(),
                    data_base64: "not base64".into(),
                }],
            })
            .is_err()
        );
    }
    use homekhelper_secrets::{SecretBackendKind, SecretStore};
    use homekhelper_state::StateStore;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::JwkSet};
    use std::{collections::HashMap, sync::Mutex};

    struct UiTestPlugin(&'static str);

    #[async_trait]
    impl homekhelper_plugin_api::Plugin for UiTestPlugin {
        fn metadata(&self) -> homekhelper_plugin_api::PluginMetadata {
            homekhelper_plugin_api::PluginMetadata {
                id: self.0.into(),
                name: self.0.into(),
                version: "1.0.0".into(),
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: homekhelper_plugin_api::PluginTier::CompileTime,
                platforms: vec![std::env::consts::OS.into()],
            }
        }

        fn ui(&self) -> Vec<homekhelper_plugin_api::UiContribution> {
            vec![homekhelper_plugin_api::UiContribution::Page {
                route: format!("/{}", self.0),
                title: self.0.into(),
                icon: "page".into(),
            }]
        }
    }

    #[tokio::test]
    async fn plugin_ui_hides_pages_without_per_plugin_access() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.plugins
            .register(Arc::new(UiTestPlugin("visible.plugin")))
            .await
            .unwrap();
        core.plugins
            .register(Arc::new(UiTestPlugin("hidden.plugin")))
            .await
            .unwrap();
        let user = core
            .auth
            .create_user(
                "limited-ui-user",
                "Limited UI user",
                "limited-ui-user-password-is-long-enough",
                false,
            )
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "limited-ui-visible-plugin".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: "plugin:visible.plugin".into(),
                action: "plugin.view".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();

        let pages = visible_plugin_ui(&core, &user.subject(), BTreeMap::new()).await;
        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].0, "visible.plugin");
        let plugins = visible_plugin_metadata(&core, &user.subject(), BTreeMap::new()).await;
        assert_eq!(plugins.len(), 1);
        assert_eq!(plugins[0].id, "visible.plugin");
        let statuses = visible_plugin_statuses(&core, &user.subject(), BTreeMap::new()).await;
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].0.id, "visible.plugin");
    }

    #[derive(Default)]
    struct TestExternalPlugins {
        changes: Mutex<Vec<(String, bool)>>,
    }

    #[async_trait]
    impl ExternalPluginController for TestExternalPlugins {
        fn list(&self) -> anyhow::Result<Vec<ExternalPluginStatus>> {
            Ok(vec![ExternalPluginStatus {
                id: "example.wasm".into(),
                name: "Example WASM".into(),
                version: "1.0.0".into(),
                kind: "wasm".into(),
                enabled: true,
                loaded: true,
                dependencies: Vec::new(),
                enabled_dependents: Vec::new(),
                dependencies_ready: true,
            }])
        }

        fn contains(&self, id: &str) -> bool {
            id == "example.wasm"
        }

        async fn set_enabled(&self, id: &str, enabled: bool) -> anyhow::Result<()> {
            self.changes
                .lock()
                .expect("test external plugin lock poisoned")
                .push((id.into(), enabled));
            Ok(())
        }

        fn validate_removal(&self, id: &str) -> anyhow::Result<()> {
            if self.contains(id) {
                Ok(())
            } else {
                anyhow::bail!("plugin is not installed")
            }
        }
    }

    #[derive(Default)]
    struct TestGenerationJobs {
        removals: Mutex<Vec<(String, String)>>,
        core_release_refreshes: Mutex<Vec<String>>,
        core_release_preparations: Mutex<Vec<(String, String)>>,
    }

    #[async_trait]
    impl GenerationJobController for TestGenerationJobs {
        fn list(&self) -> anyhow::Result<Vec<GenerationJobStatus>> {
            Ok(Vec::new())
        }

        async fn refresh_core_release(
            &self,
            tag: &str,
        ) -> anyhow::Result<CoreReleaseRefreshResult> {
            self.core_release_refreshes
                .lock()
                .expect("test core release refresh lock poisoned")
                .push(tag.to_owned());
            Ok(CoreReleaseRefreshResult {
                tag: tag.to_owned(),
                target: "linux-x86_64".into(),
                state: "snapshot_refreshed".into(),
            })
        }

        async fn prepare_core_release(
            &self,
            job_id: &str,
            tag: &str,
        ) -> anyhow::Result<GenerationJobStatus> {
            self.core_release_preparations
                .lock()
                .expect("test core release preparation lock poisoned")
                .push((job_id.to_owned(), tag.to_owned()));
            Ok(GenerationJobStatus {
                id: job_id.to_owned(),
                activate: false,
                core_release_tag: Some(tag.to_owned()),
                state: "staged".into(),
                generation_id: Some("00000000-0000-4000-8000-000000000001".into()),
                message: None,
                plugin_id: None,
                version_requirement: None,
                plugin_operation: None,
            })
        }

        fn plugin_builder_configured(&self) -> bool {
            true
        }

        async fn remove_plugin(
            &self,
            job_id: &str,
            plugin_id: &str,
        ) -> anyhow::Result<GenerationJobStatus> {
            self.removals
                .lock()
                .expect("test generation job lock poisoned")
                .push((job_id.to_owned(), plugin_id.to_owned()));
            Ok(GenerationJobStatus {
                id: job_id.to_owned(),
                activate: true,
                core_release_tag: None,
                state: "installing".into(),
                generation_id: None,
                message: None,
                plugin_id: Some(plugin_id.to_owned()),
                version_requirement: None,
                plugin_operation: Some("remove".into()),
            })
        }

        async fn create(&self, _activate: bool) -> anyhow::Result<GenerationJobStatus> {
            anyhow::bail!("unused test operation")
        }

        async fn stage(
            &self,
            _id: &str,
            _files: Vec<GenerationArtifactFile>,
        ) -> anyhow::Result<GenerationJobStatus> {
            anyhow::bail!("unused test operation")
        }

        async fn start(&self, _id: &str) -> anyhow::Result<GenerationJobStatus> {
            anyhow::bail!("unused test operation")
        }
    }

    fn administrator_headers(core: &Core) -> HeaderMap {
        let administrator = core
            .auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let token = core.auth.issue_api_token(administrator.id).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn core_release_refresh_api_is_admin_gated_and_accepts_only_semver_tags() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let admin_session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user("member", "Member", "member password is long enough", false)
            .unwrap();
        let member_session = core
            .auth
            .authenticate_password("member", "member password is long enough")
            .unwrap();
        let generation_jobs = Arc::new(TestGenerationJobs::default());
        let state =
            State(ApiState::new(core, false, true).with_generation_jobs(generation_jobs.clone()));
        let session_headers = |session: &homekhelper_auth::Session| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
            );
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(&session.csrf_token).unwrap(),
            );
            headers
        };
        let request = || {
            Json(RefreshCoreReleaseRequest {
                tag: "v1.2.3-rc.1".into(),
            })
        };

        let forbidden =
            refresh_core_release(state.clone(), session_headers(&member_session), request()).await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(
            generation_jobs
                .core_release_refreshes
                .lock()
                .unwrap()
                .is_empty()
        );

        let response =
            refresh_core_release(state.clone(), session_headers(&admin_session), request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
            .await
            .unwrap();
        let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["tag"], "v1.2.3-rc.1");
        assert_eq!(result["target"], "linux-x86_64");
        assert_eq!(result["state"], "snapshot_refreshed");
        assert_eq!(
            generation_jobs
                .core_release_refreshes
                .lock()
                .unwrap()
                .as_slice(),
            &["v1.2.3-rc.1"]
        );

        let invalid = refresh_core_release(
            state,
            session_headers(&admin_session),
            Json(RefreshCoreReleaseRequest {
                tag: "https://attacker.invalid/v1.2.3".into(),
            }),
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            generation_jobs.core_release_refreshes.lock().unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn core_release_prepare_is_admin_gated_and_accepts_only_typed_tags_and_job_ids() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let admin_session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user("member", "Member", "member password is long enough", false)
            .unwrap();
        let member_session = core
            .auth
            .authenticate_password("member", "member password is long enough")
            .unwrap();
        let jobs = Arc::new(TestGenerationJobs::default());
        let state = State(ApiState::new(core, false, true).with_generation_jobs(jobs.clone()));
        let session_headers = |session: &homekhelper_auth::Session| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
            );
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(&session.csrf_token).unwrap(),
            );
            headers
        };
        let job_id = "00000000-0000-4000-8000-000000000001";

        let forbidden = prepare_core_release(
            state.clone(),
            session_headers(&member_session),
            Json(PrepareCoreReleaseRequest {
                job_id: job_id.into(),
                tag: "v1.2.3".into(),
            }),
        )
        .await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(jobs.core_release_preparations.lock().unwrap().is_empty());

        let staged = prepare_core_release(
            state.clone(),
            session_headers(&admin_session),
            Json(PrepareCoreReleaseRequest {
                job_id: job_id.into(),
                tag: "v1.2.3-rc.1".into(),
            }),
        )
        .await;
        assert_eq!(staged.status(), StatusCode::OK);
        let body = axum::body::to_bytes(staged.into_body(), 8 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["tag"], "v1.2.3-rc.1");
        assert_eq!(value["job"]["state"], "staged");

        let invalid = prepare_core_release(
            state.clone(),
            session_headers(&admin_session),
            Json(PrepareCoreReleaseRequest {
                job_id: job_id.into(),
                tag: "https://attacker.invalid/v1.2.3".into(),
            }),
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        let invalid_job = prepare_core_release(
            state.clone(),
            session_headers(&admin_session),
            Json(PrepareCoreReleaseRequest {
                job_id: "/var/lib/homekhelper".into(),
                tag: "v1.2.3".into(),
            }),
        )
        .await;
        assert_eq!(invalid_job.status(), StatusCode::BAD_REQUEST);
        assert!(
            serde_json::from_value::<PrepareCoreReleaseRequest>(serde_json::json!({
                "job_id": job_id,
                "tag": "v1.2.3",
                "url": "https://attacker.invalid"
            }))
            .is_err()
        );
        let dispatched = jobs.core_release_preparations.lock().unwrap();
        assert_eq!(
            dispatched.as_slice(),
            &[(job_id.into(), "v1.2.3-rc.1".into())]
        );
    }

    fn application_proxy_test_state(
        allow: bool,
        proxy: RecordingApplicationProxy,
    ) -> (ApiState, Session) {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "proxy-user",
                "Proxy User",
                "proxy-user-test-password-long-enough",
                false,
            )
            .unwrap();
        let session = core
            .auth
            .authenticate_password("proxy-user", "proxy-user-test-password-long-enough")
            .unwrap();
        if allow {
            core.policy
                .upsert_rule(&AclRule {
                    id: "proxy-user-app-open".into(),
                    priority: 100,
                    subject: homekhelper_core::AclSubject::User("proxy-user".into()),
                    resource: "app:demo".into(),
                    action: "app.open".into(),
                    effect: homekhelper_core::AclEffect::Allow,
                })
                .unwrap();
        }
        let state = ApiState::new(core, true, false).with_application_proxy(Arc::new(proxy));
        let _ = user;
        (state, session)
    }

    #[tokio::test]
    async fn app_proxy_requires_browser_cookie_and_never_accepts_bearer_only() {
        let proxy = RecordingApplicationProxy::new();
        let (state, _) = application_proxy_test_state(true, proxy.clone());
        let unauthenticated = Request::builder()
            .uri("/api/v1/apps/demo/proxy/")
            .body(Body::empty())
            .unwrap();
        let response =
            app_proxy_browser(state.clone(), "demo".into(), String::new(), unauthenticated).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let bearer_only = Request::builder()
            .uri("/api/v1/apps/demo/proxy/")
            .header(axum::http::header::AUTHORIZATION, "Bearer some-api-token")
            .body(Body::empty())
            .unwrap();
        let response =
            app_proxy_browser(state.clone(), "demo".into(), String::new(), bearer_only).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // A bearer header cannot be used as a browser credential even beside a cookie.
        let with_both = Request::builder()
            .uri("/api/v1/apps/demo/proxy/")
            .header(axum::http::header::AUTHORIZATION, "Bearer some-api-token")
            .header(axum::http::header::COOKIE, "homekhelper_session=present")
            .body(Body::empty())
            .unwrap();
        let response = app_proxy_browser(state, "demo".into(), String::new(), with_both).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(proxy.calls().is_empty());
    }

    #[tokio::test]
    async fn app_proxy_checks_app_open_acl_for_every_request() {
        let proxy = RecordingApplicationProxy::new();
        let (state, session) = application_proxy_test_state(false, proxy.clone());
        let request = Request::builder()
            .uri("/api/v1/apps/demo/proxy/index.html")
            .header(
                axum::http::header::COOKIE,
                format!("homekhelper_session={}", session.token),
            )
            .body(Body::empty())
            .unwrap();
        let response = app_proxy_browser(state, "demo".into(), "index.html".into(), request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(proxy.calls().is_empty());
    }

    #[tokio::test]
    async fn app_proxy_requires_csrf_for_unsafe_method_and_delegates_valid_request() {
        let proxy = RecordingApplicationProxy::new();
        let (state, session) = application_proxy_test_state(true, proxy.clone());
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/apps/demo/proxy/api/update?mode=fast")
            .header(
                axum::http::header::COOKIE,
                format!("homekhelper_session={}", session.token),
            )
            .body(Body::empty())
            .unwrap();
        let response =
            app_proxy_browser(state.clone(), "demo".into(), "api/update".into(), request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(proxy.calls().is_empty());

        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/apps/demo/proxy/api/update?mode=fast")
            .header(
                axum::http::header::COOKIE,
                format!("homekhelper_session={}; app_session=keep", session.token),
            )
            .header("x-csrf-token", session.csrf_token.clone())
            .body(Body::from("payload"))
            .unwrap();
        request.headers_mut().insert(
            "x-homekhelper-node-ticket",
            HeaderValue::from_static("opaque-ticket"),
        );
        let response = app_proxy_browser(state, "demo".into(), "api/update".into(), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let calls = proxy.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].app_id, "demo");
        assert_eq!(calls[0].subject.as_deref(), Some("proxy-user"));
        assert_eq!(calls[0].method, Method::POST);
        assert_eq!(calls[0].uri, "/api/update?mode=fast");
        assert!(!calls[0].homekhelper_cookie);
        assert!(!calls[0].csrf_header);
        assert!(calls[0].ticket_header);
        assert!(!calls[0].from_node);
        assert_eq!(
            calls[0].body_sha256.as_deref(),
            Some(hex::encode(sha2::Sha256::digest(b"payload")).as_str())
        );
    }

    #[tokio::test]
    async fn app_proxy_rejects_traversal_paths() {
        let proxy = RecordingApplicationProxy::new();
        let (state, session) = application_proxy_test_state(true, proxy.clone());
        let request = Request::builder()
            .uri("/api/v1/apps/demo/proxy/../etc/passwd")
            .header(
                axum::http::header::COOKIE,
                format!("homekhelper_session={}", session.token),
            )
            .body(Body::empty())
            .unwrap();
        let response =
            app_proxy_browser(state, "demo".into(), "../etc/passwd".into(), request).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(proxy.calls().is_empty());
    }

    #[tokio::test]
    async fn browser_websocket_checks_origin_session_acl_and_echoes_frames() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let proxy = RecordingApplicationProxy::new();
        let (state, session) = application_proxy_test_state(true, proxy.clone());
        // Reproduce the reported order: an authorized HTTP app request succeeds first, then a
        // WebSocket for the same app and session must be authorized by the same app.open ACL.
        let http_request = Request::builder()
            .uri("/api/v1/apps/demo/proxy/health?probe=before-websocket")
            .header(
                axum::http::header::COOKIE,
                format!("homekhelper_session={}", session.token),
            )
            .body(Body::empty())
            .unwrap();
        let http_response =
            app_proxy_browser(state.clone(), "demo".into(), "health".into(), http_request).await;
        assert_eq!(http_response.status(), StatusCode::OK);
        assert_eq!(proxy.calls().len(), 1);
        assert_eq!(proxy.calls()[0].uri, "/health?probe=before-websocket");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });

        let mut foreign = format!("ws://{address}/api/v1/apps/demo/proxy/socket")
            .into_client_request()
            .unwrap();
        foreign.headers_mut().insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_static("http://foreign.example"),
        );
        foreign.headers_mut().insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        let error = tokio_tungstenite::connect_async(foreign).await.unwrap_err();
        let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
            panic!("foreign WebSocket origin must be rejected during HTTP handshake");
        };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            proxy.calls().len(),
            1,
            "foreign origin must not invoke the app"
        );

        let mut browser = format!("ws://{address}/api/v1/apps/demo/proxy/socket")
            .into_client_request()
            .unwrap();
        browser.headers_mut().insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_str(&format!("http://{address}")).unwrap(),
        );
        browser.headers_mut().insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(browser).await.unwrap();
        socket
            .send(tokio_tungstenite::tungstenite::Message::Text(
                "api-echo".into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            socket.next().await.unwrap().unwrap(),
            tokio_tungstenite::tungstenite::Message::Text("api-echo".into())
        );
        assert_eq!(proxy.calls().len(), 2);
        assert!(!proxy.calls()[1].homekhelper_cookie);
        assert_eq!(proxy.calls()[1].app_id, "demo");
        assert_eq!(proxy.calls()[1].subject.as_deref(), Some("proxy-user"));
        assert_eq!(proxy.calls()[1].uri, "/socket");
        server.abort();
    }

    #[tokio::test]
    async fn events_websocket_rejects_cross_site_cookie_handshakes() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let server_core = core.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router(ApiState::new(server_core, false, false)))
                .await
                .unwrap();
        });

        let mut foreign = format!("ws://{address}/api/v1/events")
            .into_client_request()
            .unwrap();
        foreign.headers_mut().insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_static("http://attacker.example"),
        );
        foreign.headers_mut().insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        let error = tokio_tungstenite::connect_async(foreign).await.unwrap_err();
        let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
            panic!("cross-site event WebSocket must be rejected during HTTP handshake");
        };
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let mut browser = format!("ws://{address}/api/v1/events")
            .into_client_request()
            .unwrap();
        browser.headers_mut().insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_str(&format!("http://{address}")).unwrap(),
        );
        browser.headers_mut().insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        let (mut socket, _) = tokio_tungstenite::connect_async(browser).await.unwrap();
        socket.close(None).await.unwrap();
        server.abort();
    }

    #[test]
    fn app_websocket_requires_an_exact_same_origin() {
        let core = Arc::new(Core::new(
            homekhelper_state::StateStore::open(":memory:").unwrap(),
        ));
        let state = ApiState::new(Arc::clone(&core), false, false);
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::HOST, "home.local:9080".parse().unwrap());
        headers.insert(
            axum::http::header::ORIGIN,
            "http://home.local:9080".parse().unwrap(),
        );
        assert!(valid_same_origin(&state, &headers));

        headers.insert(
            axum::http::header::ORIGIN,
            "http://home.local.attacker.test:9080".parse().unwrap(),
        );
        assert!(!valid_same_origin(&state, &headers));
        headers.insert(
            axum::http::header::ORIGIN,
            "https://home.local:9080".parse().unwrap(),
        );
        assert!(!valid_same_origin(&state, &headers));
        headers.insert(
            axum::http::header::ORIGIN,
            "http://home.local:9080/elsewhere".parse().unwrap(),
        );
        assert!(!valid_same_origin(&state, &headers));

        let secure_state = ApiState::new(core, false, true);
        headers.insert(
            axum::http::header::ORIGIN,
            "https://home.local:9080".parse().unwrap(),
        );
        assert!(valid_same_origin(&secure_state, &headers));
        headers.remove(axum::http::header::ORIGIN);
        assert!(!valid_same_origin(&secure_state, &headers));
        headers.insert(axum::http::header::ORIGIN, "not an origin".parse().unwrap());
        assert!(!valid_same_origin(&secure_state, &headers));
        headers.insert(
            axum::http::header::ORIGIN,
            "https://home.local:9080".parse().unwrap(),
        );
        headers.append(
            axum::http::header::ORIGIN,
            "https://home.local:9080".parse().unwrap(),
        );
        assert!(!valid_same_origin(&secure_state, &headers));
    }

    #[tokio::test]
    async fn node_proxy_delegates_peer_auth_and_strips_browser_session() {
        let proxy = RecordingApplicationProxy::new();
        let (state, session) = application_proxy_test_state(true, proxy.clone());
        let request = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/node-proxy/apps/demo/health?detail=1")
            .header(
                axum::http::header::COOKIE,
                format!("homekhelper_session={}; app_session=keep", session.token),
            )
            .header("x-homekhelper-node-ticket", "signed-peer-ticket")
            .body(Body::from("payload"))
            .unwrap();
        let response = app_proxy_node(state, "demo".into(), "health".into(), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let calls = proxy.calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].from_node);
        assert_eq!(calls[0].uri, "/health?detail=1");
        assert!(calls[0].ticket_header);
        assert!(!calls[0].homekhelper_cookie);
        assert_eq!(calls[0].subject, None);
        assert_eq!(
            calls[0].body_sha256.as_deref(),
            Some(hex::encode(sha2::Sha256::digest(b"payload")).as_str())
        );
    }

    #[test]
    fn trusted_policy_context_accepts_only_a_valid_daemon_derived_ip() {
        let mut untrusted_forwarded = HeaderMap::new();
        untrusted_forwarded.insert("x-forwarded-for", "100.64.0.12".parse().unwrap());
        assert!(trusted_policy_context(&untrusted_forwarded).is_empty());

        let mut headers = HeaderMap::new();
        headers.insert(TRUSTED_SOURCE_IP_HEADER, "100.64.0.12".parse().unwrap());
        assert_eq!(
            trusted_policy_context(&headers)
                .get("source_ip")
                .map(String::as_str),
            Some("100.64.0.12")
        );
        headers.insert(TRUSTED_SOURCE_IP_HEADER, "not-an-ip".parse().unwrap());
        assert!(trusted_policy_context(&headers).is_empty());
    }

    #[tokio::test]
    async fn nested_plugin_authorization_receives_only_the_outer_peps_trusted_context() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "context-user",
                "Context User",
                "context-user-password-is-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "nested-context-operation".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("context-user".into()),
                resource: "plugin:test.context-check".into(),
                action: "test.invoke".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "nested-context-app-open".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::Context {
                    key: "source_ip".into(),
                    value: "100.64.0.12".into(),
                },
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.plugins
            .register(Arc::new(NestedContextCheckPlugin))
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        // A caller-supplied forwarded header alone is ignored by trusted_policy_context and
        // therefore cannot satisfy the app ACL during a nested plugin check.
        headers.insert("x-forwarded-for", "100.64.0.12".parse().unwrap());
        let state = State(ApiState::new(Arc::clone(&core), false, false));
        let response = plugin_invoke(
            state.clone(),
            headers.clone(),
            Path(("test.context-check".into(), "check".into())),
            Json(serde_json::json!({})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["allowed"],
            false
        );

        // This internal header models the value added only by trusted_request_context after
        // validating the socket peer or the configured TLS proxy. The outer PEP and nested check
        // receive the same value.
        headers.insert(TRUSTED_SOURCE_IP_HEADER, "100.64.0.12".parse().unwrap());
        let response = plugin_invoke(
            state.clone(),
            headers,
            Path(("test.context-check".into(), "check".into())),
            Json(serde_json::json!({})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["allowed"],
            true
        );

        core.policy.remove_rule("nested-context-app-open").unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "nested-context-app-open-local".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("context-user".into()),
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let mut context_free_headers = HeaderMap::new();
        context_free_headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        let response = plugin_invoke(
            state,
            context_free_headers,
            Path(("test.context-check".into(), "check".into())),
            Json(serde_json::json!({})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["allowed"],
            true
        );
    }

    #[tokio::test]
    async fn plugin_operations_expose_only_validated_input_schema_metadata() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "schema-ui-user",
                "Schema UI User",
                "schema-ui-user-password-is-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "schema-ui-plugin-view".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("schema-ui-user".into()),
                resource: "plugin:test.schema-guard".into(),
                action: "plugin.view".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.plugins
            .register(Arc::new(SchemaGuardTestPlugin(Arc::new(AtomicBool::new(
                false,
            )))))
            .await
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );

        let response = plugin_operations(
            State(ApiState::new(core, false, false)),
            headers,
            Path("test.schema-guard".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let operations: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(operations[0]["id"], "run");
        assert_eq!(operations[0]["input_schema"]["type"], "object");
        assert_eq!(operations[0]["input_schema"]["required"][0], "name");
        assert_eq!(
            operations[0]["input_schema"]["properties"]["name"]["type"],
            "string"
        );
    }

    #[tokio::test]
    async fn plugin_operations_hide_schema_from_callers_without_plugin_view_access() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "schema-ui-denied",
                "Schema UI Denied",
                "schema-ui-denied-password-is-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        core.plugins
            .register(Arc::new(SchemaGuardTestPlugin(Arc::new(AtomicBool::new(
                false,
            )))))
            .await
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );

        let response = plugin_operations(
            State(ApiState::new(core, false, false)),
            headers,
            Path("test.schema-guard".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn s3_restore_recovery_http_enforces_browser_csrf_and_plan_acl() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "s3-recovery-browser",
                "S3 Recovery Browser",
                "s3-recovery-browser-password-is-long-enough",
                false,
            )
            .unwrap();
        let session = core
            .auth
            .authenticate_password(
                "s3-recovery-browser",
                "s3-recovery-browser-password-is-long-enough",
            )
            .unwrap();
        let invocations = Arc::new(AtomicUsize::new(0));
        core.plugins
            .register(Arc::new(S3StagingAuthorizationTestPlugin(Arc::clone(
                &invocations,
            ))))
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = router(ApiState::new(Arc::clone(&core), false, false));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = reqwest::Client::new();
        let url = |operation: &str| {
            format!("http://{address}/api/v1/plugins/backup.s3/operations/{operation}")
        };
        let request = |operation: &str, include_csrf: bool| {
            let request = client
                .post(url(operation))
                .header(
                    reqwest::header::COOKIE,
                    format!("homekhelper_session={}", session.token),
                )
                .json(&serde_json::json!({
                    "id":"offsite",
                    "staging_id":"0123456789abcdef0123456789abcdef",
                    "confirmation":"DISCARD S3 RESTORE STAGING 0123456789abcdef0123456789abcdef"
                }));
            if include_csrf {
                request.header("x-csrf-token", &session.csrf_token)
            } else {
                request
            }
        };

        let missing_csrf = request("staging_status", false).send().await.unwrap();
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(invocations.load(Ordering::SeqCst), 0);

        let no_acl = request("staging_status", true).send().await.unwrap();
        assert_eq!(no_acl.status(), StatusCode::FORBIDDEN);
        assert_eq!(invocations.load(Ordering::SeqCst), 0);

        core.policy
            .upsert_rule(&AclRule {
                id: "s3-recovery-view-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: "backup.s3:offsite".into(),
                action: "backup.s3.view".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let status = request("staging_status", true).send().await.unwrap();
        assert_eq!(status.status(), StatusCode::OK);
        assert_eq!(
            status.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!([])
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 1);

        let view_only = request("discard_staging", true).send().await.unwrap();
        assert_eq!(view_only.status(), StatusCode::FORBIDDEN);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);

        core.policy
            .upsert_rule(&AclRule {
                id: "s3-recovery-restore-allow".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: "backup.s3:offsite".into(),
                action: "backup.s3.restore".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "s3-recovery-restore-deny".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User(user.username.clone()),
                resource: "backup.s3:offsite".into(),
                action: "backup.s3.restore".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        let denied_by_policy = request("discard_staging", true).send().await.unwrap();
        assert_eq!(denied_by_policy.status(), StatusCode::FORBIDDEN);
        assert_eq!(invocations.load(Ordering::SeqCst), 1);

        core.policy.remove_rule("s3-recovery-restore-deny").unwrap();
        let discarded = request("discard_staging", true).send().await.unwrap();
        assert_eq!(discarded.status(), StatusCode::OK);
        assert_eq!(
            discarded.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({"discarded":true})
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn declared_plugin_schema_rejects_input_before_resource_resolution() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "schema-user",
                "Schema User",
                "schema-user-password-is-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "schema-guard-operation".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("schema-user".into()),
                resource: "plugin:test.schema-guard".into(),
                action: "test.invoke".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let resource_was_resolved = Arc::new(AtomicBool::new(false));
        core.plugins
            .register(Arc::new(SchemaGuardTestPlugin(Arc::clone(
                &resource_was_resolved,
            ))))
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        let state = State(ApiState::new(Arc::clone(&core), false, false));
        let response = plugin_invoke(
            state.clone(),
            headers.clone(),
            Path(("test.schema-guard".into(), "run".into())),
            Json(serde_json::json!({"name":true})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(!resource_was_resolved.load(Ordering::Acquire));

        let response = plugin_invoke(
            state,
            headers,
            Path(("test.schema-guard".into(), "run".into())),
            Json(serde_json::json!({"name":"guest"})),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(resource_was_resolved.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn browser_app_open_returns_one_use_post_route_without_token_in_url() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "route-user",
                "Route User",
                "route-user-password-is-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "route-app-open".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("route-user".into()),
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.plugins
            .register(Arc::new(AppOpenTestPlugin))
            .await
            .unwrap();
        core.plugins
            .register(Arc::new(NodeRoutingTestPlugin))
            .await
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        let response = app_open(
            State(ApiState::new(Arc::clone(&core), false, true)),
            headers,
            Path("jellyfin".into()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["mode"], "handoff");
        assert_eq!(
            payload["redemption_url"],
            "https://node-b.example.test/api/v1/apps/jellyfin/redeem"
        );
        assert_eq!(
            payload["handoff"]["endpoint"],
            "https://media-node.example.test/"
        );
        assert!(!payload["redemption_url"].as_str().unwrap().contains('?'));
        assert!(
            !payload["redemption_url"]
                .as_str()
                .unwrap()
                .contains("signature")
        );
    }

    #[tokio::test]
    async fn destination_app_redemption_uses_local_account_and_acl() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "route-user",
                "Route User",
                "route-user-password-is-long-enough",
                false,
            )
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "destination-app-open".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("route-user".into()),
                resource: "app:jellyfin".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.plugins
            .register(Arc::new(NodeRoutingTestPlugin))
            .await
            .unwrap();
        let handoff = serde_json::json!({
            "version":1,
            "issuer_node_id":"node-a",
            "audience_node_id":"node-b",
            "subject_id":user.id,
            "subject_username":"route-user",
            "resource":"app:jellyfin",
            "endpoint":"https://media-node.example.test/",
            "action":"app.open",
            "issued_at_unix_seconds":1,
            "expires_at_unix_seconds":31,
            "nonce":"ab".repeat(32),
            "signature":"signed-by-the-node-plugin",
        });
        let response = redeem_app_open(
            State(ApiState::new(Arc::clone(&core), false, true)),
            HeaderMap::new(),
            Path("jellyfin".into()),
            Form(AppOpenRedemptionForm {
                handoff: serde_json::to_string(&handoff).unwrap(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::LOCATION)
                .unwrap(),
            "https://media-node.example.test/"
        );

        let mut invalid_signature = handoff.clone();
        invalid_signature["signature"] = serde_json::json!("invalid");
        let invalid_response = redeem_app_open(
            State(ApiState::new(Arc::clone(&core), false, true)),
            HeaderMap::new(),
            Path("jellyfin".into()),
            Form(AppOpenRedemptionForm {
                handoff: serde_json::to_string(&invalid_signature).unwrap(),
            }),
        )
        .await;
        assert_eq!(invalid_response.status(), StatusCode::FORBIDDEN);
        let invalid_body = axum::body::to_bytes(invalid_response.into_body(), usize::MAX)
            .await
            .unwrap();

        let mut missing_local_account = handoff.clone();
        missing_local_account["subject_username"] = serde_json::json!("not-a-local-user");
        let missing_response = redeem_app_open(
            State(ApiState::new(Arc::clone(&core), false, true)),
            HeaderMap::new(),
            Path("jellyfin".into()),
            Form(AppOpenRedemptionForm {
                handoff: serde_json::to_string(&missing_local_account).unwrap(),
            }),
        )
        .await;
        assert_eq!(missing_response.status(), StatusCode::FORBIDDEN);
        let missing_body = axum::body::to_bytes(missing_response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(missing_body, invalid_body);

        core.auth
            .create_user(
                "disabled-route-user",
                "Disabled Route User",
                "disabled-route-user-password-long-enough",
                false,
            )
            .unwrap();
        core.auth
            .update_user(
                "disabled-route-user",
                UserUpdate {
                    enabled: Some(false),
                    ..UserUpdate::default()
                },
            )
            .unwrap();
        let mut disabled_local_account = handoff.clone();
        disabled_local_account["subject_username"] = serde_json::json!("disabled-route-user");
        let disabled_response = redeem_app_open(
            State(ApiState::new(Arc::clone(&core), false, true)),
            HeaderMap::new(),
            Path("jellyfin".into()),
            Form(AppOpenRedemptionForm {
                handoff: serde_json::to_string(&disabled_local_account).unwrap(),
            }),
        )
        .await;
        assert_eq!(disabled_response.status(), StatusCode::FORBIDDEN);
        let disabled_body = axum::body::to_bytes(disabled_response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(disabled_body, invalid_body);

        core.policy.remove_rule("destination-app-open").unwrap();
        let denied = redeem_app_open(
            State(ApiState::new(core, false, true)),
            HeaderMap::new(),
            Path("jellyfin".into()),
            Form(AppOpenRedemptionForm {
                handoff: serde_json::to_string(&handoff).unwrap(),
            }),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn external_proxy_context_requires_an_exact_trusted_peer_and_one_address() {
        let proxy = "127.0.0.1".parse().unwrap();
        assert_eq!(
            trusted_source_from_peer(true, &[proxy], proxy, Some("100.64.0.12")),
            Some("100.64.0.12".parse().unwrap())
        );
        assert!(trusted_source_from_peer(true, &[], proxy, Some("100.64.0.12")).is_none());
        assert!(
            trusted_source_from_peer(true, &[proxy], proxy, Some("100.64.0.12, 127.0.0.1"))
                .is_none()
        );
        assert!(trusted_source_from_peer(true, &[], "100.64.0.2".parse().unwrap(), None).is_none());
    }

    #[tokio::test]
    async fn policy_diagnostic_rejects_caller_supplied_trusted_context() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .create_user(
                "diagnostic-user",
                "Diagnostic user",
                "diagnostic-user-password-is-long-enough",
                false,
            )
            .unwrap();
        let token = core.auth.issue_api_token(user.id).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", token.token).parse().unwrap(),
        );
        core.policy
            .upsert_rule(&AclRule {
                id: "diagnostic-access".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("diagnostic-user".into()),
                resource: "policy".into(),
                action: "policy.manage".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "network-context-only".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::Context {
                    key: "source_ip".into(),
                    value: "100.64.0.12".into(),
                },
                resource: "diagnostic:network".into(),
                action: "diagnostic.read".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let response = policy_check(
            State(ApiState::new(core, false, false)),
            headers,
            Json(PolicyRequest {
                resource: "diagnostic:network".into(),
                action: "diagnostic.read".into(),
                context: [("source_ip".into(), "100.64.0.12".into())]
                    .into_iter()
                    .collect(),
            }),
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let decision: homekhelper_core::PolicyDecision = serde_json::from_slice(&body).unwrap();
        assert!(!decision.allowed);
    }

    #[tokio::test]
    async fn hsts_is_sent_only_for_explicit_external_tls() {
        let tls = security_headers(StatusCode::OK.into_response(), true).await;
        assert_eq!(
            tls.headers()
                .get("strict-transport-security")
                .and_then(|value| value.to_str().ok()),
            Some("max-age=15552000")
        );
        let loopback = security_headers(StatusCode::OK.into_response(), false).await;
        assert!(!loopback.headers().contains_key("strict-transport-security"));
    }

    #[tokio::test]
    async fn external_plugin_lifecycle_requires_an_existing_admin_managed_extension() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let headers = administrator_headers(&core);
        let controller = Arc::new(TestExternalPlugins::default());
        let state = ApiState::new(Arc::clone(&core), false, false)
            .with_external_plugins(controller.clone());

        let changed = set_external_plugin_enabled(
            State(state.clone()),
            headers.clone(),
            Path("example.wasm".into()),
            Json(ExternalPluginEnabledRequest { enabled: false }),
        )
        .await;
        assert_eq!(changed.status(), StatusCode::OK);
        assert_eq!(
            controller
                .changes
                .lock()
                .expect("test external plugin lock poisoned")
                .as_slice(),
            &[("example.wasm".into(), false)]
        );

        let unknown = set_external_plugin_enabled(
            State(state),
            headers,
            Path("unknown.wasm".into()),
            Json(ExternalPluginEnabledRequest { enabled: true }),
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn health_requires_a_ready_state_store() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let response = health(State(ApiState::new(core, false, false))).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn browser_recovery_consumes_local_code_without_creating_a_session() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let user = core
            .auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let old_session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let old_api_token = core.auth.issue_api_token(user.id).unwrap();
        let old_elevation = core
            .auth
            .issue_host_access_token(user.id, &old_session.token)
            .unwrap();
        let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
        let state = ApiState::new(core.clone(), false, true);
        let mut stripped_proxy_port = browser_recovery_headers();
        stripped_proxy_port.insert(
            axum::http::header::HOST,
            HeaderValue::from_static("home.test"),
        );
        let rejected_stripped_port = begin_browser_recovery(
            State(state.clone()),
            stripped_proxy_port,
            Json(BrowserRecoveryChallengeRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
            }),
        )
        .await;
        assert_eq!(rejected_stripped_port.status(), StatusCode::FORBIDDEN);

        let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
            state.clone(),
            browser_recovery_headers(),
            "admin",
            &recovery_code,
        )
        .await;
        assert_eq!(challenge_status, StatusCode::OK);

        let mut csrf_wrong = recovery_headers.clone();
        csrf_wrong.insert(
            "x-csrf-token",
            HeaderValue::from_static("invalid-recovery-csrf"),
        );
        let rejected_wrong_csrf = recover_password(
            State(state.clone()),
            csrf_wrong,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(rejected_wrong_csrf.status(), StatusCode::UNAUTHORIZED);

        let mut csrf_missing = recovery_headers.clone();
        csrf_missing.remove("x-csrf-token");
        let rejected_missing_csrf = recover_password(
            State(state.clone()),
            csrf_missing,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(rejected_missing_csrf.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok(),
            "rejected CSRF attempts must not change the password"
        );
        assert!(
            core.auth.authenticate_session(&old_session.token).is_ok(),
            "rejected CSRF attempts must not revoke the current session"
        );

        let response = recover_password(
            State(state.clone()),
            recovery_headers.clone(),
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .contains_key(axum::http::header::SET_COOKIE)
        );
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_err()
        );
        assert!(
            core.auth
                .authenticate_password("admin", "a replacement password long enough")
                .is_ok()
        );
        assert!(core.auth.authenticate_session(&old_session.token).is_err());
        assert!(
            core.auth
                .authenticate_api_token(&old_api_token.token)
                .is_err()
        );
        assert!(
            core.auth
                .authenticate_host_access_token(&old_session.token, &old_elevation.token)
                .is_err()
        );
        let replay = recover_password(
            State(state),
            recovery_headers,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code,
                new_password: "another replacement password".into(),
            }),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn browser_recovery_fails_closed_when_intent_audit_is_unavailable() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
        let state = ApiState::new(core.clone(), false, true);
        let headers = browser_recovery_headers();

        store
            .transaction(|transaction| {
                transaction.execute_batch(
                    "CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON kv \
                     WHEN NEW.namespace = 'audit.records' \
                     BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
                )?;
                Ok(())
            })
            .unwrap();
        let failed_challenge = begin_browser_recovery(
            State(state.clone()),
            headers.clone(),
            Json(BrowserRecoveryChallengeRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
            }),
        )
        .await;
        assert_eq!(failed_challenge.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );
        assert_eq!(
            core.state
                .list("auth.browser-recovery-sessions")
                .unwrap()
                .len(),
            0
        );

        store
            .transaction(|transaction| {
                transaction.execute_batch("DROP TRIGGER reject_recovery_audit;")?;
                Ok(())
            })
            .unwrap();
        let (recovery_headers, challenge_status) =
            begin_browser_recovery_for_test(state.clone(), headers, "admin", &recovery_code).await;
        assert_eq!(challenge_status, StatusCode::OK);

        store
            .transaction(|transaction| {
                transaction.execute_batch(
                    "CREATE TRIGGER reject_recovery_audit BEFORE INSERT ON kv \
                     WHEN NEW.namespace = 'audit.records' \
                     BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
                )?;
                Ok(())
            })
            .unwrap();
        let failed_reset = recover_password(
            State(state.clone()),
            recovery_headers.clone(),
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(failed_reset.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );

        store
            .transaction(|transaction| {
                transaction.execute_batch("DROP TRIGGER reject_recovery_audit;")?;
                Ok(())
            })
            .unwrap();
        let recovered = recover_password(
            State(state),
            recovery_headers,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code,
                new_password: "replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(recovered.status(), StatusCode::OK);
        assert!(
            core.auth
                .authenticate_password("admin", "replacement password long enough")
                .is_ok()
        );
    }

    #[tokio::test]
    async fn browser_recovery_rejects_a_wrong_code_without_disclosing_account_state() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let response = begin_browser_recovery(
            State(ApiState::new(core, false, true)),
            browser_recovery_headers(),
            Json(BrowserRecoveryChallengeRequest {
                username: "admin".into(),
                recovery_code: "0".repeat(64),
            }),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            error["error"],
            "recovery code is invalid, expired, or already in use"
        );
    }

    #[tokio::test]
    async fn browser_recovery_rejects_expired_code_and_commits_its_removal() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
        let recovery_records = core.state.list("auth.browser-recovery-codes").unwrap();
        let (code_hash, value) = recovery_records.first().unwrap();
        let mut expired: serde_json::Value = serde_json::from_str(value).unwrap();
        expired["expires_at_unix"] = serde_json::json!(0);
        core.state
            .put(
                "auth.browser-recovery-codes",
                code_hash,
                &serde_json::to_string(&expired).unwrap(),
            )
            .unwrap();

        let response = begin_browser_recovery(
            State(ApiState::new(core.clone(), false, true)),
            browser_recovery_headers(),
            Json(BrowserRecoveryChallengeRequest {
                username: "admin".into(),
                recovery_code,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );
        assert!(
            core.auth
                .authenticate_password("admin", "a replacement password long enough")
                .is_err()
        );
        assert!(
            core.state
                .list("auth.browser-recovery-codes")
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn browser_recovery_refuses_http_before_consuming_the_local_code() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
        let response = begin_browser_recovery(
            State(ApiState::new(core.clone(), false, false)),
            browser_recovery_headers(),
            Json(BrowserRecoveryChallengeRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );
        let state = ApiState::new(core, false, true);
        let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
            state.clone(),
            browser_recovery_headers(),
            "admin",
            &recovery_code,
        )
        .await;
        assert_eq!(challenge_status, StatusCode::OK);
        let retry = recover_password(
            State(state),
            recovery_headers,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code,
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(retry.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn browser_recovery_rejects_cross_origin_and_forwarded_scheme_spoofing_without_consuming_code()
     {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
        let state = ApiState::new(core.clone(), false, true);
        let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
            state.clone(),
            browser_recovery_headers(),
            "admin",
            &recovery_code,
        )
        .await;
        assert_eq!(challenge_status, StatusCode::OK);

        let mut hostile_origin = recovery_headers.clone();
        hostile_origin.insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_static("https://attacker.test"),
        );
        hostile_origin.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        let response = recover_password(
            State(ApiState::new(core.clone(), false, false)),
            hostile_origin,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );

        let mut cross_site = recovery_headers.clone();
        cross_site.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let response = recover_password(
            State(state.clone()),
            cross_site,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        // A proxy's X-Forwarded-Proto is not treated as authority. HTTPS is accepted only when
        // the daemon is configured for external TLS and the browser origin matches Host.
        let mut https_through_proxy = recovery_headers;
        https_through_proxy.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        let response = recover_password(
            State(state),
            https_through_proxy,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code,
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            core.auth
                .authenticate_password("admin", "a replacement password long enough")
                .is_ok()
        );
    }

    #[tokio::test]
    async fn localhost_https_proxy_covers_secure_cookie_origin_csrf_and_throttle() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user("viewer", "Viewer", "viewer password is long enough", false)
            .unwrap();
        let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "audit-view-from-verified-proxy-address".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::Context {
                    key: "source_ip".into(),
                    value: "203.0.113.44".into(),
                },
                resource: "audit".into(),
                action: "audit.view".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();

        let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let trusted_state =
            ApiState::new(Arc::clone(&core), false, true).with_trusted_proxy_ips(vec![loopback]);
        let trusted_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trusted_address = trusted_listener.local_addr().unwrap();
        let trusted_server = tokio::spawn(async move {
            axum::serve(
                trusted_listener,
                router(trusted_state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let direct_core = Arc::clone(&core);
        let direct_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_address = direct_listener.local_addr().unwrap();
        let direct_server = tokio::spawn(async move {
            axum::serve(
                direct_listener,
                router(ApiState::new(direct_core, false, true))
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let add_proxy_headers =
            |builder: reqwest::RequestBuilder, origin: &str, source_ip: &str| {
                builder
                    .header(axum::http::header::HOST, "dashboard.homekhelper.test")
                    .header(axum::http::header::ORIGIN, origin)
                    .header("sec-fetch-site", "same-origin")
                    .header("x-forwarded-proto", "https")
                    .header("x-forwarded-for", source_ip)
            };

        let admin_login = add_proxy_headers(
            client
                .post(format!("http://{trusted_address}/api/v1/auth/login"))
                .json(&serde_json::json!({
                    "username":"admin",
                    "password":"correct horse battery staple"
                })),
            "https://dashboard.homekhelper.test",
            "203.0.113.44",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(admin_login.status(), StatusCode::OK);
        assert!(
            admin_login
                .headers()
                .get("strict-transport-security")
                .is_some()
        );
        let admin_set_cookie = admin_login
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(admin_set_cookie.contains("HttpOnly"));
        assert!(admin_set_cookie.contains("SameSite=Strict"));
        assert!(admin_set_cookie.ends_with("; Secure"));
        let admin_cookie = admin_set_cookie.split(';').next().unwrap().to_owned();
        let admin_csrf = admin_login.json::<serde_json::Value>().await.unwrap()["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned();

        let preferences = serde_json::to_value(UiPreferences::default()).unwrap();
        let missing_session_csrf = client
            .put(format!("http://{trusted_address}/api/v1/ui/preferences"))
            .header(axum::http::header::HOST, "dashboard.homekhelper.test")
            .header(axum::http::header::COOKIE, admin_cookie.as_str())
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "203.0.113.44")
            .json(&preferences)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_session_csrf.status(), StatusCode::FORBIDDEN);
        let valid_session_csrf = client
            .put(format!("http://{trusted_address}/api/v1/ui/preferences"))
            .header(axum::http::header::HOST, "dashboard.homekhelper.test")
            .header(axum::http::header::COOKIE, admin_cookie.as_str())
            .header("x-csrf-token", admin_csrf.as_str())
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "203.0.113.44")
            .json(&preferences)
            .send()
            .await
            .unwrap();
        assert_eq!(valid_session_csrf.status(), StatusCode::OK);

        let viewer_login = add_proxy_headers(
            client
                .post(format!("http://{trusted_address}/api/v1/auth/login"))
                .json(&serde_json::json!({
                    "username":"viewer",
                    "password":"viewer password is long enough"
                })),
            "https://dashboard.homekhelper.test",
            "203.0.113.44",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(viewer_login.status(), StatusCode::OK);
        let viewer_set_cookie = viewer_login
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(viewer_set_cookie.ends_with("; Secure"));
        let viewer_cookie = viewer_set_cookie.split(';').next().unwrap().to_owned();
        let _viewer_session = viewer_login.json::<serde_json::Value>().await.unwrap();

        let trusted_audit_read = client
            .get(format!("http://{trusted_address}/api/v1/audit"))
            .header(axum::http::header::HOST, "dashboard.homekhelper.test")
            .header(axum::http::header::COOKIE, viewer_cookie.as_str())
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "203.0.113.44")
            .send()
            .await
            .unwrap();
        assert_eq!(trusted_audit_read.status(), StatusCode::OK);
        let untrusted_audit_read = client
            .get(format!("http://{direct_address}/api/v1/audit"))
            .header(axum::http::header::HOST, "dashboard.homekhelper.test")
            .header(axum::http::header::COOKIE, viewer_cookie.as_str())
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "203.0.113.44")
            .send()
            .await
            .unwrap();
        assert_eq!(untrusted_audit_read.status(), StatusCode::FORBIDDEN);

        let hostile_challenge = add_proxy_headers(
            client
                .post(format!(
                    "http://{trusted_address}/api/v1/auth/recovery/challenge"
                ))
                .json(&serde_json::json!({
                    "username":"admin",
                    "recovery_code":recovery_code
                })),
            "https://attacker.test",
            "203.0.113.44",
        )
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
        assert_eq!(hostile_challenge.status(), StatusCode::FORBIDDEN);

        let challenge = add_proxy_headers(
            client
                .post(format!(
                    "http://{trusted_address}/api/v1/auth/recovery/challenge"
                ))
                .json(&serde_json::json!({
                    "username":"admin",
                    "recovery_code":recovery_code
                })),
            "https://dashboard.homekhelper.test",
            "203.0.113.44",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(challenge.status(), StatusCode::OK);
        let recovery_set_cookie = challenge
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(recovery_set_cookie.contains("HttpOnly"));
        assert!(recovery_set_cookie.contains("SameSite=Strict"));
        assert!(recovery_set_cookie.ends_with("; Secure"));
        let recovery_cookie = recovery_set_cookie.split(';').next().unwrap().to_owned();
        let recovery_csrf = challenge.json::<serde_json::Value>().await.unwrap()["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned();

        let recovery_payload = serde_json::json!({
            "username":"admin",
            "recovery_code":recovery_code,
            "new_password":"replacement password is long enough"
        });
        let cross_origin_recovery = add_proxy_headers(
            client
                .post(format!(
                    "http://{trusted_address}/api/v1/auth/recovery/password"
                ))
                .header(axum::http::header::COOKIE, recovery_cookie.as_str())
                .header("x-csrf-token", recovery_csrf.as_str())
                .json(&recovery_payload),
            "https://attacker.test",
            "203.0.113.44",
        )
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
        assert_eq!(cross_origin_recovery.status(), StatusCode::FORBIDDEN);

        let missing_csrf = add_proxy_headers(
            client
                .post(format!(
                    "http://{trusted_address}/api/v1/auth/recovery/password"
                ))
                .header(axum::http::header::COOKIE, recovery_cookie.as_str())
                .json(&recovery_payload),
            "https://dashboard.homekhelper.test",
            "203.0.113.44",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);

        // The daemon's explicit external-TLS configuration controls its scheme and Secure
        // cookies. A forwarded proto value cannot downgrade a valid HTTPS origin.
        let mut downgraded_forwarder = add_proxy_headers(
            client
                .post(format!(
                    "http://{trusted_address}/api/v1/auth/recovery/password"
                ))
                .header(axum::http::header::COOKIE, recovery_cookie.as_str())
                .header("x-csrf-token", recovery_csrf.as_str())
                .json(&recovery_payload),
            "https://dashboard.homekhelper.test",
            "203.0.113.44",
        );
        downgraded_forwarder = downgraded_forwarder.header("x-forwarded-proto", "http");
        let recovered = downgraded_forwarder.send().await.unwrap();
        assert_eq!(recovered.status(), StatusCode::OK);

        for _ in 0..LOGIN_FAILURE_LIMIT {
            let failed = add_proxy_headers(
                client
                    .post(format!(
                        "http://{trusted_address}/api/v1/auth/recovery/challenge"
                    ))
                    .json(&serde_json::json!({
                        "username":"admin",
                        "recovery_code":"not-a-valid-recovery-code"
                    })),
                "https://dashboard.homekhelper.test",
                "203.0.113.44",
            )
            .send()
            .await
            .unwrap();
            assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
        }
        let throttled = add_proxy_headers(
            client
                .post(format!(
                    "http://{trusted_address}/api/v1/auth/recovery/challenge"
                ))
                .json(&serde_json::json!({
                    "username":"admin",
                    "recovery_code":"not-a-valid-recovery-code"
                })),
            "https://dashboard.homekhelper.test",
            "203.0.113.44",
        )
        .send()
        .await
        .unwrap();
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(throttled.headers().get("retry-after").unwrap(), "30");

        trusted_server.abort();
        direct_server.abort();
    }

    #[tokio::test]
    async fn browser_recovery_rejects_missing_or_ambiguous_origin_without_consuming_code() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (recovery_code, _) = core.auth.issue_browser_recovery_code("admin").unwrap();

        let mut missing_origin = browser_recovery_headers();
        missing_origin.remove(axum::http::header::ORIGIN);
        let response = recover_password(
            State(ApiState::new(core.clone(), false, true)),
            missing_origin,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let mut duplicate_origin = browser_recovery_headers();
        duplicate_origin.append(
            axum::http::header::ORIGIN,
            HeaderValue::from_static("https://attacker.test"),
        );
        let response = recover_password(
            State(ApiState::new(core.clone(), false, true)),
            duplicate_origin,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code: recovery_code.clone(),
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );

        let state = ApiState::new(core.clone(), false, true);
        let (recovery_headers, challenge_status) = begin_browser_recovery_for_test(
            state.clone(),
            browser_recovery_headers(),
            "admin",
            &recovery_code,
        )
        .await;
        assert_eq!(challenge_status, StatusCode::OK);
        let accepted = recover_password(
            State(state),
            recovery_headers,
            Json(BrowserRecoveryRequest {
                username: "admin".into(),
                recovery_code,
                new_password: "a replacement password long enough".into(),
            }),
        )
        .await;
        assert_eq!(accepted.status(), StatusCode::OK);
        assert!(
            core.auth
                .authenticate_password("admin", "a replacement password long enough")
                .is_ok()
        );
    }

    #[derive(Default)]
    struct TestSecrets(Mutex<HashMap<(String, String), Vec<u8>>>);

    #[async_trait]
    impl SecretStore for TestSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }

        async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> anyhow::Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((namespace.into(), key.into()), secret.into());
            Ok(())
        }

        async fn get(&self, namespace: &str, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(namespace.into(), key.into()))
                .cloned())
        }

        async fn delete(&self, namespace: &str, key: &str) -> anyhow::Result<()> {
            self.0
                .lock()
                .unwrap()
                .remove(&(namespace.into(), key.into()));
            Ok(())
        }
    }

    struct CompletionHttp {
        response: Mutex<Option<homekhelper_oidc::OidcTokenResponse>>,
        jwks: JwkSet,
    }

    impl CompletionHttp {
        fn set_response(&self, response: homekhelper_oidc::OidcTokenResponse) {
            *self.response.lock().unwrap() = Some(response);
        }
    }

    #[async_trait]
    impl OidcHttpClient for CompletionHttp {
        async fn discover(
            &self,
            _: &str,
        ) -> anyhow::Result<homekhelper_oidc::OidcDiscoveryDocument> {
            anyhow::bail!("discovery is not expected during callback")
        }

        async fn jwks(&self, _: &str) -> anyhow::Result<JwkSet> {
            Ok(self.jwks.clone())
        }

        async fn exchange_code(
            &self,
            _: &str,
            _: homekhelper_oidc::AuthorizationCodeExchange,
        ) -> anyhow::Result<homekhelper_oidc::OidcTokenResponse> {
            self.response
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| anyhow::anyhow!("OIDC token response was not configured"))
        }
    }

    fn signed_id_token(nonce: &str) -> (String, JwkSet) {
        let secret = [19_u8; 32];
        let signing = SigningKey::from_bytes(&secret);
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&secret);
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("api-oidc-test-key".into());
        let token = encode(
            &header,
            &serde_json::json!({
                "iss": "https://id.example",
                "sub": "external-user-123",
                "aud": "homekhelper",
                "exp": current_unix() + 60,
                "nonce": nonce,
                "name": "OIDC User",
                "groups": ["family"],
            }),
            &EncodingKey::from_ed_der(&der),
        )
        .unwrap();
        let jwks = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes()),
                "kid": "api-oidc-test-key",
                "use": "sig",
                "alg": "EdDSA",
            }]
        }))
        .unwrap();
        (token, jwks)
    }

    #[test]
    fn login_throttle_blocks_after_bounded_failures_and_success_clears_it() {
        let throttle = LoginThrottle::default();
        for _ in 0..LOGIN_FAILURE_LIMIT {
            assert!(throttle.allows("Alice"));
            throttle.record_failure("Alice");
        }
        assert!(!throttle.allows("alice"));
        throttle.clear("alice");
        assert!(throttle.allows("alice"));
    }

    #[test]
    fn login_throttle_bounds_identifier_storage() {
        let throttle = LoginThrottle::default();
        for index in 0..(MAX_LOGIN_THROTTLE_ENTRIES + 50) {
            throttle.record_failure(&format!("user-{index}"));
        }
        assert!(
            throttle
                .entries
                .lock()
                .expect("login throttle lock poisoned")
                .len()
                <= MAX_LOGIN_THROTTLE_ENTRIES
        );
    }

    #[test]
    fn login_throttle_capacity_preserves_active_account_lockouts() {
        let throttle = LoginThrottle::default();
        let now = Instant::now();
        {
            let mut entries = throttle.entries.lock().unwrap();
            entries.insert(
                LoginThrottle::key("admin"),
                LoginThrottleEntry {
                    failures: 0,
                    blocked_until: Some(now + Duration::from_secs(60)),
                },
            );
            for index in 0..(MAX_LOGIN_THROTTLE_ENTRIES - 1) {
                entries.insert(
                    format!("unblocked-{index:04}"),
                    LoginThrottleEntry {
                        failures: 1,
                        blocked_until: None,
                    },
                );
            }
        }

        throttle.record_failure("sprayed-unknown-user");

        assert!(!throttle.allows("admin"));
        let entries = throttle.entries.lock().unwrap();
        assert!(entries.contains_key("admin"));
        assert!(entries.contains_key("sprayed-unknown-user"));
        assert_eq!(entries.len(), MAX_LOGIN_THROTTLE_ENTRIES);
    }

    #[test]
    fn login_throttle_fails_closed_when_every_slot_is_locked() {
        let throttle = LoginThrottle::default();
        let blocked_until = Instant::now() + Duration::from_secs(60);
        {
            let mut entries = throttle.entries.lock().unwrap();
            for index in 0..MAX_LOGIN_THROTTLE_ENTRIES {
                entries.insert(
                    format!("locked-{index:04}"),
                    LoginThrottleEntry {
                        failures: 0,
                        blocked_until: Some(blocked_until),
                    },
                );
            }
        }

        throttle.record_failure("untracked-user");

        assert!(!throttle.allows("untracked-user"));
        assert!(!throttle.allows("locked-0000"));
        let overflow_until = throttle.overflow_blocked_until.lock().unwrap().unwrap();
        assert!(overflow_until > Instant::now());

        *throttle.overflow_blocked_until.lock().unwrap() =
            Some(Instant::now() - Duration::from_secs(1));
        assert!(throttle.allows("untracked-user"));
    }

    #[tokio::test]
    async fn browser_password_recovery_requires_https_same_origin_and_throttles_invalid_codes() {
        let core = Arc::new(Core::new(
            homekhelper_state::StateStore::open(":memory:").unwrap(),
        ));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let request = || {
            Json(BrowserRecoveryChallengeRequest {
                username: "admin".into(),
                recovery_code: "invalid-recovery-code".into(),
            })
        };

        let insecure_state = ApiState::new(Arc::clone(&core), false, false);
        let mut insecure_headers = HeaderMap::new();
        insecure_headers.insert(axum::http::header::HOST, "home.test".parse().unwrap());
        insecure_headers.insert(
            axum::http::header::ORIGIN,
            "http://home.test".parse().unwrap(),
        );
        let insecure =
            begin_browser_recovery(State(insecure_state), insecure_headers, request()).await;
        assert_eq!(insecure.status(), StatusCode::FORBIDDEN);

        let state = ApiState::new(Arc::clone(&core), false, true);
        let mut cross_origin_headers = HeaderMap::new();
        cross_origin_headers.insert(axum::http::header::HOST, "home.test".parse().unwrap());
        cross_origin_headers.insert(
            axum::http::header::ORIGIN,
            "https://attacker.test".parse().unwrap(),
        );
        cross_origin_headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        let cross_origin =
            begin_browser_recovery(State(state.clone()), cross_origin_headers, request()).await;
        assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);
        assert!(state.login_throttle.allows("admin"));

        let mut same_origin_headers = HeaderMap::new();
        same_origin_headers.insert(axum::http::header::HOST, "home.test".parse().unwrap());
        same_origin_headers.insert(
            axum::http::header::ORIGIN,
            "https://home.test".parse().unwrap(),
        );
        same_origin_headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        for _ in 0..LOGIN_FAILURE_LIMIT {
            let failed = begin_browser_recovery(
                State(state.clone()),
                same_origin_headers.clone(),
                request(),
            )
            .await;
            assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
        }
        let throttled =
            begin_browser_recovery(State(state.clone()), same_origin_headers, request()).await;
        assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(!state.login_throttle.allows("admin"));
        assert!(
            core.auth
                .authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );
    }

    #[tokio::test]
    async fn plugin_catalog_requires_generation_management_authorization() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user("member", "Member", "member password is long enough", false)
            .unwrap();
        let member_session = core
            .auth
            .authenticate_password("member", "member password is long enough")
            .unwrap();
        let admin_session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = State(ApiState::new(core, false, true));
        let session_headers = |session: &homekhelper_auth::Session| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
            );
            headers
        };

        let anonymous = plugin_catalog(state.clone(), HeaderMap::new()).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let member = plugin_catalog(state.clone(), session_headers(&member_session)).await;
        assert_eq!(member.status(), StatusCode::FORBIDDEN);
        let admin = plugin_catalog(state, session_headers(&admin_session)).await;
        assert_eq!(admin.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn plugin_install_validates_typed_selector_and_requires_configured_builder() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = State(ApiState::new(core, false, true));
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );

        let invalid = install_plugin_from_builder(
            state.clone(),
            headers.clone(),
            Json(InstallPluginRequest {
                job_id: uuid::Uuid::new_v4().to_string(),
                plugin_id: "../untrusted".into(),
                version_requirement: "*".into(),
            }),
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

        let invalid_job_id = install_plugin_from_builder(
            state.clone(),
            headers.clone(),
            Json(InstallPluginRequest {
                job_id: "not-a-uuid".into(),
                plugin_id: "example.notify".into(),
                version_requirement: "^1.2.0".into(),
            }),
        )
        .await;
        assert_eq!(invalid_job_id.status(), StatusCode::BAD_REQUEST);

        let unavailable = install_plugin_from_builder(
            state,
            headers,
            Json(InstallPluginRequest {
                job_id: uuid::Uuid::new_v4().to_string(),
                plugin_id: "example.notify".into(),
                version_requirement: "^1.2.0".into(),
            }),
        )
        .await;
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn plugin_removal_requires_confirmation_and_an_active_external_generation() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = State(ApiState::new(core, false, true));
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );

        let invalid_confirmation = remove_plugin_from_builder(
            state.clone(),
            headers.clone(),
            Json(RemovePluginRequest {
                job_id: uuid::Uuid::new_v4().to_string(),
                plugin_id: "example.notify".into(),
                confirmation: "remove it".into(),
            }),
        )
        .await;
        assert_eq!(invalid_confirmation.status(), StatusCode::BAD_REQUEST);

        let no_generation = remove_plugin_from_builder(
            state,
            headers,
            Json(RemovePluginRequest {
                job_id: uuid::Uuid::new_v4().to_string(),
                plugin_id: "example.notify".into(),
                confirmation: "REMOVE PLUGIN example.notify".into(),
            }),
        )
        .await;
        assert_eq!(no_generation.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn plugin_removal_api_authorizes_and_dispatches_a_confirmed_typed_job() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user("member", "Member", "member password is long enough", false)
            .unwrap();
        let administrator = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let member = core
            .auth
            .authenticate_password("member", "member password is long enough")
            .unwrap();
        let generation_jobs = Arc::new(TestGenerationJobs::default());
        let state = State(
            ApiState::new(core, false, true)
                .with_external_plugins(Arc::new(TestExternalPlugins::default()))
                .with_generation_jobs(generation_jobs.clone()),
        );
        let job_id = uuid::Uuid::new_v4().to_string();
        let request = || {
            Json(RemovePluginRequest {
                job_id: job_id.clone(),
                plugin_id: "example.wasm".into(),
                confirmation: "REMOVE PLUGIN example.wasm".into(),
            })
        };
        let headers_for = |session: &homekhelper_auth::Session| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
            );
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(&session.csrf_token).unwrap(),
            );
            headers
        };

        let forbidden =
            remove_plugin_from_builder(state.clone(), headers_for(&member), request()).await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert!(generation_jobs.removals.lock().unwrap().is_empty());

        let response =
            remove_plugin_from_builder(state, headers_for(&administrator), request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 8 * 1024)
            .await
            .unwrap();
        let job: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(job["id"], job_id);
        assert_eq!(job["plugin_id"], "example.wasm");
        assert_eq!(job["plugin_operation"], "remove");
        assert_eq!(job["state"], "installing");
        assert_eq!(
            generation_jobs.removals.lock().unwrap().as_slice(),
            &[(job_id, "example.wasm".into())]
        );
    }

    #[test]
    fn plugin_install_request_rejects_browser_supplied_trust_or_command_fields() {
        let request: InstallPluginRequest = serde_json::from_value(serde_json::json!({
            "job_id": uuid::Uuid::new_v4(),
            "plugin_id":"example.notify"
        }))
        .unwrap();
        assert_eq!(request.version_requirement, "*");
        for extra in ["public_key", "signing_key", "command", "registry_url"] {
            let mut value = serde_json::json!({
                "job_id": uuid::Uuid::new_v4(),
                "plugin_id": "example.notify",
                "version_requirement": "^1.2.0"
            });
            value[extra] = serde_json::Value::String("untrusted".into());
            assert!(
                serde_json::from_value::<InstallPluginRequest>(value).is_err(),
                "browser install request must reject {extra}"
            );
        }
        assert!(
            serde_json::from_value::<InstallPluginRequest>(serde_json::json!({
                "plugin_id": "example.notify",
                "version_requirement": "*"
            }))
            .is_err()
        );
    }

    #[test]
    fn externally_terminated_tls_marks_browser_sessions_secure() {
        assert!(session_cookie("token", 60, true).contains("; Secure"));
        assert!(!session_cookie("token", 60, false).contains("; Secure"));
    }

    #[tokio::test]
    async fn passkey_registration_requires_an_authenticated_csrf_protected_browser() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let state = ApiState::new(core, false, true).with_passkeys(PasskeyApiConfiguration {
            service: Arc::new(
                PasskeyService::new(store, "home.example", "https://home.example", "HomeKhelper")
                    .unwrap(),
            ),
        });
        let response = passkey_registration_start(State(state), HeaderMap::new()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn passkey_registration_start_accepts_a_valid_browser_csrf_session() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = ApiState::new(core, false, true).with_passkeys(PasskeyApiConfiguration {
            service: Arc::new(
                PasskeyService::new(store, "home.example", "https://home.example", "HomeKhelper")
                    .unwrap(),
            ),
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let response = passkey_registration_start(State(state), headers).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn host_access_requires_fresh_password_and_passkey_when_webauthn_is_configured() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = ApiState::new(core, false, true).with_passkeys(PasskeyApiConfiguration {
            service: Arc::new(
                PasskeyService::new(store, "home.example", "https://home.example", "HomeKhelper")
                    .unwrap(),
            ),
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );

        let response = create_host_access_challenge(
            State(state.clone()),
            headers.clone(),
            Json(HostAccessChallengeRequest {
                password: "incorrect password".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = create_host_access_challenge(
            State(state.clone()),
            headers.clone(),
            Json(HostAccessChallengeRequest {
                password: "correct horse battery staple".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
    }

    #[tokio::test]
    async fn host_elevation_issue_and_lock_obey_central_acl_and_audit_denials() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let administrator = core
            .auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "deny-host-elevation-issue".into(),
                priority: 200,
                subject: homekhelper_core::AclSubject::User("admin".into()),
                resource: "filesystem:host".into(),
                action: "filesystem.host.elevate".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "deny-host-elevation-lock".into(),
                priority: 200,
                subject: homekhelper_core::AclSubject::User("admin".into()),
                resource: "filesystem:host".into(),
                action: "filesystem.host.elevation.lock".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        let state = ApiState::new(Arc::clone(&core), false, true);
        let headers_for = |extra_token: Option<&str>| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                format!("homekhelper_session={}", session.token)
                    .parse()
                    .unwrap(),
            );
            headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());
            if let Some(token) = extra_token {
                headers.insert("x-homekhelper-host-access-token", token.parse().unwrap());
            }
            headers
        };

        let issue = create_host_access_challenge(
            State(state.clone()),
            headers_for(None),
            Json(HostAccessChallengeRequest {
                password: "correct horse battery staple".into(),
            }),
        )
        .await;
        assert_eq!(issue.status(), StatusCode::FORBIDDEN);
        assert!(
            core.state
                .list("auth.host-access-tokens")
                .unwrap()
                .is_empty()
        );

        let existing = core
            .auth
            .issue_host_access_token(administrator.id, &session.token)
            .unwrap();
        let lock = revoke_host_access_token(State(state), headers_for(Some(&existing.token))).await;
        assert_eq!(lock.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_host_access_token(&session.token, &existing.token)
                .is_ok(),
            "ACL denial must not revoke a token as a side effect"
        );

        let audit = core.audit.list(100).unwrap();
        assert!(
            audit
                .iter()
                .any(|record| { record.action == "filesystem.host.elevate" && !record.allowed })
        );
        assert!(audit.iter().any(|record| {
            record.action == "filesystem.host.elevation.lock" && !record.allowed
        }));
    }

    #[tokio::test]
    async fn required_host_access_second_factor_fails_closed_without_a_verifier() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = ApiState::new(core, false, true).with_host_access_policy(
            HostAccessPolicy::new(120, SecondFactorRequirement::Required).unwrap(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );

        let response = create_host_access_challenge(
            State(state),
            headers,
            Json(HostAccessChallengeRequest {
                password: "correct horse battery staple".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("second-factor verifier")
        );
    }

    #[test]
    fn host_access_token_issue_rechecks_policy_at_the_commit_point() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let administrator = core
            .auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = ApiState::new(Arc::clone(&core), false, true);

        // Model a challenge that observed the initial optional policy before an administrator
        // tightened it. The final issuance check must reject that password-only challenge.
        assert_eq!(
            state.current_host_access_policy().unwrap().second_factor(),
            SecondFactorRequirement::WhenAvailable
        );
        *state.host_access_policy.lock().unwrap() =
            HostAccessPolicy::new(240, SecondFactorRequirement::Required).unwrap();
        assert!(matches!(
            state.issue_host_access_token(administrator.id, &session.token, false),
            Err(HostAccessTokenIssueError::SecondFactorRequired)
        ));

        // A policy change to a shorter lifetime is also observed by token creation itself.
        *state.host_access_policy.lock().unwrap() =
            HostAccessPolicy::new(30, SecondFactorRequirement::WhenAvailable).unwrap();
        let before_issue = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = state
            .issue_host_access_token(administrator.id, &session.token, false)
            .unwrap();
        assert!(token.expires_at_unix >= before_issue + 29);
        assert!(token.expires_at_unix <= before_issue + 30);
    }

    #[tokio::test]
    async fn host_access_policy_is_admin_managed_persistent_and_audited() {
        let state_store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(state_store));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let prior_elevation = core
            .auth
            .issue_host_access_token(session.subject.id, &session.token)
            .unwrap();
        assert!(
            core.auth
                .authenticate_host_access_token(&session.token, &prior_elevation.token)
                .is_ok()
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );
        headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());

        let state = ApiState::new(Arc::clone(&core), false, true);
        let response = put_host_access_policy(
            State(state.clone()),
            headers.clone(),
            Json(HostAccessPolicyUpdateRequest {
                elevation_ttl_seconds: 480,
                require_second_factor: true,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            core.auth
                .authenticate_host_access_token(&session.token, &prior_elevation.token)
                .is_err(),
            "changing the second-factor policy must revoke elevations minted under the old policy"
        );
        let response = get_host_access_policy(State(state), headers.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let policy: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(policy["elevation_ttl_seconds"], 480);
        assert_eq!(policy["require_second_factor"], true);
        assert_eq!(policy["passkey_verifier_configured"], false);

        // A daemon restart gets the persisted policy from SQLite, even when the environment
        // baseline differs. Required 2FA remains a fail-closed policy without a verifier.
        let restarted = ApiState::new(Arc::clone(&core), false, true)
            .with_host_access_policy(HostAccessPolicy::default())
            .with_persisted_host_access_policy()
            .unwrap();
        let restored = restarted.current_host_access_policy().unwrap();
        assert_eq!(restored.lifetime_seconds(), 480);
        assert_eq!(restored.second_factor(), SecondFactorRequirement::Required);

        let audit = core.audit.list(100).unwrap();
        assert!(audit.iter().any(|record| {
            record.action == "server.security.host_access_policy.manage" && record.allowed
        }));
    }

    #[tokio::test]
    async fn host_elevation_lock_revokes_only_the_current_session_token() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        let administrator = core
            .auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let owner_session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let other_session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let elevation = core
            .auth
            .issue_host_access_token(administrator.id, &owner_session.token)
            .unwrap();
        let state = ApiState::new(Arc::clone(&core), false, true);
        let headers_for = |session: &Session| {
            let mut headers = HeaderMap::new();
            headers.insert(
                "cookie",
                format!("homekhelper_session={}", session.token)
                    .parse()
                    .unwrap(),
            );
            headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());
            headers.insert(
                "x-homekhelper-host-access-token",
                elevation.token.parse().unwrap(),
            );
            headers
        };

        let mut missing_csrf = headers_for(&owner_session);
        missing_csrf.remove("x-csrf-token");
        let rejected_csrf = revoke_host_access_token(State(state.clone()), missing_csrf).await;
        assert_eq!(rejected_csrf.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_host_access_token(&owner_session.token, &elevation.token)
                .is_ok()
        );

        let rejected_session =
            revoke_host_access_token(State(state.clone()), headers_for(&other_session)).await;
        assert_eq!(rejected_session.status(), StatusCode::FORBIDDEN);
        assert!(
            core.auth
                .authenticate_host_access_token(&owner_session.token, &elevation.token)
                .is_ok(),
            "a different valid administrator session must not lock another session's token"
        );

        let locked =
            revoke_host_access_token(State(state.clone()), headers_for(&owner_session)).await;
        assert_eq!(locked.status(), StatusCode::OK);
        assert!(core.auth.authenticate_session(&owner_session.token).is_ok());
        assert!(
            core.auth
                .authenticate_host_access_token(&owner_session.token, &elevation.token)
                .is_err()
        );
        let replay = revoke_host_access_token(State(state), headers_for(&owner_session)).await;
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn host_access_policy_rejects_non_admin_even_if_acl_allows_action() {
        let core = Arc::new(Core::new(StateStore::open(":memory:").unwrap()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        core.auth
            .create_user("member", "Member", "member-password-long-enough", false)
            .unwrap();
        let session = core
            .auth
            .authenticate_password("member", "member-password-long-enough")
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "member-host-access-policy".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("member".into()),
                resource: "server:security:host-access".into(),
                action: "server.security.host_access_policy.manage".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            format!("homekhelper_session={}", session.token)
                .parse()
                .unwrap(),
        );
        headers.insert("x-csrf-token", session.csrf_token.parse().unwrap());

        let response = put_host_access_policy(
            State(ApiState::new(Arc::clone(&core), false, true)),
            headers,
            Json(HostAccessPolicyUpdateRequest {
                elevation_ttl_seconds: 600,
                require_second_factor: false,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            ApiState::new(Arc::clone(&core), false, true)
                .current_host_access_policy()
                .unwrap()
                .lifetime_seconds(),
            HostAccessPolicy::default().lifetime_seconds()
        );
        let audit = core.audit.list(100).unwrap();
        assert!(audit.iter().any(|record| {
            record.action == "server.security.host_access_policy.manage" && !record.allowed
        }));
    }

    #[tokio::test]
    async fn host_access_password_fallback_is_session_and_csrf_protected_without_webauthn() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let state = ApiState::new(core, false, true).with_host_access_policy(
            HostAccessPolicy::new(120, SecondFactorRequirement::WhenAvailable).unwrap(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let response = create_host_access_challenge(
            State(state.clone()),
            headers.clone(),
            Json(HostAccessChallengeRequest {
                password: "correct horse battery staple".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["requires_passkey"], false);
        assert!(
            body["token"]
                .as_str()
                .is_some_and(|token| !token.is_empty())
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            body["expires_at_unix"]
                .as_u64()
                .is_some_and(|expires| { expires > now && expires <= now + 120 })
        );

        headers.insert("x-csrf-token", HeaderValue::from_static("wrong"));
        let response = create_host_access_challenge(
            State(state),
            headers,
            Json(HostAccessChallengeRequest {
                password: "correct horse battery staple".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn oidc_transaction_cookie_is_lax_http_only_and_is_cleared_after_callback() {
        let cookie = oidc_state_cookie("state", current_unix() + 60, true);
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Path=/api/v1/auth/oidc/"));
        assert!(cookie.contains("; Secure"));
        let response = clear_oidc_state_cookie(StatusCode::OK.into_response(), true);
        let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
        assert_eq!(cookies.len(), 1);
        assert!(cookies[0].to_str().unwrap().contains("Max-Age=0"));
    }

    #[tokio::test]
    async fn configured_oidc_start_redirects_and_binds_state_to_the_browser() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let provider = OidcProviderConfig {
            id: "provider".into(),
            issuer: "https://id.example".into(),
            client_id: "homekhelper".into(),
            authorization_endpoint: "https://id.example/authorize".into(),
            token_endpoint: "https://id.example/token".into(),
            jwks_uri: "https://id.example/jwks".into(),
            redirect_uri: "https://home.example/api/v1/auth/oidc/provider/callback".into(),
            client_secret_key: None,
        };
        let oidc = OidcApiConfiguration {
            service: Arc::new(OidcService::new(store, Arc::new(TestSecrets::default()))),
            provider,
            http: Arc::new(ReqwestOidcHttpClient::new().unwrap()),
        };
        let state = ApiState::new(core, false, true).with_oidc(oidc);
        let response = oidc_start(State(state), Path("provider".into())).await;
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = response
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        let state = url::Url::parse(location)
            .unwrap()
            .query_pairs()
            .find(|(name, _)| name == "state")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        let cookie = response
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cookie.contains(&format!("homekhelper_oidc_state={state}")));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
    }

    #[tokio::test]
    async fn local_oidc_provider_requires_csrf_consent_and_issues_a_pkce_bound_code() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let service = Arc::new(
            OidcProviderService::new(
                "https://home.example",
                store,
                Arc::new(TestSecrets::default()),
            )
            .unwrap(),
        );
        let state = ApiState::new(core, false, true)
            .with_oidc_provider(OidcProviderApiConfiguration { service });
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let registered = register_oidc_provider_client(
            State(state.clone()),
            headers.clone(),
            Json(RegisterClient {
                id: "files-client".into(),
                name: "Files client".into(),
                redirect_uris: std::collections::BTreeSet::from([
                    "https://client.example/callback".into(),
                ]),
                allowed_scopes: std::collections::BTreeSet::from(["openid".into()]),
            }),
        )
        .await;
        assert_eq!(registered.status(), StatusCode::OK);
        let mut cookie_only = HeaderMap::new();
        cookie_only.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        let no_csrf = grant_oidc_provider_consent(
            State(state.clone()),
            cookie_only,
            Json(OidcProviderConsentRequest {
                client_id: "files-client".into(),
                scope: "openid".into(),
            }),
        )
        .await;
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            grant_oidc_provider_consent(
                State(state.clone()),
                headers.clone(),
                Json(OidcProviderConsentRequest {
                    client_id: "files-client".into(),
                    scope: "openid".into(),
                }),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );
        let listed = list_oidc_provider_consents(State(state.clone()), headers.clone()).await;
        assert_eq!(listed.status(), StatusCode::OK);
        let listed: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(listed.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["client"]["id"], "files-client");
        assert_eq!(listed[0]["scopes"], serde_json::json!(["openid"]));
        let anonymous = list_oidc_provider_consents(State(state.clone()), HeaderMap::new()).await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let authorization = oidc_provider_authorize(
            State(state.clone()),
            headers,
            Query(ProviderAuthorizationRequest {
                client_id: "files-client".into(),
                redirect_uri: "https://client.example/callback".into(),
                response_type: "code".into(),
                scope: "openid".into(),
                state: Some("caller-state".into()),
                nonce: Some("nonce".into()),
                code_challenge: "i-jYpu1y2qi2PwjnXqrzrpDUtATQsOoWp3HnIGueUQY".into(),
                code_challenge_method: "S256".into(),
            }),
        )
        .await;
        assert_eq!(authorization.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = authorization
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        let redirect = url::Url::parse(location).unwrap();
        let code = redirect
            .query_pairs()
            .find(|(key, _)| key == "code")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        assert_eq!(
            oidc_provider_token(
                State(state),
                Form(ProviderTokenRequest {
                    grant_type: "authorization_code".into(),
                    client_id: "files-client".into(),
                    code,
                    redirect_uri: "https://client.example/callback".into(),
                    code_verifier: "a23456789012345678901234567890123456789012345".into(),
                }),
            )
            .await
            .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn oidc_callback_creates_a_non_administrator_browser_session() {
        let store = StateStore::open(":memory:").unwrap();
        let core = Arc::new(Core::new(store.clone()));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let provider = OidcProviderConfig {
            id: "provider".into(),
            issuer: "https://id.example".into(),
            client_id: "homekhelper".into(),
            authorization_endpoint: "https://id.example/authorize".into(),
            token_endpoint: "https://id.example/token".into(),
            jwks_uri: "https://id.example/jwks".into(),
            redirect_uri: "https://home.example/api/v1/auth/oidc/provider/callback".into(),
            client_secret_key: None,
        };
        let (placeholder_token, jwks) = signed_id_token("placeholder");
        let http = Arc::new(CompletionHttp {
            response: Mutex::new(Some(homekhelper_oidc::OidcTokenResponse {
                access_token: "access-token".into(),
                id_token: placeholder_token,
                token_type: "Bearer".into(),
                expires_in: Some(60),
            })),
            jwks,
        });
        let oidc = OidcApiConfiguration {
            service: Arc::new(OidcService::new(store, Arc::new(TestSecrets::default()))),
            provider,
            http: http.clone(),
        };
        let state = ApiState::new(core.clone(), false, true).with_oidc(oidc);
        let start = oidc_start(State(state.clone()), Path("provider".into())).await;
        let location =
            url::Url::parse(start.headers().get("location").unwrap().to_str().unwrap()).unwrap();
        let parameter = |name| {
            location
                .query_pairs()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, value)| value.into_owned())
                .unwrap()
        };
        let transaction_state = parameter("state");
        let nonce = parameter("nonce");
        let (id_token, _) = signed_id_token(&nonce);
        http.set_response(homekhelper_oidc::OidcTokenResponse {
            access_token: "access-token".into(),
            id_token,
            token_type: "Bearer".into(),
            expires_in: Some(60),
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_oidc_state={transaction_state}")).unwrap(),
        );
        let response = oidc_callback(
            State(state.clone()),
            Path("provider".into()),
            headers,
            Query(OidcCallbackQuery {
                state: Some(transaction_state),
                code: Some("authorization-code".into()),
                error: None,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let cookies: Vec<_> = response
            .headers()
            .get_all(axum::http::header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        let session = cookies
            .iter()
            .find(|cookie| cookie.starts_with("homekhelper_session="))
            .unwrap();
        assert!(session.contains("HttpOnly"));
        assert!(session.contains("SameSite=Lax"));
        assert!(cookies.iter().any(|cookie| {
            cookie.starts_with("homekhelper_oidc_state=") && cookie.contains("Max-Age=0")
        }));
        let users = core.auth.list_users().unwrap();
        let external_user = users
            .iter()
            .find(|user| user.username.starts_with("oidc-"))
            .unwrap();
        assert!(!external_user.roles.contains("administrator"));
        assert!(external_user.groups.contains("oidc:provider:family"));
        let token = session
            .strip_prefix("homekhelper_session=")
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let mut session_headers = HeaderMap::new();
        session_headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={token}")).unwrap(),
        );
        assert_eq!(
            browser_session(State(state), session_headers)
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[test]
    fn raid_array_creation_requires_fresh_administrator_elevation() {
        for operation in ["create_array", "assemble_array"] {
            assert!(operation_requires_administrator_elevation(
                "storage.raid",
                operation,
                &serde_json::json!({"array_device":"/dev/md0"})
            ));
        }
        assert!(!operation_requires_administrator_elevation(
            "storage.raid",
            "list_arrays",
            &serde_json::json!({})
        ));
    }

    #[test]
    fn apfs_lifecycle_requires_fresh_administrator_elevation_but_inventory_does_not() {
        for action in ["create", "mount", "unmount", "delete"] {
            assert!(operation_requires_administrator_elevation(
                "storage.apfs",
                "manage",
                &serde_json::json!({"action": action, "id": "00000000-0000-0000-0000-000000000001"})
            ));
        }
        assert!(!operation_requires_administrator_elevation(
            "storage.apfs",
            "list",
            &serde_json::json!({})
        ));
        assert!(operation_requires_administrator_elevation(
            "containers.apple",
            "create",
            &serde_json::json!({"volumes": [{"apfs": {"id": "workload"}}]})
        ));
        assert!(!operation_requires_administrator_elevation(
            "containers.apple",
            "create",
            &serde_json::json!({"volumes": [{"name": "native", "apfs": null}]})
        ));
    }

    #[test]
    fn managed_storage_mount_lifecycle_requires_fresh_administrator_elevation() {
        assert!(
            !operation_requires_administrator_elevation(
                "storage.mount",
                "list",
                &serde_json::json!({})
            ),
            "read-only mount inventory requires storage.view ACL, not administrator step-up"
        );
        for operation in ["mount", "unmount", "recover"] {
            assert!(operation_requires_administrator_elevation(
                "storage.mount",
                operation,
                &serde_json::json!({"id":"media-disk"})
            ));
        }
        assert!(!operation_requires_administrator_elevation(
            "storage.core",
            "list_filesystems",
            &serde_json::json!({})
        ));
        for operation in [
            "copy_managed_volume",
            "rollback_managed_volume_copy",
            "retire_managed_volume",
            "recover_managed_volume_copies",
            "cleanup_backup_snapshot_lease",
        ] {
            assert!(
                operation_requires_administrator_elevation(
                    "storage.core",
                    operation,
                    &serde_json::json!({})
                ),
                "{operation} changes or deletes managed Btrfs data and requires elevation"
            );
        }
        assert!(!operation_requires_administrator_elevation(
            "storage.core",
            "preflight_managed_volume_copy",
            &serde_json::json!({})
        ));
    }

    #[test]
    fn managed_btrfs_compression_mutations_require_fresh_administrator_elevation() {
        for plugin in ["containers.docker", "containers.podman"] {
            for operation in [
                "set_managed_volume_compression",
                "recompress_managed_volume",
            ] {
                assert!(
                    operation_requires_administrator_elevation(
                        plugin,
                        operation,
                        &serde_json::json!({"id":"media-app"})
                    ),
                    "{plugin}/{operation} changes a managed Btrfs data policy or extents"
                );
            }
            assert!(!operation_requires_administrator_elevation(
                plugin,
                "inspect",
                &serde_json::json!({"id":"media-app"})
            ));
        }
    }

    #[test]
    fn closing_an_unreplayable_compose_review_requires_fresh_administrator_elevation() {
        assert!(operation_requires_administrator_elevation(
            "apps.core",
            "resolve_compose_migration_review",
            &serde_json::json!({"id":"00000000-0000-4000-8000-000000000000"}),
        ));
        assert!(!operation_requires_administrator_elevation(
            "apps.core",
            "list_compose_migrations",
            &serde_json::json!({}),
        ));
    }

    #[test]
    fn device_requests_require_an_app_and_device_scoped_step_up() {
        for plugin in ["containers.docker", "containers.podman"] {
            assert!(operation_requires_scoped_device_grant(
                plugin,
                "create",
                &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128","read_only":true}]})
            ));
            assert!(
                !operation_requires_administrator_elevation(
                    plugin,
                    "create",
                    &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128","read_only":true}]})
                ),
                "a general host token must never count as device authorization"
            );
        }
        assert!(!operation_requires_scoped_device_grant(
            "containers.docker",
            "create",
            &serde_json::json!({"devices":[]})
        ));
        assert!(operation_requires_scoped_device_grant(
            "containers.docker",
            "start",
            &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
        ));
        assert!(!operation_requires_scoped_device_grant(
            "containers.apple",
            "create",
            &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
        ));
        assert!(operation_requires_administrator_elevation(
            "storage.format",
            "format",
            &serde_json::json!({"device":"/dev/vdb"})
        ));
        assert!(!operation_requires_administrator_elevation(
            "apps.core",
            "create",
            &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
        ));
        assert!(!operation_requires_administrator_elevation(
            "storage.luks",
            "status",
            &serde_json::json!({"device":"/dev/vdb"})
        ));
        assert_eq!(
            scheduled_operation_rejection(
                "containers.podman",
                "create",
                &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
            ),
            Some(
                "container device access requires a fresh app- and device-scoped confirmation and cannot be scheduled"
            )
        );
        assert_eq!(
            scheduled_operation_rejection(
                "containers.podman",
                "create",
                &serde_json::json!({"devices":[]})
            ),
            None
        );
        for operation in [
            "format",
            "open",
            "close",
            "enable_boot_unlock",
            "disable_boot_unlock",
        ] {
            assert!(operation_requires_administrator_elevation(
                "storage.luks",
                operation,
                &serde_json::json!({"device":"/dev/vdb"})
            ));
        }
    }

    #[test]
    fn scoped_device_grant_binds_session_app_exact_plan_and_is_one_shot() {
        let core = Arc::new(Core::new(
            homekhelper_state::StateStore::open(":memory:").unwrap(),
        ));
        let state = ApiState::new(core, false, true);
        let subject = Subject::bootstrap_admin();
        let devices = vec![ScopedContainerDevice {
            host_path: "/dev/dri/renderD128".into(),
            read_only: true,
        }];
        let reordered = vec![
            ScopedContainerDevice {
                host_path: "/dev/ttyUSB0".into(),
                read_only: true,
            },
            devices[0].clone(),
        ];
        let canonical = vec![
            devices[0].clone(),
            ScopedContainerDevice {
                host_path: "/dev/ttyUSB0".into(),
                read_only: true,
            },
        ];
        assert_eq!(
            container_device_plan_hash("jellyfin", &reordered)
                .unwrap()
                .1,
            container_device_plan_hash("jellyfin", &canonical)
                .unwrap()
                .1,
            "device list order must not change the canonical grant scope"
        );
        let cookie = "session-cookie";

        let (token, _) = issue_container_device_grant(
            &state,
            &subject,
            &secret_digest(cookie.as_bytes()),
            "jellyfin",
            &container_device_plan_hash("jellyfin", &devices).unwrap().1,
        )
        .unwrap();
        assert!(
            consume_container_device_grant(&state, &token, &subject, cookie, "jellyfin", &devices)
                .is_ok()
        );
        assert!(
            consume_container_device_grant(&state, &token, &subject, cookie, "jellyfin", &devices)
                .is_err(),
            "a successful grant must not be replayable"
        );

        let issue = |app_id: &str, plan: &[ScopedContainerDevice]| {
            issue_container_device_grant(
                &state,
                &subject,
                &secret_digest(cookie.as_bytes()),
                app_id,
                &container_device_plan_hash(app_id, plan).unwrap().1,
            )
            .unwrap()
            .0
        };
        let wrong_app = issue("immich", &devices);
        assert!(
            consume_container_device_grant(
                &state, &wrong_app, &subject, cookie, "jellyfin", &devices
            )
            .is_err()
        );
        let writable = vec![ScopedContainerDevice {
            host_path: "/dev/dri/renderD128".into(),
            read_only: false,
        }];
        let wrong_mode = issue("jellyfin", &writable);
        assert!(
            consume_container_device_grant(
                &state,
                &wrong_mode,
                &subject,
                cookie,
                "jellyfin",
                &devices
            )
            .is_err()
        );
        let wrong_session = issue("jellyfin", &devices);
        assert!(
            consume_container_device_grant(
                &state,
                &wrong_session,
                &subject,
                "different-session",
                "jellyfin",
                &devices
            )
            .is_err()
        );
        let wrong_user = issue("jellyfin", &devices);
        let mut another_subject = subject.clone();
        another_subject.id = uuid::Uuid::new_v4();
        assert!(
            consume_container_device_grant(
                &state,
                &wrong_user,
                &another_subject,
                cookie,
                "jellyfin",
                &devices
            )
            .is_err()
        );

        let expired = issue("jellyfin", &devices);
        state
            .container_device_access
            .lock()
            .unwrap()
            .grants
            .get_mut(&secret_digest(expired.as_bytes()))
            .unwrap()
            .expires_at = Instant::now() - Duration::from_secs(1);
        assert!(
            consume_container_device_grant(
                &state, &expired, &subject, cookie, "jellyfin", &devices
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn device_grant_challenge_checks_password_csrf_and_issues_only_scoped_token() {
        let core = Arc::new(Core::new(
            homekhelper_state::StateStore::open(":memory:").unwrap(),
        ));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "fresh-admin-password")
            .unwrap();
        let session = core
            .auth
            .authenticate_password("admin", "fresh-admin-password")
            .unwrap();
        let state = ApiState::new(core.clone(), false, true);
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let devices = vec![ScopedContainerDevice {
            host_path: "/dev/dri/renderD128".into(),
            read_only: true,
        }];
        let response = create_container_device_grant_challenge(
            State(state.clone()),
            headers.clone(),
            Json(ContainerDeviceGrantChallengeRequest {
                password: "fresh-admin-password".into(),
                app_id: "jellyfin".into(),
                devices: devices.clone(),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(body["requires_passkey"], false);
        let token = body["token"].as_str().unwrap();
        assert!(
            core.auth
                .authenticate_host_access_token(&session.token, token)
                .is_err(),
            "a device token must not authenticate as a global host token"
        );
        assert!(
            consume_container_device_grant(
                &state,
                token,
                &session.subject,
                &session.token,
                "jellyfin",
                &devices,
            )
            .is_ok()
        );

        headers.remove("x-csrf-token");
        let missing_csrf = create_container_device_grant_challenge(
            State(state),
            headers,
            Json(ContainerDeviceGrantChallengeRequest {
                password: "fresh-admin-password".into(),
                app_id: "jellyfin".into(),
                devices,
            }),
        )
        .await;
        assert_eq!(missing_csrf.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn device_grant_lifetime_obeys_the_shared_admin_step_up_policy() {
        let core = Arc::new(Core::new(
            homekhelper_state::StateStore::open(":memory:").unwrap(),
        ));
        let state = ApiState::new(core, false, true).with_host_access_policy(
            HostAccessPolicy::new(30, SecondFactorRequirement::Required).unwrap(),
        );
        let subject = Subject::bootstrap_admin();
        let cookie = "browser-session";
        let devices = [ScopedContainerDevice {
            host_path: "/dev/dri/renderD128".into(),
            read_only: true,
        }];
        let now = current_unix();
        let (token, expires_at_unix) = issue_container_device_grant(
            &state,
            &subject,
            &secret_digest(cookie.as_bytes()),
            "jellyfin",
            &container_device_plan_hash("jellyfin", &devices).unwrap().1,
        )
        .unwrap();

        assert!(expires_at_unix > now);
        assert!(
            expires_at_unix <= now + 30,
            "the scoped device grant must not outlive the configured elevation window"
        );
        let issued_at = Instant::now();
        let access = state.container_device_access.lock().unwrap();
        let stored = access
            .grants
            .get(&secret_digest(token.as_bytes()))
            .expect("issued one-shot grant remains stored until used");
        assert!(stored.expires_at > issued_at);
        assert!(
            stored.expires_at <= issued_at + Duration::from_secs(30),
            "the server-side expiry used by validation must honor the same configured window"
        );
    }

    #[test]
    fn scoped_passkey_ceremony_cannot_be_finished_as_global_host_elevation() {
        let core = Arc::new(Core::new(
            homekhelper_state::StateStore::open(":memory:").unwrap(),
        ));
        let state = ApiState::new(core, false, true);
        state
            .container_device_access
            .lock()
            .unwrap()
            .scoped_ceremonies
            .insert(
                "scoped-ceremony".into(),
                Instant::now() + CONTAINER_DEVICE_CHALLENGE_TTL,
            );
        assert!(is_scoped_container_ceremony(&state, "scoped-ceremony"));
        assert!(!is_scoped_container_ceremony(
            &state,
            "ordinary-host-ceremony"
        ));
        let pending = PendingContainerDeviceChallenge {
            user_id: uuid::Uuid::new_v4(),
            session_hash: "session-a".into(),
            app_id: "jellyfin".into(),
            device_plan_hash: "plan-a".into(),
            expires_at: Instant::now() + Duration::from_secs(30),
        };
        assert!(container_device_challenge_matches(
            &pending,
            pending.user_id,
            "session-a",
            "jellyfin",
            "plan-a"
        ));
        assert!(!container_device_challenge_matches(
            &pending,
            pending.user_id,
            "session-a",
            "immich",
            "plan-a"
        ));
        assert!(!container_device_challenge_matches(
            &pending,
            pending.user_id,
            "session-b",
            "jellyfin",
            "plan-a"
        ));
    }

    #[test]
    fn external_exposure_mutations_require_fresh_administrator_elevation() {
        for operation in [
            "apply_nat",
            "apply_firewall",
            "rollback_firewall",
            "apply",
            "disable",
        ] {
            assert!(operation_requires_administrator_elevation(
                "network.external-exposure",
                operation,
                &serde_json::json!({})
            ));
        }
        for operation in ["list", "plan", "upsert", "remove"] {
            assert!(!operation_requires_administrator_elevation(
                "network.external-exposure",
                operation,
                &serde_json::json!({})
            ));
        }
        assert!(!operation_requires_administrator_elevation(
            "network.other-plugin",
            "apply_nat",
            &serde_json::json!({})
        ));
    }

    #[test]
    fn vpn_runtime_changes_require_fresh_administrator_elevation() {
        for (plugin, operation) in [
            ("vpn.wireguard", "apply_plan"),
            ("vpn.wireguard", "stop_interface"),
            ("vpn.openvpn", "apply_server_plan"),
            ("vpn.openvpn", "stop_server"),
            ("vpn.openvpn", "apply_client_plan"),
            ("vpn.openvpn", "stop_client"),
        ] {
            assert!(operation_requires_administrator_elevation(
                plugin,
                operation,
                &serde_json::json!({"id":"vpn-test"})
            ));
        }
        for (plugin, operation) in [
            ("vpn.wireguard", "list_interfaces"),
            ("vpn.wireguard", "upsert_plan"),
            ("vpn.wireguard", "remove_plan"),
            ("vpn.openvpn", "list_clients"),
            ("vpn.openvpn", "upsert_server_plan"),
            ("vpn.openvpn", "upsert_client_plan"),
        ] {
            assert!(!operation_requires_administrator_elevation(
                plugin,
                operation,
                &serde_json::json!({})
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_resource_acl_denial_skips_c_and_allow_passes_callback_scoped_table() {
        use homekhelper_plugin_runtime::{
            NativePluginAdapter, NativePluginLoader, NativePluginOperationContract,
            NativePluginResourceBinding, TrustedDigestVerifier,
        };
        use std::process::Command;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-api-native-v4-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let library_path = root.join("plugin.so");
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../homekhelper-plugin-runtime/examples/native_echo_v4.c");
        let include = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../homekhelper-plugin-api/include");
        let compiler = Command::new("cc")
            .arg("-I")
            .arg(include)
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library_path)
            .arg(source)
            .output()
            .unwrap();
        assert!(
            compiler.status.success(),
            "compile native API fixture: {}",
            String::from_utf8_lossy(&compiler.stderr)
        );
        let library_path = std::fs::canonicalize(library_path).unwrap();
        let digest = format!(
            "{:x}",
            sha2::Sha256::digest(std::fs::read(&library_path).unwrap())
        );
        let loaded = NativePluginLoader::load(
            &library_path,
            &TrustedDigestVerifier::new(BTreeMap::from([(library_path.clone(), digest)])),
        )
        .unwrap();
        let adapter = NativePluginAdapter::new(
            Arc::new(loaded),
            vec![NativePluginOperationContract {
                operation: PluginOperation {
                    id: "check".into(),
                    title: "Check target access".into(),
                    description: "Evaluate a nested resource permission centrally.".into(),
                    kind: OperationKind::Query,
                    capability: "app.open".into(),
                    input_example: serde_json::json!({"resource":"worker", "target":"private"}),
                },
                host_capabilities: vec![],
                primary_resource: Some(NativePluginResourceBinding {
                    json_pointer: "/resource".into(),
                    resource_prefix: "app:".into(),
                    action: "app.open".into(),
                }),
                authorization_requirements: vec![NativePluginResourceBinding {
                    json_pointer: "/target".into(),
                    resource_prefix: "file:/".into(),
                    action: "file.read".into(),
                }],
            }],
        )
        .unwrap();

        let core = Arc::new(Core::new(
            homekhelper_state::StateStore::open(":memory:").unwrap(),
        ));
        core.auth
            .bootstrap_administrator("admin", "Administrator", "native-test-password")
            .unwrap();
        core.auth
            .create_user("alice", "Alice", "alice-test-password", false)
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "native-plugin-page".into(),
                priority: 10,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "plugin:example.native-v4-policy".into(),
                action: "plugin.view".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "native-primary-allow".into(),
                priority: 10,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "app:worker".into(),
                action: "app.open".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "native-nested-deny".into(),
                priority: 100,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "file:/private".into(),
                action: "file.read".into(),
                effect: homekhelper_core::AclEffect::Deny,
            })
            .unwrap();
        core.plugins.register(Arc::new(adapter)).await.unwrap();
        let session = core
            .auth
            .authenticate_password("alice", "alice-test-password")
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cookie",
            HeaderValue::from_str(&format!("homekhelper_session={}", session.token)).unwrap(),
        );
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(&session.csrf_token).unwrap(),
        );
        let state = ApiState::new(core.clone(), false, false);
        let input = serde_json::json!({"resource":"worker", "target":"private"});
        let denied = plugin_invoke(
            State(state.clone()),
            headers.clone(),
            Path(("example.native-v4-policy".into(), "check".into())),
            Json(input.clone()),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        core.policy.remove_rule("native-nested-deny").unwrap();
        core.policy
            .upsert_rule(&AclRule {
                id: "native-nested-allow".into(),
                priority: 10,
                subject: homekhelper_core::AclSubject::User("alice".into()),
                resource: "file:/private".into(),
                action: "file.read".into(),
                effect: homekhelper_core::AclEffect::Allow,
            })
            .unwrap();
        let allowed = plugin_invoke(
            State(state),
            headers,
            Path(("example.native-v4-policy".into(), "check".into())),
            Json(input),
        )
        .await;
        assert_eq!(allowed.status(), StatusCode::OK);
        let body = to_bytes(allowed.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"allowed":true,"missing":false})
        );
        core.plugins.shutdown().await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ssh_private_key_transport_requires_https_or_verified_loopback() {
        let mut headers = HeaderMap::new();
        assert!(!ssh_key_transport_allowed(false, &[], &headers));

        // The helper only accepts loopback when it receives the peer address rebuilt by server
        // middleware, not a client-supplied forwarding header.
        headers.insert(VERIFIED_PEER_IP_HEADER, "127.0.0.1".parse().unwrap());
        assert!(ssh_key_transport_allowed(false, &[], &headers));
        headers.insert(VERIFIED_PEER_IP_HEADER, "192.0.2.8".parse().unwrap());
        assert!(!ssh_key_transport_allowed(false, &[], &headers));

        let proxy_ip = "192.0.2.10".parse::<IpAddr>().unwrap();
        headers.insert(
            VERIFIED_PEER_IP_HEADER,
            proxy_ip.to_string().parse().unwrap(),
        );
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!ssh_key_transport_allowed(true, &[proxy_ip], &headers));
        headers.insert(TRUSTED_SOURCE_IP_HEADER, "192.0.2.8".parse().unwrap());
        assert!(ssh_key_transport_allowed(true, &[proxy_ip], &headers));
        assert!(!ssh_key_transport_allowed(true, &[], &headers));
        headers.insert("x-forwarded-proto", "http".parse().unwrap());
        assert!(!ssh_key_transport_allowed(true, &[proxy_ip], &headers));
    }

    #[tokio::test]
    async fn ssh_terminal_assets_serve_the_pinned_terminal_bundle() {
        let response = ssh_terminal_xterm_js().await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/javascript; charset=utf-8"
        );
        let body = to_bytes(response.into_body(), 700_000).await.unwrap();
        let source = std::str::from_utf8(&body).unwrap();
        assert!(source.contains("Terminal"));
        assert!(body.len() > 400_000);

        let response = ssh_terminal_xterm_css().await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 20_000).await.unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains(".xterm"));
    }
}
