use async_trait::async_trait;
use axum::{
    Form, Json, Router,
    extract::{
        ConnectInfo, DefaultBodyLimit, Path, Query, Request, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header::CACHE_CONTROL},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, patch, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use homekhelper_auth::{AuthService, BrowserSession, Session, Subject, UserUpdate};
use homekhelper_core::{AclRule, Core, PolicyRequest};
use homekhelper_oidc::{OidcHttpClient, OidcProviderConfig, OidcService};
use homekhelper_oidc_provider::{
    AuthorizationRequest as ProviderAuthorizationRequest, OidcProviderService, RegisterClient,
    TokenRequest as ProviderTokenRequest,
};
use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext, OperationKind};
use homekhelper_webauthn::PasskeyService;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Controls the lifecycle of externally packaged plugins. The API owns authorization while the
/// daemon supplies the generation-aware implementation, so no unsigned package path or loader
/// is exposed through HTTP.
#[async_trait]
pub trait ExternalPluginController: Send + Sync {
    fn list(&self) -> anyhow::Result<Vec<ExternalPluginStatus>>;
    fn contains(&self, id: &str) -> bool;
    async fn set_enabled(&self, id: &str, enabled: bool) -> anyhow::Result<()>;
}

#[derive(Clone, Serialize)]
pub struct ExternalPluginStatus {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub enabled: bool,
    pub loaded: bool,
}

/// Status for an authenticated, staged signed-generation deployment. The artifact itself is not
/// trusted at this boundary: buildd/corec verify it only after copying it into root-owned staging.
#[derive(Clone, Serialize)]
pub struct GenerationJobStatus {
    pub id: String,
    pub activate: bool,
    pub state: String,
    pub generation_id: Option<String>,
}

#[derive(Clone)]
pub struct GenerationArtifactFile {
    pub path: String,
    pub contents: Vec<u8>,
}

#[async_trait]
pub trait GenerationJobController: Send + Sync {
    fn list(&self) -> anyhow::Result<Vec<GenerationJobStatus>>;
    async fn create(&self, activate: bool) -> anyhow::Result<GenerationJobStatus>;
    async fn stage(
        &self,
        id: &str,
        files: Vec<GenerationArtifactFile>,
    ) -> anyhow::Result<GenerationJobStatus>;
    async fn start(&self, id: &str) -> anyhow::Result<GenerationJobStatus>;
}

#[derive(Clone)]
pub struct ApiState {
    pub core: Arc<Core>,
    pub dev_bootstrap_auth: bool,
    pub secure_cookies: bool,
    trusted_proxy_ips: Arc<Vec<IpAddr>>,
    login_throttle: Arc<LoginThrottle>,
    oidc: Option<Arc<OidcApiConfiguration>>,
    oidc_provider: Option<Arc<OidcProviderApiConfiguration>>,
    passkeys: Option<Arc<PasskeyApiConfiguration>>,
    external_plugins: Option<Arc<dyn ExternalPluginController>>,
    generation_jobs: Option<Arc<dyn GenerationJobController>>,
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
            oidc: None,
            oidc_provider: None,
            passkeys: None,
            external_plugins: None,
            generation_jobs: None,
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
const MAX_GLOBAL_THEME_BYTES: usize = 1024 * 1024;
const MAX_GENERATION_ARTIFACT_FILES: usize = 4096;
const MAX_GENERATION_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
// This header is stripped and rebuilt by `trusted_request_context` for every routed request. It
// is never accepted from the network as evidence of client identity.
const TRUSTED_SOURCE_IP_HEADER: &str = "x-homekhelper-trusted-source-ip";

#[derive(Default)]
struct LoginThrottle {
    entries: Mutex<HashMap<String, LoginThrottleEntry>>,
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

#[async_trait]
impl InvocationAuthorizer for ApiInvocationAuthorizer {
    async fn can(&self, resource: &str, action: &str) -> anyhow::Result<bool> {
        Ok(self
            .core
            .policy
            .evaluate(
                &self.subject,
                &PolicyRequest {
                    resource: resource.into(),
                    action: action.into(),
                    context: Default::default(),
                },
            )
            .await
            .allowed)
    }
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
        if entries.len() >= MAX_LOGIN_THROTTLE_ENTRIES
            && !entries.contains_key(&Self::key(username))
            && let Some(key) = entries.keys().next().cloned()
        {
            entries.remove(&key);
        }
        let entry = entries
            .entry(Self::key(username))
            .or_insert(LoginThrottleEntry {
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
struct HostAccessTokenRequest {
    password: String,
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
struct UpdateUserRequest {
    enabled: Option<bool>,
    password: Option<String>,
}
#[derive(Deserialize)]
struct CreateGroupRequest {
    name: String,
    display_name: String,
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
    ["home", "files", "apps"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn default_widget_visibility() -> BTreeMap<String, bool> {
    [
        "platform",
        "plugins",
        "performance",
        "security",
        "filesystem",
    ]
    .into_iter()
    .map(|widget| (widget.into(), true))
    .collect()
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            nav: BTreeMap::from([
                ("home".into(), true),
                ("files".into(), true),
                ("apps".into(), true),
            ]),
            nav_order: default_nav_order(),
            widget_order: vec![
                "platform".into(),
                "plugins".into(),
                "performance".into(),
                "security".into(),
                "filesystem".into(),
            ],
            widget_visibility: default_widget_visibility(),
            theme: "light".into(),
            accent: default_accent(),
            motion: default_motion(),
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
        ("default-src 'self'; base-uri 'self'; connect-src 'self'; font-src 'self'; frame-ancestors 'self'; frame-src http: https:; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self'")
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
    let source = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .and_then(|ConnectInfo(peer)| {
            trusted_source_from_peer(
                state.secure_cookies,
                &state.trusted_proxy_ips,
                peer.ip(),
                request
                    .headers()
                    .get("x-forwarded-for")
                    .and_then(|value| value.to_str().ok()),
            )
        });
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

fn validate_ui_preferences(preferences: &UiPreferences) -> Result<(), &'static str> {
    let expected_nav = ["home", "files", "apps"];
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
    let expected_widgets = [
        "platform",
        "plugins",
        "performance",
        "security",
        "filesystem",
    ];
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
    Ok(())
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
            Err(_) => ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored UI preferences are invalid",
            )
            .into_response(),
            Ok(_) => ApiErrorResponse::new(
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

/// Mint the additional, short-lived credential required by the optional host-filesystem plugin.
/// This is intentionally browser-only: bearer/API-token authentication cannot reach this route.
/// A fresh local-password verification protects a briefly unlocked unattended browser session.
async fn create_host_access_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<HostAccessTokenRequest>,
) -> Response {
    let cookie = match browser_session_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    let csrf = match headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
    {
        Some(csrf) => csrf,
        None => {
            return ApiErrorResponse::new(StatusCode::FORBIDDEN, "CSRF token required")
                .into_response();
        }
    };
    let subject = match state.core.auth.authenticate_browser_session(cookie, csrf) {
        Ok(subject) => subject,
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
                .into_response();
        }
    };
    if !subject.roles.contains("administrator") {
        let _ = state.core.audit.record(
            &subject.username,
            "filesystem:host",
            "filesystem.host.elevate",
            false,
            "host filesystem elevation requires administrator role",
        );
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "host filesystem elevation requires administrator role",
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
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "password verification failed")
            .into_response();
    }
    match state.core.auth.issue_host_access_token(subject.id, cookie) {
        Ok(token) => {
            let _ = state.core.audit.record(
                &subject.username,
                "filesystem:host",
                "filesystem.host.elevate",
                true,
                "five-minute host filesystem elevation issued",
            );
            Json(HostAccessTokenResponse {
                token: token.token,
                expires_at_unix: token.expires_at_unix,
            })
            .into_response()
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create host filesystem elevation",
        )
        .into_response(),
    }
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
        Ok(users) => Json(users).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "could not load users")
            .into_response(),
    }
}

async fn create_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<CreateUserRequest>,
) -> Response {
    let subject = match authorize_mutating(&state, &headers, "users", "users.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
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
    match state.core.auth.update_user(
        &username,
        UserUpdate {
            enabled: request.enabled,
            password: request.password,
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
    match state.core.auth.delete_user(&username) {
        Ok(()) => match record_operation_outcome(
            &state,
            &subject,
            &format!("user:{username}"),
            "users.delete",
            true,
        ) {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(error) => error.into_response(),
        },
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
    match state.core.auth.delete_group(&group) {
        Ok(()) => match record_operation_outcome(
            &state,
            &subject,
            &format!("group:{group}"),
            "groups.delete",
            true,
        ) {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(error) => error.into_response(),
        },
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

async fn set_membership(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(group): Path<String>,
    Json(request): Json<MembershipRequest>,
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
    let subject = match authorize_mutating(&state, &headers, "groups", "groups.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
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

async fn upsert_acl_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(rule): Json<AclRule>,
) -> Response {
    let subject = match authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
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
    match state.core.plugins.operations(&plugin_id) {
        Some(operations) => Json(operations).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ApiError {
                error: "plugin not found".into(),
            }),
        )
            .into_response(),
    }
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
    if operation_requires_administrator_elevation(&plugin_id, &input) {
        let cookie = match browser_session_cookie(&headers) {
            Ok(cookie) => cookie,
            Err(error) => return error.into_response(),
        };
        let Some(token) = headers
            .get("x-homekhelper-host-access-token")
            .and_then(|value| value.to_str().ok())
        else {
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
                return ApiErrorResponse::new(
                    StatusCode::FORBIDDEN,
                    "valid administrator elevation required for protected operation",
                )
                .into_response();
            }
        };
        if elevated.id != subject.id {
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "administrator elevation belongs to a different session",
            )
            .into_response();
        }
    }
    let context = InvocationContext::new(
        subject.clone(),
        Arc::new(ApiInvocationAuthorizer {
            core: state.core.clone(),
            subject: subject.clone(),
        }),
    );
    let audit_plugin_operation = matches!(operation.kind, OperationKind::Command);
    match plugin
        .invoke_with_context(&operation_id, input, context)
        .await
    {
        Ok(value) if audit_plugin_operation => {
            match record_operation_outcome(&state, &subject, &resource, "plugin.operation", true) {
                Ok(()) => Json(value).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Ok(value) => Json(value).into_response(),
        Err(error) => {
            if audit_plugin_operation {
                let _ = record_operation_outcome(
                    &state,
                    &subject,
                    &resource,
                    "plugin.operation",
                    false,
                );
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

fn operation_requires_administrator_elevation(plugin_id: &str, input: &serde_json::Value) -> bool {
    matches!(plugin_id, "files.host" | "storage.format")
        || (plugin_id == "storage.apfs" && input.get("id").is_some())
        || (plugin_id == "containers.apple"
            && input
                .get("volumes")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|volumes| {
                    volumes
                        .iter()
                        .any(|volume| volume.get("apfs").is_some_and(|value| !value.is_null()))
                }))
        || (matches!(plugin_id, "containers.docker" | "containers.podman")
            && input
                .get("devices")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|devices| !devices.is_empty()))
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

async fn web_index() -> Html<&'static str> {
    Html(include_str!("../../../web/index.html"))
}

async fn web_js() -> impl IntoResponse {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/javascript; charset=utf-8",
        )],
        include_str!("../../../web/app.js"),
    )
}

async fn web_css() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../../../web/style.css"),
    )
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
            post(grant_oidc_provider_consent),
        )
        .route(
            "/api/v1/oidc/provider/consents/{client_id}",
            delete(revoke_oidc_provider_consent),
        )
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/tokens", post(create_api_token))
        .route(
            "/api/v1/auth/host-access-token",
            post(create_host_access_token),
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
        .route("/api/v1/groups/{group}", delete(delete_group))
        .route("/api/v1/groups/{group}/members", post(set_membership))
        .route("/api/v1/policy/rules", get(acl_rules).post(upsert_acl_rule))
        .route("/api/v1/policy/rules/{id}", delete(delete_acl_rule))
        .route("/api/v1/plugins", get(plugins))
        .route(
            "/api/v1/generations/jobs",
            get(generation_jobs).post(create_generation_job),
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
        .route("/api/v1/performance", get(performance))
        .route("/api/v1/policy/check", post(policy_check))
        .route("/api/v1/audit", get(audit_records))
        .route("/api/v1/events", get(events_ws))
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
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::SigningKey;
    use homekhelper_oidc::ReqwestOidcHttpClient;

    #[test]
    fn legacy_ui_preferences_default_all_widget_visibility_to_visible() {
        let preferences: UiPreferences = serde_json::from_value(serde_json::json!({
            "nav": {"home": true, "files": true, "apps": true},
            "widget_order": ["platform", "plugins", "performance", "security", "filesystem"],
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

    #[test]
    fn trusted_policy_context_accepts_only_a_valid_daemon_derived_ip() {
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
    fn apfs_lifecycle_requires_fresh_administrator_elevation_but_inventory_does_not() {
        for action in ["create", "mount", "unmount", "delete"] {
            assert!(operation_requires_administrator_elevation(
                "storage.apfs",
                &serde_json::json!({"action": action, "id": "00000000-0000-0000-0000-000000000001"})
            ));
        }
        assert!(!operation_requires_administrator_elevation(
            "storage.apfs",
            &serde_json::json!({})
        ));
        assert!(operation_requires_administrator_elevation(
            "containers.apple",
            &serde_json::json!({"volumes": [{"apfs": {"id": "workload"}}]})
        ));
        assert!(!operation_requires_administrator_elevation(
            "containers.apple",
            &serde_json::json!({"volumes": [{"name": "native", "apfs": null}]})
        ));
    }

    #[test]
    fn device_grants_require_fresh_administrator_elevation() {
        assert!(operation_requires_administrator_elevation(
            "containers.docker",
            &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
        ));
        assert!(operation_requires_administrator_elevation(
            "containers.podman",
            &serde_json::json!({"devices":[{"host_path":"/dev/ttyUSB0"}]})
        ));
        assert!(!operation_requires_administrator_elevation(
            "containers.docker",
            &serde_json::json!({"devices":[]})
        ));
        assert!(operation_requires_administrator_elevation(
            "storage.format",
            &serde_json::json!({"device":"/dev/vdb"})
        ));
        assert!(!operation_requires_administrator_elevation(
            "apps.core",
            &serde_json::json!({"devices":[{"host_path":"/dev/dri/renderD128"}]})
        ));
    }
}
