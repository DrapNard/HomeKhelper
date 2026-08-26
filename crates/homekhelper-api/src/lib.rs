use axum::{
    Json, Router,
    extract::{
        Path, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use homekhelper_auth::{AuthService, Session, Subject};
use homekhelper_core::{Core, PolicyRequest};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone)]
pub struct ApiState {
    pub core: Arc<Core>,
    pub dev_bootstrap_auth: bool,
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

#[derive(Serialize)]
struct SessionResponse {
    token: String,
    expires_at_unix: u64,
    subject: Subject,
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

fn subject_from_headers(
    headers: &HeaderMap,
    dev_bootstrap_auth: bool,
    auth: &AuthService,
) -> Result<Subject, ApiErrorResponse> {
    if dev_bootstrap_auth {
        return Ok(Subject::bootstrap_admin());
    }
    let bearer = headers.get("authorization").ok_or_else(|| {
        ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "authentication required")
    })?;
    let bearer = bearer.to_str().map_err(|_| {
        ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid authorization header")
    })?;
    let token = bearer
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "Bearer authentication required")
        })?;
    auth.authenticate_session(token)
        .map_err(|_| ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session"))
}

async fn authorize(
    state: &ApiState,
    headers: &HeaderMap,
    resource: &str,
    action: &str,
) -> Result<Subject, ApiErrorResponse> {
    let subject = subject_from_headers(headers, state.dev_bootstrap_auth, &state.core.auth)?;
    let decision = state
        .core
        .policy
        .evaluate(
            &subject,
            &PolicyRequest {
                resource: resource.into(),
                action: action.into(),
                context: Default::default(),
            },
        )
        .await;
    if decision.allowed {
        Ok(subject)
    } else {
        Err(ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            decision.reason,
        ))
    }
}

async fn health(State(state): State<ApiState>) -> impl IntoResponse {
    Json(serde_json::json!({"status":"ok","platform":state.core.platform.info()}))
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
        Ok(user) => (StatusCode::CREATED, Json(user)).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "could not create the initial administrator",
        )
        .into_response(),
    }
}

async fn login(State(state): State<ApiState>, Json(request): Json<LoginRequest>) -> Response {
    match state
        .core
        .auth
        .authenticate_password(&request.username, &request.password)
    {
        Ok(session) => Json(session_response(session)).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid username or password")
            .into_response(),
    }
}

fn session_response(session: Session) -> SessionResponse {
    SessionResponse {
        token: session.token,
        expires_at_unix: session.expires_at_unix,
        subject: session.subject,
    }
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
    if let Err(r) = authorize(&state, &headers, "plugins.ui", "plugin.view").await {
        return r.into_response();
    }
    Json(state.core.plugins.ui_contributions()).into_response()
}

async fn plugin_statuses(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = authorize(&state, &headers, "plugins", "plugin.view").await {
        return r.into_response();
    }
    Json(state.core.plugins.statuses()).into_response()
}

async fn plugins(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = authorize(&state, &headers, "plugins", "plugin.view").await {
        return r.into_response();
    }
    Json(state.core.plugins.list()).into_response()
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
    if let Err(r) = authorize(
        &state,
        &headers,
        &format!("plugin:{plugin_id}"),
        &operation.capability,
    )
    .await
    {
        return r.into_response();
    }
    match plugin.invoke(&operation_id, input).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: error.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn policy_check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<PolicyRequest>,
) -> Response {
    let subject = match subject_from_headers(&headers, state.dev_bootstrap_auth, &state.core.auth) {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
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
    Router::new()
        .route("/", get(web_index))
        .route("/app.js", get(web_js))
        .route("/style.css", get(web_css))
        .route("/api/v1/health", get(health))
        .route("/api/v1/auth/bootstrap", post(bootstrap))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/plugins", get(plugins))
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
        .route("/api/v1/events", get(events_ws))
        .with_state(state)
}
