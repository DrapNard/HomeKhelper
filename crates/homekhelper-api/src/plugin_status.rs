//! Session responses and plugin status handlers.

use super::*;

pub(crate) fn session_response(session: Session) -> SessionResponse {
    SessionResponse {
        csrf_token: session.csrf_token,
        expires_at_unix: session.expires_at_unix,
        subject: session.subject,
    }
}

pub(crate) fn session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "homekhelper_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    )
}

pub(crate) fn oidc_session_cookie(token: &str, max_age: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "homekhelper_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{secure}"
    )
}

pub(crate) fn browser_session_response(session: BrowserSession) -> SessionResponse {
    SessionResponse {
        csrf_token: session.csrf_token,
        expires_at_unix: session.expires_at_unix,
        subject: session.subject,
    }
}

pub(crate) fn current_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

pub(crate) async fn performance(State(state): State<ApiState>, headers: HeaderMap) -> Response {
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

pub(crate) async fn plugin_ui(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "plugins.ui", "plugin.view").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    Json(visible_plugin_ui(&state.core, &subject, trusted_policy_context(&headers)).await)
        .into_response()
}

pub(crate) async fn visible_plugin_ui(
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

pub(crate) async fn visible_plugin_metadata(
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

pub(crate) async fn visible_plugin_statuses(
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

pub(crate) async fn plugin_is_visible(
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

pub(crate) async fn plugin_statuses(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "plugins", "plugin.view").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    Json(visible_plugin_statuses(&state.core, &subject, trusted_policy_context(&headers)).await)
        .into_response()
}

pub(crate) async fn plugins(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "plugins", "plugin.view").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    Json(visible_plugin_metadata(&state.core, &subject, trusted_policy_context(&headers)).await)
        .into_response()
}

pub(crate) async fn external_plugins(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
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
