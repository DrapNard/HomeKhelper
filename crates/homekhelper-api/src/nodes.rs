//! Remote power handoff and node identity mappings.

use super::*;

/// Receive a source-node-signed one-use power request. This dedicated endpoint deliberately
/// accepts no bearer token: the enrolled node signature authenticates the source, then an
/// administrator-approved UUID mapping resolves the source identity to an enabled local account.
pub(crate) async fn remote_power_handoff(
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

pub(crate) fn mapped_remote_power_subject(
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

pub(crate) async fn create_node_identity_mapping(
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

pub(crate) async fn delete_node_identity_mapping(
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

pub(crate) fn validate_node_user_mapping_request(
    request: &NodeIdentityMappingRequest,
) -> anyhow::Result<()> {
    if !valid_node_identifier(&request.issuer_node_id)
        || uuid::Uuid::parse_str(&request.source_subject_id).is_err()
        || uuid::Uuid::parse_str(&request.target_user_id).is_err()
    {
        anyhow::bail!("node identity mapping fields are invalid")
    }
    Ok(())
}

pub(crate) fn valid_node_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) async fn invoke_node_identity_mapping(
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

pub(crate) async fn invoke_via_api_operation(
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

pub(crate) fn app_redemption_url(origin: &str, app_id: &str) -> anyhow::Result<String> {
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

pub(crate) fn valid_app_route_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 128
        && app_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_routing_username(username: &str) -> bool {
    (3..=64).contains(&username.len())
        && username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}
