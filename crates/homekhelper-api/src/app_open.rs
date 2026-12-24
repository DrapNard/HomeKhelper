//! Application launch and redemption handlers.

use super::*;

pub(crate) async fn app_open(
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

pub(crate) async fn redeem_app_open(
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
