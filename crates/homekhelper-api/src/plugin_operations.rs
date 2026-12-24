//! Plugin operation listing and invocation.

use super::*;

pub(crate) async fn plugin_operations(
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

pub(crate) async fn plugin_invoke(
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
