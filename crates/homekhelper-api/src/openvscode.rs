//! OpenVSCode session handlers.

use super::*;

#[derive(Deserialize)]
pub(crate) struct OpenVsCodeStartRequest {
    pub(crate) selected_file: String,
}

pub(crate) async fn start_openvscode(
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
pub(crate) async fn openvscode_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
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

pub(crate) async fn stop_openvscode(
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

pub(crate) async fn relaunch_openvscode(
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

pub(crate) async fn commit_openvscode(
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
