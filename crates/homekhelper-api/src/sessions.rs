//! Browser sessions, API tokens and host access tokens.

use super::*;

/// Restore the session-bound CSRF token after a browser reload. This endpoint only accepts the
/// HttpOnly same-origin cookie and never returns the opaque session token itself.
pub(crate) async fn browser_session(State(state): State<ApiState>, headers: HeaderMap) -> Response {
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

pub(crate) async fn logout(State(state): State<ApiState>, headers: HeaderMap) -> Response {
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
pub(crate) async fn change_own_password(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<ChangeOwnPasswordRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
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
    if !sync_unix_user(
        &state,
        &verified_user.username,
        &verified_user.display_name,
        &request.new_password,
    )
    .await
    {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not synchronize the Unix account password",
        )
        .into_response();
    }
    match state.core.auth.update_user(
        // Keep the host login password in step before the database starts revoking sessions.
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
pub(crate) async fn create_api_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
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
pub(crate) async fn create_host_access_challenge(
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
pub(crate) async fn create_host_access_token(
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
pub(crate) async fn revoke_host_access_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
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
