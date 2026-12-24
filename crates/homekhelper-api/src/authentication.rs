//! Bootstrap, login, recovery and passkey handlers.

use super::*;

/// First-run status is intentionally limited to whether a local account exists. It lets the web
/// shell offer the one-time bootstrap flow without exposing usernames or authentication state.
pub(crate) async fn authentication_status(State(state): State<ApiState>) -> Response {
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

pub(crate) async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

pub(crate) async fn favicon_svg() -> impl IntoResponse {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "image/svg+xml; charset=utf-8",
        )],
        include_str!("../../../web/favicon.svg"),
    )
}

pub(crate) async fn bootstrap(
    State(state): State<ApiState>,
    Json(request): Json<BootstrapRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    if !sync_unix_user(
        &state,
        request.username.trim(),
        &request.display_name,
        &request.password,
    )
    .await
    {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not provision the matching Unix account",
        )
        .into_response();
    }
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

pub(crate) async fn sync_unix_user(
    state: &ApiState,
    username: &str,
    display_name: &str,
    password: &str,
) -> bool {
    if validate_password(password).is_err() {
        return false;
    }
    let username = username.trim().to_ascii_lowercase();
    if let Some(controller) = state.ssh_terminal.as_ref() {
        return controller
            .sync_local_user(&username, display_name, Zeroizing::new(password.to_owned()))
            .await
            .is_ok();
    }
    cfg!(test) || state.dev_bootstrap_auth
}

pub(crate) async fn sync_unix_group(state: &ApiState, name: &str) -> bool {
    if let Some(controller) = state.ssh_terminal.as_ref() {
        return controller.ensure_local_group(name).await.is_ok();
    }
    cfg!(test) || state.dev_bootstrap_auth
}

pub(crate) async fn ensure_unix_user_identity(
    state: &ApiState,
    username: &str,
    display_name: &str,
) -> bool {
    if let Some(controller) = state.ssh_terminal.as_ref() {
        return controller
            .ensure_local_user_identity(username, display_name)
            .await
            .is_ok();
    }
    cfg!(test) || state.dev_bootstrap_auth
}

pub(crate) async fn remove_unix_group(state: &ApiState, name: &str) -> bool {
    if let Some(controller) = state.ssh_terminal.as_ref() {
        return controller.remove_local_group(name).await.is_ok();
    }
    cfg!(test)
}

pub(crate) async fn sync_unix_membership(
    state: &ApiState,
    username: &str,
    group: &str,
    member: bool,
) -> bool {
    if let Some(controller) = state.ssh_terminal.as_ref() {
        return controller
            .set_local_group_membership(username, group, member)
            .await
            .is_ok();
    }
    cfg!(test)
}

pub(crate) async fn replace_unix_memberships(
    state: &ApiState,
    username: &str,
    previous: &BTreeSet<String>,
    desired: &BTreeSet<String>,
) -> bool {
    let Some(controller) = state.ssh_terminal.as_ref() else {
        return cfg!(test);
    };
    for group in desired {
        if controller.ensure_local_group(group).await.is_err() {
            return false;
        }
    }
    let changes = previous
        .difference(desired)
        .map(|group| (group.clone(), false))
        .chain(
            desired
                .difference(previous)
                .map(|group| (group.clone(), true)),
        )
        .collect::<Vec<_>>();
    let mut applied: Vec<(String, bool)> = Vec::new();
    for (group, member) in changes {
        if controller
            .set_local_group_membership(username, &group, member)
            .await
            .is_err()
        {
            for (applied_group, applied_member) in applied.into_iter().rev() {
                let _ = controller
                    .set_local_group_membership(username, &applied_group, !applied_member)
                    .await;
            }
            return false;
        }
        applied.push((group, member));
    }
    true
}

pub(crate) async fn login(
    State(state): State<ApiState>,
    Json(request): Json<LoginRequest>,
) -> Response {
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
pub(crate) async fn begin_browser_recovery(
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
pub(crate) async fn recover_password(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<BrowserRecoveryRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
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

    let recovery_user = match state.core.auth.validate_browser_recovery_session(
        &request.username,
        &request.recovery_code,
        recovery_cookie,
        csrf,
    ) {
        Ok(user) => user,
        Err(_) => {
            state.login_throttle.record_failure(&request.username);
            return ApiErrorResponse::new(
                StatusCode::UNAUTHORIZED,
                "recovery code is invalid, expired, or already in use",
            )
            .into_response();
        }
    };
    if !sync_unix_user(
        &state,
        &recovery_user.username,
        &recovery_user.display_name,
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
pub(crate) async fn passkey_registration_start(
    State(state): State<ApiState>,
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

pub(crate) async fn passkey_registration_finish(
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
pub(crate) async fn passkey_login_start(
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

pub(crate) async fn passkey_login_finish(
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

pub(crate) async fn passkeys(State(state): State<ApiState>, headers: HeaderMap) -> Response {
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

pub(crate) async fn delete_passkey(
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
