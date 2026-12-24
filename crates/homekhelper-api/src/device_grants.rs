//! Scoped container device grants.

use super::*;

pub(crate) const CONTAINER_DEVICE_CHALLENGE_TTL: Duration = Duration::from_secs(120);
pub(crate) const CONTAINER_DEVICE_GRANT_TTL: Duration = Duration::from_secs(60);
pub(crate) const CONTAINER_DEVICE_ACCESS_LIMIT: usize = 128;

pub(crate) async fn create_container_device_grant_challenge(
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

pub(crate) async fn finish_container_device_grant(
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

pub(crate) fn issue_container_device_grant(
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

pub(crate) fn prune_container_device_state(access: &mut ContainerDeviceAccessState) {
    let now = Instant::now();
    access
        .challenges
        .retain(|_, challenge| challenge.expires_at > now);
    access.grants.retain(|_, grant| grant.expires_at > now);
    access
        .scoped_ceremonies
        .retain(|_, expires_at| *expires_at > now);
}

pub(crate) fn container_device_challenge_matches(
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

pub(crate) fn is_scoped_container_ceremony(state: &ApiState, ceremony_id: &str) -> bool {
    let Ok(mut access) = state.container_device_access.lock() else {
        return true;
    };
    prune_container_device_state(&mut access);
    access.scoped_ceremonies.contains_key(ceremony_id)
}

pub(crate) fn container_device_plan_hash(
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

pub(crate) fn secret_digest(value: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(value))
}

pub(crate) fn csrf_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
}

pub(crate) fn consume_container_device_grant(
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
pub(crate) async fn revoke_current_api_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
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
