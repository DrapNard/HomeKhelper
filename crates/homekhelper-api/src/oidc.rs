//! OIDC relying-party and provider handlers.

use super::*;

/// Begin an authorization-code-with-PKCE flow for the explicitly configured provider. The state
/// is additionally bound to the initiating browser in a short-lived HttpOnly cookie, preventing
/// an attacker from pre-creating a valid state and forcing a victim to complete their login.
pub(crate) async fn oidc_start(
    State(state): State<ApiState>,
    Path(provider_id): Path<String>,
) -> Response {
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

pub(crate) async fn oidc_providers(State(state): State<ApiState>) -> Response {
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
pub(crate) async fn oidc_provider_discovery(State(state): State<ApiState>) -> Response {
    match &state.oidc_provider {
        Some(provider) => Json(provider.service.discovery()).into_response(),
        None => ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response(),
    }
}

pub(crate) async fn oidc_provider_jwks(State(state): State<ApiState>) -> Response {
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

pub(crate) async fn oidc_provider_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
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

pub(crate) async fn register_oidc_provider_client(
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

pub(crate) async fn delete_oidc_provider_client(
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
pub(crate) struct OidcProviderConsentRequest {
    pub(crate) client_id: String,
    pub(crate) scope: String,
}

/// Consent is an authenticated, CSRF-protected local action. Its independent ACL resource makes
/// it possible to prohibit a user from delegating HomeKhelper access to a particular client.
pub(crate) async fn grant_oidc_provider_consent(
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

pub(crate) async fn list_oidc_provider_consents(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let subject = match authorize(&state, &headers, "oidc:provider", "oidc.consent.list").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let Some(provider) = &state.oidc_provider else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "OIDC provider is not configured")
            .into_response();
    };
    match provider.service.consents_for_subject(&subject) {
        Ok(consents) => Json(consents).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load OIDC account consents",
        )
        .into_response(),
    }
}

pub(crate) async fn revoke_oidc_provider_consent(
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
pub(crate) async fn oidc_provider_authorize(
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

pub(crate) async fn oidc_provider_token(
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

pub(crate) fn oidc_grant_redirect(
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
pub(crate) async fn oidc_callback(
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
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let previous_groups = match state
        .core
        .auth
        .external_identity_user(&identity.issuer, &identity.subject)
    {
        Ok(user) => user.map(|user| user.groups).unwrap_or_default(),
        Err(_) => {
            return clear_oidc_state_cookie(
                ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect the external account",
                )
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
    let display_name = identity
        .display_name
        .as_deref()
        .unwrap_or(&session.subject.username);
    if !ensure_unix_user_identity(&state, &session.subject.username, display_name).await
        || !replace_unix_memberships(
            &state,
            &session.subject.username,
            &previous_groups,
            &session.subject.groups,
        )
        .await
    {
        let _ = state.core.auth.revoke_session(&session.token);
        return clear_oidc_state_cookie(
            ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not synchronize the external account with Unix",
            )
            .into_response(),
            state.secure_cookies,
        );
    }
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

pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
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

pub(crate) fn oidc_state_cookie(state: &str, expires_at_unix: u64, secure: bool) -> String {
    let max_age = expires_at_unix.saturating_sub(current_unix());
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "homekhelper_oidc_state={state}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc/; Max-Age={max_age}{secure}"
    )
}

pub(crate) fn clear_oidc_state_cookie(mut response: Response, secure: bool) -> Response {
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
