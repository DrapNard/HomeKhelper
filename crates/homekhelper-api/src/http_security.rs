//! Security headers, trusted request context and authorization helpers.

use super::*;

pub(crate) async fn security_headers(mut response: Response, external_tls: bool) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        "content-security-policy",
        // App embeds are created only from administrator-managed, HTTP(S)-validated launcher
        // records. The shell cannot execute their content because the iframe stays
        // cross-origin; plugin UIs still cannot inject arbitrary browser JavaScript.
        ("default-src 'self'; base-uri 'self'; connect-src 'self'; font-src 'self'; form-action 'self' https:; frame-ancestors 'self'; frame-src http: https:; img-src 'self' data: http: https:; object-src 'none'; script-src 'self'; style-src 'self'")
            .parse()
            .expect("static CSP header is valid"),
    );
    headers.insert(
        "permissions-policy",
        "camera=(), geolocation=(), microphone=()"
            .parse()
            .expect("static permissions policy header is valid"),
    );
    headers.insert(
        "referrer-policy",
        "same-origin"
            .parse()
            .expect("static referrer policy header is valid"),
    );
    headers.insert(
        "x-content-type-options",
        "nosniff".parse().expect("static nosniff header is valid"),
    );
    headers.insert(
        "x-frame-options",
        "SAMEORIGIN"
            .parse()
            .expect("static frame options header is valid"),
    );
    // The daemon accepts an externally terminated HTTPS deployment only when configuration has
    // explicitly enabled secure cookies. Advertise HSTS in that same mode, but never on the
    // loopback HTTP development listener where browsers would otherwise cache a false policy.
    if external_tls {
        headers.insert(
            "strict-transport-security",
            "max-age=15552000"
                .parse()
                .expect("static HSTS header is valid"),
        );
    }
    response
}

/// Authenticated JSON must never be stored by a browser cache or an intermediary. Static shell
/// assets intentionally retain normal cache behavior so this does not increase idle work.
pub(crate) async fn api_cache_control(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    if is_api {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Preserve a daemon-controlled source address. A client cannot supply this internal header. An
/// external TLS proxy is accepted only when its exact TCP peer address was configured, and only
/// when it supplies one unambiguous forwarded address.
pub(crate) async fn trusted_request_context(
    State(state): State<ApiState>,
    mut request: Request,
    next: Next,
) -> Response {
    request.headers_mut().remove(TRUSTED_SOURCE_IP_HEADER);
    request.headers_mut().remove(VERIFIED_PEER_IP_HEADER);
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| peer.ip());
    let source = peer.and_then(|peer| {
        trusted_source_from_peer(
            state.secure_cookies,
            &state.trusted_proxy_ips,
            peer,
            request
                .headers()
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok()),
        )
    });
    if let Some(peer) = peer
        && let Ok(value) = HeaderValue::from_str(&peer.to_string())
    {
        request.headers_mut().insert(VERIFIED_PEER_IP_HEADER, value);
    }
    if let Some(source) = source
        && let Ok(value) = HeaderValue::from_str(&source.to_string())
    {
        request
            .headers_mut()
            .insert(TRUSTED_SOURCE_IP_HEADER, value);
    }
    next.run(request).await
}

pub(crate) fn trusted_source_from_peer(
    external_tls: bool,
    trusted_proxies: &[IpAddr],
    peer: IpAddr,
    forwarded: Option<&str>,
) -> Option<IpAddr> {
    if !external_tls {
        return Some(peer);
    }
    trusted_proxies.contains(&peer).then(|| {
        forwarded
            .filter(|value| !value.contains(','))
            .and_then(|value| value.trim().parse::<IpAddr>().ok())
    })?
}

pub(crate) fn trusted_policy_context(headers: &HeaderMap) -> BTreeMap<String, String> {
    let Some(source_ip) = headers
        .get(TRUSTED_SOURCE_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<std::net::IpAddr>().ok())
    else {
        return BTreeMap::new();
    };
    [("source_ip".into(), source_ip.to_string())]
        .into_iter()
        .collect()
}

pub(crate) fn subject_from_headers(
    headers: &HeaderMap,
    dev_bootstrap_auth: bool,
    auth: &AuthService,
    require_csrf: bool,
) -> Result<Subject, ApiErrorResponse> {
    if let Some(bearer) = headers.get("authorization") {
        let bearer = bearer.to_str().map_err(|_| {
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid authorization header")
        })?;
        let token = bearer
            .strip_prefix("Bearer ")
            .filter(|token| !token.is_empty())
            .ok_or_else(|| {
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "Bearer authentication required")
            })?;
        return auth.authenticate_api_token(token).map_err(|_| {
            ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired API token")
        });
    }
    if headers.contains_key("cookie") {
        let cookie = browser_session_cookie(headers)?;
        if !require_csrf {
            return auth.authenticate_session(cookie).map_err(|_| {
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
            });
        }
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| ApiErrorResponse::new(StatusCode::FORBIDDEN, "CSRF token required"))?;
        return auth
            .authenticate_browser_session(cookie, csrf)
            .map_err(|_| {
                ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "invalid or expired session")
            });
    }
    if dev_bootstrap_auth {
        return Ok(Subject::bootstrap_admin());
    }
    Err(ApiErrorResponse::new(
        StatusCode::UNAUTHORIZED,
        "authentication required",
    ))
}

pub(crate) fn browser_session_cookie(headers: &HeaderMap) -> Result<&str, ApiErrorResponse> {
    headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("homekhelper_session="))
        })
        .ok_or_else(|| ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "authentication required"))
}

pub(crate) fn browser_recovery_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("homekhelper_recovery="))
        })
}

pub(crate) async fn authorize(
    state: &ApiState,
    headers: &HeaderMap,
    resource: &str,
    action: &str,
) -> Result<Subject, ApiErrorResponse> {
    authorize_with_csrf(state, headers, resource, action, false).await
}

pub(crate) async fn authorize_mutating(
    state: &ApiState,
    headers: &HeaderMap,
    resource: &str,
    action: &str,
) -> Result<Subject, ApiErrorResponse> {
    // Cookies are sent automatically by browsers. Require the session-bound CSRF value for
    // every state-changing route, while safe reads and the WebSocket handshake need only the
    // authenticated session (browser WebSocket APIs cannot add an arbitrary CSRF header).
    authorize_with_csrf(state, headers, resource, action, true).await
}

pub(crate) async fn authorize_with_csrf(
    state: &ApiState,
    headers: &HeaderMap,
    resource: &str,
    action: &str,
    require_csrf: bool,
) -> Result<Subject, ApiErrorResponse> {
    let subject = match subject_from_headers(
        headers,
        state.dev_bootstrap_auth,
        &state.core.auth,
        require_csrf,
    ) {
        Ok(subject) => subject,
        Err(error) => {
            state
                .core
                .audit
                .record("anonymous", resource, action, false, &error.error)
                .map_err(|_| {
                    ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "could not record audit event",
                    )
                })?;
            return Err(error);
        }
    };
    let decision = state
        .core
        .policy
        .evaluate(
            &subject,
            &PolicyRequest {
                resource: resource.into(),
                action: action.into(),
                context: trusted_policy_context(headers),
            },
        )
        .await;
    state
        .core
        .audit
        .record(
            &subject.username,
            resource,
            action,
            decision.allowed,
            &decision.reason,
        )
        .map_err(|_| {
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not record audit event",
            )
        })?;
    if decision.allowed {
        Ok(subject)
    } else {
        Err(ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            decision.reason,
        ))
    }
}

pub(crate) fn record_operation_outcome(
    state: &ApiState,
    subject: &Subject,
    resource: &str,
    action: &str,
    completed: bool,
) -> Result<(), ApiErrorResponse> {
    state
        .core
        .audit
        .record(
            &subject.username,
            resource,
            action,
            completed,
            if completed { "completed" } else { "failed" },
        )
        .map_err(|_| {
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not record audit event",
            )
        })
}

pub(crate) async fn audit_records(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "audit", "audit.view").await {
        return error.into_response();
    }
    match state.core.audit.list(500) {
        Ok(records) => Json(records).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load audit log",
        )
        .into_response(),
    }
}

pub(crate) async fn health(State(state): State<ApiState>) -> Response {
    if state.core.state.check_ready().is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status":"unavailable"})),
        )
            .into_response();
    }
    Json(serde_json::json!({"status":"ok","platform":state.core.platform.info()})).into_response()
}
