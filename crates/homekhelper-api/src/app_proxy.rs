//! Application reverse proxy.

use super::*;

pub(crate) async fn app_proxy_browser_root(
    State(state): State<ApiState>,
    Path(app_id): Path<String>,
    request: Request,
) -> Response {
    app_proxy_browser(state, app_id, String::new(), request).await
}

pub(crate) async fn app_proxy_browser_path(
    State(state): State<ApiState>,
    Path((app_id, path)): Path<(String, String)>,
    request: Request,
) -> Response {
    app_proxy_browser(state, app_id, path, request).await
}

pub(crate) async fn app_proxy_browser(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
) -> Response {
    if is_websocket_request(&request) {
        let upgrade = match take_websocket_upgrade(&state, &mut request).await {
            Ok(Some(upgrade)) => upgrade,
            Ok(None) => unreachable!("WebSocket request lost its upgrade headers"),
            Err(response) => return response,
        };
        return app_proxy_browser_websocket(state, app_id, path, request, upgrade).await;
    }
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if !valid_proxy_method(request.method()) {
        return ApiErrorResponse::new(StatusCode::METHOD_NOT_ALLOWED, "method is not supported")
            .into_response();
    }

    let headers = request.headers();
    if proxy_headers_exceed_limits(headers) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    // Proxying is a browser feature. Do not let a bearer token or the development bootstrap
    // identity become an alternate credential for an endpoint that forwards browser traffic.
    if headers.contains_key(axum::http::header::AUTHORIZATION) {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "browser session cookie required")
            .into_response();
    }
    let cookie = match browser_session_cookie(headers) {
        Ok(cookie) => cookie,
        Err(error) => return error.into_response(),
    };
    let _ = cookie;
    let resource = format!("app:{app_id}");
    let subject = match authorize_with_csrf(
        &state,
        headers,
        &resource,
        "app.open",
        !is_safe_proxy_method(request.method()),
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let policy_context = TrustedPolicyContext::from_verified(trusted_policy_context(headers));

    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    if proxy_content_length_exceeds_limit(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds proxy limit",
        )
        .into_response();
    }
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/apps/", &app_id, "/proxy", &path)
    {
        return error.into_response();
    }
    let (parts, body) = request.into_parts();
    let request = Request::from_parts(
        parts,
        Body::new(http_body_util::Limited::new(
            body,
            MAX_PROXY_REQUEST_BODY_BYTES,
        )),
    );
    let request = match buffer_proxy_request_body(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.proxy_browser_request(&app_id, subject, policy_context, request),
    )
    .await
    {
        Ok(Ok(response)) if !proxy_headers_exceed_limits(response.headers()) => response,
        Ok(Ok(_)) => ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "upstream response headers exceed proxy limits",
        )
        .into_response(),
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %error, "application proxy provider failed");
            ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "application proxy provider failed")
                .into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::GATEWAY_TIMEOUT, "application proxy timed out")
            .into_response(),
    }
}

pub(crate) async fn app_proxy_node_root(
    State(state): State<ApiState>,
    Path(app_id): Path<String>,
    request: Request,
) -> Response {
    app_proxy_node(state, app_id, String::new(), request).await
}

pub(crate) async fn app_proxy_node_path(
    State(state): State<ApiState>,
    Path((app_id, path)): Path<(String, String)>,
    request: Request,
) -> Response {
    app_proxy_node(state, app_id, path, request).await
}

pub(crate) async fn app_proxy_node(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
) -> Response {
    if is_websocket_request(&request) {
        let upgrade = match take_websocket_upgrade(&state, &mut request).await {
            Ok(Some(upgrade)) => upgrade,
            Ok(None) => unreachable!("WebSocket request lost its upgrade headers"),
            Err(response) => return response,
        };
        return app_proxy_node_websocket(state, app_id, path, request, upgrade).await;
    }
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if !valid_proxy_method(request.method()) {
        return ApiErrorResponse::new(StatusCode::METHOD_NOT_ALLOWED, "method is not supported")
            .into_response();
    }
    if proxy_headers_exceed_limits(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    if proxy_content_length_exceeds_limit(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds proxy limit",
        )
        .into_response();
    }
    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    // The peer provider receives only a normalized request. HomeKhelper browser credentials are
    // stripped; the provider must authenticate its own node ticket before contacting an app.
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/node-proxy/apps/", &app_id, "", &path)
    {
        return error.into_response();
    }
    let (parts, body) = request.into_parts();
    let request = Request::from_parts(
        parts,
        Body::new(http_body_util::Limited::new(
            body,
            MAX_PROXY_REQUEST_BODY_BYTES,
        )),
    );
    let request = match buffer_proxy_request_body(request).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.proxy_node_request(&app_id, request),
    )
    .await
    {
        Ok(Ok(response)) if !proxy_headers_exceed_limits(response.headers()) => response,
        Ok(Ok(_)) => ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "upstream response headers exceed proxy limits",
        )
        .into_response(),
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %error, "node application proxy provider failed");
            ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "node proxy provider failed")
                .into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::GATEWAY_TIMEOUT, "node proxy timed out")
            .into_response(),
    }
}

pub(crate) async fn buffer_proxy_request_body(request: Request) -> Result<Request, Response> {
    let permit = tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        Arc::clone(&PROXY_BODY_BUFFER_SLOTS).acquire_owned(),
    )
    .await
    .map_err(|_| {
        ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "proxy body buffer is busy")
            .into_response()
    })?
    .map_err(|_| {
        ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy body buffer is unavailable",
        )
        .into_response()
    })?;
    let (mut parts, body) = request.into_parts();
    let body = tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        axum::body::to_bytes(body, MAX_PROXY_REQUEST_BODY_BYTES),
    )
    .await
    .map_err(|_| {
        ApiErrorResponse::new(
            StatusCode::REQUEST_TIMEOUT,
            "request body buffering timed out",
        )
        .into_response()
    })?
    .map_err(|_| {
        ApiErrorResponse::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds proxy limit",
        )
        .into_response()
    })?;
    let digest = hex::encode(sha2::Sha256::digest(&body));
    parts.extensions.insert(ProxyRequestBodySha256 {
        digest,
        _permit: Arc::new(permit),
    });
    Ok(Request::from_parts(parts, Body::from(body)))
}

pub(crate) fn is_websocket_request(request: &Request) -> bool {
    request
        .headers()
        .get(axum::http::header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

pub(crate) async fn take_websocket_upgrade(
    state: &ApiState,
    request: &mut Request,
) -> Result<Option<WebSocketUpgrade>, Response> {
    if !is_websocket_request(request) {
        return Ok(None);
    }
    let (mut parts, body) = std::mem::replace(request, Request::new(Body::empty())).into_parts();
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, state).await {
        Ok(upgrade) => upgrade,
        Err(rejection) => return Err(rejection.into_response()),
    };
    *request = Request::from_parts(parts, body);
    Ok(Some(upgrade))
}

pub(crate) async fn app_proxy_browser_websocket(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
    upgrade: WebSocketUpgrade,
) -> Response {
    let upgrade = upgrade
        .max_message_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES)
        .max_frame_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES);
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if !valid_same_origin(&state, request.headers()) {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "same-origin WebSocket required")
            .into_response();
    }
    if proxy_headers_exceed_limits(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    if request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION)
    {
        return ApiErrorResponse::new(StatusCode::UNAUTHORIZED, "browser session cookie required")
            .into_response();
    }
    if let Err(error) = browser_session_cookie(request.headers()) {
        return error.into_response();
    }
    let resource = format!("app:{app_id}");
    let subject =
        match authorize_with_csrf(&state, request.headers(), &resource, "app.open", false).await {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    let policy_context =
        TrustedPolicyContext::from_verified(trusted_policy_context(request.headers()));
    let protocols = upgrade
        .requested_protocols()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect::<Vec<_>>();
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/apps/", &app_id, "/proxy", &path)
    {
        return error.into_response();
    }
    let prepared = match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.prepare_browser_websocket(&app_id, subject, policy_context, request, protocols),
    )
    .await
    {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %format!("{error:#}"), "application WebSocket proxy preparation failed");
            return ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "application WebSocket unavailable",
            )
            .into_response();
        }
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::GATEWAY_TIMEOUT,
                "application WebSocket timed out",
            )
            .into_response();
        }
    };
    let Some(protocol) = prepared.selected_protocol().map(str::to_owned) else {
        return upgrade.on_upgrade(|socket| prepared.bridge(socket));
    };
    match HeaderValue::from_str(&protocol) {
        Ok(protocol) => {
            let mut upgrade = upgrade;
            upgrade.set_selected_protocol(protocol);
            upgrade.on_upgrade(|socket| prepared.bridge(socket))
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::BAD_GATEWAY,
            "invalid upstream WebSocket protocol",
        )
        .into_response(),
    }
}

pub(crate) async fn app_proxy_node_websocket(
    state: ApiState,
    app_id: String,
    path: String,
    mut request: Request,
    upgrade: WebSocketUpgrade,
) -> Response {
    let upgrade = upgrade
        .max_message_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES)
        .max_frame_size(MAX_APP_WEBSOCKET_MESSAGE_BYTES);
    if !valid_proxy_app_id(&app_id) || !valid_proxy_path(&path) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid application proxy path")
            .into_response();
    }
    if proxy_headers_exceed_limits(request.headers()) {
        return ApiErrorResponse::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers exceed proxy limits",
        )
        .into_response();
    }
    let Some(service) = state.application_proxy else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "application proxy is unavailable",
        )
        .into_response();
    };
    let protocols = upgrade
        .requested_protocols()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect::<Vec<_>>();
    strip_homekhelper_credentials(request.headers_mut());
    if let Err(error) =
        prepare_proxy_request(&mut request, "/api/v1/node-proxy/apps/", &app_id, "", &path)
    {
        return error.into_response();
    }
    let prepared = match tokio::time::timeout(
        PROXY_SERVICE_TIMEOUT,
        service.prepare_node_websocket(&app_id, request, protocols),
    )
    .await
    {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(error)) => {
            tracing::warn!(app_id, error = %format!("{error:#}"), "node WebSocket proxy preparation failed");
            return ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "node WebSocket unavailable")
                .into_response();
        }
        Err(_) => {
            return ApiErrorResponse::new(StatusCode::GATEWAY_TIMEOUT, "node WebSocket timed out")
                .into_response();
        }
    };
    if let Some(protocol) = prepared.selected_protocol() {
        let Ok(protocol) = HeaderValue::from_str(protocol) else {
            return ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket protocol",
            )
            .into_response();
        };
        let mut upgrade = upgrade;
        upgrade.set_selected_protocol(protocol);
        upgrade.on_upgrade(|socket| prepared.bridge(socket))
    } else {
        upgrade.on_upgrade(|socket| prepared.bridge(socket))
    }
}

pub(crate) fn valid_same_origin(state: &ApiState, headers: &HeaderMap) -> bool {
    if headers.get_all(axum::http::header::ORIGIN).iter().count() != 1
        || headers.get_all(axum::http::header::HOST).iter().count() != 1
    {
        return false;
    }
    let Some(origin) = headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Ok(origin) = url::Url::parse(origin) else {
        return false;
    };
    let expected_scheme = if state.secure_cookies {
        "https"
    } else {
        "http"
    };
    let Ok(expected) = url::Url::parse(&format!("{expected_scheme}://{host}")) else {
        return false;
    };
    origin.scheme() == expected_scheme
        && origin.origin().ascii_serialization() == expected.origin().ascii_serialization()
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.path() == "/"
        && origin.query().is_none()
        && origin.fragment().is_none()
}

pub(crate) fn valid_proxy_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 128
        && app_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_proxy_path(path: &str) -> bool {
    path.len() <= 4096
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.bytes().any(|byte| byte.is_ascii_control())
        && path
            .split('/')
            .all(|segment| segment != "." && segment != "..")
}

pub(crate) fn valid_proxy_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE
            | Method::OPTIONS
    )
}

pub(crate) fn is_safe_proxy_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

pub(crate) fn proxy_headers_exceed_limits(headers: &HeaderMap) -> bool {
    headers.iter().count() > MAX_PROXY_HEADER_COUNT
        || headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
            .sum::<usize>()
            > MAX_PROXY_HEADER_BYTES
}

pub(crate) fn proxy_content_length_exceeds_limit(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > MAX_PROXY_REQUEST_BODY_BYTES)
}

pub(crate) fn strip_homekhelper_credentials(headers: &mut HeaderMap) {
    headers.remove("x-csrf-token");
    let Some(cookie) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
    else {
        headers.remove(axum::http::header::COOKIE);
        return;
    };
    let remaining = cookie
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.starts_with("homekhelper_session="))
        .collect::<Vec<_>>();
    if remaining.is_empty() {
        headers.remove(axum::http::header::COOKIE);
    } else if let Ok(value) = HeaderValue::from_str(&remaining.join("; ")) {
        headers.insert(axum::http::header::COOKIE, value);
    } else {
        headers.remove(axum::http::header::COOKIE);
    }
}

pub(crate) fn prepare_proxy_request(
    request: &mut Request,
    prefix: &str,
    app_id: &str,
    suffix: &str,
    path: &str,
) -> Result<(), ApiErrorResponse> {
    let uri = request.uri();
    let query = uri
        .query()
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    let expected_prefix = format!("{prefix}{app_id}{suffix}");
    if !uri.path().starts_with(&expected_prefix) {
        return Err(ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "invalid proxy route",
        ));
    }
    let target_path = if path.is_empty() {
        "/".to_owned()
    } else {
        format!("/{path}")
    };
    *request.uri_mut() = format!("{target_path}{query}")
        .parse()
        .map_err(|_| ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid proxy target"))?;
    Ok(())
}
