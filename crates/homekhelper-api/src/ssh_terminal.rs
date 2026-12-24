//! SSH terminal targets and websocket bridge.

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SshTerminalTargetRequest {
    pub(crate) target: SshTerminalTarget,
    pub(crate) private_key: String,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum SshTerminalControl {
    Input { data: String },
    Resize { columns: u16, rows: u16 },
}

pub(crate) async fn ssh_local_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "Unix terminal is not configured")
            .into_response();
    };
    let subject = match authorize(&state, &headers, "ssh.local", "ssh.connect").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if let Err(error) = controller.validate_local_account(&subject.username) {
        tracing::info!(username = %subject.username, error = %error, "Unix shell account unavailable");
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "No matching interactive Unix account is available for this HomeKhelper user",
        )
        .into_response();
    }
    Json(serde_json::json!({"username": subject.username})).into_response()
}

pub(crate) async fn ssh_local_terminal_websocket(
    ws: WebSocketUpgrade,
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "Unix terminal is not configured")
            .into_response();
    };
    if !valid_same_origin(&state, &headers) {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "same-origin WebSocket required")
            .into_response();
    }
    let subject = match authorize(&state, &headers, "ssh.local", "ssh.connect").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let resource = "ssh.local";
    let authorizer = core_invocation_authorizer(Arc::clone(&state.core), subject.clone());
    let connection = match controller
        .connect_local(&subject.username, subject.clone(), authorizer)
        .await
    {
        Ok(connection) => connection,
        Err(_) => {
            let _ = record_operation_outcome(&state, &subject, resource, "ssh.connect", false);
            return ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "Unix shell session failed")
                .into_response();
        }
    };
    if let Err(error) = record_operation_outcome(&state, &subject, resource, "ssh.connect", true) {
        connection.close().await;
        return error.into_response();
    }
    ws.max_message_size(32 * 1024)
        .max_frame_size(32 * 1024)
        .on_upgrade(move |socket| bridge_ssh_terminal(socket, connection))
        .into_response()
}

pub(crate) async fn ssh_terminal_targets(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    if let Err(error) = authorize(&state, &headers, "ssh-targets", "ssh.target.view").await {
        return error.into_response();
    }
    match controller.list_targets() {
        Ok(targets) => Json(targets).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SSH target inventory is unavailable",
        )
        .into_response(),
    }
}

pub(crate) async fn ssh_terminal_xterm_js() -> Response {
    (
        [
            ("content-type", "text/javascript; charset=utf-8"),
            ("cache-control", "public, max-age=31536000, immutable"),
        ],
        include_str!("../../../web/vendor/xterm/xterm.js"),
    )
        .into_response()
}

pub(crate) async fn ssh_terminal_xterm_css() -> Response {
    (
        [
            ("content-type", "text/css; charset=utf-8"),
            ("cache-control", "public, max-age=31536000, immutable"),
        ],
        include_str!("../../../web/vendor/xterm/xterm.css"),
    )
        .into_response()
}

pub(crate) async fn save_ssh_terminal_target(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut request): Json<SshTerminalTargetRequest>,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    let subject =
        match authorize_mutating(&state, &headers, "ssh-targets", "ssh.target.manage").await {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    if !ssh_key_transport_allowed(state.secure_cookies, &state.trusted_proxy_ips, &headers) {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "Private keys can only be saved over HTTPS or from a loopback connection. Configure HTTPS first.",
        )
        .into_response();
    }
    let private_key = Zeroizing::new(std::mem::take(&mut request.private_key).into_bytes());
    let target_id = request.target.id.clone();
    if !valid_ssh_target_id(&request.target.id)
        || private_key.is_empty()
        || private_key.len() > 64 * 1024
        || private_key.contains(&0)
    {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target or key is invalid")
            .into_response();
    }
    match controller.save_target(request.target, private_key).await {
        Ok(()) => {
            if let Err(error) =
                record_operation_outcome(&state, &subject, "ssh-targets", "ssh.target.manage", true)
            {
                return error.into_response();
            }
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(error) => {
            tracing::warn!(
                target_id = %target_id,
                error = %error,
                "SSH terminal target registration failed"
            );
            let _ = record_operation_outcome(
                &state,
                &subject,
                "ssh-targets",
                "ssh.target.manage",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target could not be saved")
                .into_response()
        }
    }
}

pub(crate) fn ssh_key_transport_allowed(
    external_tls: bool,
    trusted_proxies: &[IpAddr],
    headers: &HeaderMap,
) -> bool {
    let trusted_source_ip = headers
        .get(TRUSTED_SOURCE_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<IpAddr>().ok());
    let verified_peer_ip = headers
        .get(VERIFIED_PEER_IP_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<IpAddr>().ok());
    let trusted_tls_proxy = external_tls
        && headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"))
        && verified_peer_ip.is_some_and(|address| trusted_proxies.contains(&address))
        && trusted_source_ip.is_some();
    trusted_tls_proxy || verified_peer_ip.is_some_and(|address| address.is_loopback())
}

pub(crate) async fn remove_ssh_terminal_target(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    let subject =
        match authorize_mutating(&state, &headers, "ssh-targets", "ssh.target.manage").await {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    if !valid_ssh_target_id(&target_id) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target identifier is invalid")
            .into_response();
    }
    match controller.remove_target(&target_id).await {
        Ok(()) => {
            if let Err(error) =
                record_operation_outcome(&state, &subject, "ssh-targets", "ssh.target.manage", true)
            {
                return error.into_response();
            }
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target could not be removed")
            .into_response(),
    }
}

pub(crate) fn valid_ssh_target_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(crate) async fn ssh_terminal_websocket(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(target_id): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(controller) = state.ssh_terminal.clone() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "SSH terminal is not configured")
            .into_response();
    };
    if !valid_same_origin(&state, &headers) {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "same-origin WebSocket required")
            .into_response();
    }
    if !valid_ssh_target_id(&target_id) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "SSH target identifier is invalid")
            .into_response();
    }
    let resource = format!("ssh-target:{target_id}");
    let subject = match authorize(&state, &headers, &resource, "ssh.connect").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let authorizer = core_invocation_authorizer(Arc::clone(&state.core), subject.clone());
    let context = TrustedPolicyContext::from_verified(trusted_policy_context(&headers));
    let connection = match controller
        .connect(&target_id, subject.clone(), authorizer, context)
        .await
    {
        Ok(connection) => connection,
        Err(_) => {
            let _ = record_operation_outcome(&state, &subject, &resource, "ssh.connect", false);
            return ApiErrorResponse::new(StatusCode::BAD_GATEWAY, "SSH connection failed")
                .into_response();
        }
    };
    if let Err(error) = record_operation_outcome(&state, &subject, &resource, "ssh.connect", true) {
        let connection = connection;
        connection.close().await;
        return error.into_response();
    }
    ws.max_message_size(32 * 1024)
        .max_frame_size(32 * 1024)
        .on_upgrade(move |socket| bridge_ssh_terminal(socket, connection))
        .into_response()
}

pub(crate) async fn bridge_ssh_terminal(
    mut socket: WebSocket,
    connection: Box<dyn SshTerminalConnection>,
) {
    let mut buffer = [0_u8; 8192];
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) if bytes.len() <= 16 * 1024 => {
                        if connection.write(&bytes).await.is_err() { break; }
                    }
                    Some(Ok(Message::Text(text))) if text.len() <= 16 * 1024 => {
                        match serde_json::from_str::<SshTerminalControl>(&text) {
                            Ok(SshTerminalControl::Input { data }) if data.len() <= 16 * 1024 => {
                                if connection.write(data.as_bytes()).await.is_err() { break; }
                            }
                            Ok(SshTerminalControl::Resize { columns, rows })
                                if (1..=240).contains(&columns) && (1..=120).contains(&rows) =>
                            {
                                if connection.resize(columns, rows).await.is_err() { break; }
                            }
                            _ => {
                                let _ = socket.send(Message::Close(None)).await;
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() { break; }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            read = connection.read(&mut buffer) => {
                match read {
                    Ok(0) => break,
                    Ok(count) => {
                        if socket.send(Message::Binary(buffer[..count].to_vec().into())).await.is_err() { break; }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    connection.close().await;
}
