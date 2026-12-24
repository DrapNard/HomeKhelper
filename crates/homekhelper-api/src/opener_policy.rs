//! File opener resources, policy checks and event streams.

use super::*;

pub(crate) fn managed_file_opener_resource(
    contributions: &[UiContribution],
    operation_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<Option<(String, FileOpenAccess)>> {
    let opener = contributions
        .iter()
        .find_map(|contribution| match contribution {
            UiContribution::FileOpener {
                operation,
                targets,
                access,
                extensions,
                ..
            } if operation == operation_id && targets.contains(&FileOpenTarget::Managed) => {
                Some((*access, extensions, targets.contains(&FileOpenTarget::Host)))
            }
            _ => None,
        });
    let Some((access, extensions, supports_host)) = opener else {
        return Ok(None);
    };

    let path = input
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("managed file opener path is required"))?;
    if path.starts_with('/') && supports_host {
        return Ok(None);
    }
    if path.is_empty()
        || path.len() > 4096
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        anyhow::bail!("managed file opener path is invalid");
    }
    ensure_file_opener_extension(path, extensions)?;
    Ok(Some((format!("file:/{path}"), access)))
}

pub(crate) fn host_file_opener_resource(
    contributions: &[UiContribution],
    operation_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<Option<(String, FileOpenAccess)>> {
    let opener = contributions
        .iter()
        .find_map(|contribution| match contribution {
            UiContribution::FileOpener {
                operation,
                targets,
                access,
                extensions,
                ..
            } if operation == operation_id && targets.contains(&FileOpenTarget::Host) => Some((
                *access,
                extensions,
                targets.contains(&FileOpenTarget::Managed),
            )),
            _ => None,
        });
    let Some((access, extensions, supports_managed)) = opener else {
        return Ok(None);
    };

    let path = input
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("host file opener path is required"))?;
    if !path.starts_with('/') && supports_managed {
        return Ok(None);
    }
    if path.is_empty()
        || path.len() > 4096
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        anyhow::bail!("host file opener path is invalid");
    }
    let host_path = std::path::Path::new(path);
    let raw_components = path.strip_prefix('/').unwrap_or(path).split('/');
    if !host_path.is_absolute()
        || raw_components
            .clone()
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
        || host_path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir
                    | std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        anyhow::bail!("host file opener path is not a normalized absolute path");
    }
    let normalized = host_path
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if normalized.is_empty() {
        anyhow::bail!("host file opener cannot open the filesystem root");
    }
    ensure_file_opener_extension(&normalized, extensions)?;
    Ok(Some((format!("host-file:/{normalized}"), access)))
}

pub(crate) fn ensure_file_opener_extension(
    path: &str,
    extensions: &[String],
) -> anyhow::Result<()> {
    let extension = path
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext);
    let allowed = extension.is_some_and(|extension| {
        extensions.iter().any(|allowed| {
            allowed
                .trim_start_matches('.')
                .eq_ignore_ascii_case(extension)
        })
    });
    if !allowed {
        anyhow::bail!("file opener does not support this extension");
    }
    Ok(())
}

pub fn operation_requires_administrator_elevation(
    plugin_id: &str,
    operation_id: &str,
    input: &serde_json::Value,
) -> bool {
    matches!(plugin_id, "files.host" | "storage.format")
        || (plugin_id == "system.core"
            && matches!(
                operation_id,
                "packages.install"
                    | "packages.remove"
                    | "packages.install_names"
                    | "packages.remove_names"
            ))
        || (plugin_id == "apps.core" && operation_id == "resolve_compose_migration_review")
        || (plugin_id == "storage.mount" && operation_id != "list")
        || (plugin_id == "storage.raid"
            && matches!(operation_id, "create_array" | "assemble_array"))
        || (plugin_id == "storage.core"
            && matches!(
                operation_id,
                "copy_managed_volume"
                    | "rollback_managed_volume_copy"
                    | "retire_managed_volume"
                    | "recover_managed_volume_copies"
                    | "cleanup_backup_snapshot_lease"
            ))
        || (plugin_id == "network.external-exposure"
            && matches!(
                operation_id,
                "apply_nat"
                    | "apply_firewall"
                    | "rollback_firewall"
                    | "apply"
                    | "disable"
                    | "enable_pcp_auto_renew"
            ))
        || (plugin_id == "vpn.wireguard" && matches!(operation_id, "apply_plan" | "stop_interface"))
        || (plugin_id == "vpn.openvpn"
            && matches!(
                operation_id,
                "apply_server_plan" | "stop_server" | "apply_client_plan" | "stop_client"
            ))
        || (plugin_id == "storage.luks" && operation_id != "status")
        || (plugin_id == "storage.apfs" && input.get("id").is_some())
        || (matches!(plugin_id, "containers.docker" | "containers.podman")
            && matches!(
                operation_id,
                "purge_managed_volumes"
                    | "set_managed_volume_compression"
                    | "recompress_managed_volume"
            ))
        || (plugin_id == "containers.apple"
            && input
                .get("volumes")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|volumes| {
                    volumes
                        .iter()
                        .any(|volume| volume.get("apfs").is_some_and(|value| !value.is_null()))
                }))
}

/// Return a durable-scheduler rejection reason for operations whose browser-bound step-up
/// authorizations cannot be replayed later by a background worker.
pub fn scheduled_operation_rejection(
    plugin_id: &str,
    operation_id: &str,
    input: &serde_json::Value,
) -> Option<&'static str> {
    if operation_requires_administrator_elevation(plugin_id, operation_id, input) {
        Some("administrator-elevated operations cannot be scheduled")
    } else if operation_requires_scoped_device_grant(plugin_id, operation_id, input) {
        Some(
            "container device access requires a fresh app- and device-scoped confirmation and cannot be scheduled",
        )
    } else {
        None
    }
}

pub fn operation_requires_scoped_device_grant(
    plugin_id: &str,
    _operation_id: &str,
    input: &serde_json::Value,
) -> bool {
    matches!(plugin_id, "containers.docker" | "containers.podman")
        && input
            .get("devices")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|devices| !devices.is_empty())
}

pub(crate) async fn policy_check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut request): Json<PolicyRequest>,
) -> Response {
    let subject = match authorize(&state, &headers, "policy", "policy.manage").await {
        Ok(s) => s,
        Err(r) => return r.into_response(),
    };
    // The request body is useful for selecting a resource and action, but it can never supply
    // trusted attributes such as a Tailnet identity or transport peer. Keep this diagnostic
    // endpoint consistent with actual API authorization.
    request.context = trusted_policy_context(&headers);
    Json(state.core.policy.evaluate(&subject, &request).await).into_response()
}

pub(crate) async fn events_ws(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !valid_same_origin(&state, &headers) {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "same-origin WebSocket required")
            .into_response();
    }
    if let Err(r) = authorize(&state, &headers, "events", "event.subscribe").await {
        return r.into_response();
    }
    ws.on_upgrade(move |socket| stream_events(socket, state))
        .into_response()
}

pub(crate) async fn stream_events(mut socket: WebSocket, state: ApiState) {
    let mut rx = state.core.events.subscribe();
    while let Ok(event) = rx.recv().await {
        let Ok(data) = serde_json::to_string(&event) else {
            continue;
        };
        if socket.send(Message::Text(data.into())).await.is_err() {
            break;
        }
    }
}
