//! Router construction.

use super::*;

pub fn router(state: ApiState) -> Router {
    let external_tls = state.secure_cookies;
    Router::new()
        .route("/", get(web_index))
        .route("/favicon.ico", get(favicon))
        .route("/favicon.svg", get(favicon_svg))
        .route("/app.js", get(web_js))
        .route("/js/{*path}", get(web_module))
        .route("/style.css", get(web_css))
        .route("/api/v1/health", get(health))
        .route("/api/v1/auth/status", get(authentication_status))
        .route("/api/v1/auth/bootstrap", post(bootstrap))
        .route("/api/v1/auth/login", post(login))
        .route(
            "/api/v1/auth/recovery/challenge",
            post(begin_browser_recovery),
        )
        .route("/api/v1/auth/recovery/password", post(recover_password))
        .route(
            "/api/v1/auth/passkeys/register/start",
            post(passkey_registration_start),
        )
        .route(
            "/api/v1/auth/passkeys/register/finish",
            post(passkey_registration_finish),
        )
        .route(
            "/api/v1/auth/passkeys/login/start",
            post(passkey_login_start),
        )
        .route(
            "/api/v1/auth/passkeys/login/finish",
            post(passkey_login_finish),
        )
        .route("/api/v1/auth/passkeys", get(passkeys))
        .route("/api/v1/auth/passkeys/{id}", delete(delete_passkey))
        .route("/api/v1/auth/oidc/providers", get(oidc_providers))
        .route("/api/v1/auth/oidc/{provider_id}/start", get(oidc_start))
        .route(
            "/api/v1/auth/oidc/{provider_id}/callback",
            get(oidc_callback),
        )
        // The authorization-server endpoints are deliberately outside `/api/v1/auth/oidc`:
        // that namespace is HomeKhelper as an OIDC relying party.
        .route(
            "/.well-known/openid-configuration",
            get(oidc_provider_discovery),
        )
        .route("/.well-known/jwks.json", get(oidc_provider_jwks))
        .route("/oidc/authorize", get(oidc_provider_authorize))
        .route("/oidc/token", post(oidc_provider_token))
        .route(
            "/api/v1/oidc/provider/clients",
            get(oidc_provider_clients).post(register_oidc_provider_client),
        )
        .route(
            "/api/v1/oidc/provider/clients/{client_id}",
            delete(delete_oidc_provider_client),
        )
        .route(
            "/api/v1/oidc/provider/consents",
            get(list_oidc_provider_consents).post(grant_oidc_provider_consent),
        )
        .route(
            "/api/v1/oidc/provider/consents/{client_id}",
            delete(revoke_oidc_provider_consent),
        )
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/password", post(change_own_password))
        .route("/api/v1/auth/tokens", post(create_api_token))
        .route(
            "/api/v1/auth/host-access-token",
            post(create_host_access_token).delete(revoke_host_access_token),
        )
        .route(
            "/api/v1/auth/host-access-token/challenge",
            post(create_host_access_challenge),
        )
        .route(
            "/api/v1/auth/container-device-grant/challenge",
            post(create_container_device_grant_challenge),
        )
        .route(
            "/api/v1/auth/container-device-grant",
            post(finish_container_device_grant),
        )
        .route(
            "/api/v1/auth/tokens/current",
            delete(revoke_current_api_token),
        )
        .route(
            "/api/v1/ui/preferences",
            get(get_ui_preferences).put(put_ui_preferences),
        )
        .route(
            "/api/v1/server/settings/host-access",
            get(get_host_access_policy).put(put_host_access_policy),
        )
        .route(
            "/api/v1/themes/global",
            get(global_themes).post(import_global_theme),
        )
        .route(
            "/api/v1/widgets/global",
            get(get_global_widgets).put(put_global_widgets),
        )
        .route("/api/v1/auth/session", get(browser_session))
        .route("/api/v1/users", get(users).post(create_user))
        .route(
            "/api/v1/users/{username}",
            patch(update_user).delete(delete_user),
        )
        .route("/api/v1/users/{username}/groups", put(set_user_groups))
        .route("/api/v1/groups", get(groups).post(create_group))
        .route(
            "/api/v1/groups/{group}",
            patch(update_group).delete(delete_group),
        )
        .route("/api/v1/groups/{group}/members", post(set_membership))
        .route("/api/v1/policy/rules", get(acl_rules).post(upsert_acl_rule))
        .route(
            "/api/v1/policy/rules/{id}",
            put(replace_acl_rule).delete(delete_acl_rule),
        )
        .route(
            "/api/v1/storage/quotas",
            get(list_storage_quotas).post(upsert_storage_quota),
        )
        .route(
            "/api/v1/storage/quotas/{id}",
            delete(delete_storage_quota),
        )
        .route("/api/v1/files/spaces", get(file_spaces))
        .route("/api/v1/files/shared/list", post(shared_files_list))
        .route("/api/v1/files/shared/read_text", post(shared_files_read_text))
        .route("/api/v1/files/shared/write_text", post(shared_files_write_text))
        .route("/api/v1/files/shared/mkdir", post(shared_files_mkdir))
        .route(
            "/api/v1/files/shared/set_folder_appearance",
            post(shared_files_set_folder_appearance),
        )
        .route("/api/v1/files/shared/rename", post(shared_files_rename))
        .route("/api/v1/files/shared/delete", post(shared_files_delete))
        .route(
            "/api/v1/files/shared/read_chunk",
            post(shared_files_read_chunk),
        )
        .route(
            "/api/v1/files/shared/write_binary",
            post(shared_files_write_binary),
        )
        .route("/api/v1/files/shared/download", get(shared_files_download))
        .route("/api/v1/plugins", get(plugins))
        .route(
            "/api/v1/generations/jobs",
            get(generation_jobs).post(create_generation_job),
        )
        .route(
            "/api/v1/generations/core-release/available",
            get(available_core_releases),
        )
        .route(
            "/api/v1/generations/core-release/refresh",
            post(refresh_core_release),
        )
        .route(
            "/api/v1/generations/core-release/prepare",
            post(prepare_core_release),
        )
        .route(
            "/api/v1/generations/plugin-builder",
            get(plugin_builder_status),
        )
        .route(
            "/api/v1/generations/plugins/catalog",
            get(plugin_catalog),
        )
        .route(
            "/api/v1/generations/plugins/install",
            post(install_plugin_from_builder),
        )
        .route(
            "/api/v1/generations/plugins/remove",
            post(remove_plugin_from_builder),
        )
        .route(
            "/api/v1/generations/jobs/{id}/artifact",
            put(stage_generation_artifact)
                // This exception is deliberately local: a release daemon may itself be larger
                // than the normal JSON limit. The decoded payload is still bounded below.
                .layer(DefaultBodyLimit::max(MAX_GENERATION_REQUEST_BODY_BYTES)),
        )
        .route(
            "/api/v1/generations/jobs/{id}/start",
            post(start_generation_job),
        )
        .route("/api/v1/plugins/external", get(external_plugins))
        .route(
            "/api/v1/plugins/{plugin_id}/enabled",
            put(set_external_plugin_enabled),
        )
        .route("/api/v1/plugins/status", get(plugin_statuses))
        .route(
            "/api/v1/plugins/{plugin_id}/operations",
            get(plugin_operations),
        )
        .route(
            "/api/v1/plugins/{plugin_id}/operations/{operation_id}",
            post(plugin_invoke),
        )
        .route("/api/v1/ui/contributions", get(plugin_ui))
        .route(
            "/api/v1/apps/catalog/{app_id}/volumes/{volume_name}/retire",
            post(retire_catalog_volume),
        )
        .route("/api/v1/apps/{app_id}/open", post(app_open))
        .route("/api/v1/openvscode/sessions", post(start_openvscode))
        .route("/api/v1/openvscode/status", get(openvscode_status))
        .route(
            "/api/v1/openvscode/sessions/{id}/launch",
            post(relaunch_openvscode),
        )
        .route("/api/v1/openvscode/sessions/{id}", delete(stop_openvscode))
        .route(
            "/api/v1/openvscode/sessions/{id}/commit",
            post(commit_openvscode),
        )
        .route("/api/v1/apps/{app_id}/redeem", post(redeem_app_open))
        .route("/api/v1/nodes/power/handoff", post(remote_power_handoff))
        .route(
            "/api/v1/nodes/identity-mappings",
            post(create_node_identity_mapping),
        )
        .route(
            "/api/v1/nodes/identity-mappings/{issuer_node_id}/{source_subject_id}",
            delete(delete_node_identity_mapping),
        )
        .route(
            "/api/v1/apps/{app_id}/proxy",
            any(app_proxy_browser_root),
        )
        .route(
            "/api/v1/apps/{app_id}/proxy/{*path}",
            any(app_proxy_browser_path),
        )
        .route(
            "/api/v1/node-proxy/apps/{app_id}",
            any(app_proxy_node_root),
        )
        .route(
            "/api/v1/node-proxy/apps/{app_id}/{*path}",
            any(app_proxy_node_path),
        )
        .route("/api/v1/performance", get(performance))
        .route("/api/v1/policy/check", post(policy_check))
        .route("/api/v1/audit", get(audit_records))
        .route("/api/v1/events", get(events_ws))
        .route("/assets/ssh/xterm.js", get(ssh_terminal_xterm_js))
        .route("/assets/ssh/xterm.css", get(ssh_terminal_xterm_css))
        .route("/api/v1/ssh/local/session", get(ssh_local_session))
        .route(
            "/api/v1/ssh/local/terminal",
            get(ssh_local_terminal_websocket),
        )
        .route(
            "/api/v1/ssh/targets",
            get(ssh_terminal_targets).post(save_ssh_terminal_target),
        )
        .route(
            "/api/v1/ssh/targets/{target_id}",
            delete(remove_ssh_terminal_target),
        )
        .route(
            "/api/v1/ssh/targets/{target_id}/terminal",
            get(ssh_terminal_websocket),
        )
        .layer(axum::middleware::map_response(move |response| {
            security_headers(response, external_tls)
        }))
        .layer(axum::middleware::from_fn(api_cache_control))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            trusted_request_context,
        ))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(state)
}
