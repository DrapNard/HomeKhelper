//! UI preferences, host access policy and global themes.

use super::*;

pub(crate) fn validate_ui_preferences(preferences: &UiPreferences) -> Result<(), &'static str> {
    let expected_nav = ["home", "network", "files", "apps", "management"];
    if preferences.nav.len() != expected_nav.len()
        || expected_nav
            .iter()
            .any(|key| !preferences.nav.contains_key(*key))
    {
        return Err("navigation preferences are invalid");
    }
    if preferences.nav_order.len() != expected_nav.len()
        || preferences
            .nav_order
            .iter()
            .any(|page| !expected_nav.contains(&page.as_str()))
        || preferences
            .nav_order
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != expected_nav.len()
    {
        return Err("navigation order preferences are invalid");
    }
    let expected_widgets = ["load", "memory", "uptime", "platform"];
    if preferences.widget_order.len() != expected_widgets.len()
        || preferences
            .widget_order
            .iter()
            .any(|widget| !expected_widgets.contains(&widget.as_str()))
        || preferences
            .widget_order
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != expected_widgets.len()
    {
        return Err("widget preferences are invalid");
    }
    if preferences.widget_visibility.len() != expected_widgets.len()
        || expected_widgets
            .iter()
            .any(|widget| !preferences.widget_visibility.contains_key(*widget))
    {
        return Err("widget visibility preferences are invalid");
    }
    if !matches!(preferences.theme.as_str(), "light" | "dark") {
        return Err("theme preference is invalid");
    }
    if !matches!(
        preferences.accent.as_str(),
        "violet" | "blue" | "emerald" | "rose" | "amber"
    ) {
        return Err("accent preference is invalid");
    }
    if !matches!(preferences.motion.as_str(), "full" | "reduced" | "off") {
        return Err("motion preference is invalid");
    }
    if let Some(photo) = &preferences.profile_photo {
        let encoded = photo
            .strip_prefix("data:image/jpeg;base64,")
            .ok_or("profile photo format is invalid")?;
        let decoded = BASE64
            .decode(encoded)
            .map_err(|_| "profile photo encoding is invalid")?;
        if decoded.is_empty() || decoded.len() > 128 * 1024 {
            return Err("profile photo exceeds the size limit");
        }
    }
    validate_custom_widgets(&preferences.custom_widgets)?;
    Ok(())
}

pub(crate) fn validate_custom_widgets(widgets: &[CustomWidgetConfig]) -> Result<(), &'static str> {
    if widgets.len() > 32 {
        return Err("custom widget limit exceeded");
    }
    for widget in widgets {
        if widget.id.is_empty()
            || widget.id.len() > 128
            || widget.title.trim().is_empty()
            || widget.title.len() > 128
            || !matches!(
                widget.source_type.as_str(),
                "json" | "websocket" | "iframe" | "plugin"
            )
            || widget.url.len() > 2048
            || widget.scoped_token.len() > 4096
        {
            return Err("custom widget configuration is invalid");
        }
    }
    Ok(())
}

pub(crate) fn migrate_ui_preferences(previous: UiPreferences) -> UiPreferences {
    let mut current = UiPreferences::default();
    for (name, value) in previous.nav {
        if current.nav.contains_key(&name) {
            current.nav.insert(name, value);
        }
    }
    let allowed_nav = current.nav_order.clone();
    let mut nav_order = previous
        .nav_order
        .into_iter()
        .filter(|item| allowed_nav.contains(item));
    current.nav_order = Vec::new();
    for item in nav_order.by_ref() {
        if !current.nav_order.contains(&item) {
            current.nav_order.push(item);
        }
    }
    for item in allowed_nav {
        if !current.nav_order.contains(&item) {
            current.nav_order.push(item);
        }
    }

    let allowed_widgets = current.widget_order.clone();
    current.widget_order = previous
        .widget_order
        .into_iter()
        .filter(|item| allowed_widgets.contains(item))
        .collect();
    for item in allowed_widgets {
        if !current.widget_order.contains(&item) {
            current.widget_order.push(item);
        }
    }
    for (name, value) in previous.widget_visibility {
        if current.widget_visibility.contains_key(&name) {
            current.widget_visibility.insert(name, value);
        }
    }
    if matches!(previous.theme.as_str(), "light" | "dark") {
        current.theme = previous.theme;
    }
    if matches!(
        previous.accent.as_str(),
        "violet" | "blue" | "emerald" | "rose" | "amber"
    ) {
        current.accent = previous.accent;
    }
    if matches!(previous.motion.as_str(), "full" | "reduced" | "off") {
        current.motion = previous.motion;
    }
    current.profile_photo = previous.profile_photo;
    current
}

pub(crate) fn host_access_policy_response(
    state: &ApiState,
    policy: HostAccessPolicy,
) -> HostAccessPolicyResponse {
    HostAccessPolicyResponse::new(policy, state.passkeys.is_some())
}

pub(crate) async fn get_host_access_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let subject = match authorize(
        &state,
        &headers,
        "server:security:host-access",
        "server.security.host_access_policy.view",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if !subject.roles.contains("administrator") {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "server:security:host-access",
            "server.security.host_access_policy.view",
            false,
        );
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "administrator role required")
            .into_response();
    }
    match state.current_host_access_policy() {
        Ok(policy) => Json(host_access_policy_response(&state, policy)).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load host access policy",
        )
        .into_response(),
    }
}

pub(crate) async fn put_host_access_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<HostAccessPolicyUpdateRequest>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        "server:security:host-access",
        "server.security.host_access_policy.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if !subject.roles.contains("administrator") {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "server:security:host-access",
            "server.security.host_access_policy.manage",
            false,
        );
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "administrator role required")
            .into_response();
    }
    let policy = match HostAccessPolicy::new(
        request.elevation_ttl_seconds,
        if request.require_second_factor {
            SecondFactorRequirement::Required
        } else {
            SecondFactorRequirement::WhenAvailable
        },
    ) {
        Ok(policy) => policy,
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "server:security:host-access",
                "server.security.host_access_policy.manage",
                false,
            );
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "elevation duration must be between 30 and 900 seconds",
            )
            .into_response();
        }
    };
    let mut current = match state.host_access_policy.lock() {
        Ok(current) => current,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "host access policy lock is unavailable",
            )
            .into_response();
        }
    };
    let previous = *current;
    let serialized = match serde_json::to_string(&StoredHostAccessPolicy::new(policy)) {
        Ok(serialized) => serialized,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not encode host access policy",
            )
            .into_response();
        }
    };
    if state
        .core
        .auth
        .store_host_access_policy(&serialized, previous != policy)
        .is_err()
    {
        let _ = record_operation_outcome(
            &state,
            &subject,
            "server:security:host-access",
            "server.security.host_access_policy.manage",
            false,
        );
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save policy and revoke previous host access elevations",
        )
        .into_response();
    }
    *current = policy;
    let previous_2fa = previous.second_factor() == SecondFactorRequirement::Required;
    let current_2fa = policy.second_factor() == SecondFactorRequirement::Required;
    let reason = format!(
        "host elevation policy changed: TTL {}s to {}s; second factor {} to {}",
        previous.lifetime_seconds(),
        policy.lifetime_seconds(),
        if previous_2fa {
            "required"
        } else {
            "when available"
        },
        if current_2fa {
            "required"
        } else {
            "when available"
        },
    );
    if state
        .core
        .audit
        .record(
            &subject.username,
            "server:security:host-access",
            "server.security.host_access_policy.manage",
            true,
            reason,
        )
        .is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "policy was saved, but its audit record could not be written",
        )
        .into_response();
    }
    Json(host_access_policy_response(&state, policy)).into_response()
}

pub(crate) async fn get_ui_preferences(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    let subject = match authorize(&state, &headers, "ui.preferences", "ui.preferences.manage").await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    match state
        .core
        .state
        .get(UI_PREFERENCES_NAMESPACE, &subject.id.to_string())
    {
        Ok(Some(value)) => match serde_json::from_str::<UiPreferences>(&value) {
            Ok(preferences) if validate_ui_preferences(&preferences).is_ok() => {
                Json(preferences).into_response()
            }
            Ok(preferences) => {
                let migrated = migrate_ui_preferences(preferences);
                if state
                    .core
                    .state
                    .put(
                        UI_PREFERENCES_NAMESPACE,
                        &subject.id.to_string(),
                        &serde_json::to_string(&migrated).expect("UI preferences serialize"),
                    )
                    .is_err()
                {
                    return ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "could not migrate UI preferences",
                    )
                    .into_response();
                }
                Json(migrated).into_response()
            }
            Err(_) => ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored UI preferences are invalid",
            )
            .into_response(),
        },
        Ok(None) => Json(UiPreferences::default()).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load UI preferences",
        )
        .into_response(),
    }
}

pub(crate) async fn put_ui_preferences(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(preferences): Json<UiPreferences>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "ui.preferences", "ui.preferences.manage").await
        {
            Ok(subject) => subject,
            Err(error) => return error.into_response(),
        };
    if let Err(error) = validate_ui_preferences(&preferences) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, error).into_response();
    }
    match state.core.state.put(
        UI_PREFERENCES_NAMESPACE,
        &subject.id.to_string(),
        &serde_json::to_string(&preferences).expect("UI preferences serialize"),
    ) {
        Ok(()) => Json(preferences).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save UI preferences",
        )
        .into_response(),
    }
}

pub(crate) fn validate_global_theme(package: &GlobalThemePackage) -> Result<(), &'static str> {
    if package.id.is_empty()
        || package.id.len() > 64
        || !package
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || package.name.is_empty()
        || package.name.len() > 128
        || package.colors.len() > 8
    {
        return Err("global theme manifest is invalid");
    }
    if package.colors.values().any(|value| {
        value.len() != 7
            || !value.starts_with('#')
            || !value.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit)
    }) {
        return Err("global theme colors must use #RRGGBB values");
    }
    if package.wallpaper_data_url.as_ref().is_some_and(|value| {
        value.len() > MAX_GLOBAL_THEME_BYTES
            || !(value.starts_with("data:image/png;base64,")
                || value.starts_with("data:image/jpeg;base64,")
                || value.starts_with("data:image/webp;base64,"))
    }) {
        return Err("global theme wallpaper is invalid");
    }
    Ok(())
}

pub(crate) async fn global_themes(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(
        &state,
        &headers,
        "ui.global-themes",
        "ui.preferences.manage",
    )
    .await
    {
        return error.into_response();
    }
    match state.core.state.get(GLOBAL_THEMES_NAMESPACE, "packages") {
        Ok(Some(value)) => match serde_json::from_str::<Vec<GlobalThemePackage>>(&value) {
            Ok(packages) => Json(packages).into_response(),
            Err(_) => ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "stored global themes are invalid",
            )
            .into_response(),
        },
        Ok(None) => Json(Vec::<GlobalThemePackage>::new()).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load global themes",
        )
        .into_response(),
    }
}

pub(crate) async fn import_global_theme(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(package): Json<GlobalThemePackage>,
) -> Response {
    if let Err(error) = authorize_mutating(&state, &headers, "server:themes", "theme.manage").await
    {
        return error.into_response();
    }
    if let Err(error) = validate_global_theme(&package) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, error).into_response();
    }
    let mut packages = match state.core.state.get(GLOBAL_THEMES_NAMESPACE, "packages") {
        Ok(Some(value)) => match serde_json::from_str::<Vec<GlobalThemePackage>>(&value) {
            Ok(packages) => packages,
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "stored global themes are invalid",
                )
                .into_response();
            }
        },
        Ok(None) => Vec::new(),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not load global themes",
            )
            .into_response();
        }
    };
    packages.retain(|existing| existing.id != package.id);
    packages.push(package);
    if packages.len() > 32 {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "global theme limit reached")
            .into_response();
    }
    match state.core.state.put(
        GLOBAL_THEMES_NAMESPACE,
        "packages",
        &serde_json::to_string(&packages).expect("global themes serialize"),
    ) {
        Ok(()) => Json(packages).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save global themes",
        )
        .into_response(),
    }
}

pub(crate) async fn get_global_widgets(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    if let Err(error) = authorize(&state, &headers, "ui.preferences", "ui.preferences.manage").await
    {
        return error.into_response();
    }
    let can_create_local = authorize(
        &state,
        &headers,
        "ui.widgets.local",
        "ui.preferences.manage",
    )
    .await
    .is_ok();
    let can_manage_global = authorize(&state, &headers, "server:widgets", "widgets.manage")
        .await
        .is_ok();
    let forced_widgets = match state.core.state.get(GLOBAL_WIDGETS_NAMESPACE, "forced") {
        Ok(Some(raw)) => serde_json::from_str::<Vec<CustomWidgetConfig>>(&raw).unwrap_or_default(),
        _ => Vec::new(),
    };
    Json(GlobalWidgetsPayload {
        can_create_local,
        can_manage_global,
        forced_widgets,
    })
    .into_response()
}

pub(crate) async fn put_global_widgets(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(mut widgets): Json<Vec<CustomWidgetConfig>>,
) -> Response {
    if let Err(error) =
        authorize_mutating(&state, &headers, "server:widgets", "widgets.manage").await
    {
        return error.into_response();
    }
    for widget in &mut widgets {
        widget.forced = true;
    }
    if let Err(error) = validate_custom_widgets(&widgets) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, error).into_response();
    }
    match state.core.state.put(
        GLOBAL_WIDGETS_NAMESPACE,
        "forced",
        &serde_json::to_string(&widgets).expect("global widgets serialize"),
    ) {
        Ok(()) => Json(widgets).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save global widgets",
        )
        .into_response(),
    }
}
