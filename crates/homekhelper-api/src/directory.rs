//! Users, groups and ACL rule handlers.

use super::*;

pub(crate) async fn users(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "users", "users.manage").await {
        return error.into_response();
    }
    match state.core.auth.list_users() {
        Ok(users) => {
            let mut directory = Vec::with_capacity(users.len());
            for user in users {
                let profile_photo = match state
                    .core
                    .state
                    .get(UI_PREFERENCES_NAMESPACE, &user.id.to_string())
                {
                    Ok(Some(value)) => serde_json::from_str::<UiPreferences>(&value)
                        .ok()
                        .and_then(|preferences| preferences.profile_photo),
                    Ok(None) => None,
                    Err(_) => {
                        return ApiErrorResponse::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "could not load user profile photos",
                        )
                        .into_response();
                    }
                };
                let mut record = match serde_json::to_value(user) {
                    Ok(record) => record,
                    Err(_) => {
                        return ApiErrorResponse::new(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "could not serialize user directory",
                        )
                        .into_response();
                    }
                };
                if let Some(fields) = record.as_object_mut() {
                    fields.insert("profile_photo".into(), serde_json::json!(profile_photo));
                }
                directory.push(record);
            }
            Json(directory).into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "could not load users")
            .into_response(),
    }
}

pub(crate) fn acl_rules_for_subject(
    core: &Core,
    subject: &AclSubject,
) -> anyhow::Result<Vec<AclRule>> {
    Ok(core
        .policy
        .rules()?
        .into_iter()
        .filter(|rule| &rule.subject == subject)
        .collect())
}

pub(crate) fn group_grants_identity_administration(
    core: &Core,
    group: &str,
) -> anyhow::Result<bool> {
    let privileged_requests = [
        ("users", "users.manage"),
        ("users", "users.roles.manage"),
        ("user:identity-check", "users.manage"),
        ("groups", "groups.manage"),
        ("group:identity-check", "groups.manage"),
        ("policy", "policy.manage"),
    ];
    Ok(core.policy.rules()?.into_iter().any(|rule| {
        rule.effect == homekhelper_core::AclEffect::Allow
            && rule.subject == AclSubject::Group(group.to_owned())
            && privileged_requests.iter().any(|(resource, action)| {
                acl_pattern_matches(&rule.resource, resource)
                    && acl_pattern_matches(&rule.action, action)
            })
    }))
}

pub(crate) fn acl_pattern_matches(pattern: &str, value: &str) -> bool {
    match pattern.split_once('*') {
        Some((prefix, suffix)) => value.starts_with(prefix) && value.ends_with(suffix),
        None => pattern == value,
    }
}

pub(crate) fn remove_acl_rules_for_subject(
    core: &Core,
    subject: &AclSubject,
) -> anyhow::Result<Vec<String>> {
    let rule_ids = acl_rules_for_subject(core, subject)?
        .into_iter()
        .map(|rule| rule.id)
        .collect::<Vec<_>>();
    for id in &rule_ids {
        core.policy
            .remove_rule(id)
            .with_context(|| format!("remove ACL rule for deleted identity: {id}"))?;
    }
    Ok(rule_ids)
}

pub(crate) async fn create_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<CreateUserRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(&state, &headers, "users", "users.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if request.administrator
        && let Err(error) =
            authorize_mutating(&state, &headers, "users", "users.roles.manage").await
    {
        return error.into_response();
    }
    let username = request.username.trim().to_ascii_lowercase();
    let existing_user = match state.core.auth.list_users() {
        Ok(users) => users.iter().any(|user| user.username == username),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not load users",
            )
            .into_response();
        }
    };
    if !existing_user {
        match acl_rules_for_subject(&state.core, &AclSubject::User(username.clone())) {
            Ok(rules) if !rules.is_empty() => {
                return ApiErrorResponse::new(
                    StatusCode::CONFLICT,
                    "this username still has access rules from a previous account; remove those rules before reusing the username",
                )
                .into_response();
            }
            Ok(_) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect account access rules",
                )
                .into_response();
            }
        }
    }
    if !existing_user
        && !sync_unix_user(&state, &username, &request.display_name, &request.password).await
    {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not provision the matching Unix account",
        )
        .into_response();
    }
    match state.core.auth.create_user(
        &request.username,
        &request.display_name,
        &request.password,
        request.administrator,
    ) {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("user:{}", user.username),
            "users.create",
            true,
        ) {
            Ok(()) => (StatusCode::CREATED, Json(user)).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = record_operation_outcome(&state, &subject, "users", "users.create", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not create user").into_response()
        }
    }
}

pub(crate) async fn update_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<UpdateUserRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("user:{username}"),
        "users.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let canonical_username = username.trim().to_ascii_lowercase();
    let target_is_administrator = match state.core.auth.list_users() {
        Ok(users) => users
            .iter()
            .find(|user| user.username == canonical_username)
            .is_some_and(|user| user.roles.contains("administrator")),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not inspect user privileges",
            )
            .into_response();
        }
    };
    if (target_is_administrator || request.administrator.is_some())
        && let Err(error) =
            authorize_mutating(&state, &headers, "users", "users.roles.manage").await
    {
        return error.into_response();
    }
    if let Some(password) = request.password.as_deref() {
        let display_name = request.display_name.clone().or_else(|| {
            state
                .core
                .auth
                .list_users()
                .ok()
                .and_then(|users| {
                    users
                        .into_iter()
                        .find(|user| user.username == canonical_username)
                })
                .map(|user| user.display_name)
        });
        let display_name = display_name.unwrap_or_else(|| canonical_username.clone());
        if !sync_unix_user(&state, &canonical_username, &display_name, password).await {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "could not synchronize the Unix account password",
            )
            .into_response();
        }
    }
    match state.core.auth.update_user(
        &username,
        UserUpdate {
            display_name: request.display_name,
            enabled: request.enabled,
            password: request.password,
            administrator: request.administrator,
        },
    ) {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("user:{}", user.username),
            "users.update",
            true,
        ) {
            Ok(()) => Json(user).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "users.update",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update user").into_response()
        }
    }
}

pub(crate) async fn delete_user(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> Response {
    let canonical_username = username.trim().to_ascii_lowercase();
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("user:{username}"),
        "users.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let target_is_administrator = match state.core.auth.list_users() {
        Ok(users) => users
            .iter()
            .find(|user| user.username == canonical_username)
            .is_some_and(|user| user.roles.contains("administrator")),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not inspect user privileges",
            )
            .into_response();
        }
    };
    if target_is_administrator
        && let Err(error) =
            authorize_mutating(&state, &headers, "users", "users.roles.manage").await
    {
        return error.into_response();
    }
    match state.core.auth.delete_user(&username) {
        Ok(()) => {
            let acl_cleanup =
                remove_acl_rules_for_subject(&state.core, &AclSubject::User(canonical_username));
            if acl_cleanup.is_err() {
                let _ = record_operation_outcome(
                    &state,
                    &subject,
                    &format!("user:{username}"),
                    "users.delete",
                    true,
                );
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "user was deleted, but old access rules could not be removed; remove them before reusing this username",
                )
                .into_response();
            }
            match record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "users.delete",
                true,
            ) {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "users.delete",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not delete user").into_response()
        }
    }
}

pub(crate) async fn groups(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "groups", "groups.manage").await {
        return error.into_response();
    }
    match state.core.auth.list_groups() {
        Ok(groups) => Json(groups).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "could not load groups")
            .into_response(),
    }
}

pub(crate) async fn create_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<CreateGroupRequest>,
) -> Response {
    let subject = match authorize_mutating(&state, &headers, "groups", "groups.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let group_name = request.name.trim().to_ascii_lowercase();
    let existing_group = match state.core.auth.list_groups() {
        Ok(groups) => groups.iter().any(|group| group.name == group_name),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not load groups",
            )
            .into_response();
        }
    };
    if !existing_group {
        match acl_rules_for_subject(&state.core, &AclSubject::Group(group_name.clone())) {
            Ok(rules) if !rules.is_empty() => {
                return ApiErrorResponse::new(
                    StatusCode::CONFLICT,
                    "this group name still has access rules from a previous group; remove those rules before reusing the name",
                )
                .into_response();
            }
            Ok(_) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect group access rules",
                )
                .into_response();
            }
        }
    }
    if !existing_group && !sync_unix_group(&state, &group_name).await {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not provision the matching Unix group",
        )
        .into_response();
    }
    match state
        .core
        .auth
        .create_group(&request.name, &request.display_name)
    {
        Ok(group) => match record_operation_outcome(
            &state,
            &subject,
            &format!("group:{}", group.name),
            "groups.create",
            true,
        ) {
            Ok(()) => (StatusCode::CREATED, Json(group)).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            if !existing_group {
                let _ = remove_unix_group(&state, &group_name).await;
            }
            let _ = record_operation_outcome(&state, &subject, "groups", "groups.create", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not create group").into_response()
        }
    }
}

pub(crate) async fn delete_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(group): Path<String>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("group:{group}"),
        "groups.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let group_name = group.trim().to_ascii_lowercase();
    let existing_members = match state.core.auth.list_users() {
        Ok(users) => users
            .into_iter()
            .filter(|user| user.groups.contains(&group_name))
            .map(|user| user.username)
            .collect::<Vec<_>>(),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not inspect group memberships",
            )
            .into_response();
        }
    };
    if !remove_unix_group(&state, &group_name).await {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not remove the matching Unix group",
        )
        .into_response();
    }
    match state.core.auth.delete_group(&group) {
        Ok(()) => {
            let canonical_group = group.trim().to_ascii_lowercase();
            let acl_cleanup =
                remove_acl_rules_for_subject(&state.core, &AclSubject::Group(canonical_group));
            if acl_cleanup.is_err() {
                let _ = record_operation_outcome(
                    &state,
                    &subject,
                    &format!("group:{group}"),
                    "groups.delete",
                    true,
                );
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "group was deleted, but old access rules could not be removed; remove them before reusing this group name",
                )
                .into_response();
            }
            match record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.delete",
                true,
            ) {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            if sync_unix_group(&state, &group_name).await {
                for username in existing_members {
                    let _ = sync_unix_membership(&state, &username, &group_name, true).await;
                }
            }
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.delete",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not delete group").into_response()
        }
    }
}

pub(crate) async fn update_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(group): Path<String>,
    Json(request): Json<UpdateGroupRequest>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("group:{group}"),
        "groups.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    if request.icon.as_ref().is_some_and(|icon| {
        icon.len() > 32
            || !icon
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "group icon is invalid")
            .into_response();
    }
    if request.color.as_ref().is_some_and(|color| {
        !color.is_empty()
            && (color.len() != 7
                || !color.starts_with('#')
                || !color.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit))
    }) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "group color is invalid")
            .into_response();
    }
    if request.photo_data_url.as_ref().is_some_and(|photo| {
        photo.len() > MAX_GROUP_PHOTO_BYTES
            || !(photo.starts_with("data:image/jpeg;base64,")
                || photo.starts_with("data:image/png;base64,"))
    }) {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "group photo is invalid or too large",
        )
        .into_response();
    }
    let updated = match state.core.auth.update_group(&group, &request.display_name) {
        Ok(updated) => updated,
        Err(_) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.update",
                false,
            );
            return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update group")
                .into_response();
        }
    };
    let updated =
        if request.icon.is_some() || request.color.is_some() || request.photo_data_url.is_some() {
            match state.core.auth.update_group_appearance(
                &group,
                request.icon,
                request.color,
                request.photo_data_url,
            ) {
                Ok(updated) => updated,
                Err(_) => {
                    return ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "could not save group appearance",
                    )
                    .into_response();
                }
            }
        } else {
            updated
        };
    match record_operation_outcome(
        &state,
        &subject,
        &format!("group:{}", updated.name),
        "groups.update",
        true,
    ) {
        Ok(()) => Json(updated).into_response(),
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn set_membership(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(group): Path<String>,
    Json(request): Json<MembershipRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("group:{group}"),
        "groups.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let group_name = group.trim().to_ascii_lowercase();
    if request.member {
        match group_grants_identity_administration(&state.core, &group_name) {
            Ok(true) => {
                if let Err(error) = authorize_mutating(
                    &state,
                    &headers,
                    &format!("group:{group_name}"),
                    "groups.privileged-membership.manage",
                )
                .await
                {
                    return error.into_response();
                }
            }
            Ok(false) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect group privileges",
                )
                .into_response();
            }
        }
    }
    if !sync_unix_group(&state, &group_name).await
        || !sync_unix_membership(
            &state,
            &request.username.trim().to_ascii_lowercase(),
            &group_name,
            request.member,
        )
        .await
    {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not synchronize Unix group membership",
        )
        .into_response();
    }
    match state
        .core
        .auth
        .set_group_membership(&request.username, &group, request.member)
    {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("group:{group}"),
            "groups.membership.update",
            true,
        ) {
            Ok(()) => Json(user).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = sync_unix_membership(
                &state,
                &request.username.trim().to_ascii_lowercase(),
                &group_name,
                !request.member,
            )
            .await;
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("group:{group}"),
                "groups.membership.update",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update group membership")
                .into_response()
        }
    }
}

pub(crate) async fn set_user_groups(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(request): Json<GroupsRequest>,
) -> Response {
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let subject = match authorize_mutating(&state, &headers, "groups", "groups.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let canonical_username = username.trim().to_ascii_lowercase();
    let current_groups = match state.core.auth.list_users() {
        Ok(users) => users
            .into_iter()
            .find(|user| user.username == canonical_username)
            .map(|user| user.groups)
            .unwrap_or_default(),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not inspect user memberships",
            )
            .into_response();
        }
    };
    for group in &request.groups {
        let group_name = group.trim().to_ascii_lowercase();
        if current_groups.contains(&group_name) {
            continue;
        }
        match group_grants_identity_administration(&state.core, &group_name) {
            Ok(true) => {
                if let Err(error) = authorize_mutating(
                    &state,
                    &headers,
                    &format!("group:{group_name}"),
                    "groups.privileged-membership.manage",
                )
                .await
                {
                    return error.into_response();
                }
            }
            Ok(false) => {}
            Err(_) => {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not inspect group privileges",
                )
                .into_response();
            }
        }
    }
    let mut target_groups = request
        .groups
        .iter()
        .map(|group| group.trim().to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    target_groups.extend(
        current_groups
            .iter()
            .filter(|group| group.starts_with("oidc:"))
            .cloned(),
    );
    if !replace_unix_memberships(&state, &canonical_username, &current_groups, &target_groups).await
    {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not synchronize Unix group membership",
        )
        .into_response();
    }
    match state.core.auth.set_user_groups(&username, request.groups) {
        Ok(user) => match record_operation_outcome(
            &state,
            &subject,
            &format!("user:{}", user.username),
            "groups.membership.replace",
            true,
        ) {
            Ok(()) => Json(user).into_response(),
            Err(error) => error.into_response(),
        },
        Err(_) => {
            let _ = replace_unix_memberships(
                &state,
                &canonical_username,
                &target_groups,
                &current_groups,
            )
            .await;
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("user:{username}"),
                "groups.membership.replace",
                false,
            );
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update user groups")
                .into_response()
        }
    }
}

pub(crate) async fn acl_rules(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(error) = authorize(&state, &headers, "policy", "policy.manage").await {
        return error.into_response();
    }
    match state.core.policy.rules() {
        Ok(rules) => Json(rules).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not load ACL rules",
        )
        .into_response(),
    }
}

pub(crate) fn validate_acl_identity_subject(core: &Core, rule: &AclRule) -> anyhow::Result<bool> {
    match &rule.subject {
        AclSubject::User(username) => Ok(core
            .auth
            .list_users()?
            .iter()
            .any(|user| user.username == *username)),
        AclSubject::Group(name) if is_namespaced_oidc_group(name) => Ok(true),
        AclSubject::Group(name) => Ok(core
            .auth
            .list_groups()?
            .iter()
            .any(|group| group.name == *name)),
        _ => Ok(true),
    }
}

pub(crate) fn is_namespaced_oidc_group(value: &str) -> bool {
    if value.len() > 96 {
        return false;
    }
    let mut parts = value.split(':');
    let (Some("oidc"), Some(provider), Some(group), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let portable = |part: &str| {
        !part.is_empty()
            && part.len() <= 64
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
    };
    portable(provider) && portable(group)
}

pub(crate) fn reject_missing_acl_identity(core: &Core, rule: &AclRule) -> Option<Response> {
    match validate_acl_identity_subject(core, rule) {
        Ok(true) => None,
        Ok(false) => Some(
            ApiErrorResponse::new(
                StatusCode::CONFLICT,
                "ACL user or group subject must refer to an existing local identity",
            )
            .into_response(),
        ),
        Err(_) => Some(
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not validate ACL identity subject",
            )
            .into_response(),
        ),
    }
}

pub(crate) async fn upsert_acl_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(rule): Json<AclRule>,
) -> Response {
    let subject = match authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    if let Some(response) = reject_missing_acl_identity(&state.core, &rule) {
        return response;
    }
    let resource = format!("policy:{}", rule.id);
    match state.core.policy.upsert_rule(&rule) {
        Ok(()) => {
            match record_operation_outcome(&state, &subject, &resource, "policy.rule.upsert", true)
            {
                Ok(()) => Json(rule).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            let _ =
                record_operation_outcome(&state, &subject, &resource, "policy.rule.upsert", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not save ACL rule")
                .into_response()
        }
    }
}

pub(crate) async fn replace_acl_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(rule): Json<AclRule>,
) -> Response {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_whitespace) || rule.id != id {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid ACL rule id")
            .into_response();
    }
    let subject = match authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    if let Some(response) = reject_missing_acl_identity(&state.core, &rule) {
        return response;
    }
    let resource = format!("policy:{id}");
    match state.core.policy.upsert_rule(&rule) {
        Ok(()) => {
            match record_operation_outcome(&state, &subject, &resource, "policy.rule.update", true)
            {
                Ok(()) => Json(rule).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => {
            let _ =
                record_operation_outcome(&state, &subject, &resource, "policy.rule.update", false);
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "could not update ACL rule")
                .into_response()
        }
    }
}

pub(crate) async fn delete_acl_rule(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_whitespace) {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid ACL rule id")
            .into_response();
    }
    let subject = match authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let _identity_acl_guard = state.identity_acl_lock.lock().await;
    let resource = format!("policy:{id}");
    match state.core.policy.remove_rule(&id) {
        Ok(()) => {
            match record_operation_outcome(&state, &subject, &resource, "policy.rule.delete", true)
            {
                Ok(()) => Json(serde_json::json!({"removed": id})).into_response(),
                Err(error) => error.into_response(),
            }
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not remove ACL rule",
        )
        .into_response(),
    }
}
