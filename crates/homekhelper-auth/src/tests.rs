use super::*;
use std::sync::{Arc, Barrier};

fn service() -> AuthService {
    AuthService::new(StateStore::open(":memory:").unwrap())
}

#[test]
fn password_and_session_round_trip() {
    let auth = service();
    let user = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("ADMIN", "correct horse battery staple")
        .unwrap();
    assert_eq!(session.subject.id, user.id);
    assert_eq!(
        auth.authenticate_session(&session.token).unwrap().id,
        user.id
    );
    assert!(
        auth.authenticate_password("admin", "not the password")
            .is_err()
    );
}

#[test]
fn bootstrap_is_single_use_and_session_tokens_are_not_stored_plaintext() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    assert!(
        auth.bootstrap_administrator("other", "Other", "correct horse battery staple")
            .is_err()
    );
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    assert!(
        !auth
            .state
            .list(SESSIONS_NAMESPACE)
            .unwrap()
            .iter()
            .any(|(_, value)| value.contains(&session.token))
    );
}

#[test]
fn concurrent_bootstrap_requests_create_only_one_initial_administrator() {
    let state = StateStore::open(":memory:").unwrap();
    let auth = AuthService::new(state);
    let barrier = Arc::new(Barrier::new(3));
    let workers = ["first-admin", "second-admin"].map(|username| {
        let auth = auth.clone();
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            barrier.wait();
            auth.bootstrap_administrator(
                username,
                "Initial Administrator",
                "a sufficiently long bootstrap password",
            )
        })
    });

    barrier.wait();
    let results = workers.map(|worker| worker.join().unwrap());
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(auth.list_users().unwrap().len(), 1);
}

#[test]
fn api_tokens_are_hashed_separate_from_browser_sessions_and_revocable() {
    let auth = service();
    let user = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let browser = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let token = auth.issue_api_token(user.id).unwrap();

    assert_eq!(
        auth.authenticate_api_token(&token.token).unwrap().id,
        user.id
    );
    assert!(auth.authenticate_api_token(&browser.token).is_err());
    assert!(auth.authenticate_session(&token.token).is_err());
    assert!(
        !auth
            .state
            .list(API_TOKENS_NAMESPACE)
            .unwrap()
            .iter()
            .any(|(_, value)| value.contains(&token.token))
    );

    auth.revoke_api_token(&token.token).unwrap();
    assert!(auth.authenticate_api_token(&token.token).is_err());
}

#[test]
fn password_changes_revoke_api_tokens_as_well_as_browser_sessions() {
    let auth = service();
    let user = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let token = auth.issue_api_token(user.id).unwrap();
    auth.update_user(
        "admin",
        UserUpdate {
            display_name: None,
            enabled: None,
            password: Some("new correct horse battery staple".into()),
            administrator: None,
        },
    )
    .unwrap();
    assert!(auth.authenticate_api_token(&token.token).is_err());
}

#[test]
fn administrator_role_changes_revoke_existing_sessions_and_api_tokens() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let user = auth
        .create_user(
            "casey",
            "Casey",
            "another correct horse battery staple",
            false,
        )
        .unwrap();
    let session = auth
        .authenticate_password("casey", "another correct horse battery staple")
        .unwrap();
    let api_token = auth.issue_api_token(user.id).unwrap();

    let promoted = auth
        .update_user(
            "casey",
            UserUpdate {
                administrator: Some(true),
                ..UserUpdate::default()
            },
        )
        .unwrap();
    assert!(promoted.roles.contains("administrator"));
    assert!(auth.authenticate_session(&session.token).is_err());
    assert!(auth.authenticate_api_token(&api_token.token).is_err());

    let promoted_session = auth
        .authenticate_password("casey", "another correct horse battery staple")
        .unwrap();
    let host_access = auth
        .issue_host_access_token(user.id, &promoted_session.token)
        .unwrap();
    let demoted = auth
        .update_user(
            "casey",
            UserUpdate {
                administrator: Some(false),
                ..UserUpdate::default()
            },
        )
        .unwrap();
    assert!(!demoted.roles.contains("administrator"));
    assert!(auth.authenticate_session(&promoted_session.token).is_err());
    assert!(
        auth.authenticate_host_access_token(&promoted_session.token, &host_access.token)
            .is_err()
    );
}

#[test]
fn failed_credential_revocation_rolls_back_administrator_role_change() {
    let auth = service();
    let admin = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    auth.state
        .put(SESSIONS_NAMESPACE, "malformed-session-fixture", "not-json")
        .unwrap();

    assert!(
        auth.update_user(
            "admin",
            UserUpdate {
                administrator: Some(false),
                ..UserUpdate::default()
            },
        )
        .is_err()
    );
    assert!(
        auth.load_user_by_username("admin")
            .unwrap()
            .user
            .roles
            .contains("administrator")
    );
    assert_eq!(
        auth.authenticate_session(&session.token).unwrap().id,
        admin.id
    );
}

#[test]
fn browser_recovery_code_is_root_issued_single_use_and_revokes_all_credentials() {
    let auth = service();
    let user = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let api_token = auth.issue_api_token(user.id).unwrap();
    let host_token = auth
        .issue_host_access_token(user.id, &session.token)
        .unwrap();
    let (code, expires_at_unix) = auth.issue_browser_recovery_code("ADMIN").unwrap();

    assert_eq!(code.len(), 64);
    assert!(expires_at_unix > now_unix().unwrap());
    assert!(
        auth.state
            .list(BROWSER_RECOVERY_CODES_NAMESPACE)
            .unwrap()
            .iter()
            .all(|(key, value)| key != &code && !value.contains(&code))
    );
    assert!(
        auth.recover_password_with_browser_code("different-user", &code, "a new recovery password")
            .is_err()
    );

    let recovered = auth
        .recover_password_with_browser_code("admin", &code, "a new recovery password")
        .unwrap();
    assert_eq!(recovered.id, user.id);
    assert!(auth.authenticate_session(&session.token).is_err());
    assert!(auth.authenticate_api_token(&api_token.token).is_err());
    assert!(
        auth.authenticate_host_access_token(&session.token, &host_token.token)
            .is_err()
    );
    assert!(
        auth.authenticate_password("admin", "correct horse battery staple")
            .is_err()
    );
    assert!(
        auth.authenticate_password("admin", "a new recovery password")
            .is_ok()
    );
    assert!(
        auth.recover_password_with_browser_code("admin", &code, "another recovery password")
            .is_err()
    );
}

#[test]
fn disabled_user_cannot_be_issued_an_unusable_browser_recovery_code() {
    let auth = service();
    auth.create_user(
        "disabled",
        "Disabled",
        "correct horse battery staple",
        false,
    )
    .unwrap();
    auth.update_user(
        "disabled",
        UserUpdate {
            enabled: Some(false),
            ..UserUpdate::default()
        },
    )
    .unwrap();

    assert!(auth.issue_browser_recovery_code("disabled").is_err());
    assert!(
        auth.state
            .list(BROWSER_RECOVERY_CODES_NAMESPACE)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn browser_recovery_session_binds_code_cookie_and_csrf_then_consumes_atomically() {
    let auth = service();
    let user = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let old_session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let api_token = auth.issue_api_token(user.id).unwrap();
    let elevation = auth
        .issue_host_access_token(user.id, &old_session.token)
        .unwrap();
    let (code, _) = auth.issue_browser_recovery_code("admin").unwrap();
    let recovery = auth.begin_browser_recovery("admin", &code).unwrap();

    assert!(auth.begin_browser_recovery("admin", &code).is_err());
    let stored_session = auth
        .state
        .get(
            BROWSER_RECOVERY_SESSIONS_NAMESPACE,
            &token_hash(&recovery.token).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert!(!stored_session.contains(&recovery.token));
    assert!(!stored_session.contains(&recovery.csrf_token));
    assert!(!stored_session.contains(&code));

    assert_eq!(
        auth.validate_browser_recovery_session(
            "admin",
            &code,
            &recovery.token,
            &recovery.csrf_token,
        )
        .unwrap()
        .id,
        user.id
    );
    assert!(
        auth.validate_browser_recovery_session(
            "admin",
            &code,
            &recovery.token,
            "wrong-csrf-token",
        )
        .is_err()
    );

    assert!(
        auth.recover_password_with_browser_session(
            "admin",
            &code,
            &recovery.token,
            "wrong-csrf-token",
            "a new browser recovery password",
        )
        .is_err()
    );
    assert!(auth.authenticate_session(&old_session.token).is_ok());

    let recovered = auth
        .recover_password_with_browser_session(
            "admin",
            &code,
            &recovery.token,
            &recovery.csrf_token,
            "a new browser recovery password",
        )
        .unwrap();
    assert_eq!(recovered.id, user.id);
    assert!(auth.authenticate_session(&old_session.token).is_err());
    assert!(auth.authenticate_api_token(&api_token.token).is_err());
    assert!(
        auth.authenticate_host_access_token(&old_session.token, &elevation.token)
            .is_err()
    );
    assert!(
        auth.state
            .list(BROWSER_RECOVERY_CODES_NAMESPACE)
            .unwrap()
            .is_empty()
    );
    assert!(
        auth.state
            .list(BROWSER_RECOVERY_SESSIONS_NAMESPACE)
            .unwrap()
            .is_empty()
    );
    assert!(
        auth.recover_password_with_browser_session(
            "admin",
            &code,
            &recovery.token,
            &recovery.csrf_token,
            "another browser recovery password",
        )
        .is_err()
    );
}

#[test]
fn password_change_revokes_outstanding_browser_recovery_codes_atomically() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (recovery_code, _) = auth.issue_browser_recovery_code("admin").unwrap();

    auth.update_user(
        "admin",
        UserUpdate {
            password: Some("replacement password for admin".into()),
            ..UserUpdate::default()
        },
    )
    .unwrap();

    assert!(
        auth.state
            .list(BROWSER_RECOVERY_CODES_NAMESPACE)
            .unwrap()
            .is_empty()
    );
    assert!(
        auth.recover_password_with_browser_code(
            "admin",
            &recovery_code,
            "attacker-selected recovery password",
        )
        .is_err()
    );
    assert!(
        auth.authenticate_password("admin", "replacement password for admin")
            .is_ok()
    );
}

#[test]
fn reissuing_browser_recovery_code_invalidates_the_previous_code() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (old_code, _) = auth.issue_browser_recovery_code("admin").unwrap();
    let (new_code, _) = auth.issue_browser_recovery_code("admin").unwrap();
    assert_ne!(old_code, new_code);
    assert!(
        auth.recover_password_with_browser_code("admin", &old_code, "new correct horse battery")
            .is_err()
    );
    auth.recover_password_with_browser_code("admin", &new_code, "new correct horse battery")
        .unwrap();
}

#[test]
fn expired_browser_recovery_code_is_rejected_and_removed() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let (code, _) = auth.issue_browser_recovery_code("admin").unwrap();
    let code_hash = token_hash(&code).unwrap();
    let value = serde_json::to_string(&StoredBrowserRecoveryCode {
        user_id: auth.load_user_by_username("admin").unwrap().user.id,
        expires_at_unix: 0,
        claimed_by_session_hash: None,
    })
    .unwrap();
    auth.state
        .put(BROWSER_RECOVERY_CODES_NAMESPACE, &code_hash, &value)
        .unwrap();

    assert!(
        auth.recover_password_with_browser_code("admin", &code, "a new recovery password")
            .is_err()
    );
    assert!(
        auth.state
            .get(BROWSER_RECOVERY_CODES_NAMESPACE, &code_hash)
            .unwrap()
            .is_none(),
        "expired recovery credentials should be deleted, not retained by a rolled-back transaction"
    );
    assert!(
        auth.authenticate_password("admin", "correct horse battery staple")
            .is_ok()
    );
    assert!(
        auth.authenticate_password("admin", "a new recovery password")
            .is_err()
    );
}

#[test]
fn issuing_a_session_purges_expired_records_and_bounds_active_sessions() {
    let state = StateStore::open(":memory:").unwrap();
    let auth = AuthService::new(state.clone());
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    state
        .put(
            SESSIONS_NAMESPACE,
            "expired",
            &serde_json::to_string(&StoredSession {
                user_id: administrator.id,
                expires_at_unix: now_unix().unwrap().saturating_sub(1),
                csrf_token: "expired".into(),
            })
            .unwrap(),
        )
        .unwrap();
    for index in 0..MAX_ACTIVE_SESSIONS {
        state
            .put(
                SESSIONS_NAMESPACE,
                &format!("active-{index:05}"),
                &serde_json::to_string(&StoredSession {
                    user_id: administrator.id,
                    expires_at_unix: now_unix().unwrap()
                        + SESSION_LIFETIME.as_secs()
                        + index as u64,
                    csrf_token: format!("csrf-{index}"),
                })
                .unwrap(),
            )
            .unwrap();
    }
    auth.issue_session(&administrator).unwrap();
    let sessions = state.list(SESSIONS_NAMESPACE).unwrap();
    assert_eq!(sessions.len(), MAX_ACTIVE_SESSIONS);
    assert!(!sessions.iter().any(|(key, _)| key == "expired"));
}

#[test]
fn stale_password_verification_cannot_issue_a_session_after_password_change() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let verified = auth
        .verify_password_record("admin", "correct horse battery staple")
        .unwrap();

    auth.update_user(
        "admin",
        UserUpdate {
            password: Some("a replacement password value".into()),
            ..UserUpdate::default()
        },
    )
    .unwrap();

    assert!(
        auth.issue_session_with_expected_password_hash(
            &verified.user,
            Some(&verified.password_hash)
        )
        .is_err()
    );
    assert!(auth.state.list(SESSIONS_NAMESPACE).unwrap().is_empty());
    assert!(
        auth.authenticate_password("admin", "correct horse battery staple")
            .is_err()
    );
    assert!(
        auth.authenticate_password("admin", "a replacement password value")
            .is_ok()
    );
}

#[test]
fn group_membership_is_reflected_in_new_sessions() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    auth.create_user("alice", "Alice", "correct horse battery staple", false)
        .unwrap();
    auth.create_group("family", "Family").unwrap();
    auth.set_group_membership("alice", "family", true).unwrap();
    let session = auth
        .authenticate_password("alice", "correct horse battery staple")
        .unwrap();
    assert!(session.subject.groups.contains("family"));
}

#[test]
fn display_name_edits_keep_stable_ids_memberships_and_sessions() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let user = auth
        .create_user("alice", "Alice", "correct horse battery staple", false)
        .unwrap();
    let group = auth.create_group("family", "Family").unwrap();
    auth.set_group_membership("alice", "family", true).unwrap();
    let session = auth
        .authenticate_password("alice", "correct horse battery staple")
        .unwrap();

    let updated_user = auth
        .update_user(
            "alice",
            UserUpdate {
                display_name: Some("  Alice Example  ".into()),
                ..UserUpdate::default()
            },
        )
        .unwrap();
    assert_eq!(updated_user.id, user.id);
    assert_eq!(updated_user.username, "alice");
    assert_eq!(updated_user.display_name, "Alice Example");
    assert_eq!(updated_user.groups, BTreeSet::from(["family".into()]));
    assert!(auth.authenticate_session(&session.token).is_ok());

    let updated_group = auth.update_group("family", "  Household  ").unwrap();
    assert_eq!(updated_group.name, group.name);
    assert_eq!(updated_group.display_name, "Household");
    let groups = auth.list_groups().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].name, "family");
    assert_eq!(groups[0].display_name, "Household");
    assert_eq!(
        auth.authenticate_session(&session.token).unwrap().groups,
        BTreeSet::from(["family".into()])
    );

    let too_long = "x".repeat(129);
    assert!(normalize_display_name(&"🙂".repeat(128)).is_ok());
    assert!(normalize_display_name(&"🙂".repeat(129)).is_err());
    for invalid in ["", "  ", "bad\nlabel", too_long.as_str()] {
        assert!(auth.update_group("family", invalid).is_err());
        assert!(
            auth.update_user(
                "alice",
                UserUpdate {
                    display_name: Some(invalid.into()),
                    ..UserUpdate::default()
                }
            )
            .is_err()
        );
    }
    assert_eq!(auth.list_groups().unwrap()[0].display_name, "Household");
    assert_eq!(
        auth.list_users()
            .unwrap()
            .into_iter()
            .find(|candidate| candidate.username == "alice")
            .unwrap()
            .display_name,
        "Alice Example"
    );
}

#[test]
fn existing_sessions_resolve_current_group_membership() {
    let auth = service();
    auth.create_user("alice", "Alice", "correct horse battery staple", false)
        .unwrap();
    auth.create_group("family", "Family").unwrap();
    let session = auth
        .authenticate_password("alice", "correct horse battery staple")
        .unwrap();
    assert!(
        !auth
            .authenticate_session(&session.token)
            .unwrap()
            .groups
            .contains("family")
    );

    auth.set_group_membership("alice", "family", true).unwrap();
    assert!(
        auth.authenticate_session(&session.token)
            .unwrap()
            .groups
            .contains("family")
    );

    auth.delete_group("family").unwrap();
    assert!(
        !auth
            .authenticate_session(&session.token)
            .unwrap()
            .groups
            .contains("family")
    );
}

#[test]
fn deleting_a_group_atomically_removes_membership_from_users() {
    let auth = service();
    auth.create_group("family", "Family").unwrap();
    auth.create_user("alice", "Alice", "correct horse battery staple", false)
        .unwrap();
    auth.set_group_membership("alice", "family", true).unwrap();
    auth.delete_group("family").unwrap();
    assert!(auth.list_groups().unwrap().is_empty());
    let session = auth
        .authenticate_password("alice", "correct horse battery staple")
        .unwrap();
    assert!(!session.subject.groups.contains("family"));
    assert!(auth.delete_group("family").is_err());
}

#[test]
fn replacing_groups_rejects_unknown_groups_without_partial_changes() {
    let state = StateStore::open(":memory:").unwrap();
    let auth = AuthService::new(state);
    auth.create_group("family", "Family").unwrap();
    auth.create_user("alice", "Alice", "correct horse battery staple", false)
        .unwrap();
    auth.set_group_membership("alice", "family", true).unwrap();
    let groups = BTreeSet::from(["family".into(), "missing".into()]);
    assert!(auth.set_user_groups("alice", groups).is_err());
    let session = auth
        .authenticate_password("alice", "correct horse battery staple")
        .unwrap();
    assert_eq!(session.subject.groups, BTreeSet::from(["family".into()]));
}

#[test]
fn concurrent_membership_additions_preserve_both_groups() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    auth.create_group("family", "Family").unwrap();
    auth.create_group("media", "Media").unwrap();
    let user = auth
        .create_user("casey", "Casey", "correct horse battery staple", false)
        .unwrap();
    let barrier = Arc::new(Barrier::new(3));
    let workers = ["family", "media"].map(|group| {
        let auth = auth.clone();
        let barrier = Arc::clone(&barrier);
        let username = user.username.clone();
        std::thread::spawn(move || {
            barrier.wait();
            auth.set_group_membership(&username, group, true).unwrap();
        })
    });

    barrier.wait();
    for worker in workers {
        worker.join().unwrap();
    }

    let updated = auth
        .list_users()
        .unwrap()
        .into_iter()
        .find(|candidate| candidate.username == user.username)
        .unwrap();
    assert_eq!(
        updated.groups,
        BTreeSet::from(["family".into(), "media".into()])
    );
}

#[test]
fn host_filesystem_elevation_is_bound_to_its_browser_session_and_revoked_on_logout() {
    let auth = service();
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let first = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let second = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let elevation = auth
        .issue_host_access_token(administrator.id, &first.token)
        .unwrap();
    assert_eq!(
        auth.authenticate_host_access_token(&first.token, &elevation.token)
            .unwrap()
            .id,
        administrator.id
    );
    assert!(
        auth.authenticate_host_access_token(&second.token, &elevation.token)
            .is_err()
    );
    auth.revoke_session(&first.token).unwrap();
    assert!(
        auth.authenticate_host_access_token(&first.token, &elevation.token)
            .is_err()
    );
}

#[test]
fn host_access_authentication_checks_current_session_role_and_token_atomically() {
    let auth = service();
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let elevation = auth
        .issue_host_access_token(administrator.id, &session.token)
        .unwrap();
    let session_key = token_hash(&session.token).unwrap();
    let elevation_key = token_hash(&elevation.token).unwrap();
    let now = now_unix().unwrap();

    // Model logout committing after an earlier session read but before elevation lookup.
    // The atomic authenticator must see the missing session while the token still exists.
    auth.state
        .transaction(|transaction| {
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (SESSIONS_NAMESPACE, &session_key),
            )?;
            assert!(
                AuthService::authenticate_host_access_token_in_transaction(
                    transaction,
                    &session_key,
                    &elevation_key,
                    now,
                )?
                .is_none()
            );
            Ok(())
        })
        .unwrap();
    assert!(
        auth.state
            .get(HOST_ACCESS_TOKENS_NAMESPACE, &elevation_key)
            .unwrap()
            .is_some(),
        "a mismatched session must not delete another credential as a side effect"
    );

    // Reinstall the same session row and model an account demotion in the transaction
    // while leaving the elevation row present. Authentication must load the current role,
    // rather than trust a Subject loaded before the demotion committed.
    let stored_session = serde_json::to_string(&StoredSession {
        user_id: administrator.id,
        expires_at_unix: now + SESSION_LIFETIME.as_secs(),
        csrf_token: "test-session-csrf-token".into(),
    })
    .unwrap();
    auth.state
        .transaction(|transaction| {
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (SESSIONS_NAMESPACE, &session_key, stored_session),
            )?;
            let mut stored =
                AuthService::load_user_by_id_in_transaction(transaction, administrator.id)?;
            stored.user.roles.remove("administrator");
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (
                    USERS_NAMESPACE,
                    &stored.user.username,
                    serde_json::to_string(&stored)?,
                ),
            )?;
            assert!(
                AuthService::authenticate_host_access_token_in_transaction(
                    transaction,
                    &session_key,
                    &elevation_key,
                    now,
                )?
                .is_none()
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn elevation_cannot_be_issued_from_a_session_revoked_before_insert() {
    let auth = service();
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    auth.revoke_session(&session.token).unwrap();

    assert!(
        auth.issue_host_access_token(administrator.id, &session.token)
            .is_err()
    );
    assert!(
        auth.state
            .list(HOST_ACCESS_TOKENS_NAMESPACE)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn logout_revokes_session_and_elevation_even_with_corrupt_unrelated_elevation_row() {
    let auth = service();
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let elevation = auth
        .issue_host_access_token(administrator.id, &session.token)
        .unwrap();
    auth.state
        .put(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row", "not-json")
        .unwrap();

    auth.revoke_session(&session.token).unwrap();

    assert!(auth.authenticate_session(&session.token).is_err());
    assert!(
        auth.authenticate_host_access_token(&session.token, &elevation.token)
            .is_err()
    );
    assert!(
        auth.state
            .get(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row")
            .unwrap()
            .is_none()
    );
}

#[test]
fn host_access_token_issuance_cleans_corrupt_rows_without_blocking_step_up() {
    let auth = service();
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    auth.state
        .put(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row", "not-json")
        .unwrap();

    let elevation = auth
        .issue_host_access_token(administrator.id, &session.token)
        .unwrap();

    assert_eq!(
        auth.authenticate_host_access_token(&session.token, &elevation.token)
            .unwrap()
            .id,
        administrator.id
    );
    assert!(
        auth.state
            .get(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row")
            .unwrap()
            .is_none()
    );
}

#[test]
fn host_access_policy_bounds_lifetime_and_parses_required_second_factor() {
    let policy = HostAccessPolicy::from_values(Some("120"), Some("true")).unwrap();
    assert_eq!(policy.lifetime_seconds(), 120);
    assert_eq!(policy.second_factor(), SecondFactorRequirement::Required);
    assert!(HostAccessPolicy::from_values(Some("29"), None).is_err());
    assert!(HostAccessPolicy::from_values(Some("901"), None).is_err());
    assert!(HostAccessPolicy::from_values(Some("invalid"), None).is_err());
    assert!(HostAccessPolicy::from_values(None, Some("maybe")).is_err());
    assert_eq!(
        HostAccessPolicy::from_values(None, Some("false"))
            .unwrap()
            .second_factor(),
        SecondFactorRequirement::WhenAvailable
    );
}

#[test]
fn configured_host_access_lifetime_is_used_for_token_expiry() {
    let auth = service();
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let issued_at = now_unix().unwrap();
    let token = auth
        .issue_host_access_token_with_lifetime(administrator.id, &session.token, 90)
        .unwrap();
    let completed_at = now_unix().unwrap();
    assert!((issued_at + 90..=completed_at + 90).contains(&token.expires_at_unix));
}

#[test]
fn host_access_token_issuance_keeps_the_store_bounded() {
    let auth = service();
    let administrator = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();

    let mut issued = Vec::new();
    for _ in 0..(MAX_ACTIVE_HOST_ACCESS_TOKENS + 1) {
        issued.push(
            auth.issue_host_access_token(administrator.id, &session.token)
                .unwrap(),
        );
    }

    assert_eq!(
        auth.state.list(HOST_ACCESS_TOKENS_NAMESPACE).unwrap().len(),
        MAX_ACTIVE_HOST_ACCESS_TOKENS
    );
}

#[test]
fn host_filesystem_elevation_cannot_be_minted_by_a_non_administrator() {
    let auth = service();
    let user = auth
        .create_user("alice", "Alice", "correct horse battery staple", false)
        .unwrap();
    let session = auth
        .authenticate_password("alice", "correct horse battery staple")
        .unwrap();

    assert!(
        auth.issue_host_access_token(user.id, &session.token)
            .is_err()
    );
}

#[test]
fn external_group_namespaces_are_supported_without_relaxing_group_safety() {
    assert_eq!(
        normalize_group("oidc:authentik:family").unwrap(),
        "oidc:authentik:family"
    );
    for value in ["oidc:../admin", "oidc:group with space", "a"] {
        assert!(
            normalize_group(value).is_err(),
            "{value:?} must be rejected"
        );
    }
}

#[test]
fn verified_external_identity_is_stable_non_admin_and_refreshes_only_external_groups() {
    let auth = service();
    assert!(
        auth.external_identity_user("https://id.example", "user-123")
            .unwrap()
            .is_none()
    );
    let first = auth
        .authenticate_external_identity(
            "https://id.example",
            "user-123",
            Some("Alice"),
            BTreeSet::from(["oidc:authentik:family".into()]),
        )
        .unwrap();
    assert!(!first.subject.roles.contains("administrator"));
    assert!(first.subject.groups.contains("oidc:authentik:family"));
    let persisted = auth
        .external_identity_user("https://id.example", "user-123")
        .unwrap()
        .expect("external identity maps to a local account");
    assert_eq!(persisted.id, first.subject.id);
    assert!(persisted.groups.contains("oidc:authentik:family"));
    assert!(
        auth.authenticate_password(&first.subject.username, "correct horse battery staple")
            .is_err()
    );
    auth.create_group("local", "Local").unwrap();
    auth.create_group("other", "Other").unwrap();
    auth.set_group_membership(&first.subject.username, "local", true)
        .unwrap();
    let locally_updated = auth
        .set_user_groups(&first.subject.username, BTreeSet::from(["other".into()]))
        .unwrap();
    assert!(locally_updated.groups.contains("other"));
    assert!(!locally_updated.groups.contains("local"));
    assert!(locally_updated.groups.contains("oidc:authentik:family"));

    let refreshed = auth
        .authenticate_external_identity(
            "https://id.example",
            "user-123",
            Some("Alice Updated"),
            BTreeSet::from(["oidc:authentik:guests".into()]),
        )
        .unwrap();
    assert_eq!(refreshed.subject.id, first.subject.id);
    assert!(refreshed.subject.groups.contains("other"));
    assert!(refreshed.subject.groups.contains("oidc:authentik:guests"));
    assert!(!refreshed.subject.groups.contains("oidc:authentik:family"));

    auth.update_user(
        &first.subject.username,
        UserUpdate {
            display_name: None,
            enabled: Some(false),
            password: None,
            administrator: None,
        },
    )
    .unwrap();
    assert!(
        auth.authenticate_external_identity(
            "https://id.example",
            "user-123",
            Some("Alice"),
            BTreeSet::new(),
        )
        .is_err()
    );
}

#[test]
fn browser_sessions_require_the_session_bound_csrf_token() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    assert!(
        auth.authenticate_browser_session(&session.token, &session.csrf_token)
            .is_ok()
    );
    assert!(
        auth.authenticate_browser_session(&session.token, "not-the-session-token")
            .is_err()
    );
}

#[test]
fn account_creation_validates_names_and_prevents_duplicates() {
    let auth = service();
    assert!(
        auth.create_user("../admin", "Admin", "correct horse battery staple", false)
            .is_err()
    );
    assert!(
        auth.create_user("shortpass", "Short password", "too short", false)
            .is_err()
    );
    assert!(
        auth.create_user("longpass", "Long password", &"p".repeat(1025), false)
            .is_err()
    );
    auth.create_user("admin", "Admin", "correct horse battery staple", false)
        .unwrap();
    assert!(
        auth.authenticate_password("admin", &"p".repeat(1025))
            .is_err()
    );
    assert!(
        auth.create_user("ADMIN", "Admin", "correct horse battery staple", false)
            .is_err()
    );
    assert!(auth.create_group("family", "Family").is_ok());
    assert!(auth.create_group("family", "Family").is_err());
}

#[test]
fn password_changes_and_disabling_users_revoke_sessions() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let user = auth
        .create_user("alice", "Alice", "correct horse battery staple", false)
        .unwrap();
    let session = auth
        .authenticate_password("alice", "correct horse battery staple")
        .unwrap();
    auth.update_user(
        "alice",
        UserUpdate {
            display_name: None,
            enabled: None,
            password: Some("new correct horse battery staple".into()),
            administrator: None,
        },
    )
    .unwrap();
    assert!(auth.authenticate_session(&session.token).is_err());
    assert!(
        auth.authenticate_password("alice", "correct horse battery staple")
            .is_err()
    );
    let fresh = auth
        .authenticate_password("alice", "new correct horse battery staple")
        .unwrap();
    auth.update_user(
        "alice",
        UserUpdate {
            display_name: None,
            enabled: Some(false),
            password: None,
            administrator: None,
        },
    )
    .unwrap();
    assert_eq!(user.id, fresh.subject.id);
    assert!(auth.authenticate_session(&fresh.token).is_err());
}

#[test]
fn final_enabled_administrator_cannot_be_disabled_or_deleted() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    assert!(
        auth.update_user(
            "admin",
            UserUpdate {
                administrator: Some(false),
                ..UserUpdate::default()
            },
        )
        .is_err()
    );
    assert!(
        auth.update_user(
            "admin",
            UserUpdate {
                display_name: None,
                enabled: Some(false),
                password: None,
                administrator: None,
            },
        )
        .is_err()
    );
    assert!(auth.delete_user("admin").is_err());
    auth.create_user("second", "Second", "correct horse battery staple", true)
        .unwrap();
    assert!(
        auth.update_user(
            "admin",
            UserUpdate {
                display_name: None,
                enabled: Some(false),
                password: None,
                administrator: None,
            },
        )
        .is_ok()
    );
}

#[test]
fn deleting_an_administrator_atomically_revokes_its_sessions_and_tokens() {
    let auth = service();
    auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    auth.create_user("second", "Second", "correct horse battery staple", true)
        .unwrap();

    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let api_token = auth.issue_api_token(session.subject.id).unwrap();
    assert!(auth.authenticate_session(&session.token).is_ok());
    assert!(auth.authenticate_api_token(&api_token.token).is_ok());

    auth.delete_user("admin").unwrap();

    assert!(auth.authenticate_session(&session.token).is_err());
    assert!(auth.authenticate_api_token(&api_token.token).is_err());
    assert!(auth.user_by_username("admin").is_err());
    assert!(auth.user_by_username("second").is_ok());
}
