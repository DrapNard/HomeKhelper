use super::*;

#[test]
fn secret_verification_compares_without_exposing_values() {
    assert!(secret_values_match(b"matching secret", b"matching secret"));
    assert!(!secret_values_match(
        b"matching secret",
        b"different secret"
    ));
    assert!(!secret_values_match(b"short", b"longer"));

    let parsed = Cli::try_parse_from([
        "homectl",
        "secret",
        "verify",
        "integration",
        "probe",
        "--state-path",
        "/tmp/homekhelper-test/homekhelper.db",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        Command::Secret {
            command: SecretCommand::Verify { .. }
        }
    ));
}

#[test]
fn recovery_reset_requires_an_explicit_acknowledgement_flag() {
    let parsed = Cli::try_parse_from([
        "homectl",
        "recovery",
        "reset-password",
        "administrator",
        "--i-understand-this-resets-local-access",
    ])
    .unwrap();
    let Command::Recovery {
        command:
            RecoveryCommand::ResetPassword {
                username,
                state_path,
                i_understand_this_resets_local_access,
            },
    } = parsed.command
    else {
        panic!("expected recovery reset-password command")
    };
    assert_eq!(username, "administrator");
    assert_eq!(
        state_path,
        PathBuf::from("/var/lib/homekhelper/homekhelper.db")
    );

    assert!(i_understand_this_resets_local_access);
}

#[test]
fn passkey_recovery_requires_an_explicit_acknowledgement_flag() {
    let parsed = Cli::try_parse_from([
        "homectl",
        "recovery",
        "reset-passkeys",
        "administrator",
        "--i-understand-this-removes-all-passkeys",
    ])
    .unwrap();
    let Command::Recovery {
        command:
            RecoveryCommand::ResetPasskeys {
                username,
                i_understand_this_removes_all_passkeys,
                ..
            },
    } = parsed.command
    else {
        panic!("expected recovery reset-passkeys command")
    };
    assert_eq!(username, "administrator");
    assert!(i_understand_this_removes_all_passkeys);
    assert!(require_passkey_recovery_ack(i_understand_this_removes_all_passkeys).is_ok());
    let parsed =
        Cli::try_parse_from(["homectl", "recovery", "reset-passkeys", "administrator"]).unwrap();
    let Command::Recovery {
        command:
            RecoveryCommand::ResetPasskeys {
                i_understand_this_removes_all_passkeys,
                ..
            },
    } = parsed.command
    else {
        panic!("expected recovery reset-passkeys command")
    };
    assert!(!i_understand_this_removes_all_passkeys);
    assert!(require_passkey_recovery_ack(i_understand_this_removes_all_passkeys).is_err());
}

#[test]
fn passkey_recovery_revokes_sessions_api_tokens_and_elevation_before_clearing_keys() {
    let state = StateStore::open(":memory:").unwrap();
    let auth = AuthService::new(state.clone());
    let user = auth
        .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
        .unwrap();
    let session = auth
        .authenticate_password("admin", "correct horse battery staple")
        .unwrap();
    let api_token = auth.issue_api_token(user.id).unwrap();
    let elevation = auth
        .issue_host_access_token(user.id, &session.token)
        .unwrap();
    let other = auth
        .create_user("another", "Another", "another password long enough", false)
        .unwrap();
    let passkeys = PasskeyService::new(
        state.clone(),
        "home.example",
        "https://home.example",
        "HomeKhelper",
    )
    .unwrap();
    passkeys
        .begin_registration(user.id, "admin", "Administrator")
        .unwrap();
    passkeys
        .begin_registration(other.id, "another", "Another")
        .unwrap();

    assert_eq!(
        reset_passkeys_for_recovery(&auth, &state, "ADMIN").unwrap(),
        0
    );
    assert!(auth.authenticate_session(&session.token).is_err());
    assert!(auth.authenticate_api_token(&api_token.token).is_err());
    assert!(
        auth.authenticate_host_access_token(&session.token, &elevation.token)
            .is_err()
    );
    assert_eq!(state.list("webauthn.registration").unwrap().len(), 1);
}

#[test]
fn secret_recovery_import_rejects_a_vault_the_detected_tpm_backend_would_ignore() {
    assert!(ensure_recovery_import_backend_compatible(false, false).is_ok());
    assert!(ensure_recovery_import_backend_compatible(false, true).is_err());
    assert!(ensure_recovery_import_backend_compatible(true, true).is_ok());
    let error = ensure_recovery_import_backend_compatible(true, false).unwrap_err();
    assert!(error.to_string().contains("daemon would not read"));
    assert!(error.to_string().contains("--tpm-wrapped"));
}

#[test]
fn encrypted_vault_recovery_commands_require_explicit_package_paths() {
    let export = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-export",
        "/backup/hk-recovery",
        "--state-path",
        "/var/lib/homekhelper/homekhelper.db",
    ])
    .unwrap();
    let Command::Secret {
        command:
            SecretCommand::RecoveryExport {
                package,
                state_path,
                i_understand_this_exports_all_secrets,
            },
    } = export.command
    else {
        panic!("expected secret recovery-export command")
    };
    assert_eq!(package, PathBuf::from("/backup/hk-recovery"));
    assert_eq!(
        state_path,
        PathBuf::from("/var/lib/homekhelper/homekhelper.db")
    );
    assert!(!i_understand_this_exports_all_secrets);
    assert!(require_secret_export_ack(i_understand_this_exports_all_secrets).is_err());

    let acknowledged_export = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-export",
        "/backup/hk-recovery",
        "--i-understand-this-exports-all-secrets",
    ])
    .unwrap();
    let Command::Secret {
        command:
            SecretCommand::RecoveryExport {
                i_understand_this_exports_all_secrets,
                ..
            },
    } = acknowledged_export.command
    else {
        panic!("expected acknowledged secret recovery export")
    };
    assert!(i_understand_this_exports_all_secrets);
    assert!(require_secret_export_ack(i_understand_this_exports_all_secrets).is_ok());

    let verify = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-verify",
        "/backup/hk-recovery",
    ])
    .unwrap();
    let Command::Secret {
        command: SecretCommand::RecoveryVerify { package },
    } = verify.command
    else {
        panic!("expected secret recovery-verify command")
    };
    assert_eq!(package, PathBuf::from("/backup/hk-recovery"));

    let rotation = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-rotate",
        "/backup/old-package",
        "/backup/new-package",
    ])
    .unwrap();
    let Command::Secret {
        command:
            SecretCommand::RecoveryRotate {
                package,
                replacement_package,
            },
    } = rotation.command
    else {
        panic!("expected secret recovery-rotate command")
    };
    assert_eq!(package, PathBuf::from("/backup/old-package"));
    assert_eq!(replacement_package, PathBuf::from("/backup/new-package"));

    let import = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-import",
        "/backup/hk-recovery",
        "--state-path",
        "/var/lib/homekhelper/homekhelper.db",
    ])
    .unwrap();
    let Command::Secret {
        command:
            SecretCommand::RecoveryImport {
                package,
                state_path,
                tpm_wrapped,
            },
    } = import.command
    else {
        panic!("expected secret recovery-import command")
    };
    assert_eq!(package, PathBuf::from("/backup/hk-recovery"));
    assert_eq!(
        state_path,
        PathBuf::from("/var/lib/homekhelper/homekhelper.db")
    );
    assert!(!tpm_wrapped);

    let tpm_import = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-import",
        "/backup/hk-recovery",
        "--state-path",
        "/var/lib/homekhelper/homekhelper.db",
        "--tpm-wrapped",
    ])
    .unwrap();
    assert!(matches!(
        tpm_import.command,
        Command::Secret {
            command: SecretCommand::RecoveryImport {
                tpm_wrapped: true,
                ..
            }
        }
    ));

    let live_rotation = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-key-rotate",
        "--state-path",
        "/var/lib/homekhelper/homekhelper.db",
    ])
    .unwrap();
    assert!(matches!(
        live_rotation.command,
        Command::Secret {
            command: SecretCommand::RecoveryKeyRotate { .. }
        }
    ));

    let tpm_rebind = Cli::try_parse_from([
        "homectl",
        "secret",
        "recovery-tpm-rebind",
        "--state-path",
        "/var/lib/homekhelper/homekhelper.db",
    ])
    .unwrap();
    assert!(matches!(
        tpm_rebind.command,
        Command::Secret {
            command: SecretCommand::RecoveryTpmRebind { .. }
        }
    ));
}

#[test]
fn recovery_keys_are_exactly_32_stdin_bytes() {
    assert_eq!(
        &*recovery_key_from_bytes(Zeroizing::new(vec![0x42; 32])).unwrap(),
        &[0x42; 32]
    );
    assert!(recovery_key_from_bytes(Zeroizing::new(vec![0x42; 31])).is_err());
    assert!(recovery_key_from_bytes(Zeroizing::new(vec![0x42; 33])).is_err());
    let (old, new) =
        recovery_key_pair_from_bytes(Zeroizing::new([vec![0x11; 32], vec![0x22; 32]].concat()))
            .unwrap();
    assert_eq!((&*old, &*new), (&[0x11; 32], &[0x22; 32]));
    assert!(recovery_key_pair_from_bytes(Zeroizing::new(vec![0; 63])).is_err());
    assert!(recovery_key_pair_from_bytes(Zeroizing::new(vec![0; 65])).is_err());
}

#[test]
fn secret_delete_requires_an_explicit_acknowledgement_flag() {
    let missing_ack =
        Cli::try_parse_from(["homectl", "secret", "delete", "backup.sftp", "test-key"]).unwrap();
    let Command::Secret {
        command:
            SecretCommand::Delete {
                i_understand_this_deletes_the_secret: false,
                ..
            },
    } = missing_ack.command
    else {
        panic!("expected secret delete without acknowledgement")
    };
    assert!(require_secret_delete_ack(false).is_err());

    let parsed = Cli::try_parse_from([
        "homectl",
        "secret",
        "delete",
        "backup.sftp",
        "test-key",
        "--state-path",
        "/var/lib/homekhelper/homekhelper.db",
        "--i-understand-this-deletes-the-secret",
    ])
    .unwrap();
    let Command::Secret {
        command:
            SecretCommand::Delete {
                namespace,
                key,
                state_path,
                i_understand_this_deletes_the_secret,
            },
    } = parsed.command
    else {
        panic!("expected secret delete command")
    };
    assert_eq!(namespace, "backup.sftp");
    assert_eq!(key, "test-key");
    assert_eq!(
        state_path,
        PathBuf::from("/var/lib/homekhelper/homekhelper.db")
    );
    assert!(i_understand_this_deletes_the_secret);
    assert!(require_secret_delete_ack(i_understand_this_deletes_the_secret).is_ok());
}

#[test]
fn browser_recovery_code_requires_an_explicit_acknowledgement_flag() {
    let parsed = Cli::try_parse_from([
        "homectl",
        "recovery",
        "issue-browser-code",
        "administrator",
        "--i-understand-this-issues-a-password-reset-code",
    ])
    .unwrap();
    let Command::Recovery {
        command:
            RecoveryCommand::IssueBrowserCode {
                username,
                state_path,
                i_understand_this_issues_a_password_reset_code,
            },
    } = parsed.command
    else {
        panic!("expected recovery issue-browser-code command")
    };
    assert_eq!(username, "administrator");
    assert_eq!(
        state_path,
        PathBuf::from("/var/lib/homekhelper/homekhelper.db")
    );
    assert!(i_understand_this_issues_a_password_reset_code);
}

#[test]
fn published_ports_are_parsed_without_forwarding_runtime_syntax() {
    assert_eq!(
        parse_published_port("8096:8096").unwrap(),
        serde_json::json!({"host_port":8096,"container_port":8096,"protocol":"tcp"})
    );
    assert_eq!(
        parse_published_port("5353:5353/udp").unwrap(),
        serde_json::json!({"host_port":5353,"container_port":5353,"protocol":"udp"})
    );
    for value in ["0:80", "80:0", "127.0.0.1:80:80", "80:80/tcp", "80;rm:80"] {
        assert!(parse_published_port(value).is_err(), "{value}");
    }
}

#[test]
fn managed_volumes_are_typed_and_never_accept_host_source_syntax() {
    assert_eq!(
        parse_managed_volume("app-data:/var/lib/app:ro").unwrap(),
        serde_json::json!({"name":"app-data","mount_path":"/var/lib/app","read_only":true})
    );
    assert_eq!(
        parse_managed_volume("app-data:/var/lib/app:ro;root=archive-btrfs;compression=zstd")
            .unwrap(),
        serde_json::json!({
            "name":"app-data",
            "mount_path":"/var/lib/app",
            "read_only":true,
            "storage_root":"archive-btrfs",
            "btrfs_compression":"zstd"
        })
    );
    assert_eq!(
        parse_managed_volume("app-data:/var/lib/app;uid=1000;gid=1000").unwrap(),
        serde_json::json!({
            "name":"app-data",
            "mount_path":"/var/lib/app",
            "read_only":false,
            "owner_uid":1000,
            "owner_gid":1000
        })
    );
    for value in [
        "/host:/container",
        "data:relative",
        "data:/",
        "data:/var/../etc",
        ".:/data",
        "..:/data",
        "homekhelper-copy-123e4567-e89b-42d3-a456-426614174000:/data",
        "data:/data;root=../outside",
        "data:/data;compression=invalid",
        "data:/data;root=fast;root=slow",
        "data:/data;uid=1000",
        "data:/data;uid=alice;gid=1000",
        "data:/data;unknown=value",
    ] {
        assert!(parse_managed_volume(value).is_err(), "{value}");
    }
}

#[test]
fn app_deploy_accepts_multiple_typed_networks() {
    let digest = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let parsed = Cli::try_parse_from([
        "homectl",
        "app",
        "deploy",
        "docker",
        "web",
        "Web",
        &digest,
        "https://web.example",
        "--network",
        "frontend",
        "--network",
        "backend",
    ])
    .unwrap();
    assert!(matches!(
        parsed.command,
        Command::App {
            command: AppCommand::Deploy { networks, .. }
        } if networks == ["frontend", "backend"]
    ));
}

#[test]
fn deployment_persists_a_stack_compatible_catalog_package() {
    let image = format!("registry.example/web@sha256:{}", "a".repeat(64));
    let entry = deployment_catalog_entry(
        &AppRuntime::AppleContainer,
        "web",
        "Web",
        &image,
        vec![serde_json::json!({
            "host_port": 8080,
            "container_port": 80,
            "protocol": "tcp",
        })],
        vec![serde_json::json!({
            "name": "data",
            "mount_path": "/var/lib/web",
            "read_only": false,
        })],
        &["private".into()],
    );
    assert_eq!(entry["runtime"], "apple_container");
    assert_eq!(entry["package"]["image"], image);
    assert_eq!(
        entry["package"]["deployment"]["networks"],
        serde_json::json!([{ "name": "private", "exposure": "internal" }])
    );
    assert_eq!(
        entry["package"]["deployment"]["volumes"][0]["mount_path"],
        "/var/lib/web"
    );
}

#[test]
fn stack_lifecycle_uses_only_known_runtime_plugin_ids() {
    assert_eq!(
        stack_runtime_plugin_id("docker").unwrap(),
        "containers.docker"
    );
    assert_eq!(
        stack_runtime_plugin_id("podman").unwrap(),
        "containers.podman"
    );
    assert_eq!(
        stack_runtime_plugin_id("apple_container").unwrap(),
        "containers.apple"
    );
    assert!(stack_runtime_plugin_id("shell").is_err());
    assert!(matches!(
        Cli::try_parse_from(["homectl", "app", "stack", "restart", "media"])
            .unwrap()
            .command,
        Command::App {
            command: AppCommand::Stack {
                command: StackCommand::Restart { id }
            }
        } if id == "media"
    ));
}

#[test]
fn stack_removal_only_accepts_the_stack_identifier() {
    assert!(matches!(
        Cli::try_parse_from(["homectl", "app", "stack", "remove", "media"])
            .unwrap()
            .command,
        Command::App {
            command: AppCommand::Stack {
                command: StackCommand::Remove { id }
            }
        } if id == "media"
    ));
}
