use super::*;

#[test]
fn builder_service_bind_is_loopback_only() {
    for address in ["127.0.0.1:9444", "127.42.0.7:9444", "[::1]:9444"] {
        validate_builder_bind(address.parse().unwrap()).unwrap();
    }

    for address in [
        "0.0.0.0:9444",
        "192.0.2.10:9444",
        "[::]:9444",
        "[2001:db8::10]:9444",
    ] {
        let error = validate_builder_bind(address.parse().unwrap()).unwrap_err();
        assert!(error.to_string().contains("loopback address"));
    }
}

#[test]
fn builder_work_cleanup_removes_read_only_registry_payloads() {
    let root = std::env::temp_dir().join(format!("corec-builder-work-cleanup-{}", Uuid::new_v4()));
    let work = root.join("work");
    let payload = work.join("registry-closure/plugin/1.0.0/payloads");
    fs::create_dir_all(&payload).unwrap();
    fs::write(payload.join("plugin.wasm"), b"verified payload").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&payload, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(
            payload.join("plugin.wasm"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(payload.parent().unwrap(), fs::Permissions::from_mode(0o555)).unwrap();
    }

    remove_builder_work_tree(&work).unwrap();
    assert!(!work.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn base_import_recovers_only_known_staging_and_never_replaces_a_final_path() {
    let root = std::env::temp_dir().join(format!("corec-builder-base-import-{}", Uuid::new_v4()));
    let source = root.join("hash-verified-base");
    let cache = root.join("cache");
    fs::create_dir_all(source.join("bin")).unwrap();
    fs::create_dir(&cache).unwrap();
    fs::write(source.join("bin/homekhelperd"), b"signed daemon payload").unwrap();

    let signing_key = SigningKey::from_bytes(&[31; 32]);
    let generation_id = build(&source, &signing_key, false).unwrap();
    let interrupted = cache.join(format!(
        "{BASE_IMPORT_STAGING_PREFIX}{generation_id}-{}",
        Uuid::new_v4()
    ));
    fs::create_dir(&interrupted).unwrap();
    fs::write(interrupted.join("partial"), b"incomplete copy").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&interrupted, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(
            interrupted.join("partial"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
    }
    let unrelated = cache.join(format!("{BASE_IMPORT_STAGING_PREFIX}not-a-uuid"));
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("keep"), b"not ours to remove").unwrap();

    import_base(&source, &cache, generation_id).unwrap();

    assert!(!interrupted.exists());
    assert_eq!(
        fs::read(unrelated.join("keep")).unwrap(),
        b"not ours to remove"
    );
    let destination = cache.join(generation_id.to_string());
    assert_eq!(
        fs::read(destination.join("bin/homekhelperd")).unwrap(),
        b"signed daemon payload"
    );
    assert_eq!(
        verify_generation_contents(&destination, false)
            .unwrap()
            .unsigned
            .id,
        generation_id
    );
    import_base(&source, &cache, generation_id).unwrap();

    let excessive_staging = (0..=MAX_INTERRUPTED_BASE_IMPORTS)
        .map(|_| {
            cache.join(format!(
                "{BASE_IMPORT_STAGING_PREFIX}{generation_id}-{}",
                Uuid::new_v4()
            ))
        })
        .collect::<Vec<_>>();
    for staging in &excessive_staging {
        fs::create_dir(staging).unwrap();
    }
    assert!(import_base(&source, &cache, generation_id).is_err());
    assert!(excessive_staging.iter().all(|staging| staging.exists()));
    for staging in excessive_staging {
        fs::remove_dir(staging).unwrap();
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(destination.join("operator-marker"), b"preserve final path").unwrap();
    assert!(import_base(&source, &cache, generation_id).is_err());
    assert_eq!(
        fs::read(destination.join("operator-marker")).unwrap(),
        b"preserve final path"
    );
}

#[test]
fn protocol_request_bootstrap_base_is_resolved_and_targets_are_valid() {
    let id = Uuid::new_v4();
    let valid = InstallRequest {
        format_version: INSTALL_PROTOCOL_VERSION,
        request_id: id,
        plugin_id: "example.notify".into(),
        version_requirement: "^1.0".into(),
        base_generation_id: Some(Uuid::new_v4()),
        catalog_sha256: "a".repeat(64),
        target_os: std::env::consts::OS.into(),
        target_arch: std::env::consts::ARCH.into(),
    };
    validate_install_request(&valid).unwrap();
    let mut no_base = valid.clone();
    no_base.base_generation_id = None;
    validate_install_request(&no_base).unwrap();
    assert!(resolve_install_base_generation_id(&no_base, None).is_err());
    let bootstrap = Uuid::new_v4();
    assert_eq!(
        resolve_install_base_generation_id(&no_base, Some(bootstrap)).unwrap(),
        bootstrap
    );
    let mut wrong_target = valid.clone();
    wrong_target.target_arch = "foreign-target".into();
    assert!(validate_install_request(&wrong_target).is_err());
    let mut old_protocol = valid.clone();
    old_protocol.format_version = 1;
    assert!(validate_install_request(&old_protocol).is_err());
    assert!(serde_json::from_str::<InstallRequest>(
        r#"{"format_version":1,"request_id":"00000000-0000-0000-0000-000000000001","plugin_id":"example.notify","version_requirement":"*","base_generation_id":null,"target_os":"linux","target_arch":"x86_64","command":"bad"}"#
    ).is_err());
}

#[test]
fn builder_protocol_versions_dispatch_to_their_declared_operations() {
    assert_eq!(INSTALL_PROTOCOL_VERSION, 3);
    assert_eq!(REMOVE_PROTOCOL_VERSION, 4);
    assert_eq!(
        builder_request_operation(u64::from(INSTALL_PROTOCOL_VERSION)).unwrap(),
        BuilderRequestOperation::Install
    );
    assert_eq!(
        builder_request_operation(u64::from(REMOVE_PROTOCOL_VERSION)).unwrap(),
        BuilderRequestOperation::Remove
    );
    assert!(builder_request_operation(2).is_err());
}

#[test]
fn builder_attestation_binds_manifest_and_every_output_file() {
    let generation_id = Uuid::new_v4();
    let manifest = serde_json::json!({
        "id": generation_id,
        "target_os": std::env::consts::OS,
        "target_arch": std::env::consts::ARCH,
        "source_digest": "a".repeat(64),
    });
    let files = vec![
        GenerationFile {
            path: "generation.json".into(),
            contents: serde_json::to_vec(&manifest).unwrap(),
        },
        GenerationFile {
            path: "web/index.html".into(),
            contents: b"hello".to_vec(),
        },
    ];
    let attestation = build_attestation(
        &files,
        std::env::consts::OS,
        std::env::consts::ARCH,
        generation_id,
        None,
    )
    .unwrap();
    assert_eq!(attestation.source_digest, "a".repeat(64));
    assert_eq!(attestation.generation_id, generation_id);
    assert_eq!(attestation.output_sha256.len(), files.len());
    assert_eq!(attestation.format_version, 2);
    assert_eq!(
        attestation.inputs.cargo_lock_sha256,
        hex(&Sha256::digest(include_bytes!("../../../../Cargo.lock")))
    );
    assert_eq!(
        attestation.inputs.rust_toolchain_sha256,
        hex(&Sha256::digest(include_bytes!(
            "../../../../rust-toolchain.toml"
        )))
    );
    assert_eq!(
        attestation.inputs.builder_host,
        env!("HOMEKHELPER_BUILDER_HOST")
    );
    assert_eq!(
        attestation.inputs.build_profile,
        env!("HOMEKHELPER_BUILD_PROFILE")
    );
    assert_eq!(attestation.inputs.corec_sha256.len(), 64);
    assert_eq!(
        attestation.output_sha256["web/index.html"],
        hex(&Sha256::digest(b"hello"))
    );
    assert!(!attestation.toolchain.rust_toolchain.is_empty());
    assert!(!attestation.toolchain.rustc.is_empty());
    assert!(!attestation.toolchain.cargo.is_empty());
}

#[test]
fn running_corec_input_digest_is_stable_and_sha256_sized() {
    let first = current_executable_sha256().unwrap();
    let second = current_executable_sha256().unwrap();
    assert_eq!(first, second);
    assert!(valid_sha256(&first));
}

#[test]
fn removal_requires_the_exact_v4_contract() {
    let request = RemoveRequest {
        format_version: REMOVE_PROTOCOL_VERSION,
        operation: "remove_plugin".into(),
        request_id: Uuid::new_v4(),
        plugin_id: "example.notify".into(),
        base_generation_id: Uuid::new_v4(),
        target_os: std::env::consts::OS.into(),
        target_arch: std::env::consts::ARCH.into(),
    };
    validate_remove_request(&request).unwrap();
    let mut wrong_version = request.clone();
    wrong_version.format_version = 1;
    assert!(validate_remove_request(&wrong_version).is_err());
    let mut wrong_operation = request;
    wrong_operation.operation = "install_plugin".into();
    assert!(validate_remove_request(&wrong_operation).is_err());
}

#[tokio::test]
async fn request_authentication_and_capacity_gate_precede_payload_validation() {
    let state_dir = std::env::temp_dir().join(format!("corec-builder-auth-{}", Uuid::new_v4()));
    fs::create_dir(&state_dir).unwrap();
    let state = BuilderState {
        config: BuilderConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 9444)),
            base_cache: state_dir.clone(),
            state_directory: state_dir.clone(),
            auth_token_file: state_dir.join("auth.token"),
            bootstrap_base_generation_id: None,
            registry_url: "https://registry.invalid/index.json".into(),
            registry_ca_certificate: None,
        },
        gate: Arc::new(Semaphore::new(1)),
        auth_token: Arc::from(TEST_BUILDER_TOKEN.as_bytes()),
    };
    let occupied = Arc::clone(&state.gate).try_acquire_owned().unwrap();
    let unauthorized = handle_request(State(state.clone()), HeaderMap::new(), Bytes::new()).await;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let mut valid = HeaderMap::new();
    valid.insert(
        header::AUTHORIZATION,
        format!("Bearer {TEST_BUILDER_TOKEN}").parse().unwrap(),
    );
    let busy = handle_request(State(state.clone()), valid, Bytes::new()).await;
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(occupied);
    let mut valid = HeaderMap::new();
    valid.insert(
        header::AUTHORIZATION,
        format!("Bearer {TEST_BUILDER_TOKEN}").parse().unwrap(),
    );
    let accepted = handle_request(State(state), valid, Bytes::from_static(b"{}")).await;
    assert_eq!(accepted.status(), StatusCode::UNPROCESSABLE_ENTITY);
    fs::remove_dir_all(state_dir).unwrap();
}

#[tokio::test]
async fn health_endpoint_reports_cache_headroom_without_private_values() {
    let state_dir = std::env::temp_dir().join(format!("corec-builder-health-{}", Uuid::new_v4()));
    fs::create_dir(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let database = rusqlite::Connection::open(state_dir.join("requests.sqlite3")).unwrap();
    database
        .execute_batch(
            "CREATE TABLE builder_cache_stats (
                 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                 response_count INTEGER NOT NULL CHECK(response_count >= 0),
                 response_bytes INTEGER NOT NULL CHECK(response_bytes >= 0)
             );
             INSERT INTO builder_cache_stats VALUES (1, 0, 0);",
        )
        .unwrap();
    drop(database);
    let state = BuilderState {
        config: BuilderConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 9444)),
            base_cache: state_dir.clone(),
            state_directory: state_dir.clone(),
            auth_token_file: state_dir.join("private.token"),
            bootstrap_base_generation_id: None,
            registry_url: "https://registry.invalid/index.json".into(),
            registry_ca_certificate: None,
        },
        gate: Arc::new(Semaphore::new(1)),
        auth_token: Arc::from(TEST_BUILDER_TOKEN.as_bytes()),
    };

    let ready = builder_health(State(state.clone())).await;
    assert_eq!(ready.status(), StatusCode::OK);
    let body = ready.into_body();
    let ready: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["cache_entries"], 0);
    assert!(ready["state_available_bytes"].as_u64().is_some());
    assert_eq!(
        ready["minimum_state_headroom_bytes"],
        MINIMUM_STATE_HEADROOM_BYTES
    );
    assert!(!body.contains(state_dir.to_string_lossy().as_ref()));
    assert!(!body.contains(TEST_BUILDER_TOKEN));

    let database = rusqlite::Connection::open(state_dir.join("requests.sqlite3")).unwrap();
    database
        .execute(
            "UPDATE builder_cache_stats SET response_count = ?1 WHERE singleton = 1",
            [CACHE_ENTRY_LIMIT - 8],
        )
        .unwrap();
    drop(database);
    let near_limit = builder_health(State(state.clone())).await;
    assert_eq!(near_limit.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(near_limit.body()).unwrap()["status"],
        "near_limit"
    );

    let database = rusqlite::Connection::open(state_dir.join("requests.sqlite3")).unwrap();
    database
        .execute(
            "UPDATE builder_cache_stats SET response_count = ?1 WHERE singleton = 1",
            [CACHE_ENTRY_LIMIT],
        )
        .unwrap();
    drop(database);
    let full = builder_health(State(state)).await;
    assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(full.body()).unwrap()["status"],
        "full"
    );
    fs::remove_dir_all(state_dir).unwrap();
}

#[test]
fn builder_health_fails_closed_when_state_filesystem_has_low_headroom() {
    assert_eq!(
        builder_health_status(
            0,
            CACHE_BYTE_LIMIT,
            MINIMUM_STATE_HEADROOM_BYTES.saturating_sub(1),
        ),
        "low_disk"
    );
    assert_eq!(
        builder_health_status(0, CACHE_BYTE_LIMIT, MINIMUM_STATE_HEADROOM_BYTES),
        "ready"
    );
    assert_eq!(
        builder_health_status(
            CACHE_ENTRY_LIMIT,
            0,
            MINIMUM_STATE_HEADROOM_BYTES.saturating_sub(1),
        ),
        "full"
    );
}

#[test]
fn bundle_digest_matches_the_daemon_field_length_framing() {
    let files = vec![
        EncodedFile {
            path: "z.txt".into(),
            data_base64: BASE64.encode(b"z"),
        },
        EncodedFile {
            path: "a.txt".into(),
            data_base64: BASE64.encode(b"ab"),
        },
    ];
    let actual = bundle_digest(&files).unwrap();
    let mut hasher = Sha256::new();
    for (path, data) in [("a.txt", b"ab".as_slice()), ("z.txt", b"z".as_slice())] {
        hasher.update((path.len() as u64).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update((data.len() as u64).to_be_bytes());
        hasher.update(data);
    }
    assert_eq!(actual, hex(&hasher.finalize()));
}

#[test]
fn durable_request_cache_replays_exact_bytes_and_rejects_id_reuse() {
    let state = std::env::temp_dir().join(format!("corec-builder-cache-{}", Uuid::new_v4()));
    fs::create_dir(&state).unwrap();
    let database = rusqlite::Connection::open(state.join("requests.sqlite3")).unwrap();
    database
        .execute_batch(
            "CREATE TABLE builder_responses (
                 operation TEXT NOT NULL,
                 request_id TEXT NOT NULL,
                 request_sha256 TEXT NOT NULL,
                 response_json BLOB NOT NULL,
                 PRIMARY KEY(operation, request_id)
             );
             CREATE TABLE builder_cache_stats (
                 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                 response_count INTEGER NOT NULL CHECK(response_count >= 0),
                 response_bytes INTEGER NOT NULL CHECK(response_bytes >= 0)
             );
             INSERT INTO builder_cache_stats VALUES (1, 0, 0);",
        )
        .unwrap();
    drop(database);

    let request_id = Uuid::new_v4();
    let response = b"{\"signed\":true}".to_vec();
    assert_eq!(
        persist_idempotent_response(&state, "install", request_id, "same", response.clone())
            .unwrap(),
        response
    );
    let database = rusqlite::Connection::open(state.join("requests.sqlite3")).unwrap();
    let counters: (i64, i64) = database
        .query_row(
            "SELECT response_count, response_bytes FROM builder_cache_stats WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(counters, (1, response.len() as i64));
    drop(database);
    assert_eq!(
        load_cached_response(
            &BuilderState {
                config: BuilderConfig {
                    bind: SocketAddr::from(([127, 0, 0, 1], 9444)),
                    base_cache: state.clone(),
                    state_directory: state.clone(),
                    auth_token_file: state.join("auth.token"),
                    bootstrap_base_generation_id: None,
                    registry_url: "https://registry.invalid/index.json".into(),
                    registry_ca_certificate: None,
                },
                gate: Arc::new(Semaphore::new(1)),
                auth_token: Arc::from(TEST_BUILDER_TOKEN.as_bytes()),
            },
            "install",
            request_id,
            "same"
        )
        .unwrap(),
        Some(response.clone())
    );
    assert!(
        persist_idempotent_response(
            &state,
            "install",
            request_id,
            "different",
            b"other".to_vec()
        )
        .is_err()
    );
    assert!(
        persist_idempotent_response(
            &state,
            "remove_plugin",
            request_id,
            "different",
            b"other".to_vec()
        )
        .is_ok()
    );
    let database = rusqlite::Connection::open(state.join("requests.sqlite3")).unwrap();
    database
        .execute(
            "UPDATE builder_cache_stats SET response_count = ?1 WHERE singleton = 1",
            [CACHE_ENTRY_LIMIT],
        )
        .unwrap();
    drop(database);
    let cache_full = ensure_builder_response_cache_capacity(&state).unwrap_err();
    assert!(matches!(
        cache_full.downcast_ref::<BuilderCapacityError>(),
        Some(BuilderCapacityError::ResponseCacheFull)
    ));
    assert_eq!(
        cached_response_before_capacity_check(Some(response.clone()), || {
            ensure_builder_response_cache_capacity(&state)
        })
        .unwrap(),
        Some(response)
    );
    fs::remove_dir_all(state).unwrap();
}

#[test]
fn cached_builder_response_does_not_require_free_build_headroom() {
    let cached_response = b"{\"signed\":true}".to_vec();
    let mut capacity_check_called = false;
    let replay = cached_response_before_capacity_check(Some(cached_response.clone()), || {
        capacity_check_called = true;
        Err(BuilderCapacityError::Insufficient.into())
    })
    .unwrap();

    assert_eq!(replay, Some(cached_response));
    assert!(!capacity_check_called);

    let error = cached_response_before_capacity_check(None, || {
        Err(BuilderCapacityError::Insufficient.into())
    })
    .unwrap_err();
    assert!(error.downcast_ref::<BuilderCapacityError>().is_some());
}

#[test]
fn base_generation_payloads_are_restored_byte_for_byte_before_resigning() {
    let root = std::env::temp_dir().join(format!("corec-builder-preserve-{}", Uuid::new_v4()));
    let base = root.join("base");
    let output = root.join("output");
    fs::create_dir_all(base.join("bin")).unwrap();
    fs::create_dir_all(base.join("web")).unwrap();
    fs::create_dir_all(base.join("plugins/payloads")).unwrap();
    fs::write(base.join("generation.json"), b"old manifest").unwrap();
    fs::write(base.join("bin/homekhelperd"), b"daemon bytes").unwrap();
    fs::write(base.join("web/index.html"), b"web bytes").unwrap();
    fs::write(base.join("plugins/payloads/keep.wasm"), b"plugin bytes").unwrap();
    let source = ExternalPluginSource {
        format_version: INSTALL_PROTOCOL_VERSION,
        plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
        id: "example.keep".into(),
        name: "Keep".into(),
        version: "1.0.0".into(),
        kind: ExternalPluginKind::Wasm,
        payload: PathBuf::from("plugins/payloads/keep.wasm"),
        source_repository: "example-owner/example-plugin".into(),
        source_commit: "a".repeat(40),
        source_manifest_path: "plugin.json".into(),
        source_payload_path: "plugin.wasm".into(),
        source_release_tag: "v1.0.0".into(),
        source_release_asset: "plugin.wasm".into(),
        source_manifest_sha256: Some("b".repeat(64)),
        source_payload_sha256: Some("c".repeat(64)),
        export: Some("run".into()),
        invocation_abi_version: None,
        input_schema: None,
        capabilities: Vec::new(),
        fuel: None,
        max_memory_bytes: None,
        authorization_requirements: Vec::new(),
        operations: Vec::new(),
        dependencies: BTreeMap::new(),
        ui: Vec::new(),
    };
    let original_manifest = serde_json::to_vec(&source).unwrap();
    fs::write(base.join("plugins/example.keep.json"), &original_manifest).unwrap();
    fs::create_dir(&output).unwrap();
    copy_directory_contents_without_links(&base, &output).unwrap();
    fs::write(output.join("generation.json"), b"new manifest").unwrap();
    fs::write(output.join("bin/homekhelperd"), b"wrong daemon bytes").unwrap();
    fs::write(output.join("web/index.html"), b"wrong web bytes").unwrap();
    fs::write(
        output.join("plugins/example.keep.json"),
        serde_json::to_vec_pretty(&source).unwrap(),
    )
    .unwrap();

    restore_unchanged_base_payloads(
        &base,
        &output,
        &std::collections::BTreeSet::new(),
        &std::collections::BTreeSet::new(),
    )
    .unwrap();

    assert_eq!(
        fs::read(output.join("generation.json")).unwrap(),
        b"new manifest"
    );
    assert_eq!(
        fs::read(output.join("bin/homekhelperd")).unwrap(),
        b"daemon bytes"
    );
    assert_eq!(
        fs::read(output.join("web/index.html")).unwrap(),
        b"web bytes"
    );
    assert_eq!(
        fs::read(output.join("plugins/example.keep.json")).unwrap(),
        original_manifest
    );
    assert_eq!(
        fs::read(output.join("plugins/payloads/keep.wasm")).unwrap(),
        b"plugin bytes"
    );
    fs::remove_dir_all(root).unwrap();
}
