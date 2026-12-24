use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn test_tar_octal(field: &mut [u8], value: u64) {
    let encoded = format!("{value:0width$o}\0", width = field.len() - 1);
    field.copy_from_slice(encoded.as_bytes());
}

fn append_test_tar_entry(archive: &mut Vec<u8>, name: &str, kind: u8, data: &[u8]) {
    let mut header = [0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    test_tar_octal(&mut header[100..108], 0o755);
    test_tar_octal(&mut header[108..116], 0);
    test_tar_octal(&mut header[116..124], 0);
    test_tar_octal(&mut header[124..136], data.len() as u64);
    test_tar_octal(&mut header[136..148], 0);
    header[148..156].fill(b' ');
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar ");
    header[263..265].copy_from_slice(b" \0");
    let checksum = header.iter().map(|byte| u64::from(*byte)).sum::<u64>();
    let checksum_text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_text.as_bytes());
    archive.extend_from_slice(&header);
    archive.extend_from_slice(data);
    let padding = (512 - data.len() % 512) % 512;
    archive.resize(archive.len() + padding, 0);
}

fn finish_test_tar(archive: &mut Vec<u8>) {
    archive.resize(archive.len() + 1024, 0);
}

#[test]
fn install_only_triggers_github_verification_for_external_plugin_payloads() {
    let root = temp_dir("install-plugin-provenance-gate");
    fs::create_dir_all(root.join("plugins")).unwrap();
    assert!(!generation_has_plugin_manifests(&root).unwrap());

    fs::write(root.join("plugins/local.json"), b"{}").unwrap();
    assert!(generation_has_plugin_manifests(&root).unwrap());
    fs::remove_dir_all(root).unwrap();
}

fn plugin_source(id: &str, version: &str, dependencies: &[(&str, &str)]) -> ExternalPluginSource {
    ExternalPluginSource {
        format_version: 1,
        plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
        id: id.into(),
        name: id.into(),
        version: version.into(),
        kind: ExternalPluginKind::Wasm,
        payload: PathBuf::from("plugin.wasm"),
        source_repository: "example-owner/example-plugin".into(),
        source_commit: "a".repeat(40),
        source_manifest_path: "plugin.json".into(),
        source_payload_path: "plugin.wasm".into(),
        source_release_tag: "v1.2.3".into(),
        source_release_asset: "plugin.wasm".into(),
        source_manifest_sha256: None,
        source_payload_sha256: None,
        export: Some("run".into()),
        invocation_abi_version: None,
        input_schema: None,
        capabilities: vec![],
        fuel: None,
        max_memory_bytes: None,
        authorization_requirements: Vec::new(),
        operations: Vec::new(),
        dependencies: dependencies
            .iter()
            .map(|(id, requirement)| ((*id).into(), (*requirement).into()))
            .collect(),
        ui: Vec::new(),
    }
}

#[test]
fn offline_plugin_verification_binds_added_plugins_to_root_pinned_release_digest() {
    let payload = b"verified release asset bytes".to_vec();
    let mut source = plugin_source("demo.plugin", "1.2.3", &[]);
    source.source_manifest_sha256 = Some("a".repeat(64));
    source.source_payload_sha256 = Some(hex(&Sha256::digest(&payload)));
    let generation_manifest = serde_json::to_vec(&source).unwrap();
    let candidate = PluginGenerationSnapshot {
        manifest_path: "plugins/demo.plugin.json".into(),
        payload_path: source.payload.to_string_lossy().into_owned(),
        manifest_bytes: generation_manifest,
        payload_bytes: payload.clone(),
    };

    let mut package_source = source.clone();
    package_source.payload = PathBuf::from("packages/demo.plugin/1.2.3/payload");
    let package_manifest = serde_json::to_vec_pretty(&package_source).unwrap();
    let package = PluginRegistryPackage {
        id: source.id.clone(),
        version: source.version.clone(),
        manifest_path: "packages/demo.plugin/1.2.3/plugin.json".into(),
        manifest_sha256: hex(&Sha256::digest(&package_manifest)),
        payload_path: package_source.payload.to_string_lossy().into_owned(),
        payload_sha256: source.source_payload_sha256.clone().unwrap(),
        payload_size_bytes: payload.len() as u64,
        source_repository: source.source_repository.clone(),
        source_commit: source.source_commit.clone(),
        source_manifest_path: source.source_manifest_path.clone(),
        source_manifest_sha256: source.source_manifest_sha256.clone().unwrap(),
        source_payload_path: source.source_payload_path.clone(),
        source_release_tag: source.source_release_tag.clone(),
        source_release_asset: source.source_release_asset.clone(),
    };
    let catalog = PluginRegistryUnsigned {
        format_version: REGISTRY_FORMAT_VERSION,
        generated_at_unix: 1,
        expires_at_unix: u64::MAX,
        packages: vec![package],
    };
    assert!(verify_plugin_snapshot_against_catalog(&candidate, &catalog).is_ok());

    let mut tampered = candidate.clone();
    tampered.payload_bytes.push(b'!');
    assert!(verify_plugin_snapshot_against_catalog(&tampered, &catalog).is_err());
    let mut changed_source = source;
    changed_source.source_release_asset = "attacker.wasm".into();
    let tampered_manifest = serde_json::to_vec(&changed_source).unwrap();
    let tampered = PluginGenerationSnapshot {
        manifest_path: "plugins/demo.plugin.json".into(),
        payload_path: changed_source.payload.to_string_lossy().into_owned(),
        manifest_bytes: tampered_manifest,
        payload_bytes: payload,
    };
    assert!(verify_plugin_snapshot_against_catalog(&tampered, &catalog).is_err());
}

#[test]
fn single_package_selection_rejects_equal_precedence_build_metadata_versions() {
    let package = |version: &str| PluginRegistryPackage {
        id: "demo.plugin".into(),
        version: version.into(),
        manifest_path: format!("packages/demo.plugin/{version}/plugin.json"),
        manifest_sha256: "a".repeat(64),
        payload_path: format!("packages/demo.plugin/{version}/plugin.wasm"),
        payload_sha256: "b".repeat(64),
        payload_size_bytes: 8,
        source_repository: "example-owner/example-plugin".into(),
        source_commit: "a".repeat(40),
        source_manifest_path: "plugin.json".into(),
        source_manifest_sha256: "c".repeat(64),
        source_payload_path: "plugin.wasm".into(),
        source_release_tag: "v1.2.3".into(),
        source_release_asset: "plugin.wasm".into(),
    };
    let requirement = semver::VersionReq::parse("*").unwrap();
    let packages = vec![package("1.2.3+blue"), package("1.2.3+green")];

    let error = select_registry_package(&packages, "demo.plugin", &requirement)
        .err()
        .expect("equal-precedence versions must be rejected");
    assert!(
        error
            .to_string()
            .contains("ambiguous equal-precedence versions")
    );
}

#[test]
fn external_plugin_payload_stays_inside_its_manifest_directory() {
    let root = temp_dir("plugin-payload-confinement");
    let source = root.join("source");
    let outside = root.join("outside");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let manifest = source.join("plugin.json");
    fs::write(&manifest, b"{}").unwrap();
    fs::write(source.join("plugin.wasm"), b"payload").unwrap();
    fs::write(outside.join("secret.wasm"), b"outside").unwrap();

    assert_eq!(
        safe_plugin_payload(&manifest, Path::new("plugin.wasm")).unwrap(),
        fs::canonicalize(source.join("plugin.wasm")).unwrap()
    );
    assert!(safe_plugin_payload(&manifest, Path::new("../outside/secret.wasm")).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        symlink(&outside, source.join("linked-directory")).unwrap();
        symlink(outside.join("secret.wasm"), source.join("linked-file")).unwrap();
        assert!(safe_plugin_payload(&manifest, Path::new("linked-directory/secret.wasm")).is_err());
        assert!(safe_plugin_payload(&manifest, Path::new("linked-file")).is_err());
    }

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn github_release_asset_requires_exact_public_api_digest_and_download_identity() {
    let payload = b"verified wasm bytes";
    let digest = hex(&Sha256::digest(payload));
    let release = GithubReleaseMetadata {
        tag_name: "v1.2.3".into(),
        assets: vec![GithubReleaseAssetMetadata {
            name: "plugin.wasm".into(),
            digest: Some(format!("sha256:{digest}")),
            size: payload.len() as u64,
            browser_download_url:
                "https://github.com/example-owner/example-plugin/releases/download/v1.2.3/plugin.wasm"
                    .into(),
        }],
    };
    let (url, size) = github_release_asset_metadata(
        &release,
        "example-owner/example-plugin",
        "v1.2.3",
        "plugin.wasm",
        &digest,
    )
    .unwrap();
    assert_eq!(url.host_str(), Some("github.com"));
    assert_eq!(size, payload.len() as u64);

    assert!(
        github_release_asset_metadata(
            &release,
            "example-owner/example-plugin",
            "v1.2.3",
            "plugin.wasm",
            &"0".repeat(64),
        )
        .is_err()
    );

    let mut tampered_url = release;
    tampered_url.assets[0].browser_download_url = "https://attacker.example/plugin.wasm".into();
    assert!(
        github_release_asset_metadata(
            &tampered_url,
            "example-owner/example-plugin",
            "v1.2.3",
            "plugin.wasm",
            &digest,
        )
        .is_err()
    );
}

#[test]
fn plugin_catalog_metadata_is_unsigned_but_digest_bound() {
    let now = registry_now_unix().unwrap();
    let package = PluginRegistryPackage {
        id: "demo.plugin".into(),
        version: "1.2.3".into(),
        manifest_path: "packages/demo.plugin/1.2.3/plugin.json".into(),
        manifest_sha256: "a".repeat(64),
        payload_path: "packages/demo.plugin/1.2.3/payload".into(),
        payload_sha256: "b".repeat(64),
        payload_size_bytes: 8,
        source_repository: "DrapNard/HomeKhelper".into(),
        source_commit: "c".repeat(40),
        source_manifest_path: "plugin.json".into(),
        source_manifest_sha256: "d".repeat(64),
        source_payload_path: "plugin.wasm".into(),
        source_release_tag: "v1.2.3".into(),
        source_release_asset: "plugin.wasm".into(),
    };
    let catalog = PluginRegistryUnsigned {
        format_version: REGISTRY_FORMAT_VERSION,
        generated_at_unix: now,
        expires_at_unix: now + 3600,
        packages: vec![package],
    };
    let bytes = serde_json::to_vec(&catalog).unwrap();
    let verified = verify_plugin_catalog(&bytes, now).unwrap();
    assert_eq!(verified.packages.len(), 1);
    assert!(!String::from_utf8(bytes).unwrap().contains("signature"));
}
#[test]
fn native_v4_operation_contract_survives_manifest_roundtrip() {
    let mut source = plugin_source("demo.native", "1.0.0", &[]);
    source.kind = ExternalPluginKind::Native;
    source.payload = PathBuf::from("plugin.so");
    source.export = None;
    source.operations = vec![NativePluginOperationContract {
        operation: homekhelper_plugin_api::PluginOperation {
            id: "inspect".into(),
            title: "Inspect".into(),
            description: "Read app status".into(),
            kind: homekhelper_plugin_api::OperationKind::Query,
            capability: "app.view".into(),
            input_example: serde_json::json!({"app_id": "media"}),
        },
        host_capabilities: vec![homekhelper_plugin_api::NativePluginHostCapability::Log],
        primary_resource: Some(homekhelper_plugin_api::NativePluginResourceBinding {
            json_pointer: "/app_id".into(),
            resource_prefix: "app:".into(),
            action: "app.view".into(),
        }),
        authorization_requirements: Vec::new(),
    }];
    validate_publish_source(&source).unwrap();
    let bytes = serde_json::to_vec(&source).unwrap();
    let published: ExternalPluginSource = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(published.operations.len(), 1);
    assert_eq!(
        serde_json::to_value(&published.operations).unwrap(),
        serde_json::to_value(&source.operations).unwrap()
    );
    let mut mismatched = published;
    mismatched.operations[0]
        .primary_resource
        .as_mut()
        .unwrap()
        .action = "app.restart".into();
    assert!(validate_publish_source(&mismatched).is_err());
}
#[test]
fn plugin_manifests_select_only_supported_wasm_invocation_abis() {
    let mut manifest = plugin_source("demo.plugin", "1.2.3", &[]);
    assert!(validate_publish_source(&manifest).is_ok());
    manifest.invocation_abi_version = Some(2);
    assert!(validate_publish_source(&manifest).is_ok());
    manifest.authorization_requirements = vec![WasmPluginResourceBinding {
        json_pointer: "/share_id".into(),
        resource_prefix: "share:".into(),
        action: "share.connect".into(),
    }];
    assert!(validate_publish_source(&manifest).is_ok());
    manifest.authorization_requirements[0].json_pointer = "/bad~escape".into();
    assert!(validate_publish_source(&manifest).is_err());
    manifest.authorization_requirements[0].json_pointer = "/share_id".into();
    manifest
        .authorization_requirements
        .push(manifest.authorization_requirements[0].clone());
    assert!(validate_publish_source(&manifest).is_err());
    manifest.authorization_requirements.pop();
    let mut legacy_with_binding = manifest.clone();
    legacy_with_binding.invocation_abi_version = None;
    assert!(validate_publish_source(&legacy_with_binding).is_err());
    let mut native_with_binding = manifest.clone();
    native_with_binding.kind = ExternalPluginKind::Native;
    native_with_binding.export = None;
    native_with_binding.invocation_abi_version = None;
    native_with_binding.input_schema = None;
    native_with_binding.capabilities.clear();
    native_with_binding.fuel = None;
    native_with_binding.max_memory_bytes = None;
    assert!(validate_publish_source(&native_with_binding).is_err());
    manifest.input_schema = Some(serde_json::json!({
        "title": "Plugin Request",
        "type": "object",
        "additionalProperties": false,
        "required": ["name"],
        "properties": {"name": {"type": "string"}}
    }));
    assert!(validate_publish_source(&manifest).is_ok());
    manifest.invocation_abi_version = Some(3);
    manifest.export = Some("run-ui".into());
    assert!(validate_publish_source(&manifest).is_ok());
    manifest.invocation_abi_version = Some(4);
    assert!(validate_publish_source(&manifest).is_err());
    manifest.kind = ExternalPluginKind::Native;
    manifest.invocation_abi_version = None;
    assert!(validate_publish_source(&manifest).is_err());
}

#[test]
fn package_ui_is_bounded_data_and_rejects_unsafe_routes() {
    assert!(
        serde_json::from_value::<UiContribution>(serde_json::json!({
            "type": "page",
            "route": "/plugins/demo",
            "title": "Demo",
            "icon": "plug",
            "html": "<script>bad()</script>"
        }))
        .is_err()
    );

    let mut manifest = plugin_source("demo.plugin", "1.2.3", &[]);
    manifest.ui.push(UiContribution::WorkspacePage {
        workspace_id: "connectivity".into(),
        workspace_title: "Connectivity".into(),
        workspace_icon: "network".into(),
        route: "/plugins/demo.plugin".into(),
        title: "Demo panel".into(),
        icon: "plug".into(),
    });
    assert!(validate_publish_source(&manifest).is_ok());

    if let UiContribution::WorkspacePage { route, .. } = &mut manifest.ui[0] {
        *route = "//example.invalid/script".into();
    }
    assert!(validate_publish_source(&manifest).is_err());

    manifest.ui.clear();
    manifest.ui.resize_with(33, || UiContribution::Widget {
        id: "small".into(),
        title: "Small".into(),
        kind: "status".into(),
    });
    assert!(validate_publish_source(&manifest).is_err());
}

#[test]
fn typed_component_abi_requires_its_wit_export_and_component_payload() {
    let root = temp_dir("typed-component-abi");
    fs::create_dir_all(&root).unwrap();
    let payload = root.join("plugin.wasm");
    let mut manifest = plugin_source("typed.ui", "1.0.0", &[]);
    manifest.invocation_abi_version = Some(3);
    manifest.export = Some("run-ui".into());

    fs::write(&payload, b"\0asm\x0d\0\x01\0component").unwrap();
    assert!(validate_wasm_payload_abi(&manifest, &payload).is_ok());

    fs::write(&payload, b"\0asm\x01\0\0\0module").unwrap();
    assert!(validate_wasm_payload_abi(&manifest, &payload).is_err());

    manifest.export = Some("run".into());
    assert!(validate_wasm_payload_abi(&manifest, &payload).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn registry_publish_rejects_symlink_payload_and_invalid_expiry() {
    let root = temp_dir("plugin-registry-publish-invalid");
    let source_dir = root.join("source");
    fs::create_dir_all(&source_dir).unwrap();
    let manifest = ExternalPluginSource {
        payload: PathBuf::from("payload-link"),
        ..plugin_source("demo.plugin", "1.2.3", &[])
    };
    let manifest_path = source_dir.join("plugin.json");
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::write(source_dir.join("real.wasm"), b"\0asm\x01\0\0\0").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("real.wasm", source_dir.join("payload-link")).unwrap();

    let output = root.join("published");
    assert!(publish_plugin_registry(std::slice::from_ref(&manifest_path), &output, 3600).is_err());
    #[cfg(unix)]
    {
        fs::remove_file(source_dir.join("payload-link")).unwrap();
        fs::write(source_dir.join("payload-link"), b"\0asm\x01\0\0\0").unwrap();
    }
    assert!(publish_plugin_registry(&[manifest_path], &output, 0).is_err());
    assert!(!output.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn registry_publish_rejects_unsatisfied_plugin_dependencies() {
    let app = plugin_source("demo.app", "1.0.0", &[("demo.provider", ">=2.0.0, <3.0.0")]);
    let provider = plugin_source("demo.provider", "1.4.0", &[]);
    let mut registry = BTreeMap::new();
    registry.insert((app.id.clone(), app.version.clone()), app);
    registry.insert((provider.id.clone(), provider.version.clone()), provider);
    assert!(validate_registry_dependency_availability(&registry).is_err());
    let compatible = plugin_source("demo.provider", "2.1.0", &[]);
    registry.insert(
        (compatible.id.clone(), compatible.version.clone()),
        compatible,
    );
    assert!(validate_registry_dependency_availability(&registry).is_ok());
}
#[test]
fn registry_dependency_validation_finds_a_global_transitive_solution() {
    let mut app = plugin_source("demo.app", "1.0.0", &[]);
    app.dependencies.insert("demo.left".into(), "*".into());
    app.dependencies.insert("demo.right".into(), "*".into());
    let left_v2 = plugin_source("demo.left", "2.0.0", &[("demo.common", "^1.0")]);
    let left_v1 = plugin_source("demo.left", "1.0.0", &[("demo.common", "^2.0")]);
    let right = plugin_source("demo.right", "1.0.0", &[("demo.common", "^2.0")]);
    let common_v1 = plugin_source("demo.common", "1.5.0", &[]);
    let common_v2 = plugin_source("demo.common", "2.5.0", &[]);
    let mut registry = BTreeMap::new();
    for source in [app, left_v2, right.clone(), common_v1, common_v2.clone()] {
        registry.insert((source.id.clone(), source.version.clone()), source);
    }
    assert!(validate_registry_dependency_availability(&registry).is_err());
    registry.insert((left_v1.id.clone(), left_v1.version.clone()), left_v1);
    assert!(validate_registry_dependency_availability(&registry).is_ok());
}
#[test]
fn registry_validation_rejects_expired_snapshots_and_unsafe_urls_or_paths() {
    let now = 10_000;
    let package = PluginRegistryPackage {
        id: "example.plugin".into(),
        version: "1.0.0".into(),
        manifest_path: "plugins/example.json".into(),
        manifest_sha256: "a".repeat(64),
        payload_path: "plugins/example.wasm".into(),
        payload_sha256: "b".repeat(64),
        payload_size_bytes: 8,
        source_repository: "example-owner/example-plugin".into(),
        source_commit: "a".repeat(40),
        source_manifest_path: "plugin.json".into(),
        source_manifest_sha256: "c".repeat(64),
        source_payload_path: "plugin.wasm".into(),
        source_release_tag: "v1.2.3".into(),
        source_release_asset: "plugin.wasm".into(),
    };
    let registry = PluginRegistryUnsigned {
        format_version: REGISTRY_FORMAT_VERSION,
        generated_at_unix: now - 60,
        expires_at_unix: now - 1,
        packages: vec![package],
    };
    assert!(validate_registry_index(&registry, now).is_err());
    assert!(validate_registry_path("../escape").is_err());
    assert!(validate_registry_path("plugins/%2e%2e/escape").is_err());
    assert!(validate_registry_url("http://registry.example/index.json", true).is_err());
    assert!(validate_registry_url("http://127.0.0.1:9000/index.json", false).is_err());
    assert!(validate_registry_url("http://127.0.0.1:9000/index.json", true).is_ok());
}

#[test]
fn registry_fetch_cli_has_no_local_signing_key_input() {
    let cli = Cli::try_parse_from([
        "corec",
        "registry-fetch",
        "--index-url",
        "https://plugins.example.test/index.json",
        "--plugin",
        "demo.plugin",
        "--output",
        "package",
        "--registry-ca-certificate",
        "./test-ca.pem",
    ])
    .unwrap();
    let Command::RegistryFetch {
        registry_ca_certificate,
        ..
    } = cli.command
    else {
        panic!("expected registry-fetch command")
    };
    assert_eq!(
        registry_ca_certificate,
        Some(PathBuf::from("./test-ca.pem"))
    );
}

#[test]
fn build_cli_accepts_a_fetched_plugin_closure() {
    let cli = Cli::try_parse_from([
        "corec",
        "build",
        "--plugin-closure",
        "./dist/example-app-closure",
    ])
    .unwrap();
    let Command::Build {
        plugin_closures, ..
    } = cli.command
    else {
        panic!("expected build command")
    };
    assert_eq!(
        plugin_closures,
        [PathBuf::from("./dist/example-app-closure")]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn builder_keygen_creates_private_key_and_a_matching_public_key_without_overwrite() {
    use std::os::unix::fs::MetadataExt;

    let root = temp_dir("builder-keygen");
    fs::create_dir_all(&root).unwrap();
    let private = root.join("response.key");
    let public = root.join("response.pub");
    generate_builder_keypair(&private, &public).unwrap();

    let private_metadata = fs::metadata(&private).unwrap();
    assert_eq!(private_metadata.mode() & 0o777, 0o600);
    let private_bytes: [u8; 32] = fs::read(&private).unwrap().try_into().unwrap();
    let expected_public = SigningKey::from_bytes(&private_bytes)
        .verifying_key()
        .to_bytes();
    assert_eq!(fs::read(&public).unwrap(), expected_public);
    assert!(generate_builder_keypair(&private, &public).is_err());
    assert_eq!(fs::read(&public).unwrap(), expected_public);

    let exported = root.join("generation.pub");
    write_builder_public_key(&private, &exported).unwrap();
    assert_eq!(fs::read(exported).unwrap(), expected_public);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn registry_fetch_closure_cli_has_no_local_signing_key_input() {
    let cli = Cli::try_parse_from([
        "corec",
        "registry-fetch-closure",
        "--index-url",
        "https://plugins.example.test/index.json",
        "--plugin",
        "demo.app",
        "--version",
        "^2.0",
        "--output",
        "closure",
        "--registry-ca-certificate",
        "./test-ca.pem",
    ])
    .unwrap();
    let Command::RegistryFetchClosure {
        plugin,
        version,
        registry_ca_certificate,
        ..
    } = cli.command
    else {
        panic!("expected registry-fetch-closure command")
    };
    assert_eq!(plugin, "demo.app");
    assert_eq!(version, "^2.0");
    assert_eq!(
        registry_ca_certificate,
        Some(PathBuf::from("./test-ca.pem"))
    );
}

#[test]
fn builder_cli_is_explicitly_configured_and_exposes_base_import() {
    let cli = Cli::try_parse_from([
        "corec",
        "builder-serve",
        "--bind",
        "127.0.0.1:9444",
        "--base-cache",
        "/var/cache/homekhelper-builder/bases",
        "--state-directory",
        "/var/lib/homekhelper-builder",
        "--auth-token-file",
        "/etc/homekhelper-builder/auth.token",
        "--registry-url",
        "https://registry.example.test/index.json",
    ])
    .unwrap();
    let Command::BuilderServe {
        bind,
        base_cache,
        registry_url,
        ..
    } = cli.command
    else {
        panic!("expected builder-serve command")
    };
    assert_eq!(bind, "127.0.0.1:9444".parse().unwrap());
    assert_eq!(
        base_cache,
        PathBuf::from("/var/cache/homekhelper-builder/bases")
    );
    assert_eq!(registry_url, "https://registry.example.test/index.json");

    let import = Cli::try_parse_from([
        "corec",
        "builder-import-base",
        "generation",
        "--base-cache",
        "/var/cache/homekhelper-builder/bases",
    ])
    .unwrap();
    assert!(matches!(import.command, Command::BuilderImportBase { .. }));
}

#[test]
fn plugin_catalog_requires_pinned_public_github_source_identity() {
    let now = registry_now_unix().unwrap();
    let package = PluginRegistryPackage {
        id: "example.plugin".into(),
        version: "1.0.0".into(),
        manifest_path: "plugins/example.json".into(),
        manifest_sha256: "a".repeat(64),
        payload_path: "plugins/example.wasm".into(),
        payload_sha256: "b".repeat(64),
        payload_size_bytes: 8,
        source_repository: "example-owner/example-plugin".into(),
        source_commit: "a".repeat(40),
        source_manifest_path: "plugin.json".into(),
        source_manifest_sha256: "c".repeat(64),
        source_payload_path: "plugin.wasm".into(),
        source_release_tag: "v1.2.3".into(),
        source_release_asset: "plugin.wasm".into(),
    };
    let unsigned = PluginRegistryUnsigned {
        format_version: REGISTRY_FORMAT_VERSION,
        generated_at_unix: now,
        expires_at_unix: now + 600,
        packages: vec![package],
    };
    let catalog_bytes = serde_json::to_vec(&unsigned).unwrap();
    assert!(verify_plugin_catalog(&catalog_bytes, now).is_ok());

    let mut altered = unsigned;
    altered.packages[0].source_repository = "evil.example/plugin".into();
    assert!(verify_plugin_catalog(&serde_json::to_vec(&altered).unwrap(), now).is_err());

    let mut altered = verify_plugin_catalog(&catalog_bytes, now).unwrap();
    altered.packages[0].source_commit = "main".into();
    assert!(verify_plugin_catalog(&serde_json::to_vec(&altered).unwrap(), now).is_err());

    let mut altered = verify_plugin_catalog(&catalog_bytes, now).unwrap();
    altered.packages[0].payload_sha256 = "c".repeat(64);
    assert!(verify_plugin_catalog(&serde_json::to_vec(&altered).unwrap(), now).is_ok());
}

#[test]
fn plugin_dependency_resolution_checks_versions_cycles_and_load_order() {
    let sources = vec![
        (
            PathBuf::from("consumer.json"),
            plugin_source("consumer", "1.0.0", &[("provider", "^2.0")]),
        ),
        (
            PathBuf::from("provider.json"),
            plugin_source("provider", "2.3.0", &[]),
        ),
    ];
    assert_eq!(
        resolve_external_plugin_dependencies(&sources).unwrap(),
        vec![1, 0]
    );

    let independent = vec![
        (
            PathBuf::from("zeta.json"),
            plugin_source("zeta", "1.0.0", &[]),
        ),
        (
            PathBuf::from("alpha.json"),
            plugin_source("alpha", "1.0.0", &[]),
        ),
    ];
    let order = resolve_external_plugin_dependencies(&independent)
        .unwrap()
        .into_iter()
        .map(|index| independent[index].1.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(order, vec!["alpha", "zeta"]);

    let reversed = independent.iter().cloned().rev().collect::<Vec<_>>();
    let reversed_order = resolve_external_plugin_dependencies(&reversed)
        .unwrap()
        .into_iter()
        .map(|index| reversed[index].1.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(reversed_order, order);

    let duplicate = vec![
        (
            PathBuf::from("first.json"),
            plugin_source("duplicate", "1.0.0", &[]),
        ),
        (
            PathBuf::from("second.json"),
            plugin_source("duplicate", "2.0.0", &[]),
        ),
    ];
    assert!(resolve_external_plugin_dependencies(&duplicate).is_err());

    let missing = vec![(
        PathBuf::from("consumer.json"),
        plugin_source("consumer", "1.0.0", &[("missing", "^1")]),
    )];
    assert!(resolve_external_plugin_dependencies(&missing).is_err());

    let incompatible = vec![
        (
            PathBuf::from("consumer.json"),
            plugin_source("consumer", "1.0.0", &[("provider", "^3.0")]),
        ),
        (
            PathBuf::from("provider.json"),
            plugin_source("provider", "2.3.0", &[]),
        ),
    ];
    assert!(resolve_external_plugin_dependencies(&incompatible).is_err());

    let cyclic = vec![
        (
            PathBuf::from("a.json"),
            plugin_source("a", "1.0.0", &[("b", "*")]),
        ),
        (
            PathBuf::from("b.json"),
            plugin_source("b", "1.0.0", &[("a", "*")]),
        ),
    ];
    assert!(resolve_external_plugin_dependencies(&cyclic).is_err());
}

#[test]
fn registry_closure_graph_rejects_missing_conflicting_and_cyclic_dependencies() {
    let missing = BTreeMap::from([(
        "demo.app".to_owned(),
        plugin_source("demo.app", "1.0.0", &[("demo.lib", "^1.0")]),
    )]);
    assert!(validate_plugin_dependency_graph(&missing).is_err());

    let conflict = BTreeMap::from([
        (
            "demo.app".to_owned(),
            plugin_source("demo.app", "1.0.0", &[("demo.lib", "^2.0")]),
        ),
        (
            "demo.lib".to_owned(),
            plugin_source("demo.lib", "1.0.0", &[]),
        ),
    ]);
    assert!(validate_plugin_dependency_graph(&conflict).is_err());

    let cycle = BTreeMap::from([
        (
            "demo.app".to_owned(),
            plugin_source("demo.app", "1.0.0", &[("demo.lib", "^1.0")]),
        ),
        (
            "demo.lib".to_owned(),
            plugin_source("demo.lib", "1.0.0", &[("demo.app", "^1.0")]),
        ),
    ]);
    assert!(validate_plugin_dependency_graph(&cycle).is_err());
}

#[test]
fn generation_health_urls_are_loopback_only() {
    assert!(loopback_health_url("http://127.0.0.1:9080/api/v1/health").is_ok());
    assert!(loopback_health_url("http://[::1]:9080/api/v1/health").is_ok());
    assert!(loopback_health_url("https://127.0.0.1/api/v1/health").is_err());
    assert!(loopback_health_url("http://localhost/api/v1/health").is_err());
    assert!(loopback_health_url("http://127.0.0.1/api/v1/other").is_err());
}

#[cfg(unix)]
#[test]
fn generation_copy_creates_owned_inode_and_rejects_link_sources() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let directory = temp_dir("new-inode");
    fs::create_dir(&directory).unwrap();
    let source = directory.join("source");
    let destination = directory.join("destination");
    fs::write(&source, b"payload").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    // SAFETY: geteuid takes no arguments. A root test deliberately simulates a builder UID.
    let caller = unsafe { libc::geteuid() };
    if caller == 0 {
        std::os::unix::fs::chown(&source, Some(1), None).unwrap();
    }
    copy_regular_payload(&source, &destination).unwrap();
    let copied = fs::metadata(&destination).unwrap();
    assert_eq!(copied.uid(), caller);
    assert_ne!(copied.ino(), fs::metadata(&source).unwrap().ino());
    assert_eq!(copied.mode() & 0o777, 0o755);
    assert_eq!(fs::read(&destination).unwrap(), b"payload");
    assert!(copy_regular_payload(&source, &destination).is_err());
    let link = directory.join("link");
    symlink(&source, &link).unwrap();
    assert!(copy_regular_payload(&link, &directory.join("symbolic-copy")).is_err());
    fs::remove_file(&link).unwrap();
    fs::hard_link(&source, &link).unwrap();
    assert!(copy_regular_payload(&source, &directory.join("hard-copy")).is_err());
    fs::remove_dir_all(directory).unwrap();
}

#[cfg(unix)]
#[test]
fn private_state_backup_restores_owner_mode_and_removes_new_sidecars() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = temp_dir("backup-state");
    let state = parent.join("state");
    let generations = parent.join("generations");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir(&generations).unwrap();
    fs::set_permissions(&generations, fs::Permissions::from_mode(0o700)).unwrap();
    let db = state.join("state.db");
    fs::write(&db, b"original").unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o640)).unwrap();
    let original = fs::metadata(&db).unwrap();
    let backup = backup_state(&state, &db, &generations).unwrap();
    assert_eq!(
        fs::metadata(&backup.directory).unwrap().mode() & 0o777,
        0o700
    );
    fs::write(&db, b"changed").unwrap();
    fs::write(state.join("state.db-wal"), b"new-wal").unwrap();
    fs::write(state.join("state.db-shm"), b"new-shm").unwrap();
    restore_state(&backup, &db).unwrap();
    assert_eq!(fs::read(&db).unwrap(), b"original");
    let restored = fs::metadata(&db).unwrap();
    assert_eq!(
        (restored.uid(), restored.gid(), restored.mode() & 0o777),
        (original.uid(), original.gid(), 0o640)
    );
    assert!(!state.join("state.db-wal").exists());
    assert!(!state.join("state.db-shm").exists());
    fs::remove_dir_all(parent).unwrap();
}

#[cfg(unix)]
#[test]
fn backup_refuses_symbolic_database_and_hard_links() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let parent = temp_dir("backup-symlink");
    let state = parent.join("state");
    let generations = parent.join("generations");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir(&generations).unwrap();
    fs::set_permissions(&generations, fs::Permissions::from_mode(0o700)).unwrap();
    let secret = parent.join("secret");
    fs::write(&secret, b"secret").unwrap();
    let db = state.join("state.db");
    symlink(&secret, &db).unwrap();
    assert!(backup_state(&state, &db, &generations).is_err());
    fs::remove_file(&db).unwrap();
    fs::hard_link(&secret, &db).unwrap();
    assert!(backup_state(&state, &db, &generations).is_err());
    assert_eq!(fs::read_dir(&generations).unwrap().count(), 0);
    fs::remove_dir_all(parent).unwrap();
}

#[test]
fn linux_generation_health_gate_requires_an_ok_status_and_bounded_json() {
    let healthy = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 15\r\n\r\n{\"status\":\"ok\"}";
    assert!(validate_generation_health_response(healthy).is_ok());

    let unavailable =
        b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{\"status\":\"unavailable\"}";
    assert!(validate_generation_health_response(unavailable).is_err());

    let http_error = b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: application/json\r\n\r\n{\"status\":\"ok\"}";
    assert!(validate_generation_health_response(http_error).is_err());

    let malformed = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\nnot-json";
    assert!(validate_generation_health_response(malformed).is_err());

    let mut oversized = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    oversized.resize(MAX_GENERATION_HEALTH_RESPONSE_BYTES + 1, b' ');
    assert!(validate_generation_health_response(&oversized).is_err());
}

#[test]
fn launchd_activation_accepts_only_the_reviewed_service_boundary() {
    assert!(
        validate_launchd_activation_config(
            "org.homekhelper.daemon",
            Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist"),
            "http://127.0.0.1:9080/api/v1/health",
        )
        .is_ok()
    );
    assert!(
        validate_launchd_activation_config(
            "other.service",
            Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist"),
            "http://127.0.0.1:9080/api/v1/health",
        )
        .is_err()
    );
    assert!(
        validate_launchd_activation_config(
            "org.homekhelper.daemon",
            Path::new("/tmp/unreviewed.plist"),
            "http://127.0.0.1:9080/api/v1/health",
        )
        .is_err()
    );
    assert!(
        validate_launchd_activation_config(
            "org.homekhelper.daemon",
            Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist"),
            "https://example.invalid/api/v1/health",
        )
        .is_err()
    );
}

#[test]
fn pointer_only_activation_requires_an_explicit_acknowledgement() {
    assert!(require_unsafe_pointer_switch(false, true).is_err());
    assert!(require_unsafe_pointer_switch(true, false).is_err());
    assert!(require_unsafe_pointer_switch(true, true).is_ok());
}

#[derive(Default)]
struct TestActivationHooks {
    events: Vec<String>,
    fail_snapshot: bool,
    fail_journal: bool,
    fail_migrations: bool,
    fail_health: bool,
    fail_recovery_health: bool,
}

impl ActivationHooks for TestActivationHooks {
    type Snapshot = &'static str;

    fn persist_activation_intent(
        &mut self,
        _: &Path,
        target: Uuid,
        _: Option<Uuid>,
        _: Option<Uuid>,
    ) -> Result<()> {
        self.events.push(format!("intent:{target}"));
        Ok(())
    }

    fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
        self.events.push(format!("snapshot:{current:?}"));
        if self.fail_snapshot {
            bail!("snapshot failed")
        }
        Ok(Some("managed-state"))
    }

    fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
        self.events.push(format!("migrate:{generation}"));
        if self.fail_migrations {
            bail!("migration failed")
        }
        Ok(())
    }

    fn restart(&mut self, generation: Option<Uuid>) -> Result<()> {
        self.events.push(format!("restart:{generation:?}"));
        Ok(())
    }

    fn health_check(&mut self, generation: Uuid) -> Result<()> {
        self.events.push(format!("health:{generation}"));
        if self.fail_health {
            bail!("health check failed")
        }
        Ok(())
    }

    fn recovery_health_check(&mut self, generation: Option<Uuid>) -> Result<()> {
        self.events.push(format!("recovery-health:{generation:?}"));
        if self.fail_recovery_health {
            bail!("recovery health check failed")
        }
        Ok(())
    }

    fn persist_activation_journal(
        &mut self,
        _: &Path,
        target: Uuid,
        _: Option<Uuid>,
        _: Option<Uuid>,
        _: &Self::Snapshot,
    ) -> Result<()> {
        self.events.push(format!("journal:{target}"));
        if self.fail_journal {
            bail!("activation snapshot journal failed")
        }
        Ok(())
    }

    fn clear_activation_journal(&mut self, _: &Path) -> Result<()> {
        self.events.push("journal-clear".to_owned());
        Ok(())
    }

    fn restore_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()> {
        self.events.push(format!("restore:{snapshot}"));
        Ok(())
    }

    fn commit_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()> {
        self.events.push(format!("commit:{snapshot}"));
        Ok(())
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("homekhelper-corec-{label}-{nonce}"))
}

#[test]
fn core_release_manifest_accepts_only_bound_linux_core_payloads() {
    let version = env!("CARGO_PKG_VERSION").to_owned();
    let manifest = CorePayloadReleaseManifest {
        format_version: 1,
        repository: HOMEKHELPER_RELEASE_REPOSITORY.to_owned(),
        tag: format!("v{version}"),
        version,
        target: "linux-x86_64".into(),
        commit: "a".repeat(40),
        payload_sha256: BTreeMap::from([
            ("bin/homekhelperd".into(), "b".repeat(64)),
            ("web/app.js".into(), "c".repeat(64)),
        ]),
    };
    assert!(
        validate_core_payload_manifest(
            &manifest,
            HOMEKHELPER_RELEASE_REPOSITORY,
            &manifest.tag,
            "linux-x86_64",
        )
        .is_ok()
    );

    let mut unsafe_path = manifest.clone();
    unsafe_path
        .payload_sha256
        .insert("web/../outside".into(), "d".repeat(64));
    assert!(
        validate_core_payload_manifest(
            &unsafe_path,
            HOMEKHELPER_RELEASE_REPOSITORY,
            &manifest.tag,
            "linux-x86_64",
        )
        .is_err()
    );
    assert!(
        validate_core_payload_manifest(&manifest, "attacker/fork", &manifest.tag, "linux-x86_64",)
            .is_err()
    );
}

#[test]
fn core_release_asset_digest_is_stream_bounded_and_exact() {
    let payload = b"release archive bytes";
    let digest = hex(&Sha256::digest(payload));
    let mut valid = BoundedAssetDigest::new(payload.len() as u64, &digest, 128).unwrap();
    valid.update(&payload[..7]).unwrap();
    valid.update(&payload[7..]).unwrap();
    assert!(valid.finish().is_ok());

    let mut wrong_digest =
        BoundedAssetDigest::new(payload.len() as u64, &"0".repeat(64), 128).unwrap();
    wrong_digest.update(payload).unwrap();
    assert!(wrong_digest.finish().is_err());

    let mut wrong_size = BoundedAssetDigest::new((payload.len() + 1) as u64, &digest, 128).unwrap();
    wrong_size.update(payload).unwrap();
    assert!(wrong_size.finish().is_err());

    let mut over_limit = BoundedAssetDigest::new(payload.len() as u64, &digest, 128).unwrap();
    assert!(over_limit.update(&vec![0; payload.len() + 1]).is_err());
}

#[test]
fn release_tar_extraction_accepts_regular_payloads_and_rejects_traversal_and_links() {
    let directory = temp_dir("core-release-tar");
    fs::create_dir_all(&directory).unwrap();
    let archive_path = directory.join("release.tar");
    let extraction = directory.join("extract");
    fs::create_dir(&extraction).unwrap();
    let package_name = "homekhelper-1.2.3-linux-x86_64";
    let mut archive = Vec::new();
    append_test_tar_entry(&mut archive, &format!("{package_name}/"), b'5', &[]);
    append_test_tar_entry(
        &mut archive,
        &format!("{package_name}/web/app.js"),
        b'0',
        b"safe payload",
    );
    finish_test_tar(&mut archive);
    fs::write(&archive_path, &archive).unwrap();
    let package =
        extract_verified_core_release_archive(&archive_path, &extraction, package_name).unwrap();
    assert_eq!(
        fs::read(package.join("web/app.js")).unwrap(),
        b"safe payload"
    );

    let bad_extraction = directory.join("bad-extract");
    fs::create_dir(&bad_extraction).unwrap();
    let mut traversal = Vec::new();
    append_test_tar_entry(&mut traversal, "../escape", b'0', b"bad");
    finish_test_tar(&mut traversal);
    fs::write(&archive_path, traversal).unwrap();
    assert!(
        extract_verified_core_release_archive(&archive_path, &bad_extraction, package_name)
            .is_err()
    );
    assert!(!directory.join("escape").exists());

    let mut linked = Vec::new();
    append_test_tar_entry(&mut linked, &format!("{package_name}/link"), b'2', &[]);
    finish_test_tar(&mut linked);
    fs::write(&archive_path, linked).unwrap();
    assert!(
        extract_verified_core_release_archive(&archive_path, &bad_extraction, package_name)
            .is_err()
    );
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn offline_core_release_verification_matches_release_and_preserves_non_core_payloads() {
    let root = temp_dir("core-release-root");
    let inputs = temp_dir("core-release-inputs");
    let base_web = inputs.join("base-web");
    let next_web = inputs.join("next-web");
    let base = inputs.join("base-generation");
    let next = inputs.join("next-generation");
    let snapshot_path = inputs.join("core-release.snapshot.json");
    fs::create_dir_all(&base_web).unwrap();
    fs::create_dir_all(&next_web).unwrap();
    fs::create_dir_all(&base).unwrap();
    fs::write(inputs.join("base-daemon"), b"base daemon").unwrap();
    fs::write(inputs.join("released-daemon"), b"released daemon").unwrap();
    fs::write(base_web.join("app.js"), b"base web").unwrap();
    fs::write(next_web.join("app.js"), b"released web").unwrap();
    assemble_generation_from(&inputs.join("base-daemon"), &base_web, &base, &[], &[]).unwrap();
    fs::create_dir(base.join("migrations")).unwrap();
    fs::write(base.join("migrations/keep.json"), b"unchanged migration").unwrap();
    let base_id = build_hash_only(&base, false).unwrap();
    install_generation(&root, &base).unwrap();
    write_pointer(&root, "current", base_id).unwrap();

    assemble_generation_from(&inputs.join("released-daemon"), &next_web, &next, &[], &[]).unwrap();
    fs::create_dir(next.join("migrations")).unwrap();
    fs::write(next.join("migrations/keep.json"), b"unchanged migration").unwrap();
    build_hash_only(&next, false).unwrap();

    let target = if std::env::consts::ARCH == "aarch64" {
        "linux-aarch64"
    } else {
        "linux-x86_64"
    };
    let mut payload_sha256 = BTreeMap::new();
    payload_sha256.insert(
        "bin/homekhelperd".into(),
        hex(&Sha256::digest(b"released daemon")),
    );
    payload_sha256.insert("web/app.js".into(), hex(&Sha256::digest(b"released web")));
    let manifest = CorePayloadReleaseManifest {
        format_version: 1,
        repository: HOMEKHELPER_RELEASE_REPOSITORY.to_owned(),
        tag: format!("v{}", env!("CARGO_PKG_VERSION")),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        target: target.to_owned(),
        commit: "a".repeat(40),
        payload_sha256,
    };
    let snapshot = RootCoreReleaseSnapshot {
        format_version: 1,
        repository: HOMEKHELPER_RELEASE_REPOSITORY.to_owned(),
        asset_name: format!("homekhelper-{}-{target}-core-payloads.json", manifest.tag),
        asset_sha256: hex(&Sha256::digest(serde_json::to_vec(&manifest).unwrap())),
        manifest,
    };
    fs::write(&snapshot_path, serde_json::to_vec(&snapshot).unwrap()).unwrap();

    assert!(verify_generation_against_core_release(&next, &root, &snapshot_path).is_ok());

    let mut tampered_snapshot = snapshot.clone();
    tampered_snapshot.asset_sha256 = "f".repeat(64);
    fs::write(
        &snapshot_path,
        serde_json::to_vec(&tampered_snapshot).unwrap(),
    )
    .unwrap();
    assert!(verify_generation_against_core_release(&next, &root, &snapshot_path).is_err());
    fs::write(&snapshot_path, serde_json::to_vec(&snapshot).unwrap()).unwrap();

    fs::write(next.join("migrations/keep.json"), b"unreleased change").unwrap();
    build_hash_only(&next, false).unwrap();
    assert!(verify_generation_against_core_release(&next, &root, &snapshot_path).is_err());

    fs::remove_dir_all(inputs).unwrap();
    remove_install_root(&root);
}

#[test]
fn prepared_core_release_candidate_replaces_only_root_pinned_core_payloads() {
    let target = if std::env::consts::ARCH == "aarch64" {
        "linux-aarch64"
    } else {
        "linux-x86_64"
    };
    let root = temp_dir("core-release-prepare-root");
    let inputs = temp_dir("core-release-prepare-inputs");
    let package_name = format!("homekhelper-{}-{target}", env!("CARGO_PKG_VERSION"));
    let package = inputs.join(&package_name);
    let current = inputs.join("current-generation");
    let output = inputs.join("candidate");
    let base_web = inputs.join("base-web");
    let snapshot_path = inputs.join("core-release.snapshot.json");
    fs::create_dir_all(package.join("artifacts")).unwrap();
    fs::create_dir_all(package.join("web")).unwrap();
    fs::create_dir_all(&base_web).unwrap();
    fs::create_dir_all(&current).unwrap();
    fs::write(inputs.join("base-daemon"), b"base daemon").unwrap();
    fs::write(package.join("artifacts/homekhelperd"), b"released daemon").unwrap();
    fs::write(package.join("web/app.js"), b"released web").unwrap();
    fs::write(base_web.join("app.js"), b"old web").unwrap();
    assemble_generation_from(&inputs.join("base-daemon"), &base_web, &current, &[], &[]).unwrap();
    fs::create_dir(current.join("plugins")).unwrap();
    fs::write(current.join("plugins/keep.wasm"), b"keep plugin").unwrap();
    fs::create_dir(current.join("migrations")).unwrap();
    fs::write(current.join("migrations/keep.json"), b"keep migration").unwrap();
    let current_id = build_hash_only(&current, false).unwrap();
    install_generation(&root, &current).unwrap();
    write_pointer(&root, "current", current_id).unwrap();

    let mut payload_sha256 = BTreeMap::new();
    payload_sha256.insert(
        "bin/homekhelperd".into(),
        hex(&Sha256::digest(b"released daemon")),
    );
    payload_sha256.insert("web/app.js".into(), hex(&Sha256::digest(b"released web")));
    let manifest = CorePayloadReleaseManifest {
        format_version: 1,
        repository: HOMEKHELPER_RELEASE_REPOSITORY.to_owned(),
        tag: format!("v{}", env!("CARGO_PKG_VERSION")),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        target: target.to_owned(),
        commit: "a".repeat(40),
        payload_sha256,
    };
    fs::write(
        package.join("CORE-PAYLOADS.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let release_metadata = format!(
        "format homekhelper-release-package-v1\nversion {}\ntarget {}\ncommit {}\ntag {}",
        manifest.version, manifest.target, manifest.commit, manifest.tag
    );
    fs::write(package.join("RELEASE-METADATA.txt"), release_metadata).unwrap();
    let snapshot = RootCoreReleaseSnapshot {
        format_version: 1,
        repository: HOMEKHELPER_RELEASE_REPOSITORY.to_owned(),
        asset_name: format!("homekhelper-{}-{target}-core-payloads.json", manifest.tag),
        asset_sha256: hex(&Sha256::digest(serde_json::to_vec(&manifest).unwrap())),
        manifest,
    };
    fs::write(&snapshot_path, serde_json::to_vec(&snapshot).unwrap()).unwrap();

    let candidate_id = prepare_core_release_candidate(
        &snapshot.manifest.tag,
        &snapshot.manifest.target,
        &package,
        &root,
        &snapshot_path,
        &output,
    )
    .unwrap();
    assert_eq!(verify_artifact(&output).unwrap(), candidate_id);
    assert_eq!(
        fs::read(output.join("plugins/keep.wasm")).unwrap(),
        b"keep plugin"
    );
    assert_eq!(
        fs::read(output.join("migrations/keep.json")).unwrap(),
        b"keep migration"
    );
    assert_eq!(
        fs::read(output.join("bin/homekhelperd")).unwrap(),
        b"released daemon"
    );
    assert_eq!(
        fs::read(output.join("web/app.js")).unwrap(),
        b"released web"
    );

    fs::write(package.join("web/app.js"), b"tampered web").unwrap();
    let rejected_output = inputs.join("rejected-candidate");
    assert!(
        prepare_core_release_candidate(
            &snapshot.manifest.tag,
            &snapshot.manifest.target,
            &package,
            &root,
            &snapshot_path,
            &rejected_output,
        )
        .is_err()
    );
    assert!(!rejected_output.exists());

    fs::remove_dir_all(inputs).unwrap();
    remove_install_root(&root);
}

#[test]
fn source_digest_is_path_aware_stable_and_ignores_generated_output() {
    let first = temp_dir("source-digest-first");
    let second = temp_dir("source-digest-second");
    fs::create_dir_all(first.join("crates/core/src")).unwrap();
    fs::create_dir_all(first.join("modules/apps/src")).unwrap();
    fs::create_dir_all(first.join("tools/__pycache__")).unwrap();
    fs::write(first.join("Cargo.toml"), b"workspace = true").unwrap();
    fs::write(first.join("crates/core/src/lib.rs"), b"pub fn core() {}\n").unwrap();
    fs::write(first.join("modules/apps/src/lib.rs"), b"pub fn apps() {}\n").unwrap();
    fs::write(
        first.join("tools/__pycache__/generated.pyc"),
        b"first bytecode",
    )
    .unwrap();

    fs::create_dir_all(first.join("target/debug")).unwrap();
    fs::write(first.join("target/debug/generated"), b"first build").unwrap();
    fs::write(first.join(".env"), b"local-secret=first").unwrap();
    let initial = source_tree_digest(&first).unwrap();
    fs::write(first.join("target/debug/generated"), b"second build").unwrap();
    fs::write(first.join(".env"), b"local-secret=second").unwrap();
    fs::write(
        first.join("tools/__pycache__/generated.pyc"),
        b"second bytecode",
    )
    .unwrap();
    assert_eq!(initial, source_tree_digest(&first).unwrap());

    fs::create_dir_all(second.join("modules/apps/src")).unwrap();
    fs::create_dir_all(second.join("crates/core/src")).unwrap();
    fs::write(
        second.join("modules/apps/src/lib.rs"),
        b"pub fn apps() {}\n",
    )
    .unwrap();
    fs::write(second.join("Cargo.toml"), b"workspace = true").unwrap();
    fs::write(second.join("crates/core/src/lib.rs"), b"pub fn core() {}\n").unwrap();
    assert_eq!(initial, source_tree_digest(&second).unwrap());

    fs::write(
        second.join("crates/core/src/lib.rs"),
        b"pub fn changed() {}\n",
    )
    .unwrap();
    assert_ne!(initial, source_tree_digest(&second).unwrap());
    fs::remove_dir_all(first).unwrap();
    fs::remove_dir_all(second).unwrap();
}

#[test]
fn generation_source_identity_is_embedded_as_a_sha256_digest() {
    assert!(valid_digest(&source_digest().unwrap()));
}

#[cfg(unix)]
#[test]
fn source_digest_refuses_symlinks_that_escape_the_tree() {
    let root = temp_dir("source-digest-symlink");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("source.rs"), b"source").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", root.join("external.rs")).unwrap();
    assert!(source_tree_digest(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn source_digest_rejects_non_utf8_paths_inside_included_source_directories() {
    use std::os::unix::ffi::OsStringExt;

    let root = temp_dir("source-digest-non-utf8");
    fs::create_dir_all(root.join("crates/core")).unwrap();
    fs::write(root.join("Cargo.toml"), b"workspace = true").unwrap();
    let invalid_name = std::ffi::OsString::from_vec(vec![b's', b'r', b'c', 0xff]);
    fs::write(root.join("crates/core").join(invalid_name), b"source").unwrap();
    assert!(source_tree_digest(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
fn remove_generation_tree(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                remove_generation_tree(&entry.unwrap().path());
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        } else {
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
}

fn remove_install_root(path: &Path) {
    if !path.exists() {
        return;
    }
    #[cfg(unix)]
    remove_generation_tree(path);
    fs::remove_dir_all(path).unwrap();
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn migration(id: &str, operations: Vec<StateMigrationOperation>) -> StateMigration {
    StateMigration {
        format_version: MIGRATION_FORMAT_VERSION,
        id: id.into(),
        operations,
    }
}

#[test]
fn declarative_migrations_apply_once_and_preserve_unrelated_state() {
    let state = StateStore::open(":memory:").unwrap();
    state.put("old", "name", "value").unwrap();
    state.put("unrelated", "key", "keep").unwrap();
    let generation = Uuid::new_v4();
    let migrations = vec![
        migration(
            "2026-rename-old-name",
            vec![StateMigrationOperation::Rename {
                from_namespace: "old".into(),
                from_key: "name".into(),
                to_namespace: "new".into(),
                to_key: "name".into(),
            }],
        ),
        migration(
            "2026-default-setting",
            vec![StateMigrationOperation::SetIfAbsent {
                namespace: "settings".into(),
                key: "mode".into(),
                value: "safe".into(),
            }],
        ),
    ];
    run_state_migrations(&state, generation, &migrations).unwrap();
    assert!(state.get("old", "name").unwrap().is_none());
    assert_eq!(state.get("new", "name").unwrap().as_deref(), Some("value"));
    assert_eq!(
        state.get("settings", "mode").unwrap().as_deref(),
        Some("safe")
    );
    assert_eq!(
        state.get("unrelated", "key").unwrap().as_deref(),
        Some("keep")
    );

    state.put("settings", "mode", "operator-choice").unwrap();
    run_state_migrations(&state, Uuid::new_v4(), &migrations).unwrap();
    assert_eq!(
        state.get("settings", "mode").unwrap().as_deref(),
        Some("operator-choice")
    );
    assert_eq!(state.list(MIGRATION_NAMESPACE).unwrap().len(), 2);
}

#[test]
fn declarative_migration_failure_rolls_back_the_entire_generation_batch() {
    let state = StateStore::open(":memory:").unwrap();
    state.put("source", "present", "value").unwrap();
    let migrations = vec![
        migration(
            "2026-write-then-fail",
            vec![StateMigrationOperation::SetIfAbsent {
                namespace: "settings".into(),
                key: "new".into(),
                value: "would-be-rolled-back".into(),
            }],
        ),
        migration(
            "2026-missing-source",
            vec![StateMigrationOperation::Rename {
                from_namespace: "source".into(),
                from_key: "missing".into(),
                to_namespace: "destination".into(),
                to_key: "name".into(),
            }],
        ),
    ];
    assert!(run_state_migrations(&state, Uuid::new_v4(), &migrations).is_err());
    assert!(state.get("settings", "new").unwrap().is_none());
    assert_eq!(
        state.get("source", "present").unwrap().as_deref(),
        Some("value")
    );
    assert!(state.list(MIGRATION_NAMESPACE).unwrap().is_empty());
}

#[test]
fn migration_validation_refuses_empty_or_unbounded_programs() {
    assert!(validate_state_migration(&migration("empty", vec![])).is_err());
    let invalid = migration(
        "invalid",
        vec![StateMigrationOperation::SetIfAbsent {
            namespace: "ok".into(),
            key: "key".into(),
            value: "\0".into(),
        }],
    );
    assert!(validate_state_migration(&invalid).is_err());
}

fn rewrite_manifest(root: &Path, mutate: impl FnOnce(&mut GenerationManifest)) {
    let mut generation = manifest(root).unwrap();
    mutate(&mut generation);
    fs::write(
        root.join("generation.json"),
        serde_json::to_vec(&generation).unwrap(),
    )
    .unwrap();
}

#[test]
fn hash_manifest_verifies_and_detects_payload_tampering() {
    let root = temp_dir("hash-manifest");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("daemon"), b"first payload").unwrap();
    build(&root, &key(), false).unwrap();
    verify_generation_contents(&root, false).unwrap();
    fs::write(root.join("daemon"), b"tampered payload").unwrap();
    assert!(verify_generation_contents(&root, false).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn reproducible_builds_produce_identical_manifests() {
    let first = temp_dir("reproducible-first");
    let second = temp_dir("reproducible-second");
    let changed = temp_dir("reproducible-changed");
    for directory in [&first, &second] {
        fs::create_dir_all(directory).unwrap();
        fs::write(directory.join("daemon"), b"identical daemon payload").unwrap();
    }
    fs::create_dir_all(&changed).unwrap();
    fs::write(changed.join("daemon"), b"different daemon payload").unwrap();

    let signing_key = key();
    let first_id = build(&first, &signing_key, true).unwrap();
    let second_id = build(&second, &signing_key, true).unwrap();
    let changed_id = build(&changed, &signing_key, true).unwrap();

    assert_eq!(first_id, second_id);
    assert_ne!(first_id, changed_id);
    assert_eq!(
        fs::read(first.join("generation.json")).unwrap(),
        fs::read(second.join("generation.json")).unwrap()
    );
    verify_generation_contents(&first, false).unwrap();
    verify_generation_contents(&second, false).unwrap();
    verify_generation_contents(&changed, false).unwrap();

    fs::remove_dir_all(first).unwrap();
    fs::remove_dir_all(second).unwrap();
    fs::remove_dir_all(changed).unwrap();
}

#[test]
fn empty_generation_cannot_be_built_or_verified() {
    let root = temp_dir("empty");
    fs::create_dir_all(&root).unwrap();
    assert!(build(&root, &key(), false).is_err());

    fs::write(root.join("payload"), b"payload").unwrap();
    build(&root, &key(), false).unwrap();
    rewrite_manifest(&root, |generation| {
        generation.unsigned.payload_sha256.clear();
    });
    fs::remove_file(root.join("payload")).unwrap();
    assert!(verify_generation_contents(&root, false).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn assembly_bundles_release_daemon_and_web_assets_without_stale_files() {
    let root = temp_dir("assembly");
    fs::create_dir_all(&root).unwrap();
    let daemon = root.join("daemon-source");
    let web = root.join("web-source");
    let output = root.join("output");
    fs::write(&daemon, b"daemon").unwrap();
    fs::create_dir_all(web.join("nested")).unwrap();
    fs::write(web.join("app.js"), b"web app").unwrap();
    fs::write(web.join("nested/style.css"), b"web css").unwrap();
    assemble_generation_from(&daemon, &web, &output, &[], &[]).unwrap();
    assert_eq!(
        fs::read(output.join("bin/homekhelperd")).unwrap(),
        b"daemon"
    );
    assert_eq!(fs::read(output.join("web/app.js")).unwrap(), b"web app");
    assert_eq!(
        fs::read(output.join("web/nested/style.css")).unwrap(),
        b"web css"
    );
    assert!(assemble_generation_from(&daemon, &web, &output, &[], &[]).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn assembly_bundles_validated_declarative_migrations_into_the_signed_payload() {
    let root = temp_dir("migration-assembly");
    let daemon = root.join("daemon-source");
    let web = root.join("web-source");
    let output = root.join("output");
    let source = root.join("001-default.json");
    fs::create_dir_all(&web).unwrap();
    fs::write(&daemon, b"daemon").unwrap();
    fs::write(web.join("app.js"), b"web app").unwrap();
    fs::write(
        &source,
        serde_json::to_vec(&migration(
            "2026-add-default",
            vec![StateMigrationOperation::SetIfAbsent {
                namespace: "settings".into(),
                key: "default".into(),
                value: "enabled".into(),
            }],
        ))
        .unwrap(),
    )
    .unwrap();

    assemble_generation_from(&daemon, &web, &output, &[], &[source]).unwrap();
    build(&output, &key(), false).unwrap();
    verify_generation_contents(&output, false).unwrap();
    assert!(output.join("migrations/001-default.json").is_file());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn assembly_bundles_declared_wasm_input_schema_and_payloads() {
    let root = temp_dir("wasm-plugin-assembly");
    let daemon = root.join("daemon-source");
    let web = root.join("web-source");
    let output = root.join("output");
    let plugin_source = root.join("plugin-source");
    fs::create_dir_all(&web).unwrap();
    fs::create_dir_all(&plugin_source).unwrap();
    fs::write(&daemon, b"daemon").unwrap();
    fs::write(web.join("app.js"), b"web app").unwrap();
    fs::write(plugin_source.join("example.wasm"), b"\0asm\x01\0\0\0").unwrap();
    let source_manifest = plugin_source.join("example.json");
    fs::write(
        &source_manifest,
        serde_json::to_vec(&ExternalPluginSource {
            format_version: 1,
            plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
            id: "example.wasm".into(),
            name: "Example WASM".into(),
            version: "1.0.0".into(),
            kind: ExternalPluginKind::Wasm,
            payload: PathBuf::from("example.wasm"),
            source_repository: "example-owner/example-plugin".into(),
            source_commit: "a".repeat(40),
            source_manifest_path: "plugin.json".into(),
            source_payload_path: "example.wasm".into(),
            source_release_tag: "v1.2.3".into(),
            source_release_asset: "example.wasm".into(),
            source_manifest_sha256: None,
            source_payload_sha256: None,
            export: Some("run".into()),
            invocation_abi_version: Some(2),
            input_schema: Some(serde_json::json!({
                "title": "Example Input",
                "type": "object",
                "additionalProperties": false,
                "required": ["enabled"],
                "properties": {"enabled": {"type": "boolean"}}
            })),
            capabilities: vec![],
            fuel: Some(123),
            max_memory_bytes: Some(65_536),
            authorization_requirements: vec![WasmPluginResourceBinding {
                json_pointer: "/share_id".into(),
                resource_prefix: "share:".into(),
                action: "share.connect".into(),
            }],
            operations: Vec::new(),
            dependencies: BTreeMap::new(),
            ui: vec![UiContribution::WorkspacePage {
                workspace_id: "connectivity".into(),
                workspace_title: "Connectivity".into(),
                workspace_icon: "network".into(),
                route: "/plugins/example.wasm".into(),
                title: "Example panel".into(),
                icon: "plug".into(),
            }],
        })
        .unwrap(),
    )
    .unwrap();

    assemble_generation_from(&daemon, &web, &output, &[source_manifest], &[]).unwrap();
    build(&output, &key(), false).unwrap();
    verify_generation_contents(&output, false).unwrap();
    assert_eq!(
        fs::read(output.join("plugins/payloads/example.wasm.wasm")).unwrap(),
        b"\0asm\x01\0\0\0"
    );
    let bundled: ExternalPluginSource =
        serde_json::from_slice(&fs::read(output.join("plugins/example.wasm.json")).unwrap())
            .unwrap();
    assert_eq!(bundled.plugin_api_version, EXTERNAL_PLUGIN_API_VERSION);
    assert_eq!(bundled.invocation_abi_version, Some(2));
    assert_eq!(
        bundled.authorization_requirements,
        vec![WasmPluginResourceBinding {
            json_pointer: "/share_id".into(),
            resource_prefix: "share:".into(),
            action: "share.connect".into(),
        }]
    );
    assert_eq!(
        bundled.input_schema.as_ref().unwrap()["properties"]["enabled"]["type"],
        "boolean"
    );
    assert_eq!(bundled.ui.len(), 1);
    assert!(matches!(
        &bundled.ui[0],
        UiContribution::WorkspacePage { title, .. } if title == "Example panel"
    ));
    assert_eq!(
        bundled.payload,
        PathBuf::from("plugins/payloads/example.wasm.wasm")
    );
    let escaping_manifest = plugin_source.join("escaping.json");
    fs::write(
        &escaping_manifest,
        serde_json::to_vec(&ExternalPluginSource {
            format_version: 1,
            plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
            id: "escaping.wasm".into(),
            name: "Escaping WASM".into(),
            version: "1.0.0".into(),
            kind: ExternalPluginKind::Wasm,
            payload: PathBuf::from("../daemon-source"),
            source_repository: "example-owner/example-plugin".into(),
            source_commit: "a".repeat(40),
            source_manifest_path: "plugin.json".into(),
            source_payload_path: "example.wasm".into(),
            source_release_tag: "v1.2.3".into(),
            source_release_asset: "example.wasm".into(),
            source_manifest_sha256: None,
            source_payload_sha256: None,
            export: Some("run".into()),
            invocation_abi_version: None,
            input_schema: None,
            capabilities: vec![],
            fuel: None,
            max_memory_bytes: None,
            authorization_requirements: Vec::new(),
            operations: Vec::new(),
            dependencies: BTreeMap::new(),
            ui: Vec::new(),
        })
        .unwrap(),
    )
    .unwrap();

    let incompatible_manifest = plugin_source.join("incompatible.json");
    let mut incompatible = bundled.clone();
    incompatible.id = "incompatible.wasm".into();
    incompatible.plugin_api_version = EXTERNAL_PLUGIN_API_VERSION + 1;
    incompatible.payload = PathBuf::from("example.wasm");
    fs::write(
        &incompatible_manifest,
        serde_json::to_vec(&incompatible).unwrap(),
    )
    .unwrap();
    assert!(
        assemble_generation_from(
            &daemon,
            &web,
            &root.join("incompatible"),
            &[incompatible_manifest],
            &[],
        )
        .is_err()
    );
    let invalid_version_manifest = plugin_source.join("invalid-version.json");
    let mut invalid_version = bundled.clone();
    invalid_version.id = "invalid-version.wasm".into();
    invalid_version.version = "not-semver".into();
    invalid_version.payload = PathBuf::from("example.wasm");
    fs::write(
        &invalid_version_manifest,
        serde_json::to_vec(&invalid_version).unwrap(),
    )
    .unwrap();
    assert!(
        assemble_generation_from(
            &daemon,
            &web,
            &root.join("invalid-version"),
            &[invalid_version_manifest],
            &[],
        )
        .is_err()
    );
    assert!(
        assemble_generation_from(
            &daemon,
            &web,
            &root.join("escaping-output"),
            &[escaping_manifest],
            &[],
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn local_signed_build_discovers_and_bundles_every_registry_closure_dependency() {
    let root = temp_dir("local-plugin-closure-build");
    let daemon = root.join("daemon-source");
    let web = root.join("web-source");
    let closure = root.join("closure");
    let output = root.join("output");
    fs::create_dir_all(&web).unwrap();
    fs::write(&daemon, b"daemon").unwrap();
    fs::write(web.join("app.js"), b"web app").unwrap();

    for (id, version, dependencies) in [
        ("example.app", "2.1.0", vec![("example.lib", "^1.0")]),
        ("example.lib", "1.4.0", vec![]),
    ] {
        let version_directory = closure.join(id).join(version);
        fs::create_dir_all(&version_directory).unwrap();
        fs::write(version_directory.join("plugin.wasm"), b"wasm payload").unwrap();
        let source = plugin_source(id, version, &dependencies);
        fs::write(
            version_directory.join("plugin.json"),
            serde_json::to_vec(&source).unwrap(),
        )
        .unwrap();
    }

    let manifests = discover_plugin_closure_manifests(std::slice::from_ref(&closure)).unwrap();
    assert_eq!(manifests.len(), 2);
    assemble_generation_from(&daemon, &web, &output, &manifests, &[]).unwrap();
    build(&output, &key(), true).unwrap();
    verify_generation_contents(&output, false).unwrap();

    let app: ExternalPluginSource =
        serde_json::from_slice(&fs::read(output.join("plugins/example.app.json")).unwrap())
            .unwrap();
    let library: ExternalPluginSource =
        serde_json::from_slice(&fs::read(output.join("plugins/example.lib.json")).unwrap())
            .unwrap();
    assert_eq!(app.dependencies.get("example.lib").unwrap(), "^1.0");
    assert!(library.dependencies.is_empty());
    assert_eq!(
        fs::read(output.join("plugins/payloads/example.app.wasm")).unwrap(),
        b"wasm payload"
    );
    assert_eq!(
        fs::read(output.join("plugins/payloads/example.lib.wasm")).unwrap(),
        b"wasm payload"
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn local_signed_build_rejects_symlinked_plugin_closure_entries() {
    use std::os::unix::fs::symlink;

    let root = temp_dir("local-plugin-closure-symlink");
    let closure = root.join("closure");
    let outside = root.join("outside");
    fs::create_dir_all(&closure).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, closure.join("example.plugin")).unwrap();

    assert!(discover_plugin_closure_manifests(&[closure]).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn hash_only_generation_does_not_require_a_signer() {
    let root = temp_dir("untrusted");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("payload"), b"payload").unwrap();
    build(&root, &key(), false).unwrap();
    let other = SigningKey::from_bytes(&[8; 32]);
    assert!(verify_generation_contents(&root, false).is_ok());
    drop(other);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn artifact_verification_is_read_only_and_detects_tampering() {
    let root = temp_dir("verify-artifact");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("payload"), b"payload").unwrap();
    let id = build(&root, &key(), false).unwrap();
    assert_eq!(verify_artifact(&root).unwrap(), id);
    fs::write(root.join("payload"), b"tampered").unwrap();
    assert!(verify_artifact(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn payload_collection_rejects_symlinks_when_supported() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let root = temp_dir("symlink");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("payload"), b"payload").unwrap();
        symlink(root.join("payload"), root.join("link")).unwrap();
        assert!(payload_hashes(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn install_and_activation_refuse_a_foreign_platform_generation() {
    let source = temp_dir("foreign-source");
    let install_root = temp_dir("foreign-install");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("daemon"), b"payload").unwrap();
    let id = build(&source, &key(), false).unwrap();
    rewrite_manifest(&source, |generation| {
        generation.unsigned.target_os = "unsupported-test-os".into();
    });
    assert!(install_generation(&install_root, &source).is_err());
    assert!(!install_root.join(id.to_string()).exists());
    assert!(!install_root.join(format!(".{id}.installing")).exists());
    fs::remove_dir_all(source).unwrap();
    remove_install_root(&install_root);
}

#[cfg(unix)]
#[test]
fn installation_refuses_a_generation_root_writable_by_group_or_others() {
    use std::os::unix::fs::PermissionsExt;

    let source = temp_dir("unsafe-root-source");
    let install_root = temp_dir("unsafe-root-install");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir_all(&install_root).unwrap();
    fs::write(source.join("daemon"), b"payload").unwrap();
    build(&source, &key(), false).unwrap();
    fs::set_permissions(&install_root, fs::Permissions::from_mode(0o777)).unwrap();

    assert!(install_generation(&install_root, &source).is_err());

    fs::set_permissions(&install_root, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(source).unwrap();
    remove_install_root(&install_root);
}

#[cfg(unix)]
#[test]
fn installation_makes_payloads_and_generation_pointers_read_only() {
    use std::os::unix::fs::PermissionsExt;

    let source = temp_dir("readonly-source");
    let install_root = temp_dir("readonly-install");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::write(source.join("payload"), b"payload").unwrap();
    fs::write(source.join("nested/asset"), b"asset").unwrap();
    fs::set_permissions(source.join("payload"), fs::Permissions::from_mode(0o755)).unwrap();
    let id = build(&source, &key(), false).unwrap();
    install_generation(&install_root, &source).unwrap();

    let installed = install_root.join(id.to_string());
    for path in [
        installed.join("payload"),
        installed.join("nested/asset"),
        installed.join("generation.json"),
    ] {
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o222, 0);
    }
    assert_eq!(
        fs::metadata(installed.join("payload"))
            .unwrap()
            .permissions()
            .mode()
            & 0o111,
        0o111
    );
    activate(&install_root, id).unwrap();
    let current = install_root.join("current");
    assert_eq!(
        fs::metadata(current).unwrap().permissions().mode() & 0o777,
        0o644
    );

    fs::remove_dir_all(source).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn installation_recovers_after_interrupted_generation_or_staging_steps() {
    let source = temp_dir("recover-install-source");
    let install_root = temp_dir("recover-install-root");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("daemon"), b"payload").unwrap();
    let id = build(&source, &key(), false).unwrap();

    // This is the durable state of a power loss after the generation directory was renamed.
    install_generation(&install_root, &source).unwrap();
    assert_eq!(install_generation(&install_root, &source).unwrap(), id);

    let second_root = temp_dir("recover-staging-root");
    fs::create_dir_all(&second_root).unwrap();
    let stale = second_root.join(format!(".{id}.installing"));
    fs::create_dir(&stale).unwrap();
    fs::write(stale.join("partial"), b"partial").unwrap();
    assert_eq!(install_generation(&second_root, &source).unwrap(), id);
    assert!(!stale.exists());
    assert!(second_root.join(id.to_string()).is_dir());

    fs::remove_dir_all(source).unwrap();
    remove_install_root(&install_root);
    remove_install_root(&second_root);
}

#[cfg(unix)]
#[test]
fn concurrent_install_process_waits_before_recovering_shared_staging() {
    const CHILD_ENV: &str = "HOMEKHELPER_COREC_INSTALL_LOCK_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let root = PathBuf::from(std::env::var_os("HOMEKHELPER_INSTALL_LOCK_ROOT").unwrap());
        let source = PathBuf::from(std::env::var_os("HOMEKHELPER_INSTALL_LOCK_SOURCE").unwrap());
        assert!(
            GenerationRootLock::try_acquire(&root, GENERATION_INSTALL_LOCK)
                .unwrap()
                .is_none(),
            "child process must observe the first process's advisory lock"
        );
        fs::write(root.join("child-observed-lock"), b"blocked").unwrap();
        install_generation(&root, &source).unwrap();
        return;
    }

    let root = temp_dir("install-lock-process-root");
    let source = temp_dir("install-lock-process-source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("daemon"), b"signed payload").unwrap();
    let id = build(&source, &key(), false).unwrap();
    fs::create_dir_all(&root).unwrap();
    let staging = root.join(format!(".{id}.installing"));
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("first-process.marker"), b"still-owned").unwrap();

    let lock = GenerationRootLock::acquire(&root, GENERATION_INSTALL_LOCK).unwrap();
    let mut status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::concurrent_install_process_waits_before_recovering_shared_staging",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .env("HOMEKHELPER_INSTALL_LOCK_ROOT", &root)
        .env("HOMEKHELPER_INSTALL_LOCK_SOURCE", &source)
        .spawn()
        .unwrap();

    // The child only calls install after confirming via a separate file descriptor that
    // flock is held. While the first process owns the staging directory, its contents must
    // remain untouched; the old implementation deleted this marker as stale staging.
    let marker = root.join("child-observed-lock");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !marker.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        marker.exists(),
        "child process did not reach lock contention"
    );
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        status.try_wait().unwrap().is_none(),
        "child installation must remain blocked while the first process owns the lock"
    );
    assert_eq!(
        fs::read(staging.join("first-process.marker")).unwrap(),
        b"still-owned"
    );
    drop(lock);

    let output = status.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "child installation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!staging.exists());
    assert!(root.join(id.to_string()).is_dir());
    fs::remove_dir_all(source).unwrap();
    remove_install_root(&root);
}

#[cfg(unix)]
#[test]
fn startup_recovery_skips_a_live_activation_transaction() {
    let root = temp_dir("live-activation-lock-root");
    fs::create_dir_all(&root).unwrap();
    let target = Uuid::new_v4();
    write_activation_intent(&root, target, None, None).unwrap();
    let activation_lock = GenerationRootLock::acquire(&root, GENERATION_ACTIVATION_LOCK).unwrap();

    assert!(
        !recover_systemd_activation(
            &root,
            Path::new("unused-state-subvolume"),
            Path::new("unused-managed-parent"),
            Path::new("unused-snapshots"),
        )
        .unwrap()
    );
    assert!(read_activation_journal(&root).unwrap().is_some());

    drop(activation_lock);
    remove_install_root(&root);
}

#[test]
fn activation_records_previous_generation_only_after_verification() {
    let first = temp_dir("activation-first");
    let second = temp_dir("activation-second");
    let install_root = temp_dir("activation-root");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("daemon"), b"first").unwrap();
    fs::write(second.join("daemon"), b"second").unwrap();
    let first_id = build(&first, &key(), false).unwrap();
    let second_id = build(&second, &key(), false).unwrap();
    install_generation(&install_root, &first).unwrap();
    install_generation(&install_root, &second).unwrap();
    activate(&install_root, first_id).unwrap();
    activate(&install_root, second_id).unwrap();
    assert_eq!(
        read_pointer(&install_root, "current").unwrap(),
        Some(second_id)
    );
    assert_eq!(
        read_pointer(&install_root, "previous").unwrap(),
        Some(first_id)
    );
    fs::remove_dir_all(first).unwrap();
    fs::remove_dir_all(second).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn activation_refuses_to_retain_a_tampered_current_generation() {
    let first = temp_dir("tampered-current-first");
    let second = temp_dir("tampered-current-second");
    let install_root = temp_dir("tampered-current-root");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("daemon"), b"first").unwrap();
    fs::write(second.join("daemon"), b"second").unwrap();
    let first_id = build(&first, &key(), false).unwrap();
    let second_id = build(&second, &key(), false).unwrap();
    install_generation(&install_root, &first).unwrap();
    install_generation(&install_root, &second).unwrap();
    activate(&install_root, first_id).unwrap();

    let installed_payload = install_root.join(first_id.to_string()).join("daemon");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&installed_payload, fs::Permissions::from_mode(0o644)).unwrap();
    }
    fs::write(installed_payload, b"tampered").unwrap();
    assert!(activate(&install_root, second_id).is_err());
    assert_eq!(
        read_pointer(&install_root, "current").unwrap(),
        Some(first_id)
    );
    assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);

    fs::remove_dir_all(first).unwrap();
    fs::remove_dir_all(second).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn transactional_activation_rolls_back_pointers_state_and_service_on_failed_health() {
    let first = temp_dir("transactional-first");
    let second = temp_dir("transactional-second");
    let install_root = temp_dir("transactional-root");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("daemon"), b"first").unwrap();
    fs::write(second.join("daemon"), b"second").unwrap();
    let first_id = build(&first, &key(), false).unwrap();
    let second_id = build(&second, &key(), false).unwrap();
    install_generation(&install_root, &first).unwrap();
    install_generation(&install_root, &second).unwrap();
    activate(&install_root, first_id).unwrap();

    let mut hooks = TestActivationHooks {
        fail_health: true,
        ..Default::default()
    };
    let error = activate_transactionally(&install_root, second_id, &mut hooks)
        .expect_err("the deliberately unhealthy candidate must roll back");
    assert!(format!("{error:#}").contains("was rolled back"));
    assert_eq!(
        read_pointer(&install_root, "current").unwrap(),
        Some(first_id)
    );
    assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
    assert_eq!(
        hooks.events,
        vec![
            format!("intent:{second_id}"),
            format!("snapshot:Some({first_id})"),
            format!("journal:{second_id}"),
            format!("migrate:{second_id}"),
            format!("restart:Some({second_id})"),
            format!("health:{second_id}"),
            "restore:managed-state".into(),
            format!("restart:Some({first_id})"),
            format!("recovery-health:Some({first_id})"),
            "journal-clear".into(),
            "commit:managed-state".into(),
        ]
    );
    fs::remove_dir_all(first).unwrap();
    fs::remove_dir_all(second).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn activation_journal_is_durable_exclusive_and_removed_only_after_recovery() {
    let root = temp_dir("activation-journal");
    ensure_private_generation_root(&root).unwrap();
    let target = Uuid::new_v4();
    let prior = Uuid::new_v4();
    let snapshot = Snapshot {
        id: Uuid::new_v4(),
        name: "homekhelper-snapshot-test".to_owned(),
        readonly: true,
        native_path: root.join("snapshots").join("state-test"),
    };
    let journal = ActivationJournal {
        format_version: ACTIVATION_JOURNAL_VERSION,
        target,
        old_current: Some(prior),
        old_previous: None,
        snapshot: Some(snapshot.clone()),
    };

    write_activation_intent(&root, target, Some(prior), None).unwrap();
    write_activation_journal(&root, &journal).unwrap();
    let recovered = read_activation_journal(&root)
        .unwrap()
        .expect("interrupted activation must leave a recovery record");
    assert_eq!(recovered.target, target);
    assert_eq!(recovered.old_current, Some(prior));
    assert_eq!(recovered.snapshot.as_ref().unwrap().id, snapshot.id);
    assert!(write_activation_journal(&root, &journal).is_err());
    remove_activation_journal(&root).unwrap();
    assert!(read_activation_journal(&root).unwrap().is_none());
    remove_install_root(&root);
}

#[test]
fn interrupted_activation_intent_recovers_pointer_prefix_without_btrfs() {
    let prior_source = temp_dir("activation-recovery-prior-source");
    let target_source = temp_dir("activation-recovery-target-source");
    let root = temp_dir("activation-recovery-root");
    fs::create_dir_all(&prior_source).unwrap();
    fs::create_dir_all(&target_source).unwrap();
    fs::write(prior_source.join("daemon"), b"prior").unwrap();
    fs::write(target_source.join("daemon"), b"target").unwrap();
    let prior = build(&prior_source, &key(), false).unwrap();
    let target = build(&target_source, &key(), false).unwrap();
    install_generation(&root, &prior_source).unwrap();
    install_generation(&root, &target_source).unwrap();
    activate(&root, prior).unwrap();
    activate(&root, target).unwrap();

    // Simulate power loss after the target pointer was switched but before the managed-state
    // snapshot was recorded. No migration has begun at this transaction stage.
    write_activation_intent(&root, target, Some(prior), None).unwrap();
    assert!(
        recover_systemd_activation(
            &root,
            Path::new("unused-state-subvolume"),
            Path::new("unused-managed-parent"),
            Path::new("unused-snapshots"),
        )
        .unwrap()
    );

    assert_eq!(read_pointer(&root, "current").unwrap(), Some(prior));
    assert_eq!(read_pointer(&root, "previous").unwrap(), None);
    assert!(read_activation_journal(&root).unwrap().is_none());
    fs::remove_dir_all(prior_source).unwrap();
    fs::remove_dir_all(target_source).unwrap();
    remove_install_root(&root);
}

#[test]
fn interrupted_activation_recovery_refuses_unexpected_pointer_changes() {
    let prior_source = temp_dir("activation-recovery-conflict-prior");
    let target_source = temp_dir("activation-recovery-conflict-target");
    let unexpected_source = temp_dir("activation-recovery-conflict-unexpected");
    let root = temp_dir("activation-recovery-conflict-root");
    fs::create_dir_all(&prior_source).unwrap();
    fs::create_dir_all(&target_source).unwrap();
    fs::create_dir_all(&unexpected_source).unwrap();
    fs::write(prior_source.join("daemon"), b"prior").unwrap();
    fs::write(target_source.join("daemon"), b"target").unwrap();
    fs::write(unexpected_source.join("daemon"), b"unexpected").unwrap();
    let prior = build(&prior_source, &key(), false).unwrap();
    let target = build(&target_source, &key(), false).unwrap();
    let unexpected = build(&unexpected_source, &key(), false).unwrap();
    install_generation(&root, &prior_source).unwrap();
    install_generation(&root, &target_source).unwrap();
    install_generation(&root, &unexpected_source).unwrap();
    activate(&root, prior).unwrap();
    activate(&root, target).unwrap();
    write_pointer(&root, "current", unexpected).unwrap();
    write_activation_intent(&root, target, Some(prior), None).unwrap();

    assert!(
        recover_systemd_activation(
            &root,
            Path::new("unused-state-subvolume"),
            Path::new("unused-managed-parent"),
            Path::new("unused-snapshots"),
        )
        .is_err()
    );
    assert_eq!(read_pointer(&root, "current").unwrap(), Some(unexpected));
    assert_eq!(read_pointer(&root, "previous").unwrap(), Some(prior));
    assert!(read_activation_journal(&root).unwrap().is_some());

    fs::remove_dir_all(prior_source).unwrap();
    fs::remove_dir_all(target_source).unwrap();
    fs::remove_dir_all(unexpected_source).unwrap();
    remove_install_root(&root);
}

#[test]
fn activation_snapshot_journal_failure_rolls_back_before_migrations() {
    let prior_source = temp_dir("activation-journal-failure-prior-source");
    let target_source = temp_dir("activation-journal-failure-target-source");
    let root = temp_dir("activation-journal-failure-root");
    fs::create_dir_all(&prior_source).unwrap();
    fs::create_dir_all(&target_source).unwrap();
    fs::write(prior_source.join("daemon"), b"prior").unwrap();
    fs::write(target_source.join("daemon"), b"target").unwrap();
    let prior = build(&prior_source, &key(), false).unwrap();
    let target = build(&target_source, &key(), false).unwrap();
    install_generation(&root, &prior_source).unwrap();
    install_generation(&root, &target_source).unwrap();
    activate(&root, prior).unwrap();

    let mut hooks = TestActivationHooks {
        fail_journal: true,
        ..Default::default()
    };
    assert!(activate_transactionally(&root, target, &mut hooks).is_err());
    assert_eq!(read_pointer(&root, "current").unwrap(), Some(prior));
    assert_eq!(read_pointer(&root, "previous").unwrap(), None);
    assert!(
        !hooks
            .events
            .iter()
            .any(|event| event.starts_with("migrate:"))
    );
    assert!(hooks.events.contains(&"journal-clear".to_owned()));
    assert!(hooks.events.contains(&"commit:managed-state".to_owned()));

    fs::remove_dir_all(prior_source).unwrap();
    fs::remove_dir_all(target_source).unwrap();
    remove_install_root(&root);
}

#[test]
fn transactional_activation_reports_a_failed_recovery_health_gate() {
    let first = temp_dir("transactional-recovery-first");
    let second = temp_dir("transactional-recovery-second");
    let install_root = temp_dir("transactional-recovery-root");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("daemon"), b"first").unwrap();
    fs::write(second.join("daemon"), b"second").unwrap();
    let first_id = build(&first, &key(), false).unwrap();
    let second_id = build(&second, &key(), false).unwrap();
    install_generation(&install_root, &first).unwrap();
    install_generation(&install_root, &second).unwrap();
    activate(&install_root, first_id).unwrap();

    let mut hooks = TestActivationHooks {
        fail_health: true,
        fail_recovery_health: true,
        ..Default::default()
    };
    let error = activate_transactionally(&install_root, second_id, &mut hooks)
        .expect_err("a recovered daemon must still pass its own health gate");
    assert!(format!("{error:#}").contains("rollback also failed"));
    assert_eq!(
        read_pointer(&install_root, "current").unwrap(),
        Some(first_id)
    );
    assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
    assert!(
        hooks
            .events
            .contains(&format!("recovery-health:Some({first_id})"))
    );

    fs::remove_dir_all(first).unwrap();
    fs::remove_dir_all(second).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn transactional_activation_commits_only_after_a_healthy_restart() {
    let first = temp_dir("transactional-success-first");
    let second = temp_dir("transactional-success-second");
    let install_root = temp_dir("transactional-success-root");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    fs::write(first.join("daemon"), b"first").unwrap();
    fs::write(second.join("daemon"), b"second").unwrap();
    let first_id = build(&first, &key(), false).unwrap();
    let second_id = build(&second, &key(), false).unwrap();
    install_generation(&install_root, &first).unwrap();
    install_generation(&install_root, &second).unwrap();
    activate(&install_root, first_id).unwrap();

    let mut hooks = TestActivationHooks::default();
    activate_transactionally(&install_root, second_id, &mut hooks).unwrap();
    assert_eq!(
        read_pointer(&install_root, "current").unwrap(),
        Some(second_id)
    );
    assert_eq!(
        read_pointer(&install_root, "previous").unwrap(),
        Some(first_id)
    );
    assert_eq!(
        hooks.events,
        vec![
            format!("intent:{second_id}"),
            format!("snapshot:Some({first_id})"),
            format!("journal:{second_id}"),
            format!("migrate:{second_id}"),
            format!("restart:Some({second_id})"),
            format!("health:{second_id}"),
            "journal-clear".into(),
            "commit:managed-state".into(),
        ]
    );
    fs::remove_dir_all(first).unwrap();
    fs::remove_dir_all(second).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn transactional_activation_does_not_switch_pointers_when_migration_fails() {
    let source = temp_dir("transactional-migration-source");
    let install_root = temp_dir("transactional-migration-root");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("daemon"), b"payload").unwrap();
    let id = build(&source, &key(), false).unwrap();
    install_generation(&install_root, &source).unwrap();

    let mut hooks = TestActivationHooks {
        fail_migrations: true,
        ..Default::default()
    };
    assert!(activate_transactionally(&install_root, id, &mut hooks).is_err());
    assert_eq!(read_pointer(&install_root, "current").unwrap(), None);
    assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
    assert_eq!(
        hooks.events,
        vec![
            format!("intent:{id}"),
            "snapshot:None".into(),
            format!("journal:{id}"),
            format!("migrate:{id}"),
            "restore:managed-state".into(),
            "restart:None".into(),
            "recovery-health:None".into(),
            "journal-clear".into(),
            "commit:managed-state".into(),
        ]
    );
    fs::remove_dir_all(source).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn transactional_activation_restarts_the_existing_generation_when_snapshot_fails() {
    let source = temp_dir("transactional-snapshot-source");
    let install_root = temp_dir("transactional-snapshot-root");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("daemon"), b"payload").unwrap();
    let id = build(&source, &key(), false).unwrap();
    install_generation(&install_root, &source).unwrap();
    activate(&install_root, id).unwrap();

    let mut hooks = TestActivationHooks {
        fail_snapshot: true,
        ..Default::default()
    };
    assert!(activate_transactionally(&install_root, id, &mut hooks).is_err());
    assert_eq!(
        hooks.events,
        vec![
            format!("intent:{id}"),
            format!("snapshot:Some({id})"),
            format!("restart:Some({id})"),
            format!("recovery-health:Some({id})"),
            "journal-clear".into(),
        ]
    );
    assert_eq!(read_pointer(&install_root, "current").unwrap(), Some(id));

    fs::remove_dir_all(source).unwrap();
    remove_install_root(&install_root);
}

#[test]
fn snapshot_failure_keeps_activation_intent_when_recovery_health_fails() {
    let source = temp_dir("transactional-snapshot-health-source");
    let install_root = temp_dir("transactional-snapshot-health-root");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("daemon"), b"payload").unwrap();
    let id = build(&source, &key(), false).unwrap();
    install_generation(&install_root, &source).unwrap();
    activate(&install_root, id).unwrap();

    let mut hooks = TestActivationHooks {
        fail_snapshot: true,
        fail_recovery_health: true,
        ..Default::default()
    };
    let error = activate_transactionally(&install_root, id, &mut hooks).unwrap_err();
    assert!(format!("{error:#}").contains("existing generation recovery health check failed"));
    assert_eq!(
        hooks.events,
        vec![
            format!("intent:{id}"),
            format!("snapshot:Some({id})"),
            format!("restart:Some({id})"),
            format!("recovery-health:Some({id})"),
        ]
    );
    assert_eq!(read_pointer(&install_root, "current").unwrap(), Some(id));

    fs::remove_dir_all(source).unwrap();
    remove_install_root(&install_root);
}

#[cfg(unix)]
#[test]
fn symbolic_generation_pointers_are_rejected() {
    use std::os::unix::fs::symlink;

    let root = temp_dir("pointer-symlink");
    fs::create_dir_all(&root).unwrap();
    symlink("missing", root.join("current")).unwrap();
    assert!(read_pointer(&root, "current").is_err());
    fs::remove_dir_all(root).unwrap();
}
