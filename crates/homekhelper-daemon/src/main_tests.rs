use super::*;
use ed25519_dalek::{Signer, SigningKey};
#[cfg(target_os = "linux")]
use std::process::Command;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn temporary_root() -> PathBuf {
    // Tests run concurrently. A clock value can collide across worker threads, which lets
    // one test remove another test's generation fixture while it is being assembled.
    std::env::temp_dir().join(format!(
        "homekhelper-daemon-generation-{}",
        uuid::Uuid::new_v4()
    ))
}

#[cfg(unix)]
#[test]
fn generation_job_inbox_is_created_private_and_repairs_old_permissions() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        "/run/homekhelper/privileged.sock",
    );

    controller.ensure_private_inbox().unwrap();
    let metadata = fs::symlink_metadata(&controller.inbox).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.mode() & 0o7777, 0o700);

    fs::set_permissions(&controller.inbox, fs::Permissions::from_mode(0o755)).unwrap();
    controller.ensure_private_inbox().unwrap();
    assert_eq!(
        fs::symlink_metadata(&controller.inbox).unwrap().mode() & 0o7777,
        0o700
    );

    let job_id = uuid::Uuid::new_v4();
    let job = GenerationJobFile {
        format_version: GENERATION_JOB_FORMAT_VERSION,
        activate: false,
        core_release_tag: None,
        core_release_prepared: false,
        plugin_operation: None,
        plugin_id: None,
        version_requirement: None,
        builder_base_generation_id: None,
        builder_base_generation_pinned: false,
        state: None,
        generation_id: None,
        message: None,
    };
    controller.persist_job(job_id, &job).unwrap();
    let metadata = fs::symlink_metadata(controller.job_path(job_id)).unwrap();
    assert!(metadata.is_file());
    // SAFETY: geteuid has no pointer arguments or side effects.
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn generation_job_inbox_rejects_symlinks() {
    use std::os::unix::fs::symlink;

    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let target = root.join("other-directory");
    fs::create_dir(&target).unwrap();
    let controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        "/run/homekhelper/privileged.sock",
    );
    symlink(&target, &controller.inbox).unwrap();

    assert!(controller.ensure_private_inbox().is_err());
    assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn concurrent_generation_job_inbox_initialization_is_safe() {
    use std::os::unix::fs::MetadataExt;

    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let state_path = root.join("homekhelper.db");
    let workers = (0..8)
        .map(|_| {
            let state_path = state_path.clone();
            std::thread::spawn(move || {
                UnixSocketGenerationJobController::new(
                    &state_path,
                    "/run/homekhelper/privileged.sock",
                )
                .ensure_private_inbox()
            })
        })
        .collect::<Vec<_>>();
    for worker in workers {
        worker.join().unwrap().unwrap();
    }
    let inbox = root.join("build-inbox");
    let metadata = fs::symlink_metadata(&inbox).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.mode() & 0o7777, 0o700);
    fs::remove_dir_all(root).unwrap();
}

fn generation_with_plugins(
    plugins: &[(&str, &str, serde_json::Value)],
) -> (PathBuf, VerifiedGeneration) {
    let root = temporary_root();
    fs::create_dir_all(root.join("plugins")).unwrap();
    let mut payloads = BTreeMap::new();
    for (id, version, dependencies) in plugins {
        let manifest_path = format!("plugins/{id}.json");
        let payload_path = format!("plugins/payloads/{id}.wasm");
        let manifest = serde_json::json!({
            "format_version": 1,
            "plugin_api_version": EXTERNAL_PLUGIN_API_VERSION,
            "id": id,
            "name": id,
            "version": version,
            "kind": "wasm",
            "payload": payload_path,
            "export": "run",
            "dependencies": dependencies,
        });
        fs::write(
            root.join(&manifest_path),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        payloads.insert(manifest_path, "00".into());
        payloads.insert(payload_path, "00".into());
    }
    let generation = VerifiedGeneration {
        directory: root.clone(),
        manifest: GenerationManifest {
            unsigned: UnsignedGenerationManifest {
                id: uuid::Uuid::new_v4(),
                format_version: 2,
                homekhelper_version: "test".into(),
                target_os: std::env::consts::OS.into(),
                target_arch: std::env::consts::ARCH.into(),
                source_digest: String::new(),
                payload_sha256: payloads,
                signing_public_key: Some(String::new()),
            },
            signature: Some(String::new()),
        },
    };
    (root, generation)
}

struct NoopSecretStore;

#[async_trait::async_trait]
impl SecretStore for NoopSecretStore {
    fn kind(&self) -> homekhelper_secrets::SecretBackendKind {
        homekhelper_secrets::SecretBackendKind::Unavailable
    }

    async fn put(&self, _namespace: &str, _key: &str, _secret: &[u8]) -> Result<()> {
        anyhow::bail!("test SecretStore is read-only")
    }

    async fn get(&self, _namespace: &str, _key: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    async fn delete(&self, _namespace: &str, _key: &str) -> Result<()> {
        anyhow::bail!("test SecretStore is read-only")
    }
}

#[test]
fn consul_quorum_registration_selects_only_an_observer_after_explicit_setup() {
    use homekhelper_module_nodes::consul_quorum::{
        ConsulMembershipMember, ConsulMembershipRevision,
    };

    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let primary = SigningKey::from_bytes(&[141; 32]);
    let secondary = SigningKey::from_bytes(&[142; 32]);
    let primary_public_key = hex(&primary.verifying_key().to_bytes());
    let anchor = ConsulMembershipRevision::sign(
        "cluster-a".into(),
        "node-a".into(),
        1,
        vec![
            ConsulMembershipMember {
                node_id: "node-a".into(),
                identity_public_key: primary_public_key.clone(),
            },
            ConsulMembershipMember {
                node_id: "node-b".into(),
                identity_public_key: hex(&secondary.verifying_key().to_bytes()),
            },
        ],
        &primary,
    )
    .unwrap();
    let anchor_path = root.join("membership.json");
    fs::write(&anchor_path, serde_json::to_vec(&anchor).unwrap()).unwrap();
    let config = Config {
        nodes_enabled: true,
        nodes_consul_quorum: Some(homekhelper_config::NodesConsulQuorumSettings {
            api_origin: "https://consul.example.test:8501".into(),
            key_prefix: "homekhelper/authority/v1".into(),
            bearer_secret_key: "consul-token".into(),
            cluster_id: "cluster-a".into(),
            local_node_id: "node-a".into(),
            authority_public_key: primary_public_key.clone(),
            trusted_membership_public_key: primary_public_key,
            membership_anchor_file: anchor_path,
            initial_authority_epoch: 1,
        }),
        ..Default::default()
    };
    let registry = PrimaryAuthorityRegistry::default();
    let secrets: Arc<dyn SecretStore> = Arc::new(NoopSecretStore);
    let state = || homekhelper_state::StateStore::open(":memory:").unwrap();

    assert!(
        !register_configured_consul_observer(
            &Config::default(),
            state(),
            Arc::clone(&secrets),
            &registry,
        )
        .unwrap()
    );
    let absent = registry.readiness().unwrap();
    assert_eq!(absent.quorum_observer_id, None);
    assert_eq!(absent.quorum_provider_id, None);
    assert!(!absent.transfer_supported);

    assert!(
        register_configured_consul_observer(&config, state(), Arc::clone(&secrets), &registry,)
            .unwrap()
    );
    let configured = registry.readiness().unwrap();
    assert_eq!(
        configured.quorum_observer_id.as_deref(),
        Some("quorum.consul")
    );
    assert_eq!(configured.quorum_provider_id, None);
    assert_eq!(configured.fencing_provider_id, None);
    assert_eq!(configured.activation_provider_id, None);
    assert!(!configured.mutation_guard_ready);
    assert!(!configured.transfer_supported);

    let mut invalid = config;
    invalid.nodes_enabled = false;
    let untouched = PrimaryAuthorityRegistry::default();
    assert!(register_configured_consul_observer(&invalid, state(), secrets, &untouched,).is_err());
    assert_eq!(untouched.readiness().unwrap().quorum_observer_id, None);
    fs::remove_dir_all(root).unwrap();
}

fn generation_fixture(
    directory: &Path,
    generation_id: uuid::Uuid,
    signing_key: &SigningKey,
    plugins: &[(&str, &str)],
) -> VerifiedGeneration {
    generation_fixture_with_dependencies(
        directory,
        generation_id,
        signing_key,
        plugins,
        &BTreeMap::new(),
    )
}

fn generation_fixture_with_dependencies(
    directory: &Path,
    generation_id: uuid::Uuid,
    _signing_key: &SigningKey,
    plugins: &[(&str, &str)],
    dependencies: &BTreeMap<String, BTreeMap<String, String>>,
) -> VerifiedGeneration {
    fs::create_dir_all(directory.join("plugins/payloads")).unwrap();
    let mut payload_sha256 = BTreeMap::new();
    for (id, payload) in plugins {
        let manifest_path = format!("plugins/{id}.json");
        let payload_path = format!("plugins/payloads/{id}.wasm");
        let payload_digest = format!("{:x}", sha2::Sha256::digest(payload.as_bytes()));
        let plugin_manifest = serde_json::json!({
            "format_version": 1,
            "plugin_api_version": EXTERNAL_PLUGIN_API_VERSION,
            "id": id,
            "name": id,
            "version": "1.0.0",
            "kind": "wasm",
            "payload": payload_path,
            "export": "run",
            "source_repository": "example/plugins",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "source_manifest_path": "plugin.json",
            "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "source_payload_path": "plugin.wasm",
            "source_payload_sha256": payload_digest,
            "source_release_tag": "v1.0.0",
            "source_release_asset": "plugin.wasm",
            "dependencies": dependencies.get(*id).cloned().unwrap_or_default(),
        });
        let manifest_bytes = serde_json::to_vec(&plugin_manifest).unwrap();
        fs::write(directory.join(&manifest_path), &manifest_bytes).unwrap();
        fs::write(directory.join(&payload_path), payload.as_bytes()).unwrap();
        payload_sha256.insert(
            manifest_path,
            format!("{:x}", sha2::Sha256::digest(&manifest_bytes)),
        );
        payload_sha256.insert(
            payload_path,
            format!("{:x}", sha2::Sha256::digest(payload.as_bytes())),
        );
    }
    let unsigned = UnsignedGenerationManifest {
        id: generation_id,
        format_version: 3,
        homekhelper_version: "test".into(),
        target_os: std::env::consts::OS.into(),
        target_arch: std::env::consts::ARCH.into(),
        source_digest: "test-source-digest".into(),
        payload_sha256,
        signing_public_key: None,
    };
    fs::write(
        directory.join("generation.json"),
        serde_json::to_vec(&serde_json::json!({
            "id": unsigned.id,
            "format_version": unsigned.format_version,
            "homekhelper_version": unsigned.homekhelper_version,
            "target_os": unsigned.target_os,
            "target_arch": unsigned.target_arch,
            "source_digest": unsigned.source_digest,
            "payload_sha256": unsigned.payload_sha256,
        }))
        .unwrap(),
    )
    .unwrap();
    VerifiedGeneration {
        directory: directory.into(),
        manifest: GenerationManifest {
            unsigned,
            signature: None,
        },
    }
}

#[test]
fn generation_plugins_validate_dependency_ranges_and_order() {
    let (root, generation) = generation_with_plugins(&[
        ("consumer", "1.0.0", serde_json::json!({"provider": "^2.0"})),
        ("provider", "2.1.0", serde_json::json!({})),
    ]);
    assert_eq!(
        generation_plugin_manifest_paths(&generation).unwrap(),
        vec!["plugins/provider.json", "plugins/consumer.json"]
    );
    fs::remove_dir_all(root).unwrap();

    let (root, generation) = generation_with_plugins(&[
        ("consumer", "1.0.0", serde_json::json!({"provider": "^3.0"})),
        ("provider", "2.1.0", serde_json::json!({})),
    ]);
    assert!(generation_plugin_manifest_paths(&generation).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn plugin_removal_generation_preserves_all_unrelated_payloads() {
    let root = temporary_root();
    let signing_key = SigningKey::from_bytes(&[41; 32]);
    let base = generation_fixture(
        &root.join("base"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.notify", "notify-wasm"),
            ("example.files", "files-wasm"),
        ],
    );
    let candidate = generation_fixture(
        &root.join("candidate"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[("example.files", "files-wasm")],
    );
    assert!(
        validate_plugin_removal_generation(
            &base,
            "example.notify",
            candidate.manifest.unsigned.id,
            &candidate.directory,
        )
        .is_ok()
    );

    let changed_candidate = generation_fixture(
        &root.join("changed"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[("example.files", "changed-files-wasm")],
    );
    assert!(
        validate_plugin_removal_generation(
            &base,
            "example.notify",
            changed_candidate.manifest.unsigned.id,
            &changed_candidate.directory,
        )
        .is_err()
    );

    let unremoved_candidate = generation_fixture(
        &root.join("unremoved"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.notify", "notify-wasm"),
            ("example.files", "files-wasm"),
        ],
    );
    assert!(
        validate_plugin_removal_generation(
            &base,
            "example.notify",
            unremoved_candidate.manifest.unsigned.id,
            &unremoved_candidate.directory,
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn plugin_install_generation_binds_selector_and_preserves_active_plugins() {
    let root = temporary_root();
    let signing_key = SigningKey::from_bytes(&[42; 32]);
    let base = generation_fixture(
        &root.join("base"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.notify", "notify-v1"),
            ("example.files", "files-v1"),
        ],
    );
    let candidate = generation_fixture(
        &root.join("candidate"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.notify", "notify-v2"),
            ("example.files", "files-v1"),
        ],
    );
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            candidate.manifest.unsigned.id,
            &candidate.directory,
        )
        .is_ok()
    );

    let tampered_candidate = generation_fixture(
        &root.join("tampered-candidate"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.notify", "notify-v2"),
            ("example.files", "files-v1"),
        ],
    );
    fs::write(
        tampered_candidate
            .directory
            .join("plugins/payloads/example.notify.wasm"),
        b"bytes that are not in the v3 generation inventory",
    )
    .unwrap();
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            tampered_candidate.manifest.unsigned.id,
            &tampered_candidate.directory,
        )
        .is_err()
    );

    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            base.manifest.unsigned.id,
            &candidate.directory,
        )
        .is_err()
    );
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            uuid::Uuid::nil(),
            &candidate.directory,
        )
        .is_err()
    );

    let missing_requested = generation_fixture(
        &root.join("missing-requested"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[("example.files", "files-v1")],
    );
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            missing_requested.manifest.unsigned.id,
            &missing_requested.directory,
        )
        .is_err()
    );

    let missing_active = generation_fixture(
        &root.join("missing-active"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[("example.notify", "notify-v2")],
    );
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            missing_active.manifest.unsigned.id,
            &missing_active.directory,
        )
        .is_err()
    );

    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^2",
            candidate.manifest.unsigned.id,
            &candidate.directory,
        )
        .is_err()
    );

    let unexpected_plugin = generation_fixture(
        &root.join("unexpected-plugin"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.notify", "notify-v2"),
            ("example.files", "files-v1"),
            ("example.injected", "injected-v1"),
        ],
    );
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            unexpected_plugin.manifest.unsigned.id,
            &unexpected_plugin.directory,
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn hash_only_plugin_generations_require_github_release_digest_provenance() {
    let root = temporary_root();
    let signing_key = SigningKey::from_bytes(&[44; 32]);
    let mut generation = generation_fixture(
        &root.join("generation"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[("example.plugin", "release payload")],
    );
    assert!(generation_plugin_manifest_paths(&generation).is_ok());

    let manifest_path = generation.directory.join("plugins/example.plugin.json");
    let mut plugin_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    plugin_manifest
        .as_object_mut()
        .unwrap()
        .remove("source_payload_sha256");
    let manifest_bytes = serde_json::to_vec(&plugin_manifest).unwrap();
    fs::write(&manifest_path, &manifest_bytes).unwrap();
    generation.manifest.unsigned.payload_sha256.insert(
        "plugins/example.plugin.json".into(),
        format!("{:x}", sha2::Sha256::digest(&manifest_bytes)),
    );
    assert!(generation_plugin_manifest_paths(&generation).is_err());

    plugin_manifest["source_payload_sha256"] = serde_json::Value::String("b".repeat(64));
    let manifest_bytes = serde_json::to_vec(&plugin_manifest).unwrap();
    fs::write(&manifest_path, &manifest_bytes).unwrap();
    generation.manifest.unsigned.payload_sha256.insert(
        "plugins/example.plugin.json".into(),
        format!("{:x}", sha2::Sha256::digest(&manifest_bytes)),
    );
    assert!(generation_plugin_manifest_paths(&generation).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn plugin_install_allows_only_the_verified_transitive_dependency_closure() {
    let root = temporary_root();
    let signing_key = SigningKey::from_bytes(&[43; 32]);
    let base = generation_fixture(
        &root.join("base"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[("example.files", "files-v1")],
    );
    let dependencies = BTreeMap::from([
        (
            "example.notify".to_owned(),
            BTreeMap::from([("example.provider".to_owned(), "^1".to_owned())]),
        ),
        (
            "example.provider".to_owned(),
            BTreeMap::from([("example.transitive".to_owned(), "^1".to_owned())]),
        ),
    ]);
    let candidate = generation_fixture_with_dependencies(
        &root.join("candidate"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.files", "files-v1"),
            ("example.notify", "notify-v1"),
            ("example.provider", "provider-v1"),
            ("example.transitive", "transitive-v1"),
        ],
        &dependencies,
    );
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            candidate.manifest.unsigned.id,
            &candidate.directory,
        )
        .is_ok()
    );

    let injected = generation_fixture_with_dependencies(
        &root.join("injected"),
        uuid::Uuid::new_v4(),
        &signing_key,
        &[
            ("example.files", "files-v1"),
            ("example.notify", "notify-v1"),
            ("example.provider", "provider-v1"),
            ("example.transitive", "transitive-v1"),
            ("example.injected", "injected-v1"),
        ],
        &dependencies,
    );
    assert!(
        validate_plugin_install_generation(
            Some(&base),
            "example.notify",
            "^1",
            injected.manifest.unsigned.id,
            &injected.directory,
        )
        .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_files_root_stays_inside_the_state_directory() {
    assert_eq!(
        managed_files_root(Path::new("/var/lib/homekhelper/homekhelper.db")),
        PathBuf::from("/var/lib/homekhelper/files")
    );
    assert_eq!(
        managed_files_root(Path::new("homekhelper.db")),
        PathBuf::from("files")
    );
}

#[tokio::test]
async fn generation_job_staging_is_confined_and_requires_a_manifest() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        "/run/homekhelper/privileged.sock",
    );
    let job = controller.create(false).await.unwrap();
    let staged = controller
        .stage(
            &job.id,
            vec![
                GenerationArtifactFile {
                    path: "generation.json".into(),
                    contents: br#"{"id":"00000000-0000-0000-0000-000000000001"}"#.to_vec(),
                },
                GenerationArtifactFile {
                    path: "bin/homekhelperd".into(),
                    contents: b"test daemon".to_vec(),
                },
                GenerationArtifactFile {
                    path: "plugins/example.wasm".into(),
                    contents: b"test module".to_vec(),
                },
            ],
        )
        .await
        .unwrap();
    assert_eq!(staged.state, "staged");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let generation = controller.inbox.join(&staged.id).join("generation");
        assert_eq!(
            fs::metadata(generation.join("bin/homekhelperd"))
                .unwrap()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(generation.join("plugins/example.wasm"))
                .unwrap()
                .mode()
                & 0o777,
            0o644
        );
    }
    let job_id = staged.id.parse::<uuid::Uuid>().unwrap();
    let expected_generation_id =
        uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
    let mut staged_job = controller.read_job(job_id).unwrap();
    staged_job.generation_id = Some(expected_generation_id);
    staged_job.state = Some("installing".into());
    controller.persist_job(job_id, &staged_job).unwrap();
    let receipt = root
        .join("build-results-fixture")
        .join(format!("{}.json", staged.id));
    fs::write(
        &receipt,
        format!(
            r#"{{"job_id":"{}","state":"completed","generation_id":"00000000-0000-0000-0000-000000000002"}}"#,
            staged.id
        ),
    )
    .unwrap();
    let pending = controller
        .list()
        .unwrap()
        .into_iter()
        .find(|status| status.id == staged.id)
        .unwrap();
    assert_eq!(pending.state, "installing");
    assert_eq!(
        pending.generation_id.as_deref(),
        Some("00000000-0000-0000-0000-000000000001")
    );
    fs::write(
        &receipt,
        format!(
            r#"{{"job_id":"{}","state":"completed","generation_id":"{}"}}"#,
            staged.id, expected_generation_id
        ),
    )
    .unwrap();
    let completed = controller
        .list()
        .unwrap()
        .into_iter()
        .find(|status| status.id == staged.id)
        .unwrap();
    assert_eq!(completed.state, "completed");
    assert_eq!(
        completed.generation_id.as_deref(),
        Some("00000000-0000-0000-0000-000000000001")
    );
    let invalid = controller.create(false).await.unwrap();
    assert!(
        controller
            .stage(
                &invalid.id,
                vec![GenerationArtifactFile {
                    path: "../escape".into(),
                    contents: Vec::new(),
                }],
            )
            .await
            .is_err()
    );
    let duplicate = controller.create(false).await.unwrap();
    assert!(
        controller
            .stage(
                &duplicate.id,
                vec![
                    GenerationArtifactFile {
                        path: "generation.json".into(),
                        contents: b"{}".to_vec(),
                    },
                    GenerationArtifactFile {
                        path: "generation.json".into(),
                        contents: b"{}".to_vec(),
                    },
                ],
            )
            .await
            .is_err()
    );
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn duplicate_plugin_install_requests_share_a_per_job_lock() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let controller = Arc::new(UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        root.join("unused.sock"),
    ));
    let id = uuid::Uuid::new_v4();
    let first_lock = controller.install_lock(id).await;
    let second_lock = controller.install_lock(id).await;
    assert!(Arc::ptr_eq(&first_lock, &second_lock));

    let guard = first_lock.lock().await;
    let (started, completed) = tokio::sync::oneshot::channel();
    let waiting_lock = Arc::clone(&second_lock);
    let task = tokio::spawn(async move {
        let _guard = waiting_lock.lock().await;
        let _ = started.send(());
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), completed)
            .await
            .is_err()
    );
    drop(guard);
    task.await.unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn generation_mutations_share_a_global_lock() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let controller = Arc::new(UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        root.join("unused.sock"),
    ));
    let guard = controller.generation_mutation_lock.lock().await;
    let (started, completed) = tokio::sync::oneshot::channel();
    let controller_for_task = Arc::clone(&controller);
    let task = tokio::spawn(async move {
        let _guard = controller_for_task.generation_mutation_lock.lock().await;
        let _ = started.send(());
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), completed)
            .await
            .is_err()
    );
    drop(guard);
    task.await.unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn retrying_interrupted_generation_restarts_same_job_id() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let socket = root.join("privileged.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let controller = UnixSocketGenerationJobController::new(&root.join("homekhelper.db"), socket);
    fs::create_dir_all(&controller.inbox).unwrap();
    let id = uuid::Uuid::new_v4();
    let generation_id = uuid::Uuid::new_v4();
    let job = GenerationJobFile {
        format_version: GENERATION_JOB_FORMAT_VERSION,
        activate: true,
        core_release_tag: None,
        core_release_prepared: false,
        plugin_operation: None,
        plugin_id: None,
        version_requirement: None,
        builder_base_generation_id: None,
        builder_base_generation_pinned: false,
        state: Some("installing".into()),
        generation_id: Some(generation_id),
        message: None,
    };
    controller.persist_job(id, &job).unwrap();
    let staged_directory = controller.inbox.join(id.to_string()).join("generation");
    fs::create_dir_all(&staged_directory).unwrap();
    fs::write(
        staged_directory.join("generation.json"),
        serde_json::to_vec(&serde_json::json!({ "id": generation_id })).unwrap(),
    )
    .unwrap();

    let worker = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(request, PrivilegedRequest::RunGenerationJob { job_id: id });
        let response =
            serde_json::to_vec(&PrivilegedResponse::GenerationJobStarted { job_id: id }).unwrap();
        stream.write_all(&response).await.unwrap();
    });

    let status = controller.start_generation_job(id).await.unwrap();
    assert_eq!(status.state, "installing");
    worker.await.unwrap();
    assert!(controller.job_path(id).is_file());
    assert_eq!(
        controller.list().unwrap().len(),
        1,
        "retry must reuse the existing job"
    );
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn root_pinned_core_release_stages_without_starting_or_activating_job() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let socket = root.join("privileged.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let controller = UnixSocketGenerationJobController::new(&root.join("homekhelper.db"), socket);
    let job = controller.create(false).await.unwrap();
    let job_id = uuid::Uuid::parse_str(&job.id).unwrap();
    let generation_id = uuid::Uuid::new_v4();

    let worker = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        let request: PrivilegedRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            request,
            PrivilegedRequest::PrepareCoreRelease {
                job_id,
                tag: "v1.2.3".into(),
            }
        );
        let response = serde_json::to_vec(&PrivilegedResponse::CoreReleaseCandidatePrepared {
            job_id,
            generation_id,
        })
        .unwrap();
        stream.write_all(&response).await.unwrap();
    });

    let staged = controller
        .prepare_core_release(&job.id, "v1.2.3")
        .await
        .unwrap();
    assert_eq!(staged.state, "staged");
    let expected_generation_id = generation_id.to_string();
    assert_eq!(
        staged.generation_id.as_deref(),
        Some(expected_generation_id.as_str())
    );
    assert!(
        !staged.activate,
        "preparation never changes the activation choice"
    );
    let persisted = controller.read_job(job_id).unwrap();
    assert!(persisted.core_release_prepared);
    assert_eq!(persisted.core_release_tag.as_deref(), Some("v1.2.3"));
    assert_eq!(persisted.state.as_deref(), Some("staged"));
    worker.await.unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn plugin_install_metadata_is_durable_and_bound_to_its_job_id() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let base_generation_id = uuid::Uuid::new_v4();
    let mut controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        root.join("unused.sock"),
    );
    controller.base_generation_id = Some(base_generation_id);
    fs::create_dir_all(&controller.inbox).unwrap();
    let id = uuid::Uuid::new_v4();
    let job = GenerationJobFile {
        format_version: GENERATION_JOB_FORMAT_VERSION,
        activate: true,
        core_release_tag: None,
        core_release_prepared: false,
        plugin_operation: Some("install".into()),
        plugin_id: Some("example.notify".into()),
        version_requirement: Some("^1.2.0".into()),
        builder_base_generation_id: Some(base_generation_id),
        builder_base_generation_pinned: true,
        state: Some("building".into()),
        generation_id: None,
        message: None,
    };
    controller.persist_job(id, &job).unwrap();
    let recovered = controller.read_job(id).unwrap();
    let status = controller.status(id, &recovered);
    assert_eq!(status.id, id.to_string());
    assert_eq!(status.plugin_id.as_deref(), Some("example.notify"));
    assert_eq!(status.version_requirement.as_deref(), Some("^1.2.0"));
    assert_eq!(status.state, "building");
    assert_eq!(
        recovered.builder_base_generation_id,
        Some(base_generation_id)
    );
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn plugin_install_retry_rejects_a_stale_base_generation() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let old_base = uuid::Uuid::new_v4();
    let current_base = uuid::Uuid::new_v4();
    let mut controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        root.join("unused.sock"),
    );
    controller.base_generation_id = Some(current_base);
    fs::create_dir_all(&controller.inbox).unwrap();
    fs::create_dir_all(&controller.results).unwrap();
    let id = uuid::Uuid::new_v4();
    let job = GenerationJobFile {
        format_version: GENERATION_JOB_FORMAT_VERSION,
        activate: true,
        core_release_tag: None,
        core_release_prepared: false,
        plugin_operation: Some("install".into()),
        plugin_id: Some("example.notify".into()),
        version_requirement: Some("^1.2.0".into()),
        builder_base_generation_id: Some(old_base),
        builder_base_generation_pinned: true,
        state: Some("failed".into()),
        generation_id: None,
        message: None,
    };
    controller.persist_job(id, &job).unwrap();

    let error = match controller
        .install_plugin(&id.to_string(), "example.notify", "^1.2.0")
        .await
    {
        Ok(_) => panic!("stale base generation must reject a plugin install retry"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("stale base generation"));
    let recovered = controller.read_job(id).unwrap();
    assert_eq!(recovered.builder_base_generation_id, Some(old_base));
    assert_eq!(recovered.state.as_deref(), Some("failed"));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn failed_generation_worker_is_reported_in_job_status() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        root.join("missing-privileged.sock"),
    );
    let job = controller.create(false).await.unwrap();
    let generation_id = uuid::Uuid::new_v4();
    controller
        .stage(
            &job.id,
            vec![GenerationArtifactFile {
                path: "generation.json".into(),
                contents: serde_json::to_vec(&serde_json::json!({ "id": generation_id })).unwrap(),
            }],
        )
        .await
        .unwrap();

    assert!(controller.start(&job.id).await.is_err());
    let failed = controller
        .list()
        .unwrap()
        .into_iter()
        .find(|status| status.id == job.id)
        .unwrap();
    assert_eq!(failed.state, "failed");
    let generation_id = generation_id.to_string();
    assert_eq!(
        failed.generation_id.as_deref(),
        Some(generation_id.as_str())
    );
    assert!(failed.message.unwrap().contains("server journal"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_worker_receipt_without_generation_id_updates_the_durable_job_status() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        root.join("unused.sock"),
    );
    fs::create_dir_all(&controller.inbox).unwrap();
    fs::create_dir_all(&controller.results).unwrap();
    let id = uuid::Uuid::new_v4();
    let generation_id = uuid::Uuid::new_v4();
    let job = GenerationJobFile {
        format_version: GENERATION_JOB_FORMAT_VERSION,
        activate: false,
        core_release_tag: None,
        core_release_prepared: false,
        plugin_operation: None,
        plugin_id: None,
        version_requirement: None,
        builder_base_generation_id: None,
        builder_base_generation_pinned: false,
        state: Some("installing".into()),
        generation_id: Some(generation_id),
        message: None,
    };
    controller.persist_job(id, &job).unwrap();
    fs::write(
        controller.results.join(format!("{id}.json")),
        serde_json::to_vec(&GenerationJobResultFile {
            job_id: id,
            state: Some("failed".into()),
            generation_id: None,
            message: Some("Deployment failed; inspect the server journal.".into()),
        })
        .unwrap(),
    )
    .unwrap();

    let status = controller.status(id, &job);
    assert_eq!(status.state, "failed");
    let generation_id = generation_id.to_string();
    assert_eq!(
        status.generation_id.as_deref(),
        Some(generation_id.as_str())
    );
    assert!(status.message.unwrap().contains("server journal"));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn generation_status_reader_ignores_a_symlink_without_following_it() {
    use std::os::unix::fs::symlink;

    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    let controller = UnixSocketGenerationJobController::new(
        &root.join("homekhelper.db"),
        root.join("unused.sock"),
    );
    let job = controller.create(false).await.unwrap();
    let id = uuid::Uuid::parse_str(&job.id).unwrap();
    let protected_file = root.join("protected.txt");
    fs::write(&protected_file, "leave this intact").unwrap();
    symlink(
        &protected_file,
        controller.results.join(format!("{id}.json")),
    )
    .unwrap();

    assert_eq!(
        fs::read_to_string(protected_file).unwrap(),
        "leave this intact"
    );
    assert_eq!(controller.list().unwrap()[0].state, "draft");
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn daemon_refuses_a_symbolic_generation_pointer() {
    let root = temporary_root();
    fs::create_dir_all(&root).unwrap();
    std::os::unix::fs::symlink("elsewhere", root.join("current")).unwrap();
    assert!(verified_current_generation(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn daemon_accepts_a_hash_only_generation_then_rejects_a_tampered_payload() {
    let root = temporary_root();
    let id = uuid::Uuid::new_v4();
    let directory = root.join(id.to_string());
    let payload = directory.join("bin/homekhelperd");
    fs::create_dir_all(payload.parent().unwrap()).unwrap();
    fs::write(&payload, b"known-good daemon payload").unwrap();

    let mut payload_sha256 = BTreeMap::new();
    payload_sha256.insert(
        "bin/homekhelperd".to_owned(),
        format!("{:x}", sha2::Sha256::digest(fs::read(&payload).unwrap())),
    );
    let unsigned = UnsignedGenerationManifest {
        id,
        format_version: 3,
        homekhelper_version: "test".to_owned(),
        target_os: std::env::consts::OS.to_owned(),
        target_arch: std::env::consts::ARCH.to_owned(),
        source_digest: "test".to_owned(),
        payload_sha256,
        signing_public_key: None,
    };
    fs::write(
        directory.join("generation.json"),
        serde_json::to_vec(&GenerationManifest {
            unsigned,
            signature: None,
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(root.join("current"), id.to_string()).unwrap();

    assert!(verified_current_generation(&root).is_ok());
    fs::write(&payload, b"tampered daemon payload").unwrap();
    assert!(verified_current_generation(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn daemon_registers_only_wasm_plugins_declared_by_the_generation_manifest() {
    let root = temporary_root();
    let id = uuid::Uuid::new_v4();
    let directory = root.join(id.to_string());
    let plugin_directory = directory.join("plugins");
    let payload_directory = plugin_directory.join("payloads");
    fs::create_dir_all(&payload_directory).unwrap();
    let payload_path = payload_directory.join("example.wasm");
    let dependency_payload_path = payload_directory.join("provider.wasm");
    fs::write(
        &payload_path,
        wat::parse_str(
            r#"(module
                (import "homekhelper" "can"
                    (func $can (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 0) "app:media")
                (data (i32.const 32) "app.view")
                (data (i32.const 64) "true")
                (data (i32.const 80) "false")
                (func (export "alloc") (param i32) (result i32) i32.const 128)
                (func (export "run") (param i32 i32) (result i64)
                    i32.const 0 i32.const 9 i32.const 32 i32.const 8 call $can
                    i32.const 1 i32.eq
                    if (result i64)
                        i64.const 17179869248
                    else
                        i64.const 21474836560
                    end))"#,
        )
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &dependency_payload_path,
        wat::parse_str(r#"(module (func (export "run")))"#).unwrap(),
    )
    .unwrap();
    let payload_digest =
        |path: &Path| format!("{:x}", sha2::Sha256::digest(fs::read(path).unwrap()));
    let example_payload_digest = payload_digest(&payload_path);
    let provider_payload_digest = payload_digest(&dependency_payload_path);
    let plugin_manifest_path = plugin_directory.join("example.wasm.json");
    fs::write(
        &plugin_manifest_path,
        serde_json::json!({
            "format_version": 1,
            "id": "example.wasm",
            "name": "Example WASM",
            "version": "1.0.0",
            "kind": "wasm",
            "payload": "plugins/payloads/example.wasm",
            "source_repository": "example-owner/example-plugin",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "source_manifest_path": "plugin.json",
            "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "source_payload_path": "example.wasm",
            "source_payload_sha256": example_payload_digest,
            "source_release_tag": "v1.0.0",
            "source_release_asset": "example.wasm",
            "export": "run",
            "invocation_abi_version": 2,
            "capabilities": [],
            "dependencies": {"provider.wasm": "^1.0.0"},
            "authorization_requirements": [{
                "json_pointer": "/target",
                "resource_prefix": "app:",
                "action": "app.view"
            }],
            "ui": [{
                "type": "workspace_page",
                "workspace_id": "connectivity",
                "workspace_title": "Connectivity",
                "workspace_icon": "network",
                "route": "/plugins/example.wasm",
                "title": "Example panel",
                "icon": "plug"
            }],
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        plugin_directory.join("provider.wasm.json"),
        serde_json::json!({
            "format_version": 1,
            "id": "provider.wasm",
            "name": "Provider WASM",
            "version": "1.0.0",
            "kind": "wasm",
            "payload": "plugins/payloads/provider.wasm",
            "source_repository": "example-owner/example-plugin",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "source_manifest_path": "provider.json",
            "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "source_payload_path": "provider.wasm",
            "source_payload_sha256": provider_payload_digest,
            "source_release_tag": "v1.0.0",
            "source_release_asset": "provider.wasm",
            "export": "run",
            "capabilities": [],
        })
        .to_string(),
    )
    .unwrap();
    let mut payload_sha256 = BTreeMap::new();
    for relative in [
        "plugins/example.wasm.json",
        "plugins/payloads/example.wasm",
        "plugins/provider.wasm.json",
        "plugins/payloads/provider.wasm",
    ] {
        payload_sha256.insert(
            relative.to_owned(),
            format!(
                "{:x}",
                sha2::Sha256::digest(fs::read(directory.join(relative)).unwrap())
            ),
        );
    }
    let unsigned = UnsignedGenerationManifest {
        id,
        format_version: 3,
        homekhelper_version: "test".to_owned(),
        target_os: std::env::consts::OS.to_owned(),
        target_arch: std::env::consts::ARCH.to_owned(),
        source_digest: "test".to_owned(),
        payload_sha256,
        signing_public_key: None,
    };
    let manifest = serde_json::json!({
        "id": unsigned.id,
        "format_version": unsigned.format_version,
        "homekhelper_version": unsigned.homekhelper_version,
        "target_os": unsigned.target_os,
        "target_arch": unsigned.target_arch,
        "source_digest": unsigned.source_digest,
        "payload_sha256": unsigned.payload_sha256,
    });
    fs::write(
        directory.join("generation.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(root.join("current"), id.to_string()).unwrap();

    let generation = verified_current_generation(&root).unwrap().unwrap();
    let core = Arc::new(Core::new(
        StateStore::open(root.join("homekhelper.db")).unwrap(),
    ));
    register_generation_plugins(&core, &generation)
        .await
        .unwrap();
    assert_eq!(core.plugins.list().len(), 2);
    assert!(core.plugins.get("provider.wasm").is_some());
    assert!(core.plugins.get("example.wasm").is_some());
    assert!(core.plugins.ui_contributions().iter().any(|(plugin, item)| {
        plugin == "example.wasm"
            && matches!(item, UiContribution::WorkspacePage { title, .. } if title == "Example panel")
    }));
    let plugin = core.plugins.get("example.wasm").unwrap();
    let input = serde_json::json!({
        "payload":"round trip through generation manifest",
        "target":"media"
    });
    let requirements = plugin
        .authorization_requirements("run", &input)
        .await
        .unwrap();
    assert_eq!(requirements.len(), 1);
    assert_eq!(requirements[0].resource, "app:media");
    assert_eq!(requirements[0].action, "app.view");
    let mut subject = homekhelper_auth::Subject::bootstrap_admin();
    subject.username = "alice".into();
    core.policy
        .upsert_rule(&homekhelper_core::AclRule {
            id: "wasm-target-allow".into(),
            priority: 10,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "app:media".into(),
            action: "app.view".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&homekhelper_core::AclRule {
            id: "wasm-target-deny".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "app:media".into(),
            action: "app.view".into(),
            effect: homekhelper_core::AclEffect::Deny,
        })
        .unwrap();
    let invocation_context = || {
        homekhelper_plugin_api::InvocationContext::new(
            subject.clone(),
            homekhelper_api::core_invocation_authorizer(core.clone(), subject.clone()),
        )
    };
    assert_eq!(
        plugin
            .invoke_with_context("run", input.clone(), invocation_context())
            .await
            .unwrap(),
        serde_json::json!(false),
        "the hash-verified WASM guest must receive the central author's deny decision"
    );
    core.policy.remove_rule("wasm-target-deny").unwrap();
    assert_eq!(
        plugin
            .invoke_with_context("run", input.clone(), invocation_context())
            .await
            .unwrap(),
        serde_json::json!(true),
        "the same hash-verified WASM guest must receive the central author's allow decision"
    );
    let controller =
        GenerationPluginController::new(Arc::clone(&core), Arc::new(generation)).unwrap();
    let statuses = controller.list().unwrap();
    let example_status = statuses
        .iter()
        .find(|status| status.id == "example.wasm")
        .unwrap();
    assert_eq!(example_status.dependencies, ["provider.wasm"]);
    assert!(example_status.dependencies_ready);
    assert!(example_status.enabled_dependents.is_empty());
    let provider_status = statuses
        .iter()
        .find(|status| status.id == "provider.wasm")
        .unwrap();
    assert_eq!(provider_status.enabled_dependents, ["example.wasm"]);
    assert!(
        controller
            .set_enabled("provider.wasm", false)
            .await
            .is_err()
    );
    controller.set_enabled("example.wasm", false).await.unwrap();
    assert!(core.plugins.get("example.wasm").is_none());
    assert!(
        core.plugins
            .ui_contributions()
            .iter()
            .all(|(plugin, _)| plugin != "example.wasm")
    );
    assert!(core.plugins.get("provider.wasm").is_some());
    core.plugins.unregister("provider.wasm").await.unwrap();
    register_generation_plugins(&core, &controller.generation)
        .await
        .unwrap();
    assert!(core.plugins.get("example.wasm").is_none());
    assert!(!controller.list().unwrap()[0].loaded);
    assert_eq!(
        core.state
            .get(EXTERNAL_PLUGIN_STATE_NAMESPACE, "example.wasm")
            .unwrap()
            .as_deref(),
        Some("disabled")
    );
    controller.set_enabled("example.wasm", true).await.unwrap();
    assert!(core.plugins.get("example.wasm").is_some());
    assert!(core.plugins.ui_contributions().iter().any(|(plugin, item)| {
        plugin == "example.wasm"
            && matches!(item, UiContribution::WorkspacePage { title, .. } if title == "Example panel")
    }));
    assert!(controller.list().unwrap()[0].loaded);
    core.state
        .put(
            EXTERNAL_PLUGIN_STATE_NAMESPACE,
            "example.wasm",
            "unexpected",
        )
        .unwrap();
    assert!(controller.list().is_err());
    core.plugins.shutdown().await.unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn daemon_registers_a_hash_verified_native_v3_c_abi_plugin() {
    let root = temporary_root();
    let id = uuid::Uuid::new_v4();
    let directory = root.join(id.to_string());
    let plugin_directory = directory.join("plugins");
    let payload_directory = plugin_directory.join("payloads");
    fs::create_dir_all(&payload_directory).unwrap();
    let payload_path = payload_directory.join("example.native.so");
    let source_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../homekhelper-plugin-runtime/examples/native_echo_v3.c");
    let include_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let compiler = Command::new("cc")
        .arg("-I")
        .arg(include_path)
        .args(["-shared", "-fPIC", "-o"])
        .arg(&payload_path)
        .arg(&source_path)
        .output()
        .unwrap();
    assert!(
        compiler.status.success(),
        "compile native plugin fixture: {}",
        String::from_utf8_lossy(&compiler.stderr)
    );
    let payload_digest = format!(
        "{:x}",
        sha2::Sha256::digest(fs::read(&payload_path).unwrap())
    );
    let plugin_manifest_path = plugin_directory.join("example.native.json");
    fs::write(
        &plugin_manifest_path,
        serde_json::json!({
            "format_version": 1,
            "id": "example.native-v3-echo",
            "name": "Native V3 Echo",
            "version": "1.0.0",
            "kind": "native",
            "payload": "plugins/payloads/example.native.so",
            "source_repository": "example-owner/example-plugin",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "source_manifest_path": "plugin.json",
            "source_manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "source_payload_path": "plugin.so",
            "source_payload_sha256": payload_digest,
            "source_release_tag": "v1.0.0",
            "source_release_asset": "plugin.so",
        })
        .to_string(),
    )
    .unwrap();

    let mut payload_sha256 = BTreeMap::new();
    for relative in [
        "plugins/example.native.json",
        "plugins/payloads/example.native.so",
    ] {
        payload_sha256.insert(
            relative.to_owned(),
            format!(
                "{:x}",
                sha2::Sha256::digest(fs::read(directory.join(relative)).unwrap())
            ),
        );
    }
    let unsigned = UnsignedGenerationManifest {
        id,
        format_version: 3,
        homekhelper_version: "test".to_owned(),
        target_os: std::env::consts::OS.to_owned(),
        target_arch: std::env::consts::ARCH.to_owned(),
        source_digest: "test".to_owned(),
        payload_sha256,
        signing_public_key: None,
    };
    let manifest = serde_json::json!({
        "id": unsigned.id,
        "format_version": unsigned.format_version,
        "homekhelper_version": unsigned.homekhelper_version,
        "target_os": unsigned.target_os,
        "target_arch": unsigned.target_arch,
        "source_digest": unsigned.source_digest,
        "payload_sha256": unsigned.payload_sha256,
    });
    fs::write(
        directory.join("generation.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(root.join("current"), id.to_string()).unwrap();

    let generation = verified_current_generation(&root).unwrap().unwrap();
    let core = Arc::new(Core::new(
        StateStore::open(root.join("homekhelper.db")).unwrap(),
    ));
    register_generation_plugins(&core, &generation)
        .await
        .unwrap();
    assert_eq!(core.plugins.list().len(), 1);
    assert_eq!(core.plugins.list()[0].id, "example.native-v3-echo");
    core.plugins.shutdown().await.unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "run with tools/native_rust_v4_signed_daemon_test.sh to build the cdylib first"]
async fn daemon_loads_standalone_native_rust_v4_from_signed_generation() {
    let native_library = PathBuf::from(
        std::env::var_os("HOMEKHELPER_NATIVE_RUST_V4_EXAMPLE")
            .expect("test script supplies the built Rust V4 cdylib"),
    );
    let metadata = fs::symlink_metadata(&native_library).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink());

    let root = temporary_root();
    let id = uuid::Uuid::new_v4();
    let directory = root.join(id.to_string());
    let plugin_directory = directory.join("plugins");
    let payload_directory = plugin_directory.join("payloads");
    fs::create_dir_all(&payload_directory).unwrap();
    let payload_path = payload_directory.join("native-rust-v4.so");
    fs::copy(&native_library, &payload_path).unwrap();

    let mut plugin_manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../../examples/native-rust-v4/plugin.json")).unwrap();
    plugin_manifest["payload"] =
        serde_json::Value::String("plugins/payloads/native-rust-v4.so".to_owned());
    let plugin_manifest_path = plugin_directory.join("native-rust-v4.json");
    fs::write(
        &plugin_manifest_path,
        serde_json::to_vec(&plugin_manifest).unwrap(),
    )
    .unwrap();

    let signing_key = SigningKey::from_bytes(&[31; 32]);
    let public_key = signing_key.verifying_key().to_bytes();
    let payload_sha256 = BTreeMap::from([
        (
            "plugins/native-rust-v4.json".to_owned(),
            format!(
                "{:x}",
                sha2::Sha256::digest(fs::read(&plugin_manifest_path).unwrap())
            ),
        ),
        (
            "plugins/payloads/native-rust-v4.so".to_owned(),
            format!(
                "{:x}",
                sha2::Sha256::digest(fs::read(&payload_path).unwrap())
            ),
        ),
    ]);
    let unsigned = UnsignedGenerationManifest {
        id,
        format_version: 2,
        homekhelper_version: "test".to_owned(),
        target_os: std::env::consts::OS.to_owned(),
        target_arch: std::env::consts::ARCH.to_owned(),
        source_digest: "native-rust-v4-example-test".to_owned(),
        payload_sha256,
        signing_public_key: Some(hex(&public_key)),
    };
    let signature = signing_key.sign(&serde_json::to_vec(&unsigned).unwrap());
    let generation_manifest = serde_json::json!({
        "id": unsigned.id,
        "format_version": unsigned.format_version,
        "homekhelper_version": unsigned.homekhelper_version,
        "target_os": unsigned.target_os,
        "target_arch": unsigned.target_arch,
        "source_digest": unsigned.source_digest,
        "payload_sha256": unsigned.payload_sha256,
        "signing_public_key": unsigned.signing_public_key,
        "signature": hex(&signature.to_bytes()),
    });
    fs::write(
        directory.join("generation.json"),
        serde_json::to_vec(&generation_manifest).unwrap(),
    )
    .unwrap();
    fs::write(root.join("current"), id.to_string()).unwrap();

    let generation = verified_current_generation(&root).unwrap().unwrap();
    let core = Arc::new(Core::new(
        StateStore::open(root.join("homekhelper.db")).unwrap(),
    ));
    register_generation_plugins(&core, &generation)
        .await
        .unwrap();
    let plugin_id = "example.native-rust-v4-echo";
    let plugin = core.plugins.get(plugin_id).unwrap();
    assert_eq!(plugin.metadata().name, "Rust V4 Echo");
    assert_eq!(plugin.operations().len(), 1);

    let mut subject = homekhelper_auth::Subject::bootstrap_admin();
    subject.username = "native-rust-v4-integration".to_owned();
    let resource = format!("plugin:{plugin_id}");
    core.policy
        .upsert_rule(&homekhelper_core::AclRule {
            id: "native-rust-v4-integration-allow".to_owned(),
            priority: 10,
            subject: homekhelper_core::AclSubject::User(subject.username.clone()),
            resource: resource.clone(),
            action: "app.open".to_owned(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let policy = core
        .policy
        .evaluate(
            &subject,
            &homekhelper_core::PolicyRequest {
                resource: resource.clone(),
                action: "app.open".to_owned(),
                context: BTreeMap::new(),
            },
        )
        .await;
    assert!(policy.allowed);
    let context = homekhelper_plugin_api::InvocationContext::new(
        subject.clone(),
        homekhelper_api::core_invocation_authorizer(core.clone(), subject),
    )
    .with_authorized_decisions([homekhelper_plugin_api::InvocationAuthorizationDecision {
        resource,
        action: "app.open".to_owned(),
        allowed: policy.allowed,
    }])
    .unwrap();
    assert_eq!(
        plugin
            .invoke_with_context("echo", serde_json::json!({"message":"signed"}), context)
            .await
            .unwrap(),
        serde_json::json!({"message":"signed"})
    );

    core.plugins.shutdown().await.unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn signed_native_v4_manifest_routes_nested_resource_through_central_acl() {
    let root = temporary_root();
    let id = uuid::Uuid::new_v4();
    let directory = root.join(id.to_string());
    let plugin_directory = directory.join("plugins");
    let payload_directory = plugin_directory.join("payloads");
    fs::create_dir_all(&payload_directory).unwrap();
    let payload_path = payload_directory.join("policy.so");
    let source_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../homekhelper-plugin-runtime/examples/native_echo_v4.c");
    let include_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
    let compiler = Command::new("cc")
        .arg("-I")
        .arg(include_path)
        .args(["-shared", "-fPIC", "-o"])
        .arg(&payload_path)
        .arg(&source_path)
        .output()
        .unwrap();
    assert!(
        compiler.status.success(),
        "compile native V4 policy fixture: {}",
        String::from_utf8_lossy(&compiler.stderr)
    );

    let plugin_manifest_path = plugin_directory.join("example.native-v4.json");
    let plugin_manifest = serde_json::json!({
        "format_version": 1,
        "id": "example.native-v4-policy",
        "name": "Native V4 Policy",
        "version": "1.0.0",
        "kind": "native",
        "payload": "plugins/payloads/policy.so",
        "operations": [{
            "operation": {
                "id": "check",
                "title": "Check target access",
                "description": "Check a generation-bound resource binding through central policy.",
                "kind": "query",
                "capability": "app.open",
                "input_example": {"resource":"worker", "target":"private"}
            },
            "primary_resource": {
                "json_pointer":"/resource",
                "resource_prefix":"app:",
                "action":"app.open"
            },
            "authorization_requirements": [{
                "json_pointer":"/target",
                "resource_prefix":"file:/",
                "action":"file.read"
            }]
        }, {
            "operation": {
                "id": "check-log",
                "title": "Check optional log access",
                "description": "Receive logging only when separately authorized.",
                "kind": "query",
                "capability": "app.open",
                "input_example": {"resource":"worker", "target":"private"}
            },
            "host_capabilities": ["log"],
            "primary_resource": {
                "json_pointer":"/resource",
                "resource_prefix":"app:",
                "action":"app.open"
            },
            "authorization_requirements": [{
                "json_pointer":"/target",
                "resource_prefix":"file:/",
                "action":"file.read"
            }]
        }]
    });
    fs::write(
        &plugin_manifest_path,
        serde_json::to_vec(&plugin_manifest).unwrap(),
    )
    .unwrap();

    let signing_key = SigningKey::from_bytes(&[15; 32]);
    let public_key = signing_key.verifying_key().to_bytes();
    let mut payload_sha256 = BTreeMap::new();
    for relative in [
        "plugins/example.native-v4.json",
        "plugins/payloads/policy.so",
    ] {
        payload_sha256.insert(
            relative.to_owned(),
            format!(
                "{:x}",
                sha2::Sha256::digest(fs::read(directory.join(relative)).unwrap())
            ),
        );
    }
    let unsigned = UnsignedGenerationManifest {
        id,
        format_version: 2,
        homekhelper_version: "test".to_owned(),
        target_os: std::env::consts::OS.to_owned(),
        target_arch: std::env::consts::ARCH.to_owned(),
        source_digest: "test".to_owned(),
        payload_sha256,
        signing_public_key: Some(hex(&public_key)),
    };
    let signature = signing_key.sign(&serde_json::to_vec(&unsigned).unwrap());
    let manifest = serde_json::json!({
        "id": unsigned.id,
        "format_version": unsigned.format_version,
        "homekhelper_version": unsigned.homekhelper_version,
        "target_os": unsigned.target_os,
        "target_arch": unsigned.target_arch,
        "source_digest": unsigned.source_digest,
        "payload_sha256": unsigned.payload_sha256,
        "signing_public_key": unsigned.signing_public_key,
        "signature": hex(&signature.to_bytes()),
    });
    fs::write(
        directory.join("generation.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(root.join("current"), id.to_string()).unwrap();

    let generation = verified_current_generation(&root).unwrap().unwrap();
    let core = Arc::new(Core::new(
        StateStore::open(root.join("homekhelper.db")).unwrap(),
    ));
    register_generation_plugins(&core, &generation)
        .await
        .unwrap();
    let plugin = core.plugins.get("example.native-v4-policy").unwrap();
    assert_eq!(plugin.operations().len(), 2);
    let input = serde_json::json!({"resource":"worker", "target":"private"});
    assert_eq!(
        plugin.operation_resource("check", &input).unwrap(),
        "app:worker"
    );
    let requirements = plugin
        .authorization_requirements("check", &input)
        .await
        .unwrap();
    assert_eq!(requirements.len(), 1);
    assert_eq!(requirements[0].resource, "file:/private");

    core.policy
        .upsert_rule(&homekhelper_core::AclRule {
            id: "native-v4-primary-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "app:worker".into(),
            action: "app.open".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    core.policy
        .upsert_rule(&homekhelper_core::AclRule {
            id: "native-v4-target-deny".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "file:/private".into(),
            action: "file.read".into(),
            effect: homekhelper_core::AclEffect::Deny,
        })
        .unwrap();
    let subject = homekhelper_auth::Subject {
        id: uuid::Uuid::new_v4(),
        username: "alice".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    let primary = core
        .policy
        .evaluate(
            &subject,
            &homekhelper_core::PolicyRequest {
                resource: "app:worker".into(),
                action: "app.open".into(),
                context: BTreeMap::new(),
            },
        )
        .await;
    let nested = core
        .policy
        .evaluate(
            &subject,
            &homekhelper_core::PolicyRequest {
                resource: requirements[0].resource.clone(),
                action: requirements[0].action.clone(),
                context: BTreeMap::new(),
            },
        )
        .await;
    assert!(primary.allowed, "primary ACL should allow the operation");
    assert!(
        !nested.allowed,
        "nested resource ACL must deny before invoke"
    );

    // Exercise the entire signed-generation -> native adapter -> central authorizer path.
    // Operation permissions have already been checked above; the adapter must still ask the
    // central authorizer before exposing any optional host callback to the native plugin.
    core.policy
        .upsert_rule(&homekhelper_core::AclRule {
            id: "native-v4-target-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "file:/private".into(),
            action: "file.read".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    let decisions = [
        homekhelper_plugin_api::InvocationAuthorizationDecision {
            resource: "app:worker".into(),
            action: "app.open".into(),
            allowed: true,
        },
        homekhelper_plugin_api::InvocationAuthorizationDecision {
            resource: "file:/private".into(),
            action: "file.read".into(),
            allowed: true,
        },
    ];
    let invocation_context = || {
        homekhelper_plugin_api::InvocationContext::new(
            subject.clone(),
            homekhelper_api::core_invocation_authorizer(core.clone(), subject.clone()),
        )
        .with_authorized_decisions(decisions.clone())
        .unwrap()
    };
    let plugin = core.plugins.get("example.native-v4-policy").unwrap();
    let input = serde_json::json!({"resource":"worker", "target":"private"});
    assert_eq!(
        plugin
            .invoke_with_context("check", input.clone(), invocation_context())
            .await
            .unwrap(),
        serde_json::json!({"allowed":true,"missing":false})
    );
    assert_eq!(
        plugin
            .invoke_with_context("check-log", input.clone(), invocation_context())
            .await
            .unwrap(),
        serde_json::json!({"allowed":true,"missing":false,"logged":false}),
        "a signed host capability is a request, not an ACL grant"
    );
    core.policy
        .upsert_rule(&homekhelper_core::AclRule {
            id: "native-v4-log-allow".into(),
            priority: 100,
            subject: homekhelper_core::AclSubject::User("alice".into()),
            resource: "plugin:example.native-v4-policy".into(),
            action: "plugin.host.log".into(),
            effect: homekhelper_core::AclEffect::Allow,
        })
        .unwrap();
    assert_eq!(
        plugin
            .invoke_with_context("check-log", input, invocation_context())
            .await
            .unwrap(),
        serde_json::json!({"allowed":true,"missing":false,"logged":true})
    );
    core.plugins.shutdown().await.unwrap();
    fs::remove_dir_all(root).unwrap();
}
