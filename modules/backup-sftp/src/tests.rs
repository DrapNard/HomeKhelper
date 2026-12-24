use super::*;
use homekhelper_events::EventBus;
use homekhelper_plugin_api::{
    InvocationAuthorizationDecision, InvocationAuthorizer, InvocationContext, PluginContext,
};
use homekhelper_secrets::SecretBackendKind;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingSecrets(AtomicUsize);

#[async_trait]
impl SecretStore for CountingSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }
    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        Ok(())
    }
    async fn get(&self, namespace: &str, _: &str) -> Result<Option<Vec<u8>>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Some(if namespace == SIGNING_SECRET_NAMESPACE {
            vec![42; 32]
        } else {
            b"test-private-key".to_vec()
        }))
    }
    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

struct RejectingAdapter;

#[async_trait]
impl SftpTransferAdapter for RejectingAdapter {
    async fn verify_host_key(&self, _: &SftpEndpoint) -> Result<VerifiedSftpHost> {
        bail!("pinned host key did not match")
    }
    async fn upload(&self, _: SftpTransferRequest) -> Result<SftpTransferReport> {
        bail!("upload must not run after a failed host-key verification")
    }
    async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
        bail!("listing must not run after a failed host-key verification")
    }
    async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
        bail!("manifest fetch must not run after a failed host-key verification")
    }
    async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
        bail!("payload download must not run after a failed host-key verification")
    }
}

struct RestoreAuthorizationProbe {
    files_root: PathBuf,
    saw_staging_before_authorization: AtomicBool,
    denied_resource: String,
}

#[async_trait]
impl InvocationAuthorizer for RestoreAuthorizationProbe {
    async fn can(&self, resource: &str, _: &str) -> Result<bool> {
        let found_staging = fs::read_dir(&self.files_root)?.any(|entry| {
            entry.is_ok_and(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".homekhelper-sftp-restore-")
            })
        });
        self.saw_staging_before_authorization
            .store(found_staging, Ordering::SeqCst);
        Ok(resource != self.denied_resource)
    }
}

struct RestoreAuthorizationAdapter {
    manifest: Vec<u8>,
    downloads: AtomicUsize,
}

struct RevokingRestoreAuthorizer {
    revoked: Arc<AtomicBool>,
    checks: AtomicUsize,
}

#[async_trait]
impl InvocationAuthorizer for RevokingRestoreAuthorizer {
    async fn can(&self, resource: &str, _: &str) -> Result<bool> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        Ok(!self.revoked.load(Ordering::SeqCst) || resource == "file:/restored")
    }
}

struct RevokingRestoreAdapter {
    manifest: Vec<u8>,
    revoked: Arc<AtomicBool>,
}

#[async_trait]
impl SftpTransferAdapter for RevokingRestoreAdapter {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
        VerifiedSftpHost::from_verified_key(
            endpoint,
            format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
        )
    }

    async fn upload(&self, _: SftpTransferRequest) -> Result<SftpTransferReport> {
        bail!("upload is not used by the ACL revalidation test")
    }

    async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
        bail!("version listing is not used by the ACL revalidation test")
    }

    async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
        Ok(self.manifest.clone())
    }

    async fn download_payload(&self, request: SftpPayloadRequest) -> Result<()> {
        let payload = request.destination.join("payload");
        fs::create_dir_all(&payload)?;
        fs::write(payload.join("backup.txt"), b"backup data")?;
        self.revoked.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait]
impl SftpTransferAdapter for RestoreAuthorizationAdapter {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
        VerifiedSftpHost::from_verified_key(
            endpoint,
            format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
        )
    }

    async fn upload(&self, _: SftpTransferRequest) -> Result<SftpTransferReport> {
        bail!("upload is not used by the restore authorization test")
    }

    async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
        bail!("version listing is not used by the restore authorization test")
    }

    async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
        Ok(self.manifest.clone())
    }

    async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
        self.downloads.fetch_add(1, Ordering::SeqCst);
        bail!("payload download must not run for a denied restore")
    }
}

struct InspectingAdapter {
    expected_source: PathBuf,
}

#[derive(Default)]
struct RestartRecoveryAdapter {
    uploads: AtomicUsize,
    cleanup_requests: Mutex<Vec<(String, String, Vec<SftpStagingEntry>)>>,
    published: Mutex<BTreeMap<String, Vec<u8>>>,
    lose_first_upload_response: AtomicBool,
    publish_before_lost_response: AtomicBool,
}

#[async_trait]
impl SftpTransferAdapter for InspectingAdapter {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
        VerifiedSftpHost::from_verified_key(
            endpoint,
            format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
        )
    }

    async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
        assert_eq!(request.source, self.expected_source);
        assert_eq!(request.plan_id, "offsite");
        assert!(valid_version_id(&request.version_id));
        assert_eq!(request.manifest_signing_key.len(), 32);
        assert_eq!(request.files, 1);
        assert_eq!(request.bytes, b"Files-root payload".len() as u64);
        assert_eq!(request.credential(), b"test-private-key");
        Ok(SftpTransferReport {
            files: request.files,
            bytes: request.bytes,
            remote_path: "/backups/version-1".into(),
        })
    }

    async fn list_versions(&self, request: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
        assert_eq!(request.credential(), b"test-private-key");
        Ok(Vec::new())
    }

    async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
        bail!("manifest fetch is not used by this test adapter")
    }

    async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
        bail!("payload download is not used by this test adapter")
    }
}

#[async_trait]
impl SftpTransferAdapter for RestartRecoveryAdapter {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
        VerifiedSftpHost::from_verified_key(
            endpoint,
            format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
        )
    }

    async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
        let call = self.uploads.fetch_add(1, Ordering::SeqCst);
        let manifest = build_signed_manifest(
            &request.source,
            &request.plan_id,
            &request.version_id,
            &SigningKey::from_bytes(
                request
                    .manifest_signing_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("invalid test signing key"))?,
            ),
        )?;
        if call == 0
            && self
                .lose_first_upload_response
                .swap(false, Ordering::SeqCst)
        {
            if self.publish_before_lost_response.load(Ordering::SeqCst) {
                self.published
                    .lock()
                    .unwrap()
                    .insert(request.version_id, manifest);
            }
            bail!("simulated server commit with lost upload response")
        }
        self.published
            .lock()
            .unwrap()
            .insert(request.version_id.clone(), manifest);
        Ok(SftpTransferReport {
            files: request.files,
            bytes: request.bytes,
            remote_path: format!("{}/{}", request.endpoint.remote_path, request.version_id),
        })
    }

    async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
        Ok(self
            .published
            .lock()
            .unwrap()
            .keys()
            .map(|id| SftpRemoteVersion {
                id: id.clone(),
                remote_path: format!("/backups/home/{id}"),
                integrity: SftpRemoteIntegrity::Unverified,
            })
            .collect())
    }

    async fn fetch_manifest(&self, request: SftpManifestRequest) -> Result<Vec<u8>> {
        self.published
            .lock()
            .unwrap()
            .get(&request.version_id)
            .cloned()
            .context("simulated published manifest is missing")
    }

    async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
        bail!("payload download is not used by this test adapter")
    }

    async fn cleanup_staging(&self, request: SftpStagingCleanupRequest) -> Result<()> {
        assert!(valid_stage_uuid(&request.stage_uuid));
        assert_eq!(request.credential(), b"test-private-key");
        self.cleanup_requests.lock().unwrap().push((
            request.endpoint.remote_path,
            request.version_id,
            request.entries,
        ));
        Ok(())
    }
}

fn plan() -> SftpBackupPlan {
    SftpBackupPlan {
        id: "offsite".into(),
        name: "Offsite".into(),
        host: "backup.example.test".into(),
        port: 22,
        username: "homekhelper".into(),
        remote_path: "/backups/home".into(),
        host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        credential_secret_key: "backup.sftp.offsite.key".into(),
        enabled: true,
    }
}

#[test]
fn sftp_source_supports_the_files_root_without_changing_legacy_paths() {
    let root =
        std::env::temp_dir().join(format!("homekhelper-sftp-roots-{}", uuid::Uuid::new_v4()));
    let data_root = root.join("data");
    let files_root = root.join("files");
    fs::create_dir_all(data_root.join("legacy")).unwrap();
    fs::write(data_root.join("legacy/file.txt"), b"legacy").unwrap();
    fs::create_dir_all(files_root.join("documents")).unwrap();
    fs::write(files_root.join("documents/file.txt"), b"files").unwrap();

    let legacy = inspect_managed_source(&data_root, Some(&files_root), "legacy", 64).unwrap();
    let managed_files =
        inspect_managed_source(&data_root, Some(&files_root), "files/documents", 64).unwrap();
    assert!(legacy.path.starts_with(data_root.canonicalize().unwrap()));
    assert!(
        managed_files
            .path
            .starts_with(files_root.canonicalize().unwrap())
    );
    assert!(inspect_managed_source(&data_root, Some(&files_root), "files/../data", 64).is_err());
    assert!(inspect_managed_source(&data_root, Some(&files_root), "files/", 64).is_err());
    assert!(inspect_managed_source(&data_root, Some(&files_root), "files/.", 64).is_err());
    assert!(inspect_managed_source(&data_root, None, "files/documents", 64).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn transfer_snapshot_copies_only_regular_entries_inside_the_managed_root() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-snapshot-{}",
        uuid::Uuid::new_v4()
    ));
    let source = root.join("source");
    let snapshot = root.join("private").join("source");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::create_dir_all(snapshot.parent().unwrap()).unwrap();
    fs::write(source.join("nested/file.txt"), b"bounded snapshot").unwrap();

    let stats = snapshot_managed_source(&source, &root, &snapshot, 64).unwrap();
    assert_eq!(stats.files, 1);
    assert_eq!(stats.bytes, b"bounded snapshot".len() as u64);
    assert_eq!(
        fs::read(snapshot.join("nested/file.txt")).unwrap(),
        b"bounded snapshot"
    );
    assert!(snapshot_managed_source(&source, &root, &root.join("too-small"), 1).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn transfer_snapshot_refuses_symlink_files_and_directories() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-snapshot-links-{}",
        uuid::Uuid::new_v4()
    ));
    let source = root.join("source");
    let snapshot = root.join("private").join("source");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::create_dir_all(snapshot.parent().unwrap()).unwrap();
    fs::write(root.join("outside.txt"), b"outside").unwrap();
    symlink(root.join("outside.txt"), source.join("nested/link.txt")).unwrap();

    assert!(snapshot_managed_source(&source, &root, &snapshot, 64).is_err());
    assert!(!snapshot.exists());
    fs::remove_file(source.join("nested/link.txt")).unwrap();
    fs::remove_dir(source.join("nested")).unwrap();
    symlink(root.join("outside.txt"), source.join("nested")).unwrap();
    assert!(snapshot_managed_source(&source, &root, &snapshot, 64).is_err());
    assert!(!snapshot.exists());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn source_walk_refuses_excessive_directory_depth_before_copying() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-deep-source-{}",
        uuid::Uuid::new_v4()
    ));
    let mut path = root.join("source");
    for _ in 0..=MAX_SOURCE_DEPTH {
        path.push("d");
    }
    fs::create_dir_all(&path).unwrap();
    assert!(inspect_managed_source(&root, None, "source", 1).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn plans_are_inert_but_validate_all_network_and_secret_boundaries() {
    assert!(validate_plan(&plan()).is_ok());
    for mutate in [
        |plan: &mut SftpBackupPlan| plan.host = "backup;rm".into(),
        |plan: &mut SftpBackupPlan| plan.username = "root user".into(),
        |plan: &mut SftpBackupPlan| plan.remote_path = "/backups/../etc".into(),
        |plan: &mut SftpBackupPlan| plan.host_fingerprint = "ssh-ed25519 arbitrary".into(),
        |plan: &mut SftpBackupPlan| plan.credential_secret_key = "private key contents".into(),
    ] {
        let mut invalid = plan();
        mutate(&mut invalid);
        assert!(validate_plan(&invalid).is_err());
    }
}

#[test]
fn plans_reject_unrecognized_fields_including_raw_credentials() {
    let mut password_plan = serde_json::to_value(plan()).unwrap();
    password_plan["password"] = serde_json::json!("must-not-be-accepted");
    assert!(serde_json::from_value::<SftpBackupPlan>(password_plan).is_err());

    let mut private_key_plan = serde_json::to_value(plan()).unwrap();
    private_key_plan["private_key"] = serde_json::json!("must-not-be-accepted");
    assert!(serde_json::from_value::<SftpBackupPlan>(private_key_plan).is_err());
}

#[test]
fn resources_require_portable_plan_ids() {
    let plugin = BackupSftpPlugin::default();
    assert_eq!(
        plugin
            .operation_resource("upsert", &serde_json::json!({"id":"offsite"}))
            .unwrap(),
        "backup.sftp:offsite"
    );
    assert_eq!(
        plugin
            .operation_resource("versions", &serde_json::json!({"id":"offsite"}))
            .unwrap(),
        "backup.sftp:offsite"
    );
    assert!(
        plugin
            .operation_resource("upsert", &serde_json::json!({"id":"../offsite"}))
            .is_err()
    );
}

#[test]
fn remote_version_parser_accepts_only_provider_names_and_direct_children() {
    let nonce = uuid::Uuid::new_v4();
    let root = "/backups/remote home";
    let listing = format!(
        "sftp> ls -1 \"{root}\"\n{root}/version-1730000000-{nonce}\n{root}/.homekhelper-staging-secret\n{root}/version-old\n{root}/nested/version-1730000000-{nonce}\n"
    );
    let versions = parse_remote_versions(root, &listing).unwrap();
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].id, format!("version-1730000000-{nonce}"));
    assert_eq!(
        versions[0].remote_path,
        format!("{root}/version-1730000000-{nonce}")
    );
    assert_eq!(versions[0].integrity, SftpRemoteIntegrity::Unverified);

    let by_basename =
        parse_remote_versions(root, &format!("version-1730000000-{nonce}\n")).unwrap();
    assert_eq!(by_basename, versions);
}

#[test]
fn signed_manifest_binds_version_identity_and_payload_digest() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-manifest-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("nested/payload.txt"), b"signed content").unwrap();
    let key = SigningKey::from_bytes(&[42; 32]);
    let version = "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b";
    let encoded = build_signed_manifest(&root, "offsite", version, &key).unwrap();
    let manifest =
        verify_signed_manifest(&encoded, "offsite", version, &key.verifying_key()).unwrap();
    assert_eq!(manifest.files.len(), 1);
    verify_payload_tree(&root, &manifest.files).unwrap();

    fs::write(root.join("nested/payload.txt"), b"changed content").unwrap();
    assert!(verify_payload_tree(&root, &manifest.files).is_err());
    assert!(
        verify_signed_manifest(&encoded, "another-plan", version, &key.verifying_key()).is_err()
    );
    assert!(
        verify_signed_manifest(
            &encoded,
            "offsite",
            version,
            &SigningKey::from_bytes(&[43; 32]).verifying_key(),
        )
        .is_err()
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn batch_paths_are_quoted_and_control_characters_are_rejected() {
    assert_eq!(
        sftp_quote(Path::new("/managed/a \"quoted\" file"))
            .expect("ordinary path must be representable"),
        "\"/managed/a \\\"quoted\\\" file\""
    );
    assert!(sftp_quote(Path::new("/managed/a\ncommand")).is_err());
}

#[test]
fn batch_paths_reject_globs_that_open_ssh_would_expand() {
    for path in [
        "/managed/report*",
        "/managed/report?",
        "/managed/[draft]",
        "/managed/report]",
    ] {
        assert!(
            sftp_quote(Path::new(path)).is_err(),
            "SFTP path {path:?} must not be interpreted as a glob"
        );
    }
    assert_eq!(
        sftp_quote(Path::new("/managed/report final.txt")).unwrap(),
        "\"/managed/report final.txt\""
    );
}

#[cfg(unix)]
#[test]
fn private_workspace_is_not_group_or_world_accessible() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = PrivateWorkspace::create().expect("private workspace");
    assert_eq!(
        fs::metadata(&workspace.path).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[cfg(unix)]
#[test]
fn openssh_output_limit_stops_a_noisy_child_without_spooling_to_disk() {
    let mut command = Command::new("/usr/bin/head");
    command.args(["-c", "1048577", "/dev/zero"]);
    let error = bounded_command(&mut command, "test OpenSSH command")
        .expect_err("output over one MiB must be rejected");
    assert!(error.to_string().contains("produced excessive output"));
}

#[cfg(unix)]
#[tokio::test]
async fn openssh_adapter_rechecks_the_pin_and_keeps_the_credential_out_of_arguments() {
    use std::os::unix::fs::PermissionsExt;

    let root =
        std::env::temp_dir().join(format!("homekhelper-sftp-tools-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&root).unwrap();
    let keyscan = root.join("ssh-keyscan");
    let keygen = root.join("ssh-keygen");
    let sftp = root.join("sftp");
    let marker = root.join("uploaded");
    let last_batch = root.join("last-batch");
    let scan_count = root.join("keyscan-count");
    write_executable(
        &keyscan,
        &format!(
            "#!/bin/sh\nprintf x >> '{}'\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
            scan_count.display()
        ),
    );
    write_executable(
        &keygen,
        "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
    );
    write_executable(
        &sftp,
        &format!(
            "#!/bin/sh\nidentity=''\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -i) identity=$2; shift 2 ;;\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\ntest \"$(cat \"$identity\")\" = test-private-key\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  grep -F -- 'lumask 077' \"$batch\" >/dev/null\nelif grep -F -- 'put -r --' \"$batch\" >/dev/null; then\n  cp -- \"$batch\" '{}'\n  printf uploaded > '{}'\nelse\n  grep -F -- 'rmdir ' \"$batch\" >/dev/null\nfi\n",
            last_batch.display(),
            marker.display()
        ),
    );
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("file.txt"), b"content").unwrap();
    let adapter = OpenSshSftpAdapter {
        ssh_keyscan: keyscan,
        ssh_keygen: keygen,
        sftp,
        verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let endpoint = SftpEndpoint {
        host: "backup.example.test".into(),
        port: 22,
        username: "backup".into(),
        remote_path: "/backups/home".into(),
        host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    };
    let verified_host = adapter.verify_host_key(&endpoint).await.unwrap();
    let _cached_host = adapter.verify_host_key(&endpoint).await.unwrap();
    assert_eq!(fs::read_to_string(scan_count).unwrap(), "x");
    let report = adapter
        .upload(SftpTransferRequest {
            endpoint,
            verified_host,
            plan_id: "offsite".into(),
            version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
            staging_entries: staging_ownership_entries(&source).unwrap(),
            source,
            source_root: root.clone(),
            files: 1,
            bytes: 7,
            max_bytes: 7,
            manifest_signing_key: Zeroizing::new(vec![42; 32]),
            credential: Zeroizing::new(b"test-private-key".to_vec()),
        })
        .await
        .unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.bytes, 7);
    assert!(report.remote_path.starts_with("/backups/home/version-"));
    let batch_commands = fs::read_to_string(last_batch).unwrap();
    let commands = batch_commands.lines().collect::<Vec<_>>();
    assert_eq!(commands.len(), 4);
    assert!(commands[0].starts_with("put -r -- \""));
    assert!(commands[1].contains("/source\" \"/backups/home/.homekhelper-staging-"));
    assert!(commands[1].ends_with("/payload\""));
    assert!(commands[2].starts_with("put \""));
    assert!(commands[2].ends_with(".homekhelper-manifest.json\""));
    assert!(commands[3].starts_with("rename \"/backups/home/.homekhelper-staging-"));
    assert!(commands[3].ends_with(&format!(" \"{}\"", report.remote_path)));
    assert_eq!(fs::read_to_string(marker).unwrap(), "uploaded");
    fs::remove_dir_all(root).unwrap();

    fn write_executable(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn staging_collision_never_sends_cleanup_to_an_unowned_directory() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-stage-collision-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let sftp = root.join("sftp");
    let call_log = root.join("sftp-calls");
    let attempted_batch = root.join("attempted-batch");
    fs::write(
        &sftp,
        format!(
            "#!/bin/sh\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nprintf 'called\\n' >> '{}'\ncp -- \"$batch\" '{}'\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  echo 'File exists' >&2\n  exit 1\nfi\nif grep -E -- '(^| )(-rm|rmdir|put -r)' \"$batch\" >/dev/null; then\n  echo 'unsafe command after stage collision' >> '{}'\nfi\nexit 9\n",
            call_log.display(),
            attempted_batch.display(),
            call_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&sftp, fs::Permissions::from_mode(0o700)).unwrap();
    let source_root = root.join("managed");
    let source = source_root.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("keep.txt"), b"content").unwrap();

    let adapter = OpenSshSftpAdapter {
        ssh_keyscan: root.join("unused-keyscan"),
        ssh_keygen: root.join("unused-keygen"),
        sftp,
        verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let endpoint = SftpEndpoint {
        host: "backup.example.test".into(),
        port: 22,
        username: "backup".into(),
        remote_path: "/backups/home".into(),
        host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    };
    let verified_host = VerifiedSftpHost::from_verified_key(
        &endpoint,
        "backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n".into(),
    )
    .unwrap();

    let error = adapter
        .upload(SftpTransferRequest {
            endpoint,
            verified_host,
            plan_id: "offsite".into(),
            version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
            staging_entries: staging_ownership_entries(&source).unwrap(),
            source,
            source_root,
            files: 1,
            bytes: 7,
            max_bytes: 1024,
            manifest_signing_key: Zeroizing::new(vec![42; 32]),
            credential: Zeroizing::new(b"test-private-key".to_vec()),
        })
        .await
        .unwrap_err();

    assert!(
        format!("{error:#}").contains("SFTP private staging creation"),
        "unexpected collision error: {error:#}"
    );
    assert_eq!(fs::read_to_string(call_log).unwrap(), "called\n");
    let create_batch = fs::read_to_string(attempted_batch).unwrap();
    assert!(create_batch.starts_with("lumask 077\nmkdir \"/backups/home/.homekhelper-staging-"));
    assert!(!create_batch.contains("chmod 700"));
    assert!(!create_batch.contains("put -r"));
    assert!(!create_batch.contains("-rm"));
    assert!(!create_batch.contains("rmdir"));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn lost_final_rename_response_is_reconciled_from_the_published_manifest() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-lost-rename-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let keyscan = root.join("ssh-keyscan");
    let keygen = root.join("ssh-keygen");
    let sftp = root.join("sftp");
    let remote_manifest = root.join("remote-published-manifest");
    let call_log = root.join("sftp-calls");
    let reconciliation_destination = root.join("reconciled-manifest-path");
    write_executable(
        &keyscan,
        "#!/bin/sh\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
    );
    write_executable(
        &keygen,
        "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
    );
    write_executable(
        &sftp,
        &format!(
            "#!/bin/sh\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  exit 0\nelif grep -F -- 'put -r --' \"$batch\" >/dev/null; then\n  manifest=$(awk '/^put / && $0 ~ /\\.homekhelper-manifest\\.json/ {{gsub(/\"/, \"\", $2); print $2; exit}}' \"$batch\")\n  cp -- \"$manifest\" '{}'\n  printf 'transfer\\n' >> '{}'\n  echo 'connection lost after server committed final rename' >&2\n  exit 1\nelif grep -F -- 'get ' \"$batch\" >/dev/null; then\n  destination=$(awk '/^get / {{gsub(/\"/, \"\", $3); print $3; exit}}' \"$batch\")\n  cp -- '{}' \"$destination\"\n  cp -- \"$destination\" '{}'\n  printf 'reconcile\\n' >> '{}'\n  exit 0\nelif grep -F -- 'cd ' \"$batch\" >/dev/null; then\n  echo 'No such file or directory' >&2\n  exit 1\nelif grep -F -- 'rmdir ' \"$batch\" >/dev/null; then\n  printf 'cleanup\\n' >> '{}'\n  exit 0\nfi\nexit 9\n",
            remote_manifest.display(),
            call_log.display(),
            remote_manifest.display(),
            reconciliation_destination.display(),
            call_log.display(),
            call_log.display(),
        ),
    );
    let source_root = root.join("managed-source");
    let source = source_root.join("config");
    fs::create_dir_all(&source)?;
    fs::write(source.join("settings.db"), b"verified settings")?;
    let adapter = OpenSshSftpAdapter {
        ssh_keyscan: keyscan,
        ssh_keygen: keygen,
        sftp,
        verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let endpoint = SftpEndpoint {
        host: "backup.example.test".into(),
        port: 22,
        username: "backup".into(),
        remote_path: "/backups/home".into(),
        host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    };
    let verified_host = VerifiedSftpHost::from_verified_key(
        &endpoint,
        "backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n".into(),
    )
    .unwrap();

    let report = adapter
        .upload(SftpTransferRequest {
            endpoint,
            verified_host,
            plan_id: "offsite".into(),
            version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
            staging_entries: staging_ownership_entries(&source).unwrap(),
            source,
            source_root,
            files: 1,
            bytes: b"verified settings".len() as u64,
            max_bytes: 1024,
            manifest_signing_key: Zeroizing::new(vec![42; 32]),
            credential: Zeroizing::new(b"test-private-key".to_vec()),
        })
        .await
        .unwrap();

    assert_eq!(report.files, 1);
    assert_eq!(report.bytes, b"verified settings".len() as u64);
    assert!(
        report
            .remote_path
            .ends_with("/version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b")
    );
    assert_eq!(
        fs::read_to_string(call_log).unwrap(),
        "transfer\nreconcile\n"
    );
    assert_eq!(
        fs::read(reconciliation_destination).unwrap(),
        fs::read(remote_manifest).unwrap()
    );
    fs::remove_dir_all(root).unwrap();

    fn write_executable(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn subprocess_crash_after_remote_publish_recovers_durable_journal_without_touching_neighbors()
-> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-process-crash-{}",
        uuid::Uuid::new_v4()
    ));
    let source_root = root.join("data");
    let source = source_root.join("source");
    let remote_root = root.join("remote");
    let remote_base = remote_root.join("backups/home");
    let adjacent = remote_base.join("unrelated-archive");
    let unrelated_stage =
        remote_base.join(".homekhelper-staging-11111111-1111-4111-8111-111111111111");
    fs::create_dir_all(&source)?;
    fs::create_dir_all(&adjacent)?;
    fs::create_dir_all(&unrelated_stage)?;
    fs::write(source.join("settings.db"), b"durable source payload")?;
    fs::write(adjacent.join("keep.txt"), b"adjacent published data")?;
    fs::write(
        unrelated_stage.join("keep.txt"),
        b"adjacent in-progress data",
    )?;

    let keyscan = root.join("ssh-keyscan");
    let keygen = root.join("ssh-keygen");
    let sftp = root.join("sftp");
    let fail_reconciliation = root.join("fail-first-manifest-read");
    fs::write(
        &keyscan,
        "#!/bin/sh\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
    )?;
    fs::write(
        &keygen,
        "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
    )?;
    let fake_sftp = r##"#!/usr/bin/python3
import os
import pathlib
import shlex
import shutil
import sys

remote_root = pathlib.Path('__REMOTE_ROOT__')
fail_reconciliation = pathlib.Path('__FAIL_RECONCILIATION__')
batch = pathlib.Path(sys.argv[sys.argv.index('-b') + 1])

def mapped(path):
    value = pathlib.PurePosixPath(path)
    if not value.is_absolute() or '..' in value.parts:
        raise ValueError('unsafe fixture remote path')
    return remote_root.joinpath(*value.parts[1:])

for line in batch.read_text(encoding='utf-8').splitlines():
    if not line or line.startswith('#'):
        continue
    args = shlex.split(line)
    if args[0] == 'lumask':
        continue
    if args[0] == 'mkdir':
        mapped(args[1]).mkdir()
        continue
    if args[0] == 'put':
        local = pathlib.Path(args[-2])
        destination = mapped(args[-1])
        if local.is_dir():
            shutil.copytree(local, destination / local.name)
        else:
            shutil.copyfile(local, destination)
        continue
    if args[0] == 'rename':
        old, new = mapped(args[1]), mapped(args[2])
        os.rename(old, new)
        if old.name.startswith('.homekhelper-staging-') and new.name.startswith('version-'):
            # The remote commit happened, but this subprocess disappears before acknowledging it.
            raise SystemExit(75)
        continue
    if args[0] == 'get':
        if fail_reconciliation.exists():
            fail_reconciliation.unlink()
            print('simulated transport loss during immediate reconciliation', file=sys.stderr)
            raise SystemExit(74)
        shutil.copyfile(mapped(args[1]), pathlib.Path(args[2]))
        continue
    if args[0] == 'ls':
        for child in sorted(mapped(args[-1]).iterdir(), key=lambda entry: entry.name):
            print(child.name)
        continue
    if args[0] == 'cd':
        directory = mapped(args[1])
        if not directory.is_dir():
            print('No such file or directory', file=sys.stderr)
            raise SystemExit(1)
        print(f'Remote working directory: {args[1]}')
        continue
    if args[0] == 'pwd':
        continue
    if args[0] == '-rm' or args[0] == 'rm':
        mapped(args[-1]).unlink(missing_ok=True)
        continue
    if args[0] == '-rmdir' or args[0] == 'rmdir':
        try:
            mapped(args[-1]).rmdir()
        except FileNotFoundError:
            if args[0] != '-rmdir':
                raise
        continue
    raise SystemExit(f'unsupported fixture SFTP command: {args[0]}')
"##
    .replace("__REMOTE_ROOT__", &remote_root.display().to_string())
    .replace(
        "__FAIL_RECONCILIATION__",
        &fail_reconciliation.display().to_string(),
    );
    fs::write(&sftp, fake_sftp)?;
    for executable in [&keyscan, &keygen, &sftp] {
        fs::set_permissions(executable, fs::Permissions::from_mode(0o700))?;
    }

    // The first GET is the adapter's read-after-write check. Fail it after the fake remote
    // has atomically renamed the exact stage to its final version, leaving only the durable
    // local journal to reconcile after reconstructing StateStore and the plugin.
    fs::write(&fail_reconciliation, b"inject once")?;
    let state_path = root.join("state.db");
    let state = StateStore::open(&state_path)?;
    let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
    let make_adapter = || OpenSshSftpAdapter {
        ssh_keyscan: keyscan.clone(),
        ssh_keygen: keygen.clone(),
        sftp: sftp.clone(),
        verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let first = BackupSftpPlugin::with_secret_store_and_adapter(
        &source_root,
        secrets.clone(),
        Arc::new(make_adapter()),
    );
    first
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await?;
    state.put(PLANS_NAMESPACE, "offsite", &serde_json::to_string(&plan())?)?;

    let error = first.run("offsite", "source", 1024).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("publication state could not be confirmed"),
        "unexpected injected crash result: {error:#}"
    );
    let journal = state.list(STAGING_NAMESPACE)?;
    assert_eq!(journal.len(), 1);
    let ownership: SftpStagingOwnership = serde_json::from_str(&journal[0].1)?;
    let committed = remote_base.join(&ownership.version_id);
    assert!(committed.join(MANIFEST_FILENAME).is_file());
    assert_eq!(
        fs::read(committed.join("payload/settings.db"))?,
        b"durable source payload"
    );
    assert!(
        !remote_base
            .join(format!(".homekhelper-staging-{}", ownership.stage_uuid))
            .exists()
    );

    // Drop the daemon-side objects and reopen the SQLite file as a fresh process would.
    drop(first);
    drop(state);
    let restarted_state = StateStore::open(&state_path)?;
    let restarted = BackupSftpPlugin::with_secret_store_and_adapter(
        &source_root,
        secrets,
        Arc::new(make_adapter()),
    );
    restarted
        .init(PluginContext {
            events: EventBus::default(),
            state: restarted_state.clone(),
        })
        .await?;
    let report = restarted.run("offsite", "source", 1024).await?;
    assert_eq!(
        report.remote_path,
        format!("/backups/home/{}", ownership.version_id)
    );
    assert!(restarted_state.list(STAGING_NAMESPACE)?.is_empty());
    assert_eq!(
        fs::read(adjacent.join("keep.txt"))?,
        b"adjacent published data"
    );
    assert_eq!(
        fs::read(unrelated_stage.join("keep.txt"))?,
        b"adjacent in-progress data"
    );
    assert_eq!(
        fs::read(committed.join("payload/settings.db"))?,
        b"durable source payload"
    );
    assert_eq!(
        fs::read_dir(&remote_base)?
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("version-"))
            .count(),
        1,
        "restart reconciliation must not duplicate a committed version"
    );

    drop(restarted);
    drop(restarted_state);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn interrupted_upload_uses_bounded_cleanup_for_both_staging_layouts() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-interrupted-upload-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root)?;
    let keyscan = root.join("ssh-keyscan");
    let keygen = root.join("ssh-keygen");
    let sftp = root.join("sftp");
    let call_log = root.join("sftp-calls");
    let cleanup_batch = root.join("cleanup-batch");
    write_executable(
        &keyscan,
        "#!/bin/sh\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
    );
    write_executable(
        &keygen,
        "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
    );
    write_executable(
        &sftp,
        &format!(
            "#!/bin/sh\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  exit 0\nelif grep -F -- 'put -r --' \"$batch\" >/dev/null; then\n  printf 'transfer\\n' >> '{}'\n  echo 'simulated interrupted upload' >&2\n  exit 1\nelif grep -F -- 'get ' \"$batch\" >/dev/null; then\n  printf 'reconcile\\n' >> '{}'\n  echo 'simulated absent published version' >&2\n  exit 1\nelif grep -F -- 'cd ' \"$batch\" >/dev/null; then\n  stage=$(sed -n 's/^cd \"\\(.*\\)\"$/\\1/p' \"$batch\")\n  printf 'Remote working directory: %s\\n' \"$stage\"\n  exit 0\nelif grep -F -- '-rm -f ' \"$batch\" >/dev/null; then\n  printf 'cleanup\\n' >> '{}'\n  cp -- \"$batch\" '{}'\n  exit 0\nfi\nexit 9\n",
            call_log.display(),
            call_log.display(),
            call_log.display(),
            cleanup_batch.display(),
        ),
    );

    let source_root = root.join("managed-source");
    let source = source_root.join("config");
    fs::create_dir_all(source.join("nested/empty"))?;
    fs::write(source.join("nested/settings.db"), b"verified settings")?;
    let adapter = OpenSshSftpAdapter {
        ssh_keyscan: keyscan,
        ssh_keygen: keygen,
        sftp,
        verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
    };
    let endpoint = SftpEndpoint {
        host: "backup.example.test".into(),
        port: 22,
        username: "backup".into(),
        remote_path: "/backups/home".into(),
        host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    };
    let verified_host = VerifiedSftpHost::from_verified_key(
        &endpoint,
        "backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n".into(),
    )?;

    let error = adapter
        .upload(SftpTransferRequest {
            endpoint,
            verified_host,
            plan_id: "offsite".into(),
            version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
            staging_entries: staging_ownership_entries(&source).unwrap(),
            source,
            source_root,
            files: 1,
            bytes: b"verified settings".len() as u64,
            max_bytes: 1024,
            manifest_signing_key: Zeroizing::new(vec![42; 32]),
            credential: Zeroizing::new(b"test-private-key".to_vec()),
        })
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("publication state could not be confirmed"),
        "unexpected upload error: {error:#}"
    );
    assert_eq!(
        fs::read_to_string(call_log)?,
        "transfer\nreconcile\ncleanup\n"
    );

    let cleanup = fs::read_to_string(cleanup_batch)?;
    let lines = cleanup.lines().collect::<Vec<_>>();
    let nested_file_source = lines
        .iter()
        .position(|line| line.contains("/source/nested/settings.db\""))
        .unwrap();
    let nested_file_payload = lines
        .iter()
        .position(|line| line.contains("/payload/nested/settings.db\""))
        .unwrap();
    let nested_dir_source = lines
        .iter()
        .position(|line| line.contains("-rmdir") && line.contains("/source/nested\""))
        .unwrap();
    let parent_dir_source = lines
        .iter()
        .position(|line| line.contains("-rmdir") && line.contains("/source\""))
        .unwrap();
    assert!(nested_file_source < nested_dir_source);
    assert!(nested_file_payload < nested_dir_source);
    assert!(nested_dir_source < parent_dir_source);
    assert!(cleanup.contains("/source/nested/empty\""));
    assert!(cleanup.contains("/payload/nested/empty\""));
    assert!(cleanup.contains(MANIFEST_FILENAME));
    assert!(!cleanup.contains("/version-1730000000-"));
    fs::remove_dir_all(root)?;

    fn write_executable(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    Ok(())
}

#[tokio::test]
async fn host_key_failure_never_reads_the_sftp_secret() {
    let root =
        std::env::temp_dir().join(format!("homekhelper-sftp-order-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(root.join("source")).unwrap();
    fs::write(root.join("source/file.txt"), b"content").unwrap();
    let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
    let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
        &root,
        secrets.clone(),
        Arc::new(RejectingAdapter),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .store()
        .unwrap()
        .put(
            PLANS_NAMESPACE,
            "offsite",
            &serde_json::to_string(&plan()).unwrap(),
        )
        .unwrap();
    assert!(plugin.run("offsite", "source", 1024).await.is_err());
    assert!(plugin.versions("offsite").await.is_err());
    assert_eq!(secrets.0.load(Ordering::SeqCst), 0);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn plugin_run_uploads_from_the_managed_files_root() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-files-run-{}",
        uuid::Uuid::new_v4()
    ));
    let data_root = root.join("data");
    let files_root = root.join("files");
    let source = files_root.join("documents");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("payload.txt"), b"Files-root payload").unwrap();

    let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
    let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
        &data_root,
        secrets.clone(),
        Arc::new(InspectingAdapter {
            expected_source: source.canonicalize().unwrap(),
        }),
    )
    .with_files_root(&files_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin
        .store()
        .unwrap()
        .put(
            PLANS_NAMESPACE,
            "offsite",
            &serde_json::to_string(&plan()).unwrap(),
        )
        .unwrap();

    let report = plugin
        .run("offsite", "files/documents", 1024)
        .await
        .unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.bytes, b"Files-root payload".len() as u64);
    assert_eq!(secrets.0.load(Ordering::SeqCst), 2);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn restart_reconciles_a_published_version_from_the_durable_owned_stage_record() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-restart-recovery-{}",
        uuid::Uuid::new_v4()
    ));
    let data_root = root.join("data");
    fs::create_dir_all(data_root.join("source")).unwrap();
    fs::write(
        data_root.join("source/settings.db"),
        b"settings after crash",
    )
    .unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
    let adapter = Arc::new(RestartRecoveryAdapter {
        lose_first_upload_response: AtomicBool::new(true),
        publish_before_lost_response: AtomicBool::new(true),
        ..Default::default()
    });
    let first_plugin = BackupSftpPlugin::with_secret_store_and_adapter(
        &data_root,
        secrets.clone(),
        adapter.clone(),
    );
    first_plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    state
        .put(
            PLANS_NAMESPACE,
            "offsite",
            &serde_json::to_string(&plan()).unwrap(),
        )
        .unwrap();

    assert!(first_plugin.run("offsite", "source", 1024).await.is_err());
    let journal = state.list(STAGING_NAMESPACE).unwrap();
    assert_eq!(journal.len(), 1);
    let status = first_plugin
        .invoke("staging_status", serde_json::json!({"id":"offsite"}))
        .await
        .unwrap();
    assert_eq!(status.as_array().unwrap().len(), 1);
    let serialized_status = serde_json::to_string(&status).unwrap();
    assert!(!serialized_status.contains("/backups/home"));
    assert!(!serialized_status.contains("stage_uuid"));

    // Construct a fresh plugin over the same persistent state to model daemon restart.
    let restarted =
        BackupSftpPlugin::with_secret_store_and_adapter(&data_root, secrets, adapter.clone());
    restarted
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let report = restarted.run("offsite", "source", 1024).await.unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.bytes, b"settings after crash".len() as u64);
    assert!(report.remote_path.contains("/version-"));
    assert!(state.list(STAGING_NAMESPACE).unwrap().is_empty());
    assert_eq!(adapter.uploads.load(Ordering::SeqCst), 1);
    assert!(adapter.cleanup_requests.lock().unwrap().is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn journal_delete_failure_after_publish_is_reconciled_without_duplicate_upload() -> Result<()>
{
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-journal-delete-failure-{}",
        uuid::Uuid::new_v4()
    ));
    let data_root = root.join("data");
    fs::create_dir_all(data_root.join("source"))?;
    fs::write(
        data_root.join("source/settings.db"),
        b"durable source payload",
    )?;

    let state_path = root.join("state.db");
    let state = StateStore::open(&state_path)?;
    state.put(PLANS_NAMESPACE, "offsite", &serde_json::to_string(&plan())?)?;
    rusqlite::Connection::open(&state_path)?.execute_batch(
        "CREATE TRIGGER fail_sftp_journal_delete BEFORE DELETE ON kv \
             WHEN OLD.namespace = 'backup.sftp.staging' \
             BEGIN SELECT RAISE(FAIL, 'injected journal delete failure'); END;",
    )?;

    let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
    let adapter = Arc::new(RestartRecoveryAdapter::default());
    let first = BackupSftpPlugin::with_secret_store_and_adapter(
        &data_root,
        secrets.clone(),
        adapter.clone(),
    );
    first
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await?;

    let first_report = first.run("offsite", "source", 1024).await?;
    assert_eq!(adapter.uploads.load(Ordering::SeqCst), 1);
    assert_eq!(state.list(STAGING_NAMESPACE)?.len(), 1);
    assert_eq!(adapter.published.lock().unwrap().len(), 1);

    rusqlite::Connection::open(&state_path)?
        .execute_batch("DROP TRIGGER fail_sftp_journal_delete;")?;
    drop(first);
    drop(state);

    let restarted_state = StateStore::open(&state_path)?;
    let restarted =
        BackupSftpPlugin::with_secret_store_and_adapter(&data_root, secrets, adapter.clone());
    restarted
        .init(PluginContext {
            events: EventBus::default(),
            state: restarted_state.clone(),
        })
        .await?;

    let recovered_report = restarted.run("offsite", "source", 1024).await?;
    assert_eq!(recovered_report.remote_path, first_report.remote_path);
    assert_eq!(adapter.uploads.load(Ordering::SeqCst), 1);
    assert!(restarted_state.list(STAGING_NAMESPACE)?.is_empty());

    drop(restarted);
    drop(restarted_state);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn restart_cleans_only_the_owned_stage_after_interrupted_upload() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-interrupted-restart-{}",
        uuid::Uuid::new_v4()
    ));
    let data_root = root.join("data");
    fs::create_dir_all(data_root.join("source/nested/empty")).unwrap();
    fs::write(
        data_root.join("source/nested/settings.db"),
        b"incomplete transfer",
    )
    .unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
    let adapter = Arc::new(RestartRecoveryAdapter {
        lose_first_upload_response: AtomicBool::new(true),
        ..Default::default()
    });
    let first = BackupSftpPlugin::with_secret_store_and_adapter(
        &data_root,
        secrets.clone(),
        adapter.clone(),
    );
    first
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    state
        .put(
            PLANS_NAMESPACE,
            "offsite",
            &serde_json::to_string(&plan()).unwrap(),
        )
        .unwrap();

    assert!(first.run("offsite", "source", 1024).await.is_err());
    let (_, encoded) = state.list(STAGING_NAMESPACE).unwrap().pop().unwrap();
    let owned: SftpStagingOwnership = serde_json::from_str(&encoded).unwrap();
    let expected_version = owned.version_id.clone();
    let expected_uuid = owned.stage_uuid.clone();
    let expected_entries = owned.entries.clone();
    assert_eq!(owned.entries.len(), 3);

    let restarted =
        BackupSftpPlugin::with_secret_store_and_adapter(&data_root, secrets, adapter.clone());
    restarted
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let report = restarted.run("offsite", "source", 1024).await.unwrap();
    assert_ne!(
        report.remote_path,
        format!("/backups/home/{expected_version}")
    );
    assert!(state.list(STAGING_NAMESPACE).unwrap().is_empty());
    assert_eq!(adapter.uploads.load(Ordering::SeqCst), 2);
    let cleanups = adapter.cleanup_requests.lock().unwrap();
    assert_eq!(cleanups.len(), 1);
    assert_eq!(cleanups[0].0, "/backups/home");
    assert_eq!(cleanups[0].1, expected_version);
    assert_eq!(cleanups[0].2, expected_entries);
    assert!(valid_stage_uuid(&expected_uuid));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn corrupted_staging_journal_fails_closed_without_remote_cleanup() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-corrupt-journal-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let adapter = Arc::new(RestartRecoveryAdapter::default());
    let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
        &root,
        Arc::new(CountingSecrets(AtomicUsize::new(0))),
        adapter.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    state
        .put(
            STAGING_NAMESPACE,
            "offsite--version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b",
            "{corrupted journal",
        )
        .unwrap();

    let error = plugin.recover_pending_staging("offsite").await.unwrap_err();
    assert!(error.to_string().contains("journal is corrupted"));
    assert!(adapter.cleanup_requests.lock().unwrap().is_empty());
    assert_eq!(adapter.uploads.load(Ordering::SeqCst), 0);
    assert_eq!(state.list(STAGING_NAMESPACE).unwrap().len(), 1);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn confirmed_staging_recovery_is_path_free_and_confined_to_journal_entries() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-confirm-recovery-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let adapter = Arc::new(RestartRecoveryAdapter::default());
    let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
        &root,
        Arc::new(CountingSecrets(AtomicUsize::new(0))),
        adapter.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let plan = plan();
    state
        .put(
            PLANS_NAMESPACE,
            &plan.id,
            &serde_json::to_string(&plan).unwrap(),
        )
        .unwrap();
    let version_id = "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b";
    let record = SftpStagingOwnership {
        plan_id: plan.id,
        version_id: version_id.into(),
        stage_uuid: stage_uuid_from_version(version_id).unwrap().into(),
        endpoint: SftpEndpoint {
            host: plan.host,
            port: plan.port,
            username: plan.username,
            remote_path: plan.remote_path,
            host_fingerprint: plan.host_fingerprint,
        },
        credential_secret_key: plan.credential_secret_key,
        files: 1,
        bytes: 5,
        entries: vec![SftpStagingEntry {
            path: "nested/file.txt".into(),
            is_directory: false,
        }],
    };
    let key = staging_journal_key(&record.plan_id, &record.version_id);
    state
        .put(
            STAGING_NAMESPACE,
            &key,
            &serde_json::to_string(&record).unwrap(),
        )
        .unwrap();

    assert!(
        plugin
            .invoke(
                "recover_staging",
                serde_json::json!({
                    "id":"offsite",
                    "version_id":version_id,
                    "confirmation":"wrong"
                }),
            )
            .await
            .is_err()
    );
    assert!(adapter.cleanup_requests.lock().unwrap().is_empty());

    let response = plugin
        .invoke(
            "recover_staging",
            serde_json::json!({
                "id":"offsite",
                "version_id":version_id,
                "confirmation":format!("recover-sftp-staging:{version_id}")
            }),
        )
        .await
        .unwrap();
    assert_eq!(response["recovered"], true);
    assert_eq!(state.list(STAGING_NAMESPACE).unwrap().len(), 0);
    let cleanup = adapter.cleanup_requests.lock().unwrap();
    assert_eq!(cleanup.len(), 1);
    assert_eq!(cleanup[0].0, "/backups/home");
    assert_eq!(cleanup[0].1, version_id);
    assert_eq!(cleanup[0].2, record.entries);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn sftp_restore_target_confines_paths_and_never_replaces_existing_entries() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-restore-target-{}",
        uuid::Uuid::new_v4()
    ));
    let data_root = root.join("data");
    let files_root = root.join("files");
    let outside = root.join("outside");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&files_root).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let target = restore_target(&data_root, Some(&files_root), "files/new-folder").unwrap();
    assert_eq!(target.path, files_root.join("new-folder"));
    assert_eq!(target.acl_resource, "file:/new-folder");
    assert!(!target.staging.exists());
    create_restore_staging(&target.staging).unwrap();
    assert!(target.staging.is_dir());
    cleanup_restore_staging(&target.staging).unwrap();

    assert!(restore_target(&data_root, Some(&files_root), "files/../outside").is_err());
    assert!(restore_target(&data_root, Some(&files_root), "files/").is_err());
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, files_root.join("redirect")).unwrap();
    assert!(restore_target(&data_root, Some(&files_root), "files/redirect/escape").is_err());

    fs::create_dir(files_root.join("already-exists")).unwrap();
    assert!(restore_target(&data_root, Some(&files_root), "files/already-exists").is_err());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn denied_sftp_restore_does_not_create_staging_before_authorization() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-restore-acl-{}",
        uuid::Uuid::new_v4()
    ));
    let data_root = root.join("data");
    let files_root = root.join("files");
    let source = root.join("source");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&files_root).unwrap();
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::write(source.join("nested/backup.txt"), b"backup data").unwrap();

    let signing_key = SigningKey::from_bytes(&[42; 32]);
    let version_id = format!("version-1-{}", uuid::Uuid::new_v4());
    let manifest = build_signed_manifest(&source, "offsite", &version_id, &signing_key).unwrap();
    let adapter = Arc::new(RestoreAuthorizationAdapter {
        manifest,
        downloads: AtomicUsize::new(0),
    });
    let state = StateStore::open(":memory:").unwrap();
    let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
        &data_root,
        Arc::new(CountingSecrets(AtomicUsize::new(0))),
        adapter.clone(),
    )
    .with_files_root(&files_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    state
        .put(
            PLANS_NAMESPACE,
            "offsite",
            &serde_json::to_string(&plan()).unwrap(),
        )
        .unwrap();
    state
        .put(
            SIGNING_PUBLIC_NAMESPACE,
            "offsite",
            &URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
        )
        .unwrap();

    let authorizer = Arc::new(RestoreAuthorizationProbe {
        files_root: files_root.clone(),
        saw_staging_before_authorization: AtomicBool::new(false),
        denied_resource: "file:/restored/nested".into(),
    });
    let context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        authorizer.clone(),
    );
    let result = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id": "offsite",
                "version_id": version_id,
                "destination": "files/restored",
                "max_bytes": 1024
            }),
            context,
        )
        .await;

    assert!(result.is_err());
    assert!(
        !authorizer
            .saw_staging_before_authorization
            .load(Ordering::SeqCst)
    );
    assert_eq!(adapter.downloads.load(Ordering::SeqCst), 0);
    assert!(fs::read_dir(&files_root).unwrap().next().is_none());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn sftp_restore_rechecks_acl_after_download_before_publishing() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-restore-revoke-{}",
        uuid::Uuid::new_v4()
    ));
    let data_root = root.join("data");
    let files_root = root.join("files");
    let source = root.join("source");
    fs::create_dir_all(&data_root).unwrap();
    fs::create_dir_all(&files_root).unwrap();
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("backup.txt"), b"backup data").unwrap();

    let signing_key = SigningKey::from_bytes(&[42; 32]);
    let version_id = format!("version-1-{}", uuid::Uuid::new_v4());
    let manifest = build_signed_manifest(&source, "offsite", &version_id, &signing_key).unwrap();
    let revoked = Arc::new(AtomicBool::new(false));
    let adapter = Arc::new(RevokingRestoreAdapter {
        manifest,
        revoked: revoked.clone(),
    });
    let state = StateStore::open(":memory:").unwrap();
    let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
        &data_root,
        Arc::new(CountingSecrets(AtomicUsize::new(0))),
        adapter,
    )
    .with_files_root(&files_root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    state
        .put(
            PLANS_NAMESPACE,
            "offsite",
            &serde_json::to_string(&plan()).unwrap(),
        )
        .unwrap();
    state
        .put(
            SIGNING_PUBLIC_NAMESPACE,
            "offsite",
            &URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
        )
        .unwrap();

    let authorizer = Arc::new(RevokingRestoreAuthorizer {
        revoked,
        checks: AtomicUsize::new(0),
    });
    let context = InvocationContext::new(
        homekhelper_auth::Subject::bootstrap_admin(),
        authorizer.clone(),
    )
    .with_authorized_decisions([
        InvocationAuthorizationDecision {
            resource: "file:/restored".into(),
            action: "file.write".into(),
            allowed: true,
        },
        InvocationAuthorizationDecision {
            resource: "file:/restored/backup.txt".into(),
            action: "file.write".into(),
            allowed: true,
        },
    ])
    .unwrap();
    let result = plugin
        .invoke_with_context(
            "restore",
            serde_json::json!({
                "id": "offsite",
                "version_id": version_id,
                "destination": "files/restored",
                "max_bytes": 1024
            }),
            context,
        )
        .await;

    assert!(result.is_err());
    assert_eq!(authorizer.checks.load(Ordering::SeqCst), 2);
    assert!(!files_root.join("restored").exists());
    assert!(fs::read_dir(&files_root).unwrap().next().is_none());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn sftp_restore_publication_refuses_replacement_and_staging_cleanup_is_safe() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-restore-publish-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&root).unwrap();
    let staging = root.join("stage");
    let payload = staging.join("payload");
    let existing = root.join("restored");
    fs::create_dir_all(&payload).unwrap();
    fs::create_dir(&existing).unwrap();
    fs::write(payload.join("backup.txt"), b"backup content").unwrap();
    fs::write(existing.join("keep.txt"), b"existing content").unwrap();

    assert!(publish_restore_no_replace(&payload, &existing).is_err());
    assert_eq!(
        fs::read(existing.join("keep.txt")).unwrap().as_slice(),
        b"existing content"
    );
    assert!(fs::read_dir(&payload).unwrap().next().is_some());

    cleanup_restore_staging(&staging).unwrap();
    cleanup_restore_staging(&staging).unwrap();
    assert!(!staging.exists());
    #[cfg(unix)]
    {
        let link = root.join("stage-link");
        std::os::unix::fs::symlink(&existing, &link).unwrap();
        assert!(cleanup_restore_staging(&link).is_err());
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn sftp_restore_syncs_bottom_up_and_does_not_publish_after_sync_failure() {
    let root = std::env::temp_dir().join(format!(
        "homekhelper-sftp-restore-sync-{}",
        uuid::Uuid::new_v4()
    ));
    let deep = root.join("payload/nested/deep");
    fs::create_dir_all(&deep).unwrap();
    let payload = root.join("payload");
    let file = deep.join("settings.db");
    fs::write(&file, b"durable restore").unwrap();

    let mut synced = Vec::new();
    sync_restore_tree_with(&payload, &mut |path| {
        synced.push(path.to_path_buf());
        Ok(())
    })
    .unwrap();
    assert_eq!(
        synced,
        vec![
            file.clone(),
            deep.clone(),
            deep.parent().unwrap().to_path_buf(),
            payload.clone()
        ]
    );

    let destination = root.join("published");
    let mut attempted = Vec::new();
    let result = sync_and_publish_restore_with(&payload, &destination, &mut |path| {
        attempted.push(path.to_path_buf());
        if path == file {
            bail!("simulated file sync failure")
        }
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(attempted, vec![file]);
    assert!(!destination.exists());
    fs::remove_dir_all(root).unwrap();
}
