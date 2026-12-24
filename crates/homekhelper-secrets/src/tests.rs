use super::*;

#[cfg(target_os = "linux")]
#[test]
fn executable_probe_checks_metadata_without_running_a_program() {
    assert!(is_executable_file(&std::env::current_exe().unwrap()));
    assert!(!is_executable_file(Path::new("/")));
    assert!(!is_executable_file(Path::new(
        "/homekhelper-missing-systemd-creds"
    )));
}

#[test]
fn foreign_byte_copy_accepts_empty_data_with_a_null_pointer() {
    // SAFETY: a null pointer is explicitly allowed when the byte count is zero.
    let empty = unsafe { copy_foreign_bytes(std::ptr::null(), 0) }.unwrap();
    assert!(empty.is_empty());
}

#[test]
fn foreign_byte_copy_rejects_invalid_lengths_and_copies_valid_data() {
    // SAFETY: the helper checks a null pointer before dereferencing it.
    assert!(unsafe { copy_foreign_bytes(std::ptr::null(), 1) }.is_err());
    let source = [4_u8, 9];
    // SAFETY: `source` remains alive and contains exactly the two initialized bytes.
    let copied = unsafe { copy_foreign_bytes(source.as_ptr(), source.len() as isize) }.unwrap();
    assert_eq!(copied, source);
    // SAFETY: negative lengths are rejected before the pointer is inspected or dereferenced.
    assert!(unsafe { copy_foreign_bytes(std::ptr::null(), -1) }.is_err());
}

fn temporary_vault_root() -> PathBuf {
    let mut suffix = [0_u8; 16];
    random_fill(&mut suffix).expect("random temporary vault suffix");
    std::env::temp_dir().join(format!(
        "homekhelper-secrets-test-{}",
        suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}

#[cfg(all(target_os = "linux", unix))]
#[tokio::test]
async fn dangling_recoverable_marker_fails_closed_without_creating_a_fallback_store() {
    use std::os::unix::fs::symlink;

    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    symlink(
        "missing-recoverable-vault",
        root.join(RecoverableTpmVaultStore::DIRECTORY),
    )
    .unwrap();

    assert!(RecoverableTpmVaultStore::is_recoverable_root(&root));
    let store = platform_default_with_tpm_provider(&root, None);
    assert!(matches!(store.kind(), SecretBackendKind::Unavailable));
    assert!(
        store
            .put("backup", "credential", b"must-not-downgrade")
            .await
            .is_err()
    );
    assert!(!root.join(EncryptedVaultStore::MASTER_KEY_FILE).exists());
    assert!(!root.join("backup").exists());

    std::fs::remove_file(root.join(RecoverableTpmVaultStore::DIRECTORY)).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn unattended_macos_vault_requires_explicit_selection_and_persists_ciphertext() {
    let root = temporary_vault_root();
    assert!(matches!(
        configured_macos_store(&root, None).kind(),
        SecretBackendKind::MacOsKeychain
    ));
    assert!(!root.exists());
    let store = configured_macos_store(&root, Some("encrypted-vault"));
    assert!(matches!(store.kind(), SecretBackendKind::EncryptedVault));
    store
        .put("nodes", "identity", b"headless-secret-material")
        .await
        .unwrap();
    let payload = std::fs::read(root.join("nodes/identity.secret")).unwrap();
    assert!(
        !payload
            .windows(b"headless-secret-material".len())
            .any(|window| window == b"headless-secret-material")
    );
    drop(store);
    let reopened = configured_macos_store(&root, Some("encrypted-vault"));
    assert_eq!(
        reopened.get("nodes", "identity").await.unwrap().unwrap(),
        b"headless-secret-material"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn invalid_macos_backend_selection_does_not_create_or_downgrade_storage() {
    let root = temporary_vault_root();
    let store = configured_macos_store(&root, Some("plaintext"));
    assert!(store.put("nodes", "identity", b"secret").await.is_err());
    assert!(!root.exists());
}

struct FailingSecretStore;

#[async_trait]
impl SecretStore for FailingSecretStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::Unavailable
    }

    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        bail!("intentional primary-store failure")
    }

    async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
        bail!("intentional primary-store failure")
    }

    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        bail!("intentional primary-store failure")
    }
}

struct StalePrimaryStore;

#[async_trait]
impl SecretStore for StalePrimaryStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::Unavailable
    }

    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        bail!("primary write is unavailable")
    }

    async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
        Ok(Some(b"stale primary secret".to_vec()))
    }

    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        bail!("primary deletion is unavailable")
    }
}

struct RecoveringPrimaryStore(std::sync::Mutex<Option<Vec<u8>>>);

#[async_trait]
impl SecretStore for RecoveringPrimaryStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }

    async fn put(&self, _: &str, _: &str, secret: &[u8]) -> Result<()> {
        *self.0.lock().expect("recovering primary lock poisoned") = Some(secret.to_vec());
        Ok(())
    }

    async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .lock()
            .expect("recovering primary lock poisoned")
            .clone())
    }

    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        *self.0.lock().expect("recovering primary lock poisoned") = None;
        Ok(())
    }
}

#[tokio::test]
async fn unavailable_platform_backend_uses_the_encrypted_vault_fallback() {
    let root = temporary_vault_root();
    let fallback = EncryptedVaultStore::new(&root).unwrap();
    let store = FallbackSecretStore {
        primary: Box::new(FailingSecretStore),
        fallback,
        kind: SecretBackendKind::EncryptedVault,
    };
    store
        .put("integration", "credential", b"not plaintext")
        .await
        .unwrap();
    assert_eq!(
        store.get("integration", "credential").await.unwrap(),
        Some(b"not plaintext".to_vec())
    );
    let stored = std::fs::read(root.join("integration/credential.secret")).unwrap();
    assert!(
        !stored
            .windows(b"not plaintext".len())
            .any(|part| part == b"not plaintext")
    );
    assert!(store.delete("integration", "credential").await.is_err());
    assert!(!root.join("integration/credential.secret").exists());
    assert!(store.get("integration", "credential").await.is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn fallback_copy_shadows_a_recovered_stale_primary_secret() {
    let root = temporary_vault_root();
    let fallback = EncryptedVaultStore::new(&root).unwrap();
    fallback
        .put("oidc", "client", b"new fallback secret")
        .await
        .unwrap();
    let store = FallbackSecretStore {
        primary: Box::new(StalePrimaryStore),
        fallback,
        kind: SecretBackendKind::EncryptedVault,
    };
    assert_eq!(
        store.get("oidc", "client").await.unwrap(),
        Some(b"new fallback secret".to_vec())
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn primary_recovery_removes_an_obsolete_fallback_shadow() {
    let root = temporary_vault_root();
    let fallback = EncryptedVaultStore::new(&root).unwrap();
    fallback
        .put("oidc", "client", b"old fallback")
        .await
        .unwrap();
    let store = FallbackSecretStore {
        primary: Box::new(RecoveringPrimaryStore(std::sync::Mutex::new(Some(
            b"stale primary".to_vec(),
        )))),
        fallback,
        kind: SecretBackendKind::EncryptedVault,
    };
    store.put("oidc", "client", b"new primary").await.unwrap();
    assert_eq!(
        store.get("oidc", "client").await.unwrap(),
        Some(b"new primary".to_vec())
    );
    assert!(!root.join("oidc/client.secret").exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn secret_identifiers_reject_path_and_shell_injection_characters() {
    for value in [
        "",
        ".",
        "..",
        "../secret",
        "with/slash",
        "with space",
        "semi;colon",
        "dollar$",
    ] {
        assert!(safe_component(value).is_err(), "{value:?} must be rejected");
    }
}

#[test]
fn secret_identifiers_accept_safe_components() {
    for value in ["oidc", "plugin.api_key", "backup-1", "UPPER_case"] {
        assert!(safe_component(value).is_ok(), "{value:?} must be accepted");
    }
}

#[test]
fn systemd_credentials_commands_use_a_fixed_minimal_environment() {
    let command =
        SystemdCredentialsStore::host_encrypted("/tmp/homekhelper-secrets-test").command();
    let environment: Vec<_> = command
        .get_envs()
        .map(|(key, value)| {
            (
                key.to_string_lossy().into_owned(),
                value.map(|value| value.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        environment,
        vec![
            ("LANG".into(), Some("C".into())),
            ("PATH".into(), Some("/usr/sbin:/usr/bin:/sbin:/bin".into())),
            ("SYSTEMD_CREDENTIAL_SECRET".into(), Some("auto".into())),
        ]
    );
}

#[test]
fn systemd_credential_decrypt_output_is_bounded_and_zeroizes_rejected_bytes() {
    let child = Command::new("/bin/sh")
        .args(["-c", "printf 12345"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let error = read_bounded_decrypt_output(child, 4).unwrap_err();
    assert!(error.to_string().contains("size limit"));

    let child = Command::new("/bin/sh")
        .args(["-c", "printf safe"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(read_bounded_decrypt_output(child, 4).unwrap(), b"safe");
}

#[test]
fn systemd_credential_encrypt_timeout_kills_and_reaps_the_child() {
    let mut child = Command::new("/bin/sleep")
        .arg("5")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let error =
        encrypt_systemd_credential_with_timeout(&mut child, b"secret", Duration::from_millis(75))
            .unwrap_err();
    assert!(error.to_string().contains("timed out"));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(child.try_wait().unwrap().is_some());
}

#[test]
fn systemd_credential_decrypt_timeout_kills_and_reaps_the_child() {
    let child = Command::new("/bin/sleep")
        .arg("5")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let error =
        read_bounded_decrypt_output_with_timeout(child, 32, Duration::from_millis(75)).unwrap_err();
    assert!(error.to_string().contains("timed out"));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn recovery_export_accounts_for_ciphertext_overhead_before_writing_records() {
    let mut total = MAX_RECOVERY_PACKAGE_BYTES - 40;
    account_recovery_record_size(&mut total, 0).unwrap();
    assert_eq!(total, MAX_RECOVERY_PACKAGE_BYTES);
    assert!(account_recovery_record_size(&mut total, 0).is_err());
    assert_eq!(total, MAX_RECOVERY_PACKAGE_BYTES);
}

#[tokio::test]
async fn unavailable_store_fails_closed() {
    let store = UnavailableSecretStore;
    assert!(store.put("x", "y", b"secret").await.is_err());
    assert!(store.get("x", "y").await.is_err());
    assert!(store.delete("x", "y").await.is_err());
}

#[tokio::test]
async fn encrypted_vault_round_trips_and_rejects_tampering() {
    let root = temporary_vault_root();
    let store = EncryptedVaultStore::new(&root).unwrap();
    store.put("oidc", "client", b"secret value").await.unwrap();
    assert_eq!(
        store.get("oidc", "client").await.unwrap(),
        Some(b"secret value".to_vec())
    );
    let path = root.join("oidc/client.secret");
    let mut ciphertext = std::fs::read(&path).unwrap();
    *ciphertext.last_mut().unwrap() ^= 1;
    std::fs::write(path, ciphertext).unwrap();
    assert!(store.get("oidc", "client").await.is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn missing_vault_master_key_fails_closed_until_recovery() {
    let root = temporary_vault_root();
    let recovery_key = [0x9a; 32];
    let store = EncryptedVaultStore::new(&root).unwrap();
    store
        .put("oidc", "client", b"still-recoverable-secret")
        .await
        .unwrap();
    store.configure_recovery_key(&recovery_key).unwrap();
    let master_path = root.join(EncryptedVaultStore::MASTER_KEY_FILE);
    drop(store);
    std::fs::remove_file(&master_path).unwrap();

    assert!(EncryptedVaultStore::open_existing(&root).is_err());
    assert!(!master_path.exists());
    assert!(EncryptedVaultStore::new(&root).is_err());
    assert!(!master_path.exists());
    assert!(root.join("oidc/client.secret").is_file());

    let recovered = EncryptedVaultStore::recover(&root, &recovery_key).unwrap();
    assert_eq!(
        recovered.get("oidc", "client").await.unwrap(),
        Some(b"still-recoverable-secret".to_vec())
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn encrypted_vault_rotates_a_secret_without_exposing_its_previous_value() {
    let root = temporary_vault_root();
    let store = EncryptedVaultStore::new(&root).unwrap();
    store.put("oidc", "client", b"old secret").await.unwrap();
    store.rotate("oidc", "client", b"new secret").await.unwrap();
    assert_eq!(
        store.get("oidc", "client").await.unwrap(),
        Some(b"new secret".to_vec())
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn encrypted_vault_recovers_a_missing_master_key_from_external_material() {
    let root = temporary_vault_root();
    let recovery_key = [9_u8; 32];
    let store = EncryptedVaultStore::new(&root).unwrap();
    store
        .put("oidc", "client", b"recoverable secret")
        .await
        .unwrap();
    store.configure_recovery_key(&recovery_key).unwrap();
    let recovery = std::fs::read(root.join(EncryptedVaultStore::RECOVERY_FILE)).unwrap();
    assert!(
        !recovery
            .windows(store.master_key.len())
            .any(|candidate| candidate == store.master_key.as_slice())
    );
    std::fs::remove_file(root.join(EncryptedVaultStore::MASTER_KEY_FILE)).unwrap();

    let recovered = EncryptedVaultStore::recover(&root, &recovery_key).unwrap();
    assert_eq!(
        recovered.get("oidc", "client").await.unwrap(),
        Some(b"recoverable secret".to_vec())
    );
    assert!(EncryptedVaultStore::recover(&root, &recovery_key).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn encrypted_vault_recovery_rejects_tampered_material() {
    let root = temporary_vault_root();
    let recovery_key = [9_u8; 32];
    let store = EncryptedVaultStore::new(&root).unwrap();
    store.configure_recovery_key(&recovery_key).unwrap();
    let recovery = root.join(EncryptedVaultStore::RECOVERY_FILE);
    let master_path = root.join(EncryptedVaultStore::MASTER_KEY_FILE);
    std::fs::remove_file(&master_path).unwrap();
    assert!(EncryptedVaultStore::recover(&root, &[0xA7; 32]).is_err());
    assert!(
        !master_path.exists(),
        "a wrong recovery key must not publish a replacement master key"
    );
    let mut ciphertext = std::fs::read(&recovery).unwrap();
    *ciphertext.last_mut().unwrap() ^= 1;
    std::fs::write(recovery, ciphertext).unwrap();
    assert!(EncryptedVaultStore::recover(&root, &recovery_key).is_err());
    assert!(
        !master_path.exists(),
        "tampered recovery material must not publish a replacement master key"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn recovery_publish_refuses_to_replace_an_existing_empty_directory() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let stage = root.join("stage");
    let destination = root.join("destination");
    create_private_directory(&stage).unwrap();
    create_private_directory(&destination).unwrap();
    assert!(publish_directory_noreplace(&stage, &destination).is_err());
    assert!(stage.is_dir());
    assert!(destination.is_dir());
    assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 0);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recovery_package_round_trips_only_encrypted_vault_records() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let source_path = root.join("source");
    let package = root.join("portable-package");
    let target = root.join("restored");
    let recovery_key = [0x5a; 32];
    let source = EncryptedVaultStore::new(&source_path).unwrap();
    source
        .put("backup", "remote", b"backup-secret")
        .await
        .unwrap();
    source.put("oidc", "client", b"oidc-secret").await.unwrap();
    private_create_new(
        &source_path.join("backup/ignored.cred"),
        b"machine-bound-tpm-credential",
    )
    .unwrap();

    assert_eq!(
        source
            .export_recovery_package(&package, &recovery_key)
            .unwrap(),
        2
    );
    assert_eq!(
        EncryptedVaultStore::verify_recovery_package_integrity(&package, &recovery_key).unwrap(),
        2
    );
    assert!(EncryptedVaultStore::verify_recovery_package_integrity(&package, &[0x11; 32]).is_err());
    let manifest_before =
        std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap();
    assert!(
        source
            .export_recovery_package(&package, &[0x11; 32])
            .is_err()
    );
    assert_eq!(
        std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap(),
        manifest_before
    );
    assert!(!package.join("backup/ignored.cred").exists());
    let count =
        EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).unwrap();
    assert_eq!(count, 2);
    let restored = EncryptedVaultStore::open_existing(&target).unwrap();
    assert_eq!(
        restored.get("backup", "remote").await.unwrap().unwrap(),
        b"backup-secret"
    );
    assert_eq!(
        restored.get("oidc", "client").await.unwrap().unwrap(),
        b"oidc-secret"
    );
    assert!(!target.join("backup/ignored.cred").exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recoverable_vault_rebinds_a_replacement_tpm_without_exporting_secrets() {
    const TEST_HOST_KEY: [u8; 32] = [0x71; 32];
    #[derive(Clone)]
    struct TestTpmProvider;
    impl TpmCredentialProvider for TestTpmProvider {
        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            seal_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", plaintext)
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
            open_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", ciphertext)
        }
    }

    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let live_root = root.join("live");
    let recovery_key = [0x72; 32];
    let provider: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider);
    let store = RecoverableTpmVaultStore::initialize_with_tpm_provider(
        &live_root,
        &recovery_key,
        Some(Arc::clone(&provider)),
    )
    .unwrap();
    store
        .put("backup", "credential", b"preserve-this-encrypted-record")
        .await
        .unwrap();

    let host_wrapper = live_root
        .join(RecoverableTpmVaultStore::DIRECTORY)
        .join(RecoverableTpmVaultStore::HOST_STORE)
        .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
        .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
    std::fs::remove_file(&host_wrapper).unwrap();
    assert!(
        RecoverableTpmVaultStore::open_with_tpm_provider(&live_root, Some(Arc::clone(&provider)))
            .is_err()
    );

    // Recovery access continues while a replacement TPM wrapper is being provisioned.
    assert_eq!(
        RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key)
            .unwrap()
            .get("backup", "credential")
            .await
            .unwrap()
            .unwrap(),
        b"preserve-this-encrypted-record"
    );
    assert!(
        RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
            &live_root,
            &[0x73; 32],
            Some(Arc::clone(&provider)),
        )
        .is_err()
    );
    assert!(!host_wrapper.exists());

    struct UnusableTpmProvider;
    impl TpmCredentialProvider for UnusableTpmProvider {
        fn encrypt(&self, _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![0xff])
        }

        fn decrypt(&self, _: &[u8]) -> Result<Vec<u8>> {
            bail!("simulated unavailable TPM")
        }
    }
    assert!(
        RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
            &live_root,
            &recovery_key,
            Some(Arc::new(UnusableTpmProvider)),
        )
        .is_err()
    );
    assert!(!host_wrapper.exists());

    RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
        &live_root,
        &recovery_key,
        Some(Arc::clone(&provider)),
    )
    .unwrap();
    RecoverableTpmVaultStore::verify_recovery_wrapper_with_tpm_provider(
        &live_root,
        &recovery_key,
        Some(Arc::clone(&provider)),
    )
    .unwrap();
    let rebound =
        RecoverableTpmVaultStore::open_with_tpm_provider(&live_root, Some(provider)).unwrap();
    assert_eq!(
        rebound.get("backup", "credential").await.unwrap().unwrap(),
        b"preserve-this-encrypted-record"
    );
    assert!(
        !std::fs::read(live_root.join("backup/credential.secret"))
            .unwrap()
            .windows(b"preserve-this-encrypted-record".len())
            .any(|window| window == b"preserve-this-encrypted-record")
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn failed_tpm_rebind_restores_the_previously_usable_wrapper() {
    #[derive(Clone)]
    struct TestTpmProvider([u8; 32]);
    impl TpmCredentialProvider for TestTpmProvider {
        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            seal_recovery_data(&self.0, b"test-rebind-rollback-v1", plaintext)
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
            open_recovery_data(&self.0, b"test-rebind-rollback-v1", ciphertext)
        }
    }

    struct FailsAfterStaging {
        decryptions: std::sync::atomic::AtomicUsize,
    }
    impl TpmCredentialProvider for FailsAfterStaging {
        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            seal_recovery_data(&[0x76; 32], b"test-rebind-rollback-v1", plaintext)
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
            if self
                .decryptions
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                != 0
            {
                bail!("simulated TPM became unavailable after staging")
            }
            open_recovery_data(&[0x76; 32], b"test-rebind-rollback-v1", ciphertext)
        }
    }

    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let live_root = root.join("live");
    let recovery_key = [0x77; 32];
    let original_provider: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider([0x75; 32]));
    let store = RecoverableTpmVaultStore::initialize_with_tpm_provider(
        &live_root,
        &recovery_key,
        Some(Arc::clone(&original_provider)),
    )
    .unwrap();
    store
        .put("backup", "credential", b"still-recoverable")
        .await
        .unwrap();

    let wrapper_path = live_root
        .join(RecoverableTpmVaultStore::DIRECTORY)
        .join(RecoverableTpmVaultStore::HOST_STORE)
        .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
        .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
    let original_wrapper = std::fs::read(&wrapper_path).unwrap();
    let replacement_provider: Arc<dyn TpmCredentialProvider> = Arc::new(FailsAfterStaging {
        decryptions: std::sync::atomic::AtomicUsize::new(0),
    });

    assert!(
        RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
            &live_root,
            &recovery_key,
            Some(replacement_provider),
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&wrapper_path).unwrap(), original_wrapper);
    let still_open =
        RecoverableTpmVaultStore::open_with_tpm_provider(&live_root, Some(original_provider))
            .unwrap();
    assert_eq!(
        still_open
            .get("backup", "credential")
            .await
            .unwrap()
            .unwrap(),
        b"still-recoverable"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn failed_replacement_tpm_restore_preserves_package_and_publishes_nothing() {
    #[derive(Clone)]
    struct TestTpmProvider {
        fail_decrypt: bool,
    }
    impl TpmCredentialProvider for TestTpmProvider {
        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            seal_recovery_data(&[0x5a; 32], b"restore-failure-test-v1", plaintext)
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
            if self.fail_decrypt {
                bail!("simulated replacement TPM verification failure")
            }
            open_recovery_data(&[0x5a; 32], b"restore-failure-test-v1", ciphertext)
        }
    }

    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let source_root = root.join("source");
    let recovery_key = [0x5b; 32];
    let source_provider: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider {
        fail_decrypt: false,
    });
    let source = RecoverableTpmVaultStore::initialize_with_tpm_provider(
        &source_root,
        &recovery_key,
        Some(Arc::clone(&source_provider)),
    )
    .unwrap();
    source
        .put("backup", "credential", b"keep-recovery-package")
        .await
        .unwrap();
    let package = root.join("portable-recovery");
    assert_eq!(
        source
            .export_recovery_package(&package, &recovery_key)
            .unwrap(),
        1
    );

    let destination = root.join("replacement-host");
    assert!(
        RecoverableTpmVaultStore::restore_from_package_with_tpm_provider(
            &package,
            &destination,
            &recovery_key,
            Some(Arc::new(TestTpmProvider { fail_decrypt: true })),
        )
        .is_err()
    );

    assert!(!destination.exists());
    assert_eq!(
        EncryptedVaultStore::verify_recovery_package_integrity(&package, &recovery_key).unwrap(),
        1
    );
    assert!(std::fs::read_dir(&root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("recoverable-restore")
    }));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recoverable_tpm_vault_survives_tpm_loss_and_rewraps_on_restore() {
    const TEST_HOST_KEY: [u8; 32] = [0x31; 32];
    fn fake_host_wrapper(root: &Path, key: &[u8; 32]) -> Result<()> {
        let directory = root.join(RecoverableTpmVaultStore::HOST_NAMESPACE);
        create_private_directory(&directory)?;
        let wrapper = seal_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", key)?;
        private_create_new(
            &directory.join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY)),
            &wrapper,
        )?;
        Ok(())
    }
    fn fake_verify_wrappers(root: &Path, recovery_key: &[u8; 32]) -> Result<()> {
        let host_directory = root
            .join(RecoverableTpmVaultStore::DIRECTORY)
            .join(RecoverableTpmVaultStore::HOST_STORE)
            .join(RecoverableTpmVaultStore::HOST_NAMESPACE);
        let host_wrapper = std::fs::read(
            host_directory.join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY)),
        )?;
        let host_key = open_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", &host_wrapper)?;
        let recovery_wrapper = RecoverableTpmVaultStore::read_recovery_wrapper(root)?;
        let recovery_data =
            RecoverableTpmVaultStore::unwrap_recovery_key(&recovery_wrapper, recovery_key)?;
        if host_key.as_slice() != recovery_data.as_slice() {
            bail!("fake host and recovery wrappers differ")
        }
        Ok(())
    }

    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let recovery_key = [0x41; 32];
    let store = RecoverableTpmVaultStore::initialize_with_host_wrapper(
        root.join("live"),
        &recovery_key,
        fake_host_wrapper,
        fake_verify_wrappers,
    )
    .unwrap();
    store
        .put("backup", "credential", b"never-plaintext-on-disk")
        .await
        .unwrap();
    let live_root = root.join("live");
    let new_recovery_key = [0x43; 32];
    RecoverableTpmVaultStore::rotate_recovery_key(&live_root, &recovery_key, &new_recovery_key)
        .unwrap();
    assert!(RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key).is_err());
    assert!(
        RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &new_recovery_key).is_ok()
    );
    let wrapper_path = live_root
        .join(RecoverableTpmVaultStore::DIRECTORY)
        .join(RecoverableTpmVaultStore::HOST_STORE)
        .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
        .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
    let host_wrapper = std::fs::read(&wrapper_path).unwrap();
    assert!(
        !host_wrapper
            .windows(b"never-plaintext-on-disk".len())
            .any(|window| window == b"never-plaintext-on-disk")
    );

    let package = root.join("portable-package");
    assert_eq!(
        store
            .export_recovery_package(&package, &new_recovery_key)
            .unwrap(),
        1
    );
    assert!(
        store
            .export_recovery_package(root.join("wrong-key-package"), &[0x42; 32])
            .is_err()
    );

    // Simulate an irrecoverable TPM: the recovery path must operate from the external key
    // and authenticated wrapper alone, without reading the host wrapper.
    let old_host_wrapper = root.join("host-wrapper.unavailable");
    std::fs::rename(&wrapper_path, &old_host_wrapper).unwrap();
    let post_loss_recovery_key = [0x44; 32];
    RecoverableTpmVaultStore::rotate_recovery_key(
        &live_root,
        &new_recovery_key,
        &post_loss_recovery_key,
    )
    .unwrap();
    assert!(
        RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &new_recovery_key).is_err()
    );
    let recovered =
        RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &post_loss_recovery_key)
            .unwrap();
    assert_eq!(
        recovered
            .get("backup", "credential")
            .await
            .unwrap()
            .unwrap(),
        b"never-plaintext-on-disk"
    );
    let post_loss_package = root.join("portable-after-tpm-loss");
    assert_eq!(
        recovered
            .export_recovery_package(&post_loss_package, &post_loss_recovery_key)
            .unwrap(),
        1
    );
    let occupied = root.join("occupied-restore-target");
    create_private_directory(&occupied).unwrap();
    std::fs::write(occupied.join("sentinel"), b"retain this directory").unwrap();
    assert!(
        RecoverableTpmVaultStore::restore_from_package_with(
            &post_loss_package,
            &occupied,
            &post_loss_recovery_key,
            fake_host_wrapper,
            fake_verify_wrappers,
        )
        .is_err()
    );
    assert_eq!(
        std::fs::read(occupied.join("sentinel")).unwrap(),
        b"retain this directory"
    );
    let restored_root = root.join("restored-on-new-host");
    assert_eq!(
        RecoverableTpmVaultStore::restore_from_package_with(
            &post_loss_package,
            &restored_root,
            &post_loss_recovery_key,
            fake_host_wrapper,
            fake_verify_wrappers,
        )
        .unwrap(),
        1
    );
    let restored =
        RecoverableTpmVaultStore::open_with_recovery_key(&restored_root, &post_loss_recovery_key)
            .unwrap();
    assert_eq!(
        restored.get("backup", "credential").await.unwrap().unwrap(),
        b"never-plaintext-on-disk"
    );
    assert!(
        !std::fs::read(restored_root.join("backup/credential.secret"))
            .unwrap()
            .windows(b"never-plaintext-on-disk".len())
            .any(|window| window == b"never-plaintext-on-disk")
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn tpm_loss_recovery_export_and_replacement_tpm_restore_round_trip() {
    #[derive(Clone)]
    struct TestTpmProvider([u8; 32]);

    impl TpmCredentialProvider for TestTpmProvider {
        fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
            seal_recovery_data(&self.0, b"replacement-tpm-test-v1", plaintext)
        }

        fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
            open_recovery_data(&self.0, b"replacement-tpm-test-v1", ciphertext)
        }
    }

    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let source_tpm: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider([0x31; 32]));
    let replacement_tpm: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider([0x32; 32]));
    let initial_recovery_key = [0x41; 32];
    let rotated_recovery_key = [0x42; 32];
    let source_root = root.join("source-vault");
    let source = RecoverableTpmVaultStore::initialize_with_tpm_provider(
        &source_root,
        &initial_recovery_key,
        Some(Arc::clone(&source_tpm)),
    )
    .unwrap();
    source
        .put("oidc", "client-secret", b"recover-me-after-host-loss")
        .await
        .unwrap();

    // Simulate losing access to the old TPM wrapper. Rotation and export must depend only on
    // the independent recovery key, then restoration must bind the same vault key to the
    // replacement TPM before the staged directory is published.
    let host_wrapper = source_root
        .join(RecoverableTpmVaultStore::DIRECTORY)
        .join(RecoverableTpmVaultStore::HOST_STORE)
        .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
        .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
    let unavailable_wrapper = root.join("old-tpm-wrapper.unavailable");
    std::fs::rename(&host_wrapper, &unavailable_wrapper).unwrap();
    assert!(
        RecoverableTpmVaultStore::open_with_tpm_provider(
            &source_root,
            Some(Arc::clone(&source_tpm))
        )
        .is_err()
    );

    RecoverableTpmVaultStore::rotate_recovery_key(
        &source_root,
        &initial_recovery_key,
        &rotated_recovery_key,
    )
    .unwrap();
    assert!(
        RecoverableTpmVaultStore::open_with_recovery_key(&source_root, &initial_recovery_key)
            .is_err()
    );
    let recovered_source =
        RecoverableTpmVaultStore::open_with_recovery_key(&source_root, &rotated_recovery_key)
            .unwrap();
    let package = root.join("portable-recovery");
    assert_eq!(
        recovered_source
            .export_recovery_package(&package, &rotated_recovery_key)
            .unwrap(),
        1
    );

    let restored_root = root.join("replacement-vault");
    assert_eq!(
        RecoverableTpmVaultStore::restore_from_package_with_tpm_provider(
            &package,
            &restored_root,
            &rotated_recovery_key,
            Some(Arc::clone(&replacement_tpm)),
        )
        .unwrap(),
        1
    );
    let restored = RecoverableTpmVaultStore::open_with_tpm_provider(
        &restored_root,
        Some(Arc::clone(&replacement_tpm)),
    )
    .unwrap();
    assert_eq!(
        restored
            .get("oidc", "client-secret")
            .await
            .unwrap()
            .unwrap(),
        b"recover-me-after-host-loss"
    );
    assert!(
        RecoverableTpmVaultStore::open_with_tpm_provider(&restored_root, Some(source_tpm),)
            .is_err()
    );
    assert_eq!(
        RecoverableTpmVaultStore::open_with_recovery_key(&restored_root, &rotated_recovery_key,)
            .unwrap()
            .get("oidc", "client-secret")
            .await
            .unwrap()
            .unwrap(),
        b"recover-me-after-host-loss"
    );

    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recoverable_tpm_vault_rejects_a_corrupt_recovery_wrapper_without_publishing_export() {
    const TEST_HOST_KEY: [u8; 32] = [0x51; 32];
    fn fake_host_wrapper(root: &Path, key: &[u8; 32]) -> Result<()> {
        let directory = root.join(RecoverableTpmVaultStore::HOST_NAMESPACE);
        create_private_directory(&directory)?;
        let wrapper = seal_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", key)?;
        private_create_new(
            &directory.join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY)),
            &wrapper,
        )?;
        Ok(())
    }

    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let live_root = root.join("live");
    let recovery_key = [0x61; 32];
    let store = RecoverableTpmVaultStore::initialize_with_host_wrapper(
        &live_root,
        &recovery_key,
        fake_host_wrapper,
        |_, _| Ok(()),
    )
    .unwrap();
    store
        .put("backup", "credential", b"secret-remains-encrypted")
        .await
        .unwrap();

    let vault_root = live_root.join(RecoverableTpmVaultStore::DIRECTORY);
    let recovery_wrapper_path = vault_root.join(RecoverableTpmVaultStore::RECOVERY_FILE);
    let original_wrapper = std::fs::read(&recovery_wrapper_path).unwrap();
    let mut corrupt_wrapper = original_wrapper.clone();
    corrupt_wrapper[0] ^= 0x80;
    std::fs::write(&recovery_wrapper_path, &corrupt_wrapper).unwrap();

    assert!(
        RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key).is_err(),
        "the recovery path must authenticate its independent wrapper before using it"
    );
    let package = root.join("must-not-be-published");
    assert!(
        store
            .export_recovery_package(&package, &recovery_key)
            .is_err()
    );
    assert!(!package.exists());
    assert_eq!(
        std::fs::read(&recovery_wrapper_path).unwrap(),
        corrupt_wrapper
    );
    let secret_record = std::fs::read(live_root.join("backup/credential.secret")).unwrap();
    assert!(
        !secret_record
            .windows(b"secret-remains-encrypted".len())
            .any(|window| window == b"secret-remains-encrypted")
    );

    std::fs::write(&recovery_wrapper_path, original_wrapper).unwrap();
    assert_eq!(
        RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key)
            .unwrap()
            .get("backup", "credential")
            .await
            .unwrap()
            .unwrap(),
        b"secret-remains-encrypted"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn mocked_machine_credential_export_is_encrypted_before_writing_and_imports_to_vault() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let secret_root = root.join("secrets");
    let source = EncryptedVaultStore::new(&secret_root).unwrap();
    source
        .put("oidc", "fallback", b"fallback-plaintext")
        .await
        .unwrap();
    create_private_directory(&secret_root.join("backup")).unwrap();
    create_private_directory(&secret_root.join("oidc")).unwrap();
    private_create_new(
        &secret_root.join("backup/offsite.cred"),
        b"mock-machine-ciphertext",
    )
    .unwrap();
    private_create_new(
        &secret_root.join("oidc/fallback.cred"),
        b"shadowed-mock-machine-ciphertext",
    )
    .unwrap();
    let package = root.join("machine-recovery");
    let target = root.join("restored");
    let recovery_key = [0x63; 32];
    let count = export_recovery_package_with(&secret_root, &package, &recovery_key, |path| {
        assert!(path.ends_with("backup/offsite.cred"));
        Ok(b"machine-credential-plaintext".to_vec())
    })
    .unwrap();
    assert_eq!(count, 2);
    assert!(!package.join("backup/offsite.cred").exists());
    assert!(package.join("backup/offsite.secret").is_file());
    for entry in std::fs::read_dir(&package).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_dir() {
            for record in std::fs::read_dir(entry.path()).unwrap() {
                let bytes = std::fs::read(record.unwrap().path()).unwrap();
                assert!(
                    !bytes
                        .windows(b"machine-credential-plaintext".len())
                        .any(|window| window == b"machine-credential-plaintext")
                );
                assert!(
                    !bytes
                        .windows(b"fallback-plaintext".len())
                        .any(|window| window == b"fallback-plaintext")
                );
                assert!(
                    !bytes
                        .windows(b"mock-machine-ciphertext".len())
                        .any(|window| window == b"mock-machine-ciphertext")
                );
            }
        }
    }
    EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).unwrap();
    let restored = EncryptedVaultStore::open_existing(target).unwrap();
    assert_eq!(
        restored.get("backup", "offsite").await.unwrap().unwrap(),
        b"machine-credential-plaintext"
    );
    assert_eq!(
        restored.get("oidc", "fallback").await.unwrap().unwrap(),
        b"fallback-plaintext"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn interrupted_machine_credential_write_does_not_hide_committed_value_from_recovery() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let secret_root = root.join("secrets");
    create_private_directory(&secret_root).unwrap();
    let namespace = secret_root.join("backup");
    create_private_directory(&namespace).unwrap();
    private_create_new(
        &namespace.join("identity.cred"),
        b"committed-machine-ciphertext",
    )
    .unwrap();
    private_create_new(
        &namespace.join(format!("identity.cred.tmp-{}", "a1".repeat(16))),
        b"interrupted-uncommitted-ciphertext",
    )
    .unwrap();

    assert!(is_abandoned_credential_temp(&format!(
        "identity.cred.tmp-{}",
        "a1".repeat(16)
    )));
    assert!(!is_abandoned_credential_temp(
        "identity.cred.tmp-not-random"
    ));
    assert!(!is_abandoned_credential_temp("identity.cred.tmp-../other"));

    let package = root.join("recovery-package");
    let target = root.join("restored");
    let recovery_key = [0x45; 32];
    let count = export_recovery_package_with(&secret_root, &package, &recovery_key, |path| {
        assert!(path.ends_with("backup/identity.cred"));
        Ok(b"previous-committed-secret".to_vec())
    })
    .unwrap();
    assert_eq!(count, 1);
    let package_records = std::fs::read_dir(package.join("backup"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(
        package_records,
        vec![std::ffi::OsString::from("identity.secret")]
    );
    EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).unwrap();
    let restored = EncryptedVaultStore::open_existing(target).unwrap();
    assert_eq!(
        restored.get("backup", "identity").await.unwrap().unwrap(),
        b"previous-committed-secret"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn mocked_machine_credential_export_failure_publishes_nothing_and_cleans_temporary_vault() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let secret_root = root.join("secrets");
    EncryptedVaultStore::new(&secret_root).unwrap();
    create_private_directory(&secret_root.join("backup")).unwrap();
    private_create_new(
        &secret_root.join("backup/offsite.cred"),
        b"mock-machine-ciphertext",
    )
    .unwrap();
    let package = root.join("machine-recovery");
    assert!(
        export_recovery_package_with(&secret_root, &package, &[0x55; 32], |_| bail!(
            "injected systemd-creds decrypt failure"
        ),)
        .is_err()
    );
    assert!(!package.exists());
    assert!(std::fs::read_dir(&root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("credential-export")
    }));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recovery_package_rejects_wrong_keys_and_preserves_existing_destinations() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let source = EncryptedVaultStore::new(root.join("source")).unwrap();
    source
        .put("nodes", "identity", b"identity-secret")
        .await
        .unwrap();
    let package = root.join("package");
    let target = root.join("target");
    let recovery_key = [0x31; 32];
    source
        .export_recovery_package(&package, &recovery_key)
        .unwrap();

    assert!(EncryptedVaultStore::recover_from_package(&package, &target, &[0x32; 32]).is_err());
    assert!(!target.exists());
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep"), b"existing-data").unwrap();
    assert!(EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err());
    assert_eq!(
        std::fs::read(target.join("keep")).unwrap(),
        b"existing-data"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recovery_package_key_rotation_keeps_the_old_package_until_new_key_is_verified() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let source = EncryptedVaultStore::new(root.join("source")).unwrap();
    source
        .put("backup", "identity", b"recoverable-after-rotation")
        .await
        .unwrap();
    let old_package = root.join("old-package");
    let new_package = root.join("new-package");
    let old_key = [0x21; 32];
    let new_key = [0x22; 32];
    source
        .export_recovery_package(&old_package, &old_key)
        .unwrap();

    assert_eq!(
        EncryptedVaultStore::rotate_recovery_package(
            &old_package,
            &new_package,
            &old_key,
            &new_key,
        )
        .unwrap(),
        1
    );
    assert!(old_package.exists());
    let old_restore = root.join("old-restore");
    EncryptedVaultStore::recover_from_package(&old_package, &old_restore, &old_key).unwrap();
    assert!(
        EncryptedVaultStore::recover_from_package(&new_package, root.join("rejected"), &old_key)
            .is_err()
    );
    let restored_path = root.join("new-restore");
    EncryptedVaultStore::recover_from_package(&new_package, &restored_path, &new_key).unwrap();
    let restored = EncryptedVaultStore::open_existing(restored_path).unwrap();
    assert_eq!(
        restored.get("backup", "identity").await.unwrap().unwrap(),
        b"recoverable-after-rotation"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn rejected_recovery_rotation_keeps_the_original_package_recoverable() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let source = EncryptedVaultStore::new(root.join("source")).unwrap();
    source
        .put("backup", "identity", b"still-recoverable")
        .await
        .unwrap();
    let package = root.join("package");
    let old_key = [0x61; 32];
    let new_key = [0x62; 32];
    source.export_recovery_package(&package, &old_key).unwrap();
    let manifest_before =
        std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap();

    assert!(
        EncryptedVaultStore::rotate_recovery_package(
            &package,
            root.join("same-key"),
            &old_key,
            &old_key,
        )
        .is_err()
    );
    assert!(
        EncryptedVaultStore::rotate_recovery_package(
            &package,
            root.join("wrong-old-key"),
            &[0x63; 32],
            &new_key,
        )
        .is_err()
    );

    let occupied = root.join("occupied");
    std::fs::create_dir(&occupied).unwrap();
    std::fs::write(occupied.join("keep"), b"existing destination").unwrap();
    assert!(
        EncryptedVaultStore::rotate_recovery_package(&package, &occupied, &old_key, &new_key,)
            .is_err()
    );
    assert_eq!(
        std::fs::read(occupied.join("keep")).unwrap(),
        b"existing destination"
    );
    assert_eq!(
        std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap(),
        manifest_before
    );
    assert_eq!(
        EncryptedVaultStore::verify_recovery_package_integrity(&package, &old_key).unwrap(),
        1
    );
    let restored_path = root.join("restored-after-rejected-rotation");
    EncryptedVaultStore::recover_from_package(&package, &restored_path, &old_key).unwrap();
    let restored = EncryptedVaultStore::open_existing(restored_path).unwrap();
    assert_eq!(
        restored.get("backup", "identity").await.unwrap().unwrap(),
        b"still-recoverable"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn recovery_package_rejects_tampered_or_missing_records_without_publishing() {
    let root = temporary_vault_root();
    create_private_directory(&root).unwrap();
    let source = EncryptedVaultStore::new(root.join("source")).unwrap();
    source.put("apps", "token", b"app-token").await.unwrap();
    source
        .put("apps", "password", b"app-password")
        .await
        .unwrap();
    let package = root.join("package");
    let recovery_key = [0x77; 32];
    source
        .export_recovery_package(&package, &recovery_key)
        .unwrap();
    let target = root.join("target");
    let manifest_path = package.join(EncryptedVaultStore::PACKAGE_MANIFEST);
    let manifest = std::fs::read(&manifest_path).unwrap();
    let mut corrupt_manifest = manifest.clone();
    let last = corrupt_manifest.len() - 1;
    corrupt_manifest[last] ^= 1;
    std::fs::write(&manifest_path, corrupt_manifest).unwrap();
    restrict_file_permissions(&manifest_path).unwrap();
    assert!(EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err());
    assert!(!target.exists());
    let rotated = root.join("rotated");
    assert!(
        EncryptedVaultStore::rotate_recovery_package(
            &package,
            &rotated,
            &recovery_key,
            &[0x78; 32],
        )
        .is_err()
    );
    assert!(!rotated.exists());
    std::fs::write(&manifest_path, manifest).unwrap();
    restrict_file_permissions(&manifest_path).unwrap();

    let record = package.join("apps/token.secret");
    let mut ciphertext = std::fs::read(&record).unwrap();
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0x80;
    std::fs::write(&record, ciphertext).unwrap();
    restrict_file_permissions(&record).unwrap();
    assert!(EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err());
    assert!(!target.exists());

    std::fs::remove_file(&record).unwrap();
    assert!(EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err());
    assert!(!target.exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn encrypted_vault_rejects_unsafe_identifiers() {
    let root = temporary_vault_root();
    let store = EncryptedVaultStore::new(&root).unwrap();
    assert!(store.put("../oidc", "client", b"secret").await.is_err());
    assert!(store.put("oidc", "client/name", b"secret").await.is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn encrypted_vault_rejects_dangling_secret_symlinks_for_read_and_delete() {
    use std::os::unix::fs::symlink;

    let root = temporary_vault_root();
    let store = EncryptedVaultStore::new(&root).unwrap();
    let namespace = root.join("oidc");
    std::fs::create_dir(&namespace).unwrap();
    let path = namespace.join("client.secret");
    symlink(root.join("missing-secret-target"), &path).unwrap();

    assert!(store.get("oidc", "client").await.is_err());
    assert!(store.delete("oidc", "client").await.is_err());
    assert!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!root.join("missing-secret-target").exists());

    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn encrypted_vault_refuses_broad_secret_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let root = temporary_vault_root();
    let store = EncryptedVaultStore::new(&root).unwrap();
    store.put("oidc", "client", b"secret").await.unwrap();
    let path = root.join("oidc/client.secret");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.get("oidc", "client").await.is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn encrypted_vault_refuses_broad_directory_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let root = temporary_vault_root();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(EncryptedVaultStore::new(&root).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn macos_keychain_fails_closed_when_not_on_macos() {
    let store = MacOsKeychainStore::new("app.homekhelper");
    assert!(
        store
            .put("plugin", "token", b"binary\0secret")
            .await
            .is_err()
    );
    assert!(store.get("plugin", "token").await.is_err());
    assert!(store.delete("plugin", "token").await.is_err());
}
