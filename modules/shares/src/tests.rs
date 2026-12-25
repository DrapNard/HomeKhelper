use super::*;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_plugin_api::InvocationAuthorizer;
use homekhelper_secrets::SecretBackendKind;
use std::{
    collections::BTreeMap,
    sync::Arc,
    sync::Mutex,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

struct FamilyOnly;

struct SambaPolicy {
    denied_secret: Option<String>,
}

struct RevokingSambaPolicy {
    secret_checks: AtomicUsize,
}

struct ToggleSharePolicy(AtomicBool);

struct RejectingApplier;

#[derive(Default)]
struct CommitThenLoseReplyApplier {
    calls: Mutex<Vec<Vec<AppliedShare>>>,
    active: Mutex<Vec<AppliedShare>>,
    fail_next: AtomicBool,
}

struct TestSecrets(Mutex<BTreeMap<(String, String), Vec<u8>>>, AtomicBool);

struct CountingSecrets {
    values: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    reads: AtomicUsize,
}

#[tokio::test]
async fn share_and_samba_account_mutations_share_one_serialization_gate() {
    let plugin = Arc::new(SharesPlugin::new(root()));
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();

    let held = plugin.mutation_gate.lock().await;
    let mutation = Arc::clone(&plugin);
    let pending = tokio::spawn(async move {
        mutation
            .invoke(
                "remove_samba_account",
                serde_json::json!({
                    "username": "family",
                    "confirmation": "remove-samba-account:family"
                }),
            )
            .await
    });
    tokio::task::yield_now().await;
    assert!(
        !pending.is_finished(),
        "Samba account removal must wait for any share/account mutation"
    );

    drop(held);
    let error = pending.await.unwrap().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Samba account plan does not exist")
    );
}

#[tokio::test]
async fn share_permission_is_revalidated_after_waiting_for_mutation_gate() {
    let root = root();
    fs::create_dir_all(root.join("media")).unwrap();
    let plugin = Arc::new(SharesPlugin::new(&root));
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let policy = Arc::new(ToggleSharePolicy(AtomicBool::new(true)));
    let held = plugin.mutation_gate.lock().await;
    let mutation = Arc::clone(&plugin);
    let mutation_policy = Arc::clone(&policy);
    let pending = tokio::spawn(async move {
        mutation
            .invoke_with_context(
                "upsert",
                serde_json::to_value(share(ShareProtocol::Smb)).unwrap(),
                InvocationContext::new(samba_subject(), mutation_policy),
            )
            .await
    });
    tokio::task::yield_now().await;
    assert!(!pending.is_finished(), "share mutation waits on its gate");
    policy.0.store(false, Ordering::SeqCst);
    drop(held);

    let error = pending.await.unwrap().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("share management permission was revoked before mutation")
    );
    assert!(plugin.list().unwrap().is_empty());
}

#[async_trait]
impl SecretStore for TestSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }
    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert((namespace.into(), key.into()), secret.into());
        Ok(())
    }
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(&(namespace.into(), key.into()))
            .cloned())
    }
    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        if self.1.load(Ordering::SeqCst) {
            bail!("injected SecretStore delete failure")
        }
        self.0
            .lock()
            .unwrap()
            .remove(&(namespace.into(), key.into()));
        Ok(())
    }
}

#[async_trait]
impl SecretStore for CountingSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }
    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
        self.values
            .lock()
            .unwrap()
            .insert((namespace.into(), key.into()), secret.into());
        Ok(())
    }
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .values
            .lock()
            .unwrap()
            .get(&(namespace.into(), key.into()))
            .cloned())
    }
    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        self.values
            .lock()
            .unwrap()
            .remove(&(namespace.into(), key.into()));
        Ok(())
    }
}

struct CapturingSambaAccountApplier(Mutex<Vec<SambaAccountApply>>);

#[derive(Default)]
struct CapturingSambaAccountLifecycle {
    provisioned: Mutex<Vec<SambaAccountApply>>,
    removed: Mutex<Vec<String>>,
    active: Mutex<BTreeMap<String, String>>,
    fail_next_provision_before_commit: AtomicBool,
    fail_next_provision_after_commit: AtomicBool,
    fail_next_remove_before_commit: AtomicBool,
    fail_next_remove_after_commit: AtomicBool,
    enabled: Mutex<BTreeMap<String, bool>>,
    fail_next_state_before_commit: AtomicBool,
    fail_next_state_after_commit: AtomicBool,
}

#[async_trait]
impl SambaAccountApplier for CapturingSambaAccountApplier {
    async fn apply_account(&self, account: SambaAccountApply) -> Result<()> {
        self.0.lock().unwrap().push(account);
        Ok(())
    }

    async fn remove_account(&self, _: String) -> Result<()> {
        bail!("account removal was not expected in this test")
    }

    async fn set_account_enabled(&self, _: String, _: bool, _: bool) -> Result<()> {
        bail!("account state update was not expected in this test")
    }
}

#[async_trait]
impl SambaAccountApplier for CapturingSambaAccountLifecycle {
    async fn apply_account(&self, account: SambaAccountApply) -> Result<()> {
        if self
            .fail_next_provision_before_commit
            .swap(false, Ordering::SeqCst)
        {
            bail!("injected provision failure before helper commit")
        }
        self.provisioned.lock().unwrap().push(account.clone());
        self.active
            .lock()
            .unwrap()
            .insert(account.username.clone(), account.password.clone());
        if self
            .fail_next_provision_after_commit
            .swap(false, Ordering::SeqCst)
        {
            if let Some(previous) = account.previous_password.as_ref() {
                self.active
                    .lock()
                    .unwrap()
                    .insert(account.username.clone(), previous.clone());
            } else {
                self.active.lock().unwrap().remove(&account.username);
            }
            bail!("injected provision response loss after helper commit")
        }
        Ok(())
    }

    async fn remove_account(&self, username: String) -> Result<()> {
        if self
            .fail_next_remove_before_commit
            .swap(false, Ordering::SeqCst)
        {
            bail!("injected removal failure before helper commit")
        }
        self.removed.lock().unwrap().push(username.clone());
        self.active.lock().unwrap().remove(&username);
        if self
            .fail_next_remove_after_commit
            .swap(false, Ordering::SeqCst)
        {
            bail!("injected removal response loss after helper commit")
        }
        Ok(())
    }

    async fn set_account_enabled(
        &self,
        username: String,
        previous_enabled: bool,
        enabled: bool,
    ) -> Result<()> {
        if self
            .fail_next_state_before_commit
            .swap(false, Ordering::SeqCst)
        {
            bail!("injected enable-state failure before helper commit")
        }
        let mut states = self.enabled.lock().unwrap();
        let current = states.entry(username.clone()).or_insert(previous_enabled);
        if *current != previous_enabled {
            bail!("stale Samba enabled state")
        }
        *current = enabled;
        drop(states);
        if self
            .fail_next_state_after_commit
            .swap(false, Ordering::SeqCst)
        {
            self.enabled
                .lock()
                .unwrap()
                .insert(username, previous_enabled);
            bail!("injected enable-state response loss after helper commit")
        }
        Ok(())
    }
}

#[async_trait]
impl ShareApplier for RejectingApplier {
    async fn apply(&self, _: Vec<AppliedShare>) -> Result<()> {
        bail!("intentional transport apply failure")
    }
}

#[async_trait]
impl ShareApplier for CommitThenLoseReplyApplier {
    async fn apply(&self, shares: Vec<AppliedShare>) -> Result<()> {
        self.calls.lock().unwrap().push(shares.clone());
        *self.active.lock().unwrap() = shares;
        if self.fail_next.swap(false, Ordering::SeqCst) {
            bail!("injected provider commit with lost response")
        }
        Ok(())
    }
}

#[async_trait]
impl InvocationAuthorizer for FamilyOnly {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(resource == "share:family-media" && action == "share.view")
    }
}

#[async_trait]
impl InvocationAuthorizer for SambaPolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(match action {
            "share.manage" => resource.starts_with("samba-account:"),
            "secret.use" => self.denied_secret.as_deref() != Some(resource),
            _ => false,
        })
    }
}

#[async_trait]
impl InvocationAuthorizer for RevokingSambaPolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(match action {
            "share.manage" => resource == "samba-account:family",
            "secret.use" => self.secret_checks.fetch_add(1, Ordering::SeqCst) == 0,
            _ => false,
        })
    }
}

#[async_trait]
impl InvocationAuthorizer for ToggleSharePolicy {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok(resource == "share:family-media"
            && action == "share.manage"
            && self.0.load(Ordering::SeqCst))
    }
}

fn samba_subject() -> Subject {
    Subject {
        id: uuid::Uuid::nil(),
        username: "share-admin".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    }
}

async fn samba_secret_acl_fixture(
    secrets: Arc<CountingSecrets>,
    accounts: Arc<CapturingSambaAccountLifecycle>,
) -> (SharesPlugin, StateStore) {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            "family",
            &serde_json::to_string(&SambaAccountPlan {
                username: "family".into(),
                password_secret_key: "current-key".into(),
                enabled: true,
            })
            .unwrap(),
        )
        .unwrap();
    secrets
        .put("shares.samba", "current-key", b"current-password")
        .await
        .unwrap();
    secrets
        .put("shares.samba", "next-key", b"next-password")
        .await
        .unwrap();
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        secrets,
        accounts,
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    (plugin, state)
}

fn counting_secrets() -> Arc<CountingSecrets> {
    Arc::new(CountingSecrets {
        values: Mutex::new(BTreeMap::new()),
        reads: AtomicUsize::new(0),
    })
}

#[tokio::test]
async fn samba_provision_and_rotation_require_secret_use_before_reading_credentials() {
    for (operation, input, denied_secret) in [
        (
            "provision_samba_account",
            serde_json::json!({"username":"family"}),
            "secret:shares.samba/current-key",
        ),
        (
            "rotate_samba_account",
            serde_json::json!({"username":"family","password_secret_key":"next-key"}),
            "secret:shares.samba/next-key",
        ),
    ] {
        let secrets = counting_secrets();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        let (plugin, _) = samba_secret_acl_fixture(secrets.clone(), accounts.clone()).await;

        let error = plugin
            .invoke_with_context(
                operation,
                input,
                InvocationContext::new(
                    samba_subject(),
                    Arc::new(SambaPolicy {
                        denied_secret: Some(denied_secret.into()),
                    }),
                ),
            )
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("not authorized to use this Samba password secret")
        );
        assert_eq!(secrets.reads.load(Ordering::SeqCst), 0);
        assert!(accounts.provisioned.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn samba_secret_permission_revocation_blocks_helper_dispatch_after_secret_read() {
    let secrets = counting_secrets();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    let (plugin, _) = samba_secret_acl_fixture(secrets.clone(), accounts.clone()).await;

    let error = plugin
        .invoke_with_context(
            "provision_samba_account",
            serde_json::json!({"username":"family"}),
            InvocationContext::new(
                samba_subject(),
                Arc::new(RevokingSambaPolicy {
                    secret_checks: AtomicUsize::new(0),
                }),
            ),
        )
        .await
        .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("Samba secret permission was revoked")
    );
    assert_eq!(secrets.reads.load(Ordering::SeqCst), 1);
    assert!(accounts.provisioned.lock().unwrap().is_empty());
}

fn root() -> PathBuf {
    std::env::temp_dir().join(format!(
        "homekhelper-shares-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn share(protocol: ShareProtocol) -> Share {
    Share {
        id: "family-media".into(),
        name: "Family Media".into(),
        path: "media".into(),
        protocol,
        read_only: false,
        allowed_clients: vec![],
        allowed_users: vec![],
    }
}

#[test]
fn rejects_share_name_and_client_injection() {
    let mut item = share(ShareProtocol::Smb);
    item.name = "media]\ninclude = /etc/passwd".into();
    assert!(SharesPlugin::validate(&item).is_err());
    item = share(ShareProtocol::Smb);
    item.allowed_clients = vec!["host;rm".into()];
    assert!(SharesPlugin::validate(&item).is_err());
    item = share(ShareProtocol::Smb);
    item.allowed_clients = vec!["192.0.2.1".into(); MAX_ALLOWED_CLIENTS + 1];
    assert!(SharesPlugin::validate(&item).is_err());
}

#[test]
fn validates_smb_account_restrictions_without_storing_credentials() {
    let mut item = share(ShareProtocol::Smb);
    item.allowed_users = vec!["family".into(), "media-reader_2".into()];
    assert!(SharesPlugin::validate(&item).is_ok());

    item.allowed_users = vec!["family\ninclude = /etc/shadow".into()];
    assert!(SharesPlugin::validate(&item).is_err());
    item.allowed_users = vec!["root".into()];
    assert!(SharesPlugin::validate(&item).is_err());

    item = share(ShareProtocol::Nfs);
    item.allowed_clients = vec!["192.0.2.0/24".into()];
    item.allowed_users = vec!["family".into()];
    assert!(SharesPlugin::validate(&item).is_err());

    assert!(
        SharesPlugin::validate_samba_account(&SambaAccountPlan {
            username: "-option".into(),
            password_secret_key: "password".into(),
            enabled: true,
        })
        .is_err()
    );
}

#[tokio::test]
async fn smb_share_users_must_match_configured_samba_account_plans() {
    let root = root();
    fs::create_dir_all(root.join("media")).unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let plugin = SharesPlugin::new(&root);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    let mut share = share(ShareProtocol::Smb);
    share.allowed_users = vec!["family".into()];
    let error = plugin.upsert(share.clone()).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Samba account family must be configured before granting it share access")
    );
    assert!(state.get(SHARES_NAMESPACE, &share.id).unwrap().is_none());

    let account = SambaAccountPlan {
        username: "family".into(),
        password_secret_key: "family-password".into(),
        enabled: true,
    };
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            &account.username,
            &serde_json::to_string(&account).unwrap(),
        )
        .unwrap();
    let applied = plugin.upsert(share.clone()).await.unwrap();
    assert_eq!(applied.allowed_users, share.allowed_users);
    assert!(state.get(SHARES_NAMESPACE, &share.id).unwrap().is_some());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn samba_secret_conversion_rejects_invalid_utf8_without_leaking_text() {
    let secret = samba_secret_string(b"correct horse".to_vec(), "Samba password").unwrap();
    assert_eq!(secret.as_str(), "correct horse");
    assert!(samba_secret_string(vec![0xff, 0xfe], "Samba password").is_err());
}

#[tokio::test]
async fn samba_account_plan_keeps_password_out_of_state_and_resolves_it_only_on_provision() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(TestSecrets(
        Mutex::new(BTreeMap::new()),
        AtomicBool::new(false),
    ));
    let account_applier = Arc::new(CapturingSambaAccountApplier(Mutex::new(Vec::new())));
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        secrets.clone(),
        account_applier.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_samba_account",
            serde_json::json!({"username":"family","password_secret_key":"family-password"}),
        )
        .await
        .unwrap();
    let persisted = state
        .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
        .unwrap()
        .unwrap();
    assert!(persisted.contains("family-password"));
    assert!(!persisted.contains("correct horse"));
    assert!(
        plugin
            .invoke(
                "provision_samba_account",
                serde_json::json!({"username":"family"}),
            )
            .await
            .is_err()
    );

    secrets
        .put(
            "shares.samba",
            "family-password",
            b"correct horse battery staple",
        )
        .await
        .unwrap();
    plugin
        .invoke(
            "provision_samba_account",
            serde_json::json!({"username":"family"}),
        )
        .await
        .unwrap();
    let applied = account_applier.0.lock().unwrap();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].username, "family");
    assert_eq!(applied[0].password, "correct horse battery staple");
    assert!(!format!("{:?}", applied[0]).contains("correct horse battery staple"));
}

#[tokio::test]
async fn samba_rotation_uses_both_secretstore_values_and_commits_plan_only_after_helper() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(TestSecrets(
        Mutex::new(BTreeMap::new()),
        AtomicBool::new(false),
    ));
    secrets
        .put("shares.samba", "old-key", b"old-password")
        .await
        .unwrap();
    secrets
        .put("shares.samba", "new-key", b"new-password")
        .await
        .unwrap();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    accounts
        .active
        .lock()
        .unwrap()
        .insert("family".into(), "old-password".into());
    let previous = SambaAccountPlan {
        username: "family".into(),
        password_secret_key: "old-key".into(),
        enabled: false,
    };
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            "family",
            &serde_json::to_string(&previous).unwrap(),
        )
        .unwrap();
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        secrets.clone(),
        accounts.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    accounts
        .fail_next_provision_after_commit
        .store(true, Ordering::SeqCst);
    assert!(
        plugin
            .invoke(
                "rotate_samba_account",
                serde_json::json!({"username":"family","password_secret_key":"new-key"}),
            )
            .await
            .is_err()
    );
    assert_eq!(
        accounts
            .active
            .lock()
            .unwrap()
            .get("family")
            .map(String::as_str),
        Some("old-password")
    );
    let stored: SambaAccountPlan = serde_json::from_str(
        &state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stored.password_secret_key, "old-key");

    plugin
        .invoke(
            "rotate_samba_account",
            serde_json::json!({"username":"family","password_secret_key":"new-key"}),
        )
        .await
        .unwrap();
    assert_eq!(
        accounts
            .active
            .lock()
            .unwrap()
            .get("family")
            .map(String::as_str),
        Some("new-password")
    );
    let stored: SambaAccountPlan = serde_json::from_str(
        &state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stored.password_secret_key, "new-key");
    assert!(!stored.enabled);
    assert!(
        secrets
            .get("shares.samba", "old-key")
            .await
            .unwrap()
            .is_none(),
        "unreferenced prior Samba credentials should be removed after a committed rotation"
    );
    let request = accounts.provisioned.lock().unwrap().last().unwrap().clone();
    assert_eq!(request.previous_password.as_deref(), Some("old-password"));
    assert_eq!(request.password, "new-password");
    assert!(!request.enabled);
    assert_eq!(request.previous_enabled, Some(false));
}

#[tokio::test]
async fn samba_rotation_reports_secret_cleanup_failure_without_reverting_password() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(TestSecrets(
        Mutex::new(BTreeMap::new()),
        AtomicBool::new(false),
    ));
    secrets
        .put("shares.samba", "old", b"old-pass")
        .await
        .unwrap();
    secrets
        .put("shares.samba", "new", b"new-pass")
        .await
        .unwrap();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    accounts
        .active
        .lock()
        .unwrap()
        .insert("family".into(), "old-pass".into());
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            "family",
            &serde_json::to_string(&SambaAccountPlan {
                username: "family".into(),
                password_secret_key: "old".into(),
                enabled: true,
            })
            .unwrap(),
        )
        .unwrap();
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        secrets.clone(),
        accounts.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    secrets.1.store(true, Ordering::SeqCst);
    let result = plugin
        .invoke(
            "rotate_samba_account",
            serde_json::json!({"username":"family","password_secret_key":"new"}),
        )
        .await
        .unwrap();
    assert_eq!(result["old_secret_cleanup_pending"], true);
    assert_eq!(
        accounts
            .active
            .lock()
            .unwrap()
            .get("family")
            .map(String::as_str),
        Some("new-pass")
    );
    let stored: SambaAccountPlan = serde_json::from_str(
        &state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(stored.password_secret_key, "new");
    assert!(secrets.get("shares.samba", "old").await.unwrap().is_some());
}

#[tokio::test]
async fn samba_rotation_keeps_previous_secret_while_another_account_references_it() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(TestSecrets(
        Mutex::new(BTreeMap::new()),
        AtomicBool::new(false),
    ));
    secrets
        .put("shares.samba", "shared-old", b"old-pass")
        .await
        .unwrap();
    secrets
        .put("shares.samba", "family-new", b"new-pass")
        .await
        .unwrap();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    accounts
        .active
        .lock()
        .unwrap()
        .insert("family".into(), "old-pass".into());
    for (username, password_secret_key) in [("family", "shared-old"), ("other", "shared-old")] {
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                username,
                &serde_json::to_string(&SambaAccountPlan {
                    username: username.into(),
                    password_secret_key: password_secret_key.into(),
                    enabled: true,
                })
                .unwrap(),
            )
            .unwrap();
    }
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        secrets.clone(),
        accounts,
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    let result = plugin
        .invoke(
            "rotate_samba_account",
            serde_json::json!({
                "username": "family",
                "password_secret_key": "family-new"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["old_secret_cleanup_pending"], false);
    assert!(
        secrets
            .get("shares.samba", "shared-old")
            .await
            .unwrap()
            .is_some()
    );
    let other: SambaAccountPlan = serde_json::from_str(
        &state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "other")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(other.password_secret_key, "shared-old");
}

#[tokio::test]
async fn samba_enable_state_failure_keeps_desired_state_and_helper_state_aligned() {
    let state = StateStore::open(":memory:").unwrap();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    accounts
        .enabled
        .lock()
        .unwrap()
        .insert("family".into(), true);
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            "family",
            &serde_json::to_string(&SambaAccountPlan {
                username: "family".into(),
                password_secret_key: "family-password".into(),
                enabled: true,
            })
            .unwrap(),
        )
        .unwrap();
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        Arc::new(TestSecrets(
            Mutex::new(BTreeMap::new()),
            AtomicBool::new(false),
        )),
        accounts.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    accounts
        .fail_next_state_after_commit
        .store(true, Ordering::SeqCst);
    assert!(
        plugin
            .invoke(
                "set_samba_account_enabled",
                serde_json::json!({"username":"family","enabled":false}),
            )
            .await
            .is_err()
    );
    assert!(*accounts.enabled.lock().unwrap().get("family").unwrap());
    let stored: SambaAccountPlan = serde_json::from_str(
        &state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(stored.enabled);

    plugin
        .invoke(
            "set_samba_account_enabled",
            serde_json::json!({"username":"family","enabled":false}),
        )
        .await
        .unwrap();
    assert!(!*accounts.enabled.lock().unwrap().get("family").unwrap());
    let stored: SambaAccountPlan = serde_json::from_str(
        &state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(!stored.enabled);
}

#[tokio::test]
async fn samba_account_lifecycle_retries_after_commit_and_secret_cleanup_failures() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(TestSecrets(
        Mutex::new(BTreeMap::new()),
        AtomicBool::new(false),
    ));
    secrets
        .put("shares.samba", "family-password", b"secret")
        .await
        .unwrap();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        secrets.clone(),
        accounts.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let plan = SambaAccountPlan {
        username: "family".into(),
        password_secret_key: "family-password".into(),
        enabled: true,
    };
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            "family",
            &serde_json::to_string(&plan).unwrap(),
        )
        .unwrap();

    // A rejection before commit must leave no active identity and preserve retry inputs.
    accounts
        .fail_next_provision_before_commit
        .store(true, Ordering::SeqCst);
    assert!(
        plugin
            .invoke(
                "provision_samba_account",
                serde_json::json!({"username":"family"}),
            )
            .await
            .is_err()
    );
    assert!(!accounts.active.lock().unwrap().contains_key("family"));
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_some()
    );
    assert!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .is_some()
    );

    // Simulate the helper committing the Samba identity while its response is lost.
    accounts
        .fail_next_provision_after_commit
        .store(true, Ordering::SeqCst);
    assert!(
        plugin
            .invoke(
                "provision_samba_account",
                serde_json::json!({"username":"family"}),
            )
            .await
            .is_err()
    );
    assert_eq!(
        accounts
            .active
            .lock()
            .unwrap()
            .get("family")
            .map(String::as_str),
        Some("secret")
    );
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .as_deref(),
        Some(b"secret".as_slice())
    );
    plugin
        .invoke(
            "provision_samba_account",
            serde_json::json!({"username":"family"}),
        )
        .await
        .unwrap();
    assert_eq!(accounts.provisioned.lock().unwrap().len(), 2);

    // A rejected removal must preserve the active identity, plan, and secret.
    accounts
        .fail_next_remove_before_commit
        .store(true, Ordering::SeqCst);
    let remove = serde_json::json!({
        "username":"family",
        "confirmation":"remove-samba-account:family"
    });
    assert!(
        plugin
            .invoke("remove_samba_account", remove.clone())
            .await
            .is_err()
    );
    assert!(accounts.active.lock().unwrap().contains_key("family"));
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_some()
    );
    assert!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .is_some()
    );

    // A remove can also commit in the helper and lose its reply. The desired plan and
    // password reference must survive so cleanup is retryable and idempotent.
    accounts
        .fail_next_remove_after_commit
        .store(true, Ordering::SeqCst);
    assert!(
        plugin
            .invoke("remove_samba_account", remove.clone())
            .await
            .is_err()
    );
    assert!(!accounts.active.lock().unwrap().contains_key("family"));
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_some()
    );
    assert!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .is_some()
    );

    // Then make SecretStore cleanup fail after the helper confirms removal.
    secrets.1.store(true, Ordering::SeqCst);
    assert!(
        plugin
            .invoke("remove_samba_account", remove.clone())
            .await
            .is_err()
    );
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_some()
    );
    assert!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .is_some()
    );

    secrets.1.store(false, Ordering::SeqCst);
    plugin.invoke("remove_samba_account", remove).await.unwrap();
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_none()
    );
    assert!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        &*accounts.removed.lock().unwrap(),
        &["family", "family", "family"]
    );
}

#[tokio::test]
async fn samba_account_removal_requires_confirmation_and_revokes_only_unreferenced_accounts() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(TestSecrets(
        Mutex::new(BTreeMap::new()),
        AtomicBool::new(false),
    ));
    secrets
        .put("shares.samba", "family-password", b"secret")
        .await
        .unwrap();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root(),
        Arc::new(RejectingApplier),
        secrets.clone(),
        accounts.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let plan = SambaAccountPlan {
        username: "family".into(),
        password_secret_key: "family-password".into(),
        enabled: true,
    };
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            "family",
            &serde_json::to_string(&plan).unwrap(),
        )
        .unwrap();

    assert!(
        plugin
            .invoke(
                "remove_samba_account",
                serde_json::json!({"username":"family","confirmation":"wrong"}),
            )
            .await
            .is_err()
    );
    assert!(accounts.removed.lock().unwrap().is_empty());

    state
        .put(
            SHARES_NAMESPACE,
            "family-media",
            &serde_json::to_string(&Share {
                id: "family-media".into(),
                name: "Family media".into(),
                path: "media".into(),
                protocol: ShareProtocol::Smb,
                read_only: false,
                allowed_clients: Vec::new(),
                allowed_users: vec!["family".into()],
            })
            .unwrap(),
        )
        .unwrap();
    assert!(plugin
        .invoke(
            "remove_samba_account",
            serde_json::json!({"username":"family","confirmation":"remove-samba-account:family"}),
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("still authorized"));
    assert!(accounts.removed.lock().unwrap().is_empty());
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_some()
    );

    state.delete(SHARES_NAMESPACE, "family-media").unwrap();
    state
        .put(
            SAMBA_ACCOUNTS_NAMESPACE,
            "family-friend",
            &serde_json::to_string(&SambaAccountPlan {
                username: "family-friend".into(),
                password_secret_key: "family-password".into(),
                enabled: true,
            })
            .unwrap(),
        )
        .unwrap();
    let result = plugin
        .invoke(
            "remove_samba_account",
            serde_json::json!({"username":"family","confirmation":"remove-samba-account:family"}),
        )
        .await
        .unwrap();
    assert_eq!(result["unix_identity_preserved"], true);
    assert_eq!(&*accounts.removed.lock().unwrap(), &["family"]);
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .is_none()
    );
    assert!(
        state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family-friend")
            .unwrap()
            .is_some()
    );
    assert!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .is_some()
    );
    plugin
        .invoke(
            "remove_samba_account",
            serde_json::json!({"username":"family-friend","confirmation":"remove-samba-account:family-friend"}),
        )
        .await
        .unwrap();
    assert_eq!(
        &*accounts.removed.lock().unwrap(),
        &["family", "family-friend"]
    );
    assert!(
        secrets
            .get("shares.samba", "family-password")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn samba_provision_failure_keeps_account_plan_intact_and_retryable() {
    let root = root();
    let secrets = Arc::new(TestSecrets(
        Mutex::new(BTreeMap::new()),
        AtomicBool::new(false),
    ));
    secrets
        .put("shares.samba", "family-password", b"family-secret")
        .await
        .unwrap();
    let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
    let plugin = SharesPlugin::with_share_and_samba_appliers(
        root,
        Arc::new(RejectingApplier),
        secrets,
        accounts.clone(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();

    plugin
        .invoke(
            "upsert_samba_account",
            serde_json::json!({
                "username": "family",
                "password_secret_key": "family-password"
            }),
        )
        .await
        .unwrap();

    accounts
        .fail_next_provision_before_commit
        .store(true, Ordering::SeqCst);
    let error = plugin
        .invoke(
            "provision_samba_account",
            serde_json::json!({"username": "family"}),
        )
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected provision failure before helper commit")
    );
    assert!(accounts.active.lock().unwrap().is_empty());
    let listed = plugin
        .invoke("list_samba_accounts", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(
        listed,
        serde_json::json!([
            {
                "username": "family",
                "password_secret_key": "family-password",
                "enabled": true
            }
        ])
    );

    plugin
        .invoke(
            "provision_samba_account",
            serde_json::json!({"username": "family"}),
        )
        .await
        .unwrap();
    assert_eq!(
        accounts
            .active
            .lock()
            .unwrap()
            .get("family")
            .map(String::as_str),
        Some("family-secret")
    );
    let provisioned = accounts.provisioned.lock().unwrap();
    assert_eq!(provisioned.len(), 1);
    assert_eq!(
        provisioned[0].previous_password.as_deref(),
        Some("family-secret")
    );
    assert_eq!(provisioned[0].previous_enabled, Some(true));
}

#[test]
fn rejects_unsafe_nfs_wildcard_exports() {
    for client in ["*", "0.0.0.0/0", "::/0"] {
        assert!(validate_client(&ShareProtocol::Nfs, client).is_err());
    }
    assert!(SharesPlugin::validate(&share(ShareProtocol::Nfs)).is_err());
}

#[test]
fn rejects_webdav_hostnames_and_invalid_cidrs_before_apply() {
    let mut item = share(ShareProtocol::Webdav);
    item.allowed_clients = vec!["files.example.test".into()];
    assert!(SharesPlugin::validate(&item).is_err());
    item.allowed_clients = vec!["192.0.2.0/33".into()];
    assert!(SharesPlugin::validate(&item).is_err());
    item.allowed_clients = vec!["2001:db8::/64".into()];
    assert!(SharesPlugin::validate(&item).is_ok());
}

#[test]
fn mutations_target_the_individual_share_resource() {
    let plugin = SharesPlugin::default();
    assert_eq!(
        plugin
            .operation_resource("upsert", &serde_json::json!({"id":"family-media"}))
            .unwrap(),
        "share:family-media"
    );
    assert!(
        plugin
            .operation_resource("remove", &serde_json::json!({"id":"../unsafe"}))
            .is_err()
    );
}

#[test]
fn share_path_cannot_escape_the_managed_root() {
    let root = root();
    let plugin = SharesPlugin::new(&root);
    for path in ["../outside", "/etc", "nested/../../outside"] {
        assert!(plugin.managed_path(path).is_err());
    }
    let _ = fs::remove_dir_all(root);
}

#[tokio::test]
async fn list_filters_share_definitions_through_central_policy() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = SharesPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let family = share(ShareProtocol::Smb);
    let other = Share {
        id: "private-documents".into(),
        name: "Private Documents".into(),
        path: "documents".into(),
        protocol: ShareProtocol::Smb,
        read_only: true,
        allowed_clients: vec![],
        allowed_users: vec![],
    };
    state
        .put(
            SHARES_NAMESPACE,
            &family.id,
            &serde_json::to_string(&family).unwrap(),
        )
        .unwrap();
    state
        .put(
            SHARES_NAMESPACE,
            &other.id,
            &serde_json::to_string(&other).unwrap(),
        )
        .unwrap();
    let subject = Subject {
        id: uuid::Uuid::nil(),
        username: "family-user".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    };
    let visible = plugin
        .invoke_with_context(
            "list",
            serde_json::json!({}),
            InvocationContext::new(subject, Arc::new(FamilyOnly)),
        )
        .await
        .unwrap();
    assert_eq!(visible, serde_json::json!([family]));
}

#[tokio::test]
async fn failed_transport_apply_restores_the_previous_definition() {
    let root = root();
    fs::create_dir_all(root.join("media")).unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let plugin = SharesPlugin::with_applier(&root, Arc::new(RejectingApplier));
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let existing = share(ShareProtocol::Smb);
    state
        .put(
            SHARES_NAMESPACE,
            &existing.id,
            &serde_json::to_string(&existing).unwrap(),
        )
        .unwrap();
    let original_json = state.get(SHARES_NAMESPACE, &existing.id).unwrap();
    let replacement = Share {
        read_only: true,
        ..existing.clone()
    };
    assert!(plugin.upsert(replacement).await.is_err());
    assert_eq!(
        state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
        original_json
    );
    assert_eq!(plugin.list().unwrap()[0].read_only, existing.read_only);
    assert!(plugin.remove(&existing.id).await.is_err());
    assert_eq!(
        state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
        original_json
    );
    assert_eq!(plugin.list().unwrap()[0].id, existing.id);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn lost_share_apply_response_replays_the_previous_live_configuration() {
    let root = root();
    fs::create_dir_all(root.join("media")).unwrap();
    let state = StateStore::open(":memory:").unwrap();
    let applier = Arc::new(CommitThenLoseReplyApplier::default());
    let plugin = SharesPlugin::with_applier(&root, applier.clone());
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    let existing = share(ShareProtocol::Smb);
    state
        .put(
            SHARES_NAMESPACE,
            &existing.id,
            &serde_json::to_string(&existing).unwrap(),
        )
        .unwrap();
    let previous_live = plugin.applied_shares().unwrap();

    applier.fail_next.store(true, Ordering::SeqCst);
    let replacement = Share {
        name: "Updated family media".into(),
        ..existing.clone()
    };
    assert!(plugin.upsert(replacement).await.is_err());
    assert_eq!(
        state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
        Some(serde_json::to_string(&existing).unwrap())
    );
    assert_eq!(*applier.active.lock().unwrap(), previous_live);
    {
        let calls = applier.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0][0].name, "Updated family media");
        assert_eq!(calls[1], previous_live);
    }

    applier.fail_next.store(true, Ordering::SeqCst);
    assert!(plugin.remove(&existing.id).await.is_err());
    assert_eq!(
        state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
        Some(serde_json::to_string(&existing).unwrap())
    );
    assert_eq!(*applier.active.lock().unwrap(), previous_live);
    assert_eq!(applier.calls.lock().unwrap().len(), 4);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn share_apply_transport_rejects_unexpected_storage_responses() {
    let responses = [
        PrivilegedResponse::ManagedVolumeCopies { copies: Vec::new() },
        PrivilegedResponse::ManagedBackupVolumeRestoreResumed {
            restore_id: "restore-1".into(),
        },
        PrivilegedResponse::ManagedBackupVolumeRestores {
            restores: Vec::new(),
        },
    ];
    for response in responses {
        let error = validate_share_apply_response(response).unwrap_err();
        assert_eq!(
            error.to_string(),
            "privileged share helper returned an unexpected storage response"
        );
    }
}

#[test]
fn socket_applier_constructs_only_a_typed_full_share_set() {
    assert_eq!(
        UnixSocketShareApplier::request(vec![AppliedShare {
            id: "family-media".into(),
            name: "Family Media".into(),
            path: PathBuf::from("/managed/media"),
            protocol: ShareProtocol::Webdav,
            read_only: true,
            allowed_clients: vec!["192.168.1.0/24".into()],
            allowed_users: vec![],
        }]),
        PrivilegedRequest::ApplyShares {
            shares: vec![ShareDefinition {
                id: "family-media".into(),
                name: "Family Media".into(),
                path: PathBuf::from("/managed/media"),
                provider: ShareProvider::Webdav,
                read_only: true,
                allowed_clients: vec!["192.168.1.0/24".into()],
                allowed_users: vec![],
            }],
        }
    );
}

#[tokio::test]
async fn socket_applier_fails_closed_when_the_helper_is_not_running() {
    let socket = root().with_extension("missing.sock");
    let error = UnixSocketShareApplier::new(socket)
        .apply(Vec::new())
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("connect to privileged share helper")
    );
}

#[test]
fn status_does_not_claim_uninstalled_transport_providers_are_healthy() {
    let status = SharesPlugin::default().status();
    assert_eq!(status["state"], "configuration_only");
    assert_eq!(status["reason"], "no share transport provider is deployed");
}
