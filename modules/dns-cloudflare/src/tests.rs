use super::*;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_plugin_api::InvocationAuthorizer;
use homekhelper_secrets::SecretBackendKind;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn cloudflare_ownership_inventory_rejects_duplicate_remote_ids_before_sync() {
    let duplicate_remote = format!("{:032x}", 1);
    let entries = vec![
        ("photos".to_owned(), duplicate_remote.clone()),
        ("files".to_owned(), duplicate_remote),
    ];
    assert!(validate_owned_inventory(&entries).is_err());
    assert!(validate_owned_inventory(&[("invalid/key".into(), format!("{:032x}", 2))]).is_err());
    assert!(validate_owned_inventory(&[("photos".into(), "../unexpected".into())]).is_err());
    assert!(validate_owned_inventory(&[("photos".into(), format!("{:032x}", 3))]).is_ok());
}

#[derive(Default)]
struct FakeApi {
    created: Mutex<Vec<DnsRecord>>,
    updated: Mutex<Vec<String>>,
    deleted: Mutex<Vec<String>>,
    checked_zones: Mutex<Vec<(String, String)>>,
    recover_existing: bool,
    foreign_owner: bool,
    fail_update: bool,
}

struct GatedCreateApi {
    create_calls: std::sync::atomic::AtomicUsize,
    release_first_create: tokio::sync::Notify,
    created: Mutex<Vec<DnsRecord>>,
}

#[async_trait]
impl CloudflareApi for GatedCreateApi {
    async fn create(&self, _: &str, _: &str, record: &DnsRecord) -> Result<ProviderRecord> {
        let call = self
            .create_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if call == 0 {
            self.release_first_create.notified().await;
        }
        self.created.lock().unwrap().push(record.clone());
        Ok(ProviderRecord {
            id: format!("{:032x}", call + 1),
            comment: Some(owner_comment(record)),
        })
    }

    async fn update(&self, _: &str, _: &str, _: &str, _: &str, _: &DnsRecord) -> Result<()> {
        Ok(())
    }

    async fn delete(&self, _: &str, _: &str, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl CloudflareApi for FakeApi {
    async fn check_zone(&self, _: &str, zone_id: &str, zone_name: &str) -> Result<()> {
        self.checked_zones
            .lock()
            .unwrap()
            .push((zone_id.to_owned(), zone_name.to_owned()));
        Ok(())
    }

    async fn create(&self, _: &str, _: &str, record: &DnsRecord) -> Result<ProviderRecord> {
        self.created.lock().unwrap().push(record.clone());
        Ok(ProviderRecord {
            id: format!("{:032x}", self.created.lock().unwrap().len()),
            comment: Some(owner_comment(record)),
        })
    }

    async fn create_or_find(
        &self,
        token: &str,
        zone_id: &str,
        record: &DnsRecord,
    ) -> Result<ProviderRecord> {
        if self.recover_existing {
            Ok(ProviderRecord {
                id: format!("{:032x}", 42),
                comment: Some(owner_comment(record)),
            })
        } else {
            self.create(token, zone_id, record).await
        }
    }

    async fn update(&self, _: &str, _: &str, id: &str, owner: &str, _: &DnsRecord) -> Result<()> {
        if self.foreign_owner || !owner.starts_with("homekhelper-managed:") {
            bail!("ownership marker mismatch")
        }
        self.updated.lock().unwrap().push(id.into());
        if self.fail_update {
            bail!("injected update failure")
        }
        Ok(())
    }

    async fn delete(&self, _: &str, _: &str, id: &str, owner: &str) -> Result<()> {
        if self.foreign_owner || !owner.starts_with("homekhelper-managed:") {
            bail!("ownership marker mismatch")
        }
        self.deleted.lock().unwrap().push(id.into());
        Ok(())
    }
}

struct FakeSecrets {
    reads: Mutex<usize>,
}

#[async_trait]
impl SecretStore for FakeSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::Unavailable
    }
    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        bail!("unused")
    }
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        assert_eq!(namespace, SECRET_NAMESPACE);
        assert_eq!(key, "api-token");
        *self.reads.lock().unwrap() += 1;
        Ok(Some(b"test-token".to_vec()))
    }
    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        bail!("unused")
    }
}

struct AllowSecret(bool);
#[async_trait]
impl InvocationAuthorizer for AllowSecret {
    async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        Ok((resource == "plugin:dns.cloudflare"
            && matches!(action, "dns.public.manage" | "dns.public.publish"))
            || (self.0 && resource == "secret:dns.cloudflare/api-token" && action == "secret.use"))
    }
}

fn config() -> CloudflareConfig {
    CloudflareConfig {
        zone_id: "0123456789abcdef0123456789abcdef".into(),
        zone_name: "example.test".into(),
        token_secret_key: "api-token".into(),
    }
}

fn record(id: &str) -> DnsRecord {
    DnsRecord {
        id: id.into(),
        name: format!("{id}.example.test"),
        record_type: RecordType::A,
        value: "203.0.113.7".into(),
        ttl_seconds: 300,
    }
}

async fn plugin(
    api: Arc<FakeApi>,
    secrets: Arc<FakeSecrets>,
    state: StateStore,
) -> CloudflareDnsPlugin {
    let plugin = CloudflareDnsPlugin::with_api(config(), secrets, api).unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
    plugin
}

fn invocation(allow: bool) -> InvocationContext {
    InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowSecret(allow)))
}

async fn unconfigured_plugin(
    api: Arc<FakeApi>,
    secrets: Arc<FakeSecrets>,
    state: StateStore,
) -> CloudflareDnsPlugin {
    let plugin = CloudflareDnsPlugin::with_api_unconfigured(secrets, api);
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();
    plugin
}

fn config_input(config: &CloudflareConfig) -> serde_json::Value {
    serde_json::to_value(config).unwrap()
}

#[tokio::test]
async fn provider_is_registered_unconfigured_and_settings_persist_across_reload() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(FakeSecrets {
        reads: Mutex::new(0),
    });
    let first =
        unconfigured_plugin(Arc::new(FakeApi::default()), secrets.clone(), state.clone()).await;
    assert_eq!(
        first
            .invoke_with_context("status", serde_json::json!({}), invocation(true))
            .await
            .unwrap(),
        serde_json::json!({"configured": false})
    );

    first
        .invoke_with_context("configure", config_input(&config()), invocation(true))
        .await
        .unwrap();
    let stored = state.get(CONFIG_NAMESPACE, CONFIG_KEY).unwrap().unwrap();
    assert_eq!(
        serde_json::from_str::<CloudflareConfig>(&stored).unwrap(),
        config()
    );
    assert!(!stored.contains("test-token"));

    let reloaded = unconfigured_plugin(Arc::new(FakeApi::default()), secrets, state).await;
    let status = reloaded
        .invoke_with_context("status", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert_eq!(status["configured"], true);
    assert_eq!(status["zone_id"], config().zone_id);
    assert_eq!(status["zone_name"], config().zone_name);
    assert_eq!(status["token_secret_key"], config().token_secret_key);
    assert!(status.get("token").is_none());
}

#[test]
fn configuration_rejects_invalid_values_and_raw_credentials() {
    let plugin = CloudflareDnsPlugin::with_api_unconfigured(
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        Arc::new(FakeApi::default()),
    );
    let mut invalid = config_input(&config());
    invalid["zone_id"] = serde_json::json!("not-a-zone-id");
    assert!(plugin.operation_resource("configure", &invalid).is_err());

    let mut raw_token = config_input(&config());
    raw_token["api_token"] = serde_json::json!("never-store-me");
    assert!(plugin.operation_resource("configure", &raw_token).is_err());
    let schema = plugin.operation_input_schema("configure").unwrap();
    assert_eq!(schema["additionalProperties"], false);
    homekhelper_plugin_api::validate_operation_input_schema(&schema).unwrap();
}

#[tokio::test]
async fn settings_require_an_administrator_even_when_the_acl_allows_manage() {
    let state = StateStore::open(":memory:").unwrap();
    let plugin = unconfigured_plugin(
        Arc::new(FakeApi::default()),
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        state.clone(),
    )
    .await;
    let mut subject = Subject::bootstrap_admin();
    subject.roles.clear();
    let context = InvocationContext::new(subject, Arc::new(AllowSecret(true)));
    assert!(
        plugin
            .invoke_with_context("configure", config_input(&config()), context)
            .await
            .is_err()
    );
    assert!(state.get(CONFIG_NAMESPACE, CONFIG_KEY).unwrap().is_none());
}

#[tokio::test]
async fn connection_check_requires_secret_use_before_secretstore_or_provider_access() {
    let state = StateStore::open(":memory:").unwrap();
    let api = Arc::new(FakeApi::default());
    let secrets = Arc::new(FakeSecrets {
        reads: Mutex::new(0),
    });
    let plugin = unconfigured_plugin(api.clone(), secrets.clone(), state).await;
    plugin
        .invoke_with_context("configure", config_input(&config()), invocation(true))
        .await
        .unwrap();
    assert!(
        plugin
            .invoke_with_context("test_connection", serde_json::json!({}), invocation(false))
            .await
            .is_err()
    );
    assert_eq!(*secrets.reads.lock().unwrap(), 0);
    assert!(api.checked_zones.lock().unwrap().is_empty());

    plugin
        .invoke_with_context("test_connection", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert_eq!(*secrets.reads.lock().unwrap(), 1);
    assert_eq!(
        api.checked_zones.lock().unwrap().as_slice(),
        [(config().zone_id, config().zone_name)]
    );
}

#[tokio::test]
async fn disable_refuses_owned_records_and_never_deletes_remote_data() {
    let state = StateStore::open(":memory:").unwrap();
    let api = Arc::new(FakeApi::default());
    let plugin = unconfigured_plugin(
        api.clone(),
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        state.clone(),
    )
    .await;
    plugin
        .invoke_with_context("configure", config_input(&config()), invocation(true))
        .await
        .unwrap();
    state
        .put(
            STATE_NAMESPACE,
            "home",
            &serde_json::to_string(&format!("{:032x}", 9)).unwrap(),
        )
        .unwrap();
    assert!(
        plugin
            .invoke_with_context("disable", serde_json::json!({}), invocation(true))
            .await
            .is_err()
    );
    assert!(state.get(CONFIG_NAMESPACE, CONFIG_KEY).unwrap().is_some());
    assert!(api.deleted.lock().unwrap().is_empty());

    state.delete(STATE_NAMESPACE, "home").unwrap();
    plugin
        .invoke_with_context("disable", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert!(state.get(CONFIG_NAMESPACE, CONFIG_KEY).unwrap().is_none());
    assert!(api.deleted.lock().unwrap().is_empty());
}

#[test]
fn zone_configuration_is_strict_and_records_cannot_escape_zone() {
    assert!(config().validate().is_ok());
    let mut invalid = config();
    invalid.zone_id = "../../etc/passwd".into();
    assert!(invalid.validate().is_err());
    assert!(CloudflareDnsPlugin::ensure_zone_record(&config(), &record("home")).is_ok());
    assert!(
        CloudflareDnsPlugin::ensure_zone_record(
            &config(),
            &DnsRecord {
                name: "example.test.attacker".into(),
                ..record("home")
            },
        )
        .is_err()
    );
}

#[tokio::test]
async fn apply_creates_provider_records_and_persists_only_remote_ids() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&record("home")).unwrap(),
        )
        .unwrap();
    let api = Arc::new(FakeApi::default());
    let secrets = Arc::new(FakeSecrets {
        reads: Mutex::new(0),
    });
    let plugin = plugin(api.clone(), secrets.clone(), state.clone()).await;
    let result = plugin
        .invoke_with_context("apply", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert_eq!(result["applied"], 1);
    assert_eq!(api.created.lock().unwrap().len(), 1);
    assert_eq!(
        state.get(STATE_NAMESPACE, "home").unwrap().unwrap(),
        format!("\"{:032x}\"", 1)
    );
    assert_eq!(*secrets.reads.lock().unwrap(), 1);
}

#[tokio::test]
async fn apply_reconciles_a_recovered_orphan_before_adopting_its_remote_id() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&record("home")).unwrap(),
        )
        .unwrap();
    let api = Arc::new(FakeApi {
        recover_existing: true,
        ..FakeApi::default()
    });
    let plugin = plugin(
        api.clone(),
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        state.clone(),
    )
    .await;

    plugin
        .invoke_with_context("apply", serde_json::json!({}), invocation(true))
        .await
        .unwrap();

    assert!(api.created.lock().unwrap().is_empty());
    assert_eq!(
        api.updated.lock().unwrap().as_slice(),
        [format!("{:032x}", 42)]
    );
    assert_eq!(
        state.get(STATE_NAMESPACE, "home").unwrap().unwrap(),
        format!("\"{:032x}\"", 42)
    );
}

#[tokio::test]
async fn concurrent_syncs_do_not_create_duplicate_provider_records() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&record("home")).unwrap(),
        )
        .unwrap();
    let api = Arc::new(GatedCreateApi {
        create_calls: std::sync::atomic::AtomicUsize::new(0),
        release_first_create: tokio::sync::Notify::new(),
        created: Mutex::new(Vec::new()),
    });
    let plugin = Arc::new(
        CloudflareDnsPlugin::with_api(
            config(),
            Arc::new(FakeSecrets {
                reads: Mutex::new(0),
            }),
            api.clone(),
        )
        .unwrap(),
    );
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state,
        })
        .await
        .unwrap();

    let first = {
        let plugin = plugin.clone();
        tokio::spawn(async move {
            plugin
                .invoke_with_context("apply", serde_json::json!({}), invocation(true))
                .await
        })
    };
    while api.create_calls.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }

    let second = {
        let plugin = plugin.clone();
        tokio::spawn(async move {
            plugin
                .invoke_with_context("apply", serde_json::json!({}), invocation(true))
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(
        api.create_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a second provider create started before the first sync persisted its remote ID"
    );

    api.release_first_create.notify_one();
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    assert_eq!(api.created.lock().unwrap().len(), 1);
    assert_eq!(
        api.create_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

#[tokio::test]
async fn denied_secret_use_never_reads_or_sends_the_token() {
    let state = StateStore::open(":memory:").unwrap();
    let api = Arc::new(FakeApi::default());
    let secrets = Arc::new(FakeSecrets {
        reads: Mutex::new(0),
    });
    let plugin = plugin(api.clone(), secrets.clone(), state).await;
    assert!(
        plugin
            .invoke_with_context("apply", serde_json::json!({}), invocation(false))
            .await
            .is_err()
    );
    assert_eq!(*secrets.reads.lock().unwrap(), 0);
    assert!(api.created.lock().unwrap().is_empty());
}

#[tokio::test]
async fn foreign_owned_remote_records_are_never_updated_or_deleted() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&record("home")).unwrap(),
        )
        .unwrap();
    state
        .put(
            STATE_NAMESPACE,
            "home",
            &serde_json::to_string(&format!("{:032x}", 1)).unwrap(),
        )
        .unwrap();
    let api = Arc::new(FakeApi {
        foreign_owner: true,
        ..FakeApi::default()
    });
    let secrets = Arc::new(FakeSecrets {
        reads: Mutex::new(0),
    });
    let plugin = plugin(api.clone(), secrets, state).await;
    assert!(
        plugin
            .invoke_with_context("apply", serde_json::json!({}), invocation(true))
            .await
            .is_err()
    );
    assert!(api.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn failed_desired_update_does_not_prune_stale_records() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&record("home")).unwrap(),
        )
        .unwrap();
    state
        .put(
            STATE_NAMESPACE,
            "home",
            &serde_json::to_string(&format!("{:032x}", 1)).unwrap(),
        )
        .unwrap();
    state
        .put(
            STATE_NAMESPACE,
            "removed",
            &serde_json::to_string(&format!("{:032x}", 2)).unwrap(),
        )
        .unwrap();
    let api = Arc::new(FakeApi {
        fail_update: true,
        ..FakeApi::default()
    });
    let plugin = plugin(
        api.clone(),
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        state,
    )
    .await;
    assert!(
        plugin
            .invoke_with_context("apply", serde_json::json!({}), invocation(true))
            .await
            .is_err()
    );
    assert!(api.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn successful_apply_removes_only_persisted_homekhelper_records() {
    let state = StateStore::open(":memory:").unwrap();
    state
        .put(
            STATE_NAMESPACE,
            "removed",
            &serde_json::to_string(&format!("{:032x}", 2)).unwrap(),
        )
        .unwrap();
    let api = Arc::new(FakeApi::default());
    let plugin = plugin(
        api.clone(),
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        state.clone(),
    )
    .await;
    let result = plugin
        .invoke_with_context("apply", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert_eq!(result["applied"], 0);
    assert_eq!(*api.deleted.lock().unwrap(), [format!("{:032x}", 2)]);
    assert!(state.get(STATE_NAMESPACE, "removed").unwrap().is_none());
}

#[tokio::test]
async fn provider_rejects_ttl_below_cloudflare_public_dns_minimum() {
    let state = StateStore::open(":memory:").unwrap();
    let mut short_ttl = record("home");
    short_ttl.ttl_seconds = 30;
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&short_ttl).unwrap(),
        )
        .unwrap();
    let api = Arc::new(FakeApi::default());
    let plugin = plugin(
        api.clone(),
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        state,
    )
    .await;
    assert!(
        plugin
            .invoke_with_context("apply", serde_json::json!({}), invocation(true))
            .await
            .is_err()
    );
    assert!(api.created.lock().unwrap().is_empty());
}

#[tokio::test]
async fn http_adapter_sends_a_bounded_dns_only_record_request() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        let (header_end, content_length) = loop {
            let read = socket.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
            assert!(request.len() <= MAX_RESPONSE_BYTES);
            if let Some(index) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&request[..index + 4]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                break (index + 4, content_length);
            }
        };
        while request.len() < header_end + content_length {
            let read = socket.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
            assert!(request.len() <= MAX_RESPONSE_BYTES);
        }
        let response = r#"{"success":true,"result":{"id":"0123456789abcdef0123456789abcdef","comment":"homekhelper-managed:home"}}"#;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        request
    });
    let api = HttpCloudflareApi::with_test_origin(format!("http://{address}"));
    let response = api
        .create(
            "fixture-token",
            "0123456789abcdef0123456789abcdef",
            &record("home"),
        )
        .await
        .unwrap();
    assert_eq!(response.id, "0123456789abcdef0123456789abcdef");
    let request = String::from_utf8(server.await.unwrap()).unwrap();
    let request_lowercase = request.to_ascii_lowercase();
    assert!(
        request_lowercase
            .starts_with("post /zones/0123456789abcdef0123456789abcdef/dns_records http/1.1")
    );
    assert!(request_lowercase.contains("authorization: bearer fixture-token"));
    let body = request.split_once("\r\n\r\n").unwrap().1;
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["name"], "home.example.test");
    assert_eq!(body["type"], "A");
    assert_eq!(body["proxied"], false);
    assert_eq!(body["comment"], "homekhelper-managed:home");
}

#[tokio::test]
async fn retry_safe_create_recovers_an_owned_record_without_posting_a_duplicate() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let read = socket.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
            assert!(request.len() <= MAX_RESPONSE_BYTES);
        }
        let response = r#"{"success":true,"result":[{"id":"0123456789abcdef0123456789abcdef","comment":"homekhelper-managed:home"}],"result_info":{"page":1,"per_page":100,"count":1,"total_count":1,"total_pages":1}}"#;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        String::from_utf8(request).unwrap()
    });
    let api = HttpCloudflareApi::with_test_origin(format!("http://{address}"));
    let recovered = api
        .create_or_find(
            "fixture-token",
            "0123456789abcdef0123456789abcdef",
            &record("home"),
        )
        .await
        .unwrap();
    assert_eq!(recovered.id, "0123456789abcdef0123456789abcdef");
    assert_eq!(
        recovered.comment.as_deref(),
        Some("homekhelper-managed:home")
    );
    let request = server.await.unwrap();
    let first_line = request.lines().next().unwrap_or_default();
    assert!(first_line.starts_with("GET /zones/0123456789abcdef0123456789abcdef/dns_records?"));
    assert!(first_line.contains("name=home.example.test"));
    assert!(first_line.contains("type=A"));
    assert!(first_line.contains("&page=1 HTTP/1.1"));
}

#[tokio::test]
async fn retry_safe_create_searches_all_bounded_dns_record_pages() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        for page in 1..=2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let read = socket.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&buffer[..read]);
                assert!(request.len() <= MAX_RESPONSE_BYTES);
            }
            let records = if page == 1 {
                (0..DNS_LIST_PAGE_SIZE)
                    .map(|index| {
                        serde_json::json!({
                            "id": format!("{:032x}", 1000 + index),
                            "comment": "externally-managed"
                        })
                    })
                    .collect::<Vec<_>>()
            } else {
                vec![serde_json::json!({
                    "id": "0123456789abcdef0123456789abcdef",
                    "comment": "homekhelper-managed:home"
                })]
            };
            let body = serde_json::json!({
                "success": true,
                "result": records,
                "result_info": {
                    "page": page,
                    "per_page": DNS_LIST_PAGE_SIZE,
                    "count": if page == 1 { DNS_LIST_PAGE_SIZE } else { 1 },
                    "total_count": DNS_LIST_PAGE_SIZE + 1,
                    "total_pages": 2
                }
            })
            .to_string();
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            requests.push(String::from_utf8(request).unwrap());
        }
        requests
    });

    let api = HttpCloudflareApi::with_test_origin(format!("http://{address}"));
    let recovered = api
        .create_or_find(
            "fixture-token",
            "0123456789abcdef0123456789abcdef",
            &record("home"),
        )
        .await
        .unwrap();
    assert_eq!(recovered.id, "0123456789abcdef0123456789abcdef");
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 2);
    for (index, request) in requests.iter().enumerate() {
        let first_line = request.lines().next().unwrap_or_default();
        assert!(first_line.starts_with("GET "));
        assert!(first_line.contains(&format!("&page={} HTTP/1.1", index + 1)));
    }
}

#[tokio::test]
async fn http_adapter_refuses_to_mutate_records_without_its_ownership_marker() {
    for mutation in ["update", "delete"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let read = socket.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&buffer[..read]);
                assert!(request.len() <= MAX_RESPONSE_BYTES);
            }
            let response = r#"{"success":true,"result":{"id":"0123456789abcdef0123456789abcdef","comment":"owned-by-another-actor"}}"#;
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response.len(),
                        response
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let api = HttpCloudflareApi::with_test_origin(format!("http://{address}"));
        let result = if mutation == "update" {
            api.update(
                "fixture-token",
                "0123456789abcdef0123456789abcdef",
                "fedcba9876543210fedcba9876543210",
                "homekhelper-managed:home",
                &record("home"),
            )
            .await
        } else {
            api.delete(
                "fixture-token",
                "0123456789abcdef0123456789abcdef",
                "fedcba9876543210fedcba9876543210",
                "homekhelper-managed:home",
            )
            .await
        };
        assert!(
            result.is_err(),
            "{mutation} accepted a foreign owner marker"
        );
        let request = server.await.unwrap();
        let first_line = request.lines().next().unwrap_or_default();
        assert!(
            first_line.starts_with("GET /zones/0123456789abcdef0123456789abcdef/dns_records/fedcba9876543210fedcba9876543210 HTTP/1.1"),
            "{mutation} should stop after the ownership lookup, got {first_line:?}"
        );
    }
}

#[tokio::test]
async fn delete_recovers_lost_ack_only_when_the_configured_zone_is_still_accessible() {
    for zone_status in ["200 OK", "404 Not Found"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (expected_path, status, response) in [
                (
                    "/zones/0123456789abcdef0123456789abcdef/dns_records/fedcba9876543210fedcba9876543210",
                    "404 Not Found",
                    r#"{"success":false,"result":null}"#,
                ),
                (
                    "/zones/0123456789abcdef0123456789abcdef",
                    zone_status,
                    r#"{"success":true,"result":{"id":"0123456789abcdef0123456789abcdef"}}"#,
                ),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let read = socket.read(&mut buffer).await.unwrap();
                    assert_ne!(read, 0);
                    request.extend_from_slice(&buffer[..read]);
                    assert!(request.len() <= MAX_RESPONSE_BYTES);
                }
                let request = String::from_utf8(request).unwrap();
                let first_line = request.lines().next().unwrap_or_default();
                assert!(first_line.starts_with(&format!("GET {expected_path} HTTP/1.1")));
                socket
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                            response.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                requests.push(first_line.to_owned());
            }
            requests
        });

        let api = HttpCloudflareApi::with_test_origin(format!("http://{address}"));
        let result = api
            .delete(
                "fixture-token",
                "0123456789abcdef0123456789abcdef",
                "fedcba9876543210fedcba9876543210",
                "homekhelper-managed:home",
            )
            .await;
        if zone_status == "200 OK" {
            assert!(
                result.is_ok(),
                "an absent owned record should be retry-safe"
            );
        } else {
            assert!(
                result.is_err(),
                "an inaccessible zone must preserve ownership state"
            );
        }
        assert_eq!(server.await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn http_errors_never_echo_provider_response_bodies() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let echoed_secret = "fixture-token-that-must-not-appear-in-errors";
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let read = socket.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
            assert!(request.len() <= MAX_RESPONSE_BYTES);
        }
        let response = format!(
            r#"{{"success":false,"errors":[{{"message":"rejected token: {echoed_secret}"}}]}}"#
        );
        socket
            .write_all(
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        String::from_utf8(request).unwrap()
    });

    let api = HttpCloudflareApi::with_test_origin(format!("http://{address}"));
    let response = api
        .client
        .get(api.record_url("0123456789abcdef0123456789abcdef", None))
        .bearer_auth(echoed_secret)
        .send()
        .await
        .unwrap();
    let error = HttpCloudflareApi::decode::<serde_json::Value>(response)
        .await
        .unwrap_err()
        .to_string();
    let request = server.await.unwrap();

    assert!(
        request.contains(echoed_secret),
        "fixture must exercise an echoed token"
    );
    assert!(error.contains("HTTP 401"));
    assert!(
        !error.contains(echoed_secret),
        "provider response body must not be included in API errors"
    );
}

#[tokio::test]
async fn http_adapter_bounds_chunked_responses_without_content_length() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let read = socket.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            request.extend_from_slice(&buffer[..read]);
            assert!(request.len() <= MAX_RESPONSE_BYTES);
        }

        let oversized_chunk = vec![b'x'; MAX_RESPONSE_BYTES + 1];
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            oversized_chunk.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.write_all(&oversized_chunk).await.unwrap();
        socket.write_all(b"\r\n0\r\n\r\n").await.unwrap();
    });

    let api = HttpCloudflareApi::with_test_origin(format!("http://{address}"));
    let response = api
        .client
        .get(api.record_url("0123456789abcdef0123456789abcdef", None))
        .send()
        .await
        .unwrap();
    let error = HttpCloudflareApi::decode::<serde_json::Value>(response)
        .await
        .unwrap_err()
        .to_string();
    server.await.unwrap();

    assert!(error.contains("exceeds 1 MiB"));
}

#[tokio::test]
async fn http_plugin_round_trip_create_update_and_delete_over_loopback_http() {
    #[derive(Clone)]
    struct RemoteRecord {
        id: String,
        content: String,
        comment: String,
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let remote_records = Arc::new(Mutex::new(Vec::<RemoteRecord>::new()));
    let ops = Arc::new(Mutex::new(Vec::<String>::new()));

    let server_records = Arc::clone(&remote_records);
    let server_ops = Arc::clone(&ops);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let records = Arc::clone(&server_records);
            let ops = Arc::clone(&server_ops);
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0_u8; 2048];
                let (header_end, content_length) = loop {
                    let Ok(read) = socket.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(index) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..index + 4]);
                        let content_length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        break (index + 4, content_length);
                    }
                };
                while request.len() < header_end + content_length {
                    let Ok(read) = socket.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }

                let head = String::from_utf8_lossy(&request[..header_end]);
                let request_line = head.lines().next().unwrap_or_default();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default();
                let path_no_query = path.split('?').next().unwrap_or(path);
                let body = &request[header_end..header_end + content_length];

                let response_json = if method == "POST" && path_no_query.ends_with("/dns_records") {
                    let payload: serde_json::Value = serde_json::from_slice(body).unwrap();
                    let id = "abcdef0123456789abcdef0123456789".to_owned();
                    let content = payload["content"].as_str().unwrap().to_owned();
                    let comment = payload["comment"].as_str().unwrap().to_owned();
                    records.lock().unwrap().push(RemoteRecord {
                        id: id.clone(),
                        content,
                        comment: comment.clone(),
                    });
                    ops.lock().unwrap().push("POST".into());
                    serde_json::json!({
                        "success": true,
                        "result": { "id": id, "comment": comment }
                    })
                } else if method == "GET" && path_no_query.contains("/dns_records/") {
                    let rec_id = path_no_query.rsplit('/').next().unwrap();
                    let guard = records.lock().unwrap();
                    let rec = guard.iter().find(|r| r.id == rec_id);
                    if let Some(rec) = rec {
                        serde_json::json!({
                            "success": true,
                            "result": { "id": rec.id, "comment": rec.comment }
                        })
                    } else {
                        serde_json::json!({ "success": false })
                    }
                } else if method == "GET" && path_no_query.ends_with("/dns_records") {
                    let list = records
                        .lock()
                        .unwrap()
                        .iter()
                        .map(|r| serde_json::json!({ "id": r.id, "comment": r.comment }))
                        .collect::<Vec<_>>();
                    serde_json::json!({
                        "success": true,
                        "result": list,
                        "result_info": { "page": 1, "per_page": 100, "count": list.len(), "total_count": list.len(), "total_pages": 1 }
                    })
                } else if method == "PUT" && path_no_query.contains("/dns_records/") {
                    let rec_id = path_no_query.rsplit('/').next().unwrap();
                    let payload: serde_json::Value = serde_json::from_slice(body).unwrap();
                    let mut guard = records.lock().unwrap();
                    let rec = guard.iter_mut().find(|r| r.id == rec_id).unwrap();
                    rec.content = payload["content"].as_str().unwrap().to_owned();
                    ops.lock().unwrap().push("PUT".into());
                    serde_json::json!({
                        "success": true,
                        "result": { "id": rec.id, "comment": rec.comment }
                    })
                } else if method == "DELETE" && path_no_query.contains("/dns_records/") {
                    let rec_id = path_no_query.rsplit('/').next().unwrap();
                    records.lock().unwrap().retain(|r| r.id != rec_id);
                    ops.lock().unwrap().push("DELETE".into());
                    serde_json::json!({
                        "success": true,
                        "result": { "id": rec_id }
                    })
                } else if method == "GET" && path_no_query.starts_with("/zones/") {
                    serde_json::json!({
                        "success": true,
                        "result": { "id": "0123456789abcdef0123456789abcdef", "name": "example.test" }
                    })
                } else {
                    panic!("unexpected Cloudflare API request: {method} {path}");
                };

                let response_body = response_json.to_string();
                let _ = socket
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            response_body.len(),
                            response_body
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });

    let state = StateStore::open(":memory:").unwrap();
    let api = Arc::new(HttpCloudflareApi::with_test_origin(format!(
        "http://{address}"
    )));
    let plugin = CloudflareDnsPlugin::with_api(
        config(),
        Arc::new(FakeSecrets {
            reads: Mutex::new(0),
        }),
        api,
    )
    .unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();

    // 1. Create
    let initial = DnsRecord {
        id: "home".into(),
        name: "home.example.test".into(),
        record_type: RecordType::A,
        value: "8.8.8.8".into(),
        ttl_seconds: 300,
    };
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&initial).unwrap(),
        )
        .unwrap();
    plugin
        .invoke_with_context("apply", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert_eq!(remote_records.lock().unwrap().len(), 1);
    assert_eq!(remote_records.lock().unwrap()[0].content, "8.8.8.8");

    // 2. Update
    let updated = DnsRecord {
        value: "8.8.4.4".into(),
        ..initial
    };
    state
        .put(
            "dns.records",
            "home",
            &serde_json::to_string(&updated).unwrap(),
        )
        .unwrap();
    plugin
        .invoke_with_context("apply", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert_eq!(remote_records.lock().unwrap().len(), 1);
    assert_eq!(remote_records.lock().unwrap()[0].content, "8.8.4.4");

    // 3. Delete
    state.delete("dns.records", "home").unwrap();
    plugin
        .invoke_with_context("apply", serde_json::json!({}), invocation(true))
        .await
        .unwrap();
    assert!(remote_records.lock().unwrap().is_empty());
    assert_eq!(
        ops.lock().unwrap().as_slice(),
        ["POST", "PUT", "PUT", "DELETE"]
    );

    server.abort();
}
