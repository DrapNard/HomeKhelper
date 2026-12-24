use super::*;
use homekhelper_events::EventBus;
use std::sync::Mutex;

#[derive(Default)]
struct TestFetcher(Mutex<Vec<Result<BlocklistResponse, String>>>);

#[async_trait]
impl BlocklistFetcher for TestFetcher {
    async fn fetch(&self, _: &BlocklistSource, _: Option<&str>) -> Result<BlocklistResponse> {
        match self.0.lock().unwrap().remove(0) {
            Ok(response) => Ok(response),
            Err(message) => bail!(message),
        }
    }
}

fn source() -> BlocklistSource {
    BlocklistSource {
        id: "community".into(),
        url: "https://lists.example.test/hosts.txt".into(),
        enabled: true,
        refresh_interval_seconds: 3600,
    }
}

#[test]
fn parses_common_list_formats_deterministically() {
    let result = parse_blocklist(b"# comment\n0.0.0.0 Ads.Example.test\n127.0.0.1 tracker.example.test\n||adblock.example.test^\ninvalid\n").unwrap();
    assert_eq!(
        result,
        vec![
            "adblock.example.test",
            "ads.example.test",
            "tracker.example.test"
        ]
    );
}

#[test]
fn rejects_unsafe_source_urls() {
    for url in [
        "http://lists.example.test/x",
        "https://127.0.0.1/x",
        "https://user@lists.example.test/x",
        "https://lists.example.test/x?key=no",
    ] {
        assert!(
            validate_source(&BlocklistSource {
                url: url.into(),
                ..source()
            })
            .is_err(),
            "{url}"
        );
    }
}

#[tokio::test]
async fn refresh_compiles_list_and_manual_allow_wins() {
    let fetcher = Arc::new(TestFetcher(Mutex::new(vec![Ok(BlocklistResponse {
        body: Some(b"0.0.0.0 ads.example.test\n0.0.0.0 tracker.example.test\n".to_vec()),
        etag: Some("v1".into()),
    })])));
    let plugin = DnsFilterPlugin::new(fetcher);
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_source", serde_json::to_value(source()).unwrap())
        .await
        .unwrap();
    plugin
        .invoke(
            "upsert_rule",
            serde_json::json!({"domain":"ads.example.test","allow":true}),
        )
        .await
        .unwrap();
    let status = plugin
        .invoke(
            "refresh_source",
            serde_json::json!({"id":"community","force":false}),
        )
        .await
        .unwrap();
    assert_eq!(status["domain_count"], 2);
    let rules = load_rules(&state).unwrap();
    assert_eq!(
        rules,
        vec![
            FilterRule {
                domain: "ads.example.test".into(),
                allow: true
            },
            FilterRule {
                domain: "tracker.example.test".into(),
                allow: false
            }
        ]
    );
}

#[tokio::test]
async fn failure_preserves_last_known_good_list_and_is_rate_limited() {
    let fetcher = Arc::new(TestFetcher(Mutex::new(vec![
        Ok(BlocklistResponse {
            body: Some(b"ads.example.test\n".to_vec()),
            etag: None,
        }),
        Err("offline".into()),
    ])));
    let plugin = DnsFilterPlugin::new(fetcher);
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_source", serde_json::to_value(source()).unwrap())
        .await
        .unwrap();
    plugin
        .invoke(
            "refresh_source",
            serde_json::json!({"id":"community","force":true}),
        )
        .await
        .unwrap();
    assert!(
        plugin
            .invoke(
                "refresh_source",
                serde_json::json!({"id":"community","force":true})
            )
            .await
            .is_err()
    );
    assert_eq!(
        load_rules(&state).unwrap(),
        vec![FilterRule {
            domain: "ads.example.test".into(),
            allow: false
        }]
    );
    let statuses = load_statuses(&state).unwrap();
    assert!(
        statuses[0]
            .last_error
            .as_deref()
            .unwrap()
            .contains("offline")
    );
}

#[tokio::test]
async fn disabled_sources_are_not_compiled_but_keep_their_cache() {
    let fetcher = Arc::new(TestFetcher(Mutex::new(vec![Ok(BlocklistResponse {
        body: Some(b"ads.example.test\n".to_vec()),
        etag: None,
    })])));
    let plugin = DnsFilterPlugin::new(fetcher);
    let state = StateStore::open(":memory:").unwrap();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: state.clone(),
        })
        .await
        .unwrap();
    plugin
        .invoke("upsert_source", serde_json::to_value(source()).unwrap())
        .await
        .unwrap();
    plugin
        .invoke(
            "refresh_source",
            serde_json::json!({"id":"community", "force":true}),
        )
        .await
        .unwrap();
    let mut disabled = source();
    disabled.enabled = false;
    plugin
        .invoke("upsert_source", serde_json::to_value(disabled).unwrap())
        .await
        .unwrap();
    assert!(load_rules(&state).unwrap().is_empty());
    assert_eq!(load_statuses(&state).unwrap()[0].domain_count, 1);
}
