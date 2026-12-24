use super::*;
use std::sync::{Arc, Mutex};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    thread,
};

#[cfg(not(feature = "test-endpoints"))]
fn loopback_endpoints(base: &str) -> DockerHubEndpoints {
    DockerHubEndpoints {
        search: Url::parse(&format!("{base}/v2/search/repositories/")).unwrap(),
        tags: Url::parse(&format!("{base}/v2/repositories/")).unwrap(),
        registry: Url::parse(base).unwrap(),
        auth: Url::parse(&format!("{base}/token")).unwrap(),
    }
}

fn read_request(stream: &TcpStream) -> String {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.is_empty() {
            break;
        }
        let done = line == "\r\n";
        request.push_str(&line);
        if done {
            break;
        }
    }
    request
}

fn respond(mut stream: TcpStream, status: &str, body: &str, headers: &[(&str, &str)]) {
    write!(stream, "HTTP/1.1 {status}\r\n").unwrap();
    write!(stream, "Content-Length: {}\r\n", body.len()).unwrap();
    write!(stream, "Connection: close\r\n").unwrap();
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").unwrap();
    }
    write!(stream, "\r\n{body}").unwrap();
    stream.flush().unwrap();
}

struct FakeHub(Arc<Mutex<Vec<String>>>);
#[async_trait]
impl DockerHubApi for FakeHub {
    async fn search(&self, query: &str) -> Result<Vec<HubResult>> {
        self.0.lock().unwrap().push(format!("search:{query}"));
        Ok(vec![HubResult {
            repository: "library/nginx".into(),
            description: "web server".into(),
            stars: 1,
            official: true,
        }])
    }
    async fn tags(&self, repository: &str) -> Result<Vec<HubTag>> {
        self.0.lock().unwrap().push(format!("tags:{repository}"));
        Ok(vec![HubTag {
            name: "stable".into(),
            last_updated: Some("2026-11-17T10:00:00Z".into()),
        }])
    }
    async fn resolve(&self, repository: &str, tag: &str) -> Result<String> {
        self.0
            .lock()
            .unwrap()
            .push(format!("resolve:{repository}:{tag}"));
        Ok(format!("docker.io/{repository}@sha256:{}", "a".repeat(64)))
    }
}

struct ResolveResponse(String);

#[async_trait]
impl DockerHubApi for ResolveResponse {
    async fn search(&self, _: &str) -> Result<Vec<HubResult>> {
        Ok(Vec::new())
    }

    async fn tags(&self, _: &str) -> Result<Vec<HubTag>> {
        Ok(Vec::new())
    }

    async fn resolve(&self, _: &str, _: &str) -> Result<String> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn provider_returns_discoverable_and_pinned_images_without_network() {
    let fake = FakeHub(Arc::new(Mutex::new(Vec::new())));
    let plugin = DockerHubStorePlugin::new(fake);
    let results = plugin
        .invoke("search", serde_json::json!({"query":"nginx"}))
        .await
        .unwrap();
    assert_eq!(results[0]["repository"], "library/nginx");
    let resolved = plugin
        .invoke(
            "resolve",
            serde_json::json!({"repository":"nginx","tag":"latest"}),
        )
        .await
        .unwrap();
    let tags = plugin
        .invoke("tags", serde_json::json!({"repository":"nginx"}))
        .await
        .unwrap();
    assert_eq!(tags[0]["name"], "stable");
    assert_eq!(tags[0]["last_updated"], "2026-11-17T10:00:00Z");
    assert!(
        resolved["image"]
            .as_str()
            .unwrap()
            .ends_with(&format!("@sha256:{}", "a".repeat(64)))
    );
}

#[tokio::test]
async fn http_discovery_and_digest_resolution_stay_on_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let base = format!("http://{address}");
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..4 {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = read_request(&stream);
            if request.starts_with("GET /v2/search/repositories/?") {
                respond(
                    stream,
                    "200 OK",
                    r#"{"results":[{"repo_name":"nginx","short_description":"Official image","star_count":42,"is_official":true}]}"#,
                    &[("Content-Type", "application/json")],
                );
            } else if request.starts_with("GET /v2/repositories/library/nginx/tags?") {
                respond(
                    stream,
                    "200 OK",
                    r#"{"results":[{"name":"stable","last_updated":"2026-11-17T10:00:00Z"}]}"#,
                    &[("Content-Type", "application/json")],
                );
            } else if request.starts_with("GET /token?") {
                respond(
                    stream,
                    "200 OK",
                    r#"{"token":"loopback-test-token"}"#,
                    &[("Content-Type", "application/json")],
                );
            } else if request.starts_with("HEAD /v2/library/nginx/manifests/stable ") {
                respond(
                    stream,
                    "200 OK",
                    "",
                    &[(
                        "Docker-Content-Digest",
                        &format!("sha256:{}", "b".repeat(64)),
                    )],
                );
            } else {
                respond(stream, "404 Not Found", "{}", &[]);
            }
            requests.push(request);
        }
        requests
    });

    #[cfg(feature = "test-endpoints")]
    let api = HttpDockerHubApi::with_loopback_test_base(Url::parse(&base).unwrap()).unwrap();
    #[cfg(not(feature = "test-endpoints"))]
    let api = HttpDockerHubApi::with_endpoints(loopback_endpoints(&base)).unwrap();
    let plugin = DockerHubStorePlugin::new(api);
    let search = plugin
        .invoke("search", serde_json::json!({"query":"nginx"}))
        .await
        .unwrap();
    assert_eq!(search[0]["repository"], "library/nginx");
    assert_eq!(search[0]["official"], true);

    let tags = plugin
        .invoke("tags", serde_json::json!({"repository":"library/nginx"}))
        .await
        .unwrap();
    assert_eq!(tags[0]["name"], "stable");

    let resolved = plugin
        .invoke(
            "resolve",
            serde_json::json!({"repository":"library/nginx","tag":"stable"}),
        )
        .await
        .unwrap();
    assert_eq!(
        resolved["image"],
        format!("docker.io/library/nginx@sha256:{}", "b".repeat(64))
    );

    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].starts_with("GET /v2/search/repositories/?query=nginx"));
    assert!(requests[1].starts_with("GET /v2/repositories/library/nginx/tags?"));
    assert!(requests[2].starts_with("GET /token?service=registry.docker.io&scope="));
    assert!(requests[3].starts_with("HEAD /v2/library/nginx/manifests/stable HTTP/1.1"));
    assert!(
        requests[3]
            .to_ascii_lowercase()
            .contains("authorization: bearer loopback-test-token\r\n")
    );
}

#[cfg(feature = "test-endpoints")]
#[test]
fn test_endpoint_constructor_accepts_only_loopback_http() {
    assert!(
        HttpDockerHubApi::with_loopback_test_base(Url::parse("http://127.0.0.1:18087/").unwrap())
            .is_ok()
    );
    assert!(
        HttpDockerHubApi::with_loopback_test_base(Url::parse("http://example.test/").unwrap())
            .is_err()
    );
    assert!(
        HttpDockerHubApi::with_loopback_test_base(Url::parse("https://127.0.0.1/").unwrap())
            .is_err()
    );
}

#[tokio::test]
async fn repeated_discovery_and_digest_resolution_use_bounded_short_lived_cache() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let plugin = DockerHubStorePlugin::new(FakeHub(Arc::clone(&calls)));

    let first = plugin
        .invoke("search", serde_json::json!({"query":" nginx "}))
        .await
        .unwrap();
    let repeated = plugin
        .invoke("search", serde_json::json!({"query":"nginx"}))
        .await
        .unwrap();
    assert_eq!(first, repeated);

    let tags = plugin
        .invoke("tags", serde_json::json!({"repository":"nginx"}))
        .await
        .unwrap();
    let repeated_tags = plugin
        .invoke("tags", serde_json::json!({"repository":"library/nginx"}))
        .await
        .unwrap();
    assert_eq!(tags, repeated_tags);

    let first_resolve = plugin
        .invoke(
            "resolve",
            serde_json::json!({"repository":"nginx","tag":"latest"}),
        )
        .await
        .unwrap();
    let repeated_resolve = plugin
        .invoke(
            "resolve",
            serde_json::json!({"repository":"library/nginx","tag":"latest"}),
        )
        .await
        .unwrap();
    assert_eq!(first_resolve, repeated_resolve);

    assert_eq!(
        calls.lock().unwrap().as_slice(),
        [
            "search:nginx".to_owned(),
            "tags:library/nginx".to_owned(),
            "resolve:library/nginx:latest".to_owned(),
        ]
    );

    for index in 0..=CACHE_CAPACITY {
        plugin.cache(
            CacheKey::Search(format!("query-{index}")),
            CachedValue::Search(Vec::new()),
        );
    }
    assert!(plugin.cache.lock().unwrap().len() <= CACHE_CAPACITY);

    let expired_key = CacheKey::Search("expired-query".into());
    plugin.cache.lock().unwrap().insert(
        expired_key.clone(),
        CacheEntry {
            inserted: Instant::now() - CACHE_TTL - Duration::from_secs(1),
            value: CachedValue::Search(Vec::new()),
        },
    );
    assert!(plugin.cached(&expired_key).is_none());
}

#[tokio::test]
async fn resolution_rejects_a_different_repository_or_mutable_digest_before_catalog_use() {
    let invalid_images = [
        format!("attacker/image@sha256:{}", "a".repeat(64)),
        "docker.io/library/nginx@sha256:not-a-digest".to_owned(),
        "library/nginx:latest".to_owned(),
    ];

    for image in invalid_images {
        let plugin = DockerHubStorePlugin::new(ResolveResponse(image));
        let error = plugin
            .invoke(
                "resolve",
                serde_json::json!({"repository":"nginx","tag":"latest"}),
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("repository") || error.to_string().contains("digest"),
            "unexpected resolution error: {error}"
        );
    }
}

#[test]
fn rejects_url_shaped_inputs_and_mutable_digest_results() {
    assert!(validate_query("https://127.0.0.1/").is_err());
    assert!(validate_query("   ").is_err());
    assert!(validate_query(&"x".repeat(101)).is_err());
    assert!(canonical_repository("evil.example/x").is_err());
    assert!(validate_tag("latest;curl").is_err());
    assert!(!valid_digest("sha256:latest"));
    assert!(valid_digest(&format!("sha256:{}", "f".repeat(64))));
}

#[test]
fn search_phrases_allow_spaces_without_becoming_repository_paths() {
    assert!(validate_query("media server").is_ok());
    assert!(validate_query("postgres database").is_ok());
    assert!(validate_query("linuxserver jellyfin").is_ok());
}

#[test]
fn search_url_is_fixed_and_limits_pagination() {
    let url = search_url(Url::parse(HUB_SEARCH_API).unwrap(), "media server").unwrap();
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("hub.docker.com"));
    assert_eq!(url.path(), "/v2/search/repositories/");
    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query.get("query").map(String::as_str), Some("media server"));
    assert_eq!(query.get("page").map(String::as_str), Some("1"));
    assert_eq!(query.get("page_size").map(String::as_str), Some("100"));
    assert!(
        search_url(
            Url::parse(HUB_SEARCH_API).unwrap(),
            "https://example.invalid"
        )
        .is_err()
    );
}

#[test]
fn tags_url_uses_fixed_origin_and_bounded_latest_page() {
    let url = tags_url(Url::parse(HUB_TAGS_API).unwrap(), "nginx").unwrap();
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("hub.docker.com"));
    assert_eq!(url.path(), "/v2/repositories/library/nginx/tags");
    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query.get("page").map(String::as_str), Some("1"));
    assert_eq!(query.get("page_size").map(String::as_str), Some("25"));
    assert_eq!(
        query.get("ordering").map(String::as_str),
        Some("last_updated")
    );
    assert!(tags_url(Url::parse(HUB_TAGS_API).unwrap(), "attacker.example/repo").is_err());
}

#[test]
fn search_response_is_mapped_to_canonical_safe_repositories() {
    let page: SearchPage = serde_json::from_value(serde_json::json!({
        "count": 2,
        "next": "https://attacker.invalid/?page=2",
        "results": [
            {"repo_name":"nginx","short_description":"web server","star_count":123,"is_official":true},
            {"repo_name":"linuxserver/jellyfin","short_description":"media server","star_count":42,"is_official":false}
        ]
    }))
    .unwrap();
    assert_eq!(page.results.len(), 2);
    assert_eq!(
        canonical_repository(&page.results[0].repo_name).unwrap(),
        "library/nginx"
    );
    assert_eq!(page.results[0].star_count, 123);
    assert!(page.results[0].is_official);
    assert_eq!(
        canonical_repository(&page.results[1].repo_name).unwrap(),
        "linuxserver/jellyfin"
    );
    assert!(!page.results[1].is_official);
    assert_eq!(
        SEARCH_PAGE, 1,
        "the provider does not follow Docker Hub's next URL"
    );
    assert_eq!(SEARCH_PAGE_SIZE, 100);
    assert_eq!(SEARCH_RESULT_LIMIT, 25);
}

#[test]
fn malformed_repository_names_from_search_results_are_rejected() {
    assert!(canonical_repository("attacker.example/images").is_err());
    assert!(canonical_repository("library/../../etc").is_err());
}

#[test]
fn search_relevance_removes_substring_noise_and_ranks_topic_matches() {
    assert_eq!(
        search_relevance(
            "home automation",
            "homeassistant/home-assistant",
            "Open source home automation platform"
        ),
        Some(250)
    );
    assert_eq!(
        search_relevance("home automation", "homebrew/ubuntu22.04", "Ubuntu image"),
        None,
        "substring-only matches such as 'homebrew' must not leak into results"
    );
    assert!(
        search_relevance(
            "media server",
            "linuxserver/plex",
            "A Plex Media Server container"
        ) > search_relevance(
            "media server",
            "mediawiki",
            "A collaborative documentation platform"
        )
    );
    assert_eq!(
        search_relevance(
            "photo management",
            "photoprism/photoprism",
            "AI powered photos app"
        ),
        Some(100),
        "singular/plural matching should retain relevant photo applications"
    );
}
