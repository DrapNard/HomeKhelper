//! Optional, read-only Docker Hub discovery for the Apps catalog.
//!
//! Search and tag resolution use fixed Docker Hub endpoints. Nothing returned by the provider is
//! executable: the caller still has to save a digest-pinned definition through `apps.core` and
//! pass its normal ACL/preflight before deploying it.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use futures_util::StreamExt;
use homekhelper_plugin_api::{OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier};
use reqwest::{Client, Url, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const HUB_SEARCH_API: &str = "https://hub.docker.com/v2/search/repositories/";
const HUB_TAGS_API: &str = "https://hub.docker.com/v2/repositories/";
const REGISTRY: &str = "https://registry-1.docker.io";
const AUTH: &str = "https://auth.docker.io/token";
const MAX_RESPONSE: usize = 512 * 1024;
const SEARCH_PAGE: u32 = 1;
// Fetch enough candidates that local relevance ranking can discard Docker Hub's noisy matches
// while still filling a useful page. The response remains bounded by MAX_RESPONSE.
const SEARCH_PAGE_SIZE: usize = 100;
const SEARCH_RESULT_LIMIT: usize = 25;
const TAGS_PAGE_SIZE: usize = 25;
const CACHE_TTL: Duration = Duration::from_secs(30);
const CACHE_CAPACITY: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HubResult {
    pub repository: String,
    pub description: String,
    pub stars: u64,
    pub official: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HubTag {
    pub name: String,
    pub last_updated: Option<String>,
}

#[async_trait]
pub trait DockerHubApi: Send + Sync {
    async fn search(&self, query: &str) -> Result<Vec<HubResult>>;
    async fn tags(&self, repository: &str) -> Result<Vec<HubTag>>;
    async fn resolve(&self, repository: &str, tag: &str) -> Result<String>;
}

pub struct HttpDockerHubApi {
    client: Client,
    endpoints: DockerHubEndpoints,
}

#[derive(Clone)]
struct DockerHubEndpoints {
    search: Url,
    tags: Url,
    registry: Url,
    auth: Url,
}

impl HttpDockerHubApi {
    pub fn new() -> Result<Self> {
        let client = docker_hub_client_builder()
            .https_only(true)
            .build()
            .context("build Docker Hub client")?;
        Ok(Self {
            client,
            endpoints: DockerHubEndpoints {
                search: Url::parse(HUB_SEARCH_API)?,
                tags: Url::parse(HUB_TAGS_API)?,
                registry: Url::parse(REGISTRY)?,
                auth: Url::parse(AUTH)?,
            },
        })
    }

    #[cfg(all(test, not(feature = "test-endpoints")))]
    fn with_endpoints(endpoints: DockerHubEndpoints) -> Result<Self> {
        let client = docker_hub_client_builder()
            .https_only(false)
            .build()
            .context("build loopback Docker Hub test client")?;
        Ok(Self { client, endpoints })
    }

    /// Builds a local-only discovery client for disposable end-to-end fixtures.
    ///
    /// This constructor is absent from production builds unless the explicit test-endpoints
    /// feature is enabled. Requiring a loopback HTTP base keeps the fixture from becoming an
    /// SSRF or insecure production endpoint configuration path.
    #[cfg(feature = "test-endpoints")]
    pub fn with_loopback_test_base(base: Url) -> Result<Self> {
        use std::net::IpAddr;

        let host = base
            .host_str()
            .ok_or_else(|| anyhow!("Docker Hub test endpoint must have a loopback IP host"))?;
        let is_loopback = host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback());
        if base.scheme() != "http"
            || !is_loopback
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            bail!("Docker Hub test endpoint must be plain HTTP on a loopback IP address")
        }

        let root = base.join("/")?;
        Ok(Self {
            client: docker_hub_client_builder()
                .https_only(false)
                .build()
                .context("build local Docker Hub test client")?,
            endpoints: DockerHubEndpoints {
                search: root.join("v2/search/repositories/")?,
                tags: root.join("v2/repositories/")?,
                registry: root.clone(),
                auth: root.join("token")?,
            },
        })
    }

    async fn bounded_json(&self, response: reqwest::Response) -> Result<Value> {
        if !response.status().is_success() {
            bail!(
                "Docker Hub request failed with status {}",
                response.status()
            );
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE as u64)
        {
            bail!("Docker Hub response exceeds the size limit")
        }
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("read Docker Hub response")?;
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE {
                bail!("Docker Hub response exceeds the size limit")
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).context("parse Docker Hub response")
    }
}

fn docker_hub_client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(8))
        .user_agent("HomeKhelper-DockerHub/1")
}

#[derive(Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct SearchPage {
    results: Vec<SearchResult>,
}

#[derive(Deserialize)]
struct SearchResult {
    repo_name: String,
    #[serde(default)]
    short_description: Option<String>,
    #[serde(default)]
    star_count: u64,
    #[serde(default)]
    is_official: bool,
}

#[derive(Deserialize)]
struct TagPage {
    results: Vec<TagPageResult>,
}

#[derive(Deserialize)]
struct TagPageResult {
    name: String,
    #[serde(default)]
    last_updated: Option<String>,
}

#[async_trait]
impl DockerHubApi for HttpDockerHubApi {
    async fn search(&self, query: &str) -> Result<Vec<HubResult>> {
        validate_query(query)?;
        let url = search_url(self.endpoints.search.clone(), query)?;
        let value = self
            .bounded_json(
                self.client
                    .get(url)
                    .send()
                    .await
                    .context("search Docker Hub")?,
            )
            .await?;
        let page: SearchPage =
            serde_json::from_value(value).context("parse Docker Hub repository search results")?;
        if page.results.len() > SEARCH_PAGE_SIZE {
            bail!("Docker Hub returned more search results than the configured page limit")
        }
        let mut results = page
            .results
            .into_iter()
            .filter_map(|result| {
                let repository = match canonical_repository(&result.repo_name) {
                    Ok(repository) => repository,
                    Err(error) => return Some(Err(error)),
                };
                let description = result
                    .short_description
                    .unwrap_or_default()
                    .chars()
                    .take(240)
                    .collect();
                let result = HubResult {
                    official: result.is_official,
                    repository,
                    description,
                    stars: result.star_count,
                };
                search_relevance(query, &result.repository, &result.description)
                    .map(|score| Ok((score, result)))
            })
            .collect::<Result<Vec<_>>>()?;
        results.sort_by(|(left_score, left), (right_score, right)| {
            right_score
                .cmp(left_score)
                .then_with(|| right.official.cmp(&left.official))
                .then_with(|| right.stars.cmp(&left.stars))
                .then_with(|| left.repository.cmp(&right.repository))
        });
        Ok(results
            .into_iter()
            .take(SEARCH_RESULT_LIMIT)
            .map(|(_, result)| result)
            .collect())
    }

    async fn resolve(&self, repository: &str, tag: &str) -> Result<String> {
        let repository = canonical_repository(repository)?;
        validate_tag(tag)?;
        let mut auth_url = self.endpoints.auth.clone();
        auth_url
            .query_pairs_mut()
            .append_pair("service", "registry.docker.io")
            .append_pair("scope", &format!("repository:{repository}:pull"));
        let auth_response = self
            .client
            .get(auth_url)
            .send()
            .await
            .context("request anonymous Docker Hub token")?;
        let token_body = self.bounded_json(auth_response).await?;
        let token: TokenResponse = serde_json::from_value(token_body)?;
        let token = token
            .token
            .or(token.access_token)
            .filter(|value| !value.is_empty() && value.len() <= 8192)
            .ok_or_else(|| anyhow!("Docker Hub did not return an anonymous pull token"))?;
        let mut url = self.endpoints.registry.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| anyhow!("Docker Hub registry URL cannot accept path segments"))?;
            segments.pop_if_empty();
            segments.push("v2");
            for part in repository.split('/') {
                segments.push(part);
            }
            segments.push("manifests");
            segments.push(tag);
        }
        let response = self
            .client
            .head(url)
            .bearer_auth(token)
            .header(
                header::ACCEPT,
                "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json",
            )
            .send()
            .await
            .context("resolve Docker Hub image digest")?;
        if !response.status().is_success() {
            bail!(
                "Docker Hub tag lookup failed with status {}",
                response.status()
            );
        }
        let digest = response
            .headers()
            .get("docker-content-digest")
            .and_then(|value| value.to_str().ok())
            .filter(|digest| valid_digest(digest))
            .ok_or_else(|| anyhow!("Docker Hub response did not contain a valid SHA-256 digest"))?;
        // Return a fully qualified OCI reference so daemonless runtimes such as Podman
        // can pull it without relying on host-specific unqualified-name search settings.
        Ok(format!("docker.io/{repository}@{digest}"))
    }

    async fn tags(&self, repository: &str) -> Result<Vec<HubTag>> {
        let url = tags_url(self.endpoints.tags.clone(), repository)?;
        let value = self
            .bounded_json(
                self.client
                    .get(url)
                    .send()
                    .await
                    .context("list Docker Hub tags")?,
            )
            .await?;
        let page: TagPage = serde_json::from_value(value).context("parse Docker Hub tag page")?;
        if page.results.len() > TAGS_PAGE_SIZE {
            bail!("Docker Hub returned more tags than the configured page limit")
        }
        page.results
            .into_iter()
            .map(|tag| {
                validate_tag(&tag.name)?;
                let last_updated = tag
                    .last_updated
                    .filter(|value| value.len() <= 40 && !value.chars().any(char::is_control));
                Ok(HubTag {
                    name: tag.name,
                    last_updated,
                })
            })
            .collect()
    }
}

fn search_relevance(query: &str, repository: &str, description: &str) -> Option<usize> {
    let query_tokens = normalized_search_tokens(query);
    if query_tokens.is_empty() {
        return None;
    }
    let haystack = normalized_search_tokens(&format!("{repository} {description}"));
    let matched = query_tokens
        .iter()
        .filter(|token| haystack.iter().any(|candidate| candidate == *token))
        .count();
    if matched == 0 {
        return None;
    }

    let phrase = query
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let text = format!("{repository} {description}").to_lowercase();
    Some(matched * 100 + usize::from(text.contains(&phrase)) * 50)
}

fn normalized_search_tokens(value: &str) -> Vec<String> {
    value
        .split(|character: char| !character.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(|token| {
            let token = token.to_lowercase();
            if token.len() > 4 {
                token.strip_suffix('s').unwrap_or(&token).to_owned()
            } else {
                token
            }
        })
        .collect()
}

pub struct DockerHubStorePlugin {
    api: Box<dyn DockerHubApi>,
    cache: Mutex<HashMap<CacheKey, CacheEntry>>,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum CacheKey {
    Search(String),
    Tags(String),
    Resolve(String, String),
}

#[derive(Clone)]
enum CachedValue {
    Search(Vec<HubResult>),
    Tags(Vec<HubTag>),
    Resolve(String),
}

struct CacheEntry {
    inserted: Instant,
    value: CachedValue,
}

impl Default for DockerHubStorePlugin {
    fn default() -> Self {
        Self::new(HttpDockerHubApi::new().expect("fixed Docker Hub client config is valid"))
    }
}

impl DockerHubStorePlugin {
    pub fn new(api: impl DockerHubApi + 'static) -> Self {
        Self {
            api: Box::new(api),
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn cached(&self, key: &CacheKey) -> Option<CachedValue> {
        let now = Instant::now();
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, entry| now.saturating_duration_since(entry.inserted) < CACHE_TTL);
        cache.get(key).map(|entry| entry.value.clone())
    }

    fn cache(&self, key: CacheKey, value: CachedValue) {
        let now = Instant::now();
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, entry| now.saturating_duration_since(entry.inserted) < CACHE_TTL);
        if !cache.contains_key(&key)
            && cache.len() >= CACHE_CAPACITY
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.inserted)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(
            key,
            CacheEntry {
                inserted: now,
                value,
            },
        );
    }
}

#[async_trait]
impl Plugin for DockerHubStorePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "docker-hub.store".into(),
            name: "Docker Hub app store".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "search".into(),
                title: "Search Docker Hub images".into(),
                description: "Search public Docker Hub repositories by phrase; results are metadata only and are not installed workloads.".into(),
                kind: OperationKind::Query,
                capability: "app.catalog.view".into(),
                input_example: serde_json::json!({"query":"media server"}),
            },
            PluginOperation {
                id: "resolve".into(),
                title: "Resolve image tag to digest".into(),
                description: "Resolve a selected Docker Hub tag to an immutable SHA-256 image digest.".into(),
                kind: OperationKind::Query,
                capability: "app.catalog.view".into(),
                input_example: serde_json::json!({"repository":"library/nginx","tag":"latest"}),
            },
            PluginOperation {
                id: "tags".into(),
                title: "List recent image tags".into(),
                description: "List a bounded page of recent Docker Hub tags for an existing repository; resolve a selected tag separately before updating an app.".into(),
                kind: OperationKind::Query,
                capability: "app.catalog.view".into(),
                input_example: serde_json::json!({"repository":"library/nginx"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &Value) -> Result<String> {
        match operation {
            "search" => {
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("Docker Hub search accepts only a search phrase")
                }
                validate_query(input.get("query").and_then(Value::as_str).unwrap_or(""))?
            }
            "resolve" => {
                if input.as_object().is_none_or(|object| object.len() != 2) {
                    bail!("Docker Hub tag resolution accepts only a repository and tag")
                }
                canonical_repository(
                    input
                        .get("repository")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                validate_tag(input.get("tag").and_then(Value::as_str).unwrap_or(""))?;
            }
            "tags" => {
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("Docker Hub tag listing accepts only a repository")
                }
                canonical_repository(
                    input
                        .get("repository")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
            }
            _ => bail!("unknown Docker Hub operation"),
        }
        Ok("plugin:docker-hub.store".into())
    }

    async fn invoke(&self, operation: &str, input: Value) -> Result<Value> {
        match operation {
            "search" => {
                self.operation_resource(operation, &input)?;
                let query = input.get("query").and_then(Value::as_str).unwrap_or("");
                validate_query(query)?;
                let query = query.trim();
                let key = CacheKey::Search(query.to_owned());
                if let Some(CachedValue::Search(results)) = self.cached(&key) {
                    return Ok(serde_json::to_value(results)?);
                }
                let results = self.api.search(query).await?;
                self.cache(key, CachedValue::Search(results.clone()));
                Ok(serde_json::to_value(results)?)
            }
            "resolve" => {
                self.operation_resource(operation, &input)?;
                let repository = canonical_repository(
                    input
                        .get("repository")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                let tag = input.get("tag").and_then(Value::as_str).unwrap_or("");
                validate_tag(tag)?;
                let key = CacheKey::Resolve(repository.clone(), tag.to_owned());
                if let Some(CachedValue::Resolve(image)) = self.cached(&key) {
                    return Ok(serde_json::json!({"image":image}));
                }
                let image = self.api.resolve(&repository, tag).await?;
                validate_resolved_image(&repository, &image)?;
                self.cache(key, CachedValue::Resolve(image.clone()));
                Ok(serde_json::json!({"image":image}))
            }
            "tags" => {
                self.operation_resource(operation, &input)?;
                let repository = canonical_repository(
                    input
                        .get("repository")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                let key = CacheKey::Tags(repository.clone());
                if let Some(CachedValue::Tags(tags)) = self.cached(&key) {
                    return Ok(serde_json::to_value(tags)?);
                }
                let tags = self.api.tags(&repository).await?;
                self.cache(key, CachedValue::Tags(tags.clone()));
                Ok(serde_json::to_value(tags)?)
            }
            _ => bail!("unknown Docker Hub operation"),
        }
    }
}

fn validate_query(query: &str) -> Result<()> {
    let query = query.trim();
    if query.is_empty()
        || query.len() > 100
        || query.contains("://")
        || query.chars().any(char::is_control)
    {
        bail!("enter a Docker Hub search phrase of 1 to 100 characters")
    }
    Ok(())
}

fn search_url(mut url: Url, query: &str) -> Result<Url> {
    validate_query(query)?;
    url.query_pairs_mut()
        .append_pair("query", query.trim())
        .append_pair("page", &SEARCH_PAGE.to_string())
        .append_pair("page_size", &SEARCH_PAGE_SIZE.to_string());
    Ok(url)
}

fn tags_url(mut url: Url, repository: &str) -> Result<Url> {
    let repository = canonical_repository(repository)?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| anyhow!("Docker Hub tags URL cannot accept path segments"))?;
        segments.pop_if_empty();
        for part in repository.split('/') {
            segments.push(part);
        }
        segments.push("tags");
    }
    url.query_pairs_mut()
        .append_pair("page", "1")
        .append_pair("page_size", &TAGS_PAGE_SIZE.to_string())
        .append_pair("ordering", "last_updated");
    Ok(url)
}

fn canonical_repository(repository: &str) -> Result<String> {
    let repository = repository.trim();
    let namespace = repository.split('/').next().unwrap_or_default();
    if repository.is_empty()
        || repository.len() > 255
        || repository.starts_with('/')
        || repository.ends_with('/')
        || repository.contains("//")
        || (repository.contains('/') && namespace.contains('.'))
        || repository.split('/').any(|part| {
            part.is_empty()
                || part.len() > 128
                || matches!(part, "." | "..")
                || !part.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'_' | b'-')
                })
        })
    {
        bail!("Docker Hub repository name is invalid")
    }
    Ok(if repository.contains('/') {
        repository.to_owned()
    } else {
        format!("library/{repository}")
    })
}

fn validate_tag(tag: &str) -> Result<()> {
    if tag.is_empty()
        || tag.len() > 128
        || !tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        bail!("Docker Hub tag is invalid")
    }
    Ok(())
}

fn valid_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn validate_resolved_image(repository: &str, image: &str) -> Result<()> {
    let prefix = format!("docker.io/{repository}@");
    let digest = image
        .strip_prefix(&prefix)
        .ok_or_else(|| anyhow!("Docker Hub resolved an image for a different repository"))?;
    if !valid_digest(digest) {
        bail!("Docker Hub returned an invalid immutable image digest")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
            HttpDockerHubApi::with_loopback_test_base(
                Url::parse("http://127.0.0.1:18087/").unwrap()
            )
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
}
