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
mod tests;
