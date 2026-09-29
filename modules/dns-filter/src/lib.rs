//! Provider-neutral DNS filtering rules and blocklist sources.
//!
//! This module stores desired state only. A list is fetched only by an explicit refresh operation
//! (or a scheduler invoking that operation when its persisted `next_refresh_unix` is due), and no
//! DNS server is started or changed here. That keeps disabled filtering free of background work.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;

const NAMESPACE: &str = "dns.filter.rules";
const SOURCES_NAMESPACE: &str = "dns.filter.sources";
const CACHE_NAMESPACE: &str = "dns.filter.cache";
const MAX_SOURCES: usize = 32;
const MAX_SOURCE_DOMAINS: usize = 32_768;
const MAX_COMPILED_DOMAINS: usize = 60_000;
const MAX_LIST_BYTES: usize = 4 * 1024 * 1024;
const MIN_REFRESH_SECONDS: u64 = 300;
const MAX_REFRESH_SECONDS: u64 = 7 * 24 * 60 * 60;
const FETCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct FilterRule {
    pub domain: String,
    pub allow: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlocklistSource {
    /// Stable state key, never derived from a URL.
    pub id: String,
    /// HTTPS URL for a text-format hosts/domain list. Redirects are never followed.
    pub url: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Explicit cadence used by a scheduler. There is no plugin polling loop.
    pub refresh_interval_seconds: u64,
}

const fn enabled_by_default() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlocklistStatus {
    pub id: String,
    pub fetched_at_unix: u64,
    pub next_refresh_unix: u64,
    pub etag: Option<String>,
    pub domain_count: usize,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
struct BlocklistCache {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    fetched_at_unix: u64,
    #[serde(default)]
    next_refresh_unix: u64,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlocklistResponse {
    /// `None` represents HTTP 304; callers retain the last verified cached list.
    pub body: Option<Vec<u8>>,
    pub etag: Option<String>,
}

#[async_trait]
pub trait BlocklistFetcher: Send + Sync {
    async fn fetch(
        &self,
        source: &BlocklistSource,
        etag: Option<&str>,
    ) -> Result<BlocklistResponse>;
}

/// HTTPS-only, bounded blocklist downloader. It deliberately follows no redirects and never
/// accepts credentials, query strings, IP-literal hosts, or an arbitrary protocol.
pub struct ReqwestBlocklistFetcher {
    client: reqwest::Client,
}

impl ReqwestBlocklistFetcher {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(FETCH_CONNECT_TIMEOUT)
                .timeout(FETCH_TIMEOUT)
                .user_agent("HomeKhelper-dns-filter/1")
                .build()
                .context("create blocklist HTTP client")?,
        })
    }
}

#[async_trait]
impl BlocklistFetcher for ReqwestBlocklistFetcher {
    async fn fetch(
        &self,
        source: &BlocklistSource,
        etag: Option<&str>,
    ) -> Result<BlocklistResponse> {
        validate_source(source)?;
        let mut request = self
            .client
            .get(&source.url)
            .header("accept", "text/plain, text/*;q=0.9");
        if let Some(etag) = etag {
            request = request.header("if-none-match", etag);
        }
        let response = request.send().await.context("request blocklist")?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(BlocklistResponse {
                body: None,
                etag: response
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
            });
        }
        let response = response
            .error_for_status()
            .context("blocklist source returned an error")?;
        if response
            .content_length()
            .is_some_and(|length| length as usize > MAX_LIST_BYTES)
        {
            bail!("blocklist response exceeds {} byte limit", MAX_LIST_BYTES)
        }
        let etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = response.bytes().await.context("read blocklist response")?;
        if body.len() > MAX_LIST_BYTES {
            bail!("blocklist response exceeds {} byte limit", MAX_LIST_BYTES)
        }
        Ok(BlocklistResponse {
            body: Some(body.to_vec()),
            etag,
        })
    }
}

pub fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub fn validate_source(source: &BlocklistSource) -> Result<()> {
    if !valid_id(&source.id) {
        bail!("blocklist source id is invalid")
    }
    if !(MIN_REFRESH_SECONDS..=MAX_REFRESH_SECONDS).contains(&source.refresh_interval_seconds) {
        bail!("blocklist refresh interval must be between five minutes and seven days")
    }
    let url = Url::parse(&source.url).context("blocklist source URL is invalid")?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url
            .host_str()
            .is_some_and(|host| host.parse::<std::net::IpAddr>().is_ok())
        || url.port().is_some_and(|port| port != 443)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || source.url.len() > 2048
    {
        bail!("blocklist source must be a credential-free HTTPS hostname URL on port 443")
    }
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or_default()
}

/// Parses common hosts-file, plain-domain, and Adblock `||domain^` lists. Invalid and comment
/// lines are ignored; only validated DNS names reach state or a downstream provider.
pub fn parse_blocklist(input: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(input).context("blocklist must be UTF-8 text")?;
    let mut domains = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let candidate = if let Some(value) = line
            .strip_prefix("||")
            .and_then(|value| value.strip_suffix('^'))
        {
            value.split('^').next().unwrap_or_default().to_owned()
        } else {
            let fields: Vec<_> = line.split_whitespace().collect();
            match fields.as_slice() {
                [address, name, ..] if matches!(*address, "0.0.0.0" | "127.0.0.1" | "::") => {
                    (*name).to_owned()
                }
                [name] => (*name).to_owned(),
                _ => continue,
            }
        };
        let candidate = candidate.trim_end_matches('.').to_ascii_lowercase();
        if valid_domain(&candidate) {
            domains.insert(candidate);
        }
    }
    if domains.len() > MAX_SOURCE_DOMAINS {
        bail!("blocklist contains more than {MAX_SOURCE_DOMAINS} domains")
    }
    Ok(domains.into_iter().collect())
}

/// Load filter desired state for an explicitly enabled DNS provider. The provider must repeat
/// validation before rendering; corrupted SQLite state must never become configuration text.
pub fn load_rules(state: &StateStore) -> Result<Vec<FilterRule>> {
    let manual: Vec<FilterRule> = state
        .list(NAMESPACE)?
        .into_iter()
        .map(|(_, raw)| serde_json::from_str(&raw).map_err(Into::into))
        .collect::<Result<_>>()?;
    for rule in &manual {
        if !valid_domain(&rule.domain) {
            bail!("stored DNS filter domain is invalid")
        }
    }
    let mut decisions = BTreeMap::new();
    for rule in manual {
        decisions.insert(rule.domain.to_ascii_lowercase(), rule.allow);
    }
    let enabled_sources: BTreeSet<String> = load_sources(state)?
        .into_iter()
        .filter(|source| source.enabled)
        .map(|source| source.id)
        .collect();
    for (id, raw) in state.list(CACHE_NAMESPACE)? {
        // Cache is retained when a source is disabled so it can be re-enabled without a fetch,
        // but disabled or orphaned sources must not affect the compiled provider configuration.
        if !enabled_sources.contains(&id) {
            continue;
        }
        let cache: BlocklistCache = serde_json::from_str(&raw)
            .with_context(|| format!("stored blocklist cache {id} is invalid"))?;
        for domain in cache.domains {
            if !valid_domain(&domain) {
                bail!("stored blocklist domain is invalid")
            }
            decisions.entry(domain).or_insert(false);
        }
    }
    if decisions.len() > MAX_COMPILED_DOMAINS {
        bail!("compiled DNS filter exceeds {MAX_COMPILED_DOMAINS} domains")
    }
    Ok(decisions
        .into_iter()
        .map(|(domain, allow)| FilterRule { domain, allow })
        .collect())
}

pub fn load_sources(state: &StateStore) -> Result<Vec<BlocklistSource>> {
    let mut sources: Vec<BlocklistSource> = state
        .list(SOURCES_NAMESPACE)?
        .into_iter()
        .map(|(_, raw)| serde_json::from_str(&raw).map_err(Into::into))
        .collect::<Result<_>>()?;
    if sources.len() > MAX_SOURCES {
        bail!("blocklist source limit reached")
    }
    for source in &sources {
        validate_source(source)?;
    }
    sources.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(sources)
}

pub fn load_statuses(state: &StateStore) -> Result<Vec<BlocklistStatus>> {
    let sources = load_sources(state)?;
    sources
        .into_iter()
        .map(|source| {
            let cache = state
                .get(CACHE_NAMESPACE, &source.id)?
                .map(|raw| serde_json::from_str::<BlocklistCache>(&raw))
                .transpose()?
                .unwrap_or_default();
            Ok(BlocklistStatus {
                id: source.id,
                fetched_at_unix: cache.fetched_at_unix,
                next_refresh_unix: cache.next_refresh_unix,
                etag: cache.etag,
                domain_count: cache.domains.len(),
                last_error: cache.last_error,
            })
        })
        .collect()
}

/// The scheduler-facing view. It is deliberately a pure state query: the daemon can schedule
/// one source per persisted job without a polling task in this module. Invoking
/// `refresh_source` with `force: false` rechecks this deadline before any network request.
pub fn due_sources(state: &StateStore, now: u64) -> Result<Vec<String>> {
    let mut due = Vec::new();
    for source in load_sources(state)?
        .into_iter()
        .filter(|source| source.enabled)
    {
        let cache = state
            .get(CACHE_NAMESPACE, &source.id)?
            .map(|raw| serde_json::from_str::<BlocklistCache>(&raw))
            .transpose()?
            .unwrap_or_default();
        if cache.next_refresh_unix <= now {
            due.push(source.id);
        }
    }
    Ok(due)
}

pub struct DnsFilterPlugin {
    state: RwLock<Option<StateStore>>,
    fetcher: Arc<dyn BlocklistFetcher>,
}
impl DnsFilterPlugin {
    pub fn new(fetcher: Arc<dyn BlocklistFetcher>) -> Self {
        Self {
            state: RwLock::new(None),
            fetcher,
        }
    }
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("DNS filter state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("DNS filter is not initialized"))
    }

    async fn refresh_source(&self, id: &str, force: bool) -> Result<BlocklistStatus> {
        if !valid_id(id) {
            bail!("blocklist source id is invalid")
        }
        let state = self.store()?;
        let source: BlocklistSource = state
            .get(SOURCES_NAMESPACE, id)?
            .ok_or_else(|| anyhow!("blocklist source not found"))
            .and_then(|raw| serde_json::from_str(&raw).map_err(Into::into))?;
        validate_source(&source)?;
        if !source.enabled {
            bail!("blocklist source is disabled")
        }
        let old = state
            .get(CACHE_NAMESPACE, id)?
            .map(|raw| serde_json::from_str::<BlocklistCache>(&raw))
            .transpose()?
            .unwrap_or_default();
        let now = now_unix();
        if !force && old.next_refresh_unix > now {
            return Ok(status_for(id, &old));
        }
        match self.fetcher.fetch(&source, old.etag.as_deref()).await {
            Ok(response) => {
                let domains = match response.body {
                    Some(body) => parse_blocklist(&body)?,
                    None if old.fetched_at_unix != 0 => old.domains,
                    None => bail!("blocklist source returned not-modified without a cached list"),
                };
                let cache = BlocklistCache {
                    domains,
                    fetched_at_unix: now,
                    next_refresh_unix: now.saturating_add(source.refresh_interval_seconds),
                    etag: response.etag.or(old.etag),
                    last_error: None,
                };
                state.put(CACHE_NAMESPACE, id, &serde_json::to_string(&cache)?)?;
                Ok(status_for(id, &cache))
            }
            Err(error) => {
                // Preserve last known-good domains and rate-limit failed source retries.
                let cache = BlocklistCache {
                    next_refresh_unix: now.saturating_add(source.refresh_interval_seconds),
                    last_error: Some(error.to_string()),
                    ..old
                };
                state.put(CACHE_NAMESPACE, id, &serde_json::to_string(&cache)?)?;
                Err(anyhow!("refresh blocklist source {id}: {error}"))
            }
        }
    }
}

impl Default for DnsFilterPlugin {
    fn default() -> Self {
        // Construction cannot silently disable TLS verification: failing to build the client
        // makes refresh operations fail explicitly.
        let fetcher =
            ReqwestBlocklistFetcher::new().expect("construct bounded HTTPS blocklist client");
        Self::new(Arc::new(fetcher))
    }
}

fn status_for(id: &str, cache: &BlocklistCache) -> BlocklistStatus {
    BlocklistStatus {
        id: id.into(),
        fetched_at_unix: cache.fetched_at_unix,
        next_refresh_unix: cache.next_refresh_unix,
        etag: cache.etag.clone(),
        domain_count: cache.domains.len(),
        last_error: cache.last_error.clone(),
    }
}

#[async_trait]
impl Plugin for DnsFilterPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "dns.filter".into(),
            name: "DNS filter".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }
    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("DNS filter state lock poisoned"))? = Some(context.state);
        Ok(())
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation{id:"list_rules".into(),title:"List compiled DNS filter rules".into(),description:"List manual rules and the last verified enabled blocklists deterministically.".into(),kind:OperationKind::Query,capability:"dns.filter.view".into(),input_example:serde_json::json!({})},
            PluginOperation{id:"upsert_rule".into(),title:"Add DNS filter rule".into(),description:"Persist an allow or deny rule; an allow rule overrides imported lists.".into(),kind:OperationKind::Command,capability:"dns.filter.manage".into(),input_example:serde_json::json!({"domain":"ads.example.test","allow":false})},
            PluginOperation{id:"upsert_source".into(),title:"Add blocklist source".into(),description:"Persist an HTTPS source. It is not fetched until explicitly refreshed or due.".into(),kind:OperationKind::Command,capability:"dns.filter.manage".into(),input_example:serde_json::json!({"id":"community","url":"https://lists.example.test/hosts.txt","enabled":true,"refresh_interval_seconds":86400})},
            PluginOperation{id:"list_sources".into(),title:"List blocklist sources".into(),description:"List source configurations and last refresh status.".into(),kind:OperationKind::Query,capability:"dns.filter.view".into(),input_example:serde_json::json!({})},
            PluginOperation{id:"list_due_sources".into(),title:"List due blocklist sources".into(),description:"Return sources due for a scheduler-triggered refresh without starting a polling loop.".into(),kind:OperationKind::Query,capability:"dns.filter.view".into(),input_example:serde_json::json!({})},
            PluginOperation{id:"refresh_source".into(),title:"Refresh blocklist source".into(),description:"Fetch one enabled HTTPS source with strict time and size bounds. Scheduled callers omit force.".into(),kind:OperationKind::Command,capability:"dns.filter.manage".into(),input_example:serde_json::json!({"id":"community","force":false})},
        ]
    }
    fn operation_resource(&self, op: &str, input: &serde_json::Value) -> Result<String> {
        if matches!(op, "list_rules" | "list_sources" | "list_due_sources")
            && input == &serde_json::json!({})
        {
            Ok("plugin:dns.filter".into())
        } else if op == "upsert_rule" {
            let r: FilterRule = serde_json::from_value(input.clone())?;
            if !valid_domain(&r.domain) {
                bail!("DNS filter domain is invalid")
            }
            Ok(format!("dns-filter:{}", r.domain))
        } else if op == "upsert_source" {
            let source: BlocklistSource = serde_json::from_value(input.clone())?;
            validate_source(&source)?;
            Ok(format!("dns-filter-source:{}", source.id))
        } else if op == "refresh_source" {
            let id = input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("blocklist source id is required"))?;
            if !valid_id(id) || !input.get("force").is_none_or(serde_json::Value::is_boolean) {
                bail!("blocklist refresh input is invalid")
            }
            Ok(format!("dns-filter-source:{id}"))
        } else {
            bail!("unknown DNS filter operation")
        }
    }
    async fn invoke(&self, op: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(op, &input)?;
        match op {
            "list_rules" => Ok(serde_json::to_value(load_rules(&self.store()?)?)?),
            "list_sources" => Ok(
                serde_json::json!({"sources": load_sources(&self.store()?)?, "status": load_statuses(&self.store()?)?}),
            ),
            "list_due_sources" => Ok(serde_json::to_value(due_sources(
                &self.store()?,
                now_unix(),
            )?)?),
            "upsert_rule" => {
                let mut rule: FilterRule = serde_json::from_value(input)?;
                rule.domain.make_ascii_lowercase();
                self.store()?
                    .put(NAMESPACE, &rule.domain, &serde_json::to_string(&rule)?)?;
                Ok(serde_json::to_value(rule)?)
            }
            "upsert_source" => {
                let source: BlocklistSource = serde_json::from_value(input)?;
                let store = self.store()?;
                if store.get(SOURCES_NAMESPACE, &source.id)?.is_none()
                    && load_sources(&store)?.len() >= MAX_SOURCES
                {
                    bail!("blocklist source limit reached")
                }
                store.put(
                    SOURCES_NAMESPACE,
                    &source.id,
                    &serde_json::to_string(&source)?,
                )?;
                Ok(serde_json::to_value(source)?)
            }
            "refresh_source" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .expect("validated above");
                let force = input
                    .get("force")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                let status = self.refresh_source(id, force).await?;
                Ok(serde_json::to_value(status)?)
            }
            _ => bail!("unknown DNS filter operation"),
        }
    }
}

#[cfg(test)]
mod tests {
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
}
