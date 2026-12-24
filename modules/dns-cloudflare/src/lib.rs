//! Optional public-DNS synchronization for a single explicitly configured Cloudflare zone.
//! `dns.core` remains the provider-neutral source of desired records. This adapter only mutates
//! records whose remote identifiers it has persisted itself and whose ownership comment matches.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_dns_core::{DnsRecord, RecordType, load_records, valid_name};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use zeroize::Zeroizing;

const STATE_NAMESPACE: &str = "dns.cloudflare.owned-records";
const SECRET_NAMESPACE: &str = "dns.cloudflare";
const CONFIG_NAMESPACE: &str = "dns.cloudflare.config";
const CONFIG_KEY: &str = "active";
const CONFIG_INITIALIZED_NAMESPACE: &str = "dns.cloudflare.bootstrap";
const CONFIG_INITIALIZED_KEY: &str = "environment-seeded";
const MAX_RECORDS: usize = 256;
const DNS_LIST_PAGE_SIZE: usize = 100;
const MAX_DNS_LOOKUP_PAGES: usize = 8;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const API_ORIGIN: &str = "https://api.cloudflare.com/client/v4";
const SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    pub zone_id: String,
    pub zone_name: String,
    pub token_secret_key: String,
}

impl CloudflareConfig {
    pub fn validate(&self) -> Result<()> {
        if self.zone_id.len() != 32
            || !self.zone_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !valid_name(&self.zone_name)
            || self.token_secret_key.is_empty()
            || self.token_secret_key.len() > 128
            || !self
                .token_secret_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("Cloudflare DNS zone configuration is invalid")
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ProviderRecord {
    pub id: String,
    pub comment: Option<String>,
}

#[async_trait]
pub trait CloudflareApi: Send + Sync {
    async fn check_zone(&self, _token: &str, _zone_id: &str, _zone_name: &str) -> Result<()> {
        Ok(())
    }
    async fn create(
        &self,
        token: &str,
        zone_id: &str,
        record: &DnsRecord,
    ) -> Result<ProviderRecord>;
    /// Retry-safe create: recover a record that Cloudflare accepted before the local ownership
    /// index was committed. Adapters without lookup support retain the old create behavior.
    async fn create_or_find(
        &self,
        token: &str,
        zone_id: &str,
        record: &DnsRecord,
    ) -> Result<ProviderRecord> {
        self.create(token, zone_id, record).await
    }
    async fn update(
        &self,
        token: &str,
        zone_id: &str,
        remote_id: &str,
        owner_comment: &str,
        record: &DnsRecord,
    ) -> Result<()>;
    async fn delete(
        &self,
        token: &str,
        zone_id: &str,
        remote_id: &str,
        owner_comment: &str,
    ) -> Result<()>;
}

pub struct HttpCloudflareApi {
    client: reqwest::Client,
    origin: String,
}

impl HttpCloudflareApi {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .context("build HTTPS-only Cloudflare client")?;
        Ok(Self {
            client,
            origin: API_ORIGIN.into(),
        })
    }

    async fn decode_envelope<T: for<'de> Deserialize<'de>>(
        mut response: reqwest::Response,
    ) -> Result<ApiEnvelope<T>> {
        let status = response.status();
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            bail!("Cloudflare API response exceeds 1 MiB")
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .context("read Cloudflare API response")?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                bail!("Cloudflare API response exceeds 1 MiB")
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            // Do not include provider bodies in errors; they can contain account identifiers or
            // reflected request content. The credential itself is never surfaced to logs/UI.
            bail!("Cloudflare API request failed with HTTP {status}")
        }
        let envelope: ApiEnvelope<T> = serde_json::from_slice(&bytes)
            .context("Cloudflare API returned an invalid response")?;
        if !envelope.success {
            bail!("Cloudflare API rejected the DNS operation")
        }
        Ok(envelope)
    }

    async fn decode<T: for<'de> Deserialize<'de>>(response: reqwest::Response) -> Result<T> {
        let envelope = Self::decode_envelope(response).await?;
        envelope
            .result
            .ok_or_else(|| anyhow!("Cloudflare API response has no result"))
    }

    #[cfg(test)]
    fn with_test_origin(origin: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            origin,
        }
    }

    fn record_url(&self, zone_id: &str, record_id: Option<&str>) -> String {
        match record_id {
            Some(id) => format!("{}/zones/{zone_id}/dns_records/{id}", self.origin),
            None => format!("{}/zones/{zone_id}/dns_records", self.origin),
        }
    }

    fn zone_url(&self, zone_id: &str) -> String {
        format!("{}/zones/{zone_id}", self.origin)
    }
}

#[derive(Deserialize)]
struct ApiEnvelope<T> {
    success: bool,
    result: Option<T>,
    #[serde(default)]
    result_info: Option<ApiResultInfo>,
}

#[derive(Deserialize)]
struct ApiResultInfo {
    page: Option<usize>,
    per_page: Option<usize>,
    count: Option<usize>,
    total_count: Option<usize>,
    total_pages: Option<usize>,
}

#[derive(Serialize)]
struct ApiRecord<'a> {
    #[serde(rename = "type")]
    record_type: &'static str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
    proxied: bool,
    comment: String,
}

#[derive(Deserialize)]
struct ApiRecordResult {
    id: String,
    comment: Option<String>,
}

#[derive(Deserialize)]
struct ApiZoneResult {
    id: String,
    name: Option<String>,
}

fn owner_comment(record: &DnsRecord) -> String {
    format!("homekhelper-managed:{}", record.id)
}

fn validate_owned_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("Cloudflare DNS record identifier is invalid")
    }
    Ok(())
}

/// Validate the protected local ownership index before making any provider requests. A corrupt
/// index that maps multiple desired records to one remote record could otherwise update or delete
/// that record according to whichever stale entry happens to be processed last.
fn validate_owned_inventory(entries: &[(String, String)]) -> Result<()> {
    if entries.len() > MAX_RECORDS {
        bail!("Cloudflare DNS ownership inventory exceeds 256 records")
    }
    let mut remote_ids = std::collections::HashSet::with_capacity(entries.len());
    for (record_id, remote_id) in entries {
        if record_id.is_empty()
            || record_id.len() > 96
            || !record_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("Cloudflare DNS ownership inventory has an invalid record key")
        }
        validate_owned_id(remote_id)?;
        if !remote_ids.insert(remote_id) {
            bail!("Cloudflare DNS ownership inventory contains duplicate remote IDs")
        }
    }
    Ok(())
}

#[async_trait]
impl CloudflareApi for HttpCloudflareApi {
    async fn check_zone(&self, token: &str, zone_id: &str, zone_name: &str) -> Result<()> {
        let response = self
            .client
            .get(self.zone_url(zone_id))
            .bearer_auth(token)
            .send()
            .await
            .context("verify Cloudflare DNS zone access")?;
        let zone: ApiZoneResult = Self::decode(response).await?;
        if zone.id != zone_id
            || zone
                .name
                .as_deref()
                .is_none_or(|name| !name.eq_ignore_ascii_case(zone_name))
        {
            bail!("Cloudflare returned a different DNS zone")
        }
        Ok(())
    }

    async fn create(
        &self,
        token: &str,
        zone_id: &str,
        record: &DnsRecord,
    ) -> Result<ProviderRecord> {
        let body = ApiRecord {
            record_type: provider_record_type(record),
            name: &record.name,
            content: &record.value,
            ttl: record.ttl_seconds,
            proxied: false,
            comment: owner_comment(record),
        };
        let response = self
            .client
            .post(self.record_url(zone_id, None))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .context("send Cloudflare DNS create request")?;
        let result: ApiRecordResult = Self::decode(response).await?;
        validate_owned_id(&result.id)?;
        if result.comment.as_deref() != Some(body.comment.as_str()) {
            bail!("Cloudflare did not confirm record ownership")
        }
        Ok(ProviderRecord {
            id: result.id,
            comment: result.comment,
        })
    }

    async fn create_or_find(
        &self,
        token: &str,
        zone_id: &str,
        record: &DnsRecord,
    ) -> Result<ProviderRecord> {
        // A crash after the remote create but before StateStore::put leaves an orphan managed
        // record. Recover it by its exact ownership marker instead of creating a duplicate.
        let expected_comment = owner_comment(record);
        let mut page = 1;
        let mut total_pages = None;
        let mut owned = Vec::new();
        loop {
            let page_parameter = page.to_string();
            let page_size_parameter = DNS_LIST_PAGE_SIZE.to_string();
            let response = self
                .client
                .get(self.record_url(zone_id, None))
                .query(&[
                    ("type", provider_record_type(record)),
                    ("name", record.name.as_str()),
                    ("per_page", page_size_parameter.as_str()),
                    ("page", page_parameter.as_str()),
                ])
                .bearer_auth(token)
                .send()
                .await
                .context("search Cloudflare DNS records before create")?;
            let envelope = Self::decode_envelope::<Vec<ApiRecordResult>>(response).await?;
            let existing = envelope
                .result
                .ok_or_else(|| anyhow!("Cloudflare DNS lookup returned no result"))?;
            let page_info = envelope
                .result_info
                .ok_or_else(|| anyhow!("Cloudflare DNS lookup omitted pagination metadata"))?;
            let reported_page = page_info
                .page
                .ok_or_else(|| anyhow!("Cloudflare DNS lookup omitted its current page"))?;
            let reported_total_pages = page_info
                .total_pages
                .ok_or_else(|| anyhow!("Cloudflare DNS lookup omitted its total page count"))?;
            if reported_page != page {
                bail!("Cloudflare DNS lookup returned an unexpected page")
            }
            if page_info
                .per_page
                .is_some_and(|per_page| per_page == 0 || per_page > DNS_LIST_PAGE_SIZE)
                || page_info.count.is_some_and(|count| count != existing.len())
                || page_info
                    .total_count
                    .is_some_and(|total_count| total_count < existing.len())
            {
                bail!("Cloudflare DNS lookup returned inconsistent pagination metadata")
            }
            if reported_total_pages == 0 {
                if page != 1 || !existing.is_empty() {
                    bail!("Cloudflare DNS lookup returned an invalid empty page range")
                }
                break;
            }
            if reported_total_pages > MAX_DNS_LOOKUP_PAGES || reported_page > reported_total_pages {
                bail!("Cloudflare DNS lookup exceeds its safe pagination limit")
            }
            if total_pages
                .replace(reported_total_pages)
                .is_some_and(|previous| previous != reported_total_pages)
            {
                bail!("Cloudflare DNS pagination changed while records were being listed")
            }

            owned.extend(existing.into_iter().filter(|candidate| {
                candidate.comment.as_deref() == Some(expected_comment.as_str())
            }));
            if page == reported_total_pages {
                break;
            }
            page += 1;
        }
        match owned.as_slice() {
            [record] => {
                validate_owned_id(&record.id)?;
                Ok(ProviderRecord {
                    id: record.id.clone(),
                    comment: record.comment.clone(),
                })
            }
            [] => self.create(token, zone_id, record).await,
            _ => {
                bail!("multiple Cloudflare DNS records carry the same HomeKhelper ownership marker")
            }
        }
    }

    async fn update(
        &self,
        token: &str,
        zone_id: &str,
        remote_id: &str,
        expected_comment: &str,
        record: &DnsRecord,
    ) -> Result<()> {
        validate_owned_id(remote_id)?;
        let url = self.record_url(zone_id, Some(remote_id));
        if !self.ensure_owner(token, &url, expected_comment).await? {
            bail!("Cloudflare DNS record no longer exists")
        }
        let body = ApiRecord {
            record_type: provider_record_type(record),
            name: &record.name,
            content: &record.value,
            ttl: record.ttl_seconds,
            proxied: false,
            comment: expected_comment.to_owned(),
        };
        let response = self
            .client
            .put(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .context("send Cloudflare DNS update request")?;
        let result: ApiRecordResult = Self::decode(response).await?;
        if result.id != remote_id || result.comment.as_deref() != Some(expected_comment) {
            bail!("Cloudflare did not confirm updated record ownership")
        }
        Ok(())
    }

    async fn delete(
        &self,
        token: &str,
        zone_id: &str,
        remote_id: &str,
        expected_comment: &str,
    ) -> Result<()> {
        validate_owned_id(remote_id)?;
        let url = self.record_url(zone_id, Some(remote_id));
        if !self.ensure_owner(token, &url, expected_comment).await? {
            // A prior DELETE may have succeeded while its acknowledgement or the local
            // ownership-index commit was lost. Confirm the configured zone is still accessible
            // before treating a missing record as an idempotent success; a bad zone ID must not
            // silently discard the only local reference to an owned record.
            self.ensure_zone(token, zone_id).await?;
            return Ok(());
        }
        let response = self
            .client
            .delete(url)
            .bearer_auth(token)
            .send()
            .await
            .context("send Cloudflare DNS delete request")?;
        let result: ApiRecordResult = Self::decode(response).await?;
        if result.id != remote_id {
            bail!("Cloudflare deleted an unexpected DNS record")
        }
        Ok(())
    }
}

impl HttpCloudflareApi {
    async fn ensure_owner(&self, token: &str, url: &str, expected_comment: &str) -> Result<bool> {
        let response = self
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .context("read Cloudflare DNS record ownership")?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        let result: ApiRecordResult = Self::decode(response).await?;
        if result.comment.as_deref() != Some(expected_comment) {
            bail!("Cloudflare record is no longer owned by HomeKhelper")
        }
        Ok(true)
    }

    async fn ensure_zone(&self, token: &str, zone_id: &str) -> Result<()> {
        let response = self
            .client
            .get(self.zone_url(zone_id))
            .bearer_auth(token)
            .send()
            .await
            .context("verify Cloudflare DNS zone access")?;
        let zone: ApiZoneResult = Self::decode(response).await?;
        if zone.id != zone_id {
            bail!("Cloudflare returned a different DNS zone")
        }
        Ok(())
    }
}

fn provider_record_type(record: &DnsRecord) -> &'static str {
    match record.record_type {
        RecordType::A => "A",
        RecordType::Aaaa => "AAAA",
        RecordType::Cname => "CNAME",
        RecordType::Txt => "TXT",
    }
}

pub struct CloudflareDnsPlugin {
    initial_config: Option<CloudflareConfig>,
    secrets: Arc<dyn SecretStore>,
    api: Arc<dyn CloudflareApi>,
    state: RwLock<Option<StateStore>>,
    /// Prevents concurrent syncs from creating duplicate remote records before either stores
    /// the provider ID in `STATE_NAMESPACE`.
    sync_gate: tokio::sync::Mutex<()>,
}

impl CloudflareDnsPlugin {
    pub fn new(config: CloudflareConfig, secrets: Arc<dyn SecretStore>) -> Result<Self> {
        config.validate()?;
        Self::new_with_initial_config(Some(config), secrets)
    }

    pub fn new_with_initial_config(
        initial_config: Option<CloudflareConfig>,
        secrets: Arc<dyn SecretStore>,
    ) -> Result<Self> {
        if let Some(config) = &initial_config {
            config.validate()?;
        }
        Ok(Self {
            initial_config,
            secrets,
            api: Arc::new(HttpCloudflareApi::new()?),
            state: RwLock::new(None),
            sync_gate: tokio::sync::Mutex::new(()),
        })
    }

    pub fn new_unconfigured(secrets: Arc<dyn SecretStore>) -> Result<Self> {
        Self::new_with_initial_config(None, secrets)
    }

    #[cfg(test)]
    fn with_api(
        config: CloudflareConfig,
        secrets: Arc<dyn SecretStore>,
        api: Arc<dyn CloudflareApi>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            initial_config: Some(config),
            secrets,
            api,
            state: RwLock::new(None),
            sync_gate: tokio::sync::Mutex::new(()),
        })
    }

    #[cfg(test)]
    fn with_api_unconfigured(secrets: Arc<dyn SecretStore>, api: Arc<dyn CloudflareApi>) -> Self {
        Self {
            initial_config: None,
            secrets,
            api,
            state: RwLock::new(None),
            sync_gate: tokio::sync::Mutex::new(()),
        }
    }

    fn state(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("Cloudflare state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("Cloudflare DNS provider is not initialized"))
    }

    fn optional_config(&self) -> Result<Option<CloudflareConfig>> {
        let state = self.state()?;
        let Some(raw) = state.get(CONFIG_NAMESPACE, CONFIG_KEY)? else {
            return Ok(None);
        };
        let config: CloudflareConfig =
            serde_json::from_str(&raw).context("decode persisted Cloudflare DNS configuration")?;
        config.validate()?;
        Ok(Some(config))
    }

    fn config(&self) -> Result<CloudflareConfig> {
        self.optional_config()?
            .ok_or_else(|| anyhow!("Cloudflare DNS is not configured"))
    }

    fn owned_records(&self) -> Result<Vec<(String, String)>> {
        let records = self
            .state()?
            .list(STATE_NAMESPACE)?
            .into_iter()
            .map(|(key, value)| {
                let remote_id = serde_json::from_str(&value)?;
                Ok((key, remote_id))
            })
            .collect::<Result<Vec<_>>>()?;
        validate_owned_inventory(&records)?;
        Ok(records)
    }

    fn ensure_zone_record(config: &CloudflareConfig, record: &DnsRecord) -> Result<()> {
        let name = record.name.to_ascii_lowercase();
        let zone = config.zone_name.to_ascii_lowercase();
        if name != zone && !name.ends_with(&format!(".{zone}")) {
            bail!("DNS record is outside the configured Cloudflare zone")
        }
        Ok(())
    }

    async fn token(
        &self,
        context: &InvocationContext,
        config: &CloudflareConfig,
    ) -> Result<Zeroizing<String>> {
        let resource = format!("secret:{SECRET_NAMESPACE}/{}", config.token_secret_key);
        if !context.can(&resource, "secret.use").await? {
            bail!("not authorized to use the Cloudflare DNS token")
        }
        let bytes = self
            .secrets
            .get(SECRET_NAMESPACE, &config.token_secret_key)
            .await?
            .ok_or_else(|| anyhow!("Cloudflare API token is missing from SecretStore"))?;
        if bytes.is_empty() || bytes.len() > 8192 || bytes.contains(&0) {
            bail!("Cloudflare API token has an invalid format")
        }
        let token = String::from_utf8(bytes).context("Cloudflare API token is not valid UTF-8")?;
        Ok(Zeroizing::new(token))
    }

    async fn apply(&self, config: &CloudflareConfig, token: &str) -> Result<usize> {
        tokio::time::timeout(SYNC_TIMEOUT, async {
            let _sync_guard = self.sync_gate.lock().await;
            self.apply_inner(config, token).await
        })
        .await
        .context("Cloudflare DNS synchronization exceeded two minutes")?
    }

    async fn apply_inner(&self, config: &CloudflareConfig, token: &str) -> Result<usize> {
        let state = self.state()?;
        let records = load_records(&state)?;
        if records.len() > MAX_RECORDS {
            bail!("Cloudflare DNS synchronization is limited to 256 records")
        }
        for record in &records {
            Self::ensure_zone_record(config, record)?;
            if record.ttl_seconds < 60 {
                bail!("Cloudflare DNS TTL must be at least 60 seconds")
            }
        }
        let desired: std::collections::BTreeSet<_> =
            records.iter().map(|record| record.id.clone()).collect();
        let existing = self.owned_records()?;
        let mut applied = 0;
        for record in &records {
            let comment = owner_comment(record);
            if let Some((_, remote_id)) = existing.iter().find(|(id, _)| id == &record.id) {
                self.api
                    .update(token, &config.zone_id, remote_id, &comment, record)
                    .await?;
            } else {
                let remote = self
                    .api
                    .create_or_find(token, &config.zone_id, record)
                    .await?;
                validate_owned_id(&remote.id)?;
                if remote.comment.as_deref() != Some(comment.as_str()) {
                    bail!("Cloudflare create did not return the HomeKhelper ownership marker")
                }
                // `create_or_find` may have recovered a record left behind by a previous
                // interrupted sync. Reapply the desired value before adopting its remote ID;
                // update rechecks the ownership marker immediately before the write.
                self.api
                    .update(token, &config.zone_id, &remote.id, &comment, record)
                    .await?;
                if let Err(error) = state.put(
                    STATE_NAMESPACE,
                    &record.id,
                    &serde_json::to_string(&remote.id)?,
                ) {
                    // Best-effort compensation for a failed local commit. A process crash between
                    // remote create and state persistence is still harmless but may require manual
                    // cleanup of the uniquely marked orphan record.
                    let _ = self
                        .api
                        .delete(token, &config.zone_id, &remote.id, &comment)
                        .await;
                    return Err(error);
                }
            }
            applied += 1;
        }
        // Delete stale provider records only after every desired record was successfully applied.
        // Remote IDs come exclusively from the protected StateStore and still require the marker.
        for (record_id, remote_id) in existing {
            if !desired.contains(&record_id) {
                self.api
                    .delete(
                        token,
                        &config.zone_id,
                        &remote_id,
                        &format!("homekhelper-managed:{record_id}"),
                    )
                    .await?;
                state.delete(STATE_NAMESPACE, &record_id)?;
            }
        }
        Ok(applied)
    }

    async fn disable(&self) -> Result<usize> {
        if self.optional_config()?.is_none() {
            return Ok(0);
        }
        let existing = self.owned_records()?;
        if !existing.is_empty() {
            bail!(
                "Cloudflare DNS still owns records; remove them through dns.core and apply before disabling"
            )
        }
        self.state()?.delete(CONFIG_NAMESPACE, CONFIG_KEY)?;
        Ok(existing.len())
    }

    fn require_admin(context: &InvocationContext) -> Result<()> {
        if !context.subject.roles.contains("administrator") {
            bail!("Cloudflare DNS settings require an administrator")
        }
        Ok(())
    }

    async fn require_admin_permission(context: &InvocationContext) -> Result<()> {
        Self::require_admin(context)?;
        Self::require_permission(context, "dns.public.manage").await
    }

    async fn require_permission(context: &InvocationContext, action: &str) -> Result<()> {
        if !context.can("plugin:dns.cloudflare", action).await? {
            bail!("not authorized to {action} Cloudflare DNS")
        }
        Ok(())
    }
}

#[async_trait]
impl Plugin for CloudflareDnsPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "dns.cloudflare".into(),
            name: "Cloudflare DNS".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        let state = context.state.clone();
        if state
            .get(CONFIG_INITIALIZED_NAMESPACE, CONFIG_INITIALIZED_KEY)?
            .is_none()
        {
            if state.get(CONFIG_NAMESPACE, CONFIG_KEY)?.is_none()
                && let Some(config) = &self.initial_config
            {
                state.put(
                    CONFIG_NAMESPACE,
                    CONFIG_KEY,
                    &serde_json::to_string(config)?,
                )?;
            }
            state.put(CONFIG_INITIALIZED_NAMESPACE, CONFIG_INITIALIZED_KEY, "true")?;
        }
        *self
            .state
            .write()
            .map_err(|_| anyhow!("Cloudflare state lock poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::WorkspacePage {
            workspace_id: "dns".into(),
            workspace_title: "DNS".into(),
            workspace_icon: "globe".into(),
            route: "/network/dns/cloudflare".into(),
            title: "Public DNS".into(),
            icon: "globe".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "status".into(),
                title: "Cloudflare DNS settings".into(),
                description: "Show the configured zone and SecretStore key reference. Secret contents are never returned.".into(),
                kind: OperationKind::Query,
                capability: "dns.public.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "configure".into(),
                title: "Configure Cloudflare DNS".into(),
                description: "Set a Cloudflare zone and an existing SecretStore key reference. Store the API token separately with homectl secret put; raw tokens are not accepted here.".into(),
                kind: OperationKind::Command,
                capability: "dns.public.manage".into(),
                input_example: serde_json::json!({
                    "zone_id": "",
                    "zone_name": "",
                    "token_secret_key": ""
                }),
            },
            PluginOperation {
                id: "test_connection".into(),
                title: "Check Cloudflare connection".into(),
                description: "Verify SecretStore access and read-only access to the configured Cloudflare zone.".into(),
                kind: OperationKind::Command,
                capability: "dns.public.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "disable".into(),
                title: "Disable Cloudflare DNS".into(),
                description: "Disable this provider after its HomeKhelper-owned records have been removed through dns.core. Disabling never deletes remote records.".into(),
                kind: OperationKind::Command,
                capability: "dns.public.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "apply".into(),
                title: "Synchronize DNS records".into(),
                description: "Apply dns.core records inside the configured zone and remove only records previously created by this provider.".into(),
                kind: OperationKind::Command,
                capability: "dns.public.publish".into(),
                input_example: serde_json::json!({}),
            },
        ]
    }

    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        (operation == "configure").then(|| {
            serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["zone_id", "zone_name", "token_secret_key"],
                "properties": {
                    "zone_id": {
                        "type": "string",
                        "description": "Cloudflare zone ID (32 hexadecimal characters)."
                    },
                    "zone_name": {
                        "type": "string",
                        "description": "Zone name in ASCII DNS format, such as example.org."
                    },
                    "token_secret_key": {
                        "type": "string",
                        "description": "Existing SecretStore key in dns.cloudflare; never paste the token here."
                    }
                }
            })
        })
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "status" | "test_connection" | "disable" | "apply"
                if input == &serde_json::json!({}) =>
            {
                Ok("plugin:dns.cloudflare".into())
            }
            "configure" => {
                let config: CloudflareConfig = serde_json::from_value(input.clone())?;
                config.validate()?;
                Ok("plugin:dns.cloudflare".into())
            }
            _ => bail!("unknown Cloudflare DNS operation"),
        }
    }

    async fn invoke(
        &self,
        _operation: &str,
        _input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        bail!("Cloudflare DNS operations require an authorized invocation context")
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        self.state()?.operation_coordinator().run_exclusive(async {
            match operation {
                "status" if input == serde_json::json!({}) => {
                    Self::require_admin_permission(&context).await?;
                    match self.optional_config()? {
                        Some(config) => Ok(serde_json::json!({
                            "configured": true,
                            "zone_id": config.zone_id,
                            "zone_name": config.zone_name,
                            "token_secret_key": config.token_secret_key
                        })),
                        None => Ok(serde_json::json!({"configured": false})),
                    }
                }
                "configure" => {
                    Self::require_admin_permission(&context).await?;
                    let config: CloudflareConfig = serde_json::from_value(input)?;
                    config.validate()?;
                    if self
                        .optional_config()?
                        .is_some_and(|current| current.zone_id != config.zone_id)
                        && !self.owned_records()?.is_empty()
                    {
                        bail!("disable Cloudflare DNS and remove its owned records before changing zones")
                    }
                    self.state()?.put(
                        CONFIG_NAMESPACE,
                        CONFIG_KEY,
                        &serde_json::to_string(&config)?,
                    )?;
                    Ok(serde_json::json!({"configured": true, "zone_name": config.zone_name}))
                }
                "test_connection" if input == serde_json::json!({}) => {
                    Self::require_admin_permission(&context).await?;
                    let config = self.config()?;
                    let token = self.token(&context, &config).await?;
                    self.api
                        .check_zone(&token, &config.zone_id, &config.zone_name)
                        .await?;
                    Ok(serde_json::json!({"connected": true, "zone_name": config.zone_name}))
                }
                "disable" if input == serde_json::json!({}) => {
                    Self::require_admin_permission(&context).await?;
                    let removed = self.disable().await?;
                    Ok(serde_json::json!({"disabled": true, "removed_records": removed}))
                }
                "apply" if input == serde_json::json!({}) => {
                    Self::require_permission(&context, "dns.public.publish").await?;
                    let config = self.config()?;
                    let token = self.token(&context, &config).await?;
                    let applied = self.apply(&config, &token).await?;
                    Ok(serde_json::json!({"applied": applied, "zone": config.zone_name}))
                }
                _ => bail!("unknown Cloudflare DNS operation"),
            }
        }).await
    }
}

#[cfg(test)]
mod tests;
