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
const MAX_RECORDS: usize = 256;
const DNS_LIST_PAGE_SIZE: usize = 100;
const MAX_DNS_LOOKUP_PAGES: usize = 8;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const API_ORIGIN: &str = "https://api.cloudflare.com/client/v4";
const SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

#[derive(Clone, Debug)]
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
    config: CloudflareConfig,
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
        Ok(Self {
            config,
            secrets,
            api: Arc::new(HttpCloudflareApi::new()?),
            state: RwLock::new(None),
            sync_gate: tokio::sync::Mutex::new(()),
        })
    }

    #[cfg(test)]
    fn with_api(
        config: CloudflareConfig,
        secrets: Arc<dyn SecretStore>,
        api: Arc<dyn CloudflareApi>,
    ) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            secrets,
            api,
            state: RwLock::new(None),
            sync_gate: tokio::sync::Mutex::new(()),
        })
    }

    fn state(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("Cloudflare state lock poisoned"))?
            .clone()
            .ok_or_else(|| anyhow!("Cloudflare DNS provider is not initialized"))
    }

    fn ensure_zone_record(&self, record: &DnsRecord) -> Result<()> {
        let name = record.name.to_ascii_lowercase();
        let zone = self.config.zone_name.to_ascii_lowercase();
        if name != zone && !name.ends_with(&format!(".{zone}")) {
            bail!("DNS record is outside the configured Cloudflare zone")
        }
        Ok(())
    }

    async fn token(&self, context: &InvocationContext) -> Result<Zeroizing<String>> {
        let resource = format!("secret:{SECRET_NAMESPACE}/{}", self.config.token_secret_key);
        if !context.can(&resource, "secret.use").await? {
            bail!("not authorized to use the Cloudflare DNS token")
        }
        let bytes = self
            .secrets
            .get(SECRET_NAMESPACE, &self.config.token_secret_key)
            .await?
            .ok_or_else(|| anyhow!("Cloudflare API token is missing from SecretStore"))?;
        if bytes.is_empty() || bytes.len() > 8192 || bytes.contains(&0) {
            bail!("Cloudflare API token has an invalid format")
        }
        let token = String::from_utf8(bytes).context("Cloudflare API token is not valid UTF-8")?;
        Ok(Zeroizing::new(token))
    }

    async fn apply(&self, token: &str) -> Result<usize> {
        tokio::time::timeout(SYNC_TIMEOUT, async {
            let _sync_guard = self.sync_gate.lock().await;
            self.apply_inner(token).await
        })
        .await
        .context("Cloudflare DNS synchronization exceeded two minutes")?
    }

    async fn apply_inner(&self, token: &str) -> Result<usize> {
        let state = self.state()?;
        let records = load_records(&state)?;
        if records.len() > MAX_RECORDS {
            bail!("Cloudflare DNS synchronization is limited to 256 records")
        }
        for record in &records {
            self.ensure_zone_record(record)?;
            if record.ttl_seconds < 60 {
                bail!("Cloudflare DNS TTL must be at least 60 seconds")
            }
        }
        let desired: std::collections::BTreeSet<_> =
            records.iter().map(|record| record.id.clone()).collect();
        let existing: Vec<_> = state
            .list(STATE_NAMESPACE)?
            .into_iter()
            .map(|(key, value)| {
                let remote_id: String = serde_json::from_str(&value)?;
                Ok((key, remote_id))
            })
            .collect::<Result<_>>()?;
        validate_owned_inventory(&existing)?;
        let mut applied = 0;
        for record in &records {
            let comment = owner_comment(record);
            if let Some((_, remote_id)) = existing.iter().find(|(id, _)| id == &record.id) {
                self.api
                    .update(token, &self.config.zone_id, remote_id, &comment, record)
                    .await?;
            } else {
                let remote = self
                    .api
                    .create_or_find(token, &self.config.zone_id, record)
                    .await?;
                validate_owned_id(&remote.id)?;
                if remote.comment.as_deref() != Some(comment.as_str()) {
                    bail!("Cloudflare create did not return the HomeKhelper ownership marker")
                }
                // `create_or_find` may have recovered a record left behind by a previous
                // interrupted sync. Reapply the desired value before adopting its remote ID;
                // update rechecks the ownership marker immediately before the write.
                self.api
                    .update(token, &self.config.zone_id, &remote.id, &comment, record)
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
                        .delete(token, &self.config.zone_id, &remote.id, &comment)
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
                        &self.config.zone_id,
                        &remote_id,
                        &format!("homekhelper-managed:{record_id}"),
                    )
                    .await?;
                state.delete(STATE_NAMESPACE, &record_id)?;
            }
        }
        Ok(applied)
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
        *self
            .state
            .write()
            .map_err(|_| anyhow!("Cloudflare state lock poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::WorkspacePage {
            workspace_id: "network-access".into(),
            workspace_title: "Network & access".into(),
            workspace_icon: "network".into(),
            route: "/network/dns/cloudflare".into(),
            title: "Public DNS".into(),
            icon: "globe".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "apply".into(),
            title: "Synchronize DNS records".into(),
            description: "Apply dns.core records inside the configured zone and remove only records previously created by this provider.".into(),
            kind: OperationKind::Command,
            capability: "dns.public.publish".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "apply" && input == &serde_json::json!({}) {
            Ok("plugin:dns.cloudflare".into())
        } else {
            bail!("unknown Cloudflare DNS operation")
        }
    }

    async fn invoke(
        &self,
        _operation: &str,
        _input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        bail!("Cloudflare DNS token access requires an authorized invocation context")
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation != "apply" || input != serde_json::json!({}) {
            bail!("unknown Cloudflare DNS operation")
        }
        self.state()?
            .operation_coordinator()
            .run_exclusive(async {
                let token = self.token(&context).await?;
                let applied = self.apply(&token).await?;
                Ok(serde_json::json!({"applied":applied,"zone":self.config.zone_name}))
            })
            .await
    }
}

#[cfg(test)]
mod tests {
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
        assert!(
            validate_owned_inventory(&[("invalid/key".into(), format!("{:032x}", 2))]).is_err()
        );
        assert!(validate_owned_inventory(&[("photos".into(), "../unexpected".into())]).is_err());
        assert!(validate_owned_inventory(&[("photos".into(), format!("{:032x}", 3))]).is_ok());
    }

    #[derive(Default)]
    struct FakeApi {
        created: Mutex<Vec<DnsRecord>>,
        updated: Mutex<Vec<String>>,
        deleted: Mutex<Vec<String>>,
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

        async fn update(
            &self,
            _: &str,
            _: &str,
            id: &str,
            owner: &str,
            _: &DnsRecord,
        ) -> Result<()> {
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
            Ok(self.0 && resource == "secret:dns.cloudflare/api-token" && action == "secret.use")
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

    #[test]
    fn zone_configuration_is_strict_and_records_cannot_escape_zone() {
        assert!(config().validate().is_ok());
        let mut invalid = config();
        invalid.zone_id = "../../etc/passwd".into();
        assert!(invalid.validate().is_err());
        let plugin = CloudflareDnsPlugin::with_api(
            config(),
            Arc::new(FakeSecrets {
                reads: Mutex::new(0),
            }),
            Arc::new(FakeApi::default()),
        )
        .unwrap();
        assert!(plugin.ensure_zone_record(&record("home")).is_ok());
        assert!(
            plugin
                .ensure_zone_record(&DnsRecord {
                    name: "example.test.attacker".into(),
                    ..record("home")
                })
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
}
