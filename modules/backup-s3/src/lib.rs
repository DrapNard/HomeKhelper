//! Optional S3-compatible backup destination.
//!
//! This module speaks the S3 REST API directly using path-style addressing and AWS Signature
//! Version 4. Credentials are resolved only from SecretStore at transfer time. The client follows
//! no redirects, verifies TLS certificates, applies request timeouts, uses bounded multipart
//! buffers, and refuses source symlinks. No S3 client/runtime is created unless this plugin is
//! explicitly registered and configured.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use homekhelper_backup_source::{AppVolumeSnapshotManager, BackupOperationGate, BackupSource};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::{Client, Method, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url as ParsedUrl;
use uuid::Uuid;
use zeroize::Zeroizing;

const PLANS_NAMESPACE: &str = "backup.s3.plans";
const SECRET_NAMESPACE: &str = "backup.s3";
const DEFAULT_MAX_TRANSFER_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_FILES: usize = 100_000;
const MAX_MANIFEST_BYTES: usize = 32 * 1024 * 1024;
const PART_SIZE: usize = 8 * 1024 * 1024;
const MAX_PARTS: u32 = 10_000;
const RESPONSE_LIMIT: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MANIFEST_NAME: &str = ".homekhelper-manifest.json";
const MAX_CA_CERTIFICATE_BYTES: usize = 1024 * 1024;
const RESTORE_STAGING_PREFIX: &str = ".homekhelper-s3-staging-";
const RESTORE_RECEIPT_SUFFIX: &str = ".owner.json";
const MAX_RESTORE_RECEIPT_BYTES: u64 = 16 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// A typed S3-compatible backup destination. `endpoint` must be an origin (scheme + authority),
/// not a URL containing credentials, a path, query, or fragment. SecretStore keys contain the
/// access key ID and secret access key; their values never enter this persisted plan.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct S3BackupPlan {
    pub id: String,
    pub name: String,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Portable object-key prefix, without a leading or trailing slash.
    pub prefix: String,
    pub access_key_secret_key: String,
    pub secret_key_secret_key: String,
    /// Plain HTTP is accepted only for an explicit loopback test/development endpoint.
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    pub enabled: bool,
    #[serde(default = "default_max_transfer_bytes")]
    pub max_transfer_bytes: u64,
    /// Keep this many completed versions after an upload. `None` disables remote deletion.
    #[serde(default)]
    pub keep_versions: Option<u32>,
}

fn default_max_transfer_bytes() -> u64 {
    DEFAULT_MAX_TRANSFER_BYTES
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct S3BackupVersion {
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct S3TransferReport {
    pub version: String,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Manifest {
    schema_version: u32,
    files: Vec<ManifestFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct ManifestFile {
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct S3RestoreStagingReceipt {
    schema_version: u32,
    staging_id: String,
    plan_id: String,
    version: String,
    destination: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct S3RestoreStagingSummary {
    staging_id: String,
    version: String,
    destination: String,
    state: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct S3RestoreStagingCleanup {
    id: String,
    staging_id: String,
    confirmation: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListedObject {
    key: String,
    last_modified_unix_nanos: Option<i128>,
}

#[derive(Clone)]
struct S3Endpoint {
    origin: String,
    host: String,
    region: String,
    bucket: String,
    prefix: String,
}

struct Credentials {
    access_key: Zeroizing<String>,
    secret_key: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
struct SourceFile {
    root: PathBuf,
    path: PathBuf,
    relative: String,
    size: u64,
    sha256: String,
}

pub struct BackupS3Plugin {
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    state: RwLock<Option<StateStore>>,
    secrets: Option<Arc<dyn SecretStore>>,
    client: Option<Arc<OnceLock<Client>>>,
    custom_ca_pem: Option<Vec<u8>>,
    snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>>,
    operation_gate: BackupOperationGate,
}

impl Default for BackupS3Plugin {
    fn default() -> Self {
        Self {
            source_root: PathBuf::from("data"),
            files_root: None,
            state: RwLock::new(None),
            secrets: None,
            client: None,
            custom_ca_pem: None,
            snapshot_manager: None,
            operation_gate: BackupOperationGate::default(),
        }
    }
}

impl BackupS3Plugin {
    /// Enable real S3-compatible transfers. TLS certificate validation remains enabled and
    /// redirects are disabled so signed credentials cannot be forwarded to another host. The
    /// HTTP client itself is built lazily on the first operation, avoiding idle connection-pool
    /// and TLS initialization cost.
    pub fn with_secret_store(
        source_root: impl Into<PathBuf>,
        secrets: Arc<dyn SecretStore>,
    ) -> Result<Self> {
        Self::with_secret_store_and_ca(source_root, secrets, None)
    }

    /// Enable real transfers with an optional administrator-provided PEM CA certificate.
    /// Existing public roots remain trusted; this only adds a root, never disables verification.
    /// The CA is read once when the plugin is constructed, while the HTTP client/TLS state is
    /// still initialized lazily on the first transfer.
    pub fn with_secret_store_and_ca(
        source_root: impl Into<PathBuf>,
        secrets: Arc<dyn SecretStore>,
        ca_certificate_path: Option<&Path>,
    ) -> Result<Self> {
        let custom_ca_pem = ca_certificate_path
            .map(|path| {
                let metadata = fs::metadata(path)
                    .with_context(|| format!("inspect S3 CA certificate at {}", path.display()))?;
                if !metadata.is_file()
                    || metadata.len() == 0
                    || metadata.len() > MAX_CA_CERTIFICATE_BYTES as u64
                {
                    bail!(
                        "S3 CA certificate must be a non-empty regular file no larger than one MiB"
                    )
                }
                let pem = fs::read(path)
                    .with_context(|| format!("read S3 CA certificate at {}", path.display()))?;
                validate_ca_certificate_pem(&pem)?;
                reqwest::Certificate::from_pem(&pem)
                    .context("S3 CA certificate must contain a valid PEM certificate")?;
                Ok(pem)
            })
            .transpose()?;
        Ok(Self {
            source_root: source_root.into(),
            files_root: None,
            state: RwLock::new(None),
            secrets: Some(secrets),
            client: Some(Arc::new(OnceLock::new())),
            custom_ca_pem,
            snapshot_manager: None,
            operation_gate: BackupOperationGate::default(),
        })
    }

    /// Expose the managed file-explorer root through the explicit `files/<path>` prefix.
    /// Unprefixed sources and restore destinations retain their existing data-root meaning.
    pub fn with_files_root(mut self, files_root: impl Into<PathBuf>) -> Self {
        self.files_root = Some(files_root.into());
        self
    }

    pub fn with_snapshot_manager(mut self, manager: Arc<dyn AppVolumeSnapshotManager>) -> Self {
        self.snapshot_manager = Some(manager);
        self
    }

    fn client(&self) -> Result<Client> {
        let client = self
            .client
            .as_ref()
            .context("S3 transfer client is unavailable")?;
        if let Some(client) = client.get() {
            return Ok(client.clone());
        }
        let mut builder = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(pem) = &self.custom_ca_pem {
            let certificate = reqwest::Certificate::from_pem(pem)
                .context("parse configured S3 CA certificate")?;
            builder = builder.add_root_certificate(certificate);
        }
        let built = builder.build().context("build S3 HTTPS client")?;
        match client.set(built.clone()) {
            Ok(()) => Ok(built),
            Err(_) => client
                .get()
                .cloned()
                .context("initialize S3 transfer client"),
        }
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("S3 backup state lock is poisoned"))?
            .clone()
            .context("S3 backup plugin is not initialized")
    }

    fn list(&self) -> Result<Vec<S3BackupPlan>> {
        let mut plans: Vec<S3BackupPlan> = self
            .store()?
            .list(PLANS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        plans.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(plans)
    }

    fn plan(&self, id: &str) -> Result<S3BackupPlan> {
        if !portable_identifier(id) {
            bail!("S3 backup plan id is invalid")
        }
        let store = self.store()?;
        let plan = store
            .get(PLANS_NAMESPACE, id)?
            .context("S3 backup plan does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
        self.ensure_plan_scope_is_unique(&plan)?;
        Ok(plan)
    }

    fn ensure_plan_scope_is_unique(&self, candidate: &S3BackupPlan) -> Result<()> {
        let candidate_endpoint = endpoint_from_plan(candidate)?;
        for (id, value) in self.store()?.list(PLANS_NAMESPACE)? {
            if id == candidate.id {
                continue;
            }
            let existing: S3BackupPlan = serde_json::from_str(&value)
                .with_context(|| format!("decode existing S3 backup plan {id}"))?;
            let existing_endpoint = endpoint_from_plan(&existing)
                .with_context(|| format!("validate existing S3 backup plan {id}"))?;
            if !same_s3_bucket(&candidate_endpoint, &existing_endpoint) {
                continue;
            }
            if s3_version_scopes_overlap(&candidate_endpoint.prefix, &existing_endpoint.prefix) {
                bail!(
                    "S3 destination prefix conflicts with existing plan {id}; each version namespace must be exclusive"
                )
            }
        }
        Ok(())
    }

    async fn credentials(&self, plan: &S3BackupPlan) -> Result<Credentials> {
        let secrets = self
            .secrets
            .as_ref()
            .context("S3 SecretStore access is unavailable")?;
        let access_key = secrets
            .get(SECRET_NAMESPACE, &plan.access_key_secret_key)
            .await?
            .context("S3 access key is not present in SecretStore")?;
        let secret_key = secrets
            .get(SECRET_NAMESPACE, &plan.secret_key_secret_key)
            .await?
            .context("S3 secret key is not present in SecretStore")?;
        if access_key.is_empty() || access_key.len() > 256 || !access_key.is_ascii() {
            bail!("S3 access key has an invalid size or encoding")
        }
        if secret_key.is_empty() || secret_key.len() > 4096 || !secret_key.is_ascii() {
            bail!("S3 secret key has an invalid size")
        }
        let access_key = String::from_utf8(access_key).context("S3 access key is not UTF-8")?;
        Ok(Credentials {
            access_key: Zeroizing::new(access_key),
            secret_key: Zeroizing::new(secret_key),
        })
    }

    async fn run(&self, id: &str, source: &str) -> Result<S3TransferReport> {
        let _operation = self.operation_gate.enter()?;
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        if !plan.enabled {
            bail!("S3 backup plan is disabled")
        }
        let prepared = BackupSource::prepare(
            source,
            &self.source_root,
            self.files_root.as_deref(),
            self.snapshot_manager.clone(),
        )
        .await?;
        let app_volume = matches!(prepared.source(), BackupSource::AppVolume(_));
        let prepared_path = prepared.path().to_path_buf();
        let source_root = self.source_root.clone();
        let files_root = self.files_root.clone();
        let operation = self
            .run_prepared(
                plan,
                source.to_owned(),
                prepared_path,
                app_volume,
                source_root,
                files_root,
            )
            .await;
        prepared.finish(operation).await
    }

    async fn run_prepared(
        &self,
        plan: S3BackupPlan,
        source: String,
        prepared_path: PathBuf,
        app_volume: bool,
        source_root: PathBuf,
        files_root: Option<PathBuf>,
    ) -> Result<S3TransferReport> {
        let max_bytes = plan.max_transfer_bytes;
        let inspected = tokio::task::spawn_blocking(move || {
            if app_volume {
                inspect_source_directory(&prepared_path, max_bytes)
            } else {
                inspect_source_with_files(&source_root, files_root.as_deref(), &source, max_bytes)
            }
        })
        .await
        .map_err(|_| anyhow!("S3 source inspection worker terminated unexpectedly"))
        .and_then(|result| result);
        let inspected = inspected?;
        let endpoint = endpoint_from_plan(&plan)?;
        let credentials = self.credentials(&plan).await?;
        let client = self.client()?;
        let version = Uuid::new_v4().simple().to_string();
        let root_prefix = version_prefix(&endpoint, &version);
        let mut total_bytes = 0u64;
        let mut attempted_objects = Vec::with_capacity(inspected.len() + 1);
        for file in &inspected {
            let key = format!("{root_prefix}/{}", file.relative);
            attempted_objects.push(key.clone());
            if let Err(upload_error) =
                upload_file(&client, &endpoint, &credentials, &key, file).await
            {
                return Err(with_cleanup_result(
                    upload_error,
                    cleanup_uploaded_objects(&client, &endpoint, &credentials, &attempted_objects)
                        .await,
                ));
            }
            if let Err(size_error) =
                verify_uploaded_object_size(&client, &endpoint, &credentials, &key, file.size).await
            {
                return Err(with_cleanup_result(
                    size_error,
                    cleanup_uploaded_objects(&client, &endpoint, &credentials, &attempted_objects)
                        .await,
                ));
            }
            total_bytes = total_bytes
                .checked_add(file.size)
                .context("S3 transfer size overflow")?;
        }
        let manifest = Manifest {
            schema_version: 1,
            files: inspected
                .iter()
                .map(|file| ManifestFile {
                    path: file.relative.clone(),
                    size: file.size,
                    sha256: file.sha256.clone(),
                })
                .collect(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(with_cleanup_result(
                anyhow!("S3 backup manifest exceeds its bounded size"),
                cleanup_uploaded_objects(&client, &endpoint, &credentials, &attempted_objects)
                    .await,
            ));
        }
        let manifest_key = format!("{root_prefix}/{MANIFEST_NAME}");
        attempted_objects.push(manifest_key.clone());
        if let Err(upload_error) = s3_request(
            &client,
            &endpoint,
            &credentials,
            Method::PUT,
            &manifest_key,
            &[],
            manifest_bytes,
            &[StatusCode::OK],
        )
        .await
        {
            return Err(with_cleanup_result(
                upload_error,
                cleanup_uploaded_objects(&client, &endpoint, &credentials, &attempted_objects)
                    .await,
            ));
        }
        if let Some(keep_versions) = plan.keep_versions
            && let Err(retention_error) =
                apply_retention(&client, &endpoint, &credentials, keep_versions).await
        {
            bail!(
                "S3 backup version {version} uploaded successfully, but retention failed: {retention_error:#}"
            )
        }
        Ok(S3TransferReport {
            version,
            files: inspected.len() as u64,
            bytes: total_bytes,
        })
    }

    async fn versions(&self, id: &str) -> Result<Vec<S3BackupVersion>> {
        let _operation = self.operation_gate.enter()?;
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        let endpoint = endpoint_from_plan(&plan)?;
        let credentials = self.credentials(&plan).await?;
        let client = self.client()?;
        let list_prefix = if endpoint.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", endpoint.prefix)
        };
        let mut token: Option<String> = None;
        let mut versions = std::collections::BTreeMap::new();
        for _ in 0..1000 {
            let mut query = vec![
                ("list-type".to_owned(), "2".to_owned()),
                ("prefix".to_owned(), list_prefix.clone()),
            ];
            if let Some(token) = &token {
                query.push(("continuation-token".to_owned(), token.clone()));
            }
            let response = s3_request(
                &client,
                &endpoint,
                &credentials,
                Method::GET,
                "",
                &query,
                Vec::new(),
                &[StatusCode::OK],
            )
            .await?;
            let xml = read_response_bounded(response, RESPONSE_LIMIT).await?;
            let (objects, truncated, next_token) = parse_list_objects(&xml)?;
            for object in objects {
                if let Some(version) = version_from_manifest_key(&endpoint, &object.key) {
                    versions
                        .entry(version)
                        .and_modify(|last_modified: &mut Option<i128>| {
                            if object.last_modified_unix_nanos > *last_modified {
                                *last_modified = object.last_modified_unix_nanos;
                            }
                        })
                        .or_insert(object.last_modified_unix_nanos);
                }
            }
            if !truncated {
                let versions = order_versions_by_modification(versions.into_iter().collect());
                return Ok(versions
                    .into_iter()
                    .map(|(version, _)| S3BackupVersion { version })
                    .collect());
            }
            token = Some(next_token.context("truncated S3 listing omitted continuation token")?);
        }
        bail!("S3 listing exceeded its pagination limit")
    }

    async fn verify(&self, id: &str, version: &str) -> Result<serde_json::Value> {
        let _operation = self.operation_gate.enter()?;
        if !valid_version(version) {
            bail!("S3 backup version id is invalid")
        }
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        let endpoint = endpoint_from_plan(&plan)?;
        let credentials = self.credentials(&plan).await?;
        let client = self.client()?;
        let root_prefix = version_prefix(&endpoint, version);
        let response = s3_request(
            &client,
            &endpoint,
            &credentials,
            Method::GET,
            &format!("{root_prefix}/{MANIFEST_NAME}"),
            &[],
            Vec::new(),
            &[StatusCode::OK],
        )
        .await?;
        let bytes = read_response_bounded(response, MAX_MANIFEST_BYTES).await?;
        let manifest: Manifest =
            serde_json::from_slice(&bytes).context("decode S3 backup manifest")?;
        validate_manifest(&manifest)?;
        let manifest_bytes = manifest.files.iter().try_fold(0u64, |total, file| {
            total
                .checked_add(file.size)
                .context("S3 manifest size overflow")
        })?;
        if manifest_bytes > plan.max_transfer_bytes {
            bail!("S3 backup manifest exceeds the configured verification limit")
        }
        let mut verified = 0u64;
        let mut bytes_checked = 0u64;
        for entry in &manifest.files {
            let key = format!("{root_prefix}/{}", entry.path);
            let response = s3_request(
                &client,
                &endpoint,
                &credentials,
                Method::GET,
                &key,
                &[],
                Vec::new(),
                &[StatusCode::OK],
            )
            .await?;
            let (size, digest) = hash_response(response, entry.size).await?;
            if size != entry.size || digest != entry.sha256 {
                bail!("S3 backup object failed manifest integrity verification")
            }
            verified += 1;
            bytes_checked = bytes_checked
                .checked_add(size)
                .context("verified S3 byte count overflow")?;
        }
        Ok(serde_json::json!({
            "version": version,
            "files_verified": verified,
            "bytes_verified": bytes_checked,
        }))
    }

    async fn restore(
        &self,
        id: &str,
        version: &str,
        destination: &str,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let _operation = self.operation_gate.enter()?;
        if !valid_version(version) {
            bail!("S3 backup version id is invalid")
        }
        let (root, destination_name) = resolve_restore_destination(
            &self.source_root,
            self.files_root.as_deref(),
            destination,
        )?;
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        let endpoint = endpoint_from_plan(&plan)?;
        let credentials = self.credentials(&plan).await?;
        let client = self.client()?;
        let version_root = version_prefix(&endpoint, version);
        let response = s3_request(
            &client,
            &endpoint,
            &credentials,
            Method::GET,
            &format!("{version_root}/{MANIFEST_NAME}"),
            &[],
            Vec::new(),
            &[StatusCode::OK],
        )
        .await?;
        let bytes = read_response_bounded(response, MAX_MANIFEST_BYTES).await?;
        let manifest: Manifest =
            serde_json::from_slice(&bytes).context("decode S3 backup manifest")?;
        validate_manifest(&manifest)?;
        let total = manifest.files.iter().try_fold(0u64, |sum, file| {
            sum.checked_add(file.size)
                .context("S3 restore size overflow")
        })?;
        if total > plan.max_transfer_bytes {
            bail!("S3 restore exceeds the configured transfer limit")
        }
        let acl_resources = restore_authorization_resources(destination, &manifest.files)?;
        for resource in &acl_resources {
            if !context.can(resource, "file.write").await? {
                bail!("S3 restore is not authorized for its destination, directories, and files")
            }
        }

        let target = root.join(&destination_name);
        if fs::symlink_metadata(&target).is_ok() {
            bail!("restore destination already exists; S3 restore never overwrites data")
        }
        let receipt = S3RestoreStagingReceipt {
            schema_version: 1,
            staging_id: Uuid::new_v4().simple().to_string(),
            plan_id: id.to_owned(),
            version: version.to_owned(),
            destination: destination.to_owned(),
        };
        let root_for_create = root.clone();
        let receipt_for_create = receipt.clone();
        let staging = tokio::task::spawn_blocking(move || {
            begin_restore_staging(&root_for_create, &receipt_for_create)
        })
        .await
        .map_err(|_| anyhow!("S3 staging directory worker terminated unexpectedly"))??;
        let result = async {
            for entry in &manifest.files {
                validate_object_key(&entry.path)?;
                let file_path = staging.join(&entry.path);
                let parent = file_path
                    .parent()
                    .context("resolve S3 restore staging parent")?;
                tokio::fs::create_dir_all(parent)
                    .await
                    .context("create S3 restore staging subdirectory")?;
                let response = s3_request(
                    &client,
                    &endpoint,
                    &credentials,
                    Method::GET,
                    &format!("{version_root}/{}", entry.path),
                    &[],
                    Vec::new(),
                    &[StatusCode::OK],
                )
                .await?;
                let (size, digest) = download_verified(response, &file_path, entry.size).await?;
                if size != entry.size || digest != entry.sha256 {
                    bail!("S3 restore object failed manifest integrity verification")
                }
            }
            revalidate_restore_resources(context, &acl_resources)
                .await
                .context("revalidate S3 restore authorization before publication")?;
            let staging_to_publish = staging.clone();
            let target_to_publish = target.clone();
            let parent_to_sync = root.clone();
            tokio::task::spawn_blocking(move || {
                sync_and_publish_restore(&staging_to_publish, &target_to_publish, &parent_to_sync)
            })
            .await
            .map_err(|_| anyhow!("S3 restore publish worker terminated unexpectedly"))??;
            Ok(serde_json::json!({
                "version": version,
                "destination": destination,
                "files_restored": manifest.files.len(),
                "bytes_restored": total,
            }))
        }
        .await;
        match result {
            Ok(value) => {
                let root = root.clone();
                let receipt = receipt.clone();
                tokio::task::spawn_blocking(move || finish_published_restore(&root, &receipt))
                    .await
                    .map_err(|_| {
                        anyhow!("S3 restore receipt cleanup worker terminated unexpectedly")
                    })?
                    .context("S3 restore was published, but its recovery receipt needs cleanup")?;
                Ok(value)
            }
            Err(operation) => {
                let root_for_cleanup = root.clone();
                let receipt_for_cleanup = receipt.clone();
                let cleanup = tokio::task::spawn_blocking(move || {
                    if validate_staging_directory(&root_for_cleanup, &receipt_for_cleanup.staging_id)?
                        .is_some()
                    {
                        discard_restore_staging_at(&root_for_cleanup, &receipt_for_cleanup)?;
                        Ok(())
                    } else {
                        // Publication may have completed before a later durability check failed.
                        // Keep the receipt so the UI can tell the administrator to inspect the
                        // destination instead of silently erasing evidence of an ambiguous result.
                        bail!("staging is absent; keep its recovery receipt and inspect the destination")
                    }
                })
                .await
                .map_err(|_| anyhow!("S3 restore cleanup worker terminated unexpectedly"))?;
                match cleanup {
                    Ok(()) => Err(operation),
                    Err(cleanup) => Err(operation).context(format!(
                        "S3 restore recovery record {} retained: {cleanup:#}",
                        receipt.staging_id
                    )),
                }
            }
        }
    }
}

async fn revalidate_restore_resources(
    context: &InvocationContext,
    resources: &[String],
) -> Result<()> {
    for resource in resources {
        if !context.revalidate(resource, "file.write").await? {
            bail!("S3 restore authorization was revoked before publication")
        }
    }
    Ok(())
}

#[derive(Default)]
struct RetentionVersion {
    last_modified_unix_nanos: Option<i128>,
    missing_timestamp: bool,
    object_keys: Vec<String>,
    has_manifest: bool,
}

async fn apply_retention(
    client: &Client,
    endpoint: &S3Endpoint,
    credentials: &Credentials,
    keep_versions: u32,
) -> Result<()> {
    if !(1..=10_000).contains(&keep_versions) {
        bail!("S3 retention count must be between 1 and 10000")
    }

    let list_prefix = if endpoint.prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", endpoint.prefix)
    };
    let mut token: Option<String> = None;
    let mut listing_complete = false;
    let mut versions = std::collections::BTreeMap::<String, RetentionVersion>::new();
    for _ in 0..1000 {
        let mut query = vec![
            ("list-type".to_owned(), "2".to_owned()),
            ("prefix".to_owned(), list_prefix.clone()),
        ];
        if let Some(token) = &token {
            query.push(("continuation-token".to_owned(), token.clone()));
        }
        let response = s3_request(
            client,
            endpoint,
            credentials,
            Method::GET,
            "",
            &query,
            Vec::new(),
            &[StatusCode::OK],
        )
        .await?;
        let xml = read_response_bounded(response, RESPONSE_LIMIT).await?;
        let (objects, truncated, next_token) = parse_list_objects(&xml)?;
        for object in objects {
            let Some((version, relative)) = retention_object_path(endpoint, &object.key)? else {
                continue;
            };
            let entry = versions.entry(version).or_default();
            entry.missing_timestamp |= object.last_modified_unix_nanos.is_none();
            if object.last_modified_unix_nanos > entry.last_modified_unix_nanos {
                entry.last_modified_unix_nanos = object.last_modified_unix_nanos;
            }
            entry.has_manifest |= relative == MANIFEST_NAME;
            entry.object_keys.push(object.key);
        }
        if !truncated {
            listing_complete = true;
            break;
        }
        token = Some(next_token.context("truncated S3 listing omitted continuation token")?);
    }
    if !listing_complete {
        bail!("S3 retention listing exceeded its pagination limit")
    }

    let mut completed = versions
        .into_iter()
        .filter(|(_, version)| version.has_manifest)
        .collect::<Vec<_>>();
    if completed.len() <= keep_versions as usize {
        return Ok(());
    }
    if completed
        .iter()
        .any(|(_, version)| version.missing_timestamp || version.last_modified_unix_nanos.is_none())
    {
        bail!("S3 retention requires valid LastModified timestamps for completed versions")
    }
    completed.sort_by(|left, right| {
        right
            .1
            .last_modified_unix_nanos
            .cmp(&left.1.last_modified_unix_nanos)
            .then_with(|| right.0.cmp(&left.0))
    });

    // Validate the entire deletion set before the first DELETE. Remove the manifest first so an
    // interrupted cleanup cannot leave a partially deleted version visible as restorable.
    let expired = completed
        .into_iter()
        .skip(keep_versions as usize)
        .collect::<Vec<_>>();
    for (_, version) in &expired {
        if !version
            .object_keys
            .iter()
            .any(|key| key.ends_with(MANIFEST_NAME))
        {
            bail!("S3 retention refused a version without its manifest")
        }
        for key in &version.object_keys {
            validate_object_key(key)?;
        }
    }
    for (_, version) in expired {
        let mut keys = version.object_keys;
        keys.sort_by_key(|key| !key.ends_with(MANIFEST_NAME));
        for key in keys {
            s3_request(
                client,
                endpoint,
                credentials,
                Method::DELETE,
                &key,
                &[],
                Vec::new(),
                &[StatusCode::NO_CONTENT, StatusCode::OK],
            )
            .await
            .with_context(|| format!("remove expired S3 backup object {key}"))?;
        }
    }
    Ok(())
}

fn retention_object_path<'a>(
    endpoint: &S3Endpoint,
    key: &'a str,
) -> Result<Option<(String, &'a str)>> {
    let scoped_key = if endpoint.prefix.is_empty() {
        key
    } else {
        let prefix = format!("{}/", endpoint.prefix);
        let Some(scoped_key) = key.strip_prefix(&prefix) else {
            return Ok(None);
        };
        scoped_key
    };
    let Some((version, relative)) = scoped_key.split_once('/') else {
        return Ok(None);
    };
    if !valid_version(version) {
        return Ok(None);
    }
    validate_object_key(relative)?;
    Ok(Some((version.to_owned(), relative)))
}

fn validate_ca_certificate_pem(pem: &[u8]) -> Result<()> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let pem = std::str::from_utf8(pem).context("S3 CA certificate must be UTF-8 PEM")?;
    let body = pem
        .trim()
        .strip_prefix(BEGIN)
        .and_then(|value| value.strip_suffix(END))
        .context("S3 CA certificate must contain exactly one PEM certificate")?;
    let encoded: String = body
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let der = STANDARD
        .decode(encoded)
        .context("S3 CA certificate PEM body is not valid base64")?;
    let (remaining, certificate) = x509_parser::parse_x509_certificate(&der)
        .map_err(|_| anyhow!("S3 CA certificate is not a valid X.509 certificate"))?;
    if !remaining.is_empty() {
        bail!("S3 CA certificate contains trailing DER data")
    }
    let constraints = certificate
        .basic_constraints()
        .context("S3 CA certificate has malformed basic constraints")?;
    if !constraints.is_some_and(|extension| extension.value.ca) {
        bail!("S3 trust certificate must have the CA basic constraint")
    }
    Ok(())
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_bucket(value: &str) -> bool {
    (3..=63).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.starts_with('-')
        && !value.ends_with('-')
        && !value.contains("..")
        && !value.parse::<std::net::IpAddr>().is_ok()
}

fn valid_region(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_secret_key(value: &str) -> bool {
    portable_identifier(value)
}

fn validate_object_prefix(prefix: &str) -> Result<()> {
    if prefix.len() > 512 || prefix.starts_with('/') || prefix.ends_with('/') {
        bail!("S3 object prefix must be a portable relative key prefix")
    }
    if !prefix.is_empty() {
        for part in prefix.split('/') {
            if part.is_empty()
                || part == "."
                || part == ".."
                || part.bytes().any(|b| b.is_ascii_control())
            {
                bail!("S3 object prefix contains an invalid component")
            }
        }
    }
    Ok(())
}

/// Validate a destination without DNS, networking, or SecretStore access.
pub fn validate_plan(plan: &S3BackupPlan) -> Result<()> {
    if !portable_identifier(&plan.id) {
        bail!("S3 backup plan id must be a portable identifier")
    }
    if plan.name.trim().is_empty() || plan.name.len() > 128 {
        bail!("S3 backup plan name must contain between 1 and 128 characters")
    }
    if !valid_bucket(&plan.bucket) || !valid_region(&plan.region) {
        bail!("S3 bucket or region is invalid")
    }
    if !valid_secret_key(&plan.access_key_secret_key)
        || !valid_secret_key(&plan.secret_key_secret_key)
    {
        bail!("S3 credentials must be opaque SecretStore keys")
    }
    if plan.access_key_secret_key == plan.secret_key_secret_key {
        bail!("S3 access key and secret key must use different SecretStore entries")
    }
    if !(1..=MAX_TRANSFER_BYTES).contains(&plan.max_transfer_bytes) {
        bail!("S3 transfer limit must be between 1 and {MAX_TRANSFER_BYTES} bytes")
    }
    if plan
        .keep_versions
        .is_some_and(|versions| !(1..=10_000).contains(&versions))
    {
        bail!("S3 retention count must be between 1 and 10000")
    }
    validate_object_prefix(&plan.prefix)?;
    let parsed = ParsedUrl::parse(&plan.endpoint).context("parse S3 endpoint")?;
    if !matches!(parsed.scheme(), "https" | "http")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        bail!("S3 endpoint must be an origin URL without userinfo, path, query, or fragment")
    }
    if parsed.scheme() == "http"
        && (!plan.allow_insecure_loopback
            || !parsed.host().is_some_and(|host| match host {
                url::Host::Ipv4(value) => value.is_loopback(),
                url::Host::Ipv6(value) => value.is_loopback(),
                url::Host::Domain(value) => value.eq_ignore_ascii_case("localhost"),
            }))
    {
        bail!(
            "S3 endpoints require HTTPS; HTTP is permitted only for explicitly enabled loopback testing"
        )
    }
    Ok(())
}

fn endpoint_from_plan(plan: &S3BackupPlan) -> Result<S3Endpoint> {
    validate_plan(plan)?;
    let url = ParsedUrl::parse(&plan.endpoint)?;
    Ok(S3Endpoint {
        origin: url.origin().ascii_serialization(),
        host: host_header(&url)?,
        region: plan.region.clone(),
        bucket: plan.bucket.clone(),
        prefix: plan.prefix.clone(),
    })
}

fn host_header(url: &ParsedUrl) -> Result<String> {
    let host = url.host_str().context("S3 endpoint host is missing")?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_ascii_lowercase()
    };
    Ok(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

fn validate_relative_source(value: &str) -> Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 512
        || path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("S3 source must be a portable managed-root-relative path")
    }
    Ok(())
}

#[cfg(test)]
fn inspect_source(root: &Path, relative: &str, max_bytes: u64) -> Result<Vec<SourceFile>> {
    inspect_source_with_files(root, None, relative, max_bytes)
}

fn inspect_source_with_files(
    data_root: &Path,
    files_root: Option<&Path>,
    relative: &str,
    max_bytes: u64,
) -> Result<Vec<SourceFile>> {
    validate_relative_source(relative)?;
    if relative == "files" || relative == "files/" {
        bail!("S3 source must name a folder below files/")
    }
    let (selected_root, relative) = if let Some(relative) = relative.strip_prefix("files/") {
        if !Path::new(relative)
            .components()
            .any(|component| matches!(component, Component::Normal(_)))
        {
            bail!("S3 source must name a folder below files/")
        }
        (
            files_root.context("managed file-explorer source root is unavailable")?,
            relative,
        )
    } else {
        (data_root, relative)
    };
    let root = fs::canonicalize(selected_root).context("resolve S3 managed source root")?;
    let source = root.join(relative);
    let metadata = fs::symlink_metadata(&source).context("inspect S3 backup source")?;
    if metadata.file_type().is_symlink() {
        bail!("S3 backup source symlinks are not allowed")
    }
    let source = fs::canonicalize(source).context("resolve S3 backup source")?;
    if !source.starts_with(&root) {
        bail!("S3 backup source escapes its managed root")
    }
    inspect_source_directory(&source, max_bytes)
}

fn inspect_source_directory(source: &Path, max_bytes: u64) -> Result<Vec<SourceFile>> {
    let metadata = fs::symlink_metadata(source).context("inspect S3 backup source")?;
    if metadata.file_type().is_symlink() {
        bail!("S3 backup source symlinks are not allowed")
    }
    let source = fs::canonicalize(source).context("resolve S3 backup source")?;
    if !source.is_dir() {
        bail!("S3 backup source must be a directory")
    }
    let mut files = Vec::new();
    let mut bytes = 0u64;
    inspect_directory(&source, &source, 0, &mut files, &mut bytes, max_bytes)?;
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    Ok(files)
}

fn inspect_directory(
    root: &Path,
    directory: &Path,
    depth: usize,
    files: &mut Vec<SourceFile>,
    total: &mut u64,
    max_bytes: u64,
) -> Result<()> {
    if depth > 128 {
        bail!("S3 source exceeds the maximum directory depth")
    }
    for entry in fs::read_dir(directory).context("read S3 backup directory")? {
        let entry = entry?;
        let path = entry.path();
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(RESTORE_STAGING_PREFIX))
        {
            bail!("S3 source contains an interrupted-restore staging entry")
        }
        let metadata = fs::symlink_metadata(&path).context("inspect S3 backup entry")?;
        if metadata.file_type().is_symlink() {
            bail!("S3 backup source contains a symlink")
        }
        if metadata.is_dir() {
            inspect_directory(root, &path, depth + 1, files, total, max_bytes)?;
            continue;
        }
        if !metadata.is_file() {
            bail!("S3 backup source contains a non-regular filesystem entry")
        }
        if files.len() >= MAX_FILES {
            bail!("S3 source exceeds the {MAX_FILES}-file limit")
        }
        let canonical = fs::canonicalize(&path)?;
        if !canonical.starts_with(root) {
            bail!("S3 backup entry escapes its source root")
        }
        let relative_path = path
            .strip_prefix(root)
            .context("resolve S3 relative path")?;
        let relative = relative_path
            .components()
            .map(|component| match component {
                Component::Normal(name) => name
                    .to_str()
                    .context("S3 source path is not UTF-8")
                    .map(str::to_owned),
                _ => bail!("S3 source contains an invalid path component"),
            })
            .collect::<Result<Vec<_>>>()?
            .join("/");
        validate_object_key(&relative)?;
        if relative == MANIFEST_NAME {
            bail!("S3 source uses the reserved HomeKhelper manifest filename")
        }
        let sha256 = hash_file(&path, root)?;
        *total = total
            .checked_add(metadata.len())
            .context("S3 source size overflow")?;
        if *total > max_bytes {
            bail!("S3 source exceeds its configured transfer limit")
        }
        files.push(SourceFile {
            root: root.to_path_buf(),
            path,
            relative,
            size: metadata.len(),
            sha256,
        });
    }
    Ok(())
}

fn hash_file(path: &Path, root: &Path) -> Result<String> {
    let mut file = open_regular_nofollow(path, root).context("open S3 source for hashing")?;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .context("read S3 source for hashing")?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}

fn open_regular_nofollow(path: &Path, root: &Path) -> Result<File> {
    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .context("open S3 source without following symlinks")?
        }
        #[cfg(not(unix))]
        {
            if fs::symlink_metadata(path)?.file_type().is_symlink() {
                bail!("S3 source symlinks are not allowed")
            }
            fs::OpenOptions::new()
                .read(true)
                .open(path)
                .context("open S3 source")?
        }
    };
    if !file.metadata()?.is_file() {
        bail!("S3 source entry is not a regular file")
    }
    let canonical = fs::canonicalize(path).context("verify S3 source path after opening")?;
    if !canonical.starts_with(root) {
        bail!("S3 source entry escaped its managed root")
    }
    Ok(file)
}

fn create_private_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(path)
            .context("create mode-0700 S3 restore staging directory")?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path).context("create S3 restore staging directory")?;
    }
    Ok(())
}

fn valid_staging_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn daemon_user_id() -> libc::uid_t {
    // SAFETY: geteuid reads the current process credentials and takes no pointers or handles.
    unsafe { libc::geteuid() }
}

fn staging_names(staging_id: &str) -> Result<(String, String)> {
    if !valid_staging_id(staging_id) {
        bail!("S3 restore staging id is invalid")
    }
    let staging = format!("{RESTORE_STAGING_PREFIX}{staging_id}");
    let receipt = format!("{staging}{RESTORE_RECEIPT_SUFFIX}");
    Ok((staging, receipt))
}

fn validate_staging_receipt(receipt: &S3RestoreStagingReceipt) -> Result<()> {
    if receipt.schema_version != 1
        || !valid_staging_id(&receipt.staging_id)
        || !portable_identifier(&receipt.plan_id)
        || !valid_version(&receipt.version)
    {
        bail!("S3 restore staging receipt contains invalid identity data")
    }
    let destination = receipt
        .destination
        .strip_prefix("files/")
        .unwrap_or(&receipt.destination);
    validate_restore_name(destination)
}

fn staging_receipt_path(root: &Path, staging_id: &str) -> Result<PathBuf> {
    let (_, receipt) = staging_names(staging_id)?;
    Ok(root.join(receipt))
}

fn write_staging_receipt(root: &Path, receipt: &S3RestoreStagingReceipt) -> Result<()> {
    validate_staging_receipt(receipt)?;
    let path = staging_receipt_path(root, &receipt.staging_id)?;
    let bytes = serde_json::to_vec(receipt)?;
    if bytes.len() as u64 > MAX_RESTORE_RECEIPT_BYTES {
        bail!("S3 restore staging receipt exceeds its size limit")
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = options
        .open(&path)
        .context("create S3 restore staging ownership receipt")?;
    file.write_all(&bytes)?;
    file.sync_all().context("synchronize S3 staging receipt")?;
    sync_s3_restore_entry(root).context("synchronize S3 staging receipt directory")
}

fn read_staging_receipt(root: &Path, staging_id: &str) -> Result<S3RestoreStagingReceipt> {
    let path = staging_receipt_path(root, staging_id)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options
        .open(&path)
        .context("open S3 restore staging ownership receipt")?;
    let metadata = file
        .metadata()
        .context("inspect S3 restore staging ownership receipt")?;
    if !metadata.is_file()
        || metadata.len() > MAX_RESTORE_RECEIPT_BYTES
        || metadata.nlink() != 1
        || metadata.uid() != daemon_user_id()
        || metadata.mode() & 0o077 != 0
    {
        bail!("S3 restore staging ownership receipt is not a private daemon-owned regular file")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_RESTORE_RECEIPT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RESTORE_RECEIPT_BYTES {
        bail!("S3 restore staging ownership receipt exceeds its size limit")
    }
    let receipt: S3RestoreStagingReceipt =
        serde_json::from_slice(&bytes).context("decode S3 restore staging ownership receipt")?;
    validate_staging_receipt(&receipt)?;
    if receipt.staging_id != staging_id {
        bail!("S3 restore staging receipt id does not match its filename")
    }
    Ok(receipt)
}

fn staging_directory(root: &Path, staging_id: &str) -> Result<PathBuf> {
    let (staging, _) = staging_names(staging_id)?;
    Ok(root.join(staging))
}

fn existing_restore_root(root: &Path) -> Result<Option<PathBuf>> {
    match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("managed S3 restore root is not a real directory")
        }
        Ok(_) => Ok(Some(
            fs::canonicalize(root).context("resolve managed S3 restore root")?,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect managed S3 restore root"),
    }
}

fn validate_staging_directory(root: &Path, staging_id: &str) -> Result<Option<PathBuf>> {
    let canonical_root = fs::canonicalize(root).context("resolve S3 staging root")?;
    let path = staging_directory(&canonical_root, staging_id)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink()
                || !metadata.is_dir()
                || metadata.uid() != daemon_user_id()
                || metadata.mode() & 0o077 != 0
            {
                bail!("owned S3 restore staging path is not a private daemon-owned real directory")
            }
            let canonical = fs::canonicalize(&path)?;
            if canonical != path || canonical.parent() != Some(canonical_root.as_path()) {
                bail!("owned S3 restore staging directory escaped its managed root")
            }
            Ok(Some(canonical))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("inspect S3 restore staging directory"),
    }
}

fn begin_restore_staging(root: &Path, receipt: &S3RestoreStagingReceipt) -> Result<PathBuf> {
    let root = fs::canonicalize(root).context("resolve managed S3 restore root")?;
    write_staging_receipt(&root, receipt)?;
    let staging = staging_directory(&root, &receipt.staging_id)?;
    if let Err(error) = create_private_directory(&staging) {
        let _ = fs::remove_file(staging_receipt_path(&root, &receipt.staging_id)?);
        return Err(error);
    }
    sync_s3_restore_entry(&root).context("synchronize new S3 restore staging directory")?;
    Ok(staging)
}

fn discard_restore_staging_at(root: &Path, receipt: &S3RestoreStagingReceipt) -> Result<bool> {
    validate_staging_receipt(receipt)?;
    let registered = read_staging_receipt(root, &receipt.staging_id)?;
    if registered != *receipt {
        bail!("S3 restore staging receipt changed before cleanup")
    }
    if let Some(staging) = validate_staging_directory(root, &receipt.staging_id)? {
        fs::remove_dir_all(&staging).context("remove owned S3 restore staging directory")?;
        sync_s3_restore_entry(root).context("synchronize removed S3 restore staging directory")?;
    }
    fs::remove_file(staging_receipt_path(root, &receipt.staging_id)?)
        .context("remove S3 restore staging receipt")?;
    sync_s3_restore_entry(root).context("synchronize removed S3 staging receipt")?;
    Ok(true)
}

fn finish_published_restore(root: &Path, receipt: &S3RestoreStagingReceipt) -> Result<()> {
    let registered = read_staging_receipt(root, &receipt.staging_id)?;
    if registered != *receipt {
        bail!("S3 restore staging receipt changed before publication cleanup")
    }
    if validate_staging_directory(root, &receipt.staging_id)?.is_some() {
        bail!("S3 restore staging directory still exists after publication")
    }
    fs::remove_file(staging_receipt_path(root, &receipt.staging_id)?)
        .context("remove completed S3 restore receipt")?;
    sync_s3_restore_entry(root).context("synchronize completed S3 restore receipt removal")
}

fn list_restore_staging(
    data_root: &Path,
    files_root: Option<&Path>,
    plan_id: &str,
) -> Result<Vec<S3RestoreStagingSummary>> {
    if !portable_identifier(plan_id) {
        bail!("S3 backup plan id is invalid")
    }
    let mut roots = existing_restore_root(data_root)?
        .into_iter()
        .collect::<Vec<_>>();
    if let Some(files_root) = files_root
        && let Some(files_root) = existing_restore_root(files_root)?
        && !roots.contains(&files_root)
    {
        roots.push(files_root);
    }
    let mut summaries = Vec::new();
    for root in roots {
        for entry in fs::read_dir(&root).context("list S3 restore staging receipts")? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(staging_id) = name
                .strip_prefix(RESTORE_STAGING_PREFIX)
                .and_then(|name| name.strip_suffix(RESTORE_RECEIPT_SUFFIX))
            else {
                continue;
            };
            let receipt = read_staging_receipt(&root, staging_id)?;
            if receipt.plan_id != plan_id {
                continue;
            }
            let present = validate_staging_directory(&root, staging_id)?.is_some();
            summaries.push(S3RestoreStagingSummary {
                staging_id: staging_id.to_owned(),
                version: receipt.version,
                destination: receipt.destination,
                state: if present { "staged" } else { "missing" }.into(),
            });
        }
    }
    summaries.sort_by(|left, right| left.staging_id.cmp(&right.staging_id));
    Ok(summaries)
}

fn discard_restore_staging(
    data_root: &Path,
    files_root: Option<&Path>,
    plan_id: &str,
    staging_id: &str,
    confirmation: &str,
) -> Result<bool> {
    if !portable_identifier(plan_id) || !valid_staging_id(staging_id) {
        bail!("S3 backup plan or staging id is invalid")
    }
    if confirmation != format!("DISCARD S3 RESTORE STAGING {staging_id}") {
        bail!("S3 restore staging discard confirmation does not match")
    }
    let mut roots = existing_restore_root(data_root)?
        .into_iter()
        .collect::<Vec<_>>();
    if let Some(files_root) = files_root
        && let Some(files_root) = existing_restore_root(files_root)?
        && !roots.contains(&files_root)
    {
        roots.push(files_root);
    }
    let mut found = None;
    for root in roots {
        let path = staging_receipt_path(&root, staging_id)?;
        match fs::symlink_metadata(&path) {
            Ok(_) if found.is_some() => bail!("duplicate S3 restore staging receipts were found"),
            Ok(_) => found = Some(root),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect S3 restore staging receipt"),
        }
    }
    let root = found.context("S3 restore staging record was not found")?;
    let receipt = read_staging_receipt(&root, staging_id)?;
    if receipt.plan_id != plan_id {
        bail!("S3 restore staging record belongs to another plan")
    }
    discard_restore_staging_at(&root, &receipt)
}

/// Atomically publish a verified restore only if the destination is absent. Unsupported
/// platforms fail closed; ordinary rename is intentionally not used because it may replace an
/// empty directory created in the check/rename race window.
fn publish_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let source = CString::new(source.as_os_str().as_bytes())
            .context("S3 restore staging path contains a NUL byte")?;
        let destination = CString::new(destination.as_os_str().as_bytes())
            .context("S3 restore destination contains a NUL byte")?;
        #[cfg(target_os = "linux")]
        let result = {
            // SAFETY: both CStrings are NUL-terminated and live for this call; AT_FDCWD resolves
            // the exact absolute paths supplied by the managed-root restore workflow. The kernel
            // performs the no-replace check and rename atomically.
            unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    libc::AT_FDCWD,
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        };
        #[cfg(target_os = "macos")]
        let result = {
            // SAFETY: both CStrings are NUL-terminated and live for this call; renamex_np with
            // RENAME_EXCL atomically refuses to replace any existing destination.
            unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) }
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = {
            let _ = (source, destination);
            bail!("atomic no-replace restore publication is unsupported on this platform")
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("atomically publish S3 restore without replacement");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (source, destination);
        bail!("atomic no-replace restore publication is unsupported on this platform")
    }
}

fn sync_and_publish_restore(source: &Path, destination: &Path, parent: &Path) -> Result<()> {
    sync_and_publish_restore_with(source, destination, parent, &mut sync_s3_restore_entry)
}

fn sync_s3_restore_entry(entry: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(entry)
        .with_context(|| format!("inspect S3 restore entry {}", entry.display()))?;
    if metadata.is_dir() {
        #[cfg(unix)]
        File::open(entry)
            .with_context(|| {
                format!(
                    "open S3 restore directory {} for synchronization",
                    entry.display()
                )
            })?
            .sync_all()
            .with_context(|| format!("synchronize S3 restore directory {}", entry.display()))?;
        #[cfg(not(unix))]
        let _ = entry;
        return Ok(());
    }
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("S3 restore entry is not a regular file or directory")
    }
    File::open(entry)
        .with_context(|| {
            format!(
                "open S3 restore file {} for synchronization",
                entry.display()
            )
        })?
        .sync_all()
        .with_context(|| format!("synchronize S3 restore file {}", entry.display()))
}

fn sync_and_publish_restore_with(
    source: &Path,
    destination: &Path,
    parent: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    sync_restore_tree_with(source, sync_entry)?;
    publish_no_replace(source, destination)?;
    sync_entry(parent)
        .context("S3 restore was published, but its parent directory could not be synchronized")
}

fn sync_restore_tree_with(
    path: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).context("inspect S3 restore tree for synchronization")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("S3 restore synchronization root is not a real directory")
    }
    for entry in fs::read_dir(path).context("read S3 restore tree for synchronization")? {
        let entry = entry.context("read S3 restore tree entry")?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child).context("inspect S3 restore entry")?;
        if metadata.file_type().is_symlink() {
            bail!("S3 restore synchronization tree contains a symbolic link")
        }
        if metadata.is_dir() {
            sync_restore_tree_with(&child, sync_entry)?;
        } else if metadata.is_file() {
            sync_entry(&child)?;
        } else {
            bail!("S3 restore synchronization tree contains an unsupported entry")
        }
    }
    sync_entry(path).with_context(|| format!("synchronize S3 restore directory {}", path.display()))
}

fn validate_object_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 1024 || key.starts_with('/') {
        bail!("S3 object key is empty, absolute, or too long")
    }
    for component in key.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.bytes().any(|b| b.is_ascii_control())
        {
            bail!("S3 object key contains an unsafe path component")
        }
    }
    Ok(())
}

fn version_prefix(endpoint: &S3Endpoint, version: &str) -> String {
    if endpoint.prefix.is_empty() {
        version.to_owned()
    } else {
        format!("{}/{version}", endpoint.prefix)
    }
}

fn same_s3_bucket(left: &S3Endpoint, right: &S3Endpoint) -> bool {
    left.origin == right.origin && left.bucket == right.bucket
}

/// A plan owns objects at `<prefix>/<version>/...`. A second plan whose configured prefix falls
/// beneath one of those version roots would be included in the first plan's retention scan and
/// deleted together with it. Exact-prefix reuse also mixes version listings and credentials.
fn s3_version_scopes_overlap(left: &str, right: &str) -> bool {
    left == right || prefix_is_inside_version(left, right) || prefix_is_inside_version(right, left)
}

fn prefix_is_inside_version(parent: &str, child: &str) -> bool {
    let relative = if parent.is_empty() {
        child
    } else if let Some(relative) = child
        .strip_prefix(parent)
        .and_then(|suffix| suffix.strip_prefix('/'))
    {
        relative
    } else {
        return false;
    };
    relative.split('/').next().is_some_and(valid_version)
}

fn valid_version(version: &str) -> bool {
    version.len() == 32 && version.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_restore_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("S3 restore destination must be a single safe directory name")
    }
    Ok(())
}

fn resolve_restore_destination(
    data_root: &Path,
    files_root: Option<&Path>,
    destination: &str,
) -> Result<(PathBuf, String)> {
    if destination == "files" || destination == "files/" {
        bail!("S3 restore destination must name a folder below files/")
    }
    let (root, name) = if let Some(name) = destination.strip_prefix("files/") {
        (
            files_root.context("managed file-explorer restore root is unavailable")?,
            name,
        )
    } else {
        (data_root, destination)
    };
    validate_restore_name(name)?;
    Ok((
        fs::canonicalize(root).context("resolve managed restore root")?,
        name.to_owned(),
    ))
}

/// Convert a validated restore destination and manifest into the exact managed-file ACL checks
/// needed before S3 payload bytes are downloaded or a destination is created.
fn restore_authorization_resources(
    destination: &str,
    files: &[ManifestFile],
) -> Result<Vec<String>> {
    let relative_destination = destination.strip_prefix("files/").unwrap_or(destination);
    validate_restore_name(relative_destination)?;
    let destination_resource = format!("file:/{relative_destination}");
    let mut descendants = Vec::with_capacity(files.len() * 2);
    for file in files {
        validate_object_key(&file.path)?;
        let mut resource = destination_resource.clone();
        for component in file.path.split('/') {
            resource.push('/');
            resource.push_str(component);
            // Restoring creates every parent directory as well as the file. Check each path so
            // an explicit deny on a nested directory cannot be bypassed by an allowed descendant.
            descendants.push(resource.clone());
        }
    }
    descendants.sort();
    descendants.dedup();
    let mut resources = Vec::with_capacity(descendants.len() + 1);
    resources.push(destination_resource);
    resources.extend(descendants);
    Ok(resources)
}

fn version_from_manifest_key(endpoint: &S3Endpoint, key: &str) -> Option<String> {
    let prefix = if endpoint.prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", endpoint.prefix)
    };
    let rest = key.strip_prefix(&prefix)?;
    let (version, tail) = rest.split_once('/')?;
    (tail == MANIFEST_NAME && valid_version(version)).then(|| version.to_owned())
}

async fn upload_file(
    client: &Client,
    endpoint: &S3Endpoint,
    credentials: &Credentials,
    key: &str,
    source: &SourceFile,
) -> Result<()> {
    if source.size == 0 {
        let path = source.path.clone();
        let root = source.root.clone();
        let sha256 = tokio::task::spawn_blocking(move || hash_file(&path, &root))
            .await
            .map_err(|_| anyhow!("S3 source verification worker terminated unexpectedly"))??;
        if sha256 != source.sha256 {
            bail!("S3 source changed after inspection")
        }
        let response = s3_request(
            client,
            endpoint,
            credentials,
            Method::PUT,
            key,
            &[],
            Vec::new(),
            &[StatusCode::OK],
        )
        .await?;
        let _ = response;
        return Ok(());
    }
    if source.size <= PART_SIZE as u64 {
        let path = source.path.clone();
        let root = source.root.clone();
        let expected_size = source.size;
        let expected_hash = source.sha256.clone();
        let mut file = tokio::fs::File::from_std(
            tokio::task::spawn_blocking(move || open_regular_nofollow(&path, &root))
                .await
                .map_err(|_| anyhow!("S3 source open worker terminated unexpectedly"))??,
        );
        let mut payload = Vec::with_capacity(expected_size as usize);
        file.read_to_end(&mut payload)
            .await
            .context("read bounded S3 object")?;
        if payload.len() as u64 != expected_size
            || hex::encode(Sha256::digest(&payload)) != expected_hash
        {
            bail!("S3 source changed after inspection")
        }
        let response = s3_request(
            client,
            endpoint,
            credentials,
            Method::PUT,
            key,
            &[],
            payload,
            &[StatusCode::OK],
        )
        .await?;
        let _ = response;
        return Ok(());
    }
    if source.size.div_ceil(PART_SIZE as u64) > MAX_PARTS as u64 {
        bail!("S3 source file exceeds the multipart part limit")
    }
    let initiate = s3_request(
        client,
        endpoint,
        credentials,
        Method::POST,
        key,
        &[("uploads".to_owned(), String::new())],
        Vec::new(),
        &[StatusCode::OK],
    )
    .await?;
    let xml = read_response_bounded(initiate, RESPONSE_LIMIT).await?;
    let upload_id = parse_upload_id(&xml)?;
    let upload_result = upload_parts(client, endpoint, credentials, key, source, &upload_id).await;
    let parts = match upload_result {
        Ok(parts) => parts,
        Err(error) => {
            let _ = s3_request(
                client,
                endpoint,
                credentials,
                Method::DELETE,
                key,
                &[("uploadId".to_owned(), upload_id)],
                Vec::new(),
                &[StatusCode::NO_CONTENT, StatusCode::OK],
            )
            .await;
            return Err(error);
        }
    };
    let mut complete = String::from("<CompleteMultipartUpload>");
    for (index, etag) in parts.iter().enumerate() {
        complete.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
            index + 1,
            xml_escape(etag)?
        ));
    }
    complete.push_str("</CompleteMultipartUpload>");
    let completion_result = async {
        let response = s3_request(
            client,
            endpoint,
            credentials,
            Method::POST,
            key,
            &[("uploadId".to_owned(), upload_id.clone())],
            complete.into_bytes(),
            &[StatusCode::OK],
        )
        .await?;
        let response_body = read_response_bounded(response, RESPONSE_LIMIT).await?;
        validate_multipart_completion(&response_body)
    }
    .await;
    if let Err(completion_error) = completion_result {
        let abort_result = s3_request(
            client,
            endpoint,
            credentials,
            Method::DELETE,
            key,
            &[("uploadId".to_owned(), upload_id)],
            Vec::new(),
            &[StatusCode::NO_CONTENT, StatusCode::OK],
        )
        .await
        .map(|response| response.status());
        return Err(match abort_result {
            Ok(_) => completion_error,
            Err(abort_error) => anyhow!(
                "S3 multipart completion failed: {completion_error:#}; abort also failed: {abort_error:#}"
            ),
        });
    }
    Ok(())
}

async fn verify_uploaded_object_size(
    client: &Client,
    endpoint: &S3Endpoint,
    credentials: &Credentials,
    key: &str,
    expected_size: u64,
) -> Result<()> {
    let response = s3_request(
        client,
        endpoint,
        credentials,
        Method::HEAD,
        key,
        &[],
        Vec::new(),
        &[StatusCode::OK],
    )
    .await?;
    let actual_size = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .context("S3 upload confirmation omitted the object size")?
        .to_str()
        .context("S3 upload confirmation returned an invalid object size")?
        .parse::<u64>()
        .context("S3 upload confirmation returned an invalid object size")?;
    if actual_size != expected_size {
        bail!("S3 uploaded object size mismatch: expected {expected_size}, got {actual_size}")
    }
    Ok(())
}

async fn cleanup_uploaded_objects(
    client: &Client,
    endpoint: &S3Endpoint,
    credentials: &Credentials,
    keys: &[String],
) -> Result<()> {
    let mut failures = Vec::new();
    for key in keys {
        let result = async {
            let response = s3_request(
                client,
                endpoint,
                credentials,
                Method::DELETE,
                key,
                &[],
                Vec::new(),
                &[StatusCode::NO_CONTENT, StatusCode::OK],
            )
            .await?;
            let _ = read_response_bounded(response, RESPONSE_LIMIT).await?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            failures.push(format!("{key}: {error:#}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!(
            "could not remove {} incomplete S3 backup object(s): {}",
            failures.len(),
            failures.join("; ")
        )
    }
}

fn with_cleanup_result(upload_error: anyhow::Error, cleanup_result: Result<()>) -> anyhow::Error {
    match cleanup_result {
        Ok(()) => upload_error,
        Err(cleanup_error) => {
            anyhow!("S3 backup failed: {upload_error:#}; cleanup also failed: {cleanup_error:#}")
        }
    }
}

async fn upload_parts(
    client: &Client,
    endpoint: &S3Endpoint,
    credentials: &Credentials,
    key: &str,
    source: &SourceFile,
    upload_id: &str,
) -> Result<Vec<String>> {
    let estimated = source.size.div_ceil(PART_SIZE as u64);
    if estimated > MAX_PARTS as u64 {
        bail!("S3 source file exceeds the multipart part limit")
    }
    let path = source.path.clone();
    let root = source.root.clone();
    let file = tokio::task::spawn_blocking(move || open_regular_nofollow(&path, &root))
        .await
        .map_err(|_| anyhow!("S3 source open worker terminated unexpectedly"))??;
    let mut file = tokio::fs::File::from_std(file);
    let mut hasher = Sha256::new();
    let mut transferred = 0u64;
    let mut number = 1u32;
    let mut etags = Vec::with_capacity(estimated as usize);
    loop {
        let mut part = vec![0u8; PART_SIZE];
        let mut filled = 0;
        while filled < part.len() {
            let read = file
                .read(&mut part[filled..])
                .await
                .context("read S3 multipart source")?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            break;
        }
        part.truncate(filled);
        hasher.update(&part);
        transferred = transferred
            .checked_add(filled as u64)
            .context("S3 transfer byte count overflow")?;
        if transferred > source.size || number > MAX_PARTS {
            bail!("S3 source changed size during upload or exceeded the multipart part limit")
        }
        let response = s3_request(
            client,
            endpoint,
            credentials,
            Method::PUT,
            key,
            &[
                ("partNumber".to_owned(), number.to_string()),
                ("uploadId".to_owned(), upload_id.to_owned()),
            ],
            part,
            &[StatusCode::OK],
        )
        .await?;
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .context("S3 multipart response omitted ETag")?;
        if etag.is_empty() || etag.len() > 256 || etag.bytes().any(|byte| byte.is_ascii_control()) {
            bail!("S3 multipart response contained an invalid ETag")
        }
        etags.push(etag.to_owned());
        number += 1;
    }
    let digest = hex::encode(hasher.finalize());
    if transferred != source.size || digest != source.sha256 {
        bail!("S3 source changed while it was being uploaded")
    }
    Ok(etags)
}

// S3 request inputs stay explicit here so each operation signs exactly the same method, path,
// query and body that Reqwest transmits.
#[allow(clippy::too_many_arguments)]
async fn s3_request(
    client: &Client,
    endpoint: &S3Endpoint,
    credentials: &Credentials,
    method: Method,
    object_key: &str,
    query: &[(String, String)],
    payload: Vec<u8>,
    accepted: &[StatusCode],
) -> Result<Response> {
    if !object_key.is_empty() {
        validate_object_key(object_key)?;
    }
    let uri = canonical_uri(&endpoint.bucket, object_key);
    let canonical_query = canonical_query(query);
    let url = if canonical_query.is_empty() {
        format!("{}{uri}", endpoint.origin)
    } else {
        format!("{}{uri}?{canonical_query}", endpoint.origin)
    };
    let payload_hash = hex::encode(Sha256::digest(&payload));
    let (amz_date, date) = aws_dates(SystemTime::now())?;
    let authorization = sign_request(
        &method,
        &uri,
        &canonical_query,
        &endpoint.host,
        &amz_date,
        &date,
        &endpoint.region,
        &credentials.access_key,
        &credentials.secret_key,
        &payload_hash,
    )?;
    let response = client
        .request(method, &url)
        .header(header::HOST, &endpoint.host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header(header::AUTHORIZATION, authorization)
        .body(payload)
        .send()
        .await
        .context("send S3-compatible request")?;
    if !accepted.contains(&response.status()) {
        let status = response.status();
        // Do not include service response bodies: some compatible servers echo request metadata.
        bail!("S3-compatible service returned HTTP {status}")
    }
    Ok(response)
}

fn canonical_uri(bucket: &str, key: &str) -> String {
    if key.is_empty() {
        format!("/{}", aws_encode(bucket.as_bytes(), false))
    } else {
        format!(
            "/{}/{}",
            aws_encode(bucket.as_bytes(), false),
            aws_encode(key.as_bytes(), true)
        )
    }
}

fn canonical_query(query: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(key, value)| {
            (
                aws_encode(key.as_bytes(), false),
                aws_encode(value.as_bytes(), false),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn aws_encode(bytes: &[u8], allow_slash: bool) -> String {
    let mut encoded = String::with_capacity(bytes.len());
    for byte in bytes {
        if byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'_' | b'.' | b'~')
            || (allow_slash && *byte == b'/')
        {
            encoded.push(*byte as char);
        } else {
            encoded.push('%');
            encoded.push(
                char::from_digit((byte >> 4) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            encoded.push(
                char::from_digit((byte & 0xf) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
        }
    }
    encoded
}

fn aws_dates(now: SystemTime) -> Result<(String, String)> {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?
        .as_secs();
    let timestamp = OffsetDateTime::from_unix_timestamp(i64::try_from(seconds)?)?;
    let format =
        format_description::parse_borrowed::<2>("[year][month][day]T[hour][minute][second]Z")?;
    let full = timestamp.format(&format)?;
    Ok((full.clone(), full[..8].to_owned()))
}

#[allow(clippy::too_many_arguments)]
fn sign_request(
    method: &Method,
    uri: &str,
    query: &str,
    host: &str,
    amz_date: &str,
    date: &str,
    region: &str,
    access_key: &str,
    secret_key: &[u8],
    payload_hash: &str,
) -> Result<String> {
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let canonical_request = format!(
        "{}\n{uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method.as_str()
    );
    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let mut initial_key = Zeroizing::new(Vec::with_capacity(4 + secret_key.len()));
    initial_key.extend_from_slice(b"AWS4");
    initial_key.extend_from_slice(secret_key);
    let date_key = Zeroizing::new(hmac_sha256(&initial_key, date.as_bytes())?);
    let region_key = Zeroizing::new(hmac_sha256(&date_key, region.as_bytes())?);
    let service_key = Zeroizing::new(hmac_sha256(&region_key, b"s3")?);
    let signing_key = Zeroizing::new(hmac_sha256(&service_key, b"aws4_request")?);
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    ))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| anyhow!("initialize SigV4 HMAC"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

async fn read_response_bounded(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    while let Some(chunk) = response.chunk().await.context("read S3 response")? {
        if output.len().saturating_add(chunk.len()) > limit {
            bail!("S3 response exceeded its bounded size")
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output)
}

async fn hash_response(mut response: Response, max_bytes: u64) -> Result<(u64, String)> {
    let mut size = 0u64;
    let mut digest = Sha256::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("read S3 object for verification")?
    {
        size = size
            .checked_add(chunk.len() as u64)
            .context("S3 object size overflow")?;
        if size > max_bytes {
            bail!("S3 object exceeded its manifest size")
        }
        digest.update(&chunk);
    }
    Ok((size, hex::encode(digest.finalize())))
}

async fn download_verified(
    mut response: Response,
    destination: &Path,
    expected_size: u64,
) -> Result<(u64, String)> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(destination)
        .await
        .context("create mode-0600 S3 restore staging file")?;
    let mut digest = Sha256::new();
    let mut size = 0u64;
    while let Some(chunk) = response
        .chunk()
        .await
        .context("download S3 backup object")?
    {
        size = size
            .checked_add(chunk.len() as u64)
            .context("S3 restore size overflow")?;
        if size > expected_size {
            bail!("S3 backup object exceeds its manifest size")
        }
        digest.update(&chunk);
        file.write_all(&chunk)
            .await
            .context("write S3 restore staging file")?;
    }
    file.flush()
        .await
        .context("flush S3 restore staging file")?;
    file.sync_all()
        .await
        .context("sync S3 restore staging file")?;
    Ok((size, hex::encode(digest.finalize())))
}

fn parse_xml_value(xml: &[u8], wanted: &[u8]) -> Result<String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut in_value = false;
    let mut value = String::new();
    loop {
        match reader
            .read_event_into(&mut buffer)
            .context("parse S3 XML response")?
        {
            Event::Start(element) if element.name().as_ref() == std::str::from_utf8(wanted)? => {
                in_value = true;
                value.clear();
            }
            Event::Text(text) if in_value => value.push_str(&text.xml10_content()),
            Event::GeneralRef(reference) if in_value => {
                value.push_str(reference_text(reference.as_ref())?)
            }
            Event::End(element) if element.name().as_ref() == std::str::from_utf8(wanted)? => {
                return Ok(value);
            }
            Event::Eof => break,
            _ => {}
        }
        buffer.clear();
    }
    bail!("S3 XML response omitted a required value")
}

fn parse_upload_id(xml: &[u8]) -> Result<String> {
    let id = parse_xml_value(xml, b"UploadId")?;
    if id.is_empty() || id.len() > 2048 || id.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("S3 multipart upload id is invalid")
    }
    Ok(id)
}

fn validate_multipart_completion(xml: &[u8]) -> Result<()> {
    let mut reader = Reader::from_reader(xml);
    loop {
        match reader
            .read_event()
            .context("parse S3 multipart completion")?
        {
            Event::Start(element) if element.name().as_ref() == "Error" => {
                bail!("S3 service reported a multipart completion error")
            }
            Event::Empty(element) if element.name().as_ref() == "Error" => {
                bail!("S3 service reported a multipart completion error")
            }
            Event::Start(element) if element.name().as_ref() == "CompleteMultipartUploadResult" => {
                return Ok(());
            }
            Event::Empty(element) if element.name().as_ref() == "CompleteMultipartUploadResult" => {
                return Ok(());
            }
            Event::Eof => break,
            _ => {}
        }
    }
    bail!("S3 multipart completion response omitted its result")
}

fn parse_list_objects(xml: &[u8]) -> Result<(Vec<ListedObject>, bool, Option<String>)> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut in_contents = false;
    let mut in_key = false;
    let mut in_last_modified = false;
    let mut in_truncated = false;
    let mut in_token = false;
    let mut objects = Vec::new();
    let mut current_key = String::new();
    let mut current_last_modified = String::new();
    let mut truncated = false;
    let mut token = None;
    loop {
        match reader
            .read_event_into(&mut buffer)
            .context("parse S3 object listing")?
        {
            Event::Start(element) => match element.name().as_ref() {
                "Contents" => {
                    in_contents = true;
                    current_key.clear();
                    current_last_modified.clear();
                }
                "Key" => {
                    in_key = true;
                    current_key.clear();
                }
                "LastModified" => {
                    in_last_modified = true;
                    current_last_modified.clear();
                }
                "IsTruncated" => in_truncated = true,
                "NextContinuationToken" => in_token = true,
                _ => {}
            },
            Event::Text(text) => {
                let text = text.xml10_content();
                if in_key {
                    if current_key.len().saturating_add(text.len()) > 1024 {
                        bail!("S3 listing contained an oversized object key")
                    }
                    current_key.push_str(&text);
                } else if in_last_modified {
                    if current_last_modified.len().saturating_add(text.len()) > 64 {
                        bail!("S3 listing contained an oversized LastModified timestamp")
                    }
                    current_last_modified.push_str(&text);
                } else if in_truncated {
                    truncated = text == "true";
                } else if in_token {
                    token = Some(text.into_owned());
                }
            }
            Event::GeneralRef(reference) if in_key => {
                let text = reference_text(reference.as_ref())?;
                if current_key.len().saturating_add(text.len()) > 1024 {
                    bail!("S3 listing contained an oversized object key")
                }
                current_key.push_str(text);
            }
            Event::End(element) => match element.name().as_ref() {
                "Key" => {
                    in_key = false;
                }
                "LastModified" => in_last_modified = false,
                "Contents" => {
                    if in_contents {
                        let key = std::mem::take(&mut current_key);
                        if key.is_empty() {
                            bail!("S3 listing object omitted its key")
                        }
                        let last_modified_unix_nanos = if current_last_modified.is_empty() {
                            None
                        } else {
                            let timestamp = time::OffsetDateTime::parse(
                                &current_last_modified,
                                &time::format_description::well_known::Rfc3339,
                            )
                            .context("S3 listing contained an invalid LastModified timestamp")?;
                            Some(timestamp.unix_timestamp_nanos())
                        };
                        objects.push(ListedObject {
                            key,
                            last_modified_unix_nanos,
                        });
                    }
                    in_contents = false;
                }
                "IsTruncated" => in_truncated = false,
                "NextContinuationToken" => in_token = false,
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
        buffer.clear();
    }
    Ok((objects, truncated, token))
}

fn order_versions_by_modification(
    mut versions: Vec<(String, Option<i128>)>,
) -> Vec<(String, Option<i128>)> {
    versions.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| right.0.cmp(&left.0)));
    versions
}

fn reference_text(value: &str) -> Result<&'static str> {
    match value {
        "amp" => Ok("&"),
        "lt" => Ok("<"),
        "gt" => Ok(">"),
        "quot" => Ok("\""),
        "apos" => Ok("'"),
        _ => bail!("S3 XML response contains an unsupported entity reference"),
    }
}

fn xml_escape(value: &str) -> Result<String> {
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("S3 ETag contains unsupported control characters")
    }
    Ok(value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;"))
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    if manifest.schema_version != 1 || manifest.files.len() > MAX_FILES {
        bail!("S3 backup manifest schema or file count is unsupported")
    }
    let mut seen = BTreeSet::new();
    for file in &manifest.files {
        validate_object_key(&file.path)?;
        if file.path == MANIFEST_NAME
            || !seen.insert(&file.path)
            || file.sha256.len() != 64
            || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("S3 backup manifest contains a duplicate or invalid file entry")
        }
    }
    Ok(())
}

#[async_trait]
impl Plugin for BackupS3Plugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.s3".into(),
            name: "S3-compatible backup destinations".into(),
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
            .map_err(|_| anyhow!("S3 backup state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/backups/s3".into(),
            title: "S3 destinations".into(),
            icon: "cloud-upload".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let (source_description, source_example) = if self.snapshot_manager.is_some() {
            (
                "Upload a managed source as an immutable version using bounded multipart requests and a SHA-256 manifest. Prefix the source with files/ to select the file-explorer root; use volumes/<root-id>/<container-id>/<volume-id> for a private Btrfs volume snapshot, or shared-volumes/<root-id>/<stack-id>/<volume-id> for a stack-shared snapshot. Shared volumes are crash-consistent only. The volumes-graceful-docker/… and volumes-graceful-podman/… forms stop one selected private-volume container.",
                serde_json::json!({"id":"offsite","source":"volumes/default/media-server/config"}),
            )
        } else {
            (
                "Upload a managed source as an immutable version using bounded multipart requests and a SHA-256 manifest. Prefix the source with files/ to select the file-explorer root.",
                serde_json::json!({"id":"offsite","source":"files/documents"}),
            )
        };
        vec![
            PluginOperation { id: "list".into(), title: "List S3 destinations".into(), description: "List validated S3-compatible destination plans without exposing credentials.".into(), kind: OperationKind::Query, capability: "backup.s3.view".into(), input_example: serde_json::json!({}) },
            PluginOperation { id: "upsert".into(), title: "Create or update S3 destination".into(), description: "Store a typed endpoint and opaque SecretStore key references; optional keep_versions enables deletion of older completed versions after a successful upload.".into(), kind: OperationKind::Command, capability: "backup.s3.manage".into(), input_example: serde_json::json!({"id":"offsite","name":"Offsite","endpoint":"https://s3.example.test","region":"us-east-1","bucket":"home-backups","prefix":"homekhelper","access_key_secret_key":"offsite-access","secret_key_secret_key":"offsite-secret","enabled":true,"keep_versions":null}) },
            PluginOperation { id: "remove".into(), title: "Remove S3 destination".into(), description: "Remove a saved plan without deleting remote data.".into(), kind: OperationKind::Command, capability: "backup.s3.manage".into(), input_example: serde_json::json!({"id":"offsite"}) },
            PluginOperation { id: "run".into(), title: "Run S3 backup".into(), description: source_description.into(), kind: OperationKind::Command, capability: "backup.s3.run".into(), input_example: source_example },
            PluginOperation { id: "versions".into(), title: "List S3 backup versions".into(), description: "List completed HomeKhelper S3 versions; incomplete multipart uploads are not returned.".into(), kind: OperationKind::Query, capability: "backup.s3.view".into(), input_example: serde_json::json!({"id":"offsite"}) },
            PluginOperation { id: "verify".into(), title: "Verify S3 backup version".into(), description: "Download each object and verify its size and SHA-256 against the version manifest.".into(), kind: OperationKind::Query, capability: "backup.s3.verify".into(), input_example: serde_json::json!({"id":"offsite","version":"0123456789abcdef0123456789abcdef"}) },
            PluginOperation { id: "restore".into(), title: "Restore S3 backup version".into(), description: "Check file.write ACLs for the destination and every manifest file, download into a new managed-root staging directory, verify every object, and publish only after complete verification. Prefix the destination with files/ to restore into the file-explorer root. Existing destinations are never overwritten.".into(), kind: OperationKind::Command, capability: "backup.s3.restore".into(), input_example: serde_json::json!({"id":"offsite","version":"0123456789abcdef0123456789abcdef","destination":"files/restore-2026-10-27"}) },
            PluginOperation { id: "staging_status".into(), title: "Inspect interrupted S3 restores".into(), description: "List only restore staging directories recorded by HomeKhelper. A missing staging directory indicates publication may already have completed; inspect the destination before removing its receipt.".into(), kind: OperationKind::Query, capability: "backup.s3.view".into(), input_example: serde_json::json!({"id":"offsite"}) },
            PluginOperation { id: "discard_staging".into(), title: "Discard interrupted S3 restore".into(), description: "Remove one HomeKhelper-owned partial restore after exact confirmation. This never removes a published destination or remote backup version.".into(), kind: OperationKind::Command, capability: "backup.s3.restore".into(), input_example: serde_json::json!({"id":"offsite","staging_id":"0123456789abcdef0123456789abcdef","confirmation":"DISCARD S3 RESTORE STAGING 0123456789abcdef0123456789abcdef"}) },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.s3".into()),
            "upsert" | "remove" | "run" | "versions" | "verify" | "restore" | "staging_status"
            | "discard_staging" => input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .map(|id| format!("backup.s3:{id}"))
                .context("S3 backup plan id is required"),
            _ => bail!("unknown S3 backup operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let _operation = self.operation_gate.enter()?;
                let plan: S3BackupPlan = serde_json::from_value(input)?;
                validate_plan(&plan)?;
                self.ensure_plan_scope_is_unique(&plan)?;
                self.store()?
                    .put(PLANS_NAMESPACE, &plan.id, &serde_json::to_string(&plan)?)?;
                Ok(serde_json::to_value(plan)?)
            }
            "remove" => {
                let _operation = self.operation_gate.enter()?;
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("S3 backup plan id is required")?;
                if !list_restore_staging(&self.source_root, self.files_root.as_deref(), id)?
                    .is_empty()
                {
                    bail!("discard interrupted S3 restores before removing this destination")
                }
                self.store()?.delete(PLANS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("S3 backup plan id is required")?;
                let source = input
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .context("S3 managed source is required")?;
                Ok(serde_json::to_value(self.run(id, source).await?)?)
            }
            "versions" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("S3 backup plan id is required")?;
                Ok(serde_json::to_value(self.versions(id).await?)?)
            }
            "verify" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("S3 backup plan id is required")?;
                let version = input
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .context("S3 backup version is required")?;
                self.verify(id, version).await
            }
            "staging_status" => {
                let _operation = self.operation_gate.enter()?;
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("S3 backup plan id is required")?;
                let data_root = self.source_root.clone();
                let files_root = self.files_root.clone();
                let plan_id = id.to_owned();
                let staging = tokio::task::spawn_blocking(move || {
                    list_restore_staging(&data_root, files_root.as_deref(), &plan_id)
                })
                .await
                .map_err(|_| {
                    anyhow!("S3 restore staging inventory worker terminated unexpectedly")
                })??;
                Ok(serde_json::to_value(staging)?)
            }
            "discard_staging" => {
                let _operation = self.operation_gate.enter()?;
                let cleanup: S3RestoreStagingCleanup = serde_json::from_value(input)?;
                let data_root = self.source_root.clone();
                let files_root = self.files_root.clone();
                let staging_id = cleanup.staging_id.clone();
                tokio::task::spawn_blocking(move || {
                    discard_restore_staging(
                        &data_root,
                        files_root.as_deref(),
                        &cleanup.id,
                        &cleanup.staging_id,
                        &cleanup.confirmation,
                    )
                })
                .await
                .map_err(|_| {
                    anyhow!("S3 restore staging cleanup worker terminated unexpectedly")
                })??;
                Ok(serde_json::json!({"discarded":true,"staging_id":staging_id}))
            }
            "restore" => bail!("S3 backup restore requires an invocation authorization context"),
            _ => bail!("unknown S3 backup operation {operation}"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if operation != "restore" {
            return self.invoke(operation, input).await;
        }
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .context("S3 backup plan id is required")?;
        let version = input
            .get("version")
            .and_then(serde_json::Value::as_str)
            .context("S3 backup version is required")?;
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .context("S3 restore destination is required")?;
        self.restore(id, version, destination, &context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> S3BackupPlan {
        S3BackupPlan {
            id: "offsite".into(),
            name: "Offsite".into(),
            endpoint: "https://s3.example.test".into(),
            region: "us-east-1".into(),
            bucket: "home-backups".into(),
            prefix: "nas/backups".into(),
            access_key_secret_key: "access-key".into(),
            secret_key_secret_key: "secret-key".into(),
            allow_insecure_loopback: false,
            enabled: true,
            max_transfer_bytes: DEFAULT_MAX_TRANSFER_BYTES,
            keep_versions: None,
        }
    }

    fn temporary_root(label: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-s3-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn staging_receipt(plan_id: &str) -> S3RestoreStagingReceipt {
        S3RestoreStagingReceipt {
            schema_version: 1,
            staging_id: Uuid::new_v4().simple().to_string(),
            plan_id: plan_id.into(),
            version: "0123456789abcdef0123456789abcdef".into(),
            destination: "files/restored-copy".into(),
        }
    }

    #[test]
    fn interrupted_restore_is_visible_and_requires_explicit_discard_confirmation() {
        let root = temporary_root("restore-recovery");
        let data = root.join("data");
        let files = root.join("files");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&files).unwrap();
        let receipt = staging_receipt("offsite");
        let staging = begin_restore_staging(&files, &receipt).unwrap();
        fs::write(staging.join("partial.bin"), b"incomplete restore").unwrap();

        let inventory = list_restore_staging(&data, Some(&files), "offsite").unwrap();
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].staging_id, receipt.staging_id);
        assert_eq!(inventory[0].state, "staged");

        let confirmation = format!("DISCARD S3 RESTORE STAGING {}", receipt.staging_id);
        assert!(
            discard_restore_staging(
                &data,
                Some(&files),
                "offsite",
                &receipt.staging_id,
                "wrong confirmation"
            )
            .is_err()
        );
        assert!(staging.join("partial.bin").is_file());

        assert!(
            discard_restore_staging(
                &data,
                Some(&files),
                "offsite",
                &receipt.staging_id,
                &confirmation
            )
            .unwrap()
        );
        assert!(!staging.exists());
        assert!(
            list_restore_staging(&data, Some(&files), "offsite")
                .unwrap()
                .is_empty()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn restore_recovery_refuses_a_symlinked_staging_directory() {
        use std::os::unix::fs::symlink;

        let root = temporary_root("restore-recovery-symlink");
        let outside = root.join("outside");
        let managed = root.join("managed");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&managed).unwrap();
        fs::write(outside.join("keep.txt"), b"preserve").unwrap();
        let receipt = staging_receipt("offsite");
        let unmarked = staging_directory(&managed, &receipt.staging_id).unwrap();
        fs::create_dir(&unmarked).unwrap();
        fs::write(unmarked.join("user.txt"), b"not ours").unwrap();
        assert!(
            discard_restore_staging(
                &managed,
                None,
                "offsite",
                &receipt.staging_id,
                &format!("DISCARD S3 RESTORE STAGING {}", receipt.staging_id)
            )
            .is_err()
        );
        assert!(unmarked.join("user.txt").is_file());
        fs::remove_dir_all(&unmarked).unwrap();
        write_staging_receipt(&managed, &receipt).unwrap();
        symlink(
            &outside,
            staging_directory(&managed, &receipt.staging_id).unwrap(),
        )
        .unwrap();

        assert!(discard_restore_staging_at(&managed, &receipt).is_err());
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"preserve");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_restore_staging_keeps_a_receipt_until_operator_acknowledges_it() {
        let root = temporary_root("restore-recovery-missing");
        let receipt = staging_receipt("offsite");
        write_staging_receipt(&root, &receipt).unwrap();
        let inventory = list_restore_staging(&root, None, "offsite").unwrap();
        assert_eq!(inventory.len(), 1);
        assert_eq!(inventory[0].state, "missing");
        assert!(discard_restore_staging_at(&root, &receipt).unwrap());
        assert!(
            list_restore_staging(&root, None, "offsite")
                .unwrap()
                .is_empty()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn configured_private_ca_must_be_a_small_valid_pem_certificate() {
        let path = std::env::temp_dir().join(format!("homekhelper-s3-ca-{}.pem", Uuid::new_v4()));
        fs::write(&path, b"not a certificate").unwrap();
        let result = BackupS3Plugin::with_secret_store_and_ca(
            "data",
            Arc::new(homekhelper_secrets::UnavailableSecretStore),
            Some(&path),
        );
        let _ = fs::remove_file(&path);
        assert!(result.is_err());
    }

    #[test]
    fn validates_https_endpoint_and_rejects_insecure_remote_urls() {
        validate_plan(&plan()).unwrap();
        let mut invalid = plan();
        invalid.endpoint = "http://s3.example.test".into();
        invalid.allow_insecure_loopback = true;
        assert!(validate_plan(&invalid).is_err());
        invalid.endpoint = "http://127.0.0.1:9000".into();
        assert!(validate_plan(&invalid).is_ok());
        invalid.allow_insecure_loopback = false;
        assert!(validate_plan(&invalid).is_err());
    }

    #[test]
    fn restore_acl_resources_cover_destination_ancestor_directories_and_manifest_files() {
        let files = vec![
            ManifestFile {
                path: "photos/2026/a.jpg".into(),
                size: 12,
                sha256: "a".repeat(64),
            },
            ManifestFile {
                path: "photos/2026/b.jpg".into(),
                size: 16,
                sha256: "b".repeat(64),
            },
        ];

        assert_eq!(
            restore_authorization_resources("files/restored", &files).unwrap(),
            vec![
                "file:/restored".to_owned(),
                "file:/restored/photos".to_owned(),
                "file:/restored/photos/2026".to_owned(),
                "file:/restored/photos/2026/a.jpg".to_owned(),
                "file:/restored/photos/2026/b.jpg".to_owned(),
            ]
        );
        assert_eq!(
            restore_authorization_resources("managed-copy", &[]).unwrap(),
            vec!["file:/managed-copy".to_owned()]
        );
        assert!(restore_authorization_resources("files/../escape", &files).is_err());
        let invalid_file = ManifestFile {
            path: "../escape.txt".into(),
            size: 1,
            sha256: "c".repeat(64),
        };
        assert!(restore_authorization_resources("restored", &[invalid_file]).is_err());
    }

    #[tokio::test]
    async fn restore_revalidation_ignores_cached_preflight_allow_after_revocation() {
        struct DenyAuthorizer;

        #[async_trait]
        impl homekhelper_plugin_api::InvocationAuthorizer for DenyAuthorizer {
            async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
                Ok(false)
            }
        }

        let resources = vec![
            "file:/restored".to_owned(),
            "file:/restored/a.txt".to_owned(),
        ];
        let context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(DenyAuthorizer),
        )
        .with_authorized_decisions(resources.iter().map(|resource| {
            homekhelper_plugin_api::InvocationAuthorizationDecision {
                resource: resource.clone(),
                action: "file.write".into(),
                allowed: true,
            }
        }))
        .unwrap();

        assert!(context.can(&resources[0], "file.write").await.unwrap());
        assert!(
            revalidate_restore_resources(&context, &resources)
                .await
                .is_err()
        );
    }

    #[test]
    fn retention_is_disabled_by_default_and_rejects_unsafe_counts() {
        validate_plan(&plan()).unwrap();
        let mut invalid = plan();
        invalid.keep_versions = Some(0);
        assert!(validate_plan(&invalid).is_err());
        invalid.keep_versions = Some(10_001);
        assert!(validate_plan(&invalid).is_err());
        invalid.keep_versions = Some(1);
        validate_plan(&invalid).unwrap();
    }

    #[test]
    fn existing_s3_plan_without_retention_remains_valid() {
        let mut value = serde_json::to_value(plan()).unwrap();
        value.as_object_mut().unwrap().remove("keep_versions");
        let decoded: S3BackupPlan = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.keep_versions, None);
        validate_plan(&decoded).unwrap();
    }

    #[test]
    fn retention_only_accepts_objects_inside_a_versioned_prefix() {
        let endpoint = endpoint_from_plan(&plan()).unwrap();
        let version = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            retention_object_path(&endpoint, &format!("nas/backups/{version}/{MANIFEST_NAME}"))
                .unwrap(),
            Some((version.to_owned(), MANIFEST_NAME))
        );
        assert!(
            retention_object_path(&endpoint, "nas/backups/unrelated/file")
                .unwrap()
                .is_none()
        );
        assert!(
            retention_object_path(&endpoint, &format!("nas/backups/{version}/../outside")).is_err()
        );
    }

    #[test]
    fn s3_version_scopes_reject_exact_and_nested_version_prefixes() {
        let version = "0123456789abcdef0123456789abcdef";
        assert!(s3_version_scopes_overlap("nas/backups", "nas/backups"));
        assert!(s3_version_scopes_overlap(
            "nas/backups",
            &format!("nas/backups/{version}")
        ));
        assert!(s3_version_scopes_overlap(
            "nas/backups",
            &format!("nas/backups/{version}/nested")
        ));
        assert!(s3_version_scopes_overlap("", version));
        assert!(s3_version_scopes_overlap("", &format!("{version}/nested")));
        assert!(!s3_version_scopes_overlap(
            "nas/backups",
            "nas/backups-other"
        ));
        assert!(!s3_version_scopes_overlap(
            "nas/backups",
            "nas/backups/not-a-version"
        ));
        assert!(!s3_version_scopes_overlap("tenant-a", "tenant-b"));
    }

    #[test]
    fn rejects_endpoint_userinfo_path_and_query() {
        for endpoint in [
            "https://user:password@s3.example.test",
            "https://s3.example.test/base",
            "https://s3.example.test?x=1",
            "https://s3.example.test/#fragment",
        ] {
            let mut candidate = plan();
            candidate.endpoint = endpoint.into();
            assert!(validate_plan(&candidate).is_err(), "accepted {endpoint}");
        }
    }

    #[test]
    fn object_keys_are_path_safe_and_percent_encoded_once() {
        assert!(validate_object_key("folder/music file.mid").is_ok());
        assert!(validate_object_key("../outside").is_err());
        assert!(validate_object_key("folder//file").is_err());
        assert_eq!(
            canonical_uri("bucket-name", "a b/c%é"),
            "/bucket-name/a%20b/c%25%C3%A9"
        );
    }

    #[test]
    fn sigv4_signature_is_stable_for_a_fixed_request_and_changes_with_secret() {
        let method = Method::GET;
        let hash = hex::encode(Sha256::digest(b""));
        let signature = sign_request(
            &method,
            "/bucket/object",
            "a=1&z=2",
            "s3.example.test",
            "20261027T120000Z",
            "20261027",
            "us-east-1",
            "ACCESS",
            b"secret",
            &hash,
        )
        .unwrap();
        assert!(
            signature.starts_with(
                "AWS4-HMAC-SHA256 Credential=ACCESS/20261027/us-east-1/s3/aws4_request"
            )
        );
        assert!(signature.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
        let signature_value = signature.rsplit_once("Signature=").unwrap().1;
        assert_eq!(
            signature_value,
            "0cd84146f135ad853ba167a127c956a976170631fbb69906304e73f670376fef"
        );
        let changed = sign_request(
            &method,
            "/bucket/object",
            "a=1&z=2",
            "s3.example.test",
            "20261027T120000Z",
            "20261027",
            "us-east-1",
            "ACCESS",
            b"other",
            &hash,
        )
        .unwrap();
        assert_ne!(signature, changed);
    }

    #[tokio::test]
    async fn signed_request_uses_only_the_loopback_service_and_does_not_send_secret_key() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0u8; 2048];
            loop {
                let count = socket.read(&mut buffer).await.unwrap();
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });
        let endpoint = S3Endpoint {
            origin: format!("http://{address}"),
            host: address.to_string(),
            region: "us-east-1".into(),
            bucket: "test-bucket".into(),
            prefix: String::new(),
        };
        let credentials = Credentials {
            access_key: Zeroizing::new("ACCESSID".into()),
            secret_key: Zeroizing::new(b"secret-sentinel".to_vec()),
        };
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap();
        let response = s3_request(
            &client,
            &endpoint,
            &credentials,
            Method::GET,
            "backups/object name.txt",
            &[],
            Vec::new(),
            &[StatusCode::OK],
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /test-bucket/backups/object%20name.txt HTTP/1.1\r\n"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: aws4-hmac-sha256")
        );
        assert!(request.contains("Credential=ACCESSID/"));
        assert!(!request.contains("secret-sentinel"));
    }

    #[test]
    fn xml_parsers_require_multipart_id_and_extract_listing_pagination() {
        assert_eq!(parse_upload_id(b"<InitiateMultipartUploadResult><UploadId>opaque&amp;id</UploadId></InitiateMultipartUploadResult>").unwrap(), "opaque&id");
        let (objects, truncated, token) = parse_list_objects(b"<ListBucketResult><Contents><Key>prefix/abc/manifest.json</Key><LastModified>2026-10-27T12:00:00.000Z</LastModified></Contents><IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken></ListBucketResult>").unwrap();
        assert_eq!(objects.len(), 1);
        assert_eq!(objects[0].key, "prefix/abc/manifest.json");
        assert!(objects[0].last_modified_unix_nanos.is_some());
        assert!(truncated);
        assert_eq!(token.as_deref(), Some("next"));
        assert!(validate_multipart_completion(b"<CompleteMultipartUploadResult/>").is_ok());
        assert!(validate_multipart_completion(b"<Error><Code>InvalidPart</Code></Error>").is_err());
    }

    #[test]
    fn backup_versions_are_ordered_by_service_creation_time_not_random_id() {
        let ordered = order_versions_by_modification(vec![
            ("older-random-id".into(), Some(100)),
            ("newer-random-id".into(), Some(200)),
            ("missing-time".into(), None),
            ("tie-b".into(), Some(200)),
        ]);
        assert_eq!(
            ordered.into_iter().map(|(id, _)| id).collect::<Vec<_>>(),
            [
                "tie-b",
                "newer-random-id",
                "older-random-id",
                "missing-time"
            ]
        );
    }

    #[test]
    fn manifest_rejects_duplicates_and_traversal() {
        let invalid = Manifest {
            schema_version: 1,
            files: vec![ManifestFile {
                path: "../secret".into(),
                size: 0,
                sha256: "0".repeat(64),
            }],
        };
        assert!(validate_manifest(&invalid).is_err());
        let duplicate = Manifest {
            schema_version: 1,
            files: vec![
                ManifestFile {
                    path: "a.txt".into(),
                    size: 1,
                    sha256: "0".repeat(64),
                },
                ManifestFile {
                    path: "a.txt".into(),
                    size: 1,
                    sha256: "0".repeat(64),
                },
            ],
        };
        assert!(validate_manifest(&duplicate).is_err());
    }

    #[test]
    fn source_inspection_rejects_symlinks_and_limits_file_and_byte_counts() {
        let root = std::env::temp_dir().join(format!("homekhelper-s3-test-{}", Uuid::new_v4()));
        fs::create_dir_all(root.join("source/nested")).unwrap();
        fs::write(root.join("source/nested/file.txt"), b"payload").unwrap();
        let inspected = inspect_source(&root, "source", 10).unwrap();
        assert_eq!(inspected.len(), 1);
        assert_eq!(inspected[0].relative, "nested/file.txt");
        assert!(inspect_source(&root, "source", 2).is_err());
        fs::write(root.join("source").join(MANIFEST_NAME), b"reserved").unwrap();
        assert!(inspect_source(&root, "source", 32).is_err());
        fs::remove_file(root.join("source").join(MANIFEST_NAME)).unwrap();
        let staging = root.join("source").join(format!(
            "{RESTORE_STAGING_PREFIX}{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("partial.bin"), b"must not be uploaded").unwrap();
        assert!(inspect_source(&root, "source", 32).is_err());
        fs::remove_dir_all(staging).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                root.join("source/nested/file.txt"),
                root.join("source/escape"),
            )
            .unwrap();
            assert!(inspect_source(&root, "source", 10).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_and_restore_can_select_the_files_root() {
        let root = std::env::temp_dir().join(format!("homekhelper-s3-roots-{}", Uuid::new_v4()));
        let data_root = root.join("data");
        let files_root = root.join("files");
        fs::create_dir_all(data_root.join("legacy")).unwrap();
        fs::create_dir_all(files_root.join("documents/nested")).unwrap();
        fs::write(files_root.join("documents/nested/file.txt"), b"payload").unwrap();

        let legacy =
            inspect_source_with_files(&data_root, Some(&files_root), "legacy", 16).unwrap();
        let selected =
            inspect_source_with_files(&data_root, Some(&files_root), "files/documents", 16)
                .unwrap();
        assert!(legacy.is_empty());
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].relative, "nested/file.txt");
        let (restore_root, restore_name) =
            resolve_restore_destination(&data_root, Some(&files_root), "files/restored").unwrap();
        assert_eq!(restore_root, files_root.canonicalize().unwrap());
        assert_eq!(restore_name, "restored");
        assert!(resolve_restore_destination(&data_root, None, "files/restored").is_err());
        assert!(resolve_restore_destination(&data_root, Some(&files_root), "files/").is_err());
        assert!(
            inspect_source_with_files(&data_root, Some(&files_root), "files/../data", 16).is_err()
        );
        assert!(inspect_source_with_files(&data_root, Some(&files_root), "files/", 16).is_err());
        assert!(inspect_source_with_files(&data_root, Some(&files_root), "files/.", 16).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_destination_is_one_safe_new_directory_name() {
        assert!(validate_restore_name("restored-2026-10-27").is_ok());
        for invalid in ["", ".", "..", "nested/restore", "..\\escape", "bad\nname"] {
            assert!(
                validate_restore_name(invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn restore_publish_is_atomic_no_replace() {
        let root = std::env::temp_dir().join(format!("homekhelper-s3-publish-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let staging = root.join("staging");
        let target = root.join("target");
        create_private_directory(&staging).unwrap();
        fs::create_dir(&target).unwrap();
        fs::write(staging.join("verified.txt"), b"verified").unwrap();
        assert!(publish_no_replace(&staging, &target).is_err());
        assert!(target.is_dir());
        assert!(staging.join("verified.txt").is_file());
        fs::remove_dir(&target).unwrap();
        publish_no_replace(&staging, &target).unwrap();
        assert_eq!(fs::read(target.join("verified.txt")).unwrap(), b"verified");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(target).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_syncs_payload_before_publication_and_leaves_target_absent_on_sync_failure() {
        let root = std::env::temp_dir().join(format!("homekhelper-s3-sync-{}", Uuid::new_v4()));
        let staging = root.join("staging");
        let target = root.join("target");
        fs::create_dir_all(staging.join("nested")).unwrap();
        fs::write(staging.join("nested/file.txt"), b"payload").unwrap();
        let mut synchronized = Vec::new();

        let result = sync_and_publish_restore_with(&staging, &target, &root, &mut |path| {
            synchronized.push(path.to_path_buf());
            if path.ends_with("file.txt") {
                bail!("injected payload sync failure")
            }
            Ok(())
        });

        assert!(result.is_err());
        assert_eq!(synchronized, [staging.join("nested/file.txt")]);
        assert!(!target.exists());
        assert!(staging.join("nested/file.txt").is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restore_parent_sync_failure_reports_published_destination_without_deleting_it() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-s3-parent-sync-{}", Uuid::new_v4()));
        let staging = root.join("staging");
        let target = root.join("target");
        fs::create_dir(&root).unwrap();
        create_private_directory(&staging).unwrap();
        fs::write(staging.join("verified.txt"), b"verified").unwrap();

        let result = sync_and_publish_restore_with(&staging, &target, &root, &mut |path| {
            if path == root {
                bail!("injected parent sync failure")
            }
            File::open(path)?.sync_all()?;
            Ok(())
        });

        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("was published"));
        assert!(target.join("verified.txt").is_file());
        assert!(!staging.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plan_metadata_contains_secret_references_not_secret_values() {
        let plugin = BackupS3Plugin::default();
        let mut candidate = plan();
        candidate.access_key_secret_key = "test-access".into();
        let value = serde_json::to_value(&candidate).unwrap();
        assert_eq!(value["access_key_secret_key"], "test-access");
        assert!(value.get("secret_access_key").is_none());
        assert!(plugin.client.is_none());
    }
}
