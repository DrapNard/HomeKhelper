//! Optional, capability-injected SFTP backup transfers.
//!
//! The module uses a trusted, short-lived OpenSSH adapter when it is available. A transport
//! adapter must first verify the pinned host key and is only then given a transient credential
//! resolved from `SecretStore`. This keeps process arguments, SQLite and persisted plans free of
//! private keys and passwords.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::fill as random_fill;
use homekhelper_backup_source::{AppVolumeSnapshotManager, BackupOperationGate, BackupSource};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Component, Path, PathBuf},
    process::Command,
    process::{Child, ExitStatus, Stdio},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const PLANS_NAMESPACE: &str = "backup.sftp.plans";
const STAGING_NAMESPACE: &str = "backup.sftp.staging";
const SECRET_NAMESPACE: &str = "backup.sftp";
const SIGNING_SECRET_NAMESPACE: &str = "backup.sftp.signing";
const SIGNING_PUBLIC_NAMESPACE: &str = "backup.sftp.signing-public";
const MANIFEST_FILENAME: &str = ".homekhelper-manifest.json";
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const DEFAULT_MAX_TRANSFER_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_TRANSFER_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_TRANSFER_FILES: u64 = 100_000;
const MAX_TRANSFER_ENTRIES: u64 = 200_000;
const MAX_SOURCE_DEPTH: u16 = 128;
const OPENSSH_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const OPENSSH_OUTPUT_LIMIT: usize = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_STAGING_CLEANUP_COMMANDS: usize = 200_000;
const MAX_STAGING_CLEANUP_BYTES: usize = 16 * 1024 * 1024;
const MAX_PENDING_STAGING_RECORDS: usize = 128;

/// An SFTP destination. `credential_secret_key` is an opaque SecretStore reference, never a
/// password, private key, URI userinfo value, or arbitrary SSH option.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SftpBackupPlan {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Absolute path within the SFTP account's chroot; `..` is never accepted.
    pub remote_path: String,
    /// OpenSSH SHA-256 host-key fingerprint, pinned before any future connection.
    pub host_fingerprint: String,
    pub credential_secret_key: String,
    pub enabled: bool,
}

/// Network identity an SFTP adapter must verify before it can receive a credential or data.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SftpEndpoint {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub remote_path: String,
    pub host_fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SftpStagingEntry {
    pub path: String,
    pub is_directory: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SftpStagingOwnership {
    plan_id: String,
    version_id: String,
    stage_uuid: String,
    endpoint: SftpEndpoint,
    credential_secret_key: String,
    files: u64,
    bytes: u64,
    entries: Vec<SftpStagingEntry>,
}

pub struct SftpStagingCleanupRequest {
    pub endpoint: SftpEndpoint,
    verified_host: VerifiedSftpHost,
    pub version_id: String,
    pub stage_uuid: String,
    pub entries: Vec<SftpStagingEntry>,
    credential: Zeroizing<Vec<u8>>,
}

impl SftpStagingCleanupRequest {
    pub fn credential(&self) -> &[u8] {
        self.credential.as_slice()
    }
}

/// Host key material obtained only after matching the plan's pinned fingerprint. Passing this
/// value into the authenticated operation lets OpenSSH's strict known-host check protect the
/// actual connection without repeating a separate unauthenticated key scan.
#[derive(Clone)]
pub struct VerifiedSftpHost {
    host: String,
    port: u16,
    fingerprint: String,
    known_hosts_line: String,
}

impl VerifiedSftpHost {
    /// Construct evidence for a host-key line after the adapter has verified its fingerprint.
    /// Implementations of [`SftpTransferAdapter`] are trusted transport providers.
    pub fn from_verified_key(endpoint: &SftpEndpoint, known_hosts_line: String) -> Result<Self> {
        if known_hosts_line.is_empty()
            || known_hosts_line.len() > 16 * 1024
            || !known_hosts_line.ends_with('\n')
            || known_hosts_line[..known_hosts_line.len() - 1].contains('\n')
            || known_hosts_line
                .bytes()
                .any(|byte| byte == b'\r' || byte == 0)
        {
            bail!("verified SFTP host key line is invalid")
        }
        Ok(Self {
            host: endpoint.host.clone(),
            port: endpoint.port,
            fingerprint: endpoint.host_fingerprint.clone(),
            known_hosts_line,
        })
    }

    fn validate_for(&self, endpoint: &SftpEndpoint) -> Result<()> {
        if self.host != endpoint.host
            || self.port != endpoint.port
            || self.fingerprint != endpoint.host_fingerprint
        {
            bail!("verified SFTP host key does not match the requested endpoint")
        }
        Ok(())
    }
}

/// Result recorded by a trusted SFTP adapter. It intentionally has no remote shell output.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SftpTransferReport {
    pub files: u64,
    pub bytes: u64,
    /// Absolute remote path of the immutable version published by this transfer.
    pub remote_path: String,
}

/// A remotely published version. Listing deliberately reports content as unverified until its
/// signed manifest and downloaded payload have both been checked locally.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SftpRemoteVersion {
    pub id: String,
    pub remote_path: String,
    pub integrity: SftpRemoteIntegrity,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SftpRemoteIntegrity {
    Verified,
    Unverified,
    Corrupt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SftpManifestContent {
    schema_version: u32,
    plan_id: String,
    version_id: String,
    files: Vec<SftpManifestFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SftpManifestFile {
    path: String,
    size: u64,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SignedSftpManifest {
    content: SftpManifestContent,
    signature: String,
}

/// Authenticated listing request. Like upload credentials, the private key is transient and
/// cannot be formatted, serialized or cloned.
pub struct SftpListRequest {
    pub endpoint: SftpEndpoint,
    verified_host: VerifiedSftpHost,
    credential: Zeroizing<Vec<u8>>,
}

pub struct SftpManifestRequest {
    pub endpoint: SftpEndpoint,
    verified_host: VerifiedSftpHost,
    pub version_id: String,
    credential: Zeroizing<Vec<u8>>,
}

impl SftpManifestRequest {
    pub fn credential(&self) -> &[u8] {
        self.credential.as_slice()
    }
}

pub struct SftpPayloadRequest {
    pub endpoint: SftpEndpoint,
    verified_host: VerifiedSftpHost,
    pub version_id: String,
    pub destination: PathBuf,
    pub max_bytes: u64,
    credential: Zeroizing<Vec<u8>>,
}

impl SftpPayloadRequest {
    pub fn credential(&self) -> &[u8] {
        self.credential.as_slice()
    }
}

impl SftpListRequest {
    pub fn credential(&self) -> &[u8] {
        self.credential.as_slice()
    }
}

/// A bounded, inspected source handed to a trusted SFTP adapter.
///
/// The credential has no `Debug`, `Serialize` or cloning implementation. It is zeroed when this
/// request is dropped and becomes available only after [`SftpTransferAdapter::verify_host_key`]
/// succeeds.
pub struct SftpTransferRequest {
    pub endpoint: SftpEndpoint,
    verified_host: VerifiedSftpHost,
    pub plan_id: String,
    pub version_id: String,
    pub source: PathBuf,
    pub source_root: PathBuf,
    pub staging_entries: Vec<SftpStagingEntry>,
    pub files: u64,
    pub bytes: u64,
    pub max_bytes: u64,
    manifest_signing_key: Zeroizing<Vec<u8>>,
    credential: Zeroizing<Vec<u8>>,
}

impl SftpTransferRequest {
    /// Borrow the credential only while authenticating an already-verified server.
    pub fn credential(&self) -> &[u8] {
        self.credential.as_slice()
    }
}

/// Privileged/trusted implementation boundary for the actual SFTP protocol.
///
/// Implementations must compare the presented OpenSSH SHA-256 fingerprint with `endpoint` and
/// fail closed before `upload` is called. Keeping this boundary injected prevents this optional
/// plugin from loading a permanent SSH runtime when no remote backup is configured.
#[async_trait]
pub trait SftpTransferAdapter: Send + Sync {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost>;
    async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport>;
    async fn list_versions(&self, request: SftpListRequest) -> Result<Vec<SftpRemoteVersion>>;
    async fn fetch_manifest(&self, request: SftpManifestRequest) -> Result<Vec<u8>>;
    async fn download_payload(&self, request: SftpPayloadRequest) -> Result<()>;
    /// Remove only entries recorded for an exact HomeKhelper-owned staging ID. Adapters that
    /// cannot prove path confinement fail closed, leaving the durable journal for review.
    async fn cleanup_staging(&self, _: SftpStagingCleanupRequest) -> Result<()> {
        bail!("SFTP adapter does not support owned staging recovery")
    }
}

/// A short-lived OpenSSH transport adapter.
///
/// It does not keep a client process, key, connection or worker alive at idle. Every transfer
/// scans the presented key, retains only the line matching the pinned fingerprint in a private
/// temporary `known_hosts`, and starts `sftp` with an empty SSH configuration. The secret is
/// written as a mode-0600 temporary identity file only for the child process and is removed on
/// every exit path.
pub struct OpenSshSftpAdapter {
    ssh_keyscan: PathBuf,
    ssh_keygen: PathBuf,
    sftp: PathBuf,
    verified_host_keys: Arc<Mutex<BTreeMap<String, String>>>,
}

impl OpenSshSftpAdapter {
    pub fn system() -> Option<Self> {
        let adapter = Self {
            ssh_keyscan: PathBuf::from("/usr/bin/ssh-keyscan"),
            ssh_keygen: PathBuf::from("/usr/bin/ssh-keygen"),
            sftp: PathBuf::from("/usr/bin/sftp"),
            verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
        };
        (adapter.ssh_keyscan.is_file() && adapter.ssh_keygen.is_file() && adapter.sftp.is_file())
            .then_some(adapter)
    }

    fn matching_known_host(&self, endpoint: &SftpEndpoint) -> Result<String> {
        let scanned = bounded_command(
            Command::new(&self.ssh_keyscan)
                .arg("-T")
                .arg("10")
                .arg("-p")
                .arg(endpoint.port.to_string())
                .arg("-t")
                .arg("ed25519,ecdsa,rsa")
                .arg(&endpoint.host),
            "OpenSSH host-key scan",
        )?;
        for line in scanned.lines().filter(|line| !line.trim().is_empty()) {
            // `ssh-keyscan` emits a known_hosts line (`host key-type base64-key`), while
            // `ssh-keygen -lf -` accepts a public-key line (`key-type base64-key`). Passing the
            // former directly works with neither OpenSSH 9 nor 10 and made a pinned, real
            // server fail before authentication. Retain the original line only for
            // `known_hosts`; fingerprint its key material in the format ssh-keygen requires.
            let mut fields = line.split_ascii_whitespace();
            let (Some(_host), Some(key_type), Some(encoded_key), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let public_key = format!("{key_type} {encoded_key}\n");
            let fingerprint = bounded_command_with_input(
                Command::new(&self.ssh_keygen)
                    .arg("-lf")
                    .arg("-")
                    .arg("-E")
                    .arg("sha256"),
                public_key.as_bytes(),
                "OpenSSH host-key fingerprint",
            )?;
            if fingerprint
                .split_ascii_whitespace()
                .any(|part| part == endpoint.host_fingerprint)
            {
                return Ok(format!("{line}\n"));
            }
        }
        bail!("pinned SFTP host key did not match the presented server key")
    }
}

#[async_trait]
impl SftpTransferAdapter for OpenSshSftpAdapter {
    async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
        let adapter = self.clone_for_worker();
        let expected_endpoint = endpoint.clone();
        let endpoint = endpoint.clone();
        let known_host =
            tokio::task::spawn_blocking(move || adapter.verified_known_host(&endpoint))
                .await
                .map_err(|_| anyhow!("SFTP host-key worker terminated unexpectedly"))??;
        VerifiedSftpHost::from_verified_key(&expected_endpoint, known_host)
    }

    async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
        let adapter = self.clone_for_worker();
        tokio::task::spawn_blocking(move || adapter.upload_blocking(request))
            .await
            .map_err(|_| anyhow!("SFTP transfer worker terminated unexpectedly"))?
    }

    async fn list_versions(&self, request: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
        let adapter = self.clone_for_worker();
        tokio::task::spawn_blocking(move || adapter.list_versions_blocking(request))
            .await
            .map_err(|_| anyhow!("SFTP listing worker terminated unexpectedly"))?
    }

    async fn fetch_manifest(&self, request: SftpManifestRequest) -> Result<Vec<u8>> {
        let adapter = self.clone_for_worker();
        tokio::task::spawn_blocking(move || adapter.fetch_manifest_blocking(request))
            .await
            .map_err(|_| anyhow!("SFTP manifest worker terminated unexpectedly"))?
    }

    async fn download_payload(&self, request: SftpPayloadRequest) -> Result<()> {
        let adapter = self.clone_for_worker();
        tokio::task::spawn_blocking(move || adapter.download_payload_blocking(request))
            .await
            .map_err(|_| anyhow!("SFTP payload download worker terminated unexpectedly"))?
    }

    async fn cleanup_staging(&self, request: SftpStagingCleanupRequest) -> Result<()> {
        let adapter = self.clone_for_worker();
        tokio::task::spawn_blocking(move || adapter.cleanup_staging_blocking(request))
            .await
            .map_err(|_| anyhow!("SFTP staging recovery worker terminated unexpectedly"))?
    }
}

impl OpenSshSftpAdapter {
    fn cleanup_staging_blocking(&self, request: SftpStagingCleanupRequest) -> Result<()> {
        request.verified_host.validate_for(&request.endpoint)?;
        if !valid_version_id(&request.version_id)
            || !valid_stage_uuid(&request.stage_uuid)
            || stage_uuid_from_version(&request.version_id)? != request.stage_uuid
            || request.entries.len() > MAX_STAGING_CLEANUP_COMMANDS
            || request.credential().is_empty()
            || request.credential().contains(&0)
        {
            bail!("SFTP staging ownership record is invalid")
        }
        let workspace = PrivateWorkspace::create()?;
        write_private_file(
            &workspace.known_hosts,
            request.verified_host.known_hosts_line.as_bytes(),
        )?;
        write_private_file(&workspace.identity, request.credential())?;
        let paths = remote_version_paths(
            Path::new(&request.endpoint.remote_path),
            &request.version_id,
            &request.stage_uuid,
        )?;
        if !remote_stage_exists(self, &request.endpoint, &workspace, &paths.stage)? {
            return Ok(());
        }
        let commands = staging_cleanup_commands_from_entries(&paths.stage, &request.entries)?;
        self.run_sftp_batch(
            &request.endpoint,
            &workspace,
            &commands,
            "SFTP owned staging recovery",
            None,
            None,
        )?;
        Ok(())
    }

    fn verified_known_host(&self, endpoint: &SftpEndpoint) -> Result<String> {
        let cache_key = format!(
            "{}:{}:{}",
            endpoint.host, endpoint.port, endpoint.host_fingerprint
        );
        if let Some(line) = self
            .verified_host_keys
            .lock()
            .map_err(|_| anyhow!("SFTP verified host-key cache is poisoned"))?
            .get(&cache_key)
            .cloned()
        {
            return Ok(line);
        }
        let line = self.matching_known_host(endpoint)?;
        let mut cache = self
            .verified_host_keys
            .lock()
            .map_err(|_| anyhow!("SFTP verified host-key cache is poisoned"))?;
        if cache.len() >= 64
            && let Some(oldest_key) = cache.keys().next().cloned()
        {
            cache.remove(&oldest_key);
        }
        cache.insert(cache_key, line.clone());
        Ok(line)
    }

    fn clone_for_worker(&self) -> Self {
        Self {
            ssh_keyscan: self.ssh_keyscan.clone(),
            ssh_keygen: self.ssh_keygen.clone(),
            sftp: self.sftp.clone(),
            verified_host_keys: Arc::clone(&self.verified_host_keys),
        }
    }

    fn upload_blocking(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
        // The SFTP session itself checks this verified key using StrictHostKeyChecking. DNS or
        // routing changes between the scan and authentication therefore fail closed.
        request.verified_host.validate_for(&request.endpoint)?;
        if request.credential().contains(&0) {
            bail!("SFTP private key contains a NUL byte")
        }
        let workspace = PrivateWorkspace::create()?;
        let snapshot = workspace.path.join("source");
        let snapshot_stats = snapshot_managed_source(
            &request.source,
            &request.source_root,
            &snapshot,
            request.max_bytes,
        )?;
        if snapshot_stats.files != request.files || snapshot_stats.bytes != request.bytes {
            bail!("SFTP source changed after its managed-root inspection")
        }
        if staging_ownership_entries(&snapshot)? != request.staging_entries {
            bail!("SFTP source paths changed after staging ownership was journaled")
        }
        let signing_key_bytes: [u8; 32] = request
            .manifest_signing_key
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("SFTP manifest signing key has an invalid size"))?;
        let manifest = build_signed_manifest(
            &snapshot,
            &request.plan_id,
            &request.version_id,
            &SigningKey::from_bytes(&signing_key_bytes),
        )?;
        let manifest_path = workspace.path.join("manifest.json");
        write_private_file(&manifest_path, &manifest)?;
        write_private_file(
            &workspace.known_hosts,
            request.verified_host.known_hosts_line.as_bytes(),
        )?;
        write_private_file(&workspace.identity, request.credential())?;
        let local = sftp_quote(&snapshot)?;
        let version = remote_version_paths(
            Path::new(&request.endpoint.remote_path),
            &request.version_id,
            stage_uuid_from_version(&request.version_id)?,
        )?;
        let stage = sftp_quote(&version.stage)?;
        let staged_source = sftp_quote(&version.stage.join("source"))?;
        let staged_payload = sftp_quote(&version.stage.join("payload"))?;
        let local_manifest = sftp_quote(&manifest_path)?;
        let staged_manifest = sftp_quote(&version.stage.join(MANIFEST_FILENAME))?;
        let published = sftp_quote(&version.published)?;

        // OpenSSH's SFTP `lumask` controls the mode sent with mkdir. Keep creation separate so
        // a collision cannot be followed by chmod, upload, or cleanup against an unowned path.
        let create_stage = format!("lumask 077\nmkdir {stage}\n");
        self.run_sftp_batch(
            &request.endpoint,
            &workspace,
            &create_stage,
            "SFTP private staging creation",
            None,
            None,
        )?;
        // OpenSSH's recursive put places the local basename inside an existing remote directory.
        // The payload and signed manifest are moved together when the complete stage is renamed.
        let commands = format!(
            "put -r -- {local} {stage}\nrename {staged_source} {staged_payload}\nput {local_manifest} {staged_manifest}\nrename {stage} {published}\n"
        );
        let transfer = self.run_sftp_batch(
            &request.endpoint,
            &workspace,
            &commands,
            "SFTP version publication",
            None,
            None,
        );
        if let Err(error) = transfer {
            let publication =
                self.remote_manifest_matches(&request.endpoint, &workspace, &version, &manifest);
            // A failed transfer may have committed the final rename. Cleanup is attempted only
            // when the exact stage still resolves to its own path; a symlink, missing path, or
            // failed inspection never receives rm/rmdir commands.
            let cleanup =
                match remote_stage_exists(self, &request.endpoint, &workspace, &version.stage) {
                    Ok(false) => Ok(()),
                    Ok(true) => {
                        staging_cleanup_commands(&version.stage, &snapshot).and_then(|commands| {
                            self.run_sftp_batch(
                                &request.endpoint,
                                &workspace,
                                &commands,
                                "SFTP owned staging cleanup",
                                None,
                                None,
                            )
                            .map(|_| ())
                        })
                    }
                    Err(error) => Err(error).context("verify SFTP stage ownership before cleanup"),
                };
            match publication {
                Ok(true) => {
                    // The remote rename may have committed before the server or connection
                    // dropped its response. An exact copy of this attempt's signed manifest at
                    // the final path proves the staged directory was atomically published.
                    if let Err(cleanup_error) = cleanup {
                        return Err(error).context(format!(
                            "SFTP publication was verified, but owned staging cleanup remains unresolved: {cleanup_error:#}"
                        ));
                    }
                    return Ok(SftpTransferReport {
                        files: snapshot_stats.files,
                        bytes: snapshot_stats.bytes,
                        remote_path: version.published.to_string_lossy().into_owned(),
                    });
                }
                Ok(false) => {
                    return match cleanup {
                        Ok(()) => Err(error).context(format!(
                            "SFTP publication was not confirmed; incomplete staging may remain at {}",
                            version.stage.display()
                        )),
                        Err(cleanup_error) => Err(error).context(format!(
                            "SFTP publication was not confirmed and owned staging cleanup failed ({cleanup_error:#}); staging may remain at {}",
                            version.stage.display()
                        )),
                    };
                }
                Err(recovery_error) => {
                    let cleanup_detail = cleanup
                        .err()
                        .map(|cleanup_error| {
                            format!("; owned staging cleanup failed ({cleanup_error:#})")
                        })
                        .unwrap_or_default();
                    return Err(error).context(format!(
                        "SFTP publication state could not be confirmed ({recovery_error:#}){cleanup_detail}; staging may remain at {} and the final version may have committed",
                        version.stage.display()
                    ));
                }
            }
        }

        // The rename already committed the version. Failure to remove the now-empty staging
        // directory must not turn a successful publication into an ambiguous client error.
        let cleanup = format!("rmdir {stage}\n");
        let _ = self.run_sftp_batch(
            &request.endpoint,
            &workspace,
            &cleanup,
            "SFTP empty staging cleanup",
            None,
            None,
        );
        Ok(SftpTransferReport {
            files: snapshot_stats.files,
            bytes: snapshot_stats.bytes,
            remote_path: version.published.to_string_lossy().into_owned(),
        })
    }

    fn remote_manifest_matches(
        &self,
        endpoint: &SftpEndpoint,
        workspace: &PrivateWorkspace,
        version: &RemoteVersionPaths,
        expected_manifest: &[u8],
    ) -> Result<bool> {
        let local_manifest = workspace.path.join("publication-check-manifest.json");
        let remote_manifest = version.published.join(MANIFEST_FILENAME);
        let command = format!(
            "get {} {}\n",
            sftp_quote(&remote_manifest)?,
            sftp_quote(&local_manifest)?
        );
        self.run_sftp_batch(
            endpoint,
            workspace,
            &command,
            "SFTP publication reconciliation",
            Some(MAX_MANIFEST_BYTES),
            None,
        )?;
        let metadata = fs::symlink_metadata(&local_manifest)
            .context("inspect reconciled SFTP publication manifest")?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_MANIFEST_BYTES
        {
            bail!("reconciled SFTP publication manifest is not a bounded regular file")
        }
        Ok(
            fs::read(local_manifest).context("read reconciled SFTP publication manifest")?
                == expected_manifest,
        )
    }

    fn list_versions_blocking(&self, request: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
        request.verified_host.validate_for(&request.endpoint)?;
        if request.credential().is_empty() || request.credential().contains(&0) {
            bail!("SFTP private key has an invalid size or contains a NUL byte")
        }
        let workspace = PrivateWorkspace::create()?;
        write_private_file(
            &workspace.known_hosts,
            request.verified_host.known_hosts_line.as_bytes(),
        )?;
        write_private_file(&workspace.identity, request.credential())?;
        let root = sftp_quote(Path::new(&request.endpoint.remote_path))?;
        let output = self.run_sftp_batch(
            &request.endpoint,
            &workspace,
            &format!("ls -1 {root}\n"),
            "SFTP version listing",
            None,
            None,
        )?;
        parse_remote_versions(&request.endpoint.remote_path, &output)
    }

    fn fetch_manifest_blocking(&self, request: SftpManifestRequest) -> Result<Vec<u8>> {
        request.verified_host.validate_for(&request.endpoint)?;
        if !valid_version_id(&request.version_id)
            || request.credential().is_empty()
            || request.credential().contains(&0)
        {
            bail!("SFTP manifest request is invalid")
        }
        let workspace = PrivateWorkspace::create()?;
        write_private_file(
            &workspace.known_hosts,
            request.verified_host.known_hosts_line.as_bytes(),
        )?;
        write_private_file(&workspace.identity, request.credential())?;
        let remote = Path::new(&request.endpoint.remote_path)
            .join(&request.version_id)
            .join(MANIFEST_FILENAME);
        let local = workspace.path.join("manifest.json");
        self.run_sftp_batch(
            &request.endpoint,
            &workspace,
            &format!("get {} {}\n", sftp_quote(&remote)?, sftp_quote(&local)?),
            "SFTP manifest download",
            Some(MAX_MANIFEST_BYTES),
            None,
        )?;
        let metadata = fs::symlink_metadata(&local).context("inspect downloaded SFTP manifest")?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_MANIFEST_BYTES
        {
            bail!("downloaded SFTP manifest is not a bounded regular file")
        }
        fs::read(local).context("read downloaded SFTP manifest")
    }

    fn download_payload_blocking(&self, request: SftpPayloadRequest) -> Result<()> {
        request.verified_host.validate_for(&request.endpoint)?;
        if !valid_version_id(&request.version_id)
            || !(1..=MAX_TRANSFER_BYTES).contains(&request.max_bytes)
            || request.credential().is_empty()
            || request.credential().contains(&0)
        {
            bail!("SFTP payload download request is invalid")
        }
        let destination_metadata = fs::symlink_metadata(&request.destination)
            .context("inspect SFTP restore staging directory")?;
        if destination_metadata.file_type().is_symlink() || !destination_metadata.is_dir() {
            bail!("SFTP restore staging destination must be a real directory")
        }
        if fs::read_dir(&request.destination)?.next().is_some() {
            bail!("SFTP restore staging destination must be empty")
        }
        let workspace = PrivateWorkspace::create()?;
        write_private_file(
            &workspace.known_hosts,
            request.verified_host.known_hosts_line.as_bytes(),
        )?;
        write_private_file(&workspace.identity, request.credential())?;
        let remote = Path::new(&request.endpoint.remote_path)
            .join(&request.version_id)
            .join("payload");
        let command = format!(
            "get -r {} {}\n",
            sftp_quote(&remote)?,
            sftp_quote(&request.destination)?
        );
        self.run_sftp_batch(
            &request.endpoint,
            &workspace,
            &command,
            "SFTP payload download",
            Some(request.max_bytes),
            Some((request.destination, request.max_bytes)),
        )?;
        Ok(())
    }

    fn run_sftp_batch(
        &self,
        endpoint: &SftpEndpoint,
        workspace: &PrivateWorkspace,
        commands: &str,
        description: &str,
        max_new_file_size: Option<u64>,
        monitored_tree: Option<(PathBuf, u64)>,
    ) -> Result<String> {
        write_private_file(&workspace.batch, commands.as_bytes())?;
        let destination = format!("{}@{}", endpoint.username, endpoint.host);
        let mut command = Command::new(&self.sftp);
        command
            .arg("-F")
            .arg("/dev/null")
            .arg("-P")
            .arg(endpoint.port.to_string())
            .arg("-oBatchMode=yes")
            .arg("-oIdentitiesOnly=yes")
            .arg("-oPasswordAuthentication=no")
            .arg("-oKbdInteractiveAuthentication=no")
            .arg("-oStrictHostKeyChecking=yes")
            .arg(format!(
                "-oUserKnownHostsFile={}",
                workspace.known_hosts.display()
            ))
            .arg("-oGlobalKnownHostsFile=/dev/null")
            .arg("-i")
            .arg(&workspace.identity)
            .arg("-b")
            .arg(&workspace.batch)
            .arg("--")
            .arg(destination)
            .env_clear()
            .env("HOME", &workspace.path)
            .env("LANG", "C")
            .env("PATH", "/usr/bin:/bin");
        bounded_command_limited(&mut command, description, max_new_file_size, monitored_tree)
    }
}

struct RemoteVersionPaths {
    stage: PathBuf,
    published: PathBuf,
}

fn new_version_id() -> Result<String> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    let id = uuid::Uuid::new_v4();
    Ok(format!("version-{timestamp}-{id}"))
}

fn remote_version_paths(
    root: &Path,
    version_id: &str,
    stage_uuid: &str,
) -> Result<RemoteVersionPaths> {
    if !valid_version_id(version_id) || !valid_stage_uuid(stage_uuid) {
        bail!("SFTP version id is invalid")
    }
    Ok(RemoteVersionPaths {
        stage: root.join(format!(".homekhelper-staging-{stage_uuid}")),
        published: root.join(version_id),
    })
}

fn remote_stage_exists(
    adapter: &OpenSshSftpAdapter,
    endpoint: &SftpEndpoint,
    workspace: &PrivateWorkspace,
    stage: &Path,
) -> Result<bool> {
    // OpenSSH's sftp client has no `ls -d` option. `cd` followed by `pwd` both proves this
    // exact path is a directory and detects a staging symlink because pwd resolves it.
    let command = format!("cd {}\npwd\n", sftp_quote(stage)?);
    let output = match adapter.run_sftp_batch(
        endpoint,
        workspace,
        &command,
        "SFTP owned staging inspection",
        None,
        None,
    ) {
        Ok(output) => output,
        Err(error)
            if error
                .to_string()
                .to_ascii_lowercase()
                .contains("no such file or directory") =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let remote_path = output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Remote working directory: "))
        .context("SFTP staging inspection returned no working directory")?;
    if remote_path == stage.to_str().context("SFTP staging path is not UTF-8")? {
        Ok(true)
    } else {
        bail!("SFTP owned staging path resolved outside its exact recorded name")
    }
}

fn stage_uuid_from_version(version_id: &str) -> Result<&str> {
    if !valid_version_id(version_id) {
        bail!("SFTP version id is invalid")
    }
    let (_, uuid) = version_id
        .split_once('-')
        .context("SFTP version id has no staging UUID")?;
    let (_, uuid) = uuid
        .split_once('-')
        .context("SFTP version id has no staging UUID")?;
    if !valid_stage_uuid(uuid) {
        bail!("SFTP staging UUID is invalid")
    }
    Ok(uuid)
}

fn valid_stage_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.hyphenated().to_string() == value)
}

/// Build a bounded, best-effort SFTP cleanup batch for an interrupted upload. The commands
/// target only paths present in the local immutable snapshot and never touch the published
/// version directory. SFTP's `-` batch prefix lets cleanup continue when an upload stopped
/// before creating a particular file or directory.
fn staging_cleanup_commands(stage: &Path, snapshot: &Path) -> Result<String> {
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut path_bytes = 0;
    collect_staging_entries(
        snapshot,
        snapshot,
        &mut files,
        &mut directories,
        &mut path_bytes,
    )?;
    if files.len().saturating_add(directories.len()) > MAX_STAGING_CLEANUP_COMMANDS {
        bail!("SFTP staging cleanup exceeds its command limit")
    }

    let mut entries = Vec::with_capacity(files.len() + directories.len());
    entries.extend(files.into_iter().map(|path| {
        SftpStagingEntry {
            path: path
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/"),
            is_directory: false,
        }
    }));
    entries.extend(directories.into_iter().map(|path| {
        SftpStagingEntry {
            path: path
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/"),
            is_directory: true,
        }
    }));
    staging_cleanup_commands_from_entries(stage, &entries)
}

fn staging_ownership_entries(snapshot: &Path) -> Result<Vec<SftpStagingEntry>> {
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut path_bytes = 0;
    collect_staging_entries(
        snapshot,
        snapshot,
        &mut files,
        &mut directories,
        &mut path_bytes,
    )?;
    if files.len().saturating_add(directories.len()) > MAX_STAGING_CLEANUP_COMMANDS {
        bail!("SFTP staging ownership journal exceeds its entry limit")
    }
    let mut entries = Vec::with_capacity(files.len() + directories.len());
    entries.extend(files.into_iter().map(|path| {
        SftpStagingEntry {
            path: path
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/"),
            is_directory: false,
        }
    }));
    entries.extend(directories.into_iter().map(|path| {
        SftpStagingEntry {
            path: path
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/"),
            is_directory: true,
        }
    }));
    entries.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.is_directory.cmp(&right.is_directory))
    });
    Ok(entries)
}

fn staging_journal_key(plan_id: &str, version_id: &str) -> String {
    format!("{plan_id}--{version_id}")
}

fn validate_staging_ownership(key: &str, record: &SftpStagingOwnership) -> Result<()> {
    if !portable_identifier(&record.plan_id)
        || !valid_version_id(&record.version_id)
        || stage_uuid_from_version(&record.version_id)? != record.stage_uuid
        || !valid_stage_uuid(&record.stage_uuid)
        || !portable_identifier(&record.credential_secret_key)
        || key != staging_journal_key(&record.plan_id, &record.version_id)
        || !valid_hostname(&record.endpoint.host)
        || record.endpoint.port == 0
        || !valid_username(&record.endpoint.username)
        || !valid_fingerprint(&record.endpoint.host_fingerprint)
    {
        bail!("SFTP staging ownership identity is invalid")
    }
    let remote_root = Path::new(&record.endpoint.remote_path);
    if record.endpoint.remote_path.len() > 512
        || !remote_root.is_absolute()
        || remote_root
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("SFTP staging ownership destination is invalid")
    }
    if record.entries.len() > MAX_STAGING_CLEANUP_COMMANDS {
        bail!("SFTP staging ownership entry count is invalid")
    }
    if record.files > MAX_TRANSFER_FILES
        || record.bytes > MAX_TRANSFER_BYTES
        || record.files
            != record
                .entries
                .iter()
                .filter(|entry| !entry.is_directory)
                .count() as u64
    {
        bail!("SFTP staging ownership transfer limits are invalid")
    }
    let mut previous: Option<(&str, bool)> = None;
    let mut total_path_bytes = 0_usize;
    for entry in &record.entries {
        validate_manifest_path(&entry.path)?;
        total_path_bytes = total_path_bytes.saturating_add(entry.path.len());
        if total_path_bytes > MAX_STAGING_CLEANUP_BYTES {
            bail!("SFTP staging ownership journal exceeds its path limit")
        }
        let current = (entry.path.as_str(), entry.is_directory);
        if previous.is_some_and(|previous| previous >= current) {
            bail!("SFTP staging ownership entries are duplicated or unsorted")
        }
        previous = Some(current);
    }
    Ok(())
}

fn staging_cleanup_commands_from_entries(
    stage: &Path,
    entries: &[SftpStagingEntry],
) -> Result<String> {
    if entries.len() > MAX_STAGING_CLEANUP_COMMANDS {
        bail!("SFTP staging cleanup exceeds its command limit")
    }
    let mut files = Vec::new();
    let mut directories = Vec::new();
    for entry in entries {
        validate_manifest_path(&entry.path)?;
        if entry.is_directory {
            directories.push(PathBuf::from(&entry.path));
        } else {
            files.push(PathBuf::from(&entry.path));
        }
    }
    let mut commands = String::new();
    let manifest = stage.join(MANIFEST_FILENAME);
    append_staging_cleanup_command(
        &mut commands,
        format!("-rm -f {}\n", sftp_quote(&manifest)?),
    )?;
    for relative in &files {
        for root in ["source", "payload"] {
            let path = stage.join(root).join(relative);
            append_staging_cleanup_command(
                &mut commands,
                format!("-rm -f {}\n", sftp_quote(&path)?),
            )?;
        }
    }

    directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for relative in &directories {
        for root in ["source", "payload"] {
            let path = stage.join(root).join(relative);
            append_staging_cleanup_command(
                &mut commands,
                format!("-rmdir {}\n", sftp_quote(&path)?),
            )?;
        }
    }
    for root in ["source", "payload"] {
        append_staging_cleanup_command(
            &mut commands,
            format!("-rmdir {}\n", sftp_quote(&stage.join(root))?),
        )?;
    }
    append_staging_cleanup_command(&mut commands, format!("rmdir {}\n", sftp_quote(stage)?))?;
    Ok(commands)
}

fn append_staging_cleanup_command(commands: &mut String, line: String) -> Result<()> {
    if commands.len().saturating_add(line.len()) > MAX_STAGING_CLEANUP_BYTES {
        bail!("SFTP staging cleanup exceeds its size limit")
    }
    commands.push_str(&line);
    Ok(())
}

fn collect_staging_entries(
    root: &Path,
    directory: &Path,
    files: &mut Vec<PathBuf>,
    directories: &mut Vec<PathBuf>,
    total_path_bytes: &mut usize,
) -> Result<()> {
    let mut entries = fs::read_dir(directory)
        .with_context(|| format!("read SFTP snapshot directory {}", directory.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).context("inspect SFTP cleanup entry")?;
        if metadata.file_type().is_symlink() {
            bail!("SFTP cleanup snapshot contains a symlink")
        }
        let relative = path
            .strip_prefix(root)
            .context("resolve SFTP cleanup relative path")?;
        let relative_text = relative
            .to_str()
            .context("SFTP cleanup paths must be valid UTF-8")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        validate_manifest_path(&relative_text)?;
        *total_path_bytes = total_path_bytes.saturating_add(relative_text.len());
        if *total_path_bytes > MAX_STAGING_CLEANUP_BYTES {
            bail!("SFTP staging ownership paths exceed their size limit")
        }
        if metadata.is_dir() {
            directories.push(PathBuf::from(relative_text));
            collect_staging_entries(root, &path, files, directories, total_path_bytes)?;
        } else if metadata.is_file() {
            files.push(PathBuf::from(relative_text));
        } else {
            bail!("SFTP cleanup snapshot contains a non-regular entry")
        }
        if files.len().saturating_add(directories.len()) > MAX_STAGING_CLEANUP_COMMANDS {
            bail!("SFTP staging cleanup exceeds its command limit")
        }
    }
    Ok(())
}

fn valid_version_id(value: &str) -> bool {
    let Some(value) = value.strip_prefix("version-") else {
        return false;
    };
    let Some((timestamp, nonce)) = value.split_once('-') else {
        return false;
    };
    !timestamp.is_empty()
        && timestamp.len() <= 20
        && timestamp.bytes().all(|byte| byte.is_ascii_digit())
        && uuid::Uuid::parse_str(nonce).is_ok_and(|parsed| parsed.hyphenated().to_string() == nonce)
}

fn build_signed_manifest(
    payload_root: &Path,
    plan_id: &str,
    version_id: &str,
    signing_key: &SigningKey,
) -> Result<Vec<u8>> {
    if !portable_identifier(plan_id) || !valid_version_id(version_id) {
        bail!("SFTP manifest identity is invalid")
    }
    let mut files = Vec::new();
    let mut total_bytes = 0_u64;
    collect_manifest_files(payload_root, payload_root, &mut files, &mut total_bytes)?;
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let content = SftpManifestContent {
        schema_version: MANIFEST_SCHEMA_VERSION,
        plan_id: plan_id.into(),
        version_id: version_id.into(),
        files,
    };
    let canonical_content = serde_json::to_vec(&content)?;
    let signature = signing_key.sign(&canonical_content);
    let signed = SignedSftpManifest {
        content,
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    };
    let encoded = serde_json::to_vec(&signed)?;
    if encoded.len() > 64 * 1024 * 1024 {
        bail!("SFTP integrity manifest exceeds its size limit")
    }
    Ok(encoded)
}

fn collect_manifest_files(
    root: &Path,
    directory: &Path,
    output: &mut Vec<SftpManifestFile>,
    total_bytes: &mut u64,
) -> Result<()> {
    let mut entries = fs::read_dir(directory)
        .with_context(|| format!("read SFTP snapshot directory {}", directory.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).context("inspect SFTP manifest entry")?;
        if metadata.file_type().is_symlink() {
            bail!("SFTP snapshot contains a symlink")
        }
        if metadata.is_dir() {
            collect_manifest_files(root, &path, output, total_bytes)?;
            continue;
        }
        if !metadata.is_file() {
            bail!("SFTP snapshot contains a non-regular entry")
        }
        let relative = path
            .strip_prefix(root)
            .context("resolve SFTP snapshot relative path")?;
        let relative = relative
            .to_str()
            .context("SFTP backup paths must be valid UTF-8")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        validate_manifest_path(&relative)?;
        let mut file = open_source(&path, false).context("open SFTP manifest payload")?;
        let before = file.metadata()?;
        if !before.is_file() || !same_file(&metadata, &before) {
            bail!("SFTP snapshot file changed during manifest creation")
        }
        let mut hasher = Sha256::new();
        let mut size = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            size = size
                .checked_add(read as u64)
                .context("SFTP manifest file size overflow")?;
            *total_bytes = total_bytes
                .checked_add(read as u64)
                .context("SFTP manifest total size overflow")?;
            if *total_bytes > MAX_TRANSFER_BYTES {
                bail!("SFTP manifest exceeds its aggregate transfer limit")
            }
            hasher.update(&buffer[..read]);
        }
        let after = file.metadata()?;
        if !stable_metadata(&before, &after) || size != before.len() {
            bail!("SFTP snapshot changed during manifest creation")
        }
        output.push(SftpManifestFile {
            path: relative,
            size,
            sha256: format!("{:x}", hasher.finalize()),
        });
        if output.len() as u64 > MAX_TRANSFER_FILES {
            bail!("SFTP manifest exceeds its file-count limit")
        }
    }
    Ok(())
}

fn validate_manifest_path(value: &str) -> Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 32 * 1024
        || value.contains('\\')
        || value.chars().any(char::is_control)
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("SFTP manifest path is not a safe relative path")
    }
    Ok(())
}

fn verify_signed_manifest(
    encoded: &[u8],
    plan_id: &str,
    version_id: &str,
    verifying_key: &VerifyingKey,
) -> Result<SftpManifestContent> {
    if encoded.is_empty() || encoded.len() > 64 * 1024 * 1024 {
        bail!("SFTP integrity manifest has an invalid size")
    }
    let signed: SignedSftpManifest =
        serde_json::from_slice(encoded).context("parse SFTP integrity manifest")?;
    let content = signed.content;
    if content.schema_version != MANIFEST_SCHEMA_VERSION
        || content.plan_id != plan_id
        || content.version_id != version_id
        || content.files.len() as u64 > MAX_TRANSFER_FILES
    {
        bail!("SFTP integrity manifest identity or limits are invalid")
    }
    let mut previous: Option<&str> = None;
    let mut total_bytes = 0_u64;
    for file in &content.files {
        validate_manifest_path(&file.path)?;
        if file.sha256.len() != 64
            || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            || previous.is_some_and(|previous| previous >= file.path.as_str())
        {
            bail!("SFTP integrity manifest entries are invalid or unsorted")
        }
        previous = Some(&file.path);
        total_bytes = total_bytes
            .checked_add(file.size)
            .context("SFTP integrity manifest size overflow")?;
        if total_bytes > MAX_TRANSFER_BYTES {
            bail!("SFTP integrity manifest exceeds its transfer limit")
        }
    }
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(&signed.signature)
        .context("decode SFTP manifest signature")?;
    let signature =
        Signature::from_slice(&signature_bytes).context("parse SFTP manifest signature")?;
    verifying_key
        .verify(&serde_json::to_vec(&content)?, &signature)
        .context("verify SFTP manifest signature")?;
    Ok(content)
}

fn verify_payload_tree(root: &Path, expected: &[SftpManifestFile]) -> Result<()> {
    let mut actual = Vec::new();
    let mut total_bytes = 0_u64;
    collect_manifest_files(root, root, &mut actual, &mut total_bytes)?;
    actual.sort_by(|left, right| left.path.cmp(&right.path));
    if actual != expected {
        bail!("SFTP payload does not match its signed integrity manifest")
    }
    Ok(())
}

fn sync_and_publish_restore(source: &Path, destination: &Path) -> Result<()> {
    sync_and_publish_restore_with(source, destination, &mut |entry| {
        fs::File::open(entry)
            .with_context(|| {
                format!(
                    "open SFTP restore entry {} for synchronization",
                    entry.display()
                )
            })?
            .sync_all()
            .with_context(|| format!("synchronize SFTP restore entry {}", entry.display()))
    })
}

fn sync_and_publish_restore_with(
    source: &Path,
    destination: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    sync_restore_tree_with(source, sync_entry)?;
    publish_restore_no_replace(source, destination)
}

fn sync_restore_tree_with(
    path: &Path,
    sync_entry: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("inspect SFTP restore tree for sync")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("SFTP restore synchronization root is not a real directory")
    }
    for entry in fs::read_dir(path).context("read SFTP restore tree for sync")? {
        let entry = entry.context("read SFTP restore tree entry")?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child).context("inspect SFTP restore sync entry")?;
        if metadata.file_type().is_symlink() {
            bail!("SFTP restore synchronization tree contains a symbolic link")
        }
        if metadata.is_dir() {
            sync_restore_tree_with(&child, sync_entry)?;
        } else if metadata.is_file() {
            sync_entry(&child)?;
        } else {
            bail!("SFTP restore synchronization tree contains an unsupported entry")
        }
    }
    sync_entry(path)
        .with_context(|| format!("synchronize SFTP restore directory {}", path.display()))
}

fn sync_restore_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .context("open SFTP restore parent directory for synchronization")?
        .sync_all()
        .context("synchronize SFTP restore parent directory")
}

fn parse_remote_versions(root: &str, listing: &str) -> Result<Vec<SftpRemoteVersion>> {
    let root = Path::new(root);
    let root_text = root.to_string_lossy();
    let mut versions = Vec::new();
    for line in listing.lines() {
        let entry = line.trim();
        if entry.is_empty() {
            continue;
        }
        // OpenSSH's `ls -1 <directory>` may print full paths. Accept only the exact direct-child
        // names generated by this provider; arbitrary server-controlled output is ignored.
        let child = entry
            .strip_prefix(root_text.as_ref())
            .and_then(|child| child.strip_prefix('/'))
            .unwrap_or(entry);
        if child.contains('/') {
            continue;
        }
        if !valid_version_id(child) {
            continue;
        }
        let remote_path = root.join(child);
        if remote_path.parent() != Some(root) {
            continue;
        }
        versions.push(SftpRemoteVersion {
            id: child.to_owned(),
            remote_path: remote_path.to_string_lossy().into_owned(),
            integrity: SftpRemoteIntegrity::Unverified,
        });
        if versions.len() > MAX_TRANSFER_ENTRIES as usize {
            bail!("SFTP version listing exceeds its entry limit")
        }
    }
    versions.sort_by(|left, right| right.id.cmp(&left.id));
    if versions.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("SFTP version listing contains duplicate names")
    }
    Ok(versions)
}

struct PrivateWorkspace {
    path: PathBuf,
    known_hosts: PathBuf,
    identity: PathBuf,
    batch: PathBuf,
}

impl PrivateWorkspace {
    fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("homekhelper-sftp-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).context("create private SFTP workspace")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            known_hosts: path.join("known_hosts"),
            identity: path.join("identity"),
            batch: path.join("batch"),
            path,
        })
    }
}

impl Drop for PrivateWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    fs::write(path, contents).with_context(|| format!("write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn bounded_command(command: &mut Command, description: &str) -> Result<String> {
    bounded_command_limited(command, description, None, None)
}

fn bounded_command_limited(
    command: &mut Command,
    description: &str,
    max_new_file_size: Option<u64>,
    monitored_tree: Option<(PathBuf, u64)>,
) -> Result<String> {
    #[cfg(not(unix))]
    if max_new_file_size.is_some() || monitored_tree.is_some() {
        bail!("bounded SFTP downloads are unsupported on this platform")
    }
    #[cfg(unix)]
    if let Some(size) = max_new_file_size {
        use std::os::unix::process::CommandExt;
        // SAFETY: the child callback invokes only `setrlimit`, an async-signal-safe system call,
        // and captures a plain integer. It bounds files created by the OpenSSH child.
        unsafe {
            command.pre_exec(move || {
                let limit = libc::rlimit {
                    rlim_cur: size as libc::rlim_t,
                    rlim_max: size as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("start {description}"))?;
    let readers = start_bounded_output_readers(&mut child)?;
    let (status, stdout, stderr) =
        finish_bounded_output(&mut child, description, readers, monitored_tree)?;
    if !status.success() {
        bail!(
            "{description} failed with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        )
    }
    String::from_utf8(stdout).context("OpenSSH emitted non-UTF-8 output")
}

fn bounded_command_with_input(
    command: &mut Command,
    input: &[u8],
    description: &str,
) -> Result<String> {
    use std::io::Write;
    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("start {description}"))?;
    let output_readers = start_bounded_output_readers(&mut child)?;
    child
        .stdin
        .take()
        .context("OpenSSH fingerprint stdin unavailable")?
        .write_all(input)?;
    let (status, stdout, stderr) =
        finish_bounded_output(&mut child, description, output_readers, None)?;
    if !status.success() {
        bail!(
            "{description} failed with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        )
    }
    String::from_utf8(stdout).context("OpenSSH emitted non-UTF-8 output")
}

struct BoundedOutputReaders {
    exceeded_limit: Arc<AtomicBool>,
    stdout: JoinHandle<Result<Vec<u8>>>,
    stderr: JoinHandle<Result<Vec<u8>>>,
}

fn start_bounded_output_readers(child: &mut Child) -> Result<BoundedOutputReaders> {
    let exceeded_limit = Arc::new(AtomicBool::new(false));
    let stdout = child
        .stdout
        .take()
        .context("OpenSSH stdout pipe unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("OpenSSH stderr pipe unavailable")?;
    Ok(BoundedOutputReaders {
        stdout: spawn_bounded_reader(stdout, Arc::clone(&exceeded_limit)),
        stderr: spawn_bounded_reader(stderr, Arc::clone(&exceeded_limit)),
        exceeded_limit,
    })
}

fn spawn_bounded_reader(
    mut stream: impl Read + Send + 'static,
    exceeded_limit: Arc<AtomicBool>,
) -> JoinHandle<Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut captured = Vec::new();
        let mut buffer = [0_u8; 8192];
        loop {
            let read = match stream.read(&mut buffer) {
                Ok(read) => read,
                Err(error) => {
                    exceeded_limit.store(true, Ordering::Release);
                    return Err(error.into());
                }
            };
            if read == 0 {
                return Ok(captured);
            }
            let remaining = OPENSSH_OUTPUT_LIMIT.saturating_sub(captured.len());
            let retained = read.min(remaining);
            captured.extend_from_slice(&buffer[..retained]);
            if retained != read {
                exceeded_limit.store(true, Ordering::Release);
                // Continue draining without retaining data until the parent observes the flag
                // and terminates the child. This prevents a full pipe from blocking cleanup.
            }
        }
    })
}

fn directory_tree_size(root: &Path) -> Result<u64> {
    let metadata = fs::symlink_metadata(root).context("inspect downloaded SFTP payload")?;
    if metadata.file_type().is_symlink() {
        bail!("SFTP payload download created a symbolic link")
    }
    if metadata.is_file() {
        return Ok(metadata.len());
    }
    if !metadata.is_dir() {
        bail!("SFTP payload contains an unsupported filesystem entry")
    }
    let mut total = 0_u64;
    for entry in fs::read_dir(root).context("read downloaded SFTP payload")? {
        total = total
            .checked_add(directory_tree_size(&entry?.path())?)
            .context("downloaded SFTP payload size overflow")?;
    }
    Ok(total)
}

fn wait_for_command(
    child: &mut std::process::Child,
    description: &str,
    exceeded_limit: &AtomicBool,
    monitored_tree: Option<&(PathBuf, u64)>,
) -> Result<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + OPENSSH_TIMEOUT;
    loop {
        if exceeded_limit.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{description} produced excessive output")
        }
        if let Some((path, limit)) = monitored_tree {
            match directory_tree_size(path) {
                Ok(size) if size <= *limit => {}
                Ok(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    bail!("{description} exceeded its aggregate output limit")
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error).context(format!("inspect {description} output"));
                }
            }
        }
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{description} timed out")
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn finish_bounded_output(
    child: &mut Child,
    description: &str,
    readers: BoundedOutputReaders,
    monitored_tree: Option<(PathBuf, u64)>,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let status = wait_for_command(
        child,
        description,
        &readers.exceeded_limit,
        monitored_tree.as_ref(),
    )?;
    let stdout = readers
        .stdout
        .join()
        .map_err(|_| anyhow!("{description} stdout reader terminated unexpectedly"))??;
    let stderr = readers
        .stderr
        .join()
        .map_err(|_| anyhow!("{description} stderr reader terminated unexpectedly"))??;
    if readers.exceeded_limit.load(Ordering::Acquire) {
        bail!("{description} produced excessive output")
    }
    Ok((status, stdout, stderr))
}

fn sftp_quote(path: &Path) -> Result<String> {
    let value = path.to_str().context("SFTP path contains non-UTF-8 data")?;
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
        bail!("SFTP path contains an unsupported control character")
    }
    // OpenSSH's batch parser performs glob expansion after parsing quoted arguments. Quoting
    // protects spaces and command separators, but does not make these characters literal. Until
    // the adapter has a protocol-level way to address arbitrary remote names, refuse them so a
    // single managed path cannot expand into a different set of files or destinations.
    if value
        .bytes()
        .any(|byte| matches!(byte, b'*' | b'?' | b'[' | b']'))
    {
        bail!("SFTP path contains a glob metacharacter")
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

struct PreparedSftpSource {
    source: String,
    path: PathBuf,
    app_volume: bool,
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    max_bytes: u64,
}

pub struct BackupSftpPlugin {
    state: RwLock<Option<StateStore>>,
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    secrets: Option<Arc<dyn SecretStore>>,
    adapter: Option<Arc<dyn SftpTransferAdapter>>,
    snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>>,
    manifest_key_lock: tokio::sync::Mutex<()>,
    operation_gate: BackupOperationGate,
}

impl Default for BackupSftpPlugin {
    fn default() -> Self {
        Self {
            state: RwLock::new(None),
            source_root: PathBuf::from("data"),
            files_root: None,
            secrets: None,
            adapter: None,
            snapshot_manager: None,
            manifest_key_lock: tokio::sync::Mutex::new(()),
            operation_gate: BackupOperationGate::default(),
        }
    }
}

impl BackupSftpPlugin {
    /// Enable transfer execution with a managed source root and a trusted, capability-injected
    /// adapter. Production deployments may omit this constructor, leaving plan management
    /// available while every transfer fails closed.
    pub fn with_secret_store_and_adapter(
        source_root: impl Into<PathBuf>,
        secrets: Arc<dyn SecretStore>,
        adapter: Arc<dyn SftpTransferAdapter>,
    ) -> Self {
        Self {
            state: RwLock::new(None),
            source_root: source_root.into(),
            files_root: None,
            secrets: Some(secrets),
            adapter: Some(adapter),
            snapshot_manager: None,
            manifest_key_lock: tokio::sync::Mutex::new(()),
            operation_gate: BackupOperationGate::default(),
        }
    }

    /// Expose the managed file-explorer root through the explicit `files/<path>` prefix.
    /// Unprefixed source paths retain their existing managed-data meaning.
    pub fn with_files_root(mut self, files_root: impl Into<PathBuf>) -> Self {
        self.files_root = Some(files_root.into());
        self
    }

    pub fn with_snapshot_manager(mut self, manager: Arc<dyn AppVolumeSnapshotManager>) -> Self {
        self.snapshot_manager = Some(manager);
        self
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("SFTP backup state lock is poisoned"))?
            .clone()
            .context("SFTP backup plugin is not initialized")
    }

    fn list(&self) -> Result<Vec<SftpBackupPlan>> {
        let mut plans = self
            .store()?
            .list(PLANS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str::<SftpBackupPlan>(&value).map_err(Into::into))
            .collect::<Result<Vec<_>>>()?;
        plans.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(plans)
    }

    fn plan(&self, id: &str) -> Result<SftpBackupPlan> {
        if !portable_identifier(id) {
            bail!("SFTP backup plan id is invalid")
        }
        self.store()?
            .get(PLANS_NAMESPACE, id)?
            .context("SFTP backup plan does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    async fn run(&self, id: &str, source: &str, max_bytes: u64) -> Result<SftpTransferReport> {
        let _operation = self.operation_gate.enter()?;
        if !(1..=MAX_TRANSFER_BYTES).contains(&max_bytes) {
            bail!("SFTP transfer byte limit must be between 1 and {MAX_TRANSFER_BYTES}")
        }
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        if !plan.enabled {
            bail!("SFTP backup plan is disabled")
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
                PreparedSftpSource {
                    source: source.to_owned(),
                    path: prepared_path,
                    app_volume,
                    source_root,
                    files_root,
                    max_bytes,
                },
            )
            .await;
        prepared.finish(operation).await
    }

    async fn run_prepared(
        &self,
        plan: SftpBackupPlan,
        source: PreparedSftpSource,
    ) -> Result<SftpTransferReport> {
        let max_bytes = source.max_bytes;
        let inspected = tokio::task::spawn_blocking(move || {
            if source.app_volume {
                inspect_source_directory(&source.path, source.max_bytes)
            } else {
                inspect_managed_source(
                    &source.source_root,
                    source.files_root.as_deref(),
                    &source.source,
                    source.max_bytes,
                )
            }
        })
        .await
        .map_err(|_| anyhow!("SFTP source inspection worker terminated unexpectedly"))??;
        let endpoint = SftpEndpoint {
            host: plan.host,
            port: plan.port,
            username: plan.username,
            remote_path: plan.remote_path,
            host_fingerprint: plan.host_fingerprint,
        };
        let adapter = self
            .adapter
            .as_ref()
            .context("SFTP transfer adapter is unavailable")?;
        // This ordering is intentional: a host-key mismatch cannot cause SecretStore access.
        let verified_host = adapter.verify_host_key(&endpoint).await?;
        let manifest_signing_key = self.ensure_manifest_signing_key(&plan.id).await?;
        if let Some(report) = self.recover_pending_staging(&plan.id).await? {
            return Ok(report);
        }
        let version_id = new_version_id()?;
        let stage_uuid = stage_uuid_from_version(&version_id)?.to_owned();
        let entries = tokio::task::spawn_blocking({
            let source = inspected.path.clone();
            move || staging_ownership_entries(&source)
        })
        .await
        .map_err(|_| anyhow!("SFTP staging ownership worker terminated unexpectedly"))??;
        let ownership = SftpStagingOwnership {
            plan_id: plan.id.clone(),
            version_id: version_id.clone(),
            stage_uuid,
            endpoint: endpoint.clone(),
            credential_secret_key: plan.credential_secret_key.clone(),
            files: inspected.files,
            bytes: inspected.bytes,
            entries,
        };
        let journal_key = staging_journal_key(&plan.id, &version_id);
        validate_staging_ownership(&journal_key, &ownership)?;
        let ownership_json = serde_json::to_string(&ownership)?;
        if ownership_json.len() > MAX_STAGING_CLEANUP_BYTES {
            bail!("SFTP staging ownership journal exceeds its size limit")
        }
        let store = self.store()?;
        if store.list(STAGING_NAMESPACE)?.len() >= MAX_PENDING_STAGING_RECORDS {
            bail!("SFTP staging ownership journal is full")
        }
        let credential = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?
            .get(SECRET_NAMESPACE, &plan.credential_secret_key)
            .await?
            .context("SFTP credential is not present in SecretStore")?;
        if credential.is_empty() || credential.len() > 64 * 1024 {
            bail!("SFTP credential has an invalid size")
        }
        store.put(STAGING_NAMESPACE, &journal_key, &ownership_json)?;
        let transfer = adapter
            .upload(SftpTransferRequest {
                endpoint,
                verified_host,
                plan_id: plan.id,
                version_id,
                source: inspected.path,
                source_root: inspected.root,
                staging_entries: ownership.entries.clone(),
                files: inspected.files,
                bytes: inspected.bytes,
                max_bytes,
                manifest_signing_key,
                credential: Zeroizing::new(credential),
            })
            .await;
        if transfer.is_ok() {
            // The remote rename is immutable and complete. If local journal cleanup fails, a
            // later run retries only the exact owned staging ID; the published version is never
            // a cleanup target.
            let _ = store.delete(STAGING_NAMESPACE, &journal_key);
        }
        transfer
    }

    async fn recover_pending_staging(&self, plan_id: &str) -> Result<Option<SftpTransferReport>> {
        let store = self.store()?;
        let prefix = format!("{plan_id}--");
        let all_records = store.list(STAGING_NAMESPACE)?;
        if all_records.len() > MAX_PENDING_STAGING_RECORDS {
            bail!("SFTP staging recovery exceeds its journal limit")
        }
        let mut records = all_records
            .into_iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .collect::<Vec<_>>();
        records.sort_by(|left, right| left.0.cmp(&right.0));
        if records.len() > MAX_PENDING_STAGING_RECORDS {
            bail!("SFTP staging recovery exceeds its pending-record limit")
        }
        let adapter = self
            .adapter
            .as_ref()
            .context("SFTP transfer adapter is unavailable")?;
        let secrets = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?;
        let mut reconciled_report = None;
        for (key, encoded) in records {
            if encoded.len() > MAX_STAGING_CLEANUP_BYTES {
                bail!("SFTP staging ownership journal exceeds its size limit")
            }
            let record: SftpStagingOwnership = serde_json::from_str(&encoded)
                .context("SFTP staging ownership journal is corrupted")?;
            validate_staging_ownership(&key, &record)?;
            let verified_host = adapter.verify_host_key(&record.endpoint).await?;
            let credential = secrets
                .get(SECRET_NAMESPACE, &record.credential_secret_key)
                .await?
                .context("SFTP staging recovery credential is missing")?;
            if credential.is_empty() || credential.len() > 64 * 1024 {
                bail!("SFTP staging recovery credential has an invalid size")
            }
            let versions = adapter
                .list_versions(SftpListRequest {
                    endpoint: record.endpoint.clone(),
                    verified_host: verified_host.clone(),
                    credential: Zeroizing::new(credential.clone()),
                })
                .await
                .context("inspect remote SFTP versions during recovery")?;
            if versions
                .iter()
                .any(|version| version.id == record.version_id)
            {
                let encoded = adapter
                    .fetch_manifest(SftpManifestRequest {
                        endpoint: record.endpoint.clone(),
                        verified_host: verified_host.clone(),
                        version_id: record.version_id.clone(),
                        credential: Zeroizing::new(credential.clone()),
                    })
                    .await
                    .context("read SFTP manifest for a possibly published interrupted transfer")?;
                let public_key = store
                    .get(SIGNING_PUBLIC_NAMESPACE, &record.plan_id)?
                    .context("SFTP staging recovery trust key is missing")?;
                let public_key = URL_SAFE_NO_PAD
                    .decode(public_key)
                    .context("decode SFTP staging recovery trust key")?;
                let public_key: [u8; 32] = public_key
                    .try_into()
                    .map_err(|_| anyhow!("SFTP staging recovery trust key has an invalid size"))?;
                verify_signed_manifest(
                    &encoded,
                    &record.plan_id,
                    &record.version_id,
                    &VerifyingKey::from_bytes(&public_key)
                        .context("parse SFTP staging recovery trust key")?,
                )
                .context("verify possibly published SFTP version during recovery")?;
                // The exact immutable version is authenticated by the pinned per-plan signing
                // key. Atomic rename moved the owned staging tree, so clear its journal without
                // ever targeting the published version.
                store.delete(STAGING_NAMESPACE, &key)?;
                reconciled_report = Some(SftpTransferReport {
                    files: record.files,
                    bytes: record.bytes,
                    remote_path: record.endpoint.remote_path.trim_end_matches('/').to_owned()
                        + "/"
                        + &record.version_id,
                });
                continue;
            }
            adapter
                .cleanup_staging(SftpStagingCleanupRequest {
                    endpoint: record.endpoint,
                    verified_host,
                    version_id: record.version_id,
                    stage_uuid: record.stage_uuid,
                    entries: record.entries,
                    credential: Zeroizing::new(credential),
                })
                .await
                .context("recover owned SFTP staging directory")?;
            store.delete(STAGING_NAMESPACE, &key)?;
        }
        Ok(reconciled_report)
    }

    fn staging_status(&self, plan_id: &str) -> Result<Vec<serde_json::Value>> {
        let prefix = format!("{plan_id}--");
        let mut statuses = self
            .store()?
            .list(STAGING_NAMESPACE)?
            .into_iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(key, encoded)| {
                if encoded.len() > MAX_STAGING_CLEANUP_BYTES {
                    bail!("SFTP staging ownership journal exceeds its size limit")
                }
                let record: SftpStagingOwnership = serde_json::from_str(&encoded)
                    .context("SFTP staging ownership journal is corrupted")?;
                validate_staging_ownership(&key, &record)?;
                Ok(serde_json::json!({
                    "plan_id": record.plan_id,
                    "version_id": record.version_id,
                    "entry_count": record.entries.len(),
                    "status": "recovery_pending"
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        statuses.sort_by(|left, right| {
            left["version_id"]
                .as_str()
                .cmp(&right["version_id"].as_str())
        });
        Ok(statuses)
    }

    async fn recover_staging_confirmed(
        &self,
        plan_id: &str,
        version_id: &str,
        confirmation: &str,
    ) -> Result<()> {
        let _operation = self.operation_gate.enter()?;
        if !valid_version_id(version_id)
            || confirmation != format!("recover-sftp-staging:{version_id}")
        {
            bail!("SFTP staging recovery confirmation does not match the version")
        }
        let store = self.store()?;
        let key = staging_journal_key(plan_id, version_id);
        let encoded = store
            .get(STAGING_NAMESPACE, &key)?
            .context("SFTP staging ownership record does not exist")?;
        if encoded.len() > MAX_STAGING_CLEANUP_BYTES {
            bail!("SFTP staging ownership journal exceeds its size limit")
        }
        let record: SftpStagingOwnership = serde_json::from_str(&encoded)
            .context("SFTP staging ownership journal is corrupted")?;
        validate_staging_ownership(&key, &record)?;
        let adapter = self
            .adapter
            .as_ref()
            .context("SFTP transfer adapter is unavailable")?;
        let verified_host = adapter.verify_host_key(&record.endpoint).await?;
        let credential = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?
            .get(SECRET_NAMESPACE, &record.credential_secret_key)
            .await?
            .context("SFTP staging recovery credential is missing")?;
        if credential.is_empty() || credential.len() > 64 * 1024 {
            bail!("SFTP staging recovery credential has an invalid size")
        }
        adapter
            .cleanup_staging(SftpStagingCleanupRequest {
                endpoint: record.endpoint,
                verified_host,
                version_id: record.version_id,
                stage_uuid: record.stage_uuid,
                entries: record.entries,
                credential: Zeroizing::new(credential),
            })
            .await?;
        store.delete(STAGING_NAMESPACE, &key)?;
        Ok(())
    }

    async fn versions(&self, id: &str) -> Result<Vec<SftpRemoteVersion>> {
        let _operation = self.operation_gate.enter()?;
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        if !plan.enabled {
            bail!("SFTP backup plan is disabled")
        }
        let endpoint = SftpEndpoint {
            host: plan.host,
            port: plan.port,
            username: plan.username,
            remote_path: plan.remote_path,
            host_fingerprint: plan.host_fingerprint,
        };
        let adapter = self
            .adapter
            .as_ref()
            .context("SFTP transfer adapter is unavailable")?;
        // Do not read the credential until the configured host key has been matched.
        let verified_host = adapter.verify_host_key(&endpoint).await?;
        let credential = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?
            .get(SECRET_NAMESPACE, &plan.credential_secret_key)
            .await?
            .context("SFTP credential is not present in SecretStore")?;
        if credential.is_empty() || credential.len() > 64 * 1024 {
            bail!("SFTP credential has an invalid size")
        }
        adapter
            .list_versions(SftpListRequest {
                endpoint,
                verified_host,
                credential: Zeroizing::new(credential),
            })
            .await
    }

    async fn verify_manifest(&self, id: &str, version_id: &str) -> Result<serde_json::Value> {
        let _operation = self.operation_gate.enter()?;
        if !valid_version_id(version_id) {
            bail!("SFTP version id is invalid")
        }
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        if !plan.enabled {
            bail!("SFTP backup plan is disabled")
        }
        let endpoint = SftpEndpoint {
            host: plan.host,
            port: plan.port,
            username: plan.username,
            remote_path: plan.remote_path,
            host_fingerprint: plan.host_fingerprint,
        };
        let adapter = self
            .adapter
            .as_ref()
            .context("SFTP transfer adapter is unavailable")?;
        let verified_host = adapter.verify_host_key(&endpoint).await?;
        let credential = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?
            .get(SECRET_NAMESPACE, &plan.credential_secret_key)
            .await?
            .context("SFTP credential is not present in SecretStore")?;
        if credential.is_empty() || credential.len() > 64 * 1024 {
            bail!("SFTP credential has an invalid size")
        }
        let encoded = adapter
            .fetch_manifest(SftpManifestRequest {
                endpoint,
                verified_host,
                version_id: version_id.to_owned(),
                credential: Zeroizing::new(credential),
            })
            .await?;
        let encoded_key = self
            .store()?
            .get(SIGNING_PUBLIC_NAMESPACE, id)?
            .context("SFTP manifest trust key is missing")?;
        let key_bytes = URL_SAFE_NO_PAD
            .decode(encoded_key)
            .context("decode SFTP manifest trust key")?;
        let key_bytes: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("SFTP manifest trust key has an invalid size"))?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).context("parse SFTP manifest trust key")?;
        let manifest = verify_signed_manifest(&encoded, id, version_id, &verifying_key)?;
        let bytes = manifest.files.iter().try_fold(0_u64, |total, file| {
            total
                .checked_add(file.size)
                .context("SFTP manifest size overflow")
        })?;
        Ok(serde_json::json!({
            "version_id": version_id,
            "signature": "valid",
            "files": manifest.files.len(),
            "bytes": bytes,
            "content_checked": false,
        }))
    }

    async fn restore(
        &self,
        id: &str,
        version_id: &str,
        destination: &str,
        max_bytes: u64,
        context: &InvocationContext,
    ) -> Result<serde_json::Value> {
        let _operation = self.operation_gate.enter()?;
        if !valid_version_id(version_id) {
            bail!("SFTP version id is invalid")
        }
        if !(1..=MAX_TRANSFER_BYTES).contains(&max_bytes) {
            bail!("SFTP restore byte limit must be between 1 and {MAX_TRANSFER_BYTES}")
        }
        let plan = self.plan(id)?;
        validate_plan(&plan)?;
        if !plan.enabled {
            bail!("SFTP backup plan is disabled")
        }
        let endpoint = SftpEndpoint {
            host: plan.host,
            port: plan.port,
            username: plan.username,
            remote_path: plan.remote_path,
            host_fingerprint: plan.host_fingerprint,
        };
        let adapter = self
            .adapter
            .as_ref()
            .context("SFTP transfer adapter is unavailable")?;
        let verified_host = adapter.verify_host_key(&endpoint).await?;
        let credential = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?
            .get(SECRET_NAMESPACE, &plan.credential_secret_key)
            .await?
            .context("SFTP credential is not present in SecretStore")?;
        if credential.is_empty() || credential.len() > 64 * 1024 {
            bail!("SFTP credential has an invalid size")
        }
        let encoded = adapter
            .fetch_manifest(SftpManifestRequest {
                endpoint: endpoint.clone(),
                verified_host: verified_host.clone(),
                version_id: version_id.to_owned(),
                credential: Zeroizing::new(credential.clone()),
            })
            .await?;
        let encoded_key = self
            .store()?
            .get(SIGNING_PUBLIC_NAMESPACE, id)?
            .context("SFTP manifest trust key is missing")?;
        let key_bytes = URL_SAFE_NO_PAD
            .decode(encoded_key)
            .context("decode SFTP manifest trust key")?;
        let key_bytes: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("SFTP manifest trust key has an invalid size"))?;
        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).context("parse SFTP manifest trust key")?;
        let manifest = verify_signed_manifest(&encoded, id, version_id, &verifying_key)?;
        let bytes = manifest.files.iter().try_fold(0_u64, |total, file| {
            total
                .checked_add(file.size)
                .context("SFTP manifest size overflow")
        })?;
        if bytes > max_bytes {
            bail!("SFTP version exceeds the requested restore byte limit")
        }

        // Validate the target before requesting any remote payload. Then ask the central policy
        // engine for the directory and every file the signed manifest says will be created.
        let target = restore_target(&self.source_root, self.files_root.as_deref(), destination)?;
        let acl_resources = restore_acl_resources(&target.acl_resource, &manifest.files);
        authorize_restore_resources(context, &acl_resources).await?;

        // Do not create anything in the destination parent until every ACL check has passed.
        // This keeps denied requests free of filesystem side effects and prevents an
        // unauthorised caller from consuming space with repeated restore attempts.
        create_restore_staging(&target.staging)?;
        let result = async {
            adapter
                .download_payload(SftpPayloadRequest {
                    endpoint,
                    verified_host,
                    version_id: version_id.to_owned(),
                    destination: target.staging.clone(),
                    max_bytes,
                    credential: Zeroizing::new(credential),
                })
                .await?;
            let payload = target.staging.join("payload");
            verify_payload_tree(&payload, &manifest.files)?;
            // A remote download may take a long time. Revalidate every resource after the bytes
            // have arrived and immediately before publication so an ACL revocation during the
            // transfer cannot still publish data into a now-forbidden destination.
            revalidate_restore_resources(context, &acl_resources)
                .await
                .context("revalidate SFTP restore authorization before publication")?;
            sync_and_publish_restore(&payload, &target.path)
                .context("synchronize and publish restored SFTP payload")?;
            sync_restore_directory(target.path.parent().ok_or_else(|| {
                anyhow!("SFTP restore destination has no parent after publication")
            })?)
            .context(
                "SFTP restore was published, but its parent directory could not be synchronized",
            )?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let cleanup_result = cleanup_restore_staging(&target.staging);
        match (result, cleanup_result) {
            (Ok(()), Ok(())) => {}
            (Ok(()), Err(cleanup)) => {
                return Err(cleanup).with_context(|| {
                    format!(
                        "SFTP restore completed, but staging cleanup failed at {}",
                        target.staging.display()
                    )
                });
            }
            (Err(operation), Ok(())) => return Err(operation),
            (Err(operation), Err(cleanup)) => {
                return Err(operation.context(format!(
                    "SFTP restore staging cleanup also failed at {}: {cleanup:#}",
                    target.staging.display()
                )));
            }
        }
        Ok(serde_json::json!({
            "version_id": version_id,
            "destination": destination,
            "files": manifest.files.len(),
            "bytes": bytes,
            "signature": "valid",
            "content_checked": true,
            "published": true
        }))
    }

    async fn ensure_manifest_signing_key(&self, plan_id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let _guard = self.manifest_key_lock.lock().await;
        let secrets = self
            .secrets
            .as_ref()
            .context("SFTP SecretStore access is unavailable")?;
        let store = self.store()?;
        let key_bytes = match secrets.get(SIGNING_SECRET_NAMESPACE, plan_id).await? {
            Some(bytes) => {
                if bytes.len() != 32 {
                    bail!("SFTP manifest signing key has an invalid size")
                }
                Zeroizing::new(bytes)
            }
            None => {
                if store.get(SIGNING_PUBLIC_NAMESPACE, plan_id)?.is_some() {
                    bail!("SFTP manifest signing key is missing from SecretStore")
                }
                let mut bytes = Zeroizing::new(vec![0_u8; 32]);
                random_fill(&mut bytes)
                    .map_err(|error| anyhow!("generate SFTP manifest signing key: {error}"))?;
                secrets
                    .put(SIGNING_SECRET_NAMESPACE, plan_id, &bytes)
                    .await?;
                bytes
            }
        };
        let key: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("SFTP manifest signing key has an invalid size"))?;
        let signing_key = SigningKey::from_bytes(&key);
        let public_key = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes());
        match store.get(SIGNING_PUBLIC_NAMESPACE, plan_id)? {
            Some(pinned) if pinned != public_key => {
                bail!("SFTP manifest signing key does not match the local trust pin")
            }
            Some(_) => {}
            None => store.put(SIGNING_PUBLIC_NAMESPACE, plan_id, &public_key)?,
        }
        Ok(key_bytes)
    }
}

struct InspectedSource {
    root: PathBuf,
    path: PathBuf,
    files: u64,
    bytes: u64,
}

fn validate_relative_source(value: &str) -> Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 512
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("SFTP source must be a portable managed-root-relative path")
    }
    Ok(())
}

struct RestoreTarget {
    path: PathBuf,
    staging: PathBuf,
    acl_resource: String,
}

fn restore_target(
    data_root: &Path,
    files_root: Option<&Path>,
    destination: &str,
) -> Result<RestoreTarget> {
    if destination.is_empty()
        || destination.len() > 512
        || destination.contains('\\')
        || destination.chars().any(char::is_control)
    {
        bail!("SFTP restore destination is invalid")
    }
    let (root, relative, acl_relative) = if let Some(relative) = destination.strip_prefix("files/")
    {
        if relative.is_empty() {
            bail!("SFTP restore destination must be below files/")
        }
        (
            files_root.context("managed file-explorer root is unavailable")?,
            relative,
            relative,
        )
    } else {
        (data_root, destination, destination)
    };
    validate_relative_source(relative)?;
    if relative
        .split('/')
        .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        bail!("SFTP restore destination is not normalized")
    }
    let root = fs::canonicalize(root).context("resolve SFTP restore root")?;
    let target = root.join(relative);
    let parent = target
        .parent()
        .context("SFTP restore destination has no parent")?;
    let parent = fs::canonicalize(parent).context("resolve SFTP restore parent")?;
    if !parent.starts_with(&root) {
        bail!("SFTP restore destination escapes its managed root")
    }
    let target = parent.join(
        target
            .file_name()
            .context("SFTP restore destination has no final component")?,
    );
    match fs::symlink_metadata(&target) {
        Ok(_) => bail!("SFTP restore destination already exists; overwrite is not supported"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect SFTP restore destination"),
    }
    let staging = parent.join(format!(
        ".homekhelper-sftp-restore-{}.staging",
        uuid::Uuid::new_v4()
    ));
    Ok(RestoreTarget {
        path: target,
        staging,
        acl_resource: format!("file:/{acl_relative}"),
    })
}

fn restore_acl_resources(acl_resource: &str, files: &[SftpManifestFile]) -> Vec<String> {
    let mut descendants = Vec::with_capacity(files.len() * 2);
    for file in files {
        let mut resource = acl_resource.to_owned();
        for component in file.path.split('/') {
            resource.push('/');
            resource.push_str(component);
            // Every intermediate directory is created during publication and must receive its
            // own file.write decision before a local staging directory is created.
            descendants.push(resource.clone());
        }
    }
    descendants.sort();
    descendants.dedup();
    let mut resources = Vec::with_capacity(descendants.len() + 1);
    resources.push(acl_resource.to_owned());
    resources.extend(descendants);
    resources
}

async fn authorize_restore_resources(
    context: &InvocationContext,
    resources: &[String],
) -> Result<()> {
    let (destination, files) = resources
        .split_first()
        .context("SFTP restore authorization resources are empty")?;
    match context.can(destination, "file.write").await {
        Ok(true) => {}
        Ok(false) => bail!("SFTP restore is not authorized for the destination"),
        Err(error) => return Err(error).context("authorize SFTP restore destination"),
    }
    for resource in files {
        match context.can(resource, "file.write").await {
            Ok(true) => {}
            Ok(false) => {
                bail!("SFTP restore is not authorized for every directory and file in the manifest")
            }
            Err(error) => return Err(error).context("authorize SFTP restore manifest path"),
        }
    }
    Ok(())
}

async fn revalidate_restore_resources(
    context: &InvocationContext,
    resources: &[String],
) -> Result<()> {
    let (destination, files) = resources
        .split_first()
        .context("SFTP restore authorization resources are empty")?;
    if !context.revalidate(destination, "file.write").await? {
        bail!("SFTP restore destination permission was revoked before publication")
    }
    for resource in files {
        if !context.revalidate(resource, "file.write").await? {
            bail!("SFTP restore file.write permission was revoked before publication")
        }
    }
    Ok(())
}

fn create_restore_staging(staging: &Path) -> Result<()> {
    fs::create_dir(staging).context("create SFTP restore staging directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(staging, fs::Permissions::from_mode(0o700)) {
            let cleanup_result = cleanup_restore_staging(staging);
            return match cleanup_result {
                Ok(()) => Err(error).context("set private SFTP restore staging permissions"),
                Err(cleanup) => Err(error).context(format!(
                    "set private SFTP restore staging permissions; cleanup at {} also failed: {cleanup:#}",
                    staging.display()
                )),
            };
        }
    }
    Ok(())
}

fn publish_restore_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let source = CString::new(source.as_os_str().as_bytes())
            .context("SFTP restore staging path contains a NUL byte")?;
        let destination = CString::new(destination.as_os_str().as_bytes())
            .context("SFTP restore path contains a NUL byte")?;
        #[cfg(target_os = "linux")]
        let result = {
            // SAFETY: both C strings stay alive for the call; RENAME_NOREPLACE prevents a
            // concurrent path creator from being overwritten.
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
            // SAFETY: both C strings stay alive for the call; RENAME_EXCL prevents replacement.
            unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) }
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = {
            let _ = (source, destination);
            bail!("atomic SFTP restore publication is unsupported on this platform")
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("publish SFTP restore without replacement");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (source, destination);
        bail!("atomic SFTP restore publication is unsupported on this platform")
    }
}

fn cleanup_restore_staging(staging: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(staging) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect SFTP restore staging cleanup"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("SFTP restore staging path is not a real directory")
    }
    fs::remove_dir_all(staging).context("remove SFTP restore staging directory")
}

fn inspect_managed_source(
    data_root: &Path,
    files_root: Option<&Path>,
    source: &str,
    max_bytes: u64,
) -> Result<InspectedSource> {
    validate_relative_source(source)?;
    if source == "files" || source == "files/" {
        bail!("SFTP source must name a folder below files/")
    }
    let (root, relative) = if let Some(relative) = source.strip_prefix("files/") {
        if !Path::new(relative)
            .components()
            .any(|component| matches!(component, Component::Normal(_)))
        {
            bail!("SFTP source must name a folder below files/")
        }
        (
            files_root.context("managed file-explorer source root is unavailable")?,
            relative,
        )
    } else {
        (data_root, source)
    };
    let root = fs::canonicalize(root).context("resolve SFTP managed source root")?;
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path).context("inspect SFTP source")?;
    if metadata.file_type().is_symlink() {
        bail!("SFTP source symlinks are not allowed")
    }
    let path = fs::canonicalize(path).context("resolve SFTP source")?;
    if !path.starts_with(&root) {
        bail!("SFTP source escapes its managed root")
    }
    inspect_source_directory(&path, max_bytes)
}

fn inspect_source_directory(path: &Path, max_bytes: u64) -> Result<InspectedSource> {
    let metadata = fs::symlink_metadata(path).context("inspect SFTP source")?;
    if metadata.file_type().is_symlink() {
        bail!("SFTP source symlinks are not allowed")
    }
    let root = fs::canonicalize(path).context("resolve SFTP source")?;
    if !root.is_dir() {
        bail!("SFTP source must be a directory")
    }
    let mut files = 0;
    let mut bytes = 0;
    let mut entries = 0;
    inspect_entry(&root, &mut files, &mut bytes, &mut entries, max_bytes, 0)?;
    Ok(InspectedSource {
        root: root.clone(),
        path: root,
        files,
        bytes,
    })
}

#[derive(Default)]
struct SnapshotStats {
    files: u64,
    bytes: u64,
    entries: u64,
}

/// Copy a checked source into the private OpenSSH workspace before upload. Re-resolving and
/// copying each entry prevents a later `sftp put` from following a source path that was swapped
/// after the initial managed-root inspection. The copy enforces the same bounds while reading.
fn snapshot_managed_source(
    source: &Path,
    source_root: &Path,
    destination: &Path,
    max_bytes: u64,
) -> Result<SnapshotStats> {
    let source_root = fs::canonicalize(source_root).context("resolve managed SFTP root")?;
    match fs::symlink_metadata(destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect SFTP snapshot destination"),
        Ok(_) => bail!("SFTP snapshot destination already exists"),
    }
    let mut stats = SnapshotStats::default();
    match snapshot_entry(source, &source_root, destination, max_bytes, 0, &mut stats) {
        Ok(()) => Ok(stats),
        Err(error) => {
            let _ = remove_snapshot_entry(destination);
            Err(error)
        }
    }
}

fn remove_snapshot_entry(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect failed SFTP snapshot cleanup"),
    };
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        fs::remove_dir_all(path).context("remove failed SFTP snapshot directory")
    } else {
        fs::remove_file(path).context("remove failed SFTP snapshot file")
    }
}

fn snapshot_entry(
    source: &Path,
    source_root: &Path,
    destination: &Path,
    max_bytes: u64,
    depth: u16,
    stats: &mut SnapshotStats,
) -> Result<()> {
    if depth > MAX_SOURCE_DEPTH {
        bail!("SFTP source exceeds its bounded directory depth")
    }
    stats.entries = stats
        .entries
        .checked_add(1)
        .context("SFTP snapshot entry count overflow")?;
    if stats.entries > MAX_TRANSFER_ENTRIES {
        bail!("SFTP source exceeds its bounded entry count")
    }
    let path_metadata = fs::symlink_metadata(source).context("inspect SFTP snapshot source")?;
    if path_metadata.file_type().is_symlink() {
        bail!("SFTP source contains a symlink")
    }
    let resolved = fs::canonicalize(source).context("resolve SFTP snapshot entry")?;
    if !resolved.starts_with(source_root) {
        bail!("SFTP source escapes its managed root")
    }

    if path_metadata.is_dir() {
        let directory = open_source(source, true).context("open SFTP snapshot directory")?;
        let opened_metadata = directory
            .metadata()
            .context("inspect opened SFTP directory")?;
        if !opened_metadata.is_dir() || !same_file(&path_metadata, &opened_metadata) {
            bail!("SFTP source directory changed during snapshot")
        }
        fs::create_dir(destination).context("create private SFTP snapshot directory")?;
        for entry in fs::read_dir(source).context("read SFTP snapshot directory")? {
            let entry = entry.context("read SFTP snapshot entry")?;
            snapshot_entry(
                &entry.path(),
                source_root,
                &destination.join(entry.file_name()),
                max_bytes,
                depth + 1,
                stats,
            )?;
        }
        let current = fs::symlink_metadata(source).context("recheck SFTP snapshot directory")?;
        if current.file_type().is_symlink() || !stable_metadata(&opened_metadata, &current) {
            bail!("SFTP source directory changed during snapshot")
        }
        return Ok(());
    }

    if !path_metadata.is_file() {
        bail!("SFTP source contains a non-regular filesystem entry")
    }
    let mut input = open_source(source, false).context("open SFTP snapshot file")?;
    let before = input.metadata().context("inspect opened SFTP file")?;
    let resolved_metadata = fs::metadata(&resolved).context("inspect resolved SFTP file")?;
    if !before.is_file() || !same_file(&before, &resolved_metadata) {
        bail!("SFTP source file changed during snapshot")
    }
    stats.files = stats
        .files
        .checked_add(1)
        .context("SFTP snapshot file count overflow")?;
    if stats.files > MAX_TRANSFER_FILES {
        bail!("SFTP source exceeds its bounded file count")
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .context("create private SFTP snapshot file")?;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = input.read(&mut buffer).context("read SFTP source file")?;
        if read == 0 {
            break;
        }
        let next_bytes = stats
            .bytes
            .checked_add(read as u64)
            .context("SFTP snapshot byte count overflow")?;
        if next_bytes > max_bytes {
            bail!("SFTP source exceeds its bounded transfer limit")
        }
        output
            .write_all(&buffer[..read])
            .context("write private SFTP snapshot file")?;
        stats.bytes = next_bytes;
    }
    let after = input.metadata().context("recheck opened SFTP file")?;
    if !stable_metadata(&before, &after) {
        bail!("SFTP source file changed during snapshot")
    }
    output
        .sync_all()
        .context("synchronize private SFTP snapshot file")?;
    Ok(())
}

fn open_source(path: &Path, directory: bool) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
        if directory {
            flags |= libc::O_DIRECTORY;
        }
        options.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = directory;
    options.open(path).map_err(Into::into)
}

#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn stable_metadata(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    if !same_file(left, right)
        || left.len() != right.len()
        || left.modified().ok() != right.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.ctime() == right.ctime() && left.ctime_nsec() == right.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(not(unix))]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.len() == right.len() && left.modified().ok() == right.modified().ok()
}

fn inspect_entry(
    path: &Path,
    files: &mut u64,
    bytes: &mut u64,
    entries: &mut u64,
    max_bytes: u64,
    depth: u16,
) -> Result<()> {
    if depth > MAX_SOURCE_DEPTH {
        bail!("SFTP source exceeds its bounded directory depth")
    }
    *entries = entries
        .checked_add(1)
        .context("SFTP entry count overflow")?;
    if *entries > MAX_TRANSFER_ENTRIES {
        bail!("SFTP source exceeds its bounded entry count")
    }
    let metadata = fs::symlink_metadata(path).context("inspect SFTP source entry")?;
    if metadata.file_type().is_symlink() {
        bail!("SFTP source contains a symlink")
    }
    if metadata.is_file() {
        *files = files.checked_add(1).context("SFTP file count overflow")?;
        *bytes = bytes
            .checked_add(metadata.len())
            .context("SFTP byte count overflow")?;
        if *files > MAX_TRANSFER_FILES || *bytes > max_bytes {
            bail!("SFTP source exceeds its bounded transfer limit")
        }
        return Ok(());
    }
    if !metadata.is_dir() {
        bail!("SFTP source contains a non-regular filesystem entry")
    }
    for entry in fs::read_dir(path).context("read SFTP source directory")? {
        inspect_entry(&entry?.path(), files, bytes, entries, max_bytes, depth + 1)?;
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

fn valid_hostname(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_fingerprint(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("SHA256:") else {
        return false;
    };
    !encoded.is_empty()
        && encoded.len() <= 64
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

/// Validate an inert SFTP plan without resolving DNS, opening a socket, or reading a secret.
pub fn validate_plan(plan: &SftpBackupPlan) -> Result<()> {
    if !portable_identifier(&plan.id) {
        bail!("SFTP backup plan id must be a portable identifier")
    }
    if plan.name.trim().is_empty() || plan.name.len() > 128 {
        bail!("SFTP backup plan name must contain between 1 and 128 characters")
    }
    if !valid_hostname(&plan.host) {
        bail!("SFTP host must be a DNS name or IP address")
    }
    if plan.port == 0 || !valid_username(&plan.username) {
        bail!("SFTP port or username is invalid")
    }
    let remote = Path::new(&plan.remote_path);
    if plan.remote_path.len() > 512
        || !remote.is_absolute()
        || remote
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        bail!("SFTP remote path must be an absolute path without parent traversal")
    }
    if !valid_fingerprint(&plan.host_fingerprint) {
        bail!("SFTP host fingerprint must be a pinned OpenSSH SHA-256 fingerprint")
    }
    if !portable_identifier(&plan.credential_secret_key) {
        bail!("SFTP credential must be an opaque SecretStore key")
    }
    Ok(())
}

#[async_trait]
impl Plugin for BackupSftpPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.sftp".into(),
            name: "SFTP backup destinations".into(),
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
            .map_err(|_| anyhow!("SFTP backup state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/backups/sftp".into(),
            title: "SFTP destinations".into(),
            icon: "server".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let (source_description, source_example) = if self.snapshot_manager.is_some() {
            (
                "Verify the pinned host key, journal an exact staging UUID and bounded cleanup entries, then publish a managed source as an immutable version by remote rename. Restart recovery verifies signed publication or cleans only journal-owned entries. Prefix the source with files/; use volumes/<root-id>/<container-id>/<volume-id> for a private Btrfs volume snapshot, or shared-volumes/<root-id>/<stack-id>/<volume-id> for a stack-shared snapshot. Shared volumes are crash-consistent only. The volumes-graceful-docker/… and volumes-graceful-podman/… forms stop one selected private-volume container. Earlier versions are never overwritten; credentials stay transient in SecretStore.",
                serde_json::json!({"id":"offsite","source":"volumes/default/media-server/config","max_bytes":8589934592_u64}),
            )
        } else {
            (
                "Verify the pinned host key, journal an exact staging UUID and bounded cleanup entries, then publish a managed source as an immutable version by remote rename. Restart recovery verifies signed publication or cleans only journal-owned entries. Prefix the source with files/ to select the file-explorer root. Earlier versions are never overwritten; credentials stay transient in SecretStore.",
                serde_json::json!({"id":"offsite","source":"files/documents","max_bytes":8589934592_u64}),
            )
        };
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List SFTP backup destinations".into(),
                description: "List validated, pinned SFTP destination plans.".into(),
                kind: OperationKind::Query,
                capability: "backup.sftp.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "run".into(),
                title: "Run SFTP backup".into(),
                description: source_description.into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.run".into(),
                input_example: source_example,
            },
            PluginOperation {
                id: "staging_status".into(),
                title: "Check interrupted SFTP transfers".into(),
                description: "Show path-free status for this destination's durable staging recovery records.".into(),
                kind: OperationKind::Query,
                capability: "backup.sftp.view".into(),
                input_example: serde_json::json!({"id":"offsite"}),
            },
            PluginOperation {
                id: "recover_staging".into(),
                title: "Recover an interrupted SFTP transfer".into(),
                description: "After explicit confirmation, remove only the exact staging directory and entries recorded for this destination. Published versions are never modified.".into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.manage".into(),
                input_example: serde_json::json!({"id":"offsite","version_id":"version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b","confirmation":"recover-sftp-staging:version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b"}),
            },
            PluginOperation {
                id: "versions".into(),
                title: "List remote SFTP versions".into(),
                description: "List HomeKhelper version directories at the pinned destination. Remote entries are unverified until a signed content manifest is available.".into(),
                kind: OperationKind::Query,
                capability: "backup.sftp.view".into(),
                input_example: serde_json::json!({"id":"offsite"}),
            },
            PluginOperation {
                id: "verify_manifest".into(),
                title: "Verify SFTP manifest signature".into(),
                description: "Download the bounded remote manifest and check its Ed25519 signature against the local SecretStore-backed plan trust key. This verifies the manifest signature, not the remote payload bytes.".into(),
                kind: OperationKind::Query,
                capability: "backup.sftp.view".into(),
                input_example: serde_json::json!({"id":"offsite","version_id":"version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b"}),
            },
            PluginOperation {
                id: "restore".into(),
                title: "Restore SFTP version".into(),
                description: "Verify the signed manifest, download into a private staging directory, hash every file, check file.write ACLs, then atomically publish without replacing an existing destination.".into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.restore".into(),
                input_example: serde_json::json!({"id":"offsite","version_id":"version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b","destination":"files/restored","max_bytes":8589934592_u64}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Create or update SFTP destination".into(),
                description: "Store a pinned SFTP plan. This does not connect or transfer data."
                    .into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.manage".into(),
                input_example: serde_json::json!({"id":"offsite","name":"Offsite","host":"backup.example.test","port":22,"username":"homekhelper","remote_path":"/backups/home","host_fingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","credential_secret_key":"backup.sftp.offsite.key","enabled":true}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove SFTP destination".into(),
                description: "Remove a saved SFTP plan without contacting the remote server."
                    .into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.manage".into(),
                input_example: serde_json::json!({"id":"offsite"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.sftp".into()),
            "upsert" | "remove" | "run" | "versions" | "verify_manifest" | "restore"
            | "staging_status" | "recover_staging" => input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .map(|id| format!("backup.sftp:{id}"))
                .context("SFTP backup plan id is required"),
            _ => bail!("unknown SFTP backup operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let plan: SftpBackupPlan = serde_json::from_value(input)?;
                validate_plan(&plan)?;
                self.store()?
                    .put(PLANS_NAMESPACE, &plan.id, &serde_json::to_string(&plan)?)?;
                Ok(serde_json::to_value(plan)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("SFTP backup plan id is required")?;
                self.store()?.delete(PLANS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP backup plan id is required")?;
                let source = input
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP managed source is required")?;
                let max_bytes = input
                    .get("max_bytes")
                    .map_or_else(
                        || Ok(DEFAULT_MAX_TRANSFER_BYTES),
                        |value| {
                            value
                                .as_u64()
                                .context("SFTP transfer byte limit must be an unsigned integer")
                        },
                    )
                    .context("SFTP transfer byte limit must be an unsigned integer")?;
                Ok(serde_json::to_value(
                    self.run(id, source, max_bytes).await?,
                )?)
            }
            "staging_status" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("SFTP backup plan id is required")?;
                Ok(serde_json::to_value(self.staging_status(id)?)?)
            }
            "recover_staging" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("SFTP backup plan id is required")?;
                let version_id = input
                    .get("version_id")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP version id is required")?;
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP staging recovery confirmation is required")?;
                self.recover_staging_confirmed(id, version_id, confirmation)
                    .await?;
                Ok(serde_json::json!({"recovered": true, "version_id": version_id}))
            }
            "versions" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP backup plan id is required")?;
                Ok(serde_json::to_value(self.versions(id).await?)?)
            }
            "verify_manifest" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP backup plan id is required")?;
                let version_id = input
                    .get("version_id")
                    .and_then(serde_json::Value::as_str)
                    .context("SFTP version id is required")?;
                self.verify_manifest(id, version_id).await
            }
            "restore" => bail!("SFTP restore requires a central authorization context"),
            _ => bail!("unknown SFTP backup operation {operation}"),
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
            .context("SFTP backup plan id is required")?;
        let version_id = input
            .get("version_id")
            .and_then(serde_json::Value::as_str)
            .context("SFTP version id is required")?;
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .context("SFTP restore destination is required")?;
        let max_bytes = input.get("max_bytes").map_or_else(
            || Ok(DEFAULT_MAX_TRANSFER_BYTES),
            |value| {
                value
                    .as_u64()
                    .context("SFTP restore byte limit must be an unsigned integer")
            },
        )?;
        self.restore(id, version_id, destination, max_bytes, &context)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::{
        InvocationAuthorizationDecision, InvocationAuthorizer, InvocationContext, PluginContext,
    };
    use homekhelper_secrets::SecretBackendKind;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingSecrets(AtomicUsize);

    #[async_trait]
    impl SecretStore for CountingSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }
        async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }
        async fn get(&self, namespace: &str, _: &str) -> Result<Option<Vec<u8>>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Some(if namespace == SIGNING_SECRET_NAMESPACE {
                vec![42; 32]
            } else {
                b"test-private-key".to_vec()
            }))
        }
        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    struct RejectingAdapter;

    #[async_trait]
    impl SftpTransferAdapter for RejectingAdapter {
        async fn verify_host_key(&self, _: &SftpEndpoint) -> Result<VerifiedSftpHost> {
            bail!("pinned host key did not match")
        }
        async fn upload(&self, _: SftpTransferRequest) -> Result<SftpTransferReport> {
            bail!("upload must not run after a failed host-key verification")
        }
        async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
            bail!("listing must not run after a failed host-key verification")
        }
        async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
            bail!("manifest fetch must not run after a failed host-key verification")
        }
        async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
            bail!("payload download must not run after a failed host-key verification")
        }
    }

    struct RestoreAuthorizationProbe {
        files_root: PathBuf,
        saw_staging_before_authorization: AtomicBool,
        denied_resource: String,
    }

    #[async_trait]
    impl InvocationAuthorizer for RestoreAuthorizationProbe {
        async fn can(&self, resource: &str, _: &str) -> Result<bool> {
            let found_staging = fs::read_dir(&self.files_root)?.any(|entry| {
                entry.is_ok_and(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".homekhelper-sftp-restore-")
                })
            });
            self.saw_staging_before_authorization
                .store(found_staging, Ordering::SeqCst);
            Ok(resource != self.denied_resource)
        }
    }

    struct RestoreAuthorizationAdapter {
        manifest: Vec<u8>,
        downloads: AtomicUsize,
    }

    struct RevokingRestoreAuthorizer {
        revoked: Arc<AtomicBool>,
        checks: AtomicUsize,
    }

    #[async_trait]
    impl InvocationAuthorizer for RevokingRestoreAuthorizer {
        async fn can(&self, resource: &str, _: &str) -> Result<bool> {
            self.checks.fetch_add(1, Ordering::SeqCst);
            Ok(!self.revoked.load(Ordering::SeqCst) || resource == "file:/restored")
        }
    }

    struct RevokingRestoreAdapter {
        manifest: Vec<u8>,
        revoked: Arc<AtomicBool>,
    }

    #[async_trait]
    impl SftpTransferAdapter for RevokingRestoreAdapter {
        async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
            VerifiedSftpHost::from_verified_key(
                endpoint,
                format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
            )
        }

        async fn upload(&self, _: SftpTransferRequest) -> Result<SftpTransferReport> {
            bail!("upload is not used by the ACL revalidation test")
        }

        async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
            bail!("version listing is not used by the ACL revalidation test")
        }

        async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
            Ok(self.manifest.clone())
        }

        async fn download_payload(&self, request: SftpPayloadRequest) -> Result<()> {
            let payload = request.destination.join("payload");
            fs::create_dir_all(&payload)?;
            fs::write(payload.join("backup.txt"), b"backup data")?;
            self.revoked.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    #[async_trait]
    impl SftpTransferAdapter for RestoreAuthorizationAdapter {
        async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
            VerifiedSftpHost::from_verified_key(
                endpoint,
                format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
            )
        }

        async fn upload(&self, _: SftpTransferRequest) -> Result<SftpTransferReport> {
            bail!("upload is not used by the restore authorization test")
        }

        async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
            bail!("version listing is not used by the restore authorization test")
        }

        async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
            Ok(self.manifest.clone())
        }

        async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
            self.downloads.fetch_add(1, Ordering::SeqCst);
            bail!("payload download must not run for a denied restore")
        }
    }

    struct InspectingAdapter {
        expected_source: PathBuf,
    }

    #[derive(Default)]
    struct RestartRecoveryAdapter {
        uploads: AtomicUsize,
        cleanup_requests: Mutex<Vec<(String, String, Vec<SftpStagingEntry>)>>,
        published: Mutex<BTreeMap<String, Vec<u8>>>,
        lose_first_upload_response: AtomicBool,
        publish_before_lost_response: AtomicBool,
    }

    #[async_trait]
    impl SftpTransferAdapter for InspectingAdapter {
        async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
            VerifiedSftpHost::from_verified_key(
                endpoint,
                format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
            )
        }

        async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
            assert_eq!(request.source, self.expected_source);
            assert_eq!(request.plan_id, "offsite");
            assert!(valid_version_id(&request.version_id));
            assert_eq!(request.manifest_signing_key.len(), 32);
            assert_eq!(request.files, 1);
            assert_eq!(request.bytes, b"Files-root payload".len() as u64);
            assert_eq!(request.credential(), b"test-private-key");
            Ok(SftpTransferReport {
                files: request.files,
                bytes: request.bytes,
                remote_path: "/backups/version-1".into(),
            })
        }

        async fn list_versions(&self, request: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
            assert_eq!(request.credential(), b"test-private-key");
            Ok(Vec::new())
        }

        async fn fetch_manifest(&self, _: SftpManifestRequest) -> Result<Vec<u8>> {
            bail!("manifest fetch is not used by this test adapter")
        }

        async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
            bail!("payload download is not used by this test adapter")
        }
    }

    #[async_trait]
    impl SftpTransferAdapter for RestartRecoveryAdapter {
        async fn verify_host_key(&self, endpoint: &SftpEndpoint) -> Result<VerifiedSftpHost> {
            VerifiedSftpHost::from_verified_key(
                endpoint,
                format!("{} ssh-ed25519 TESTKEY\n", endpoint.host),
            )
        }

        async fn upload(&self, request: SftpTransferRequest) -> Result<SftpTransferReport> {
            let call = self.uploads.fetch_add(1, Ordering::SeqCst);
            let manifest = build_signed_manifest(
                &request.source,
                &request.plan_id,
                &request.version_id,
                &SigningKey::from_bytes(
                    request
                        .manifest_signing_key
                        .as_slice()
                        .try_into()
                        .map_err(|_| anyhow!("invalid test signing key"))?,
                ),
            )?;
            if call == 0
                && self
                    .lose_first_upload_response
                    .swap(false, Ordering::SeqCst)
            {
                if self.publish_before_lost_response.load(Ordering::SeqCst) {
                    self.published
                        .lock()
                        .unwrap()
                        .insert(request.version_id, manifest);
                }
                bail!("simulated server commit with lost upload response")
            }
            self.published
                .lock()
                .unwrap()
                .insert(request.version_id.clone(), manifest);
            Ok(SftpTransferReport {
                files: request.files,
                bytes: request.bytes,
                remote_path: format!("{}/{}", request.endpoint.remote_path, request.version_id),
            })
        }

        async fn list_versions(&self, _: SftpListRequest) -> Result<Vec<SftpRemoteVersion>> {
            Ok(self
                .published
                .lock()
                .unwrap()
                .keys()
                .map(|id| SftpRemoteVersion {
                    id: id.clone(),
                    remote_path: format!("/backups/home/{id}"),
                    integrity: SftpRemoteIntegrity::Unverified,
                })
                .collect())
        }

        async fn fetch_manifest(&self, request: SftpManifestRequest) -> Result<Vec<u8>> {
            self.published
                .lock()
                .unwrap()
                .get(&request.version_id)
                .cloned()
                .context("simulated published manifest is missing")
        }

        async fn download_payload(&self, _: SftpPayloadRequest) -> Result<()> {
            bail!("payload download is not used by this test adapter")
        }

        async fn cleanup_staging(&self, request: SftpStagingCleanupRequest) -> Result<()> {
            assert!(valid_stage_uuid(&request.stage_uuid));
            assert_eq!(request.credential(), b"test-private-key");
            self.cleanup_requests.lock().unwrap().push((
                request.endpoint.remote_path,
                request.version_id,
                request.entries,
            ));
            Ok(())
        }
    }

    fn plan() -> SftpBackupPlan {
        SftpBackupPlan {
            id: "offsite".into(),
            name: "Offsite".into(),
            host: "backup.example.test".into(),
            port: 22,
            username: "homekhelper".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            credential_secret_key: "backup.sftp.offsite.key".into(),
            enabled: true,
        }
    }

    #[test]
    fn sftp_source_supports_the_files_root_without_changing_legacy_paths() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-sftp-roots-{}", uuid::Uuid::new_v4()));
        let data_root = root.join("data");
        let files_root = root.join("files");
        fs::create_dir_all(data_root.join("legacy")).unwrap();
        fs::write(data_root.join("legacy/file.txt"), b"legacy").unwrap();
        fs::create_dir_all(files_root.join("documents")).unwrap();
        fs::write(files_root.join("documents/file.txt"), b"files").unwrap();

        let legacy = inspect_managed_source(&data_root, Some(&files_root), "legacy", 64).unwrap();
        let managed_files =
            inspect_managed_source(&data_root, Some(&files_root), "files/documents", 64).unwrap();
        assert!(legacy.path.starts_with(data_root.canonicalize().unwrap()));
        assert!(
            managed_files
                .path
                .starts_with(files_root.canonicalize().unwrap())
        );
        assert!(
            inspect_managed_source(&data_root, Some(&files_root), "files/../data", 64).is_err()
        );
        assert!(inspect_managed_source(&data_root, Some(&files_root), "files/", 64).is_err());
        assert!(inspect_managed_source(&data_root, Some(&files_root), "files/.", 64).is_err());
        assert!(inspect_managed_source(&data_root, None, "files/documents", 64).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn transfer_snapshot_copies_only_regular_entries_inside_the_managed_root() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-snapshot-{}",
            uuid::Uuid::new_v4()
        ));
        let source = root.join("source");
        let snapshot = root.join("private").join("source");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::create_dir_all(snapshot.parent().unwrap()).unwrap();
        fs::write(source.join("nested/file.txt"), b"bounded snapshot").unwrap();

        let stats = snapshot_managed_source(&source, &root, &snapshot, 64).unwrap();
        assert_eq!(stats.files, 1);
        assert_eq!(stats.bytes, b"bounded snapshot".len() as u64);
        assert_eq!(
            fs::read(snapshot.join("nested/file.txt")).unwrap(),
            b"bounded snapshot"
        );
        assert!(snapshot_managed_source(&source, &root, &root.join("too-small"), 1).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn transfer_snapshot_refuses_symlink_files_and_directories() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-snapshot-links-{}",
            uuid::Uuid::new_v4()
        ));
        let source = root.join("source");
        let snapshot = root.join("private").join("source");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::create_dir_all(snapshot.parent().unwrap()).unwrap();
        fs::write(root.join("outside.txt"), b"outside").unwrap();
        symlink(root.join("outside.txt"), source.join("nested/link.txt")).unwrap();

        assert!(snapshot_managed_source(&source, &root, &snapshot, 64).is_err());
        assert!(!snapshot.exists());
        fs::remove_file(source.join("nested/link.txt")).unwrap();
        fs::remove_dir(source.join("nested")).unwrap();
        symlink(root.join("outside.txt"), source.join("nested")).unwrap();
        assert!(snapshot_managed_source(&source, &root, &snapshot, 64).is_err());
        assert!(!snapshot.exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn source_walk_refuses_excessive_directory_depth_before_copying() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-deep-source-{}",
            uuid::Uuid::new_v4()
        ));
        let mut path = root.join("source");
        for _ in 0..=MAX_SOURCE_DEPTH {
            path.push("d");
        }
        fs::create_dir_all(&path).unwrap();
        assert!(inspect_managed_source(&root, None, "source", 1).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plans_are_inert_but_validate_all_network_and_secret_boundaries() {
        assert!(validate_plan(&plan()).is_ok());
        for mutate in [
            |plan: &mut SftpBackupPlan| plan.host = "backup;rm".into(),
            |plan: &mut SftpBackupPlan| plan.username = "root user".into(),
            |plan: &mut SftpBackupPlan| plan.remote_path = "/backups/../etc".into(),
            |plan: &mut SftpBackupPlan| plan.host_fingerprint = "ssh-ed25519 arbitrary".into(),
            |plan: &mut SftpBackupPlan| plan.credential_secret_key = "private key contents".into(),
        ] {
            let mut invalid = plan();
            mutate(&mut invalid);
            assert!(validate_plan(&invalid).is_err());
        }
    }

    #[test]
    fn plans_reject_unrecognized_fields_including_raw_credentials() {
        let mut password_plan = serde_json::to_value(plan()).unwrap();
        password_plan["password"] = serde_json::json!("must-not-be-accepted");
        assert!(serde_json::from_value::<SftpBackupPlan>(password_plan).is_err());

        let mut private_key_plan = serde_json::to_value(plan()).unwrap();
        private_key_plan["private_key"] = serde_json::json!("must-not-be-accepted");
        assert!(serde_json::from_value::<SftpBackupPlan>(private_key_plan).is_err());
    }

    #[test]
    fn resources_require_portable_plan_ids() {
        let plugin = BackupSftpPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"offsite"}))
                .unwrap(),
            "backup.sftp:offsite"
        );
        assert_eq!(
            plugin
                .operation_resource("versions", &serde_json::json!({"id":"offsite"}))
                .unwrap(),
            "backup.sftp:offsite"
        );
        assert!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"../offsite"}))
                .is_err()
        );
    }

    #[test]
    fn remote_version_parser_accepts_only_provider_names_and_direct_children() {
        let nonce = uuid::Uuid::new_v4();
        let root = "/backups/remote home";
        let listing = format!(
            "sftp> ls -1 \"{root}\"\n{root}/version-1730000000-{nonce}\n{root}/.homekhelper-staging-secret\n{root}/version-old\n{root}/nested/version-1730000000-{nonce}\n"
        );
        let versions = parse_remote_versions(root, &listing).unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].id, format!("version-1730000000-{nonce}"));
        assert_eq!(
            versions[0].remote_path,
            format!("{root}/version-1730000000-{nonce}")
        );
        assert_eq!(versions[0].integrity, SftpRemoteIntegrity::Unverified);

        let by_basename =
            parse_remote_versions(root, &format!("version-1730000000-{nonce}\n")).unwrap();
        assert_eq!(by_basename, versions);
    }

    #[test]
    fn signed_manifest_binds_version_identity_and_payload_digest() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-manifest-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested/payload.txt"), b"signed content").unwrap();
        let key = SigningKey::from_bytes(&[42; 32]);
        let version = "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b";
        let encoded = build_signed_manifest(&root, "offsite", version, &key).unwrap();
        let manifest =
            verify_signed_manifest(&encoded, "offsite", version, &key.verifying_key()).unwrap();
        assert_eq!(manifest.files.len(), 1);
        verify_payload_tree(&root, &manifest.files).unwrap();

        fs::write(root.join("nested/payload.txt"), b"changed content").unwrap();
        assert!(verify_payload_tree(&root, &manifest.files).is_err());
        assert!(
            verify_signed_manifest(&encoded, "another-plan", version, &key.verifying_key())
                .is_err()
        );
        assert!(
            verify_signed_manifest(
                &encoded,
                "offsite",
                version,
                &SigningKey::from_bytes(&[43; 32]).verifying_key(),
            )
            .is_err()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn batch_paths_are_quoted_and_control_characters_are_rejected() {
        assert_eq!(
            sftp_quote(Path::new("/managed/a \"quoted\" file"))
                .expect("ordinary path must be representable"),
            "\"/managed/a \\\"quoted\\\" file\""
        );
        assert!(sftp_quote(Path::new("/managed/a\ncommand")).is_err());
    }

    #[test]
    fn batch_paths_reject_globs_that_open_ssh_would_expand() {
        for path in [
            "/managed/report*",
            "/managed/report?",
            "/managed/[draft]",
            "/managed/report]",
        ] {
            assert!(
                sftp_quote(Path::new(path)).is_err(),
                "SFTP path {path:?} must not be interpreted as a glob"
            );
        }
        assert_eq!(
            sftp_quote(Path::new("/managed/report final.txt")).unwrap(),
            "\"/managed/report final.txt\""
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_workspace_is_not_group_or_world_accessible() {
        use std::os::unix::fs::PermissionsExt;

        let workspace = PrivateWorkspace::create().expect("private workspace");
        assert_eq!(
            fs::metadata(&workspace.path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn openssh_output_limit_stops_a_noisy_child_without_spooling_to_disk() {
        let mut command = Command::new("/usr/bin/head");
        command.args(["-c", "1048577", "/dev/zero"]);
        let error = bounded_command(&mut command, "test OpenSSH command")
            .expect_err("output over one MiB must be rejected");
        assert!(error.to_string().contains("produced excessive output"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn openssh_adapter_rechecks_the_pin_and_keeps_the_credential_out_of_arguments() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("homekhelper-sftp-tools-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let keyscan = root.join("ssh-keyscan");
        let keygen = root.join("ssh-keygen");
        let sftp = root.join("sftp");
        let marker = root.join("uploaded");
        let last_batch = root.join("last-batch");
        let scan_count = root.join("keyscan-count");
        write_executable(
            &keyscan,
            &format!(
                "#!/bin/sh\nprintf x >> '{}'\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
                scan_count.display()
            ),
        );
        write_executable(
            &keygen,
            "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
        );
        write_executable(
            &sftp,
            &format!(
                "#!/bin/sh\nidentity=''\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -i) identity=$2; shift 2 ;;\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\ntest \"$(cat \"$identity\")\" = test-private-key\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  grep -F -- 'lumask 077' \"$batch\" >/dev/null\nelif grep -F -- 'put -r --' \"$batch\" >/dev/null; then\n  cp -- \"$batch\" '{}'\n  printf uploaded > '{}'\nelse\n  grep -F -- 'rmdir ' \"$batch\" >/dev/null\nfi\n",
                last_batch.display(),
                marker.display()
            ),
        );
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("file.txt"), b"content").unwrap();
        let adapter = OpenSshSftpAdapter {
            ssh_keyscan: keyscan,
            ssh_keygen: keygen,
            sftp,
            verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let endpoint = SftpEndpoint {
            host: "backup.example.test".into(),
            port: 22,
            username: "backup".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        };
        let verified_host = adapter.verify_host_key(&endpoint).await.unwrap();
        let _cached_host = adapter.verify_host_key(&endpoint).await.unwrap();
        assert_eq!(fs::read_to_string(scan_count).unwrap(), "x");
        let report = adapter
            .upload(SftpTransferRequest {
                endpoint,
                verified_host,
                plan_id: "offsite".into(),
                version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
                staging_entries: staging_ownership_entries(&source).unwrap(),
                source,
                source_root: root.clone(),
                files: 1,
                bytes: 7,
                max_bytes: 7,
                manifest_signing_key: Zeroizing::new(vec![42; 32]),
                credential: Zeroizing::new(b"test-private-key".to_vec()),
            })
            .await
            .unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.bytes, 7);
        assert!(report.remote_path.starts_with("/backups/home/version-"));
        let batch_commands = fs::read_to_string(last_batch).unwrap();
        let commands = batch_commands.lines().collect::<Vec<_>>();
        assert_eq!(commands.len(), 4);
        assert!(commands[0].starts_with("put -r -- \""));
        assert!(commands[1].contains("/source\" \"/backups/home/.homekhelper-staging-"));
        assert!(commands[1].ends_with("/payload\""));
        assert!(commands[2].starts_with("put \""));
        assert!(commands[2].ends_with(".homekhelper-manifest.json\""));
        assert!(commands[3].starts_with("rename \"/backups/home/.homekhelper-staging-"));
        assert!(commands[3].ends_with(&format!(" \"{}\"", report.remote_path)));
        assert_eq!(fs::read_to_string(marker).unwrap(), "uploaded");
        fs::remove_dir_all(root).unwrap();

        fn write_executable(path: &Path, contents: &str) {
            fs::write(path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn staging_collision_never_sends_cleanup_to_an_unowned_directory() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-stage-collision-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let sftp = root.join("sftp");
        let call_log = root.join("sftp-calls");
        let attempted_batch = root.join("attempted-batch");
        fs::write(
            &sftp,
            format!(
                "#!/bin/sh\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nprintf 'called\\n' >> '{}'\ncp -- \"$batch\" '{}'\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  echo 'File exists' >&2\n  exit 1\nfi\nif grep -E -- '(^| )(-rm|rmdir|put -r)' \"$batch\" >/dev/null; then\n  echo 'unsafe command after stage collision' >> '{}'\nfi\nexit 9\n",
                call_log.display(),
                attempted_batch.display(),
                call_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&sftp, fs::Permissions::from_mode(0o700)).unwrap();
        let source_root = root.join("managed");
        let source = source_root.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("keep.txt"), b"content").unwrap();

        let adapter = OpenSshSftpAdapter {
            ssh_keyscan: root.join("unused-keyscan"),
            ssh_keygen: root.join("unused-keygen"),
            sftp,
            verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let endpoint = SftpEndpoint {
            host: "backup.example.test".into(),
            port: 22,
            username: "backup".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        };
        let verified_host = VerifiedSftpHost::from_verified_key(
            &endpoint,
            "backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n".into(),
        )
        .unwrap();

        let error = adapter
            .upload(SftpTransferRequest {
                endpoint,
                verified_host,
                plan_id: "offsite".into(),
                version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
                staging_entries: staging_ownership_entries(&source).unwrap(),
                source,
                source_root,
                files: 1,
                bytes: 7,
                max_bytes: 1024,
                manifest_signing_key: Zeroizing::new(vec![42; 32]),
                credential: Zeroizing::new(b"test-private-key".to_vec()),
            })
            .await
            .unwrap_err();

        assert!(
            format!("{error:#}").contains("SFTP private staging creation"),
            "unexpected collision error: {error:#}"
        );
        assert_eq!(fs::read_to_string(call_log).unwrap(), "called\n");
        let create_batch = fs::read_to_string(attempted_batch).unwrap();
        assert!(
            create_batch.starts_with("lumask 077\nmkdir \"/backups/home/.homekhelper-staging-")
        );
        assert!(!create_batch.contains("chmod 700"));
        assert!(!create_batch.contains("put -r"));
        assert!(!create_batch.contains("-rm"));
        assert!(!create_batch.contains("rmdir"));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn lost_final_rename_response_is_reconciled_from_the_published_manifest() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-lost-rename-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let keyscan = root.join("ssh-keyscan");
        let keygen = root.join("ssh-keygen");
        let sftp = root.join("sftp");
        let remote_manifest = root.join("remote-published-manifest");
        let call_log = root.join("sftp-calls");
        let reconciliation_destination = root.join("reconciled-manifest-path");
        write_executable(
            &keyscan,
            "#!/bin/sh\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
        );
        write_executable(
            &keygen,
            "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
        );
        write_executable(
            &sftp,
            &format!(
                "#!/bin/sh\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  exit 0\nelif grep -F -- 'put -r --' \"$batch\" >/dev/null; then\n  manifest=$(awk '/^put / && $0 ~ /\\.homekhelper-manifest\\.json/ {{gsub(/\"/, \"\", $2); print $2; exit}}' \"$batch\")\n  cp -- \"$manifest\" '{}'\n  printf 'transfer\\n' >> '{}'\n  echo 'connection lost after server committed final rename' >&2\n  exit 1\nelif grep -F -- 'get ' \"$batch\" >/dev/null; then\n  destination=$(awk '/^get / {{gsub(/\"/, \"\", $3); print $3; exit}}' \"$batch\")\n  cp -- '{}' \"$destination\"\n  cp -- \"$destination\" '{}'\n  printf 'reconcile\\n' >> '{}'\n  exit 0\nelif grep -F -- 'cd ' \"$batch\" >/dev/null; then\n  echo 'No such file or directory' >&2\n  exit 1\nelif grep -F -- 'rmdir ' \"$batch\" >/dev/null; then\n  printf 'cleanup\\n' >> '{}'\n  exit 0\nfi\nexit 9\n",
                remote_manifest.display(),
                call_log.display(),
                remote_manifest.display(),
                reconciliation_destination.display(),
                call_log.display(),
                call_log.display(),
            ),
        );
        let source_root = root.join("managed-source");
        let source = source_root.join("config");
        fs::create_dir_all(&source)?;
        fs::write(source.join("settings.db"), b"verified settings")?;
        let adapter = OpenSshSftpAdapter {
            ssh_keyscan: keyscan,
            ssh_keygen: keygen,
            sftp,
            verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let endpoint = SftpEndpoint {
            host: "backup.example.test".into(),
            port: 22,
            username: "backup".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        };
        let verified_host = VerifiedSftpHost::from_verified_key(
            &endpoint,
            "backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n".into(),
        )
        .unwrap();

        let report = adapter
            .upload(SftpTransferRequest {
                endpoint,
                verified_host,
                plan_id: "offsite".into(),
                version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
                staging_entries: staging_ownership_entries(&source).unwrap(),
                source,
                source_root,
                files: 1,
                bytes: b"verified settings".len() as u64,
                max_bytes: 1024,
                manifest_signing_key: Zeroizing::new(vec![42; 32]),
                credential: Zeroizing::new(b"test-private-key".to_vec()),
            })
            .await
            .unwrap();

        assert_eq!(report.files, 1);
        assert_eq!(report.bytes, b"verified settings".len() as u64);
        assert!(
            report
                .remote_path
                .ends_with("/version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b")
        );
        assert_eq!(
            fs::read_to_string(call_log).unwrap(),
            "transfer\nreconcile\n"
        );
        assert_eq!(
            fs::read(reconciliation_destination).unwrap(),
            fs::read(remote_manifest).unwrap()
        );
        fs::remove_dir_all(root).unwrap();

        fn write_executable(path: &Path, contents: &str) {
            fs::write(path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn subprocess_crash_after_remote_publish_recovers_durable_journal_without_touching_neighbors()
    -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-process-crash-{}",
            uuid::Uuid::new_v4()
        ));
        let source_root = root.join("data");
        let source = source_root.join("source");
        let remote_root = root.join("remote");
        let remote_base = remote_root.join("backups/home");
        let adjacent = remote_base.join("unrelated-archive");
        let unrelated_stage =
            remote_base.join(".homekhelper-staging-11111111-1111-4111-8111-111111111111");
        fs::create_dir_all(&source)?;
        fs::create_dir_all(&adjacent)?;
        fs::create_dir_all(&unrelated_stage)?;
        fs::write(source.join("settings.db"), b"durable source payload")?;
        fs::write(adjacent.join("keep.txt"), b"adjacent published data")?;
        fs::write(
            unrelated_stage.join("keep.txt"),
            b"adjacent in-progress data",
        )?;

        let keyscan = root.join("ssh-keyscan");
        let keygen = root.join("ssh-keygen");
        let sftp = root.join("sftp");
        let fail_reconciliation = root.join("fail-first-manifest-read");
        fs::write(
            &keyscan,
            "#!/bin/sh\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
        )?;
        fs::write(
            &keygen,
            "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
        )?;
        let fake_sftp = r##"#!/usr/bin/python3
import os
import pathlib
import shlex
import shutil
import sys

remote_root = pathlib.Path('__REMOTE_ROOT__')
fail_reconciliation = pathlib.Path('__FAIL_RECONCILIATION__')
batch = pathlib.Path(sys.argv[sys.argv.index('-b') + 1])

def mapped(path):
    value = pathlib.PurePosixPath(path)
    if not value.is_absolute() or '..' in value.parts:
        raise ValueError('unsafe fixture remote path')
    return remote_root.joinpath(*value.parts[1:])

for line in batch.read_text(encoding='utf-8').splitlines():
    if not line or line.startswith('#'):
        continue
    args = shlex.split(line)
    if args[0] == 'lumask':
        continue
    if args[0] == 'mkdir':
        mapped(args[1]).mkdir()
        continue
    if args[0] == 'put':
        local = pathlib.Path(args[-2])
        destination = mapped(args[-1])
        if local.is_dir():
            shutil.copytree(local, destination / local.name)
        else:
            shutil.copyfile(local, destination)
        continue
    if args[0] == 'rename':
        old, new = mapped(args[1]), mapped(args[2])
        os.rename(old, new)
        if old.name.startswith('.homekhelper-staging-') and new.name.startswith('version-'):
            # The remote commit happened, but this subprocess disappears before acknowledging it.
            raise SystemExit(75)
        continue
    if args[0] == 'get':
        if fail_reconciliation.exists():
            fail_reconciliation.unlink()
            print('simulated transport loss during immediate reconciliation', file=sys.stderr)
            raise SystemExit(74)
        shutil.copyfile(mapped(args[1]), pathlib.Path(args[2]))
        continue
    if args[0] == 'ls':
        for child in sorted(mapped(args[-1]).iterdir(), key=lambda entry: entry.name):
            print(child.name)
        continue
    if args[0] == 'cd':
        directory = mapped(args[1])
        if not directory.is_dir():
            print('No such file or directory', file=sys.stderr)
            raise SystemExit(1)
        print(f'Remote working directory: {args[1]}')
        continue
    if args[0] == 'pwd':
        continue
    if args[0] == '-rm' or args[0] == 'rm':
        mapped(args[-1]).unlink(missing_ok=True)
        continue
    if args[0] == '-rmdir' or args[0] == 'rmdir':
        try:
            mapped(args[-1]).rmdir()
        except FileNotFoundError:
            if args[0] != '-rmdir':
                raise
        continue
    raise SystemExit(f'unsupported fixture SFTP command: {args[0]}')
"##
        .replace("__REMOTE_ROOT__", &remote_root.display().to_string())
        .replace(
            "__FAIL_RECONCILIATION__",
            &fail_reconciliation.display().to_string(),
        );
        fs::write(&sftp, fake_sftp)?;
        for executable in [&keyscan, &keygen, &sftp] {
            fs::set_permissions(executable, fs::Permissions::from_mode(0o700))?;
        }

        // The first GET is the adapter's read-after-write check. Fail it after the fake remote
        // has atomically renamed the exact stage to its final version, leaving only the durable
        // local journal to reconcile after reconstructing StateStore and the plugin.
        fs::write(&fail_reconciliation, b"inject once")?;
        let state_path = root.join("state.db");
        let state = StateStore::open(&state_path)?;
        let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
        let make_adapter = || OpenSshSftpAdapter {
            ssh_keyscan: keyscan.clone(),
            ssh_keygen: keygen.clone(),
            sftp: sftp.clone(),
            verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let first = BackupSftpPlugin::with_secret_store_and_adapter(
            &source_root,
            secrets.clone(),
            Arc::new(make_adapter()),
        );
        first
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await?;
        state.put(PLANS_NAMESPACE, "offsite", &serde_json::to_string(&plan())?)?;

        let error = first.run("offsite", "source", 1024).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("publication state could not be confirmed"),
            "unexpected injected crash result: {error:#}"
        );
        let journal = state.list(STAGING_NAMESPACE)?;
        assert_eq!(journal.len(), 1);
        let ownership: SftpStagingOwnership = serde_json::from_str(&journal[0].1)?;
        let committed = remote_base.join(&ownership.version_id);
        assert!(committed.join(MANIFEST_FILENAME).is_file());
        assert_eq!(
            fs::read(committed.join("payload/settings.db"))?,
            b"durable source payload"
        );
        assert!(
            !remote_base
                .join(format!(".homekhelper-staging-{}", ownership.stage_uuid))
                .exists()
        );

        // Drop the daemon-side objects and reopen the SQLite file as a fresh process would.
        drop(first);
        drop(state);
        let restarted_state = StateStore::open(&state_path)?;
        let restarted = BackupSftpPlugin::with_secret_store_and_adapter(
            &source_root,
            secrets,
            Arc::new(make_adapter()),
        );
        restarted
            .init(PluginContext {
                events: EventBus::default(),
                state: restarted_state.clone(),
            })
            .await?;
        let report = restarted.run("offsite", "source", 1024).await?;
        assert_eq!(
            report.remote_path,
            format!("/backups/home/{}", ownership.version_id)
        );
        assert!(restarted_state.list(STAGING_NAMESPACE)?.is_empty());
        assert_eq!(
            fs::read(adjacent.join("keep.txt"))?,
            b"adjacent published data"
        );
        assert_eq!(
            fs::read(unrelated_stage.join("keep.txt"))?,
            b"adjacent in-progress data"
        );
        assert_eq!(
            fs::read(committed.join("payload/settings.db"))?,
            b"durable source payload"
        );
        assert_eq!(
            fs::read_dir(&remote_base)?
                .filter_map(std::result::Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("version-"))
                .count(),
            1,
            "restart reconciliation must not duplicate a committed version"
        );

        drop(restarted);
        drop(restarted_state);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn interrupted_upload_uses_bounded_cleanup_for_both_staging_layouts() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-interrupted-upload-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root)?;
        let keyscan = root.join("ssh-keyscan");
        let keygen = root.join("ssh-keygen");
        let sftp = root.join("sftp");
        let call_log = root.join("sftp-calls");
        let cleanup_batch = root.join("cleanup-batch");
        write_executable(
            &keyscan,
            "#!/bin/sh\nprintf '%s\\n' 'backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\n",
        );
        write_executable(
            &keygen,
            "#!/bin/sh\nkey=$(cat)\ntest \"$key\" = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey'\nprintf '%s\\n' '256 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= backup.example.test (ED25519)'\n",
        );
        write_executable(
            &sftp,
            &format!(
                "#!/bin/sh\nbatch=''\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -b) batch=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif grep -F -- 'mkdir ' \"$batch\" >/dev/null; then\n  exit 0\nelif grep -F -- 'put -r --' \"$batch\" >/dev/null; then\n  printf 'transfer\\n' >> '{}'\n  echo 'simulated interrupted upload' >&2\n  exit 1\nelif grep -F -- 'get ' \"$batch\" >/dev/null; then\n  printf 'reconcile\\n' >> '{}'\n  echo 'simulated absent published version' >&2\n  exit 1\nelif grep -F -- 'cd ' \"$batch\" >/dev/null; then\n  stage=$(sed -n 's/^cd \"\\(.*\\)\"$/\\1/p' \"$batch\")\n  printf 'Remote working directory: %s\\n' \"$stage\"\n  exit 0\nelif grep -F -- '-rm -f ' \"$batch\" >/dev/null; then\n  printf 'cleanup\\n' >> '{}'\n  cp -- \"$batch\" '{}'\n  exit 0\nfi\nexit 9\n",
                call_log.display(),
                call_log.display(),
                call_log.display(),
                cleanup_batch.display(),
            ),
        );

        let source_root = root.join("managed-source");
        let source = source_root.join("config");
        fs::create_dir_all(source.join("nested/empty"))?;
        fs::write(source.join("nested/settings.db"), b"verified settings")?;
        let adapter = OpenSshSftpAdapter {
            ssh_keyscan: keyscan,
            ssh_keygen: keygen,
            sftp,
            verified_host_keys: Arc::new(Mutex::new(BTreeMap::new())),
        };
        let endpoint = SftpEndpoint {
            host: "backup.example.test".into(),
            port: 22,
            username: "backup".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        };
        let verified_host = VerifiedSftpHost::from_verified_key(
            &endpoint,
            "backup.example.test ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n".into(),
        )?;

        let error = adapter
            .upload(SftpTransferRequest {
                endpoint,
                verified_host,
                plan_id: "offsite".into(),
                version_id: "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b".into(),
                staging_entries: staging_ownership_entries(&source).unwrap(),
                source,
                source_root,
                files: 1,
                bytes: b"verified settings".len() as u64,
                max_bytes: 1024,
                manifest_signing_key: Zeroizing::new(vec![42; 32]),
                credential: Zeroizing::new(b"test-private-key".to_vec()),
            })
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("publication state could not be confirmed"),
            "unexpected upload error: {error:#}"
        );
        assert_eq!(
            fs::read_to_string(call_log)?,
            "transfer\nreconcile\ncleanup\n"
        );

        let cleanup = fs::read_to_string(cleanup_batch)?;
        let lines = cleanup.lines().collect::<Vec<_>>();
        let nested_file_source = lines
            .iter()
            .position(|line| line.contains("/source/nested/settings.db\""))
            .unwrap();
        let nested_file_payload = lines
            .iter()
            .position(|line| line.contains("/payload/nested/settings.db\""))
            .unwrap();
        let nested_dir_source = lines
            .iter()
            .position(|line| line.contains("-rmdir") && line.contains("/source/nested\""))
            .unwrap();
        let parent_dir_source = lines
            .iter()
            .position(|line| line.contains("-rmdir") && line.contains("/source\""))
            .unwrap();
        assert!(nested_file_source < nested_dir_source);
        assert!(nested_file_payload < nested_dir_source);
        assert!(nested_dir_source < parent_dir_source);
        assert!(cleanup.contains("/source/nested/empty\""));
        assert!(cleanup.contains("/payload/nested/empty\""));
        assert!(cleanup.contains(MANIFEST_FILENAME));
        assert!(!cleanup.contains("/version-1730000000-"));
        fs::remove_dir_all(root)?;

        fn write_executable(path: &Path, contents: &str) {
            fs::write(path, contents).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Ok(())
    }

    #[tokio::test]
    async fn host_key_failure_never_reads_the_sftp_secret() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-sftp-order-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("source")).unwrap();
        fs::write(root.join("source/file.txt"), b"content").unwrap();
        let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
        let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &root,
            secrets.clone(),
            Arc::new(RejectingAdapter),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .store()
            .unwrap()
            .put(
                PLANS_NAMESPACE,
                "offsite",
                &serde_json::to_string(&plan()).unwrap(),
            )
            .unwrap();
        assert!(plugin.run("offsite", "source", 1024).await.is_err());
        assert!(plugin.versions("offsite").await.is_err());
        assert_eq!(secrets.0.load(Ordering::SeqCst), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn plugin_run_uploads_from_the_managed_files_root() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-files-run-{}",
            uuid::Uuid::new_v4()
        ));
        let data_root = root.join("data");
        let files_root = root.join("files");
        let source = files_root.join("documents");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("payload.txt"), b"Files-root payload").unwrap();

        let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
        let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &data_root,
            secrets.clone(),
            Arc::new(InspectingAdapter {
                expected_source: source.canonicalize().unwrap(),
            }),
        )
        .with_files_root(&files_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .store()
            .unwrap()
            .put(
                PLANS_NAMESPACE,
                "offsite",
                &serde_json::to_string(&plan()).unwrap(),
            )
            .unwrap();

        let report = plugin
            .run("offsite", "files/documents", 1024)
            .await
            .unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.bytes, b"Files-root payload".len() as u64);
        assert_eq!(secrets.0.load(Ordering::SeqCst), 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn restart_reconciles_a_published_version_from_the_durable_owned_stage_record() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-restart-recovery-{}",
            uuid::Uuid::new_v4()
        ));
        let data_root = root.join("data");
        fs::create_dir_all(data_root.join("source")).unwrap();
        fs::write(
            data_root.join("source/settings.db"),
            b"settings after crash",
        )
        .unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
        let adapter = Arc::new(RestartRecoveryAdapter {
            lose_first_upload_response: AtomicBool::new(true),
            publish_before_lost_response: AtomicBool::new(true),
            ..Default::default()
        });
        let first_plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &data_root,
            secrets.clone(),
            adapter.clone(),
        );
        first_plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        state
            .put(
                PLANS_NAMESPACE,
                "offsite",
                &serde_json::to_string(&plan()).unwrap(),
            )
            .unwrap();

        assert!(first_plugin.run("offsite", "source", 1024).await.is_err());
        let journal = state.list(STAGING_NAMESPACE).unwrap();
        assert_eq!(journal.len(), 1);
        let status = first_plugin
            .invoke("staging_status", serde_json::json!({"id":"offsite"}))
            .await
            .unwrap();
        assert_eq!(status.as_array().unwrap().len(), 1);
        let serialized_status = serde_json::to_string(&status).unwrap();
        assert!(!serialized_status.contains("/backups/home"));
        assert!(!serialized_status.contains("stage_uuid"));

        // Construct a fresh plugin over the same persistent state to model daemon restart.
        let restarted =
            BackupSftpPlugin::with_secret_store_and_adapter(&data_root, secrets, adapter.clone());
        restarted
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let report = restarted.run("offsite", "source", 1024).await.unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.bytes, b"settings after crash".len() as u64);
        assert!(report.remote_path.contains("/version-"));
        assert!(state.list(STAGING_NAMESPACE).unwrap().is_empty());
        assert_eq!(adapter.uploads.load(Ordering::SeqCst), 1);
        assert!(adapter.cleanup_requests.lock().unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn journal_delete_failure_after_publish_is_reconciled_without_duplicate_upload()
    -> Result<()> {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-journal-delete-failure-{}",
            uuid::Uuid::new_v4()
        ));
        let data_root = root.join("data");
        fs::create_dir_all(data_root.join("source"))?;
        fs::write(
            data_root.join("source/settings.db"),
            b"durable source payload",
        )?;

        let state_path = root.join("state.db");
        let state = StateStore::open(&state_path)?;
        state.put(PLANS_NAMESPACE, "offsite", &serde_json::to_string(&plan())?)?;
        rusqlite::Connection::open(&state_path)?.execute_batch(
            "CREATE TRIGGER fail_sftp_journal_delete BEFORE DELETE ON kv \
                 WHEN OLD.namespace = 'backup.sftp.staging' \
                 BEGIN SELECT RAISE(FAIL, 'injected journal delete failure'); END;",
        )?;

        let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
        let adapter = Arc::new(RestartRecoveryAdapter::default());
        let first = BackupSftpPlugin::with_secret_store_and_adapter(
            &data_root,
            secrets.clone(),
            adapter.clone(),
        );
        first
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await?;

        let first_report = first.run("offsite", "source", 1024).await?;
        assert_eq!(adapter.uploads.load(Ordering::SeqCst), 1);
        assert_eq!(state.list(STAGING_NAMESPACE)?.len(), 1);
        assert_eq!(adapter.published.lock().unwrap().len(), 1);

        rusqlite::Connection::open(&state_path)?
            .execute_batch("DROP TRIGGER fail_sftp_journal_delete;")?;
        drop(first);
        drop(state);

        let restarted_state = StateStore::open(&state_path)?;
        let restarted =
            BackupSftpPlugin::with_secret_store_and_adapter(&data_root, secrets, adapter.clone());
        restarted
            .init(PluginContext {
                events: EventBus::default(),
                state: restarted_state.clone(),
            })
            .await?;

        let recovered_report = restarted.run("offsite", "source", 1024).await?;
        assert_eq!(recovered_report.remote_path, first_report.remote_path);
        assert_eq!(adapter.uploads.load(Ordering::SeqCst), 1);
        assert!(restarted_state.list(STAGING_NAMESPACE)?.is_empty());

        drop(restarted);
        drop(restarted_state);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[tokio::test]
    async fn restart_cleans_only_the_owned_stage_after_interrupted_upload() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-interrupted-restart-{}",
            uuid::Uuid::new_v4()
        ));
        let data_root = root.join("data");
        fs::create_dir_all(data_root.join("source/nested/empty")).unwrap();
        fs::write(
            data_root.join("source/nested/settings.db"),
            b"incomplete transfer",
        )
        .unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(CountingSecrets(AtomicUsize::new(0)));
        let adapter = Arc::new(RestartRecoveryAdapter {
            lose_first_upload_response: AtomicBool::new(true),
            ..Default::default()
        });
        let first = BackupSftpPlugin::with_secret_store_and_adapter(
            &data_root,
            secrets.clone(),
            adapter.clone(),
        );
        first
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        state
            .put(
                PLANS_NAMESPACE,
                "offsite",
                &serde_json::to_string(&plan()).unwrap(),
            )
            .unwrap();

        assert!(first.run("offsite", "source", 1024).await.is_err());
        let (_, encoded) = state.list(STAGING_NAMESPACE).unwrap().pop().unwrap();
        let owned: SftpStagingOwnership = serde_json::from_str(&encoded).unwrap();
        let expected_version = owned.version_id.clone();
        let expected_uuid = owned.stage_uuid.clone();
        let expected_entries = owned.entries.clone();
        assert_eq!(owned.entries.len(), 3);

        let restarted =
            BackupSftpPlugin::with_secret_store_and_adapter(&data_root, secrets, adapter.clone());
        restarted
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let report = restarted.run("offsite", "source", 1024).await.unwrap();
        assert_ne!(
            report.remote_path,
            format!("/backups/home/{expected_version}")
        );
        assert!(state.list(STAGING_NAMESPACE).unwrap().is_empty());
        assert_eq!(adapter.uploads.load(Ordering::SeqCst), 2);
        let cleanups = adapter.cleanup_requests.lock().unwrap();
        assert_eq!(cleanups.len(), 1);
        assert_eq!(cleanups[0].0, "/backups/home");
        assert_eq!(cleanups[0].1, expected_version);
        assert_eq!(cleanups[0].2, expected_entries);
        assert!(valid_stage_uuid(&expected_uuid));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn corrupted_staging_journal_fails_closed_without_remote_cleanup() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-corrupt-journal-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let adapter = Arc::new(RestartRecoveryAdapter::default());
        let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &root,
            Arc::new(CountingSecrets(AtomicUsize::new(0))),
            adapter.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        state
            .put(
                STAGING_NAMESPACE,
                "offsite--version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b",
                "{corrupted journal",
            )
            .unwrap();

        let error = plugin.recover_pending_staging("offsite").await.unwrap_err();
        assert!(error.to_string().contains("journal is corrupted"));
        assert!(adapter.cleanup_requests.lock().unwrap().is_empty());
        assert_eq!(adapter.uploads.load(Ordering::SeqCst), 0);
        assert_eq!(state.list(STAGING_NAMESPACE).unwrap().len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn confirmed_staging_recovery_is_path_free_and_confined_to_journal_entries() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-confirm-recovery-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let adapter = Arc::new(RestartRecoveryAdapter::default());
        let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &root,
            Arc::new(CountingSecrets(AtomicUsize::new(0))),
            adapter.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let plan = plan();
        state
            .put(
                PLANS_NAMESPACE,
                &plan.id,
                &serde_json::to_string(&plan).unwrap(),
            )
            .unwrap();
        let version_id = "version-1730000000-500fb9fe-f70a-4f1c-955b-af4539adaf6b";
        let record = SftpStagingOwnership {
            plan_id: plan.id,
            version_id: version_id.into(),
            stage_uuid: stage_uuid_from_version(version_id).unwrap().into(),
            endpoint: SftpEndpoint {
                host: plan.host,
                port: plan.port,
                username: plan.username,
                remote_path: plan.remote_path,
                host_fingerprint: plan.host_fingerprint,
            },
            credential_secret_key: plan.credential_secret_key,
            files: 1,
            bytes: 5,
            entries: vec![SftpStagingEntry {
                path: "nested/file.txt".into(),
                is_directory: false,
            }],
        };
        let key = staging_journal_key(&record.plan_id, &record.version_id);
        state
            .put(
                STAGING_NAMESPACE,
                &key,
                &serde_json::to_string(&record).unwrap(),
            )
            .unwrap();

        assert!(
            plugin
                .invoke(
                    "recover_staging",
                    serde_json::json!({
                        "id":"offsite",
                        "version_id":version_id,
                        "confirmation":"wrong"
                    }),
                )
                .await
                .is_err()
        );
        assert!(adapter.cleanup_requests.lock().unwrap().is_empty());

        let response = plugin
            .invoke(
                "recover_staging",
                serde_json::json!({
                    "id":"offsite",
                    "version_id":version_id,
                    "confirmation":format!("recover-sftp-staging:{version_id}")
                }),
            )
            .await
            .unwrap();
        assert_eq!(response["recovered"], true);
        assert_eq!(state.list(STAGING_NAMESPACE).unwrap().len(), 0);
        let cleanup = adapter.cleanup_requests.lock().unwrap();
        assert_eq!(cleanup.len(), 1);
        assert_eq!(cleanup[0].0, "/backups/home");
        assert_eq!(cleanup[0].1, version_id);
        assert_eq!(cleanup[0].2, record.entries);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sftp_restore_target_confines_paths_and_never_replaces_existing_entries() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-restore-target-{}",
            uuid::Uuid::new_v4()
        ));
        let data_root = root.join("data");
        let files_root = root.join("files");
        let outside = root.join("outside");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&files_root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let target = restore_target(&data_root, Some(&files_root), "files/new-folder").unwrap();
        assert_eq!(target.path, files_root.join("new-folder"));
        assert_eq!(target.acl_resource, "file:/new-folder");
        assert!(!target.staging.exists());
        create_restore_staging(&target.staging).unwrap();
        assert!(target.staging.is_dir());
        cleanup_restore_staging(&target.staging).unwrap();

        assert!(restore_target(&data_root, Some(&files_root), "files/../outside").is_err());
        assert!(restore_target(&data_root, Some(&files_root), "files/").is_err());
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, files_root.join("redirect")).unwrap();
        assert!(restore_target(&data_root, Some(&files_root), "files/redirect/escape").is_err());

        fs::create_dir(files_root.join("already-exists")).unwrap();
        assert!(restore_target(&data_root, Some(&files_root), "files/already-exists").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn denied_sftp_restore_does_not_create_staging_before_authorization() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-restore-acl-{}",
            uuid::Uuid::new_v4()
        ));
        let data_root = root.join("data");
        let files_root = root.join("files");
        let source = root.join("source");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&files_root).unwrap();
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("nested/backup.txt"), b"backup data").unwrap();

        let signing_key = SigningKey::from_bytes(&[42; 32]);
        let version_id = format!("version-1-{}", uuid::Uuid::new_v4());
        let manifest =
            build_signed_manifest(&source, "offsite", &version_id, &signing_key).unwrap();
        let adapter = Arc::new(RestoreAuthorizationAdapter {
            manifest,
            downloads: AtomicUsize::new(0),
        });
        let state = StateStore::open(":memory:").unwrap();
        let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &data_root,
            Arc::new(CountingSecrets(AtomicUsize::new(0))),
            adapter.clone(),
        )
        .with_files_root(&files_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        state
            .put(
                PLANS_NAMESPACE,
                "offsite",
                &serde_json::to_string(&plan()).unwrap(),
            )
            .unwrap();
        state
            .put(
                SIGNING_PUBLIC_NAMESPACE,
                "offsite",
                &URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
            )
            .unwrap();

        let authorizer = Arc::new(RestoreAuthorizationProbe {
            files_root: files_root.clone(),
            saw_staging_before_authorization: AtomicBool::new(false),
            denied_resource: "file:/restored/nested".into(),
        });
        let context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            authorizer.clone(),
        );
        let result = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id": "offsite",
                    "version_id": version_id,
                    "destination": "files/restored",
                    "max_bytes": 1024
                }),
                context,
            )
            .await;

        assert!(result.is_err());
        assert!(
            !authorizer
                .saw_staging_before_authorization
                .load(Ordering::SeqCst)
        );
        assert_eq!(adapter.downloads.load(Ordering::SeqCst), 0);
        assert!(fs::read_dir(&files_root).unwrap().next().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn sftp_restore_rechecks_acl_after_download_before_publishing() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-restore-revoke-{}",
            uuid::Uuid::new_v4()
        ));
        let data_root = root.join("data");
        let files_root = root.join("files");
        let source = root.join("source");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&files_root).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("backup.txt"), b"backup data").unwrap();

        let signing_key = SigningKey::from_bytes(&[42; 32]);
        let version_id = format!("version-1-{}", uuid::Uuid::new_v4());
        let manifest =
            build_signed_manifest(&source, "offsite", &version_id, &signing_key).unwrap();
        let revoked = Arc::new(AtomicBool::new(false));
        let adapter = Arc::new(RevokingRestoreAdapter {
            manifest,
            revoked: revoked.clone(),
        });
        let state = StateStore::open(":memory:").unwrap();
        let plugin = BackupSftpPlugin::with_secret_store_and_adapter(
            &data_root,
            Arc::new(CountingSecrets(AtomicUsize::new(0))),
            adapter,
        )
        .with_files_root(&files_root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        state
            .put(
                PLANS_NAMESPACE,
                "offsite",
                &serde_json::to_string(&plan()).unwrap(),
            )
            .unwrap();
        state
            .put(
                SIGNING_PUBLIC_NAMESPACE,
                "offsite",
                &URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
            )
            .unwrap();

        let authorizer = Arc::new(RevokingRestoreAuthorizer {
            revoked,
            checks: AtomicUsize::new(0),
        });
        let context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            authorizer.clone(),
        )
        .with_authorized_decisions([
            InvocationAuthorizationDecision {
                resource: "file:/restored".into(),
                action: "file.write".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "file:/restored/backup.txt".into(),
                action: "file.write".into(),
                allowed: true,
            },
        ])
        .unwrap();
        let result = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id": "offsite",
                    "version_id": version_id,
                    "destination": "files/restored",
                    "max_bytes": 1024
                }),
                context,
            )
            .await;

        assert!(result.is_err());
        assert_eq!(authorizer.checks.load(Ordering::SeqCst), 2);
        assert!(!files_root.join("restored").exists());
        assert!(fs::read_dir(&files_root).unwrap().next().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sftp_restore_publication_refuses_replacement_and_staging_cleanup_is_safe() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-restore-publish-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let staging = root.join("stage");
        let payload = staging.join("payload");
        let existing = root.join("restored");
        fs::create_dir_all(&payload).unwrap();
        fs::create_dir(&existing).unwrap();
        fs::write(payload.join("backup.txt"), b"backup content").unwrap();
        fs::write(existing.join("keep.txt"), b"existing content").unwrap();

        assert!(publish_restore_no_replace(&payload, &existing).is_err());
        assert_eq!(
            fs::read(existing.join("keep.txt")).unwrap().as_slice(),
            b"existing content"
        );
        assert!(fs::read_dir(&payload).unwrap().next().is_some());

        cleanup_restore_staging(&staging).unwrap();
        cleanup_restore_staging(&staging).unwrap();
        assert!(!staging.exists());
        #[cfg(unix)]
        {
            let link = root.join("stage-link");
            std::os::unix::fs::symlink(&existing, &link).unwrap();
            assert!(cleanup_restore_staging(&link).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sftp_restore_syncs_bottom_up_and_does_not_publish_after_sync_failure() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-sftp-restore-sync-{}",
            uuid::Uuid::new_v4()
        ));
        let deep = root.join("payload/nested/deep");
        fs::create_dir_all(&deep).unwrap();
        let payload = root.join("payload");
        let file = deep.join("settings.db");
        fs::write(&file, b"durable restore").unwrap();

        let mut synced = Vec::new();
        sync_restore_tree_with(&payload, &mut |path| {
            synced.push(path.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            synced,
            vec![
                file.clone(),
                deep.clone(),
                deep.parent().unwrap().to_path_buf(),
                payload.clone()
            ]
        );

        let destination = root.join("published");
        let mut attempted = Vec::new();
        let result = sync_and_publish_restore_with(&payload, &destination, &mut |path| {
            attempted.push(path.to_path_buf());
            if path == file {
                bail!("simulated file sync failure")
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(attempted, vec![file]);
        assert!(!destination.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
