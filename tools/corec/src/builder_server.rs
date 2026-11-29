//! Local-cache-backed implementation of the signed plugin-builder HTTP contract.
//!
//! TLS is deliberately terminated by an operator-managed HTTPS proxy. This process binds only to
//! loopback and accepts a fixed registry, generation signer, and response signer from its service
//! configuration; callers cannot provide URLs, keys, or commands.

use super::*;
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, Response, StatusCode, header},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
#[cfg(unix)]
use std::{ffi::CString, mem::MaybeUninit};
use std::{net::SocketAddr, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

const REQUEST_LIMIT: usize = 16 * 1024;
const RESPONSE_LIMIT: usize = 90 * 1024 * 1024;
const FILE_LIMIT: usize = 4096;
const DECODED_LIMIT: usize = 64 * 1024 * 1024;
const BASE_IMPORT_STAGING_PREFIX: &str = ".homekhelper-base-import-";
const MAX_INTERRUPTED_BASE_IMPORTS: usize = 32;
const CACHE_ENTRY_LIMIT: i64 = 4096;
const CACHE_BYTE_LIMIT: i64 = 2 * 1024 * 1024 * 1024;
const MINIMUM_STATE_HEADROOM_BYTES: u64 = 2 * RESPONSE_LIMIT as u64 + 256 * 1024 * 1024;
const INSTALL_PROTOCOL_VERSION: u32 = 3;
const REMOVE_PROTOCOL_VERSION: u32 = 4;
const BUILDER_TOKEN_LENGTH: usize = 43;
#[cfg(unix)]
const BUILDER_CREDENTIALS_DIRECTORY: &str = "/run/credentials/homekhelper-builder.service";
#[cfg(unix)]
const BUILDER_GENERATION_CREDENTIAL: &str = "homekhelper-builder-generation.key";
#[cfg(unix)]
const BUILDER_RESPONSE_CREDENTIAL: &str = "homekhelper-builder-response.key";
#[cfg(test)]
const TEST_BUILDER_TOKEN: &str = "1234567890123456789012345678901234567890123";

#[derive(Debug)]
enum BuilderCapacityError {
    Unavailable,
    Insufficient,
    ResponseCacheFull,
}

impl std::fmt::Display for BuilderCapacityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unavailable => "builder state capacity is unavailable",
            Self::Insufficient => "builder state filesystem has insufficient free space",
            Self::ResponseCacheFull => "builder response cache has insufficient capacity",
        })
    }
}

impl std::error::Error for BuilderCapacityError {}

#[derive(Clone)]
pub(super) struct BuilderConfig {
    pub bind: SocketAddr,
    pub base_cache: PathBuf,
    pub state_directory: PathBuf,
    pub auth_token_file: PathBuf,
    pub bootstrap_base_generation_id: Option<Uuid>,
    pub registry_url: String,
    pub registry_ca_certificate: Option<PathBuf>,
    pub registry_public_keys: Vec<PathBuf>,
    pub generation_signing_key: PathBuf,
    pub response_signing_key: PathBuf,
}

#[derive(Clone)]
struct BuilderState {
    config: BuilderConfig,
    gate: Arc<Semaphore>,
    generation_key: Arc<SigningKey>,
    response_key: Arc<SigningKey>,
    auth_token: Arc<[u8]>,
}

#[derive(Serialize)]
struct BuilderHealthSnapshot {
    status: &'static str,
    build_busy: bool,
    cache_entries: i64,
    cache_entry_limit: i64,
    cached_response_bytes: i64,
    cache_byte_limit: i64,
    largest_response_headroom_bytes: i64,
    state_available_bytes: u64,
    minimum_state_headroom_bytes: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstallRequest {
    format_version: u32,
    request_id: Uuid,
    plugin_id: String,
    version_requirement: String,
    base_generation_id: Option<Uuid>,
    target_os: String,
    target_arch: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuilderToolchainIdentity {
    rust_toolchain: String,
    rustc: String,
    cargo: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuilderInputIdentity {
    cargo_lock_sha256: String,
    rust_toolchain_sha256: String,
    builder_host: String,
    build_profile: String,
    corec_sha256: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BuilderAttestation {
    format_version: u32,
    source_digest: String,
    inputs: BuilderInputIdentity,
    toolchain: BuilderToolchainIdentity,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    output_sha256: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RemoveRequest {
    format_version: u32,
    operation: String,
    request_id: Uuid,
    plugin_id: String,
    base_generation_id: Uuid,
    target_os: String,
    target_arch: String,
}

#[derive(Serialize)]
struct InstallResponse<'a> {
    format_version: u32,
    request_id: Uuid,
    plugin_id: &'a str,
    version_requirement: &'a str,
    base_generation_id: Option<Uuid>,
    target_os: &'a str,
    target_arch: &'a str,
    generation_id: Uuid,
    artifact_sha256: &'a str,
    attestation_sha256: &'a str,
}

#[derive(Serialize)]
struct RemoveResponse<'a> {
    format_version: u32,
    operation: &'static str,
    request_id: Uuid,
    plugin_id: &'a str,
    base_generation_id: Uuid,
    target_os: &'a str,
    target_arch: &'a str,
    generation_id: Uuid,
    artifact_sha256: &'a str,
    attestation_sha256: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuilderRequestOperation {
    Install,
    Remove,
}

fn builder_request_operation(format_version: u64) -> Result<BuilderRequestOperation> {
    match format_version {
        version if version == u64::from(INSTALL_PROTOCOL_VERSION) => {
            Ok(BuilderRequestOperation::Install)
        }
        version if version == u64::from(REMOVE_PROTOCOL_VERSION) => {
            Ok(BuilderRequestOperation::Remove)
        }
        _ => bail!("unsupported plugin builder protocol version"),
    }
}

#[derive(Serialize)]
struct EncodedFile {
    path: String,
    data_base64: String,
}

struct GenerationFile {
    path: String,
    contents: Vec<u8>,
}

#[derive(Serialize)]
struct InstallEnvelope {
    format_version: u32,
    request_id: Uuid,
    plugin_id: String,
    version_requirement: String,
    base_generation_id: Option<Uuid>,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    artifact_sha256: String,
    attestation: BuilderAttestation,
    attestation_signature: String,
    files: Vec<EncodedFile>,
    signature: String,
}

#[derive(Serialize)]
struct RemoveEnvelope {
    format_version: u32,
    operation: String,
    request_id: Uuid,
    plugin_id: String,
    base_generation_id: Uuid,
    target_os: String,
    target_arch: String,
    generation_id: Uuid,
    artifact_sha256: String,
    attestation: BuilderAttestation,
    attestation_signature: String,
    files: Vec<EncodedFile>,
    signature: String,
}

#[derive(Deserialize)]
struct AttestedGenerationManifest {
    id: Uuid,
    target_os: String,
    target_arch: String,
    source_digest: String,
}

fn build_attestation(
    files: &[GenerationFile],
    target_os: &str,
    target_arch: &str,
    generation_id: Uuid,
) -> Result<BuilderAttestation> {
    let manifest_file = files
        .iter()
        .find(|file| file.path == "generation.json")
        .context("built generation manifest is missing")?;
    let manifest: AttestedGenerationManifest = serde_json::from_slice(&manifest_file.contents)
        .context("parse built generation manifest for attestation")?;
    if manifest.id != generation_id
        || manifest.target_os != target_os
        || manifest.target_arch != target_arch
        || !valid_sha256(&manifest.source_digest)
    {
        bail!("built generation manifest identity is invalid for attestation")
    }
    let mut output_sha256 = BTreeMap::new();
    for file in files {
        let digest = hex(&Sha256::digest(&file.contents));
        if output_sha256.insert(file.path.clone(), digest).is_some() {
            bail!("built generation contains a duplicate path while attesting")
        }
    }
    Ok(BuilderAttestation {
        format_version: 2,
        source_digest: manifest.source_digest,
        inputs: BuilderInputIdentity {
            cargo_lock_sha256: env!("HOMEKHELPER_CARGO_LOCK_SHA256").to_owned(),
            rust_toolchain_sha256: env!("HOMEKHELPER_RUST_TOOLCHAIN_SHA256").to_owned(),
            builder_host: env!("HOMEKHELPER_BUILDER_HOST").to_owned(),
            build_profile: env!("HOMEKHELPER_BUILD_PROFILE").to_owned(),
            corec_sha256: current_executable_sha256()?,
        },
        toolchain: BuilderToolchainIdentity {
            rust_toolchain: env!("HOMEKHELPER_RUST_TOOLCHAIN").to_owned(),
            rustc: env!("HOMEKHELPER_RUSTC_VERSION").to_owned(),
            cargo: env!("HOMEKHELPER_CARGO_VERSION").to_owned(),
        },
        target_os: target_os.to_owned(),
        target_arch: target_arch.to_owned(),
        generation_id,
        output_sha256,
    })
}

fn current_executable_sha256() -> Result<String> {
    const MAX_COREC_BINARY_BYTES: u64 = 256 * 1024 * 1024;
    let executable = std::env::current_exe().context("resolve running corec executable")?;
    let metadata = fs::metadata(&executable)
        .with_context(|| format!("inspect running corec executable {}", executable.display()))?;
    if !metadata.is_file() || metadata.len() > MAX_COREC_BINARY_BYTES {
        bail!("running corec executable is not a bounded regular file")
    }
    let bytes = fs::read(&executable)
        .with_context(|| format!("read running corec executable {}", executable.display()))?;
    if bytes.len() as u64 != metadata.len() {
        bail!("running corec executable changed while its digest was computed")
    }
    Ok(hex(&Sha256::digest(bytes)))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn sign_attestation(
    attestation: &BuilderAttestation,
    key: &SigningKey,
) -> Result<(String, String)> {
    let bytes = serde_json::to_vec(attestation)?;
    let digest = hex(&Sha256::digest(&bytes));
    let signature = hex(&key.sign(&bytes).to_bytes());
    Ok((digest, signature))
}

pub(super) fn import_base(
    source: &Path,
    cache: &Path,
    id: Uuid,
    trusted: &VerifyingKey,
) -> Result<()> {
    if !cache.is_absolute() {
        bail!("builder base cache path must be absolute")
    }
    fs::create_dir_all(cache).context("create builder base cache")?;
    let cache_meta = fs::symlink_metadata(cache)?;
    if !cache_meta.is_dir() || cache_meta.file_type().is_symlink() {
        bail!("builder base cache must be a real directory")
    }
    #[cfg(unix)]
    fs::set_permissions(cache, fs::Permissions::from_mode(0o700))?;
    validate_private_base_cache(cache)?;
    let _cache_lock = acquire_base_cache_lock(cache)?;
    recover_interrupted_base_imports(cache)?;
    let manifest = verify_generation(source, trusted)?;
    if manifest.unsigned.id != id {
        bail!("base generation ID changed while importing")
    }
    let destination = cache.join(id.to_string());
    match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                bail!("existing builder base cache entry is not a real generation directory")
            }
            let cached = verify_generation(&destination, trusted)
                .context("verify existing builder base generation")?;
            if cached.unsigned.id != id
                || serde_json::to_vec(&cached.unsigned)? != serde_json::to_vec(&manifest.unsigned)?
                || cached.signature != manifest.signature
            {
                bail!("a different signed base generation already uses this cache ID")
            }
            // A retry after a lost response or a directory-sync error is safe only when the
            // existing generation has the exact same verified signed manifest.
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect builder base cache destination"),
    }
    let staging = cache.join(format!(
        "{BASE_IMPORT_STAGING_PREFIX}{id}-{}",
        Uuid::new_v4()
    ));
    let mut staging_created = false;
    let result = (|| -> Result<()> {
        fs::create_dir(&staging).context("create private builder base import staging directory")?;
        staging_created = true;
        #[cfg(unix)]
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
        sync_directory(cache).context("sync builder base cache after staging creation")?;
        validate_private_base_cache(&staging)?;
        copy_directory_contents_without_links(source, &staging)?;
        harden_generation_payload(&staging).context("harden staged builder base generation")?;
        let staged_manifest = verify_generation(&staging, trusted)
            .context("re-verify staged builder base generation")?;
        if staged_manifest.unsigned.id != id {
            bail!("staged base generation identity changed during import")
        }
        publish_directory_no_replace(&staging, &destination)
            .context("atomically publish imported builder base generation")?;
        sync_directory(cache).context("sync builder base cache after publication")?;
        Ok(())
    })();
    if let Err(error) = result {
        // Before publication this is only our UUID-named private staging tree. Never remove or
        // replace the final generation path: it may have been created by another trusted import.
        if staging_created && fs::symlink_metadata(&staging).is_ok() {
            remove_interrupted_base_import(&staging)
                .context("clean failed builder base import staging directory")?;
            sync_directory(cache).context("sync builder base cache after failed import cleanup")?;
        }
        return Err(error);
    }
    Ok(())
}

fn copy_directory_contents_without_links(source: &Path, destination: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("base generation source must be a real directory")
    }
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let input = entry.path();
        let output = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&input)?;
        if metadata.file_type().is_symlink() {
            bail!("base generation contains a symbolic link")
        }
        if metadata.is_dir() {
            fs::create_dir(&output)?;
            #[cfg(unix)]
            fs::set_permissions(&output, fs::Permissions::from_mode(0o700))?;
            copy_directory_contents_without_links(&input, &output)?;
        } else if metadata.is_file() {
            let mut input_file = fs::File::open(input)?;
            let mut output_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)?;
            std::io::copy(&mut input_file, &mut output_file)?;
            output_file.set_permissions(metadata.permissions())?;
            output_file.sync_all()?;
        } else {
            bail!("base generation contains an unsupported filesystem object")
        }
    }
    sync_directory(destination)?;
    Ok(())
}

fn recover_interrupted_base_imports(cache: &Path) -> Result<()> {
    let mut interrupted = Vec::new();
    for entry in fs::read_dir(cache).context("scan builder base cache for interrupted imports")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(BASE_IMPORT_STAGING_PREFIX) else {
            continue;
        };
        if suffix.len() != 73 || suffix.as_bytes().get(36) != Some(&b'-') {
            continue;
        }
        let (generation_id, import_id_with_separator) = suffix.split_at(36);
        let import_id = &import_id_with_separator[1..];
        if Uuid::parse_str(generation_id).is_err() || Uuid::parse_str(import_id).is_err() {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("recognized interrupted base import is not a real directory")
        }
        validate_interrupted_base_import(&entry.path(), &metadata)?;
        interrupted.push(entry.path());
        if interrupted.len() > MAX_INTERRUPTED_BASE_IMPORTS {
            bail!("builder cache has too many interrupted base imports; manual review is required")
        }
    }
    for staging in interrupted {
        remove_interrupted_base_import(&staging)
            .context("remove interrupted HomeKhelper base import")?;
    }
    sync_directory(cache).context("sync builder base cache after interrupted-import recovery")?;
    Ok(())
}

fn remove_interrupted_base_import(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("interrupted base import must be a real directory")
    }
    make_private_tree_removable(path)?;
    fs::remove_dir_all(path).context("remove incomplete builder base import")
}

fn remove_builder_work_tree(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("builder work path must be a real directory")
    }
    make_private_tree_removable(path)?;
    fs::remove_dir_all(path).context("remove builder work tree")
}

/// Generation assembly makes nested directories and files read-only before signing. Restore
/// writability only inside the caller's private, exact temporary tree so cleanup also succeeds
/// after a successful build or after an interrupted activation.
fn make_private_tree_removable(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        bail!("private builder tree contains a symbolic link")
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            make_private_tree_removable(&entry?.path())?;
        }
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    } else if metadata.is_file() {
        #[cfg(unix)]
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    } else {
        bail!("private builder tree contains an unsupported filesystem object")
    }
    Ok(())
}

#[cfg(unix)]
fn validate_interrupted_base_import(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no pointer arguments or memory-safety preconditions.
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
        bail!(
            "recognized interrupted base import {} has unsafe ownership or permissions",
            path.display()
        )
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_interrupted_base_import(_: &Path, _: &fs::Metadata) -> Result<()> {
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(unix)]
fn validate_private_base_cache(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no pointer arguments or memory-safety preconditions.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
    {
        bail!("builder base cache staging must be a service-owned private directory")
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_private_base_cache(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("builder base cache staging must be a real directory")
    }
    Ok(())
}

#[cfg(unix)]
fn acquire_base_cache_lock(cache: &Path) -> Result<fs::File> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(cache.join(".homekhelper-base-import.lock"))?;
    let metadata = lock.metadata()?;
    // SAFETY: geteuid has no pointer arguments or memory-safety preconditions.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        bail!("builder base import lock must be a private service-owned regular file")
    }
    // SAFETY: the live File owns the descriptor while flock holds the cache import lock.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock builder base cache import");
    }
    Ok(lock)
}

#[cfg(not(unix))]
fn acquire_base_cache_lock(_: &Path) -> Result<fs::File> {
    bail!("builder base cache recovery requires Unix process locking")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn publish_directory_no_replace(source: &Path, destination: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())?;
    #[cfg(target_os = "linux")]
    // SAFETY: both paths are NUL-terminated and live for the syscall. RENAME_NOREPLACE prevents
    // replacing a pre-existing cache entry, including one created concurrently.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: both paths are NUL-terminated and live for the syscall. RENAME_EXCL prevents
    // replacing a pre-existing cache entry, including one created concurrently.
    let result =
        unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("publish builder base generation");
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn publish_directory_no_replace(_: &Path, _: &Path) -> Result<()> {
    bail!("atomic builder base publication is unsupported on this platform")
}

fn validate_builder_bind(bind: SocketAddr) -> Result<()> {
    if !bind.ip().is_loopback() {
        bail!("corec builder service may bind only to a loopback address")
    }
    Ok(())
}

pub(super) fn serve(config: BuilderConfig) -> Result<()> {
    validate_builder_bind(config.bind)?;
    if !config.base_cache.is_absolute()
        || !config.state_directory.is_absolute()
        || !config.auth_token_file.is_absolute()
    {
        bail!("builder cache, state, and authentication credential paths must be absolute")
    }
    if config.registry_public_keys.is_empty() {
        bail!("at least one signed registry key is required")
    }
    validate_registry_url(&config.registry_url, false)?;
    if let Some(path) = config.registry_ca_certificate.as_deref() {
        super::load_registry_ca_certificate(path)?;
    }
    let state_metadata =
        fs::symlink_metadata(&config.state_directory).context("inspect builder state directory")?;
    if !state_metadata.is_dir() || state_metadata.file_type().is_symlink() {
        bail!("builder state path must be a real directory")
    }
    validate_private_directory(&config.state_directory, &state_metadata)?;
    let base_metadata =
        fs::symlink_metadata(&config.base_cache).context("inspect builder base cache")?;
    if !base_metadata.is_dir() || base_metadata.file_type().is_symlink() {
        bail!("builder base cache must be a real directory")
    }
    validate_private_directory(&config.base_cache, &base_metadata)?;
    let _service_lock = acquire_service_lock(&config.state_directory)?;
    let response_key = Arc::new(secure_signing_key(&config.response_signing_key)?);
    let generation_key = Arc::new(secure_signing_key(&config.generation_signing_key)?);
    let auth_token = Arc::from(load_auth_token(&config.auth_token_file)?);
    if response_key.verifying_key() == generation_key.verifying_key() {
        bail!("builder response and generation signing keys must be distinct")
    }
    if let Some(base_id) = config.bootstrap_base_generation_id {
        let bootstrap = config.base_cache.join(base_id.to_string());
        let manifest = verify_generation(&bootstrap, &generation_key.verifying_key())?;
        if manifest.unsigned.id != base_id
            || manifest.unsigned.target_os != std::env::consts::OS
            || manifest.unsigned.target_arch != std::env::consts::ARCH
        {
            bail!(
                "configured bootstrap generation is not a cached signed generation for this target"
            )
        }
    }
    cleanup_interrupted_work(&config.state_directory)?;
    let database = config.state_directory.join("requests.sqlite3");
    prepare_private_database(&database)?;
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=FULL;
         CREATE TABLE IF NOT EXISTS builder_responses (
             operation TEXT NOT NULL,
             request_id TEXT NOT NULL,
             request_sha256 TEXT NOT NULL,
             response_json BLOB NOT NULL,
             PRIMARY KEY(operation, request_id)
         );
         CREATE TABLE IF NOT EXISTS builder_cache_stats (
             singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
             response_count INTEGER NOT NULL CHECK(response_count >= 0),
             response_bytes INTEGER NOT NULL CHECK(response_bytes >= 0)
         );",
    )?;
    connection.execute(
        "INSERT OR IGNORE INTO builder_cache_stats(singleton, response_count, response_bytes)
         SELECT 1, COUNT(*), COALESCE(SUM(length(response_json)), 0) FROM builder_responses",
        [],
    )?;
    drop(connection);

    let bind = config.bind;
    let state = BuilderState {
        config,
        gate: Arc::new(Semaphore::new(1)),
        generation_key,
        response_key,
        auth_token,
    };
    let app = Router::new()
        .route("/healthz", get(builder_health))
        .route("/api/v1/plugins/build", post(handle_request))
        .layer(DefaultBodyLimit::max(REQUEST_LIMIT))
        .with_state(state);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(bind).await?;
        axum::serve(listener, app).await?;
        Ok::<(), anyhow::Error>(())
    })
}

async fn builder_health(State(state): State<BuilderState>) -> Response<String> {
    match builder_health_snapshot(&state) {
        Ok(snapshot) => {
            let status = if matches!(snapshot.status, "full" | "low_disk") {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            };
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_string(&snapshot).unwrap_or_else(|_| {
                    r#"{"status":"unhealthy","reason":"response_serialization_failed"}"#.into()
                }))
                .unwrap_or_else(|_| {
                    failure(StatusCode::INTERNAL_SERVER_ERROR, "health response error")
                })
        }
        Err(_) => failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "builder state is unavailable or failed its integrity check",
        ),
    }
}

fn builder_health_snapshot(state: &BuilderState) -> Result<BuilderHealthSnapshot> {
    for directory in [&state.config.state_directory, &state.config.base_cache] {
        let metadata = fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("builder health found an unsafe service directory")
        }
        validate_private_directory(directory, &metadata)?;
    }
    let database_path = state.config.state_directory.join("requests.sqlite3");
    let database = rusqlite::Connection::open_with_flags(
        database_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (cache_entries, cached_response_bytes): (i64, i64) = database.query_row(
        "SELECT response_count, response_bytes FROM builder_cache_stats WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let largest_response_headroom_bytes = CACHE_BYTE_LIMIT.saturating_sub(cached_response_bytes);
    let state_available_bytes = available_disk_bytes(&state.config.state_directory)?;
    let status = builder_health_status(
        cache_entries,
        largest_response_headroom_bytes,
        state_available_bytes,
    );
    Ok(BuilderHealthSnapshot {
        status,
        build_busy: state.gate.available_permits() == 0,
        cache_entries,
        cache_entry_limit: CACHE_ENTRY_LIMIT,
        cached_response_bytes,
        cache_byte_limit: CACHE_BYTE_LIMIT,
        largest_response_headroom_bytes,
        state_available_bytes,
        minimum_state_headroom_bytes: MINIMUM_STATE_HEADROOM_BYTES,
    })
}

fn builder_health_status(
    cache_entries: i64,
    largest_response_headroom_bytes: i64,
    state_available_bytes: u64,
) -> &'static str {
    if cache_entries >= CACHE_ENTRY_LIMIT || largest_response_headroom_bytes == 0 {
        "full"
    } else if !has_minimum_state_headroom(state_available_bytes) {
        "low_disk"
    } else if cache_entries >= CACHE_ENTRY_LIMIT - 8
        || largest_response_headroom_bytes < RESPONSE_LIMIT as i64
    {
        "near_limit"
    } else {
        "ready"
    }
}

fn has_minimum_state_headroom(state_available_bytes: u64) -> bool {
    state_available_bytes >= MINIMUM_STATE_HEADROOM_BYTES
}

fn ensure_builder_capacity(state_directory: &Path) -> Result<()> {
    let state_available_bytes = available_disk_bytes(state_directory).map_err(|error| {
        eprintln!("corec builder state capacity check failed: {error:#}");
        BuilderCapacityError::Unavailable
    })?;
    if !has_minimum_state_headroom(state_available_bytes) {
        return Err(BuilderCapacityError::Insufficient.into());
    }
    Ok(())
}

fn ensure_builder_response_cache_capacity(state_directory: &Path) -> Result<()> {
    let database = rusqlite::Connection::open_with_flags(
        state_directory.join("requests.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .context("open builder response cache read-only")?;
    let (entry_count, cached_bytes): (i64, i64) = database.query_row(
        "SELECT response_count, response_bytes FROM builder_cache_stats WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if entry_count >= CACHE_ENTRY_LIMIT || cached_bytes >= CACHE_BYTE_LIMIT {
        return Err(BuilderCapacityError::ResponseCacheFull.into());
    }
    Ok(())
}

fn cached_response_before_capacity_check(
    cached_response: Option<Vec<u8>>,
    check_capacity: impl FnOnce() -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    if cached_response.is_some() {
        return Ok(cached_response);
    }
    check_capacity()?;
    Ok(None)
}

fn available_disk_bytes(path: &Path) -> Result<u64> {
    #[cfg(unix)]
    {
        let path = CString::new(path.as_os_str().as_bytes())
            .context("builder state path contains an unexpected NUL byte")?;
        let mut statistics = MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: `path` is a NUL-terminated CString and `statistics` points to writable storage
        // for the duration of the call. The kernel initializes the statvfs structure on success.
        let result = unsafe { libc::statvfs(path.as_ptr(), statistics.as_mut_ptr()) };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("read builder state disk headroom");
        }
        // SAFETY: statvfs returned success and initialized the output structure.
        let statistics = unsafe { statistics.assume_init() };
        let available_blocks: u64 = statistics.f_bavail;
        let block_size: u64 = statistics.f_frsize;
        available_blocks
            .checked_mul(block_size)
            .context("builder filesystem available-byte count overflowed")
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        bail!("builder disk headroom is unsupported on this platform")
    }
}

#[cfg(unix)]
fn acquire_service_lock(state_directory: &Path) -> Result<fs::File> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(state_directory.join("builder.lock"))?;
    let metadata = lock.metadata()?;
    // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        bail!("builder lock must be a private service-owned regular file")
    }
    // SAFETY: the live File owns the descriptor for the duration of the server; flock does not
    // retain the descriptor after the file is closed.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error()).context("another builder service is active");
    }
    Ok(lock)
}

#[cfg(not(unix))]
fn acquire_service_lock(_: &Path) -> Result<fs::File> {
    bail!("remote builder requires Unix process locking")
}

fn cleanup_interrupted_work(state_directory: &Path) -> Result<()> {
    for entry in fs::read_dir(state_directory)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("work-") {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("builder work path must be a real directory")
        }
        remove_builder_work_tree(&entry.path())
            .context("remove interrupted builder work directory")?;
    }
    Ok(())
}

#[cfg(unix)]
fn prepare_private_database(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
            let uid = unsafe { libc::geteuid() };
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.uid() != uid
                || metadata.mode() & 0o077 != 0
            {
                bail!("builder idempotency database must be a private service-owned regular file")
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .context("create private builder idempotency database")?;
        }
        Err(error) => return Err(error).context("inspect builder idempotency database"),
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_private_database(_: &Path) -> Result<()> {
    bail!("remote builder requires Unix database ownership checks")
}

#[cfg(unix)]
fn validate_private_directory(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        bail!(
            "builder directory {} must be owned by the service user and mode 0700",
            path.display()
        )
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_private_directory(_: &Path, _: &fs::Metadata) -> Result<()> {
    bail!("remote builder requires Unix ownership and permission checks")
}

fn secure_signing_key(path: &Path) -> Result<SigningKey> {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        const MAX_SIGNING_KEY_FILE_BYTES: u64 = 64;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .context("open builder signing key without following symbolic links")?;
        let metadata = file
            .metadata()
            .context("inspect opened builder signing key")?;
        // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
        let uid = unsafe { libc::geteuid() };
        let service_owned_private = metadata.uid() == uid && metadata.mode() & 0o077 == 0;
        let loaded_systemd_credential = uid != 0 && is_systemd_builder_credential(path, &metadata);
        if !metadata.is_file()
            || (!service_owned_private && !loaded_systemd_credential)
            || metadata.len() > MAX_SIGNING_KEY_FILE_BYTES
        {
            bail!(
                "builder signing key must be a bounded, private regular file owned by its service user or systemd"
            )
        }

        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        (&mut file)
            .take(MAX_SIGNING_KEY_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("read opened builder signing key")?;
        let after_read = file
            .metadata()
            .context("reinspect opened builder signing key")?;
        if bytes.len() as u64 != metadata.len()
            || after_read.len() != metadata.len()
            || after_read.dev() != metadata.dev()
            || after_read.ino() != metadata.ino()
        {
            bail!("builder signing key changed while it was read")
        }

        let is_hex = std::str::from_utf8(&bytes)
            .ok()
            .is_some_and(|text| text.trim().len() == 64);
        let key_bytes = if is_hex {
            let text = std::str::from_utf8(&bytes).context("builder signing key is not UTF-8")?;
            decode_hex(text.trim()).context("decode hexadecimal builder signing key")?
        } else {
            bytes
        };
        let key_bytes: [u8; 32] = key_bytes.try_into().map_err(|_| {
            anyhow::anyhow!(
                "builder signing key must contain 32 raw bytes or 64 hexadecimal characters"
            )
        })?;
        Ok(SigningKey::from_bytes(&key_bytes))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        bail!("remote builder signing keys require Unix file ownership checks")
    }
}

#[cfg(unix)]
fn is_systemd_builder_credential(path: &Path, file: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    let credentials_directory = Path::new(BUILDER_CREDENTIALS_DIRECTORY);
    let configured_directory = std::env::var_os("CREDENTIALS_DIRECTORY");
    if configured_directory.as_deref() != Some(credentials_directory.as_os_str())
        || !is_canonical_systemd_builder_credential_path(path, credentials_directory)
    {
        return false;
    }

    let Ok(directory) = fs::symlink_metadata(credentials_directory) else {
        return false;
    };
    if !directory.is_dir()
        || directory.file_type().is_symlink()
        || !fs::canonicalize(credentials_directory)
            .is_ok_and(|canonical| canonical == credentials_directory)
    {
        return false;
    }

    // LoadCredentialEncrypted creates root-owned, read-only files inside this root-owned,
    // non-writable directory and grants the service UID read access with a named POSIX ACL. The
    // no-follow open above must already have succeeded as this process, proving that ACL grants
    // access to the service; these checks prevent widening that access through ordinary mode bits.
    systemd_credential_metadata_is_private(
        directory.uid(),
        directory.gid(),
        directory.mode() & 0o777,
        file.uid(),
        file.gid(),
        file.mode() & 0o777,
    )
}

#[cfg(unix)]
fn is_canonical_systemd_builder_credential_path(path: &Path, directory: &Path) -> bool {
    matches!(
        path.file_name(),
        Some(name)
            if name == BUILDER_GENERATION_CREDENTIAL || name == BUILDER_RESPONSE_CREDENTIAL
    ) && path.parent() == Some(directory)
}

#[cfg(unix)]
fn systemd_credential_metadata_is_private(
    directory_uid: u32,
    directory_gid: u32,
    directory_mode: u32,
    file_uid: u32,
    file_gid: u32,
    file_mode: u32,
) -> bool {
    directory_uid == 0
        && directory_gid == 0
        && directory_mode == 0o550
        && file_uid == 0
        && file_gid == 0
        && file_mode == 0o440
}

async fn handle_request(
    State(state): State<BuilderState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<String> {
    if !has_valid_bearer_token(&headers, &state.auth_token) {
        return failure(StatusCode::UNAUTHORIZED, "builder authentication required");
    }
    let _guard = match Arc::clone(&state.gate).try_acquire_owned() {
        Ok(guard) => guard,
        Err(_) => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "builder is already processing a request",
            );
        }
    };
    match handle_request_inner(&state, &body).await {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_else(|_| failure(StatusCode::INTERNAL_SERVER_ERROR, "response error")),
        Err(error) => {
            // Keep the wire error intentionally generic; detailed diagnostics stay in the service log.
            eprintln!("corec builder request failed: {error:#}");
            if let Some(capacity_error) = error.downcast_ref::<BuilderCapacityError>() {
                let message = match capacity_error {
                    BuilderCapacityError::Unavailable => "builder state capacity is unavailable",
                    BuilderCapacityError::Insufficient => {
                        "builder state filesystem has insufficient free space"
                    }
                    BuilderCapacityError::ResponseCacheFull => {
                        "builder response cache has insufficient capacity"
                    }
                };
                return failure(StatusCode::SERVICE_UNAVAILABLE, message);
            }
            failure(
                StatusCode::UNPROCESSABLE_ENTITY,
                "builder could not produce a verified artifact",
            )
        }
    }
}

fn has_valid_bearer_token(headers: &HeaderMap, expected: &[u8]) -> bool {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Some(candidate) = value.as_bytes().strip_prefix(b"Bearer ") else {
        return false;
    };
    expected.len() == BUILDER_TOKEN_LENGTH && bool::from(expected.ct_eq(candidate))
}

fn load_auth_token(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).context("inspect builder authentication token")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.uid() != uid
            || metadata.mode() & 0o077 != 0
        {
            bail!("builder authentication token must be a private service-owned regular file")
        }
    }
    #[cfg(not(unix))]
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("builder authentication token must be a regular file")
    }
    if metadata.len() > 64 {
        bail!("builder authentication token file exceeds its size limit")
    }
    let mut token = fs::read(path).context("read private builder authentication token")?;
    if token.last() == Some(&b'\n') {
        token.pop();
    }
    if token.len() != BUILDER_TOKEN_LENGTH
        || !token
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("builder authentication token must be a 43-character base64url credential")
    }
    Ok(token)
}

fn failure(status: StatusCode, message: &str) -> Response<String> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({"error": message}).to_string())
        .unwrap_or_else(|_| Response::new("{}".to_owned()))
}

async fn handle_request_inner(state: &BuilderState, body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > REQUEST_LIMIT {
        bail!("builder request exceeds its size limit")
    }
    let value: serde_json::Value = serde_json::from_slice(body)?;
    let format_version = value
        .get("format_version")
        .and_then(serde_json::Value::as_u64)
        .context("builder request has no format version")?;
    let (operation, request_id, request_hash, response) =
        match builder_request_operation(format_version)? {
            BuilderRequestOperation::Install => {
                let request: InstallRequest = serde_json::from_value(value)?;
                validate_install_request(&request)?;
                let canonical = serde_json::to_vec(&request)?;
                let hash = hex(&Sha256::digest(&canonical));
                let response = cached_or_build_install(state, &request, &hash).await?;
                ("install", request.request_id, hash, response)
            }
            BuilderRequestOperation::Remove => {
                let request: RemoveRequest = serde_json::from_value(value)?;
                validate_remove_request(&request)?;
                let canonical = serde_json::to_vec(&request)?;
                let hash = hex(&Sha256::digest(&canonical));
                let response = cached_or_build_remove(state, &request, &hash).await?;
                ("remove_plugin", request.request_id, hash, response)
            }
        };
    let response = persist_idempotent_response(
        &state.config.state_directory,
        operation,
        request_id,
        &request_hash,
        response,
    )?;
    if response.len() > RESPONSE_LIMIT {
        bail!("encoded builder response exceeds its size limit")
    }
    Ok(response)
}

fn validate_install_request(request: &InstallRequest) -> Result<()> {
    if request.format_version != INSTALL_PROTOCOL_VERSION
        || request.request_id.is_nil()
        || request.base_generation_id.is_some_and(|id| id.is_nil())
        || request.target_os != std::env::consts::OS
        || request.target_arch != std::env::consts::ARCH
    {
        bail!("install request target, base generation, or identity is unsupported")
    }
    validate_plugin_id(&request.plugin_id)?;
    semver::VersionReq::parse(&request.version_requirement)
        .context("invalid plugin version requirement")?;
    Ok(())
}

fn resolve_install_base_generation_id(
    request: &InstallRequest,
    bootstrap_base_generation_id: Option<Uuid>,
) -> Result<Uuid> {
    request
        .base_generation_id
        .or(bootstrap_base_generation_id)
        .context("request has no base and no bootstrap generation is configured")
}

fn validate_remove_request(request: &RemoveRequest) -> Result<()> {
    if request.format_version != REMOVE_PROTOCOL_VERSION
        || request.operation != "remove_plugin"
        || request.request_id.is_nil()
        || request.base_generation_id.is_nil()
        || request.target_os != std::env::consts::OS
        || request.target_arch != std::env::consts::ARCH
    {
        bail!("removal request target, base generation, or identity is unsupported")
    }
    validate_plugin_id(&request.plugin_id)
}

async fn cached_or_build_install(
    state: &BuilderState,
    request: &InstallRequest,
    request_hash: &str,
) -> Result<Vec<u8>> {
    if let Some(response) = cached_response_before_capacity_check(
        load_cached_response(state, "install", request.request_id, request_hash)?,
        || {
            ensure_builder_capacity(&state.config.state_directory)?;
            ensure_builder_response_cache_capacity(&state.config.state_directory)
        },
    )? {
        return Ok(response);
    }
    let generation_id =
        resolve_install_base_generation_id(request, state.config.bootstrap_base_generation_id)?;
    let (generation, files) = build_from_base(
        state,
        generation_id,
        &request.plugin_id,
        Some(&request.version_requirement),
    )
    .await?;
    let attestation =
        build_attestation(&files, &request.target_os, &request.target_arch, generation)?;
    let (attestation_sha256, attestation_signature) =
        sign_attestation(&attestation, &state.response_key)?;
    let files = encode_files(files)?;
    let digest = bundle_digest(&files)?;
    let requirement = semver::VersionReq::parse(&request.version_requirement)?.to_string();
    let unsigned = InstallResponse {
        format_version: INSTALL_PROTOCOL_VERSION,
        request_id: request.request_id,
        plugin_id: &request.plugin_id,
        version_requirement: &requirement,
        base_generation_id: request.base_generation_id,
        target_os: &request.target_os,
        target_arch: &request.target_arch,
        generation_id: generation,
        artifact_sha256: &digest,
        attestation_sha256: &attestation_sha256,
    };
    let signature = hex(&state
        .response_key
        .sign(&serde_json::to_vec(&unsigned)?)
        .to_bytes());
    Ok(serde_json::to_vec(&InstallEnvelope {
        format_version: INSTALL_PROTOCOL_VERSION,
        request_id: request.request_id,
        plugin_id: request.plugin_id.clone(),
        version_requirement: requirement,
        base_generation_id: request.base_generation_id,
        target_os: request.target_os.clone(),
        target_arch: request.target_arch.clone(),
        generation_id: generation,
        artifact_sha256: digest,
        attestation,
        attestation_signature,
        files,
        signature,
    })?)
}

async fn cached_or_build_remove(
    state: &BuilderState,
    request: &RemoveRequest,
    request_hash: &str,
) -> Result<Vec<u8>> {
    if let Some(response) = cached_response_before_capacity_check(
        load_cached_response(state, "remove_plugin", request.request_id, request_hash)?,
        || {
            ensure_builder_capacity(&state.config.state_directory)?;
            ensure_builder_response_cache_capacity(&state.config.state_directory)
        },
    )? {
        return Ok(response);
    }
    let (generation, files) =
        build_from_base(state, request.base_generation_id, &request.plugin_id, None).await?;
    let attestation =
        build_attestation(&files, &request.target_os, &request.target_arch, generation)?;
    let (attestation_sha256, attestation_signature) =
        sign_attestation(&attestation, &state.response_key)?;
    let files = encode_files(files)?;
    let digest = bundle_digest(&files)?;
    let unsigned = RemoveResponse {
        format_version: REMOVE_PROTOCOL_VERSION,
        operation: "remove_plugin",
        request_id: request.request_id,
        plugin_id: &request.plugin_id,
        base_generation_id: request.base_generation_id,
        target_os: &request.target_os,
        target_arch: &request.target_arch,
        generation_id: generation,
        artifact_sha256: &digest,
        attestation_sha256: &attestation_sha256,
    };
    let signature = hex(&state
        .response_key
        .sign(&serde_json::to_vec(&unsigned)?)
        .to_bytes());
    Ok(serde_json::to_vec(&RemoveEnvelope {
        format_version: REMOVE_PROTOCOL_VERSION,
        operation: "remove_plugin".into(),
        request_id: request.request_id,
        plugin_id: request.plugin_id.clone(),
        base_generation_id: request.base_generation_id,
        target_os: request.target_os.clone(),
        target_arch: request.target_arch.clone(),
        generation_id: generation,
        artifact_sha256: digest,
        attestation,
        attestation_signature,
        files,
        signature,
    })?)
}

async fn build_from_base(
    state: &BuilderState,
    base_id: Uuid,
    plugin_id: &str,
    version: Option<&str>,
) -> Result<(Uuid, Vec<GenerationFile>)> {
    build_from_base_with_registry_transport(state, base_id, plugin_id, version, false).await
}

async fn build_from_base_with_registry_transport(
    state: &BuilderState,
    base_id: Uuid,
    plugin_id: &str,
    version: Option<&str>,
    allow_insecure_loopback: bool,
) -> Result<(Uuid, Vec<GenerationFile>)> {
    let base = state.config.base_cache.join(base_id.to_string());
    let base_meta =
        fs::symlink_metadata(&base).context("requested base generation is not cached")?;
    if !base_meta.is_dir() || base_meta.file_type().is_symlink() {
        bail!("cached base generation is not a real directory")
    }
    let base_manifest = verify_generation(&base, &state.generation_key.verifying_key())?;
    if base_manifest.unsigned.id != base_id
        || base_manifest.unsigned.target_os != std::env::consts::OS
        || base_manifest.unsigned.target_arch != std::env::consts::ARCH
    {
        bail!("cached base generation identity or target does not match request")
    }

    let work = state
        .config
        .state_directory
        .join(format!("work-{}-{}", base_id, Uuid::new_v4()));
    fs::create_dir(&work).context("create private builder work directory")?;
    #[cfg(unix)]
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700))?;
    let result = async {
        let closure = if let Some(version_requirement) = version {
            let closure = work.join("registry-closure");
            fetch_registry_closure(
                &state.config.registry_url,
                &state.config.registry_public_keys,
                plugin_id,
                version_requirement,
                &closure,
                allow_insecure_loopback,
                state.config.registry_ca_certificate.as_deref(),
            )
            .await
            .context("fetch signed plugin dependency closure")?;
            Some(closure)
        } else {
            None
        };
        let replacement_ids = closure
            .as_deref()
            .map(closure_plugin_ids)
            .transpose()?
            .unwrap_or_default();
        let mut plugin_sources =
            copy_base_plugins(&base, &work, plugin_id, version.is_none(), &replacement_ids)
                .context("copy cached base plugin sources")?;
        let migrations =
            copy_base_migrations(&base, &work).context("copy cached base migrations")?;
        if let Some(closure) = closure {
            plugin_sources.extend(
                copy_closure_sources(&closure, &work)
                    .context("copy signed registry plugin sources")?,
            );
        }
        let output = work.join("generation");
        let daemon = base.join("bin/homekhelperd");
        let web = base.join("web");
        assemble_generation_from(&daemon, &web, &output, &plugin_sources, &migrations)
            .context("assemble generation from cached base and signed plugins")?;
        let mut changed_ids = replacement_ids.clone();
        changed_ids.insert(plugin_id.to_owned());
        restore_unchanged_base_payloads(&base, &output, &changed_ids, &replacement_ids)
            .context("restore unchanged base generation payloads")?;
        let generation_id = build(&output, &state.generation_key, true)
            .context("sign assembled plugin generation")?;
        let trusted = state.generation_key.verifying_key();
        if verify_artifact(&output, &trusted)? != generation_id {
            bail!("newly built generation did not verify")
        }
        let files = read_generation_bundle(&output).context("read assembled generation bundle")?;
        Ok((generation_id, files))
    }
    .await;
    let cleanup = remove_builder_work_tree(&work).context("remove builder work directory");
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => {
            Err(error).context(format!("work cleanup also failed: {cleanup:#}"))
        }
    }
}

fn restore_unchanged_base_payloads(
    base: &Path,
    output: &Path,
    changed_plugin_ids: &std::collections::BTreeSet<String>,
    replacement_plugin_ids: &std::collections::BTreeSet<String>,
) -> Result<()> {
    let mut excluded = std::collections::BTreeSet::new();
    let mut retained_payloads = std::collections::BTreeSet::new();
    let mut changed_payloads = std::collections::BTreeSet::new();
    let plugin_dir = base.join("plugins");
    if plugin_dir.exists() {
        for entry in fs::read_dir(&plugin_dir)? {
            let entry = entry?;
            if entry
                .path()
                .extension()
                .is_none_or(|extension| extension != "json")
            {
                continue;
            }
            let source: ExternalPluginSource = serde_json::from_slice(&fs::read(entry.path())?)?;
            validate_plugin_id(&source.id)?;
            safe_relative(&source.payload)?;
            if !source.payload.starts_with("plugins/payloads/") {
                bail!("base plugin payload is outside its managed payload directory")
            }
            let manifest_relative = entry
                .path()
                .strip_prefix(base)?
                .to_string_lossy()
                .into_owned();
            if changed_plugin_ids.contains(&source.id) {
                excluded.insert(manifest_relative);
                changed_payloads.insert(source.payload.to_string_lossy().into_owned());
            } else {
                retained_payloads.insert(source.payload.to_string_lossy().into_owned());
            }
        }
    }
    for payload in changed_payloads {
        if !retained_payloads.contains(&payload) {
            excluded.insert(payload);
        }
    }

    let mut replacement_payloads = std::collections::BTreeSet::new();
    let output_plugin_dir = output.join("plugins");
    if output_plugin_dir.exists() {
        for entry in fs::read_dir(&output_plugin_dir)? {
            let entry = entry?;
            if entry
                .path()
                .extension()
                .is_none_or(|extension| extension != "json")
            {
                continue;
            }
            let source: ExternalPluginSource = serde_json::from_slice(&fs::read(entry.path())?)?;
            if replacement_plugin_ids.contains(&source.id) {
                safe_relative(&source.payload)?;
                replacement_payloads.insert(source.payload.to_string_lossy().into_owned());
            }
        }
    }

    fn restore_tree(
        base: &Path,
        current: &Path,
        output: &Path,
        excluded: &std::collections::BTreeSet<String>,
        replacement_payloads: &std::collections::BTreeSet<String>,
    ) -> Result<()> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            let source_path = entry.path();
            let relative = source_path
                .strip_prefix(base)?
                .to_string_lossy()
                .replace('\\', "/");
            let metadata = fs::symlink_metadata(&source_path)?;
            if metadata.file_type().is_symlink() {
                bail!("cached base generation contains a symbolic link")
            }
            if metadata.is_dir() {
                restore_tree(base, &source_path, output, excluded, replacement_payloads)?;
                continue;
            }
            if !metadata.is_file() || relative == "generation.json" || excluded.contains(&relative)
            {
                continue;
            }
            let destination = output.join(&relative);
            if replacement_payloads.contains(&relative) {
                if fs::read(&source_path)? != fs::read(&destination)? {
                    bail!("new plugin payload collides with an unchanged base payload")
                }
                continue;
            }
            match fs::symlink_metadata(&destination) {
                Ok(destination_metadata) => {
                    if !destination_metadata.is_file()
                        || destination_metadata.file_type().is_symlink()
                    {
                        bail!("assembled generation payload is not a regular file")
                    }
                    // Replace only the validated regular file inside this private,
                    // not-yet-signed output tree; assembled copies can be read-only.
                    fs::remove_file(&destination)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(source_path, destination)?;
        }
        Ok(())
    }

    restore_tree(base, base, output, &excluded, &replacement_payloads)
}

fn copy_base_plugins(
    base: &Path,
    work: &Path,
    replace_id: &str,
    removing: bool,
    replacement_ids: &std::collections::BTreeSet<String>,
) -> Result<Vec<PathBuf>> {
    let destination_root = work.join("sources");
    fs::create_dir(&destination_root)?;
    let source_root = base.join("plugins");
    if !source_root.exists() {
        if removing {
            bail!("requested plugin is not installed in the base generation")
        }
        return Ok(Vec::new());
    }
    let mut found_target = false;
    let mut sources = Vec::new();
    for entry in fs::read_dir(&source_root)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.is_dir()
            && entry.file_name() == "payloads"
            && !metadata.file_type().is_symlink()
        {
            continue;
        }
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || entry.path().extension().is_none_or(|ext| ext != "json")
        {
            bail!("base plugin directory contains an unsupported object")
        }
        let source: ExternalPluginSource = serde_json::from_slice(&fs::read(entry.path())?)?;
        validate_plugin_id(&source.id)?;
        if source.id == replace_id {
            found_target = true;
            continue;
        }
        if replacement_ids.contains(&source.id) {
            continue;
        }
        let payload_relative = source.payload.clone();
        safe_relative(&payload_relative)?;
        let payload = base.join(&payload_relative);
        let payload_meta = fs::symlink_metadata(&payload)?;
        if !payload_meta.is_file() || payload_meta.file_type().is_symlink() {
            bail!("base plugin payload is missing or unsafe")
        }
        let directory = destination_root.join(&source.id);
        fs::create_dir(&directory)?;
        let extension = payload_relative
            .extension()
            .and_then(|extension| extension.to_str())
            .filter(|extension| !extension.is_empty())
            .unwrap_or("bin");
        let normalized_payload = format!("payload.{extension}");
        fs::copy(payload, directory.join(&normalized_payload))?;
        let normalized = ExternalPluginSource {
            payload: PathBuf::from(normalized_payload),
            ..source
        };
        let manifest_path = directory.join("plugin.json");
        fs::write(&manifest_path, serde_json::to_vec_pretty(&normalized)?)?;
        sources.push(manifest_path);
    }
    if !found_target && removing {
        bail!("requested plugin is not installed in the base generation")
    }
    Ok(sources)
}

fn copy_closure_sources(closure: &Path, work: &Path) -> Result<Vec<PathBuf>> {
    let destination_root = work.join("sources");
    let mut sources = Vec::new();
    for plugin in fs::read_dir(closure)? {
        let plugin = plugin?;
        if !plugin.file_type()?.is_dir() || plugin.file_type()?.is_symlink() {
            bail!("registry closure contains an unsupported object")
        }
        for version in fs::read_dir(plugin.path())? {
            let version = version?;
            if !version.file_type()?.is_dir() || version.file_type()?.is_symlink() {
                bail!("registry closure package is not a directory")
            }
            let manifest_path = version.path().join("plugin.json");
            let source: ExternalPluginSource = serde_json::from_slice(&fs::read(&manifest_path)?)?;
            let payload = version.path().join(&source.payload);
            let metadata = fs::symlink_metadata(&payload)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                bail!("registry package payload is missing or unsafe")
            }
            let id_directory = destination_root.join(&source.id);
            if id_directory.exists() {
                bail!("registry closure duplicates a base plugin identity")
            }
            fs::create_dir(&id_directory)?;
            fs::copy(payload, id_directory.join("payload"))?;
            let normalized = ExternalPluginSource {
                payload: PathBuf::from("payload"),
                ..source
            };
            let output_manifest = id_directory.join("plugin.json");
            fs::write(&output_manifest, serde_json::to_vec_pretty(&normalized)?)?;
            sources.push(output_manifest);
        }
    }
    Ok(sources)
}

fn closure_plugin_ids(closure: &Path) -> Result<std::collections::BTreeSet<String>> {
    let mut ids = std::collections::BTreeSet::new();
    for plugin in fs::read_dir(closure)? {
        let plugin = plugin?;
        for version in fs::read_dir(plugin.path())? {
            let version = version?;
            let source: ExternalPluginSource =
                serde_json::from_slice(&fs::read(version.path().join("plugin.json"))?)?;
            validate_plugin_id(&source.id)?;
            if !ids.insert(source.id) {
                bail!("registry closure contains duplicate plugin identities")
            }
        }
    }
    Ok(ids)
}

fn copy_base_migrations(base: &Path, work: &Path) -> Result<Vec<PathBuf>> {
    let source = base.join("migrations");
    if !source.exists() {
        return Ok(Vec::new());
    }
    let destination = work.join("migrations");
    fs::create_dir(&destination)?;
    let mut migrations = Vec::new();
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("base generation contains an unsupported migration object")
        }
        safe_migration_source(&entry.path())?;
        let output = destination.join(entry.file_name());
        fs::copy(entry.path(), &output)?;
        migrations.push(output);
    }
    Ok(migrations)
}

fn read_generation_bundle(root: &Path) -> Result<Vec<GenerationFile>> {
    fn walk(root: &Path, current: &Path, output: &mut Vec<GenerationFile>) -> Result<()> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            let path = entry.path();
            let relative = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                bail!("builder output contains a symbolic link")
            }
            if metadata.is_dir() {
                walk(root, &path, output)?;
            } else if metadata.is_file() {
                output.push(GenerationFile {
                    path: relative,
                    contents: fs::read(path)?,
                });
                if output.len() > FILE_LIMIT {
                    bail!("builder output exceeds the file count limit")
                }
            } else {
                bail!("builder output contains a non-regular payload")
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let bytes = files.iter().try_fold(0usize, |total, file| {
        total
            .checked_add(file.contents.len())
            .context("builder output size overflow")
    })?;
    if files.is_empty() || bytes > DECODED_LIMIT {
        bail!("builder output exceeds the decoded artifact size limit")
    }
    Ok(files)
}

fn encode_files(files: Vec<GenerationFile>) -> Result<Vec<EncodedFile>> {
    if files.len() > FILE_LIMIT {
        bail!("builder output exceeds the file count limit")
    }
    Ok(files
        .into_iter()
        .map(|file| EncodedFile {
            path: file.path,
            data_base64: BASE64.encode(file.contents),
        })
        .collect())
}

fn bundle_digest(files: &[EncodedFile]) -> Result<String> {
    let mut ordered = files.iter().collect::<Vec<_>>();
    ordered.sort_by(|left, right| left.path.cmp(&right.path));
    let mut hasher = Sha256::new();
    let mut previous: Option<&str> = None;
    for file in ordered {
        let decoded = BASE64.decode(&file.data_base64)?;
        if file.path.is_empty()
            || file.path.len() > 512
            || file
                .path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || previous == Some(file.path.as_str())
        {
            bail!("builder output contains duplicate or unsafe paths")
        }
        previous = Some(&file.path);
        hasher.update((file.path.len() as u64).to_be_bytes());
        hasher.update(file.path.as_bytes());
        hasher.update((decoded.len() as u64).to_be_bytes());
        hasher.update(decoded);
    }
    Ok(hex(&hasher.finalize()))
}

fn load_cached_response(
    state: &BuilderState,
    operation: &str,
    request_id: Uuid,
    request_hash: &str,
) -> Result<Option<Vec<u8>>> {
    let database = state.config.state_directory.join("requests.sqlite3");
    let connection = rusqlite::Connection::open(database)?;
    let record: Option<(String, Vec<u8>)> = connection.query_row(
        "SELECT request_sha256, response_json FROM builder_responses WHERE operation = ?1 AND request_id = ?2",
        rusqlite::params![operation, request_id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    match record {
        Some((stored_hash, response)) if stored_hash == request_hash => Ok(Some(response)),
        Some(_) => bail!("request ID was already used with different fields"),
        None => Ok(None),
    }
}

fn persist_idempotent_response(
    state_dir: &Path,
    operation: &str,
    request_id: Uuid,
    request_hash: &str,
    response: Vec<u8>,
) -> Result<Vec<u8>> {
    if response.len() > RESPONSE_LIMIT {
        bail!("encoded builder response exceeds its size limit")
    }
    let connection = rusqlite::Connection::open(state_dir.join("requests.sqlite3"))?;
    let transaction = connection.unchecked_transaction()?;
    let existing: Option<(String, Vec<u8>)> = transaction.query_row(
        "SELECT request_sha256, response_json FROM builder_responses WHERE operation = ?1 AND request_id = ?2",
        rusqlite::params![operation, request_id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    if let Some((stored_hash, existing_response)) = existing {
        if stored_hash != request_hash {
            bail!("request ID was already used with different fields")
        }
        return Ok(existing_response);
    }
    let (entry_count, cached_bytes): (i64, i64) = transaction.query_row(
        "SELECT response_count, response_bytes FROM builder_cache_stats WHERE singleton = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if entry_count >= CACHE_ENTRY_LIMIT
        || cached_bytes.saturating_add(response.len() as i64) > CACHE_BYTE_LIMIT
    {
        return Err(BuilderCapacityError::ResponseCacheFull.into());
    }
    transaction.execute(
        "INSERT INTO builder_responses(operation, request_id, request_sha256, response_json) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![operation, request_id.to_string(), request_hash, &response],
    )?;
    transaction.execute(
        "UPDATE builder_cache_stats
         SET response_count = response_count + 1, response_bytes = response_bytes + ?1
         WHERE singleton = 1",
        [response.len() as i64],
    )?;
    transaction.commit()?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn builder_service_bind_is_loopback_only() {
        for address in ["127.0.0.1:9444", "127.42.0.7:9444", "[::1]:9444"] {
            validate_builder_bind(address.parse().unwrap()).unwrap();
        }

        for address in [
            "0.0.0.0:9444",
            "192.0.2.10:9444",
            "[::]:9444",
            "[2001:db8::10]:9444",
        ] {
            let error = validate_builder_bind(address.parse().unwrap()).unwrap_err();
            assert!(error.to_string().contains("loopback address"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn signing_key_loader_requires_a_private_regular_file_and_rejects_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("corec-builder-key-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let key_path = root.join("response.key");
        let link_path = root.join("response-link.key");
        fs::write(&key_path, [0x5a; 32]).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        let loaded = secure_signing_key(&key_path).unwrap();
        assert_eq!(loaded.to_bytes(), [0x5a; 32]);

        #[cfg(unix)]
        std::os::unix::fs::symlink(&key_path, &link_path).unwrap();
        assert!(secure_signing_key(&link_path).is_err());
        fs::remove_file(&link_path).unwrap();

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(secure_signing_key(&key_path).is_err());

        make_private_tree_removable(&root).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn systemd_builder_credentials_are_limited_to_the_canonical_root_readonly_location() {
        let directory = Path::new(BUILDER_CREDENTIALS_DIRECTORY);
        for name in [BUILDER_GENERATION_CREDENTIAL, BUILDER_RESPONSE_CREDENTIAL] {
            assert!(is_canonical_systemd_builder_credential_path(
                &directory.join(name),
                directory
            ));
        }
        for path in [
            PathBuf::from("/etc/credstore.encrypted/homekhelper-builder-generation.key"),
            directory.join("unrelated.key"),
            PathBuf::from("/run/credentials/homekhelper-builder.service/../secret.key"),
        ] {
            assert!(!is_canonical_systemd_builder_credential_path(
                &path, directory
            ));
        }

        assert!(systemd_credential_metadata_is_private(
            0, 0, 0o550, 0, 0, 0o440
        ));
        assert!(!systemd_credential_metadata_is_private(
            1000, 0, 0o550, 0, 0, 0o440
        ));
        assert!(!systemd_credential_metadata_is_private(
            0, 1, 0o550, 0, 0, 0o440
        ));
        assert!(!systemd_credential_metadata_is_private(
            0, 0, 0o570, 0, 0, 0o440
        ));
        assert!(!systemd_credential_metadata_is_private(
            0, 0, 0o555, 0, 0, 0o440
        ));
        assert!(!systemd_credential_metadata_is_private(
            0, 0, 0o550, 1000, 0, 0o440
        ));
        assert!(!systemd_credential_metadata_is_private(
            0, 0, 0o550, 0, 1, 0o440
        ));
        assert!(!systemd_credential_metadata_is_private(
            0, 0, 0o550, 0, 0, 0o444
        ));
        assert!(!systemd_credential_metadata_is_private(
            0, 0, 0o550, 0, 0, 0o460
        ));
    }

    #[test]
    fn builder_work_cleanup_removes_read_only_registry_payloads() {
        let root =
            std::env::temp_dir().join(format!("corec-builder-work-cleanup-{}", Uuid::new_v4()));
        let work = root.join("work");
        let payload = work.join("registry-closure/plugin/1.0.0/payloads");
        fs::create_dir_all(&payload).unwrap();
        fs::write(payload.join("plugin.wasm"), b"signed payload").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&payload, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(
                payload.join("plugin.wasm"),
                fs::Permissions::from_mode(0o444),
            )
            .unwrap();
            fs::set_permissions(payload.parent().unwrap(), fs::Permissions::from_mode(0o555))
                .unwrap();
        }

        remove_builder_work_tree(&work).unwrap();
        assert!(!work.exists());
        fs::remove_dir_all(root).unwrap();
    }

    fn native_plugin_source(
        id: &str,
        version: &str,
        payload: &str,
        dependencies: BTreeMap<String, String>,
    ) -> ExternalPluginSource {
        ExternalPluginSource {
            format_version: 1,
            plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
            id: id.into(),
            name: id.into(),
            version: version.into(),
            kind: ExternalPluginKind::Native,
            payload: PathBuf::from(payload),
            export: None,
            invocation_abi_version: None,
            input_schema: None,
            capabilities: Vec::new(),
            fuel: None,
            max_memory_bytes: None,
            authorization_requirements: Vec::new(),
            operations: Vec::new(),
            dependencies,
            ui: Vec::new(),
        }
    }

    #[test]
    fn base_import_recovers_only_known_staging_and_never_replaces_a_final_path() {
        let root =
            std::env::temp_dir().join(format!("corec-builder-base-import-{}", Uuid::new_v4()));
        let source = root.join("signed-base");
        let cache = root.join("cache");
        fs::create_dir_all(source.join("bin")).unwrap();
        fs::create_dir(&cache).unwrap();
        fs::write(source.join("bin/homekhelperd"), b"signed daemon payload").unwrap();

        let signing_key = SigningKey::from_bytes(&[31; 32]);
        let generation_id = build(&source, &signing_key, false).unwrap();
        let interrupted = cache.join(format!(
            "{BASE_IMPORT_STAGING_PREFIX}{generation_id}-{}",
            Uuid::new_v4()
        ));
        fs::create_dir(&interrupted).unwrap();
        fs::write(interrupted.join("partial"), b"incomplete copy").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&interrupted, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(
                interrupted.join("partial"),
                fs::Permissions::from_mode(0o444),
            )
            .unwrap();
        }
        let unrelated = cache.join(format!("{BASE_IMPORT_STAGING_PREFIX}not-a-uuid"));
        fs::create_dir(&unrelated).unwrap();
        fs::write(unrelated.join("keep"), b"not ours to remove").unwrap();

        import_base(&source, &cache, generation_id, &signing_key.verifying_key()).unwrap();

        assert!(!interrupted.exists());
        assert_eq!(
            fs::read(unrelated.join("keep")).unwrap(),
            b"not ours to remove"
        );
        let destination = cache.join(generation_id.to_string());
        assert_eq!(
            fs::read(destination.join("bin/homekhelperd")).unwrap(),
            b"signed daemon payload"
        );
        assert_eq!(
            verify_generation(&destination, &signing_key.verifying_key())
                .unwrap()
                .unsigned
                .id,
            generation_id
        );
        import_base(&source, &cache, generation_id, &signing_key.verifying_key()).unwrap();

        let excessive_staging = (0..=MAX_INTERRUPTED_BASE_IMPORTS)
            .map(|_| {
                cache.join(format!(
                    "{BASE_IMPORT_STAGING_PREFIX}{generation_id}-{}",
                    Uuid::new_v4()
                ))
            })
            .collect::<Vec<_>>();
        for staging in &excessive_staging {
            fs::create_dir(staging).unwrap();
        }
        assert!(import_base(&source, &cache, generation_id, &signing_key.verifying_key()).is_err());
        assert!(excessive_staging.iter().all(|staging| staging.exists()));
        for staging in excessive_staging {
            fs::remove_dir(staging).unwrap();
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(destination.join("operator-marker"), b"preserve final path").unwrap();
        assert!(import_base(&source, &cache, generation_id, &signing_key.verifying_key()).is_err());
        assert_eq!(
            fs::read(destination.join("operator-marker")).unwrap(),
            b"preserve final path"
        );
    }

    #[tokio::test]
    async fn signed_registry_install_builds_verified_generation_with_dependency_closure() {
        let root = std::env::temp_dir().join(format!("corec-builder-install-{}", Uuid::new_v4()));
        let base_cache = root.join("base-cache");
        let state_directory = root.join("state");
        let registry_root = root.join("registry");
        fs::create_dir_all(&base_cache).unwrap();
        fs::create_dir_all(&state_directory).unwrap();

        let generation_key = Arc::new(SigningKey::from_bytes(&[21; 32]));
        let registry_key = SigningKey::from_bytes(&[22; 32]);
        let base = root.join("base-generation");
        fs::create_dir_all(base.join("bin")).unwrap();
        fs::create_dir_all(base.join("web")).unwrap();
        fs::create_dir_all(base.join("plugins/payloads")).unwrap();
        fs::write(base.join("bin/homekhelperd"), b"daemon fixture").unwrap();
        fs::write(base.join("web/index.html"), b"web fixture").unwrap();
        fs::write(base.join("plugins/payloads/demo.plugin.wasm"), b"old demo").unwrap();
        fs::write(
            base.join("plugins/payloads/keep.plugin.wasm"),
            b"keep payload",
        )
        .unwrap();
        let old_demo = native_plugin_source(
            "demo.plugin",
            "1.0.0",
            "plugins/payloads/demo.plugin.wasm",
            BTreeMap::new(),
        );
        let keep = native_plugin_source(
            "keep.plugin",
            "3.2.1",
            "plugins/payloads/keep.plugin.wasm",
            BTreeMap::new(),
        );
        fs::write(
            base.join("plugins/demo.plugin.json"),
            serde_json::to_vec_pretty(&old_demo).unwrap(),
        )
        .unwrap();
        fs::write(
            base.join("plugins/keep.plugin.json"),
            serde_json::to_vec_pretty(&keep).unwrap(),
        )
        .unwrap();
        let base_id = build(&base, &generation_key, false).unwrap();
        import_base(&base, &base_cache, base_id, &generation_key.verifying_key()).unwrap();

        let sources = root.join("sources");
        fs::create_dir_all(sources.join("demo")).unwrap();
        fs::create_dir_all(sources.join("shared")).unwrap();
        fs::write(sources.join("demo/payload.bin"), b"demo v2 payload").unwrap();
        fs::write(sources.join("shared/payload.bin"), b"shared v2 payload").unwrap();
        let mut demo_dependencies = BTreeMap::new();
        demo_dependencies.insert("shared.lib".into(), "^2.0".into());
        let demo_manifest = sources.join("demo/plugin.json");
        let shared_manifest = sources.join("shared/plugin.json");
        fs::write(
            &demo_manifest,
            serde_json::to_vec_pretty(&native_plugin_source(
                "demo.plugin",
                "2.0.0",
                "payload.bin",
                demo_dependencies,
            ))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            &shared_manifest,
            serde_json::to_vec_pretty(&native_plugin_source(
                "shared.lib",
                "2.4.0",
                "payload.bin",
                BTreeMap::new(),
            ))
            .unwrap(),
        )
        .unwrap();
        publish_plugin_registry(
            &[demo_manifest, shared_manifest],
            &registry_key,
            &registry_root,
            600,
        )
        .unwrap();
        let signed_index = fs::read(registry_root.join("index.json")).unwrap();
        let index: SignedPluginRegistry = serde_json::from_slice(&signed_index).unwrap();
        let mut responses = BTreeMap::from([("/registry/index.json".to_owned(), signed_index)]);
        for package in index.unsigned.packages {
            responses.insert(
                format!("/registry/{}", package.manifest_path),
                fs::read(registry_root.join(package.manifest_path)).unwrap(),
            );
            responses.insert(
                format!("/registry/{}", package.payload_path),
                fs::read(registry_root.join(package.payload_path)).unwrap(),
            );
        }
        let response_count = responses.len();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..response_count {
                let (mut socket, peer) = listener.accept().await.unwrap();
                assert!(peer.ip().is_loopback());
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert!(count > 0 && request.len() + count <= 8192);
                    request.extend_from_slice(&chunk[..count]);
                }
                let line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned();
                let path = line.split_ascii_whitespace().nth(1).unwrap();
                let body = responses.get(path).expect("unexpected registry request");
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(headers.as_bytes()).await.unwrap();
                socket.write_all(body).await.unwrap();
            }
        });

        let registry_public_key = root.join("registry.pub");
        fs::write(
            &registry_public_key,
            registry_key.verifying_key().as_bytes(),
        )
        .unwrap();
        let state = BuilderState {
            config: BuilderConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                base_cache,
                state_directory,
                auth_token_file: root.join("auth.token"),
                bootstrap_base_generation_id: None,
                registry_url: format!("http://{address}/registry/index.json"),
                registry_ca_certificate: None,
                registry_public_keys: vec![registry_public_key],
                generation_signing_key: root.join("generation.key"),
                response_signing_key: root.join("response.key"),
            },
            gate: Arc::new(Semaphore::new(1)),
            generation_key: Arc::clone(&generation_key),
            response_key: Arc::new(SigningKey::from_bytes(&[23; 32])),
            auth_token: Arc::from(TEST_BUILDER_TOKEN.as_bytes()),
        };

        let (generation_id, files) = build_from_base_with_registry_transport(
            &state,
            base_id,
            "demo.plugin",
            Some("^2.0"),
            true,
        )
        .await
        .unwrap_or_else(|error| panic!("{error:#}"));
        server.await.unwrap();

        let output = root.join("verify-output");
        fs::create_dir(&output).unwrap();
        for file in files {
            let path = output.join(file.path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, file.contents).unwrap();
        }
        assert_eq!(
            verify_artifact(&output, &generation_key.verifying_key()).unwrap(),
            generation_id
        );
        let manifest = verify_generation(&output, &generation_key.verifying_key()).unwrap();
        assert_eq!(manifest.unsigned.id, generation_id);
        assert_eq!(
            fs::read(output.join("bin/homekhelperd")).unwrap(),
            b"daemon fixture"
        );
        assert_eq!(
            fs::read(output.join("web/index.html")).unwrap(),
            b"web fixture"
        );
        assert_eq!(
            fs::read(output.join("plugins/payloads/keep.plugin.wasm")).unwrap(),
            b"keep payload"
        );
        assert!(!output.join("plugins/payloads/demo.plugin.wasm").exists());
        let installed_demo: ExternalPluginSource =
            serde_json::from_slice(&fs::read(output.join("plugins/demo.plugin.json")).unwrap())
                .unwrap();
        let installed_shared: ExternalPluginSource =
            serde_json::from_slice(&fs::read(output.join("plugins/shared.lib.json")).unwrap())
                .unwrap();
        let old_retained: ExternalPluginSource =
            serde_json::from_slice(&fs::read(output.join("plugins/keep.plugin.json")).unwrap())
                .unwrap();
        assert_eq!(installed_demo.version, "2.0.0");
        assert_eq!(installed_demo.dependencies["shared.lib"], "^2.0");
        assert_eq!(installed_shared.version, "2.4.0");
        assert_eq!(old_retained.version, "3.2.1");
        make_private_tree_removable(&root).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn protocol_request_bootstrap_base_is_resolved_and_targets_are_valid() {
        let id = Uuid::new_v4();
        let valid = InstallRequest {
            format_version: INSTALL_PROTOCOL_VERSION,
            request_id: id,
            plugin_id: "example.notify".into(),
            version_requirement: "^1.0".into(),
            base_generation_id: Some(Uuid::new_v4()),
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
        };
        validate_install_request(&valid).unwrap();
        let mut no_base = valid.clone();
        no_base.base_generation_id = None;
        validate_install_request(&no_base).unwrap();
        assert!(resolve_install_base_generation_id(&no_base, None).is_err());
        let bootstrap = Uuid::new_v4();
        assert_eq!(
            resolve_install_base_generation_id(&no_base, Some(bootstrap)).unwrap(),
            bootstrap
        );
        let mut wrong_target = valid.clone();
        wrong_target.target_arch = "foreign-target".into();
        assert!(validate_install_request(&wrong_target).is_err());
        let mut old_protocol = valid.clone();
        old_protocol.format_version = 1;
        assert!(validate_install_request(&old_protocol).is_err());
        assert!(serde_json::from_str::<InstallRequest>(
            r#"{"format_version":1,"request_id":"00000000-0000-0000-0000-000000000001","plugin_id":"example.notify","version_requirement":"*","base_generation_id":null,"target_os":"linux","target_arch":"x86_64","command":"bad"}"#
        ).is_err());
    }

    #[test]
    fn builder_protocol_versions_dispatch_to_their_declared_operations() {
        assert_eq!(INSTALL_PROTOCOL_VERSION, 3);
        assert_eq!(REMOVE_PROTOCOL_VERSION, 4);
        assert_eq!(
            builder_request_operation(u64::from(INSTALL_PROTOCOL_VERSION)).unwrap(),
            BuilderRequestOperation::Install
        );
        assert_eq!(
            builder_request_operation(u64::from(REMOVE_PROTOCOL_VERSION)).unwrap(),
            BuilderRequestOperation::Remove
        );
        assert!(builder_request_operation(2).is_err());
    }

    #[test]
    fn builder_attestation_binds_manifest_and_every_output_file() {
        let generation_id = Uuid::new_v4();
        let manifest = serde_json::json!({
            "id": generation_id,
            "target_os": std::env::consts::OS,
            "target_arch": std::env::consts::ARCH,
            "source_digest": "a".repeat(64),
        });
        let files = vec![
            GenerationFile {
                path: "generation.json".into(),
                contents: serde_json::to_vec(&manifest).unwrap(),
            },
            GenerationFile {
                path: "web/index.html".into(),
                contents: b"hello".to_vec(),
            },
        ];
        let attestation = build_attestation(
            &files,
            std::env::consts::OS,
            std::env::consts::ARCH,
            generation_id,
        )
        .unwrap();
        assert_eq!(attestation.source_digest, "a".repeat(64));
        assert_eq!(attestation.generation_id, generation_id);
        assert_eq!(attestation.output_sha256.len(), files.len());
        assert_eq!(attestation.format_version, 2);
        assert_eq!(
            attestation.inputs.cargo_lock_sha256,
            hex(&Sha256::digest(include_bytes!("../../../Cargo.lock")))
        );
        assert_eq!(
            attestation.inputs.rust_toolchain_sha256,
            hex(&Sha256::digest(include_bytes!(
                "../../../rust-toolchain.toml"
            )))
        );
        assert_eq!(
            attestation.inputs.builder_host,
            env!("HOMEKHELPER_BUILDER_HOST")
        );
        assert_eq!(
            attestation.inputs.build_profile,
            env!("HOMEKHELPER_BUILD_PROFILE")
        );
        assert_eq!(attestation.inputs.corec_sha256.len(), 64);
        assert_eq!(
            attestation.output_sha256["web/index.html"],
            hex(&Sha256::digest(b"hello"))
        );
        assert!(!attestation.toolchain.rust_toolchain.is_empty());
        assert!(!attestation.toolchain.rustc.is_empty());
        assert!(!attestation.toolchain.cargo.is_empty());
    }

    #[test]
    fn running_corec_input_digest_is_stable_and_sha256_sized() {
        let first = current_executable_sha256().unwrap();
        let second = current_executable_sha256().unwrap();
        assert_eq!(first, second);
        assert!(valid_sha256(&first));
    }

    #[test]
    fn removal_requires_the_exact_v4_contract() {
        let request = RemoveRequest {
            format_version: REMOVE_PROTOCOL_VERSION,
            operation: "remove_plugin".into(),
            request_id: Uuid::new_v4(),
            plugin_id: "example.notify".into(),
            base_generation_id: Uuid::new_v4(),
            target_os: std::env::consts::OS.into(),
            target_arch: std::env::consts::ARCH.into(),
        };
        validate_remove_request(&request).unwrap();
        let mut wrong_version = request.clone();
        wrong_version.format_version = 1;
        assert!(validate_remove_request(&wrong_version).is_err());
        let mut wrong_operation = request;
        wrong_operation.operation = "install_plugin".into();
        assert!(validate_remove_request(&wrong_operation).is_err());
    }

    #[tokio::test]
    async fn request_authentication_is_required_before_work_permit() {
        let state_dir = std::env::temp_dir().join(format!("corec-builder-auth-{}", Uuid::new_v4()));
        fs::create_dir(&state_dir).unwrap();
        let state = BuilderState {
            config: BuilderConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 9444)),
                base_cache: state_dir.clone(),
                state_directory: state_dir.clone(),
                auth_token_file: state_dir.join("auth.token"),
                bootstrap_base_generation_id: None,
                registry_url: "https://registry.invalid/index.json".into(),
                registry_ca_certificate: None,
                registry_public_keys: Vec::new(),
                generation_signing_key: state_dir.join("generation.key"),
                response_signing_key: state_dir.join("response.key"),
            },
            gate: Arc::new(Semaphore::new(1)),
            generation_key: Arc::new(SigningKey::from_bytes(&[1; 32])),
            response_key: Arc::new(SigningKey::from_bytes(&[2; 32])),
            auth_token: Arc::from(TEST_BUILDER_TOKEN.as_bytes()),
        };
        let occupied = Arc::clone(&state.gate).try_acquire_owned().unwrap();
        let unauthorized =
            handle_request(State(state.clone()), HeaderMap::new(), Bytes::new()).await;
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        let mut valid = HeaderMap::new();
        valid.insert(
            header::AUTHORIZATION,
            format!("Bearer {TEST_BUILDER_TOKEN}").parse().unwrap(),
        );
        let busy = handle_request(State(state.clone()), valid, Bytes::new()).await;
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(occupied);
        let mut valid = HeaderMap::new();
        valid.insert(
            header::AUTHORIZATION,
            format!("Bearer {TEST_BUILDER_TOKEN}").parse().unwrap(),
        );
        let accepted = handle_request(State(state), valid, Bytes::from_static(b"{}")).await;
        assert_eq!(accepted.status(), StatusCode::UNPROCESSABLE_ENTITY);
        fs::remove_dir_all(state_dir).unwrap();
    }

    #[tokio::test]
    async fn health_endpoint_reports_cache_headroom_without_private_values() {
        let state_dir =
            std::env::temp_dir().join(format!("corec-builder-health-{}", Uuid::new_v4()));
        fs::create_dir(&state_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let database = rusqlite::Connection::open(state_dir.join("requests.sqlite3")).unwrap();
        database
            .execute_batch(
                "CREATE TABLE builder_cache_stats (
                     singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                     response_count INTEGER NOT NULL CHECK(response_count >= 0),
                     response_bytes INTEGER NOT NULL CHECK(response_bytes >= 0)
                 );
                 INSERT INTO builder_cache_stats VALUES (1, 0, 0);",
            )
            .unwrap();
        drop(database);
        let state = BuilderState {
            config: BuilderConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 9444)),
                base_cache: state_dir.clone(),
                state_directory: state_dir.clone(),
                auth_token_file: state_dir.join("private.token"),
                bootstrap_base_generation_id: None,
                registry_url: "https://registry.invalid/index.json".into(),
                registry_ca_certificate: None,
                registry_public_keys: Vec::new(),
                generation_signing_key: state_dir.join("private-generation.key"),
                response_signing_key: state_dir.join("private-response.key"),
            },
            gate: Arc::new(Semaphore::new(1)),
            generation_key: Arc::new(SigningKey::from_bytes(&[1; 32])),
            response_key: Arc::new(SigningKey::from_bytes(&[2; 32])),
            auth_token: Arc::from(TEST_BUILDER_TOKEN.as_bytes()),
        };

        let ready = builder_health(State(state.clone())).await;
        assert_eq!(ready.status(), StatusCode::OK);
        let body = ready.into_body();
        let ready: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(ready["status"], "ready");
        assert_eq!(ready["cache_entries"], 0);
        assert!(ready["state_available_bytes"].as_u64().is_some());
        assert_eq!(
            ready["minimum_state_headroom_bytes"],
            MINIMUM_STATE_HEADROOM_BYTES
        );
        assert!(!body.contains(state_dir.to_string_lossy().as_ref()));
        assert!(!body.contains(TEST_BUILDER_TOKEN));

        let database = rusqlite::Connection::open(state_dir.join("requests.sqlite3")).unwrap();
        database
            .execute(
                "UPDATE builder_cache_stats SET response_count = ?1 WHERE singleton = 1",
                [CACHE_ENTRY_LIMIT - 8],
            )
            .unwrap();
        drop(database);
        let near_limit = builder_health(State(state.clone())).await;
        assert_eq!(near_limit.status(), StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(near_limit.body()).unwrap()["status"],
            "near_limit"
        );

        let database = rusqlite::Connection::open(state_dir.join("requests.sqlite3")).unwrap();
        database
            .execute(
                "UPDATE builder_cache_stats SET response_count = ?1 WHERE singleton = 1",
                [CACHE_ENTRY_LIMIT],
            )
            .unwrap();
        drop(database);
        let full = builder_health(State(state)).await;
        assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(full.body()).unwrap()["status"],
            "full"
        );
        fs::remove_dir_all(state_dir).unwrap();
    }

    #[test]
    fn builder_health_fails_closed_when_state_filesystem_has_low_headroom() {
        assert_eq!(
            builder_health_status(
                0,
                CACHE_BYTE_LIMIT,
                MINIMUM_STATE_HEADROOM_BYTES.saturating_sub(1),
            ),
            "low_disk"
        );
        assert_eq!(
            builder_health_status(0, CACHE_BYTE_LIMIT, MINIMUM_STATE_HEADROOM_BYTES),
            "ready"
        );
        assert_eq!(
            builder_health_status(
                CACHE_ENTRY_LIMIT,
                0,
                MINIMUM_STATE_HEADROOM_BYTES.saturating_sub(1),
            ),
            "full"
        );
    }

    #[test]
    fn bundle_digest_matches_the_daemon_field_length_framing() {
        let files = vec![
            EncodedFile {
                path: "z.txt".into(),
                data_base64: BASE64.encode(b"z"),
            },
            EncodedFile {
                path: "a.txt".into(),
                data_base64: BASE64.encode(b"ab"),
            },
        ];
        let actual = bundle_digest(&files).unwrap();
        let mut hasher = Sha256::new();
        for (path, data) in [("a.txt", b"ab".as_slice()), ("z.txt", b"z".as_slice())] {
            hasher.update((path.len() as u64).to_be_bytes());
            hasher.update(path.as_bytes());
            hasher.update((data.len() as u64).to_be_bytes());
            hasher.update(data);
        }
        assert_eq!(actual, hex(&hasher.finalize()));
    }

    #[test]
    fn durable_request_cache_replays_exact_bytes_and_rejects_id_reuse() {
        let state = std::env::temp_dir().join(format!("corec-builder-cache-{}", Uuid::new_v4()));
        fs::create_dir(&state).unwrap();
        let database = rusqlite::Connection::open(state.join("requests.sqlite3")).unwrap();
        database
            .execute_batch(
                "CREATE TABLE builder_responses (
                     operation TEXT NOT NULL,
                     request_id TEXT NOT NULL,
                     request_sha256 TEXT NOT NULL,
                     response_json BLOB NOT NULL,
                     PRIMARY KEY(operation, request_id)
                 );
                 CREATE TABLE builder_cache_stats (
                     singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                     response_count INTEGER NOT NULL CHECK(response_count >= 0),
                     response_bytes INTEGER NOT NULL CHECK(response_bytes >= 0)
                 );
                 INSERT INTO builder_cache_stats VALUES (1, 0, 0);",
            )
            .unwrap();
        drop(database);

        let request_id = Uuid::new_v4();
        let response = b"{\"signed\":true}".to_vec();
        assert_eq!(
            persist_idempotent_response(&state, "install", request_id, "same", response.clone())
                .unwrap(),
            response
        );
        let database = rusqlite::Connection::open(state.join("requests.sqlite3")).unwrap();
        let counters: (i64, i64) = database
            .query_row(
                "SELECT response_count, response_bytes FROM builder_cache_stats WHERE singleton = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counters, (1, response.len() as i64));
        drop(database);
        assert_eq!(
            load_cached_response(
                &BuilderState {
                    config: BuilderConfig {
                        bind: SocketAddr::from(([127, 0, 0, 1], 9444)),
                        base_cache: state.clone(),
                        state_directory: state.clone(),
                        auth_token_file: state.join("auth.token"),
                        bootstrap_base_generation_id: None,
                        registry_url: "https://registry.invalid/index.json".into(),
                        registry_ca_certificate: None,
                        registry_public_keys: Vec::new(),
                        generation_signing_key: state.join("generation.key"),
                        response_signing_key: state.join("response.key"),
                    },
                    gate: Arc::new(Semaphore::new(1)),
                    generation_key: Arc::new(SigningKey::from_bytes(&[1; 32])),
                    response_key: Arc::new(SigningKey::from_bytes(&[2; 32])),
                    auth_token: Arc::from(TEST_BUILDER_TOKEN.as_bytes()),
                },
                "install",
                request_id,
                "same"
            )
            .unwrap(),
            Some(response.clone())
        );
        assert!(
            persist_idempotent_response(
                &state,
                "install",
                request_id,
                "different",
                b"other".to_vec()
            )
            .is_err()
        );
        assert!(
            persist_idempotent_response(
                &state,
                "remove_plugin",
                request_id,
                "different",
                b"other".to_vec()
            )
            .is_ok()
        );
        let database = rusqlite::Connection::open(state.join("requests.sqlite3")).unwrap();
        database
            .execute(
                "UPDATE builder_cache_stats SET response_count = ?1 WHERE singleton = 1",
                [CACHE_ENTRY_LIMIT],
            )
            .unwrap();
        drop(database);
        let cache_full = ensure_builder_response_cache_capacity(&state).unwrap_err();
        assert!(matches!(
            cache_full.downcast_ref::<BuilderCapacityError>(),
            Some(BuilderCapacityError::ResponseCacheFull)
        ));
        assert_eq!(
            cached_response_before_capacity_check(Some(response.clone()), || {
                ensure_builder_response_cache_capacity(&state)
            })
            .unwrap(),
            Some(response)
        );
        fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn cached_builder_response_does_not_require_free_build_headroom() {
        let cached_response = b"{\"signed\":true}".to_vec();
        let mut capacity_check_called = false;
        let replay = cached_response_before_capacity_check(Some(cached_response.clone()), || {
            capacity_check_called = true;
            Err(BuilderCapacityError::Insufficient.into())
        })
        .unwrap();

        assert_eq!(replay, Some(cached_response));
        assert!(!capacity_check_called);

        let error = cached_response_before_capacity_check(None, || {
            Err(BuilderCapacityError::Insufficient.into())
        })
        .unwrap_err();
        assert!(error.downcast_ref::<BuilderCapacityError>().is_some());
    }

    #[test]
    fn base_generation_payloads_are_restored_byte_for_byte_before_resigning() {
        let root = std::env::temp_dir().join(format!("corec-builder-preserve-{}", Uuid::new_v4()));
        let base = root.join("base");
        let output = root.join("output");
        fs::create_dir_all(base.join("bin")).unwrap();
        fs::create_dir_all(base.join("web")).unwrap();
        fs::create_dir_all(base.join("plugins/payloads")).unwrap();
        fs::write(base.join("generation.json"), b"old manifest").unwrap();
        fs::write(base.join("bin/homekhelperd"), b"daemon bytes").unwrap();
        fs::write(base.join("web/index.html"), b"web bytes").unwrap();
        fs::write(base.join("plugins/payloads/keep.wasm"), b"plugin bytes").unwrap();
        let source = ExternalPluginSource {
            format_version: INSTALL_PROTOCOL_VERSION,
            plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
            id: "example.keep".into(),
            name: "Keep".into(),
            version: "1.0.0".into(),
            kind: ExternalPluginKind::Wasm,
            payload: PathBuf::from("plugins/payloads/keep.wasm"),
            export: Some("run".into()),
            invocation_abi_version: None,
            input_schema: None,
            capabilities: Vec::new(),
            fuel: None,
            max_memory_bytes: None,
            authorization_requirements: Vec::new(),
            operations: Vec::new(),
            dependencies: BTreeMap::new(),
            ui: Vec::new(),
        };
        let original_manifest = serde_json::to_vec(&source).unwrap();
        fs::write(base.join("plugins/example.keep.json"), &original_manifest).unwrap();
        fs::create_dir(&output).unwrap();
        copy_directory_contents_without_links(&base, &output).unwrap();
        fs::write(output.join("generation.json"), b"new manifest").unwrap();
        fs::write(output.join("bin/homekhelperd"), b"wrong daemon bytes").unwrap();
        fs::write(output.join("web/index.html"), b"wrong web bytes").unwrap();
        fs::write(
            output.join("plugins/example.keep.json"),
            serde_json::to_vec_pretty(&source).unwrap(),
        )
        .unwrap();

        restore_unchanged_base_payloads(
            &base,
            &output,
            &std::collections::BTreeSet::new(),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();

        assert_eq!(
            fs::read(output.join("generation.json")).unwrap(),
            b"new manifest"
        );
        assert_eq!(
            fs::read(output.join("bin/homekhelperd")).unwrap(),
            b"daemon bytes"
        );
        assert_eq!(
            fs::read(output.join("web/index.html")).unwrap(),
            b"web bytes"
        );
        assert_eq!(
            fs::read(output.join("plugins/example.keep.json")).unwrap(),
            original_manifest
        );
        assert_eq!(
            fs::read(output.join("plugins/payloads/keep.wasm")).unwrap(),
            b"plugin bytes"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
