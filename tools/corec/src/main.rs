use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use homekhelper_plugin_api::validate_plugin_package_version;
use homekhelper_snapshotfs::{BtrfsSnapshotFs, Snapshot, SnapshotFs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::{Component, Path, PathBuf},
    process::Command as ProcessCommand,
    time::Duration,
};
use url::Url;
use uuid::Uuid;

const GENERATION_FORMAT_VERSION: u32 = 2;
const TRUSTED_PUBLIC_KEY_FILE: &str = "trusted-generation-public-key";
const EXTERNAL_PLUGIN_API_VERSION: u32 = 1;

#[derive(Parser)]
#[command(name = "corec", about = "HomeKhelper generation builder")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Build {
        #[arg(long, default_value = "dist")]
        output: PathBuf,
        /// A 32-byte raw or 64-character hexadecimal Ed25519 private key.
        #[arg(long)]
        signing_key: PathBuf,
        /// A declarative external-plugin source manifest. Each manifest and its selected payload
        /// are copied into, and therefore authenticated by, the resulting generation.
        #[arg(long = "plugin")]
        plugins: Vec<PathBuf>,
    },
    Inspect {
        generation: PathBuf,
    },
    /// Verify signatures, payload digests, and target compatibility without installing anything.
    Verify {
        generation: PathBuf,
        #[arg(long)]
        trusted_public_key: PathBuf,
    },
    Install {
        generation: PathBuf,
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        /// A 32-byte raw or 64-character hexadecimal Ed25519 public key trusted for generations.
        #[arg(long)]
        trusted_public_key: PathBuf,
    },
    Activate {
        id: Uuid,
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        /// Acknowledge that this command switches pointers only. Production activation must use
        /// the transactional deployment supervisor with SnapshotFS and a health gate.
        #[arg(long)]
        unsafe_pointer_switch: bool,
    },
    /// Activate a signed generation through the Linux systemd supervisor with a Btrfs state
    /// snapshot, offline migration guard, restart, health gate, and automatic rollback.
    ActivateSystemd {
        id: Uuid,
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        #[arg(long, default_value = "/var/lib/homekhelper")]
        state_subvolume: PathBuf,
        #[arg(long, default_value = "/var/lib")]
        managed_parent: PathBuf,
        #[arg(long, default_value = "homekhelper-snapshots")]
        snapshot_dir: PathBuf,
        #[arg(long, default_value = "homekhelperd.service")]
        unit: String,
        #[arg(long, default_value = "http://127.0.0.1:9080/api/v1/health")]
        health_url: String,
    },
    Rollback {
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
        /// Acknowledge that this command switches pointers only. Production rollback must use
        /// the transactional deployment supervisor.
        #[arg(long)]
        unsafe_pointer_switch: bool,
    },
    List {
        #[arg(long, default_value = "/var/lib/homekhelper-generations")]
        root: PathBuf,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct UnsignedGenerationManifest {
    id: Uuid,
    format_version: u32,
    homekhelper_version: String,
    target_os: String,
    target_arch: String,
    source_digest: String,
    payload_sha256: BTreeMap<String, String>,
    signing_public_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct GenerationManifest {
    #[serde(flatten)]
    unsigned: UnsignedGenerationManifest,
    signature: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum ExternalPluginKind {
    Native,
    Wasm,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExternalPluginSource {
    format_version: u32,
    /// Version of the stable generic plugin manifest/host-operation contract. This is separate
    /// from the package's release version and the native C ABI version.
    #[serde(default = "default_external_plugin_api_version")]
    plugin_api_version: u32,
    id: String,
    name: String,
    version: String,
    kind: ExternalPluginKind,
    /// Relative to this source manifest, never an arbitrary generation directory path.
    payload: PathBuf,
    #[serde(default)]
    export: Option<String>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    fuel: Option<u64>,
    #[serde(default)]
    max_memory_bytes: Option<usize>,
}

const fn default_external_plugin_api_version() -> u32 {
    EXTERNAL_PLUGIN_API_VERSION
}

fn validate_plugin_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("external plugin id is not portable")
    }
    Ok(())
}

fn safe_plugin_payload(source_manifest: &Path, relative: &Path) -> Result<PathBuf> {
    if relative.is_absolute()
        || relative
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::RootDir))
    {
        bail!("external plugin payload must be a relative non-traversing path")
    }
    let path = source_manifest
        .parent()
        .context("external plugin manifest has no parent")?
        .join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("external plugin payload must be a regular file")
    }
    Ok(path)
}

fn source_digest() -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(fs::read("Cargo.toml")?)))
}

fn manifest(dir: &Path) -> Result<GenerationManifest> {
    Ok(serde_json::from_slice(&fs::read(
        dir.join("generation.json"),
    )?)?)
}

fn pointer(root: &Path, name: &str) -> PathBuf {
    root.join(name)
}

fn read_pointer(root: &Path, name: &str) -> Result<Option<Uuid>> {
    let path = pointer(root, name);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        bail!("generation pointer {name} must not be a symbolic link")
    }
    Ok(Some(fs::read_to_string(path)?.trim().parse()?))
}

fn write_atomic(path: &Path, value: &[u8]) -> Result<()> {
    let parent = path.parent().context("output path has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name()
            .context("output filename")?
            .to_string_lossy(),
        Uuid::new_v4(),
    ));
    let write_result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        use std::io::Write;
        file.write_all(value)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_pointer(root: &Path, name: &str, id: Uuid) -> Result<()> {
    write_private_atomic(&pointer(root, name), id.to_string().as_bytes())
}

fn write_private_atomic(path: &Path, value: &[u8]) -> Result<()> {
    write_atomic(path, value)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        bail!("hex value has an odd length")
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .context("hex was not UTF-8")
                .and_then(|pair| u8::from_str_radix(pair, 16).context("invalid hexadecimal key"))
        })
        .collect()
}

fn read_key(path: &Path, expected_len: usize) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("read key {}", path.display()))?;
    let trimmed = std::str::from_utf8(&bytes)
        .ok()
        .map(str::trim)
        .unwrap_or_default();
    let key = if trimmed.len() == expected_len * 2 {
        decode_hex(trimmed)?
    } else {
        bytes
    };
    if key.len() != expected_len {
        bail!(
            "key {} must be {expected_len} raw bytes or {} hexadecimal characters",
            path.display(),
            expected_len * 2
        )
    }
    Ok(key)
}

fn signing_key(path: &Path) -> Result<SigningKey> {
    let bytes: [u8; 32] = read_key(path, 32)?.try_into().expect("length checked");
    Ok(SigningKey::from_bytes(&bytes))
}

fn verifying_key(path: &Path) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = read_key(path, 32)?.try_into().expect("length checked");
    VerifyingKey::from_bytes(&bytes).context("invalid Ed25519 public key")
}

fn safe_relative(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("unsafe generation payload path {}", path.display())
    }
    Ok(())
}

fn collect_payloads(
    root: &Path,
    current: &Path,
    entries: &mut BTreeMap<String, String>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let relative = entry.path().strip_prefix(root)?.to_owned();
        safe_relative(&relative)?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            bail!(
                "generation payloads cannot contain symlinks: {}",
                relative.display()
            )
        }
        if file_type.is_dir() {
            collect_payloads(root, &entry.path(), entries)?;
        } else if file_type.is_file() {
            if relative == Path::new("generation.json") {
                continue;
            }
            entries.insert(
                relative.to_string_lossy().into_owned(),
                hex(&Sha256::digest(fs::read(entry.path())?)),
            );
        } else {
            bail!(
                "generation payload is not a regular file: {}",
                relative.display()
            )
        }
    }
    Ok(())
}

fn payload_hashes(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    collect_payloads(root, root, &mut entries)?;
    Ok(entries)
}

fn require_payloads(payloads: &BTreeMap<String, String>) -> Result<()> {
    if payloads.is_empty() {
        bail!("a generation must contain at least one payload file")
    }
    Ok(())
}

fn signed_bytes(unsigned: &UnsignedGenerationManifest) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(unsigned)?)
}

fn verify_generation(dir: &Path, trusted: &VerifyingKey) -> Result<GenerationManifest> {
    let manifest = manifest(dir)?;
    if manifest.unsigned.format_version != GENERATION_FORMAT_VERSION {
        bail!("unsupported generation format")
    }
    let declared_key = decode_hex(&manifest.unsigned.signing_public_key)?;
    if declared_key.as_slice() != trusted.as_bytes() {
        bail!("generation signer is not the trusted public key")
    }
    let signature = Signature::from_slice(&decode_hex(&manifest.signature)?)
        .context("invalid generation signature")?;
    trusted
        .verify(&signed_bytes(&manifest.unsigned)?, &signature)
        .context("generation signature verification failed")?;
    let actual = payload_hashes(dir)?;
    require_payloads(&actual)?;
    if actual != manifest.unsigned.payload_sha256 {
        bail!("generation payload hashes do not match the signed manifest")
    }
    Ok(manifest)
}

fn verify_platform_compatibility(manifest: &GenerationManifest) -> Result<()> {
    if manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
    {
        bail!(
            "generation targets {}/{} but this host is {}/{}",
            manifest.unsigned.target_os,
            manifest.unsigned.target_arch,
            std::env::consts::OS,
            std::env::consts::ARCH,
        )
    }
    Ok(())
}

/// Validate a received artifact before it reaches the generation root. This has no filesystem
/// mutation beyond reads, so CI and remote builders can use the same acceptance rule as install.
fn verify_artifact(generation: &Path, trusted: &VerifyingKey) -> Result<Uuid> {
    let manifest = verify_generation(generation, trusted)?;
    verify_platform_compatibility(&manifest)?;
    Ok(manifest.unsigned.id)
}

fn trusted_key_path(root: &Path) -> PathBuf {
    root.join(TRUSTED_PUBLIC_KEY_FILE)
}

/// The generation root owns the trust anchor and all pointer files. It must not be writable by
/// another local account: signatures protect execution integrity, but a writable root would still
/// permit pointer replacement, staged-install denial of service, or races during activation.
/// Payloads contain executables and public UI assets, never secrets, so the daemon account needs
/// read/search access in order for systemd to execute a selected immutable generation.
fn ensure_private_generation_root(root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() {
        bail!("generation root cannot be empty")
    }
    let created = match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("generation root must not be a symbolic link")
        }
        Ok(metadata) if !metadata.is_dir() => bail!("generation root must be a directory"),
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
            true
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("generation root changed while being prepared")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if created {
            fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        } else {
            let mode = metadata.permissions().mode();
            if mode & 0o022 != 0 {
                bail!("generation root must not be writable by group or others")
            }
            if mode & 0o055 != 0o055 {
                bail!("generation root must be readable and searchable by the daemon account")
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = created;
    }
    Ok(())
}

fn stored_trusted_key(root: &Path) -> Result<VerifyingKey> {
    verifying_key(&trusted_key_path(root))
}

fn persist_trusted_key(root: &Path, key: &VerifyingKey) -> Result<()> {
    write_private_atomic(&trusted_key_path(root), hex(key.as_bytes()).as_bytes())
}

/// A pointer is executable state, not merely history. Re-verify every generation it references
/// before retaining or restoring it so a corrupted previous pointer cannot become a rollback
/// target after an otherwise valid update.
fn verify_installed_generation(root: &Path, id: Uuid, trusted: &VerifyingKey) -> Result<()> {
    let dir = root.join(id.to_string());
    if !dir.is_dir() {
        bail!("generation {id} is not installed")
    }
    let manifest = verify_generation(&dir, trusted)?;
    verify_platform_compatibility(&manifest)
}

fn activate(root: &Path, id: Uuid) -> Result<()> {
    ensure_private_generation_root(root)?;
    let trusted = stored_trusted_key(root)?;
    verify_installed_generation(root, id, &trusted)?;
    if let Some(current) = read_pointer(root, "current")? {
        verify_installed_generation(root, current, &trusted)?;
        write_pointer(root, "previous", current)?;
    }
    write_pointer(root, "current", id)
}

fn require_unsafe_pointer_switch(acknowledged: bool, environment_enabled: bool) -> Result<()> {
    if !acknowledged || !environment_enabled {
        bail!(
            "pointer-only generation switching has no snapshot, migration, restart, or health gate; use the transactional deployment supervisor (recovery only requires --unsafe-pointer-switch and HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH=1)"
        )
    }
    Ok(())
}

/// Platform integration point for a complete generation switch. Implementations own the actual
/// managed-state snapshot, migration runner, and service manager; corec owns only the verified,
/// durable generation pointer transaction. Keeping this boundary explicit prevents the builder
/// from pretending that a pointer-only switch is a healthy deployment.
pub trait ActivationHooks {
    type Snapshot;

    fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>>;
    fn run_migrations(&mut self, generation: Uuid) -> Result<()>;
    fn restart(&mut self, generation: Option<Uuid>) -> Result<()>;
    fn health_check(&mut self, generation: Uuid) -> Result<()>;
    fn restore_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()>;
    /// Release a snapshot that is no longer required after a healthy activation. Implementations
    /// may retain it when cleanup fails, but must never discard it before the health gate.
    fn commit_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()>;
}

fn remove_pointer(root: &Path, name: &str) -> Result<()> {
    let path = pointer(root, name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("generation pointer {name} must not be a symbolic link")
        }
        Ok(_) => {
            fs::remove_file(path)?;
            sync_directory(root)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn restore_pointers(root: &Path, current: Option<Uuid>, previous: Option<Uuid>) -> Result<()> {
    match current {
        Some(id) => write_pointer(root, "current", id)?,
        None => remove_pointer(root, "current")?,
    }
    match previous {
        Some(id) => write_pointer(root, "previous", id)?,
        None => remove_pointer(root, "previous")?,
    }
    Ok(())
}

/// Activate only after the generation has been verified, migrations have succeeded, and the
/// replacement service answers its health check. Any post-snapshot failure restores pointers,
/// restores managed state where supported, and restarts the previous generation.
pub fn activate_transactionally<H: ActivationHooks>(
    root: &Path,
    id: Uuid,
    hooks: &mut H,
) -> Result<()> {
    ensure_private_generation_root(root)?;
    let trusted = stored_trusted_key(root)?;
    verify_installed_generation(root, id, &trusted)?;

    let old_current = read_pointer(root, "current")?;
    let old_previous = read_pointer(root, "previous")?;
    for pointed_generation in old_current.into_iter().chain(old_previous) {
        verify_installed_generation(root, pointed_generation, &trusted)?;
    }
    let snapshot = match hooks.snapshot(old_current) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            // Snapshot hooks are allowed to stop the service first so SQLite/WAL state is
            // coherent. A failure at that point must not leave the existing generation down.
            match hooks.restart(old_current) {
                Ok(()) => return Err(error.context("could not create activation snapshot")),
                Err(restart_error) => {
                    return Err(error.context(format!(
                        "could not create activation snapshot; could not restart existing generation: {restart_error:#}"
                    )));
                }
            }
        }
    };

    let result = (|| -> Result<()> {
        // A migration mutates the managed state, so it belongs inside the transaction. Keeping
        // it here ensures a failed migration takes the same snapshot-restoration path as a
        // failed restart or health check.
        hooks.run_migrations(id)?;
        if let Some(current) = old_current {
            write_pointer(root, "previous", current)?;
        } else {
            remove_pointer(root, "previous")?;
        }
        write_pointer(root, "current", id)?;
        hooks.restart(Some(id))?;
        hooks.health_check(id)
    })();
    if result.is_ok() {
        if let Some(snapshot) = snapshot
            && let Err(error) = hooks.commit_snapshot(snapshot)
        {
            eprintln!(
                "warning: generation activated but its completed snapshot could not be pruned: {error:#}"
            );
        }
        return Ok(());
    }

    let activation_error = result.expect_err("success returned early");
    let rollback = (|| -> Result<()> {
        restore_pointers(root, old_current, old_previous)?;
        if let Some(snapshot) = snapshot {
            hooks.restore_snapshot(snapshot)?;
        }
        hooks.restart(old_current)
    })();
    match rollback {
        Ok(()) => Err(activation_error.context("generation activation failed and was rolled back")),
        Err(rollback_error) => Err(activation_error.context(format!(
            "generation activation failed; rollback also failed: {rollback_error:#}"
        ))),
    }
}

/// Linux deployment hooks. The command deliberately has no arbitrary command or URL execution
/// surface: only HomeKhelper's service unit and a loopback health endpoint are accepted.
struct SystemdActivationHooks {
    generation_root: PathBuf,
    state_subvolume: PathBuf,
    snapshots: BtrfsSnapshotFs,
    unit: String,
    health_url: Url,
}

impl SystemdActivationHooks {
    fn new(
        generation_root: PathBuf,
        state_subvolume: PathBuf,
        managed_parent: PathBuf,
        snapshot_dir: PathBuf,
        unit: String,
        health_url: String,
    ) -> Result<Self> {
        #[cfg(not(target_os = "linux"))]
        bail!("systemd generation activation is only available on Linux");
        if unit != "homekhelperd.service" {
            bail!("only homekhelperd.service may be controlled by corec")
        }
        let health_url = Url::parse(&health_url).context("invalid health URL")?;
        if health_url.scheme() != "http"
            || !matches!(health_url.host_str(), Some("127.0.0.1") | Some("::1"))
            || health_url.path() != "/api/v1/health"
            || health_url.query().is_some()
            || health_url.fragment().is_some()
            || health_url.username() != ""
            || health_url.password().is_some()
        {
            bail!("generation health URL must be a plain loopback /api/v1/health HTTP URL")
        }
        Ok(Self {
            generation_root,
            state_subvolume,
            snapshots: BtrfsSnapshotFs::new(managed_parent, snapshot_dir)?,
            unit,
            health_url,
        })
    }

    fn systemctl(&self, action: &str) -> Result<()> {
        if !matches!(action, "start" | "stop" | "restart") {
            bail!("invalid fixed systemd action")
        }
        let output = ProcessCommand::new("systemctl")
            .args([action, self.unit.as_str()])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
            .context("execute systemctl")?;
        if !output.status.success() {
            bail!(
                "systemctl {action} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
        }
        Ok(())
    }

    fn snapshot_name(generation: Option<Uuid>) -> String {
        let prefix = generation
            .map(|id| format!("before-generation-{id}"))
            .unwrap_or_else(|| "before-first-generation".into());
        format!("{prefix}-{}", Uuid::new_v4())
    }

    fn health_once(&self) -> Result<()> {
        let host = self.health_url.host_str().context("health URL host")?;
        let port = self
            .health_url
            .port_or_known_default()
            .context("health URL port")?;
        let address = (host, port)
            .to_socket_addrs()?
            .find(|address| address.ip().is_loopback())
            .context("health URL did not resolve to loopback")?;
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(
            format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                self.health_url.path(),
                host
            )
            .as_bytes(),
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        if !response.starts_with("HTTP/1.1 200 ") && !response.starts_with("HTTP/1.0 200 ") {
            bail!("generation health endpoint did not return HTTP 200")
        }
        Ok(())
    }
}

impl ActivationHooks for SystemdActivationHooks {
    type Snapshot = Snapshot;

    fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
        self.systemctl("stop")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime
            .block_on(
                self.snapshots
                    .create(&self.state_subvolume, &Self::snapshot_name(current)),
            )
            .map(Some)
    }

    fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
        // A generation cannot silently introduce executable migrations. The current state schema
        // is backwards compatible; a future declarative migration engine must replace this guard.
        let migrations = self
            .generation_root
            .join(generation.to_string())
            .join("migrations");
        if migrations.exists() && fs::read_dir(&migrations)?.next().transpose()?.is_some() {
            bail!("generation declares migrations but no safe migration engine is installed")
        }
        Ok(())
    }

    fn restart(&mut self, _: Option<Uuid>) -> Result<()> {
        self.systemctl("start")
    }

    fn health_check(&mut self, _: Uuid) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut last_error = None;
        while std::time::Instant::now() < deadline {
            match self.health_once() {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("health check timed out")))
    }

    fn restore_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
        // The replacement daemon may have passed `systemctl start` but failed the health gate.
        // Its SQLite handles must be closed before the Btrfs subvolume is atomically replaced;
        // otherwise a still-running process could write into an unlinked former subvolume.
        self.systemctl("stop")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(self.snapshots.restore(&self.state_subvolume, &snapshot))?;
        runtime.block_on(self.snapshots.delete(&self.state_subvolume, &snapshot))
    }

    fn commit_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(self.snapshots.delete(&self.state_subvolume, &snapshot))
    }
}

fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let destination = dst.join(entry.file_name());
        if file_type.is_symlink() {
            bail!(
                "generation payloads cannot contain symlinks: {}",
                entry.path().display()
            )
        }
        if file_type.is_dir() {
            copy_dir(&entry.path(), &destination)?;
        } else if file_type.is_file() {
            fs::copy(entry.path(), destination)?;
        } else {
            bail!(
                "generation payload is not a regular file: {}",
                entry.path().display()
            )
        }
    }
    Ok(())
}

/// Generation payloads are installed read-only. The generation root is separately private, but
/// clearing write bits prevents a daemon account from silently mutating a selected artifact when
/// the installation command was run under a more permissive umask.
fn harden_generation_payload(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        bail!(
            "generation payloads cannot contain symlinks: {}",
            path.display()
        )
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            harden_generation_payload(&entry?.path())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o555))?;
        }
    } else if metadata.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let executable = metadata.permissions().mode() & 0o111 != 0;
            let mode = if executable { 0o555 } else { 0o444 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
    } else {
        bail!(
            "generation payload is not a regular file: {}",
            path.display()
        )
    }
    Ok(())
}

/// Assemble the daemon, web shell, and explicitly declared external plugin payloads. A signed
/// generation must never represent an arbitrary caller-prepared directory by accident.
fn assemble_generation(output: &Path, plugins: &[PathBuf]) -> Result<()> {
    assemble_generation_from(
        Path::new("target/release/homekhelperd"),
        Path::new("web"),
        output,
        plugins,
    )
}

fn assemble_generation_from(
    daemon: &Path,
    web_assets: &Path,
    output: &Path,
    plugins: &[PathBuf],
) -> Result<()> {
    if output.exists() && fs::read_dir(output)?.next().transpose()?.is_some() {
        bail!(
            "generation output {} must be empty to prevent stale payloads",
            output.display()
        )
    }
    let daemon_metadata = fs::symlink_metadata(daemon)
        .with_context(|| format!("inspect release daemon {}", daemon.display()))?;
    if !daemon_metadata.is_file() || daemon_metadata.file_type().is_symlink() {
        bail!("release daemon must be a regular file; run cargo build --release -p homekhelperd")
    }
    let web_metadata = fs::symlink_metadata(web_assets)
        .with_context(|| format!("inspect web assets {}", web_assets.display()))?;
    if !web_metadata.is_dir() || web_metadata.file_type().is_symlink() {
        bail!("web assets must be a regular directory")
    }
    fs::create_dir_all(output)?;
    let bin = output.join("bin");
    fs::create_dir(&bin)?;
    fs::copy(daemon, bin.join("homekhelperd"))?;
    copy_dir(web_assets, &output.join("web"))?;

    let plugin_dir = output.join("plugins");
    let payload_dir = plugin_dir.join("payloads");
    let mut ids = std::collections::BTreeSet::new();
    for source_path in plugins {
        let source: ExternalPluginSource = serde_json::from_slice(&fs::read(source_path)?)?;
        if source.format_version != 1 || source.plugin_api_version != EXTERNAL_PLUGIN_API_VERSION {
            bail!("unsupported external plugin manifest format")
        }
        validate_plugin_id(&source.id)?;
        if !ids.insert(source.id.clone()) {
            bail!("external plugin {} was provided more than once", source.id)
        }
        if source.name.is_empty() || source.name.len() > 128 || source.version.len() > 64 {
            bail!("external plugin name or version is invalid")
        }
        validate_plugin_package_version(&source.version)
            .context("external plugin package version is invalid")?;
        match source.kind {
            ExternalPluginKind::Native => {
                if source.export.is_some()
                    || !source.capabilities.is_empty()
                    || source.fuel.is_some()
                    || source.max_memory_bytes.is_some()
                {
                    bail!("native plugin manifests cannot declare WASM fields")
                }
            }
            ExternalPluginKind::Wasm => {
                let export = source.export.as_deref().unwrap_or_default();
                if export.is_empty() || export.len() > 128 {
                    bail!("WASM plugin manifest requires a bounded export name")
                }
                if source.fuel == Some(0) || source.max_memory_bytes == Some(0) {
                    bail!("WASM plugin limits must be positive")
                }
            }
        }
        let payload = safe_plugin_payload(source_path, &source.payload)?;
        fs::create_dir_all(&payload_dir)?;
        let extension = payload
            .extension()
            .and_then(|extension| extension.to_str())
            .filter(|extension| !extension.is_empty())
            .unwrap_or("bin");
        let payload_name = format!("{}.{}", source.id, extension);
        let bundled_payload = payload_dir.join(&payload_name);
        fs::copy(payload, &bundled_payload)?;
        let bundled = ExternalPluginSource {
            payload: PathBuf::from(format!("plugins/payloads/{payload_name}")),
            ..source
        };
        write_atomic(
            &plugin_dir.join(format!("{}.json", bundled.id)),
            &serde_json::to_vec_pretty(&bundled)?,
        )?;
    }
    Ok(())
}

fn install_generation(root: &Path, generation: &Path, trusted: &VerifyingKey) -> Result<Uuid> {
    let manifest = verify_generation(generation, trusted)?;
    verify_platform_compatibility(&manifest)?;
    ensure_private_generation_root(root)?;
    let trust_path = trusted_key_path(root);
    if trust_path.exists() && stored_trusted_key(root)?.as_bytes() != trusted.as_bytes() {
        bail!("generation root already has a different trusted public key")
    }
    let destination = root.join(manifest.unsigned.id.to_string());
    if destination.exists() {
        bail!("generation already installed")
    }
    let staging = root.join(format!(".{}.installing", manifest.unsigned.id));
    if staging.exists() {
        bail!("generation installation staging path already exists")
    }
    let result = (|| -> Result<()> {
        copy_dir(generation, &staging)?;
        verify_generation(&staging, trusted)?;
        harden_generation_payload(&staging)?;
        verify_generation(&staging, trusted)?;
        fs::rename(&staging, &destination)?;
        sync_directory(root)?;
        persist_trusted_key(root, trusted)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    Ok(manifest.unsigned.id)
}

fn build(output: &Path, key: &SigningKey) -> Result<Uuid> {
    fs::create_dir_all(output)?;
    let payload_sha256 = payload_hashes(output)?;
    require_payloads(&payload_sha256)?;
    let unsigned = UnsignedGenerationManifest {
        id: Uuid::new_v4(),
        format_version: GENERATION_FORMAT_VERSION,
        homekhelper_version: env!("CARGO_PKG_VERSION").into(),
        target_os: std::env::consts::OS.into(),
        target_arch: std::env::consts::ARCH.into(),
        source_digest: source_digest()?,
        payload_sha256,
        signing_public_key: hex(key.verifying_key().as_bytes()),
    };
    let signature = key.sign(&signed_bytes(&unsigned)?);
    let manifest = GenerationManifest {
        unsigned,
        signature: hex(&signature.to_bytes()),
    };
    write_atomic(
        &output.join("generation.json"),
        &serde_json::to_vec_pretty(&manifest)?,
    )?;
    Ok(manifest.unsigned.id)
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Build {
            output,
            signing_key: key_path,
            plugins,
        } => {
            assemble_generation(&output, &plugins)?;
            let id = build(&output, &signing_key(&key_path)?)?;
            println!("created signed generation {id}")
        }
        Command::Inspect { generation } => println!("{}", fs::read_to_string(generation)?),
        Command::Verify {
            generation,
            trusted_public_key,
        } => {
            let id = verify_artifact(&generation, &verifying_key(&trusted_public_key)?)?;
            println!("verified {id}");
        }
        Command::Install {
            generation,
            root,
            trusted_public_key,
        } => {
            let trusted = verifying_key(&trusted_public_key)?;
            let id = install_generation(&root, &generation, &trusted)?;
            println!("installed {id}")
        }
        Command::Activate {
            id,
            root,
            unsafe_pointer_switch,
        } => {
            require_unsafe_pointer_switch(
                unsafe_pointer_switch,
                std::env::var("HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH").as_deref() == Ok("1"),
            )?;
            activate(&root, id)?;
            println!("pointer-switched to {id}")
        }
        Command::ActivateSystemd {
            id,
            root,
            state_subvolume,
            managed_parent,
            snapshot_dir,
            unit,
            health_url,
        } => {
            #[cfg(unix)]
            // SAFETY: `geteuid` has no pointer arguments or memory safety preconditions.
            if unsafe { libc::geteuid() } != 0 {
                bail!("systemd generation activation must run as root")
            }
            let mut hooks = SystemdActivationHooks::new(
                root.clone(),
                state_subvolume,
                managed_parent,
                snapshot_dir,
                unit,
                health_url,
            )?;
            activate_transactionally(&root, id, &mut hooks)?;
            println!("activated {id} through the systemd generation supervisor")
        }
        Command::Rollback {
            root,
            unsafe_pointer_switch,
        } => {
            require_unsafe_pointer_switch(
                unsafe_pointer_switch,
                std::env::var("HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH").as_deref() == Ok("1"),
            )?;
            let previous = read_pointer(&root, "previous")?.context("no previous generation")?;
            activate(&root, previous)?;
            println!("pointer-switched back to {previous}")
        }
        Command::List { root } => {
            println!("current: {:?}", read_pointer(&root, "current")?);
            println!("previous: {:?}", read_pointer(&root, "previous")?);
            if root.exists() {
                for entry in fs::read_dir(root)? {
                    let entry = entry?;
                    if entry.path().is_dir() && entry.path().join("generation.json").exists() {
                        println!("{}", entry.file_name().to_string_lossy())
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn pointer_only_activation_requires_an_explicit_acknowledgement() {
        assert!(require_unsafe_pointer_switch(false, true).is_err());
        assert!(require_unsafe_pointer_switch(true, false).is_err());
        assert!(require_unsafe_pointer_switch(true, true).is_ok());
    }

    #[derive(Default)]
    struct TestActivationHooks {
        events: Vec<String>,
        fail_snapshot: bool,
        fail_migrations: bool,
        fail_health: bool,
    }

    impl ActivationHooks for TestActivationHooks {
        type Snapshot = &'static str;

        fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
            self.events.push(format!("snapshot:{current:?}"));
            if self.fail_snapshot {
                bail!("snapshot failed")
            }
            Ok(Some("managed-state"))
        }

        fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
            self.events.push(format!("migrate:{generation}"));
            if self.fail_migrations {
                bail!("migration failed")
            }
            Ok(())
        }

        fn restart(&mut self, generation: Option<Uuid>) -> Result<()> {
            self.events.push(format!("restart:{generation:?}"));
            Ok(())
        }

        fn health_check(&mut self, generation: Uuid) -> Result<()> {
            self.events.push(format!("health:{generation}"));
            if self.fail_health {
                bail!("health check failed")
            }
            Ok(())
        }

        fn restore_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
            self.events.push(format!("restore:{snapshot}"));
            Ok(())
        }

        fn commit_snapshot(&mut self, snapshot: Self::Snapshot) -> Result<()> {
            self.events.push(format!("commit:{snapshot}"));
            Ok(())
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("homekhelper-corec-{label}-{nonce}"))
    }

    #[cfg(unix)]
    fn remove_generation_tree(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        if let Ok(metadata) = fs::symlink_metadata(path) {
            if metadata.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    remove_generation_tree(&entry.unwrap().path());
                }
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            } else {
                fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
    }

    fn remove_install_root(path: &Path) {
        if !path.exists() {
            return;
        }
        #[cfg(unix)]
        remove_generation_tree(path);
        fs::remove_dir_all(path).unwrap();
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn rewrite_manifest(
        root: &Path,
        key: &SigningKey,
        mutate: impl FnOnce(&mut GenerationManifest),
    ) {
        let mut generation = manifest(root).unwrap();
        mutate(&mut generation);
        generation.signature = hex(&key
            .sign(&signed_bytes(&generation.unsigned).unwrap())
            .to_bytes());
        fs::write(
            root.join("generation.json"),
            serde_json::to_vec(&generation).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn signed_generation_verifies_and_detects_payload_tampering() {
        let root = temp_dir("signature");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("daemon"), b"first payload").unwrap();
        build(&root, &key()).unwrap();
        verify_generation(&root, &key().verifying_key()).unwrap();
        fs::write(root.join("daemon"), b"tampered payload").unwrap();
        assert!(verify_generation(&root, &key().verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_generation_cannot_be_built_or_verified() {
        let root = temp_dir("empty");
        fs::create_dir_all(&root).unwrap();
        assert!(build(&root, &key()).is_err());

        fs::write(root.join("payload"), b"payload").unwrap();
        build(&root, &key()).unwrap();
        rewrite_manifest(&root, &key(), |generation| {
            generation.unsigned.payload_sha256.clear();
        });
        fs::remove_file(root.join("payload")).unwrap();
        assert!(verify_generation(&root, &key().verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn assembly_bundles_release_daemon_and_web_assets_without_stale_files() {
        let root = temp_dir("assembly");
        fs::create_dir_all(&root).unwrap();
        let daemon = root.join("daemon-source");
        let web = root.join("web-source");
        let output = root.join("output");
        fs::write(&daemon, b"daemon").unwrap();
        fs::create_dir_all(web.join("nested")).unwrap();
        fs::write(web.join("app.js"), b"web app").unwrap();
        fs::write(web.join("nested/style.css"), b"web css").unwrap();
        assemble_generation_from(&daemon, &web, &output, &[]).unwrap();
        assert_eq!(
            fs::read(output.join("bin/homekhelperd")).unwrap(),
            b"daemon"
        );
        assert_eq!(fs::read(output.join("web/app.js")).unwrap(), b"web app");
        assert_eq!(
            fs::read(output.join("web/nested/style.css")).unwrap(),
            b"web css"
        );
        assert!(assemble_generation_from(&daemon, &web, &output, &[]).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn assembly_bundles_only_declared_regular_wasm_plugin_payloads() {
        let root = temp_dir("wasm-plugin-assembly");
        let daemon = root.join("daemon-source");
        let web = root.join("web-source");
        let output = root.join("output");
        let plugin_source = root.join("plugin-source");
        fs::create_dir_all(&web).unwrap();
        fs::create_dir_all(&plugin_source).unwrap();
        fs::write(&daemon, b"daemon").unwrap();
        fs::write(web.join("app.js"), b"web app").unwrap();
        fs::write(plugin_source.join("example.wasm"), b"\0asm\x01\0\0\0").unwrap();
        let source_manifest = plugin_source.join("example.json");
        fs::write(
            &source_manifest,
            serde_json::to_vec(&ExternalPluginSource {
                format_version: 1,
                plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
                id: "example.wasm".into(),
                name: "Example WASM".into(),
                version: "1.0.0".into(),
                kind: ExternalPluginKind::Wasm,
                payload: PathBuf::from("example.wasm"),
                export: Some("run".into()),
                capabilities: vec![],
                fuel: Some(123),
                max_memory_bytes: Some(65_536),
            })
            .unwrap(),
        )
        .unwrap();

        assemble_generation_from(&daemon, &web, &output, &[source_manifest]).unwrap();
        build(&output, &key()).unwrap();
        verify_generation(&output, &key().verifying_key()).unwrap();
        assert_eq!(
            fs::read(output.join("plugins/payloads/example.wasm.wasm")).unwrap(),
            b"\0asm\x01\0\0\0"
        );
        let bundled: ExternalPluginSource =
            serde_json::from_slice(&fs::read(output.join("plugins/example.wasm.json")).unwrap())
                .unwrap();
        assert_eq!(bundled.plugin_api_version, EXTERNAL_PLUGIN_API_VERSION);
        assert_eq!(
            bundled.payload,
            PathBuf::from("plugins/payloads/example.wasm.wasm")
        );
        let escaping_manifest = plugin_source.join("escaping.json");
        fs::write(
            &escaping_manifest,
            serde_json::to_vec(&ExternalPluginSource {
                format_version: 1,
                plugin_api_version: EXTERNAL_PLUGIN_API_VERSION,
                id: "escaping.wasm".into(),
                name: "Escaping WASM".into(),
                version: "1.0.0".into(),
                kind: ExternalPluginKind::Wasm,
                payload: PathBuf::from("../daemon-source"),
                export: Some("run".into()),
                capabilities: vec![],
                fuel: None,
                max_memory_bytes: None,
            })
            .unwrap(),
        )
        .unwrap();

        let incompatible_manifest = plugin_source.join("incompatible.json");
        let mut incompatible = bundled.clone();
        incompatible.id = "incompatible.wasm".into();
        incompatible.plugin_api_version = EXTERNAL_PLUGIN_API_VERSION + 1;
        incompatible.payload = PathBuf::from("example.wasm");
        fs::write(
            &incompatible_manifest,
            serde_json::to_vec(&incompatible).unwrap(),
        )
        .unwrap();
        assert!(
            assemble_generation_from(
                &daemon,
                &web,
                &root.join("incompatible"),
                &[incompatible_manifest]
            )
            .is_err()
        );
        let invalid_version_manifest = plugin_source.join("invalid-version.json");
        let mut invalid_version = bundled.clone();
        invalid_version.id = "invalid-version.wasm".into();
        invalid_version.version = "not-semver".into();
        invalid_version.payload = PathBuf::from("example.wasm");
        fs::write(
            &invalid_version_manifest,
            serde_json::to_vec(&invalid_version).unwrap(),
        )
        .unwrap();
        assert!(
            assemble_generation_from(
                &daemon,
                &web,
                &root.join("invalid-version"),
                &[invalid_version_manifest]
            )
            .is_err()
        );
        assert!(
            assemble_generation_from(
                &daemon,
                &web,
                &root.join("escaping-output"),
                &[escaping_manifest],
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn signed_generation_rejects_an_untrusted_signer() {
        let root = temp_dir("untrusted");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("payload"), b"payload").unwrap();
        build(&root, &key()).unwrap();
        let other = SigningKey::from_bytes(&[8; 32]);
        assert!(verify_generation(&root, &other.verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn artifact_verification_is_read_only_and_detects_tampering() {
        let root = temp_dir("verify-artifact");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("payload"), b"payload").unwrap();
        let id = build(&root, &key()).unwrap();
        assert_eq!(verify_artifact(&root, &key().verifying_key()).unwrap(), id);
        fs::write(root.join("payload"), b"tampered").unwrap();
        assert!(verify_artifact(&root, &key().verifying_key()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn payload_collection_rejects_symlinks_when_supported() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let root = temp_dir("symlink");
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("payload"), b"payload").unwrap();
            symlink(root.join("payload"), root.join("link")).unwrap();
            assert!(payload_hashes(&root).is_err());
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn install_and_activation_refuse_a_signed_foreign_platform_generation() {
        let source = temp_dir("foreign-source");
        let install_root = temp_dir("foreign-install");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        let id = build(&source, &key()).unwrap();
        rewrite_manifest(&source, &key(), |generation| {
            generation.unsigned.target_os = "unsupported-test-os".into();
        });
        assert!(install_generation(&install_root, &source, &key().verifying_key()).is_err());
        assert!(!install_root.join(id.to_string()).exists());
        assert!(!install_root.join(format!(".{id}.installing")).exists());
        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[cfg(unix)]
    #[test]
    fn installation_refuses_a_generation_root_writable_by_group_or_others() {
        use std::os::unix::fs::PermissionsExt;

        let source = temp_dir("unsafe-root-source");
        let install_root = temp_dir("unsafe-root-install");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&install_root).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        build(&source, &key()).unwrap();
        fs::set_permissions(&install_root, fs::Permissions::from_mode(0o777)).unwrap();

        assert!(install_generation(&install_root, &source, &key().verifying_key()).is_err());

        fs::set_permissions(&install_root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[cfg(unix)]
    #[test]
    fn installation_makes_payloads_and_generation_pointers_read_only() {
        use std::os::unix::fs::PermissionsExt;

        let source = temp_dir("readonly-source");
        let install_root = temp_dir("readonly-install");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("payload"), b"payload").unwrap();
        fs::write(source.join("nested/asset"), b"asset").unwrap();
        fs::set_permissions(source.join("payload"), fs::Permissions::from_mode(0o755)).unwrap();
        let id = build(&source, &key()).unwrap();
        install_generation(&install_root, &source, &key().verifying_key()).unwrap();

        let installed = install_root.join(id.to_string());
        for path in [
            installed.join("payload"),
            installed.join("nested/asset"),
            installed.join("generation.json"),
        ] {
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o222, 0);
        }
        assert_eq!(
            fs::metadata(installed.join("payload"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0o111
        );
        activate(&install_root, id).unwrap();
        for path in [
            install_root.join("current"),
            install_root.join("trusted-generation-public-key"),
        ] {
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        }

        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn activation_records_previous_generation_only_after_verification() {
        let first = temp_dir("activation-first");
        let second = temp_dir("activation-second");
        let install_root = temp_dir("activation-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key()).unwrap();
        let second_id = build(&second, &key()).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();
        activate(&install_root, second_id).unwrap();
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(second_id)
        );
        assert_eq!(
            read_pointer(&install_root, "previous").unwrap(),
            Some(first_id)
        );
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn activation_refuses_to_retain_a_tampered_current_generation() {
        let first = temp_dir("tampered-current-first");
        let second = temp_dir("tampered-current-second");
        let install_root = temp_dir("tampered-current-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key()).unwrap();
        let second_id = build(&second, &key()).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();

        let installed_payload = install_root.join(first_id.to_string()).join("daemon");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&installed_payload, fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::write(installed_payload, b"tampered").unwrap();
        assert!(activate(&install_root, second_id).is_err());
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(first_id)
        );
        assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);

        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_rolls_back_pointers_state_and_service_on_failed_health() {
        let first = temp_dir("transactional-first");
        let second = temp_dir("transactional-second");
        let install_root = temp_dir("transactional-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key()).unwrap();
        let second_id = build(&second, &key()).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();

        let mut hooks = TestActivationHooks {
            fail_health: true,
            ..Default::default()
        };
        assert!(activate_transactionally(&install_root, second_id, &mut hooks).is_err());
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(first_id)
        );
        assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
        assert_eq!(
            hooks.events,
            vec![
                format!("snapshot:Some({first_id})"),
                format!("migrate:{second_id}"),
                format!("restart:Some({second_id})"),
                format!("health:{second_id}"),
                "restore:managed-state".into(),
                format!("restart:Some({first_id})"),
            ]
        );
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_commits_only_after_a_healthy_restart() {
        let first = temp_dir("transactional-success-first");
        let second = temp_dir("transactional-success-second");
        let install_root = temp_dir("transactional-success-root");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("daemon"), b"first").unwrap();
        fs::write(second.join("daemon"), b"second").unwrap();
        let first_id = build(&first, &key()).unwrap();
        let second_id = build(&second, &key()).unwrap();
        install_generation(&install_root, &first, &key().verifying_key()).unwrap();
        install_generation(&install_root, &second, &key().verifying_key()).unwrap();
        activate(&install_root, first_id).unwrap();

        let mut hooks = TestActivationHooks::default();
        activate_transactionally(&install_root, second_id, &mut hooks).unwrap();
        assert_eq!(
            read_pointer(&install_root, "current").unwrap(),
            Some(second_id)
        );
        assert_eq!(
            read_pointer(&install_root, "previous").unwrap(),
            Some(first_id)
        );
        assert_eq!(
            hooks.events,
            vec![
                format!("snapshot:Some({first_id})"),
                format!("migrate:{second_id}"),
                format!("restart:Some({second_id})"),
                format!("health:{second_id}"),
                "commit:managed-state".into(),
            ]
        );
        fs::remove_dir_all(first).unwrap();
        fs::remove_dir_all(second).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_does_not_switch_pointers_when_migration_fails() {
        let source = temp_dir("transactional-migration-source");
        let install_root = temp_dir("transactional-migration-root");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        let id = build(&source, &key()).unwrap();
        install_generation(&install_root, &source, &key().verifying_key()).unwrap();

        let mut hooks = TestActivationHooks {
            fail_migrations: true,
            ..Default::default()
        };
        assert!(activate_transactionally(&install_root, id, &mut hooks).is_err());
        assert_eq!(read_pointer(&install_root, "current").unwrap(), None);
        assert_eq!(read_pointer(&install_root, "previous").unwrap(), None);
        assert_eq!(
            hooks.events,
            vec![
                "snapshot:None".into(),
                format!("migrate:{id}"),
                "restore:managed-state".into(),
                "restart:None".into(),
            ]
        );
        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[test]
    fn transactional_activation_restarts_the_existing_generation_when_snapshot_fails() {
        let source = temp_dir("transactional-snapshot-source");
        let install_root = temp_dir("transactional-snapshot-root");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("daemon"), b"payload").unwrap();
        let id = build(&source, &key()).unwrap();
        install_generation(&install_root, &source, &key().verifying_key()).unwrap();
        activate(&install_root, id).unwrap();

        let mut hooks = TestActivationHooks {
            fail_snapshot: true,
            ..Default::default()
        };
        assert!(activate_transactionally(&install_root, id, &mut hooks).is_err());
        assert_eq!(
            hooks.events,
            vec![
                format!("snapshot:Some({id})"),
                format!("restart:Some({id})")
            ]
        );
        assert_eq!(read_pointer(&install_root, "current").unwrap(), Some(id));

        fs::remove_dir_all(source).unwrap();
        remove_install_root(&install_root);
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_generation_pointers_are_rejected() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("pointer-symlink");
        fs::create_dir_all(&root).unwrap();
        symlink("missing", root.join("current")).unwrap();
        assert!(read_pointer(&root, "current").is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
