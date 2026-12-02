//! Narrow, service-manager-invoked generation deployment worker.
//!
//! `homekhelper-buildd` deliberately does not fetch URLs, compile arbitrary source, or execute
//! caller-provided commands. A job identifies one directory in a bounded inbox, or a fixed
//! root-owned candidate created by the isolated GitHub release preparer. The worker copies it into
//! root-owned staging, asks `corec` to hash-verify/install it, and optionally activates it.

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs,
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
};
use uuid::Uuid;

const JOB_FORMAT_VERSION: u32 = 1;
const ARTIFACT_DIRECTORY: &str = "generation";
const MAX_BUILD_JOB_BYTES: u64 = 16 * 1024;
const MAX_GENERATION_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_GENERATION_ARTIFACT_ENTRIES: usize = 4096;
const MAX_GENERATION_ARTIFACT_DEPTH: usize = 128;

#[derive(Parser)]
#[command(
    name = "homekhelper-buildd",
    about = "HomeKhelper generation deployment worker"
)]
struct Cli {
    /// Opaque UUID identifying the one job in the inbox to process.
    job_id: Option<Uuid>,
    /// Print a read-only assessment of the current host and exit.
    #[arg(long)]
    compatibility_check: bool,
    /// Emit the compatibility report as JSON.
    #[arg(long, requires = "compatibility_check")]
    json: bool,
    #[arg(long, default_value = default_inbox())]
    inbox: PathBuf,
    #[arg(long, default_value = default_generation_root())]
    generation_root: PathBuf,
    #[arg(long, default_value = default_corec())]
    corec: PathBuf,
    #[arg(long, default_value = default_state_directory())]
    state_subvolume: PathBuf,
    #[arg(long, default_value = default_result_directory())]
    result_directory: PathBuf,
    #[arg(long, default_value = default_managed_parent())]
    managed_parent: PathBuf,
    #[arg(long, default_value = "homekhelper-snapshots")]
    snapshot_dir: PathBuf,
    #[arg(long, default_value = default_service_name())]
    unit: String,
    #[arg(long, default_value = "http://127.0.0.1:9080/api/v1/health")]
    health_url: String,
    /// Root-pinned immutable plugin catalog URL, loaded from the root-owned client setup file.
    #[arg(long, env = "HOMEKHELPER_PLUGIN_BUILDER_CATALOG_URL")]
    plugin_catalog_url: Option<String>,
    /// Digest for the root-owned offline plugin catalog snapshot.
    #[arg(long, env = "HOMEKHELPER_PLUGIN_BUILDER_CATALOG_SHA256")]
    plugin_catalog_sha256: Option<String>,
}

#[cfg(target_os = "macos")]
const fn default_result_directory() -> &'static str {
    "/Library/Application Support/HomeKhelper/build-results"
}
#[cfg(not(target_os = "macos"))]
const fn default_result_directory() -> &'static str {
    "/var/lib/homekhelper-build-results"
}

#[cfg(target_os = "macos")]
const fn default_inbox() -> &'static str {
    "/Library/Application Support/HomeKhelper/state/build-inbox"
}
#[cfg(not(target_os = "macos"))]
const fn default_inbox() -> &'static str {
    "/var/lib/homekhelper/build-inbox"
}

#[cfg(target_os = "macos")]
const fn default_generation_root() -> &'static str {
    "/Library/Application Support/HomeKhelper/generations"
}
#[cfg(not(target_os = "macos"))]
const fn default_generation_root() -> &'static str {
    "/var/lib/homekhelper-generations"
}

#[cfg(target_os = "macos")]
const fn default_corec() -> &'static str {
    "/usr/local/libexec/corec"
}
#[cfg(not(target_os = "macos"))]
const fn default_corec() -> &'static str {
    "/usr/bin/corec"
}

#[cfg(target_os = "macos")]
const fn default_state_directory() -> &'static str {
    "/Library/Application Support/HomeKhelper/state"
}
#[cfg(not(target_os = "macos"))]
const fn default_state_directory() -> &'static str {
    "/var/lib/homekhelper"
}

#[cfg(target_os = "macos")]
const fn default_managed_parent() -> &'static str {
    "/Library/Application Support"
}
#[cfg(not(target_os = "macos"))]
const fn default_managed_parent() -> &'static str {
    "/var/lib"
}

#[cfg(target_os = "macos")]
const fn default_service_name() -> &'static str {
    "org.homekhelper.daemon"
}
#[cfg(not(target_os = "macos"))]
const fn default_service_name() -> &'static str {
    "homekhelperd.service"
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildJob {
    format_version: u32,
    /// Activation is an explicit administrator choice; installation alone leaves `current`
    /// untouched.
    activate: bool,
    /// Root-pinned GitHub release requested by the administrator. The candidate itself is
    /// staged in the private job inbox and independently verified by corec before install.
    #[serde(default)]
    core_release_tag: Option<String>,
    #[serde(default)]
    core_release_prepared: bool,
    #[serde(default)]
    plugin_id: Option<String>,
    #[serde(default)]
    version_requirement: Option<String>,
    #[serde(default)]
    plugin_operation: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    generation_id: Option<Uuid>,
    /// Daemon-owned retry pinning metadata carried with the authorized install job.
    #[serde(default)]
    builder_base_generation_id: Option<Uuid>,
    #[serde(default)]
    builder_base_generation_pinned: bool,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct GenerationIdentity {
    id: Uuid,
}

#[derive(Serialize)]
struct CompatibilityReport {
    compatible: bool,
    checks: Vec<CompatibilityCheck>,
}

#[derive(Serialize)]
struct CompatibilityCheck {
    category: &'static str,
    name: &'static str,
    status: &'static str,
    detail: String,
    required: bool,
}

fn compatibility_report() -> CompatibilityReport {
    let mut checks = Vec::new();
    let operating_system = read_os_release("PRETTY_NAME").unwrap_or_else(|| "unknown".into());
    let is_linux = cfg!(target_os = "linux");
    add_check(
        &mut checks,
        "software",
        "Operating system",
        if is_linux { "ok" } else { "fail" },
        format!(
            "{operating_system}; a Linux system with the required host configuration is needed"
        ),
        true,
    );

    let architecture = std::env::consts::ARCH;
    let supported_architecture = matches!(architecture, "x86_64" | "aarch64");
    add_check(
        &mut checks,
        "hardware",
        "CPU architecture",
        if supported_architecture { "ok" } else { "fail" },
        format!("{architecture}; supported release targets are x86_64 and aarch64"),
        true,
    );

    let filesystem = command_output(
        "findmnt",
        &["--noheadings", "--output", "FSTYPE", "--target", "/var/lib"],
    )
    .unwrap_or_else(|| "unavailable".into());
    let filesystem = filesystem.trim().to_owned();
    add_check(
        &mut checks,
        "software",
        "Managed-state filesystem",
        if filesystem == "btrfs" { "ok" } else { "fail" },
        format!(
            "/var/lib is on {}; HomeKhelper requires Btrfs here",
            if filesystem.is_empty() {
                "unknown"
            } else {
                &filesystem
            }
        ),
        true,
    );

    let systemd = command_output("systemctl", &["--version"]).is_some();
    add_check(
        &mut checks,
        "software",
        "Service manager",
        if systemd { "ok" } else { "fail" },
        if systemd {
            "systemd is available".into()
        } else {
            "systemctl was not found or systemd is unavailable".into()
        },
        true,
    );

    let openssl3 = command_output("ldconfig", &["-p"])
        .is_some_and(|output| output.contains("libssl.so.3"))
        || [
            "/usr/lib/x86_64-linux-gnu/libssl.so.3",
            "/usr/lib/aarch64-linux-gnu/libssl.so.3",
            "/usr/lib64/libssl.so.3",
        ]
        .iter()
        .any(|path| Path::new(path).exists());
    add_check(
        &mut checks,
        "software",
        "OpenSSL runtime",
        if openssl3 { "ok" } else { "fail" },
        if openssl3 {
            "OpenSSL 3 runtime library found".into()
        } else {
            "libssl.so.3 is required by the Linux release binaries".into()
        },
        true,
    );

    let cpu_count = std::thread::available_parallelism().map(usize::from).ok();
    add_check(
        &mut checks,
        "hardware",
        "Available CPU threads",
        "info",
        cpu_count.map_or_else(
            || "could not determine CPU count".into(),
            |count| format!("{count} available"),
        ),
        false,
    );
    let memory = read_meminfo_bytes("MemTotal");
    add_check(
        &mut checks,
        "hardware",
        "Physical memory",
        "info",
        memory.map_or_else(
            || "could not determine memory".into(),
            format_bytes,
        ),
        false,
    );
    let free_bytes = command_output("df", &["-Pk", "/var/lib"])
        .and_then(|output| output.lines().nth(1).map(str::to_owned))
        .and_then(|line| line.split_whitespace().nth(3)?.parse::<u64>().ok())
        .map(|kib| kib.saturating_mul(1024));
    add_check(
        &mut checks,
        "hardware",
        "Free space for managed state",
        "info",
        free_bytes.map_or_else(
            || "could not determine free space".into(),
            |bytes| format!("{} available on /var/lib", format_bytes(bytes)),
        ),
        false,
    );

    let compatible = checks
        .iter()
        .all(|check| !check.required || check.status == "ok");
    CompatibilityReport { compatible, checks }
}

fn add_check(
    checks: &mut Vec<CompatibilityCheck>,
    category: &'static str,
    name: &'static str,
    status: &'static str,
    detail: String,
    required: bool,
) {
    checks.push(CompatibilityCheck {
        category,
        name,
        status,
        detail,
        required,
    });
}

fn command_output(program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program).args(arguments).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

fn read_os_release(key: &str) -> Option<String> {
    let contents = fs::read_to_string("/etc/os-release").ok()?;
    contents.lines().find_map(|line| {
        let value = line.strip_prefix(key)?.strip_prefix('=')?;
        Some(value.trim_matches('"').to_owned())
    })
}

fn read_meminfo_bytes(key: &str) -> Option<u64> {
    let contents = fs::read_to_string("/proc/meminfo").ok()?;
    let kib = contents.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.split_whitespace().next()?.parse::<u64>().ok())?
    })?;
    Some(kib.saturating_mul(1024))
}

fn format_bytes(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    format!("{:.1} GiB", bytes as f64 / GIB as f64)
}

fn print_compatibility_report(report: &CompatibilityReport) {
    println!(
        "HomeKhelper host compatibility: {}",
        if report.compatible {
            "compatible"
        } else {
            "not compatible"
        }
    );
    for check in &report.checks {
        println!(
            "[{:<4}] {:<13} {:<27} {}",
            check.status, check.category, check.name, check.detail
        );
    }
    println!("Hardware figures are informational; no storage devices are modified or tested.");
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.compatibility_check {
        let report = compatibility_report();
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print_compatibility_report(&report);
        }
        if !report.compatible {
            std::process::exit(1);
        }
        return Ok(());
    }
    let job_id = cli
        .job_id
        .context("a job UUID is required unless --compatibility-check is used")?;
    require_root()?;
    validate_cli_paths(&cli)?;
    validate_result_directory(&cli.result_directory)?;
    // The daemon lock prevents concurrent starts in one process. This root-owned file lock also
    // serializes separate buildd units and survives a daemon restart during activation.
    let _generation_lock = acquire_generation_lock(&cli.generation_root)?;
    match process_job(&cli, job_id) {
        Ok(generation_id) => {
            publish_result(
                &cli.result_directory,
                job_id,
                "completed",
                Some(generation_id),
            )?;
            println!("processed generation {generation_id}");
            Ok(())
        }
        Err(error) => {
            publish_result(&cli.result_directory, job_id, "failed", None)
                .context("publish restart-safe failed deployment receipt")?;
            Err(error)
        }
    }
}

fn acquire_generation_lock(generation_root: &Path) -> Result<fs::File> {
    let root_metadata = fs::symlink_metadata(generation_root)
        .context("inspect generation root before taking deployment lock")?;
    // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
    let effective_uid = unsafe { libc::geteuid() };
    if !root_metadata.is_dir()
        || root_metadata.file_type().is_symlink()
        || root_metadata.uid() != effective_uid
        || root_metadata.mode() & 0o022 != 0
    {
        bail!("generation root is not a secure directory owned by the build worker")
    }

    let lock_path = generation_root.join(".homekhelper-build.lock");
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .context("open generation deployment lock")?;
    let metadata = lock
        .metadata()
        .context("inspect generation deployment lock")?;
    if !metadata.is_file() || metadata.uid() != effective_uid || metadata.mode() & 0o077 != 0 {
        bail!("generation deployment lock is not a private regular file")
    }
    // SAFETY: `lock` owns a valid file descriptor and remains alive for the complete deployment;
    // flock does not retain the descriptor after it is closed.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock generation deployment");
    }
    Ok(lock)
}

fn process_job(cli: &Cli, job_id: Uuid) -> Result<Uuid> {
    let job = read_job(&cli.inbox, job_id)?;
    let prepared_release = job.core_release_prepared.then(|| {
        PathBuf::from("/var/lib/homekhelper-privileged/core-release-prepared")
            .join(job_id.to_string())
            .join(ARTIFACT_DIRECTORY)
    });
    let source = prepared_release
        .clone()
        .unwrap_or_else(|| cli.inbox.join(job_id.to_string()).join(ARTIFACT_DIRECTORY));
    let staging_parent = cli.generation_root.join(".buildd-staging");
    let staging = staging_parent.join(job_id.to_string());
    fs::create_dir_all(&staging_parent).context("create build staging parent")?;
    prepare_job_staging(&staging)?;
    let result = (|| {
        copy_tree_without_links(&source, &staging)?;
        harden_tree(&staging)?;
        let generation_id = generation_id(&staging)?;
        if job
            .generation_id
            .is_some_and(|expected| expected != generation_id)
        {
            bail!("build job generation ID does not match its artifact")
        }

        run_corec(cli, [OsStr::new("verify"), staging.as_os_str()])?;
        match job.plugin_operation.as_deref() {
            Some("install" | "update") => {
                let catalog_url = cli
                    .plugin_catalog_url
                    .as_deref()
                    .context("root-pinned plugin catalog URL is not configured")?;
                let catalog_sha256 = cli
                    .plugin_catalog_sha256
                    .as_deref()
                    .context("root-pinned plugin catalog digest is not configured")?;
                let base_generation_id = job
                    .builder_base_generation_id
                    .context("plugin install job has no pinned base generation")?
                    .to_string();
                run_corec(
                    cli,
                    [
                        OsStr::new("verify-plugin-releases"),
                        staging.as_os_str(),
                        OsStr::new("--catalog-snapshot"),
                        OsStr::new("/etc/homekhelper/builder-catalog.snapshot.json"),
                        OsStr::new("--catalog-url"),
                        OsStr::new(catalog_url),
                        OsStr::new("--catalog-sha256"),
                        OsStr::new(catalog_sha256),
                        OsStr::new("--base-generation-root"),
                        cli.generation_root.as_os_str(),
                        OsStr::new("--base-generation-id"),
                        OsStr::new(&base_generation_id),
                    ],
                )?;
            }
            Some("remove") => {
                let plugin_id = job
                    .plugin_id
                    .as_deref()
                    .context("removal job has no plugin ID")?;
                let base_generation_id = job
                    .builder_base_generation_id
                    .context("plugin removal job has no pinned base generation")?
                    .to_string();
                run_corec(
                    cli,
                    [
                        OsStr::new("verify-plugin-removal"),
                        staging.as_os_str(),
                        OsStr::new("--root"),
                        cli.generation_root.as_os_str(),
                        OsStr::new("--plugin-id"),
                        OsStr::new(plugin_id),
                        OsStr::new("--base-generation-id"),
                        OsStr::new(&base_generation_id),
                    ],
                )?;
            }
            None => run_corec(
                cli,
                [
                    OsStr::new("verify-core-release"),
                    staging.as_os_str(),
                    OsStr::new("--root"),
                    cli.generation_root.as_os_str(),
                    OsStr::new("--snapshot"),
                    OsStr::new("/etc/homekhelper/core-release.snapshot.json"),
                ],
            )?,
            Some(_) => bail!("unsupported generation job operation"),
        }
        run_corec(
            cli,
            [
                OsStr::new("install"),
                staging.as_os_str(),
                OsStr::new("--root"),
                cli.generation_root.as_os_str(),
            ],
        )?;
        if job.activate {
            activate_generation(cli, generation_id)?;
        }
        Ok(generation_id)
    })();
    let cleanup = remove_job_staging(&staging);
    let release_cleanup = if result.is_ok() {
        if let Some(candidate) = prepared_release.as_deref() {
            remove_prepared_release_candidate(candidate)
        } else {
            Ok(())
        }
    } else {
        Ok(())
    };
    match (result, cleanup, release_cleanup) {
        (Ok(generation_id), Ok(()), Ok(())) => Ok(generation_id),
        (Err(error), Ok(()), Ok(())) => Err(error),
        (Ok(_), Err(error), _) => Err(error).context("remove completed job staging directory"),
        (Ok(_), Ok(()), Err(error)) => {
            Err(error).context("remove completed root-pinned core release candidate")
        }
        (Err(error), Err(cleanup_error), _) => Err(error).context(format!(
            "job failed and staging cleanup also failed: {cleanup_error:#}"
        )),
        (Err(error), Ok(()), Err(cleanup_error)) => Err(error).context(format!(
            "job failed and core release candidate cleanup also failed: {cleanup_error:#}"
        )),
    }
}

fn remove_prepared_release_candidate(candidate: &Path) -> Result<()> {
    let expected_root = Path::new("/var/lib/homekhelper-privileged/core-release-prepared");
    let job_directory = candidate
        .parent()
        .context("prepared release candidate has no job directory")?;
    let parent = job_directory
        .parent()
        .context("prepared release job has no parent")?;
    if parent != expected_root {
        bail!("prepared release candidate is outside its fixed root-owned directory")
    }
    for path in [parent, job_directory, candidate] {
        let metadata =
            fs::symlink_metadata(path).context("inspect prepared release cleanup path")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() || metadata.uid() != 0 {
            bail!("prepared release cleanup path is not a root-owned real directory")
        }
    }
    fs::remove_dir_all(job_directory).context("remove root-owned prepared release job")
}

/// Reuse the job's private staging name after an interrupted worker. A previous worker may have
/// been killed after creating only part of this directory; refusing it permanently would make
/// retrying that job impossible. The parent is protected by the generation-root ownership check,
/// and this helper never follows a staging symlink.
fn prepare_job_staging(staging: &Path) -> Result<()> {
    remove_job_staging(staging)
}

fn remove_job_staging(staging: &Path) -> Result<()> {
    match fs::symlink_metadata(staging) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("job staging path must not be a symbolic link")
        }
        Ok(metadata) if metadata.is_dir() => {
            fs::remove_dir_all(staging).context("remove stale per-job staging directory")
        }
        Ok(_) => bail!("job staging path must be a directory"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("inspect per-job staging path"),
    }
}

fn require_root() -> Result<()> {
    #[cfg(unix)]
    // SAFETY: `geteuid` has no pointer arguments or memory safety preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("homekhelper-buildd must run as root")
    }
    Ok(())
}

fn validate_cli_paths(cli: &Cli) -> Result<()> {
    for (name, path) in [
        ("inbox", &cli.inbox),
        ("generation root", &cli.generation_root),
        ("corec", &cli.corec),
        ("state subvolume", &cli.state_subvolume),
        ("result directory", &cli.result_directory),
        ("managed parent", &cli.managed_parent),
    ] {
        if !path.is_absolute() {
            bail!("{name} must be an absolute path")
        }
    }
    validate_service_name(&cli.unit)?;
    if cli.health_url != "http://127.0.0.1:9080/api/v1/health" {
        bail!("buildd health URL is fixed")
    }
    Ok(())
}

#[cfg(unix)]
fn validate_result_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path).context("inspect generation result directory")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("generation result directory must be a real directory")
    }
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.mode() & 0o005 != 0o005 {
        bail!(
            "generation result directory must be root-owned, readable by the daemon, and not group/world writable"
        )
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_result_directory(_: &Path) -> Result<()> {
    bail!("restart-safe generation receipts require a supported Unix filesystem")
}

#[derive(serde::Serialize)]
struct BuildResult {
    job_id: Uuid,
    state: &'static str,
    generation_id: Option<Uuid>,
    message: Option<&'static str>,
}

fn publish_result(
    directory: &Path,
    job_id: Uuid,
    state: &'static str,
    generation_id: Option<Uuid>,
) -> Result<()> {
    validate_result_directory(directory)?;
    let destination = directory.join(format!("{job_id}.json"));
    let temporary = directory.join(format!(".{job_id}.{}.tmp", Uuid::new_v4()));
    let result = BuildResult {
        job_id,
        state,
        generation_id,
        message: (state == "failed").then_some("Deployment failed; inspect the server journal."),
    };
    let bytes = serde_json::to_vec(&result)?;
    let publish = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        // Rename is atomic and replaces a leaf symlink itself; it never follows that link. The
        // UUID destination is derived only from this worker's validated job ID.
        fs::rename(&temporary, &destination).context("atomically publish job receipt")?;
        fs::File::open(directory)?.sync_all()?;
        Ok(())
    })();
    if publish.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    publish
}

#[cfg(target_os = "linux")]
fn validate_service_name(unit: &str) -> Result<()> {
    if unit != "homekhelperd.service" {
        bail!("buildd may activate only homekhelperd.service")
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn validate_service_name(unit: &str) -> Result<()> {
    if unit != "org.homekhelper.daemon" {
        bail!("buildd may activate only org.homekhelper.daemon")
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn validate_service_name(_: &str) -> Result<()> {
    bail!("generation deployment is unavailable on this platform")
}

#[cfg(target_os = "linux")]
fn activate_generation(cli: &Cli, generation_id: Uuid) -> Result<()> {
    run_corec(
        cli,
        activation_args(cli, generation_id, ActivationManager::Systemd),
    )
}

#[cfg(target_os = "macos")]
fn activate_generation(cli: &Cli, generation_id: Uuid) -> Result<()> {
    run_corec(
        cli,
        activation_args(cli, generation_id, ActivationManager::Launchd),
    )
}

#[derive(Clone, Copy)]
enum ActivationManager {
    #[cfg(any(target_os = "linux", test))]
    Systemd,
    #[cfg(any(target_os = "macos", test))]
    Launchd,
}

/// Build the fixed corec CLI invocation. Generation IDs are positional arguments in both
/// activation subcommands; keeping command construction shared makes Linux and macOS agree.
fn activation_args(
    cli: &Cli,
    generation_id: Uuid,
    manager: ActivationManager,
) -> Vec<std::ffi::OsString> {
    let mut args = vec![
        match manager {
            #[cfg(any(target_os = "linux", test))]
            ActivationManager::Systemd => "activate-systemd",
            #[cfg(any(target_os = "macos", test))]
            ActivationManager::Launchd => "activate-launchd",
        }
        .into(),
        generation_id.to_string().into(),
        "--root".into(),
        cli.generation_root.as_os_str().to_owned(),
    ];

    match manager {
        #[cfg(any(target_os = "linux", test))]
        ActivationManager::Systemd => args.extend([
            "--state-subvolume".into(),
            cli.state_subvolume.as_os_str().to_owned(),
            "--managed-parent".into(),
            cli.managed_parent.as_os_str().to_owned(),
            "--snapshot-dir".into(),
            cli.snapshot_dir.clone().into(),
            "--unit".into(),
            cli.unit.clone().into(),
            "--health-url".into(),
            cli.health_url.clone().into(),
        ]),
        #[cfg(any(target_os = "macos", test))]
        ActivationManager::Launchd => args.extend([
            "--state-db".into(),
            cli.state_subvolume.join("homekhelper.db").into_os_string(),
            "--state-directory".into(),
            cli.state_subvolume.as_os_str().to_owned(),
            "--label".into(),
            cli.unit.clone().into(),
            "--health-url".into(),
            cli.health_url.clone().into(),
        ]),
    }

    args
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn activate_generation(_: &Cli, _: Uuid) -> Result<()> {
    bail!("generation deployment is unavailable on this platform")
}

fn read_job(inbox: &Path, id: Uuid) -> Result<BuildJob> {
    let inbox_metadata = fs::symlink_metadata(inbox).context("inspect build job inbox")?;
    if !inbox_metadata.is_dir()
        || inbox_metadata.file_type().is_symlink()
        || inbox_metadata.mode() & 0o777 != 0o700
        || inbox_metadata.mode() & 0o7000 != 0
    {
        bail!("build job inbox must be a private real directory")
    }

    let path = inbox.join(format!("{id}.json"));
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
        .context("open build job without following links")?;
    let metadata = file.metadata().context("inspect opened build job")?;
    if !metadata.is_file()
        || metadata.uid() != inbox_metadata.uid()
        || metadata.mode() & 0o777 != 0o600
        || metadata.mode() & 0o7000 != 0
    {
        bail!("build job must be a private regular file owned by the inbox owner")
    }
    if metadata.len() > MAX_BUILD_JOB_BYTES {
        bail!("build job exceeds its size limit")
    }
    // Bound the read as well as checking the initial file size: the daemon owns the inbox and
    // could otherwise grow a job after the metadata check while this privileged worker reads it.
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_BUILD_JOB_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read bounded build job")?;
    if bytes.len() as u64 > MAX_BUILD_JOB_BYTES {
        bail!("build job exceeds its size limit")
    }
    let job: BuildJob = serde_json::from_slice(&bytes)?;
    if job.format_version != JOB_FORMAT_VERSION {
        bail!("unsupported build job format")
    }
    let plugin_operation_metadata_is_valid = match job.plugin_operation.as_deref() {
        Some("install" | "update") => job.plugin_id.is_some() && job.version_requirement.is_some(),
        Some("remove") => job.plugin_id.is_some() && job.version_requirement.is_none(),
        Some(_) => false,
        None => true,
    };
    if job.plugin_id.as_ref().is_some_and(|plugin_id| {
        plugin_id.is_empty()
            || plugin_id.len() > 128
            || !plugin_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    }) || job.version_requirement.as_ref().is_some_and(|requirement| {
        requirement.len() > 128 || semver::VersionReq::parse(requirement).is_err()
    }) || job
        .plugin_operation
        .as_deref()
        .is_some_and(|operation| !matches!(operation, "install" | "update" | "remove"))
        || !plugin_operation_metadata_is_valid
        || job.core_release_tag.as_ref().is_some_and(|tag| {
            let version = tag.strip_prefix('v').unwrap_or_default();
            tag.len() > 128 || version.contains('+') || semver::Version::parse(version).is_err()
        })
        || (job.core_release_prepared
            && (job.core_release_tag.is_none()
                || job.generation_id.is_none()
                || job.plugin_operation.is_some()))
        || (job.core_release_tag.is_some() != job.core_release_prepared)
        || job
            .message
            .as_ref()
            .is_some_and(|message| message.len() > 512)
        || job.state.as_deref().is_some_and(|state| {
            !matches!(
                state,
                "building" | "staging" | "staged" | "installing" | "failed" | "completed"
            )
        })
    {
        bail!("build job metadata is invalid")
    }
    let _validated_metadata = (
        &job.plugin_id,
        &job.version_requirement,
        &job.plugin_operation,
        &job.state,
        &job.generation_id,
        &job.builder_base_generation_id,
        &job.builder_base_generation_pinned,
        &job.message,
    );
    Ok(job)
}

fn generation_id(directory: &Path) -> Result<Uuid> {
    let manifest = directory.join("generation.json");
    let metadata = fs::symlink_metadata(&manifest).context("inspect generation manifest")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("generation manifest must be a regular file")
    }
    Ok(serde_json::from_slice::<GenerationIdentity>(&fs::read(manifest)?)?.id)
}

fn copy_tree_without_links(source: &Path, destination: &Path) -> Result<()> {
    copy_tree_with_limits(
        source,
        destination,
        ArtifactCopyLimits {
            max_bytes: MAX_GENERATION_ARTIFACT_BYTES,
            max_entries: MAX_GENERATION_ARTIFACT_ENTRIES,
            max_depth: MAX_GENERATION_ARTIFACT_DEPTH,
        },
    )
}

#[derive(Clone, Copy)]
struct ArtifactCopyLimits {
    max_bytes: u64,
    max_entries: usize,
    max_depth: usize,
}

#[derive(Default)]
struct ArtifactCopyBudget {
    bytes: u64,
    entries: usize,
}

fn copy_tree_with_limits(
    source: &Path,
    destination: &Path,
    limits: ArtifactCopyLimits,
) -> Result<()> {
    let metadata = fs::symlink_metadata(source).context("inspect generation artifact")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("generation artifact must be a real directory")
    }
    fs::create_dir(destination)?;
    let mut budget = ArtifactCopyBudget::default();
    copy_tree_contents(source, destination, 0, limits, &mut budget)
}

fn copy_tree_contents(
    source: &Path,
    destination: &Path,
    depth: usize,
    limits: ArtifactCopyLimits,
    budget: &mut ArtifactCopyBudget,
) -> Result<()> {
    if depth > limits.max_depth {
        bail!("generation artifact exceeds the directory-depth limit")
    }
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let input = entry.path();
        let output = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&input)?;
        budget.entries = budget
            .entries
            .checked_add(1)
            .context("generation artifact entry count overflow")?;
        if budget.entries > limits.max_entries {
            bail!("generation artifact exceeds the entry-count limit")
        }
        if metadata.file_type().is_symlink() {
            bail!("generation artifact may not contain symbolic links")
        }
        if metadata.is_dir() {
            fs::create_dir(&output)?;
            copy_tree_contents(&input, &output, depth + 1, limits, budget)?;
        } else if metadata.is_file() {
            let remaining = limits
                .max_bytes
                .checked_sub(budget.bytes)
                .context("generation artifact copy budget exceeded")?;
            if metadata.len() > remaining {
                bail!("generation artifact exceeds the total size limit")
            }
            let mut options = fs::OpenOptions::new();
            options
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
            let mut input_file = options
                .open(&input)
                .context("open generation file without following links")?;
            let opened_metadata = input_file.metadata()?;
            if !opened_metadata.is_file()
                || opened_metadata.len() > remaining
                || opened_metadata.len() != metadata.len()
            {
                bail!("generation file changed or is not a bounded regular file")
            }
            let mut output_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)
                .context("create staged generation file")?;
            let mut bounded_input = (&mut input_file).take(remaining.saturating_add(1));
            let copied = std::io::copy(&mut bounded_input, &mut output_file)
                .context("copy bounded generation file")?;
            if copied > remaining
                || copied != opened_metadata.len()
                || input_file.metadata()?.len() != copied
            {
                bail!("generation artifact changed or exceeds the total size limit")
            }
            budget.bytes = budget
                .bytes
                .checked_add(copied)
                .context("generation artifact size overflow")?;
        } else {
            bail!("generation artifact may contain only regular files and directories")
        }
    }
    Ok(())
}

fn harden_tree(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            harden_tree(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        } else {
            let executable = metadata.permissions().mode() & 0o111 != 0;
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }),
            )?;
        }
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn run_corec<I, S>(cli: &Cli, args: I) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let status = Command::new(&cli.corec)
        .args(args)
        .status()
        .context("run fixed corec operation")?;
    if !status.success() {
        bail!("corec rejected the generation")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::Component,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temporary_directory(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("homekhelper-buildd-{label}-{nonce}"))
    }

    #[test]
    fn corec_activation_arguments_use_positional_generation_id_on_linux_and_macos() {
        let id = Uuid::parse_str("8b9f9671-8a92-4b39-b3e2-76a2e8206c30").unwrap();
        let cli = Cli::try_parse_from([
            "homekhelper-buildd",
            "00000000-0000-4000-8000-000000000000",
            "--generation-root",
            "/opt/homekhelper/generations",
            "--state-subvolume",
            "/var/lib/homekhelper",
            "--managed-parent",
            "/var/lib",
            "--snapshot-dir",
            "homekhelper-snapshots",
            "--unit",
            "homekhelperd.service",
            "--health-url",
            "http://127.0.0.1:9080/api/v1/health",
        ])
        .unwrap();
        let strings = |manager| {
            activation_args(&cli, id, manager)
                .into_iter()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };

        let linux = strings(ActivationManager::Systemd);
        assert_eq!(linux[0], "activate-systemd");
        assert_eq!(linux[1], id.to_string());
        assert!(!linux.contains(&"--id".to_owned()));
        assert!(
            linux
                .windows(2)
                .any(|pair| pair == ["--state-subvolume", "/var/lib/homekhelper"])
        );
        assert!(
            linux
                .windows(2)
                .any(|pair| pair == ["--managed-parent", "/var/lib"])
        );

        let macos = strings(ActivationManager::Launchd);
        assert_eq!(macos[0], "activate-launchd");
        assert_eq!(macos[1], id.to_string());
        assert!(!macos.contains(&"--id".to_owned()));
        assert!(
            macos
                .windows(2)
                .any(|pair| pair == ["--state-db", "/var/lib/homekhelper/homekhelper.db"])
        );
        assert!(
            macos
                .windows(2)
                .any(|pair| pair == ["--state-directory", "/var/lib/homekhelper"])
        );
        assert!(
            macos
                .windows(2)
                .any(|pair| pair == ["--label", "homekhelperd.service"])
        );
    }

    #[cfg(unix)]
    #[test]
    fn generation_deployments_are_serialized_across_worker_processes() {
        use std::{process::Stdio, time::Duration};

        let root = temporary_directory("generation-lock");
        fs::create_dir_all(&root).unwrap();
        let first_lock = acquire_generation_lock(&root).unwrap();
        let marker = root.join("second-worker-acquired");
        let mut worker = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::generation_lock_child_process",
                "--nocapture",
            ])
            .env("HOMEKHELPER_GENERATION_LOCK_TEST_ROOT", &root)
            .env("HOMEKHELPER_GENERATION_LOCK_TEST_MARKER", &marker)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        std::thread::sleep(Duration::from_millis(100));
        assert!(worker.try_wait().unwrap().is_none());
        assert!(!marker.exists());
        drop(first_lock);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while worker.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if worker.try_wait().unwrap().is_none() {
            let _ = worker.kill();
            let _ = worker.wait();
            panic!("second build worker did not acquire the released lock");
        }
        assert!(worker.wait().unwrap().success());
        assert!(marker.is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn generation_lock_child_process() {
        let (Some(root), Some(marker)) = (
            std::env::var_os("HOMEKHELPER_GENERATION_LOCK_TEST_ROOT"),
            std::env::var_os("HOMEKHELPER_GENERATION_LOCK_TEST_MARKER"),
        ) else {
            return;
        };
        let _lock = acquire_generation_lock(Path::new(&root)).unwrap();
        fs::write(marker, b"acquired").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn generation_lock_refuses_symlink_files_and_roots() {
        use std::os::unix::fs::symlink;

        let root = temporary_directory("generation-lock-symlink");
        fs::create_dir_all(&root).unwrap();
        let target = root.join("target");
        fs::write(&target, "protected").unwrap();
        symlink(&target, root.join(".homekhelper-build.lock")).unwrap();
        assert!(acquire_generation_lock(&root).is_err());

        let linked_root = temporary_directory("generation-root-symlink");
        symlink(&root, &linked_root).unwrap();
        assert!(acquire_generation_lock(&linked_root).is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), "protected");
        fs::remove_file(linked_root).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn job_format_and_identity_are_strict() {
        let job: BuildJob =
            serde_json::from_str(r#"{"format_version":1,"activate":false}"#).unwrap();
        assert!(!job.activate);
        assert_eq!(job.builder_base_generation_id, None);
        assert!(!job.builder_base_generation_pinned);
        let pinned_generation = Uuid::new_v4();
        let pinned_job: BuildJob = serde_json::from_value(serde_json::json!({
            "format_version": 1,
            "activate": false,
            "builder_base_generation_id": pinned_generation,
            "builder_base_generation_pinned": true
        }))
        .unwrap();
        assert_eq!(
            pinned_job.builder_base_generation_id,
            Some(pinned_generation)
        );
        assert!(pinned_job.builder_base_generation_pinned);
        assert!(
            serde_json::from_str::<BuildJob>(r#"{"format_version":2,"activate":false}"#).is_ok()
        );
        assert!(
            serde_json::from_str::<BuildJob>(
                r#"{"format_version":1,"activate":false,"command":"bad"}"#
            )
            .is_err()
        );
        let removal_job: BuildJob = serde_json::from_str(
            r#"{"format_version":1,"activate":true,"plugin_id":"example.notify","plugin_operation":"remove"}"#,
        )
        .unwrap();
        assert_eq!(removal_job.plugin_operation.as_deref(), Some("remove"));
        let invalid_operation_inbox = temporary_directory("invalid-plugin-operation");
        fs::create_dir_all(&invalid_operation_inbox).unwrap();
        fs::set_permissions(&invalid_operation_inbox, fs::Permissions::from_mode(0o700)).unwrap();
        let invalid_operation_id = Uuid::new_v4();
        let invalid_operation_job =
            invalid_operation_inbox.join(format!("{invalid_operation_id}.json"));
        fs::write(
            &invalid_operation_job,
            r#"{"format_version":1,"activate":true,"plugin_operation":"shell"}"#,
        )
        .unwrap();
        fs::set_permissions(&invalid_operation_job, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_job(&invalid_operation_inbox, invalid_operation_id).is_err());
        fs::remove_dir_all(invalid_operation_inbox).unwrap();

        let inbox = temporary_directory("job-metadata");
        fs::create_dir_all(&inbox).unwrap();
        fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).unwrap();
        let id = Uuid::new_v4();
        let job_path = inbox.join(format!("{id}.json"));
        fs::write(
            &job_path,
            serde_json::to_vec(&serde_json::json!({
                "format_version": 1,
                "activate": true,
                "plugin_id": "example.notify",
                "version_requirement": "^1.2.0",
                "state": "staging",
                "generation_id": Uuid::new_v4(),
                "message": null
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&job_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_job(&inbox, id).unwrap().state.as_deref(),
            Some("staging")
        );
        fs::remove_dir_all(inbox).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn build_job_reader_rejects_symlinks_and_oversized_files_before_parsing() {
        use std::os::unix::fs::symlink;

        let inbox = temporary_directory("bounded-job");
        fs::create_dir_all(&inbox).unwrap();
        fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).unwrap();

        let linked_id = Uuid::new_v4();
        let outside = inbox.join("outside.json");
        fs::write(&outside, r#"{"format_version":1,"activate":false}"#).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&outside, inbox.join(format!("{linked_id}.json"))).unwrap();
        assert!(read_job(&inbox, linked_id).is_err());

        let oversized_id = Uuid::new_v4();
        fs::write(
            inbox.join(format!("{oversized_id}.json")),
            vec![b' '; MAX_BUILD_JOB_BYTES as usize + 1],
        )
        .unwrap();
        assert!(read_job(&inbox, oversized_id).is_err());
        fs::remove_dir_all(inbox).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn build_job_reader_requires_private_inbox_and_job_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let inbox = temporary_directory("private-job");
        fs::create_dir_all(&inbox).unwrap();
        let id = Uuid::new_v4();
        let job_path = inbox.join(format!("{id}.json"));
        fs::write(&job_path, r#"{"format_version":1,"activate":false}"#).unwrap();
        fs::set_permissions(&job_path, fs::Permissions::from_mode(0o600)).unwrap();

        // The daemon writes jobs beneath an exact 0700 inbox. A broader directory mode would let
        // other local accounts inject deployment requests into the root worker's input queue.
        assert!(read_job(&inbox, id).is_err());
        fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_job(&inbox, id).is_ok());

        fs::set_permissions(&job_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_job(&inbox, id).is_err());
        fs::remove_dir_all(inbox).unwrap();
    }

    #[test]
    fn artifact_name_is_fixed() {
        assert_eq!(ARTIFACT_DIRECTORY, "generation");
        assert!(
            Path::new(ARTIFACT_DIRECTORY)
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        );
    }

    #[test]
    fn staging_copies_regular_payloads_without_retaining_source_mutability() {
        let root = temporary_directory("copy");
        let source = root.join("source");
        let destination = root.join("destination");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("nested/payload.txt"), "before").unwrap();
        copy_tree_without_links(&source, &destination).unwrap();
        fs::write(source.join("nested/payload.txt"), "after").unwrap();
        assert_eq!(
            fs::read_to_string(destination.join("nested/payload.txt")).unwrap(),
            "before"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn staging_rejects_generation_artifacts_over_byte_entry_and_depth_limits() {
        let root = temporary_directory("copy-limits");
        let source = root.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("first"), b"123").unwrap();
        fs::write(source.join("second"), b"456").unwrap();
        let byte_error = copy_tree_with_limits(
            &source,
            &root.join("byte-limit"),
            ArtifactCopyLimits {
                max_bytes: 5,
                max_entries: 10,
                max_depth: 10,
            },
        )
        .unwrap_err();
        assert!(byte_error.to_string().contains("size limit"));

        let entry_error = copy_tree_with_limits(
            &source,
            &root.join("entry-limit"),
            ArtifactCopyLimits {
                max_bytes: 100,
                max_entries: 1,
                max_depth: 10,
            },
        )
        .unwrap_err();
        assert!(entry_error.to_string().contains("entry-count limit"));

        let deep_source = root.join("deep-source");
        fs::create_dir_all(deep_source.join("one/two")).unwrap();
        fs::write(deep_source.join("one/two/payload"), b"small").unwrap();
        let depth_error = copy_tree_with_limits(
            &deep_source,
            &root.join("depth-limit"),
            ArtifactCopyLimits {
                max_bytes: 100,
                max_entries: 10,
                max_depth: 1,
            },
        )
        .unwrap_err();
        assert!(depth_error.to_string().contains("directory-depth limit"));

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn staging_refuses_symbolic_links() {
        use std::os::unix::fs::symlink;
        let root = temporary_directory("symlink");
        let source = root.join("source");
        fs::create_dir_all(&source).unwrap();
        symlink("/etc/passwd", source.join("bad-link")).unwrap();
        assert!(copy_tree_without_links(&source, &root.join("destination")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_job_staging_is_recovered_without_following_symlinks() {
        use std::os::unix::fs::symlink;

        let root = temporary_directory("staging-recovery");
        let staging = root.join(Uuid::new_v4().to_string());
        fs::create_dir_all(staging.join("partial/nested")).unwrap();
        fs::write(staging.join("partial/nested/payload"), b"interrupted").unwrap();

        prepare_job_staging(&staging).unwrap();
        assert!(!staging.exists());
        let source = root.join("source");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("nested/payload"), b"fresh").unwrap();
        copy_tree_without_links(&source, &staging).unwrap();
        assert_eq!(fs::read(staging.join("nested/payload")).unwrap(), b"fresh");

        let protected = root.join("protected");
        fs::write(&protected, b"keep").unwrap();
        fs::remove_dir_all(&staging).unwrap();
        symlink(&protected, &staging).unwrap();
        assert!(prepare_job_staging(&staging).is_err());
        assert_eq!(fs::read(&protected).unwrap(), b"keep");

        fs::remove_file(staging).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn hardening_preserves_executable_payloads_while_removing_write_for_others() {
        use std::os::unix::fs::PermissionsExt;
        let root = temporary_directory("permissions");
        fs::create_dir_all(&root).unwrap();
        let executable = root.join("daemon");
        let regular = root.join("manifest.json");
        fs::write(&executable, "binary").unwrap();
        fs::write(&regular, "{}").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        harden_tree(&root).unwrap();
        assert_eq!(
            fs::metadata(&executable).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&regular).unwrap().permissions().mode() & 0o777,
            0o644
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn receipt_publication_replaces_a_symlink_without_following_its_target() {
        use std::os::unix::fs::symlink;

        // The production writer intentionally requires root-owned trust material. Root is
        // required here to exercise the same checks as the service-managed integration test.
        // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = temporary_directory("receipt-link");
        fs::create_dir_all(&root).unwrap();
        let protected = root.join("protected");
        fs::write(&protected, "unchanged").unwrap();
        let id = Uuid::new_v4();
        symlink(&protected, root.join(format!("{id}.json"))).unwrap();

        publish_result(&root, id, "failed", None).unwrap();
        assert_eq!(fs::read_to_string(&protected).unwrap(), "unchanged");
        assert!(
            !fs::symlink_metadata(root.join(format!("{id}.json")))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(fs::read_dir(&root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn receipt_contains_only_the_workers_job_and_is_published_durably() {
        // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = temporary_directory("receipt");
        fs::create_dir_all(&root).unwrap();
        let id = Uuid::new_v4();
        let generation_id = Uuid::new_v4();
        publish_result(&root, id, "completed", Some(generation_id)).unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join(format!("{id}.json"))).unwrap()).unwrap();
        assert_eq!(value["job_id"], id.to_string());
        assert_eq!(value["generation_id"], generation_id.to_string());
        assert_eq!(value["state"], "completed");
        let metadata = fs::metadata(root.join(format!("{id}.json"))).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(metadata.uid(), 0);
        assert_eq!(metadata.mode() & 0o777, 0o644);
        fs::remove_dir_all(root).unwrap();
    }
}
