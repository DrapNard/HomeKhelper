//! Narrow, service-manager-invoked generation deployment worker.
//!
//! `homekhelper-buildd` deliberately does not fetch URLs, compile arbitrary source, or execute
//! caller-provided commands. A job identifies one directory in a bounded inbox. The worker copies
//! it into a root-owned staging directory, asks `corec` to verify/install it, and optionally uses
//! corec's existing transactional platform activation path.

use anyhow::{Context, Result, bail};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use uuid::Uuid;

const JOB_FORMAT_VERSION: u32 = 1;
const ARTIFACT_DIRECTORY: &str = "generation";

#[derive(Parser)]
#[command(
    name = "homekhelper-buildd",
    about = "HomeKhelper signed generation deployment worker"
)]
struct Cli {
    /// Opaque UUID identifying the one job in the inbox to process.
    job_id: Uuid,
    #[arg(long, default_value = default_inbox())]
    inbox: PathBuf,
    #[arg(long, default_value = default_generation_root())]
    generation_root: PathBuf,
    #[arg(long, default_value = default_corec())]
    corec: PathBuf,
    #[arg(
        long,
        default_value = default_trusted_public_key()
    )]
    trusted_public_key: PathBuf,
    #[arg(long, default_value = default_state_directory())]
    state_subvolume: PathBuf,
    #[arg(long, default_value = default_managed_parent())]
    managed_parent: PathBuf,
    #[arg(long, default_value = "homekhelper-snapshots")]
    snapshot_dir: PathBuf,
    #[arg(long, default_value = default_service_name())]
    unit: String,
    #[arg(long, default_value = "http://127.0.0.1:9080/api/v1/health")]
    health_url: String,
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
const fn default_trusted_public_key() -> &'static str {
    "/Library/Application Support/HomeKhelper/generations/trusted-generation-public-key"
}
#[cfg(not(target_os = "macos"))]
const fn default_trusted_public_key() -> &'static str {
    "/var/lib/homekhelper-generations/trusted-generation-public-key"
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
}

#[derive(Serialize)]
struct BuildResult {
    job_id: Uuid,
    generation_id: Uuid,
    activated: bool,
}

#[derive(Deserialize)]
struct GenerationIdentity {
    id: Uuid,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    require_root()?;
    validate_cli_paths(&cli)?;
    let job = read_job(&cli.inbox, cli.job_id)?;
    let source = cli
        .inbox
        .join(cli.job_id.to_string())
        .join(ARTIFACT_DIRECTORY);
    let staging_parent = cli.generation_root.join(".buildd-staging");
    let staging = staging_parent.join(cli.job_id.to_string());
    if staging.exists() {
        bail!("build job staging directory already exists")
    }
    fs::create_dir_all(&staging_parent).context("create build staging parent")?;
    copy_tree_without_links(&source, &staging)?;
    harden_tree(&staging)?;
    let generation_id = generation_id(&staging)?;

    run_corec(
        &cli,
        [
            OsStr::new("verify"),
            staging.as_os_str(),
            OsStr::new("--trusted-public-key"),
            cli.trusted_public_key.as_os_str(),
        ],
    )?;
    run_corec(
        &cli,
        [
            OsStr::new("install"),
            staging.as_os_str(),
            OsStr::new("--root"),
            cli.generation_root.as_os_str(),
            OsStr::new("--trusted-public-key"),
            cli.trusted_public_key.as_os_str(),
        ],
    )?;
    if job.activate {
        activate_generation(&cli, generation_id)?;
    }
    fs::remove_dir_all(&staging).context("remove verified build staging directory")?;
    // A completion receipt is intentionally written beside the daemon-owned job, rather than in
    // the root-only generation store. It carries no authority: `corec` has already verified and
    // installed the artifact. This lets the unprivileged daemon display durable job state while
    // keeping installed generations inaccessible to it.
    write_result(
        &cli.inbox,
        BuildResult {
            job_id: cli.job_id,
            generation_id,
            activated: job.activate,
        },
    )?;
    println!("processed signed generation {generation_id}");
    Ok(())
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
        ("trusted public key", &cli.trusted_public_key),
        ("state subvolume", &cli.state_subvolume),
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
        [
            OsStr::new("activate-systemd"),
            OsStr::new("--id"),
            OsStr::new(&generation_id.to_string()),
            OsStr::new("--root"),
            cli.generation_root.as_os_str(),
            OsStr::new("--state-subvolume"),
            cli.state_subvolume.as_os_str(),
            OsStr::new("--managed-parent"),
            cli.managed_parent.as_os_str(),
            OsStr::new("--snapshot-dir"),
            OsStr::new(&cli.snapshot_dir),
            OsStr::new("--unit"),
            OsStr::new(&cli.unit),
            OsStr::new("--health-url"),
            OsStr::new(&cli.health_url),
        ],
    )
}

#[cfg(target_os = "macos")]
fn activate_generation(cli: &Cli, generation_id: Uuid) -> Result<()> {
    let state_db = cli.state_subvolume.join("homekhelper.db");
    run_corec(
        cli,
        [
            OsStr::new("activate-launchd"),
            OsStr::new("--id"),
            OsStr::new(&generation_id.to_string()),
            OsStr::new("--root"),
            cli.generation_root.as_os_str(),
            OsStr::new("--state-db"),
            state_db.as_os_str(),
            OsStr::new("--state-directory"),
            cli.state_subvolume.as_os_str(),
            OsStr::new("--label"),
            OsStr::new(&cli.unit),
            OsStr::new("--health-url"),
            OsStr::new(&cli.health_url),
        ],
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn activate_generation(_: &Cli, _: Uuid) -> Result<()> {
    bail!("generation deployment is unavailable on this platform")
}

fn read_job(inbox: &Path, id: Uuid) -> Result<BuildJob> {
    let path = inbox.join(format!("{id}.json"));
    let metadata = fs::symlink_metadata(&path).context("inspect build job")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        bail!("build job must be a regular file")
    }
    let job: BuildJob = serde_json::from_slice(&fs::read(path).context("read build job")?)?;
    if job.format_version != JOB_FORMAT_VERSION {
        bail!("unsupported build job format")
    }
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
    let metadata = fs::symlink_metadata(source).context("inspect generation artifact")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("generation artifact must be a real directory")
    }
    fs::create_dir(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let input = entry.path();
        let output = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&input)?;
        if metadata.file_type().is_symlink() {
            bail!("generation artifact may not contain symbolic links")
        }
        if metadata.is_dir() {
            copy_tree_without_links(&input, &output)?;
        } else if metadata.is_file() {
            fs::copy(&input, &output)?;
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

fn write_result(inbox: &Path, result: BuildResult) -> Result<()> {
    let directory = inbox.join("build-results");
    fs::create_dir_all(&directory)?;
    let path = directory.join(format!("{}.json", result.job_id));
    fs::write(path, serde_json::to_vec_pretty(&result)?)?;
    // The daemon created this inbox directory and needs to read the non-authoritative receipt.
    // Do not leave it at the systemd worker's root-only umask.
    fs::set_permissions(
        directory.join(format!("{}.json", result.job_id)),
        fs::Permissions::from_mode(0o644),
    )?;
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
    fn job_format_and_identity_are_strict() {
        let job: BuildJob =
            serde_json::from_str(r#"{"format_version":1,"activate":false}"#).unwrap();
        assert!(!job.activate);
        assert!(
            serde_json::from_str::<BuildJob>(r#"{"format_version":2,"activate":false}"#).is_ok()
        );
        assert!(
            serde_json::from_str::<BuildJob>(
                r#"{"format_version":1,"activate":false,"command":"bad"}"#
            )
            .is_err()
        );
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
}
