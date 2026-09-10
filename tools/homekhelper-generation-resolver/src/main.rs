//! Resolve the generation selected by `corec` into a systemd-safe runtime link.
//!
//! This program is deliberately small and is executed by systemd as root before the daemon
//! drops privileges. The daemon account cannot alter either the generation root or this link.

use anyhow::{Context, Result, bail};
use clap::Parser;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "homekhelper-generation-resolver")]
struct Cli {
    /// Root containing immutable installed generations and the `current` pointer.
    #[arg(long, default_value = "/var/lib/homekhelper-generations")]
    generation_root: PathBuf,
    /// Link atomically replaced with the selected daemon executable.
    #[arg(long, default_value = "/run/homekhelper/current-daemon")]
    runtime_link: PathBuf,
    /// OS-package daemon used only before the first signed generation is installed.
    #[arg(long, default_value = "/usr/bin/homekhelperd")]
    fallback_daemon: PathBuf,
    /// Execute the already root-resolved runtime daemon link. This is used by the unprivileged
    /// systemd `ExecStart` after the privileged default resolver invocation has succeeded.
    #[arg(long)]
    execute: bool,
}

fn regular_file(path: &Path, description: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect {description} {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("{description} must be a regular non-symbolic-link file")
    }
    Ok(())
}

fn selected_generation(root: &Path) -> Result<Option<PathBuf>> {
    let metadata = match fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect generation root"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("generation root must be a directory and not a symbolic link")
    }
    let pointer = root.join("current");
    let metadata = match fs::symlink_metadata(&pointer) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect current generation pointer"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("current generation pointer must be a regular non-symbolic-link file")
    }
    let id: Uuid = fs::read_to_string(&pointer)
        .context("read current generation pointer")?
        .trim()
        .parse()
        .context("current generation pointer is not a UUID")?;
    let generation = root.join(id.to_string());
    let metadata = fs::symlink_metadata(&generation)
        .with_context(|| format!("inspect selected generation {id}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("selected generation must be a directory and not a symbolic link")
    }
    regular_file(
        &generation.join("bin/homekhelperd"),
        "selected generation daemon",
    )?;
    Ok(Some(generation))
}

fn replace_link(runtime_link: &Path, target: &Path) -> Result<()> {
    let parent = runtime_link
        .parent()
        .context("runtime link has no parent directory")?;
    let metadata = fs::symlink_metadata(parent)
        .with_context(|| format!("inspect runtime directory {}", parent.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("runtime link parent must be a directory and not a symbolic link")
    }
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        runtime_link
            .file_name()
            .context("runtime link filename")?
            .to_string_lossy(),
        Uuid::new_v4()
    ));
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, &temporary).context("create temporary generation link")?;
    #[cfg(not(unix))]
    {
        let _ = target;
        bail!("generation resolver is only implemented on Unix")
    }
    if let Err(error) = fs::rename(&temporary, runtime_link) {
        let _ = fs::remove_file(&temporary);
        return Err(error).context("atomically install generation runtime link");
    }
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn resolve(root: &Path, runtime_link: &Path, fallback: &Path) -> Result<()> {
    let target = match selected_generation(root)? {
        Some(generation) => generation.join("bin/homekhelperd"),
        None => {
            regular_file(fallback, "fallback daemon")?;
            return replace_link(runtime_link, fallback);
        }
    };
    replace_link(runtime_link, &target)
}

fn execute_runtime_daemon(runtime_link: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(runtime_link)
        .with_context(|| format!("inspect runtime daemon link {}", runtime_link.display()))?;
    if !metadata.file_type().is_symlink() {
        bail!("runtime daemon path must be the root-resolved symbolic link")
    }
    let target = fs::metadata(runtime_link).context("inspect runtime daemon target")?;
    if !target.is_file() {
        bail!("runtime daemon target must be a regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(anyhow::Error::from(Command::new(runtime_link).exec())
            .context("execute resolved generation daemon"))
    }
    #[cfg(not(unix))]
    {
        bail!("generation resolver is only implemented on Unix")
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.execute {
        execute_runtime_daemon(&cli.runtime_link)
    } else {
        resolve(
            &cli.generation_root,
            &cli.runtime_link,
            &cli.fallback_daemon,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("homekhelper-generation-resolver-{label}-{nonce}"))
    }

    #[test]
    fn resolves_a_regular_current_pointer_without_exposing_pointer_paths() {
        let root = temporary("root");
        let runtime = temporary("runtime");
        let fallback = temporary("fallback");
        fs::create_dir_all(root.join("00000000-0000-0000-0000-000000000001/bin")).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        fs::write(root.join("current"), "00000000-0000-0000-0000-000000000001").unwrap();
        fs::write(
            root.join("00000000-0000-0000-0000-000000000001/bin/homekhelperd"),
            b"daemon",
        )
        .unwrap();
        fs::write(&fallback, b"fallback").unwrap();
        let link = runtime.join("current-daemon");
        resolve(&root, &link, &fallback).unwrap();
        assert_eq!(
            fs::read_link(link).unwrap(),
            root.join("00000000-0000-0000-0000-000000000001/bin/homekhelperd")
        );
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(runtime).unwrap();
        fs::remove_file(fallback).unwrap();
    }

    #[test]
    fn rejects_a_symbolic_current_pointer() {
        let root = temporary("symlink-root");
        let runtime = temporary("symlink-runtime");
        let fallback = temporary("symlink-fallback");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        fs::write(&fallback, b"fallback").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("elsewhere", root.join("current")).unwrap();
        assert!(resolve(&root, &runtime.join("current-daemon"), &fallback).is_err());
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(runtime).unwrap();
        fs::remove_file(fallback).unwrap();
    }
}
