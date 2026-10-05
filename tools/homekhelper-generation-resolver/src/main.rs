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

#[cfg(target_os = "macos")]
const COREC: &str = "/usr/local/libexec/corec";
#[cfg(not(target_os = "macos"))]
const COREC: &str = "/usr/bin/corec";

/// Every parent protects the entry below it: checking just a root-owned file
/// would allow an unprivileged owner of its parent to replace that file.
#[cfg(unix)]
fn protected_path(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        bail!("protected paths must be absolute without parent traversal")
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("inspect protected path {}", current.display()))?;
        #[cfg(target_os = "macos")]
        if metadata.file_type().is_symlink()
            && current == Path::new("/var")
            && fs::read_link(&current)? == Path::new("private/var")
            && metadata.uid() == 0
        {
            protected_path(Path::new("/private/var"))?;
            continue;
        }
        if metadata.file_type().is_symlink() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0
        {
            bail!(
                "protected path must be root-owned, non-writable by others and not a symbolic link: {}",
                current.display()
            )
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn protected_path(_: &Path) -> Result<()> {
    bail!("generation resolver is only implemented on Unix")
}

fn verify_selected_generation(root: &Path, generation: &Path) -> Result<()> {
    protected_path(generation)?;
    protected_generation_tree(generation)?;
    protected_path(&generation.join("bin/homekhelperd"))?;
    protected_path(&generation.join("generation.json"))?;
    let trust = root.join("trusted-generation-public-key");
    protected_path(&trust)?;
    protected_path(Path::new(COREC))?;
    let output = Command::new(COREC)
        .env_clear()
        .arg("verify")
        .arg(generation)
        .arg("--trusted-public-key")
        .arg(trust)
        .output()
        .context("verify selected signed generation with corec")?;
    if !output.status.success() {
        bail!("selected generation failed signature, payload or platform verification")
    }
    let verified_id: Uuid = std::str::from_utf8(&output.stdout)?
        .trim()
        .strip_prefix("verified ")
        .context("unexpected corec verification response")?
        .parse()
        .context("corec verification did not return a generation UUID")?;
    if generation.file_name() != Some(std::ffi::OsStr::new(&verified_id.to_string())) {
        bail!("verified manifest UUID differs from the selected generation directory")
    }
    Ok(())
}

#[cfg(unix)]
fn protected_generation_tree(directory: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || !(metadata.is_file() || metadata.is_dir())
        {
            bail!(
                "generation entries must be root-owned, non-writable by others and regular files/directories: {}",
                path.display()
            )
        }
        if metadata.is_dir() {
            protected_generation_tree(&path)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn protected_generation_tree(_: &Path) -> Result<()> {
    bail!("generation resolver is only implemented on Unix")
}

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
    protected_path(
        runtime_link
            .parent()
            .context("runtime link has no parent")?,
    )?;
    if root.exists() {
        protected_path(root)?;
    } else {
        protected_path(root.parent().context("generation root has no parent")?)?;
    }
    let target = match selected_generation(root)? {
        Some(generation) => {
            protected_path(&root.join("current"))?;
            verify_selected_generation(root, &generation)?;
            generation.join("bin/homekhelperd")
        }
        None => {
            protected_path(fallback)?;
            regular_file(fallback, "fallback daemon")?;
            return replace_link(runtime_link, fallback);
        }
    };
    replace_link(runtime_link, &target)
}

fn execute_runtime_daemon(runtime_link: &Path) -> Result<()> {
    protected_path(
        runtime_link
            .parent()
            .context("runtime link has no parent")?,
    )?;
    let metadata = fs::symlink_metadata(runtime_link)
        .with_context(|| format!("inspect runtime daemon link {}", runtime_link.display()))?;
    if !metadata.file_type().is_symlink() {
        bail!("runtime daemon path must be the root-resolved symbolic link")
    }
    protected_path(&fs::read_link(runtime_link)?)?;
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
        let selected = selected_generation(&root).unwrap().unwrap();
        replace_link(&link, &selected.join("bin/homekhelperd")).unwrap();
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
        assert!(selected_generation(&root).is_err());
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(runtime).unwrap();
        fs::remove_file(fallback).unwrap();
    }

    #[test]
    fn rejects_writable_ancestor_even_when_payload_is_read_only() {
        let root = temporary("writable-ancestor");
        fs::create_dir(&root).unwrap();
        let payload = root.join("daemon");
        fs::write(&payload, "daemon").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
            fs::set_permissions(&payload, fs::Permissions::from_mode(0o555)).unwrap();
        }
        assert!(protected_path(&payload).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_parent_traversal_and_relative_paths() {
        assert!(protected_path(Path::new("relative")).is_err());
        assert!(protected_path(Path::new("/usr/../usr/bin")).is_err());
    }
}
