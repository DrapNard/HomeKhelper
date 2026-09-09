use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    process::Command,
};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub id: Uuid,
    pub name: String,
    pub readonly: bool,
    pub native_path: PathBuf,
}
#[derive(Clone, Debug, Serialize)]
pub struct SnapshotCapabilities {
    pub create: bool,
    pub delete: bool,
    pub clone: bool,
    pub rollback: bool,
}

#[async_trait]
pub trait SnapshotFs: Send + Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> SnapshotCapabilities;
    async fn verify_managed_path(&self, path: &Path) -> Result<()>;
    async fn create(&self, path: &Path, name: &str) -> Result<Snapshot>;
    async fn delete(&self, path: &Path, snapshot: &Snapshot) -> Result<()>;
}

fn safe_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 96
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("invalid snapshot name")
    }
    Ok(())
}
fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("execute {program}"))?;
    if !out.status.success() {
        bail!(
            "{program} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Linux Btrfs backend. Mutations are intentionally explicit and require the caller
/// to provide a managed subvolume; HomeKhelper never snapshots arbitrary paths.
pub struct BtrfsSnapshotFs {
    managed_root: PathBuf,
    snapshots_dir: PathBuf,
}
impl BtrfsSnapshotFs {
    pub fn new(
        managed_root: impl Into<PathBuf>,
        snapshots_dir: impl Into<PathBuf>,
    ) -> Result<Self> {
        let managed_root = std::fs::canonicalize(managed_root.into())?;
        let snapshots_dir = snapshots_dir.into();
        if snapshots_dir
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            bail!("Btrfs snapshot directory cannot contain parent traversal")
        }
        let snapshots_dir = if snapshots_dir.is_absolute() {
            snapshots_dir
        } else {
            managed_root.join(snapshots_dir)
        };
        if !snapshots_dir.starts_with(&managed_root) {
            bail!("Btrfs snapshot directory must be inside the managed root")
        }
        Ok(Self {
            managed_root,
            snapshots_dir,
        })
    }

    fn managed_snapshot_dir(&self) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.snapshots_dir)?;
        let snapshots = std::fs::canonicalize(&self.snapshots_dir)?;
        if !snapshots.starts_with(&self.managed_root) {
            bail!("Btrfs snapshot directory escaped the managed root")
        }
        Ok(snapshots)
    }
}
#[async_trait]
impl SnapshotFs for BtrfsSnapshotFs {
    fn name(&self) -> &'static str {
        "btrfs"
    }
    fn capabilities(&self) -> SnapshotCapabilities {
        SnapshotCapabilities {
            create: true,
            delete: true,
            // The shared trait currently exposes only creation and deletion. Do not advertise
            // clone/rollback until their Btrfs semantics and recovery guarantees are implemented.
            clone: false,
            rollback: false,
        }
    }
    async fn verify_managed_path(&self, path: &Path) -> Result<()> {
        let path = std::fs::canonicalize(path)?;
        if !path.starts_with(&self.managed_root) {
            bail!("snapshot path is outside HomeKhelper's managed root")
        }
        let path = path.to_str().context("non UTF-8 path")?;
        let out = run("btrfs", &["subvolume", "show", path])?;
        if !out.contains("Subvolume ID:") {
            bail!("path is not a Btrfs subvolume")
        }
        Ok(())
    }
    async fn create(&self, path: &Path, name: &str) -> Result<Snapshot> {
        safe_name(name)?;
        self.verify_managed_path(path).await?;
        let dest = self.managed_snapshot_dir()?.join(name);
        if dest.exists() {
            bail!("snapshot already exists")
        }
        run(
            "btrfs",
            &[
                "subvolume",
                "snapshot",
                "-r",
                path.to_str().context("path")?,
                dest.to_str().context("destination")?,
            ],
        )?;
        Ok(Snapshot {
            id: Uuid::new_v4(),
            name: name.into(),
            readonly: true,
            native_path: dest,
        })
    }
    async fn delete(&self, _: &Path, snapshot: &Snapshot) -> Result<()> {
        let root = self.managed_snapshot_dir()?;
        let target = std::fs::canonicalize(&snapshot.native_path)?;
        if !target.starts_with(root) {
            bail!("snapshot is outside managed snapshot directory")
        }
        run(
            "btrfs",
            &["subvolume", "delete", target.to_str().context("target")?],
        )?;
        Ok(())
    }
}

/// APFS backend uses `tmutil localsnapshot` for safe creation on the system volume.
/// Arbitrary APFS snapshot deletion/rollback is deliberately not claimed because public
/// command-line semantics differ from Btrfs and must not be faked by the common API.
pub struct ApfsSnapshotFs {
    managed_root: PathBuf,
}

impl ApfsSnapshotFs {
    pub fn new(managed_root: impl Into<PathBuf>) -> Result<Self> {
        Ok(Self {
            managed_root: std::fs::canonicalize(managed_root.into())?,
        })
    }

    fn canonical_managed_path(&self, path: &Path) -> Result<PathBuf> {
        let path = std::fs::canonicalize(path)?;
        if !path.starts_with(&self.managed_root) {
            bail!("snapshot path is outside HomeKhelper's managed root")
        }
        Ok(path)
    }
}

#[async_trait]
impl SnapshotFs for ApfsSnapshotFs {
    fn name(&self) -> &'static str {
        "apfs"
    }
    fn capabilities(&self) -> SnapshotCapabilities {
        SnapshotCapabilities {
            create: true,
            delete: false,
            clone: false,
            rollback: false,
        }
    }
    async fn verify_managed_path(&self, path: &Path) -> Result<()> {
        let path = self.canonical_managed_path(path)?;
        let p = path.to_str().context("path")?;
        let out = run("diskutil", &["info", p])?;
        if !out.to_ascii_lowercase().contains("apfs") {
            bail!("managed path is not on APFS")
        };
        Ok(())
    }
    async fn create(&self, path: &Path, name: &str) -> Result<Snapshot> {
        safe_name(name)?;
        self.verify_managed_path(path).await?;
        let out = run("tmutil", &["localsnapshot"])?;
        Ok(Snapshot {
            id: Uuid::new_v4(),
            name: if out.is_empty() { name.into() } else { out },
            readonly: true,
            native_path: self.canonical_managed_path(path)?,
        })
    }
    async fn delete(&self, _: &Path, _: &Snapshot) -> Result<()> {
        bail!("APFS deletion is not exposed by this backend yet")
    }
}

pub fn platform_default(
    managed_root: impl Into<PathBuf>,
    snapshot_dir: impl Into<PathBuf>,
) -> Option<Box<dyn SnapshotFs>> {
    #[cfg(target_os = "linux")]
    {
        BtrfsSnapshotFs::new(managed_root, snapshot_dir)
            .ok()
            .map(|snapshot_fs| Box::new(snapshot_fs) as Box<dyn SnapshotFs>)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = snapshot_dir;
        ApfsSnapshotFs::new(managed_root)
            .ok()
            .map(|snapshot_fs| Box::new(snapshot_fs) as Box<dyn SnapshotFs>)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = managed_root;
        let _ = snapshot_dir;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_names_reject_traversal_and_invalid_characters() {
        for name in ["", "../bad", "with/slash", "with space", "semi;colon"] {
            assert!(safe_name(name).is_err(), "{name:?} must be rejected");
        }
    }

    #[test]
    fn snapshot_names_allow_portable_identifiers() {
        for name in ["before-update", "generation_42", "v1.2.3"] {
            assert!(safe_name(name).is_ok(), "{name:?} must be allowed");
        }
    }

    #[test]
    fn apfs_does_not_advertise_unsupported_mutation_capabilities() {
        let root = std::env::temp_dir().join(format!("homekhelper-apfs-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let capabilities = ApfsSnapshotFs::new(&root).unwrap().capabilities();
        assert!(capabilities.create);
        assert!(!capabilities.delete && !capabilities.clone && !capabilities.rollback);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apfs_backend_confines_snapshot_paths_to_its_managed_root() {
        let root = std::env::temp_dir().join(format!("homekhelper-apfs-root-{}", Uuid::new_v4()));
        let managed = root.join("managed");
        let outside = root.join("outside");
        std::fs::create_dir_all(&managed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let backend = ApfsSnapshotFs::new(&managed).unwrap();
        assert!(backend.canonical_managed_path(&managed).is_ok());
        assert!(backend.canonical_managed_path(&outside).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn btrfs_does_not_advertise_unimplemented_clone_or_rollback() {
        let root = std::env::temp_dir().join(format!("homekhelper-btrfs-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let capabilities = BtrfsSnapshotFs::new(&root, "snapshots")
            .unwrap()
            .capabilities();
        assert!(capabilities.create && capabilities.delete);
        assert!(!capabilities.clone && !capabilities.rollback);
        std::fs::remove_dir_all(root).unwrap();
    }
}
