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
    /// Restore a managed subvolume from a snapshot. Backends must return an error rather than
    /// claim this operation when their public platform API cannot provide safe semantics.
    async fn restore(&self, path: &Path, snapshot: &Snapshot) -> Result<()>;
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

fn require_readonly_property(value: &str) -> Result<()> {
    if value.trim() != "ro=true" {
        bail!("snapshot subvolume is not read-only")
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

    fn snapshot_path(&self, snapshot: &Snapshot) -> Result<PathBuf> {
        if !snapshot.readonly {
            bail!("snapshot is not marked read-only")
        }
        let root = self.managed_snapshot_dir()?;
        let target = std::fs::canonicalize(&snapshot.native_path)?;
        if !target.starts_with(root) || !target.is_dir() {
            bail!("snapshot is outside managed snapshot directory")
        }
        let target_string = target.to_str().context("snapshot path is not UTF-8")?;
        let subvolume = run("btrfs", &["subvolume", "show", target_string])?;
        if !subvolume.contains("Subvolume ID:") {
            bail!("snapshot path is not a Btrfs subvolume")
        }
        let readonly = run("btrfs", &["property", "get", "-ts", target_string, "ro"])?;
        require_readonly_property(&readonly)?;
        Ok(target)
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
            // A writable clone is staged beside the managed subvolume and atomically renamed
            // into place. APFS intentionally does not advertise this capability yet.
            clone: false,
            rollback: true,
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
        let target = self.snapshot_path(snapshot)?;
        run(
            "btrfs",
            &["subvolume", "delete", target.to_str().context("target")?],
        )?;
        Ok(())
    }

    async fn restore(&self, path: &Path, snapshot: &Snapshot) -> Result<()> {
        self.verify_managed_path(path).await?;
        let source = std::fs::canonicalize(path)?;
        let snapshot_path = self.snapshot_path(snapshot)?;
        let parent = source.parent().context("managed subvolume has no parent")?;
        let source_name = source
            .file_name()
            .context("managed subvolume has no name")?;
        let snapshot_root = self.managed_snapshot_dir()?;
        if source.starts_with(&snapshot_root) {
            bail!("cannot restore a snapshot storage subvolume")
        }
        let nonce = Uuid::new_v4();
        let staged = parent.join(format!(".homekhelper-restore-{nonce}"));
        let previous = parent.join(format!(".homekhelper-previous-{nonce}"));
        if staged.exists() || previous.exists() {
            bail!("generation restore staging collision")
        }
        let result = (|| -> Result<()> {
            run(
                "btrfs",
                &[
                    "subvolume",
                    "snapshot",
                    snapshot_path.to_str().context("snapshot path")?,
                    staged.to_str().context("restore staging path")?,
                ],
            )?;
            // `btrfs subvolume snapshot` is invoked by the privileged activation worker and
            // creates the new subvolume root as root. Preserve the managed subvolume's owner
            // and mode before atomically swapping it in, otherwise an unprivileged daemon can
            // lose access to its own state after rollback.
            run(
                "chown",
                &[
                    "--reference",
                    source.to_str().context("source path")?,
                    staged.to_str().context("restore staging path")?,
                ],
            )?;
            run(
                "chmod",
                &[
                    "--reference",
                    source.to_str().context("source path")?,
                    staged.to_str().context("restore staging path")?,
                ],
            )?;
            // Both renames are within the same Btrfs parent. If replacing the target fails,
            // restore the old name before returning so the active state remains usable.
            std::fs::rename(&source, &previous).context("stage previous managed subvolume")?;
            if let Err(error) = std::fs::rename(&staged, parent.join(source_name)) {
                let _ = std::fs::rename(&previous, &source);
                return Err(error).context("install restored managed subvolume");
            }
            run(
                "btrfs",
                &[
                    "subvolume",
                    "delete",
                    previous.to_str().context("previous subvolume path")?,
                ],
            )?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&staged);
        }
        result
    }
}

/// APFS backend deliberately exposes only path verification today.
///
/// `tmutil localsnapshot` creates a snapshot of the complete system volume. It neither scopes
/// the snapshot to a HomeKhelper-managed directory nor gives the caller a stable identifier that
/// can safely be tied to an application generation. Using it here would make the common API
/// claim managed-path semantics that APFS's public command-line interface does not provide.
/// Until an APFS API with those semantics is implemented, callers receive `Unsupported` rather
/// than an unrelated whole-volume snapshot.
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
            create: false,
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
        let _ = (path, name);
        bail!("APFS managed-path snapshots are unsupported by the public backend")
    }
    async fn delete(&self, _: &Path, _: &Snapshot) -> Result<()> {
        bail!("APFS deletion is not exposed by this backend yet")
    }

    async fn restore(&self, _: &Path, _: &Snapshot) -> Result<()> {
        bail!("APFS rollback is not exposed by this backend yet")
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
        assert!(
            !capabilities.create
                && !capabilities.delete
                && !capabilities.clone
                && !capabilities.rollback
        );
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
    fn btrfs_advertises_only_its_implemented_restore_capability() {
        let root = std::env::temp_dir().join(format!("homekhelper-btrfs-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let capabilities = BtrfsSnapshotFs::new(&root, "snapshots")
            .unwrap()
            .capabilities();
        assert!(capabilities.create && capabilities.delete);
        assert!(!capabilities.clone && capabilities.rollback);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn btrfs_refuses_snapshot_records_not_marked_read_only_before_touching_btrfs() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-btrfs-record-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let backend = BtrfsSnapshotFs::new(&root, "snapshots").unwrap();
        let forged = Snapshot {
            id: Uuid::new_v4(),
            name: "writable-copy".into(),
            readonly: false,
            native_path: root.join("snapshots/writable-copy"),
        };

        let error = backend.snapshot_path(&forged).unwrap_err();

        assert!(error.to_string().contains("not marked read-only"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn btrfs_rejects_a_writable_subvolume_even_when_the_snapshot_record_claims_read_only() {
        // A stale or forged serialized record can disagree with the on-disk Btrfs property.
        let actual_property = "ro=false\n";

        let error = require_readonly_property(actual_property).unwrap_err();

        assert!(error.to_string().contains("not read-only"));
    }
}
