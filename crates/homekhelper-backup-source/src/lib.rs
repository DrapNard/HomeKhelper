//! Shared backup source parsing and lease semantics.
//!
//! Existing unprefixed sources remain resolved by each provider beneath its managed data root,
//! and `files/<path>` remains resolved by the provider beneath its managed file-explorer root.
//! `volumes/<root>/<app>/<volume>` selects one private managed Btrfs volume and remains
//! crash-consistent. `shared-volumes/<root>/<stack>/<volume>` selects one stack-scoped shared
//! volume; shared sources are crash-consistent only and cannot request graceful stop of one
//! service while sibling services may still use the same volume.
//! `volumes-graceful-docker/...` and `volumes-graceful-podman/...` ask the privileged helper to
//! gracefully stop the exact workload, snapshot the volume, then restore its previous running
//! state before the provider reads it.
//! `snapshot-data/<path>` and `snapshot-files/<path>` are local-provider-only requests for a
//! fixed managed-state Btrfs snapshot. Other providers do not receive a tree snapshot manager and
//! therefore reject these requests rather than silently reading the live tree.
//!
//! Providers keep their existing stage, verify and publish flows. They must retain the source
//! volume and call [`PreparedBackupSource::finish`] on every path after a lease is acquired.
//! A successful provider operation is expected to mean its destination version was verified and
//! atomically published. If release fails after publication, `finish` reports the lease ID while
//! leaving the published backup intact so cleanup can be retried safely.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(unix)]
pub mod unix_helper;

/// Fail-fast guard for a provider's mutable version store. It prevents overlapping run, verify,
/// restore, and retention operations from observing or deleting partially published versions.
#[derive(Clone, Default)]
pub struct BackupOperationGate(Arc<AtomicBool>);

pub struct BackupOperationLease(Arc<AtomicBool>);

impl BackupOperationGate {
    pub fn enter(&self) -> Result<BackupOperationLease> {
        self.0
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| anyhow::anyhow!("another backup data operation is already running"))?;
        Ok(BackupOperationLease(Arc::clone(&self.0)))
    }
}

impl Drop for BackupOperationLease {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// One exact managed application volume selected for backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppVolumeSource {
    pub storage_root_id: String,
    /// Present for a Compose shared named volume; equal to `app_id`, which then names the stack.
    pub shared_scope: Option<String>,
    pub app_id: String,
    pub volume_id: String,
    /// Optional exact private-volume runtime whose stop signal is honored before snapshot
    /// creation. Shared volumes reject this mode because sibling services may still use them.
    /// The helper resumes a private workload only if it was running beforehand; it cannot prove
    /// app-level flushes.
    pub quiesce_runtime: Option<homekhelper_privileged::ContainerRuntime>,
}

/// One managed daemon-state tree that can be read from a Btrfs point-in-time snapshot.
/// The privileged helper resolves the fixed `homekhelper` state subvolume; callers never send
/// a host path across the helper protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedTreeRoot {
    Data,
    Files,
}

/// Parsed common backup source syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupSource {
    /// A relative path beneath the managed application data root.
    Data { relative: PathBuf },
    /// A relative path beneath the managed file-explorer root.
    Files { relative: PathBuf },
    /// A request for a point-in-time copy of managed data. Available only to the local provider
    /// on Linux installs where the privileged helper confirms the managed state tree is Btrfs.
    SnapshotData { relative: PathBuf },
    /// A request for a point-in-time copy of managed file-explorer data, with the same limits.
    SnapshotFiles { relative: PathBuf },
    /// One registered managed application volume, requiring a privileged snapshot lease.
    AppVolume(AppVolumeSource),
}

/// Privileged read-only snapshot access. The returned path is valid only until release succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSnapshotLease {
    pub lease_id: String,
    pub read_only_path: PathBuf,
}

/// Exact target for direct restoration of an app-managed volume. The helper resolves the
/// filesystem location from its registered storage-root table.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AppVolumeRestoreTarget {
    pub runtime: homekhelper_privileged::ContainerRuntime,
    pub storage_root_id: String,
    pub container: String,
    pub volume: String,
    /// Compose project identity for a shared named volume. When set, `container` is the same
    /// stack ID and all consumers are coordinated by the privileged helper.
    pub shared_scope: Option<String>,
}

/// Path-free status returned for an interrupted direct volume restore.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AppVolumeRestoreStatus {
    pub restore_id: String,
    pub target: AppVolumeRestoreTarget,
    pub state: String,
    pub consumers: Vec<AppVolumeRestoreConsumerStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AppVolumeRestoreConsumerStatus {
    pub runtime: homekhelper_privileged::ContainerRuntime,
    pub container_id: String,
    pub container_name: String,
    pub was_running: bool,
    pub state: String,
}

/// Writable helper-owned staging area for one verified backup restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppVolumeRestoreLease {
    pub restore_id: String,
    pub staging_path: PathBuf,
}

/// Backend contract implemented by the daemon's privileged-helper adapter.
#[async_trait]
pub trait AppVolumeSnapshotManager: Send + Sync {
    async fn create(&self, source: &AppVolumeSource) -> Result<BackupSnapshotLease>;
    /// Release is idempotent. The helper must derive the snapshot path from its root-owned lease
    /// registry and accept no path from the caller.
    async fn release(&self, lease_id: &str) -> Result<()>;
}

/// Backend contract for snapshots of the daemon's fixed data/files state trees.
#[async_trait]
pub trait ManagedTreeSnapshotManager: Send + Sync {
    async fn create(&self, root: ManagedTreeRoot) -> Result<BackupSnapshotLease>;
    async fn release(&self, lease_id: &str) -> Result<()>;
}

/// Privileged transaction lifecycle for restoring one app volume. The helper binds the lease
/// identifier to the exact target and never accepts an arbitrary filesystem path.
#[async_trait]
pub trait AppVolumeRestoreManager: Send + Sync {
    async fn prepare(&self, target: &AppVolumeRestoreTarget) -> Result<AppVolumeRestoreLease>;
    async fn commit(
        &self,
        target: &AppVolumeRestoreTarget,
        restore_id: &str,
        job_id: &str,
        version: &str,
        confirmation: &str,
    ) -> Result<()>;
    async fn finalize(&self, target: &AppVolumeRestoreTarget, restore_id: &str) -> Result<()>;
    async fn abort(&self, target: &AppVolumeRestoreTarget, restore_id: &str) -> Result<()>;
    async fn resume(&self, target: &AppVolumeRestoreTarget, restore_id: &str) -> Result<()>;
    async fn list_pending(&self) -> Result<Vec<AppVolumeRestoreStatus>>;
}

/// An ordinary path or a leased snapshot path prepared for a provider operation.
pub struct PreparedBackupSource {
    source: BackupSource,
    path: PathBuf,
    lease: Option<BackupSnapshotLease>,
    manager: Option<std::sync::Arc<dyn AppVolumeSnapshotManager>>,
    tree_manager: Option<std::sync::Arc<dyn ManagedTreeSnapshotManager>>,
}

impl PreparedBackupSource {
    /// The parsed source. Providers must continue to use their established path-boundary and
    /// symlink checks for ordinary `Data` and `Files`; `path()` is authoritative for snapshot
    /// leases.
    pub fn source(&self) -> &BackupSource {
        &self.source
    }

    /// A joined ordinary path for compatibility or the helper-returned selected snapshot root.
    /// Ordinary Data/Files providers must not treat this as a replacement for their existing
    /// canonical-root and symlink checks.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn lease_id(&self) -> Option<&str> {
        self.lease.as_ref().map(|lease| lease.lease_id.as_str())
    }

    /// Complete an operation and then release its snapshot lease. `Ok(value)` means the
    /// provider has verified and published a version. Cleanup failure is surfaced without
    /// deleting that published version; operation failure remains primary and includes cleanup
    /// failure details when applicable.
    pub async fn finish<T>(self, operation: Result<T>) -> Result<T> {
        let Some(lease) = self.lease else {
            return operation;
        };
        let release = if let Some(manager) = self.manager {
            manager.release(&lease.lease_id).await
        } else if let Some(manager) = self.tree_manager {
            manager.release(&lease.lease_id).await
        } else {
            let error = operation
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("backup version was published"));
            return Err(anyhow::anyhow!(
                "{error:#}; snapshot lease {} has no release manager and needs cleanup",
                lease.lease_id
            ));
        };
        match (operation, release) {
            (Ok(value), Ok(())) => Ok(value),
            (Ok(_), Err(cleanup)) => Err(anyhow::anyhow!(
                "backup version was published, but snapshot lease {} still needs cleanup: {cleanup:#}",
                lease.lease_id
            )),
            (Err(operation), Ok(())) => Err(operation),
            (Err(operation), Err(cleanup)) => Err(anyhow::anyhow!(
                "{operation:#}; snapshot lease {} cleanup also failed: {cleanup:#}",
                lease.lease_id
            )),
        }
    }
}

impl BackupSource {
    /// Parse the shared syntax used by local, removable, SMB, SFTP, and S3 providers.
    pub fn parse(value: &str) -> Result<Self> {
        if value.starts_with("shared-volumes-graceful") {
            bail!("graceful-stop backups are not supported for stack-shared volumes")
        }
        if let Some(relative) = value.strip_prefix("files/") {
            validate_relative(relative)?;
            return Ok(Self::Files {
                relative: PathBuf::from(relative),
            });
        }
        if let Some(relative) = value.strip_prefix("snapshot-data/") {
            validate_relative(relative)?;
            return Ok(Self::SnapshotData {
                relative: relative.into(),
            });
        }
        if let Some(relative) = value.strip_prefix("snapshot-files/") {
            validate_relative(relative)?;
            return Ok(Self::SnapshotFiles {
                relative: relative.into(),
            });
        }
        let (volume, quiesce_runtime, is_shared) =
            if let Some(volume) = value.strip_prefix("shared-volumes/") {
                (volume, None, true)
            } else if let Some(volume) = value.strip_prefix("volumes/") {
                (volume, None, false)
            } else if let Some(volume) = value.strip_prefix("volumes-graceful-docker/") {
                (
                    volume,
                    Some(homekhelper_privileged::ContainerRuntime::Docker),
                    false,
                )
            } else if let Some(volume) = value.strip_prefix("volumes-graceful-podman/") {
                (
                    volume,
                    Some(homekhelper_privileged::ContainerRuntime::Podman),
                    false,
                )
            } else {
                if value.starts_with("volumes-graceful-") {
                    bail!("graceful-stop source must select docker or podman explicitly")
                }
                ("", None, false)
            };
        if !volume.is_empty() {
            let components = volume.split('/').collect::<Vec<_>>();
            if components.len() != 3
                || components
                    .iter()
                    .any(|component| !portable_id(component, 128))
                || components[0].len() > 48
            {
                bail!("app-volume backup source must have exactly three identity components")
            }
            let storage_root_id = components[0];
            if storage_root_id != "default" && !portable_id(storage_root_id, 48) {
                bail!("app-volume backup storage root id is invalid")
            }
            return Ok(Self::AppVolume(AppVolumeSource {
                storage_root_id: storage_root_id.to_owned(),
                shared_scope: is_shared.then(|| components[1].to_owned()),
                app_id: components[1].to_owned(),
                volume_id: components[2].to_owned(),
                quiesce_runtime,
            }));
        }
        validate_relative(value)?;
        Ok(Self::Data {
            relative: PathBuf::from(value),
        })
    }

    /// Resolve ordinary data/files sources as before, or create a read-only lease for an app
    /// volume. Managed volumes fail closed unless the privileged snapshot manager is present.
    pub async fn prepare(
        value: &str,
        data_root: &Path,
        files_root: Option<&Path>,
        manager: Option<std::sync::Arc<dyn AppVolumeSnapshotManager>>,
    ) -> Result<PreparedBackupSource> {
        Self::prepare_with_tree_snapshot(value, data_root, files_root, manager, None).await
    }

    /// Prepare a source with an optional helper-backed managed-tree snapshot. The default
    /// `prepare` path deliberately has no tree manager, so non-local providers fail closed when
    /// a snapshot source is requested instead of silently downgrading to a live tree.
    pub async fn prepare_with_tree_snapshot(
        value: &str,
        data_root: &Path,
        files_root: Option<&Path>,
        manager: Option<std::sync::Arc<dyn AppVolumeSnapshotManager>>,
        tree_manager: Option<std::sync::Arc<dyn ManagedTreeSnapshotManager>>,
    ) -> Result<PreparedBackupSource> {
        match Self::parse(value)? {
            Self::Data { relative } => Ok(PreparedBackupSource {
                source: Self::Data {
                    relative: relative.clone(),
                },
                path: data_root.join(relative),
                lease: None,
                manager: None,
                tree_manager: None,
            }),
            Self::Files { relative } => Ok(PreparedBackupSource {
                source: Self::Files {
                    relative: relative.clone(),
                },
                path: files_root
                    .context("managed file-explorer source root is unavailable")?
                    .join(relative),
                lease: None,
                manager: None,
                tree_manager: None,
            }),
            Self::SnapshotData { relative } => {
                prepare_managed_tree_snapshot(
                    Self::SnapshotData { relative },
                    ManagedTreeRoot::Data,
                    tree_manager,
                )
                .await
            }
            Self::SnapshotFiles { relative } => {
                // Require the ordinary files root to be configured as well. This prevents an
                // apparent success when the UI/API is pointing at an install without files.
                files_root.context("managed file-explorer source root is unavailable")?;
                prepare_managed_tree_snapshot(
                    Self::SnapshotFiles { relative },
                    ManagedTreeRoot::Files,
                    tree_manager,
                )
                .await
            }
            Self::AppVolume(source) => {
                let manager = manager.context(
                    "managed app-volume backups require the privileged Btrfs snapshot provider",
                )?;
                let lease = manager.create(&source).await?;
                if !canonical_uuid(&lease.lease_id) {
                    // A malformed handle is never used as a source. Attempt to release it in
                    // case the helper committed the lease before returning a bad response.
                    let cleanup = manager.release(&lease.lease_id).await;
                    return match cleanup {
                        Ok(()) => bail!("privileged helper returned an invalid snapshot lease id"),
                        Err(error) => Err(error).context(format!(
                            "invalid snapshot lease id remains pending cleanup: {}",
                            lease.lease_id
                        )),
                    };
                }
                if !lease.read_only_path.is_absolute() {
                    let cleanup = manager.release(&lease.lease_id).await;
                    return match cleanup {
                        Ok(()) => bail!("privileged helper returned a non-absolute snapshot path"),
                        Err(error) => Err(error).context(format!(
                            "invalid snapshot path lease {} remains pending cleanup",
                            lease.lease_id
                        )),
                    };
                }
                let metadata = match std::fs::symlink_metadata(&lease.read_only_path) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        let cleanup = manager.release(&lease.lease_id).await;
                        return match cleanup {
                            Ok(()) => Err(error).context("inspect helper backup snapshot root"),
                            Err(cleanup) => Err(error).context(format!(
                                "inspect failed and snapshot lease {} cleanup also failed: {cleanup:#}",
                                lease.lease_id
                            )),
                        };
                    }
                };
                let canonical = std::fs::canonicalize(&lease.read_only_path);
                let canonical = match canonical {
                    Ok(path) => path,
                    Err(error) => {
                        let cleanup = manager.release(&lease.lease_id).await;
                        return match cleanup {
                            Ok(()) => Err(error).context("canonicalize helper backup snapshot root"),
                            Err(cleanup) => Err(error).context(format!(
                                "canonicalization failed and snapshot lease {} cleanup also failed: {cleanup:#}",
                                lease.lease_id
                            )),
                        };
                    }
                };
                let expected_snapshot_root = if source.storage_root_id == "default" {
                    ".homekhelper-backup-snapshots"
                } else {
                    "backup-snapshots"
                };
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || canonical != lease.read_only_path
                    || lease
                        .read_only_path
                        .file_name()
                        .and_then(|name| name.to_str())
                        != Some(lease.lease_id.as_str())
                    || lease.read_only_path.parent().and_then(Path::file_name)
                        != Some(std::ffi::OsStr::new(expected_snapshot_root))
                {
                    let cleanup = manager.release(&lease.lease_id).await;
                    return match cleanup {
                        Ok(()) => {
                            bail!("privileged helper returned a noncanonical backup snapshot root")
                        }
                        Err(error) => Err(error).context(format!(
                            "invalid snapshot lease {} remains pending cleanup",
                            lease.lease_id
                        )),
                    };
                }
                Ok(PreparedBackupSource {
                    source: Self::AppVolume(source),
                    path: lease.read_only_path.clone(),
                    lease: Some(lease),
                    manager: Some(manager),
                    tree_manager: None,
                })
            }
        }
    }
}

async fn prepare_managed_tree_snapshot(
    source: BackupSource,
    root: ManagedTreeRoot,
    manager: Option<std::sync::Arc<dyn ManagedTreeSnapshotManager>>,
) -> Result<PreparedBackupSource> {
    let manager = manager.context(
        "tree-consistent managed data backups require the privileged Btrfs snapshot provider",
    )?;
    let lease = manager.create(root).await?;
    let invalid_path = !canonical_uuid(&lease.lease_id)
        || !lease.read_only_path.is_absolute()
        || lease
            .read_only_path
            .file_name()
            .and_then(|name| name.to_str())
            != Some(match root {
                ManagedTreeRoot::Data => "data",
                ManagedTreeRoot::Files => "files",
            })
        || lease.read_only_path.parent().and_then(Path::file_name)
            != Some(std::ffi::OsStr::new(&lease.lease_id))
        || lease
            .read_only_path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            != Some(std::ffi::OsStr::new("state-backup-snapshots"));
    let validation = (|| -> Result<()> {
        if invalid_path {
            bail!("managed-tree snapshot path does not match its lease")
        }
        let metadata = std::fs::symlink_metadata(&lease.read_only_path)?;
        let canonical = std::fs::canonicalize(&lease.read_only_path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || canonical != lease.read_only_path
        {
            bail!("privileged helper returned a noncanonical managed-tree snapshot path")
        }
        Ok(())
    })();
    if let Err(validation) = validation {
        let cleanup = manager.release(&lease.lease_id).await;
        return match cleanup {
            Ok(()) => Err(validation),
            Err(cleanup) => Err(validation).context(format!(
                "managed-tree snapshot lease {} cleanup also failed: {cleanup:#}",
                lease.lease_id
            )),
        };
    }
    Ok(PreparedBackupSource {
        source,
        path: lease.read_only_path.clone(),
        lease: Some(lease),
        manager: None,
        tree_manager: Some(manager),
    })
}

fn validate_relative(value: &str) -> Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 512
        || path.is_absolute()
        || value.contains('\\')
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        bail!("backup source must be a portable relative path")
    }
    Ok(())
}

fn portable_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value.len() <= max_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn operation_gate_rejects_overlap_and_reopens_after_drop() {
        let gate = BackupOperationGate::default();
        let lease = gate.enter().unwrap();
        assert!(gate.enter().is_err());
        drop(lease);
        assert!(gate.enter().is_ok());
    }

    struct MockSnapshotManager {
        calls: Mutex<Vec<String>>,
        release_result: bool,
        snapshot_path: PathBuf,
    }

    struct MockManagedTreeSnapshotManager {
        calls: Mutex<Vec<String>>,
        snapshot_path: PathBuf,
    }

    #[async_trait]
    impl ManagedTreeSnapshotManager for MockManagedTreeSnapshotManager {
        async fn create(&self, root: ManagedTreeRoot) -> Result<BackupSnapshotLease> {
            self.calls.lock().unwrap().push(format!("create:{root:?}"));
            Ok(BackupSnapshotLease {
                lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
                read_only_path: self.snapshot_path.clone(),
            })
        }

        async fn release(&self, lease_id: &str) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("release:{lease_id}"));
            Ok(())
        }
    }

    #[async_trait]
    impl AppVolumeSnapshotManager for MockSnapshotManager {
        async fn create(&self, source: &AppVolumeSource) -> Result<BackupSnapshotLease> {
            self.calls.lock().unwrap().push(format!(
                "create:{}/{}/{}",
                source.storage_root_id, source.app_id, source.volume_id
            ));
            Ok(BackupSnapshotLease {
                lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
                read_only_path: self.snapshot_path.clone(),
            })
        }

        async fn release(&self, lease_id: &str) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("release:{lease_id}"));
            if self.release_result {
                Ok(())
            } else {
                bail!("injected release failure")
            }
        }
    }

    fn test_snapshot_path() -> (PathBuf, PathBuf) {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-snapshot-source-{}-{unique}",
            std::process::id()
        ));
        let snapshot = root
            .join(".homekhelper-backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000");
        std::fs::create_dir_all(&snapshot).unwrap();
        (root, snapshot)
    }

    #[test]
    fn parses_existing_and_managed_volume_sources_without_ambiguity() {
        assert_eq!(
            BackupSource::parse("documents/notes").unwrap(),
            BackupSource::Data {
                relative: PathBuf::from("documents/notes")
            }
        );
        assert_eq!(
            BackupSource::parse("files/documents").unwrap(),
            BackupSource::Files {
                relative: PathBuf::from("documents")
            }
        );
        assert_eq!(
            BackupSource::parse("snapshot-data/documents/notes").unwrap(),
            BackupSource::SnapshotData {
                relative: PathBuf::from("documents/notes")
            }
        );
        assert_eq!(
            BackupSource::parse("snapshot-files/photos").unwrap(),
            BackupSource::SnapshotFiles {
                relative: PathBuf::from("photos")
            }
        );
        assert_eq!(
            BackupSource::parse("volumes/default/media/config").unwrap(),
            BackupSource::AppVolume(AppVolumeSource {
                storage_root_id: "default".into(),
                shared_scope: None,
                app_id: "media".into(),
                volume_id: "config".into(),
                quiesce_runtime: None,
            })
        );
        assert_eq!(
            BackupSource::parse("volumes-graceful-podman/fast/media/data").unwrap(),
            BackupSource::AppVolume(AppVolumeSource {
                storage_root_id: "fast".into(),
                shared_scope: None,
                app_id: "media".into(),
                volume_id: "data".into(),
                quiesce_runtime: Some(homekhelper_privileged::ContainerRuntime::Podman),
            })
        );
        assert_eq!(
            BackupSource::parse("shared-volumes/fast/media-stack/assets").unwrap(),
            BackupSource::AppVolume(AppVolumeSource {
                storage_root_id: "fast".into(),
                shared_scope: Some("media-stack".into()),
                app_id: "media-stack".into(),
                volume_id: "assets".into(),
                quiesce_runtime: None,
            })
        );
    }

    #[tokio::test]
    async fn tree_snapshot_sources_fail_closed_without_helper_and_release_after_use() {
        let ordinary =
            BackupSource::prepare("snapshot-data/documents", Path::new("/data"), None, None)
                .await
                .err()
                .unwrap();
        assert!(
            ordinary
                .to_string()
                .contains("require the privileged Btrfs snapshot provider")
        );

        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-tree-snapshot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let snapshot = root
            .join("state-backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000")
            .join("data");
        std::fs::create_dir_all(&snapshot).unwrap();
        let manager = Arc::new(MockManagedTreeSnapshotManager {
            calls: Mutex::new(Vec::new()),
            snapshot_path: snapshot,
        });
        let prepared = BackupSource::prepare_with_tree_snapshot(
            "snapshot-data/documents",
            Path::new("/data"),
            None,
            None,
            Some(manager.clone()),
        )
        .await
        .unwrap();
        assert_eq!(prepared.path(), manager.snapshot_path);
        prepared.finish(Ok(())).await.unwrap();
        assert_eq!(
            manager.calls.lock().unwrap().as_slice(),
            [
                "create:Data",
                "release:123e4567-e89b-42d3-a456-426614174000"
            ]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tree_snapshot_sources_reject_parent_traversal() {
        for value in ["snapshot-data/../secrets", "snapshot-files/../../etc"] {
            assert!(BackupSource::parse(value).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_or_unsafe_app_volume_sources() {
        for value in [
            "volumes/fast/app",
            "volumes/fast/app/data/extra",
            "volumes-graceful-docker/fast/app",
            "volumes-graceful-podman/fast/app/data/extra",
            "volumes-graceful-unknown/fast/app/data",
            "shared-volumes/fast/stack",
            "shared-volumes/fast/stack/data/extra",
            "shared-volumes/fast/../data",
            "shared-volumes-graceful-podman/fast/stack/data",
            "volumes/../app/data",
            "volumes/fast//data",
            "volumes/fast/app/..",
            "volumes/fast/app\\data",
            "files/",
            "../etc/passwd",
            "/etc/passwd",
        ] {
            assert!(BackupSource::parse(value).is_err(), "accepted {value}");
        }
    }

    #[tokio::test]
    async fn volume_source_fails_closed_without_snapshot_capability() {
        assert!(
            BackupSource::prepare(
                "volumes/default/media/config",
                Path::new("/data"),
                None,
                None
            )
            .await
            .is_err()
        );
        assert_eq!(
            BackupSource::prepare(
                "files/docs",
                Path::new("/data"),
                Some(Path::new("/files")),
                None
            )
            .await
            .unwrap()
            .path(),
            Path::new("/files/docs")
        );
    }

    #[tokio::test]
    async fn invalid_helper_snapshot_path_is_released_before_failure() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-snapshot-invalid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let invalid_path = root.join("backup-snapshots/wrong-name");
        std::fs::create_dir_all(&invalid_path).unwrap();
        let manager = Arc::new(MockSnapshotManager {
            calls: Mutex::new(Vec::new()),
            release_result: true,
            snapshot_path: invalid_path,
        });
        assert!(
            BackupSource::prepare(
                "volumes/default/media/config",
                Path::new("/data"),
                None,
                Some(manager.clone()),
            )
            .await
            .is_err()
        );
        assert!(
            manager
                .calls
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .starts_with("release:")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn lease_cleanup_runs_after_success_and_failure_and_reports_publication_state() {
        let (snapshot_root, snapshot_path) = test_snapshot_path();
        let manager = Arc::new(MockSnapshotManager {
            calls: Mutex::new(Vec::new()),
            release_result: true,
            snapshot_path,
        });
        let prepared = BackupSource::prepare(
            "volumes/default/media/config",
            Path::new("/data"),
            None,
            Some(manager.clone()),
        )
        .await
        .unwrap();
        assert_eq!(prepared.path(), manager.snapshot_path.as_path());
        assert_eq!(prepared.finish(Ok(17)).await.unwrap(), 17);
        assert_eq!(
            manager.calls.lock().unwrap().as_slice(),
            [
                "create:default/media/config",
                "release:123e4567-e89b-42d3-a456-426614174000"
            ]
        );
        std::fs::remove_dir_all(snapshot_root).unwrap();

        let (snapshot_root, snapshot_path) = test_snapshot_path();
        let failing = Arc::new(MockSnapshotManager {
            calls: Mutex::new(Vec::new()),
            release_result: false,
            snapshot_path,
        });
        let prepared = BackupSource::prepare(
            "volumes/default/media/config",
            Path::new("/data"),
            None,
            Some(failing.clone()),
        )
        .await
        .unwrap();
        let error = prepared
            .finish(Ok("published"))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("backup version was published"));
        assert!(error.contains("123e4567-e89b-42d3-a456-426614174000"));
        assert_eq!(failing.calls.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(snapshot_root).unwrap();

        let (snapshot_root, snapshot_path) = test_snapshot_path();
        let failed_operation = Arc::new(MockSnapshotManager {
            calls: Mutex::new(Vec::new()),
            release_result: false,
            snapshot_path,
        });
        let prepared = BackupSource::prepare(
            "volumes/default/media/config",
            Path::new("/data"),
            None,
            Some(failed_operation.clone()),
        )
        .await
        .unwrap();
        let error = prepared
            .finish::<()>(Err(anyhow::anyhow!("injected publication failure")))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("injected publication failure"));
        assert!(error.contains("cleanup also failed"));
        assert_eq!(failed_operation.calls.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(snapshot_root).unwrap();

        let (snapshot_root, snapshot_path) = test_snapshot_path();
        let operation_failed = Arc::new(MockSnapshotManager {
            calls: Mutex::new(Vec::new()),
            release_result: true,
            snapshot_path,
        });
        let prepared = BackupSource::prepare(
            "volumes/default/media/config",
            Path::new("/data"),
            None,
            Some(operation_failed.clone()),
        )
        .await
        .unwrap();
        let error = prepared
            .finish::<()>(Err(anyhow::anyhow!("injected transfer failure")))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("injected transfer failure"));
        assert_eq!(operation_failed.calls.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(snapshot_root).unwrap();
    }

    #[tokio::test]
    async fn registered_volume_snapshot_uses_its_dedicated_snapshot_directory() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-backup-snapshot-registered-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let snapshot = root
            .join("backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000");
        std::fs::create_dir_all(&snapshot).unwrap();
        let manager = Arc::new(MockSnapshotManager {
            calls: Mutex::new(Vec::new()),
            release_result: true,
            snapshot_path: snapshot,
        });

        let prepared = BackupSource::prepare(
            "volumes/fast/media/config",
            Path::new("/data"),
            None,
            Some(manager.clone()),
        )
        .await
        .unwrap();
        assert_eq!(prepared.path(), manager.snapshot_path.as_path());
        prepared.finish(Ok(())).await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
