//! Unix socket adapter for the root-owned managed Btrfs snapshot helper.

use crate::{
    AppVolumeRestoreConsumerStatus, AppVolumeRestoreLease, AppVolumeRestoreManager,
    AppVolumeRestoreStatus, AppVolumeRestoreTarget, AppVolumeSnapshotManager, AppVolumeSource,
    BackupSnapshotLease, ManagedTreeRoot, ManagedTreeSnapshotManager,
};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_privileged::{
    ManagedBackupVolumeRestore, ManagedBackupVolumeSource, ManagedTreeBackupRoot,
    PrivilegedRequest, PrivilegedResponse,
};
use std::{path::PathBuf, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const HELPER_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_RESPONSE_BYTES: usize = homekhelper_privileged::MAX_REQUEST_BYTES as usize;

/// Creates and releases helper-owned app-volume snapshot leases over the privileged socket.
///
/// The lease UUID is generated before the create request and included in that request. A create
/// call can therefore be safely retried with the same identifier by helper-level idempotency,
/// and this adapter can release it if the helper committed the snapshot but its response was
/// lost or malformed.
#[derive(Clone, Debug)]
pub struct UnixSocketAppVolumeSnapshotManager {
    socket: PathBuf,
}

/// Privileged adapter for tree-consistent snapshots of the fixed daemon data/files trees.
#[derive(Clone, Debug)]
pub struct UnixSocketManagedTreeSnapshotManager {
    socket: PathBuf,
}

impl UnixSocketManagedTreeSnapshotManager {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn call(&self, request: &PrivilegedRequest) -> Result<PrivilegedResponse> {
        let bytes =
            serde_json::to_vec(request).context("serialize managed-tree snapshot request")?;
        tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .with_context(|| format!("connect privileged helper {}", self.socket.display()))?;
            stream
                .write_all(&bytes)
                .await
                .context("write managed-tree snapshot request")?;
            stream
                .shutdown()
                .await
                .context("finish managed-tree snapshot request")?;
            let mut response = Vec::new();
            stream
                .take((MAX_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut response)
                .await
                .context("read managed-tree snapshot response")?;
            if response.len() > MAX_RESPONSE_BYTES {
                bail!("managed-tree snapshot response exceeds its size limit")
            }
            serde_json::from_slice(&response).context("decode managed-tree snapshot response")
        })
        .await
        .context("managed-tree snapshot helper timed out")?
    }
}

#[async_trait]
impl ManagedTreeSnapshotManager for UnixSocketManagedTreeSnapshotManager {
    async fn create(&self, root: ManagedTreeRoot) -> Result<BackupSnapshotLease> {
        let lease_id = Uuid::new_v4().to_string();
        let root = match root {
            ManagedTreeRoot::Data => ManagedTreeBackupRoot::Data,
            ManagedTreeRoot::Files => ManagedTreeBackupRoot::Files,
        };
        let result = match self
            .call(&PrivilegedRequest::CreateManagedStateBackupSnapshot {
                lease_id: lease_id.clone(),
                root,
            })
            .await
        {
            Ok(PrivilegedResponse::ManagedStateBackupSnapshotCreated { lease })
                if lease.lease_id == lease_id =>
            {
                Ok(lease)
            }
            Ok(PrivilegedResponse::Rejected { message }) => {
                Err(anyhow!("helper rejected managed-tree snapshot: {message}"))
            }
            Ok(_) => Err(anyhow!(
                "unexpected response to managed-tree snapshot request"
            )),
            Err(error) => Err(error),
        };
        let lease = match result {
            Ok(lease) => lease,
            Err(error) => {
                let cleanup = self
                    .call(&PrivilegedRequest::ReleaseManagedStateBackupSnapshot {
                        lease_id: lease_id.clone(),
                    })
                    .await;
                return match cleanup {
                    Ok(PrivilegedResponse::ManagedStateBackupSnapshotReleased { lease_id: id, .. })
                        if id == lease_id => Err(error),
                    Ok(PrivilegedResponse::Rejected { message }) => Err(error).context(format!(
                        "managed-tree snapshot lease {lease_id} cleanup was rejected: {message}"
                    )),
                    Ok(_) => Err(error).context(format!(
                        "managed-tree snapshot lease {lease_id} cleanup returned an unexpected response"
                    )),
                    Err(cleanup) => Err(error).context(format!(
                        "managed-tree snapshot lease {lease_id} may need cleanup: {cleanup:#}"
                    )),
                };
            }
        };
        Ok(BackupSnapshotLease {
            lease_id: lease.lease_id,
            read_only_path: lease.snapshot_path,
        })
    }

    async fn release(&self, lease_id: &str) -> Result<()> {
        if !canonical_uuid(lease_id) {
            bail!("managed-tree snapshot lease identifier is not a canonical UUID")
        }
        match self
            .call(&PrivilegedRequest::ReleaseManagedStateBackupSnapshot {
                lease_id: lease_id.to_owned(),
            })
            .await?
        {
            PrivilegedResponse::ManagedStateBackupSnapshotReleased { lease_id: id, .. }
                if id == lease_id =>
            {
                Ok(())
            }
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected managed-tree snapshot release: {message}")
            }
            _ => bail!("unexpected response while releasing managed-tree snapshot {lease_id}"),
        }
    }
}

impl UnixSocketAppVolumeSnapshotManager {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn call(&self, request: &PrivilegedRequest) -> Result<PrivilegedResponse> {
        let bytes =
            serde_json::to_vec(request).context("serialize backup snapshot helper request")?;
        tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .with_context(|| format!("connect privileged helper {}", self.socket.display()))?;
            stream
                .write_all(&bytes)
                .await
                .context("write backup snapshot helper request")?;
            stream
                .shutdown()
                .await
                .context("finish backup snapshot helper request")?;
            let mut response = Vec::new();
            stream
                .take((MAX_RESPONSE_BYTES + 1) as u64)
                .read_to_end(&mut response)
                .await
                .context("read backup snapshot helper response")?;
            if response.len() > MAX_RESPONSE_BYTES {
                bail!("backup snapshot helper response exceeds its size limit")
            }
            serde_json::from_slice(&response).context("decode backup snapshot helper response")
        })
        .await
        .context("privileged backup snapshot helper timed out")?
    }

    async fn release_best_effort(&self, lease_id: &str) -> Result<()> {
        match self
            .call(&PrivilegedRequest::ReleaseManagedBackupSnapshot {
                lease_id: lease_id.to_owned(),
            })
            .await?
        {
            PrivilegedResponse::ManagedBackupSnapshotReleased {
                lease_id: released, ..
            } if released == lease_id => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected snapshot lease cleanup: {message}")
            }
            _ => bail!("unexpected response while cleaning up snapshot lease {lease_id}"),
        }
    }
}

#[async_trait]
impl AppVolumeSnapshotManager for UnixSocketAppVolumeSnapshotManager {
    async fn create(&self, source: &AppVolumeSource) -> Result<BackupSnapshotLease> {
        let lease_id = Uuid::new_v4().to_string();
        let request = PrivilegedRequest::CreateManagedBackupSnapshot {
            lease_id: lease_id.clone(),
            source: ManagedBackupVolumeSource {
                storage_root_id: source.storage_root_id.clone(),
                shared_scope: source.shared_scope.clone(),
                app_id: source.app_id.clone(),
                volume_id: source.volume_id.clone(),
                quiesce_runtime: source.quiesce_runtime.clone(),
            },
        };
        let result = match self.call(&request).await {
            Ok(PrivilegedResponse::ManagedBackupSnapshotCreated { lease })
                if lease.lease_id == lease_id =>
            {
                Ok(lease)
            }
            Ok(PrivilegedResponse::ManagedBackupSnapshotCreated { .. }) => Err(anyhow!(
                "helper returned a snapshot lease with a different identifier"
            )),
            Ok(PrivilegedResponse::Rejected { message }) => Err(anyhow!(
                "helper rejected app-volume snapshot request: {message}"
            )),
            Ok(_) => Err(anyhow!(
                "unexpected response to app-volume snapshot request"
            )),
            Err(error) => Err(error),
        };
        let lease = match result {
            Ok(lease) => lease,
            Err(error) => {
                return match self.release_best_effort(&lease_id).await {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(error).context(format!(
                        "snapshot lease {lease_id} may need cleanup: {cleanup:#}"
                    )),
                };
            }
        };
        Ok(BackupSnapshotLease {
            lease_id: lease.lease_id,
            read_only_path: lease.snapshot_path,
        })
    }

    async fn release(&self, lease_id: &str) -> Result<()> {
        if !canonical_uuid(lease_id) {
            bail!("snapshot lease identifier is not a canonical UUID")
        }
        self.release_best_effort(lease_id).await
    }
}

#[async_trait]
impl AppVolumeRestoreManager for UnixSocketAppVolumeSnapshotManager {
    async fn prepare(&self, target: &AppVolumeRestoreTarget) -> Result<AppVolumeRestoreLease> {
        let restore_id = Uuid::new_v4().to_string();
        let target = helper_restore_target(target);
        let response = self
            .call(&PrivilegedRequest::PrepareManagedBackupVolumeRestore {
                restore_id: restore_id.clone(),
                target,
            })
            .await?;
        match response {
            PrivilegedResponse::ManagedBackupVolumeRestorePrepared { lease }
                if lease.restore_id == restore_id && lease.staging_path.is_absolute() =>
            {
                Ok(AppVolumeRestoreLease {
                    restore_id,
                    staging_path: lease.staging_path,
                })
            }
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected app-volume restore preparation: {message}")
            }
            _ => bail!("unexpected response to app-volume restore preparation"),
        }
    }

    async fn commit(
        &self,
        target: &AppVolumeRestoreTarget,
        restore_id: &str,
        job_id: &str,
        version: &str,
        confirmation: &str,
    ) -> Result<()> {
        if !canonical_uuid(restore_id) {
            bail!("restore lease identifier is not a canonical UUID")
        }
        match self
            .call(&PrivilegedRequest::CommitManagedBackupVolumeRestore {
                restore_id: restore_id.to_owned(),
                job_id: job_id.to_owned(),
                version: version.to_owned(),
                confirmation: confirmation.to_owned(),
                target: helper_restore_target(target),
            })
            .await?
        {
            PrivilegedResponse::ManagedBackupVolumeRestoreCommitted {
                restore_id: committed,
            } if committed == restore_id => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected app-volume restore publication: {message}")
            }
            _ => bail!("unexpected response to app-volume restore publication"),
        }
    }

    async fn finalize(&self, target: &AppVolumeRestoreTarget, restore_id: &str) -> Result<()> {
        if !canonical_uuid(restore_id) {
            bail!("restore lease identifier is not a canonical UUID")
        }
        match self
            .call(&PrivilegedRequest::FinalizeManagedBackupVolumeRestore {
                restore_id: restore_id.to_owned(),
                target: helper_restore_target(target),
            })
            .await?
        {
            PrivilegedResponse::ManagedBackupVolumeRestoreFinalized {
                restore_id: finalized,
            } if finalized == restore_id => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected app-volume restore finalization: {message}")
            }
            _ => bail!("unexpected response to app-volume restore finalization"),
        }
    }

    async fn abort(&self, target: &AppVolumeRestoreTarget, restore_id: &str) -> Result<()> {
        if !canonical_uuid(restore_id) {
            bail!("restore lease identifier is not a canonical UUID")
        }
        match self
            .call(&PrivilegedRequest::AbortManagedBackupVolumeRestore {
                restore_id: restore_id.to_owned(),
                target: helper_restore_target(target),
            })
            .await?
        {
            PrivilegedResponse::ManagedBackupVolumeRestoreAborted {
                restore_id: aborted,
                ..
            } if aborted == restore_id => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected app-volume restore cleanup: {message}")
            }
            _ => bail!("unexpected response to app-volume restore cleanup"),
        }
    }

    async fn resume(&self, target: &AppVolumeRestoreTarget, restore_id: &str) -> Result<()> {
        if !canonical_uuid(restore_id) {
            bail!("restore lease identifier is not a canonical UUID")
        }
        match self
            .call(&PrivilegedRequest::ResumeManagedBackupVolumeRestore {
                restore_id: restore_id.to_owned(),
                target: helper_restore_target(target),
            })
            .await?
        {
            PrivilegedResponse::ManagedBackupVolumeRestoreResumed {
                restore_id: resumed,
            } if resumed == restore_id => Ok(()),
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected app-volume restore recovery: {message}")
            }
            _ => bail!("unexpected response to app-volume restore recovery"),
        }
    }

    async fn list_pending(&self) -> Result<Vec<AppVolumeRestoreStatus>> {
        let response = self
            .call(&PrivilegedRequest::ListManagedBackupVolumeRestores)
            .await?;
        match response {
            PrivilegedResponse::ManagedBackupVolumeRestores { restores } => Ok(restores
                .into_iter()
                .map(|restore| AppVolumeRestoreStatus {
                    restore_id: restore.restore_id,
                    target: AppVolumeRestoreTarget {
                        runtime: restore.target.runtime,
                        storage_root_id: restore.target.storage_root_id,
                        container: restore.target.container,
                        volume: restore.target.volume,
                        shared_scope: restore.target.shared_scope,
                    },
                    state: restore.state,
                    consumers: restore
                        .consumers
                        .into_iter()
                        .map(|consumer| AppVolumeRestoreConsumerStatus {
                            runtime: consumer.runtime,
                            container_id: consumer.container_id,
                            container_name: consumer.container_name,
                            was_running: consumer.was_running,
                            state: consumer.state,
                        })
                        .collect(),
                })
                .collect()),
            PrivilegedResponse::Rejected { message } => {
                bail!("helper rejected app-volume restore inventory: {message}")
            }
            _ => bail!("unexpected response to app-volume restore inventory"),
        }
    }
}

fn helper_restore_target(target: &AppVolumeRestoreTarget) -> ManagedBackupVolumeRestore {
    ManagedBackupVolumeRestore {
        runtime: target.runtime.clone(),
        storage_root_id: target.storage_root_id.clone(),
        container: target.container.clone(),
        volume: target.volume.clone(),
        shared_scope: target.shared_scope.clone(),
    }
}

fn canonical_uuid(value: &str) -> bool {
    Uuid::parse_str(value).is_ok_and(|uuid| uuid.to_string() == value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_privileged::ManagedBackupSnapshotLease;
    use tokio::{net::UnixListener, task::JoinHandle};

    fn socket_path() -> PathBuf {
        std::env::temp_dir().join(format!("homekhelper-backup-{}.sock", Uuid::new_v4()))
    }

    async fn receive(stream: &mut tokio::net::UnixStream) -> PrivilegedRequest {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn respond(stream: &mut tokio::net::UnixStream, response: PrivilegedResponse) {
        stream
            .write_all(&serde_json::to_vec(&response).unwrap())
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    }

    fn source() -> AppVolumeSource {
        AppVolumeSource {
            storage_root_id: "default".into(),
            shared_scope: None,
            app_id: "demo-app".into(),
            volume_id: "data".into(),
            quiesce_runtime: None,
        }
    }

    #[tokio::test]
    async fn create_response_loss_attempts_release_with_the_preallocated_id() {
        let path = socket_path();
        let listener = UnixListener::bind(&path).unwrap();
        let server: JoinHandle<()> = tokio::spawn(async move {
            let (mut create, _) = listener.accept().await.unwrap();
            let request = receive(&mut create).await;
            let PrivilegedRequest::CreateManagedBackupSnapshot {
                lease_id,
                source: got,
            } = request
            else {
                panic!("expected create request")
            };
            assert!(canonical_uuid(&lease_id));
            assert_eq!(got.app_id, "demo-app");
            drop(create); // Simulate a committed helper operation with a lost response.

            let (mut release, _) = listener.accept().await.unwrap();
            assert!(matches!(receive(&mut release).await,
                PrivilegedRequest::ReleaseManagedBackupSnapshot { lease_id: got } if got == lease_id));
            respond(
                &mut release,
                PrivilegedResponse::ManagedBackupSnapshotReleased {
                    lease_id,
                    already_released: false,
                },
            )
            .await;
        });
        let manager = UnixSocketAppVolumeSnapshotManager::new(&path);
        assert!(manager.create(&source()).await.is_err());
        server.await.unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn create_and_release_round_trip_checks_lease_identity() {
        let path = socket_path();
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (mut create, _) = listener.accept().await.unwrap();
            let PrivilegedRequest::CreateManagedBackupSnapshot { lease_id, source } =
                receive(&mut create).await
            else {
                panic!("expected create request")
            };
            assert_eq!(source.shared_scope.as_deref(), Some("demo-stack"));
            assert_eq!(source.app_id, "demo-stack");
            assert_eq!(source.quiesce_runtime, None);
            respond(
                &mut create,
                PrivilegedResponse::ManagedBackupSnapshotCreated {
                    lease: ManagedBackupSnapshotLease {
                        lease_id: lease_id.clone(),
                        snapshot_path: PathBuf::from(format!(
                            "/run/homekhelper/backup-snapshots/{lease_id}"
                        )),
                    },
                },
            )
            .await;
            let (mut release, _) = listener.accept().await.unwrap();
            assert!(matches!(receive(&mut release).await,
                PrivilegedRequest::ReleaseManagedBackupSnapshot { lease_id: got } if got == lease_id));
            respond(
                &mut release,
                PrivilegedResponse::ManagedBackupSnapshotReleased {
                    lease_id,
                    already_released: false,
                },
            )
            .await;
        });
        let manager = UnixSocketAppVolumeSnapshotManager::new(&path);
        let source = AppVolumeSource {
            storage_root_id: "fast".into(),
            shared_scope: Some("demo-stack".into()),
            app_id: "demo-stack".into(),
            volume_id: "assets".into(),
            quiesce_runtime: None,
        };
        let lease = manager.create(&source).await.unwrap();
        assert!(lease.read_only_path.is_absolute());
        manager.release(&lease.lease_id).await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_file(path);
    }
}
