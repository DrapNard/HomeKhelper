use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::Path;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot { pub id: Uuid, pub name: String, pub readonly: bool }

#[derive(Clone, Debug, Serialize)]
pub struct SnapshotCapabilities { pub create: bool, pub delete: bool, pub clone: bool, pub rollback: bool }

#[async_trait]
pub trait SnapshotFs: Send + Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> SnapshotCapabilities;
    async fn verify_managed_path(&self, path: &Path) -> Result<()>;
    async fn create(&self, path: &Path, name: &str) -> Result<Snapshot>;
    async fn delete(&self, path: &Path, snapshot: &Snapshot) -> Result<()>;
}

/// Concrete Btrfs/APFS implementations are intentionally kept out of the generic API crate.
/// Platform backends will provide them after snapshot semantics are frozen by RFC.
