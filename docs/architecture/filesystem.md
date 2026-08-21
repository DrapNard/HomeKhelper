# Filesystem and Snapshot Model

HomeKhelper officially requires a snapshot-capable filesystem for
managed system data.

## Supported base filesystems

-   **Linux:** Btrfs
-   **macOS:** APFS

This is an intentional design constraint.

## SnapshotFS

The core exposes a common `SnapshotFS` service.

Conceptual interface:

``` rust
trait SnapshotFilesystem {
    async fn snapshot(&self, volume: VolumeId, name: &str) -> Result<SnapshotId>;
    async fn list_snapshots(&self, volume: VolumeId) -> Result<Vec<Snapshot>>;
    async fn delete_snapshot(&self, snapshot: SnapshotId) -> Result<()>;
    async fn clone_snapshot(&self, snapshot: SnapshotId, target: PathBuf) -> Result<()>;
    async fn rollback(&self, snapshot: SnapshotId) -> Result<()>;
}
```

The exact capabilities differ between Btrfs and APFS; the abstraction
must not pretend unsupported operations are identical. Capability
discovery is therefore required.

## Automatic snapshots

HomeKhelper should create snapshots before dangerous operations where
practical:

-   system updates;
-   generation changes;
-   plugin installation/removal;
-   configuration migrations;
-   application migrations;
-   selected storage operations.

## Linux layout

The exact subvolume scheme remains an implementation decision, but
system state should be separated enough to allow safe snapshots without
unnecessarily snapshotting user bulk data.

Example concept:

``` text
@
@homekhelper
@homekhelper-state
@homekhelper-apps
@homekhelper-config
@data
```

## Unsupported filesystems

An official Linux installation on ext4 or XFS is not considered a fully
supported HomeKhelper system.

The installer should offer clear migration/reinstallation guidance
instead of silently disabling core safety guarantees.
