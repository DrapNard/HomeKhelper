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

## macOS layout

APFS is the equivalent managed-workload filesystem on macOS. HomeKhelper
should place its state, application data, and each managed application or
container in separately declared APFS volumes where the administrator has
granted it a managed APFS container. This keeps application data isolated and
makes APFS snapshot-based backup or later migration practical without treating
an entire user-data tree as one workload.

APFS is not described as a Btrfs clone. HomeKhelper exposes only capabilities
that its supported public macOS APIs can safely provide. The public
`tmutil localsnapshot` command produces an unscoped whole-system snapshot, so
it is not exposed as a managed-workload snapshot. Creation, deletion, and
rollback are reported as unsupported until a reviewed implementation exists. A
managed APFS volume must be created through a typed privileged operation and
never by repartitioning, formatting, or mounting an arbitrary host disk.

## Unsupported filesystems

An official Linux installation on ext4 or XFS is not considered a fully
supported HomeKhelper system.

The installer should offer clear migration/reinstallation guidance
instead of silently disabling core safety guarantees.

## Workload volumes and compatibility filesystems

HomeKhelper distinguishes the filesystem that holds its managed state from data
volumes that it can access.

- **Btrfs (Linux) / APFS (macOS):** recommended managed-workload volumes. A
  managed application or container receives its own isolated subvolume/volume
  where the platform supports it. This is what makes snapshot, backup and a
  future migration-to-another-disk workflow safe and efficient.
- **ext4 and NTFS:** writable compatibility volumes. They can hold files,
  imports, exports, and ordinary shares, but HomeKhelper must show that they do
  not offer the managed subvolume or SnapshotFS guarantees. They are therefore
  not recommended for application/container state.

The live `storage.core/list_filesystems` operation reports this distinction as
`recommended`, `compatibility`, or `unsupported`. It never infers a disk's
presence from SQLite.

Creating a managed workload volume is a separate, privileged operation. On
Linux it may only create a child subvolume inside an administrator-declared
managed Btrfs root; on macOS it may only create a managed APFS volume in an
administrator-declared APFS container. It must never repartition or mount an
arbitrary host disk.

## Explicit removable-disk formatting

`storage.format` is an optional Linux provider, not a capability of
`storage.core`. It is disabled unless an administrator configures both it and
the restricted privileged-helper socket. It can create Btrfs, ext4, or NTFS on
one direct `/dev` block device only after all of these checks:

- the browser session has a fresh administrator-elevation token. The token is issued only after
  fresh password verification; when WebAuthn is configured, a user-verified passkey assertion is
  additionally required and bound to that exact browser session. Without WebAuthn configured,
  password-only elevation remains available so local recovery is not stranded, and the UI explains
  when passkey step-up is active;
- the caller repeats the exact `ERASE /dev/device` confirmation;
- the helper verifies the target is a block device; and
- the helper's fixed `lsblk` preflight finds neither the device nor any child
  mounted.

The helper owns the fixed `mkfs` executable and arguments. The daemon never
gets arbitrary command execution, partitioning, or mount operations.
