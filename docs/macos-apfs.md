# Managed APFS workload volumes

`storage.core` discovers macOS disks and mounted APFS filesystems on demand from
the live operating system. `storage.apfs` exposes APFS containers, shared capacity,
volume roles, and a dedicated workload volume lifecycle. These are APFS volumes,
not Btrfs subvolumes. Native APFS compression is not represented as a fictitious
Btrfs compression setting. Snapshot mutation is not advertised by this provider.

The daemon remains unprivileged. The optional privileged helper accepts only typed
create, mount, unmount, and delete requests. Every workload has an opaque UUID,
and its volume is named `hkh-<uuid>`. The helper resolves the actual device from
the operating system and never accepts caller-provided device or mount paths.

An administrator must enroll an APFS container UUID in the root-owned JSON array
at `/Library/Application Support/HomeKhelper/apfs-containers.json`. For example:

```json
["25071557-852D-4CA5-9D77-CBB46E54FFC2"]
```

Use the UUID of the chosen container from `diskutil apfs list -plist`, not an
example UUID. Enrollment permits adding a dedicated role-less workload volume;
it does not permit altering existing volumes in that container. The registry and
all parent directories must be owned by root and not writable by group or others.
The helper maintains its own root-owned `apfs-volumes.json` ledger alongside it.
Do not edit that ledger to adopt existing volumes.

Managed mounts live under
`/Library/Application Support/HomeKhelper/apfs/<workload-uuid>`. Before mutating
a volume, the helper rechecks the volume UUID, enrolled container UUID, expected
name, empty role set, and exact mount point against live `diskutil` output.
System, Data, Recovery, Preboot, VM, and any other role-bearing volumes are refused.
Mounted workload volumes have ownership enabled and are restricted to the fixed
`homekhelper` service UID and its primary group, with directory mode `0700`. The
daemon cannot request another owner. Root ownership of the mountpoint parent is
preserved. This permits workload runtimes to use dedicated volumes without
granting unrelated local users filesystem access.
`diskutil apfs list` omits mount points, so mount state is independently verified
using `diskutil info -plist`; a missing mount field is never used as proof that a
volume is unmounted. Deletion requires a recorded workload, an unmounted volume,
and the exact confirmation `delete-apfs:<workload-uuid>`.

Creation requires a nonzero quota of at least one MiB. Reservation cannot exceed
quota or the container's live free capacity. Quota cannot exceed container capacity.
The helper serializes mutations with a root-owned lock, including direct CLI calls.
The provider does not erase disks or containers. Failed or interrupted
creation can leave an unrecorded role-less volume, which requires administrator
inspection; the helper refuses to silently adopt or delete such a volume.

Inventory and mutations have bounded output and subprocess deadlines. Inventory
runs on temporary blocking workers and incurs no idle polling cost. Generic
operations use `storage.view` for inventory and `storage.manage` for the workload
lifecycle, with each workload represented by `storage:apfs/<uuid>` for central ACLs.

This provider establishes the APFS lifecycle. Automatic Apps/Compose provisioning,
data migration, and supported SnapshotFS integration are separate consumers and
must be validated independently before claiming feature parity with Linux.

The real lifecycle test is `tools/apfs_macos_e2e.py`, run as root on the dedicated
Mac test machine with `--container <enrolled-uuid>`. It creates a new role-less
128-MiB-quota volume, verifies actual quota, writes and reads as the service user,
checks denial for an unrelated local user, refuses deletion while mounted, then
unmounts and deletes only that new UUID. Protected-volume identities and roles
must be unchanged. It never adopts a preexisting volume.

Validated on the dedicated Apple Silicon macOS 26.7 test machine on 2026-10-05:
the complete typed helper lifecycle passed, including actual quota, service-user
write/read, unrelated-user denial, refusal of mounted deletion, and preservation
of all preexisting role-bearing volume identities. The test ledger was empty and
no `hkh-*` APFS volumes remained afterward. This validates the provider lifecycle,
not automatic container provisioning or migration.
