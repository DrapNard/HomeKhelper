# Storage inventory and workload target assessment

### Linux md RAID array creation

`storage.raid` lists active md arrays on demand. If the privileged helper is configured, it also
exposes `create_array` for RAID0, RAID1, RAID5, RAID6, and RAID10 with fixed metadata/layout
options and at most eight members. The request names a direct `/dev/mdN` destination and direct
whole-disk `/dev` members, and must include the exact confirmation phrase generated from the
sorted member list. The API checks `storage.raid.create` on the destination and separately requires
`storage.format` on every member device resource before invocation; the operation also requires a
fresh administrator elevation token.

Immediately before invoking fixed `/usr/sbin/mdadm` argv, the helper checks that the target is
unused and each member is a writable whole disk with no partitions, recognized filesystem or
partition-table signature, mount/swap use, or sysfs holders. Any uncertainty rejects the request.
Array creation is destructive: all selected members must be disposable. The UI must make that
consequence clear before requesting elevation. Existing arrays are not assembled, stopped, or
reconfigured by this operation.

`assemble_array` starts an existing stopped array explicitly. The caller supplies the array UUID,
level, each member path, and each member UUID, then confirms that exact set. Before assembly, the
helper rejects an active target, mounted or held member, non-md signatures, partitions, missing or
duplicate slots, and any mismatch in array UUID, member UUID, level, or expected member count. It
uses read-only `mdadm --examine --export` for each selected member and then fixed
`mdadm --assemble --run --uuid=…` arguments. It never uses `--force`, `--update`, or scan mode. The
API checks `storage.raid.assemble` on the array and every member device and also requires a fresh
administrator elevation token. Assembly is only an explicit request; HomeKhelper does not enable
automatic assembly at boot. macOS remains inventory-only through AppleRAID discovery.

`storage.core` reports live devices and mounted filesystems on demand. Its
`inspect_workload_target` query accepts exactly one absolute `path`, for example:

```json
{ "path": "/var/lib/homekhelper/apps/jellyfin/config" }
```

The daemon resolves the path to the deepest containing mount using path-component
boundaries, then reports whether that filesystem is eligible for managed workloads,
whether the mount is known read-only, and the available storage strategy. The query is
read-only: it does not create directories, subvolumes, volumes, or mounts. Callers must
repeat authorization and live-filesystem checks when they perform a mutation.

Btrfs targets report isolated-subvolume and per-volume compression support. The
`active_mount_compression` field on the filesystem inventory reports only a filesystem
mount option such as `compress=zstd`; it is not evidence that a particular application
subvolume has that policy. Setting `btrfs_compression` on a managed volume controls future
writes; it does not recompress data already stored in that subvolume. Docker and Podman expose
a separate, administrator-confirmed `recompress_managed_volume` operation for that purpose.
It requires the workload to be removed, recursively defragments the selected subvolume, and can
break reflink/shared-extent savings (including sharing with snapshots), so it may temporarily or
permanently increase disk use. The new compression policy remains in force if the operation is
interrupted, and the operation can be retried.

Docker and Podman managed volumes may declare paired numeric `owner_uid` and `owner_gid` values
to make a newly created volume writable by a non-root image user. The privileged helper applies
ownership to the new volume directory through a no-follow file descriptor and verifies it. It
never recursively chowns files or repairs the owner of a retained volume; a mismatch fails closed.
Change ownership through a deliberate data migration or host administration workflow.

Selecting **Use storage root default** clears the volume's explicit Btrfs compression property,
so future writes inherit the mounted storage root's policy. Updating a running Compose workload
stops and renames the old container before applying that change; if replacement startup fails,
HomeKhelper restores the previous volume policy together with the prior workload.

APFS inventory includes ordinary user volumes as well as
protected system volumes, so filesystem type alone does not make a volume eligible for
managed workloads. Only a mounted, role-less volume at the reserved UUID mount path
created by the privileged `storage.apfs` provider is reported as a managed workload
root. Other APFS mounts remain visible as compatibility storage. Allocation and mount
operations must go through the provider and its root-owned enrollment ledger; the target
assessment does not claim APFS snapshot or rollback support. ext4 and NTFS remain compatibility filesystems without HomeKhelper
subvolume, native compression, or snapshot guarantees. Read-only mounts are ineligible.

The query rejects relative paths and paths containing `.` or `..`. A target may not yet
exist, so the returned mount selection is advisory and does not resolve symlinks. Any
filesystem mutation must use the relevant storage provider, enforce ACLs, and validate
symlink and mount boundaries again immediately before applying the operation.

### Linux managed filesystem mounts

`storage.core` mount records keep the block device identity reported by `lsblk` (source path,
filesystem UUID and type, and block-device major:minor) separately from the live mount reported by
systemd and `/proc/1/mountinfo`. The helper rechecks the UUID, filesystem, source, and block-device
major:minor through the UUID link, and independently checks the exact systemd mount target, source,
type, options, and transient unit. A mountinfo major:minor is a kernel mount identity, not a block
device identity; Btrfs may report values such as `0:55` while `lsblk` reports the backing loop or
disk device as `7:0`, and the mountinfo value may change after a remount.

Older root-owned records containing only `device_major_minor` remain readable. That legacy value is
retained only as mountinfo diagnostic data and is never reinterpreted as a block-device identity.
An active legacy mount can still be inspected and safely unmounted through its recorded systemd
unit; an inactive legacy record cannot be auto-recovered because its original block identity was
not saved. Unmount and remount that filesystem through `storage.core` to write a record with the
separate block identity before relying on boot-time recovery.

### Btrfs outage triage and rescue

This procedure is for preserving data and collecting evidence when a managed Btrfs root is missing,
does not mount, or no longer matches its HomeKhelper record. It is deliberately not an automatic
repair workflow. Keep the affected applications stopped while the root's identity or health is
uncertain. Do not replace its registration with a newly discovered device just because the path
looks similar: the filesystem UUID, device membership, filesystem type, and exact mount target all
need to match the saved record.

Start with read-only identity and mount checks, and save their output with the incident record:

```sh
lsblk -o NAME,TYPE,FSTYPE,UUID,MAJ:MIN,MOUNTPOINTS
findmnt --mountpoint /mnt/homekhelper/storage/ID -o TARGET,SOURCE,FSTYPE,OPTIONS
```

If the recorded mount is live, collect Btrfs status without changing it:

```sh
btrfs filesystem show /mnt/homekhelper/storage/ID
btrfs filesystem usage -T /mnt/homekhelper/storage/ID
btrfs device stats /mnt/homekhelper/storage/ID
btrfs subvolume list -t /mnt/homekhelper/storage/ID
```

For a currently mounted volume in the web UI, the optional `storage.mount/inspect_btrfs` query
collects bounded `filesystem usage`, `device stats`, and subvolume-list output for that registered
ID. It only works when the helper verifies the active mount and live device identity. It does not
attempt to inspect an unavailable device, remount it, or perform repair.

Compare the results with `storage.mount/list` and the registered storage-root ID. A registered
mount whose transient systemd unit is safely inactive may be restored using the typed
`storage.mount/recover` operation, after confirming the intended ID and obtaining fresh
administrator authorization. That operation takes the source, filesystem, target, and options from
the root-owned record and revalidates the live device identity. If the device UUID, major:minor,
filesystem, mount target, Btrfs member set, or subvolume layout is unexpected, stop there: preserve
the original devices and registration, do not start workloads, and escalate with the collected
output. Do not unregister/re-register, reformat, delete snapshots, or try another device path to
make the UI show the volume.

For rescue-media inspection, first ensure the filesystem is not mounted by the running system and
all expected member devices are present. Prefer a block-level copy or snapshot of every member and
inspect that copy. If an experienced responder must inspect the originals, use a separate rescue
mount point with both `ro` and `nologreplay`; Btrfs may replay its tree log even on an ordinary
read-only mount. Do not use degraded mounts or write-capable rescue options as an exploratory step.
An offline structural check, if requested by a filesystem specialist, must use `btrfs check
--readonly` on an unmounted filesystem. Never run `btrfs check --repair` as a routine recovery
measure; the Btrfs documentation warns that it cannot repair every corruption case and recommends
using it only with expert guidance. See the upstream [Btrfs administration guide](https://btrfs.readthedocs.io/en/stable/Administration.html)
and [`btrfs check` reference](https://btrfs.readthedocs.io/en/stable/btrfs-check.html).

This runbook improves incident handling but does not count as production-host or rescue-media
qualification. Keep that validation item open until a separately approved, isolated recovery drill
has exercised the exact release artifact and documented restoration of the original mount state.

## Managed container workload roots on Linux

When the privileged helper is configured, `storage.core` also exposes
`list_workload_roots`, `register_workload_root`, and `unregister_workload_root`. Register
accepts an opaque root ID and an exact mount path selected from the live filesystem inventory:

```json
{ "id": "fast-storage", "mount_path": "/mnt/data" }
```

The privileged helper rechecks that the path is a live, writable, non-root Btrfs mountpoint
without symlink components. It creates only `/mnt/data/.homekhelper/containers`; callers
cannot submit a device path or choose the managed directory. The root-owned registration
ledger is updated through a locked, atomic write. Before publishing that ledger entry, the helper
syncs the mount directory and its `.homekhelper` parent so the storage-root directories are durable
before the registry can refer to them. Docker and Podman can then use the registered ID as a
volume's `storage_root`.

Unregister removes only the registration and fixed directory when that directory is empty. It
never recursively deletes workloads or volumes. APFS, ext4, NTFS, and macOS fail closed for this
operation until they have dedicated real providers. Focused Linux unit and Clippy suites pass.
The guest-backed API E2E also passed on 2026-10-30 using the already-formatted, guest-only Btrfs
QCOW device `/dev/vdb`. It verified registration and listing, rejection of unregister while the
managed root contained a marker file, then successful cleanup and unregister. The test did not
format the device and restored the previous privileged-helper registry and systemd configuration.
Run it only with an explicitly selected disposable VM and preformatted guest Btrfs device:

```sh
HOMEKHELPER_VM_ROOT=/path/to/disposable-vm \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
make storage-roots-vm-e2e
```

### Copy a stopped app volume to another Btrfs root

When an administrator changes an installed Docker or Podman app's managed volume root in the
catalog editor, HomeKhelper stops and removes the workload, copies each changed root through the
`storage.core` privileged operation, then recreates the workload on the destination. The source
volume remains intact; the UI calls this a copy because the old data is not silently deleted. A
failed replacement can therefore roll back to the original volume. Removing a declared volume
from an installed app is refused until an explicit data-retirement flow exists.

The helper accepts only registered Btrfs roots and an exact per-volume confirmation. It refuses a
running/present workload, a destination that already exists, symlinks or non-subvolume layouts,
and non-Btrfs roots. It creates a read-only Btrfs snapshot, sends it to the destination filesystem,
verifies the received subvolume, applies and reads back the requested compression policy (or clears
the cloned source override when the target requests its storage-root default), then
publishes it under the managed volume name. Btrfs send/receive carries file content, ownership,
mode, hard links, symbolic links, xattrs, and POSIX access/default ACLs. The receive is detached
from the source snapshot's replication identity before it is made writable. The source volume is
never changed or removed by the copy operation. After verifying the destination, an administrator
can separately retire the source with the exact typed confirmation shown by
`storage.core/retire_managed_volume`. Retirement requires the workload to be absent and both
registered Btrfs subvolumes to exist; it also requires the target subvolume UUID returned by the
copy operation and rechecks that exact receipt immediately before deleting the old source. The
helper removes only the old source. A successful copy
also returns the destination Btrfs subvolume UUID as a rollback receipt. If workload replacement
fails, `storage.core/rollback_managed_volume_copy` removes only the destination whose live UUID
matches that receipt, while requiring the original source to remain and the workload to be absent.
This makes failed migrations retryable without deleting pre-existing or subsequently replaced data.
Copy and snapshot operations share the helper's managed-storage lock so a new backup snapshot
cannot race a volume copy or retirement. The app editor retains each returned receipt; on a failed
replacement it removes the candidate, recovers any interrupted staging, and rolls back copied
destinations while the workload ID is absent, before restoring and restarting the prior container.
If a copy response is ambiguous and no receipt was returned, the destination is preserved for
inspection rather than deleted speculatively. A focused UI transaction regression models the
helper's refusal to roll back while that workload ID exists and verifies the receipt rollback
happens before the old container is restored. The guest storage migration E2E independently
verifies receipt-bound helper rollback. A separate browser-to-runtime E2E is available to exercise
the Apps editor against the installed daemon and runtime, as described below; it still awaits a
fresh signed-candidate run.

If a receive fails, the helper removes its unique staging snapshot and reports cleanup failures.
If the helper or VM stops abruptly and leaves a `homekhelper-copy-<UUID>` staging subvolume, an
administrator can invoke `storage.core/recover_managed_volume_copies` after confirming the exact
container and source/destination roots. Recovery refuses while the workload exists, validates all
matching paths before deleting any, and removes only the reserved staging snapshots. The
disposable Debian Btrfs E2E injects a receive failure, plants stale source/target staging
snapshots, and kills the helper process group after a real receive subvolume appears. A fresh
helper invocation then performs confirmed recovery; the test verifies that the original source
remains intact, no final destination was published, and both temporary subvolumes are gone. It
uses sparse image files and loop devices inside the disposable VM only; it does not open or modify
a host block device.

The privileged helper, storage plugin, and app editor are covered by focused unit tests. A real
cross-filesystem E2E uses two sparse Btrfs images and loop devices created only inside the disposable
Debian guest. It verifies data, ownership, mode, hard links, symlinks, a user xattr, POSIX access
and default ACLs, writable destination state, `zstd` readback, source retention,
duplicate-destination refusal, failed-copy cleanup, and interrupted-copy recovery. Run it with:

```sh
HOMEKHELPER_VM_ROOT=/path/to/disposable-vm \
HOMEKHELPER_RUN_STORAGE_MIGRATION_VM_E2E=1 \
make storage-migration-vm-e2e
```

The same gate has an additional orphan-snapshot recovery regression, disabled by default. It
requires the SSH endpoint to be loopback and the guest to identify as Debian 13 under QEMU/KVM.
The test creates an unleased read-only snapshot on the guest's disposable Btrfs loop image,
checks path-free inventory, and attaches a nested subvolume fixture to prove both inventory and
cleanup reject it without deleting it. After removing that exact nested test fixture, the gate proves
young cleanup is rejected, advances only the guest clock to cross the 24-hour safety threshold, then
verifies cleanup by exact snapshot UUID and storage-root ID. An EXIT trap restores the guest's
recorded epoch and original NTP setting; if clock restoration, unmount, or loop-device cleanup fails,
the guest stage is retained for recovery. No host clock, host block device, or external SSH endpoint
is used by this opt-in test.

```sh
HOMEKHELPER_VM_ROOT=/path/to/disposable-vm \
HOMEKHELPER_RUN_STORAGE_MIGRATION_VM_E2E=1 \
HOMEKHELPER_RUN_BACKUP_SNAPSHOT_ORPHAN_VM_E2E=1 \
make storage-migration-vm-e2e
```

### Browser-to-runtime Btrfs volume migration

The Apps workspace has a separate end-to-end gate for changing an installed app's managed volume
root through **Edit definition**. It registers two guest-local Btrfs roots, starts a container from
an image already cached in the guest, writes a marker into the source subvolume, then submits the
root change in Chromium. The gate waits for the catalog declaration and running replacement
container to agree on the destination mount before comparing source and destination hashes and
checking the destination's `zstd` property. It also checks that the source subvolume remains
available. The UI confirmation must describe both the copy and the brief workload interruption.

This runs in a Debian 13 disposable QCOW2 guest after the exact signed candidate has been installed.
It creates two 256 MiB sparse files under `/var/tmp` **inside that guest**, verifies each loop
device's backing file before formatting, and formats only those loop devices as Btrfs. It never
probes, formats, mounts or writes a host block device. The guest needs Chromium, Docker, the
HomeKhelper systemd services, and the selected image already cached; no image pull is performed.
The runner verifies the signed candidate archive before and after the test and does not rebuild it.

```sh
HOMEKHELPER_VM_ROOT=/path/to/disposable-debian-qcow2 \
HOMEKHELPER_VM_ADMIN_PASSWORD='guest-test-password' \
HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/signed-candidate \
HOMEKHELPER_RUN_STORAGE_MIGRATION_UI_VM_E2E=1 \
make storage-migration-ui-vm-e2e
```

If the browser/API/runtime operation fails, the guest stage is retained for inspection. On a
successful run, the test containers, catalog entry, registered roots, mounts, loop devices,
browser profile and uploaded scripts are cleaned up. The managed-root registry and lock are
restored to their original bytes and metadata.

### Backing up a managed Btrfs app volume

Enable this integration explicitly with `HOMEKHELPER_BACKUP_APP_VOLUME_SNAPSHOTS=true` and
configure `HOMEKHELPER_PRIVILEGED_SOCKET`. It is disabled by default and accepted only on Linux.
When enabled, backup providers accept the exact source form
`volumes/<root-id>/<container-id>/<volume-id>` for a managed app volume. This default is a
crash-consistent Btrfs snapshot and does not coordinate database transactions. For a container
that handles its runtime stop signal by flushing application state, use
`volumes-graceful-docker/<root-id>/<container-id>/<volume-id>` or
`volumes-graceful-podman/<root-id>/<container-id>/<volume-id>`. The privileged helper checks the
selected runtime, stops the exact container with its configured stop signal, rejects a force-kill
exit, creates the snapshot, then restores the container's prior running state before returning the
lease. A container that was already stopped remains stopped. If stopping, snapshotting, or
restarting fails, the backup fails; it never silently downgrades to a crash-consistent snapshot.
This coordinates one container only; multi-container applications must quiesce their other
services separately. The privileged helper resolves the registered root and creates a temporary
read-only Btrfs snapshot. Providers stage, verify, and publish the backup through their normal
destination flow, then release the helper-owned snapshot lease. A failed transfer or publication
also attempts lease cleanup. If cleanup itself fails after publication, the provider reports the
lease ID that still needs cleanup while leaving the verified backup published. The app volume is
never changed or retired by backup. Administrators can inspect path-free lease metadata through
`storage.core/list_backup_snapshot_leases`. After confirming that the associated backup job is no
longer running, they can clean up a stale lease with
`storage.core/cleanup_backup_snapshot_lease`; the helper requires the lease to be at least 24 hours
old and an exact confirmation. If a crash left a Btrfs snapshot before its lease journal entry was
committed, `storage.core/list_untracked_backup_snapshots` exposes only its UUID, root ID and
metadata-change time, never the host path. Recovery uses the same cleanup operation with that
`storage_root_id`; the helper independently verifies the UUID-named path is a read-only Btrfs
subvolume and at least 24 hours old before deleting it. Its confirmation must also name that exact
root (`CLEAN UP STALE BACKUP SNAPSHOT <uuid> ON ROOT <root-id>`). Older lease records created before
timestamps were added remain visible and are treated as old. Normal backup completion continues to
use its own idempotent release request.

The snapshot is atomic at the filesystem level. The ordinary `volumes/` form gives a
crash-consistent view. The `volumes-graceful-docker/` and `volumes-graceful-podman/` forms add a
single-container stop boundary but do not coordinate multiple services or guarantee application
consistency for workloads that ignore their configured stop signal. The daemon receives read-only
access to the snapshot tree only while the lease exists; it cannot choose a filesystem path or
delete the snapshot directly. Non-Btrfs roots and systems without the privileged snapshot helper
fail closed, including when the helper socket is unavailable. Debian installations require the
`acl` package (`setfacl`) for the temporary,
service-only snapshot access policy. Existing `files/<path>` and unprefixed managed-data sources
keep their current path and verification behavior.

Compose named volumes explicitly shared by services in one stack use
`shared-volumes/<root-id>/<stack-id>/<volume-id>`. The helper resolves these beneath its
`.homekhelper-shared/<stack-id>/<volume-id>` namespace, so the backup source remains stable when
individual service containers are recreated. Shared volumes support crash-consistent snapshots
only: a single-container stop cannot quiesce every service that may write the same volume, so
graceful shared-volume source forms are rejected.

### Optional Linux LUKS provider

`storage.luks` is a separate, disabled-by-default Linux provider. Enable it with
`HOMEKHELPER_STORAGE_LUKS_RUNTIME=true` and the privileged helper socket configured. It offers
read-only status plus typed format, open, and close operations for direct `/dev/<name>` block
devices. The storage inventory supplies a live major:minor identity; the helper compares it with
the current block device before acting, then rejects mounted, active-swap, or held devices. The
format operation additionally requires fresh administrator elevation and the exact confirmation
`FORMAT LUKS /dev/<name>`. It writes a LUKS2 header only through the fixed cryptsetup helper path.

Keys are referenced by opaque entries in SecretStore under the `storage.luks` namespace. The
plugin checks the central `secret.use` ACL for each key before reading it; direct invocations
without trusted policy context cannot perform format, open, or rotation. Key bytes are zeroized
after use and sent transiently to the helper. Open and close retries are idempotent, and close
refuses mounted or otherwise-held mappings.

`rotate_key` takes distinct old and replacement SecretStore references and requires fresh
administrator elevation plus the exact confirmation `ROTATE LUKS KEY /dev/<name>`. The helper
checks authorization for both secret references before reading either, verifies the live device,
then adds and verifies the replacement passphrase before removing slots accepted by the old
passphrase. Key material is delivered through anonymous inherited pipes or stdin, never argv,
files, environment variables, logs, or persistent plugin state. Retrying after a lost response is
safe when the replacement key works and the old key no longer does. The SecretStore entries are
not deleted automatically; the replacement entry must already exist and the old entry may be used
elsewhere.

`enroll_recovery_key` adds a separately stored recovery credential without removing the current
passphrase. It requires `current_secret_key` and `recovery_secret_key` references, central
`secret.use` permission for both, and fresh administrator elevation with the exact confirmation
`ENROLL LUKS RECOVERY KEY /dev/<name>`. The helper requires the current key to work, adds the
recovery key only when it is not already enrolled, verifies it against the live device, and accepts
a retry after a lost response. Primary-key rotation leaves the enrolled recovery credential
intact. Keep the recovery SecretStore entry separate from the primary key and retain an independent
offline recovery copy according to the operator's recovery policy.

These operations change LUKS passphrase slots; they do not re-encrypt volume data, rotate the
underlying volume encryption key, or delete SecretStore entries. `remove_recovery_key` requires
distinct current and recovery credentials, `secret.use` authorization for both, and exact device
confirmation. The helper finds slots accepted by the recovery credential, removes only those slots
using the separately verified current credential, confirms the current key remains valid, and
supports a retry after a lost response. A removed credential remains in SecretStore until an
administrator separately deletes it. Boot-time unlock and macOS/APFS LUKS support remain
unimplemented. The installed `storage.luks` workspace provides guided recovery-key
enrollment, replacement, and removal using SecretStore references only; raw key material is never
entered in the browser. Every mutation still requires fresh administrator elevation and the exact
device confirmation.

`rotate_recovery_key` takes `current_secret_key`, `old_recovery_secret_key`, and
`new_recovery_secret_key` references. All three references and key values must differ; all three
require `secret.use`, administrator elevation, and the exact confirmation
`ROTATE LUKS RECOVERY KEY /dev/<name>`. The helper validates the live device identity and refuses
mounted or held devices. It verifies the current key, adds and verifies the replacement recovery
key, then removes every keyslot accepted by the old recovery key. It checks that the current and
replacement keys still work before and after each removal, and verifies that the old key no longer
works at the end. Retrying after a lost response succeeds when the current and replacement keys
work and the old key is already absent. This sequence is safe but not atomic: a device or helper
failure during slot removal can leave a partial state. The current and replacement keys are
rechecked around each removal, but after an unexpected interruption verify all three credentials
against the live device before taking further action; if the current and replacement keys work,
retry with the same references. A failure before removal leaves the old recovery key in place.
SecretStore entries are not changed automatically.

For interactive use, `storage.luks/open_and_mount` can unlock the selected LUKS device and mount
the filesystem inside its mapper in one elevated operation. It requires both the `storage.manage`
permission for `storage:volume:<mount-id>` and `secret.use` for the selected key reference. The
helper checks the live device identity, confirms the filesystem UUID and type belong to the opened
mapper, rejects a UUID that does not resolve to that same mapper, and applies the existing fixed
mount policy beneath `/mnt/homekhelper/storage/<mount-id>`. If verification or mount fails after a
new mapper was opened, it attempts to close that mapper; if the mapper had already been open, it
leaves it open and reports the mount failure. Unmount the managed volume before using the regular
LUKS close operation.

This interactive flow does not configure boot-time unlock. The optional Linux implementation stages
a named, TPM-encrypted `systemd-creds` credential, a root-only registry containing only its opaque
SecretStore reference and mount metadata, and a fixed one-shot systemd template. Key rotation
updates an enrolled boot credential only after the replacement key has been verified and before
old keyslots are removed. The installer includes the fixed template but never enables a volume
instance. Provisioning, reboot unlock, rotation, revocation, and refusal after revocation passed
`make luks-boot-unlock-vm-e2e` on 2026-11-17 in an offline disposable Debian VM with a fresh swtpm
and a loop device created inside the guest. No LUKS key is written to crypttab, a unit file, an
environment variable, or a plaintext key file. The feature remains Linux-only and optional.

The opt-in disposable guest test is `make luks-vm-e2e`; it formats only a fresh sparse image and
loop device inside the selected Debian test VM. The recorded 2026-11-02 run passed format,
incorrect-confirmation refusals, recovery-key enrollment and retry, recovery-key unlock before and
after primary-key rotation, old-key rejection, recovery-key removal and retry, rejection of the
removed key, current-key verification, status, close, and cleanup. The script now also exercises
recovery-key replacement confirmation refusal, retry-after-lost-response, old-key rejection,
replacement-key verification, and later removal of that replacement. A fresh 2026-11-02 guest rerun passed the replacement confirmation refusal, replacement, lost-response retry, old-key rejection, replacement-key verification, and subsequent replacement-key removal. The guest cleanup confirmed no loop mapping, mapper, temporary image, or staged helper remained; no host disk was touched.
It ran in the disposable Debian 13 guest `/tmp/homekhelper-final-vm`, after installing
`cryptsetup-bin` inside that guest only. A post-run check found no remaining loop mapping, mapper,
temporary image, or staged helper. No host disk was touched.

## On-demand Linux filesystem mounts

The optional compile-time `storage.mount` provider mounts an existing filesystem by UUID below
`/mnt/homekhelper/storage/<id>`. The request accepts only an opaque ID, filesystem UUID and one of
`btrfs`, `ext4` or `ntfs3`; mount options and destination paths are fixed by the server. Its `list`
query returns only persisted HomeKhelper mount records and verifies each live state against the
systemd unit and PID 1 mount table. Mount and unmount require `storage.manage`, fresh administrator
elevation and the privileged helper. The helper retains `PrivateDevices=yes`, starts a short-lived
capability-free `systemd-mount` client, and records the systemd unit plus PID 1 mount-table identity
before it will later unmount that volume. It refuses an already-mounted unregistered target, child
mounts and a mount backing an active managed workload root. Mount requests for an already
registered active volume are idempotent. If mounting fails ownership verification or the registry
cannot be committed, the helper attempts to roll back the transient mount.

This is an explicit/on-demand mount lifecycle; it does not configure `/etc/fstab`, unlock encrypted
volumes at boot, or restore transient mounts automatically after reboot. If a transient mount unit
is absent or safely verified inactive, an administrator can use the typed `recover` operation to
restore the registered mount. Recovery revalidates the device UUID, filesystem type and major:minor
identity, exact HomeKhelper target, fixed mount options and unit state, and refuses an occupied
target or changed device. It does not silently run at startup. A stale registration can be removed
through the typed unmount recovery path once the volume is confirmed absent. Btrfs mounting alone
does not create per-app subvolumes or compression policy; those remain the separate managed-volume
provider's responsibility. APFS is not supported by this Linux provider.

The disposable Debian E2E is `make storage-mount-vm-e2e`. It creates a fresh 256 MiB sparse image
and loop device inside the explicitly selected guest for each of ext4, Btrfs and NTFS3, then tests
mount, live inventory, idempotent repeat, unrelated-ID refusal, unmount, empty inventory, remount
with data retention and cleanup. The ext4 case also stops the transient mount unit while preserving
its registry record, explicitly recovers it, verifies the payload and fixed options, then checks
idempotent recovery and cleanup. It checks `/etc/fstab` was unchanged and triggers/waits for the
guest udev UUID link after formatting. NTFS3 testing requires the guest's `ntfs-3g` formatting
tools and kernel `ntfs3` module; these were installed/loaded only in the disposable guest. The 2026-11-02
matrix passed all three formats and the recovery scenario; no host disk or block device was opened
or modified.
