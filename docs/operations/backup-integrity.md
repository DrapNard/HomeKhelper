# Local backup integrity

## Managed source roots

Unprefixed source paths keep their existing meaning: they resolve under managed application data.
The local, S3, SFTP, SMB, and removable-media providers accept `files/<path>` to select a folder
from the file explorer's managed Files root. The selected root is supplied by the daemon and
resolved separately; the prefix does not allow access to arbitrary host paths. The bare `files`
root is not a valid source: select a folder below it. Local and S3 restores accept `files/<name>` to
publish into Files; the other providers currently provide backup transfer only. The Backups editor
describes the local source choices, and the local Versions view defaults restores back into the
same managed root as their source.

## Managed application volumes

When the privileged snapshot helper is configured, backup providers accept
`volumes/<root-id>/<container-id>/<volume-id>` to select one exact, registered application volume. The
helper creates a read-only Btrfs snapshot for that volume; arbitrary host paths and non-Btrfs
volumes are not accepted. Without the helper, or on a platform without this capability, app-volume
backup fails closed and the provider does not advertise this source choice.

Compose named volumes explicitly shared within a stack use
`shared-volumes/<root-id>/<stack-id>/<volume-id>`. This resolves the stable stack-scoped identity
under the helper's `.homekhelper-shared/<stack-id>/<volume-id>` namespace instead of tying backup
selection to a transient service container. Shared-volume backups are crash-consistent only; the
single-container graceful-stop source is refused because sibling services may keep writing.

The default snapshot is atomic at the filesystem level and crash-consistent. For one Docker or
Podman container that flushes state on its configured stop signal, the source can use
`volumes-graceful-docker/<root-id>/<container-id>/<volume-id>` or
`volumes-graceful-podman/<root-id>/<container-id>/<volume-id>`. The helper stops the workload,
rejects a force-kill exit, snapshots, then restores the prior running state. It does not coordinate
multiple containers or guarantee application consistency when an application does not flush on
stop.

The local provider also accepts `snapshot-data/<path>` and `snapshot-files/<path>` on the standard
Linux install. For each run, the helper snapshots the fixed `/var/lib/homekhelper` Btrfs state
subvolume and exposes only the selected `data/` or `files/` subtree to the daemon during the copy.
Each run is point-in-time consistent for its selected tree; separate jobs do not share one
cross-job snapshot moment. The snapshot is crash-consistent rather than application-consistent.
The helper refuses the request if the state root is not the expected Btrfs
subvolume, if nested Btrfs subvolumes or mounts could be omitted, or if the privileged helper is
unavailable. The source syntax is not enabled for SFTP, SMB, S3, or removable-media providers, and
custom state-directory layouts do not receive this capability. Ordinary `files/<path>` and
unprefixed sources continue to read the live tree and make no tree-consistency claim.

The original volume is never modified. The snapshot lease remains active through the provider's
verification and publication step, then is released whether the operation succeeds or fails. If
publication succeeds but lease cleanup fails, HomeKhelper preserves the completed backup and
reports the lease id for cleanup. If the helper or snapshot capability is unavailable, app-volume
backup fails closed; ordinary managed data and Files sources keep their existing resolution and
symlink checks.

`backup.core` records a SHA-256 inventory in each new local backup version. The manifest is
written inside the staging directory before the version is atomically published. It lists every
regular payload file by relative path, byte length, and SHA-256 digest; symbolic links and special
filesystem entries remain refused.

The staging directory is created atomically beneath the resolved managed destination. If copying,
manifest creation, or publication fails during a normal run, `backup.core` removes only that
attempt's real staging directory after rechecking its managed boundary. The failure-path test uses
a source symlink to force a mid-copy error and confirms the partial version is removed while the
external target remains untouched. A process or machine crash can still leave an unlisted staging
directory; the Versions view can inspect and recover those attempts as described below.

Use the `verify` query with a job id and version before relying on a copy. Verification fails if
the manifest is absent or unsupported, if the manifest contains unsafe/duplicate paths, if a file
is added or removed, or if file metadata or content differs. `restore` performs the same check
before creating its staging directory and never publishes unverified data. The manifest itself is
not restored as user content. Restore staging is an owner-only directory, and the destination is
published with an atomic no-replace rename followed by a parent-directory sync. Dangling symlinks
and empty directories count as existing destinations; a concurrent destination created during
staging is preserved and causes publication to fail closed.

This is an integrity check, not an authenticity signature: someone able to rewrite both payload
and manifest can recompute the hashes. Keep backup destinations access-controlled and use a
separate signed/off-host verification mechanism when protection against a malicious destination
administrator is required. Versions created before manifests were introduced are reported as
unverified and are not restorable through `backup.core`; preserve/export those legacy versions
before upgrading if they must be retained.

The SMB provider's version 2 manifest also records source Unix permission bits for files and
directories. Restore reapplies only the ordinary `rwx` bits (`0777`), never setuid, setgid, or
sticky bits; ownership and timestamps are not restored. Older SMB version 1 manifests remain
verifiable and restorable with the safe staging defaults, but cannot recover the original modes.

If a process or machine crash leaves a `.VERSION.staging` directory, open that job's **Versions**
view. HomeKhelper verifies each staged payload and offers one of two explicit actions: publish it
only when its manifest and all file hashes verify, or discard it as incomplete after confirmation.
Publication uses an atomic no-replace rename and synchronizes the destination directory. Backup
data operations are serialized so recovery cannot race a running backup; the server repeats all
path and integrity checks when applying the action.
