# Removable-media backups

`backup.removable` stores versioned copies on an already mounted Linux removable block device.
It does not format, mount, unmount, or repair devices. Use the separately authorized
`storage.mount` provider to mount an existing supported filesystem by UUID. Its mount id is also
the removable-backup plan's `mount_id`; the managed mount path is
`/mnt/homekhelper/storage/<mount_id>`.

The provider checks the live mount table and Linux sysfs before every backup or version listing.
The backing block device must report `removable=1`. Network filesystems, ordinary fixed disks,
unknown devices, and mounts outside the configured storage root fail closed. This deliberately
supports removable devices that Linux identifies as removable; some USB enclosures report their
disk as fixed media and are therefore not accepted.

Plans contain relative source and destination paths. Prefix a source with `files/` to select a
folder below the managed Files root. Destinations are created below the removable mount and hold
timestamped versions. Retention is optional and disabled unless a plan sets `keep_versions`.
Symbolic links and special files are refused, and each run is staged before its version is
published without replacing an existing version. Each version contains a bounded JSON inventory
with the relative path, size, and SHA-256 digest of every payload file. The `verify` operation
checks that inventory against the complete version tree before the backup is relied on; it rejects
modified, missing, extra, symlinked, and unsupported entries. Retention validates every version it
would delete before removing any of them. Removing a plan leaves stored versions untouched.

Versions created before the integrity inventory was introduced do not verify and are not eligible
for automated retention. Move or remove those legacy directories manually after confirming they
are no longer needed.

The `restore` operation verifies the version before staging it below the daemon-provided managed
data root, or below the managed Files root when the destination starts with `files/`. Parent
directories must already exist and resolve inside that managed root. Restore rejects traversal,
symlinked parents, special files, changed payloads, and any destination that already exists. Its
overwrite policy is always `never`; select a new destination instead of requesting replacement.
Staged files and directories use owner-only permissions on Linux. The provider rechecks every
`file.write` decision and the removable-media mount identity after staging, immediately before
publication; a revoked permission or replaced mount prevents publication and removes the staging
tree. Existing destinations are never replaced.

The daemon's systemd unit grants write access only to `/mnt/homekhelper/storage` for this provider.
The device must be mounted and writable by the `homekhelper` service account for backup runs to
succeed. The privileged mount provider installs safety options including `nodev`, `nosuid`, and
`noexec`.

Linux device detection follows sysfs backing-device links for stacked block devices such as
device-mapper/LUKS. Every physical leaf must report `removable=1`; unknown devices and mappings
combining removable media with fixed storage fail closed. Unplugging or unmounting the device makes
the next backup/restore/verification request fail rather than falling through to the mountpoint's
underlying directory.
