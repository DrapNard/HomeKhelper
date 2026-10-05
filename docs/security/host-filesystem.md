# Privileged host files

`files.host` uses the same reviewed Unix descriptor-based implementation on Linux
and macOS. The API checks resource ACLs and a fresh, browser-session-bound
administrator elevation credential before contacting the restricted helper.
Hiding a directory in the UI does not replace those checks.

The helper pins each directory component with `openat` and `O_NOFOLLOW`.
Symlinks appear in inventory but are never followed for browsing or writing.
Consequently macOS callers use `/private/etc`, `/private/var`, and `/private/tmp`
rather than their `/etc`, `/var`, and `/tmp` symlink aliases. ACLs target the exact
stable resource namespace requested by the user.

The alternate `/System/Volumes/Data` namespace is refused on macOS because its
firmlink aliases could otherwise bypass resource-path ACLs. Use the ordinary
canonical namespace (`/Users`, `/Library`, `/private`, etc.). Kernel runtime
directories and known macOS aliases are refused. Filesystem-type checks also
reject procfs/sysfs/devpts/devfs through alternate mount paths.

Writes open a single leaf relative to the pinned parent without truncation,
verify that its descriptor refers to a regular file with exactly one hard link,
then truncate and write at most 512 KiB. A symlink, hardlink, replaced parent path,
FIFO, device, directory, or oversized request cannot redirect or truncate an
unrelated file. New text files are created with mode `0600`.

This provider currently exposes bounded directory inventory and text-file writes.
It does not imply arbitrary host-file downloads, uploads, deletion, or privileged
command execution. Those operations require separate reviewed typed protocols.
