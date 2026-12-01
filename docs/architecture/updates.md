# Updates and Rollback

HomeKhelper treats an update as activation of a new generation rather
than mutation of an unknown collection of files.

## Update flow

``` text
download/receive generation
        ↓
verify manifest and payload SHA-256 digests
        ↓
validate compatibility
        ↓
prepare migrations
        ↓
create SnapshotFS snapshot
        ↓
activate generation
        ↓
restart/reload required services
        ↓
health checks
        ├── pass → commit
        └── fail → rollback
```

On Linux, the authenticated daemon accepts the job and asks its fixed privileged helper to start
`homekhelper-buildd@<job-id>.service`. This is a root-owned, oneshot systemd worker: it reads only
the bounded job inbox, verifies the generation manifest, payload SHA-256 digests and target again,
and invokes fixed `corec` operations.
It does not poll or accept caller-provided source archives or commands. The optional
`homekhelper-builder.service` can be explicitly configured with a full-commit GitHub catalog URL.
The API exposes plugin install/remove only when a local HTTPS builder client is configured. For
install/update, the daemon's plugin-builder client checks each plugin manifest, source commit, and
downloaded GitHub Release asset against the SHA-256 digest published by GitHub before it stages the
returned generation. Separately, an administrator explicitly refreshes the catalog snapshot: the
root setup tool fetches the immutable GitHub catalog URL and validates each source manifest, source
payload, and Release API asset digest before writing a root-owned private snapshot and its SHA-256
pin. The privileged generation worker has no network access; it independently checks every added
or changed plugin against that snapshot and permits unchanged plugins only when their manifest and
payload bytes match the active generation exactly. Removal is restricted to the requested plugin.
Generic core-generation installs are currently refused unless all payloads are byte-identical to
the active generation; root-side verification of core release artifacts is not implemented yet.
The builder response and generation manifests use hashes, not an external generation-signing
authority. See [plugin catalog status](../plugins/registry.md).

The Debian 13 release installer checks HomeKhelper release archives against the SHA-256 digest
published by GitHub Releases. Plugin artifacts are separately checked against their own GitHub
Release assets during the plugin install pipeline. This binds bytes to the configured public
GitHub source and release; it does not certify that source code is safe.

## Requirements

-   activation should be atomic wherever practical;
-   a failed update must not silently destroy the previous generation;
-   migrations need explicit rollback/recovery semantics;
-   plugin compatibility is resolved before activation;
-   user data and system generation data must be distinguished.

## Rollback limitations

The checked-in `corec activate` and `corec rollback` pointer tools are deliberately gated behind
both `--unsafe-pointer-switch` and `HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH=1`. They are for
recovery/development inspection only: they do not run
migrations, create a state snapshot, restart services, or perform a health check. A normal
HomeKhelper deployment must use the transactional supervisor represented by the update flow
above.

On systemd systems, `homekhelper-generation-resolver` runs as a root-only `ExecStartPre` step.
It rejects symlinked roots/pointers and atomically resolves the root-owned
`/var/lib/homekhelper-generations/current` file to `/run/homekhelper/current-daemon` before the
unprivileged daemon starts. The package daemon is used only until the first managed generation is
installed; thereafter the systemd service executes the selected immutable generation.

## Controlled state migrations

Generations may contain declarative JSON documents under `migrations/`. They are not scripts and
cannot run arbitrary SQL, shells, or programs. Version 1 supports only bounded namespaced KV
operations: `set_if_absent`, `rename`, and `delete`. `corec activate-systemd` validates every
document, applies all previously unseen migration IDs in one SQLite transaction, and records the
IDs in the state store. The Btrfs snapshot remains live until the replacement daemon passes its
health check: a failed migration or health gate restores the entire state subvolume, including the
migration ledger, before the prior generation is restarted.

Filesystem snapshots are not magic transaction systems. External
services, remote APIs, databases, and storage devices may have side
effects that cannot be undone by rolling back a local snapshot.

Plugins performing irreversible operations must declare and communicate
that fact.
