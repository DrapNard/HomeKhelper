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
It does not poll, fetch arbitrary URLs, or build caller-provided source. The optional
`homekhelper-builder.service` is not wired to the daemon plugin manager: the API advertises plugin
installation as unavailable, and `corec builder-serve` refuses build requests until its generated
output can be verified against a public GitHub provenance source. The current UI therefore cannot
install or remove external plugins. See [plugin catalog status](../plugins/registry.md).

The Debian 13 release installer installs the worker binary and its systemd unit alongside
HomeKhelper. Local generation manifests use SHA-256 payload hashes and do not use a signing
authority. The installer checks official HomeKhelper release assets against the SHA-256 digest
published by GitHub Releases; that release digest does not currently verify plugin packages or
builder-generated generations.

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
