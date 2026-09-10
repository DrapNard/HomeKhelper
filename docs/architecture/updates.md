# Updates and Rollback

HomeKhelper treats an update as activation of a new generation rather
than mutation of an unknown collection of files.

## Update flow

``` text
download/receive generation
        ↓
verify manifest and signatures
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

Filesystem snapshots are not magic transaction systems. External
services, remote APIs, databases, and storage devices may have side
effects that cannot be undone by rolling back a local snapshot.

Plugins performing irreversible operations must declare and communicate
that fact.
