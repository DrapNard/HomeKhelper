# Apple Container APFS workload volumes

The Apple Container provider can allocate a dedicated APFS volume for a
workload mount. It requires the privileged helper and an APFS container
previously enrolled by an administrator. The request contains identifiers
and capacity limits; it cannot select a host filesystem path.

A Compose import targeting `apple_container` can declare:

```yaml
services:
  web:
    image: registry.example/web@sha256:<64-hex-digest>
    volumes: [data:/var/lib/web]
volumes:
  data:
    x-homekhelper:
      apfs:
        id: 00000000-0000-0000-0000-000000000001
        container: 00000000-0000-0000-0000-000000000003
        quota_bytes: 1073741824
        reserve_bytes: 104857600
```

Replace both UUIDs with the workload identifier and the administrator-enrolled
APFS container identifier. The same `apfs` object is accepted in an application's
managed-volume declaration. Quota must be at least one MiB and reserve cannot
exceed quota. APFS allocation cannot be combined with `storage_root` or
`btrfs_compression`. Docker/Podman catalog entries currently reject this
allocation because their dedicated APFS adapters have not been implemented.

Creating the application checks central `storage.manage` authorization for
`storage:apfs/<workload UUID>` and `storage:apfs/containers/<container UUID>`,
in addition to the container operation's normal authorization. The helper
creates and mounts a registry-managed APFS volume; only its returned mount
path becomes an Apple Container bind mount. Native Apple Container volumes
remain available when no APFS allocation is requested.

Failed provisioning or runtime creation rolls back only volumes successfully
created by that request. Cleanup failures are reported and require inspection.
An existing allocation is not silently reused or deleted on a conflicting
create request.

Successful allocations persist when the application stops or its container is
removed. Unmount and permanent deletion are separate explicit storage actions.
Automatic mount-on-start and unmount-on-stop lifecycle coordination is not yet
implemented. APFS snapshots and Btrfs compression are not claimed by this
adapter.
