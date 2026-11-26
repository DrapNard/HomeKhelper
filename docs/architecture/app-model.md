# Application Model

HomeKhelper applications are workloads, not HomeKhelper plugins.

## Runtime abstraction

An application declares a runtime requirement.

Possible runtimes:

``` text
runtime.docker
runtime.podman
runtime.native
runtime.system-service
runtime.vm
```

The application manager talks to the runtime through a common interface.

## Application manifest

Illustrative example:

``` yaml
id: jellyfin
name: Jellyfin

runtime:
  type: docker

ports:
  - container: 8096

volumes:
  - source: media
    target: /media
  - source: config
    target: /config
```

The final schema will be versioned separately from plugin manifests.

The current `apps.core` catalog foundation persists metadata-only records with
`manifest_version: 1` and an explicit runtime kind (`docker`, `podman`, `native`,
`system_service`, or `vm`). A catalog entry is not an installed workload and cannot grant plugin
capabilities; installation remains the responsibility of a compatible runtime provider.

The generic catalog API is intentionally small and versioned:

- `list_catalog` requires `app.catalog.view` on `plugin:apps.core`;
- `upsert_catalog` requires `app.catalog.manage` on the individual `app:<id>` resource;
- `remove_catalog` has the same individual-resource authorization and removes metadata only.

Reviewed catalogs can also be imported as a local JSON bundle through `import_catalog`, the Apps
page, or `homectl app catalog import FILE`. A bundle declares `manifest_version: 1` and up to 256
entries. The entire bundle is validated and inserted in one SQLite transaction. Existing IDs are
refused rather than overwritten, so changing a previously approved package remains an explicit,
auditable `upsert_catalog` action. HomeKhelper deliberately does not fetch catalog URLs itself:
the administrator or a future signed-registry provider owns download and signature trust.

In particular, removing a catalog entry never stops, removes, or otherwise changes a workload
that may have been created previously by a runtime provider. This separation lets a future
Windows provider consume the same catalog format without inheriting Linux runtime semantics.

Container catalog records may additionally carry `package.format_version: 1` and an OCI image
reference pinned to `@sha256:<digest>`. Mutable tags are rejected. The package describes an
immutable source only; it still does not cause a pull, container creation, or runtime action.

The Linux Docker and Podman providers create a named workload only from an already present,
digest-pinned package image and use `--pull never` during creation. A separate typed image-pull
operation retrieves only an immutable `@sha256:` reference before installation; it has no
caller-provided runtime arguments. The generic `create` operation optionally accepts a bounded
JSON `command` array (at most 64 argv entries, 16 KiB total); the helper appends those entries
after the image name without invoking a shell. This selects the image's command only and does not
grant host command execution or arbitrary runtime flags. Network policy, ports, volumes, secrets,
and lifecycle composition remain separate reviewed runtime responsibilities. The same constrained Compose
catalog import can target Apple Container on macOS: it remains metadata-only until the Apple
provider validates the platform capability and materializes typed ports, native volumes, and (on
macOS 26+) networks.

Compose is an import format, never a pass-through to `docker compose` or `podman compose`. Its
supported subset is persisted atomically: a conflicting catalog ID leaves no partial project
behind and never replaces an existing reviewed catalog entry. Imported networks are scoped to the
chosen project prefix (`project-default`, `project-private`, and so on), preventing a document
from joining an unrelated application network by naming it `default` or `backend`. Current
managed volumes are intentionally per workload so they can be isolated and backed up as individual
subvolumes; a Compose named volume shared across services is therefore refused rather than being
silently split into unrelated directories.

Compose restart policies other than `no` are explicitly refused. Docker and Podman can restart a
container without going through HomeKhelper's start operation, which would bypass the central ACL
check and the live validation that its managed Btrfs volume is mounted. Use HomeKhelper to start a
workload. Automatic restart will be supported only when HomeKhelper can preserve those checks at
boot and after storage loss.

The subset supports list-form `depends_on` and long-form `condition` values `service_started`,
`service_healthy`, and `service_completed_successfully` for services in the same imported project.
Dependencies must exist, be unique, and form an acyclic graph.
Compose reconciliation creates and starts them before dependents and removes dependents first.
Docker and Podman expose a narrow typed inspect operation for state, configured healthcheck,
health status, and exit code. HomeKhelper waits up to 120 seconds for startup/health and 300 seconds
for successful completion; the inspect call itself is bounded by the remaining wait budget. A
missing healthcheck or unhealthy result fails immediately, and a non-zero completion code fails
the dependent deployment. Unchanged `service_started` dependencies must already be running before
reconciliation. Installing a catalog item individually applies the same condition checks. Older
catalog packages without explicit condition metadata retain `service_started` semantics.

Docker and Podman Compose volumes may declare paired numeric `owner_uid` and `owner_gid` under
`volumes.<name>.x-homekhelper`. The privileged helper applies the requested owner only when it
creates a new managed volume, allowing non-root images to write their data without opening the
directory to everyone. It never recursively changes existing data; a later owner mismatch fails
closed. Host account names and this option for Apple Container are unsupported.

Compose may declare `x-homekhelper.secret_environment` on a service as a mapping from environment
variable names to opaque SecretStore references. The references are carried into the typed app
package and resolved at deployment by Docker and Podman providers. Before each lookup, the provider
asks central policy for `secret.use` on `secret:apps/<reference>`. On Linux the resolved value is
sent only in the typed privileged-helper request and child process environment; on macOS Podman and
Apple Container it is passed only through the short-lived runtime client's process environment,
while the command line contains only the variable name. Values are redacted from Debug output and
never accepted in Compose input or written to the catalog. Ordinary Compose `environment` values
remain unsupported so importing a document cannot persist plaintext credentials.

## App store

An application catalog should be metadata-driven and support multiple
registries.

Installing an application must not grant the application HomeKhelper
plugin capabilities.
