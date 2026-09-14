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

Container catalog records may additionally carry `package.format_version: 1` and an OCI image
reference pinned to `@sha256:<digest>`. Mutable tags are rejected. The package describes an
immutable source only; it still does not cause a pull, container creation, or runtime action.

The Linux Docker and Podman providers can create a named workload only from an already present,
digest-pinned package image. Their typed privileged request uses `--pull never`; image retrieval,
network policy, ports, volumes, secrets, and lifecycle composition remain separate reviewed
runtime responsibilities.

## App store

An application catalog should be metadata-driven and support multiple
registries.

Installing an application must not grant the application HomeKhelper
plugin capabilities.
