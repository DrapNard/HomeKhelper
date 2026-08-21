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

## App store

An application catalog should be metadata-driven and support multiple
registries.

Installing an application must not grant the application HomeKhelper
plugin capabilities.
