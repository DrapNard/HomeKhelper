# Docker Hub app discovery

`docker-hub.store` is a compile-time provider registered when either the Docker or Podman runtime is enabled and its local executable is available. It adds repository discovery to the Applications workspace without changing `apps.core` catalog behavior. A Podman-only installation can resolve an image digest and select Podman as the deployment runtime without installing Docker.

The provider searches public images by free-text phrase through Docker Hub's fixed `/v2/search/repositories/` HTTPS endpoint. It requests only page 1 with a page size of 25, caps response bytes, and never follows Docker Hub's returned `next` URL. User text is encoded as a query parameter; it cannot choose an endpoint or pagination target. Redirects are disabled and requests have bounded timeouts.

Search results are validated as repository names and canonicalized (`nginx` becomes `library/nginx`). The UI then resolves a selected tag through Docker's fixed anonymous token and OCI Registry endpoints. Search accepts no credentials, arbitrary URLs, or image references.

Discovery returns metadata only. The UI requires the user to select a tag and resolve it to `repository@sha256:<digest>` before saving a catalog definition. Saving uses `app.catalog.view` for discovery and the existing `apps.core` `preflight_catalog` plus `app.catalog.manage` authorization. Deployment remains a separate user action and rechecks `app.manage` before runtime operations; container providers enforce their existing secret access policy when creating a workload.

The API returns at most 25 public repository results per query. Results are metadata only; tag resolution returns an immutable digest before the user can save a catalog definition.

The workspace does not invent a Docker fallback when no container runtime is installed. It disables adding a discovered image and asks an administrator to install and enable Docker or Podman first. A Podman-only host offers Podman as the deployment choice.

The provider's real HTTP implementation is covered by a local loopback fixture for search, tags, anonymous token retrieval, and digest resolution. The fixture-only endpoint injection is private to the module tests; production construction keeps HTTPS-only requests to fixed Docker Hub endpoints. This does not replace a live Docker Hub or container deployment acceptance run.
