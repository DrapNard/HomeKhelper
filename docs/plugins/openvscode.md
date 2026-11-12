# OpenVSCode editor sessions

HomeKhelper has an opt-in Linux OpenVSCode session path exposed directly from Files; it is not a
separately registered plugin. It is disabled by default and starts a digest-pinned container only
when the user requests an editor session. The daemon stages one ACL-checked managed file into a
private disposable workspace. The privileged helper applies a read-only root
filesystem, dropped capabilities, no-new-privileges, memory and process limits, an internal
no-egress network, one loopback-published port, and only the staged workspace plus a bounded
`/tmp` tmpfs. The container runs as the daemon account's authenticated socket UID and GID; its
workspace path remains private to that identity.

The daemon waits up to 30 seconds for `GET /` on the published loopback port to return a 2xx
`text/html` response before returning a launch link. It disables proxy environment variables for
this check and rejects non-loopback targets. If the editor does not become ready, it asks the
helper to remove the container and returns an error. The daemon also stops all tracked sessions on
graceful shutdown; a host crash or forced process kill can still bypass this cleanup.

The Files UI offers **Edit a private copy in OpenVSCode** for a managed file. Starting a session
requires `openvscode.start`, `file.read`, and `file.write` access to that exact file. Changes stay
in the disposable copy until **Publish changes** is selected. Publishing rechecks `file.write`,
limits the file to 64 MiB, rejects symlinks and hard links, compares the source SHA-256 and mode
with the values captured at session start, and atomically replaces the managed file. A changed
source returns a conflict and leaves the editor copy available for recovery. Stopping the session
discards the copy. One session is allowed at a time; it expires after five minutes without
authenticated editor traffic (or an active WebSocket) and has a one-hour absolute lifetime.

The Files action menu reports when the runtime is not configured or the account lacks
`openvscode.start`. A ready status means the daemon-side prerequisites and start permission are
present; it does not independently verify the externally managed Caddy route. File-specific ACLs
are checked after the user selects a file and starts a session.

Editor HTML and scripts use a separate HTTPS origin. A one-use launch ticket is exchanged for a
host-only `__Host-` Secure, HttpOnly, SameSite=Strict cookie. HTTP requests and WebSocket handshakes require
the exact session host, origin, and cookie; the gateway strips browser cookies and authorization
headers before proxying to the loopback-only upstream. Dashboard content is not served from the
editor origin.

## Configuration and operational boundary

Enabling the runtime requires Linux, `HOMEKHELPER_PRIVILEGED_SOCKET`, Docker or Podman, external
TLS, and the Caddy provider. Configure these environment variables:

- `HOMEKHELPER_OPENVSCODE_RUNTIME=true`
- `HOMEKHELPER_OPENVSCODE_ORIGIN_SUFFIX` and `HOMEKHELPER_DASHBOARD_ORIGIN`
- `HOMEKHELPER_OPENVSCODE_IMAGE` as an `@sha256:` digest reference
- `HOMEKHELPER_OPENVSCODE_WILDCARD_TLS_ROUTE_READY=true` after the operator installs a wildcard
  certificate and routes the editor hostname suffix to the dedicated loopback gateway
- Optionally, `HOMEKHELPER_OPENVSCODE_PUBLIC_PORT` (default `443`) and
  `HOMEKHELPER_OPENVSCODE_GATEWAY_LISTEN` (default `127.0.0.1:39002`)

The wildcard-route setting is an operator attestation. HomeKhelper does not inspect Caddy's live
configuration or verify that the certificate or hostname route exists. The daemon refuses to
start this feature unless the flag and other required settings are present, but a wrong external
route can still make the editor unavailable or misrouted. Keep the gateway listener on loopback.

## Validation boundary

The daemon and gateway tests cover session ACL checks, one-use tickets, host/origin/cookie
authorization, HTTP and WebSocket proxying, explicit save conflicts, readiness against a fake
loopback HTTP server, helper cleanup after an HTTP health failure, and graceful shutdown. The
disposable guest fixture at `tools/openvscode_runtime_vm_e2e.sh` exercises the helper with both
Docker and Podman, using a local digest-pinned HTTP fixture. It checks container identity and
isolation settings, reads the staged file through the loopback port, writes through the container's
configured UID/GID, and verifies the host-side owner and mode.

That fixture validates the helper profile and runtime lifecycle; it is not the production
OpenVSCode image and does not validate the operator's Caddy certificate, wildcard route, or the
full browser-to-editor HTTPS path. Confirm the configured production image starts with the
read-only root filesystem and bounded `/tmp` before enabling the feature for users.

`tools/openvscode_full_vm_e2e.sh` and `tools/openvscode_browser_vm_e2e.py` prepare a separate
guest-only full-path check against a pinned Gitpod OpenVSCode image. It configures a temporary
Caddy internal wildcard route, exercises the authenticated API and browser editor, then checks
idle shutdown and workspace cleanup. This full-path test has not yet been run; it still requires
the disposable-VM slot and guest-only image registry access.
