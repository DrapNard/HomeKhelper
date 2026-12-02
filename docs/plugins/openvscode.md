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
host-only `__Host-` Secure, HttpOnly, SameSite=Strict cookie. HTTP requests and WebSocket handshakes
require the exact session host, origin, and cookie. For WebSockets, the gateway forwards only that
already-validated public Host and HTTPS Origin to the loopback-only upstream: the editor uses them
to validate its browser origin even though the TCP connection targets a private container address.
Browser cookies, authorization, and HomeKhelper identity headers are stripped before proxying.
Dashboard content is not served from the editor origin.

The daemon rechecks `file.read` and `file.write` for every live editor session about every 30
seconds, including while a WebSocket is already open. A denial or policy-check error fails closed:
the daemon stops and removes the editor runtime, signals active gateway bridges to close, then
removes its staged workspace. Revocation is therefore bounded by the revalidation interval plus
runtime-stop time; publishing changes also performs its own fresh ACL check.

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
gateway streams HTTP request and response bodies with a 64 MiB per-direction cap instead of
buffering entire transfers in daemon memory; WebSocket frames and messages are capped at 4 MiB.
disposable guest fixture at `tools/openvscode_runtime_vm_e2e.sh` exercises the helper with both
Docker and Podman, using a local digest-pinned HTTP fixture. It checks container identity and
isolation settings, reads the staged file through the loopback port, writes through the container's
configured UID/GID, and verifies the host-side owner and mode.

That fixture validates the helper profile and runtime lifecycle; it is not the production
OpenVSCode image and does not validate the operator's Caddy certificate, wildcard route, or the
full browser-to-editor HTTPS path. Confirm the configured production image starts with the
read-only root filesystem and bounded `/tmp` before enabling the feature for users.

The loopback CDP iframe/worker smoke at `tools/openvscode_cdp_iframe_smoke.py` verifies that the
browser observes HTTP 101 handshakes for the page, iframe, and worker WebSockets and attaches to
their live CDP targets. This is an instrumentation check against its local fixture; it is not
evidence that the production Gitpod image or the complete Caddy HTTPS route completed that
handshake. The full browser E2E remains unvalidated until its guest reaches the production editor
and the test records those live WebSocket handshakes.

The targeted Rust test
`cargo test -p homekhelperd --lib browser_ticket_session_loads_protected_assets_through_local_https_proxy`
uses installed Chromium, an ephemeral self-signed certificate, a local TLS terminator, the real
gateway router, a one-use ticket/session fixture, and a fake editor page. It verifies the browser
redirect and Secure cookie flow and then loads a protected same-origin script asset. It uses only
loopback services and makes no image pulls. This proves the gateway's browser cookie/session
contract against a fixture; it does not verify the production OpenVSCode image, Caddy's own
configuration/certificate, or the authenticated HomeKhelper API launch path.

`tools/openvscode_full_vm_e2e.sh` and `tools/openvscode_browser_vm_e2e.py` prepare a separate
guest-only full-path check against a pinned Gitpod OpenVSCode image. It configures a temporary
Caddy internal wildcard route, exercises the authenticated API and browser editor, then checks
the real staged workspace publish path, including a concurrent-source conflict that must preserve
the user's private editor copy, then checks idle shutdown and workspace cleanup. The browser uses
the authenticated dashboard session and CSRF token for both file writes and publish requests, so
the server-side file authorization checks are exercised at each boundary. Run it through
`tools/container_caddy_route_vm_e2e.sh`; do not launch its VM concurrently with another VM gate.

The VM harness defaults to `HOMEKHELPER_VM_IMAGE_MODE=offline`. Offline provisioning requires a
self-contained Debian 13 cloud QCOW2 of at least 8 GiB at `HOMEKHELPER_VM_BASE_IMAGE` and its
exact SHA-256 in `HOMEKHELPER_VM_BASE_IMAGE_SHA256`. Host preflight rejects non-QCOW2 images,
images with a backing file, and undersized virtual disks before creating a VM. The guest base image
must already contain the packages and images required by the test (Docker, Podman, Caddy,
Chromium, `acl`, `iptables`, `docker-registry`, the pinned OpenVSCode image, and the pinned Nginx
fixture images). Preflight stops before package installation or image pulls if any are missing.
Offline QEMU uses `-nic user,restrict=on,...`;
the only host forwarding is the SSH port explicitly bound to `127.0.0.1`. The runner inspects the
active QEMU process arguments before guest package installation and again after HomeKhelper
installation; it fails closed if the NIC, forward, disk, or pidfile differs from the expected
disposable-VM profile.

The offline host preflight aggregates missing inputs before making a VM: the QCOW2 path and
matching digest, a hash-checked candidate for the current checkout, and the host QEMU/SSH/Chromium tools.
It prints the guest package and image inventory needed in **both** Docker and Podman. To prepare
the inputs, place a preloaded Debian 13 QCOW2 on disk, set its path and digest, and create/verify a
hash-checked candidate for the same checkout with `tools/candidate_artifact.sh create /path/to/candidate`
and `tools/candidate_artifact.sh verify /path/to/candidate`. Then run:

```bash
export HOMEKHELPER_VM_BASE_IMAGE=/path/to/debian13-preloaded.qcow2
export HOMEKHELPER_VM_BASE_IMAGE_SHA256="$(sha256sum "$HOMEKHELPER_VM_BASE_IMAGE" | cut -d ' ' -f 1)"
export HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate
tools/openvscode_offline_preflight_test.sh
HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E=1 \
  HOMEKHELPER_VM_IMAGE_MODE=offline \
  HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=0 \
  tools/container_caddy_route_vm_e2e.sh
```

The preflight test deliberately clears those inputs and confirms that the harness exits before
creating a VM. Run it without preparing or launching a guest to check the diagnostic path. If the
QCOW2 or current candidate is unavailable, the full E2E cannot be completed offline; do not
enable guest egress just to make the test green.

External guest networking is a separate, deliberate opt-in. To permit it, set both
`HOMEKHELPER_VM_IMAGE_MODE=online` and `HOMEKHELPER_ALLOW_GUEST_EXTERNAL_NETWORK=1`. In this mode,
the guest can connect to configured Debian mirrors for packages and public OCI registries for the
pinned OpenVSCode/Nginx images. QEMU still uses user-mode networking with SSH forwarding bound
only to `127.0.0.1`; no host bridge, route, or firewall is configured. The test Caddy route uses
internal TLS and does not contact an external ACME authority. The harness emits a warning before
enabling guest egress. Standalone guest scripts default to offline and reject package installs or
image pulls when prerequisites are absent.
