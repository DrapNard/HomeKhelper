# Service installation templates

## Debian bootstrap

For a host whose `/var/lib` is already on Btrfs, the checked-in Debian bootstrap combines missing
Debian prerequisites, operator-pinned release-key import, and the signed HTTPS installer:

```bash
sudo packaging/bootstrap-debian.sh \
  --archive-url https://releases.example.net/HomeKhelper/v1.0.0/homekhelper-v1.0.0-linux-x86_64.tar \
  --public-key /root/keys/homekhelper-release.pub.pem \
  --key-id release-2026 \
  --fingerprint CONFIRMED_64_CHARACTER_SHA256_FINGERPRINT \
  --enable
```

The URL, public key, and fingerprint are operator-supplied. The fingerprint must be confirmed
through a trusted channel independent of the key and release host; this project has not provisioned
a production release channel or signing key. The bootstrap installs only missing `acl`,
`btrfs-progs`, `curl`, and `python3` packages from configured APT sources. It never formats or
converts a disk. The bootstrap script itself must also come from a trusted source.

For a production Debian 13 or Fedora installation, use the signed release wrapper. It verifies the detached
Ed25519 signature and archive digest against the operator-provisioned trust root before extraction,
checks the signed target/metadata and artifact digest inventory, extracts into a private temporary
directory, and only then invokes the raw installer:

```bash
sudo packaging/install-verified-debian.sh \
  --archive /path/to/homekhelper-v1.0.0-linux-x86_64.tar \
  --manifest /path/to/homekhelper-v1.0.0-linux-x86_64.manifest \
  --signature /path/to/homekhelper-v1.0.0-linux-x86_64.sig \
  --trust-directory /etc/homekhelper/release-trust --enable
```

The same wrapper dispatches to the signed Debian or Fedora installer selected from `/etc/os-release`.
The signed Linux bundle must contain the verified and HTTPS installer entry points and
target-matching Linux binaries.
One invocation installs the complete HomeKhelper service set, including `/usr/bin/homekhelper-buildd`
and `homekhelper-buildd@.service`; no separate build-worker installer is needed. This systemd unit
is started for each verified deployment job and remains idle between jobs. The daemon's restricted
privileged helper starts it with an opaque job ID; the browser never calls systemd directly.
Fedora's enforcing SELinux mode is refused until a reviewed policy is shipped in a signed release;
the installer never disables or weakens SELinux. Fedora hosts need `policycoreutils` so the installer
can determine SELinux state. The wrapper and its verifier must themselves come from a trusted bootstrap source or a previously
verified release. Never execute them from an unverified archive. Provision the trust directory and
public key through a separate trusted channel, and confirm its fingerprint before importing it;
see the [release trust procedure](../operations/release-readiness.md#release-archive-trust-and-key-rotation).

For an HTTPS-hosted signed release, the URL entry point fetches only the files for the host
architecture and then calls the same signature-verifying installer. The trust directory and its
public key must already be provisioned out of band:

```bash
sudo packaging/install-from-url.sh \
  --archive-url https://releases.example.invalid/HomeKhelper/v1.0.0/homekhelper-v1.0.0-linux-x86_64.tar \
  --trust-directory /etc/homekhelper/release-trust \
  --enable
```

The matching `.manifest` and `.sig` files are fetched beside the archive URL. The older
`--base-url URL --version VERSION` form remains available for release hosts that group each version
in a directory.

This installs the daemon and its isolated `homekhelper-buildd@.service` worker. The **Server
settings → Updates** page then submits signed system generations and trusted plugin builds through
the daemon API; it never invokes shell commands from the browser. The URL entry point does not
download or trust the signing key, and does not bypass release signature verification. Install
`curl` before using the URL entry point.
For a read-only readiness report, run `packaging/fedora-selinux-readiness.sh`. It fails closed if
SELinux state cannot be determined and reports Enforcing as blocked until service integration has
validated a dedicated policy. A permissive or disabled result is not evidence that such a policy is
ready; the report and installer do not change the host's SELinux mode. The corresponding regression
check is `bash tools/fedora_selinux_readiness_test.sh`.
The shipped Linux binaries require the OpenSSL 3 runtime (`libssl.so.3`). Fedora 45 packages this
ABI as `openssl3-libs`; earlier Fedora releases may provide it through `openssl-libs`. The installer
checks for the library before changing the system and reports the missing runtime package.
Current Fedora 45 validation found no AVCs with the stock targeted policy because systemd runs
these services as `unconfined_service_t`. That verifies startup under enforcing mode only; it is
not evidence of an application-specific SELinux confinement policy, so enforcing installs remain
blocked until a reviewed policy is shipped.
The source policy in `packaging/selinux/` now has a disposable Fedora 45 Enforcing check for the
SMB share path: one managed share was created, updated, removed, and a failed apply restored the
empty definition and fragment. This does not validate the other privileged providers, package
upgrade/recovery, or all helper operations. The installer activation guard remains hard-disabled,
and the policy is not included in signed packages; Fedora Enforcing installation therefore still
fails closed.
`--allow-unsupported-filesystem` is available only to explicitly exercise installs on disposable
development/test guests without Btrfs; it disables the managed-state filesystem guarantee and
must not be used for production installations. The installer also requires `python3` for
structured health checks and the distribution's `acl` package for
managed Btrfs backup snapshots.
Before signature verification, the signed wrapper checks for `python3`, `openssl`, `sha256sum`,
`stat`, and `tar`; if one is missing it names the package to install instead of failing later
with a tool-specific error. The raw installer separately checks the systemd, Btrfs, and ACL tools
needed by the selected host configuration.

The lower-level `install-debian.sh` accepts an artifact directory for development and VM testing on
Debian 13 or Fedora (`install-fedora.sh` is the Fedora entry point);
calling it directly does not authenticate a release archive. It
creates the dedicated `homekhelper` service account, private Btrfs state subvolume, and service units;
`homekhelperd` never runs as root. The installer refuses non-Btrfs managed state by default. Its
`--allow-unsupported-filesystem` exception is for isolated development/testing only and does not
provide SnapshotFS guarantees. Install Debian's `acl` package and `python3` before installing
HomeKhelper; the installer checks for both `setfacl` and `python3`. The privileged helper uses ACLs
to expose leased read-only Btrfs backup snapshots to the daemon service account, while Python
provides structured health-response validation in one-shot installer diagnostics and recovery.

Before replacing binaries or units, the installer writes a private, digest-checked snapshot and
recovery manifest. A root-owned one-shot systemd service replays a complete pending snapshot at
boot, before the daemon and privileged helper start. It restores files and unit enablement, then
lets systemd start the recovered units normally. If power loss or a forced termination interrupts
an upgrade while the host is running, the next signed installer run also replays that snapshot
before starting a new transaction. The read-only diagnostic
command is installed at `/usr/bin/homekhelper-diagnostics`; it checks installed file digests,
service health and pending recovery state. It is covered by the same transactional rollback journal
as the daemon and systemd units. An administrator can request recovery explicitly:

```bash
sudo /usr/lib/homekhelper/recover-debian-install.sh --recover
```

Run the installed diagnostic check after installation or upgrade:

```bash
sudo /usr/bin/homekhelper-diagnostics
```

Recovery restores captured file contents, modes, unit enablement and active state, then checks the
daemon health endpoint when it was previously active. It leaves changed files at originally absent
paths untouched and preserves snapshots whose manifest is missing or invalid for manual review.

## Linux / systemd

On Debian 13 and Fedora, the production path is the signed release wrapper above. Fedora's default
SELinux enforcing configuration remains unsupported until a signed HomeKhelper policy is published.
For isolated development
or VM integration tests only, the raw installer can accept local build artifacts:

```bash
sudo packaging/install-debian.sh --artifacts /path/to/release-artifacts
sudo packaging/install-debian.sh --artifacts /path/to/release-artifacts --enable
```

The second invocation is intentionally explicit: it starts `homekhelperd` and the restricted
helper only after `systemd-analyze verify` succeeds. It does not start WebDAV until a WebDAV
share exists: the unit requires the typed `/etc/homekhelper/webdav.json` generated by the helper.
`StateDirectory=homekhelper` gives the daemon its private `/var/lib/homekhelper` directory.
Only daemon-owned application state belongs there. The installer creates the separate
`/var/lib/homekhelper-privileged` root as `root:root` mode `0700`; the daemon unit does not receive
write access to it. The privileged helper keeps its WireGuard ownership inventory, external
firewall intent and default managed container volumes below that root. On upgrade, a legacy
container-volume directory is moved only when its top directory is a real `root:root` mode-`0700`
directory and the new destination is absent. The installer stops both services first and records
the move for rollback/recovery. Ambiguous or unsafe paths are preserved and require manual
recovery; the installer does not merge or delete either copy.

Legacy WireGuard/firewall records are imported only from single-link regular files owned by root
with mode `0600`, opened without following symlinks and checked against their typed policy. The
helper keeps root-only backups, leaves legacy originals in place, and records a durable migration
receipt so an old daemon-writable parent can never trigger a later re-import. If validation fails,
the helper stays fail-closed and reports recovery guidance; inspect and preserve the legacy files
before manually reapplying the intended configuration.

The daemon remains loopback-only unless an administrator explicitly sets a listener and confirms
that TLS is terminated by a reverse proxy. The unit does not grant root access or access to
arbitrary host paths.

The default Linux artifact set uses the flat core-WASM runtime and omits Wasmtime. Component-model
execution is an optional Linux package feature: include the separately built
`homekhelper-wasm-component-worker` executable with both its service and socket templates. The
release packager includes those three items together when the executable is present; the signed
release verifier and installer reject incomplete sets. The candidate and source-based installer
VM build scripts compile the worker only when `HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER=1` is set.
Without the optional worker socket, core-WASM plugins continue to run and component-model plugin
invocation reports that the worker is unavailable.

When a reverse proxy must preserve a Tailnet client's address for policy evaluation, set
`HOMEKHELPER_TRUSTED_PROXY_IPS` to the exact IP address(es) of the direct proxy peer, for example
`127.0.0.1`. HomeKhelper then accepts only a single-address `X-Forwarded-For` value from that
peer. Do not use broad ranges, pass client-supplied forwarding headers through unchanged, or set
this option when the daemon is directly exposed: all other forwarded identity remains fail-closed.

To enable actual SMB/NFS/WebDAV share application on Linux, also install
`systemd/homekhelper-privileged.service`. It is a separate root helper with a single typed Unix
socket protocol; the socket is readable only by the `homekhelper` group. Before enabling either
unit, create `/srv/homekhelper/shares` as the managed share root and install the provider
software deliberately. The helper validates, renders, validates again, applies and rolls back
provider configuration, but it never accepts arbitrary shell commands. Do not enable this unit
on a machine whose Samba/NFS/WebDAV installation has not been reviewed.

The privileged helper runs with the host device namespace visible so its typed storage operations
can verify block-device identity, mount filesystems, and manage encrypted volumes. Keep its Unix
socket restricted to the `homekhelper` group and do not add a general command-execution operation.

## Optional remote plugin builder

The Linux release installs `homekhelper-builder.service` but leaves it disabled. The daemon has
an optional `EnvironmentFile` which is absent by default, so a normal install neither starts a
builder nor contacts one. The builder runs as the separate `homekhelper-builder` account, has a
single request slot, and binds only to loopback port 9444. Its systemd unit also grants no Linux
capabilities and caps the service at one CPU, 4 GiB of memory, and 64 tasks; operators can tune
those ceilings with a reviewed systemd drop-in on a dedicated build host.

To explicitly configure a builder host, prepare a signed baseline generation, its private
generation key, and at least one trusted registry public key. Private generation keys must already
be root-owned with mode `0600` or tighter. Run:

```bash
sudo packaging/homekhelper-builder-setup.sh server \
  --registry-url https://registry.example.net/index.json \
  --registry-key /root/keys/registry.pub \
  --generation-key /root/keys/generation.key \
  --base-generation /srv/homekhelper/signed-baseline
```

For a private HTTPS registry, add `--registry-ca-certificate /root/keys/registry-ca.pem`. This
optional CA is trusted only by the builder's registry client. It must be a root-owned regular PEM
file, not a symlink, at most 1 MiB, and not writable by group or other users. Normal TLS hostname
and certificate-chain checks remain enabled. The separate client `--ca-certificate` option trusts
the HTTPS endpoint in front of the builder.

The command derives the generation public key from the supplied root-owned private key, then
verifies that it authenticates the baseline before importing it. It encrypts the generation key
and a distinct Ed25519 response-signing key with the host credential key from `systemd-creds`,
and stores only root-owned mode-`0600` ciphertext in `/etc/credstore.encrypted`. The systemd unit
loads those encrypted credentials into its service-private runtime credential directory; the
builder reads them from there while running. The temporary response private key is kept in a
root-only setup directory and removed after provisioning. No private signing key is stored as a
plaintext service-owned file, passed in command arguments, or returned by diagnostics. The setup
also creates a random bearer token and enables `homekhelper-builder.service` only after the signed
baseline has been verified and imported. It prints the response public-key path and the private
token path to transfer securely to client hosts. Preserve the root-owned credential ciphertext and
systemd host credential key for recovery; use an operator-managed signing-key rotation before
replacing either signer.

Pause or resume the optional builder service without discarding its credentials, request cache or
imported base generations:

```bash
sudo packaging/homekhelper-builder-setup.sh server-disable
sudo packaging/homekhelper-builder-setup.sh server-enable
```

`server-disable` stops and disables the service while preserving its configuration and state.
`server-enable` validates the managed key ownership/modes, starts the service, and requires its
loopback health endpoint to report `ready`. It refuses unsafe credentials before activating the
unit. Debian package upgrades preserve the builder state and restart the unit only when it was
active before the upgrade. Keep the optional service disabled when the host is not serving builds.

The loopback `/healthz` response reports cache use and free bytes on the builder state filesystem.
The service refuses new build requests below its minimum headroom reserve (two maximum-size
responses plus 256 MiB); health returns `low_disk` and HTTP 503 there. This protects the bounded
response cache and staging workflow from starting with an already constrained filesystem, but does
not reserve disk space against unrelated processes. Run the builder on a host with separately
monitored storage capacity. The Debian package check also parses the shipped unit with
`systemd-analyze verify` inside an isolated temporary root; it does not activate a host service.

The builder process itself is plain HTTP on loopback only. For remote access, configure the
operator's HTTPS reverse proxy with a valid certificate, exact client address allowlist, request
rate limit and a strict route to `/api/v1/plugins/build`. A hardened Nginx example is included at
`packaging/reverse-proxy/nginx/homekhelper-builder.conf`; it denies all clients until its reserved
documentation address is replaced. The example accepts only `POST`, bounds request rate and
concurrent connections per client, and keeps the body limit small because builds are selected by
signed package metadata rather than source uploads. Do not expose port 9444 directly or forward
client-supplied identity headers. The daemon uses HTTPS with redirects disabled, optional private-CA
pinning, constant-time bearer-token authentication, and Ed25519 verification of each returned generation
before it reaches the install pipeline. This transport token is independent of the signed request
and response data.

On each HomeKhelper client, copy the bearer token and response public key over a trusted channel,
then configure the daemon explicitly:

```bash
sudo packaging/homekhelper-builder-setup.sh client \
  --endpoint https://builder.example.net/api/v1/plugins/build \
  --token-file /root/transfer/builder.auth.token \
  --response-public-key /root/transfer/response.pub
```

Pass `--ca-certificate /path/to/private-ca.pem` when the HTTPS endpoint uses an operator private
CA. This writes the daemon-owned token copy and root-owned public trust anchor, then restarts only
`homekhelperd.service`. The server and client setup commands are separate, so the builder may run
on a dedicated build host. `homekhelper-diagnostics.sh` reports whether the optional service is
active and whether the client is configured; it never prints endpoints, keys or credentials.

To remove a client configuration created by this setup flow, run
`sudo packaging/homekhelper-builder-setup.sh client-remove`. It accepts only the exact managed
configuration shape and expected ownership/modes, stages the config and credentials under a
root-only temporary directory, and restarts the daemon without builder settings. If the restart
fails, it restores the staged files and retries the daemon with the original configuration. If
automatic recovery also fails, it leaves the root-only staging directory in place and prints its
path for manual recovery.

The required environment values are:

```text
HOMEKHELPER_BUILDER_REGISTRY_URL=https://registry.example.net/index.json
HOMEKHELPER_BUILDER_REGISTRY_PUBLIC_KEYS=/etc/homekhelper-builder/registry.pub
HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE=/etc/homekhelper-builder/auth.token
```

The signing-key paths are supplied by `LoadCredentialEncrypted=` in the systemd unit, not by the
environment file. The ciphertext lives in `/etc/credstore.encrypted` as two root-owned mode-`0600`
files. `systemd-creds` must be available; setup initializes the host credential key if needed and
fails closed if it cannot encrypt the signing keys. On the first `server-enable` after upgrading
an older builder installation, the setup command encrypts its legacy signing keys, removes any old
environment overrides, reloads and restarts the service, and removes the plaintext files only
after the service reports healthy. If startup fails, the plaintext files remain for recovery and
the encrypted credentials remain available for a retry. New setups never create plaintext key
files.

Provision the matching daemon credential separately, for example
`HOMEKHELPER_PLUGIN_BUILDER_TOKEN_FILE=/etc/homekhelper/builder.token`. Both files must contain
the same random 43-character base64url token, have no group/other permissions, and be owned by
the service account that reads each file. The token is never passed on the command line or logged.

Multiple registry public-key paths are comma-separated. An optional
`HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID` names the imported baseline used when a
daemon has not yet selected a generation.

The builder never accepts source archives or arbitrary commands. An operator imports an exact
signed base generation into its local cache:

```bash
sudo -u homekhelper-builder corec builder-import-base /path/to/generation \
  --base-cache /var/cache/homekhelper-builder/bases \
  --trusted-public-key /etc/homekhelper-builder/generation.pub
```

The base must match the builder target and use the generation key that signs new outputs.
Install/update requests resolve only through the fixed signed registry configured on the server;
removal uses the existing v2 protocol. The service stores completed response bytes in a private
SQLite request cache, so an identical `(operation, request_id)` retry returns the original signed
response and a reused ID with different fields is rejected. Builders are target-specific, and
uncached bases must be imported explicitly before they can be used. To serve an initial install
request whose `base_generation_id` is null, set
`HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID` to an imported baseline ID. The response still
binds the null base requested by the daemon; the server uses only the configured baseline payload.

For Samba, an administrator must add the following explicit include to the `[global]` section of
the reviewed `/etc/samba/smb.conf` before enabling HomeKhelper share application:

```text
include = /etc/samba/homekhelper.d/shares.conf
```

The Linux installer creates `/etc/samba/homekhelper.d` as a root-owned `0755` directory. If
Samba is installed later, the directory is already ready for the fragment. HomeKhelper writes
only its `shares.conf` fragment and validates it with `testparm`; the main Samba configuration
remains administrator-managed.

The helper refuses to edit the administrator-owned main Samba configuration or apply SMB shares
until this include is present.

The optional Tailnet policy bridge is off by default and does not appear in the web UI. Enable
`HOMEKHELPER_TAILNET_POLICY=true` only alongside an absolute,
administrator-reviewed `HOMEKHELPER_TAILNET_STATUS_COMMAND` path to the local Tailscale CLI. The
same client interface works with Tailscale or Headscale; the bridge is policy context, never a
replacement for HomeKhelper ACLs.

## macOS / launchd

Install reviewed, pre-built macOS artifacts with:

```bash
sudo packaging/install-macos.sh --artifacts /path/to/release-artifacts --enable
```

The installer allocates a dedicated disabled-login `homekhelper` account only when absent and
preserves existing UID/GID records, including an existing service account's primary group. It
rejects an existing login account or invalid service identity. The helper additionally checks
the connecting UID even when the preserved primary group is shared. It validates the plists
before stopping existing services, installs fixed root-owned
executables, resolves the generation, and reloads the LaunchDaemons. Without `--enable`, loaded
HomeKhelper jobs are stopped and the replacement services remain disabled.

`/Library/Application Support/HomeKhelper` and its `generations` directory must be root-owned,
mode `0755`. The `current-daemon` executable link resides in that protected parent. The private
`state` child is owned by `homekhelper`, mode `0700`; it contains `homekhelper.db`, managed files
and the build inbox. The launchd template uses that child for both `HOME` and
HomeKhelper state; this gives optional Apple Container a private, deterministic user-state
directory without inheriting a login user's environment. Its owner-private umask prevents newly
created local files from being exposed to other accounts. Install both
`launchd/org.homekhelper.daemon.plist` and
`launchd/org.homekhelper.generation-resolver.plist` as system daemons only after validating them
with `plutil -lint`. The resolver is a narrow root-owned one-shot service: it atomically selects
the package daemon or the signed current generation. The daemon remains unprivileged and executes
only that resolved link.

The installer refuses the earlier layout with a daemon-owned parent, because the daemon could
replace even root-owned children there. To migrate an earlier test installation, stop its
HomeKhelper LaunchDaemons first, back up its database and daemon data, create the private `state`
child, then move the database (including any SQLite `-wal`/`-shm` files), managed files, build
inbox and other reviewed daemon data into that child. Preserve the service account UID and its
data ownership. Change ownership of the parent to `root:wheel` and its mode to `0755`, then rerun
the installer. Do not recursively change ownership of `generations` or `current-daemon`, or move
them into daemon-writable state. Existing artifacts must be reverified through the generation
resolver before starting the daemon.

The launchd template also preserves the default loopback listener. Do not add an exposed listener
without HTTPS termination and `HOMEKHELPER_EXTERNAL_TLS=true`.
