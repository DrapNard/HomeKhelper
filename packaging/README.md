# Service installation templates

## Linux bootstrap

For the short interactive installer, use the platform-neutral repository entry point:

```bash
curl -fsSL https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/install.sh | sudo bash
```

It detects the latest public release and presents a small menu for prebuilt binaries or a local
source build, minimal or full built-in plugins, and whether to enable the service. In a noninteractive
shell it defaults to prebuilt binaries, the minimal profile, and enabling the service. It dispatches
to the tagged Linux bootstrap for Debian 13, Fedora, or Arch. All require systemd and Btrfs on
`/var/lib`; the bootstrap never formats or converts a disk.

The current bootstrap supports Debian 13, Fedora and Arch Linux on a systemd host with `/var/lib`
already on Btrfs. It detects the distribution and installs prerequisites through `apt`, `dnf`, or
`pacman`. The published `v0.0.1-alpha.3` source tag can be built on Debian 13 or Fedora:

```bash
curl -fsSL https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/bootstrap-linux.sh \
  | sudo bash -s -- --version 0.0.1-alpha.3 --mode source --profile max --enable
```

Source mode builds the selected public GitHub tag locally. The `v0.0.1-alpha.3` source predates the
Arch installer and plugin profiles, so use it with `--profile max` on Debian 13 or Fedora.

The published `v0.0.1-alpha.4` release adds the current installer and binary installation path:

```bash
curl -fsSL https://raw.githubusercontent.com/DrapNard/HomeKhelper/v0.0.1-alpha.4/packaging/bootstrap-linux.sh \
  | sudo bash -s -- --version 0.0.1-alpha.4 --mode binary --profile minimal --enable
```

Binary mode downloads the matching release archive and checks its SHA-256 against the digest
returned by GitHub's HTTPS Releases API.
`--profile minimal` loads only `system.core`, `apps.core`,
`files.core`, and `audit.core`. Use `--profile max` to keep the full built-in plugin set available,
subject to host support and each provider's explicit runtime configuration. This does not install
or start optional services such as Docker, VPN, DNS, or a reverse proxy. External generation
plugins remain available in either profile. The default profile is `max`.

For a newer tag that includes the current installer, the source-build command is:

```bash
curl -fsSL https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/bootstrap-linux.sh \
  | sudo bash -s -- --version VERSION --mode source --profile max --enable
```

Source mode installs native build prerequisites through `apt`, `dnf`, or `pacman`, then installs
the pinned Rust 1.97.1 toolchain in a temporary unprivileged build account. It clones the exact
`vVERSION` GitHub tag and uses all CPUs available to the process by default. To limit parallel
compilation, use `--build-jobs 4` (replace `4` with the desired number); `--use-all-cpus` explicitly
selects the default. Only the final system installation is performed as root. The temporary
source tree, Rust toolchain, and build account are removed afterward. On Arch, pacman performs its
normal full system sync/upgrade when adding packages to avoid a partial upgrade. Prebuilt mode is
recommended when a published archive is available.

Both modes check that `/var/lib` is already Btrfs before installing packages or changing the
system. The read-only `check-compatibility.sh` preflight reports the distribution and checks CPU
architecture, Btrfs, systemd and the OpenSSL 3 runtime. It also reports CPU count, detected RAM and
free space as informational figures; it does not guess a minimum requirement or run disk tests.
The bootstrap never formats or converts a disk. Review the bootstrap and source-build scripts
before running them as root.

The release workflow builds native x86-64 and ARM64 artifacts, verifies each package, and refuses
to publish until a curated `docs/releases/vVERSION.md` patch-note file exists. Release descriptions
are for users; build logs, test transcripts, internal task instructions, and prompt text stay out of
them. Releases are pre-releases when their tag contains a prerelease suffix.

The online installer asks the fixed `DrapNard/HomeKhelper` GitHub Releases API for the exact tag
and platform asset. It checks the HTTPS response, exact tag, canonical download URL, asset size,
and `sha256:<digest>` field, downloads the archive over HTTPS, and compares SHA-256 before
extraction. No detached release signature, pinned signing key, Sigstore attestation, or GitHub
token is used. Archive metadata, safe paths, and the per-binary hash inventory are still validated
before running the installer. Unauthenticated API access requires the repository to be public;
installation fails if GitHub does not provide an asset digest.

For an offline archive, obtain its expected SHA-256 from the GitHub Release page or API over HTTPS
and provide it explicitly:

```bash
sudo packaging/install-verified-debian.sh \
  --archive /path/to/homekhelper-v1.0.0-linux-x86_64.tar \
  --expected-sha256 64_CHARACTER_SHA256_DIGEST --enable
```

The wrapper dispatches to the Debian, Fedora or Arch installer selected from `/etc/os-release` when
the selected tag includes that platform's installer. The Linux release package contains the HTTPS
entry point and target-matching binaries. One invocation installs
the complete HomeKhelper service set, including `/usr/bin/homekhelper-buildd` and
`homekhelper-buildd@.service`; no separate build-worker installer is needed. The daemon's restricted
privileged helper starts it with an opaque job ID; the browser never calls systemd directly.
Fedora's enforcing SELinux mode is refused until a reviewed policy is shipped; the installer never
disables or weakens SELinux. The wrapper and verifier should themselves come from the public
repository or a previously installed release, never from an unverified archive.

This installs the daemon and its isolated `homekhelper-buildd@.service` worker. The **Server
settings → Updates** page submits system generations and trusted plugin builds through the daemon
API; it never invokes shell commands from the browser.
The worker also exposes a read-only host check, available after installation as
`homekhelper-buildd --compatibility-check` or `homekhelper-buildd --compatibility-check --json`.
It runs without root for this command and exits non-zero if a required compatibility check fails.
For core updates, the page first refreshes the root-pinned GitHub digest snapshot, downloads and
stages the matching release as a hash-only generation, then presents a separate **Install
generation** action. Activation remains the administrator's explicit choice and uses the existing
health-gated rollback path. The network-enabled preparer writes only under the root-only
`/var/lib/homekhelper-privileged/core-release-prepared` directory; buildd remains offline. A
successfully installed candidate is removed, and abandoned root-only candidates are pruned after
seven days when the next preparation begins.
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
and the policy is not included in release packages; Fedora Enforcing installation therefore still
fails closed.
`--allow-unsupported-filesystem` is available only to explicitly exercise installs on disposable
development/test guests without Btrfs; it disables the managed-state filesystem guarantee and
must not be used for production installations. The installer also requires `python3` for
structured health checks and the distribution's `acl` package for
managed Btrfs backup snapshots.
Before archive verification, the wrapper checks for `python3`, `sha256sum`, `stat`, and `tar`; if
one is missing it names the package to install instead of failing later with a tool-specific error.
The raw installer separately checks the systemd, Btrfs, and ACL tools
needed by the selected host configuration.

The lower-level `install-debian.sh` accepts an artifact directory for development and VM testing on
Debian 13, Fedora or Arch Linux (`install-fedora.sh` and `install-arch.sh` are distribution entry points);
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
an upgrade while the host is running, the next installer run also replays that snapshot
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

On Debian 13, Fedora and Arch Linux, the production path is the GitHub-digest release wrapper above. Fedora's
default SELinux enforcing configuration remains unsupported until a reviewed HomeKhelper policy is published.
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
release packager includes those three items together when the executable is present; the release
verifier and installer reject incomplete sets. The candidate and source-based installer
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

## Optional plugin builder service

The Linux release installs `homekhelper-builder.service` disabled. When configured, it runs as the
separate `homekhelper-builder` account, accepts one request at a time, and binds only to loopback
port 9444. Its systemd unit has no Linux capabilities and is limited to one CPU, 4 GiB of memory,
and 64 tasks. HomeKhelper's administration UI enables plugin install and removal only when the
client is configured.

The builder uses a catalog URL served by `raw.githubusercontent.com` that pins a full Git commit
SHA. Each plugin package also pins its public source commit and release asset. `corec` verifies the
catalog entries and source files while publishing or fetching packages. Before staging a returned
generation, the daemon's plugin-builder client independently verifies the plugin source commit,
GitHub Release asset and its published SHA-256 digest. The privileged generation worker then
checks the candidate's generation ID, target, manifest and payload hashes before installation; it
does not fetch plugin URLs. The catalog is unsigned by design; there is no external signing-key
authority. The
catalog owner and GitHub repository still need to be trusted, and digest verification does not
establish that a plugin is benign.

## Root-pinned Linux core updates

Each Linux GitHub Release includes a target-specific `*-core-payloads.json` asset. It binds the
released `homekhelperd` binary and all release web assets to their generation payload paths. After
installing the release's `corec`, an administrator can refresh the root-owned, offline verifier
snapshot explicitly:

```bash
sudo /usr/bin/corec refresh-core-release --tag vVERSION --target linux-x86_64
```

Use `linux-aarch64` for ARM64. The refresh command checks GitHub's HTTPS Release API SHA-256 for
the exact manifest asset. `homekhelper-buildd` then verifies changed generations offline: daemon
and web payloads must match the pinned manifest, and plugins/migrations must remain identical to
the active generation. Until the refresh succeeds, changed core generations are rejected. No
external signing key or signing authority is used; GitHub and repository access remain the trust
boundary.

A public catalog is not currently published by this repository. Until one is published, plugin
installation remains unavailable on a fresh install. A catalog maintainer can prepare a
hash-only generation to use as the builder's baseline and then configure the service:

```bash
sudo packaging/homekhelper-builder-setup.sh server \
  --catalog-url https://raw.githubusercontent.com/OWNER/REPOSITORY/FULL_40_CHARACTER_COMMIT/catalog/index.json \
  --base-generation /srv/homekhelper/baseline
```

The baseline must be a readable generation directory for this Linux target; `corec verify` checks
its payload hashes and target before `corec builder-import-base` puts a copy in the root-protected
builder cache. `--registry-ca-certificate /root/registry-ca.pem` is available only for a
self-hosted catalog endpoint; the production GitHub catalog uses normal HTTPS certificate
verification. The command creates a random bearer token, enables the service only after the
baseline import and configuration succeed, and prints the path from which to transfer the token.
No generation key, registry public key, response key, `systemd-creds` key, or signature is created.

Disable or re-enable the configured service without removing its token, request cache, or imported
baseline:

```bash
sudo packaging/homekhelper-builder-setup.sh server-disable
sudo packaging/homekhelper-builder-setup.sh server-enable
```

`server-enable` validates the exact managed configuration and waits for the loopback health
endpoint to report `ready`. `/healthz` reports bounded response-cache use and free bytes on the
builder state filesystem; the service refuses requests when its reserved headroom is low. This
protects its own staging and cache from starting on an already constrained filesystem, but does
not reserve space from unrelated processes.

For remote access, place an operator-managed HTTPS reverse proxy in front of loopback port 9444
with a valid certificate, strict route to `/api/v1/plugins/build`, explicit client allowlist, and
request limits. The Nginx example at `packaging/reverse-proxy/nginx/homekhelper-builder.conf`
denies clients until its reserved documentation address is replaced. Do not expose port 9444
directly or pass client-supplied identity headers through the proxy. The client uses HTTPS with
redirects disabled, TLS hostname verification, optional private-CA trust, and a random bearer token.

On a HomeKhelper client, transfer the bearer token through a trusted channel and configure the
HTTPS endpoint together with the same immutable catalog commit configured on the builder:

```bash
sudo packaging/homekhelper-builder-setup.sh client \
  --endpoint https://builder.example.net/api/v1/plugins/build \
  --catalog-url https://raw.githubusercontent.com/OWNER/REPOSITORY/FULL_COMMIT/catalog/index.json \
  --token-file /root/transfer/builder.auth.token
```

`--ca-certificate /path/to/private-ca.pem` is optional for an operator-managed private CA. The
daemon fetches this exact immutable catalog from `raw.githubusercontent.com`, sends its SHA-256 to
the builder, and rejects a different catalog digest. Before staging, it verifies every returned
plugin against the matching catalog entry, the pinned source commit, and the SHA-256 digest and
bytes of the GitHub Release asset. The privileged worker remains offline and independently checks
the generation's payload hashes and target before installation. No response public key or separate
artifact-signing authority is used.

Remove a configured client with `sudo packaging/homekhelper-builder-setup.sh client-remove`. The
command accepts only its exact managed configuration, moves credentials to a root-only temporary
directory, restarts the daemon without builder access, and restores the configuration if that
restart fails. A legacy client configuration with the retired response public-key field can also
be removed through this command; that key is not used by current HomeKhelper.

The builder reads these server-side environment values from its root-owned service environment
file:

```text
HOMEKHELPER_BUILDER_REGISTRY_URL=https://raw.githubusercontent.com/OWNER/REPOSITORY/FULL_COMMIT/catalog/index.json
HOMEKHELPER_BUILDER_AUTH_TOKEN_FILE=/etc/homekhelper-builder/auth.token
HOMEKHELPER_BUILDER_BOOTSTRAP_BASE_GENERATION_ID=<verified-baseline-generation-id>
```

The base must match the builder target. The service never accepts source archives, shell
commands, registry keys, or signing keys from a caller. Install/update requests use the configured
catalog and complete dependency closure; removal uses the current typed protocol. Completed
responses are stored in a private SQLite request cache so an identical request ID can safely replay
the original response, while a reused ID with different fields is rejected. Builders remain
target-specific. The current public catalog is a prerequisite for a live plugin install test.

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
the package daemon or the verified current generation. The daemon remains unprivileged and executes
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
