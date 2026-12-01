# Release Readiness and Operations

This is a release decision checklist, not a claim that every pre-alpha build is production-ready.
A release owner records the command output, operating-system image, artifact digest, and any
exception for every gate below. A failed or skipped required gate blocks a V0 release.

## Safe host-independent preflight

Run this on the exact commit proposed for release:

```bash
make release-preflight
make reproducibility-check
```

It runs formatting, documentation-link/fence validation, packaging security checks, strict
Clippy, unit tests, RustSec audit, and the release daemon performance budget. It neither formats
disks nor starts optional network services. `make reproducibility-check` independently builds the
optimized daemon and `corec` from two normalized source copies and requires byte-identical outputs.
CI runs this check in a separate Linux job. The current check covers one Linux toolchain and host;
it does not establish cross-toolchain or cross-architecture reproducibility.

## Clean tagged release packages

Build target binaries on their native CI runners and package them from a clean checkout of the
annotated `vVERSION` tag. The packager rejects a mismatched tag, dirty source tree, missing binary,
or wrong target architecture, then emits a deterministic source-free archive with release metadata
and an `ARTIFACTS.sha256` inventory.

```bash
tools/release_package.sh dist/linux-x86_64 1.0.0 linux-x86_64 dist/homekhelper-v1.0.0-linux-x86_64.tar
tools/release_package.sh dist/linux-aarch64 1.0.0 linux-aarch64 dist/homekhelper-v1.0.0-linux-aarch64.tar
tools/release_package.sh dist/macos-x86_64 1.0.0 macos-x86_64 dist/homekhelper-v1.0.0-macos-x86_64.tar
tools/release_package.sh dist/macos-aarch64 1.0.0 macos-aarch64 dist/homekhelper-v1.0.0-macos-aarch64.tar
```

Publish the platform archive as an asset of the matching public GitHub Release in
`DrapNard/HomeKhelper`. The online installer requests the exact release tag over HTTPS, selects the
canonical platform filename, and requires GitHub's `assets[].digest` value in `sha256:<64 lowercase
hex>` form. It verifies the HTTPS download against that digest before extraction. No detached
release signature, pinned signing key, Sigstore attestation, GitHub token, or separate signature
authority is involved. Keep the release tag and archive name unchanged after publication; GitHub's
release API digest and HTTPS transport are the trust source for installs. A release must be public
for unauthenticated API access. The installer refuses releases whose API response lacks a digest.

The archive itself is still checked for target metadata, safe relative file paths and regular-file
only contents. Before the distribution installer runs, the release's `ARTIFACTS.sha256` inventory
is checked against the installed binaries. For manually transferred archives, pass the SHA-256
obtained from the GitHub Release API or release page to `install-verified-debian.sh` using
`--expected-sha256`.

CI builds the Linux ARM64 release workspace natively on `ubuntu-24.04-arm`, checks that the required
executables are AArch64 ELF files, and packages/extracts a temporary archive to validate target
metadata and payload digests. This is a staging check; publishing requires the repository's normal
review and release process. The optional ARM64 Debian VM test boots a disposable QCOW2 guest under
single-vCPU QEMU TCG, installs the package, checks health, and exercises archive-digest rejection,
upgrade rollback and recovery. It has not been run unless a recorded execution is attached to the
release decision.

For a native ARM64 reproducibility check, `tools/create_aarch64_build_manifest.py` performs two
offline, one-job builds from clean copies of the checked-out Git commit and writes a manifest of
the resulting executable hashes. The QEMU gate compares that manifest to the checkout and supplied
files. It detects source/artifact mismatch and accidental corruption, but does not authenticate a
builder identity; the public GitHub Release digest remains the distribution integrity check.

The ARM64 VM gate needs a prepared Debian 13 ARM64 image with root SSH, systemd, curl, `acl`
(`setfacl`) and OpenSSH already installed. It creates a temporary QCOW2 overlay, binds SSH only on
127.0.0.1 and never formats a disk or writes to the supplied base. The default ext4 image uses the
installer's test-only `--allow-unsupported-filesystem` option and does not qualify managed storage.
To test Btrfs, supply a separate prepared base whose `/var/lib` is Btrfs; the runner refuses to reuse
the ext4 base for that qualification.

The package guard and deterministic archive have focused local tests. The mocked GitHub Release
API test checks the fixed repository/tag, exact asset URL and name, required SHA-256 digest, advertised
size, tampered downloads and malformed release metadata without network access:

```bash
nice -n 19 taskset -c 2 tools/release_package_test.sh
nice -n 19 taskset -c 2 tools/installed_diagnostics_test.sh
nice -n 19 taskset -c 2 tools/installer_recovery_test.sh
nice -n 19 taskset -c 2 tools/release_inputs_test.sh
python3 tools/github_release_download_test.py
```

Before the privileged wrapper copies an input into root-owned temporary storage, it requires a
regular non-symlink archive no larger than 4 GiB. It copies through a pinned no-follow file
descriptor, checks the expected SHA-256 before listing or extracting the archive, and rejects
archive paths that escape the package root or contain links and special files. The archive's
individual executable hashes are then checked before dispatching to the distro installer.

The installer writes a digest-checked rollback snapshot before replacing files. A root-owned,
one-shot systemd recovery unit runs before the daemon and privileged helper at boot. It restores a
complete interrupted transaction before either service starts; it does not start services itself.
The next install also replays a pending snapshot before proceeding. To recover without rebooting or
starting a new upgrade, run `sudo /usr/lib/homekhelper/recover-debian-install.sh --recover`.

Before claiming the production install wrapper is validated, run its vertical path against a freshly
provisioned disposable Debian 13 VM with no activated generation. The fixture obtains expected
archive digests from its local mock release metadata and uses the real production wrapper. It tests
install, successful upgrade, mismatch rejection without mutation, rollback after a package whose
daemon cannot start, and interrupted-update recovery. The guest may use ext4 only with the explicit
test-only filesystem override; this does not validate production Btrfs guarantees. The focused
candidate runner builds from the current worktree with Cargo pinned to one job/CPU and offline mode.

```bash
HOMEKHELPER_RUN_VERIFIED_INSTALL_CANDIDATE_VM_E2E=1 \
HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
make verified-install-candidate-vm-e2e
```

The installer test validates the exact candidate archive instead of an older `target/debug`
directory. It checks oversized-archive and digest-mismatch rejection before mutation, rollback after
a non-starting update, and recovery from an interrupted transaction. Sparse oversize fixtures are
created only inside the disposable guest. No disk is formatted by this test.

## Disposable Debian evidence

Use only a disposable loopback-only VM created by the project provisioner. The default installer
test explicitly proves ext4 is rejected; Btrfs tests require an explicitly named, unmounted VM
disk. See [Bootstrap and validation](../development/bootstrap.md) for the required environment
variables and the host-disk safety constraints.

Record successful output for these gates before a Linux V0 release:

```bash
make install-vm-e2e
make policy-vm-e2e
make shares-vm-e2e
make webdav-vm-e2e
make secrets-vm-e2e
make ui-vm-e2e
HOMEKHELPER_RUN_BUILDD_VM_E2E=1 make buildd-vm-e2e
```

The install VM gate verifies the unsupported-filesystem refusal happens before changes, runs the
packaged read-only diagnostic against the installed daemon, rejects an incomplete upgrade without
replacing the running daemon, and reapplies a complete package to exercise the restart path. It
uses the ext4 root only with the explicit test-only override; this does not qualify ext4 for
managed production state. The separate generation gate verifies Btrfs snapshot/state rollback on
a failed candidate health check.

The candidate-wide composition, including the isolated three-node mesh and Btrfs-volume
topology, is documented in [Linux V0 acceptance laboratory](linux-v0-acceptance.md). Run it
only with explicit opt-in and a freshly provisioned guest; it rejects an unspecified disk and
never changes host networking.

Run provider-specific checks only when the corresponding provider is included in the release.
They intentionally install software only inside the disposable VM:

```bash
tools/dnsmasq_vm_e2e.sh
tools/unbound_vm_e2e.sh
tools/openvpn_vm_e2e.sh
tools/wireguard_tunnel_vm_e2e.sh
tools/caddy_vm_e2e.sh
make luks-boot-unlock-vm-e2e
```

The LUKS boot-unlock gate uses a fresh offline Debian guest and swtpm state, formats only a
guest-created loop device, and verifies provision, unlock after reboot, key rotation, unlock after
rotation, revocation, and refusal to unlock after revocation. It removes its temporary VM on
success and preserves it for diagnosis on failure.

For a generation-capable release, also run the Btrfs activation/rollback test with its exact
candidate and explicit virtual disk selection. Obtain the candidate archive digest from the release
record independently of the candidate directory; the gate checks that pinned digest and packaged
payload hashes before checking the VM or mutating any guest state. The environment variable below
retains a legacy `SIGNED` name, but the current gate does not require or verify an artifact signature:

```bash
HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/signed-candidate \
HOMEKHELPER_CANDIDATE_SHA256=<release-record-sha256> \
HOMEKHELPER_RUN_GENERATION_VM_E2E=1 \
HOMEKHELPER_VM_ROOT=/path/to/running-disposable-debian-vm \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
make release-upgrade-vm-e2e
```

This gate uses the candidate's exact `corec`, release daemon, and web assets to assemble synthetic
hash-verified generations; it does not rebuild the workspace. It transfers only those generated
immutable payloads and the candidate digest in a gzip-compressed archive with a separate SHA-256
sidecar. The VM rejects a deliberately tampered received archive before extraction. It confirms
that source code does not reach the guest, then activates a generation and verifies that a candidate
failing its health gate restores both Btrfs state and the earlier generation. Keep the candidate
digest and gate output with the release record; production upgrades must use an exact recorded
artifact, never an arbitrary checkout. The gate formats only its separately attached,
standalone `btrfs-test.qcow2` when the guest reports that disk is blank and unmounted; an existing
filesystem signature is accepted only when it is already Btrfs. The test disk is never selected
from a host device path.

## Installation and incident diagnostics

Before a production host is changed, the online Debian installer obtains the expected archive
SHA-256 from the public HomeKhelper GitHub Release API over HTTPS and rejects a mismatch before
extraction. No HomeKhelper artifact-signing key or external signature authority is used. A public
release asset must exist first; none is published yet. For a generation directory received from a
builder, `corec verify` checks its format, platform and payload hashes:

```bash
corec verify /path/to/generation
```

Generation v3 payload hashes establish consistency with the generation manifest, not who produced
it. Existing v2 generations are only accepted from the protected managed generation root for local
rollback compatibility; a v2 bundle cannot be imported as a new artifact. The GitHub archive digest
does not authenticate plugin catalogs or remote builder identity. The catalog format can bind
packages to exact GitHub repository commits, but the official catalog and plugin package set have
not been published and plugin installation is not yet a production-supported path.

After installation, run the installed read-only diagnostic check first. It verifies installed
binary and systemd-unit digests against the root-owned inventory written by the installer, then
reports service state and the API's OS/architecture health summary. When the optional remote
builder client is configured, it also checks the HTTPS endpoint entry, required key/token files,
ownership, and restrictive token/configuration modes without displaying their contents. An active
optional builder service is also checked through its configured loopback-only `/healthz` endpoint;
the diagnostic rejects a public bind, unhealthy HTTP response, or full cache. It does not collect
logs, credentials, cookies, or configuration values:

```bash
sudo /usr/bin/homekhelper-diagnostics
```

If the check fails, inspect the local service manager and a narrow recent journal window yourself;
review it for credentials before sharing it. On Linux, the relevant units are
`homekhelperd.service` and `homekhelper-privileged.service`. On macOS, inspect
`org.homekhelper.daemon` and `org.homekhelper.privileged` with `launchctl`.

Never paste SecretStore values, session cookies, API tokens, private keys, or complete generated
VPN configuration into an incident report. The audit log should identify the actor, resource,
action, result and request identifier without recording secret material.

## Backup and recovery boundary

Take and verify a backup of HomeKhelper-managed state before activation. The immutable generation
activation path creates a managed Btrfs snapshot and rolls it back on a failed health gate; it is
not a substitute for an off-device backup. Recovery must preserve access to a local administrator
and separately held SecretStore recovery material. Do not delete the previous generation or its
state snapshot until the health gate and a normal administrator login have succeeded.

## Required sign-off

The release owner must explicitly review:

1. Every root-helper request added or changed since the preceding release, including validation,
   rollback, audit record, and a failure-path test.
2. The dependency audit and release performance result.
3. The supported-platform matrix. Linux V0 requires real Btrfs coverage; macOS/APFS and TPM2
   claims remain limited to the evidence recorded for those platforms.
4. OIDC provider coverage, local recovery, and browser accessibility/mobile coverage applicable
   to the release scope.

If a provider or platform lacks this evidence, mark it experimental or keep it out of the release;
do not silently broaden the support claim.
