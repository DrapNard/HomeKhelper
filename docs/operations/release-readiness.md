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

Build the target binaries on their native CI runner and collect them into one clean artifact
directory per target. Run package assembly from a clean checkout of the annotated `vVERSION` tag;
the packager refuses a mismatched tag, a dirty or untracked source tree, missing binaries, and
binary formats or architectures that do not match the requested target. It emits a source-free,
deterministic archive containing only that platform's installer, service templates, executables,
license, runtime digests and release metadata. Run the packager from the Linux release builder so
the checked-in reproducible GNU tar format is used for every target package:

```bash
tools/release_package.sh dist/linux-x86_64 1.0.0 linux-x86_64 dist/homekhelper-v1.0.0-linux-x86_64.tar
tools/release_package.sh dist/linux-aarch64 1.0.0 linux-aarch64 dist/homekhelper-v1.0.0-linux-aarch64.tar
tools/release_package.sh dist/macos-x86_64 1.0.0 macos-x86_64 dist/homekhelper-v1.0.0-macos-x86_64.tar
tools/release_package.sh dist/macos-aarch64 1.0.0 macos-aarch64 dist/homekhelper-v1.0.0-macos-aarch64.tar
```

These commands package already built target artifacts; they do not cross-compile or claim that a
target has passed its native integration tests. Sign each completed archive with
`release_attest.sh` as described below. Do not publish an unsigned archive or treat the acceptance
candidate's temporary key as a release trust root.

CI builds the Linux ARM64 release workspace natively on `ubuntu-24.04-arm`, checks that all seven
required executables are AArch64 ELF files, and assembles/extracts a temporary unsigned staging
archive to verify its target metadata and artifact digests. This establishes that the current source
can produce the target binaries and package layout; it does not publish or sign that archive. The
signed candidate VM path covers x86_64. An opt-in ARM64 path now accepts a prepared native artifact
directory and boots a disposable Debian 13 ARM64 QCOW2 base under single-vCPU QEMU TCG. It verifies
the guest architecture/version, signs and installs the package, checks service health and
diagnostics, and exercises rollback after a correctly signed broken update. It has not been run
yet; ARM64 remains unvalidated until this gate passes.

On a native Linux ARM64 builder, `tools/create_aarch64_build_attestation.py` builds the entire
workspace twice from separate extractions of the same clean `HEAD`, using the pinned Rust toolchain,
Cargo offline/locked mode, one job, stable path remapping, and `SOURCE_DATE_EPOCH=1`. It compares the
seven required executables (and the optional component worker when present), then signs an Ed25519
attestation covering the exact binary digests, commit, lockfile, toolchain, target, and compiler.
The script verifies the generated signature and artifact digests before reporting success. The
attestation key must be a private, mode-restricted file outside the checkout; its public key must
be trusted and provisioned independently. This proves same-builder reproducibility; a second
physical builder is still required for cross-host evidence. For example:

```bash
mkdir -m 0700 -p /var/tmp/homekhelper-arm64-gate
CARGO_TARGET_DIR=/var/tmp/homekhelper-arm64-gate/target \
  python3 tools/create_aarch64_build_attestation.py \
    /secure/offline/homekhelper-builder-ed25519.pem \
    /var/tmp/homekhelper-arm64-gate/build-attestation.json \
    /var/tmp/homekhelper-arm64-gate/build-attestation.sig
```

The resulting executables are in `target/release` below the selected `CARGO_TARGET_DIR`. This
attestation is build provenance; it is separate from the Ed25519 signature over a release archive.
The builder requires its Rust dependencies to be cached already because it never contacts a registry.

The ARM64 gate requires a prepared guest image with root SSH, systemd, curl, `acl` (`setfacl`) and
OpenSSH already installed. It creates a temporary QCOW2 overlay, binds its SSH forward only on
127.0.0.1, and restricts guest networking; it never formats a disk or writes to the supplied base.
On the current x86_64 host, TCG is emulated and may be slow. The default ext4 image uses the
installer's test-only `--allow-unsupported-filesystem` flag and does not qualify managed storage.
To qualify the Btrfs installer path, supply a separate prepared Debian 13 ARM64 QCOW2 base whose
`/var/lib` is Btrfs; that image must have no backing file. The runner creates only a disposable
overlay and refuses to reuse the ext4 base for that qualification.

```bash
HOMEKHELPER_RUN_VERIFIED_INSTALL_AARCH64_QEMU_E2E=1 \
HOMEKHELPER_AARCH64_VM_BASE_QCOW2=/absolute/path/debian13-arm64.qcow2 \
HOMEKHELPER_AARCH64_ARTIFACT_DIRECTORY=/absolute/path/native-arm64-artifacts \
HOMEKHELPER_AARCH64_VM_SSH_KEY=/absolute/path/root-ssh-key \
make verified-install-aarch64-qemu-e2e
```

Add `HOMEKHELPER_AARCH64_BTRFS_BASE_QCOW2=/absolute/path/debian13-arm64-btrfs.qcow2` to run
without the unsupported-filesystem override and require Btrfs at `/var/lib`. No package repository
or external network access is used by the runner.

The Linux package's default seven executables do not include Wasmtime. To release the optional
component-model runtime, separately build `homekhelper-wasm-component-worker` with its `worker`
feature and place it in that target's artifact directory; the packager then includes its socket and
service units as a validated set. The worker has an additional Cranelift/Wasmtime dependency and is
not needed for the flat core-WASM ABI. Candidate and install-VM scripts build it only when
`HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER=1` is explicitly set.

The package guard and deterministic archive have focused local tests. The diagnostics test uses
stubbed service and HTTP commands, so it makes no network connection and does not inspect host
services:

```bash
nice -n 19 taskset -c 2 tools/release_package_test.sh
nice -n 19 taskset -c 2 tools/installed_diagnostics_test.sh
nice -n 19 taskset -c 2 tools/installer_recovery_test.sh
nice -n 19 taskset -c 2 tools/release_inputs_test.sh
```

Before copying any caller-supplied input into root-owned temporary storage, the verified wrapper
rejects non-regular files and bounds the archive to 4 GiB, the release manifest to 64 KiB, and the
signature to 4 KiB. Its copy path reads at most one byte over each limit and rejects an oversized
staged copy before signature verification or extraction.

The installer writes a digest-checked rollback snapshot before replacing files. A root-owned,
one-shot systemd recovery unit runs before the daemon and privileged helper at boot. It restores a
complete interrupted transaction before either service starts; it does not start services itself.
The next signed install also replays a pending snapshot before proceeding. To recover without
rebooting or starting a new upgrade, run `sudo /usr/lib/homekhelper/recover-debian-install.sh
--recover`. The diagnostic command reports a pending snapshot; malformed or ambiguous snapshots
remain untouched for manual review.

Before claiming the production install wrapper is validated, run its signed-release vertical path
against a freshly provisioned disposable Debian 13 VM with no activated generation. The script
creates an ephemeral Ed25519 operator key and installs its public key only in the guest. It installs
a valid signed release, rejects a tampered archive without mutation, then tries a second correctly
signed package with a daemon that cannot start. The installer must restore prior binaries, service
files, enablement, and health. The guest's root filesystem may be ext4 for this installer-path
test, so the explicit test-only
`--allow-unsupported-filesystem` option is used; it does not validate Btrfs guarantees. The test
uses only the VM's loopback SSH forward and cleans its temporary guest files. It can install the
guest dependencies only when they are preinstalled; it does not configure repositories or use
external package networks. The focused candidate runner builds from the current worktree, writes
the signed candidate and test evidence under `/tmp`, pins Cargo to one job/CPU, and uses Cargo's
offline mode with cached dependencies. Its acceptance key is generated for that run and its private
portion is deleted when candidate creation ends.

```bash
HOMEKHELPER_RUN_VERIFIED_INSTALL_CANDIDATE_VM_E2E=1 \
HOMEKHELPER_VM_ROOT="$HOMEKHELPER_VM_ROOT" \
make verified-install-candidate-vm-e2e
```

The signed installer test validates the exact candidate tarball rather than reading an older
`target/debug` directory. It covers first install and digest-verified diagnostics, oversized
archive/manifest/signature rejection before staging, tampered archive rejection without mutation,
rollback after a correctly signed but non-starting update, then an interrupted update fixture
recovered from the installed digest-checked snapshot. Sparse oversize fixtures live only inside
the disposable guest and do not allocate their apparent size. It does not format a disk or exercise
production Btrfs installation; run the Btrfs-specific gates for that evidence. The installer
backs up the current regular binary/unit files in a private root-owned temporary directory before
replacement, refuses symlink/special-file destinations, and restores the previous service state
if unit validation, restart, or health checking fails.

## Release archive trust and key rotation

The acceptance candidate's self-created signing key is evidence for that test run only. It must
never be used as an update trust root. For a release, build a target-specific source-free archive
from the reviewed, tagged commit and keep its SHA-256 with the release record. The release signer
then signs the archive digest plus version, target and full commit id with a separately managed
Ed25519 key:

```bash
tools/release_attest.sh sign \
  dist/homekhelper-v1.0.0-linux-x86_64.tar \
  dist/homekhelper-v1.0.0-linux-x86_64.manifest \
  dist/homekhelper-v1.0.0-linux-x86_64.sig \
  /secure/offline/homekhelper-release-ed25519.pem \
  release-2026 1.0.0 linux-x86_64 "$(git rev-parse HEAD)"
```

The private key must be a non-symlink file with group/other access disabled. It is read only for
the signing operation and is never copied into the archive or trust directory. Keep it offline or
in an approved signing environment; hardware-backed/HSM signing is not implemented by this
script. Publish the manifest and detached signature beside the archive. The stable key identifier
is an operator label, not a key fingerprint; verify and record the public-key fingerprint through
an independent channel before trusting it.

Provision the public key into an administrator-owned trust directory on each host through the
trusted installation channel. For system-wide trust, keep the directory and key files root-owned
and make them non-writable by group and other users. The verifier rejects writable trust roots or
key files and mismatched key/directory ownership. The production installer accepts the archive,
manifest, signature, and trust directory, verifies the release, extracts it into a private
root-owned temporary directory, then runs the included raw installer. The wrapper and verifier
must themselves be launched from a trusted bootstrap source or an already verified release; do
not run copies from the archive before it has been authenticated.

Before importing a new public key, compute its canonical DER SHA-256 fingerprint and compare that
value with the fingerprint delivered over a separate trusted channel. `trust-add` requires the
independently confirmed 64-character lowercase fingerprint and copies the key into the trust root
before checking it, preventing a file replacement between validation and import. Existing trusted
keys remain valid; the former three-argument `trust-add` form now fails with an explicit migration
message rather than silently importing a key without a pin. Example:

```bash
tools/release_attest.sh fingerprint release-2026.pub.pem
# Compare the output with the independently delivered fingerprint before continuing.
EXPECTED_FINGERPRINT='replace-with-the-confirmed-64-character-sha256-value'
sudo install -d -o root -g root -m 0755 /etc/homekhelper/release-trust
sudo tools/release_attest.sh trust-add release-2026.pub.pem release-2026 \
  /etc/homekhelper/release-trust "$EXPECTED_FINGERPRINT"
sudo packaging/install-verified-debian.sh \
  --archive dist/homekhelper-v1.0.0-linux-x86_64.tar \
  --manifest dist/homekhelper-v1.0.0-linux-x86_64.manifest \
  --signature dist/homekhelper-v1.0.0-linux-x86_64.sig \
  --trust-directory /etc/homekhelper/release-trust
```

When the signed artifacts are hosted on an HTTPS release server, a versioned convenience entry
point downloads the three signed files for the current Linux architecture, then calls that same
verified installer:

```bash
sudo packaging/install-from-url.sh \
  --archive-url https://releases.example.invalid/HomeKhelper/v1.0.0/homekhelper-v1.0.0-linux-x86_64.tar \
  --trust-directory /etc/homekhelper/release-trust --enable
```

Use the matching `linux-aarch64` filename on ARM64 hosts. The same command supports Debian 13 and
Fedora; it detects the host architecture, then the verified package wrapper selects the distro
installer. The matching `.manifest` and `.sig` are fetched beside the archive. This is a deployment
convenience, not a new trust root: the release public key must be pinned independently before
running it. The package installs `homekhelper-buildd` with its `homekhelper-buildd@.service` template.
That root-owned unit is started once per accepted deployment job and remains inactive otherwise; it
is not enabled as a permanent background service. Admin updates and plugin installation remain
available through **Server settings → Updates**.

The lower-level `packaging/install-debian.sh --artifacts DIRECTORY` path is for isolated
development and VM integration tests. It does not authenticate release evidence and must not be
used as the production update or installation entry point. The explicit `release_attest.sh verify`
command remains useful for checking a downloaded artifact without installing it.

For key rotation, install the new independently verified public key before publishing artifacts
signed by it. Keep both keys trusted during a bounded transition, then remove the retired key with
`release_attest.sh trust-remove KEY_ID TRUST_DIRECTORY`. Revocation is local to each trust
directory; distribute the removal through the same trusted administration channel. A signer
compromise requires immediate revocation and a newly verified trust root. Never fetch a trust key
from the same untrusted release location as the artifact it is meant to authenticate.

The focused signer checks can be run without building the project or using a VM; they use only
temporary local files:

```bash
nice -n 19 taskset -c 2 tools/release_attest_test.sh
```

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

For a generation-capable release, also run the signed Btrfs activation/rollback test with its
exact signed candidate and explicit virtual disk selection. Obtain the candidate digest from the
release record independently of the candidate directory; the gate verifies the candidate signature,
all packaged payload digests, and this pinned archive digest before checking the VM or mutating any
guest state:

```bash
HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/signed-candidate \
HOMEKHELPER_CANDIDATE_SHA256=<release-record-sha256> \
HOMEKHELPER_RUN_GENERATION_VM_E2E=1 \
HOMEKHELPER_VM_ROOT=/path/to/running-disposable-debian-vm \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
make release-upgrade-vm-e2e
```

This gate uses the candidate's exact `corec`, release daemon, and web assets to assemble synthetic
signed generations; it does not rebuild the workspace. It transfers only those generated immutable
payloads and the candidate digest in a gzip-compressed archive with a separate SHA-256 sidecar. The
VM rejects a deliberately tampered received archive before extraction. It confirms that neither
source nor the generation signing key reaches the guest, then activates a generation and verifies
that a candidate failing its health gate restores both Btrfs state and the earlier generation. Keep
the candidate digest and gate output with the release record; production upgrades must use a
recorded artifact, never an arbitrary checkout. The gate formats only its separately attached,
standalone `btrfs-test.qcow2` when the guest reports that disk is blank and unmounted; an existing
filesystem signature is accepted only when it is already Btrfs. The test disk is never selected
from a host device path.

## Installation and incident diagnostics

Before changing a production host, verify the artifact signature and manifest using the trusted
public key. Do not install an artifact that fails verification:

```bash
corec verify /path/to/generation --trusted-public-key /path/to/ed25519-public-key
```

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
