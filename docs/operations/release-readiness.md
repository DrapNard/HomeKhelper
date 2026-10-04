# Release Readiness and Operations

This is a release decision checklist, not a claim that every pre-alpha build is production-ready.
A release owner records the command output, operating-system image, artifact digest, and any
exception for every gate below. A failed or skipped required gate blocks a V0 release.

## Safe host-independent preflight

Run this on the exact commit proposed for release:

```bash
make release-preflight
```

It runs formatting, documentation-link/fence validation, packaging security checks, strict
Clippy, unit tests, RustSec audit, and the release daemon performance budget. It neither formats
disks nor starts optional network services.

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
```

For a generation-capable release, also run the signed Btrfs activation/rollback test with its
explicit virtual disk selection:

```bash
HOMEKHELPER_RUN_GENERATION_VM_E2E=1 \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
make release-upgrade-vm-e2e
```

This gate assembles signed generations on the release-builder host, transfers only a
gzip-compressed release archive and separately transferred SHA-256 sidecar to the VM, and rejects
a deliberately tampered received archive before extraction. It also confirms that neither source
nor the generation signing key reaches the host. It activates the earlier signed generation and
verifies that a candidate generation failing its health gate restores both Btrfs state and the
earlier generation. Keep the resulting archive digest with the release record; a production
upgrade must use a recorded artifact, never an arbitrary checkout.

## Installation and incident diagnostics

Before changing a production host, verify the artifact signature and manifest using the trusted
public key. Do not install an artifact that fails verification:

```bash
corec verify /path/to/generation --trusted-public-key /path/to/ed25519-public-key
```

After installation, collect non-secret diagnostics first:

```bash
systemctl status homekhelperd homekhelper-privileged --no-pager
journalctl -u homekhelperd -u homekhelper-privileged --since '-15 min' --no-pager
curl --fail --silent --show-error http://127.0.0.1:9080/health
```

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
