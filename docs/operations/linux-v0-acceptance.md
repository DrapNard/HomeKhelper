# Linux V0 acceptance laboratory

This is the final integration laboratory for a candidate Linux V0.  It is an
acceptance *matrix*, not a marketing checklist: a row is accepted only when its
listed command has passed against the candidate artifact and its required
providers are included in that artifact.  A skipped row is a release blocker,
or the corresponding provider must be excluded and documented as experimental.

The laboratory is deliberately split into focused disposable-VM gates and one
three-node topology gate.  A single giant test is not a security boundary: it
makes a failure difficult to diagnose and cannot safely exercise every failure
mode of every optional provider.  `tools/linux_v0_acceptance.sh` runs the
mandatory composition of these gates after explicit opt-in.

## Safety contract

All Linux integration gates use QEMU guests, loopback-only SSH forwards and
guest-only QCOW2 disks.  They must not alter host routes, DNS, firewall/NAT,
block devices, mounts, or public listeners.  Tests which format Btrfs require
an explicitly supplied unmounted guest device (`/dev/vdb`); no command infers
a disk from the host.

Run the orchestrator only with a freshly provisioned disposable guest and an
administrator password created for that guest:

```bash
HOMEKHELPER_RUN_LINUX_V0_ACCEPTANCE=1 \
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-v0-candidate \
HOMEKHELPER_VM_SSH_PORT=2260 \
HOMEKHELPER_VM_ADMIN_PASSWORD='a dedicated test password' \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
tools/linux_v0_acceptance.sh
```

The command refuses to run without the explicit opt-in. It provisions no VM and
selects no disk for the caller. After installation it creates the dedicated
integration administrator using the supplied password, or verifies that this
account already accepts that password. The recovery gate uses a separate
temporary state database and restores the normal daemon configuration afterwards.

## Core mandatory matrix

| Capability / boundary | Real acceptance evidence | Required command |
| --- | --- | --- |
| Build, lint, dependency audit, docs, package inspection and idle budget | Candidate source passes strict preflight without optional services | `make release-preflight` |
| Unprivileged daemon and typed privileged helper | Debian install rejects ext4 by default; units, socket ownership, peer check and health are verified | `make install-vm-e2e` |
| Local accounts, sessions, CSRF, ACL deny precedence and trusted request context | Browser/API policy test uses real cookies and proves spoofed source headers cannot grant access | `make policy-vm-e2e` and `make api-e2e` |
| OIDC baseline | Pinned Keycloak and Kanidm containers exercise HTTPS authorization-code + PKCE browser flows, group mapping and no external-admin elevation | `HOMEKHELPER_RUN_KEYCLOAK_VM_E2E=1 make keycloak-oidc-vm-e2e` and `HOMEKHELPER_RUN_KANIDM_VM_E2E=1 make kanidm-oidc-vm-e2e` |
| Users, groups, UI customization and mobile/keyboard behavior | Chromium on the disposable Debian guest | `make ui-vm-e2e` |
| Passkeys | HTTPS WebAuthn registration and authentication through Chromium's virtual authenticator | `HOMEKHELPER_RUN_PASSKEY_VM_E2E=1 make passkey-vm-e2e` |
| Local account recovery | Root-only `homectl recovery` reset revokes sessions, rejects the old password and accepts the replacement | `HOMEKHELPER_RUN_RECOVERY_VM_E2E=1 HOMEKHELPER_VM_ADMIN_PASSWORD='...' make recovery-vm-e2e` |
| SecretStore fallback, permissions and rotation | Installed daemon account writes and rotates opaque secrets | `make secrets-vm-e2e` |
| Managed files and SnapshotFS | Real Btrfs snapshot lifecycle on the explicitly named guest disk | `HOMEKHELPER_RUN_BTRFS_VM_E2E=1 make btrfs-vm-e2e` |
| Destructive storage boundary | Exact erase confirmation and typed Btrfs formatting of a temporary guest loop device; a mismatched confirmation is refused before `mkfs` | `HOMEKHELPER_RUN_STORAGE_FORMAT_VM_E2E=1 tools/storage_format_vm_e2e.sh` |
| Generation trust and recovery | Signed source-free archive, tamper rejection, migration, health failure and Btrfs rollback | `HOMEKHELPER_RUN_GENERATION_VM_E2E=1 make release-upgrade-vm-e2e` |
| Generation deployment intake | Authenticated cookie/CSRF import of a signed release artifact, root-worker verification/install and durable completed status; the test never activates the candidate | `HOMEKHELPER_RUN_BUILDD_VM_E2E=1 make buildd-vm-e2e` |
| SMB / NFS / WebDAV | Real guest services, helper render/validate/reload/rollback paths and unsafe input rejection | `make shares-vm-e2e` and `make webdav-vm-e2e` |
| Local backup and SFTP | Local versions, retention and non-overwriting restore; plus a real pinned OpenSSH SFTP transfer via session + CSRF | `HOMEKHELPER_BACKUP_VM_E2E=1 tools/backup_vm_e2e.sh` and `HOMEKHELPER_SFTP_VM_E2E=1 make sftp-vm-e2e` |
| Container runtime boundary | Docker and Podman plan/lifecycle tests; Btrfs managed volume retention, purge confirmation and compression | `make docker-vm-e2e`, `tools/podman_vm_e2e.sh`, `HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E=1 tools/container_btrfs_vm_e2e.sh` |
| VPN and DNS providers | WireGuard two-node tunnel, OpenVPN rollback, Tailnet identity and both private DNS adapters | `tools/wireguard_tunnel_vm_e2e.sh`, `tools/openvpn_vm_e2e.sh`, `make tailnet-vm-e2e`, `tools/dnsmasq_vm_e2e.sh`, `tools/unbound_vm_e2e.sh` |
| Reverse proxy | Caddy typed apply/rollback on a disposable guest; no firewall/NAT/public exposure implication | `tools/caddy_vm_e2e.sh` |

## Distributed three-node mandatory matrix

`tools/nodes_three_vm_e2e.sh` is the capstone topology.  It creates three
Debian guests, three private point-to-point QEMU links and one Btrfs QCOW2 disk
per node.  The host has no route into the test LAN.

The full orchestrator puts these QCOW2 files beneath
`${XDG_CACHE_HOME:-$HOME/.cache}/homekhelper/vm-tests` by default, so guest package
installation does not exhaust a shared `/tmp` tmpfs. Set
`HOMEKHELPER_NODES_THREE_VM_ROOT_DIRECTORY` to select another directory. Only
the run's newly created guest directories are removed during cleanup.

| Requirement | Assertion in the topology gate |
| --- | --- |
| Independent mesh | All pairwise enrollments and pinned HTTPS transports are created; endpoint advertisements are signed and delivered over the private links. |
| Nearest authorized endpoint / load distribution | Two authorized providers of the same app are advertised with different latency. The client node chooses the low-latency endpoint, withdraws it after a reported failure, then chooses the remaining authorized endpoint. This is deterministic latency-aware selection, not a claim of packet-level round-robin. |
| Primary-secondary | Only node A can publish an authoritative policy snapshot; both secondaries receive it and a secondary-to-secondary authoritative sync is rejected. |
| Node-local users and applications | Node A creates a non-admin user, local launchers/files and allow rules. The same local identity on B and C has no matching policy and is denied, proving independent mesh membership does not copy ordinary ACLs. Node B additionally creates its own local identity/data before receiving primary policy. Explicit deny rules win over allows both locally and after primary-secondary replication. |
| Files and volumes | Every node has a separately formatted `/dev/vdb` Btrfs volume. A user can read its granted managed file and is denied a protected file; deleting node A's subvolume cannot affect B or C. |
| Private DNS / proxy publication | DNS desired state is persisted, dnsmasq resolves the private name, and separate `vpn_only` and `external_tls` publication intents are persisted. Both TLS reachability checks stay on the private guest LAN. |
| Failure / isolation | Endpoint withdrawal triggers re-selection; isolated Btrfs markers prove no cross-node data access. The cleanup deletes only test VM roots and generated test certificates. |

Run it explicitly:

```bash
HOMEKHELPER_RUN_NODES_THREE_VM_E2E=1 tools/nodes_three_vm_e2e.sh
```

Development evidence: this gate passed on 2026-10-07 against the current
pre-release tree. It is not a release sign-off for another artifact: a release
candidate must rerun the command and attach its own digest and complete log.

The complete development matrix was also rerun on 2026-10-08 after the
generation-recovery correction: the initial matrix completed through the
generation gate, that gate was fixed and rerun on a fresh Btrfs VM, and the
remaining container, backup, VPN, DNS, proxy and three-node gates passed on
the same disposable acceptance VM set. This is useful regression evidence, not
a replacement for one uninterrupted candidate-artifact release record.

## Provider and product exclusions

The following are **not** silently covered by the final Linux laboratory and
cannot be advertised as V0-complete until their own real gates pass:

| Area | Current state / required evidence |
| --- | --- |
| Authentik | Optional compatibility integration. Its browser runner must pass against a recorded, digest-pinned release before claiming Authentik compatibility, but it does not block a Linux V0 that does not enable it. Keycloak and Kanidm have separate real browser gates. |
| HomeKhelper OIDC provider | Dedicated daemon process covers discovery/JWKS, registered client, browser-session CSRF, explicit consent, PKCE S256, signed claims and rejected code replay. | `HOMEKHELPER_RUN_OIDC_PROVIDER_VM_E2E=1 make oidc-provider-vm-e2e` |
| TPM2 | VM evidence and a physical TPM2 `systemd-creds --with-key=tpm2` in-memory round trip have passed. The host check never clears or takes TPM ownership. Recovery/export policy still requires its dedicated review. |
| Cloud backup, S3 and removable media | They require provider-specific isolated server/media tests. `backup.smb` has a separate disposable Debian Samba/CIFS gate and is not a credential-mounting provider. |
| External public ingress | The lab tests an externally-labelled reverse-proxy intent only on private QEMU links. Firewall, NAT, public DNS and Internet exposure are intentionally out of scope. |
| Package registry / remote builders / custom WASM UI | Not a V0 completed vertical path; no acceptance row may be used to imply it is. |
| macOS | Extra platform work with its own APFS/Keychain/Apple Container evidence. It is not part of Linux V0 acceptance. |

## Release record

For every passing candidate, attach the candidate commit, artifact SHA-256,
Debian image identity, each command's output, elapsed time, and explicit list
of enabled providers.  Any command failure, timeout or skipped mandatory row
blocks V0 sign-off.  Do not substitute a previous run from another commit.

The orchestrator prints a temporary record directory at startup. It preserves
the source commit, working-tree status, numbered command logs and a `results.tsv`
table containing each completed step's status, exit code and elapsed seconds.
These records survive failures. After installation it also writes `artifacts.sha256`
for the installed debug binaries and release daemon, and `debian-image.sha512`
when the provisioner's base image is available. Enabled providers and the digest
of the final distributed release archive must still be attached before sign-off.
