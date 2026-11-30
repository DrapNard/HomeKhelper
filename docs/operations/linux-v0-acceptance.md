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

The Debian provisioner starts each QEMU process with a zero `RLIMIT_MEMLOCK`.
This is scoped to QEMU, not the host: on current QEMU builds it prevents optional
`io_uring` event-loop ring setup and selects the supported epoll fallback, avoiding
per-user locked-memory exhaustion when the acceptance topology runs multiple guests.
Block I/O still uses QEMU's normal thread backend.

Run the orchestrator only with a freshly provisioned disposable guest and an
administrator password created for that guest:

```bash
HOMEKHELPER_RUN_LINUX_V0_ACCEPTANCE=1 \
HOMEKHELPER_VM_ROOT="${XDG_CACHE_HOME:-$HOME/.cache}/homekhelper/vm-tests/linux-v0-candidate" \
HOMEKHELPER_VM_SSH_PORT=2260 \
HOMEKHELPER_VM_ADMIN_PASSWORD='a dedicated test password' \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
tools/linux_v0_acceptance.sh
```

The orchestrator keeps its numbered evidence, scratch files and temporary WireGuard guests under
the persistent user cache by default. This avoids per-user `/tmp` tmpfs quotas interrupting a run
that provisions multiple disposable VMs. Set `HOMEKHELPER_ACCEPTANCE_RECORD_ROOT` to choose a
different persistent location for those run records and test scratch files.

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
| Signed production installer | Fresh worktree candidate under `/tmp`; ephemeral acceptance signer; signed install health, tamper rejection, failed-upgrade rollback and interrupted-update recovery/diagnostics in a disposable Debian guest | `HOMEKHELPER_RUN_VERIFIED_INSTALL_CANDIDATE_VM_E2E=1 HOMEKHELPER_VM_ROOT=/path/to/disposable-vm make verified-install-candidate-vm-e2e` |
| Local accounts, sessions, CSRF, ACL deny precedence and trusted request context | Browser/API policy test uses real cookies and proves spoofed source headers cannot grant access | `make policy-vm-e2e` and `make api-e2e` |
| OIDC baseline | Pinned Keycloak and Kanidm containers exercise HTTPS authorization-code + PKCE browser flows, group mapping and no external-admin elevation | `HOMEKHELPER_RUN_KEYCLOAK_VM_E2E=1 make keycloak-oidc-vm-e2e` and `HOMEKHELPER_RUN_KANIDM_VM_E2E=1 make kanidm-oidc-vm-e2e` |
| Users, groups, role changes, group/app visibility, file ACLs, customization and mobile/keyboard behavior | Chromium on the disposable Debian guest. The candidate-specific target verifies and hashes the signed daemon, then runs this same browser suite against it in an isolated temporary state directory; it does not duplicate the scenario or use the installed daemon's state. | Installed service: `make ui-vm-e2e`. Fresh signed candidate: `HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate HOMEKHELPER_VM_ROOT=/path/to/disposable-vm make ui-candidate-vm-e2e` |
| Passkeys | HTTPS WebAuthn registration and authentication through Chromium's virtual authenticator | `HOMEKHELPER_RUN_PASSKEY_VM_E2E=1 make passkey-vm-e2e` |
| Local account recovery | Root-only CLI reset and HTTPS browser reset using a short-lived, one-time root-issued code revoke sessions; browser E2E verifies sign-in with the replacement password | `HOMEKHELPER_RUN_RECOVERY_VM_E2E=1 HOMEKHELPER_VM_ADMIN_PASSWORD='...' make recovery-vm-e2e` and `HOMEKHELPER_RUN_PASSKEY_VM_E2E=1 make passkey-vm-e2e` |
| SecretStore fallback, permissions and rotation | Installed daemon account writes and rotates opaque secrets | `make secrets-vm-e2e` |
| Managed files and SnapshotFS | Real Btrfs snapshot lifecycle on the explicitly named guest disk | `HOMEKHELPER_RUN_BTRFS_VM_E2E=1 make btrfs-vm-e2e` |
| Destructive storage boundary | Exact erase confirmation and typed Btrfs formatting of a temporary guest loop device; a mismatched confirmation is refused before `mkfs` | `HOMEKHELPER_RUN_STORAGE_FORMAT_VM_E2E=1 tools/storage_format_vm_e2e.sh` |
| LUKS encryption and recovery | Format a new guest loop image, reject mismatched confirmations, enroll and retry a recovery key, prove recovery unlock before/after primary-key rotation, and clean up the guest mapper/image. The helper binary is taken from the signed candidate archive. | `HOMEKHELPER_RUN_LUKS_VM_E2E=1 make luks-vm-e2e` |
| Generation trust and recovery | Signed source-free archive, tamper rejection, migration, health failure and Btrfs rollback | `HOMEKHELPER_RUN_GENERATION_VM_E2E=1 make release-upgrade-vm-e2e` |
| Generation deployment intake | Authenticated cookie/CSRF import of a signed release artifact, root-worker verification/install and durable completed status; the test never activates the candidate | `HOMEKHELPER_RUN_BUILDD_VM_E2E=1 make buildd-vm-e2e` |
| Optional remote builder server bootstrap | Runs the signed candidate's `homekhelper-builder-setup.sh server` in the disposable Debian guest; verifies loopback `/healthz`, then injects a post-enable failure and proves the setup rollback disables the service and removes only its newly created config/cache | `HOMEKHELPER_RUN_BUILDER_SETUP_VM_E2E=1 HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate HOMEKHELPER_VM_ROOT=/path/to/disposable-vm make builder-setup-vm-e2e` |
| Signed remote plugin install through corec builder-service | Run as root inside the disposable Debian guest. A loopback integration publishes a signed fixture package, runs the real builder behind a local HTTPS proxy, installs through the daemon API, verifies the returned generation bundle and checks exact idempotent replay. The fixture registry and builder are HTTPS on loopback with a temporary CA; no public network or disk formatting is used. | `make plugin-builder-service-e2e` |
| Signed plugin install and generation activation | On the exact signed candidate already installed in the disposable Debian guest, submit an install through the daemon API, verify the build request and signed generation, activate it with the installed systemd buildd worker, and confirm the completed job receipt and daemon health. The fixture uses loopback HTTPS and a temporary Btrfs state subvolume; it does not use public services or format a disk. | `HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate HOMEKHELPER_VM_ROOT=/path/to/disposable-vm make plugin-buildd-activation-vm-e2e` |
| SMB / NFS / WebDAV | Real guest services, helper render/validate/reload/rollback paths and unsafe input rejection | `make shares-vm-e2e` and `make webdav-vm-e2e` |
| Local backup and SFTP | Local versions, retention and non-overwriting restore; plus a real pinned OpenSSH SFTP transfer via session + CSRF | `HOMEKHELPER_BACKUP_VM_E2E=1 tools/backup_vm_e2e.sh` and `HOMEKHELPER_SFTP_VM_E2E=1 make sftp-vm-e2e` |
| Container runtime boundary | Docker and Podman plan/lifecycle tests; Btrfs managed volume retention, purge confirmation and compression | `make docker-vm-e2e`, `tools/podman_vm_e2e.sh`, `HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E=1 tools/container_btrfs_vm_e2e.sh` |
| Compose daemon-crash recovery | On the exact signed candidate, create two named Podman fixtures from an image already cached in the Debian guest, stop and rename them as migration backups, checkpoint a `staging` journal, then send `SIGKILL` only to `homekhelperd`'s main PID. The gate verifies systemd starts a new daemon PID, the privileged helper remains active, both original runtime IDs are running under their original names, and the journal is terminal. Fixtures use `--network none`, no volumes, no image pulls, and cleanup is runtime-ID-bound; failed runs preserve fixtures and the journal for review. This covers pre-apply private-backup recovery only; published volume copies, applying/proxy changes, storage rollback and browser elevation are not exercised. | `HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate HOMEKHELPER_VM_ROOT=/path/to/disposable-vm HOMEKHELPER_VM_ADMIN_PASSWORD='test password' make compose-startup-recovery-vm-e2e` |
| Snapshot-helper SIGKILL recovery | The exact signed worktree is installed into a fresh one-vCPU QCOW2 overlay over the prepared Debian/Btrfs fixture. One cached-image Podman workload uses one managed Btrfs app-volume subvolume. After the helper writes its durable exact-runtime-ID journal and enters the Btrfs snapshot operation, the gate SIGKILLs only the helper service cgroup. It verifies systemd restarts the exact candidate helper, only the original Podman ID resumes, the journal clears, and a retry of the same lease produces a read-only snapshot that can be released. No host block device is opened or formatted, guest egress is disabled, and no image is downloaded or pulled. Failure preserves the overlays and guest evidence. **Passed 2026-11-27** on signed candidate `7e248dcc` with its exact dirty-worktree inventory. | `HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate make snapshot-quiescence-vm-e2e` |
| Managed Btrfs volume migration UI | Browser creates and migrates app volumes against the already-installed signed daemon/helper; the gate verifies the candidate before and after, and creates loop-backed images only inside the disposable guest | `HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate HOMEKHELPER_VM_ROOT=/path/to/disposable-vm HOMEKHELPER_VM_ADMIN_PASSWORD='test password' make storage-migration-ui-vm-e2e` |
| VPN and DNS providers | WireGuard two-node tunnel, OpenVPN rollback, Tailnet identity and both private DNS adapters | `tools/wireguard_tunnel_vm_e2e.sh`, `tools/openvpn_vm_e2e.sh`, `make tailnet-vm-e2e`, `tools/dnsmasq_vm_e2e.sh`, `tools/unbound_vm_e2e.sh` |
| Compose, editor and Caddy integration | Chromium exercises app edits and route reconciliation through Docker and Podman, OpenVSCode workspace permissions, and Caddy proxy flow on a fresh loopback-only guest; installer consumes the exact signed candidate | `HOMEKHELPER_RUN_CONTAINER_CADDY_VM_E2E=1 HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate HOMEKHELPER_CONTAINER_CADDY_VM_ROOT="/var/tmp/homekhelper-container-caddy-v0-$$" tools/container_caddy_route_vm_e2e.sh` |
| Reverse proxy helper rollback | Caddy typed apply/validation/rollback on a disposable guest; no firewall/NAT/public exposure implication | `tools/caddy_vm_e2e.sh` |
| Traefik runtime provider | On the installed signed candidate in the disposable Debian guest, validate static config, apply routes through the privileged helper, probe live HTTPS routing, edit a route, then force a guest-only reload failure and prove byte-for-byte config rollback and route recovery | `HOMEKHELPER_RUN_TRAEFIK_VM_E2E=1 HOMEKHELPER_SIGNED_CANDIDATE_DIR=/path/to/candidate HOMEKHELPER_VM_ROOT=/path/to/disposable-vm HOMEKHELPER_VM_ADMIN_PASSWORD='test password' make traefik-vm-e2e` |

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
| Independent mesh | All pairwise enrollments and pinned HTTPS transports are created. C advertises only to A; B discovers C's signed endpoint transitively from A, validates it, and lists it beside A's direct advertisement. |
| Nearest authorized endpoint / load distribution | Two authorized providers of the same app are measured with guest-only `tc netem` delays; the test checks that measured minimum RTT is selected. A real HTTP app-proxy request is then rerouted after its selected peer's guest HTTPS ingress stops. After restoring ingress, a fresh session selects the recovered low-RTT peer. Separate advertised-latency tests cover withdrawal and session distribution; this remains latency-aware routing, not packet-level round-robin. |
| Primary-secondary | Only node A can publish an authoritative policy snapshot; both secondaries receive it and a secondary-to-secondary authoritative sync is rejected. |
| Node-local users and applications | Node A creates a non-admin user, local launchers/files and allow rules. The same local identity on B and C has no matching policy and is denied, proving independent mesh membership does not copy ordinary ACLs. Node B additionally creates its own local identity/data before receiving primary policy. Explicit deny rules win over allows both locally and after primary-secondary replication. |
| Files and volumes | Every node has a separately formatted `/dev/vdb` Btrfs volume. A user can read its granted managed file and is denied a protected file; deleting node A's subvolume cannot affect B or C. |
| Private DNS / proxy publication | DNS desired state is persisted, dnsmasq resolves the private name, and separate `vpn_only` and `external_tls` publication intents are persisted. Both TLS reachability checks stay on the private guest LAN. |
| Failure / isolation | Endpoint withdrawal and real peer-transport failure trigger re-selection; the recovered peer accepts new sessions after a fresh measurement. Isolated Btrfs markers prove no cross-node data access. The cleanup removes guest netem qdiscs, test VM roots and generated test certificates. |

The standalone topology gate was rerun after adding authenticated on-demand RTT probes. On
2026-10-31, node B contacted both advertised peers over their configured HTTPS transports, verified
both probes as reachable, selected an endpoint marked `latency_source: measured`, then withdrew
that endpoint and selected the other. The run used three fresh disposable Debian guests, a private
QEMU network and guest-only QCOW2 disks. This follow-up validates the newer source and is separate
from the recorded 33-step signed-candidate acceptance run.

On 2026-11-02, the three-VM gate passed transitive endpoint discovery: C sent its signed
`app:shared` advertisement only to A, then B queried both configured peers and learned C's
advertisement through A. The API counts newly imported rows, so the test checks one new import and
then verifies both final routes independently before measuring both endpoints and exercising
failover. The same gate passed mesh policy isolation, primary-secondary ACL replication, private
DNS/proxy checks and Btrfs isolation. It is included as step 33 in the latest full signed-candidate
record below. The run used one host CPU core, three disposable guests and their QCOW2 data devices;
all guest roots were removed by test cleanup. No host physical disk or host network configuration
was touched.

The measured-RTT shaping and real HTTPS ingress outage/recovery assertions in the current harness
were added after that recorded run and remain unverified until the updated three-VM gate is run.

## Candidate artifact consistency

After release preflight, the orchestrator performs one locked workspace build,
stages the runtime executables and packaging files into a deterministic,
source-free `candidate-artifact.tar`, and signs a manifest containing the
archive digest, source commit, dirty-tree inventory digest, and runtime binary
digests with Ed25519. It verifies the signature before installing that archive
in the disposable VM and exports its record directory so every subsequent
installer (including the multi-VM WireGuard and three-node gates) consumes the
same archive instead of rebuilding from the worktree. After candidate setup,
the orchestrator verifies the manifest signature, archive digest and embedded
runtime binary digests after each successful gate; a mismatch fails the matrix.
This integrity check proves the recorded archive stayed intact. Each gate that
executes a release binary must also extract it from that archive or verify the
installed guest inventory; checking the archive after a gate alone does not prove
which executable the gate used. `corec` is
included in the signed installer archive, while later generation gates may
rebuild the build-time utility to create signed fixtures, so its mutable build
output is not compared with the installed runtime binary inventory. The
generation-upgrade gate separately exercises signed generation health-check
rollback. The matrix's ephemeral acceptance key proves artifact continuity for
that run; it is not a production trust root or a clean release-signing ceremony.
The installed-daemon preflight stages diagnostics, release attestation and verified-installer
helpers from the signed candidate too; it only copies those helpers from the live checkout when
running outside candidate mode.
The full 33-step matrix passed with this signed-artifact path on 2026-10-30; see
the recorded release evidence below.

Run it explicitly:

```bash
HOMEKHELPER_RUN_NODES_THREE_VM_E2E=1 tools/nodes_three_vm_e2e.sh
```

For a network-isolated run, supply a pre-provisioned Debian 13 QCOW2 image and its exact
SHA-256 digest. The offline mode verifies the external base image and uses it directly as a
read-only QCOW2 backing file; it does not copy the base into guest roots. It boots one temporary
compatibility guest first and refuses to continue unless the packages and tools required by the
topology are already installed. It does not download an image or run `apt-get`; each guest's
user-mode NIC is restricted to loopback SSH forwarding, while the six peer links remain QEMU
socket NICs bound to `127.0.0.1`.

```bash
HOMEKHELPER_RUN_NODES_THREE_VM_E2E=1 \
HOMEKHELPER_NODES_THREE_VM_MODE=offline \
HOMEKHELPER_NODES_THREE_VM_BASE_IMAGE=/path/to/debian-13.qcow2 \
HOMEKHELPER_NODES_THREE_VM_BASE_IMAGE_SHA256="$DIGEST" \
tools/nodes_three_vm_e2e.sh
```

Set `DIGEST` to the image's 64-character SHA-256 value before running the command.

Online mode remains the default and retains its Debian image download and package preparation.
Offline builds also set Cargo's network mode to offline, so missing host-side crate cache entries
fail locally instead of triggering a fetch.

Historical 2026-10-31 evidence for this gate is retained in
`/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.m9AX9Kxt/33.log`.
The latest complete matrix is the 2026-11-02 34-step run described in the
release record below.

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
| TPM-backed LUKS boot unlock | The full production helper lifecycle passed on 2026-11-17 using an offline Debian 13 guest, fresh swtpm state and a guest-only `/dev/loop7`: provision, reboot/unlock/mount, rotate to a new SecretStore reference, reboot/unlock again, revoke, then reboot and verify the mapping remains closed. The guest and TPM state were removed on success; host disks and external networking were not used. Run `make luks-boot-unlock-vm-e2e` to repeat. |
| Cloud backup and removable media | S3-compatible backup passed against a disposable Garage server over private-CA TLS; the removable-media provider has a separate disposable-guest lifecycle test. `backup.smb` has a separate Debian Samba/CIFS gate and is not a credential-mounting provider. Its SHA-256 manifest, verification, managed-Files restore, no-overwrite behavior, tamper rejection and retention passed against the isolated CIFS share. Other cloud providers remain untested. Old SMB backup versions without a manifest remain unverifiable and unrestorable through these operations. |
| External public ingress | The lab tests an externally-labelled reverse-proxy intent only on private QEMU links. Firewall, NAT, public DNS and Internet exposure are intentionally out of scope. |
| Traefik runtime | A disposable Debian guest gate now covers signed installed daemon/helper identity, static-config validation, actual file-provider route loading, route updates and helper rollback. Do not claim it passed until the exact candidate's gate appears in its acceptance record. |
| Package registry / remote builders / custom WASM UI | Signed registry fetch/publish and the safe component-tree renderer have host tests; the systemd socket-activated WIT worker passed a daemon/API guest E2E. The real corec builder install path is covered over loopback HTTPS; an externally deployed HTTPS reverse proxy remains untested. Custom UI remains a controlled component tree rather than arbitrary browser code. |
| macOS | Extra platform work with its own APFS/Keychain/Apple Container evidence. It is not part of Linux V0 acceptance. |

## Release record

For every passing candidate, attach the candidate commit, artifact SHA-256,
Debian image identity, each command's output, elapsed time, and explicit list
of enabled providers.  Any command failure, timeout or skipped mandatory row
blocks V0 sign-off.  Do not substitute a previous run from another commit.

Latest successful development record (2026-11-11):
`/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record-linux-current-source-20261111`.
All 34 gates passed across the initial and resumed result tables on signed candidate
`f59bdc6327d37666f9ace7a65ee514769130eeecd112f333a57f2e74cff2f783`, including release
preflight, installer/recovery/buildd, browser/API/security, Samba/NFS/WebDAV,
Btrfs/formatting/LUKS, Docker/Podman, local/SFTP/SMB/S3 backups, two-VM WireGuard, OpenVPN,
Headscale/Tailscale, dnsmasq, Unbound, Caddy and the three-node topology. Its archive SHA-256 is
`f59bdc6327d37666f9ace7a65ee514769130eeecd112f333a57f2e74cff2f783`; the record contains the
signed manifest, artifact digest and gate logs. The starting commit was
`88bc88a28d62987d331cce5f8fc36f4ebd482925` and the worktree was dirty. Browser-target and
guest-device fixture issues were corrected by retrying those gates; successful rows use the
same verified candidate. Host CPU work was pinned to logical CPU 2 at `nice -n 19`, Cargo used
one job, each guest used one vCPU, and storage formatting targeted only disposable guest
QCOW2/loop devices. No physical host disk, host route, host firewall or public listener was
changed. This is development acceptance for that candidate, not production release signing or
validation of features outside this matrix. Later source changes have separate focused evidence
in `IMPLEMENTATION_STATUS.md` and are not covered by this matrix until rerun on a new candidate.

Focused follow-up evidence (2026-11-17): the isolated three-node topology gate passed against the
verified signed candidate from commit `82fed15006ddd8cf79b7715e4ae02f4ac919da4e`, including mesh
and primary-secondary policy, HTTP/WebSocket ACL checks, guest-netem nearest-node selection,
application-proxy failover/recovery, private DNS/proxy intent and Btrfs-volume isolation. Separately,
the updated storage migration/orphan-snapshot gate passed on a disposable Debian 13 guest using the
current worktree-built privileged helper. It covered cross-filesystem Btrfs copy, ACL/xattr/metadata
preservation, compression, source retention, rollback receipts, occupied-target refusal, scoped
purge, failed receive cleanup and interrupted-stage recovery. These focused runs do not certify the
entire current worktree as one signed production artifact; the three-node run used the preceding
signed candidate, while storage exercised the current helper directly.

The orchestrator prints a temporary record directory at startup. It preserves
the source commit, working-tree status, numbered command logs and a `results.tsv`
table containing each completed step's status, exit code and elapsed seconds.
These records survive failures. After installation it also writes `artifacts.sha256`
for the installed runtime binaries and release daemon, and `debian-image.sha512`
when the provisioner's base image is available. Enabled providers and the digest
of the final distributed release archive must still be attached before sign-off.
