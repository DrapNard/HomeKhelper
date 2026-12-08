# Roadmap

HomeKhelper is **pre-alpha**. This document reports implementation reality, not product promises.
A feature is only marked done when it has the intended security boundary and automated coverage.

**Current artifact trust model (2026-12-01):** generation v3 manifests are hash-only; there is no
HomeKhelper signing authority for generations or release packages. The Debian installer verifies a
public GitHub Release archive against the SHA-256 digest returned by GitHub's HTTPS Releases API.
No public HomeKhelper release or official plugin catalog is published yet. References below to
“signed candidates” describe historical disposable test artifacts produced under the former
acceptance-signature setup; they are evidence for those old test runs, not a requirement or trust
mechanism for current builds. Protocol signatures such as OIDC tokens and node enrollment are
separate from artifact signing.

Status: **Done** = implemented and tested; **Partial** = useful foundation but an essential
vertical path is absent; **Planned** = agreed direction, not implemented.

## Current baseline

- **Done:** single-thread Tokio daemon, SQLite state, central event bus, bounded event-driven
  one-shot plugin scheduler with runtime ACL checks, logging, generic plugin operations, API/CLI,
  platform discovery and per-plugin platform filtering.
- **Done:** release checks currently measure about 12 MiB RSS, 8–40 ms startup and 47 KiB gzip
  web shell. Disabled optional providers are absent from the registry.
- **Done:** disposable Debian 13 baseline covers installation, browser UI, ACLs, SMB/NFS,
  WebDAV, Caddy, VPN DNS and WireGuard planning. It never formats a disk by default.
- **Done for the recorded single-node acceptance candidates:** installation, daemon health, and boot-time
  installer recovery passed on Debian 13; the recovery service was verified both while an install
  lock was held and after it was released. Those installer runs used temporary test signatures
  and predate the current GitHub-digest trust path; they are historical test evidence, not release
  provenance. See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).
- **Partial:** full release qualification remains. Podman and Docker both passed the recorded
  single-node runtime gates. The public Docker Hub catalog now installs a digest-pinned app with
  Podman under the tested ACL flow, and Btrfs generation rollback passed on an earlier acceptance
  candidate.
  Compose now coordinates private and shared volume migrations across a whole stack in source and
  targeted rollback fixtures. An earlier Debian 13 Btrfs acceptance candidate passed the two-service
  Podman migration browser gate, including injected copy failure, rollback and a successful retry,
  plus the authenticated candidate UI suite. Remaining work is release-wide qualification on the
  current source and publication of the first public GitHub release asset. OpenVSCode and
  distributed-node work are outside this focus.

## Phase 1 — identity, policy and secrets

### Done

- Local users, groups, roles, administrator protection, Argon2id passwords, hashed opaque
  browser sessions and hashed API tokens.
- Persistent resource ACLs with priority and deny precedence; all API/plugin operations have
  server-side resource checks.
- HttpOnly/SameSite browser sessions, CSRF, login throttling, security headers and bounded audit.
- OIDC discovery, Authorization Code + PKCE, state/nonce, signed ID-token validation,
  non-administrator external provisioning and namespaced groups.
- Real TLS browser-flow VM tests for Keycloak and Kanidm; WebAuthn/passkey foundation with a
  Chromium virtual-authenticator test.
- XChaCha20-Poly1305 vault fallback, recovery envelope, rotation, systemd-creds fail-closed path
  and direct macOS Keychain backend.

### Remaining

- **Planned:** optional Authentik compatibility test, including group mapping. Authentik is not a
  core dependency or V0 release blocker.
- **Done:** opt-in `identity.oidc-provider`, a modular HomeKhelper OIDC authorization-server
  provider for local accounts, groups and explicitly registered relying parties. It uses the
  central authorizer and SecretStore; a disposable Debian VM validates discovery/JWKS, CSRF-bound
  consent, Authorization Code + PKCE, EdDSA tokens, single-use code rejection, consent revocation
  and relying-party removal.
- **Done:** recoverable SecretStore export/import, key rotation and TPM-replacement
  rebind are implemented; the focused recoverable-secret tests pass. The project owner also ran a
  successful systemd-creds round trip against the host TPM. Broader replacement-device recovery
  remains a deployment/integration check, not a missing vault implementation.
- **Done:** passkey account-management UI for registration, listing and self-revocation; the
  HTTPS Chromium virtual-authenticator gate verifies registration and subsequent login from a
  freshly provisioned Debian VM.
- **Done:** physical local-account recovery through root-only `homectl recovery reset-password`.
  Its disposable-VM gate proves that reset revokes the prior browser session and password before
  accepting the replacement credential.
- **Partial:** browser-delivered account recovery is implemented with a one-use challenge, CSRF,
  throttling and session/token revocation. API/auth/UI tests cover the flow, including fail-closed
  audit errors; an isolated current-source HTTPS Chromium run now verifies wrong-code rejection,
  session revocation, code replay and replacement-password sign-in. A complete authenticated run
  against a Debian candidate built with the current digest-based release flow remains.
- **Done:** the administrator-configurable host step-up policy sets a 30–900 second lifetime and
  optional required passkey verification. Elevated plugin mutations and host-file access use this
  policy; device grants are app/plan/user/session scoped and cannot outlive its configured TTL.
  Elevation is revoked with its browser session. Broader TLS-proxy, rate-limit and session
  deployment testing remains.

## Phase 2 — plugin and generation trust

### Done

- Compile-time module lifecycle, declarative plugin pages and generic typed operations.
- Versioned C-compatible native descriptor; unsigned native plugins refused by default and
  declared payload digests verified.
- Lazy Wasmi runtime with bounded module size, memory and fuel; ambient WASI/imports rejected and
  host capabilities explicit.
- Generation format v3 manifests with SHA-256 payload-integrity checks, platform validation,
  staged activation, health gate and rollback. V3 has no external generation-signing authority.
  Existing v2 generations are accepted only from the protected managed root for local rollback
  compatibility; imported v2 bundles are not accepted as new artifacts.

### Remaining

- **Partial:** native callbacks receive bounded, callback-scoped central-authorizer decisions;
  signed WASM manifests can bind input resources to central ACL checks before guest dispatch.
  Optional native `log` and `unix_time` callbacks now also require central ACL grants for the
  plugin resource; denial hides the callback and authorizer failure blocks invocation. A signed
  generation → native manifest → operation → central-ACL test now covers a real loaded plugin.
  WIT integer bindings now preserve signed/unsigned 8/16/32/64-bit widths through generated guest
  types, operation schemas and server validation (including array items). A generated SDK fixture
  exercises all integer widths, optional/list bindings, boundary round-trips and out-of-range
  rejection. Broader
  native/WASM signed package and generated guest-binding coverage remains.
- **Partial:** ABI v3 WIT components can return typed, bounded UI trees and the component worker
  executes and validates a real `run-ui` component. Signed WASM packages now carry bounded,
  data-only UI contributions through install/enable/disable/remove. The SDK includes bounded JSON
  state helpers and a fail-closed `has_capability` helper through generated WIT bindings; the
  worker rejects duplicate capability grants. The flattened WIT guest interface now declares the
  bounded state get/set/delete imports already supplied by the SDK and runtime. The component SDK
  also wraps bounded logging and typed JSON state. More generated guest host bindings and broader
  package/runtime coverage remain.
- **Partial:** the catalog format and resolver now bind each package to a public GitHub repository,
  full commit SHA, source paths and SHA-256 payload hashes. Fetch/build code checks the exact source
  files against that commit; an official public plugin catalog and package set have not yet been
  published. The generation builder emits hash-only v3 manifests. The remote builder reports
  bounded build-input/output hashes, which the daemon rechecks; these hashes detect content mismatch
  but do not independently prove a builder's identity. Earlier signed-candidate VM runs are useful
  regression evidence only and do not qualify the current unsigned-generation/GitHub-digest flow.
  Deployment of a public catalog, current-source VM qualification and cross-host hermetic
  reproducibility remain.
- **Done:** signed, bounded state migrations run transactionally during activation; Btrfs rollback
  restores both generation and migrated state after a failed health gate.

## Phase 3 — filesystem, storage and recovery

### Done

- Btrfs managed subvolume snapshots, restore clone/swap and deletion; opt-in tests use only a
  disposable Btrfs VM disk.
- APFS capability model and managed-path verification boundary; unsupported snapshot mutation is
  not faked. Whole-system `tmutil` snapshots are deliberately not presented as workload snapshots.
- Managed-root files API with traversal/symlink protection, ACLs, uploads/downloads and host-file
  elevation.
- On-demand Linux block, SMART, RAID, LVM and ZFS inventory providers.
- Typed Btrfs/ext4/NTFS formatting provider: exact erase confirmation, fresh elevation and helper
  mounted-device checks.
- **Done:** Optional Linux `storage.mount` and `storage.luks` providers use typed privileged-helper
  requests. Mount operations derive fixed targets/options and revalidate UUID, filesystem and device
  identity; mount/recovery/unmount require server ACL plus fresh administrator elevation. LUKS
  operations resolve opaque SecretStore references only after `secret.use`, require elevation for
  mutations, and send zeroized key material to the helper over the local socket. The helper keeps
  secrets out of argv, validates live device identity and refuses mounted/in-use devices. The
  disposable Debian 13 lifecycle covers Btrfs/ext4/NTFS3 mount recovery, LUKS2 key/recovery-key
  operations, and TPM-backed boot-unlock provision/reboot/revoke. This is Linux guest evidence;
  physical-disk formatting and macOS are outside this validation scope.

### Remaining

- **Partial:** container/app subvolume lifecycle and compression are implemented, and their
  mutations now require per-volume `storage.manage` authorization. Linux Btrfs migration between
  registered roots is implemented with read-only send/receive, optional destination compression,
  a UUID-bound rollback receipt, retained source data, and separately confirmed source retirement.
  Source-only contracts cover canonical non-nil UUID receipts, rollback ordering after a failed app
  replacement, a lost copy response without guessing a destructive receipt, and the typed retirement
  request. The historical acceptance candidate `9b07edc` passed the full disposable Debian Btrfs migration
  gate using real Podman 5.4.2: data and metadata preservation, ACL/xattrs, compression, UUID-bound
  receipt, active-workload and stale-receipt refusal, receipt-bound rollback, separately confirmed
  source retirement, recovery after helper interruption, and cleanup. No image pull ran; the
  workload image was imported from a guest-local tar. The same test harness retains Docker as its
  default and now supports an explicit Podman runtime. Application-level multi-container migration
  coordination passed on signed candidate `d4ea9b4` in a disposable Debian guest with two real
  Podman services and Btrfs volumes, including lost-response rollback and a subsequent successful
  migration. Changes committed after that candidate still need qualification together on one exact
  release candidate; the old candidate's temporary signature is historical test evidence only.
- **Partial:** Btrfs production-host/rescue coverage beyond the disposable VM. The updated orphan-
  snapshot cleanup gate passed in a disposable Debian 13 guest on 2026-11-17, including nested-
  subvolume refusal; this does not replace production-host or rescue-media validation.
- **Deferred:** APFS snapshot rollback only with a safe public implementation and real macOS
  tests. Managed workload-volume deletion is implemented and covered separately; it is not a
  substitute for filesystem snapshot rollback.

## Phase 4 — apps, containers, files and UI

### Done

- Persisted app catalog/launcher, typed app stacks and safe HTTP(S) launcher URLs.
- Docker/Podman adapters through the narrow helper: typed images, ports, networks, volumes and
  explicit device grants; sensitive device access requires fresh elevation.
- File-explorer foundation: managed/host roots, layout modes, contextual permissions, tabs,
  upload/download, plugin-declared file actions/openers and controlled editor integration.
- Managed `archive.core` ZIP creation, listing and safe extraction, with server-side read/write
  ACL checks for every archived item and no-replace publication. `files.host` also creates ZIPs
  through the privileged descriptor-based helper after central host filesystem ACL and elevation.
- Controlled document/media previews: office formats use the plugin opener API; PDF and built-in
  raster/audio/video previews read bounded ACL-checked chunks and avoid active HTML/SVG content.
- App-first shell with light/dark mode, user customization, dashboard/sidebar preferences, mobile
  interactions and declarative plugin pages.

### Remaining

- **Partial:** Compose import is atomic, project networks are isolated, unsafe shared volumes are
  refused, reviewed catalog bundles can be imported, and lifecycle integrity prevents deleting
  catalog or launcher entries still referenced by a stack. The installed-stack editor now adds and
  explicitly retires services, confirms removals, retains volumes, reconciles proxy routes and
  verifies catalog/runtime/stack state. Helper-owned container networks now carry a HomeKhelper
  label; create/remove refuses unowned networks and serializes mutations per network ID. A failed
  apply exposes read-only runtime/catalog/stack inspection and requires a fresh preview before
  retry. The signed-candidate browser gate now covers catalog import, deployment through Caddy,
  image/port update, explicit removal and local HTTPS routing, with runtime/catalog/stack checks.
  The exact-head signed candidate `9b07edc` passed this Debian 13 Podman/Caddy browser path on
  2026-11-20, and the same exact signed candidate passed the full Podman/Btrfs API/helper guest
  gate on that date, including shared-volume backup/restore, compression, mount-loss recovery and
  cleanup. The broader Chromium UI suite now passes on a Debian 13 Btrfs clone with the same
  candidate; Embed, Apps/ACL and managed files complete and fixtures are removed. The browser
  harness closes and reaps Chromium before profile cleanup and preserves primary failures. The
  optional LUKS UI check was skipped because `storage.luks` was not installed; Compose/Caddy was
  validated separately. Docker live parity passed on the same exact signed candidate. The later
  two-service Podman/Btrfs stack migration path passed on candidate `d4ea9b4`; the newer signed
  candidate `b66837f` also passed the two-service Podman/Btrfs migration path and authenticated
  candidate UI suite, including injected copy failure, rollback, retry and cleanup. The Btrfs
  generation gate on that same candidate passed activation, health rollback and systemd recovery
  after interrupted activation. Release-wide qualification still needs one exact artifact after
  the subsequent implementation updates.
  An interrupted migration without a safe replay target can now be closed only through an elevated,
  stack-bound manual review that records uncertainty and explicitly states no rollback occurred;
  interrupted operations are not automatically replayed, even when a legacy journal contains a
  saved resume target. The UI exposes manual review only; verify this recovery path on the next
  exact-head signed candidate.
- **Partial:** users/groups/admin UI supports group membership, persistent resource ACL editing,
  administrator password resets/session revocation, role promotion/demotion with final-admin
  protection, and Apps/Network settings. The browser flow covers file ACL allow/deny changes and
  group-based visibility. It now also attempts self-promotion and self-granting an ACL as a
  restricted user and requires server-side denial. User/group creation buttons now meet the 44 px
  touch-target minimum at 390 px and 320 px viewport widths. The combined authenticated browser
  flow for role changes, group/app visibility, file permissions, deny precedence and restricted-
  user self-grant denial passed on signed candidate `b66837f`. Broader normal-user/mobile usability
  and accessibility review remain.
- **Partial:** no-std guest SDK helpers produce bounded JSON component trees; the shell uses a
  fixed element whitelist and rechecks bounds. The optional Linux Wasmtime component worker now
  independently rejects malformed or excessive trees. ABI v3 returns a typed component-model WIT
  UI result, and signed WASM package UI contributions follow install/enable/disable/remove. A
  standalone custom WASM UI module remains unsupported; there is no arbitrary browser code.
- **Partial:** the archive creator and document/media viewer paths are implemented and have local
  tests; the ordinary managed ZIP round-trip and descriptor-pinned host ZIP tests pass. A local
  HTTPS Chromium fixture covers the OpenVSCode gateway ticket, secure cookie and protected asset
  flow. The production-browser gate now also exercises publishing an edited workspace copy and
  conflict preservation after a concurrent `files.core` write; that pinned-image/Caddy VM gate is
  still unrun on this checkout. Real media playback remains unverified. New viewers should continue
  to use declared openers or bounded managed-file handles with central ACL checks; archive creation
  itself is no longer a planned feature.

## Phase 5 — shares, backups and reverse proxy

### Done

- Generic shares with validated SMB, NFS and WebDAV providers.
- Root helper safely renders, validates, backs up, reloads and rolls back SMB/NFS; WebDAV is an
  optional sidecar.
- Caddy adapter consumes provider-neutral publications via typed helper calls, validates/reloads/
  rolls back a dedicated include and never changes firewall, NAT or DNS. Its dedicated Debian VM
  test provisions Caddy, verifies the explicit import and exercises recovery from unreadable
  include permissions.
- Local versioned backup and one-way sync foundations confined to managed roots. Versions can be
  listed and restored atomically only into a new managed directory, never over source data.
- `backup.sftp` persists only pinned destination plans and uses an on-demand OpenSSH adapter when
  the fixed local tools are present. It pins a single presented host key before SecretStore access,
  writes a transient mode-0600 identity and `known_hosts` pair, clears SSH configuration, and
  rechecks the pin immediately before transfer. Its disposable Debian VM test creates an
  SFTP-only account and proves a real session/CSRF-driven transfer reaches the pinned local
  OpenSSH destination.

### Remaining

- **Partial:** Samba accounts are provisioned from SecretStore references and `allowed_users` is
  validated by both core and helper. VM coverage verifies secret provisioning and rejects missing
  identities. The admin UI now creates/removes accounts and edits SecretStore references without
  exposing a password field; retry/error states have UI coverage. The browser gate now provisions
  and rotates a SecretStore-backed account, rejects an absent Unix identity while preserving its
  plan, and exercises enable/disable/removal. The live Chromium flow against provisioned Samba
  passed on the acceptance candidate recorded on 2026-11-26; this later source state still needs
  its own candidate run under the current digest-based release flow. If old-secret deletion fails after rotation, the UI now
  warns and identifies the previous SecretStore key that still needs cleanup.
- **Partial:** SMB backup publication now syncs staged directories bottom-up and the destination
  parent before retention; failures skip retention, with ordering and failure-injection tests.
  SFTP has a hardened OpenSSH vertical path and a live isolated-server integration
  test. `backup.smb` is a separate provider for already privileged-provisioned CIFS mounts: it
  never mounts or receives SMB credentials, verifies an active CIFS mount before copying, confines
  destinations beneath a fixed mount root and publishes version directories atomically. Its
  disposable Debian gate provisions a temporary authenticated Samba service and CIFS mount, then
  verifies API/session/CSRF transfer and remote retention. `backup.s3` has its own provider and
  Garage integration coverage. `backup.removable` has plan, version, integrity-check and safe
  restore controls in its dedicated UI. The provider reports whether the configured removable
  volume is currently mounted; the UI shows connected/offline state and disables backup while
  offline without polling. A unified Restore center now scans configured local, SFTP, SMB, S3 and
  removable plans, lists versions, verifies integrity and restores into a new destination with
  per-provider errors. It also consumes removable mount availability so a disconnected drive is
  reported offline without requesting its versions; reconnect is reflected on the next explicit
  scan. Successful managed mount/unmount/recovery now publishes a path-free event, so the UI
  refreshes mounted state immediately through the ACL-filtered API without polling. Other
  cloud-provider adapters and live restore coverage for every provider remain planned. Local
  backup manifests now include empty directories, detect directory changes before restore, preserve
  schema-v1 compatibility and bound traversal to 100,000 directories/depth 128; the full local
  backup module suite passes on the updated source.
- **Done:** Traefik is an independent opt-in adapter with typed helper apply, validation and
  rollback. Other adapters remain planned.
- **Partial:** explicit external-exposure providers exist, but are intentionally narrow. On Linux,
  `network.external-exposure` can coordinate the explicitly configured public DNS provider
  (`dns.cloudflare`), opt-in router PCP v2 port mappings, and opt-in host firewall bindings via
  the privileged helper (`iptables` or `nftables`). PCP and firewall default to read-only/manual;
  none is enabled implicitly. The Cloudflare adapter manages only HomeKhelper-owned DNS-only
  records inside one configured zone. Direct IPv6 publishing now emits AAAA records without NAT;
  helper preflight/apply accepts only an exact, stable global IPv6 address assigned to this host,
  then scopes the firewall rule to that destination. Disabling IPv6 exposure and compensating a
  failed apply now restore an explicit private/VPN bind instead of leaving the proxy on its global
  address; focused saga tests cover apply/disable/rollback. `dnsmasq` and Unbound implement private/split
  DNS and are not public authoritative DNS providers. Unit/loopback protocol tests and fake-provider
  saga tests cover contracts and rollback; no live router, host firewall, public DNS account,
  public TLS reachability, or external network has been tested. PCP renewal is available only after
  fresh administrator step-up and bounded per-exposure consent; the scheduler rechecks current ACL
  and provider/lease state, and failure requires manual reconciliation. Other router/firewall/DNS
  providers and a macOS live-ingress provider remain planned.
  A reverse-proxy publication alone never implies public exposure.

## Phase 6 — VPN, DNS and nodes

### Done

- `vpn.core` contract and on-demand `vpn.tailnet` Headscale/Tailscale policy enrichment;
  Tailnet identity augments central ACL but never replaces local policy.
- Isolated Headscale/Tailscale VM coverage, including authenticated identity and spoof rejection.
- `vpn.dns` private/split-DNS intent with strict resolver validation; explicit dnsmasq and
  Unbound providers apply compatible intent through typed helper boundaries.
- `vpn.wireguard` secret-free status, persistent validated plans and explicit `apply_plan` /
  `stop_interface` operations. The helper maintains a root-only inventory of interfaces it
  created, so stopping an interface cannot delete an administrator-managed device. The daemon
  resolves the opaque SecretStore reference only transiently, then sends a typed request to the
  privileged helper; the helper creates only absent interfaces, configures `wg` through stdin
  (no key file), assigns validated CIDRs/routes, and removes newly created interfaces on failure.
  Existing interfaces and default routes are refused. Debian integration coverage proves API
  apply, typed stop and retained desired plans.
- `vpn.openvpn` bounded, status-only management-socket provider.
- `nodes.core`, `nodes.mesh`, `nodes.primary-secondary`: membership, revocation, signed endpoint
  advertisements and mode boundaries. Routing is a hint and never an authorization decision.
- Two isolated Debian VMs connected only through a private QEMU link prove real daemon-to-daemon
  HTTPS transport: private-CA validation, SecretStore bearer credentials, signed enrollment,
  primary/secondary policy delivery, endpoint selection and endpoint withdrawal after a failure.

### Remaining

- **Deferred to the multinode roadmap:** Kubernetes integration and fleet-wide control belong
  after the node membership, trust, and authorization foundations are production-ready. They are
  not part of the Debian single-node Apps milestone.

- **Done:** WireGuard helper-owned update/rollback and isolated two-VM tunnel coverage.
- **Done:** OpenVPN typed server/client provisioning, SecretStore injection and rollback are
  exercised on a fresh isolated Debian VM.
- **Done:** dnsmasq and Unbound optional providers apply compatible DNS/filter intent; blocklist
  sources are bounded, cached and scheduler-compatible.
- **Partial:** Nodes have signed enrollment, HTTPS transport, primary-secondary policy delivery,
  failed-endpoint withdrawal and event-driven mesh discovery with bounded retry/refresh. Endpoint affinity now scopes by trusted
  source IP as well as user and app, so separate client networks can choose distinct nearby nodes;
  affinity affects routing only, never authorization. Newly imported signed endpoint revisions now
  relay through configured peers, duplicate revisions stop cycles, and equivocation at one sequence
  is quarantined with its route removed. Startup reconciles persisted discovery hints, retries with
  bounded backoff, and retries ACL replication after an invalid checkpoint. Crash failover remains
  disabled: current transport and per-node SQLite do not provide durable quorum or fencing, so
  automatic promotion would risk split brain. Remote power handoff now signs the acting user,
  target node, action, exact confirmation, request ID and one-use nonce. The receiver requires an
  explicit local user UUID mapping, independently checks both node and host-power ACLs, consumes
  the handoff once, audits the decision, and dispatches through `system.core`; node unit tests and
  loopback HTTPS transport/API tests cover peer certificate trust, enrolled signing-key binding,
  both ACLs, replay rejection and a mock power provider. Inter-VM power delivery has not been
  exercised yet. An optional helper primitive can fence an allowlisted local libvirt VM
  only with a short-lived, quorum-threshold Ed25519 grant verified against root-owned keys; it is
  not registered as a Nodes provider and does not enable failover. Broader conflict resolution
  remains. An optional Consul KV client now provides consistent reads, monotonic CAS epochs and
  signed transfer receipts with enrolled-member majority checks, but it is not registered as a
  quorum provider. A runtime lease-clock guard rejects wall-clock jumps, leases inside the
  five-second margin and receipts/acknowledgements older than 120 seconds. It cannot establish
  trusted time after restart, and there is no authoritative signed durable membership revision,
  so a local key map cannot prove current membership. Durable cluster activation, binding the
  supplied member keys to a signed membership revision, bridging quorum
  receipts to the root helper's fencing grant, cross-host fencing, and the latest signed three-node
  VM gate remain outstanding.
- **Done:** `tools/nodes_three_vm_e2e.sh` is an opt-in isolated three-node QEMU
  acceptance gate. It provisions a full private three-edge topology through loopback-bound QEMU
  sockets, gives each node a separate disposable QCOW2 Btrfs disk, and cleans all VM artefacts on
  exit. It exercises independent mesh enrollment, latency-based authorized endpoint selection and
  failover, then primary-secondary policy authority. It also persists private DNS and separately
  labelled internal/external proxy intents, with real resolver/proxy reachability restricted to
  the guest LAN. It now also creates node-local non-admin identities, launcher and file ACLs;
  the mesh primary user can see only its granted launcher/file, the same identity on both peers
  is denied without a local rule, a protected file is refused, and equal-priority deny wins both
  locally and after primary-secondary replication. It passed on 2026-10-07 using three
  disposable Debian 13 guests, separate QCOW2 Btrfs devices and loopback-bound QEMU sockets;
  it neither changes host routes/DNS/firewall nor exposes a public listener.

## Phase 7 — Debian single-node V0 release gates

This phase is scoped to one Debian 13 host with Btrfs-managed storage. The three-node laboratory,
cross-host failover, macOS, Fedora, and SFTP are outside this release gate and remain separate
follow-up work. Artifact integrity for this release path comes from the public GitHub Release
SHA-256 digest over HTTPS; no external artifact-signing authority is required. The first public
release asset and VM qualification of that exact digest-based install path are still pending.

V0 needs all of the following:

1. Supported Linux install/upgrade/recovery tests on Btrfs, including snapshot rollback.
2. OIDC browser coverage for Keycloak and Kanidm. Passkey registration, login and self-revocation
   have HTTPS browser coverage; physical local-account recovery has a disposable-VM gate.
   Authentik is an optional compatibility provider, not a V0 dependency.
3. `identity.oidc-provider`: keep registered-client, Authorization Code + PKCE, consent, signed
   token, revocation and relying-party isolation coverage in the release candidate gate.
4. Complete helper failure/rollback/audit coverage for shares, storage and VPN.
5. No plaintext-secret path, bounded resource behavior and enforced performance CI.
6. Production installation, diagnostics, backup/restore runbooks and security review of every
   root-helper operation.
7. End-to-end UI accessibility/mobile verification for normal users and administrators.
8. The Debian single-node installation and recovery paths, tested against the exact release archive
   whose SHA-256 digest is published by GitHub. Optional providers must have their own passing row
   or remain excluded/experimental. The three-node topology in the [Linux V0 acceptance
   laboratory](docs/operations/linux-v0-acceptance.md) is not required for this single-node gate.

## Release operations

### Done

- `make docs-check` validates the public operational documentation and release preflight inputs.
- A release-readiness runbook records clean-tree, GitHub release-digest, package-integrity,
  recovery and performance checks before publishing an artifact; it does not require an external
  artifact-signing authority.
- `tools/linux_ci_local.sh --plan` lists the Linux CI checks available locally and explicitly marks
  independent GitHub runner and ARM64 evidence as unverified. The script pins work to one CPU;
  the complete script has not been run on this worktree.
- The native ARM64 build-manifest gate refuses dirty sources, builds two independent extractions
  offline with the pinned toolchain and compares executable hashes. It is an integrity/reproducibility
  check, not signed builder provenance. Fixture tests pass, but this x86_64 host has no ARM64 Linux
  target or linker; a native ARM64 builder and a second independent host are still required for real
  evidence.
- Source-only activation tests cover an unexpected generation pointer and journal write failure
  after snapshot; they do not replace the Btrfs crash/rollback VM gate.

### Remaining

- Run the full release preflight and performance budget on each supported release artifact.
- **Partial:** the Btrfs generation VM gate transfers a source-free candidate archive, checks its
  SHA-256 and payload hashes, then proves activation and rollback. The historical run on candidate
  `b66837f` used a temporary acceptance signature before the current hash-only model; it passed
  health-check rollback and systemd recovery after interrupted activation, but does not qualify
  the current release flow. Re-run on the exact current release archive, record its GitHub-published
  digest, and retain the result with the release record before sign-off.

## macOS implementation and cross-platform acceptance

This section records prior macOS evidence. macOS testing is excluded from the current Linux
finalization effort; these results are not being rerun or extended as part of that work.

Verified on the macOS test host, 2026-10-05:

- Protected launchd installation: unprivileged daemon, root-owned executable/generation parents,
  private state directory and UID-authenticated privileged helper socket.
- The historical real browser-session API flow (cookie/CSRF) through the helper and buildd
  installed a signed acceptance generation. A modified payload was rejected without a completion
  receipt; this 2026-10-05 evidence predates the current hash-only generation format.
- Explicit encrypted-vault selection supports unattended services without a login Keychain;
  16 SecretStore tests pass on macOS. Keychain remains the interactive default. The fallback's
  local encryption key is not hardware-bound; actual Keychain integration needs separate evidence.
- Isolated Linux/macOS HTTPS harness passes mutual signed enrollment, signed deny-policy
  replication and endpoint withdrawal with each platform acting as primary in turn.
- `storage.apfs` implements enrolled-container, UUID-verified role-less workload-volume lifecycle,
  quota/reservation and on-demand inventory; destructive actions require fresh admin elevation.
  Real create/quota/mount/service-user write/read/unmount/delete acceptance passes. Another
  local user cannot read the mounted volume; foreign-container and mounted-volume deletion are
  refused. Protected System/Data volume identities and roles remain unchanged.
- Apple Container 1.5 has been exercised on the macOS test host through the complete typed
  Apps/Compose → Apple Container → APFS path: the UI/API elevation gate rejects allocation
  without a fresh confirmation, a generated private network is created, a dedicated APFS volume
  is mounted into the workload, guest/host data round-trips, workload deletion preserves data,
  and the fixture removes only its own volume afterwards.

Remaining before claiming Linux/macOS parity:

- Add managed-volume migration and other runtime adapters. APFS provisioning is exercised for
  Apple Container, but APFS volumes are not Btrfs subvolumes: do not claim unsupported
  compression or snapshot rollback.
- Historical signed launchd activation, failure rollback and recovery health gates passed on
  2026-10-05. The forced-failure fixture was a separately signed acceptance candidate based on
  `/usr/bin/false`; this is not the current generation trust model. The recovery daemon used its
  normal loopback health endpoint and SQLite integrity was checked after rollback. Passing an
  intentionally dead health URL is not treated as evidence.
- Complete macOS runtime/share/VPN/DNS/proxy provider acceptance and UI end-to-end coverage.
  Portable compilation or inventory alone is not evidence of mutation/lifecycle parity.

## Deferred platforms

- **Windows:** portable formats may compile, but host management is not a current target;
  unsupported providers remain absent rather than emulated.

Prioritization follows complete, safe vertical paths — never the number of visible pages/modules.
