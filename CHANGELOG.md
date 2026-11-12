# Changelog

This project is pre-alpha. Entries describe notable implementation changes; they are not a
promise of production support. See [ROADMAP.md](ROADMAP.md) and [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)
for current limitations and verification evidence.

## Unreleased

### Nodes and application proxy

- Add bounded WebSocket proxying for local and cross-node applications. Same-origin browser sessions
  and source `app.open` ACLs are required; remote hops use the existing one-use signed node tickets,
  and the destination applies its local account and ACL before contacting the app. The upstream
  handshake completes before browser upgrade, negotiated subprotocols are preserved, and credentials
  plus the dashboard origin are stripped. Message/frame size is capped at 4 MiB and each daemon
  allows up to 32 active proxied app sockets. API and local proxy handshake/echo tests pass. The
  signed three-node acceptance matrix still needs a WebSocket hop test; load balancing and sticky
  sessions remain incomplete.

### Storage

- Add an explicit `storage.mount` recovery operation for safely re-establishing a registered
  transient mount after its systemd unit disappears. Recovery verifies the recorded device UUID,
  filesystem type, major:minor identity, exact mount target and fixed safe options, and refuses an
  occupied target or changed device. It is user-triggered rather than automatic at boot. Focused
  privileged/API/plugin tests and the disposable Debian ext4 recovery E2E pass; the E2E confirms
  file data survives stopping and recovering the mount.
- Revalidate every registered non-default container-volume root against its exact live, writable
  Btrfs mount before use. If an external volume disappears, app storage now fails closed instead
  of writing into a directory underneath the missing mount. Tests cover absent, wrong, and
  read-only mounts and verify the underlying sentinel file remains unchanged.
- Publish SFTP backup uploads as unique immutable versions: upload into an unpredictable sibling
  staging directory, then rename the completed source into its final version path. Repeated runs
  preserve earlier versions. Interrupted transfers may leave hidden staging data because portable
  SFTP has no recursive-delete operation; remote rename durability remains server-dependent. The
  disposable loopback OpenSSH VM test passes two real uploads, verifies staging cleanup, and
  confirms the first published version stays unchanged after the second. A third run injects a
  scoped write-permission failure after staging creation, confirms no version is published and
  both earlier hashes stay unchanged, then verifies the temporary account home is removed.
- Snapshot SFTP sources into a private, temporary workspace before `put`. The copy rejects
  symlinks and filesystem escapes, opens files without following links, checks identity plus
  size/mtime/ctime stability, and enforces byte, file, total-entry, and directory-depth
  bounds while copying.
  Failed copies remove only their own partial snapshot. Thirteen focused SFTP tests and strict
  package Clippy pass.
- Add an authorized SFTP remote-version query. It recognizes only direct children matching the
  provider's generated version-name format and marks every result `unverified`; legacy or
  arbitrary server entries are not advertised as safe restores. The disposable Debian OpenSSH
  E2E lists both versions created through the daemon API. Cache up to 64 host-key lines only after
  the configured fingerprint matches; authenticated transfers still use strict known-host
  verification, while repeated scans no longer trigger the guest sshd's pre-authentication
  connection penalty. Fourteen SFTP tests, strict package Clippy, and the real VM upload/listing/
  injected-failure E2E pass on one CPU.
- Sign every SFTP backup version with an Ed25519 key held in SecretStore and pin the public key in
  local state. Add signature verification and restore: validate the signed manifest, enforce
  destination and per-file write ACLs, download into a private staging directory, hash all content,
  and atomically publish without replacing an existing path. The disposable Debian OpenSSH E2E
  verifies restore, ACL-denial cleanup, overwrite refusal, tampered-content rejection and staging cleanup; 15 focused
  tests and strict package Clippy pass. Native macOS and server-specific rename/durability behavior
  remain unverified.
- Re-run the full host release preflight after the SFTP signed-restore work. Formatting, docs,
  packaging, strict workspace Clippy, all workspace tests, acceptance harness, dependency audit,
  optimized build and performance budget passed on one logical CPU. Measured 28.85 ms median
  startup, 15.73 MiB RSS and 86,721 compressed web-shell bytes. Opt-in Btrfs integration remained
  disabled; this did not run VM, macOS-native or public-network tests.
- Extend `storage.raid` with on-demand, read-only AppleRAID membership discovery from macOS
  `diskutil` property-list output. Unknown health stays unknown; it is not inferred from membership.
  macOS discovery is bounded to 128 entries and a 30-second total deadline. Linux mdstat behavior
  is unchanged. Linux parser/AppleRAID fixture tests and Linux plus Apple target Clippy checks pass;
  execution on a native Mac remains unverified.
- Add authorized LUKS passphrase-slot rotation through the optional Linux `storage.luks` provider.
  Both SecretStore references require central `secret.use` authorization before lookup. The helper
  verifies the replacement key before removing old-key slots, uses anonymous inherited pipes or
  stdin for key bytes, and supports a safe retry after a lost response. The Debian 13 disposable
  VM E2E passed format, rotation, lost-response retry, old-key rejection, replacement-key open,
  status, close, and cleanup using a fresh guest-only sparse image/loop mapping. This rotates
  passphrase slots only; it does not re-encrypt volume data.
- Add a separately authorized LUKS recovery-key enrollment operation. It verifies the current key,
  requires central `secret.use` permission for both references, checks exact device confirmation,
  and safely recognizes a repeated request after a lost response. A fresh recovery key was used to
  unlock the disposable guest volume both before and after primary-key rotation; the VM E2E passed
  with guest-only loop storage and cleanup.
- Add verified LUKS recovery-key removal. It matches the supplied recovery credential to active
  LUKS2 slots, removes only those slots using a distinct current credential, verifies the current
  key remains valid, and permits a safe retry after a lost response. Both `secret.use` ACL checks
  happen before SecretStore lookup. The disposable Debian VM test verifies bad-confirmation
  refusal, removal, retry, recovery-key rejection, continued current-key access and cleanup. The
  SecretStore entry is retained and must be removed separately by an administrator.
- Add safe LUKS recovery-key replacement. The privileged helper adds and verifies the new key
  before removing old recovery slots, revalidates retained keys around each removal, rejects shared
  keyslots, and supports retry after a lost response. The plugin authorizes all three SecretStore
  references before lookup. Focused tests and the disposable Debian guest E2E passed; replacement is
  staged safely but is not atomic if the device fails during keyslot removal.

### Containers

- Add individual workload removal inside a managed stack. The UI requires a typed removal
  confirmation, stops/removes only the selected container, and atomically removes its launcher
  while updating every stack reference. Managed volumes are retained by default; deleting only
  that app's declared managed data is a separate, independently confirmed choice. Metadata remains
  retryable if runtime teardown or an explicitly selected purge fails. Unit, strict Clippy, UI
  interaction-guard, formatting and documentation checks pass; a live runtime E2E for this new
  individual-removal path is still outstanding.
- Resolve Apple Container secret environment references only with an authorized plugin invocation,
  and pass values through the bounded runtime client's environment while keeping them out of its
  argument list. Direct calls without central authorization context refuse secret references.

### Generations and plugins

- Add the UI operation and accessibility harnesses to `make check` and release preflight. JavaScript
  syntax alone no longer satisfies the normal UI validation gate.
- Accept a build-worker completion receipt only when its job ID and generation ID both match the
  daemon's persisted job. A stale or mismatched generation ID cannot mark another staged
  generation complete.
- Publish the native plugin C ABI v1 header and a reusable C echo example for plugin authors. The
  loader test compiles that example against the header, verifies the trusted digest and exercises
  lifecycle plus bounded request/response calls; the test selects the platform's native shared-
  library format.
- Exercise the signed plugin install/update/reject/remove flow through real Chromium and Server
  Settings against a loopback builder in the retained disposable Debian VM. The test verifies
  pending-job recovery after a daemon restart and does not activate a generation; the production
  remote builder service remains an operator-provided component.
- Exercise the signed v2 remote-builder removal contract against the real daemon in the same
  disposable VM. A valid request produced a signed, digest-verified removal handoff; wrong-operation
  and altered-bundle responses, dependency-protected removal, and a mismatched helper receipt all
  failed closed. The fake helper did not activate a generation.

### DNS

- Add the optional `dns.cloudflare` provider for one explicitly configured public DNS zone. It
  resolves its API token from SecretStore only after `secret.use` authorization, applies validated
  `dns.core` records over HTTPS with proxying disabled, and only updates/deletes remote records
  whose persisted provider ID still carries HomeKhelper's ownership comment. Requests and
  responses are bounded; records outside the configured zone and TTLs below Cloudflare's general
  minimum are refused. Live Cloudflare credentials and router firewall/NAT integration are not
  part of local tests.

### Validation

- Pass the full 33-step Linux V0 acceptance matrix on one signed candidate after correcting the
  three-node discovery assertion to count newly imported advertisements and validate both
  resulting routes independently. After adding bounded macOS network and monitoring source paths,
  rerun all 33 gates on one signed candidate: 33 passed, 0 failed. Record:
  `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.zhSEy3po`;
  candidate SHA-256: `81517f319c65681d81096fd855e18b1bd0bf9fe9349e8113f71e9e297018972f`. The run used one
  host logical CPU and disposable guest QCOW2 disks only; no host physical disk was tested.
- Rerun the complete 34-step Linux V0 acceptance matrix after cross-node app proxy integration.
  All 34 gates passed against one signed candidate and its archive/runtime hashes were verified
  after every gate. Record:
  `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.yPMLwZkG`;
  candidate archive SHA-256 `764cf67a49ca0a72d6907b043d1267b0f1247098b47a9515ff9f57a3c78f143a`,
  signature SHA-256 `b7c5cfb1c40a3411412ddaaafc95920357b4a1412cacdb08f9c5719a3d5f52be`. The full
  matrix included the browser-to-node-to-app proxy ACL/cookie-isolation case. Host build work and
  QEMU guests were confined to one logical CPU, using guest-only QCOW2/loop storage; no physical
  host disk or host network configuration was touched. This remains an ephemeral-key development
  candidate, not a signed production release.
- Rerun all 33 Linux V0 acceptance gates on the combined current worktree: 33 passed, 0 failed.
  Record: `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.ORWDiPA2`;
  candidate archive SHA-256 `735e061a04fe6f34f1febc5105be178dd5536ce3999a31b0f4a278f543cac4b6`;
  Ed25519 signature SHA-256 `069b722b599fd5dc57249ba7f32fbd3623f6e2e7b82873233d512071e57b58a4`.
  The candidate used an ephemeral acceptance key, one pinned host logical CPU and disposable guest
  QCOW2/loop devices. No host physical disk or host network configuration was modified.
- After the later native C ABI and LUKS rotation changes, rerun the complete local release preflight:
  workspace formatting, packaging, strict Clippy, all Cargo tests, RustSec audit, optimized daemon
  build and performance gate passed on one core. Results: 23.38 ms median startup, 15.54 MiB RSS,
  86,721 compressed UI bytes. The Btrfs integration was opt-in and disabled at that point; the
  later full signed-candidate matrix is recorded above.

### Nodes

- Add same-origin streaming HTTP proxying for catalogued apps on another enrolled node. Every
  browser request requires a cookie-backed session, source `app.open` authorization and CSRF for
  unsafe methods; cross-node forwarding uses a single-use, short-lived Ed25519 ticket bound to the
  destination, user, app, HTTP method and exact path/query. The destination maps an enabled local
  account, checks its own ACL and resolves only its local app catalog. Session/CSRF credentials are
  stripped and app cookies are scoped beneath the proxy path. Focused API/daemon tests and a fresh
  three-node Debian E2E pass, including destination deny/allow and cookie isolation. The latest
  signed-candidate matrix now includes this proxy path. WebSockets, sticky sessions and general-purpose
  load balancing remain unsupported.

- Add an offline-to-online regression for endpoint health probes. A peer rejected as unreachable is
  measured again immediately after transport recovery and becomes selectable with its new measured
  latency without waiting for the negative observation's 30-second expiry. Extend the three-node
  transport fixture to partition B, fail over to C, restore B, remeasure it and select it again
  before the negative observation expires. The focused node suite covers both recovery paths;
  multi-host service forwarding remains separate work.
- Keep endpoint discovery resilient when one peer returns a stale or equivocating route revision.
  That peer is reported as failed, its prior route remains unchanged, and discovery continues to
  import valid announcements from other peers. A two-peer regression covers both outcomes; all 28
  node tests and strict Clippy pass.
- Add explicit on-demand peer discovery for signed service endpoints. It queries configured peers over the existing credentialed HTTPS transport, validates each returned Ed25519 identity against local enrollment, imports only fresh advertisements for the requested resource, and bounds fanout, concurrency, response payloads and each peer’s persisted endpoint inventory. Resource identifiers reject dot-segment traversal. No idle polling is added. The transitive-discovery regression rejects forged and expired routes, and the inventory limit still allows refreshing known resources. The authenticated API E2E now exercises configure/list/discover with nodes.core enabled and confirms zero-peer discovery returns without network contact.
- Extend the isolated three-node E2E so C advertises only to A and B must discover C's endpoint through A before selection. The current-source run passed discovery, signature, measured-latency and failover assertions across three disposable Debian guests.
- Version endpoint advertisements to signed V2 revisions with durable monotonic per-resource sequences and issue timestamps. Sequence allocation is atomic under concurrent publication, and peer discovery batches now roll back entirely on a conflict. Reject stale replays, same-sequence conflicting content and downgrade attempts; keep V1 signature verification for backward compatibility. The `publish_endpoint` operation example now documents the V2 fields. All 23 focused nodes tests, strict Clippy, and a freshly provisioned three-VM discovery/failover run pass.
- Persist each node's own signed endpoint advertisement as well as delivering it to peers. This lets the destination validate that a cross-node app-open handoff targets its current locally published endpoint.
- Wire launcher opening through a CSRF-protected node-selection API and a short-lived signed, one-use HTTPS POST handoff. The current-source three-VM E2E passed through private HTTPS proxies: the destination rejects same-priority allow/deny rules, permits the flow after the deny is removed, redirects only to its signed local endpoint, and rejects replay. The test also exercises Secure browser sessions and CSRF, then restores the original HTTP setting for the remainder of the isolated topology run. No bearer value is placed in a URL. All work was pinned to one logical CPU and used disposable guest QCOW2 disks only.

### Validation

- The combined current worktree passed the complete one-core `make release-preflight`: formatting,
  Prettier, documentation and packaging checks, workspace strict Clippy and tests, acceptance
  harness checks, dependency audit, optimized daemon build, and performance limits. Measurements:
  41.82 ms median startup (60.8 ms maximum), 15.43 MiB RSS, and 86,721 gzip bytes. The optional
  Btrfs integration test was disabled. A fresh 33-step signed-candidate matrix is still pending.

### macOS

- Add read-only `network.core` interface discovery using the fixed `/sbin/ifconfig -a`
  invocation. Collection is on demand, capped at three seconds and 1 MiB, and parses only
  validated interface names, MTU values, and unicast-looking Ethernet addresses. Linux fixture
  tests pass (3/3), and Apple-target Clippy passes using host SQLite pkg-config metadata; native
  macOS execution remains unverified because the Mac runner is unavailable.
- Extend `monitoring.core` to macOS using fixed `sysctl` and `vm_stat` queries. Each process is
  bounded to three seconds and 64 KiB, and collection remains on demand. A conservative available
  memory estimate uses free plus inactive pages (speculative pages are already included in the
  free count in Apple's VM statistics); purgeable pages are excluded. Four parser tests and
  strict Linux/Apple-target Clippy pass. Runtime validation on a Mac remains outstanding.

### Apps and Compose

- Extend the safe Compose importer with `x-homekhelper.secret_environment`, mapping environment
  names to opaque SecretStore references that flow into the typed application deployment. Plaintext
  Compose `environment` input and unsafe secret references remain rejected. The focused importer
  regression and the full Apps/CLI checks pass.
- Resolve Docker, Podman, and Apple Container deployment references from the `apps` SecretStore
  namespace only after checking the caller's `secret.use` ACL for each key. Linux forwards values
  through the typed helper request; macOS runtimes pass them only to their short-lived client
  process environment, with variable names rather than values in argv. Values are redacted from
  Debug output. Apple Container's fake-runtime authorization and argv regression passes; native
  Apple Container execution is still unverified.
- Keep only Compose-managed reverse-proxy routes aligned when an installed workload's published
  host port changes. Routes targeting independent/manual ports are preserved, while removed or
  duplicate host-port targets fail before runtime mutation. App-created routes persist
  their selected adapter; ambiguous legacy routes fail closed, and failed route application or a
  lost API response restores the previous route before the workload rollback runs. UI logic regressions cover provider failure, write-response loss,
  missing ports, and ambiguous legacy adapter state.

### Backups

- Stream each source file through one opened handle, refuse source symlinks on Unix with `O_NOFOLLOW`, hash the copied bytes, create staged files without replacement, sync them before publication, and reject metadata changes detected during the read. Focused tests cover no-follow behavior and concurrent size changes. This improves per-file consistency but does not replace a filesystem-wide snapshot.

### Files UI

- Extend the authenticated Chromium VM flow to exercise a real managed PDF preview: the browser
  fetches the fixture through ACL-checked chunks, verifies the PDF blob object and download
  fallback, closes the preview and removes the test file. `make ui-vm-e2e` passed on the installed
  Debian 13 candidate; no host disk or block device was used.
- Enforce declared managed-file opener access centrally before invoking a plugin. Existing contributions default to read-only; editable openers require both `file.read` and `file.write` on the selected path, and malformed or escaping paths are rejected. API regressions verify compatibility defaults, missing-permission denial, explicit same-priority deny precedence, and that a denied editor is never invoked.
- Render a file opener's declarative component tree with the same allowlisted shell renderer used by plugin workspaces; fallback operation output remains text-only.
- Add a bounded PDF preview to the managed file explorer. The UI reads through the existing ACL-checked chunk API, caps previews at 64 MiB, uses the browser PDF document handler rather than HTML injection, and provides a direct download fallback. UI checks cover MIME selection, PDF blob type and object rendering.

### Validation

- Run the full one-core `make release-preflight` after adding bounded macOS monitoring. Formatting,
  Prettier, documentation, packaging, strict workspace Clippy, all workspace tests, acceptance
  harness tests, `cargo audit`, optimized daemon build, and enforced performance budgets passed.
  Measurements: 24.65 ms median startup (29.91 ms maximum), 15.70 MiB RSS and 84,979 compressed
  web-shell bytes. VM and disk-format gates were not run. The recorded 33-step signed candidate
  predates the network and monitoring changes.
- Run the full one-core `make release-preflight` after adding bounded macOS network inventory.
  Workspace formatting, Prettier, docs, packaging checks, strict Clippy, all workspace tests,
  acceptance-harness tests, `cargo audit`, optimized daemon build and enforced performance
  budgets passed. Measurements: 34.46 ms median startup (63.33 ms maximum), 15.33 MiB RSS and
  84,979 compressed web-shell bytes. Disk/VM integration gates were not run. The 33-step signed
  candidate record above predates the latest network-inventory change and has not been rerun.
- The complete one-core Linux `make release-preflight` passed after managed-file opener ACL and plugin component-tree rendering changes. It covered workspace formatting, Prettier, docs, packaging, strict Clippy, unit/doc tests, acceptance-harness tests, `cargo audit`, optimized daemon build and the performance gate. Measurements: 22.71 ms median startup, 31.3 ms max, 15.29 MiB RSS and 84,979 gzip bytes. Btrfs integration variables were unset; no VM, disk, or block-device test ran.
- The complete one-core `make release-preflight` passed after proxy/Compose route synchronization:
  formatting, documentation, packaging, workspace Clippy and tests, acceptance harness, `cargo
  audit`, optimized daemon build, and performance budget. The daemon measured 24.55 ms median
  startup (31.23 ms maximum), 15.42 MiB RSS, and 84,082 compressed web-shell bytes. The Btrfs
  integration gate remained disabled; no VM or disk test ran.

- The complete one-core `make release-preflight` also passes after this integration: formatting,
  docs, packaging, strict workspace Clippy/tests, dependency audit, optimized build and performance
  gates. It measured 22.51 ms median startup, 15.38 MiB RSS and 83,255 gzip bytes. No disk format
  operation was run; the Garage test used temporary guest files and a loopback-only service.
- Extend managed Files-root selection to SFTP, S3 and SMB backup sources while preserving
  unprefixed application-data paths; S3 restores can now target `files/<name>`. Reject empty or
  dot-only prefixed paths. An SFTP plugin-run regression confirms the selected Files directory
  reaches the transfer adapter and the credential is resolved only after host-key verification.
  The four backup module test suites (45 tests), strict targeted Clippy,
  and temporary-state API E2E pass on a single pinned CPU core. The SFTP, SMB and Garage E2E scripts now exercise the Files root. Garage passed upload, verify, restore into Files, no-overwrite and retention; the full 2026-11-02 signed-candidate acceptance later passed SFTP and SMB against their real guest providers.
- Rerun `make release-preflight` after adding managed Files-root support to local backup jobs,
  with one CPU core: formatting,
  Prettier, docs, packaging, workspace Clippy and tests, acceptance-harness tests, `cargo
  audit`, optimized daemon build and enforced performance budgets all passed. Measurements:
  11.52 ms median startup (30.55 ms max), 15.30 MiB RSS and 83,218 gzip bytes. This is a
  dirty-worktree preflight, not a new signed-candidate acceptance matrix.
- Add backup interruption recovery to `backup.core` and the Versions UI. Verified staging
  directories can be published atomically without replacing an existing version; incomplete
  attempts can be discarded only with an exact server-checked confirmation. Staging inspection,
  recovery, backup creation, verification and restore are serialized per plugin instance. Local
  jobs preserve unprefixed data-root paths and accept `files/<path>` for the file-explorer root;
  restore supports the same prefix. Fourteen focused tests and strict module Clippy pass. The live
  temporary-daemon API E2E verifies CSRF-protected files-root run/list/reject/publish behavior. The
  Chromium E2E passed the verified-state display, confirmation, publish action and cleared staging
  list on the installed Debian test VM. That install used the ext4 development override and did no
  disk formatting.
- Create local backup staging directories atomically and remove the attempt's staged payload on
  ordinary copy/manifest/publication errors after rechecking its managed destination boundary.
  The regression test forces a symlink rejection after staging begins and verifies the incomplete
  version is removed without changing the symlink target. Crash-orphaned staging attempts are handled by
  the separate verified recovery operation described above.
- Extend the disposable Btrfs migration E2E to SIGKILL the helper and its `btrfs send`/`receive`
  process group after a receive subvolume appears, then recover through a newly started helper.
  Verified the original source remained intact, the final destination was not published, and both
  staging subvolumes were removed. The full cross-filesystem guest E2E passed; it used only sparse
  images and loop devices inside a disposable Debian VM, never a host block device.
- Add signed-generation plugin removal through a versioned v2 trusted-builder request. The
  administrator UI requires confirmation and disables plugins with dependents; the API enforces
  generation-management ACL, CSRF protection, confirmation and installed-dependency checks. Before
  activation, the daemon verifies the new generation signature and proves its payload inventory is
  exactly the active inventory minus the selected plugin manifest and payload. Builder/API/daemon
  tests pass. Live removal remains unverified because no configured builder implementing v2 is
  available.
- Exercise `PluginBuilderClient::remove_plugin` over pinned HTTPS with a local signed v2 builder
  fixture. The test checks the submitted operation, exact base generation and platform target, and
  verifies the signed response bundle through the real client before returning decoded artifacts.
- Verify the API removal path with a real in-process API state: non-admin members are refused
  before controller dispatch, while an administrator's CSRF-protected exact confirmation reaches
  the generation controller as the expected typed removal job. All 30 API tests and strict API
  Clippy pass.
- Serialize plugin install, removal and general generation activation through a daemon-wide
  mutation lock. The root-owned build worker now also holds a symlink-safe `flock` across the full
  staging and activation transaction, preventing separate worker processes from activating
  competing generations, including across daemon restarts. The shared internal start path avoids
  reacquiring the daemon lock from plugin installation/removal.
- Keep the privileged build worker compatible with the daemon's version-1 job records after adding
  the optional `plugin_operation` field. The worker validates the operation and its associated
  plugin/version metadata. The real Debian buildd E2E first caught the strict-deserialization
  mismatch; after the fix, signed install-only, tampered-payload rejection and receipt-symlink
  checks passed against the disposable VM.
- Rerun `make release-preflight` on the current worktree: workspace formatting, Prettier, docs,
  packaging, strict Clippy, all Rust unit/doc tests, acceptance-harness checks, `cargo audit`, the
  optimized daemon build and performance budgets passed. Measurements were 25.72 ms median
  startup (41.53 ms max), 15.19 MiB RSS and 82,639 compressed web-shell bytes. The opt-in Btrfs
  integration was not enabled, so this preflight did not test or modify a disk.
- Fix the macOS Keychain implementation's `undocumented_unsafe_blocks` Clippy failures by
  recording the pointer and ownership invariants beside each FFI block. Cross-target Clippy for
  `homekhelper-secrets` now passes from Linux. Also handle empty Keychain values without passing a
  null pointer to `slice::from_raw_parts`. Regression tests cover null/empty, null/non-empty,
  negative-length, and valid byte inputs; all 19 Linux tests, docs checks, and a fresh `cargo audit`
  scan of the current lockfile pass.
- Rerun the complete 33-step Linux V0 matrix against a fresh signed candidate on 2026-11-02;
  every gate passed, including bounded OpenVPN shutdown and the isolated three-node mesh,
  primary-secondary, latency failover, DNS/proxy and Btrfs-volume checks. Candidate SHA-256:
  `8dc67958a62ab93e95143d20975b9b149402058b31d51cbdad1acb8cff469cd4`. Preflight measured
  38.00 ms median startup, 15.25 MiB RSS and an 81,803-byte compressed shell. The test ran on one
  logical CPU and used only guest QCOW2/loop-backed storage; no physical host disk was tested.
- Make the three-node Debian E2E wait up to five minutes for dpkg's first-boot unattended-upgrades
  lock, avoiding a nondeterministic install failure in freshly provisioned guests.
- Fix a one-second expiry-boundary race in the node latency fallback test by starting its
  synthetic future timestamp after the probes complete. The focused test passes 20 consecutive
  runs. Synchronize Kanidm's password submission with Docker's PTY transition; standalone HTTPS
  OIDC and the full 33-step Linux signed-candidate acceptance both pass.
- Record the latest full Linux acceptance artifact: SHA-256
  `2b4bba0a0f6ff298adcca9df4a8e4ab2a2d595b400c776f77170f9e9a0fa7c8d`. It passed all 33 gates
  with a 22.02 ms median startup, 15.16 MiB daemon RSS and 81,803-byte compressed shell on the
  one-core test budget.
- Bound OpenVPN server and client systemd shutdown to ten seconds. The real Debian VM E2E now
  requires the typed stop to return within twenty seconds and verifies the transient `tun0`
  device is gone; the strengthened scenario passes.

### Files and interface

- Add in-place previews for raster images, audio and video in the managed file explorer. Previews
  use ACL-checked 1 MiB reads, reject files larger than 64 MiB and changing or malformed chunks,
  avoid active SVG/HTML content, and revoke browser object URLs when the dialog closes. UI tests
  cover media type selection, chunk reads and the size limit.

### Container storage

- Forward the declared managed-volume roots from both Docker and Podman purge operations to the
  privileged helper. Previously the adapters discarded that list, causing the helper to fall back
  to the legacy default-root purge path. Adapter tests inspect the actual helper request, and the
  Docker Btrfs VM scenario now purges the named volume explicitly. The storage migration guest E2E
  also purges one named subvolume and proves its sibling volume remains intact.
- Stack decommission now offers an optional, separately confirmed purge of the explicitly declared
  Docker/Podman managed volumes after every workload has stopped and been removed. Volume root IDs
  are preserved, unsupported or incomplete declarations disable the purge choice, and stack/catalog
  metadata stays available until each purge succeeds so an interrupted purge can be retried.
- Fix the catalog editor's managed-volume confirmation, which referenced a volume-copy plan outside
  its scope and stopped workload edits before apply. A signed-candidate Chromium VM run now edits a
  managed volume and exercises the optional stack purge through the UI against both Docker and
  Podman, then checks that the test volume directory is gone.

### Generations and plugins

- Add a bounded JSON invocation ABI to the lazy Wasmi plugin adapter. It passes authorized
  operation input into guest memory and validates returned JSON, pointer ranges and the 64 KiB
  input/output limits while retaining fuel and aggregate memory/table limits. A WAT guest echoes a
  real request through the runtime; the adapter exposes a generic text-payload field in the plugin
  UI, and the host reports ABI version 2. It is opt-in in signed manifests; omission preserves the
  legacy no-input ABI. Tests reject oversized input/output, invalid JSON and out-of-range guest
  pointers. This remains a flat core-WASM ABI, not component-model execution or custom UI.
- Render plugin `component_tree` operation results through an allowlisted shell component set:
  text, badge, card, stack, progress, table, button, form and tabs. The shell creates elements and
  assigns text without accepting plugin HTML, URLs, CSS or DOM attributes; tree depth, node counts,
  table sizes and form fields are bounded. Actions still use the authorized plugin-operation API.
  Tests cover schema validation, unsupported component rejection, injection-shaped text,
  authorized button/form dispatch, empty-number rejection, and tab switching.
- Extend the dependency-free `no_std` Rust guest SDK with bounded invocation result helpers and
  version negotiation, alongside its capability imports. The WIT semantic contract and executable
  WAT guest cover the flat ABI. The contract grants no ambient filesystem, network, process, clock,
  randomness, or secret access. Component-model execution and schema-generated guest/UI bindings
  remain outside this SDK slice.
- Keep generation job receipts outside daemon-writable state: the root build worker publishes a
  job-scoped result into a separate root-owned directory using a synced temporary file and atomic
  rename. The daemon validates ownership, file type and job identity before reporting status; the
  API persists plugin/version job metadata and the browser can recover status after a daemon
  restart. Unit regressions cover receipt replacement without following a planted symlink. The
  Debian VM E2E passes a signed install-only generation, rejects a tampered payload, and verifies
  the receipt link cannot overwrite its root-owned sentinel.
- Add an authenticated web plugin-install request that accepts only a plugin ID and SemVer range.
  It contacts an operator-configured HTTPS builder using a locally pinned Ed25519 key and optional
  private CA. The daemon checks the response signature, request/target binding, manifest ID and
  artifact digest before reusing the signed-generation worker. This does not provide or operate a
  public registry/builder service; the trusted builder remains operator supplied.
- Let administrators select an installed plugin in Server Settings and submit a signed SemVer
  update through that same trusted-builder pipeline. The UI distinguishes update from new install,
  and recovers the result through its generation job. Plugin removal is now implemented through the
  signed v2 builder protocol described above.
- Allow `corec registry-fetch` to accept multiple locally pinned registry keys, so operators can
  overlap signing keys during rotation and revoke a key by removing it from local trust. Registry
  trust is never learned from the remote index; regression coverage accepts a new signer during
  overlap and rejects a signer absent from the local trust set.
- Add `corec build --reproducible`, which derives a UUIDv8 generation ID from the source digest,
  target, signing key, and sorted payload digests. Identical inputs produce a byte-identical signed
  generation manifest; cross-toolchain compiler reproducibility and independent artifact
  attestations remain open.
- Harden build provenance reads with descriptor-relative Unix traversal from pinned directories,
  rejecting symlinked parent/final components, non-normalized paths and filesystem-boundary changes.
  Reads are bounded, require a regular file, and reject size changes. The 43-test `corec` suite and
  strict Clippy and the full release preflight pass; a frozen compiler-input snapshot remains
  future work.

### Nodes

- Add an ACL-authorized, on-demand peer round-trip measurement operation. It uses each configured
  HTTPS transport and SecretStore credential, limits each request to 64 peers, caps concurrent
  probes globally at eight, applies a three-second timeout, and caches bounded observations for 30
  seconds. Endpoint selection prefers a recent local measurement over peer-advertised latency and
  skips a peer whose latest probe failed. No polling runs while idle. Focused node tests verify
  misleading advertisements, unreachable peers, measured selection and expiry fallback. A
  follow-up three-VM E2E also passed real authenticated probes and route failover; the full signed
  candidate acceptance matrix has not yet been rerun on this change.
- Add `make reproducibility-check` to build optimized `homekhelperd` and `corec` from two
  normalized independent source copies. Both binaries were byte-identical on Linux with the
  pinned toolchain and dependency lockfile. Run this check in its own required Linux CI job. This
  establishes same-host, same-toolchain reproducibility for these two binaries, not
  cross-toolchain, cross-architecture or hermetic reproducibility.

### Apps

- Add an Apps catalog editor for names, descriptions, digest-pinned images, and declarative
  deployment settings. Ports, HomeKhelper-managed storage mounts, and networks now have guided
  fields, with advanced JSON retained for extended settings. For installed workloads, image or
  deployment edits replace the runtime workload and update catalog state only after startup; a
  failed replacement attempts to restore both the previous workload definition and catalog record.
  Managed data is retained.
- Add UI regression coverage for successful port/volume edits and rollback after a revised
  deployment fails to start. Debian 13 browser E2Es verify guided port, network, and managed
  volume edits on Docker and Podman. After a failed image replacement, Chromium confirms the prior
  volume definition and live mount remain; each test removes its container and purges its uniquely
  named data through the privileged API. They also cover live published-port edits and image
  rollback on both runtimes.

### User interface

- Extend the Chromium file-explorer scenario to create a ZIP from the context menu, verify the
  downloaded archive, inspect its entries, remove only the temporary source fixture, and extract
  it through the UI. The live Debian VM Chromium scenario passed on a one-core limit. It exposed
  and fixed a missing managed-file opener result region in the explorer; the archive inspection
  action now has a real place to render its output. The browser test restores its original daemon
  binary and SQLite state after the run.

### Storage

- Add a typed Btrfs managed-volume copy operation between registered storage roots. It requires
  the workload to be absent, transfers a read-only snapshot, applies and verifies requested
  compression, publishes only into an unused destination, and retains the source for recovery.
  Docker and Podman app edits that change a volume root now invoke this workflow; removing an
  existing managed volume declaration is refused. A cross-filesystem Debian VM E2E passed with
  two sparse Btrfs images backed by loop devices inside the guest, verifying content, ownership,
  mode, hard links, symlinks, user xattrs,
  writable target state, compression, source retention, duplicate refusal, and cleanup. No host
  block device was touched. The follow-up VM scenario also injects a failed receive and verifies
  cleanup, then plants stale staging snapshots and exercises the explicit recovery operation.
  Backup-aware source retirement, abrupt helper termination/restart validation, and native APFS
  migration validation remain open.
- Verify Btrfs volume compression by reading the property back after both volume creation and
  policy changes. The privileged helper now returns success only when Btrfs reports exactly the
  requested algorithm. Focused unit tests reject missing, mismatched, or duplicate property
  reports. The Docker/Btrfs VM E2E passed against a loop-backed filesystem inside the disposable
  guest, verifying the create-time `zstd` policy and a retained-volume change to `lzo`.
- Add a disposable Debian VM API E2E for Btrfs workload-root registration. It verifies list/register,
  refuses to unregister a non-empty root, then cleans up and unregisters successfully while
  restoring the previous helper registry and systemd configuration. The test uses an explicitly
  selected, already-formatted guest QCOW device and never formats it.
- Make the Docker VM integration gate provision a private loop-backed Btrfs mount when run alone,
  reuse the container-storage gate's mount when nested, and preserve the fixture if registration
  state cannot be verified. A real standalone Docker E2E passed with its mount and image removed;
  the guest daemon and privileged helper remained active.

### Acceptance

- Pass all 33 Linux V0 acceptance gates against one signed candidate on 2026-10-31, including the
  bounded-output SFTP fix, installer/recovery/buildd, identity/UI, storage, Docker/Podman, backups,
  VPN/DNS/proxy and three-node tests. Candidate archive SHA-256:
  `b6d459ef9773e4260d97d3dd36ae4b4d46ad9b3f35ecf474d30295f57f8d95f9`; every gate reverified its
  runtime inventory. The run used one low-priority CPU and guest-only QCOW/loop storage. This is
  development acceptance with an ephemeral key, not a production release.
- Make the buildd E2E use the already-signed worker and daemon payloads from the candidate archive,
  avoiding a rebuild that changed one binary and invalidated the candidate inventory mid-matrix.

### Security

- Add `homectl secret delete`, with an explicit acknowledgement flag before deleting a stored
  credential. The SFTP VM cleanup uses it to remove its temporary private key after the plan is
  removed.
- Add a root-issued, ten-minute browser password-recovery code. Only its digest is stored; the
  code is single-use, replaces earlier codes for the account, and password reset revokes sessions,
  API tokens, and host-elevation tokens. The browser endpoint refuses requests unless HTTPS is
  explicitly configured and never creates a session. Chromium's HTTPS passkey VM flow covers code
  issuance through `homectl`, browser reset, and signing in with the replacement password.
- Reject null native ABI string pointers, including zero-length strings, before constructing Rust
  slices; add a regression test for the malformed descriptor.
- Restrict host-filesystem elevation token issuance and use to active administrator sessions.
- Add a browser step-up flow that verifies the administrator password and, when WebAuthn is
  configured, requires a user-verified passkey assertion bound to that exact browser session.
  Elevation password and passkey failures share the bounded login throttle.
- Extend the HTTPS browser E2E with a virtual authenticator to verify successful admin elevation,
  bounded token issuance, and rejection of a valid assertion after the browser session changes.
- Bound WASM runtime aggregate memories, tables, table elements, and instances.
- Refuse silent node identity-key rebinding and revoked-peer reactivation; revalidate cached endpoint
  signatures when selecting a route.
- Apply replicated primary ACL snapshots as an atomic replacement of the provider-owned rules,
  persist their monotonic sequence in the same transaction, remove stale rules when the configured
  primary changes, and preserve local break-glass ACLs.
- Preflight every managed container-volume purge path before deleting any volume, and verify Btrfs
  subvolume eligibility before removal.
- Replace the JWT RustCrypto backend with AWS-LC to remove the vulnerable `crypto-bigint` 0.5 path.
- Update Tokio and WebPKI dependencies to audited patched versions.
- Reject ambiguous path aliases and every symlink component in `files.core`, preventing an
  in-root symlink from changing which file an ACL-protected path names.
- Extend the Caddy disposable-VM scenario to verify browser session `Secure` cookies, CSRF
  rejection and acceptance, and HSTS through HTTPS termination; preserve and restore any existing
  systemd override. This extended scenario passed on the disposable Debian VM.
- Add macOS USB inventory to `devices.core` using bounded, on-demand `system_profiler` JSON
  parsing. Device counts, nesting, output and process time are capped, and serial numbers are not
  exposed. Parser tests pass on Linux; native macOS execution remains pending.
- Refuse SFTP backup paths containing OpenSSH batch glob metacharacters, which remain active after
  normal quote parsing. Spaces and ordinary command separators remain supported. OpenSSH stdout
  and stderr are drained through bounded memory pipes and the child is terminated on overflow,
  avoiding unbounded temporary-disk writes. Eight focused tests pass, including an oversized-output
  child regression. A real transfer to a disposable Debian OpenSSH SFTP server also passed;
  the VM flow deletes its temporary SecretStore key through the explicit-acknowledgement CLI.

### Backup

- Add guided S3 destination management to the Backups workspace: create, edit and remove plans,
  configure transfer limits and opt-in version retention, and reference SecretStore entries
  without entering credential values. The UI warns before enabling remote version deletion and
  confirms that removing a plan preserves remote objects; Chromium VM coverage passes.
- Integrate S3-compatible backup destinations into the Backups workspace with run, version listing,
  integrity verification and safe restore actions. Restore targets are validated as one new managed
  folder, and credential setup points to `homectl secret put` so secret values never enter plugin
  configuration or SQLite.
- Add SHA-256 file inventories to local backup versions and a `backup.core verify` query. Restore
  verifies both the stored version and its staged copy before publishing; legacy manifestless
  versions fail closed. These hashes detect corruption but do not authenticate a manifest against
  an attacker able to modify both the backup and manifest.
- Add the optional `backup.s3` provider with SigV4 path-style uploads, paginated version discovery,
  remote integrity verification, and staged restore that verifies hashes before an atomic
  no-replace publish. Failed attempts abort multipart uploads and remove objects under that
  attempt's unique version prefix; cleanup failures are returned with the original transfer error.
  Credentials are resolved from SecretStore; only explicit loopback test endpoints may use HTTP.
  A separately maintained S3 service integration and native macOS validation remain open.
- Sort S3 backup versions by the storage service's `LastModified` timestamp rather than the random
  UUID version name, with deterministic ordering when older-compatible endpoints omit timestamps.
- Add opt-in S3 retention through `keep_versions`. It defaults off; when configured, the provider
  requires valid object timestamps, validates the full deletion set before making changes, and
  removes expired manifests before their data so interrupted cleanup cannot expose partial versions.
  The loopback integration suite exercises version pruning while preserving the newest verified
  backup.

### Apps

- Make confirmed stack decommission resumable after partial runtime failures: inspect container and
  network inventories before mutation, skip resources already absent, and fail closed on malformed
  inventory data.
- Reconcile stack membership as a compensating transaction. The UI attempts inverse operations for
  every runtime mutation it submitted, including commands whose response was lost after the runtime
  changed state. A lost stack upsert response is resolved by reading back the persisted record, and
  incomplete rollback failures are displayed instead of silently swallowed. Fixture tests cover
  lost detach/upsert responses and failed compensation.
- Add a digest-pinned image update flow for installed workloads. It preserves managed volume
  definitions and the prior running/stopped state, and attempts to restore the old image and
  catalog entry when replacement or persistence fails. A Chromium VM scenario now verifies that a
  nonexistent digest fails without changing the catalog or running workload, and that a valid
  digest update replaces the container while preserving its running/stopped state. A loopback-only
  test registry serves a deliberately broken-entrypoint image; Chromium confirms Docker's failed
  start restores the prior catalog digest and recreates the running workload. Podman rollback
  uses the same guest scenario with an explicitly scoped loopback HTTP registry policy and a
  push-reported manifest digest; both Docker and Podman restore the prior catalog digest and
  running workload after the candidate start fails.
- Verify the Docker plugin against a real Docker daemon in a one-vCPU Debian QCOW guest, including
  service activation, container lifecycle, idempotent networks, published ports, Compose import,
  CLI deployment/stacks, managed Btrfs compression and purge, and rollback of a failed container
  create. The guest-only Btrfs test image and runtime resources are cleaned after the test.
- Verify the Podman plugin against a real Podman runtime in the same one-vCPU Debian guest,
  including lifecycle/network/port operations, managed Btrfs compression and purge, and cleanup
  after failed container creation. The later Apps browser E2E also verifies a live published-port
  edit and confirms the edited port survives failed image replacement rollback on both Docker and
  Podman.

### Plugins

- Add `corec registry-publish` to validate plugin inputs, generate SHA-256-bound Ed25519 snapshots,
  and atomically publish a new static registry directory without overwriting existing content.
- Add `corec registry-fetch` for Ed25519-signed, expiring plugin indexes. It resolves a SemVer
  range, requires HTTPS (except explicit loopback tests), binds manifest/payload downloads to the
  signed origin and SHA-256 digests, enforces size limits, and publishes packages atomically
  without replacement. Remote/reproducible builders and a full UI install transaction remain
  unimplemented.
- Resolve optional SemVer dependencies while assembling signed generations and revalidate the
  dependency graph in the daemon. Missing, incompatible, self-referential and cyclic dependencies
  are rejected; manifests are emitted and loaded in dependency-first order. Enabling a plugin
  requires enabled dependencies, and an enabled dependent blocks disabling its dependency. The
  daemon compensates in-memory registration changes when persisting enablement fails. Remote and
  reproducible builders remain unimplemented. A freshly built native/WASM
  daemon API E2E verifies recovery from stale dependency state, provider ordering, disable
  protection, and valid disable/re-enable order.
- Bind generation source identity to a deterministic build-time SHA-256 snapshot of reviewed source
  inputs, with Cargo rebuild tracking and fail-closed handling for symlinks, special files, and
  oversized inputs. This identifies inputs; it does not claim independently reproducible builds.

### Storage

- Add `storage.core` operations to list, register and unregister managed workload roots on an
  exact live writable Btrfs mount. The privileged helper derives a fixed `.homekhelper/containers`
  directory, independently checks mount identity and symlink boundaries, and atomically updates a
  root-owned registry. Unregister refuses non-empty roots and never recursively removes data.
  Focused storage, shares and privileged-helper tests plus strict Clippy pass. A disposable guest
  API E2E verified registration, non-empty unregister refusal, cleanup and unregister on the
  explicitly selected, already-formatted QCOW Btrfs device without formatting it.
- Add a read-only workload-target inspection query that resolves the deepest mounted filesystem,
  reports read-only state, identifies Btrfs/APFS support and compression capability, and marks
  targets ineligible when the path is unsafe or the mount is read-only. No storage mutation is
  performed by this query.
- Restrict APFS managed-workload eligibility to role-less volumes mounted under HomeKhelper's
  reserved application-support path; system, Data, and unrelated APFS volumes remain compatibility
  targets only.

### Shares

- Add Samba passdb account removal through the typed privileged-helper protocol. It rejects unsafe
  account names, refuses removal while a share still authorizes the account, preserves Unix users
  and files, and only deletes a SecretStore entry when no other planned account references it.
- Add UI controls for Samba account planning, password provisioning, and safe removal; preserve
  allowed-user settings while editing SMB shares.
- Extend the disposable Debian 13 shares E2E through the live API and real Samba/NFS services. It
  verifies valid and invalid SMB login, share-reference deletion protection, shared-secret retention
  until the final account plan is removed, Unix-user preservation, failed-reload rollback of both
  generated configuration and persisted share state, and a mounted read-only NFS export.

### Files

- Add generic plugin-contributed file context actions and bounded ZIP creation/extraction. Archive
  creation checks read ACLs on each nested item; both operations validate managed paths, refuse
  symlinks and traversal, stage output, and atomically publish without overwriting existing data.
- Support large browser downloads in bounded one-MiB file chunks and let plugin-declared result
  fields trigger a normal ACL-checked download; folder ZIP actions now create and download the
  managed archive.
- Show inherited wildcard ACL rules on file properties and descendant rules on directory
  properties, matching the core policy wildcard semantics.
- Extend the Chromium VM E2E through the explorer's Properties dialog: a user-specific file-read
  allow and group-inherited folder rule are enforced, a same-priority deny takes precedence,
  adjacent files and writes remain forbidden, and removing the deny restores the authorized read.
  Temporary guest files and ACLs are cleaned up after a successful run and cleared before retries.

### Validation

- Centralize deterministic candidate archive creation with a fixed GNU tar format, sorted entries,
  normalized timestamps/ownership and safe permission normalization. Add a regression check that
  compares archive bytes from equivalent trees with differing metadata. This covers packaging for
  future candidates; it does not establish reproducible compiler outputs.
- Rerun all 33 Linux V0 acceptance gates against one signed source-free candidate. The record is
  `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.KgUwuGJJ`; candidate
  SHA-256 is `36f4eed9dc98fbcd92757c348b012c1f81bdf2f0de83a6ff73bc9f638fa94d40`. All CPU-bound work
  was pinned to one logical CPU, guests used one vCPU, and storage formatting remained on guest
  virtual devices or loop devices. This fresh-VM run includes the deterministic archive packer and descriptor-relative `O_NOFOLLOW`
  source-digest hardening. All 33 gates passed, including the three-node run. It is development
  acceptance with an ephemeral test key, not a production release signature.
- Make the reused-VM Linux acceptance harness recover its dedicated `integration-admin` account
  through the supported password reset path, and allow additional time for Kanidm's first-login
  migration on the one-core test guest. The updated harness passed all 33 gates on the same
  signed candidate; this does not change the production-release status.
- Cross-check macOS target code for `homekhelper-platform`, `homekhelper-snapshotfs`, and
  `homekhelper-secrets` from Linux. Full-workspace target checking requires Apple clang/SDK for
  bundled SQLite; the native macOS CI job remains responsible for that broader build.
- Keep the isolated three-node acceptance topology on persistent user-cache storage by default,
  avoiding shared `/tmp` tmpfs exhaustion during guest package installation.
- Constrain disposable QEMU guests with a process-local zero memlock limit so current QEMU falls
  back from io_uring to epoll without changing host sysctls; a two-VM WireGuard tunnel gate passes
  under the one-core CPU affinity.
- Record SHA-256 digests for the exact installed candidate binaries in Linux acceptance records.
- Fix the privileged-helper unauthorized-peer probe so it reads the rejection without racing the
  helper's early close with a client write.
- Validate the current worktree through full `make release-preflight`, including optimized build,
  dependency audit, all workspace tests and the measured performance budget (one logical CPU).
- Provision disposable Debian acceptance guests with one virtual CPU so guest provisioning also
  respects the project's single-core test budget.
- Run a fresh Chromium DevTools E2E against the web UI in a disposable Debian VM, covering mobile
  and keyboard navigation, themes, users/groups, password reset, app ACLs, restricted-user
  visibility, embedded launchers, stack administration, and grouped plugin workspaces.
