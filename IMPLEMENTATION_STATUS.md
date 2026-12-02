# Implementation status

HomeKhelper remains **pre-alpha**. This file tracks verified implementation evidence; it is not a release promise. A passing unit/build test does not imply production readiness.

## Current artifact trust and Linux scope — 2026-12-02

- Current generation format v3 is hash-only: the manifest records SHA-256 payload hashes and
  platform/source metadata, and the installer/runtime recheck those payloads. There is no
  HomeKhelper generation or release signing authority. Legacy v2 generations are only accepted
  from the protected managed root for local rollback compatibility; imported v2 bundles are refused.
- The Debian online installer checks the downloaded system archive against the digest supplied by
  the public `DrapNard/HomeKhelper` GitHub Releases API over HTTPS. This trusts GitHub and that
  repository for the published bytes; it is not an independent builder-provenance proof. Release
  `v0.0.1-alpha.3` has published x86-64 and ARM64 archives with SHA-256 assets and core payload
  manifests. The forthcoming `v0.0.1-alpha.4` includes the updated cross-distro bootstrap and
  minimal/max built-in plugin profiles.
- The plugin catalog format can bind entries to exact public GitHub repositories/commits and
  compare declared source/payload hashes. The official catalog and plugin packages are not
  published, plugin installation is not wired as a supported admin path, and the GitHub release
  digest does not cover plugin catalog or remote-builder output.
- This work is focused on single-node Debian 13/Btrfs. macOS testing remains off, and the earlier
  signed acceptance artifacts documented below are historical test evidence only; they do not
  qualify the current hash-only/GitHub-digest flow.

Older dated entries below preserve what was tested and what remained open at that time. In
particular, statements that production signing keys, signer provisioning, or a signed current
candidate were still required describe the former acceptance-signature workflow; they are not
current release requirements. Current release integrity uses GitHub's HTTPS release digest and
the hash-only generation format described above. Debian single-node release qualification remains
in progress; the published pre-release is experimental and does not imply production readiness.

## Compose runtime aliases — `e62fca9` — 2026-12-01

- Compose imports now preserve the service key as HomeKhelper's stable catalog/workload identity
  while carrying an optional `container_name` as a separately validated runtime locator. Duplicate
  effective runtime names are rejected, and Apple Container rejects aliases it cannot honor.
- The 63 Apps module tests, workspace rustfmt check, and `git diff --check` passed with compilation
  and tests limited to one logical CPU. The commit is pushed to `github/main`.
- Docker/Podman adapter, helper, recovery journal, and UI alias-routing tests passed in preceding
  commits. A new Debian VM candidate using the current GitHub-digest path has not yet been run to
  exercise imported aliases end to end. No public release asset exists yet.

## Debian bootstrap and plugin-job recovery — `0b1f4bd` / `bdf6843` — 2026-12-01

- The original `0b1f4bd` bootstrap used an operator-pinned signature key. That design is superseded:
  the current online installer uses the public GitHub Releases API digest and no release key.
  It still checks Btrfs on `/var/lib` and installs only missing Debian prerequisites. The current
  digest path has focused local API/package tests; it has not yet passed a Debian VM gate against a
  published public release, because no release asset exists.
- Active plugin install/update jobs now resume polling from server job records when browser storage
  is empty or unavailable. The focused recovery UI test passes. The web elevation harness was
  updated to model runtime aliases and passes, along with `node --check web/app.js` and Prettier.
- The source changes are included in historical acceptance candidate `d9e07f6`, which passed the
  installer transaction gate below using an ephemeral test signature. That gate predates the
  GitHub-digest trust path and is not its qualification.

## Exact-HEAD Debian installer transaction gate — `d9e07f6` — 2026-12-01

- The ephemeral signed candidate built from exact HEAD `d9e07f6` passed install, same-payload
  upgrade, health and diagnostics, tampered-archive rejection without mutation, failed-upgrade
  rollback, and interrupted-update recovery in a disposable Debian 13 VM. Archive SHA-256:
  `a697db339eb7afc5de2a6e4054184393490f98306614539f0487d448cecd4303`; manifest SHA-256:
  `a86c67610867bd6bd8f43b797e5e30df94192ebcdb484e97988885122adba9d0`.
- The guest used ext4 for this installer-transaction lane; SnapshotFS correctly reported Btrfs
  unsupported there. This does not requalify Btrfs. QEMU stopped cleanly, SSH port 2295 closed,
  overlay passed `qemu-img check` before deletion, and the Debian base image SHA-256 was unchanged:
  `6b220af8e98d6f8c47fe64f4a13291cedc8ebd675a6c893797ef2d546c83dfbb`.
- No production release key or update channel was used; the signing key was ephemeral and test-only.

## Exact-HEAD Debian installer transaction gate — `11fb8ae` — 2026-12-01

- The historical ephemeral acceptance-signed candidate built from exact HEAD `11fb8ae` passed install, same-payload
  upgrade, health/diagnostics, tamper rejection without mutation, failed-upgrade rollback, and
  interrupted-update recovery in a disposable Debian 13 VM. Archive SHA-256:
  `41dc3ed4124d3c9eb726229864866a53a5e64b357f62834bdec0de3683608630`; manifest SHA-256:
  `f887fe0756cf9fcfd8da2284f239efc3f25631df82a719b70a36b798d94b2038`.
- The guest used ext4 for this installer-transaction lane; SnapshotFS correctly reported Btrfs
  unsupported there. This does not requalify Btrfs. QEMU stopped cleanly, SSH port 2301 closed,
  overlay passed `qemu-img check` before deletion, and the Debian base image SHA-256 was unchanged:
  `6b220af8e98d6f8c47fe64f4a13291cedc8ebd675a6c893797ef2d546c83dfbb`.
- The test used a disposable acceptance signing key. This gate predates the GitHub-digest trust
  path and does not qualify it. Compose runtime alias execution still has source/UI tests but was
  not exercised end to end by this VM run.

## Local OIDC consent management — `4060fbc` — 2026-12-01

- The signed-in account dialog now lists its own connected OIDC clients and approved scopes and
  supports revocation. The API derives the subject from the authenticated session, filters consent
  records server-side, checks `oidc.consent.list`, and retains the existing per-client ACL and CSRF
  checks for revocation. The optional section stays hidden if the provider is disabled.
- Six provider tests (including Alice/Bob isolation), the focused API consent/PKCE test, the new UI
  test for listing/revocation/disabled provider/no session, JS syntax, Prettier, rustfmt, docs-check
  and `git diff --check` pass. A follow-up `tools/ui_accessibility_test.mjs` and global Prettier
  check also pass. These focused checks ran with Rust limited to one logical CPU. This commit is
  pushed; it was added after the `d9e07f6` candidate and included in `11fb8ae` above.

## OpenVSCode acceptance status

- Edit/save remains unverified. The available Debian VM fixture is from an older run; its logs show
  the workbench loaded, but the browser harness failed to detect the editor's iframe/worker WebSocket
  before an edit could be exercised. No current candidate and pinned offline image fixture were
  available, so no VM, downloads, or product changes were attempted in this pass.

## Debian diagnostics and share rollback hardening — `b1c8f42` — 2026-12-01

- Installed diagnostics now require `homekhelper-installer-recovery.service`; a negative test
  removes the unit from the expected inventory and confirms diagnostics fail with a specific
  missing-service report. `bash -n`, the diagnostics test, and the packaging checker pass.
- SMB/NFS/WebDAV configuration rollback now attempts every restore target and aggregates failures
  instead of stopping at the first one. A symlink-target regression test confirms the rollback
  does not follow the link and still restores a later NFS export. The new test plus three existing
  provider rollback/failure tests pass on one CPU; rustfmt and `git diff --check` pass.
- Both fixes are pushed. They change diagnostics and rollback behavior only; the most recent
  acceptance VM candidate has not yet been rebuilt to include them.
- The OpenVSCode VM runner's preflight cleanup now tolerates failure before its VM directory exists;
  its regression assertion and shell syntax check pass (`47246a0`). The attempted real browser
  validation was stopped before QEMU/overlay creation because preflight spent several minutes
  hashing the 25.7 GB base QCOW. No VM was started and the source image is intact. OpenVSCode login
  and workbench loading were previously observed, but editing and saving a file remain unverified.

## Docker Hub App Store → Podman browser validation — runner `b7aee7e` — 2026-11-30

- The historical acceptance-signed Debian single-node candidate `4dae369` passed the live Docker Hub catalog
  browser flow in the disposable Debian VM: search, select an image, resolve its registry digest,
  deploy with Podman, persist the catalog entry, and create its launcher app. The selected Nginx
  image was digest-pinned (`sha256:6a3df739…e6dde3`) and the resulting workload was checked in the
  guest before cleanup.
- Guest egress was restricted to DHCP, DNS, and IPv4 HTTPS with a default drop policy; SSH was
  forwarded only on host loopback. The VM was stopped, its temporary service override and workload
  were removed, and the base QCOW2 images and retained overlays passed `qemu-img check`. No host
  block device or host network configuration was changed.
- The test runner now skips APT when prerequisites already exist, refuses package installation
  unless configured APT sources are HTTPS, writes an exact newline-free test password, and restores
  the normal daemon service on cleanup. Its focused harness test, `bash -n`, and `git diff --check`
  pass. These runner-only changes are pushed as `b7aee7e`; production code remains the signed
  candidate noted above.
- This validates the live catalog-to-Podman path on that older candidate; it does not qualify the
  current installer trust path against a public GitHub release asset.

## Latest pushed-head signed installer and browser verification — `0ef6392` — 2026-11-30

- An ephemeral acceptance-signed artifact from the exact pushed HEAD passed the Debian 13 VM
  installer gate: install, same-payload upgrade, diagnostics, tamper rejection, failed-upgrade
  rollback, and interrupted-update recovery. The artifact SHA-256 is
  `9d8b35437fb6cb610b551b16eae60b9559de975710a53dfc80cf4184256c02e2`; the daemon SHA-256 is
  `e01fc62747d87ae69b20c05fb605a781900f20c22f040ec133ffacbb15099d3f`.
- The exact installed candidate passed the Chromium admin/user/group/ACL browser integration
  test. Caddy was adjusted only inside the disposable overlay and validated before restart.
- The exact candidate also passed the Chromium Podman Compose/Btrfs migration and workload-removal
  flows. The migration covered two services, preserved source data, and verified recovery after a
  lost response before a successful retry. The removal UI passed both retain-data and confirmed
  purge modes. The only missing guest package, `aardvark-dns`, was installed from Debian HTTPS
  through an allowlisted temporary proxy; no external non-Debian target was permitted. The tests
  left no fixture workload, network, volume, or service override.
- QEMU stopped, port 2298 closed, and both system and Btrfs data overlays were deleted. The base
  system and data images passed `qemu-img check` and retained their recorded hashes. The VM used
  one vCPU, restricted guest networking, and loopback SSH; no host block device was opened or
  formatted. Artifact and gate evidence are under `/var/tmp/homekhelper-acceptance-0ef6392/`.
- The signing key was ephemeral and used only for that historical acceptance run. The current
  installer instead checks GitHub's published release digest; that path still needs a public asset
  and a fresh Debian VM qualification.

## Debian single-node closeout — signed candidate `44aa6a7` — 2026-11-30

- `make release-preflight` passed on one pinned CPU after the fixes below. This includes strict
  workspace Clippy, the complete Rust workspace suite, packaging/docs checks, UI and accessibility
  fixtures, 81 acceptance-harness checks, four Nodes WebSocket diagnostics, `cargo audit`, and the
  enforced performance budget. The daemon measured 19.75 MiB RSS, 11.38 ms median startup, and
  204,474 compressed web-shell bytes.
- The audit identified RUSTSEC-2026-0620 in `curve25519-dalek 4.1.3`, pulled by Ed25519 verification.
  The workspace now uses `ed25519-dalek 3.0.0` and `curve25519-dalek 5.1.0`; `cargo audit` and
  `cargo check --workspace` pass. The wasm worker's notification constant is now compiled only with
  its optional worker feature. Primary-secondary readiness tests now match the four current safety
  blockers and their actual wording.
- Fresh ephemeral acceptance-signed candidate `44aa6a79f9187d4157d8960e6c32a001a1962952`, archive
  SHA-256 `de0f0bff4291ba63e003b6f63e7a437ff4269408d0764d10518f9a54072992a3`, passed the full signed
  install gate: install, same-payload upgrade, diagnostics, tamper rejection, failed-upgrade rollback,
  and interrupted-update recovery. The exact candidate then passed the Chromium browser UI gate; the
  installed daemon digest was `490abcac492a48b541819438cac82cbeea75a6f78e4ce2af285b2336adf73620`.
- The same signed candidate passed the full plugin path in the disposable Debian guest: authenticated
  install API → on-demand systemd buildd worker → real `corec` → signed generation activation →
  completed job receipt. Buildd, `corec`, and installed daemon hashes matched the candidate; daemon and
  helper health were `ok`, buildd returned idle, and no fixture, drop-in, or temporary snapshot
  remained. Audit evidence is under `/var/tmp/homekhelper-plugin-buildd-44aa6a7`.
- The UI gate ran in fresh QCOW2 overlays. Its Caddy setup was changed only in the clone because the
  Debian default Caddy listener collided with Nginx on port 80. The gate left no test route, container,
  network, volume, or staging directory. The VM was powered off, QEMU exited, and port 2243 closed.
  Both backing QCOW2 SHA-256 values matched the earlier baseline; no host block device was used.
- This historical closeout used a temporary acceptance signer. Under the current model, a public
  GitHub release asset and a fresh digest-path qualification are still outstanding; no independent
  second builder host is configured. Cross-host failover and macOS qualification remain outside this
  Debian single-node closeout. OpenVSCode remains lower-priority and unverified: a later disposable-VM run
  reached guest-ready, but its host client failed before invoking Chromium; no login or edit/save was
  exercised. The earlier run reached HTTPS but had a mismatched admin credential and returned 401.
  The fixture uses a loopback Caddy probe/import that avoids Debian Nginx's port-80 conflict. Its
  last cleanup restored the original Caddyfile and inactive state; the guest was stopped and port
  2250 closed. Fedora and SFTP qualification are deferred.

## Post-candidate security closeout — 2026-11-30

- Backup source traversal now pins directory handles and opens descendants without following
  symlinks. A regression test replaces the source root with an outside symlink after pinning and
  verifies the backup stays inside the originally opened directory.
- Privileged host-file writes now stage beside the target, sync before publication, preserve the
  previous file on partial-write failure, and atomically replace only the expected regular file.
  Symlink and hardlink targets remain rejected; ownership and mode are preserved.
- Verification on one CPU: all 43 backup-module tests and all 164 privileged-helper tests passed;
  strict Clippy for both packages and workspace rustfmt passed. No disk image or host block device
  was used for these checks.
- `sha2 0.11.2` was yanked and triggered the release audit through `ed25519-dalek`; `Cargo.lock` now
  selects compatible `sha2 0.11.3`. The security audit passes.
- Source changes are integrated and pushed through `62d780b`. The full `make release-preflight`
  passed on one CPU with incremental compilation and debug symbols disabled to fit the available
  disk: format/Prettier, docs and packaging, workspace strict Clippy (including unsafe comments),
  all workspace tests, 81 acceptance checks, four Nodes WebSocket diagnostics, security audit, and
  the optimized daemon/performance budget. Measured daemon RSS was 19.73 MiB, median startup 11.51
  ms, and compressed web shell 204,474 bytes. The separate signed installer/browser VM gate has
  not yet been rerun on this newer source revision; the signed VM evidence above is for `44aa6a7`.
- No host disk was opened, formatted, or used as a test target. Cargo cache cleanup removed 78.2 GiB
  of generated workspace build artifacts after the first full-gate attempt ran out of disk space.

## Earlier signed candidate verification — `f48fec9` — 2026-11-30

- A fresh ephemeral signed candidate built from current HEAD `f48fec9d31b198a5180fb40b08a1102652fbf639`
  passed the Debian 13 VM installer gate: install, same-payload upgrade, diagnostics, tamper
  rejection, failed-upgrade rollback, and interrupted-update recovery. The restored service health
  was `ok`.
- The guest used system and Btrfs data QCOW2 overlays, one vCPU, restricted guest networking, and
  loopback SSH. QEMU stopped, port 2297 closed, both overlays removed, and both base images passed
  `qemu-img check` with hashes matching their pre-test values. No host block device was opened or
  formatted. Candidate evidence is in `/var/tmp/homekhelper-verified-candidate.9rPo4Mnc`; guest
  logs are in `/var/tmp/homekhelper-verified-current-585307a/`.
- The signed `f48fec9` daemon also passed `tools/podman_vm_e2e.sh` in a disposable Debian 13 Btrfs
  guest with an attached 4 GiB test-only QCOW2 data disk. The guest had one vCPU and `restrict=on`;
  a temporary guest proxy allowed only Debian HTTPS package hosts to install the missing
  `aardvark-dns` package, and SSH remained loopback-only. The runner verified managed subvolume
  creation, compression/recompression with data hashes, refusal while a workload existed, removal
  with data retention, exact-volume purge, sibling-volume preservation, idempotent retry, and
  create-failure compensation. It also exposed stale test cleanup that removed catalog entries
  while they still declared volumes; the runner now checks the refusal and uses the typed,
  elevation-protected volume-retirement API before removing each declaration. The test guest and
  overlay were shut down, checked, and deleted; no host disk was used.
- The OpenVSCode host wrapper now preserves bounded/redacted logs and distinguishes tunnel from
  browser failure (`f48fec9`). Its diagnostic contract test passes. The real OpenVSCode edit/save
  path remains unverified; this is lower priority than the already qualified Docker/Podman paths.
- Debian single-node source gates are now green on the current functional code. A public release
  asset and a fresh Debian VM qualification of the GitHub-digest installer path are still pending;
  macOS,
  Fedora, SFTP, and multi-host qualification remain outside the selected Debian single-node scope.

## Debian single-node candidate verification — 2026-11-30

- Signed candidate `7ce97f6dd874f8749d8d4a00be02de37302943bd` (archive SHA-256
  `361bd10f6968806b004722309e0b6f3252ed908ddff291c4e71d62f9a34db6bb`) passed the signed
  installer path in the disposable Debian 13 Btrfs-root VM: install, same-payload upgrade,
  diagnostics, tamper rejection, failed-upgrade rollback and interrupted-update recovery. This
  uses an ephemeral acceptance signer, not a production trust key.
- The exact installed candidate passed the full plugin path: authenticated plugin-install API,
  `corec`, real systemd buildd worker, signed generation activation and completed daemon job. This
  exposed a real integration bug: the daemon created its inbox with permissive default mode. The
  daemon now creates/validates an owned, nonsymlink `0700` inbox and writes job files as `0600`;
  regression tests cover mode repair, symlink rejection and concurrent initialization (3 passed).
- The same candidate passed the browser LUKS recovery flow using only a 256 MiB loop image inside
  the VM: administrator login, CSRF/elevation, recovery-key enrollment, replacement and removal,
  verified with `cryptsetup`. The loop, image, keys, temporary SecretStore entries and systemd
  override were removed; the daemon and helper remained healthy.
- The same candidate passed the Samba accounts browser/integration gate, including real SMB
  authentication and SMB/NFS rollback cases. Test accounts and shares were removed afterward.
- The same candidate passed the Podman/Btrfs migration UI gate (injected lost response, rollback,
  retry, replacement containers, managed volumes, data, xattrs, compression and network) and the
  Docker runtime gate (Compose import, managed Btrfs volumes, network, recovery, shared-volume
  backup/restore and authorization failures). Both verified the running daemon and served UI
  against the candidate hashes and cleaned their containers, networks, volumes and subvolumes.
- `cargo test -p homekhelperd generation_job_inbox` passed (3 tests); the focused acceptance-harness
  check, formatting, Prettier, documentation checks and `git diff --check` passed. This is targeted
  qualification, not the full release-preflight matrix. Host disks were not tested or modified.
- The LUKS browser gate is now exposed through a host wrapper that pins SSH to the loopback Debian
  guest and stages its password in a mode-restricted temporary guest directory. The guest-only
  outbound HTTPS used to fetch the digest-pinned Docker test image did not change host networking.
- The broader UI candidate matrix was not rerun: its disposable VM had Caddy already failed, and
  the harness does not restore that provider's prior service/config state. I left that VM state
  untouched rather than running a gate that could make untracked changes. The gate now checks
  Caddy's service, include and configuration in a read-only preflight and refuses before writes;
  its failed-provider fixture passed. The earlier signed candidate's UI suite remains prior
  evidence, not qualification of this candidate.

Production qualification is still open: no public GitHub release asset has been published, the
current digest-based installer path has not passed a Debian VM gate, no second independent SSH
builder is configured, and the full release-preflight matrix has not been rerun on this candidate.
Cross-host failover remains deliberately disabled; macOS is out of scope for this Debian single-node
closeout.

## Debian single-node hardening after candidate `b66837f` — 2026-11-30

The following source changes are integrated after the last historical acceptance candidate, so the
checks below are source-level evidence and do not yet qualify one exact release artifact using the
current GitHub-digest flow:

- The URL installer caps streamed downloads even when the server omits `Content-Length` or `curl`
  ignores its size option. Tests cover oversized chunked responses, HTTP errors, HTTPS downgrade
  redirects, invalid signatures and temporary-file cleanup.
- Local backup manifests record empty directories as well as files, verify the directory inventory
  before restore, retain v1 compatibility, and bound traversal to 100,000 directories and depth
  128. The full backup module suite passes (42 tests).
- WASM capability discovery no longer reports `notifications` as granted when there is no host
  notification operation. Runtime tests pass (37); the component worker passes 25 tests, with one
  ignored, plus its process test.
- Group membership editing is locked while an asynchronous save is in flight. Its Admin UI
  interaction test, `node --check`, and Prettier pass.
- Node readiness now describes the real Consul and local-libvirt fencing limits. The Nodes module
  suite passes (107 tests); crash failover remains deliberately disabled until rollback-resistant
  clock/state and cross-host fencing are available.
- Linux acceptance command logs redact password, token, secret, credential and private-key values.
  The full harness suite passes (80 tests). Installer URL tests, shell/Python syntax checks, and
  documentation checks pass.
- The LUKS browser harness now checks administrator identity and surfaces UI errors promptly, but
  the earlier real-VM step-up failure still needs a successful rerun to establish the actual flow.

The historical candidate remains `b66837f`; release qualification must be repeated on one candidate
containing these updates under the current GitHub-digest flow. No public release asset or official
plugin catalog has been published, and an independent remote builder host is not configured.

## Debian single-node signed-candidate verification — 2026-11-30

- Signed candidate `b66837fc70e7801748dfa05c4d4975c461af5f15` (archive SHA-256
  `c1aa286ef84b6da6cfb200d1772144c19703f9153dd926816e77a219e700a0e9`) also passed the
  Btrfs generation VM gate: two signed generations were installed, the first activated and
  health-checked, a deliberately unhealthy activation rolled back, and a simulated interrupted
  activation was recovered by the systemd startup path. The test used a separate blank QCOW2
  attached only to the disposable Debian guest; no host block device was opened or formatted.
  Postflight confirmed both services active, daemon health `ok`, and removal of the temporary
  systemd override and mount.
- Signed candidate `b66837fc70e7801748dfa05c4d4975c461af5f15` (archive SHA-256
  `c1aa286ef84b6da6cfb200d1772144c19703f9153dd926816e77a219e700a0e9`) passed the disposable
  Debian 13 Btrfs-root installer path. The installed daemon, running executable and served `web/app.js`
  matched the signed artifact; both systemd services were active, health was `ok`, and the helper
  rejected root invocation. This is an ephemeral acceptance signature, not the production update
  trust root.
- The same signed candidate passed `podman_compose_migration_ui_vm_e2e.sh`: two live Podman services
  used real managed Btrfs volumes; a lost response after the second committed copy restored the
  original running stack, catalog roots and storage state; a second attempt completed the migration
  with replacement containers, preserved markers/xattrs, `zstd` compression and the stack network.
  The harness removed its containers, networks, mounts and temporary files. No host block device was
  opened or formatted.
- `make ui-candidate-vm-e2e` passed against the same candidate. The focused Apps suite passed 59
  tests, buildd passed 14 tests, and strict targeted Clippy passed for both packages on one CPU.
  The installed Compose recovery UI fixture, `node --check web/app.js`, and Prettier also passed.
- This candidate includes the November 30 hardening: buildd refuses public job inboxes and unsafe job
  ownership/modes (`0b25832`); verified Compose rollback can close its journal, and interrupted
  recovery checkpoints only the runtime identity/state observed after restoration (`a41dcdb`,
  `b66837f`); shared-volume staging recovery supplies the helper's required scope (`4db6000`); and
  changing the current administrator's password clears stale browser session/elevation state
  (`e42304c`).
- At the time of this historical candidate run, full release sign-off remained open: it used a
  temporary acceptance signer and release-wide qualification was outstanding. The current model
  does not require a production signing key; current Debian release qualification remains open.

## Debian single-node follow-up — 2026-11-29

- Compose migration cleanup now has a durable, backward-readable retry checkpoint. Its focused Rust
  test and browser/UI recovery test pass. The browser upload regression test also passes when
  navigation changes during an in-flight upload. The installer UI retains job IDs after transient
  server/network failures; its targeted recovery cases pass.
- Plugin-install jobs now have a regression assertion that they request generation activation. The
  buildd activation path is implemented, but the current browser fixture still uses a fake helper;
  it does not prove the complete plugin request → real worker → activation chain in one E2E.
- Docker and Podman browser scenarios passed on the installed signed `66a9aaf` candidate. Each
  retained both managed volumes by default, then purged only the selected volume while verifying
  the sibling volume and marker stayed intact. The test-only Podman 5.4.2 installation has no
  enabled runtime service. The daemon was restored, test containers/networks/volumes were removed,
  and `/api/v1/health` returned 200. This runtime result is for `66a9aaf`, not the current source
  HEAD.
- The current source Btrfs diagnostics pass 8 plugin tests and 106 privileged-helper tests; the
  Shares module passes 26 tests. Rust formatting, targeted JavaScript checks, Python syntax checks,
  and `git diff --check` pass.
- OpenVSCode remains unverified: the browser receives WebSocket `101` and the upstream HTML returns
  `200`, but the upstream closes its WebSocket shortly afterward. Some assets also return `404`;
  the cause is not established and no functional fix is claimed.
- The LUKS browser scenario reached the recovery form with a single loop device exposed by a
  temporary device-specific systemd grant, but stopped before changing any key because the admin
  elevation dialog did not appear. The loop image, keys, SecretStore entries, and drop-in were
  removed; the service returned healthy with its original device sandbox. This flow remains
  unverified.

## Debian single-node release-candidate gate — 2026-11-27

- Signed candidate `98ba616` (archive SHA-256
  `3d46913f6c1d7f72d1580eba417b246e8dd7b8f1f02adf6d2a885141c9341bda`) passed
  Debian 13 installation and its installed systemd buildd activation test on Btrfs. The worker
  activated a signed generation and, after an injected service-start failure, restored the real
  `/var/lib/homekhelper` subvolume and the prior generation, including rollback of the test
  migration. The fixture restored the pre-test state and the daemon returned healthy.
- The same installed candidate passed the Chromium Podman Compose migration scenario: two live
  services and Btrfs volumes survived a lost second-copy response and rollback, then migrated
  successfully with data, xattrs, compression, network and replacement containers verified.
  The test cleaned up its workloads and volumes and restored the runtime setting. This does not
  cover Docker live or the Caddy browser route on this candidate. Evidence is retained in
  `/var/tmp/homekhelper-buildd-activation-98ba616.log` and
  `/var/tmp/homekhelper-podman-98ba616-pass.log`.
- A later signed candidate from commit `e4d6854` (archive SHA-256
  `de25710a2fa66db1815fc76fee9b4a53a68d04eeab9db5a0f423d78991b80f9c`) passed the
  real plugin builder integration in the Debian Btrfs guest. The API submitted an install to
  `corec` through loopback HTTPS, retrieved a signed registry package, verified and staged the
  signed generation, handed it to the fixture's privileged worker boundary, and replayed the
  request idempotently. This caught and corrected a protocol version dispatch mismatch. The
  fixture used the candidate's production daemon and builder; it did not activate the plugin.
- The exact clean source commit `32352b373afeb7e19a6035dfb7b94f3dc7c0457e` was built as signed
  candidate artifact SHA-256
  `e4ba95ad23afc336f3ba3b030cea4e9606a869b6bfbca168663f8fed5ba38196` and passed
  `tools/verified_install_candidate_vm_e2e.sh` in a disposable Debian 13 VM with one vCPU.
- Install, same-payload upgrade, diagnostics, tampered-artifact rejection, failed-upgrade rollback,
  and recovery of an interrupted update all passed; the service health endpoint recovered after
  each transaction. The VM used ext4, so this verifies installer/update recovery only and does not
  qualify SnapshotFS or Btrfs.
- The VM was shut down cleanly. `qemu-img check` passed for the overlay and the Debian base image
  retained SHA-256 `6b220af8e98d6f8c47fe64f4a13291cedc8ebd675a6c893797ef2d546c83dfbb`. No host disk
  was accessed. Full evidence is retained at
  `/var/tmp/homekhelper-verified-candidate.gcORhWeq/verified-install-vm-e2e.log`.
- The same signed candidate then passed `tools/generation_vm_e2e.sh` in a Debian 13 VM with a
  separate disposable Btrfs QCOW2. It activated a healthy signed generation, rolled back a failed
  health check, and recovered an interrupted activation from the Btrfs snapshot during systemd
  startup. The guest received the candidate payload without source code or its signing key. All
  test QCOW2 images passed `qemu-img check`; the pinned Debian base image SHA-256 remained unchanged.
- `tools/buildd_vm_e2e.sh` also passed with that candidate on the installed Debian guest: cookie/CSRF
  job submission, signed generation verification, installation by the UUID-scoped systemd worker,
  durable completion and idempotent replay. The VM was shut down cleanly and both attached QCOW2
  images passed `qemu-img check` afterward.
- The same candidate passed a fresh production install with `/var/lib` mounted as Btrfs on a
  dedicated 4 GiB guest-only QCOW2. The installer ran without the unsupported-filesystem override,
  created `/var/lib/homekhelper` as a real subvolume, and reported healthy service state with
  `snapshot_fs=btrfs` after installation and transactional upgrade. The guest rebooted with `/var/lib`
  still mounted from the Btrfs test device and retained its package database. The official Debian
  image checksum was verified; all VM images passed `qemu-img check`. Evidence is retained at
  `/var/tmp/homekhelper-btrfs-install-32352b3/`.

The active release focus is Debian single-node. Fedora SELinux qualification and SFTP recovery
remain historical follow-up evidence, but are deferred and are not current Debian V1 blockers.

## Fresh signed Debian installer candidate — 2026-11-27

- Exact source commit `159e961b101884a6815f77fdd8af87239e16d792` was built into a fresh signed
  candidate and passed `tools/verified_install_candidate_vm_e2e.sh` in a disposable Debian 13
  single-vCPU QEMU guest. The archive SHA-256 is
  `6f47fe682885b5175d6a80f3db0e56387072f8854a51d22dc42952598eabdc03`.
- The run passed first install, same-payload upgrade, installed diagnostics, tampered-artifact
  rejection, failed-upgrade rollback, and recovery of an interrupted installer transaction. The
  guest service returned healthy after each recovery path. The guest root is ext4 and the test uses
  the explicit unsupported-filesystem override; this is installer evidence only and does not claim
  SnapshotFS support on ext4.
- The guest overlay passed `qemu-img check`; the pinned Debian base image SHA-256 remained
  `6b220af8e98d6f8c47fe64f4a13291cedc8ebd675a6c893797ef2d546c83dfbb`. The guest had restricted
  QEMU networking during the candidate test. No host block device or macOS target was used. Full
  evidence is retained at `/var/tmp/homekhelper-verified-candidate.RW82gpli`.

## Single-node Linux vertical follow-up — 2026-11-27

- The App Store now waits for the first installed-plugin inventory before rendering Apps. A real
  Chromium run against the Debian guest exercised Docker Hub search, immutable digest resolution,
  Podman selection, catalog save, launcher creation and live container start; `podman inspect`
  confirmed the exact pinned Nginx image. The test cleaned its workload, launcher, catalog entry,
  image, VM overlay and credentials. The base QCOW2 digest remained unchanged. The UI race has a
  regression test and a reusable `make docker-hub-store-browser-vm-e2e` target; ACL denial remains
  covered by the separate existing API/UI contract test.
- Compose now hides external HTTPS exposure choices until `network.external-exposure` is installed,
  while server-side authorization/preflight remains authoritative. Its 9 focused Compose UI/runtime
  fixtures pass. Local backup retention now requires confirmation before enabling a finite limit or
  lowering the existing limit; increasing or clearing retention does not prompt. The new retention
  fixture, Compose fixture, JavaScript syntax and Prettier checks pass.
- The packaged WASM component-worker E2E passed in a disposable Debian 13 guest: socket activation,
  daemon-to-WIT invocation, oversized request and unknown-capability rejection, memory cap, and
  worker reactivation after crash. The fixture now includes the required `invocation_abi_version`.
- SecretStore tests pass 42/42, covering TPM-loss recovery, replacement-TPM rebind, rollback and
  tamper rejection. A live VM attempt stopped at its preflight because the installed `swtpm` does
  not expose AES-128-CFB required by `systemd-creds`; no host TPM or secret was used.
- Fedora Enforcing remains blocked: the packaged service starts and health is 200, but the real
  SFTP operation still fails while starting `ssh-keyscan`. A dedicated SELinux domain was tested
  and removed because it did not change the failure and produced no actionable AVC. No generic
  `bin_t` execute permission was added; the installer guard remains closed.
- Real Debian/OpenSSH SFTP recovery now covers lost final-rename response, failed immediate
  read-back, daemon `SIGKILL`, restart and idempotent replay. The same test verifies that unrelated
  published data and an unowned staging directory with sentinel files remain untouched.
- Real removable-media acceptance now performs a QEMU USB detach/re-attach against a dedicated
  QCOW2, verifies missing-volume backup refusal without hidden mountpoint writes, rediscovers the
  same filesystem by UUID, and then completes backup/verify/restore, no-overwrite, retention and
  tamper checks. The test runner synchronizes QMP on the host side and exposes QMP only for this
  explicitly attached guest device.
- Managed-volume retirement passed in a Debian VM with a separate Btrfs QCOW mounted and registered
  through the official `storage.mount` flow. Two live Docker workloads used distinct subvolumes;
  after the selected volume was retired with fresh elevation, its sibling marker and the second
  running workload remained intact. A proxy then dropped the completed response, and replay of the
  identical request ID and catalog snapshot returned `complete` without a second deletion. All test
  subvolumes were removed through the approved API and the Btrfs mount was unregistered/unmounted.
- All CPU-bound commands were limited to one logical core. No physical host disk, external host
  network, or macOS test was used. These focused source/browser tests are not a new signed candidate
  covering every change in this subsection.

## Current signed-install, generation and buildd follow-up — 2026-11-26

- The current-source buildd integration passed on commit `6fede27` in a Debian 13 QEMU copy-on-write
  guest. It exercised authenticated cookie/CSRF job submission, signed generation verification and
  installation by the UUID-scoped systemd worker, durable completion, and idempotent replay. The
  guest overlay was removed; its backing QCOW2 was not modified.
- Signed installer and generation recovery passed with candidate `d96d571`: exact-payload install,
  same-payload upgrade, diagnostics, tamper rejection, failed-upgrade rollback and interrupted
  installer recovery; then Btrfs-backed generation activation, health-check rollback, SQLite state
  restoration, and boot recovery after an interrupted activation. The generation gate formats only
  its dedicated blank guest QCOW2 and refuses non-Btrfs signatures. These gates ran in disposable
  Debian guests and did not touch host block devices.
- At `6fede27`, the source passed candidate-artifact tamper/source-inventory, packaging, documentation,
  shell syntax and diff checks. The later signed plugin-contract commits `e8a8b01` and `8b43fd5` pass
  focused `corec`, plugin API, native runtime and WASM runtime tests plus strict targeted Clippy. The
  buildd service/API/UI path needed no product-code change; its generic HTTPS installer still requires
  an independently provisioned trust key because no release channel or public key is configured.
- SnapshotFS now revalidates the actual Btrfs subvolume and `ro=true` property before deletion or
  restore, rather than trusting only the serialized snapshot flag. The crate passes 7 unit tests,
  its opt-in Btrfs integration target compiles (the real Btrfs VM path was not rerun after this
  change), strict Clippy, and formatting checks.
- This is focused evidence from more than one exact source revision, not a single signed-candidate
  qualification of the entire current worktree. Fedora SELinux Enforcing and a public release
  channel remain outside this evidence.

## Fedora SELinux Enforcing follow-up — 2026-11-26

- A fresh Fedora 45 copy-on-write guest confirmed the custom SELinux types and module are loaded,
  and `homekhelperd` starts when run directly as the service account. Under the packaged systemd
  unit it still exits with `Permission denied` after the SSH-agent warning. No AVC was recorded,
  including with temporary audit-allow diagnostics enabled; the policy lacks a narrowly verified
  execution transition for the required helper tools. The guest returned to normal enforcing mode,
  was powered off, and both overlay and backing images passed `qemu-img check`.
- No broad `bin_t` execution rule was added. Fedora Enforcing installation remains blocked until
  the exact failing operation and a confined systemd service boundary are demonstrated.

## Signed plugin package contract follow-up — 2026-11-26

- `corec` now accepts bounded WASM resource-to-ACL bindings, validates their JSON Pointers and ABI
  version, and preserves them in the signed generation manifest. The shared validator lives in
  `homekhelper-plugin-api` and is reused by the runtime.
- Native ABI V4 operation contracts now survive signed registry publication and generation
  assembly. Shared validation rejects malformed or duplicate operations, invalid resource bindings,
  duplicated host capabilities, and primary-resource actions that differ from the operation's
  declared capability. Old manifests without the optional field remain readable.
- Focused tests pass for WASM publish/assembly and ACL-binding validation, plus a native V4 registry
  publication → signed-generation test with legacy-manifest compatibility and malformed JSON Pointer
  rejection. `corec` has 110 passing unit tests; plugin API has 31, native runtime 10 and WASM runtime
  36. Strict targeted Clippy, formatting, documentation and diff checks pass.

## Linux single-node follow-up — 2026-11-26

- The packaged systemd service now enables the restricted typed host-power provider. Reboot and
  shutdown remain separate centrally authorized actions; the browser requires the exact action
  phrase and the privileged helper invokes only the fixed systemd operation. The packaged service
  contract, UI contract and `homekhelper-config` tests pass (30/30); `homekhelper-buildd` tests pass
  (12/12), packaging checks pass, and JavaScript/UI checks pass. The change is pushed as `38c1220`.
- The optional Wasmtime component worker now has a separate CI job, keeping the default daemon
  build light while ensuring that the feature compiles and its runtime tests stay covered. Current
  locked/offline one-job validation passes 24 unit tests and one real socket-activated process test.
  The CI job also builds the typed WIT SDK guest and runs the formerly ignored guest integration
  test (1/1), using the repository's bounded component memory/input contracts.
- Fedora SELinux confinement remains under disposable-VM validation. Its production installer guard
  remains in place because the dedicated daemon domain has not yet been proven to start and serve
  health under enforcing mode.
- No macOS, host-disk, formatting, or external-network test was run in this follow-up.

## Linux single-node recovery and ACL follow-up — 2026-11-26

- Apps workspace ACL creation now allocates a collision-safe rule ID. Two valid group names that
  normalize to the same display slug retain independent access. The focused browser test and API
  E2E create both groups, prove each grant, remove one without affecting the other, then verify
  access is denied after both grants are removed.
- Compose writes a bounded write-ahead journal before each mutating workload, stack, network or
  proxy change. It records base/target stack, catalog and proxy snapshots; stack compare-and-swap
  rejects stale previews. Proxy sagas remain manual-review only after interruption, and no-op
  plans create no journal. Targeted Apps recovery and installed UI tests pass.
- Migration recovery now accounts for copy receipts checkpointed in its own journal. A possible
  published copy blocks automatic rollback even if the privileged helper's receipt ledger is empty;
  malformed or unmatched receipts also fail closed. The eight focused recovery tests pass.
- Removable backup setup now lists only active mount IDs allowed by `storage.view`. Plan listing and
  create/run/version/verify/restore operations enforce the volume ACL, and restore rechecks it before
  publication. The UI handles offline configured media without asking users to type a mount ID.
  The complete removable backup suite passes 28 tests; UI, API and JavaScript syntax checks pass.
- Linux SecretStore selection now treats a dangling or unreadable recovery marker as an existing
  recoverable format and fails closed instead of creating a different encrypted-vault backend.
  The isolated dangling-marker regression passes and confirms no fallback key/store is created.
- These focused changes have not yet been qualified together in a fresh signed VM candidate.

## Single-node Linux follow-up — 2026-11-26 (continued)

- `homekhelper-buildd` is already packaged as a per-job systemd worker. The admin generation
  settings page routes plugin install/update and signed generation deployment through the daemon;
  the root worker only verifies and installs signed payloads. It is intentionally not a resident
  root network service. `node --check web/app.js`, `cargo test -p homekhelper-buildd` (12/12),
  and `tools/packaging_check.py` pass.
- Browser account recovery now proves that an incorrect or missing CSRF token leaves the old
  password and session intact before a valid one-use recovery challenge succeeds. The focused API
  and browser confirmation tests pass. A new signed-WASM runtime test verifies a manifest-bound
  `app:media` authorization through the central authorizer: higher-priority deny returns false,
  then removing it lets the same guest receive allow. Its focused daemon test passes (1/1).
- The installed Compose UI/API checks pass for stack editing, runtime capability and guided proxy
  configuration. They cover Docker and Podman behavior already present in the implementation; no
  additional Compose semantics were introduced in this pass.
- A verified Fedora 45 Cloud QCOW was tested with one vCPU and SELinux Enforcing. The stock
  installer correctly refused to proceed because HomeKhelper has no reviewed SELinux confinement
  policy. A disposable guest-only copy with that single guard bypassed proved that the services
  start and health returns `ok` after installing Fedora's `openssl3-libs`; both processes were
  `unconfined_service_t` and no AVCs occurred, so this is not evidence of HomeKhelper SELinux
  confinement and the production refusal remains. The installer now checks for the required
  `libssl.so.3` ABI before mutating state; the Fedora guest verified that a missing library causes
  a pre-mutation refusal. QCOW and logs are preserved under
  `/var/tmp/homekhelper-fedora-selinux-20261126/`.
- `bash -n packaging/install-debian.sh`, `tools/packaging_check.py`, `node --check web/app.js`,
  Rust formatting, and `git diff --check` pass. No host disk, host firewall, external service,
  or macOS test was used.

## Single-node Linux follow-up — 2026-11-26 (UI and SDK fixes)

- The isolated Chromium UI acceptance now passes against a temporary daemon state. It exercises
  authenticated user, group, ACL and LUKS recovery screens. The run caught a real browser
  validation defect: recent Chromium applies RegExp `v` semantics to HTML `pattern`, so SecretStore
  references containing `-` were not validated as intended. Both reference fields now escape the
  hyphen; the E2E then passed with the invalid reference rejected. The LUKS browser test also now
  selects the actual success alert class instead of the unrelated `role=alert` selector.
- The minimal WASM guest example now calls the SDK state and log helpers, reports capability denial
  separately from success, and no longer claims the host has no state service. It compiles for
  `wasm32-unknown-unknown` with `CARGO_BUILD_JOBS=1`.
- The container-removal UI runner now verifies the signed candidate and installed daemon digest
  before testing. Its cleanup preserves remote runner files after failure and always removes the
  temporary extracted daemon. A new live Docker/Podman removal run was not possible: the available
  guest lacks preloaded Chromium, a container runtime, and the pinned image; no packages were
  downloaded and no container-removal action was attempted.
- `homekhelper-buildd` remains installed by the signed Debian/Fedora installer as a UUID-scoped
  systemd oneshot worker. The admin Updates page delegates signed generation and plugin requests
  through the daemon. An `apt install`/`dnf install` bootstrap repository is not configured, so the
  production trust key still must be provisioned and fingerprint-confirmed out of band.
- The prior disposable Debian QCOW was briefly booted directly during runner preflight; no removal
  test or storage operation ran. It was shut down and `qemu-img check` reported no image errors.
  Subsequent guest work must use the prepared overlay. No host block device, external network
  service, or macOS test was used.

## Single-node hardening follow-up — 2026-11-26

- Firewall rollback now sends an empty managed-rule set to the privileged helper instead of
  reporting success without reconciling the host. Switching an active backend requires a durable,
  backend-specific confirmation that empty-set reconciliation succeeded; exposure mutations and
  failed rollback invalidate it. The external-exposure suite passes 26/26 tests.
- Account recovery keeps the dialog open and sends no API request when password confirmation
  differs. The focused browser UI test and `homekhelper-api` recovery tests pass (7/7).
- The minimal component guest now exercises typed state read/write/delete and logging in its
  generated UI tree. The wasm32 guest build and WIT integer-width tests pass. The Wasmtime worker
  execution test remains unverified: its missing locked Wasmtime/Cranelift dependency graph was
  not compiled in this pass.
- Full `npm run check`, Rust formatting, daemon check, packaging checks, and deterministic release
  package checks pass on the current source. No host firewall, external network, physical disk,
  Fedora SELinux, VM, or macOS test was run in this follow-up.

## Cloudflare local API lifecycle acceptance — 2026-11-26

- The isolated API scenario in `tools/api_e2e.py` passed against a freshly built debug daemon. It
  verifies the unconfigured provider and all five operations are registered, the configure schema
  is closed and excludes raw API tokens, reference-only configuration survives a daemon restart,
  and disablement survives a second restart when there are no HomeKhelper-owned remote records.
- The scenario uses a fresh temporary state directory, loopback HTTP, and a fictional
  `example.test` zone. It does not call Cloudflare, read a token from SecretStore, or modify public
  DNS. The full API E2E now passes too: its stale group-deletion source assertion was updated to
  verify the shared user/group deletion helper and encoded request behavior.

## Single-node administration and backup UI follow-up — 2026-11-26

- User creation and password reset now ask for a second password entry. A mismatch is rejected
  in the browser before a request is sent; the confirmation value is never included in API
  payloads. The focused admin interaction and Chromium-fixture checks pass.
- The SFTP backup workspace now lets an authorized user create, edit, and remove destinations.
  It captures only a SecretStore key reference and a pinned SSH fingerprint; removing a plan
  explicitly leaves remote versions and secrets intact. Its focused UI test covers all three
  actions and confirms no password/private-key input is rendered. The backend now rejects unknown
  plan fields, including raw `password` and `private_key` inputs; all 30 provider tests pass. The
  full API E2E verifies SFTP plan create/list/remove and raw-password rejection without opening an
  SFTP connection.
- `npm run check` passes the complete web test suite, including the new controls. The pass fixed
  a stale container-device UI test selector that still expected an older network-helper
  signature. Formatting, JavaScript syntax, documentation checks, the isolated Cloudflare API
  lifecycle E2E, and the complete API E2E all pass. The daemon build and the 22 Cloudflare module
  tests passed with Cargo limited to one core.

## Single-node Linux acceptance update — 2026-11-25

- Signed candidate `ac1cb3a11e224d2971fc066e1c1ec5d6b5f75851` was verified and installed in the
  disposable Debian 13 guest. The candidate archive SHA-256 is
  `6084a7626b142fa60c980881c30e0d1d85fbbb792c8a4087cd37bc7535005f7b`.
- On that candidate, Podman module tests passed (13/13), the Podman/Btrfs volume lifecycle passed,
  the real Compose migration UI passed both lost-response rollback and successful migration, and
  SMB backup/verify/restore passed over a real guest CIFS mount.
- `tools/shares_vm_e2e.sh` passed in the same disposable guest with the Chromium Samba account flow,
  real SMB authentication and password rotation, Samba config validation and rollback cases, and
  an NFS export plus read-only NFSv3 mount. Its final cleanup left no test users, passdb entries,
  secrets, active shares/exports, mounts, or temporary executable replacements. Log:
  `/var/tmp/homekhelper-v1-acceptance-6d1cf8d/shares-vm-e2e-final.log`.
- `files.core.rename` now requests central `files.write` authorization for the destination as well
  as the source. Focused API tests deny both existing and new protected destinations and allow a
  new destination when granted. Module and API tests, formatting, and focused UI/script checks
  pass.
- A fresh acceptance-signed candidate for exact commit `7a263cdb061fd654f3d27595e652d5e7dd8c3d36` was built
  and verified. Its archive SHA-256 is
  `eb72546e1d3eaf66fd011ee1d6ece3bcfc780039ddf0103033178e4bdf99af87`; its debug daemon SHA-256 is
  `c8dd53c62d271823bf42692a8340ce0a7b1791108c1be498e8ea12d62247414a`. The existing authenticated
  Chromium suite passed against this candidate daemon in an isolated state directory inside the
  Debian guest. The optional LUKS UI checks were skipped because `storage.luks` was not installed.
- The same exact candidate passed `tools/verified_install_vm_e2e.sh`: signed installation, exact
  payload verification, same-payload successful upgrade, diagnostics, tamper rejection, failed
  upgrade rollback, and interrupted-update recovery. The guest service remained healthy afterward;
  the temporary installer staging directory was removed. Log:
  `/var/tmp/homekhelper-v1-acceptance-6d1cf8d/verified-install-7a263cd.log`. This acceptance run used
  the disposable guest's ext4 root with the install test's explicit unsupported-filesystem override;
  it does not claim SnapshotFS support on ext4.
- All VM-side work used the disposable Debian guest and at most one host logical CPU for heavy
  checks. No host physical disk or macOS test was used. The VM remains available for inspection;
  its test state is clean.

## Single-node Linux follow-up — 2026-11-25 (current development work)

- The signed `43101d7` candidate passed Debian install/upgrade checks and the real two-service
  Podman Compose volume-migration browser scenario. The guest verified both replacement runtime
  IDs, the destination data and retained source volumes. The Btrfs test image was a loop file
  inside the disposable guest; no host block device was touched. The migration itself passed, but
  the runner initially returned failure because it probed daemon health immediately after restart.
  Cleanup restored the original service configuration; services are healthy and the test containers,
  override and recovery snapshot are absent. A bounded readiness retry is being added to the runner.
- Interrupted Compose migrations in `Preparing`, `Staging` or `Recovering` now have a one-shot daemon
  startup recovery path bound to the enabled initiating user, current ACL and journal revision.
  It removes only helper-owned staging and restores only the exact recorded runtime identities.
  Changes with published destinations, `Applying` state or proxy changes remain for fresh elevated
  administrator review; they are not silently rolled back. Docker's newline-delimited `ps` JSON is
  now parsed and covered by a multi-record test. Daemon check and focused journal/runtime tests pass.
- Individual app removal now retains managed data by default and lets an administrator select the
  exact volumes to purge, with a confirmation derived from that selection. The LUKS recovery page
  now sends and confirms the same canonical `/dev/...` device path; its Chromium scenario exercises
  enrollment, replacement, removal, cancellation, SecretStore references and elevation against a
  mocked storage provider, without opening or formatting a device. ACL rule removal now exposes
  meaningful accessible names. Focused UI tests, JavaScript syntax and Prettier pass.
- Removable backup writes now stay attached to the original opened mount when a mountpoint is
  replaced during a copy. Destination directories are opened without following symlinks and checked
  against the expected mount ID. Its regression test and all 24 provider tests pass.
- The WIT component-worker integration test now starts the real worker with a systemd-style socket
  and calls it through the runtime client. It passes with one Cargo job. The installed service path
  remains unverified.
- The signed installer VM harness now stages under a unique directory on guest `/var/tmp`, checks
  filesystem type and free space before copying, caps its payload and removes only an owned staging
  directory. The acceptance harness passes 62 tests. Builder signing keys for new Linux deployments
  are stored as root-owned encrypted systemd credentials. Systemd credential loading and migration
  of legacy keys passed a disposable Debian builder-service E2E. Legacy installations keep their
  prior keys until explicitly migrated.
- At the time of this follow-up entry, a fresh signed-candidate installation and live Compose run
  were still pending. Their results are recorded in the verification update immediately below.

## Single-node Linux candidate verification update — 2026-11-25

- The source changes above were assembled into the signed candidate at
  `/var/tmp/homekhelper-v1-final-current`. Its manifest binds base commit
  `b83daf25909ef3263c5d62202651c9e2d77ad4df` and worktree inventory
  `d737f4d58ee6db4ca1ab5e162d044a1162c9cbee085202a558e1588ecabcc67b`; the candidate archive
  SHA-256 is `d3969e69e0f08830f19d30d9141bf44fc26f59348b0f485b93dd825adbbe7456`.
- That exact signed candidate passed the Debian installer E2E in the disposable Debian 13 guest.
  The signed WASM worker binary and both systemd units were staged and installed; installed and
  running daemon hashes matched the artifact. Diagnostics, daemon health, systemd boundaries and
  privileged-helper root rejection passed. The guest uses ext4, so this run explicitly does not
  validate SnapshotFS guarantees.
- The same candidate passed the real Chromium Podman multi-service Compose volume-migration UI
  scenario, including interrupted-copy rollback and successful migration. Both services received
  new runtime IDs, original source data remained, and guest cleanup left no containers, temporary
  migration state or systemd override. The API and both HomeKhelper services remained healthy.
  Log: `/var/tmp/homekhelper-v1-acceptance-6d1cf8d/podman-compose-migration-b83daf2-final-run.log`.
- After cache cleanup, the 62-case acceptance harness, documentation and packaging checks, Bash
  syntax checks, JavaScript syntax, and focused UI/ACL/Compose tests passed. The full workspace
  `make check` and `make test` had passed earlier against these source changes, before cache
  cleanup; they have not been rebuilt after cleanup. No host physical disk or macOS test was used.

## Linux builder credential migration acceptance — 2026-11-25

- The final signed candidate at `/var/tmp/homekhelper-v1-final-credential-fix` includes the rebuilt
  `corec` binary (SHA-256 `9e0d609287f7ef375674df1c31bd91e7c50e7356bf0728ca0b845c38022edabe`);
  archive SHA-256 is `ae5d781e21c689cf2f4179381071dd6cf70706aaf3821274faf151b59e5113f9`.
- `corec` accepts systemd's ACL-mediated encrypted credentials only from the canonical
  `/run/credentials/homekhelper-builder.service` directory, with the two exact credential names,
  expected root ownership and read-only modes, non-symlink directory/file handling, and a strict
  size limit. A focused regression test rejects other paths, names, owners and modes.
- The candidate passed signed installation and the builder setup/migration E2E in the disposable
  Debian 13 guest. It covered bootstrap, health, migration of two legacy keys and environment
  overrides, exact systemd credential reads, plaintext deletion only after health, incomplete-pair
  fail-closed behavior, and disable/re-enable/rollback. Logs:
  `/var/tmp/homekhelper-v1-acceptance-6d1cf8d/install-credential-fix-candidate.log` and
  `/var/tmp/homekhelper-v1-acceptance-6d1cf8d/builder-secret-migration-final-credential-fix-2.log`.
- The guest ended healthy with the daemon and privileged helper active, builder disabled and
  inactive, and temporary builder data removed. No physical host disk or macOS test was used.

## Compose startup-recovery coverage — 2026-11-26

- Added focused daemon tests for recoverable pre-apply phases, initiator ownership, malformed
  journal claim revisions, copy/runtime/consumer scope validation, duplicate runtime identities,
  and absent identities. The focused test set passes (5 tests) using one CPU.
- Signed candidate for exact commit `d440bf81c9d8f900470b74f067454c9f11610672` was verified;
  archive SHA-256: `d2a3ccb5ac47107a71e7283097e950bb15c62aecd5e90ca2bd9f66c64b6d3f8c`.
  The Debian 13 VM installed that candidate through the production Btrfs path and confirmed the
  installed and running daemon digests matched.
- The real recovery E2E passed against that signed daemon. It created two no-volume, network-none
  Podman fixtures from a preloaded BusyBox image, persisted their exact runtime IDs and a `staging`
  journal, then sent `SIGKILL` only to `homekhelperd`'s systemd main process. Systemd started a new
  daemon PID; the privileged helper retained its PID; the startup reconciler restored both exact
  containers to their original names and running state and completed the journal. Health returned
  `status: ok`.
- The test removed only its two ID-verified containers and exact temporary systemd drop-in. Final
  guest verification found no containers, both HomeKhelper services active, a healthy API, and
  `/var/lib/homekhelper` still a Btrfs subvolume. No host disk or external network was used.
- This verifies only pre-apply private-backup recovery. Published volume copies and `Applying` or
  proxy changes still require the documented elevated/manual recovery flow; they are intentionally
  not rolled back automatically after a crash.

## Single-node Linux catalog exposure update — 2026-11-26

- Docker Hub/catalog deployment now sends public HTTPS routes through the same typed external
  exposure coordinator used by Compose. The form requires a public WAN IPv4 and a private LAN
  proxy address, checks DNS/firewall/proxy provider availability before image pull, and commits
  route plus DNS/firewall/NAT intent through the coordinator's write-ahead recovery path. VPN-only
  publication remains independent. An uncertain recovery keeps the workload available for safe
  reconciliation instead of deleting a potentially live public app.
- Focused UI/source checks cover exposure construction, provider preflight, bind-all rejection,
  coordinator response-loss reconciliation, pending-recovery refusal, and workload preservation.
  JavaScript syntax, `web_elevation_test.mjs`, Prettier and diff checks pass. This web change is not
  included in the preceding signed `d440bf8` candidate; live deployment with configured DNS,
  firewall and proxy providers remains to be exercised.
- Linux removable-backup hotplug propagation is already implemented: the plugin listens for
  block-device kernel events without polling and the active Backups workspace refreshes over the
  authorized event stream. Focused source checks exist; testing with a real removable device is
  still pending.
- A fresh signed candidate for exact commit `1b7f404cdcfa7df95bf21d9e5ad6b037b1af6b61` now
  includes this catalog UI and was installed through the production path in the Debian 13 Btrfs
  guest. Its archive SHA-256 is
  `66c8f0d681154aa2aba52742b620d586e65853abece090b15a075856b3264640`. The installed and running
  daemon hashes matched; artifact diagnostics, service boundaries, helper root rejection, API
  health, and the real two-container Compose daemon-crash recovery all passed. Recovery restored
  both exact Podman IDs, preserved the helper PID, and left no test containers or systemd override.
- This validates the signed UI bundle and internal startup recovery, but not a live public route
  against configured DNS/firewall/NAT providers. That scenario was not run and no external network
  was touched.

## Exact signed single-node Linux candidate on Btrfs — 2026-11-26

- Candidate `/var/tmp/homekhelper-v1-fbb4ee5` was built from exact clean commit
  `fbb4ee527947089ad6e7df61076c78811ead158a`, including the debug workspace, release daemon and
  optional WASM component worker. Signature, source inventory and artifact hashes verified. The
  archive SHA-256 is `51498c09625e8a53c91ede851fb23a655204fa15444e578aab80c444146f6cdf`.
- In the disposable Debian 13 guest, `/var/lib` was backed by a Btrfs loop image created inside the
  guest. The host root remained untouched; the guest's ext4 root stayed ext4. The production
  installer path ran with no unsupported-filesystem override, created
  `/var/lib/homekhelper` as a real Btrfs subvolume, and left the daemon healthy. Installed and
  running daemon SHA-256 matched the signed candidate.
- The same candidate passed installer upgrade/preflight checks, artifact inventory and systemd
  boundary checks. The signed verified-installer E2E then passed first install, same-payload upgrade,
  diagnostics, tamper rejection, failed-upgrade rollback and interrupted-install recovery while
  health continued to report `snapshot_fs: btrfs`.
- After installing, the guest still has active daemon/helper services and a healthy API on Btrfs.
  This is an acceptance-signed candidate, not a public release signature. No host block device or
  macOS test was used.

## Single-node Linux follow-up — 2026-11-21

- The installed Compose editor's Apply path no longer references preview-local state. This fixed a
  browser runtime exception that prevented an installed stack update from reaching Podman. The
  regression fixture now covers the installed-stack workflow. A signed Debian candidate at
  `d4ea9b4` passed the real two-service Podman/Btrfs migration scenario: an injected lost response
  after both volume copies committed was resolved from the durable receipt and rolled back to the
  original runtime IDs; a subsequent migration replaced both services and verified destination
  data, metadata, compression and retained source data. The browser harness now waits for migration
  cleanup before declaring success. The candidate predates the later SMB backup/share and ACL UI
  hardening in commits `8d80c55` and `1125952`.
- Samba shares now reject allowed users without a matching persisted account plan. The admin UI
  keeps an ACL editor open and reports the server error when an HTTP failure follows policy
  persistence, rather than claiming success. The Samba account-plan regression, ACL Chromium
  fixture, Compose UI fixtures, JavaScript syntax, formatting and diff checks pass.
- Linux SMB backup destinations and version directories are pinned to opened directory handles.
  This prevents a swapped mountpoint from redirecting backup, restore, verification or retention
  operations to the local mount underlay. All 14 `backup-smb` tests pass, including path replacement
  and pinned-version checks. The real CIFS-mount rerun subsequently passed; see the 2026-11-25
  acceptance update above.
- Host checks were serialized to one CPU. No physical-disk, macOS or external-network test ran.
  A fresh signed candidate and installation check of these source changes remains required before
  treating them as release evidence.

- Further single-node fixes landed in commits `c4263bb`, `ce7498c`, `0fa361f` and `2497288`:
  browser recovery now discards a failed/cancelled CSRF challenge before retry; the unified backup
  scanner restores its retry state and reports unexpected rendering failures; installer and
  recovery health checks parse a complete JSON object and require top-level `status: ok`; and the
  Samba browser gate verifies a share-referenced account cannot be removed and still authenticates.
  Compose proxy rollback fixtures now load the same runtime identity parser used by production.
  Focused browser/script checks, Prettier, packaging/recovery checks and documentation checks pass.
  These source changes have not yet been installed from one new signed candidate; real CIFS and
  combined authenticated admin-browser VM runs subsequently passed, as recorded in the 2026-11-25
  acceptance update above.

## Exact-head single-node Podman/Compose acceptance — 2026-11-20

- Signed candidate for exact commit `9b07edcb2305497c714e4ed7d6458bd1f8322b22` passed
  signature, manifest and payload-digest verification. Candidate archive SHA-256:
  `231b710c39d1b673d0aece9ffda16101d1d88c31b6778e7349c29295280d1d13`.
- Installed in a fresh disposable Debian 13 clone with Podman and Caddy. The installed daemon
  hash matched the signed manifest; daemon health, generation resolver and both startup recovery
  checks passed. `homekhelper-installer-recovery.service` completed successfully both when it
  deferred during an active install lock and when rerun after the transaction ended.
- Chromium verified Compose catalog import, Podman deployment, image and port update, a live
  application response through Caddy HTTPS, and workload removal. The API/runtime/catalog/stack
  cleanup check returned `clean: true`; no test container or proxy route remained.
- The broader Chromium suite passed Embed and the Apps/ACL assertions, then failed only while
  deleting a temporary restricted Chromium profile (`OSError: Directory not empty`). It stopped
  before its Compose section, which was run separately and passed as above. The harness now closes
  the browser, stops its isolated process group, retries transient profile-removal races, and
  preserves the primary test exception if cleanup also fails. Its local child-process regression
  and a three-run real Chromium cleanup smoke passed. The full UI suite was then rerun on a fresh
  COW clone with Chromium from official Debian repositories and network restricted; it completed
  with `Browser UI VM integration test passed.` Apps/ACL and managed-file fixtures were absent
  after cleanup. The optional LUKS UI check was skipped because `storage.luks` was not installed.
- The one-vCPU guest used restricted networking and cached images only; no package or image pull,
  host disk operation, or external network access occurred. The guest was powered off cleanly;
  the new overlay and all three QCOW backings passed `qemu-img check`. No VM remains running.

This validates the current single-node Podman/Compose/Caddy, Btrfs-volume, and general browser paths
on the exact signed daemon candidate. Docker live parity also passed on that same candidate, as
recorded below. Public Docker Hub catalog resolution is verified below. The optional LUKS UI path and full release qualification remain open. Multi-container migration was subsequently validated on a signed candidate; see the 2026-11-26 acceptance record below.

## Multi-container Compose volume migration coordination — 2026-11-20

- Commit `d97efcd` coordinates private Btrfs volume moves across an installed Compose stack. It
  preflights the full set, stops every affected workload before copying, retains old runtime IDs
  for rollback, keeps replacements stopped until catalog/launcher/stack checks pass, and restores
  the original running or stopped states on failure. Shared and private volume consumers share one
  lifecycle owner to avoid duplicate starts.
- The targeted installed-UI fixture injects failure on the second private copy and verifies the
  first destination is removed only by its UUID receipt, the original workloads and identities are
  restored, late preflight failure does not mutate runtimes, and a previously stopped workload
  remains stopped. `node --check`, the Compose UI test, Prettier and `git diff --check` passed.
- This source-level transaction evidence was later strengthened by the 2026-11-26 signed-candidate Debian VM browser acceptance recorded below.
- Follow-up Compose fixtures also cover the dependency lifecycle: stopped consumers skip waits, active consumers are rejected before mutation when a dependency will remain stopped, and `service_completed_successfully` requires `exited` with code 0. A lost copy response without a confirmed receipt is surfaced as ambiguous; rollback preserves any destination that cannot be safely identified. These follow-up source changes pass the same focused Node/Prettier checks but are not yet in a signed VM candidate.

## Exact-candidate single-node Docker acceptance — 2026-11-20

- The exact signed `9b07edc` candidate was independently verified before installation: archive
  SHA-256 `231b710c39d1b673d0aece9ffda16101d1d88c31b6778e7349c29295280d1d13`, daemon hash
  `218624dc…9d6cb2c`, and privileged-helper hash `f7df34b4…fb5ae2c` matched the signed manifest.
- `tools/docker_vm_e2e.sh` passed in a disposable Debian 13 VM with one vCPU and restricted
  networking. Coverage included Docker activation, create/start/stop/restart, Compose and CLI
  deployment, networks, rejection of an invalid digest, private/shared Btrfs volumes, backup and
  restore, refusal after mount loss, compression/recompression, and exact-volume cleanup.
- The test image was transferred from the existing Podman cache into a temporary Debian registry
  bound only to guest loopback. The test VM made no public registry pull. Docker ended with no test
  containers, volumes, images, networks, or managed subvolumes; the temporary registry was stopped
  and disabled. The Btrfs UUID was unchanged.
- QEMU shut down cleanly and `qemu-img check` passed for the test overlays and their complete
  backing chain. The preparation COW containing the package and local image remains retained as
  immutable test evidence.

This closes live Docker runtime parity for the signed single-node candidate. The Docker run used a
guest-local registry; the real public Docker Hub catalog and Podman pull are recorded below.

## Podman Docker Hub catalog installation — 2026-11-20

- The real `docker-hub.store` path passed on Debian 13 with Podman 5.4.2: public repository
  discovery, immutable digest resolution, ACL checks, Apps catalog insertion, image pull, workload
  creation/start, and cleanup. The tested image was
  `docker.io/library/nginx@sha256:84f7876d21d154885f99554d7ae325d8c2213f9169726ea7ab60642f2573a787`.
- An ungranted user could neither see the store nor search it. After visibility/search grants, that
  user could search and resolve but still received `403` when saving or deploying. The administrator
  then installed the image, and cleanup removed the container, image, catalog row and launcher.
- The run found and fixed two real issues: the resolver now returns a fully qualified
  `docker.io/<repository>@sha256:<digest>` reference that Podman accepts without local search
  configuration, and installed diagnostics now allow the recovery systemd unit shipped by the
  installer. The Docker Hub module's 10 tests pass; signed Debian install/upgrade, diagnostics,
  tamper rejection, rollback and interrupted-install recovery also pass.
- Signed candidate archive SHA-256:
  `db73e58b4d25948edb3a723e51c11943de2b44853d32052160bca5655ee8d358`. The candidate was built
  from checkout `3ac6b80` with a signed worktree inventory that included these source changes; they
  are now committed in Git. The VM used one vCPU and guest-only NAT, was shut down cleanly, and its
  QCOW passed `qemu-img check`.

## Signed Btrfs generation rollback — 2026-11-20

- The same verified candidate passed `tools/generation_vm_e2e.sh` on Debian 13 with a dedicated
  guest-only Btrfs QCOW attached as `/dev/vdb`. The gate verified its pinned archive digest inside
  the guest before activation.
- A healthy first generation activated. A second generation with a failing health check rolled
  back to the first generation and restored its SQLite state. A separate interrupted activation
  recovered at daemon startup; the previous Btrfs snapshot and journal were then retired.
- The test harness now uses shared read-only QCOW inspection when QEMU has the disk open, and
  installs `btrfs-progs` inside the guest only after verifying `/dev/vdb` is an unmounted Btrfs disk
  distinct from `/`. The gate passed after these adjustments. QEMU shut down cleanly; both QCOW
  images passed `qemu-img check`, `/dev/vdb` remained Btrfs and was unmounted, and the daemon was
  healthy after cleanup.

- A first Btrfs rerun could not use a disposable clone whose original SSH key had been lost; it
  performed no guest mutation. The exact-head gate then passed on a fresh COW clone of the
  preserved Debian 13/Podman/Btrfs fixture. `/var/lib` was migrated inside the clone to the
  existing guest-only Btrfs QCOW (`@varlib` with a managed HomeKhelper child); a 2,510-entry
  semantic manifest matched before/after, the volume UUID stayed unchanged, and `/var/lib` mounted
  from that Btrfs disk after reboot. The backing QCOWs were not modified.
- The same signed `9b07edc` candidate passed `tools/podman_vm_e2e.sh` with Podman 5.4.2/crun and a
  cached immutable BusyBox image. The gate covered Compose/catalog lifecycle, private and shared
  volumes with two active consumers, live backup/restore, compression/recompression, refusal and
  recovery after mount loss, data-hash preservation, exact-volume purge with sibling preservation,
  idempotent retry and failed-create compensation. Result: `Podman plugin VM integration test
  passed.` No apt update or image pull ran.
- Cleanup left no test workload, network or mount; daemon/helper remained healthy and the original
  Btrfs UUID was unchanged. The guest received a clean poweroff, every COW/backing passed
  `qemu-img check`, and the temporary overlays remain under `/dev/shm` for review. No host disk or
  host network setting was touched.

- Chromium UI verification used the same signed daemon candidate, the corrected browser test
  harness, a one-vCPU Debian 13 Btrfs clone, and QEMU restricted networking. The guest image had
  Chromium installed earlier from Debian's official `deb.debian.org` repositories; no apt or OCI
  pull ran during the UI test. The suite's final result was `Browser UI VM integration test passed.`

- The cross-root storage migration harness now supports Docker by default and explicit Podman
  selection. On the exact candidate, the Podman gate passed against two guest-only Btrfs roots:
  migration preserved content, metadata, ACLs and xattrs; compression was verified; active
  workloads and stale receipts were refused; receipt-bound rollback, source retirement, helper
  interruption recovery, and failed-receive cleanup passed. The image was built and imported from
  a guest-local tar, with no pulls or external network. Cleanup left no test lock, lease, mount,
  container, image or stage; the guest volume UUID remained unchanged and every QCOW chain passed
  `qemu-img check`.

## Latest single-node Podman acceptance — 2026-11-20

- The signed candidate for commit `c46329b410bd497b26876e2420a1aeb7dbf6b1e7` was installed on a
  fresh disposable Debian 13 guest with Podman and a separate guest-only Btrfs volume. Candidate
  archive SHA-256: `645af8f56a70c4dd92aae22d3238d943111ac1a4a3c6a2a1bfa4b3b25524b2b5`. Signature,
  archive digest, commit identity, payload hashes, installed daemon hash, service health and Btrfs
  capability all verified.
- The previously failing shared-volume cases now pass: a second consumer cannot change the
  existing `zstd` policy by declaring `lzo`; Set and Recompress refuse while consumers are active,
  even when the request names a different non-running service. The shared data SHA-256 remained
  `e0a94f32…ef30fbe3` throughout.
- Podman shared-volume backup/restore, consumer recovery, stopped-volume recompression, purge and
  retry, catalog cleanup, and failed-create compensation passed on the same candidate.
- Cleanup left zero test containers, only Podman's default network, no managed test mount or
  service override, and a healthy guest with its original Btrfs UUID. The temporary account secret
  was removed, the VM was shut down, and both new QCOW overlays and their backing COW images passed
  `qemu-img check`. The VM used restricted user networking and no host disk or network setting was
  changed.

This closes the targeted Podman/Btrfs regression gate for the shared-volume and runtime-identity
fixes. It does not qualify the full V1, live registry access, Docker parity, or macOS.

## Single-node Compose and storage follow-up — 2026-11-20

- Compose lifecycle identity lookup now selects Docker's `{{.Id}}` or Podman's `{{.ID}}` explicitly.
  A regression uses fake runtime binaries to verify both templates and the subsequent full-ID/state
  check. This closes a Podman 5.x gap in identity-guarded stop, restart, rename and removal paths.
- Compose export now refuses one named volume being represented as both private and shared, and
  refuses consumers with conflicting Btrfs root, compression, UID/GID or APFS creation options.
  This avoids exporting a document whose next import would silently change workload storage.
- Managed storage roots now reject equal or nested paths both when loading persisted registry state
  and when registering a new root. The inferred external mount point is checked too, preventing a
  mount under an existing root (or over its managed-volume tree) from hiding that storage.
- User/group deletion UI now preserves a real HTTP failure after readback confirms the identity is
  gone, so a partial ACL-cleanup failure is visible. Lost transport responses still resolve through
  authoritative directory readback.
- Verification on this source: privileged helper library 103/103 and binary 142/142; targeted
  Docker/Podman runtime-template regression 1/1; nested-root regression 1/1; Compose/admin UI
  fixtures, Prettier, workspace formatting and `git diff --check` passed. All Cargo work used one
  logical CPU. No VM, disk or macOS test was run for these follow-up edits. At that point, a fresh
  signed-candidate Podman browser/Caddy run was still pending; it passed later on exact candidate
  `9b07edc`, as recorded at the top of this file. OpenVSCode was excluded from that priority pass.

## Single-node vertical follow-up — 2026-11-20

- Signed candidate `186ff53f0d41eb7eb88efa475a57d84c604db5d3` (archive SHA-256
  `8eed0fea5e3ce74a85ef6f67a1a8b1755360defbad8d3eb4b31bfef73a5fa483`) installed and passed the
  Podman browser flow on Debian 13: Compose catalog import, workload deployment, image/port update,
  live Nginx response through Caddy HTTPS, deletion and cleanup. Images were already cached; no
  external pull was used. The clone was shut down cleanly and its new overlay plus both backings
  passed `qemu-img check`. This candidate predates the source changes in this section.
- The broader browser script stopped before Compose because its separate app fixture did not render
  the expected “Embed” action. Its partial fixtures were removed. The dedicated Podman Compose gate
  passed after that failure; this does not count as a pass for the broader browser suite.
- Apps/catalog removal now checks stack references and deletes in one SQLite transaction, matching
  the transaction used to add/update stacks. Regression coverage proves installed or referenced
  entries remain, then become removable after the stack is removed.
- Backup restores for SFTP, SMB, S3 and removable media now authorize the destination, every
  intermediate directory created, and every file before staging or publication. Current-source
  tests passed: Apps 41, removable 23, S3 22 + 3 loopback, SFTP 29, SMB 12 (130 total).
- A root-owned systemd recovery oneshot now restores interrupted installer files before HomeKhelper
  units start. The boot path does not restart its own systemd dependency chain, defers safely while
  a live installer owns the lock, is idempotent, and fails closed on a corrupt journal. Recovery,
  packaging and release-package scripts passed. The exact-head Debian candidate later confirmed
  successful service execution while locked and after the lock was released.
- These Apps/backup changes and the recovery service were newer than signed `186ff53`; the exact-head
  `9b07edc` candidate and recovery evidence are recorded above.

## Single-node Podman/Compose hardening — 2026-11-19

- Compose **Restart** now restarts only workloads that were running before the action; stopped
  workloads remain stopped. A focused Podman-runtime UI fixture and the installed-stack lifecycle
  checks pass.
- App port edits now preflight and replace reverse-proxy routes with an ACL-checked compare-and-
  swap operation. Rollback is also conditional, so a concurrent administrator route edit is not
  overwritten. The reverse-proxy module tests cover create/update/delete, retries and stale state.
- Retrying a shared Btrfs volume copy rechecks that all Compose consumers are stopped before it
  can reuse a durable copy receipt. Backup restore preflight now checks ACLs for every intermediate
  directory it may create.
- Candidate/install VM artifacts now default to `/var/tmp` and honor `TMPDIR`, avoiding the small
  `/tmp` quota. Their packaging and harness checks pass.
- Verification on this working source: formatting/Prettier, documentation, packaging, strict
  workspace Clippy, all workspace unit/doc tests, browser/UI and accessibility checks, the 56-test
  acceptance harness, 4 WebSocket diagnostics, `cargo audit`, and the enforced optimized build
  budget passed. Work was pinned to one logical CPU. The release daemon measured 11.23 ms median
  startup (23.59 ms maximum), 19.3 MiB RSS and 180,774 compressed web-shell bytes. No real
  single-node VM acceptance was run against this exact uncommitted source; a fresh signed candidate
  and Debian Podman guest run remain the next verification step.

## Podman/Btrfs shared-volume and Compose identity fixes — 2026-11-19

- A signed candidate from commit `97a4e25` was installed in a disposable Debian 13/KVM clone with
  Podman 5.4.2 and `/var/lib` on a separate guest Btrfs QCOW. Install signature and payload hashes,
  daemon identity, systemd health, managed-volume setup, mount-loss refusal/recovery, and backup /
  restore checks passed. The targeted shared-volume checks exposed three real defects: a second
  consumer could silently change an existing volume from `zstd` to `lzo`; Set and Recompress could
  change a shared volume while two consumers were active if the request named a third nonexistent
  workload. Test file hashes stayed unchanged, and the temporary Btrfs property was restored.
- The helper now scans Docker and Podman mount inventories before changing or recompressing a shared
  volume, and fails closed if either inventory cannot be checked. Creating another consumer
  preserves an existing compression policy, accepts an identical declared policy, and rejects a
  mismatch in favor of the explicit compression operation.
- Compose now binds create/start/secondary-network/rollback actions to the exact full runtime ID.
  The logical service name remains the ACL resource; the privileged action executes against the
  checked runtime ID. A lost or malformed create response does not adopt an ID from a later name
  lookup and cannot trigger stop/remove of a homonymous container.
- Focused validation on the corrected source: privileged helper 141/141, Docker 14/14, Podman
  12/12; strict targeted Clippy; and Compose/elevation/runtime-capability UI fixtures passed.
  The corrected source still requires a fresh signed candidate and Debian Podman/Btrfs rerun; the
  candidate above deliberately predates these fixes. The test VM was shut down, temporary secrets
  removed, and guest overlays/backings passed `qemu-img check`; no host disk or network setting was
  changed.

## Single-node Podman/Btrfs final acceptance — 2026-11-19

- A disposable Debian guest verified `/var/lib` on a guest-only Btrfs QCOW while `/` remained
  ext4. Migration preserved all 2,378 entries, metadata, ACLs and xattrs; the mount survived reboot,
  service health remained good, and an actual managed-subvolume snapshot/restore/delete smoke passed.
  This exposed that Linux capability detection inspected `/` instead of HomeKhelper's managed
  state directory. The detector now inspects `/var/lib/homekhelper`; its focused unit tests,
  Clippy, formatting and diff checks pass. A fresh signed candidate from commit `073d1d78689e64e9766cb0398b2b484fd3d26d5f`
  was then installed in a clone with `/var/lib` on Btrfs. The API returned `status=ok`,
  `snapshot_fs=btrfs`, and `capabilities.snapshot_fs=true`; all 19 install artifacts and both
  services verified. The installed/running daemon SHA-256 was
  `ac7fdb1009b6e9821056d1154713faeab662502910259933b965f5ee4631749c`; candidate archive SHA-256:
  `a0f05dee075fe45408ab09dec3b3c34ef09e009cf9eb87e5847daf79fc86abfc`. Six QCOW files in the
  disposable backing chain passed `qemu-img check`; the guest shut down cleanly. The same exact
  candidate then passed the full Podman API/helper E2E using the already-cached immutable BusyBox
  image: private/shared volumes, two live shared consumers, backup/restore, compression,
  mount-loss refusal/recovery, purge and failed-create compensation. The run left no test workload,
  network, managed mount or loop image; the guest Btrfs UUID was unchanged. An initial image-pull
  attempt was refused by the intentionally restricted network; the passing run used cache-only
  mode, so live registry access remains unverified. No host disk or external network was used.
- Additional focused checks on current source pass: Docker module 13/13, SFTP module 29/29,
  platform module 5/5, Docker Hub catalog-to-Podman browser-side flow, Compose image recovery,
  formatting, strict targeted Clippy and shell syntax. Docker runtime discovery now requires an
  executable binary; SFTP recovery tests include a published version whose SQLite journal could
  not be deleted. The Podman VM harness now mounts an explicitly supplied guest Btrfs device
  without formatting or deleting it. The WIT systemd VM harness now honors `TMPDIR` and defaults
  to `/var/tmp` to avoid the host `/tmp` quota.

- Follow-up source hardening now protects Compose update/recreate and removal with the captured
  runtime ID plus the expected running/stopped state at the privileged boundary. A same-name
  replacement is refused before mutation. Shared Compose-volume restore now coordinates Docker and
  Podman consumers through a durable helper journal, verifies the consumer set before publication,
  and preserves the previous subvolume until every originally-running consumer is live again.
  Interrupted restart/finalization states can be listed and resumed under `backup.restore` and
  `storage.manage` ACL checks. The browser/API fixture, Docker/Podman adapters, backup module,
  backup-source crate and privileged helper suites passed on one core (9 + 32 + 12 + 11 + 135 tests).
- A fresh signed candidate from commit `14f454fc89091e1f9eeb515d5f0abbbdb3af9ecc` passed install,
  upgrade, tamper rejection, failed-upgrade rollback and interrupted-install recovery in a Debian
  13 clone. Its archive SHA-256 is
  `edea233b2dad59959a8866cf88b9a5149d1961a55e3080253d0f67b39bdc892e`; the installed/running
  daemon matched SHA-256
  `53f6d9c2451b783565599767a847c77900cb059f2fd9d97a10b5b37997adfcf1`.
- The exact candidate then passed the Podman API/helper E2E on a guest-only Btrfs QCOW: shared
  volume backup while two consumers were running, restore, both consumers restarted and read the
  restored data, then private-volume restore, compression/recompression with unchanged fixture
  hash, mount-loss refusal/recovery, idempotent exact-volume purge with sibling preservation, and
  failed-create compensation. The first run exposed that Podman requires `.ID` in its inspect
  template while Docker uses `.Id`; the runtime-specific template fix is included in this
  candidate. Test resources were removed, Btrfs was cleanly unmounted with its UUID unchanged,
  services remained healthy, and the VM was shut down. The guest used loopback-only SSH forwarding
  with restricted networking; no host disk or external network was used. The VM root was ext4, so
  this does not validate root SnapshotFS.

- Commit `69167af` binds Compose stack removal to each full runtime ID, rechecks identity and
  state after preflight, and sends the same ID through Docker/Podman plugins to the privileged
  helper. Helper lookups and stop/remove actions target the captured immutable ID.
- The signed Debian 13 candidate exposed two real single-node runtime issues. `RestrictSUIDSGID`
  prevented crun from starting rootful Podman containers, so it is not applied to the typed
  privileged helper. `ProtectSystem=strict` made the daemon's Btrfs restore staging path read-only,
  so the daemon may write within the managed container-root mount; the helper still grants exact
  temporary `rwX` ACLs only on the restore lease and revokes them before publication. The installer
  now accepts the exact root-owned `homekhelper:--x` traverse ACL on that root during upgrades.
- A fresh signed candidate from the resulting worktree was installed and upgrade/recovery checked
  in a disposable Debian 13 KVM guest. The complete Podman API/helper E2E then passed with a
  separate guest-only Btrfs QCOW: create/start/restart/stop, networks and Compose metadata, managed
  Btrfs subvolumes and compression, mount-loss refusal/recovery, backup, folder restore, rejected
  bad confirmation, direct restore to an existing private volume, restore finalization, content
  hashes, recompression, idempotent exact-volume purge with sibling preservation, and failed-create
  compensation. Cleanup left no test containers or managed test subvolumes; the guest was shut
  down and the Btrfs QCOW UUID was unchanged. The VM root was ext4, so this does not validate root
  SnapshotFS.
- Candidate archive SHA-256:
  `abc791a52dde61f80c4f1bfa4372ee924c98c9e355cf94a2ac73522d18f5b95e`. Signed candidate and
  acceptance evidence are retained under `/var/tmp/homekhelper-single-node-acceptance-20261119-evidence`.
  The stopped guest QCOWs remain under `/var/tmp/homekhelper-single-node-acceptance-20261119`;
  automated cleanup rejected their removal, so they were left untouched.
- Source validations passed on one CPU: privileged helper library 102/102 and binary 132/132,
  Docker plugin 11/11, Podman plugin 10/10, Compose preflight/installed-stack/web elevation UI
  checks, installer recovery, release packaging, formatting, syntax and `git diff --check`.
- This acceptance does not cover macOS, public router/DNS/firewall integration, or physical disks.
  No physical disk or external network was used.

## Single-node Podman/Compose removal identity — 2026-11-19

- Compose decommission plans now bind each Docker/Podman workload to its full 64-character
  runtime ID as well as its name and state. The post-preflight inventory is compared again, then
  the same captured ID is sent through the plugin and helper for stop/remove. The privileged
  helper rechecks presence by full ID and mutates that immutable instance, so a replacement using
  the same name cannot be stopped or removed by a stale plan.
- Supervised Linux workloads keep systemd start/stop actions pinned to the captured runtime ID.
  Existing exact name-based units are migrated; mismatched units fail closed. Runtime inventory
  output is bounded to 256 KiB and 30 seconds.
- Validation passed on one CPU: privileged helper library 102/102 and binary 132/132, Docker
  plugin 11/11, Podman plugin 10/10, Compose preflight and installed-stack UI checks, the broader
  web elevation UI harness, JavaScript syntax, formatting and `git diff --check`.
- The real Debian Podman/Btrfs acceptance has not yet been rerun against this change. Guarded
  Compose removal is deliberately unavailable on macOS until that platform has an equivalent
  immutable-ID implementation; macOS was not tested. Update/recreate CAS is covered by later
  source tests, but not by a fresh signed VM candidate in this historical acceptance.

## Single-node Compose shared volumes — 2026-11-19

- Docker and Podman Compose imports now recognize a named volume mounted by multiple services
  and assign it a stable stack scope. All consuming services resolve the same helper-managed path
  (`<storage-root>/.homekhelper-shared/<stack>/<volume>`), including Btrfs creation, compression,
  recompression, live mount validation, and backup snapshots.
- ACL resources use the stack/volume identity. Stack validation rejects conflicting storage
  policies and declarations outside the owning stack. Compose export/edit retains the identity.
- Stack decommission de-duplicates shared purge targets and requires separate typed confirmation.
  The API checks catalog references; the privileged helper independently serializes volume
  operations and refuses purge while either installed Docker or Podman reports the path mounted.
- Backup sources use `shared-volumes/<root>/<stack>/<volume>`. They are crash-consistent; graceful
  stop of a single service is rejected because sibling services may still write the same data.
- Validation passed on one CPU: locked/offline workspace `cargo check`; Apps tests (41), privileged
  shared-volume identity and backup-source contract tests, API purge authorization test, Node
  Compose editor/decommission tests, formatting and `git diff --check`. No VM or disk was used.
- Private app-volume restore is now wired from `backup.core` to the privileged Btrfs helper. It
  verifies the backup and staging tree, revalidates `storage.manage`, stops the workload, publishes
  with a durable rollback journal, and preserves the old volume until explicit finalization. A
  lost cleanup response can be retried by restore ID. Temporary daemon ACLs are removed before
  publication. The backup UI can choose between a new folder and an installed app's private volume;
  volume choices are joined against runtime inventory, registered roots, and exact Btrfs mounts.
  The destructive path shows its full target and requires the backend's exact confirmation phrase.
  Shared Compose restore now uses a durable cross-runtime consumer transaction and ACL-checked
  list/resume/finalize operations. It remains unverified against a live Btrfs guest; the source and
  failure-state tests pass. Shared Compose restore then passed in the fresh Podman/Btrfs guest
  acceptance above; Docker's shared-volume path remains unverified in a live guest, and
  Apple Container shared-volume restore is unsupported.
- Compose import now offers Docker/Podman only when the runtime exposes the full preview, deploy,
  update, rollback, network, and removal operation set. Without a complete runtime it explains the
  gap and disables import/preview.
- The restore path passed the backup module suite (30/30), targeted helper contract test, targeted
  daemon/helper/source/plugin `cargo check`, formatting, and `git diff --check`, all Rust checks
  and Clippy limited to one CPU. The privileged helper suite passed 128/128. The backup suite
  includes legacy schema-v1 backups without mode metadata and ACL revocation after staging. No
  live Btrfs restore or VM was used for this change. Focused Node UI tests passed for both restore
  destinations, runtime capability filtering, and installed Compose management.
- Live Debian Podman VM acceptance of shared mounts/purge, direct app-volume restore and shared
  volume restore with two running consumers now passes on commit `14f454f`. Docker shared-volume
  runtime acceptance remains outstanding; Apple Container shared-volume restore is unsupported.

## Single-node Podman/Btrfs backup acceptance — 2026-11-19

- A fresh signed candidate from the current worktree was signature-verified and installed in the
  disposable Debian 13 VM. Archive SHA-256:
  `fc701cebe350c36287b9c2a036028193b907a841486b2a3bd36550c742290bbe`. The installed and running
  daemon hash matched the candidate (`81205840739f43fd76d60b5e3a029361fa609677ac672f53e0eeebbbc2914084`).
  Installation, service-boundary checks, helper root rejection, and health checks passed.
- The real Podman API/helper test passed on a separate guest-only Btrfs disk. It covered managed
  subvolume creation, compression/recompression with unchanged file hashes, refusal while the
  Btrfs mount was absent, recovery after remount, graceful snapshot of a live supervised workload,
  backup and restore of its data, exact-volume purge, and sibling-volume preservation. Docker's
  runtime integration suite passed in the same run.
- The Chromium UI test passed Podman Compose import, deploy, invalid image-update rejection, valid
  image update, guided definition and port update, live Caddy route verification, stack lifecycle,
  and removal. ACL editing in the file browser passed as part of the browser scenario.
- These tests exposed and fixed four related defects: supervised containers were not stopped
  through systemd before a consistent snapshot; the default snapshot directory was outside its
  Btrfs filesystem; the daemon lacked traverse-only access to the private state path; and backup
  source validation assumed every storage root used the same snapshot directory name. The
  installer and helper now accept only the exact `homekhelper:--x` ACL on the private state
  directory; the daemon gains no list or file-read access there.
- Cleanup left no E2E containers or managed subvolumes, unmounted the guest-only Btrfs disk, and
  kept both services healthy. The VM root itself remains ext4, so root SnapshotFS activation was
  not tested. No host physical disk was used.
- Focused Rust tests passed (9 backup-source, 123 privileged-helper); Compose UI harnesses, all 56
  acceptance-harness cases, packaging checks, JavaScript/Python/shell syntax, formatting, and
  `git diff --check` passed. This is strong single-node Podman evidence, not a full Linux V1
  qualification.

## Single-node Linux hardening pass — 2026-11-19

- Account deletion now checks the last-admin rule, removes the account and revokes browser
  sessions, API tokens and elevation credentials in one SQLite transaction. The focused auth
  suite passes 32/32.
- The app-access quick action edits the matching ACL rule instead of conflicting with its
  deterministic ID; equal-priority deny is selected first, collisions are avoided and ACL read
  failure prevents opening the editor. Two focused Node UI checks and Prettier pass.
- Compose import rejects `container_name` rather than accepting a display-only value that the
  runtime would ignore. The Apps suite passes 41/41.
- Backup retention validates every candidate version manifest before deleting any version. A
  numeric directory without a valid manifest now blocks pruning; backup suite passes 27/27.
- Samba secret rotation deletes an old SecretStore value only after account apply and state commit,
  preserves it when shared, and reports pending cleanup without misreporting a committed rotation.
  Shares suite passes 21/21.
- Plugin payload verification rejects intermediate symlinks and hard links and copies into new
  inodes. `corec` suite passes 99/99.
- Installer recovery stages its rollback data under a non-recoverable temporary name and publishes
  the recovery journal only after the manifest is durable. Interrupted staging cleanup preserves
  operator files; recovery, packaging, shell syntax, and 56 acceptance-harness checks pass.
- Storage formatting now refuses a disk or partition with active sysfs holders (including mapper
  devices) and fails closed when device identity cannot be resolved. Btrfs volume migration now
  recompresses existing extents on the received staging subvolume when an explicit compression
  policy is chosen. The helper suite passes 125/125.
- This hardening pass has targeted source-level verification only; it has not yet been rebuilt into
  a fresh signed candidate or run through the full VM acceptance matrix.

## Single-node Podman follow-up — 2026-11-19

- Commit `07fbb3d` rejects a known Docker/Podman container-name collision before allocating any
  managed bind volume. The prior order could strand a new Btrfs subvolume next to an unrelated
  container with the same name; the privileged helper now checks the runtime first. Its focused
  test suite passes 120/120.
- A signed candidate built from `07fbb3d` (archive SHA-256
  `5111dc356dbc0917382eb28797625651d5177b519317d6599fe0b3c8f4394bca`) was verified and installed
  in the disposable Debian 13 VM. The installed and running daemon matched SHA-256
  `ac493840586f5e688f42bb21cd7cd6c8b46be541d45d8007ccd5c25c00a422f2`; installer artifact
  verification, service boundaries, root rejection by the privileged helper, and health checks
  passed. The VM root is ext4, so SnapshotFS remains unavailable in this development VM.
- On that exact candidate, the real Podman API/helper VM test passed create/start/restart/stop,
  network lifecycle, stack/catalog operations, malformed-ID rejection, and an uncached immutable
  image pull through `pull_image`:
  `docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec`.
- The same run used a separate 4 GiB guest-only Btrfs disk. Managed subvolume creation, zstd/lzo
  policy changes, recursive recompression, data checksum preservation, fail-closed start while the
  mount was absent, remount recovery, confirmed exact-volume purge with sibling preservation,
  idempotent purge, and collision cleanup all passed. The container list and managed subvolume
  tree were empty afterward; the pulled image remains cached by Podman. Both services remained
  healthy. Only QCOW copy-on-write overlays in
  `/dev/shm` received guest writes; the host backing images were left untouched.
- The VM harness now prints named stages and useful failed-volume diagnostics without exposing
  credentials or request payloads. `bash -n`, `cargo fmt --all -- --check`, `git diff --check`, and
  the privileged-helper tests passed.
- **Next single-node priority:** complete the Podman app/Compose GUI lifecycle and reconcile it
  with managed volumes, storage roots and backup/restore. OpenVSCode remains lower priority; it
  should not delay a dependable app install, edit, update, rollback and data-retention flow.

## Fresh signed-candidate Podman/Btrfs acceptance — 2026-11-19

- A fresh signed candidate from commit `687e9ba` was built, signature-verified, installed, and
  health-checked in a disposable Debian 13 VM. Archive SHA-256:
  `20350693ccfac6c0cd48f9e5ef235063965c39c3dc00d39cce0499d43e5b4dc6`. The installed and running
  daemon hash matched the candidate (`65770888db7c17905cdfe190fa20d41f87c5a2eaf2ae9fa52ffeb5b9a8054b1b`).
- The real API/helper Docker and Podman suites passed on that candidate. Podman covered immutable
  image pull, container lifecycle, networks, Compose catalog import and stack metadata, Btrfs
  subvolume creation, `zstd`/`lzo` compression changes, recompression with unchanged fixture
  SHA-256, refusal to start while the managed mount was absent, successful recovery after remount,
  exact-volume purge with sibling preservation, idempotent purge, and cleanup after a colliding
  container name. Docker and Podman consumed the same BusyBox image digest.
- The VM ran from copy-on-write QCOW overlays under `/dev/shm`, with a guest-only 4 GiB Btrfs disk.
  The source QCOWs and host physical disks were not written. The VM root is ext4, so root
  SnapshotFS activation was not tested.
- A real Chromium UI run against the same candidate passed Podman Compose import, deploy, invalid
  image-update rejection, valid image and port update, guided definition edit, live Caddy route
  verification, stack lifecycle controls, and removal. The test also verified ACL editing in the
  file browser. No test containers or managed volumes were left behind.
- The minimal VM image omitted both `nftables` and Aardvark DNS, which Netavark needs for rootful
  bridge networking and container name resolution. With both Debian runtime packages installed,
  the same candidate passed the complete API, Btrfs, and browser suites. The Podman and browser VM
  harnesses now check these dependencies explicitly; offline UI runs explain which package is
  missing instead of reaching a confusing runtime failure.
- This verifies the single-node Podman app/Compose path and its managed Btrfs volume behavior. It
  is not a full Linux release qualification; backup/restore and the remaining system management
  surfaces still need their own end-to-end acceptance.

## Additional single-node Linux fixes — 2026-11-19

- Compose reconciliation now lists only installed Docker/Podman runtimes, since Apple Container
  does not yet have a complete stack reconciliation adapter. ACL Quick access includes verified
  OIDC groups already present on local accounts, deduplicated and selectable as external-group
  subjects.
- Registered Btrfs roots now fail closed if their visible mount is replaced or if a nested mount
  appears below the managed container root. Removable-backup version listing and verification use
  bounded blocking workers, pin the checked destination, and refuse results if the removable
  mount identity changes during the scan.
- Cloudflare orphan recovery now reads bounded pagination metadata and searches up to eight pages
  before creating a record; the loopback test places the owned record after 100 unrelated records.
  Docker Hub search, tag listing and digest resolution now share a 30-second, 64-entry on-demand
  cache with no background polling.
- SecretStore reads now open a private regular file with `O_NOFOLLOW` and check permissions on the
  opened descriptor. Dangling secret symlinks are rejected for both read and delete.
- If a generation snapshot fails after the previous daemon was restarted, the activation journal
  is cleared only after the recovered daemon passes its health check. Builder response-cache hits
  no longer fail solely because disk headroom later became low; new builds still enforce capacity.
- Combined targeted Rust tests passed: 121 privileged-helper, 38 SecretStore, 22 removable-backup,
  17 Cloudflare and 8 Docker Hub tests. Strict Clippy passed for these packages and `corec`; the
  two recovery tests passed. Compose/admin UI tests, JavaScript syntax, Prettier, workspace Rust
  formatting and `git diff --check` passed. This tranche has not yet been rebuilt into a fresh
  signed candidate or run through the full VM matrix. Docker Hub live catalog-to-container
  deployment remains unverified.

## Focused Linux hardening — 2026-11-18

- The privileged helper now revalidates each HomeKhelper-managed bind mount against its live
  registered root before `Start` or `Restart`; unmanaged Docker volumes remain untouched. The
  helper test suite passes 108/108. A later Docker+Podman application-volume lifecycle run on the
  guest-only Btrfs QCOW passed; the VM's installed signed-candidate identity for that run was not
  recorded, so this is runtime evidence, not validation of a specific release artifact.
- SFTP staging creation is isolated from transfer/cleanup. A colliding `mkdir` now stops before
  upload or removal, and recovery cleanup requires the exact stage path. The SFTP suite passes
  25/25. A real OpenSSH SFTP VM run passed twice, including recovery after a lost rename response,
  and the follow-up verified the temporary account, files, daemon, and port were cleaned up.
- `corec builder-import-base` copies to a private staging directory, re-verifies signed payloads,
  publishes atomically without replacing a final generation, and recovers only recognized
  interrupted staging directories. Its recovery test passes 1/1; a production remote builder is
  still an operator deployment task.
- When a node authority provider is configured, central policy evaluation now rejects unavailable,
  expired, fenced, partial, or corrupt quorum state and rechecks after asynchronous identity
  enrichment. Core passes 31/31 and Nodes 81/81. This does not fence every app/plugin side effect;
  automatic crash failover remains disabled.
- External exposure transitions now persist intent before DNS/proxy/NAT/firewall mutation and can
  resume a failed disable after integration restart while rejecting unexpected provider state. The
  daemon exposure suite passes 23/23 using local fixtures; no public DNS, router, or firewall was
  changed.
- `homectl secret recovery-import` now preflights the same platform backend choice as the daemon
  before reading or writing recovery material. Vault-only import is refused when TPM credentials
  are selected, and TPM-wrapped import is refused when they are unavailable. The Secrets and CLI
  test suites pass; no physical TPM operation was run in this tranche.
- Compose stack Start/Stop/Restart now validates the full stack before mutation, observes dependency
  readiness in topological order, and stops in reverse order. The UI dependency/lifecycle harnesses
  and formatting checks pass. File ACL Properties now announce loading, empty, success, and denial
  states to assistive technology, with focused DOM/accessibility tests passing.
- Plugin command dispatch now revalidates the full operation, nested-resource, file, and host ACL
  plan after asynchronous preflight and immediately before invocation. The API/plugin/daemon suites
  pass 82/82, 27/27 plus integration, and 90/90. This narrows the authorization race but does not
  make plugin side effects atomic with the authority lease; crash failover remains disabled.
- OpenVSCode forwards only the already-validated public `Host` and `Origin` to its backend,
  continues to strip session credentials, and closes both WebSocket sides on ACL revocation. The
  real fixture verifies handshake, echo, invalid-origin rejection, and revocation close. The
  official browser VM scenario still needs a locally cached image to rerun on current source.
- The first application-volume Btrfs VM attempt stopped safely at preflight because the Debian
  guest lacked Podman and a cached Docker test image; it did not fetch an image or format a disk.
  In a later, separate run, after Docker, Podman, and the test image were available in the same
  disposable VM, `make container-btrfs-vm-e2e` passed for both runtimes. It exercised managed
  subvolumes, requested compression, live start/restart with persisted data, refusal when the
  Btrfs mount was absent, and exact-volume purge with sibling preservation. The guest root stayed
  on ext4 `/dev/vda1`; the dedicated 4 GiB QCOW on `/dev/vdb` is now Btrfs-formatted and was
  unmounted after cleanup. The VM test record does not identify which signed candidate was
  installed, so the run does not validate the current release artifact. No host physical disk was
  touched.
- Anchored node membership now updates a primary-signed membership revision and the local
  high-water record in the same SQLite transaction as peer enrollment, add, revoke, and removal.
  A persisted cluster/key anchor is administrator-provisioned; enrollment tests verify the accepted
  peer, replay nonce, signature, revision, and anchor digest together. This remains local anti-
  rollback only: restoring the entire SQLite database defeats the mark, so crash failover stays
  disabled.
- WASM component `can(resource, action)` now crosses the daemon/worker boundary through a private
  socket in `/run/homekhelper-wasm-auth`, rather than a `/tmp` socket hidden by separate
  `PrivateTmp` mounts. A dedicated group, narrow writable directory, socket/path metadata checks,
  bounded requests, and fail-closed policy errors protect the bridge.
- OpenVSCode rechecks `file.read` and `file.write` on live sessions every 30 seconds. A revoked or
  unavailable policy stops the isolated runtime and removes its staged workspace, closing an
  already-open editor WebSocket. Commit still rechecks ACL independently.
- Btrfs managed-volume copy now has a durable helper-owned receipt before publication. A retry can
  reconcile the staged or published subvolume and return its UUID after a lost response; the source
  is retained. Destination data is synced before the receipt is published. No real Btrfs volume was
  used for this validation.
- Compose catalog updates now authorize APFS volume allocation creation and resize with the same
  per-volume `storage.manage` check as other managed storage policies. Refused changes leave the
  prior catalog unchanged.
- Compose long-form `depends_on` now preserves and enforces `service_started`, `service_healthy`,
  and `service_completed_successfully`. A typed privileged Docker/Podman inspect returns only
  bounded state, health, and exit-code fields; health/completion waits have explicit deadlines and
  fail closed on malformed results, absent probes, unhealthy containers, or nonzero task exits.
  Apps 39/39, Docker 7/7, Podman 6/6, privileged helper 107/107, Compose UI, JavaScript syntax and
  targeted strict Clippy passed with one Cargo job pinned to one CPU.
- Nodes primary-secondary status now lists the four concrete blockers to crash failover. Nodes
  tests passed 79/79 and primary-secondary status tests 2/2. Crash failover remains disabled; this
  diagnostic does not add quorum or fencing.
- A Debian 13 disposable VM attached a dedicated scratch QCOW as `/dev/vdb`, distinct from its
  `/dev/vda1` root. `SnapshotFS` created, restored, and deleted a real Btrfs subvolume snapshot
  there. No host block device was formatted or mounted.
- The ephemeral Ed25519-signed candidate for commit `97d5e8c` passed the verified Debian installer
  VM gate: install, same-payload upgrade, tamper rejection, failed-upgrade rollback, and interrupted
  transaction recovery all restored a healthy daemon. The installer VM used ext4, so that gate does
  not provide SnapshotFS guarantees. The acceptance harness now stages its large archives under
  guest `/var/tmp`, because the guest `/tmp` tmpfs is only 988 MiB. The current pushed HEAD adds
  this test-harness-only adjustment after the signed candidate commit.
- The earlier `make check` and `make test` results remain evidence for their recorded source state,
  not for every byte of the current HEAD. The current pass covers the targeted checks above; the
  full candidate-wide release matrix, crash failover, and macOS validation remain unverified/off.

## Focused integration follow-up — 2026-11-17

- A persistent one-shot plugin-operation dispatcher now waits event-driven, enforces explicit
  per-operation opt-in, 8 KiB input / 64 jobs per user / one-year scheduling bounds, checks the
  enabled user, plugin and current ACL at execution, audits before side effects, refuses elevated
  operations, and times out after 120 seconds without retry. API and daemon tests pass (1 each for
  bounded/owner-scoped scheduling, audit fail-closed behavior, and execution/self-reschedule/ACL
  revocation/timeout).
- PCP renewal can now be enabled only after fresh administrator step-up and explicit, bounded
  per-exposure consent. The scheduled operation renews one confirmed mapping, rechecks the owner,
  provider scope, publication, lease and ACL, then schedules the next one-shot renewal. Failures are
  shown as `needs_attention`; consent status is owner-filtered. API/PCP/exposure suites pass: 75,
  11 and 14 tests respectively. These tests use loopback fixtures only; no real router was used.
- The component-model WASM SDK adds bounded logging and typed JSON state helpers. Its 23 tests pass
  with the `component-model` feature. The signed-generation integration now verifies that a
  modified WASM payload is rejected before install; the local generation API E2E passes.
- The Compose rollback path now restores compression if a provider reports failure after applying
  a volume-policy change and the workload is absent. The UI suite passes. The multi-provider backup
  Restore center now reports removable destinations offline and refreshes versions only after a
  manual scan following reconnection. Web/accessibility/UI checks pass.
- Native ARM64 attestation now refuses a dirty worktree and compares two offline builds of the same
  commit before signing. Its seven fixture tests pass. This x86_64 host has no Linux ARM64 Rust
  target/linker, so the real ARM64 and cross-host build is still unverified.
- OpenVSCode browser-E2E failures now flush diagnostics and include a bounded, redacted CDP request
  trace. Contract tests pass, but the production image/Caddy/guest browser flow remains unverified.
- The current signed Linux candidate matrix was not run: the workspace filesystem has 2.8 GiB free;
  the Caddy VM gate requires at least 16 GiB on disk and refuses tmpfs. No existing QCOW2 was
  changed. Crash failover remains disabled without durable quorum and fencing. macOS tests remain
  off for this pass.

## Focused completion follow-up — 2026-11-17

- Managed Docker/Podman volumes now accept optional numeric UID/GID ownership from Compose and
  the deployment editor. The privileged helper uses `O_DIRECTORY|O_NOFOLLOW` plus `fchown` on
  the opened inode, and only for a volume created by that request; retained-volume owner changes
  are denied, and no recursive ownership changes are performed. `cargo check` and focused tests
  passed: homectl 14, apps 36, privileged library 92, privileged binary 96; the Compose UI test
  passed.
- Remote node restart/shutdown now uses a short-lived signed one-use handoff with an explicit
  destination-local identity mapping. The destination maps the source subject UUID and current peer
  key to an enabled local account, checks its own node and host-power ACLs, atomically consumes the
  request before auditing and invoking `system.core`; no bearer credential is forwarded. API/Nodes
  tests passed 73 and 62, primary-secondary 2, and targeted strict Clippy passed. Crash failover
  remains disabled without durable quorum and fencing.
- PCP exposure plans show the last confirmed lease deadline and distinguish active,
  renewal-required, and unknown-expiry states. Scheduled renewal now uses bounded consent and the
  current-authorization scheduler described above; manual reconciliation remains available. The
  loopback tests do not verify a real router.
- The exact recent source changes were committed locally as `15da554`, `071515f`, `4178d3c`, and
  `f2a57b1`. The current-source full signed VM acceptance matrix has not been rerun; the most recent
  complete candidate record remains an earlier source state.

- A durable Linux generation-activation journal is now written before stopping the daemon. The
  systemd pre-start recovery command verifies signed generations, restores prior generation/state
  pointers, and restores the Btrfs snapshot when one was recorded. All 82 `corec` tests pass,
  including recovery of an interrupted pointer transition without Btrfs. The new SIGKILL+Btrfs VM
  scenario is prepared but was not run: no disposable VM was active and the harness requires 8 GiB
  free while the host had 7.7 GiB.
- Removable backup discovery now follows sysfs `slaves` through dm-crypt devices and accepts a
  mapped device only when every physical backing disk is removable. Mixed removable/fixed backing,
  loops, cycles, and overlarge graphs fail closed. The targeted removable, shares, nodes, DNS and
  privileged suites passed (13, 17, 60, 92 and 94 tests respectively).
- The managed files elevation issue/finalize/lock API now applies the central mutation ACL, CSRF,
  audit and account throttle consistently. An ACL-denial regression confirms a refused lock does
  not revoke the existing token. WebAuthn/passkey remains the configured second factor; required
  elevation fails closed without a verifier.
- A localhost integration test now exercises the trusted HTTPS-proxy boundary end to end: trusted
  versus direct peers, forwarded source identity, Secure/HttpOnly/SameSite cookies, HSTS, origin,
  session CSRF, forwarded-proto downgrade handling, and recovery throttling. API tests pass 72/72.
- Rust native ABI v4 now has an SDK trait and export macro for callback-scoped, pre-evaluated
  authorization decisions. Its integration test covers allow, deny, missing decisions, and bounded
  output. The WASM state SDK also rejects a host-reported length larger than the guest buffer before
  JSON slicing. Targeted plugin API, SDK and WASM suites pass: 25 + 1, 1 and 16 tests respectively.
  Strict targeted Clippy passes.
- The admin ACL editor now reconciles saved app/workspace rules after a lost response; Compose
  import exposes reverse-proxy configuration for existing services without a route; and backup
  restore now has a failure-then-retry UI regression. A combined browser test covers user/group
  creation, membership, role change, app visibility and file ACLs. Samba account UI retry tests also
  assert that passwords are never sent to the browser provider. Compose rollback now retains proxy
  compensation state before dispatch. `npm run check`, admin, Samba and Compose UI tests pass.
- Btrfs managed-volume migration now rolls back a newly published target when directory sync fails,
  deleting only that copied target while preserving the source and pre-existing destination parent.
  The privileged-helper suite passes 95 tests. Archive creation/extraction and files.host ACL tests
  pass 6/6 and 5/5; the roadmap was corrected because those features already existed.
- The three-node handover gate now models a partial commit refusal, delayed repair, ACL authority
  transfer and convergence. Its local contract suite passes 3/3. The QEMU multi-VM scenario is
  prepared but unrun; it does not claim crash failover, which still lacks durable quorum/fencing.
- The local Chromium OpenVSCode gateway smoke test confirms `/page`, iframe and worker WebSocket
  handshakes, and clean page closure. This is a protocol fixture, not the production Gitpod image,
  HomeKhelper authentication and Caddy HTTPS journey.
- Primary crash failover remains intentionally disabled. The coordinator now rejects transfer
  before contacting quorum/fencing adapters unless durable cluster activation is supported; there
  is still no concrete quorum/fencing provider. Graceful handover remains repairable but has a
  documented crash window.
- Current-source GitHub Actions could not validate the pushed revision: GitHub annotations say
  jobs were not started due to account billing/spending limits. This is an external blocker, not a
  passing CI run. Local checks for the affected code passed as noted above.
- The production Linux LUKS boot-unlock path now passes the full disposable TPM lifecycle:
  provision, reboot and mount, rotate to a new SecretStore key reference, reboot and mount again,
  revoke, then confirm the next boot leaves the mapper closed. The guest used fresh swtpm state and
  a loop device created inside Debian; it had no external network. The successful run removed its
  temporary VM. `make luks-boot-unlock-vm-e2e` now exposes this gate.
- User and group display names can be edited end to end while their stable usernames/group IDs
  remain unchanged. The API requires admin authorization and CSRF and records audit events. The
  auth/API suites (28 + 70 tests) and admin UI interaction test passed.
- SMB, removable, S3 and SFTP backup data operations now share a fail-fast per-provider gate so
  overlapping transfers, verification, restore, retention and staging recovery cannot race. The
  six backup crate suites passed with one Cargo job, including loopback S3 integration tests.
- Linux managed-volume creation now shares the storage-root registry lock with root removal and
  migration, preventing an in-flight create from leaving a subvolume beneath a renamed root. SMB
  account/share mutations use one async gate to prevent account-removal races. Regressions cover
  both serialized paths.
- Compose reconciliation now confirms catalog writes by read-back before deciding whether an
  operation needs compensation; route and external-exposure intents are included in final-state
  verification. Admin user/group rename flows also reconcile the server state after a lost PATCH
  response instead of reporting a committed change as failed.
- The Cloudflare HTTP adapter now tests that foreign ownership markers block PUT/DELETE at the real
  transport boundary. `corec registry-fetch` accepts an optional bounded private CA while retaining
  system roots and hostname checks; the builder service continues to require a root-owned CA.
- OpenVSCode failure diagnostics now include bounded, redacted helper/container state. Its focused
  HTTP proxy now streams requests/responses under a 64 MiB limit rather than buffering each body in
  memory per active request. The production browser-to-editor guest E2E remains unverified because
  no offline VM with the pinned OCI images and signed candidate is prepared.
- On the current Linux worktree, `make test` and `make check` pass with Cargo limited to one job
  and CPU work pinned to one logical core. This includes all workspace unit/doc tests, 53 acceptance
  harness tests, four nodes WebSocket diagnostic tests, strict workspace Clippy including the
  undocumented-unsafe lint, formatting, Prettier, docs, packaging, and UI checks. The full
  candidate-wide signed VM matrix has not been rerun on this source state.
- The synchronous nodes authority guard is wired into Linux daemon policy writes and primary
  snapshot replication. The `nodes.core` plugin exposes an online, unanimous graceful-handover
  protocol: all active members prepare the same membership/epoch/ACL state, the old primary
  durably demotes before propagation, and a persisted commit can be repaired after partial
  delivery. The in-process three-node test covers retry, stale state, ACL changes, partial delivery
  and repair. A prepare expires after its signed 600-second window; concurrent prepare/commit
  changes are guarded by transactional compare-and-swap. There remains a crash window if the old
  primary fails after its local commit but before any peer receives the certificate. This does not
  provide crash failover: `automatic_transfer` and `crash_failover_supported` remain false because
  there is no concrete persistent quorum/fencing provider. The new protocol has not yet had a
  multi-VM transport E2E. Cross-host reproducible
  builds and the Linux ARM64 signed-install gate remain unverified in this environment. macOS
  work/tests are intentionally off for this pass.
- The extended SecretStore recovery VM attempt could not pass its first TPM exchange: the disposable
  `swtpm` profile lacks the AES-128-CFB capability required by `systemd-creds --with-key=tpm2`, so
  recovery-key import/rotation could not be exercised there. Its gate now checks that TPM capability
  before installing or mutating the guest and refuses non-loopback SSH targets. No host TPM was
  used. OpenVSCode's
  local CDP WebSocket fixture passes and its offline preflight test now reports missing prerequisites
  before VM creation, but its production guest browser E2E remains unverified because the pinned
  offline image/candidate is unavailable.
- A previous single-core optimized daemon build and enforced performance budget pass: startup 24.45 ms
  median (33.04 ms maximum), 18.31 MiB RSS and 145,774 gzip shell bytes. This build started before
  the latest nodes coordinator edit, so a release rebuild is still needed after final integration.
- CI defaults now run the Linux target only. macOS and Windows jobs require explicit repository
  variables (`HOMEKHELPER_MACOS_CI=enabled`, `HOMEKHELPER_WINDOWS_CI=enabled`); their native
  validation remains paused. The workflow checks enforce these opt-ins.

## Focused Linux completion pass — 2026-11-17

- Compose import/export now preserves private TCP/UDP ports separately from explicitly published
  ports; a host port is required for publication. Docker and Podman volume mutations, plus catalog
  storage-policy changes, require the central `storage.manage` decision per app volume.
- Node discovery retries with bounded backoff and refreshes known signed advertisements before
  expiry without running a timer when no resources need refresh. The offline three-node gate now
  verifies a standalone Debian 13 base image and its package set before provisioning.
- Signed WASM package manifests can declare bounded, data-only UI contributions. The daemon
  validates and registers them only while the plugin is enabled; disabling or removing the plugin
  removes its UI contributions.
- SecretStore recovery can rebind a lost TPM wrapper from the separate recovery key without
  rewriting encrypted records. The test uses a fake TPM provider; real dual-wrapper TPM lifecycle
  coverage remains outstanding.
- Builder-client setup/removal now stages credentials and rolls back service/configuration changes
  on restart failure. Install recovery flushes its snapshot files and journal before replacing
  system files. Samba validation now rejects invalid account plans before passdb lookup or service
  mutation. ACL and unified-backup UI partial-failure cases are surfaced and recoverable.
- Verification on this worktree: complete offline workspace tests passed with one Cargo job pinned
  to one CPU; workspace strict Clippy, `cargo fmt --check`, `npm run check`, admin/Compose UI
  regressions, packaging checks, installer recovery, shell syntax, documentation checks, and
  `git diff --check` passed. The updated Btrfs orphan-cleanup and three-node offline gates were not
  run in VMs; a new signed candidate-wide acceptance run is still required.

## Focused follow-up verification — 2026-11-16

- The removable-media backup workspace now has a dedicated plan editor, enable/disable and
  removal controls, manual runs, version listing, integrity verification, and restore into a new
  managed destination. Inputs use storage mount IDs and relative paths only; the UI never mounts
  or formats a device. `npm run check` passes, including the new removable-backup UI regression.
- Group membership changes now wait for all writes to settle. If only some writes succeed, the UI
  reloads authoritative membership and reopens the editor with persisted selections and an
  accessible retry message. The admin interaction regression covers a slow success alongside a
  failed write.
- Btrfs backup snapshots left behind by a crash before lease publication can now be inventoried
  without exposing host paths, then explicitly cleaned by root ID and UUID after 24 hours. The
  helper revalidates the real read-only Btrfs subvolume and rejects nested subvolumes; inventory is
  bounded to 4,096 entries. Storage and privileged-helper suites pass (13 + 80 + 75 tests), and
  strict targeted Clippy passes with one Cargo job on one pinned core. A disposable-Btrfs mutation
  test for this recovery path remains outstanding.
- Remote-builder setup now rolls back only resources created by the failed setup attempt and does
  not leave a partially enabled service. Bash syntax and packaging assertions pass. Clean-host
  builder deployment and cross-host reproducible-build tests remain outstanding.
- The full web check, packaging check, `cargo fmt --check`, and `git diff --check` pass. This is
  source-level evidence only: no new signed candidate/VM matrix or native macOS run was performed;
  no host disk or public network was touched.

## Focused follow-up verification — 2026-11-11

- After the focused fixes below, `make check` and `make test` both pass on the Linux worktree.
  Checks use one Cargo job and one pinned logical CPU. Formatting, Prettier, all 50 Markdown files,
  packaging/recovery checks, strict workspace Clippy, UI/admin interactions, workspace unit/doc
  tests, the acceptance harness, and node WebSocket diagnostics pass.
- Disposable Debian 13 guests verified the OpenVSCode isolated runtime lifecycle with both Docker
  and Podman. Podman was checked against the exact internal network, no published host port, a
  writable workspace, `CapEff=0`, and `NoNewPrivs=1`. The Docker lifecycle passed before those last
  two effective-process checks were added; those specific checks have not been rerun with Docker.
- The real `backup.smb` CIFS verify/restore guest test passes: byte-for-byte/SHA-256 restoration,
  exact `bytes_restored`, refusal to overwrite, rejection of a tampered version, no residual
  staging, and retention. Its error trap now preserves failing exit codes and its tamper operation
  runs through the CIFS mount to avoid stale client cache.
- Signed Debian installation, tamper rejection, and health-gated rollback passed in a disposable
  guest. The interrupted-install recovery helper was then updated and validated against that same
  guest: recovery restored all 13 inventoried artifacts, restarted both services, waited for the
  daemon health endpoint, and removed the pending journal. Host regression tests cover delayed
  health readiness and pending-journal-first diagnostics. The updated helper has not yet been
  repackaged into a fresh signed release candidate.
- The systemd socket-activated WASM component worker passed a full daemon-to-worker VM E2E through
  the API: valid invocation, oversized payload rejection, unknown capability and excessive-memory
  rejection, then a successful invocation after those refusals. Installer boundaries and helper
  root-peer rejection also passed.
- All disposable guests/QCOW2 files were removed. No host block device, disk format, host firewall,
  or public listener was tested. Native macOS tests remain off. This evidence does not include a
  production signing-key ceremony or public Internet ingress validation.

## Latest host validation — 2026-11-11

- After the latest follow-up changes, `make check` passed: Rust/Prettier formatting, all 50 Markdown
  documents, packaging/recovery/candidate checks, strict workspace Clippy including explicit
  unsafe-block documentation lint, and all web/admin interaction checks. `make test` passed all
  **870** Rust unit/doc tests, the acceptance harness (**6/6**) and node WebSocket diagnostic tests
  (**4/4**). A fresh daemon build and isolated real-daemon API E2E also passed authentication,
  CSRF/WebSocket, ACL-checked file transfer, plugin operations, audit, and recovery scenarios.
- A fresh source-worktree candidate was built with the optional WASM component worker and verified
  against the exact executable bytes inside its signed archive. The signed archive SHA-256 is
  `0efab37dd4f8cfb6fbefdd31ed7c37aba8b65e95553d0065012ba5c8acfe60f4`; manifest SHA-256 is
  `6031aeda074a16373f8005b152ca4cb66eacb4db2fb1d6d1b4440fd939055f86`; signature SHA-256 is
  `bc6d2354fa36c610e005d9d8c67ffb5f7212926cc6f49dcb9c5ff464c364266f`. The candidate builder now
  creates the release daemon from a clean target and verifies archive-member digests without
  needing the Cargo target directory. Its ephemeral key is for this acceptance artifact only; the
  full VM matrix has not yet been rerun on this candidate.
- The Debian installer now writes a root-owned SHA-256 inventory for its binaries and units as part
  of the rollback transaction; read-only diagnostics verify those installed bytes and modes, and
  interrupted recovery restores the previous inventory. The signed-install wrapper rejects
  non-regular inputs and bounds staged archive/manifest/signature sizes before verification. The
  complete host `make packaging-check` passes, including recovery, diagnostics, bounded-input,
  deterministic source-free packaging, and signed-candidate checks. This new inventory/input-limit
  path has not yet been exercised in a fresh VM, and no production release key/tag was used.
- The privileged container helper now bounds Docker/Podman and OpenVSCode child-process waits,
  kills and reaps timed-out clients, and reports an operation-specific timeout. Its binary suite
  passes **54/54**, including a stuck-child regression. The SFTP backup workspace now renders an
  accessible loading state before awaiting its API response; a deferred-response UI regression
  passes; the browser-VM SFTP workspace test has since passed after fixing the guest temporary package directory.
- Follow-up hardening added strict DNS-label bounds to external exposure hostnames, a shared
  installer/recovery `flock` preventing concurrent Debian install/recovery transactions, and a
  daemon-to-component-worker Unix-socket client with bounded IPC frames. The DNS module's six tests,
  installer recovery test, and WASM runtime's 23 tests pass; formatting/shell syntax and scoped diff
  checks pass. The Wasmi adapter now rejects modules above 4 MiB and memory limits above 256 MiB.
- Apps UI route creation now preflights the chosen Caddy/Traefik provider and published TCP port,
  then compensates ambiguous route-upsert responses. The Caddy, Traefik and UDP-only browser
  scenarios pass in `npm run check`.
- The ACL editor now exposes network-login, network-node, network-tag and generic context subjects;
  the admin UI interaction test confirms each payload. SMB provider tests now inject a Samba
  `testparm` validation failure and verify all provider files/services remain untouched.
- The external-TLS exposure saga now includes the configured firewall provider after DNS/proxy and
  optional NAT, with compensation on partial failure; VPN-only routes still bypass firewall setup.
  The daemon exposure suite passes **10/10**. App-volume backups gained opt-in graceful container
  quiescing while the existing prefix remains crash-consistent; backup-source **7/7**, storage
  **12/12**, privileged helper **75/75**, and helper binary **52/52** pass. This coordinates one
  container and cannot guarantee app-level transaction consistency.
- The real Wasmtime worker now has a process-level socket-activation-contract test (1/1), and the
  build worker recovers/cleans interrupted per-job staging (12/12 tests). `homectl` requires explicit
  confirmation before exporting every decryptable secret (13/13 tests). The three-node WebSocket
  harness now emits bounded, cookie-redacted stage diagnostics (4/4 tests).
- A fresh disposable Debian VM passed install, service-boundary, privileged-helper root-rejection,
  firewall-helper and browser-based app deployment/image-edit flows. The later live Caddy route
  probe itself succeeded, but the runner exited nonzero during cleanup: it had deleted the
  authenticated cookie jar before removing/reapplying the temporary route, producing an expected
  401 from an unauthenticated cleanup request. The cookie is now retained through those calls, and
  a harness regression plus `bash -n` pass. The full VM runner has not yet been repeated after this
  fix, while focused Podman and isolated OpenVSCode runtime VM checks have since passed. The failed guest used a QCOW2
  under `/dev/shm`; no host disk or host firewall was used. macOS tests remain off.
- On the current Linux worktree, `cargo build --workspace --locked --offline -j1` and
  `cargo test --workspace --offline --locked -j1` passed. The new bounded native SDK JSON helpers
  and node/WebSocket regressions are included. After Clippy found a complex tuple in the OpenVPN
  DNS test fixture, that fixture now uses a named type; its 7 tests pass and full strict workspace
  Clippy (`--all-targets -- -D warnings`) passes. Cargo used one job and host CPU work was pinned to
  one logical core.
- The opt-in Wasmtime component worker now passes all 12 feature-gated tests offline. Its socket
  handler test sends a valid component request and verifies returned JSON. This exercises the
  handler through an in-memory stream; systemd socket activation and the full daemon-to-worker
  process path are not covered. The former `addr2line 0.26.1` cache blocker is stale.
- `cargo fmt --all -- --check`, `npm run check`, the documentation checker (50 Markdown files),
  shell syntax and `git diff --check` pass. No production signing key was used.
- A fresh Debian 13 disposable VM installed the freshly built workspace binaries: both systemd
  services started, health passed, systemd boundaries and root-peer rejection passed, and the
  firewall helper E2E passed. Chromium then passed the external-exposure unavailable-provider
  check and its simulated apply/rollback. The browser run stopped at a management-workspace
  assertion for the special SFTP renderer; the test now reports the module, title, visible DOM and
  container details, but that diagnostic revision has not yet been rerun. Docker/Caddy/Podman and
  OpenVSCode integration therefore remain unverified against this source. The guest used an ext4
  root with the explicit test override; no host block device, disk format, route or firewall was
  changed. macOS tests remain off.

## Latest end-to-end acceptance run — 2026-11-02

- The latest full 34-step Linux V0 acceptance matrix passed: 34 passed, 0 failed. Record:
  `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.yPMLwZkG`.
- Candidate archive SHA-256: `764cf67a49ca0a72d6907b043d1267b0f1247098b47a9515ff9f57a3c78f143a`;
  detached signature SHA-256: `b7c5cfb1c40a3411412ddaaafc95920357b4a1412cacdb08f9c5719a3d5f52be`.
  Its signed manifest, archive digest and installed executable hashes were verified after each
  gate and at completion. The artifact was built from the current dirty worktree based on
  `88bc88a28d62987d331cce5f8fc36f4ebd482925`, with an ephemeral acceptance key; it is not a
  production release artifact or production signing ceremony.
- The embedded release preflight measured 48.39 ms median startup (81.46 ms maximum), 15.72 MiB
  RSS, and 90,407 gzip bytes for the web shell. The matrix covered install/recovery, buildd,
  API/ACL/secrets, Samba/NFS/WebDAV, browser UI, passkeys and real Keycloak/Kanidm/HomeKhelper
  OIDC, guest-only Btrfs/LUKS/storage formatting, generation activation/rollback, Docker/Podman
  and Btrfs volumes, local/SFTP/SMB/S3 backups, WireGuard, OpenVPN, Headscale/Tailscale, DNS,
  Caddy HTTPS, and three-node mesh/primary-secondary routing. The final three-node gate also
  exercised the cross-node HTTP app proxy with source and destination ACL denial/allow checks,
  application request forwarding and session-cookie isolation.
- The main VM root is ext4, so the installer warned that SnapshotFS guarantees were unavailable
  there. Btrfs used only the explicitly attached `/dev/vdb` QCOW2 guest disk; formatting and LUKS
  checks used loop images inside that guest. No host physical disk or host network/firewall
  configuration was modified. Host CPU work and QEMU guests were pinned to one logical CPU with
  `nice`; Cargo used one job and guests used one vCPU.
- After this signed candidate, same-origin browser and local proxy tests were added for WebSocket
  upgrades, origin rejection, protocol negotiation and frame forwarding. They pass in the latest
  workspace suite, but the signed 34-step three-node artifact above does not contain or exercise
  this follow-up WebSocket path.
- This is strong Linux development-candidate evidence, not proof of a clean production release,
  production signing, native macOS behavior, public Internet ingress or complete general-purpose
  multi-host forwarding/load balancing. Production trust-root management remains outstanding.

## Latest host release preflight — 2026-11-02

- Fresh `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed after the
  WebSocket proxy and security tests were added. Formatting/Prettier, docs, packaging, reproducible
  archive checks, strict workspace Clippy, every workspace unit/doc test, UI and accessibility
  harnesses, acceptance harness, `cargo audit`, optimized daemon build and performance budget all
  passed. Measurements: 36.34 ms median startup (42.66 ms maximum), 16.1 MiB RSS and 90,407 gzip
  bytes. All CPU-bound commands were pinned to one logical CPU. `HOMEKHELPER_RUN_BTRFS_INTEGRATION`
  was unset; no VM, block device or physical disk test ran. The signed three-node matrix still
  needs a WebSocket hop test and does not cover this follow-up code.

- After explicit storage-mount recovery was added, `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed formatting, Prettier, docs, packaging/reproducible-archive checks, strict workspace Clippy, all workspace unit/doc tests, UI interaction/accessibility checks, acceptance-harness tests, `cargo audit`, optimized daemon build and enforced performance budgets. Measurements: 26.41 ms median startup (43.94 ms maximum), 15.73 MiB RSS and 90,407 compressed web-shell bytes. CPU-bound work was pinned to one logical CPU with one Cargo job. The ext4 mount recovery E2E passed separately in the disposable Debian guest; no host disk was touched.

- After LUKS recovery-key replacement was added, `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed: format/Prettier, docs, packaging and reproducible archive checks, strict workspace Clippy, all unit/doc tests, acceptance-harness tests, `cargo audit`, optimized daemon build and enforced resource budgets. Measurements: 22.78 ms median startup (26.72 ms maximum), 15.73 MiB RSS and 88,043 compressed web-shell bytes. Every CPU-bound step used one logical core. The LUKS replacement guest E2E also passed separately using a fresh sparse image/loop device inside the disposable Debian VM; no host disk was touched.

- The preflight runs both UI operation and accessibility harnesses through `make check`. A fresh `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed after adding the three-node partition/reconnect regression: formatting, UI checks, docs, packaging, strict workspace Clippy, all workspace tests/doc tests, acceptance harness, `cargo audit`, optimized daemon build and performance budget. Measurements: 22.81 ms median startup (43.24 ms maximum), 15.73 MiB RSS and 88,043 compressed web-shell bytes. Every CPU-bound step used one logical core. This preflight does not rerun native macOS, browser VM or physical disk integration tests.

- A fresh `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed after
  individual app removal was added to the stack UI: formatting, Prettier, docs, packaging and
  reproducible archive checks, strict workspace Clippy, all workspace unit/doc tests, acceptance
  harness, `cargo audit`, optimized daemon build and enforced performance budgets. Measurements:
  34.93 ms median startup (40.31 ms maximum), 15.34 MiB RSS and 88,043 compressed web-shell bytes.
  A separate `npm run check` passed the web interaction and accessibility checks after the final
  UI adjustment. The new single-workload removal flow still lacks a live Docker/Podman browser E2E;
  this host preflight did not rerun the full VM matrix or native macOS tests.
- A fresh full `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed
  after LUKS recovery-key removal was connected, hardened and verified in the disposable Debian
  guest. Formatting/Prettier, docs, packaging, strict workspace Clippy, all workspace unit/doc
  tests, acceptance-harness tests, `cargo audit`, optimized daemon build and performance budgets
  passed. Measured 26.48 ms median startup across three samples (55.16 ms maximum), 15.93 MiB RSS
  and 86,721 compressed web-shell bytes. Every CPU-bound step was pinned to one logical CPU with
  one Cargo job. This preflight did not rerun the full signed VM matrix, native macOS tests, or
  public-network tests; it did not format or modify any host block device.
- A fresh `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed after the
  AppleRAID inventory, signed plugin-removal E2E, and isolated SFTP E2E updates. It covered format,
  Prettier, documentation, packaging/reproducible-archive checks, strict workspace Clippy, all
  workspace tests, acceptance-harness tests, `cargo audit`, optimized daemon build, and enforced
  performance budgets. Results: 24.67 ms median startup (42.85 ms maximum), 15.61 MiB RSS, and
  86,721 gzip bytes for the web shell. All CPU-bound work was pinned to one logical CPU and Cargo
  used one build job. This host preflight did not run disk, VM, macOS-native, or public-network
  integration tests and does not replace the signed 34-step Linux candidate matrix above.

The independent-path release reproducibility check also passed offline: two fresh source archives
built `homekhelperd` and `corec` in separate temporary directories, and both binary pairs were
byte-identical. The check removed its temporary sources and targets and was pinned to the same
single logical CPU.

A follow-up full `make release-preflight` passed after the signed SFTP restore and ACL-denial
cleanup changes. It completed formatting/Prettier, docs, package/archive checks, strict workspace
Clippy, all workspace and doc tests, acceptance-harness tests, `cargo audit`, optimized daemon build
and the enforced performance budget. Results: 28.85 ms median startup (40.77 ms maximum), 15.73
MiB RSS and 86,721 gzip bytes for the web shell. Work was pinned with `nice` to one logical CPU and
Cargo used one job. The opt-in Btrfs integration was disabled; this preflight did not format disks
or launch VM/macOS/public-network tests.


Status vocabulary: **DONE** means the scoped path and its tests are verified; **IMPLEMENTED_UNVERIFIED** means code exists but evidence is incomplete; **PARTIAL** means foundations exist while a required vertical path is missing; **NOT_STARTED** means no implementation is present.

## Historical full acceptance matrix snapshot — 2026-11-02

The table below records the scope and evidence of the 2026-11-02 acceptance run. It is not the
current project status: later entries above it and the current-scope summary at the top supersede
its release-signing, multi-node, macOS, builder, and candidate requirements. Acceptance signatures
refer to temporary test artifacts from that run, not the current release trust model.

- The current isolated API E2E passed against the debug daemon: local bootstrap/login, browser CSRF and same-origin WebSocket checks, browser/bearer isolation, chunked ACL-checked file transfer, plugin operations, ACL deny precedence, backup interruption recovery, audit/throttling, and TLS security headers. The test now also confirms firewall mutation is denied without an elevation token, then performs password step-up and verifies that the disabled loopback firewall provider fails closed. It uses a temporary state directory and loopback only; it does not invoke the privileged helper, alter firewall rules, or access physical storage.
- Current workspace tests and strict all-target Clippy pass with Cargo limited to one job and host CPU work pinned to logical CPU 2. The tests include signed node revision quarantine, SFTP staging ownership recovery, bounded Office previews, DNS/proxy failure compensation, storage-mount startup reconciliation, interrupted systemd credential recovery, and all other workspace unit/doc tests. The first pass caught and fixed a missing node-conflict key, a stale fixture, and a recovery fixture that did not account for shared SecretStore roots. This source has not yet been rebuilt into a fresh signed VM candidate.
- Current Web checks pass Prettier, syntax, elevation/stack rollback, admin UI interactions, accessibility/keyboard and Docker Hub UI contracts. A stale route-removal fixture exposed and helped fix an actual `exposures` reference bug; route removal now fetches visible external exposure intents before its rollback plan. The external Compose editor tests now cover explicit public DNS address and private proxy bind input.
- Release-attestation and interrupted-install recovery shell tests pass with temporary key/root material only. Trust-key import requires an independently checked SHA-256 fingerprint; no project private signing key was created. Packaging checks pass after enabling the host device namespace only for the typed privileged helper, required for its reviewed device and mount operations.

| Area | Status | Evidence / limits |
| --- | --- | --- |
| Core daemon, API, SQLite state, events and lightweight runtime | DONE for tested Linux paths | The latest dirty-worktree `make release-preflight` passed inside the 2026-11-02 full 34-step signed acceptance run: 24.31 ms median startup (38.81 ms max), 15.50 MiB RSS and 86,721 gzip bytes. All 34 gates consumed one signed candidate and passed. The candidate used an ephemeral acceptance key and is not a production release. |
| Local identity, sessions, ACL, OIDC clients, passkeys and local recovery | DONE for tested Linux paths | Acceptance steps 3–15 passed, including real disposable-VM Keycloak/Kanidm and HomeKhelper OIDC-provider scenarios. A later HTTPS Chromium E2E also passed one-time local-code recovery and sign-in with the replacement password. |
| Secrets, shares, VPN, DNS, proxy and container integrations | DONE for tested Linux paths only | Fresh acceptance steps 8–10 and 20–34 passed on one signed candidate, including Docker/Podman, local/SFTP/SMB/S3 backups, WireGuard, OpenVPN bounded shutdown, Tailnet/Headscale, dnsmasq, Unbound, Caddy HTTPS/CSRF/HSTS, and three-node topology. Provider scope and failure modes remain limited; external/public ingress is not covered. |
| Btrfs, storage formatting and container-volume integration | DONE for tested disposable guests | Acceptance steps 16–18 passed using explicitly attached guest-only storage. No host disk was tested or modified. |
| USB device inventory | IMPLEMENTED_UNVERIFIED | Linux inventory remains on-demand through sysfs. macOS now has an on-demand `system_profiler` USB inventory with a 15-second timeout, 4 MiB output cap, bounded recursion/device counts, and no serial-number exposure. Parser and limit tests pass on Linux; native macOS execution remains unverified because the test Mac SSH endpoint refused the connection. |
| Network interface inventory | IMPLEMENTED_UNVERIFIED | `network.core` now supports on-demand macOS inventory via fixed `/sbin/ifconfig -a`, with a 3-second timeout, 1 MiB output cap, interface-name/MTU/MAC validation, and no network mutations. Linux tests pass (3/3); strict Apple-target Clippy passes using host SQLite pkg-config metadata. Native macOS command execution remains unverified. |
| On-demand monitoring | IMPLEMENTED_UNVERIFIED | `monitoring.core` now reads macOS load, uptime, total memory, and a conservative available-memory estimate from fixed `sysctl` and `vm_stat` calls, each bounded to 3 seconds and 64 KiB. Four fixture tests and strict Linux/Apple-target Clippy pass. Native macOS command output and runtime behavior remain unverified. |
| SFTP backup provider | IMPLEMENTED_UNVERIFIED | Uses pinned OpenSSH host keys and SecretStore-backed SSH credentials, short-lived workers, bounded output/transfers, private source snapshots, symlink/root-escape refusal and immutable staging-plus-rename publication. Each version carries an Ed25519-signed manifest; signature verification is separate from payload verification. Restore checks the local trust pin, manifest identity/signature, every downloaded file hash, destination and per-file `file.write` ACLs, then atomically publishes without overwriting. Durable local ownership journals now bind each interrupted remote stage to its exact version UUID, endpoint, credential reference and bounded entry inventory; restart reconciliation verifies host identity and signed publication before removing only that recorded stage. Corrupt journals fail closed. A new recovery regression simulates successful remote publication followed by SQLite journal-delete failure; restart verifies the signed version and clears the journal without duplicate upload. Focused SFTP tests pass 29/29, and the real Debian OpenSSH VM E2E for upload/restore/ACL/tamper/failure passes. Still unverified: native macOS execution and real process-kill/rename-response-loss recovery against the live SFTP server. No physical disk was touched; host CPU-bound work used one logical core. |
| UI acceptance | DONE for the existing browser scenarios | Acceptance step 11 passed. This does not establish full accessibility, mobile, or every admin workflow. |
| Linux three-node topology | DONE for isolated topology scenario | Acceptance step 34 passed on the same signed candidate as the rest of the matrix. It exercised three Debian VMs, transitive signed endpoint discovery (C → A → B), measured-latency failover, mesh/primary-secondary ACL behavior, private DNS/proxy intent and Btrfs-volume isolation. The test assertion was corrected to count only newly imported advertisements while checking both resulting routes separately. Fresh Debian boot's unattended-upgrades race is handled with a bounded dpkg-lock wait. |
| Compose stack editing and lifecycle | PARTIAL — Debian single-node Docker and Podman browser paths exercised | Signed-candidate daemon `98ba616` passed Chromium browser deployment, invalid-image rejection, image/port edits, live Caddy routing, and cleanup with both Docker and Podman in the Debian 13 Btrfs VM. Separate signed-candidate Podman/Btrfs API/helper coverage passed private/shared backup and restore, compression, mount-loss refusal/recovery, purge and compensation. Current source also prevents assigning one workload to multiple Compose stacks (Apps tests 58/58). The backup-parent traversal ACL fix was exercised with a separately rebuilt helper in that VM. A later signed candidate `44aa6a7` passed Debian installer/upgrade/recovery, a Chromium UI gate, and the authenticated plugin-buildd-generation path; this supersedes the earlier statement that current source still needed a signed installer run. The detailed Docker/Podman Compose browser and managed-volume/proxy scenario remains evidenced on `98ba616`, not yet on `44aa6a7`. OpenVSCode remains lower priority.
| Docker Hub app discovery | IMPLEMENTED_UNVERIFIED | Optional `docker-hub.store` appears when Docker or Podman is enabled and available. A Podman-only host resolves immutable SHA-256 image digests and selects Podman without installing Docker; with no runtime, catalog addition is blocked. The real HTTP client is exercised against a local loopback fixture for search, tags, token and digest resolution. A fake-DOM browser/API harness executes search → digest resolution → ACL preflight → catalog save → Podman workload preflight → pull/create/launcher/start, and proves ACL denial stops mutation. Production requests remain fixed HTTPS with no redirects; live Docker Hub access and browser-driven deployment against the live daemon remain unverified.
| Native plugin ABI boundary | DONE for the published C ABI v1 contract | Added the public C/C++ header with exact `repr(C)` v1 structures, callback types, export declarations, pointer-lifetime rules and size bounds, plus a reusable echo plugin example. The real loader integration test compiles that example against the header, verifies the trusted digest, runs lifecycle callbacks and invokes a bounded request/response operation. Linux loader tests pass (4/4), the header passes a C++17 syntax check, and the fixture selects macOS `-dynamiclib` output for native CI. Native macOS execution remains unverified. |
| Signed external plugin dependency lifecycle | PARTIAL | Dependency resolution and daemon lifecycle are verified, including recovery of a dependency-disabled persisted state. `corec registry-publish` creates signed expiring snapshots and `registry-fetch` verifies/fetches SemVer packages; `registry-fetch-closure` resolves and verifies a complete dependency tree from one signed snapshot, with conflict, cycle, ambiguity, package-count, aggregate-size and atomic-publication checks. Its loopback integration test passes in the current full workspace suite. The web UI submits an admin-authorized plugin/version request to an operator-configured HTTPS builder with a locally pinned Ed25519 key/optional private CA. The daemon verifies request binding, target, manifest ID, digest and signature before staging. UUID-scoped worker receipts live in a separate root-owned results directory and survive daemon restart; browser status recovery uses the persisted job ID. Pending installs refresh automatically with bounded retry delay only while server settings are open, and stop polling on completion, failure or dialog close. A disposable Debian VM E2E passed signed install-only generation, altered-payload rejection, symlink-safe receipts and browser install/update/remove against a loopback fixture builder. Install, removal and generation activation are serialized. The public C ABI v1 header and loader fixture are tested. Native SDK now includes typed JSON helpers bounded to 1 MiB; plugin API/runtime tests and strict Clippy pass. The WIT component worker has 12 focused feature tests plus a real worker-process Unix-socket test that simulates systemd `LISTEN_PID`/`LISTEN_FDS`. A later recorded Debian VM E2E verified actual systemd socket activation and daemon-to-worker execution, including valid invocation, oversized-payload rejection, unknown-capability and excessive-memory rejection, then a successful invocation. That proves the path on the tested candidate; it was not separately repeated on signed candidate `44aa6a7`. WIT aliases for primitive, enum and list types feed generated Rust bindings and JSON Schema; bounded nested closed records (four object levels, 64 properties per object and 256 total fields) now also feed the generated form renderer. `corec wit-rust --ui-input` checks the schema/UI contract, backed by WIT, Rust, JSON Schema and Node UI fixtures. Production remote-builder deployment remains unconfigured: no independent operator builder host or production signing key/release channel is configured. Server Settings manages an owner-only persisted builder public-key ring with fingerprint-confirmed overlap rotation and audited CSRF-protected mutations. Allowlisted JSON component-tree results use the shell-owned renderer. |
| Managed container-volume purge safety | DONE for covered cases | Prevalidates all paths and symlink/boundary/subvolume state before deleting; targeted regression tests passed. |
| Backup integrity | DONE for tested provider scopes | New versions include SHA-256 inventories; verify and restore reject changed/unmanifested files, and staged restores are verified before publication. New backup staging directories are created atomically; ordinary copy/manifest/publication failures clean up only the attempt-owned staging tree. Legacy versions without manifests fail closed. Source files are streamed through one opened handle, opened with O_NOFOLLOW on Unix, hashed during the copy, synced before publication, and rejected if size/identity/change-time metadata changes while read; this guards individual files against common symlink races and concurrent writes, but is not a filesystem-wide snapshot. The manifest detects corruption, not an actor able to edit both data and manifest. Interrupted staging can be inspected in Versions: verified data publishes atomically without replacement, while partial data requires explicit confirmed discard. Operations are serialized. Local backup jobs preserve unprefixed data-root paths and now accept `files/<path>` for the file-explorer root; restores support the same prefix. Fourteen focused tests and strict Clippy pass. Live API E2E covers the local files-root source, run/list/reject/publish and CSRF. The 2026-11-02 full signed-candidate matrix exercised SFTP/SMB Files-root uploads and S3 Files-root upload/restore against real guest providers; all gates passed. Chromium E2E passed on the installed Debian test VM for the visible verified status, confirmation, publication, and cleared staging list. The VM installation used the explicit ext4 development override and performed no disk formatting. |
| S3-compatible backup provider | IMPLEMENTED_UNVERIFIED | `backup.s3` is registered in the daemon and implements SigV4 path-style uploads, paginated listing ordered by storage-service modification time, remote verification, and staged restore with atomic no-replace publication. The Backups workspace now provides guided destination create/edit/remove, SecretStore-reference fields, and opt-in `keep_versions` retention with explicit remote-deletion warnings. Retention defaults off, validates service timestamps and the full deletion set before pruning, and removes old manifests before their data. Unit/loopback tests, real Garage TLS E2E and browser CRUD/retention-warning E2E pass. The current source also routes `files/<path>` uploads and `files/<name>` restores to the managed Files root, with focused root-selection/path-boundary tests; the real Garage VM E2E now uploads from `files/documents`, verifies the version, restores to `files/restored-from-garage`, and checks no-overwrite plus retention. The test ran on the disposable Debian VM without disk formatting. Native macOS compilation/runtime validation and interoperability with other S3 services remain outstanding. |
| Host filesystem elevation | DONE for covered role/session cases | Elevation tokens can only be minted and used by an active administrator browser session; auth regression tests pass. |
| WASM memory/table limits | DONE for covered limits | Runtime store caps aggregate memories, tables, table elements and instances; adversarial runtime tests pass. |
| WASM guest SDK and bounded JSON invocation ABI | DONE for flat ABI and the recorded Debian systemd component-worker flow | The lazy Wasmi adapter passes JSON operation input into guest memory and validates returned JSON, pointer ranges, UTF-8 and the 64 KiB bound under existing fuel/memory/table limits. The no-std SDK exposes ABI-version negotiation and packed pointer/length helpers; a signed-generation WAT guest round-trips a real request through daemon registration. Manifest opt-in to ABI v2 preserves legacy v1 no-input plugins. The optional component-model worker passes focused feature-gated tests for WIT JSON invocation, capability denial, fuel/memory bounds and local socket handling. A real Debian VM E2E verified systemd socket activation and daemon-to-worker invocation, including oversized-payload, unknown-capability and excessive-memory refusals followed by a successful invocation. That E2E is recorded for its tested candidate, not as a separate worker revalidation on signed candidate `44aa6a7`. The shell renders allowlisted JSON component trees from plugin operation results. |
| Node identity and policy replication | DONE for covered cases | Prevents silent node-ID key rebinding and revoked-peer reactivation; cached endpoint advertisements are signature-checked again at selection. Primary policy imports now atomically replace the provider-owned ACL rule set and advance the monotonic sequence in the same transaction, preserve local break-glass rules, reject stale/invalid snapshots before mutation, and remove stale imported rules when the configured primary changes. Core and nodes regression tests pass. |
| Signed acceptance candidate artifact | DONE for this acceptance run | `tools/candidate_artifact.sh` stages a source-free archive with packaging and runtime executables, signs its digest inventory with an ephemeral Ed25519 acceptance key, and verifies the signature, archive digest and installed runtime hashes after every gate. Archive creation now uses a shared deterministic packer that normalizes member order, archive format, timestamps, ownership and safe permission bits; a regression test confirms identical bytes despite differing source timestamps and ordinary permission variation. All gates in the recorded run consumed the same archived candidate. This proves artifact continuity for that run; the ephemeral key is not a production trust root or release-signing ceremony. Same-host reproducibility is separately verified for two binaries, but not the full artifact or other hosts/toolchains. |
| Full Linux V0 acceptance matrix | DONE for this recorded development candidate | Latest record `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.yPMLwZkG` completed 34 steps with exit 0 on 2026-11-02. The same signed candidate and runtime hashes were verified after all gates. Archive SHA-256: `764cf67a49ca0a72d6907b043d1267b0f1247098b47a9515ff9f57a3c78f143a`; detached signature SHA-256: `b7c5cfb1c40a3411412ddaaafc95920357b4a1412cacdb08f9c5719a3d5f52be`. The current cross-node HTTP proxy, per-request signed ticket, destination ACL, deny/allow and cookie-isolation E2E are included. Btrfs used only the explicitly attached guest QCOW2 data disk and guest loop files; the main VM root was ext4 and did not receive SnapshotFS guarantees. Host CPU work was pinned to one core at `nice -n 19`, Cargo used one job, and guests used one vCPU. No host physical disk, route or firewall was modified. This is not a clean tagged production release or production key ceremony, and it does not prove unfinished roadmap items. |

## Follow-up verification — 2026-11-18

The latest source follow-up adds provider revalidation at each primary-authority ACL boundary,
cancellable mesh-worker shutdown/restart, Consul-observation isolation tests, lost-response
reconciliation for Compose proxy publication, plugin-form validation recovery, stale removable
backup status handling, remote-builder disk-headroom refusal, and release-archive metadata binding.
The Docker and Podman Btrfs guest scripts now assert that a confirmed purge removes only the
selected app volume and preserves a sibling subvolume; those updated guest scenarios have not yet
run.

Validation on the current source: `cargo test --workspace --locked --offline -j1` passed on one
CPU; strict workspace Clippy passed; formatting, targeted UI tests, release-attestation tests,
packaging checks, documentation checks, and shell syntax checks passed. No macOS tests were run.
The clean commit `6101113` also produced signed candidate archive SHA-256
`da2dfc4c7d012e7d5b68be21c27c827733df4341eaf7342c8909aac939c6c893`; its Debian VM test passed
install, same-payload upgrade, diagnostics, tamper rejection, failed-upgrade rollback, and
interrupted-update recovery. The guest root is ext4, so SnapshotFS correctly reported unsupported.
The first preflight failure above was later superseded by the Docker+Podman Btrfs guest run. The VM
still uses ext4 for its guest root; Btrfs volume coverage used only the explicitly attached scratch
QCOW. Because the run lacks a signed-candidate identity record, it does not establish that these
scenarios passed on the newly verified candidate. No host physical disk was tested.

These changes do not complete production high availability: activation receipts are process-local,
no production Consul activation/fencing chain is configured, and `transfer_supported` remains
false. A production remote builder still needs operator infrastructure and signing-key
provisioning. Real router/firewall and public DNS/TLS integration remain unverified; removable-media
hotplug invalidation is implemented and covered by listener lifecycle tests.

## Remaining roadmap

| Domain | Status | Remaining work |
| --- | --- | --- |
| Installation and updates | PARTIAL | Debian packaging and bootstrap verify published system and tool archives against the SHA-256 digest returned by GitHub Releases; no external signature authority is required. Root-side `corec refresh-core-release` now verifies the release-owned `CORE-PAYLOADS.json` bytes against GitHub's HTTPS Release API digest and writes a private root-owned snapshot. The offline build worker accepts changed daemon/web files only when they match that snapshot, while plugins and migrations stay identical. Install, rollback, interrupted-update recovery and diagnostics have disposable-guest evidence from prior revisions, but the new manifest has not been exercised against a published release. This GitHub repository is still private and has no release tag; a public release and update install remain. |
| Plugins | PARTIAL | Generation v3 and plugin artifacts are hash-only. The catalog format resolves SemVer dependency closures and pins packages to public GitHub source bytes; the daemon pins an immutable catalog commit and validates source plus Release API SHA-256 before staging. The privileged worker remains network-denied and rechecks generation target/payload hashes. `tools/publish_plugin_catalog.sh` now creates sorted, non-overwriting catalog snapshots, but there are no public plugin package manifests or release assets to publish yet. A live Debian hash-only install/removal E2E remains missing. The web UI exposes optional builder status and install/update/removal. WIT supports bounded nested lists in the JSON/Wasmi path; nested-list UI inputs remain unsupported. A maintained hosted builder and broader generated native/WASM bindings remain incomplete. Historical signed-generation results below are regression evidence only, not the current trust model. |
| Storage | PARTIAL | `storage.core` lists/registers/unregisters exact writable Btrfs roots; the helper derives only `.homekhelper/containers`, checks mount and symlink boundaries, writes a root-owned registry atomically, and refuses non-empty unregisters. Every use of a non-default root now revalidates its exact live, writable Btrfs mount before accessing the reserved directory; an offline mount fails closed, preventing silent app-data writes into the underlying filesystem. Focused helper tests cover absent, mismatched, ext4, read-only and valid mounts and preserve an underlying sentinel file; all 24 helper binary tests, all 63 helper library tests, and strict package Clippy pass. Managed-volume creation and policy updates read back the exact Btrfs compression property. Root registration and Docker compression E2Es pass in the disposable guest. A typed copy workflow migrates stopped Docker/Podman volumes between registered Btrfs roots using read-only snapshots and send/receive; it verifies received data and optional compression, preserves the source, refuses existing destinations, and runs from the app editor when an installed volume root changes. Removing an app's existing volume declaration is refused. The cross-filesystem VM E2E passed with guest-only sparse images and loop devices; it checked content, ownership, mode, hard links, symlink, user xattr, writable destination, `zstd`, source retention, and duplicate refusal. A separately confirmed `storage.core.retire_managed_volume` action now retires only the old volume after confirming the workload is absent and both source and retained destination are distinct registered Btrfs subvolumes; source-only temporary-directory tests and a fake helper socket cover the operation without touching disks. Cross-root copy now returns a canonical target-subvolume UUID receipt; rollback accepts only that receipt and refuses deletion if the source is missing, the workload is present, or the target UUID changed. The app editor retains one receipt per copied volume and requests rollback after failed replacement, before restoring the old workload. Full workspace tests pass. The signed `1b7f404` Debian guest migration E2E exercised receipt lookup after a lost response, safe rollback, and successful two-volume migration with data, xattr and compression verification. Backup snapshot leases now record their creation time, expose a path-free admin inventory, and provide separately confirmed orphan cleanup only after 24 hours; the helper holds the storage registry lock across age verification and deletion, with validator, age-boundary and fake-socket coverage. Existing pre-timestamp leases remain readable as legacy entries. A follow-up run also verified POSIX access/default ACLs and recovery after an interrupted copy. The E2E injected a failed receive, verified cleanup, planted stale staging snapshots, then SIGKILLed the helper and its Btrfs children during a real receive and verified confirmed recovery through a fresh helper process. UI failure handling invokes recovery before restoring the original workload. Docker and Podman purge adapters forward typed volume/root declarations to the helper; stack decommission has a separately confirmed purge for declared managed volumes and preserves metadata for retry after partial purge. Individual workload removal now also supports retaining data by default or separately confirming purge of only that workload's declared volumes; 29 Apps tests and UI checks pass, but this new path still needs a live Docker/Podman browser E2E. No host block device was touched. A separate optional Linux `storage.luks` provider offers status, format, open, close, typed passphrase-slot rotation, recovery-key enrollment, recovery-key removal and recovery-key replacement. Mutations require administrator elevation and exact confirmations. The provider checks `secret.use` for every referenced key before lookup. The helper uses zeroized transient memory and anonymous pipes/stdin, rechecks major:minor identity, and refuses mounted, swap-active or held devices. The Debian 13 guest E2E passed LUKS2 format, invalid-confirmation refusal, enrollment and retry, recovery-key unlock before/after primary-key rotation, primary rotation and retry, old-key rejection, recovery removal and retry, removed-recovery-key rejection, continued current-key access, close/status and cleanup. The helper confines all LUKS integration data to a disposable guest image; no host block device is involved. A Linux `storage.mount` plugin exposes typed mount/unmount/recover actions under central ACL and fresh administrator elevation. Recovery verifies UUID, filesystem, device identity, exact target and safe options, refuses occupied/changed targets, and is covered by focused tests plus a Debian ext4 stop/recover E2E that preserved file data. The guest E2E also covers ext4, Btrfs, and NTFS3 mount/unmount/re-mount with retained data. The LUKS recovery-key replacement operation now adds/verifies the new key before removing old slots, checks retained keys throughout, rejects shared keyslots, and retries safely after a lost response; focused tests and the disposable Debian guest E2E passed on one core. A guided recovery-key screen now supports enrollment, removal and replacement using SecretStore references, exact confirmation and existing administrator elevation; its static and accessibility assertions pass, but authenticated live-browser verification remains outstanding. Remaining: durable server-side recovery for browser-interrupted multi-container migrations and broader Btrfs rescue/recovery coverage; APFS managed-volume migration and native runtime validation remain outside this Linux pass. Optional graceful quiescing for one Docker/Podman container before a volume snapshot is implemented and unit-tested, but not verified in a guest. Linux registered mount restoration is invoked by the privileged helper startup unit, with UUID/device/target validation and deterministic recovery tests; the installer unit contract passes packaging checks. |
| Apps / Compose | PARTIAL | Docker and Podman runtime-backed guest E2Es verify lifecycle, networking, ports, managed Btrfs volumes and failed-create cleanup; Docker also covers Compose import and CLI deployment/stack commands. The safe Compose subset now maps `x-homekhelper.secret_environment` names to opaque SecretStore references and refuses plaintext `environment` values. Chromium verifies catalog deployment, graphical stack lifecycle/editing, invalid-image rejection without mutation, and digest-pinned image replacements that change the container ID while preserving running state. A loopback-only registry supplied an image with a missing entrypoint; both Docker and Podman failed during start, recreated the prior running workload and retained the prior catalog digest. Live Docker and Podman browser tests edit ports, networks, and a managed volume, then verify a failed image replacement restores the volume definition and live mount. A newer signed-candidate browser E2E also passed stack decommission through the UI on both runtimes, including independent typed confirmation and a guest filesystem check that the declared volume was removed. Undeclared, incomplete, APFS and unsupported runtime volumes cannot be selected, and catalog metadata is retained until the purge completes. Runtime VM tests cover managed Btrfs compression/purge and failed-create cleanup. App workload edits remap only existing proxy routes whose upstream matches a Compose-published host port, preserve independent/manual route targets, identify and reapply only the selected adapter, and restore the prior route if persistence or provider apply fails; fixture coverage verifies removed-port refusal, duplicate host-port refusal, provider ambiguity refusal and response-loss rollback. Compose creation now offers an optional launcher URL and Caddy/Traefik routing for VPN-only, external HTTPS, or both. It validates credentials-free HTTP(S) URLs and ports, preflights routes, and compensates routes/workload on failure; local UI tests cover target selection and preservation of unrelated routes. The privileged helper now applies operation-specific timeouts to Docker/Podman and OpenVSCode subprocesses and reliably kills/reaps timed-out clients; 54 helper binary tests pass. The latest Caddy route probe succeeded, but the fixed authenticated-cleanup flow and current source have not yet had a fresh Docker/Podman/Caddy VM rerun. App/stack removal now purges each exact declared volume in its own privileged request, retries once after response loss, and reports per-volume success/failure; the focused UI regression is included in `make check`. The signed `1b7f404` Debian guest browser E2E now validates two-container Podman/Btrfs volume coordination, rollback after a lost second-copy response, and a successful two-volume move; server-side recovery after an interrupted browser/daemon operation and consistent app-data/proxy integration remain. |
| Interface | PARTIAL | The managed explorer discovers plugin-declared file actions and can download declared plugin results; large downloads use bounded 1 MiB reads instead of a single 12 MiB JSON transfer. File properties show inherited wildcard and descendant ACL rules. A real Chromium VM E2E creates file and folder ACLs through Properties, proves an equal-priority deny overrides a direct allow, verifies a group wildcard grants a member read access to a nested file, and confirms a sibling file and writes stay denied. Managed openers now declare read-only (default for old contributions) or read-write access; the API centrally checks `file.read`, and both `file.read` plus `file.write` for editable openers, on the exact selected path before invoking the plugin. API regressions prove compatibility defaults, path confinement, missing-permission denial, same-priority explicit-deny precedence and no plugin invocation when denied. `files.core` rejects symlink aliases and ambiguous paths; `archive.core` creates/downloads and extracts bounded ZIP archives with traversal/link rejection, staged atomic publication and ACL checks. The Chromium VM E2E passes ZIP creation from the file context menu, downloaded-archive integrity inspection, archive listing, source removal and UI extraction into a new folder. A follow-up Chromium VM E2E now verifies a real managed PDF is fetched through the ACL-checked chunk API, accepted only with its `%PDF-` signature, rendered as an `application/pdf` blob object and offered through the download fallback; fixture cleanup passed. Built-in raster image/audio/video and PDF previews use ACL-checked bounded chunks, reject files over 64 MiB and do not inline active SVG/HTML. Local UI tests verify the MIME allowlist, bounded preview loading and chunk/size validation; image/audio/video previews now have accessible names, announce decode failures, and provide a download fallback, covered by `media_preview_accessibility_test.mjs`; actual browser playback remains unverified. The browser suite also covers theme/customization, mobile and keyboard navigation, server settings, user/group creation, password reset, group membership, app ACLs, restricted-user visibility, launchers, embedded views, grouped plugin workspaces and app-stack management. Managed file openers render returned allowlisted component trees through the same shell renderer used by plugin workspaces; UI checks verify this path stays on the safe renderer. A focused 2026-11-02 accessibility check now covers labels, tab semantics, focus restoration and keyboard navigation. OpenVSCode requires a successful HTML health response before opening a session and closes sessions during daemon shutdown. The isolated runtime lifecycle passes with fixture images on Docker and Podman; Podman also passed effective capability and no-new-privileges checks. The official image and full browser editor experience remain unverified. Office preview dispatches the six supported document formats through the plugin and its UI test passes. Remaining: broader per-path accessibility coverage, live-browser coverage of plugin component trees, real OpenVSCode image/browser runtime validation, and real media playback validation. |
| Shares / backups | PARTIAL | The Backups workspace discovers `backup.s3` destinations and provides guided configuration, backup, version listing, remote integrity verification and safe restore actions. Secret values are provisioned through `homectl secret put`, not the plugin UI; real Chromium verifies destination create/edit/remove, retention confirmation and reference-only credential inputs. Garage interoperability passes in a disposable Debian VM over private-CA HTTPS, including version pruning. A separate Debian 13 VM E2E exercises real Samba/NFS providers and API-driven account lifecycle, including invalid SMB credentials, refusal to remove a share-authorized login, shared SecretStore-key retention until the final plan is removed, Unix-account preservation, mounted read-only NFS, and rollback of generated config/state when Samba reload fails. A 2026-11-11 repeat also rejects a Samba account injection attempt without changing configuration/state and verifies a failing `testparm` leaves provider state untouched. `backup.smb` writes SHA-256 file inventories for new versions and provides verify/restore operations confined to a new managed Files directory, with per-path `file.write`, staged verification, and no-overwrite publication. A Debian 13 CIFS VM test passed backup, verify, byte-for-byte/SHA-256 restore, tamper and overwrite rejection, staging cleanup and retention. Legacy SMB versions without a manifest fail closed. S3-compatible and removable-media providers are implemented; removable hotplug path-free invalidation is covered from plugin start through stop/restart, and the isolated USB VM acceptance runner covers detach/reattach. Broader cloud-provider interoperability remains. |
| Nodes | PARTIAL | Endpoint discovery is bounded/on-demand; signed advertisements are monotonic and replay-resistant, and same-sequence equivocation quarantines the route. Conflict/replay/batch-atomicity tests pass. The corrected disposable three-node capstone passed: cross-node WebSocket authorization returned 101, denial returned 403, and re-authorization returned 101; sticky affinity survived daemon restart; endpoint withdrawal routed the next request to C; authenticated RTT selection and discovery passed; and ACL policy changes automatically replicated to both secondaries on the first authenticated check. The secondary-authority export was refused, ACL deny precedence remained effective for app and file access, and private DNS/proxy intent plus guest Btrfs volume-isolation assertions passed. The previous HTTP 400s were fixture errors: first a reused global sequence, then manual export after the automatic worker had already consumed a sequence. The final fixture now tests automatic replication with a bounded 30-second ACL-read wait. This remains a three-guest Linux integration result, not evidence for continuous discovery, general-purpose load balancing or production multi-host reliability. The runner emits non-payload operation markers and can preserve bounded daemon/NGINX logs on failure. |
| Security | PARTIAL | Host elevation now requires fresh password plus a session-bound, user-verified passkey assertion when WebAuthn is configured; failures use the bounded login throttle. Without WebAuthn configured, password-only elevation remains available for recovery and compatibility. The 2026-11-11 Chromium HTTPS E2E covers registration/login, replay and cross-session assertion rejection, password-plus-passkey elevation through the actual Server settings modal, session-bound CSRF, browser recovery, and sign-in after recovery. Recovery-code issue/reset unit and API tests passed. A focused API regression additionally verifies HTTPS and same-origin enforcement, cross-origin requests not consuming throttle budget, repeated invalid-code throttling, and unchanged credentials after failed recovery. The Caddy HTTPS E2E passed checks for `Secure` session cookies, authenticated session lookup, CSRF rejection/acceptance, and HSTS through TLS termination. The physical host TPM systemd-creds round-trip was verified separately. Secret recovery export now requires an explicit all-secrets confirmation flag; its 13 homectl tests, strict Clippy and docs check pass. Broader TPM recovery scenarios remain to be exercised. |
| External exposure | PARTIAL | Added an optional `dns.cloudflare` provider on the current source: `dns.core` records can be synchronized to one configured zone over HTTPS, with SecretStore token lookup behind `secret.use`, strict zone checks, DNS-only records, ownership markers, bounded request/response sizes, and stale-record deletion only after desired records apply. Cloudflare now registers unconfigured and has guided status/configure/connection-check/disable/apply operations in the existing plugin page; SQLite stores only zone metadata and a SecretStore reference, and changes need no daemon restart. Settings require admin plus `dns.public.manage`; token reads still require `secret.use`; disable refuses while owned records remain and never deletes remote records implicitly. The 22 module tests cover configuration persistence/validation, raw-token rejection, authorization, SecretStore gating, disable safety, zone bounds, ownership, failure-safe pruning, TTL constraints, and the loopback HTTP contract; the daemon compiles with the provider registered. No live Cloudflare account or public DNS was modified. Compose external-TLS routes now require and apply the configured firewall provider in the DNS→proxy→optional-NAT→firewall saga; missing firewall configuration fails preflight, and partial firewall failure restores prior bindings and compensates earlier providers. VPN-only routes remain independent. The daemon saga suite passes 10/10 with fake providers. A per-plugin async operation gate now serializes intent mutations, direct NAT/firewall apply/rollback, and full apply/disable transactions; a deterministic regression verifies concurrent updates wait (9 module tests and strict Clippy pass). Real router/firewall application, public TLS/reachability and deployment against a real public DNS provider remain unverified. |
| macOS | PARTIAL | A Linux-hosted aarch64-apple-darwin `cargo check` passed for `homekhelper-platform`, `homekhelper-snapshotfs`, and the macOS `homekhelper-secrets` implementation. On 2026-11-02, cross-target Clippy for `homekhelper-secrets` passed with undocumented unsafe blocks denied after adding local FFI safety invariants. The secrets crate's 19 Linux tests exercise empty/null and invalid foreign-data byte inputs, but this is not native Keychain execution. `network.core` now has bounded on-demand `/sbin/ifconfig` support; `monitoring.core` has bounded `sysctl`/`vm_stat` reads. Both pass fixture tests and Apple-target Clippy, but neither command was run on macOS. `storage.raid` now has fixture-tested read-only AppleRAID membership discovery using `diskutil list/info -plist`; health remains unavailable and is not inferred. The module passes 7 Linux fixture/parser tests and Apple-target check/strict Clippy; the provider has not run on a native Mac. The native provider workflow now includes the RAID unit suite. Its local Linux fixture suites passed 52 tests; a separate broad cross-target attempt could not compile bundled SQLite because the Linux host lacks an Apple C toolchain. The workflow has not run on a native Mac yet. Real provider acceptance for shares/VPN/DNS/proxy/runtimes, volume migration and UI end-to-end parity remain. A fresh read-only SSH probe on 2026-11-02 to `codex-mac` still returns connection refused (`100.64.0.39:22`), so native E2E validation could not run. APFS must only expose supported capabilities. |

## Earlier 2026-11-02 acceptance record (superseded)

An earlier 2026-11-02 Linux V0 acceptance ran against one freshly signed, source-free candidate
from the dirty current worktree. All 34 recorded steps passed, including release preflight,
installation/recovery, browser/API/security scenarios, Docker and Podman, Samba/NFS/WebDAV,
local/SFTP/SMB/S3 backups, guest-only Btrfs formatting/snapshots and LUKS, two-VM WireGuard,
OpenVPN, Headscale/Tailscale, DNS, Caddy HTTPS, and the isolated three-node mesh/primary-secondary
scenario. The candidate verifier accepted the artifact after every gate and at completion; results
show 34 passed and 0 failed. The archive SHA-256 is
`d6ad03a605c8d0cbae2822ed3287e460147754360114430e33515c95342fd5f6` and the detached signature
SHA-256 is `065f94ee9c2266cc98359096581b4d614c0e1383540b9ce8574b3693052a94f5`. Logs and per-step
results are in `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.vZNdBz2L`.
The starting commit was `88bc88a28d62987d331cce5f8fc36f4ebd482925`; the dirty worktree is
inventoried in that record. Its embedded preflight measured 93.30 ms median startup (107.68 ms
maximum), 15.77 MiB RSS and 86,721 gzip bytes; a separate post-change preflight measured 28.85 ms
median (40.77 ms maximum), 15.73 MiB RSS and the same shell size. Host CPU-bound work was pinned
with `nice` to one logical CPU and Cargo used one job. Storage formatting used only the explicit
`/dev/vdb` QCOW2 attached to the disposable VM plus guest loop images; no host physical disk, route,
firewall or public listener was modified. The guest's root was ext4, so the installer correctly
reported that SnapshotFS guarantees were unavailable on that root. This validates a development
candidate, not a clean/tagged production release or production signing ceremony.

The three-node gate passed transitive discovery, measured-latency failover, source and destination
ACL checks including equal-priority deny, signed browser redirect, one-use handoff replay
rejection, private DNS/proxy intent and managed-volume isolation. The updated SFTP gate also passed
signed manifest verification, ACL-denied cleanup, restore, no-overwrite and tamper rejection.

The entries below retain evidence from earlier candidates and are historical. The current
acceptance evidence and artifact hash are recorded at the top of this file.

- Earlier 2026-10-31 record directory: `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.GieHbI8o`.
- All 33 steps passed (exit code 0) on 2026-10-31, including `make release-preflight`, signed candidate creation, installation, the identity/UI/storage/container/backup/network gates, and the complete guest-backed Linux acceptance sequence. `results.tsv` records every command, duration and exit status; step 33 passed the three-node mesh/primary-secondary gate.
- Starting commit: `88bc88a28d62987d331cce5f8fc36f4ebd482925`. The source tree was dirty; `worktree.txt` records its inventory. The same signed `candidate-artifact.tar` was installed and consumed by all gates; its SHA-256 is `661a2413060cbe6816307e40bb2ecd84be135277b6936815a5de2b100279e7ac`. The signature and installed runtime hashes are retained in the record.
- The preflight performance sample reported 22.04 ms median startup (30.99 ms maximum across three samples), 15.23 MiB RSS and 76,616 compressed web-shell bytes. Limits were 500 ms, 50 MiB and 512,000 bytes.
- CPU-bound host work and QEMU guests ran at `nice -n 19` on one logical CPU; guests used one vCPU and guest-only QCOW2 disks. Btrfs formatting and destructive storage checks stayed inside disposable guests or guest loop devices; no host physical disk was tested or modified.
- This proves a complete 33-step Linux acceptance run for this dirty candidate worktree and artifact continuity within that run. It is not a clean/tagged production release, production key ceremony or proof of unfinished roadmap features.
- Earlier follow-up UI candidate `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-ui-stack-purge-e2e-20261031-r2/candidate-artifact.tar` was signature-verified and installed in the same disposable Debian guest. Its archive SHA-256 is `9495c41bcf12bb119638ee603c0a35470d36d0db34ea5d90e6cf863d825e4367`. Chromium Docker and Podman E2Es passed the revised catalog-volume editor and stack decommission flow; they checked separate purge confirmation, workload/network removal and absence of the declared managed volume directory. The current full matrix above supersedes that earlier narrower validation.
- The latest candidate includes the current guided Apps editor. Follow-up Docker and Podman Chromium scenarios also verified live managed-volume edits and rollback after the candidate was installed.
- S3 provider tests include a separate disposable-VM Garage service using ephemeral credentials and private-CA HTTPS; no public S3 endpoint or production credential was contacted.
- Earlier 32/33-step acceptance runs from 2026-10-28/30 are superseded by the record above for Linux candidate acceptance. Their separate follow-up evidence remains useful for cases not included in the current matrix.
- Historical Samba/NFS verification used a separate one-vCPU Debian 13 QCOW2 guest: `make install-vm-e2e` and `make shares-vm-e2e` passed on 2026-10-28. The real API flow verified SMB accepts the provisioned password and rejects an invalid one; refuses Samba account removal while the share grants access; retains a credential shared by another account plan; then deletes that credential after the final reference is removed while preserving the local Unix user. Stopping `smbd` forced a failed apply; the helper restored the previous config and the plugin restored its persisted share state. The NFS export was mounted read-only in the guest. This is historical evidence; the newer 33-step acceptance record above supersedes that candidate. All commands were pinned to one host logical CPU; no host block device was tested or modified.
- Follow-up Docker verification passed `make docker-vm-e2e` on the same one-vCPU Debian guest after installing Docker and creating a disposable loop-backed Btrfs image inside its QCOW disk. It exercised plugin activation, container lifecycle, idempotent network changes, port mapping, Compose import, CLI deployment/stack management, Btrfs compression/retention/purge and rollback of a failed container create. The test cleaned its containers, network, loop mount and image. Host commands were pinned to one logical CPU; only the guest image file was formatted, with no host block-device access.
- Historical Podman verification passed `tools/podman_vm_e2e.sh` on that one-vCPU Debian guest. It exercised Podman plugin activation, container/network/port operations, managed Btrfs volume compression and purge, and failed-create cleanup. The test cleaned its loop mount and guest-only image; the QEMU process remained limited to host logical CPU 2. The latest 33-step matrix above now includes Docker and Podman runtime tests.
- Follow-up browser verification passed `make ui-vm-e2e` on that one-vCPU Debian guest. Chromium DevTools drove desktop and mobile UI flows for theme/customization, keyboard navigation, server settings, user/group creation, password reset, membership, app ACLs, and a separate restricted-user session. The same run grants file read from the explorer's Properties dialog, proves an equal-priority deny wins, verifies a sibling file and file writes stay forbidden, removes the deny, and confirms the authorized read succeeds. It also covers app launchers/embedded views, catalog/stack management, and grouped plugin workspaces. Temporary users, groups, apps, ACLs, files, browser profiles and stack metadata were removed by the test. No filesystem or disk operation was performed by this test; all commands were pinned to one host logical CPU.
- Follow-up container browser verification passed `tools/container_ui_vm_e2e.sh` for both Docker and Podman on the same one-vCPU Debian guest. Chromium rejected a deliberately nonexistent image digest without changing catalog or runtime state, then replaced a real workload using a different pinned Nginx digest and confirmed its container ID changed while preserving its running state. A temporary registry bound only to guest loopback served a valid image with a missing entrypoint; for both runtimes, the failed start triggered rollback, recreated the prior workload and retained its catalog digest. The browser flow also exercised stack creation, editing, stop/start/restart, and external-exposure rejection. Each run removed its workload, network, catalog entries, registry process/data and runtime-specific configuration; no disk operation was performed and host CPU work remained pinned to logical CPU 2.
- Follow-up tests after that recorded candidate: `cargo test -p homekhelper-api -p homekhelper-webauthn` (22 + 4 passed), targeted Clippy, and `npm run check` passed on CPU 2 with Cargo jobs=1. This covers session/CSRF/password gates, mandatory passkey step-up when configured, API UI wiring, and existing browser elevation checks; no live authenticator assertion was simulated.
- Parallel targeted work on CPU 2 also passed: storage tests (4), storage Clippy/format; `corec` tests (37) and formatting; Samba/share plus privileged-helper tests (13 + 54 + 15), targeted Clippy, and UI checks. These edits are later than and are not included in the signed-candidate acceptance record above.
- Later targeted validation passed on CPU 2: auth (19), API (25), and `homectl` (8) tests; `npm run check`; docs checks; formatting and script syntax checks. The HTTPS Chromium passkey E2E passed browser recovery using a root-issued one-time code and successful sign-in with the new password. These changes are now included in the latest 33-step Linux acceptance record below.
- APFS eligibility hardening passed its 5 focused storage tests and documentation checks and is included in the latest Linux source candidate. Native macOS validation remains outstanding.
- The acceptance runner freezes candidate binary hashes after installation and fails if a later gate silently rebuilds or changes those artifacts. The latest 33-step matrix passed with this guard enabled.

## Latest source validation

- On 2026-11-16, the Linux `make release-preflight` passed after the ABI/WIT, storage durability,
  DNS concurrency, node discovery, plugin builder isolation, UI lifecycle and recovery-key changes.
  It ran workspace format/Prettier, documentation (50 Markdown files), package/recovery/candidate
  checks, strict workspace Clippy, all workspace unit/doc tests, the Python acceptance harness
  (44/44), WebSocket diagnostics (4/4), `cargo audit`, optimized daemon build and enforced resource
  budgets. Measured daemon startup was 11.22 ms (27.51 ms maximum), RSS 17.97 MiB and compressed
  web shell 132,896 bytes. Focused UI checks and the real WIT v3 guest execution test also passed.
  This is host/source preflight only: the new source has not yet been rebuilt as a signed candidate
  and rerun through the disposable Debian VM acceptance matrix. No macOS tests, host-disk tests,
  disk formatting or public-network changes were performed.
- The ABI v3 WIT component worker now executes a real SDK-produced `run-ui` component through
  `execute_component` and validates the returned renderer tree. `tools/wasm_component_sdk_ui_test.sh`
  builds the guest in release mode and runs the isolated integration test under the existing 4 MiB
  component cap. New native ABI V4 invocation decisions are prepared by the central API authorizer,
  denied before callback dispatch and exposed to the C callback only for that invocation. Focused
  package tests pass, including native deny-before-callback and signed-generation registration.
- Btrfs managed-root registration now syncs the mount and metadata directories before publishing
  its atomic registry. Removable backup/restore publication syncs nested directories bottom-up and
  the destination parent; focused tests inject sync failures. The Cloudflare provider serializes
  concurrent record synchronization to prevent duplicate remote records. Node membership/config
  events now trigger bounded one-shot discovery of fresh signed resources already known from peers;
  there is still no timer-based polling or discovery of resources never announced by peers.
- The optional remote builder systemd unit now clears ambient capabilities and caps CPU to one
  core, memory to 4 GiB and tasks to 64. The signed-candidate packaging check verifies install,
  recovery and diagnostic artifacts and modes. UI improvements expose observed Compose workload
  state/repair and make long-press open the Files action menu on touch. `homectl` now holds recovery
  key buffers in `Zeroizing`. Cargo lockfile advisories for unused optional QUIC crates were fixed
  by updating `quinn-proto` to 0.11.19 and `quinn-udp` to 0.5.16.
- `storage.raid` now includes a read-only macOS AppleRAID inventory path, bounded to 128 volumes and
  a 30-second total deadline. Seven focused module tests,
  strict Linux Clippy, Apple-target `cargo check`, Apple-target strict Clippy, documentation checks,
  and `git diff --check` pass with `nice -n 19`, CPU affinity pinned to CPU 2, and one Cargo job.
  Apple-target checks use host SQLite pkg-config metadata and prove conditional compilation, not
  native command behavior. Native macOS AppleRAID output remains unverified because the test Mac
  SSH endpoint is unavailable.
- The signed v2 plugin-removal E2E passed against the current daemon and `corec` artifacts in the
  retained disposable Debian VM. The loopback builder/fixture covered exact operation binding,
  signed removal handoff, tampered bundle and wrong-operation rejection, dependency protection, and
  mismatched receipt rejection. Chromium covered install, daemon-restart job recovery, update,
  rejected install, and removal. The test did not activate a generation; a maintained production
  remote builder remains unverified.
- On the current source, after adding the public native C ABI header/example, LUKS passphrase
  rotation and recovery-key enrollment, the one-core `nice -n 19 taskset -c 2 ... make
  release-preflight` passed: formatting, Prettier, documentation, packaging/reproducible archive
  checks, strict workspace Clippy, all workspace unit/doc tests, acceptance-harness tests,
  `cargo audit`, optimized daemon build, and enforced performance budgets. Measurements: 24.31 ms
  median startup (38.81 ms maximum), 15.50 MiB RSS, and 86,721 compressed web-shell bytes. The
  recovery-key E2E passed in disposable Debian 13 guest `/tmp/homekhelper-final-vm`: enrollment,
  confirmation refusal, idempotent retry, recovery unlock before and after primary rotation, and
  cleanup. Its only block device was a fresh guest loop-backed temporary image; no host disk was
  touched. The Btrfs integration environment gate was unset during this preflight; guest-backed
  Btrfs, formatting, LUKS and container-volume gates then passed in the 34-step signed candidate
  acceptance run recorded above.

- Apple Container deployment now resolves `secret_environment` references through the central
  `secret.use` authorizer before reading SecretStore values. The runtime receives values only in
  its short-lived process environment; argv contains only the environment variable names. Direct
  invocation without an authorization context refuses references. All 22 Apple Container unit
  tests and strict package Clippy pass on Linux with a fake runtime executable; this does not yet
  validate the native Apple Container CLI or Keychain on macOS. The web deployment/editor flows
  now preserve these references for all three runtimes, and `npm run check` passes.
- Plugin generation status now ignores worker receipts whose generation ID differs from the
  persisted job's expected generation. A daemon regression proves that a wrong-ID completed
  receipt leaves a job installing, while the matching receipt completes it. The focused daemon
  test, daemon strict Clippy, and UI checks pass, all pinned to one logical CPU.
- A dedicated macOS GitHub Actions workflow now runs native unit suites for platform, secrets,
  snapshots, storage/APFS, network, monitoring, and device providers with one Cargo job. It excludes
  disk-mutating integration tests. The workflow command passed on Linux; the hosted native run is
  still pending.
- A disposable plugin-removal HTTPS E2E now covers signed v2 removal binding, dependency refusal,
  altered response rejection, helper handoff, and receipt job-ID mismatch. Syntax checks pass; it
  has not run because its root-owned trust pins and receipts require the disposable Linux VM.
- The full one-core `make release-preflight` passed after these changes: workspace formatting,
  Prettier, docs, packaging/reproducible archives, strict Clippy, all workspace unit/doc tests,
  acceptance-harness tests, `cargo audit`, optimized daemon build, and enforced resource limits.
  Measurements: 23.68 ms median startup (44.48 ms maximum), 15.23 MiB RSS, and 84,951 gzip bytes.
  `npm run check` also passes. This run did not rerun the disposable Linux VM matrix, the plugin
  removal builder E2E, or native macOS CI.

- On 2026-11-02, `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed after making node endpoint sequence allocation and discovery-batch imports atomic. It passed formatting/Prettier, documentation and packaging checks, strict workspace Clippy, all workspace unit/doc tests, acceptance-harness tests, `cargo audit`, the optimized daemon build and enforced performance budgets. Measurements: 22.37 ms median startup (26.87 ms max), 15.18 MiB RSS and 83,255 compressed shell bytes. All build/test work was pinned to one logical CPU.
- On 2026-11-02, `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed after the node advertisement revision change: format/Prettier, docs, packaging/reproducibility checks, workspace Clippy, all workspace unit/doc tests, acceptance-harness tests, `cargo audit`, optimized daemon build and enforced performance budgets. Measurements were 27.27 ms median startup (47.64 ms max), 15.26 MiB RSS and 83,255 compressed shell bytes. All CPU work was pinned to one logical core with one Cargo job.
- Node endpoint conflict protection now emits signed V2 advertisements with per-node/per-resource persistent monotonic sequences and signed issue timestamps. Sequence allocation is atomic under concurrent publication, and peer discovery batches roll back completely on a conflicting revision. Receivers reject delayed revisions, same-sequence equivocation and V1 downgrades while continuing to verify V1 signatures for backward compatibility. Concurrent allocation, atomic batch rollback, sequence persistence across closing and reopening SQLite, exact retransmission, stale replay, equivocation, downgrade, V1 signature compatibility, and the current V2 operation example are covered by unit tests. The focused nodes suite passes all 23 tests and strict Clippy; the current-source three-VM gate passed after the protocol update.
- On 2026-11-02, `tools/nodes_three_vm_e2e.sh` passed against current source on three fresh disposable Debian guests. C advertised only to A; B then discovered and verified both A and C advertisements over its configured authenticated HTTPS peer transports, measured both endpoints, selected the measured route and failed over after withdrawal. The rest of the gate also passed mesh ACL isolation, primary-secondary ACL replication/deny precedence, private DNS/proxy behavior and per-guest Btrfs isolation. The test removed only its new guest directories. All host work was `nice`-lowered and pinned to one logical CPU; formatting was confined to attached guest QCOW2 data devices.

- Compose secret references now have a runtime path for Docker and Podman: each `secret:apps/<key>` is authorized with `secret.use` immediately before SecretStore lookup, then passed only as transient process environment plus a variable name to the runtime. The privileged helper bounds and validates these values and redacts them from Debug output. Apple Container fails closed until equivalent support is implemented. Docker's ACL/transport test passed; focused tests passed for Docker (4), Podman (3), Apple Container (20), Apps (25), the daemon (22) and the privileged helper (76 tests across its library and binary targets). The complete one-core `make release-preflight` passed after this change: workspace format/Prettier, docs, packaging, strict Clippy, all workspace tests, acceptance-harness checks, `cargo audit`, release daemon build and enforced performance budget. Measurements: 24.84 ms median startup (27.99 ms max), 15.30 MiB RSS and 83,292 gzip bytes. `npm run check` passed. No VM or disk-format test ran.
- Add a matching Podman ACL/transport regression and an Apple Container fail-closed regression for deployment secret references. Current complete focused suites pass: Docker 4, Podman 4, Apple Container 21. Strict Clippy passes for both Linux container modules and Apple Container; `cargo fmt --all -- --check` and `git diff --check` pass. These are test-only additions after the release preflight above; no disk or VM test ran.

- Add on-demand distributed endpoint discovery for mesh and primary-secondary nodes. A peer returns only fresh advertisements it can validate against its enrolled, non-revoked peers; the requesting node rechecks every signature against its own enrollment records before importing. Requests use configured HTTPS transports, cap peer fanout and response sizes, and have no background loop. A three-identity test verifies transitive discovery while forged and expired advertisements are discarded; all 17 node tests and strict package Clippy pass. The API E2E now enables nodes.core and verifies authenticated configure/list/discover behavior against an isolated daemon with no peer transports. Full-candidate acceptance remains necessary for claims beyond this control-plane path.

- After adding SFTP/S3/SMB Files-root routing, the complete `nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 make release-preflight` passed on 2026-11-02: formatting, Prettier, docs, packaging, strict workspace Clippy, all workspace tests, acceptance-harness tests, `cargo audit`, optimized daemon build and performance budgets. Measurements: 22.51 ms median startup (29.32 ms max), 15.38 MiB RSS and 83,255 gzip bytes. The real Garage VM provider E2E also passed Files-root upload, integrity verification, restore into Files, no-overwrite and retention. It used temporary guest files and a loopback-only service; no disk formatting or host disk operation occurred. All CPU-bound work was pinned to logical CPU 2 with one Cargo job. SFTP and SMB real-provider reruns remain outstanding.

- Extend the explicit `files/<path>` source root to SFTP, S3 and SMB, preserve all legacy unprefixed data-root paths, and route S3 restore destinations under `files/<name>`. Reject empty/dot-only selections so the prefix cannot silently select the entire Files root. The SFTP (10), S3 (17), SMB (4), and local backup (14) unit suites pass (45 tests total); strict Clippy passes for all four backup modules and the daemon; `make api-e2e` passes against temporary state. The complete 2026-11-02 signed-candidate acceptance has since passed the SFTP and SMB guest E2Es using those Files-root paths; the Garage provider E2E passed Files-root upload and restore. All CPU-bound commands were `nice`-lowered, pinned to logical CPU 2, and limited to one Cargo job.

- The Wasmi plugin adapter now accepts operation JSON through bounded guest memory and validates the JSON result. A signed-generation daemon test invokes a v2 guest through registration; legacy v1 behavior remains covered. The focused run passes 18 Wasmi runtime tests, 3 SDK tests, 45 `corec` tests and 16 daemon tests; Clippy passes for the runtime/SDK, the daemon checks, and the `wasm32-unknown-unknown` SDK release example builds. WAT coverage checks ABI negotiation, JSON round-trip, malformed/out-of-bounds results and payload limits. The full workspace preflight was rerun on 2026-10-31 after the plugin UI updates; its outcome and performance numbers are recorded below. All compilation/test work used one Cargo job pinned to logical CPU 2; no VM, physical disk or network test ran.
- Plugin operations can return an allowlisted JSON component tree which the shell renders with native DOM nodes. The UI rejects unsupported component types, unsafe operation IDs, over-deep trees and malformed forms/tables, and renders plugin-provided text only as text. DOM interaction coverage now verifies buttons and forms route typed values through the existing authorized operation call, empty numeric inputs do not silently become zero, and tabs switch their selected panel. A duplicate `TestElement` declaration in the UI harness was fixed; the fresh `nice -n 19 taskset -c 2 npm run check` passes. Docs and scoped diff checks pass. A live browser run for the component renderer remains outstanding. No HTML, browser script or host disk operation was involved.
- On 2026-10-31, the current worktree passed `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight`: formatting, Prettier, documentation, packaging, strict workspace Clippy, all workspace tests, acceptance-harness tests, `cargo audit`, optimized daemon build and performance enforcement. Measurements: 11.39 ms median startup, 25.82 ms maximum, 15.27 MiB RSS and 76,616 gzip bytes. The dedicated Btrfs migration VM E2E passed injected receive-failure cleanup, explicit stale-copy recovery, and a scoped purge that deletes one managed subvolume while retaining its sibling; it used guest-only loop images and cleaned its guest state. The Docker/Podman adapters now forward each declared volume root during purge; both adapter Unix-socket tests, package Clippy, UI checks and docs checks pass. The separate Docker guest script is updated for explicit volume selection but has not been rerun because the test administrator credential is not present in this shell. No host disk was touched; all CPU-bound work used one logical core.
- Fresh 2026-10-31 `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed after plugin declarative UI form validation: workspace formatting and Prettier, docs, packaging security, strict Clippy, all workspace unit/doc tests, acceptance-harness tests, `cargo audit`, optimized daemon build, and the enforced resource budget. Performance measured 11.62 ms startup median (23.23 ms max), 15.03 MiB RSS and 81,803 gzip bytes. This was host-local preflight only; it did not create a signed candidate or rerun the VM acceptance matrix. No host disk or network configuration was changed.
- Latest Linux V0 acceptance completed all 34 steps on one signed candidate; see the exact record, artifact digest, and limits above. The focused measured-latency fallback test passed 20 consecutive runs after fixing its whole-second boundary. The Kanidm HTTPS OIDC browser scenario passed both standalone and inside the complete matrix after synchronizing its password input with the Docker PTY. A targeted `aarch64-apple-darwin` cross-check also passed for platform detection, SnapshotFS types, and SecretStore's macOS code. A full workspace cross-check from Linux stopped at `libsqlite3-sys` because the host `cc` does not support Apple's `-arch arm64` and `-mmacosx-version-min` options; actual SDK-dependent macOS validation still requires the native runner.
- An earlier full matrix on 2026-11-02 passed before the latest corrected discovery-count assertion. It used candidate `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.3Y3tRLIU`; its artifact and metrics are retained as historical evidence. The newer acceptance record above supersedes it and includes the corrected three-node gate. Both runs were limited to one logical CPU and disposable guest storage; no physical host disk or host network configuration was changed.
- Generation deployment uses a daemon-wide async mutation lock across plugin install, plugin removal and generic activation, plus a root-owned `flock` held by `homekhelper-buildd` for the full staging/activation run. The worker validates the generation root and lock file and refuses symlink roots/lock files. Repeated starts of an already active job return status without starting the worker again. `cargo test -p homekhelperd` passes all 22 tests and strict daemon Clippy passes; `cargo test -p homekhelper-buildd` passes all 10 tests, including a distinct child-process lock test and symlink refusal, and strict buildd Clippy passes. The worker also cross-compiles for `aarch64-apple-darwin`. A fresh-source `tools/buildd_vm_e2e.sh` run passed against the disposable Debian VM on 2026-11-02: the first attempt exposed that the root worker rejected the daemon's new `plugin_operation` job field; this schema compatibility issue was fixed, then the signed install-only job, tampered payload rejection and symlink-safe receipt flow passed. No guest disk formatting was performed. Commands were pinned to logical CPU 2 with Cargo jobs=1. The lock serializes worker processes on one host; distributed coordination between separate HomeKhelper nodes is a separate node feature.
- The real `PluginBuilderClient::remove_plugin` HTTPS path is now covered against a local TLS builder fixture: the fixture verifies the v2 operation, exact base-generation binding and platform target, then returns a signed generation bundle which the client verifies and decodes. The focused test and strict daemon Clippy pass on one core. This validates client protocol wiring, not availability or interoperability of a maintained external builder; the live v2 builder scenario remains outstanding.
- The API removal path now has a successful controller-dispatch test as well as its rejection test. A regular member cannot dispatch it; an administrator with a valid browser session, CSRF token and exact typed confirmation gets a recoverable `plugin_operation: remove` job, and the controller receives the exact job/plugin pair. All 30 API tests, API Clippy and docs checks pass on one core.
- Node endpoint selection now measures actual authenticated HTTPS round-trip latency on explicit request instead of trusting a peer's signed latency claim as the primary signal. Measurements expire after 30 seconds; failed peers are suppressed for the same period, work is capped at 64 peers per call and 8 concurrent probes globally, each with a 3-second timeout, and the persisted observation cache is bounded to 4,096 entries. The focused node suite passes all 15 tests, including misleading advertised latencies, unreachable peers, measured selection and expiry fallback; strict Clippy passes. A separate current-source three-VM E2E also passed real authenticated probes and failover. This follow-up is not part of the recorded 33-step signed-candidate matrix.
- Current `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed after adding the signed local registry publisher. It included full-workspace tests/Clippy, formatting, docs and packaging checks, acceptance harness (2/2), `cargo audit`, optimized daemon build and resource gate.
- After the descriptor-relative source-digest hardening, `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed: workspace formatting/Prettier, docs, packaging, strict Clippy, workspace tests (including 43 `corec` tests), acceptance-harness checks, `cargo audit`, optimized daemon build, and enforced performance budget. Latest sample: 11.78 ms median startup (23.45 ms max), 14.83 MiB RSS, and 73,083 gzip shell bytes. The subsequent 33-step guest matrix passed against this later worktree on one signed candidate.
- The latest complete Linux acceptance used candidate `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.KgUwuGJJ/candidate-artifact.tar`: all 33 gates passed, the archive SHA-256 and installed runtime hashes were verified, and the final three-node gate passed. Its exact results and performance measurements are recorded in the aggregate section above.
- Latest performance measurements from the final release preflight: startup 21.69 ms median (32.64 ms maximum), RSS 15.28 MiB and gzip shell payload 75,064 bytes; all are below targets. Every CPU-bound command was pinned to logical CPU 2 and Cargo used one job.
- After the generation-lock/job-schema changes, `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed the full workspace formatting, Prettier, docs, packaging, strict Clippy, unit/doc tests, acceptance-harness checks, dependency audit, optimized daemon build and enforced performance gates. This current-worktree preflight measured 25.72 ms median startup (41.53 ms max), 15.19 MiB RSS and 82,639 gzip web-shell bytes. The opt-in host Btrfs integration was not enabled because no disposable Btrfs test root was supplied; no physical host disk or block device was tested or modified. The separate signed buildd VM E2E passed as recorded above.
- Latest focused suites: core 24 tests, files 7, archive 6 and plugin API 8. The loopback API E2E now writes a fixture only under its temporary managed-files root, reads it in three ACL-checked chunks through the live API, and verifies the serialized ZIP-download contribution. `npm run check` separately simulates a 2 MiB+ browser download as one-MiB chunks. No VM was started and no physical disk test or block-device operation was run.
- The current UI check passes after adding direct tests that verify parent wildcard ACLs appear in nested file properties, descendant ACLs appear in directory properties, and unrelated rules stay hidden. `npm run check` was pinned to logical CPU 2.
- `corec registry-fetch` now supports overlapping trusted registry keys for operator-managed signing-key rotation and revocation. The 44-test `corec` suite passes, including repeated CLI key parsing, loopback-registry fetch while the new signer is trusted alongside an unrelated previous key, and rejection when only a removed key remains. Package Clippy, formatting, docs checks and `git diff --check` pass on one core. This does not yet provide trust management or plugin installation through the web UI.
- `backup.s3` cleans up completed objects if a later object or manifest upload fails and aborts multipart uploads when completion fails. Its loopback integration tests and package Clippy pass, pinned to logical CPU 2; injected manifest and multipart failures verify failed versions are absent while unrelated and previously completed objects remain. The later Garage VM run uses an isolated, digest-pinned service and ephemeral credentials only.
- The Backups workspace now discovers visible `backup.s3` destinations and wires run, versions, verify and restore actions to their authorized API operations. The UI rejects multi-component restore paths locally before calling the backend; the existing backend still performs authoritative path and no-overwrite checks. `npm run check` verifies the operation wiring and unsafe restore-name rejection on logical CPU 2.
- Full `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed after the S3 failure-cleanup and UI integration: formatting, documentation, packaging, workspace Clippy/tests, acceptance harness (2/2), dependency audit, optimized daemon build and enforced performance budget. This command starts no VM and performs no host disk or block-device operation. Measurements: startup 27.64 ms, RSS 14.71 MiB, gzip shell 66,658 bytes.
- Follow-up generation hardening removes privileged receipt writes from `homekhelper-buildd`; the unprivileged daemon now atomically records success/failure status and safely replaces a planted symlink without changing its root-owned target. Targeted daemon/API/buildd tests, Clippy, UI checks, shell syntax and diff checks passed. A disposable Debian 13 VM E2E passed a signed install-only generation and rejected a tampered payload while proving the symlink target remained intact. This was a focused post-acceptance test using the current daemon binary; it is not part of the earlier 33-step candidate record. CPU work used one logical core and no host disk was touched.
- A no-std guest SDK now matches the existing flat v1 Wasmi imports and runs a Rust/WAT fixture through the runtime. Seventeen targeted SDK/runtime tests, Clippy, formatting, documentation checks and a wasm32 guest release build passed on one core. This does not implement component-model execution, typed guest operation messages or custom UI.
- `corec registry-fetch` is covered by a loopback HTTP integration test that creates an Ed25519-signed index, serves a plugin manifest/payload, fetches a SemVer match, and verifies published bytes and private directory mode. Separate tests reject expired snapshots, unsafe paths/URLs and package metadata tampering. After response and staging-durability hardening, `cargo test --workspace` passes (including 32 `corec` tests), workspace Clippy, formatting, docs, packaging, audit, acceptance harness and the optimized release/performance gate all pass, pinned to logical CPU 2 with one Cargo job. A fresh full Linux acceptance run now passes; see its exact artifact hashes above.
- `corec registry-publish` builds a signed static registry tree locally. Its focused suite passes (34 `corec` tests total), including a loopback round trip from the generated tree through fetch, plus signature/digest verification, no-overwrite, invalid-expiry and symlink-payload rejection. The full workspace release preflight was rerun after the publisher addition and passed, including dependency audit and the performance gate; the subsequent test-only round-trip tightening also passes all 34 corec tests and Clippy.
- QEMU diagnosis: normal QEMU 11 starts two `io_uring_setup(128)` rings even with no guest devices; process-local memlock zero causes both attempts to return `ENOMEM` and QEMU remains alive using fallback polling. `tools/provision_debian13_vm.sh` now applies this rlimit only to its QEMU process. It enabled the successful fresh full matrix above; no host block device or global host setting was touched.
- A minimal QEMU TCG launch still fails before guest boot: `io_uring_setup(128)` succeeds once, then the second call returns `ENOMEM`, even with no virtual disk. The host limit is 8 MiB locked memory; no host setting or disk was changed to work around it.
- At the S3-provider validation point, the full workspace release preflight passed with the loopback test included. Version listing sorts by parsed service `LastModified` timestamps rather than random UUIDs; all 12 targeted unit tests and loopback end-to-end coverage passed. No separately maintained S3 service has been contacted.
- Node-policy hardening adds transactional replacement of imported ACL rules, same-transaction monotonic sequence advancement, and a primary-switch regression case. Targeted `homekhelper-core` (24 tests) and `homekhelper-module-nodes` (14 tests) pass. The full release preflight also passes after this change; all CPU-bound commands used one build job pinned to logical CPU 2.
- macOS cross-compilation of the S3 provider could not be completed on this Linux host: the `ring` build invokes the Linux C compiler with Apple `-arch` flags. `renamex_np(RENAME_EXCL)` is provided by the `libc` crate for Apple targets, but native macOS compilation/runtime testing remains required.
- The Compose image-update UI and rollback workflow have fixture coverage for running/stopped workloads, Docker/Apple Container create-input preservation, malformed/ambiguous inventory, failed stop/start, and catalog-write rejection or response loss. The optimized release preflight passed with that UI included. Subsequent one-vCPU Debian VM runs verified image rollback and a browser-driven published-port edit with Docker and Podman.
- The disposable Debian VM provisioner now requests one vCPU (previously two), matching the one-core test budget. This is a script-only configuration change; no VM was provisioned or booted during this check, and no disk was touched.
- Signed plugin dependency changes pass `cargo fmt --check`, `cargo check -p homekhelperd -p corec`, `cargo clippy -p homekhelperd --all-targets -- -D warnings`, all 7 daemon tests, all 29 `corec` tests, documentation checks, `npm run check`, and the native/WASM generation API E2E. The E2E covers stale persisted dependency disablement, recovery, load ordering, enable/disable guards and lifecycle reload. Current Release daemon/corec build and all Cargo tests used one job pinned to CPU 2; the E2E, frontend checks and documentation checker were explicitly pinned to CPU 2 as well. No VM or disk was used.
- S3 follow-up: `cargo build -p homekhelperd`, all 13 backup-S3 unit tests, both loopback integration tests, and package Clippy pass with one Cargo job pinned to logical CPU 2. `tools/backup_s3_garage_vm_e2e.sh` also passed against the pinned Garage image in the existing one-vCPU disposable Debian VM, exercising the API and SecretStore as well as TLS, backup, listing, verify, restore, and no-overwrite. Only VM-managed temporary files and a temporary container were used; no host disk or public endpoint was touched.
- S3 retention follow-up: all 16 provider unit tests, both loopback integration tests, strict package Clippy, formatting, docs, and shell syntax passed. The real Garage VM E2E passed with `keep_versions: 1`: after two uploads it listed and verified the newest version and confirmed the previous version's manifest was deleted. The temporary Garage container/files were removed; the VM QEMU process was pinned to the same single host CPU during the test and its prior affinity was restored afterward.
- S3 management UI follow-up: the Backups workspace now has a guided destination editor for HTTPS endpoint, bucket/prefix, transfer limit, SecretStore key references, enabled state, and optional retention. It warns and asks for confirmation before enabling remote pruning; removing a plan explicitly preserves its remote objects. `npm run check`, Python compilation, docs checks, and `make ui-vm-e2e` passed; Chromium created, reopened/verified, and removed a destination while checking the warnings and reference-only credential fields. The browser scenario ran against the freshly compiled daemon in the disposable Debian VM.
- The full `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed after the Garage integration: workspace formatting/Prettier, docs, packaging, Clippy, all Cargo tests, JavaScript syntax, acceptance-harness checks, dependency audit, optimized daemon build and performance gate. Current performance: startup 17.42 ms, RSS 14.56 MiB, gzip web shell 66,807 bytes. Every CPU-bound command ran on one logical core; no physical host disk was accessed.
- Historical `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed on 2026-10-28 after workload-storage inspection, source-tree digest hardening (38 `corec` tests), Samba account removal, and session-bound WebAuthn elevation. It passed formatting, workspace Clippy and tests, docs, packaging, JS syntax, acceptance harness (2/2), `cargo audit`, optimized daemon build, and enforced performance budget. Measurements: startup 30.97 ms, RSS 15.09 MiB, gzip web shell 67,957 bytes. The newer full acceptance run above uses the later code; platform-specific physical security key and native APFS validations remain outstanding. All CPU-bound commands were limited to logical CPU 2 with one Cargo job; no host disk test or block-device operation was run.
- The updated `make passkey-vm-e2e` passed in a freshly provisioned Debian 13 QCOW2 VM after `make install-vm-e2e` installed the test artifact. Chromium's virtual authenticator registered a credential, signed in, proved a valid old-session elevation assertion is rejected after a new same-user browser session replaces it (401), then completed password-plus-passkey elevation in the new session (200) and received a bounded-expiry token. The Debian installer test also verified systemd service boundaries and privileged-helper root-peer rejection. VM has one vCPU; host builds were run with one Cargo job pinned to CPU 2. Its ext4 root was admitted only with the existing explicit development override; this did not validate Btrfs or touch a physical disk.
- `npm run check` passes with stack-membership compensation fixtures. Tests simulate a detach that mutates runtime state but loses its response, a stack upsert that commits before its response is lost, and failed compensation. They verify read-after-write recognizes a committed stack, a failed new-stack write detaches any workloads already connected, previous network membership and metadata are restored on update failure, and unsuccessful restoration is reported. These are UI logic fixtures; Docker/Podman runtime-backed stack failure tests remain outstanding. Commands were run on logical CPU 2.
- The latest Chromium `ui-vm-e2e` run passes with real file and group-inheritance ACL coverage: Properties creates an exact-file allow and a folder wildcard for a group; a same-priority deny blocks the exact-file read, the member can still read the nested group-authorized file, a sibling file and writes stay forbidden, and removing the deny restores only the direct read. The test removes its fixtures on success and clears prior prefixed fixtures before a retry. The browser E2E and remote commands were pinned to logical CPU 2; the only filesystem changes were temporary managed-root text files and an empty fixture folder inside the disposable Debian guest, removed by the test.
- After adding the catalog deployment editor, the current Apps UI was installed into the existing disposable one-vCPU Debian 13 VM. Chromium verified a real published-port edit and confirmed Docker and Podman both kept the edited port and catalog definition through a subsequent failed image start and workload rollback. The runtime, temporary registry, test networks, and service overrides were cleaned after each run. No host disk or block-device operation was performed; CPU-bound host commands used `nice -n 19`, `taskset -c 2`, and one Cargo job for the install build.
- The catalog editor now renders ports, managed storage mounts, and app networks as guided collections, preserves provider-specific extensions through the advanced JSON editor, and applies the backend's maximum row counts. A signed candidate built from the current worktree was installed into the disposable Debian guest. Chromium changed the host port and network through the guided fields; Docker replaced the running workload, and a deliberately broken image replacement restored the edited deployment and catalog. `npm run check`, Python syntax validation, candidate signature verification, and `git diff --check` passed. The later volume-specific browser verification is recorded immediately below. All host work was pinned to logical CPU 2 at `nice -n 19`; no host disk or block device was tested or modified.
- Follow-up Docker and Podman Chromium runs used the installed signed candidate and verified guided port, network, and managed-volume editing in the Apps catalog. Each replacement container had a live managed mount; a deliberately broken image update restored the previous workload and retained the volume definition/mount. Each test removed the workload and purged its uniquely named managed data through the privileged API. Guest-side checks confirmed the test volumes, containers, networks, runtime policy, and service overrides were absent. `npm run check`, Python syntax validation, documentation checks, and `git diff --check` passed. Tests changed only disposable VM state; host work was pinned to logical CPU 2 and no host disk or block device was touched. The full matrix uses the same application candidate; its generic UI/container gates do not specifically exercise this guided-volume edit scenario.
- The complete `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` and 33-step acceptance matrix passed on the latest signed candidate. The UI suite and dedicated Docker/Podman volume-editor browser scenarios also passed; all CPU-bound work used one logical core.
- `corec build --reproducible` now derives a UUIDv8 from the target, source digest, signing key, and ordered payload digests. A regression test built two identical signed generations and compared their manifest bytes, verified both signatures, and confirmed a changed payload receives a different ID. All 39 `corec` tests, targeted Clippy, workspace formatting check, docs check, and diff check passed with host CPU work pinned to logical CPU 2 and one Cargo job. At that stage, compiler-output reproducibility had not yet been tested; the later independent same-host result is recorded below.
- The 2026-10-30 candidate includes the deterministic generation-manifest change, the reused-VM admin recovery handling in the acceptance harness, and the configurable timeout for Kanidm's first-login migration. The 39 `corec` tests and full 33-step matrix passed. Independent optimized binary comparison was performed later and is recorded below.
- Source digesting now opens each file relative to pinned workspace/parent directory descriptors on Unix, rejects parent and final symlinks plus non-normalized paths, verifies regular-file type, caps reads at 64 MiB, and rejects a changed-size read. Four focused tests cover regular files, final/parent symlinks and traversal. All 43 `corec` tests, targeted Clippy (`-D warnings`), and formatting checks pass with Cargo limited to one job on logical CPU 2. A frozen compiler-input snapshot remains open.
- Candidate archive construction is centralized in `tools/reproducible_archive.sh`; `tools/reproducible_archive_test.sh` verifies byte-identical tar output across source timestamp and permission variation. The latest 33-step candidate includes this packer and the regression test. The subsequent same-host binary comparison is recorded below; cross-toolchain and cross-architecture reproducibility remain unverified.
- A separate `tools/reproducible_build_check.sh` run built optimized `homekhelperd` and `corec` from two independently extracted normalized source trees using the same Linux host, Rust toolchain and locked dependencies. Both executable pairs were byte-identical: `homekhelperd` SHA-256 `5bb2bfd0f8760e82c27f37a4db26d978115f4169d10b5cb74af0f98db3f92750`; `corec` SHA-256 `e82bd8d37cc94ab97fa4dfc3dcab9e5cd327cd23a07e4059c7083441cb4a9080`. This is scoped same-host evidence only; cross-host/toolchain and hermetic input guarantees remain open.
- A fresh local `CARGO_BUILD_JOBS=1 nice -n 19 taskset -c 2 make release-preflight` passed after the reproducibility check was added: formatting, Prettier, docs, packaging, workspace Clippy/tests, the acceptance-harness tests, `cargo audit`, optimized daemon build and enforced performance gate. Measurements: 11.40 ms median startup, 25.09 ms maximum, 14.82 MiB RSS and 73,083 gzip bytes. No VM, block device or host disk test ran. The dedicated reproducibility job is now required in CI but has not yet run on GitHub.
- The SFTP batch adapter now rejects `*`, `?`, `[` and `]` in local or remote paths because OpenSSH batch mode performs glob expansion after quote parsing. Regression tests preserve supported spaces/quoting and verify every rejected metacharacter. All 7 focused SFTP tests pass, and real uploads through the daemon to a disposable Debian OpenSSH SFTP server succeeded; the acceptance run removed its temporary SecretStore key using `homectl secret delete`. Failure-injection and broader provider coverage remain.
- `devices.core` now exposes live macOS USB inventory through a fixed on-demand `/usr/sbin/system_profiler` invocation. The process is killed after 15 seconds, output and parsed device counts are bounded, and serial numbers are omitted. Linux fixture tests cover nested devices, malformed identities, duplicate locations, depth/count/output bounds. Linux package tests and Clippy pass; native macOS execution is pending because SSH to `codex-mac` returned connection refused.
- `tools/caddy_vm_e2e.sh` now extends its disposable guest check through actual TLS termination: secure cookie attributes, authenticated session, missing-CSRF rejection, valid-CSRF acceptance, and HSTS. The script preserves an existing systemd override and restores it on exit. This expanded scenario passed on the existing one-vCPU Debian acceptance VM; cleanup restored Caddy configuration, removed the test override, and purged Caddy packages installed by the test. The integration administrator password was reset through the supported local recovery CLI to a fresh random test credential.
- `homectl secret delete <namespace> <key>` now removes one SecretStore entry only when the caller supplies the explicit destructive-action acknowledgement flag. CLI parsing and acknowledgement tests pass. The updated real SFTP E2E used this command to remove its unique temporary key after the transfer. The subsequent full one-core `make release-preflight` passed formatting, Prettier, docs, packaging, workspace Clippy/tests, acceptance-harness tests, `cargo audit`, optimized daemon build and the enforced resource budget: startup 11.61 ms (23.94 ms maximum), RSS 14.93 MiB and web shell gzip 73,083 bytes.
- A fresh 33-step Linux V0 acceptance matrix passed on one signed candidate after the S3 retention and secret-delete changes. Record: `/home/DrapNard/.cache/homekhelper/acceptance/homekhelper-acceptance-record.YCGWZp7p`; candidate archive SHA-256 `199fbbb06a8a6b73045897b1f792f4d833c4e16d96b6a10ae0b935056f190fae`. All gates used the verified archive. The Btrfs disk was a guest-only QCOW2 at `/dev/vdb`; QEMU and CPU-bound host work were pinned to one logical core. No physical host disk or host network configuration was touched. The release preflight measured 32.15 ms median startup, 34.66 ms maximum, 15.03 MiB RSS and 73,083 compressed UI bytes.

- App deployment edits now remap only existing proxy publications whose upstream matches a Compose-managed published host port; unrelated/manual routes remain unchanged, and a removed or ambiguous managed target is rejected before runtime mutation. New publications retain the selected adapter ID; legacy routes without one are migrated only when exactly one Caddy/Traefik adapter is visible, otherwise workload editing fails closed before changing the runtime. A proxy apply failure or lost API response restores the saved route, after which the existing workload rollback restores the container and catalog. UI logic checks cover route planning, missing-host-port rejection, ambiguous legacy adapters, provider apply failure and committed-write response loss. Reverse-proxy model tests cover legacy JSON compatibility and adapter-ID validation (4 tests total); `npm run check`, strict Clippy for the core/Caddy/Traefik crates, formatting, docs and `git diff --check` pass. No live proxy VM test was run for this change; CPU-bound work was pinned with `nice -n 19` to logical CPU 2 and Cargo used one job.
- After those changes, `nice -n 19 taskset -c 2 env -u HOMEKHELPER_RUN_BTRFS_INTEGRATION -u HOMEKHELPER_BTRFS_TEST_ROOT CARGO_BUILD_JOBS=1 make release-preflight` completed successfully: formatting/Prettier, docs, packaging/reproducible archive, full workspace strict Clippy, all workspace unit/doc tests, acceptance-harness tests, dependency audit, optimized daemon build and enforced performance budget. Measurements: 24.55 ms median startup (31.23 ms max), 15.42 MiB RSS and 84,082 gzip bytes. The opt-in Btrfs integration test was explicitly disabled; no VM, block-device or disk-format test ran. All CPU-bound work was pinned to logical CPU 2 and Cargo used one job.

Update this file as implementation and evidence change. Never mark a row DONE based only on compilation, mocks, or documentation.

- Backup staging now copies and hashes each file through one opened handle, uses no-follow opens on Unix, creates staged files exclusively, syncs payloads, and rejects changes detected between pre-read and post-read metadata. The backup module suite passes all 16 tests, including symlink refusal and concurrent-size-change detection; this does not provide point-in-time consistency across a whole tree, so SnapshotFS/backup coordination remains open.

- After the backup-copy hardening, full workspace `cargo test --workspace`, strict `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo fmt --all -- --check` passed. `HOMEKHELPER_RUN_BTRFS_INTEGRATION` and `HOMEKHELPER_BTRFS_TEST_ROOT` were explicitly unset for the test run; no VM, disk-format, block-device, or physical-disk test ran. All CPU-bound work was pinned to one logical CPU.

- A direct browser inspection of the local UI reached first-run administrator setup rather than an authenticated file workspace. No account/password was created, so the PDF feature is covered by UI harness tests only; live browser verification remains pending.

- Central managed-opener ACL enforcement is covered through the actual API handler: a user with opener capability but no `file.read` is denied before plugin invocation; granting the exact file ACL allows invocation. The confined-path helper rejects absolute, parent, duplicate-separator, empty and control-character paths. All 32 API tests, API strict Clippy, formatting, docs checks and diff checks pass on one core.

- The complete `nice -n 19 taskset -c 2 env -u HOMEKHELPER_RUN_BTRFS_INTEGRATION -u HOMEKHELPER_BTRFS_TEST_ROOT CARGO_BUILD_JOBS=1 make release-preflight` passed after managed-file opener read/write ACL enforcement and safe component-tree rendering. It covered formatting/Prettier, documentation, package checks, workspace Clippy with undocumented-unsafe warnings denied, all workspace tests, acceptance-harness tests, `cargo audit`, optimized daemon build and the performance gate. Measurements: 22.71 ms median startup (31.3 ms max), 15.29 MiB RSS and 84,979 gzip bytes. This did not run the 33-step signed-candidate matrix or any VM, Btrfs, block-device, disk-format or physical-disk test. All work was pinned to one logical CPU with one Cargo job.
- The latest combined worktree subsequently passed `nice -n 19 taskset -c 2 env -u HOMEKHELPER_RUN_BTRFS_INTEGRATION -u HOMEKHELPER_BTRFS_TEST_ROOT CARGO_BUILD_JOBS=1 make release-preflight`: formatting/Prettier, docs, packaging/reproducibility, workspace Clippy, workspace tests, acceptance-harness tests, `cargo audit`, optimized daemon build and enforced performance budget. Measurements: 41.82 ms median startup (60.8 ms max), 15.43 MiB RSS and 86,721 gzip bytes. The opt-in Btrfs integration was disabled. One logical CPU was used throughout.
- The separate latest-source `make release-preflight` also passed with one core: 41.82 ms median startup (60.8 ms maximum), 15.43 MiB RSS and 86,721 gzip bytes. The optional Btrfs integration was disabled in that preflight; real Btrfs tests ran separately on the explicitly attached guest QCOW2.
- On 2026-11-16, local account administration gained UI/API role promotion and demotion. Role changes and credential revocation are transactional, final-admin changes are refused, and the current workspace Rust suite plus browser interaction harness pass. The Debian browser run exercised role changes on the preceding candidate, before the latest local account/group refresh edits; an authenticated fresh-candidate run that combines role changes, group/app visibility and file ACLs remains outstanding.
- On 2026-11-16, the current worktree passed the complete locked/offline workspace test suite and `make check` with Cargo limited to one job and CPU work pinned to logical CPU 2. `make check` covered Rust formatting, Prettier, all 50 Markdown documents, packaging/recovery/reproducible-archive checks, strict all-target Clippy (including undocumented-unsafe lint), and all UI interaction/accessibility checks. The installed Compose editor harness also passed. A disposable Debian guest running candidate SHA-256 `4a2226820cde2baf2766b195469e292f3b805a70991da5cb327504dc21a716ad` passed Docker and Podman browser UI flows and the isolated OpenVSCode Docker/Podman runtime lifecycle. Its editor ticket returned HTTP 303, unauthenticated access returned 403, and the workbench loaded; the CDP WebSocket handshake observation timed out and remains unverified. The VM was shut down cleanly and its QCOW/logs retained under `/var/tmp/homekhelper-container-caddy-1794835636-139685-18278`. That candidate predates the latest local edits and is not evidence for those exact bytes.
- The current source adds transactional admin-role changes with final-admin protection and revocation of sessions/API/elevation credentials; SMB backup bottom-up directory syncing before publication/retention; rejection of Btrfs backup sources containing nested subvolumes; per-client node affinity keyed by trusted, canonical source IP; a bounded capability-gated WIT/WASM logging host call; recovery refusal to overwrite post-interruption operator changes; and explicit add/remove/reconcile flows for installed Compose stacks. Host unit/UI/packaging tests pass for the current source. These latest source changes have not yet been packaged into and installed from one fresh signed Debian candidate. No physical disk or host firewall was modified; macOS tests remain off.
- On 2026-11-18, nested WIT record bindings now generate bounded declarative forms, and the browser fixtures cover their typed inputs. The signed-builder cleanup regression was fixed: private staging trees containing read-only registry payloads are made removable only within their exact work directory; base payload reconstruction now preserves plugin extensions and replaces only validated files in the private unsigned generation tree. Linux container units now bind their lifecycle to registered managed storage mounts, and Stop falls back to the fixed runtime command only when systemd reports the unit inactive while the container is still running. Validation passed: `cargo test --workspace --locked --offline`, `make check` (workspace strict Clippy, packaging/docs, UI/accessibility/browser fixtures), `npm run check`, and strict targeted Clippy; Cargo and host CPU work used one logical CPU. The disposable Btrfs VM was not started because the cached test image could not be confirmed, so live systemd/Btrfs container supervision remains unverified. These exact changes have not yet been rebuilt and installed as a fresh signed Debian candidate. No host disk was touched; macOS tests remain off.
- On 2026-11-18, Linux hardening added transactional logout cleanup for corrupt elevation rows, bounded typed native JSON SDK invocation, surfaced failed managed-volume cleanup, removable-backup mount rechecks before publication/retention, retry-safe Cloudflare record creation, rotating node endpoint batches, durable installer rollback syncing, stale Compose/proxy pre-mutation detection, and accessible focus/error states for generated numeric plugin forms. The test DOM now models focus and ARIA attribute removal. Validation passed for the complete workspace (`cargo test --workspace --locked --offline -j1`) and `make check`: strict all-target Clippy, formatting/Prettier, docs, packaging/recovery checks, and web interaction/accessibility suites. Work used one logical CPU. A fresh signed Debian candidate and disposable VM verification of these exact bytes are still outstanding; live Cloudflare credentials/propagation and stable removable-device identity across same-mountpoint swaps also remain unverified. No disk or external network was touched; macOS tests remain off.
- The pushed source at `8a2e6b1` passed a fresh one-core `make release-preflight` on 2026-11-18, including workspace tests, strict Clippy, packaging/recovery and reproducible-archive checks, acceptance-harness tests, `cargo audit`, optimized daemon build, and enforced performance budget. Measurements: 11.20 ms median startup (21.92 ms maximum), 18.76 MiB RSS, and 159,738 gzip bytes. Optional Btrfs integration was explicitly disabled; this preflight did not install that candidate in a VM or exercise external services.
- A fresh signed candidate from clean commit `15d4d4034546e658b5d704782d0174a1ca5d60fb`, archive SHA-256 `33e9c3a7476161eca48857fa71dd2166af9087af5ee30389a701fd0de3256eb3`, passed `tools/verified_install_vm_e2e.sh` in a disposable Debian 13/KVM guest on 2026-11-18. The guest verified install and upgrade health, signed-artifact tamper rejection, failed-upgrade rollback, and recovery of an interrupted update; all checks used the same signed candidate. The 24 GiB guest used ext4 and one QCOW2 disk, with QEMU pinned to one vCPU, `restrict=on` networking and SSH forwarded only to localhost. The guest shut down cleanly. Evidence: `/var/tmp/homekhelper-release-final-24g/verified-install-vm-e2e-rerun.log`; candidate and signature are preserved under `/tmp/homekhelper-verified-candidate.o6TLuhi0`. This predates the currently uncommitted agent changes, so those exact changes still need their own signed-candidate run. It did not test Btrfs or external providers; no host disk was formatted or modified.
- After that candidate, current Linux changes added unique-mount-identity checks for removable backups, orphaned PCP lease reporting, signed all-member activation proposal validation, primary-transfer epoch overflow rejection, transactional typed-builder service enable/disable rollback, and Compose route/exposure stale-state detection. Focused offline tests passed for `corec` (91), nodes (84), removable backup (16), and the touched PCP provider; `make check` passed formatting, Prettier, 50 docs, packaging/recovery contracts, strict all-target Clippy, and browser/accessibility UI suites. This working source has not yet been committed or built into the fresh signed candidate described above. Crash failover remains disabled until a rollback-resistant cluster-activation provider and persistent fencing implementation are registered; Compose still has a server-side compare-and-swap gap between its final UI snapshot and first mutation. Real PCP router behavior and external DNS/firewall remain unverified.

- Follow-up Linux work closes the Compose external-route compare-and-swap window and persists a write-ahead recovery journal before state/provider mutations. Pending recovery blocks further exposure changes; administrators can inspect and explicitly compensate after restart, with ACL revalidation and protection against overwriting later state. Added a focused journal/transaction test. The Consul path now has validated explicit configuration, an independently pinned signed membership anchor, SecretStore token reference, and administrator-triggered observation only; it does not affect ACL enforcement or enable transfer/failover. The Docker Btrfs E2E now checks systemd workload binding and mount-loss refusal, the SFTP E2E covers lost mkdir/rename responses, and builder proxy packaging now limits methods/concurrency. Validation on 2026-11-18: locked/offline workspace tests passed before the final Consul constructor cleanup; targeted nodes/config/exposure suites passed after it (nodes 93, config 30, exposure 19), full workspace strict Clippy passed, `npm run check`, formatting, docs, packaging, browser and script checks passed. A fresh signed candidate from these exact changes and its VM installation have not yet run. Production crash failover is still disabled; real router/provider interoperability and an operator-hosted remote builder remain outside this local verification.

- On 2026-11-19, the pushed single-node Linux source at `9ebe32660f672cd1697faa6d8b90f2560a9cd87f` was built into a fresh signed candidate (archive SHA-256 `9c117902ae536e1d17ff0d761b0a606e70ed082017795975eb9737ad388318f5`) and installed in a disposable Debian 13/KVM guest. The installed daemon hash exactly matched the candidate, both systemd services were active, health was `ok`, and the privileged helper rejected root invocation. The candidate then passed the Podman API/helper E2E: an uncached immutable BusyBox image was pulled, Podman lifecycle/networks and Compose catalog import were exercised, Btrfs app subvolumes and compression changes/recompression were verified with unchanged file SHA-256, starts failed closed while the managed Btrfs mount was absent, and selected-volume purge preserved its sibling and was idempotent. Collision failure left no allocated volume; cleanup left zero containers and managed subvolumes. The disposable guest used ext4 for `/` and a separate attached Btrfs QCOW2 device for container data, so this validates the managed-volume path but not Btrfs-root SnapshotFS activation. VM and scratch disks were copy-on-write overlays; original host QCOW2 files were untouched. The guest was shut down cleanly.

- On 2026-11-19, additional single-node Linux hardening landed in the worktree: installed Compose catalog updates now revalidate dependent stacks transactionally and retain declared volumes; stack actions verify runtime convergence and report observed state after lost responses; Btrfs volume rollback/retirement requires a root-owned published migration receipt; SFTP restore rechecks destination and per-file ACLs immediately before publication; local group edits preserve verified OIDC groups; elevation issuance cleans corrupt rows; Docker Hub resolution requires the requested canonical repository and an immutable SHA-256 digest; builder cache saturation is rejected before an expensive build while cached responses remain replayable; installer recovery always performs bounded health verification even without curl; external Compose route replacement now uses preflight, a VPN-only staging state, CAS journaling and compensation. Focused validations passed: privileged receipt tests (6), Apps stack/catalog tests (2), SFTP suite (28), Docker Hub suite (9), external exposure suite (23) plus daemon rollback test (1), corec idempotency test (1), auth identity/step-up tests (2), installer recovery/health/packaging shell tests, Compose/admin UI tests, full Rust formatting and Prettier. This tranche is now included in the fresh signed `687e9ba` candidate and passed Podman/Caddy browser acceptance; no macOS, host-disk, public DNS, NAT or firewall test ran.

- Follow-up single-node hardening on 2026-11-19 adds Unicode-scalar `char` support to WIT-generated input schemas and validation; restores the prior TPM wrapper if a replacement fails verification; reclaims only old, provider-named removable-backup staging directories through the pinned destination; makes Caddy/Traefik preflight validate saved routes instead of reporting misleading `authorized: true`; and lets Docker Hub catalog entries select Docker or Podman. Focused tests passed: plugin API (30), SecretStore (39), removable backup (23), Caddy (2), Traefik (2), `corec` (100), auth (32), local backup (27), shares (21), privileged helper (125), and Apps (41); Docker Hub and admin UI Node checks, formatting, and diff checks also passed. Cargo and native build work was serialized on one CPU. The first privileged run used `/dev/shm` for test fixtures, which is intentionally forbidden by host-filesystem policy; rerunning with `/tmp` passed all 125 tests. No physical disk, TPM device, VM, macOS, or external network was touched. These latest changes still need a fresh signed-candidate installation check before they can be treated as release evidence.

- The next single-node audit fixed additional concrete failure modes: Compose now rejects unsupported volume suffixes and unused named volumes instead of silently losing their semantics; Caddy and Traefik apply only their own routes; login/session creation is atomic with password verification and session bounds; Btrfs migration retry finishes source-snapshot cleanup after publication; S3 restore rechecks every file ACL immediately before publication; plugin install/activation/recovery use process locks; installer diagnostics cover privileged recovery/health script digests; and admin UI rereads state after lost mutation responses. Samba rotation now has explicit shared-secret-reference regression coverage. Validation on this source: `make check` passed (strict workspace Clippy, formatting/Prettier, docs, packaging/recovery, and browser/UI fixtures); `make test` passed across the workspace, including 56 acceptance-harness and 4 WebSocket diagnostic checks. The one failed workspace run exposed an outdated SMB snapshot fixture, which was corrected before the passing rerun. All host work used one CPU; no disk, VM, macOS, or external network tests ran. The current source still needs a fresh signed candidate and disposable Debian install/browser run before release sign-off.

- On 2026-11-26, signed candidate `1b7f404` (archive SHA-256 `66c8f0d681154aa2aba52742b620d586e65853abece090b15a075856b3264640`) passed the Debian 13 installer/upgrade and Podman Compose migration browser E2E in the disposable KVM guest. Installed daemon and served `web/app.js` hashes matched the signed archive; both systemd services were active, health was `ok`, and the privileged helper rejected root invocation. The browser scenario first injected a lost response after the second committed Btrfs volume copy and verified complete rollback; the subsequent run committed both volume moves, replaced and restarted both containers, preserved source data and xattrs, applied `zstd`, and retained the Podman network. The first browser run hit a test-only false negative because its broad selector mistook the persistent Docker Hub editor for the Compose editor after a successful save; the test now tracks the actual Compose editor node, and the rerun passed. Test-only sparse images, loop mounts, containers, and the temporary systemd drop-in were cleaned from the guest; the daemon remained healthy. Work was pinned to one logical CPU. No host physical disk, external network, or macOS test was used.
- Follow-up source work after that signed candidate fixes a safety false negative in managed-volume consumer checks: bind paths with a missing component followed by `..` are now normalized while existing prefixes are canonicalized, so purge, recompression and retirement checks see paths that resolve back into a managed subvolume. The focused privileged-helper overlap tests pass (2/2) on one CPU; no disk integration test ran.
- Compose recovery now has an explicit, non-destructive resolution for an `applying` journal with no safe replay target. It requires `app.stack.manage`, fresh administrator step-up, exact stack-bound confirmation and a note; the journal records who reviewed it, uncertainty acknowledgement and `rollback_performed=false`, remains inspectable, and only then stops blocking future changes. Replayable and non-applying journals are rejected. The focused apps/API suites pass (49 + 91), including revision conflict, invalid confirmation/note/phase, elevation, audit retention and stack-reuse coverage. The UI offers explicit review and does not claim rollback.
- Additional current-source fixes cover failed old-secret cleanup after Samba password-reference rotation (the admin UI identifies the exact SecretStore key left behind), 44 px mobile user/group creation controls at 390 px and 320 px, and event-driven removable-backup refresh after HomeKhelper mount/unmount/recovery operations. Storage events contain no paths or IDs; the backup UI re-queries through its existing ACL-filtered API without polling. Focused Samba, Compose, removable-backup and Chromium mobile UI checks pass.
- WIT integer bindings now have a generated SDK fixture spanning signed/unsigned 8/16/32/64-bit fields, optional values and lists. Boundary round-trips and out-of-range rejection pass with three `corec` tests and one SDK test on one CPU. Browser recovery now submits a wrong code before the valid one; the isolated loopback HTTPS Chromium gate passes wrong-code and CSRF rejection, session revocation, single-use recovery code and replacement-password sign-in. Temporary state/certificates were removed.
- At the time of that follow-up, the exact source changes had not yet been rebuilt into a fresh signed Debian candidate. A configured public APT/RPM feed and release signing trust root still do not exist; there is no safe unauthenticated one-line remote installer. Fedora enforcing remains intentionally refused until a narrow SELinux policy is implemented and tested for its real service domains. No host disk, macOS target or external network was tested during that follow-up.

## Follow-up verification — 2026-11-26

- Commits `967ade6` and `37ca620` close the host-filesystem listing ACL leak, make the protected-file UI obey the configured elevation duration/passkey policy, keep signed-generation deployment status accurate while the admin settings view is open, and add a read-only Fedora SELinux readiness report. `files-host` tests pass 6/6 on one CPU; UI interaction checks and the Fedora readiness regression pass.
- A fresh signed candidate from clean commit `37ca620372cf57170ca465d48934751f37e91de2` was verified and installed in the disposable Debian 13/KVM guest. Candidate archive SHA-256: `4ac138760ae502eac099009e72f823311367f47edfef0a3dac9b9473685d2d9c`; signed debug daemon SHA-256: `fdfe70f2f85c256450f48aaad6e9c7ff441978116cf8e5ad8f2e38cb6ed94d73`. The same artifact passed initial install health, signed upgrade, tamper rejection, failed-upgrade rollback, and interrupted-install recovery.
- The candidate then passed `tools/buildd_vm_e2e.sh`: cookie/CSRF-authenticated generation intake, root-worker signature verification, install-only completion without switching the active generation, altered-payload failure, and symlink-safe receipt handling. `node tools/web_elevation_test.mjs` also verifies the admin UI's pending-to-completed update polling behavior. The VM used a fresh QCOW2 overlay over the retained Debian image with one vCPU and loopback-only restricted networking; both source image and overlay passed `qemu-img check` after shutdown. No physical host disk, disk formatting, external network, or macOS test was used.
- The signed installer and buildd job path are now verified on this candidate. Production release-key provisioning and public APT/RPM feeds remain absent, so there is still no safe public one-line remote installer. Fedora Enforcing remains refused until a narrowly scoped SELinux policy is validated against real Fedora service domains. Other rows marked `PARTIAL` or `IMPLEMENTED_UNVERIFIED` above remain open; this candidate run is not the full Linux V1 acceptance matrix.

## Single-node Linux follow-up — 2026-11-26 (Compose, worker, recovery)

- Compose now accepts a bounded `x-homekhelper.description` field, preserves it in the app catalog, prints it in `homectl app compose validate`, and renders it as text in the deployment UI. ACLs remain central policy and are not accepted from untrusted Compose documents. The Apps crate passes 52/52 tests and `homectl` passes 15/15, offline on one CPU; UI checks and Rust formatting pass.
- The optional WASM component worker's systemd service can no longer be enabled directly at boot; activation is socket-only. Packaging checks now require its explicit resource and stop bounds and reject a direct `[Install]` target. `tools/packaging_check.py` and the acceptance harness pass (65/65).
- The SFTP final-rename response-loss + `SIGKILL` restart reconciliation scenario already exists in `tools/sftp_vm_e2e.sh`; the previous status row understated it. A contract test now pins that scenario, and both the SFTP and bootstrap docs explain that it is a local OpenSSH guest test with no public SFTP service. The acceptance harness passes (65/65), script syntax and docs checks pass. This records the gate's coverage; it does not claim that this scenario was rerun on the 2026-11-26 candidate.

## Single-node Linux follow-up — 2026-11-27

- Current HEAD `bdbbfc707be811e10294e3e989c14553353ddfd5` adds audit events for `files.host` listings and rejected elevation, flushes newly created Btrfs app/container subvolumes before exposing their bind mounts, and adds an “Open in Files” action after a successful Files-root restore. Podman availability now requires an executable runtime binary. The TPM backend probe checks fixed `systemd-creds` paths by metadata instead of executing the utility from the daemon.
- Fedora 45 Enforcing validated the narrowed SELinux `getattr` rule for the fixed `ssh-keygen` executable and daemon restart after the metadata-only TPM probe. SFTP execution/transfer under Fedora SELinux was not tested, so the installer guard remains disabled. The disposable VM was shut down and its COW checked and removed; the backing image was unchanged.
- `make check` and `make test` both passed after fixing two strict-Clippy issues (nodes bounded-response overflow handling and a feature-gated WASM test helper). `make test` passed the workspace tests, including 75 acceptance-harness checks; one signed native-v4 integration test remains explicitly ignored because it requires building the cdylib. Commands were pinned to one CPU. No physical disk or macOS test was run.
- Compose still refuses removal of a named-volume declaration without an explicit retirement protocol. A safe flow must bind the app/volume revision to helper-verified subvolume identity, prove the workload has no consumers, enforce both app and storage ACLs, and make retirement/catalog update recoverable. Do not remove this guard until that protocol exists. The signed Fedora SFTP execution path and a fresh signed Debian candidate for the current HEAD also remain unverified.

## Single-node Linux follow-up — 2026-11-27 (managed-volume retirement)

- The named-volume guard now has a complete API/UI retirement path for uninstalled Docker and Podman catalog entries. Requests are bound to the original catalog entry and administrator, require `app.manage`, `storage.manage`, and fresh browser elevation, reject active workloads and shared declarations, and require an exact confirmation phrase. Docker/Podman call the typed privileged helper, which records durable volume identity and deletion receipts before changing state; Apps commits exactly one declaration removal and its journal atomically. Retries cover helper-response loss, catalog-commit response loss, acknowledgement loss, and concurrent requests; acknowledged helper receipts are safely reclaimable.
- The admin Apps catalog offers **Retire data…** for eligible entries. It reuses the same request snapshot after an uncertain response and does not depend on WebCrypto, so it works on the default local HTTP origin. The server remains the authorization boundary.
- Validation on this source: `make check` and `make test` both passed, with Cargo work restricted to one logical CPU. The workspace run passed the API, Apps, helper, Docker/Podman and other tests, 75 acceptance-harness checks, and 4 WebSocket diagnostics. No real app volume was deleted and no disk integration test was run. A fresh signed Debian candidate and the production-shaped Fedora SFTP test remain unverified.

## Single-node Debian follow-up — 2026-11-29 (Docker and Podman browser deployment)

- The signed Debian candidate built from `98ba616` (archive SHA-256 `3d46913f6c1d7f72d1580eba417b246e8dd7b8f1f02adf6d2a885141c9341bda`) passed the real Chromium container-management flow with both Docker and Podman in the disposable Debian 13 Btrfs VM. Each run imported a Compose definition through the web UI, deployed the service, rejected a bad image update, replaced the image, edited its published port, verified the live Caddy HTTPS route reached the container, then decommissioned the app and route. Logs: `/var/tmp/homekhelper-caddy-docker-final.log` and `/var/tmp/homekhelper-caddy-podman-final.log`.
- The browser fixture now retires declared managed-volume records through the same elevated API flow as an administrator before removing its catalog entry, checks and cleans stale workloads/networks, and reports useful HTTP errors. Python compilation, `git diff --check`, and JavaScript syntax checks pass. The Docker browser run exercised the fixture revision present when it began; the subsequent Podman run exercised the current fixture.
- The guest ran the signed-candidate daemon. For the backup regression checked earlier in the same guest, a separately rebuilt privileged-helper binary was installed through a temporary systemd drop-in; after the browser runs that drop-in and temporary binary were removed, the packaged helper/daemon were restarted, health returned `ok`, both services were active, and neither runtime retained test containers. This combined runtime evidence does not claim that the signed archive contains the newer helper ACL correction; a fresh signed-candidate rebuild and install is still required to verify those exact combined bytes.
- Both UI runs were offline and pinned to one host CPU. No physical host disk, external network, Fedora, SFTP, or macOS test was involved.

## Single-node Debian closeout — 2026-11-30 (signed candidate d5cc1ff)

- A fresh acceptance-signed candidate was built from commit `d5cc1ff28578df78e1e4d9dd1a09d437bc88658f` with one Cargo job pinned to one host CPU. Its archive SHA-256 is `cdd29382f2b67f41204ffecb49826189d2cc1f0686b3a72a84b956fb7f998c21`; the candidate signature and all payload digests verified. This ephemeral acceptance signature is test evidence, not a production update trust root.
- The exact signed candidate passed the Debian 13 Chromium UI suite in an isolated guest state. The signed installer gate then passed install, same-payload upgrade, tampered-payload rejection, failed-upgrade rollback, interrupted-update recovery, diagnostics, and final health checks.
- On the same guest, the signed `plugin-buildd-activation-vm-e2e` passed: a plugin install API request reached the systemd build worker, produced and activated a signed generation through `corec`, and returned a completed job receipt. Postflight confirmed the daemon/helper were healthy, the candidate daemon/buildd/corec hashes matched, and no build job or fixture override remained.
- The same candidate also passed HTTPS passkey and browser-account-recovery tests (invalid code/CSRF rejected, prior sessions revoked, recovery code single-use, replacement password accepted) and the SMB/NFS guest suite. The latter exercised live Samba authentication/rotation/enable-disable/removal and rollback after both Samba validation and NFS `exportfs -ra` failure. Postflight confirmed all four services were active, health was `ok`, and the named test secrets, users, exports and markers were absent.
- The same signed candidate passed the Compose startup-recovery VM gate on the Btrfs-root Debian guest. Two digest-verified local BusyBox fixtures used `--network none` and no volumes; after `SIGKILL` of only the daemon, systemd restarted it, the privileged helper stayed active, both original Podman IDs returned to their names, and the journal reached a terminal state. The install/recovery preflight and service-boundary checks also passed; postflight health was `ok` and no recovery fixture remained. The BusyBox image was downloaded into the disposable guest only.
- A first candidate build exposed an exhaustive-match omission for the new typed host-file read response in `modules/shares`; commit `d5cc1ff` corrected it. The subsequent full workspace and optimized-daemon candidate build passed. Protected host-file editor UI checks, including elevation-expiry lockout, passed locally; Prettier and JavaScript syntax checks passed.
- OpenVSCode diagnostic redaction now covers quoted JSON and assignment forms for API/private/SSH keys and credential suffixes (`e305ddb`); the focused Rust and script tests passed. Compose manual review is tested as a terminal state (`4d3b755`), and the Linux V0 acceptance sequence now includes signed plugin buildd activation (`7c8e035`).
- These results qualify the listed single-node paths on this exact disposable Debian candidate. They do not establish full V1 completion: the broader Linux acceptance matrix, public GitHub release publication and digest-path qualification, full current-source workspace test suite, and remaining partial roadmap areas still require closure. No host disk, public listener, macOS test, Fedora, or SFTP test was used in this run.
- After that candidate run, `make check` passed with Cargo limited to one job and the command pinned to one CPU. It covered formatting/Prettier, all 51 Markdown documents, packaging and installer/recovery harnesses, strict workspace all-target Clippy, and every UI contract fixture. The run exposed two stale Compose test assertions (a boolean comparison and an old eight-second wait); both were corrected in test-only commit `4e3aa66`, and the full check then passed. This does not replace `cargo test --workspace` or a new signed artifact from the documentation/test-only follow-up commits.
- `make test` then passed for the complete workspace, 79 acceptance-harness checks and four Nodes WebSocket diagnostic tests, pinned to one CPU with Cargo offline and one job. The first run found only an outdated acceptance assertion expecting OpenVSCode's earlier redaction pattern; it was updated in test-only commit `72b59c5`, and the full command passed on rerun.

## Single-node Debian follow-up — 2026-11-30 (Podman backup, build worker, app discovery)

- The Podman Btrfs VM flow now mounts a child subvolume below `/var/lib` instead of mounting Btrfs top-level there. This keeps the VM's original `/var/lib` permissions intact and verifies the selected preformatted Btrfs device backs the guest mount. The full disposable Debian 13 Podman/Btrfs E2E passed, including volume compression, mount-loss recovery, live-volume backup/restore, shared-volume consumer coordination, and failure cleanup. Postflight found no fixture mounts, containers, networks, or subvolumes and confirmed the daemon/helper stayed healthy.
- The backup tree copier now traverses private snapshot ancestors using search-only descriptors while retaining no-follow checks and a readable descriptor for the final directory. The formerly failing live managed-volume backup/restore path now passes in the Podman VM. A regression covers snapshot ancestors with search but no enumerate permission.
- The root-owned build worker now caps staged generation copies by total bytes, entry count, and directory depth, and opens source files without following links. Focused bounds and symlink tests pass.
- A local loopback Docker Hub fixture now exercises the Podman-only app-store path through a real browser and disposable VM: search, tags, token, manifest digest, ACL preflight, catalog entry, Podman image pull from cache, container creation, and launcher start. The test-only HTTP endpoint feature is opt-in and accepts only a loopback IP; production requests remain HTTPS. This does not claim live Docker Hub interoperability.
- A SQLite close/reopen regression verifies Compose migration recovery journals and runtime identities survive daemon restart. The UI recovery check verifies staging cleanup and rollback completion.
- After updating the stale Btrfs acceptance-harness assertion, the full `make check` and `make test` pass on the current worktree with compilation restricted to one host CPU. This includes strict workspace Clippy, formatting/Prettier, 51 documentation checks, installer/packaging checks, browser/UI contracts, workspace tests, 81 acceptance-harness checks and four WebSocket diagnostic tests.
- These changes have not yet been rebuilt into a fresh Debian release artifact. A public GitHub release asset and Debian VM qualification of the digest-based installer are still absent; therefore the public one-line installer flow is not yet available. Live Docker Hub, full OpenVSCode editing, Fedora/SFTP, macOS runtime tests, and multi-node production reliability are outside the current Debian single-node closeout.

## Single-node Debian focused follow-up — 2026-11-30

- Compose proxy synchronization no longer reads the optional external-exposure provider when editing an app port. The UI regression verifies that only the app-owned Compose route changes, other app and manual sidecar routes remain intact, and a failed Caddy reload restores the original route. Focused UI/API/port tests and Prettier passed.
- The WIT guest SDK now preserves `f32` and `list<f32>` fields, emits float32 schema metadata, and rejects values outside the WIT f32 range at the API boundary. Focused `corec` and API tests plus strict Clippy passed.
- The removable-backup plugin now has a start/stop/restart regression for its existing path-free storage invalidation subscription. All 31 removable-backup tests pass. The roadmapped hotplug implementation was already present; this corrects stale status wording. Its guest USB runner exists, but an old overlay points to a missing backing image, so that guest was not booted.
- The TPM host-E2E script now covers the actual `homectl secret recovery-tpm-rebind` command against only its unique temporary vault, including fail-closed access before rebind and restored secret/0600 checks. The acceptance harness passes 82 checks and the script parses; the physical TPM runner was not executed in this session because its privileged socket is unavailable.
- Chromium UI coverage now exercises keyboard navigation and ARIA state for plugin tabs while running the production tab-destination handler. The browser test, JavaScript syntax, and diff checks pass.
- Installer review found no additional local Debian defect: digest-before-extraction, bounded inputs, recovery, Debian/Btrfs checks and buildd activation are covered. Publishing still needs a public GitHub release asset and a fresh Debian VM qualification of the GitHub-digest path; no separate signing trust root is part of the current design.
- The signed-candidate Btrfs quiescence gate first exposed a fixture issue: the cached Nginx image requests SIGQUIT while the test process handled SIGTERM, and the runner's 45-second wait was shorter than the helper's bounded 130-second Podman-stop operation. The fixture now pins SIGTERM and waits 145 seconds, reporting process, marker, workload and journal state on failure. A direct disposable-guest stop check exited cleanly with code 0.
- A fresh acceptance-signed candidate was built from exact HEAD `658b32c381ef8fbf9c907e520eda85d293657f76`; signature and payload digests verified. Archive SHA-256: `825e3b52d630bb5fd23d161b98b13d3de5515d257db71f3d4eaf138245c7f388`. The exact candidate passed the Btrfs quiescence crash-recovery VM gate: it journaled the exact Podman identity, recovered after helper SIGKILL and systemd restart, retried the same snapshot lease, verified the read-only snapshot payload and removed the lease. This ephemeral acceptance signature is not a production trust root.
- After the runner correction, `CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true nice -n 19 taskset -c 2 make test` passed for the full workspace, 82 acceptance-harness checks and four Nodes WebSocket diagnostics. Documentation checks also pass. No host disk or public network was touched; macOS tests remain off.
- Debian single-node implementation and its historical acceptance-signed Btrfs gate are locally verified. A production release still requires a public GitHub release asset and a fresh VM qualification of the digest-based installer; an operator signing trust root is not required by the current design. Live public Docker Hub, full OpenVSCode editing, Fedora/SFTP, macOS runtime tests and production multi-node reliability remain outside the current Debian single-node closeout.

## Linux hardening follow-up — 2026-11-30

- Host-filesystem elevation now authenticates the browser session, current enabled administrator role, and elevation token in one SQLite transaction. Regression coverage models logout and administrator demotion while an elevation row remains.
- Storage format/RAID preflight now fails closed if `lsblk` returns malformed mountpoint JSON instead of treating the device as unmounted. No disk was touched.
- The root-owned buildd systemd worker now denies network access except localhost, which is needed for its local health check. Packaging checks enforce this boundary.
- External exposure now accepts installed `vpn.reverse-proxy.*` adapters only when both `preflight_apply` and `apply` use `proxy.apply`; the read-only adapter preflight runs before DNS/NAT/firewall mutations. Twenty-five focused daemon tests pass.
- SMB restore authorization now includes manifest directories, including empty nested directories. The admin group-membership UI reports an HTTP failure even if readback shows the mutation committed. Focused backup and UI regressions pass.
- Compose `container_name` remains unsupported because Docker/Podman lifecycle and recovery use HomeKhelper's namespaced workload ID. Import now explains that limitation and the service-key workaround instead of returning a vague rejection.
- On this combined source, `make check` and `CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true nice -n 19 taskset -c 2 make test` pass. The latter includes the complete workspace, 82 acceptance checks and four Nodes WebSocket diagnostics.
- A signed acceptance candidate from exact code HEAD `4dae36930bdbb112e8d59bf214d7eab222104bac` verified successfully; archive SHA-256 is `314cbab3a35e7463093e6c1029bb8974f2bc07192323f1ea42bc74bc99978c61`. The candidate passed the Debian 13/Btrfs snapshot-quiescence recovery gate, including exact Podman identity recovery after helper SIGKILL and read-only snapshot cleanup. Its ephemeral signing key is not a production trust root.
- At the time of this historical note, production publishing still lacked an operator-provisioned release key/fingerprint and hosted HTTPS Debian channel. The current trust model supersedes that requirement: a public GitHub release asset and a fresh Debian VM qualification of the digest-based installer are still needed. The external builder is optional and its identity is not authenticated by the release digest. Full runtime aliases for Compose `container_name`, live public Docker Hub/router checks, multi-node production reliability, and macOS remain incomplete or out of this Debian single-node scope.
