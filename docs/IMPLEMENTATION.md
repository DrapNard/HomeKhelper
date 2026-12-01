# Implementation status

HomeKhelper is pre-alpha. The current vertical slice implements a lightweight Rust daemon, central policy enforcement, compile-time plugin registration, declarative UI contributions, SQLite state, HTTP/WebSocket API, CLI tooling, Linux/macOS platform discovery, and official starter modules.

## Official starter modules

- `system.core` — platform/system integration surface with read-only generic platform and hostname
  queries. The packaged Linux systemd service enables the restricted power provider; standalone
  daemon runs leave it disabled unless explicitly configured. Reboot and power-off each require
  their own central capability and exact typed confirmation, never a generic command endpoint.
- `apps.core` — application model foundation.
- `shares.core` — SMB/NFS/WebDAV-neutral share model foundation.
- `notifications.core` — bounded in-memory notification stream with generic, centrally
  authorized operations and recipient isolation. Future delivery transports remain optional
  provider plugins.
- `audit.core` — read-only, capability-protected generic audit-record query and audit UI page;
  the core remains the sole audit writer.
- `backup.core` — local, versioned backup jobs confined to managed roots, with optional bounded
  retention that removes only provider-created version directories; remote transports are provider
  plugins, not core daemon features.
- `sync.core` — local one-way synchronization jobs confined to managed roots. The initial
  provider only creates or replaces regular destination files and never deletes destination data;
  remote transports and destructive mirror mode require separate reviewed providers.
- `storage.core` — Linux live block-device inventory collected only on request; it does not infer
  live hardware from SQLite.
- `storage.format` — optional Linux destructive formatting provider. It accepts only direct
  `/dev` block-device paths, an exact repeated `ERASE /dev/...` confirmation, fresh browser
  administrator elevation, and a typed Btrfs/ext4/NTFS format request. The privileged helper
  refuses mounted devices (including mounted children) before invoking a fixed `mkfs` binary.
- `storage.smart` — optional Linux SMART health snapshots for explicitly configured direct
  `/dev` devices, using a fixed read-only command only when queried.
- `monitoring.core` — Linux load, memory, and uptime snapshots collected only when an authorized
  client requests them; it has no idle polling loop.
- `network.core` — Linux live network-link inventory collected only on request; routing, VPN,
  firewall, and address configuration are separate privileged provider responsibilities.
- `storage.zfs` — optional Linux ZFS pool inventory with fixed, read-only `zpool` invocation;
  absent until explicitly enabled and the local ZFS tool is installed.
- `storage.lvm` — optional Linux logical-volume inventory with a fixed, read-only `lvs`
  invocation; LVM mutation remains a separate privileged provider.
- `power.ups` — optional NUT status snapshot provider with a fixed client command and an explicit
  UPS endpoint; it cannot issue UPS actions and has no polling loop.
- `storage.raid` — Linux md RAID inventory from `/proc/mdstat` and macOS AppleRAID membership
  discovery through `diskutil` on demand. On Linux, an explicitly enabled privileged helper can
  create bounded md arrays from unused whole disks and explicitly assemble stopped arrays after
  read-only member identity checks; it does not configure automatic boot assembly. AppleRAID
  health counters remain unavailable; the provider does not infer health from membership. macOS
  inventory is capped at 128 entries and a 30-second total deadline.
- `devices.core` — Linux USB and PCI/PCIe inventory read from sysfs only when requested; device
  mutation, driver binding, and hotplug handling remain separate privileged features.
- `nodes.core` — optional persisted mesh/master-slave membership model with public node identities,
  revocation, and peer-signed short-lived HTTPS endpoint advertisements. Endpoint selection prefers
  fresh authenticated round-trip measurements gathered explicitly on demand; signed advertised
  latency remains a fallback when no recent measurement exists. Observations expire after 30
  seconds, failed peers are temporarily excluded, and probes are bounded by peer count, concurrency,
  response size, cache size, and timeout. No idle polling is used. Endpoint choice remains only a
  routing hint and does not establish a network or grant resource access. New hints use signed V2
  per-resource monotonic revisions and issue times; receivers reject stale replays, same-sequence
  equivocation, and V1 downgrades while retaining verification for stored V1 hints for backward
  compatibility.
  Explicit endpoint discovery relays only hints the advertising peer can verify against its own
  enrolled peer keys.
- `vpn.wireguard` — optional Linux provider. It reads secret-free interface/handshake status,
  persists validated plans with opaque SecretStore references, and activates only through the
  typed privileged helper. Updates snapshot and restore the owned interface on failure. Explicitly
  interface-bound `vpn.dns` assignments apply resolver addresses and split domains through
  `resolvectl` on that WireGuard link only; removal and rollback revert only that owned link.
- `vpn.openvpn` — optional Linux server/client provider. Typed plans resolve opaque SecretStore
  references transiently, then the helper stages root-only volatile credentials and systemd
  restarts with rollback. Server and client profiles use separate runtime directories. The local
  management socket is restricted to the fixed read-only `status 3` query. Explicitly client-bound
  OpenVPN `vpn.dns` assignments apply only to that client's generated tunnel link through
  `resolvectl`; apply failures restore the prior link DNS state, and client removal reverts it.
  Tailnet DNS assignments can be applied explicitly to the verified local `tailscale0` interface
  through the privileged helper. The helper requires a running local Tailnet identity whose
  Tailnet address is present on that link, changes only per-link `resolvectl` state, and persists
  the exact prior and HomeKhelper-applied settings. Clear restores the snapshot only while the
  same identity and managed link settings still match; changed state fails closed for manual
  recovery. This local path does not update Tailscale or Headscale control-plane DNS. Neither
  VPN transport writes global resolver state.
- `virtualization.kvm` — optional Linux KVM capability discovery. It is absent unless enabled and
  `/dev/kvm` is a character device; VM lifecycle remains a future typed privileged provider.
- `virtualization.macos` — optional macOS discovery of Apple's documented Virtualization
  framework. It is independent from Apple Container and remains capability-only until a typed,
  reviewed VM lifecycle provider is implemented.
- `vpn.tailnet` — optional Headscale/Tailscale-style ACL policy bridge. It resolves
  authenticated local client status on demand with a short cache and exposes only a safe routing
  summary; Tailnet context enriches central ACL evaluation but never replaces it. The Linux
  `vpn.dns` provider can also apply stored split-DNS assignments to the verified local interface
  without changing control-plane settings.
- `vpn.reverse-proxy` — validated persisted records for independently revocable VPN-only and
  external-TLS publications. It has no listener or network side effect by itself.
- Publications created from the app deployment form record their selected adapter. Editing an
  installed workload updates only routes whose upstream matches a Compose-managed published host
  port; unrelated/manual route targets are preserved. A removed or ambiguous managed port is rejected
  before runtime mutation. The edit reapplies only the selected adapter; a failed apply restores the
  previous publication and the workload editor's rollback path restores the prior workload. Legacy
  routes without an adapter are assigned automatically only when exactly one adapter is installed.
- `vpn.reverse-proxy.caddy` — optional Linux Caddy provider. It is registered only when
  `HOMEKHELPER_CADDY_RUNTIME=true`, a restricted helper socket, and `/usr/bin/caddy` are present.
  The helper requires an administrator-owned Caddyfile to import its dedicated include, validates
  each candidate with the fixed Caddy binary, reloads Caddy, and restores the prior include after
  a failed reload. It never opens firewall/NAT ports or configures DNS.
- `vpn.dns` — cross-platform, provider-neutral private/split-DNS intent. It stores validated
  domain-to-resolver assignments scoped to Tailnet, WireGuard, OpenVPN, or any future transport;
  it neither starts a resolver nor mutates host resolver configuration by itself.
- `dns.core` — cross-platform, provider-neutral desired DNS records with strict A/AAAA/CNAME/TXT
  validation. It persists no provider secret and does not contact a resolver or DNS API by itself.
- `containers.docker` — optional Linux Docker adapter through the typed privileged helper.
- `containers.podman` — optional Linux Podman adapter through the same typed privileged helper.
- `containers.apple` — optional macOS adapter for Apple's Container runtime.

The current implementation includes local authentication with browser-session CSRF protection,
optional OIDC login, native C-ABI descriptor validation, and a capability-limited WASM runtime.
The encrypted-vault fallback and direct macOS Keychain backend are available, while Linux
`systemd-creds`/TPM behavior remains deliberately fail-closed. Btrfs and APFS backends expose
only the snapshot operations they can actually provide.
The core also provides a persisted, bounded one-shot scheduler with notification-driven waiting;
it does not start a polling worker when no module has scheduled work.

Plugin registration now enforces both the declared host API version and the current operating
system before any plugin lifecycle method runs. This is part of the Windows preparation: portable
modules may explicitly opt in to Windows, while Linux/macOS-only providers remain absent rather
than exposing unusable UI or actions.

These foundations are not a production-support claim: `corec` now bundles explicitly declared
native/WASM payloads into hash-only generations and the daemon verifies then registers them through
their constrained runtimes. SHA-256 checks detect payload changes but do not authenticate a publisher;
plugin downloads are tied to the configured catalog and public GitHub release flow. The Debian 13 installer and all three share providers have isolated
VM coverage, but broader provider failure-mode coverage and real supported Linux/macOS
integration coverage remain required before a stable release.

## Continued implementation

- Generic typed plugin operations (`query` / `command`) with per-operation capabilities and input examples.
- Generic API invocation routes, allowing plugins to become useful without bespoke HTTP endpoints.
- `apps.core` now persists application entries in SQLite state.
- `files.core` provides managed-root file operations with traversal protection and rejects
  ambiguous path spellings and all symlink components so ACL resource names cannot alias another
  managed object. Large browser downloads use bounded 1 MiB chunks with authorization on each read.
- The web shell includes a generic operation console foundation so declarative plugins can be usable without a custom frontend.
- `nodes.mesh` — optional mesh-mode view/provider. It can operate only when `nodes.core` is
  configured for mesh mode; tunnel enrollment is deliberately delegated to a VPN provider.
- `nodes.primary-secondary` — optional view/provider for an explicitly configured policy
  authority. It never promotes a secondary node implicitly.
