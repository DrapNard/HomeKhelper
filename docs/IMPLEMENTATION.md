# Implementation status

HomeKhelper is pre-alpha. The current vertical slice implements a lightweight Rust daemon, central policy enforcement, compile-time plugin registration, declarative UI contributions, SQLite state, HTTP/WebSocket API, CLI tooling, Linux/macOS platform discovery, and official starter modules.

## Official starter modules

- `system.core` — platform/system integration surface with read-only generic platform and hostname
  queries. On Linux, controlled power-off/restart operations appear only when the administrator
  explicitly enables the restricted privileged provider; each uses its own central capability and
  an exact confirmation, never a generic command endpoint.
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
- `storage.raid` — Linux md RAID health inventory read from `/proc/mdstat` on demand; it never
  assembles, creates, or mutates arrays.
- `devices.core` — Linux USB and PCI/PCIe inventory read from sysfs only when requested; device
  mutation, driver binding, and hotplug handling remain separate privileged features.
- `nodes.core` — optional persisted mesh/master-slave membership model with public node identities,
  revocation, and peer-signed short-lived HTTPS endpoint advertisements. Endpoint selection prefers
  the lowest advertised latency among valid peers, but remains only a routing hint: it does not
  establish a network or grant resource access until a transport provider is installed.
- `vpn.wireguard` — optional Linux, secret-free WireGuard status provider. It reads only
  interface names and peer handshake times, and persists strictly validated interface plans with
  opaque SecretStore key references rather than private keys. A plan has no live network effect;
  future typed privileged operations own activation and rollback.
- `vpn.openvpn` — optional local OpenVPN management-socket status provider. It is activated
  only with an absolute socket path and can only issue the fixed read-only `status 3` query.
- `virtualization.kvm` — optional Linux KVM capability discovery. It is absent unless enabled and
  `/dev/kvm` is a character device; VM lifecycle remains a future typed privileged provider.
- `virtualization.macos` — optional macOS discovery of Apple's documented Virtualization
  framework. It is independent from Apple Container and remains capability-only until a typed,
  reviewed VM lifecycle provider is implemented.
- `vpn.tailnet` — optional Headscale/Tailscale-style ACL policy bridge. It resolves
  authenticated local client status on demand with a short cache and exposes only a safe routing
  summary; Tailnet context enriches central ACL evaluation but never replaces it.
- `vpn.reverse-proxy` — validated persisted records for independently revocable VPN-only and
  external-TLS publications. It has no listener or network side effect by itself.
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
native/WASM payloads into signed generations and the daemon verifies then registers them through
their constrained runtimes. The Debian 13 installer and all three share providers have isolated
VM coverage, but broader provider failure-mode coverage and real supported Linux/macOS
integration coverage remain required before a stable release.

## Continued implementation

- Generic typed plugin operations (`query` / `command`) with per-operation capabilities and input examples.
- Generic API invocation routes, allowing plugins to become useful without bespoke HTTP endpoints.
- `apps.core` now persists application entries in SQLite state.
- `files.core` provides managed-root file operations with traversal and symlink escape protection.
- The web shell includes a generic operation console foundation so declarative plugins can be usable without a custom frontend.
- `nodes.mesh` — optional mesh-mode view/provider. It can operate only when `nodes.core` is
  configured for mesh mode; tunnel enrollment is deliberately delegated to a VPN provider.
- `nodes.primary-secondary` — optional view/provider for an explicitly configured policy
  authority. It never promotes a secondary node implicitly.
