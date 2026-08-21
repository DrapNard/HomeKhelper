# Implementation status

HomeKhelper is pre-alpha. The current vertical slice implements a lightweight Rust daemon, central policy enforcement, compile-time plugin registration, declarative UI contributions, SQLite state, HTTP/WebSocket API, CLI tooling, Linux/macOS platform discovery, and official starter modules.

## Official starter modules

- `system.core` — platform/system integration surface.
- `apps.core` — application model foundation.
- `shares.core` — SMB/NFS/WebDAV-neutral share model foundation.
- `notifications.core` — bounded in-memory notification stream.
- `audit.core` — audit UI/service extension point.
- `network.tailnet-policy` — Headscale/Tailscale-style ACL policy bridge foundation.

Native ABI loading, WASM execution, production authentication, TPM2/Keychain persistence, and destructive SnapshotFS backends remain intentionally gated behind their security/RFC work.

## Continued implementation

- Generic typed plugin operations (`query` / `command`) with per-operation capabilities and input examples.
- Generic API invocation routes, allowing plugins to become useful without bespoke HTTP endpoints.
- `apps.core` now persists application entries in SQLite state.
- `files.core` provides managed-root file operations with traversal and symlink escape protection.
- The web shell includes a generic operation console foundation so declarative plugins can be usable without a custom frontend.
