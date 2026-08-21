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
