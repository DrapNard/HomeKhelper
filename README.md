# HomeKhelper

HomeKhelper is a fully open-source, modular home-server platform
designed around a small Rust daemon and a capability-based plugin
ecosystem.

It is intended to provide the foundations for NAS, home-server,
application-hosting, backup, media, virtualization, remote-access, and
automation use cases without turning the core daemon into a monolith.

## Project principles

-   **Small core.** If a feature can be removed without preventing
    HomeKhelper from loading and managing plugins, it probably does not
    belong in the core.
-   **Simple for users.** Dependency solving, compatibility checks,
    rebuilds, migrations, snapshots, signatures, and rollbacks are
    implementation details. Normal administration should remain simple.
-   **Modular by design.** System functionality is delivered through
    compile-time Rust modules, trusted native plugins, or sandboxed WASM
    plugins.
-   **Sandboxed web extensions.** Plugin user interfaces are delivered
    as WASM components and run through the HomeKhelper UI host.
-   **Safe updates.** System generations, filesystem snapshots, health
    checks, and rollback are first-class concepts.
-   **Modern filesystems.** Official Linux installations use Btrfs.
    macOS installations use APFS.
-   **Cross-platform architecture.** Linux and macOS are first-class
    targets from the beginning.
-   **Open ecosystem.** Official, community, local, and source-based
    plugin registries are supported.
-   **Secure by default.** Plugins use explicit capabilities. Secrets
    are never intentionally stored as plaintext.
-   **Lightweight by default.** The core targets < 50 MiB idle RSS, near-zero idle CPU, demand-driven metrics, narrow dependency features, and zero runtime cost for disabled plugins.

## High-level architecture

``` text
                    ┌────────────────────────┐
                    │      Web UI Shell      │
                    │   + WASM Plugin UIs    │
                    └───────────┬────────────┘
                                │
                         HTTP / WS / RPC
                                │
                    ┌───────────▼────────────┐
                    │    homekhelperd        │
                    │       Rust Core        │
                    ├────────────────────────┤
                    │ Identity / Auth        │
                    │ Capability Manager     │
                    │ Plugin Runtime         │
                    │ Event Bus / RPC        │
                    │ Scheduler / Jobs       │
                    │ Secret Store           │
                    │ SnapshotFS             │
                    │ State / API Gateway    │
                    │ Generation Manager     │
                    └───────────┬────────────┘
                                │
              ┌─────────────────┼─────────────────┐
              │                 │                 │
      Compile-time Rust    Native Plugins     WASM Plugins
              │                 │                 │
              └─────────────────┼─────────────────┘
                                │
                   Platform Abstraction Layer
                        Linux / macOS
```

## Main components

-   `homekhelperd` --- the system daemon.
-   `homectl` --- user-facing administration CLI.
-   `corec` --- core compiler and generation builder.
-   `homekhelper-sdk` --- plugin and integration SDK.
-   Web UI shell --- dashboard and plugin UI host.
-   Plugin registry --- metadata, packages, signatures, dependencies,
    and compatibility information.

## Documentation

-   [Architecture](docs/architecture/overview.md)
-   [Core responsibilities](docs/architecture/core.md)
-   [Performance and resource budget](docs/architecture/performance.md)
-   [Plugin architecture](docs/plugins/plugin-model.md)
-   [Plugin manifest](docs/plugins/manifest.md)
-   [Web UI plugins](docs/plugins/web-ui.md)
-   [Core compiler and generations](docs/architecture/core-compiler.md)
-   [Filesystem and snapshots](docs/architecture/filesystem.md)
-   [Authentication and SSO](docs/security/authentication.md)
-   [Secret storage](docs/security/secrets.md)
-   [Security model](docs/security/security-model.md)
-   [Linux platform](docs/platforms/linux.md)
-   [macOS platform](docs/platforms/macos.md)
-   [Development guide](docs/development/getting-started.md)
-   [Roadmap](ROADMAP.md)
-   [Contributing](CONTRIBUTING.md)
-   [Architecture decisions](rfcs/README.md)

## Status

HomeKhelper is in **early bootstrap / pre-alpha**. The repository already contains a working vertical-slice design for the Rust daemon, central policy engine, compile-time plugin registration, HTTP/WebSocket API, CLI tooling, generation manifest builder, platform abstraction, and an app-first customizable web shell.

The current build is **not production-ready**. It has persistent local users/groups/sessions,
central ACL evaluation, cookie/CSRF browser sessions, optional OIDC authorization-code login with
PKCE and signed ID-token verification, optional WebAuthn/passkey ceremonies, direct macOS Keychain access, signed generation
verification and health-gated Btrfs rollback, signed native/WASM generation extensions, managed share definitions, a restricted
daemon-to-helper Unix-socket transport for Linux share application, and a Debian 13 installer
that requires Btrfs by default. The optional WebDAV sidecar has an isolated Debian integration
test. Keycloak and Kanidm HTTPS browser-login integration tests exist. An explicit, digest-pinned
Authentik VM runner is available but needs a successful run against its supplied Authentik release;
broad Samba/NFS deployment failure-mode coverage on supported filesystems also remains before a
broad production-support claim.
Development bootstrap authentication is disabled by default and must not be enabled on an exposed
server.

APIs and package formats may change before the first stable release.
