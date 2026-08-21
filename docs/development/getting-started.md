# Development Guide

## Language

The HomeKhelper daemon, core libraries, SDK, and primary tooling are
written in Rust.

## Proposed workspace

``` text
HomeKhelper/
├── crates/
│   ├── homekhelper-core
│   ├── homekhelper-daemon
│   ├── homekhelper-api
│   ├── homekhelper-events
│   ├── homekhelper-auth
│   ├── homekhelper-config
│   ├── homekhelper-state
│   ├── homekhelper-capabilities
│   ├── homekhelper-plugin-api
│   ├── homekhelper-plugin-runtime
│   ├── homekhelper-wasm-runtime
│   ├── homekhelper-platform
│   └── homekhelper-sdk
├── platform/
│   ├── linux/
│   └── macos/
├── tools/
│   ├── corec/
│   └── homectl/
├── modules/
├── web/
└── rfcs/
```

This structure is a starting point, not a frozen implementation
requirement.

## Development rules

-   Keep the core small.
-   Avoid platform-specific behavior in generic crates.
-   Prefer typed interfaces over command execution.
-   Treat plugin boundaries as versioned public APIs.
-   Do not rely on Rust's unstable native ABI for long-term plugin
    compatibility.
-   Require explicit capabilities for privileged operations.
-   Keep user-facing workflows simple.
-   Add migrations for persistent schema changes.
-   Add tests for failure and rollback paths, not only successful paths.

## Git identity

Contributors should use their own Git identity.

When automation, bots, or project tooling create commits, their identity should be configured explicitly by the environment or CI system rather than hard-coded in repository documentation.

Do not change a contributor's global Git identity as part of HomeKhelper setup.
## Commit style

Prefer small, reviewable commits with imperative subjects.

Examples:

``` text
feat(core): add plugin lifecycle state machine
feat(platform): add macOS Keychain secret backend
fix(snapshot): rollback failed generation activation
docs(rfc): define WASM capability model
```

## RFC-first changes

Changes to plugin ABI, filesystem layout, cryptographic formats,
generation format, authorization semantics, or cross-platform contracts
should be proposed through an RFC before becoming stable API.
