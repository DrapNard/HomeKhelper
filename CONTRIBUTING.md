# Contributing to HomeKhelper

Thank you for contributing.

HomeKhelper aims to remain approachable to users while keeping its
internal architecture explicit and reviewable.

## Before implementing a large feature

Open a design discussion or RFC for changes affecting:

-   plugin ABI/API;
-   security boundaries;
-   cryptographic formats;
-   generation format;
-   filesystem layout;
-   authentication/authorization;
-   persistent schemas;
-   cross-platform contracts.

## Code expectations

-   Write clear Rust.
-   Prefer explicit types and errors at subsystem boundaries.
-   Avoid unnecessary unsafe code.
-   Document every required unsafe block.
-   Keep platform-specific code isolated.
-   Add tests for important behavior.
-   Include rollback/failure tests for destructive workflows.
-   Do not silently weaken security when a platform feature is
    unavailable.

## User experience

A feature is incomplete if it requires normal users to understand
internal dependency graphs, rebuild mechanics, or configuration
internals.

Advanced configuration may exist, but the default workflow should be
guided through `homectl` or the web interface.

## Security

Never commit:

-   credentials;
-   private keys;
-   production tokens;
-   personal server configuration.

Security-sensitive changes require additional review.

Before submitting a security-sensitive change, run:

```bash
make check
cargo test --workspace
make security-audit
```

`make check` rejects compiler warnings and undocumented `unsafe` blocks. If `cargo audit` is
not installed locally, install the RustSec tool with `cargo install cargo-audit`; CI runs the
same advisory check independently.

## Documentation

Public APIs and user-visible behavior should be documented in English.

## Commits

Use focused commits and descriptive subjects. Conventional Commit-style
prefixes are encouraged but not mandatory.
