# Bootstrap and Validation

## Requirements

- Rust 1.97.1
- Cargo
- Node.js 22+ (only used for lightweight web validation today)
- Btrfs on supported Linux installations
- APFS on supported macOS installations

## Start the daemon

```bash
cargo run -p homekhelperd
```

Open `http://127.0.0.1:9080/`.

This listener is intentionally loopback-only by default. The normal first-run flow creates the
first administrator from the browser; it is not a development bypass.

## Exposing an installation

`homekhelperd` does not terminate TLS itself. To expose it beyond the local machine, put a
correctly configured HTTPS reverse proxy in front of the daemon and explicitly opt in:

```bash
HOMEKHELPER_LISTEN=127.0.0.1:9080 \
HOMEKHELPER_EXTERNAL_TLS=true \
cargo run -p homekhelperd
```

Keep the daemon listener private to the reverse proxy whenever possible. If a non-loopback
listener is required, `HOMEKHELPER_EXTERNAL_TLS=true` is mandatory; otherwise startup fails.
The proxy must terminate HTTPS and must not permit unencrypted public access to the daemon.
This setting enables `Secure` browser-session cookies, so use it only when browsers reach
HomeKhelper through HTTPS.

For a normal service installation, start from the checked-in [systemd and launchd templates](../../packaging/README.md).
They create no privileged daemon: both templates require a dedicated unprivileged `homekhelper`
account and a private state directory.

`HOMEKHELPER_DEV_BOOTSTRAP_AUTH=true` is a test-only identity bypass. It is rejected for
non-loopback listeners and must never be used in a deployed installation.

## CLI

```bash
cargo run -p homectl -- status
cargo run -p homectl -- plugins
cargo run -p homectl -- policy plugins plugin.view
```

## Build a generation manifest

```bash
cargo run -p corec -- build --signing-key /path/to/ed25519-private-key
```

`corec` requires an explicit 32-byte raw or 64-character hexadecimal Ed25519 private key. The
resulting artifact is signed and can be installed only with the matching trusted public key.
Compilation, migration planning, SnapshotFS activation, and health-gated rollback remain staged
work.

## Validate

```bash
make check
make test
```

CI runs the Rust workspace on both Linux and macOS.

## Performance budget

```bash
make perf
```

This builds the release daemon and checks startup/RSS against the current pre-alpha hard limits while reporting the stricter architecture targets.
