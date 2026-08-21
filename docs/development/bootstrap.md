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

The initial development build uses bootstrap administrator authentication. This mode is deliberately marked as development-only and must be removed before a production release.

## CLI

```bash
cargo run -p homectl -- status
cargo run -p homectl -- plugins
cargo run -p homectl -- policy plugins plugin.view
```

## Build a generation manifest

```bash
cargo run -p corec -- build
```

The current `corec` implementation only creates the initial generation manifest. Compilation, signing, migration planning, snapshot activation, and rollback are staged roadmap work.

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
