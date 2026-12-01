# Core Compiler and Generations

`corec` is the HomeKhelper generation builder.

Its purpose is to hide build complexity from users.

## Responsibilities

`corec` can:

-   resolve module and plugin versions;
-   fetch signed plugin packages or a complete dependency closure from one registry snapshot;
-   verify signed plugin-registry snapshots and plugin package hashes;
-   hash every generation payload using SHA-256;
-   validate platform compatibility;
-   generate bindings;
-   compile compile-time Rust modules;
-   bundle native plugins;
-   bundle WASM plugins;
-   bundle plugin UI components;
-   run compatibility and integration tests;
-   generate manifests;
-   attach source, schema, and platform metadata;
-   produce an installable generation.

## Declarative input

An advanced configuration may resemble:

``` toml
[core]
version = "0.1"

[plugins]
"storage.core" = "1"
"apps.docker" = "1"
"shares.smb" = "1"

[features]
remote_access = false
virtualization = false
```

Normal users should instead use `homectl` or the web UI.

For advanced local builds, `corec registry-fetch-closure` verifies one signed registry snapshot,
resolves compatible plugin versions, checks the dependency graph and package digests, and
atomically publishes the complete closure before `corec build` assembles a generation. The server
package includes the `corec` binary; its CLI exposes this subcommand directly.

## User experience

``` bash
homectl plugin install storage.zfs
```

If the plugin requires a new compiled generation, HomeKhelper handles
that automatically.

Conceptually:

``` text
request
  ↓
resolve dependency graph
  ↓
build generation
  ↓
verify
  ↓
filesystem snapshot
  ↓
install
  ↓
activate
  ↓
health check
  ├── success → commit
  └── failure → rollback
```

## Off-device builds

Generation builds must not require compilation on the home server.

`corec` should support:

-   local builds;
-   CI builds;
-   remote builders;
-   reproducible official build services.

The server receives a verified generation artifact rather than requiring
a complete Rust toolchain.

`corec build --reproducible` derives the generation UUID from the source digest, target,
and sorted payload digests. With the same inputs, the hash-only generation manifest is byte-identical.
The immutable root-owned generation directory and its payload digests are rechecked on installation
and activation. Release distribution trust is handled separately by the GitHub-published asset
digest. This does not make compiler outputs reproducible by
itself; builders still need pinned toolchains, hermetic dependency inputs, and independent
artifact comparison. Source digesting opens each file relative to pinned workspace and parent
directory descriptors, rejects symlinked parent/final components and filesystem-boundary changes,
checks regular-file type and size, and rejects a file whose size changes during the read. A Linux
`make reproducibility-check` run produced byte-identical optimized `homekhelperd` and `corec`
binaries from two separate normalized source copies with the pinned toolchain and lockfile. This
is a targeted same-host check, not cross-toolchain, cross-architecture, or a frozen compiler-input
snapshot guarantee.

## Optional remote-builder deployment

Linux packages the remote builder service but leaves it disabled. To deploy one on a dedicated
build host, use `sudo packaging/homekhelper-builder-setup.sh server` with a signed baseline, the
generation signing key, and trusted registry public keys. The root-owned signing key and the
separate response signer are encrypted with the host's `systemd-creds` key; only root-owned
ciphertext remains in `/etc/credstore.encrypted`. systemd passes the decrypted keys through its
private runtime credential directory to the service. The service runs as `homekhelper-builder`,
has bounded CPU/memory/task use, accepts one build request at a time, and binds to
`127.0.0.1:9444`; the operator places an HTTPS reverse proxy with an explicit client allowlist in
front of it. The client setup is a separate opt-in command and verifies signed responses before a
generation reaches installation. Full credentials, rollback, and proxy steps are in
[`packaging/README.md`](../../packaging/README.md#optional-remote-plugin-builder). The signed
Debian setup/rollback gate is `make builder-setup-vm-e2e`; it is included in the Linux V0
acceptance run. None of these steps are run by the default installer.

## Generations

A generation is a coherent set of:

-   daemon;
-   compile-time modules;
-   native plugins;
-   WASM plugins;
-   UI components;
-   schemas;
-   migrations;
-   compatibility metadata.

Generations are immutable after creation.

`homekhelper-buildd` serializes deployment workers with a root-owned lock file in the generation
store. It holds the advisory lock from before staging through verification, installation, activation,
health checking and receipt publication. This is separate from the daemon's in-process request lock:
the file lock also covers overlapping systemd jobs and daemon restarts. The generation root and lock
file must be real, securely owned filesystem objects; symlinked paths are rejected. A worker must
not publish a second generation concurrently against a base captured before the first activation.

Example:

``` text
Generation 104  current
Generation 103  before Docker update
Generation 102  before installing ZFS
Generation 101  HomeKhelper 0.1.4
```
