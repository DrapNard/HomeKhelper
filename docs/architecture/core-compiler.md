# Core Compiler and Generations

`corec` is the HomeKhelper generation builder.

Its purpose is to hide build complexity from users.

## Responsibilities

`corec` can:

-   resolve module and plugin versions;
-   fetch plugin packages from a catalog that binds them to exact public GitHub source commits;
-   verify package bytes and compare source manifests and payloads with the declared GitHub commit;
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

For advanced local builds, `corec registry-fetch-closure` validates a catalog snapshot and the
exact GitHub source commit and payload for each selected plugin. It resolves compatible versions,
checks the dependency graph and package hashes, and atomically publishes the complete closure
before `corec build` assembles a generation. The catalog format is implemented, but an official
public plugin catalog and package set have not yet been published. The server package includes the
`corec` binary; its CLI exposes this subcommand directly.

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
and sorted payload digests. With the same inputs, the hash-only generation v3 manifest is
byte-identical. Its SHA-256 entries detect payload changes relative to the manifest; they do not
authenticate who produced the manifest. The immutable root-owned generation directory and its
payload digests are rechecked on installation and activation. Existing v2 generations are accepted
only inside the protected managed root for local rollback compatibility; imported v2 bundles are
not accepted as new artifacts. For Debian system packages, the online installer checks the release
archive against GitHub's HTTPS Releases API asset digest before extraction. No HomeKhelper release
signing authority is used. This does not make compiler outputs reproducible by itself; builders
still need pinned toolchains, hermetic dependency inputs, and independent artifact comparison.

Linux core updates use a narrower path. Each Debian/Linux release publishes a canonical
`homekhelper-vVERSION-TARGET-core-payloads.json` asset. It lists the SHA-256 digests of the
released daemon and every web-shell file at their exact generation paths; the release workflow
reconstructs that manifest from the release package before upload. A root administrator refreshes
the offline trust snapshot with:

```bash
sudo /usr/bin/corec refresh-core-release --tag vVERSION --target linux-x86_64
```

Use `linux-aarch64` on ARM64. `homekhelper-buildd` stays network-denied: before installing a
changed generation it checks the root-owned snapshot and requires the candidate's daemon and web
payloads to match those release hashes exactly. Every plugin and migration payload must remain
byte-identical to the active generation. Without a refreshed snapshot, core changes continue to
fail closed. The trust anchor is the public GitHub repository and its Release API over HTTPS; no
separate signing authority is introduced.

Source digesting opens each file relative to pinned workspace and parent
directory descriptors, rejects symlinked parent/final components and filesystem-boundary changes,
checks regular-file type and size, and rejects a file whose size changes during the read. A Linux
`make reproducibility-check` run produced byte-identical optimized `homekhelperd` and `corec`
binaries from two separate normalized source copies with the pinned toolchain and lockfile. This
is a targeted same-host check, not cross-toolchain, cross-architecture, or a frozen compiler-input
snapshot guarantee.

## Optional remote-builder deployment

Linux packages an optional remote builder service and leaves it disabled by default. It builds
from catalog packages whose source commit and bytes are checked against GitHub, and returns bounded
input/output hashes that the daemon independently checks before installation. Hashes detect
content mismatches; without a signing authority they do not prove the remote builder's identity.
The official plugin catalog is not yet published, and the remote builder deployment path still
needs current-source qualification. The Debian installer does not enable or deploy a remote builder.
See [`packaging/README.md`](../../packaging/README.md#optional-remote-plugin-builder) for the
operator-managed service boundary and current setup notes.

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
