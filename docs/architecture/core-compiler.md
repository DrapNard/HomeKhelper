# Core Compiler and Generations

`corec` is the HomeKhelper generation builder.

Its purpose is to hide build complexity from users.

## Responsibilities

`corec` can:

-   resolve module and plugin versions;
-   fetch packages or source;
-   verify hashes and signatures;
-   validate platform compatibility;
-   generate bindings;
-   compile compile-time Rust modules;
-   bundle native plugins;
-   bundle WASM plugins;
-   bundle plugin UI components;
-   run compatibility and integration tests;
-   generate manifests;
-   sign build artifacts;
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

Example:

``` text
Generation 104  current
Generation 103  before Docker update
Generation 102  before installing ZFS
Generation 101  HomeKhelper 0.1.4
```
