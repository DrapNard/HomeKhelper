# Plugin Manifest

Every plugin package contains a manifest.

Illustrative format:

``` toml
[plugin]
id = "storage.zfs"
name = "ZFS"
version = "1.2.0"
publisher = "example"
type = "native"

[compat]
homekhelper_api = ">=1,<2"
plugin_abi = "1"

[platforms.linux]
supported = true

[platforms.macos]
supported = false

[dependencies]
"storage.core" = ">=2"

[backend]
library = "libstorage_zfs.so"

[frontend]
module = "ui/storage-zfs.wasm"

[[frontend.pages]]
route = "/storage/zfs"
title = "ZFS"

[[frontend.widgets]]
slot = "dashboard"
component = "pool-health"

[capabilities]
system = [
    "block.devices.read",
    "storage.manage",
    "filesystem.mount"
]
```

## Generation extension source manifest

`corec build --plugin plugin.json` currently accepts a deliberately small JSON source manifest.
`corec` copies only this manifest's explicitly selected regular-file payload into the generation,
rewrites `payload` to its generation-relative location, and signs both files. The daemon refuses
an extension unless its manifest and payload appear in that signed payload map.

```json
{
  "format_version": 1,
  "plugin_api_version": 1,
  "id": "example.notify",
  "name": "Example notifier",
  "version": "1.0.0",
  "kind": "wasm",
  "payload": "example.wasm",
  "export": "run",
  "capabilities": ["notifications"],
  "fuel": 1000000,
  "max_memory_bytes": 16777216
}
```

`plugin_api_version` is the versioned generic plugin contract used for manifest validation,
operation discovery, and lifecycle registration. It is intentionally separate from the package
`version`, the generation `format_version`, and the native plugin C `abi_version`. Current hosts
support API version `1` only and reject a future API version before loading any plugin payload.
Older version-one manifests that omitted it decode as API version `1`; newly produced manifests
always include it.

The `/api/v1/plugins` response reports the same `plugin_api_version` for built-in modules,
trusted native plugins, and WASM plugins. This makes host compatibility explicit without
conflating it with the plugin package's semantic `version`.

Package `version` values must use SemVer (`MAJOR.MINOR.PATCH`, with optional prerelease or build
identifiers). The core validates the package version before it calls any plugin lifecycle method.

For `native`, `export`, `capabilities`, `fuel`, and `max_memory_bytes` are forbidden. Native
payloads additionally require the stable HomeKhelper C ABI descriptor and must match the signed
manifest's id, name, and version. For `wasm`, `export` is required; only the explicit
`plugin.state` and `notifications` capability names are accepted. No WASI, raw filesystem,
network, process, or secret capability is available.

An administrator can unload or reload an extension already present in the active signed generation:

```bash
homectl --token "$HOMEKHELPER_API_TOKEN" plugin disable example.notify
homectl --token "$HOMEKHELPER_API_TOKEN" plugin enable example.notify
```

This is a lifecycle operation, not a UI-only preference: disabling stops and removes the plugin
from the daemon registry and records the choice in SQLite. Re-enabling repeats manifest and
payload verification before registration. Built-in modules and plugins absent from the active
generation are intentionally not controllable through this endpoint.

## Package contents

A native plugin package may resemble:

``` text
plugin/
├── plugin.toml
├── backend/
│   └── libplugin.so
├── ui/
│   └── plugin-ui.wasm
├── migrations/
└── signatures/
```

A WASM plugin may resemble:

``` text
plugin/
├── plugin.toml
├── backend.wasm
├── frontend.wasm
├── migrations/
└── signatures/
```

## Registries

HomeKhelper should support:

-   official registries;
-   community registries;
-   local registries;
-   local paths;
-   source repositories.

Registry metadata must include cryptographic hashes and signing
information.
