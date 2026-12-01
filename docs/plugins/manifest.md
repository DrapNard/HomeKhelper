# Plugin Manifest

Every plugin package contains a manifest.

See [Plugin catalogs and installation](registry.md) for the hash-only catalog format and the
`corec registry-fetch-closure` workflow.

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
rewrites `payload` to its generation-relative location, and records SHA-256 digests in the
generation manifest. The daemon refuses an extension unless its manifest and payload appear in
that hash-verified payload map.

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
  "invocation_abi_version": 2,
  "input_schema": {
    "title": "Notify request",
    "type": "object",
    "additionalProperties": false,
    "required": ["message"],
    "properties": {"message": {"type": "string"}}
  },
  "capabilities": ["notifications"],
  "fuel": 1000000,
  "max_memory_bytes": 16777216,
  "dependencies": {"storage.core": "^1.2"}
}
```

`dependencies` is optional and maps plugin ids to SemVer version requirements. Every declared
dependency must be included in the same hash-only generation at a matching version. The generation
builder rejects missing, incompatible, self-referential, or cyclic dependencies and writes plugin
manifests in dependency-first order. The daemon repeats those checks before registration, loads
dependencies before dependents, and refuses to enable a dependent while one of its dependencies
is disabled. An enabled plugin also prevents disabling a dependency it currently needs. Older
manifests without `dependencies` remain valid.

`input_schema` is optional and applies to the WASM `run` JSON input. It requires
`invocation_abi_version: 2` for core-WASM, or version `2`/`3` for a component-model WIT plugin.
The typed WIT UI export uses the same bounded JSON operation input. The supported schema subset is a closed root object with primitive
properties (`string`, `boolean`, `integer`, `number`) and arrays of primitive values. The
generation builder checks the schema before hashing the generation; the daemon rechecks it, then validates each
request before resource resolution and guest execution. Unsupported JSON Schema features fail
closed. Use `corec schema-rust --manifest plugin.json --output src/generated_input.rs` to generate
matching serde types for the guest. Schema validation checks structure and primitive types only;
plugins must still enforce semantic constraints and service authorization.

For a loaded plugin, the authorized operations endpoint includes its validated `input_schema`
alongside the operation metadata. The shell uses that same closed schema to generate typed input
controls for strings, booleans, numbers and primitive arrays, honoring required/optional fields and
field descriptions. It serializes controls to JSON values before invoking the operation. A schema
is only a UI contract: the API revalidates every submitted value before resource resolution and
plugin execution. Plugins without a schema keep the legacy `input_example` editor.

`plugin_api_version` is the versioned generic plugin contract used for manifest validation,
operation discovery, and lifecycle registration. It is intentionally separate from the package
`version`, the generation `format_version`, and the native plugin C `abi_version`. Current hosts
support API version `1` only and reject a future API version before loading any plugin payload.
Older version-one manifests that omitted it decode as API version `1`; newly produced manifests
always include it.

The `/api/v1/plugins` response reports the same `plugin_api_version` for built-in modules,
trusted native plugins, and WASM plugins. This makes host compatibility explicit without
conflating it with the plugin package's semantic `version`.

Plugins may contribute `file_action` entries to the managed file explorer. Each contribution names
its target surface, eligible extensions and/or directory scope, and a declared plugin operation.
It may also name a result field containing a managed file path; the host then offers that result as
a download but still checks the user's file-read ACL through the normal file provider.
The host renders these as contextual actions; it does not grant access from visibility alone.
Implementations must validate their managed paths and use `InvocationContext` to authorize every
source and destination resource they touch. The built-in `archive.core` contributes ZIP creation
and extraction actions with bounded sizes, traversal/link rejection, staging, and atomic
no-replace publication. These operations run in a blocking worker rather than on the daemon's
async reactor.

Plugins may also contribute a `file_opener` for managed files. Its `access` is `read_only` by
default, including when older serialized contributions omit the field. An editor that saves files
must declare `read_write`; the API then requires both `file.read` and `file.write` for the exact
selected `file:/...` resource before invoking the opener. This does not grant access to sibling
files or authorize the plugin's other operations. Each operation must still validate its paths and
use `InvocationContext` for any additional resources it accesses. An opener may return the same
allowlisted `component_tree` used by plugin workspaces; the file surface renders it with the shared
shell components and routes its actions through normal API authorization.

Package `version` values must use SemVer (`MAJOR.MINOR.PATCH`, with optional prerelease or build
identifiers). The core validates the package version before it calls any plugin lifecycle method.

For `native`, `export`, `invocation_abi_version`, `capabilities`, `fuel`, and
`max_memory_bytes` are forbidden. Native
payloads additionally require the stable HomeKhelper C ABI descriptor and must match the
generation manifest's id, name, and version. See the [native SDK guide](native-sdk.md) and checked-in C header
for the exact v1 layout and callback ownership rules. For `wasm`, `export` is required; only the explicit
`plugin.state`, `notifications`, and `logging` capability names are accepted. `plugin.state` is
available to core-WASM ABI v2+ modules as a bounded UTF-8 key/value store scoped to the plugin and
authenticated user; component-model and legacy ABI v1 packages that request it are refused.
`logging` only enables bounded diagnostic messages. These grants do not enable WASI, raw filesystem,
network, process, clock, or secret access.

A WASM package may declare a bounded `ui` array in its `plugin.json`. The currently
supported declarations are `page`, `workspace_page`, and `widget`; routes are local paths, and
labels, identifiers, and the serialized metadata have strict size limits. The daemon discovers
these declarations with the generation manifest and validates them before registration. They are
visible only while the package is enabled; disabling unregisters its pages/widgets, re-enabling
registers them again, and package removal removes the declaration with the package manifest. UI
remains data-only: component output uses the fixed HomeKhelper component allowlist and packages
cannot provide JavaScript, HTML, CSS, URLs, or DOM access. Native packages cannot declare package
UI through this interface.

Example:

```json
{
  "ui": [
    {
      "type": "workspace_page",
      "workspace_id": "connectivity",
      "workspace_title": "Connectivity",
      "workspace_icon": "network",
      "route": "/plugins/example.notify",
      "title": "Notifications",
      "icon": "bell"
    }
  ]
}
```

`invocation_abi_version` is optional and defaults to legacy ABI `1`, which calls a no-argument
export and returns a generic completion status. Version `2` enables bounded JSON operation input
and output through guest memory; it requires the `memory`, `alloc(i32) -> i32`, and selected
`(i32, i32) -> i64` operation exports described in the [WASM SDK guide](wasm-sdk.md). Hosts reject
unknown versions before registering the plugin. Keep the field omitted for existing v1 guests.

An administrator can unload or reload an extension already present in the active generation:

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
├── plugin.json
├── backend/
│   └── libplugin.so
├── ui/
│   └── plugin-ui.wasm
└── migrations/
```

A WASM plugin may resemble:

``` text
plugin/
├── plugin.json
├── backend.wasm
├── frontend.wasm
└── migrations/
```

## Registries

HomeKhelper should support:

-   official registries;
-   community registries;
-   local registries;
-   local paths;
-   source repositories.

Catalog metadata must include cryptographic hashes and immutable source provenance. HomeKhelper
does not require a plugin-signing key or external signature authority.

Local paths are useful for development and building test artifacts, but do not establish release
provenance. A v3 plugin generation can be installed only after the plugin bytes match both the
generation hash inventory and the SHA-256 digest of the declared public GitHub Release asset.
