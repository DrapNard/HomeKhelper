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

The exact schema will be versioned before implementation.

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
