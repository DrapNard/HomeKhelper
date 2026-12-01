# Plugin Model

HomeKhelper deliberately supports multiple extension levels.

## Tier 0 --- Compile-time Rust modules

These modules are compiled directly into the daemon by `corec`.

Use them when a feature requires:

-   maximum performance;
-   deep system integration;
-   low-overhead calls;
-   privileged access;
-   strong compile-time type integration.

Examples may include core storage primitives or platform-specific
low-level integrations.

A compile-time module change creates a new HomeKhelper generation.

## Tier 1 --- Trusted native plugins

Native plugins are dynamically installable system extensions.

They are intended for functionality that needs native operating-system
access but does not need to be permanently compiled into the daemon.

A native plugin must use a deliberately stable, versioned plugin
boundary. HomeKhelper must not assume that Rust's internal ABI is stable
across compiler releases.

The public C ABI v1 is defined in the
[native SDK guide](native-sdk.md) and checked-in header. Rust wrappers may expose ergonomic APIs,
but must translate at the binary boundary to the versioned ABI-safe structures.

Native plugins are high-trust code. Installation must clearly
communicate their privilege level.

## Tier 2 --- Sandboxed WASM plugins

WASM plugins are the preferred format for community extensions that do
not require unrestricted native control.

Possible uses include:

-   notification providers;
-   webhooks;
-   DDNS providers;
-   cloud APIs;
-   backup providers;
-   metadata integrations;
-   automation;
-   monitoring integrations.

WASM plugins receive host functions according to granted capabilities.

## Frontend rule

Regardless of backend tier, plugin-provided web interfaces currently use the shell-owned,
allowlisted JSON component-tree renderer. A separate plugin-supplied WASM UI runtime is not
implemented.

``` text
Backend
├── Compile-time Rust ─┐
├── Native plugin ─────┼──► allowlisted JSON component tree
└── WASM plugin ───────┘
```

## Lifecycle

A plugin has a lifecycle conceptually equivalent to:

``` text
discovered
  ↓
validated
  ↓
initialized
  ↓
started
  ↓
healthy
  ↓
stopped
```

Failure during initialization must not leave the system in a partially
configured state.

## Dependencies

Plugins may depend on:

-   a minimum HomeKhelper API version;
-   another plugin interface;
-   a platform;
-   a platform feature;
-   a capability;
-   an application runtime.

Dependency solving is performed automatically.

## Trust and provenance

HomeKhelper does not use a plugin-signing authority. The configured catalog pins plugin packages
to immutable public GitHub source commits and release asset SHA-256 digests. This verifies byte
provenance through GitHub but does not establish that the code is safe or independently reviewed.
Native plugins are trusted code with the daemon's process privileges; WASM plugins remain limited
to their declared host capabilities and runtime bounds.
