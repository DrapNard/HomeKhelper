# WASM guest SDK

`homekhelper-wasm-sdk` is a small `no_std` Rust crate for tier-2 plugin guests. Its basic ABI
bindings need no allocator; the serde JSON helpers use `alloc` and require a guest allocator.
The host contract has two parts: stable capability/version discovery imports and the bounded JSON
operation export ABI.

| Core-WASM import | Signature | Meaning |
| --- | --- | --- |
| `homekhelper.host_api_version` | `() -> i32` | Returns guest contract version `1`. |
| `homekhelper.capability_granted` | `(i32) -> i32` | Returns `1` only for a recognized capability granted to this invocation. |
| `homekhelper.invocation_abi_version` | `() -> i32` | Returns the bounded JSON operation ABI version `2`. |
| `homekhelper.log` | `(level, pointer, length: i32) -> i32` | Writes one UTF-8 diagnostic message only when the invocation's `logging` capability is granted. |
| `homekhelper.state_get` | `(key_ptr, key_len, value_ptr, value_capacity: i32) -> i32` | Reads one user-private plugin value. Returns its byte length, `-2` when absent, `-3` when the caller buffer is too small, or a negative error code. |
| `homekhelper.state_set` | `(key_ptr, key_len, value_ptr, value_len: i32) -> i32` | Writes one UTF-8 value for the current user and plugin. Returns `0` on success, `-2` on quota exhaustion, or another negative error code. |
| `homekhelper.state_delete` | `(key_ptr, key_len: i32) -> i32` | Deletes one value for the current user and plugin; missing keys succeed as a no-op. |

Each operation module exports its linear memory as `memory`, an allocator `alloc(i32) -> i32`,
and the manifest-selected operation `(i32, i32) -> i64`. The host serializes the operation input
as UTF-8 JSON, bounds it to 64 KiB, allocates guest memory, and copies the request there. The
operation returns `(result_length << 32) | result_pointer`; the host checks the range against
guest memory and the same 64 KiB limit, then requires the output to be valid UTF-8 JSON. The SDK's
`pack_result` and `unpack_result` helpers implement this representation. Guest code remains under
fuel, memory, table and instance limits, and no additional host services are exposed by the data
channel.

The no-std SDK also provides `decode_json` and `encode_json` for serde-compatible guest types.
Both enforce the 64 KiB operation limit and return a small `JsonPayloadError`; encoding uses the
guest allocator and checks the serialized size before the caller copies the bytes into guest
memory. These helpers make the ABI boundary easier to implement, but do not replace the runtime's
independent memory, fuel, or JSON validation.
`is_invocation_abi_compatible` checks the JSON operation ABI separately from the guest API version;
component-model plugins negotiate their own WIT call boundary instead.

## Typed component-model UI (ABI v3)

The default SDK remains small and has no component-model dependency. Enable the optional
`component-model` feature to generate Rust bindings for the worker's `plugin-ui` WIT world. This
feature uses `wit-bindgen` with its standard-library support disabled, so guest code remains
`no_std` + `alloc` compatible. The SDK exposes the generated `Guest` trait and `ComponentTree`
type through `component_model`.

Use the existing ergonomic `Component` enum and call
`component_model::build_component_tree(&component)` from the WIT `run_ui` implementation. The
builder validates the same bounded renderer rules, flattens the tree into the WIT `root` plus
`nodes` table, and creates child indices itself. The flat representation prevents the guest from
constructing an unchecked recursive WIT value; the worker independently rejects invalid indices,
duplicate parents, cycles, unreachable nodes, over-deep trees and oversized output.

`examples/minimal_component_guest.rs` implements the generated `Guest::run_ui` export, reads and
updates invocation-scoped plugin state, and returns a typed card containing status text, a button
bound to `status.refresh`, and a select/checkbox form bound to `settings.update`. The worker's
ignored end-to-end fixture checks that these operation IDs, defaults, and field metadata survive
generated WIT bindings and typed-tree conversion as data-only UI. Component guests select
`export: "run-ui"` and
`invocation_abi_version: 3` in the plugin manifest. Existing ABI v2 component plugins keep using
the JSON-string `run` export. This SDK feature supplies guest bindings and a source example; it does
not package the component artifact, which remains the generation builder's responsibility.

The component WIT host interface also exposes typed `state_get`, `state_set`, and `state_delete`
calls when the plugin manifest declares `plugin.state`. The SDK's `component_model` module provides
matching Rust helpers and typed errors, including `state_get_json`/`state_set_json` for bounded
serde records, plus `log` through the generated host binding when `logging` is granted. The
component SDK's `has_capability` helper fails closed on incompatible host versions and malformed
grant results. Component state helpers also validate key/value bounds and fail early when the
host version or `plugin-state` grant is unavailable. Capability discovery remains informational;
the worker independently checks each service call and the daemon evaluates the operation ACL.
State is scoped to the plugin ID, operation ID, and
authenticated user. Each operation's state read/write/delete ACL (`plugin.state.read`,
`plugin.state.write`, `plugin.state.delete`) is evaluated by the daemon before dispatch. The worker
receives only that user's snapshot when read is allowed and returns a bounded delta; the daemon
validates ACL, namespace, key/value limits and quotas before committing it atomically. No state
database or global storage interface is exposed to the component.

Keep host unit tests separate from the `no_std` guest example. With the Rust target installed, the
SDK checks are:

```sh
cargo test --offline -p homekhelper-wasm-sdk --lib
cargo check --offline -p homekhelper-wasm-sdk --target wasm32-unknown-unknown \
  --features component-model --example minimal_component_guest
```

The second command compiles the guest example for WASM; it is not a component packaging step. A
release pipeline must still package the resulting guest with the component tooling and its
generation-bound manifest.

To exercise the complete typed WIT call path, including componentization and the worker's real
`run-ui` instantiation, run:

```sh
tools/wasm_component_sdk_ui_test.sh
```

This builds the same example and uses the Rust `wit-component` encoder in the ignored worker test;
no `wasm-tools` CLI is needed. It requires the `wasm32-unknown-unknown` target, the locked Cargo
dependencies in the local cache, and the worker's optional Wasmtime feature.

The generic plugin page exposes a bounded text `payload` field for this adapter. Its request is
still a JSON object (`{"payload":"..."}`), and the plugin may return any JSON value. Plugins that
need structured forms should declare operation schemas through the plugin API rather than rely on
this generic adapter. Set `invocation_abi_version` to `2` in the plugin manifest to opt in.
Omitting it preserves the legacy no-input ABI, so existing v1 guests keep their previous behavior.

Capability IDs are stable within guest API v1: `1` is `PluginState`, `2` is `Notifications`, and
`3` is `Logging`. Core-WASM ABI v2 and component-model ABI v2/v3 plugins may use bounded plugin
state when the plugin manifest grants `plugin.state`. State is isolated by plugin ID, operation ID,
and authenticated HomeKhelper user ID;
keys are 1–128 ASCII letters, digits, `.`, `_`, or `-`, values are UTF-8 strings up to 4096 bytes,
and each plugin/user pair is limited to 64 entries and 32 KiB of value data. Each plugin is also
capped at 512 entries and 256 KiB across all users, including state left behind after an account
is removed. The SDK's `state_get`, `state_set`, and `state_delete` helpers use these imports. State
is not a SecretStore: plugins must not save credentials or other secrets there. ABI v1 plugins
cannot request `plugin.state`. `Notifications` remains a discovery hint without a guest service call.

For a guest that wants a plain UTF-8 value as an owned string, `state_get_string(key)` provides a
bounded convenience wrapper over the byte-buffer import. It allocates at most 4 KiB and returns
`None` when the key is absent. Guests that avoid allocation can use `state_get(key, buffer)` and
reuse their own buffer; both calls retain the same host-side grant and ACL checks.

The SDK also provides `state_get_json<T>` and `state_set_json<T>` for generated serde request or
result records. These helpers serialize one value as JSON and enforce the same 4 KiB per-value
ceiling as the raw string helpers; reads use a bounded 4 KiB buffer. They report malformed stored
JSON and serialization failures explicitly. This is convenient persistent plugin state, not a
secret store or a substitute for the per-plugin/user namespace enforced by the host.

Logging is bounded: messages must be non-empty UTF-8, at most 4096 bytes, and contain no control
characters; the host rechecks the per-invocation capability grant before reading guest memory. The host
exposes no filesystem, network, subprocess, clock, randomness, or secret imports, and capability
discovery does not authorize a later service operation.

WASM plugin manifests may declare `authorization_requirements` to bind string fields in the
JSON operation input to HomeKhelper resources before guest dispatch:

```json
"authorization_requirements": [
  { "json_pointer": "/share_id", "resource_prefix": "share:", "action": "share.connect" }
]
```

The API resolves each JSON Pointer from the validated request, bounds the resulting resource and
action, and checks it through the central authorizer before invoking the guest. Missing or non-string
targets fail closed. Bindings are part of the plugin manifest; they do not create host
imports or let the guest issue new authorization checks. A WASM plugin still needs the ordinary
`plugin.run` permission, and all declared resource permissions must also be allowed.

The source-level WIT contract is in
[`crates/homekhelper-wasm-sdk/wit/homekhelper-guest.wit`](../../crates/homekhelper-wasm-sdk/wit/homekhelper-guest.wit).
Generated operation records preserve WIT `f32`/`f64` as Rust `f32`/`f64`; the core API validates
`f32` inputs against the representable range before dispatch. Integer widths are preserved too.
The Wasmi adapter accepts **core WebAssembly modules** using the flattened import mapping above.
Those core imports intentionally use the hand-written pointer/length ABI in the SDK: WIT
component-model generation produces canonical-ABI bindings and would change this established core
module contract. Generated bindings are used for the separate component-model worlds instead.
Component-model binaries use the separate `homekhelper-wasm-component-worker` executable and the
fixed WIT world in
[`crates/homekhelper-wasm-component-worker/wit/plugin-component.wit`](../../crates/homekhelper-wasm-component-worker/wit/plugin-component.wit).
The worker preserves ABI v2 `run(string) -> string` and adds an opt-in ABI v3 `run-ui(string) ->
component-tree` world. ABI v3 returns a flat WIT record containing a root index and typed node table;
container children refer to node indices. Both worlds expose only version, capability-discovery,
capability-gated bounded logging, and bounded plugin-state imports. WASI and every other import are
rejected. ABI v3
manifests select `export: "run-ui"` and `invocation_abi_version: 3`; existing ABI v2 manifests and
component exports remain unchanged. ABI v2 continues to validate JSON input/output, including any
JSON `component_tree` it returns. ABI v3 validates the typed graph, rejects invalid indices,
duplicate parents, cycles, unreachable nodes, over-deep trees and oversized output, then converts
it to the same bounded JSON renderer shape. The browser repeats the renderer-shape checks before
rendering. Neither path accepts HTML, CSS, URLs, script, or DOM attributes. No WIT host service is
added for rendering; v3 returns the tree as a typed function result.

The daemon does not link Wasmtime or spawn the JIT worker under its own systemd restrictions. A
single systemd socket-activated worker starts on the first component invocation and exits after 60
seconds idle. Its dedicated unprivileged account has no network address families, no capabilities,
and access only to the fixed WIT host calls. Only this worker service permits JIT executable
mappings; `homekhelperd` retains `MemoryDenyWriteExecute=yes`. The default V1 runtime and Linux
package use core-WASM/Wasmi and do not build or include Wasmtime. Component execution is an explicit
optional Linux feature. Build its worker separately:

```sh
cargo build -p homekhelper-wasm-component-worker --features worker \
  --bin homekhelper-wasm-component-worker
```

Include that executable with its matching service and socket units in the release artifact set.
`tools/release_package.sh` packages the complete worker set only when the executable is supplied;
the installer refuses an incomplete set. `HOMEKHELPER_BUILD_WASM_COMPONENT_WORKER=1` opts the
candidate-artifact and install-VM build scripts into compiling it. Without a worker socket, a
component invocation fails with an explicit optional-worker error; flat core-WASM plugins keep
working.

The worker code applies per-invocation fuel, memory, table (at most two for the guest and
canonical-ABI adapters), instance (at most three for the guest and generated adapters), component-handle, host-call fuel,
input, output, and frame limits. Component bytes remain covered by SHA-256 digests in the
generation manifest before they are passed over the private Unix socket. Those hashes detect
changes but do not authenticate the publisher. The focused feature-gated unit suite
is not runnable from this host's current offline dependency cache because `addr2line 0.26.1` is
absent. The separate Debian 13 systemd VM E2E has passed daemon-to-worker API calls, rejection of
oversized input, unknown capability and excessive memory, followed by a successful invocation.
The VM E2E builds its worker from cached dependencies and does not download dependencies.

Rust core-Wasm plugins can use the capability bindings directly. `minimal_guest.rs` and
`minimal_guest.wat` are valid ABI-v2 examples: they export `alloc(i32) -> i32` and
`run(i32, i32) -> i64`, check both host and invocation versions, and return bounded JSON. The Rust
example uses a fixed 64 KiB request buffer and a 16 KiB bounded bump allocator for the linked
no-std serde surface. Its invocation path performs no allocation; incompatible host contracts
return a JSON error, and guest panics trap immediately instead of spinning until fuel exhaustion.
`json_echo_guest.wat`
demonstrates the flat operation ABI and is also exercised by the Wasmi runtime tests.

Guests should export the function named by the plugin manifest (the current adapter uses `run`),
avoid importing WASI, and keep all external effects behind HomeKhelper host services. WASI and any
undeclared import are rejected. The runtime compiles lazily on invocation and enforces module,
memory, table, instance, and fuel limits.

The JSON ABI transports typed operation payloads/results as JSON bytes. `corec wit-rust` reads a
record from the guest WIT source and generates both a `no_std` Rust type and the matching closed
JSON input schema for plugin authors:

```sh
corec wit-rust \
  --wit crates/homekhelper-wasm-sdk/wit/homekhelper-guest.wit \
  --record operation-input \
  --rust-output src/generated_input.rs \
  --schema-output input-schema.json
```

Named `type` aliases resolve through the same bounded WIT type subset as direct field types. Add
`--ui-input` when the input will use the shell-generated operation form; it checks that the schema
fits the bounded declarative renderer, including closed nested records and arrays of records.
Unsupported or over-budget schemas fail generation. Without the flag, valid nested record bindings
remain available to non-form plugin clients.

Put the generated schema in the plugin manifest's `input_schema` field. It is allowed only with
invocation ABI v2. The schema is included in the hash-only generation, checked during generation assembly,
loaded by the daemon from that manifest, and enforced before API resource resolution or guest
invocation. Calls made directly through the WASM adapter receive the same validation. The existing
`corec schema-rust` command remains available when a plugin already has a JSON Schema document.
The checked-in [generated input fixture](../../crates/homekhelper-wasm-sdk/src/generated_operation_input.rs)
and [generated result fixture](../../crates/homekhelper-wasm-sdk/src/generated_operation_result.rs)
come from the SDK WIT. SDK tests compile both serde types and round-trip them through JSON;
`corec` tests compare each generated Rust file and schema byte-for-byte with its fixture to catch
drift. The result record wraps the operation's JSON text; the host still applies its bounded JSON
parsing and UI component-tree validation to the decoded operation result.

The guest SDK also exposes `Component`, `FormField`, and `TabItem` data types plus
`encode_component_tree_result`. This helper serializes the allowlisted renderer shape into the
operation-result envelope and enforces the same 64 KiB output limit. It is a convenience for both
core-WASM guests and component guests that serialize the shared JSON operation contract; it does
not change either ABI's call signature or grant UI actions any permission. A rendered button or
form calls a normal declared operation, and the API checks the caller's current ACL and plugin
capability on every request.

The generator accepts a deliberately small JSON Schema subset: a closed root object with
`additionalProperties: false`, bounded closed nested objects, primitive
string/boolean/integer/number properties, finite string enums, and arrays of primitive values or
closed object records. String enums contain 1–32 unique values of at most 128 bytes;
the host rejects values outside that set and the generated Rust type is a serde enum with explicit
wire names. Required properties become required Rust fields; other properties become `Option<T>`.
It emits types deriving serde through the SDK's no-std serde re-export and uses `alloc::String` and
`alloc::Vec`. Guest crates can depend on `homekhelper-wasm-sdk` and include the generated module
without separately configuring serde. Unsupported schema keywords, open objects, and normalized
field/variant collisions are errors rather than silently weakened types. Input schemas validate
structure and bounded values; they do not replace plugin-specific semantic validation, capability
checks, or authorization.

The WIT generator accepts record fields composed of primitive scalar types, simple named `enum`
types, lists of primitive, enum, or named-record values, one nested list level, and references to
other named records. For example, `list<list<u16>>` becomes `Vec<Vec<u16>>` with the same closed
integer-width checks at the API boundary. Lists may not contain optional values, and a third
consecutive list level is rejected. Nested lists are supported by the JSON operation API but are
intentionally rejected by `wit-rust --ui-input`; the autogenerated form renderer does not have a
control for nested collections. Named record references become closed nested JSON objects and
generated no-std Rust structs; record arrays become bounded arrays of those closed objects.
Recursive or more than four levels of nested records are rejected. A nested record may be optional.
An enum has 1–32 unique identifier values and
maps to a closed string enum in JSON Schema and a serde enum in Rust. `option<T>` fields become
optional Rust `Option<T>` fields and are omitted from the JSON Schema `required` list; an absent
field is accepted, while a JSON `null` is still rejected by the host schema validator. Narrower
integer types retain their signedness and width in the generated Rust type and schema metadata. The
host validates nested objects recursively and rejects unknown nested keys. This generator is for
the bounded core-Wasm byte ABI. Component plugins use the separate fixed WIT world above; arbitrary
WIT worlds and WASI are unsupported. The fixed component world supports explicitly granted bounded
diagnostics and callback-scoped plugin state (`state-get`, `state-set`, `state-delete`). Before a
component invocation, the daemon resolves the plugin/user/operation namespace, checks the current
`plugin.state.read`, `plugin.state.write`, or `plugin.state.delete` ACL, and passes only the bounded
state snapshot and per-call grants to the worker. The worker returns bounded mutations for the
daemon to commit; plugin state is not direct database access. No notification, network, filesystem,
process, or secret-store interface is linked to component guests. Capability probes report grants
for this invocation; they do not replace the daemon's per-call authorization checks.

The safe UI result contract can be JSON carried by a core-WASM or ABI v2 operation result, or a
typed WIT component result for ABI v3 component-model plugins. The default core-WASM path uses Wasmi
and accepts the SDK helper's JSON output; the optional Linux component path uses Wasmtime and
performs independent graph and renderer-shape validation in the isolated component worker. Browser
rendering validates again for both paths. No arbitrary plugin-supplied WASM UI module, JavaScript,
HTML, CSS, URL, or browser DOM access is supported.

## Declarative plugin UI results

An operation may return a controlled component tree for the shell to render:

```json
{
  "component_tree": {
    "type": "card",
    "title": "Storage",
    "children": [
      { "type": "badge", "text": "Healthy", "tone": "success" },
      {
        "type": "form",
        "operation": "set_policy",
        "submit_label": "Apply",
        "fields": [
          { "name": "mode", "type": "select", "value": "balanced",
            "options": [{ "label": "Balanced", "value": "balanced" }] }
        ]
      }
    ]
  }
}
```

The shell supports text, badges, cards, stacks, progress, tables, buttons, forms, and tabs. It
constructs DOM elements from a fixed allowlist, assigns plugin text through `textContent`, and
does not interpret HTML, URLs, CSS, script, or arbitrary DOM attributes. Trees are limited to 256
nodes, ten nested levels, bounded text/cell lengths, and bounded table/form/tab sizes. The guest
SDK rejects invalid or over-budget JSON trees before encoding, while the worker and browser
validate independently. ABI v3 component-model guests return the equivalent allowlisted tree as
typed WIT values; the isolated worker validates and converts it to this renderer shape. Buttons
and forms call the normal plugin operation API, so server-side capability and resource
authorization still runs for every action. Neither ABI accepts a plugin-supplied browser runtime.

Core-WASM JSON component trees may pass bounded nested objects and arrays of records as button
input, matching generated closed operation schemas. The worker and shell limit object nesting to
four levels, each object to 64 fields, the complete input to 256 fields and 4096 values, and reject
nested arrays. The API still validates the declared operation schema and current ACL on invocation.
Typed ABI v3 `run-ui` keeps its original WIT scalar/list-scalar input layout for compatibility, so
those buttons remain limited to flat inputs until a separately versioned WIT world adds structured
values.

`npm run check` exercises the renderer with a DOM interaction fixture and, when Chromium is
installed, with Chromium's real DOM. The browser check sends a result through
`appendOperationResult`, verifies card/table/badge nodes, confirms HTML-shaped text stays text, and
invokes a button through the normal plugin operation callback. Set `HOMEKHELPER_CHROMIUM` to use a
different Chromium binary. The standalone Debian worker E2E is
`tools/wasm_component_systemd_vm_e2e.sh`; it exercises socket activation and daemon-to-worker API
calls, including rejected inputs followed by a successful call.
