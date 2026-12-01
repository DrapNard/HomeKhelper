# Native plugin C ABI v1

Native plugins are trusted code loaded into the daemon process. They are not sandboxed. Prefer a
WASM plugin unless the feature requires native operating-system access.

The public C header is
[`homekhelper_plugin_v1.h`](../../crates/homekhelper-plugin-api/include/homekhelper_plugin_v1.h).
It declares the versioned descriptor, lifecycle callbacks, V1 operation table, and V2/V3
operation and host-function tables. C and C++ plugins can include it directly; Rust plugins should
keep the `repr(C)` types in `homekhelper-plugin-api` at the dynamic-library boundary. Rust plugins
can implement `RustNativePluginV1` and invoke `export_native_plugin_v1!(PluginType)` once at the library root;
the macro exports both v1 symbols and adapts borrowed C buffers to `&str`, `&[u8]`, and `&mut [u8]`.
The wrapper rejects malformed size/pointer pairs, enforces the ABI's 1 MiB bounds, and converts
unwinding panics to callback errors. It cannot validate whether arbitrary pointers actually refer
to readable allocations, so only the trusted HomeKhelper host may call those exports. Rust builds
using `panic=abort` still abort on a panic. The [native echo example](../../crates/homekhelper-plugin-runtime/examples/native_echo.c)
shows the C form; the Rust SDK example in the plugin API tests exercises the generated exports
against the same descriptor and operation validators.

A Rust plugin library can implement the wrapper like this:

```rust
use homekhelper_plugin_api::{NativePluginOutputV1, RustNativePluginV1};

struct Echo;

impl RustNativePluginV1 for Echo {
    const ID: &'static str = "example.rust-echo";
    const NAME: &'static str = "Rust echo";
    const VERSION: &'static str = "1.0.0";

    fn invoke(operation: &str, payload: &[u8], output: &mut [u8]) -> NativePluginOutputV1 {
        if operation != "echo" || payload.len() > output.len() {
            return NativePluginOutputV1 {
                status: 1,
                payload_len: 0,
            };
        }
        output[..payload.len()].copy_from_slice(payload);
        NativePluginOutputV1 {
            status: 0,
            payload_len: payload.len(),
        }
    }
}

homekhelper_plugin_api::export_native_plugin_v1!(Echo);
```

## Standalone Rust V4 example

[`examples/native-rust-v4`](../../examples/native-rust-v4) is a separately buildable `cdylib`
with a V4 echo operation and its package manifest. Its contract test checks the manifest against
the exported ABI descriptor and invokes the same operation callback that the host loads. On Linux,
build and stage the package with:

```sh
./examples/native-rust-v4/build-plugin.sh
```

This creates `examples/native-rust-v4/dist/` containing `plugin.json` and the shared library named
by its `payload` field. Treat native output as trusted code: review it and publish it through a
catalogued public GitHub release before installation. The generated library alone is not an
installable or sandboxed plugin. Hashes verify byte identity; they do not prove who published it.

On Linux, run `tools/native_rust_v4_signed_daemon_test.sh` to build the library and exercise daemon
registration from a temporary generation, including policy authorization, operation invocation,
and lifecycle shutdown. The test uses a temporary directory and does not install a system service;
its legacy fixture signature is not part of the current hash-only release path.

Build the plugin crate as a `cdylib`. The macro exports the same v1 symbols as the C header, so
the host's generation-hash verification and native loader apply unchanged.

## ABI contract

- Export `homekhelper_plugin_descriptor_v1` and return a descriptor that remains valid until the
  library is unloaded.
- Set `abi_version` to `HOMEKHELPER_PLUGIN_ABI_V1` and `struct_size` to the exact descriptor size.
- Keep descriptor string bytes valid for the full library lifetime. Strings are UTF-8, bounded by
  the host, and never transferred as allocated objects.
- Provide `init`, `start`, and `stop` callbacks. They return zero on success.
- Optionally export `homekhelper_plugin_operations_v1`. The host passes borrowed request pointers
  valid only during the callback and a host-owned output buffer. Never retain those pointers or
  free the output buffer.
- Set the response `struct_size`, status, and payload length. The host checks the output length
  against its buffer and the 1 MiB ABI limit.
- Never pass Rust `String`, `Vec`, trait objects, `Result`, Rust enums, allocator-owned pointers, or
  panic/unwind state across the C boundary.

The daemon checks the plugin descriptor against the hash-only generation manifest before lifecycle
callbacks run. The plugin payload digest must match the manifest and its configured GitHub release
provenance must pass before staging. Hashes establish payload integrity relative to that manifest;
they do not authenticate a publisher or sandbox trusted native code, which runs with the daemon's
process privileges.

The header is exercised by the native-loader integration test: the test compiles a C shared library
against the checked-in header, verifies it through the trusted digest path, runs its lifecycle, and
invokes a bounded request/response operation. The Linux and macOS test build commands select their
native shared-library format.

The header also supplies `static inline` constructors for borrowed strings/bytes, requests,
responses, descriptors, and operation tables. These helpers add no exported symbols and do not
change the frozen v1 layouts. `HOMEKHELPER_ABI_STRING_LITERAL_V1("...")` is for a literal or a
library-lifetime character array. C code can use the constructors for transient request data, but
must keep each referenced buffer alive through the callback. The corresponding Rust SDK constructors
`NativeAbiString::borrowed_utf8`, `NativeAbiBytes::from_slice`, `NativePluginRequestV1::new`, and
`NativePluginResponseV1::new` have the same borrowed-pointer rule.

The C/C++ helpers `homekhelper_plugin_request_v1_validate`,
`homekhelper_plugin_request_v1_operation_is`, and `homekhelper_plugin_response_v1_write` validate
request structure, ASCII operation IDs, nullable empty payloads, the 1 MiB operation buffer ceiling,
and response capacity before copying bytes. Callback return values report ABI-call success/failure;
`response.status` remains plugin-defined operation status. The C11 behavior test covers malformed
pointer/length pairs, operation matching, and output-capacity refusal. `native_echo_v4.c` uses these
helpers and is compiled and loaded by the Linux digest-verified runtime test.

The callback's return value reports whether the ABI call itself succeeded. A zero return means the
host may validate and consume the response; a nonzero return makes the host discard it. The separate
`response.status` is plugin-defined operation status data. The header and Rust SDK name the shared
success, generic callback-error, and Rust-wrapper panic values. A C11/C++17 syntax-only check covers
the helper constructors and echo example:

```sh
python3 crates/homekhelper-plugin-api/tests/native_abi_header_smoke.py
```

## V2 host function table

V1 descriptor and operation layouts are frozen. A plugin that needs host services exports
`homekhelper_plugin_operations_v2`; HomeKhelper prefers that table and falls back to the V1
operation table only when the V2 symbol is absent. A present but invalid V2 table is rejected; the
loader never silently falls back after a version or size mismatch. The V2 operation callback gets
a pointer to `homekhelper_plugin_host_functions_v1_t`, whose current `log` capability writes a
bounded UTF-8 message to HomeKhelper tracing. Log levels are the `HOMEKHELPER_PLUGIN_LOG_*_V1`
constants. Invalid levels, malformed UTF-8, null non-empty buffers, or messages over 4096 bytes
are rejected.

Both tables have independent ABI versions and exact `struct_size` checks. The host-function table
is valid only for the duration of the callback; plugins must not retain the pointer or function
pointers. A plugin must check the table's version and size before calling its functions. A future
host API with incompatible layout or semantics must use a new versioned table and callback ABI; do
not append fields to the V1 table. All cross-boundary fields remain fixed-width integers, `size_t`,
pointers, and C function pointers. No Rust strings, vectors, trait objects, enums, `Result`, or
allocator-owned values cross this boundary. Host logging does not grant filesystem, network,
process, authorization, or secret access; those require separate capability APIs and policy checks.

Rust plugin authors can use the ergonomic adapter re-exported by `homekhelper-sdk`; only the
generated callback uses the raw C table. The callback-scoped host wrapper provides typed log levels
and does not expose a retainable raw pointer:

```rust
use homekhelper_sdk::{
    NativePluginHostApi, NativePluginLogLevel, NativePluginOutputV1, RustNativePluginV2,
};

struct Example;

impl RustNativePluginV2 for Example {
    const ID: &'static str = "example.native-v2";
    const NAME: &'static str = "Native V2 example";
    const VERSION: &'static str = "1.0.0";

    fn invoke(
        host: &NativePluginHostApi<'_>,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> NativePluginOutputV1 {
        if operation != "echo" || payload.len() > output.len() {
            return NativePluginOutputV1 { status: 1, payload_len: 0 };
        }
        let _ = host.log(NativePluginLogLevel::Info, "echo called");
        output[..payload.len()].copy_from_slice(payload);
        NativePluginOutputV1 { status: 0, payload_len: payload.len() }
    }
}

homekhelper_sdk::export_native_plugin_v2!(Example);
```

`homekhelper-sdk`'s native V2 adapter test compiles and exercises this path, including the host log
callback. The trait, slices, and log-level enum are Rust-side conveniences only: the macro exports
the fixed C descriptor/table and converts borrowed C buffers for the duration of each callback.

## V3 negotiated host functions

The V1 host table remains frozen. V3 operations use a separate `homekhelper_plugin_host_functions_v2_t`
layout and `homekhelper_plugin_operations_v3` symbol. The loader prefers V3, then V2, then V1;
an exported but malformed newer table is an error and never falls back. Host V2 advertises a fixed
capability bitset and verifies that each bit matches the function pointer supplied. Current
capabilities are bounded tracing (`LOG`) and Unix time in milliseconds (`UNIX_TIME`). Unknown
bits, a missing mandatory log callback, inconsistent pointers, wrong ABI versions, or wrong struct
sizes are rejected before calling plugin code. New function pointers must use another table
version; the host V2 structure is also frozen once published.

Rust plugin authors can use `RustNativePluginV3`, `NativePluginHostApiV2`, and
`export_native_plugin_v3!`. The wrapper validates the table and exposes typed capability checks,
bounded logging and a safe `unix_time_ms()` call. The V3 C fixture is compiled and loaded through
the digest-verified runtime test, while the header smoke test compiles it as strict C11 and the
public header helpers as C++17. C plugins can call
`homekhelper_plugin_host_functions_v2_validate` and
`homekhelper_plugin_host_functions_v2_supports` before using callbacks. The first checks the exact
ABI version/size, known capability mask, mandatory logging pointer, and consistency of optional
time support; the second returns true only for known capabilities in a valid table. A C11 runtime
fixture covers valid, absent, unknown, and inconsistent capabilities. These additions do not grant
filesystem, network, process, authorization, or secret access; native code remains trusted and
unsandboxed.

## V4 operations and central resource authorization

Callable native operations are declared in the external plugin manifest using the typed
`NativePluginOperationContract` shape. `primary_resource` binds one JSON Pointer string to a
resource prefix and must use the operation's declared capability. Each
`authorization_requirements` entry binds another input field to a resource/action pair. HomeKhelper
validates every field and evaluates the checks through the same central authorizer used at the API
boundary before invoking native code. Manifests are bounded to 128 operations and 64 nested checks
per operation; resource and action values are bounded to 512 and 128 bytes.

Each operation may include `host_capabilities`, a bounded list of optional callback services
(`log` and `unix_time`). An omitted or empty list grants neither service. The V3 host table always
includes the immutable authorization decisions, while optional function pointers are present only
when the operation contract requests that capability and the central authorizer allows it
for `plugin:<plugin-id>` with action `plugin.host.log` or `plugin.host.unix_time`. A policy denial
withholds only that optional service; a policy-provider error rejects the invocation. Plugins must
check the capability bit before use; Rust's `NativePluginHostApiV3` reports support and returns an
error for absent services. Unknown bits, mismatched pointers, and duplicate manifest entries fail
closed.

V4 callbacks use `homekhelper_plugin_operations_v4` and receive the new callback-scoped
`homekhelper_plugin_host_functions_v3_t`. Its immutable authorization table contains only the
decisions the API already evaluated for this invocation. C plugins use
`homekhelper_plugin_host_functions_v3_can`; Rust host-side consumers can use
`NativePluginHostApiV3::can`. A missing resource/action pair always returns denied. The table is
valid only until the operation callback returns, and it cannot issue a new policy query or reach
SQLite. The API runs trusted native invocation callbacks on a bounded blocking worker, so native
work does not block the single-thread daemon reactor.

An older V1–V3 library can still be loaded for lifecycle-only use, but a manifest that
declares callable operations requires V4 and is rejected otherwise. The Linux API integration test
loads the V4 C fixture, proves a nested ACL deny returns before the C callback, then permits the
nested resource and verifies that the callback observes the prepared allow decision and denies an
unlisted query.
