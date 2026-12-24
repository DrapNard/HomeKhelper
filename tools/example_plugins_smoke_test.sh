#!/usr/bin/env bash
# Builds and smoke-tests both the native v4 and WASM v2 example plugins.
set -euo pipefail

root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
wasm_target=${WASM_EXAMPLE_TARGET_DIR:-/tmp/homekhelper-wasm-example-target}
native_target=${NATIVE_EXAMPLE_TARGET_DIR:-/tmp/homekhelper-native-example-target}

CARGO_TARGET_DIR="$wasm_target" "$root_dir/examples/wasm-rust-v2/build-plugin.sh"
CARGO_TARGET_DIR="$native_target" "$root_dir/examples/native-rust-v4/build-plugin.sh"

CARGO_TARGET_DIR="$native_target" cargo test \
  --manifest-path "$root_dir/examples/native-rust-v4/Cargo.toml"

HOMEKHELPER_EXAMPLE_WASM_PATH="$root_dir/examples/wasm-rust-v2/dist/homekhelper_wasm_rust_v2_example.wasm" \
  cargo test -p homekhelper-wasm-runtime --lib example_wasm_rust_v2_manifest_and_dist_roundtrip
