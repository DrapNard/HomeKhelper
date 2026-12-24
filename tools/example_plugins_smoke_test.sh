#!/usr/bin/env bash
# Builds and smoke-tests the native v4, WASM v2, and WASM WIT v3 example plugins.
set -euo pipefail

root_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
wasm_target=${WASM_EXAMPLE_TARGET_DIR:-/tmp/homekhelper-wasm-example-target}
wasm_v3_target=${WASM_V3_EXAMPLE_TARGET_DIR:-/tmp/homekhelper-wasm-v3-example-target}
native_target=${NATIVE_EXAMPLE_TARGET_DIR:-/tmp/homekhelper-native-example-target}

CARGO_TARGET_DIR="$wasm_target" "$root_dir/examples/wasm-rust-v2/build-plugin.sh"
CARGO_TARGET_DIR="$wasm_v3_target" "$root_dir/examples/wasm-component-v3/build-plugin.sh"
CARGO_TARGET_DIR="$native_target" "$root_dir/examples/native-rust-v4/build-plugin.sh"

CARGO_TARGET_DIR="$native_target" cargo test \
  --manifest-path "$root_dir/examples/native-rust-v4/Cargo.toml"

HOMEKHELPER_EXAMPLE_WASM_PATH="$root_dir/examples/wasm-rust-v2/dist/homekhelper_wasm_rust_v2_example.wasm" \
  cargo test -p homekhelper-wasm-runtime --lib example_wasm_rust_v2_manifest_and_dist_roundtrip

HOMEKHELPER_EXAMPLE_WASM_V3_PATH="$root_dir/examples/wasm-component-v3/dist/homekhelper_wasm_component_v3_example.wasm" \
  cargo test -p homekhelper-wasm-component-worker --features worker --lib example_wasm_component_v3_executes_run_ui_and_state
