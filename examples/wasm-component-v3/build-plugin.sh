#!/bin/sh
set -eu

example_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
target_dir=${CARGO_TARGET_DIR:-"$example_dir/target"}
CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-1} \
  CARGO_TARGET_DIR="$target_dir" \
  cargo build --manifest-path "$example_dir/Cargo.toml" --target wasm32-unknown-unknown --release

dist_dir="$example_dir/dist"
mkdir -p "$dist_dir"
cp "$target_dir/wasm32-unknown-unknown/release/homekhelper_wasm_component_v3_example.wasm" "$dist_dir/"
cp "$example_dir/plugin.json" "$dist_dir/"
printf 'Built WASM component-v3 guest module at %s\n' "$dist_dir"
