#!/usr/bin/env bash
set -Eeuo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly manifest="$source_root/examples/native-rust-v4/Cargo.toml"
readonly native_library="$source_root/examples/native-rust-v4/target/release/libhomekhelper_native_rust_v4_example.so"

cpu1() { nice -n 19 taskset -c 2 "$@"; }

cpu1 cargo build --manifest-path "$manifest" --locked --offline --jobs 1 --release
HOMEKHELPER_NATIVE_RUST_V4_EXAMPLE="$native_library" cpu1 cargo test \
    --manifest-path "$source_root/Cargo.toml" --locked --offline --jobs 1 \
    -p homekhelperd tests::daemon_loads_standalone_native_rust_v4_from_signed_generation \
    -- --ignored --exact --nocapture
