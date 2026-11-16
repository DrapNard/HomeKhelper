#!/usr/bin/env bash
set -euo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly guest_module="$source_root/target/wasm32-unknown-unknown/release/examples/minimal_component_guest.wasm"

rustup target list --installed | rg --quiet '^wasm32-unknown-unknown$' || {
    printf '%s\n' 'Install the wasm32-unknown-unknown Rust target before running this test.' >&2
    exit 2
}

cargo build --locked --offline --jobs 1 --release \
    -p homekhelper-wasm-sdk \
    --target wasm32-unknown-unknown \
    --features component-model \
    --example minimal_component_guest

test -s "$guest_module" || {
    printf 'SDK guest build did not produce %s\n' "$guest_module" >&2
    exit 1
}

HOMEKHELPER_TYPED_UI_GUEST_WASM="$guest_module" \
    cargo test --locked --offline --jobs 1 \
        -p homekhelper-wasm-component-worker \
        --features worker \
        --lib \
        -- \
        --ignored sdk_wit_guest_executes_run_ui_and_returns_validated_renderer_tree
