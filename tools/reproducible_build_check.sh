#!/usr/bin/env bash
set -euo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-reproducible-build.XXXXXXXX")
trap 'rm -rf -- "$temporary_root"' EXIT

readonly archive="$temporary_root/source.tar"
readonly source_a="$temporary_root/workspace-a"
readonly source_b="$temporary_root/workspace-b"
readonly target_a="$temporary_root/target-a"
readonly target_b="$temporary_root/target-b"

mkdir -m 0700 -- "$source_a" "$source_b" "$target_a" "$target_b"
"$source_root/tools/reproducible_archive.sh" "$source_root" "$archive" \
    .cargo .github crates data modules packaging tools web \
    .editorconfig Cargo.lock Cargo.toml Makefile package-lock.json package.json \
    rust-toolchain.toml rustfmt.toml
tar --extract --file "$archive" --directory "$source_a"
tar --extract --file "$archive" --directory "$source_b"

build_release_pair() {
    local workspace=$1
    local target=$2
    local log=$3

    if ! (
        cd -- "$workspace"
        CARGO_BUILD_JOBS=1 \
            CARGO_TARGET_DIR="$target" \
            RUSTFLAGS="--remap-path-prefix=$workspace=/homekhelper/source" \
            SOURCE_DATE_EPOCH=1 \
            cargo build --locked --release -p homekhelperd -p corec
    ) >"$log" 2>&1; then
        cat -- "$log" >&2
        return 1
    fi
}

build_release_pair "$source_a" "$target_a" "$temporary_root/build-a.log"
build_release_pair "$source_b" "$target_b" "$temporary_root/build-b.log"

for binary in homekhelperd corec; do
    binary_a="$target_a/release/$binary"
    binary_b="$target_b/release/$binary"
    if ! cmp --silent -- "$binary_a" "$binary_b"; then
        printf 'non-reproducible release binary: %s\n' "$binary" >&2
        sha256sum -- "$binary_a" "$binary_b" >&2
        return_code=1
    else
        sha256sum -- "$binary_a"
    fi
done

if [[ ${return_code:-0} != 0 ]]; then
    exit "$return_code"
fi
printf '%s\n' 'independent-path release builds are byte-identical for homekhelperd and corec'
