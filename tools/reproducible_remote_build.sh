#!/usr/bin/env bash
set -euo pipefail

# Do not let the service account's caller environment silently change Cargo's target, profile,
# compiler, or rustflags after the client verified the pinned toolchain and source archive.
while IFS= read -r variable; do
    case "$variable" in
        CARGO_BUILD_TARGET | CARGO_ENCODED_RUSTFLAGS | CARGO_INCREMENTAL | CARGO_PROFILE_* | \
            CARGO_TARGET_* | RUSTC | RUSTC_BOOTSTRAP | RUSTC_WRAPPER | \
            RUSTC_WORKSPACE_WRAPPER | RUSTFLAGS)
            unset "$variable"
            ;;
    esac
done < <(compgen -e)

if [[ $# != 7 ]]; then
    printf '%s\n' \
        'usage: reproducible_remote_build.sh TEMP_ROOT ARCHIVE_SHA256 RUSTC_B64 CARGO_B64 RUSTC_IDENTITY_B64 CARGO_IDENTITY_B64 HOST_TRIPLE' >&2
    exit 2
fi

temporary_root=$1
expected_archive_sha256=$2
expected_rustc=$(printf '%s' "$3" | base64 --decode)
expected_cargo=$(printf '%s' "$4" | base64 --decode)
expected_rustc_identity=$(printf '%s' "$5" | base64 --decode)
expected_cargo_identity=$(printf '%s' "$6" | base64 --decode)
expected_host=$7

if [[ ! $temporary_root =~ ^/tmp/homekhelper-reproducible-build\.[A-Za-z0-9]+$ \
    || ! -d $temporary_root || -L $temporary_root ]]; then
    printf '%s\n' 'remote reproducible-build temporary root is invalid' >&2
    exit 1
fi
[[ $expected_archive_sha256 =~ ^[a-f0-9]{64}$ && -n $expected_host ]]

archive="$temporary_root/source.tar"
workspace="$temporary_root/source"
target="$temporary_root/target"
remote_cpu=$(awk '/^Cpus_allowed_list:/ { split($2, cpus, /[-,]/); print cpus[1] }' /proc/self/status)
command -v taskset >/dev/null
[[ $remote_cpu =~ ^[0-9]+$ ]]

actual_archive_sha256=$(sha256sum -- "$archive" | cut -d ' ' -f1)
[[ $actual_archive_sha256 == "$expected_archive_sha256" ]]
[[ $(rustc --version) == "$expected_rustc" ]]
[[ $(cargo --version) == "$expected_cargo" ]]
[[ $(rustc -vV) == "$expected_rustc_identity" ]]
actual_cargo_identity=$(cargo --version --verbose | sed -n \
    -e '/^release:/p' -e '/^commit-hash:/p' -e '/^host:/p')
[[ $actual_cargo_identity == "$expected_cargo_identity" ]]
[[ $(rustc -vV | sed -n 's/^host: //p') == "$expected_host" ]]

mkdir -m 0700 -- "$workspace" "$target"
tar --extract --file "$archive" --directory "$workspace"
archive_entries=(.cargo .github crates modules packaging tools web)
if [[ -d $workspace/data && ! -L $workspace/data ]]; then
    archive_entries+=(data)
fi
archive_entries+=(
    .editorconfig Cargo.lock Cargo.toml Makefile package-lock.json package.json
    rust-toolchain.toml rustfmt.toml
)
"$workspace/tools/reproducible_archive.sh" \
    "$workspace" "$temporary_root/extracted-source.tar" "${archive_entries[@]}"
actual_extracted_archive_sha256=$(sha256sum -- "$temporary_root/extracted-source.tar" | cut -d ' ' -f1)
if [[ $actual_extracted_archive_sha256 != "$expected_archive_sha256" ]]; then
    printf '%s\n' \
        'remote source extraction differs from the verified deterministic archive' >&2
    exit 1
fi

(
    cd -- "$workspace"
    # Resolve only the committed lockfile graph, then build offline so dependencies
    # cannot change between fetch and compilation.
    if ! cargo fetch --locked; then
        printf '%s\n' \
            'remote builder could not fetch the locked Rust dependency graph; check its crates.io access or registry proxy; no release build was produced' >&2
        exit 1
    fi
    taskset -c "$remote_cpu" env \
        CARGO_BUILD_JOBS=1 \
        CARGO_TARGET_DIR="$target" \
        RUSTFLAGS="--remap-path-prefix=$workspace=/homekhelper/source" \
        SOURCE_DATE_EPOCH=1 \
        cargo build --offline --locked --release -p homekhelperd -p corec
)

for binary in homekhelperd corec; do
    printf 'REMOTE_ARTIFACT %s ' "$binary"
    sha256sum -- "$target/release/$binary" | cut -d ' ' -f1
done
