#!/usr/bin/env bash
set -euo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-reproducible-build.XXXXXXXX")
readonly remote_target=${HOMEKHELPER_REPRODUCIBLE_SSH_TARGET:-}
remote_temporary_root=''

cleanup() {
    if [[ -n $remote_target && $remote_temporary_root =~ ^/tmp/homekhelper-reproducible-build\.[A-Za-z0-9]+$ ]]; then
        ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
            "python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' '$remote_temporary_root'" \
            >/dev/null 2>&1 || true
    fi
    rm -rf -- "$temporary_root"
}
trap cleanup EXIT

if [[ -n $remote_target && ! $remote_target =~ ^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$ ]]; then
    printf '%s\n' 'HOMEKHELPER_REPRODUCIBLE_SSH_TARGET must be a simple SSH user@host or host value' >&2
    exit 2
fi

readonly archive="$temporary_root/source.tar"
readonly source_a="$temporary_root/workspace-a"
readonly source_b="$temporary_root/workspace-b"
readonly target_a="$temporary_root/target-a"
readonly target_b="$temporary_root/target-b"

mkdir -m 0700 -- "$source_a" "$source_b" "$target_a" "$target_b"
archive_entries=(.cargo .github crates modules packaging tools web)
if [[ -d $source_root/data && ! -L $source_root/data ]]; then
    archive_entries+=(data)
fi
archive_entries+=(
    .editorconfig Cargo.lock Cargo.toml Makefile package-lock.json package.json
    rust-toolchain.toml rustfmt.toml
)
"$source_root/tools/reproducible_archive.sh" "$source_root" "$archive" "${archive_entries[@]}"
tar --extract --file "$archive" --directory "$source_a"
tar --extract --file "$archive" --directory "$source_b"

# Repacking each extraction with the same canonical archive rules proves that
# both workspaces still represent the exact deterministic source input. This
# catches extraction/copy corruption before spending time on either build.
for workspace in "$source_a" "$source_b"; do
    extracted_archive="$temporary_root/$(basename -- "$workspace").tar"
    "$source_root/tools/reproducible_archive.sh" \
        "$workspace" "$extracted_archive" "${archive_entries[@]}"
    if ! cmp --silent -- "$archive" "$extracted_archive"; then
        printf 'source extraction differs from the deterministic archive: %s\n' \
            "$workspace" >&2
        exit 1
    fi
done

if [[ -n $remote_target ]]; then
    readonly source_archive_sha256=$(sha256sum -- "$archive" | cut -d ' ' -f1)
    readonly local_rustc=$(cd -- "$source_a" && rustc --version)
    readonly local_cargo=$(cd -- "$source_a" && cargo --version)
    readonly local_cargo_verbose=$(cd -- "$source_a" && cargo --version --verbose)
    readonly local_cargo_identity=$(sed -n -e '/^release:/p' -e '/^commit-hash:/p' \
        -e '/^host:/p' <<<"$local_cargo_verbose")
    readonly local_rustc_identity=$(cd -- "$source_a" && rustc -vV)
    readonly local_host=$(sed -n 's/^host: //p' <<<"$local_rustc_identity")
    readonly pinned_channel=$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$source_a/rust-toolchain.toml" | head -n 1)
    readonly local_rustc_version=${local_rustc#rustc }
    readonly local_machine_id=$(cat /etc/machine-id 2>/dev/null || true)
    readonly local_rustc_b64=$(printf '%s' "$local_rustc" | base64 | tr -d '\n')
    readonly local_cargo_b64=$(printf '%s' "$local_cargo" | base64 | tr -d '\n')

    [[ $source_archive_sha256 =~ ^[a-f0-9]{64}$ && -n $local_host ]]
    if [[ ! $pinned_channel =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || \
        $local_rustc_version != "$pinned_channel"* ]]; then
        printf 'local rustc does not match pinned toolchain channel %s: %s\n' \
            "${pinned_channel:-missing}" "$local_rustc" >&2
        exit 1
    fi
    if [[ ! $local_machine_id =~ ^[a-f0-9]{32}$ ]]; then
        printf '%s\n' 'cannot verify a distinct remote machine: local /etc/machine-id is unavailable or invalid' >&2
        exit 1
    fi

    remote_machine_id=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
        'cat /etc/machine-id')
    if [[ ! $remote_machine_id =~ ^[a-f0-9]{32}$ || $remote_machine_id == "$local_machine_id" ]]; then
        printf '%s\n' 'SSH builder comparison NOT VERIFIED; target does not identify a distinct Linux machine' >&2
        exit 1
    fi

    remote_rustc=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
        'if command -v rustc >/dev/null 2>&1; then rustc --version; else printf __MISSING_RUSTC__; fi')
    if [[ $remote_rustc == __MISSING_RUSTC__ ]]; then
        printf 'remote builder %s has no rustc available to its non-interactive SSH session; install the pinned %s toolchain\n' \
            "$remote_target" "$pinned_channel" >&2
        exit 1
    fi
    if [[ $remote_rustc != "$local_rustc" ]]; then
        printf 'remote rustc differs from the pinned local compiler\n  local:  %s\n  remote: %s\n' \
            "$local_rustc" "$remote_rustc" >&2
        exit 1
    fi

    remote_cargo=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
        'if command -v cargo >/dev/null 2>&1; then cargo --version; else printf __MISSING_CARGO__; fi')
    if [[ $remote_cargo == __MISSING_CARGO__ ]]; then
        printf 'remote builder %s has no cargo available to its non-interactive SSH session\n' \
            "$remote_target" >&2
        exit 1
    fi
    if [[ $remote_cargo != "$local_cargo" ]]; then
        printf 'remote cargo differs from the local pinned Cargo\n  local:  %s\n  remote: %s\n' \
            "$local_cargo" "$remote_cargo" >&2
        exit 1
    fi

    remote_cargo_identity=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
        "cargo --version --verbose | sed -n -e '/^release:/p' -e '/^commit-hash:/p' -e '/^host:/p'")
    if [[ -z $local_cargo_identity || $remote_cargo_identity != "$local_cargo_identity" ]]; then
        printf '%s\n' 'remote Cargo build identity differs from the local pinned toolchain (compare cargo --version --verbose)' >&2
        exit 1
    fi

    remote_rustc_identity=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
        'rustc -vV')
    if [[ $remote_rustc_identity != "$local_rustc_identity" ]]; then
        printf '%s\n' 'remote rustc build identity differs from the local pinned compiler (compare rustc -vV)' >&2
        exit 1
    fi

    remote_host=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
        "rustc -vV | sed -n 's/^host: //p'")
    if [[ $remote_host != "$local_host" ]]; then
        printf 'remote rustc host triple differs from the local builder\n  local:  %s\n  remote: %s\n' \
            "$local_host" "$remote_host" >&2
        exit 1
    fi
fi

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
            cargo build --offline --locked --release -p homekhelperd -p corec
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

if [[ -z $remote_target ]]; then
    printf '%s\n' \
        'optional SSH builder comparison NOT CONFIGURED; set HOMEKHELPER_REPRODUCIBLE_SSH_TARGET=user@host to compare a deployed builder'
    exit 0
fi

remote_temporary_root=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" \
    'mktemp -d /tmp/homekhelper-reproducible-build.XXXXXXXX')
if [[ ! $remote_temporary_root =~ ^/tmp/homekhelper-reproducible-build\.[A-Za-z0-9]+$ ]]; then
    printf 'remote host returned an unsafe temporary path: %s\n' "$remote_temporary_root" >&2
    exit 1
fi
scp -o BatchMode=yes -o StrictHostKeyChecking=yes -- \
    "$archive" "$remote_target:$remote_temporary_root/source.tar"

remote_hashes=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$remote_target" bash -s -- \
    "$remote_temporary_root" "$source_archive_sha256" \
    "$local_rustc_b64" "$local_cargo_b64" "$local_host" <<'REMOTE_BUILD'
set -euo pipefail
temporary_root=$1
expected_archive_sha256=$2
expected_rustc=$(printf '%s' "$3" | base64 --decode)
expected_cargo=$(printf '%s' "$4" | base64 --decode)
expected_host=$5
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
    # A newly provisioned remote builder normally has no Cargo registry cache. Resolve only the
    # exact checksummed graph in Cargo.lock while network access is available, then perform the
    # actual build offline so neither workspace can resolve a different dependency set mid-build.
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
REMOTE_BUILD
)

for binary in homekhelperd corec; do
    local_hash=$(sha256sum -- "$target_a/release/$binary" | cut -d ' ' -f1)
    remote_hash=$(awk -v name="$binary" '$1 == "REMOTE_ARTIFACT" && $2 == name { print $3 }' <<<"$remote_hashes")
    if [[ ! $remote_hash =~ ^[a-f0-9]{64}$ || $local_hash != "$remote_hash" ]]; then
        printf 'cross-host release mismatch: %s\n  local:  %s\n  remote: %s\n' \
            "$binary" "$local_hash" "${remote_hash:-missing}" >&2
        exit 1
    fi
    printf 'cross-host identical %s %s\n' "$binary" "$local_hash"
done
printf '%s\n' 'independent-host release builds are byte-identical for homekhelperd and corec'
