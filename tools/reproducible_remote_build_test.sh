#!/usr/bin/env bash
set -euo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly temporary_root=$(mktemp -d /tmp/homekhelper-remote-build-test.XXXXXXXX)
remote_roots=()
cleanup() {
    local remote_root
    for remote_root in "${remote_roots[@]}"; do
        rm -rf -- "$remote_root"
    done
    rm -rf -- "$temporary_root"
}
trap cleanup EXIT
remote_root=''
readonly fixture="$temporary_root/source"
readonly fake_bin="$temporary_root/bin"
readonly output="$temporary_root/output.log"
readonly fixture_archive="$temporary_root/source.tar"

mkdir -m 0700 -- "$fixture" "$fake_bin"
mkdir -p -- "$fixture"/{.cargo,.github,crates,modules,packaging,tools,web}
cp -- "$source_root/tools/reproducible_archive.sh" "$fixture/tools/"
for file in .editorconfig Cargo.lock Cargo.toml Makefile package-lock.json package.json \
    rust-toolchain.toml rustfmt.toml; do
    : >"$fixture/$file"
done
"$source_root/tools/reproducible_archive.sh" "$fixture" \
    "$fixture_archive" \
    .cargo .github crates modules packaging tools web \
    .editorconfig Cargo.lock Cargo.toml Makefile package-lock.json package.json \
    rust-toolchain.toml rustfmt.toml
readonly archive_sha256=$(sha256sum -- "$fixture_archive" | cut -d ' ' -f1)

cat >"$fake_bin/rustc" <<'FAKE_RUSTC'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
    --version)
        printf '%s\n' 'rustc 1.97.1 (remote-fixture)'
        ;;
    -vV)
        printf '%s\n' 'rustc 1.97.1' 'binary: rustc' \
            "commit-hash: ${FAKE_RUSTC_COMMIT:-fixture-commit}" \
            'host: x86_64-unknown-linux-gnu' 'release: 1.97.1' 'LLVM version: 20.1.0'
        ;;
    *)
        printf 'unexpected rustc arguments: %s\n' "$*" >&2
        exit 2
        ;;
esac
FAKE_RUSTC

cat >"$fake_bin/cargo" <<'FAKE_CARGO'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
    --version)
        if [[ ${2:-} == --verbose ]]; then
            printf '%s\n' 'cargo 1.97.1 (remote-fixture)' \
                'release: 1.97.1' \
                "commit-hash: ${FAKE_CARGO_COMMIT:-fixture-cargo-commit}" \
                'host: x86_64-unknown-linux-gnu'
        else
            printf '%s\n' 'cargo 1.97.1 (remote-fixture)'
        fi
        ;;
    fetch)
        [[ ${FAKE_FETCH_FAILURE:-0} != 1 ]] || exit 17
        ;;
    build)
        for override in CARGO_BUILD_TARGET CARGO_ENCODED_RUSTFLAGS \
            CARGO_PROFILE_RELEASE_OPT_LEVEL RUSTC_BOOTSTRAP RUSTC_WRAPPER; do
            if [[ -v $override ]]; then
                printf 'build inherited unsafe reproducibility override: %s\n' "$override" >&2
                exit 19
            fi
        done
        : >"$FAKE_BUILD_MARKER"
        [[ ${FAKE_BUILD_FAILURE:-0} != 1 ]] || exit 18
        mkdir -p -- "$CARGO_TARGET_DIR/release"
        printf '%s\n' 'deterministic daemon fixture' >"$CARGO_TARGET_DIR/release/homekhelperd"
        printf '%s\n' 'deterministic compiler fixture' >"$CARGO_TARGET_DIR/release/corec"
        ;;
    *)
        printf 'unexpected cargo arguments: %s\n' "$*" >&2
        exit 2
        ;;
esac
FAKE_CARGO

cat >"$fake_bin/taskset" <<'FAKE_TASKSET'
#!/usr/bin/env bash
set -euo pipefail
[[ ${1:-} == -c && $# -ge 3 ]] || exit 2
shift 2
exec "$@"
FAKE_TASKSET
chmod 0700 "$fake_bin/rustc" "$fake_bin/cargo" "$fake_bin/taskset"

readonly rustc='rustc 1.97.1 (remote-fixture)'
readonly cargo='cargo 1.97.1 (remote-fixture)'
readonly rustc_identity=$'rustc 1.97.1\nbinary: rustc\ncommit-hash: fixture-commit\nhost: x86_64-unknown-linux-gnu\nrelease: 1.97.1\nLLVM version: 20.1.0'
readonly cargo_identity=$'release: 1.97.1\ncommit-hash: fixture-cargo-commit\nhost: x86_64-unknown-linux-gnu'
readonly rustc_b64=$(printf '%s' "$rustc" | base64 | tr -d '\n')
readonly cargo_b64=$(printf '%s' "$cargo" | base64 | tr -d '\n')
readonly rustc_identity_b64=$(printf '%s' "$rustc_identity" | base64 | tr -d '\n')
readonly cargo_identity_b64=$(printf '%s' "$cargo_identity" | base64 | tr -d '\n')

prepare_remote_root() {
    remote_root=$(mktemp -d /tmp/homekhelper-reproducible-build.XXXXXXXX)
    remote_roots+=("$remote_root")
    cp -- "$fixture_archive" "$remote_root/source.tar"
}

run_remote_builder() {
    env PATH="$fake_bin:$PATH" \
        CARGO_BUILD_TARGET=aarch64-unknown-linux-gnu \
        CARGO_ENCODED_RUSTFLAGS='--cfg remote_override' \
        CARGO_PROFILE_RELEASE_OPT_LEVEL=0 \
        RUSTC_BOOTSTRAP=1 \
        RUSTC_WRAPPER=/tmp/untrusted-rustc-wrapper \
        FAKE_BUILD_MARKER="$temporary_root/build-ran" \
        bash "$source_root/tools/reproducible_remote_build.sh" \
            "$remote_root" "$archive_sha256" "$rustc_b64" "$cargo_b64" \
            "$rustc_identity_b64" "$cargo_identity_b64" \
            x86_64-unknown-linux-gnu
}

prepare_remote_root
run_remote_builder >"$output"
readonly daemon_fixture_sha256=$(printf '%s\n' 'deterministic daemon fixture' | sha256sum | cut -d ' ' -f1)
readonly corec_fixture_sha256=$(printf '%s\n' 'deterministic compiler fixture' | sha256sum | cut -d ' ' -f1)
grep -Fxq "REMOTE_ARTIFACT homekhelperd $daemon_fixture_sha256" "$output"
grep -Fxq "REMOTE_ARTIFACT corec $corec_fixture_sha256" "$output"

rm -f -- "$temporary_root/build-ran"
prepare_remote_root
if env PATH="$fake_bin:$PATH" \
    FAKE_RUSTC_COMMIT=wrong-commit \
    FAKE_BUILD_MARKER="$temporary_root/build-ran" \
    bash "$source_root/tools/reproducible_remote_build.sh" \
        "$remote_root" "$archive_sha256" "$rustc_b64" "$cargo_b64" \
        "$rustc_identity_b64" "$cargo_identity_b64" \
        x86_64-unknown-linux-gnu >"$output" 2>&1; then
    printf '%s\n' 'remote build accepted a compiler identity change after preflight' >&2
    exit 1
fi
[[ ! -e $temporary_root/build-ran ]]

rm -f -- "$temporary_root/build-ran"
prepare_remote_root
if env PATH="$fake_bin:$PATH" \
    FAKE_CARGO_COMMIT=wrong-cargo-commit \
    FAKE_BUILD_MARKER="$temporary_root/build-ran" \
    bash "$source_root/tools/reproducible_remote_build.sh" \
        "$remote_root" "$archive_sha256" "$rustc_b64" "$cargo_b64" \
        "$rustc_identity_b64" "$cargo_identity_b64" \
        x86_64-unknown-linux-gnu >"$output" 2>&1; then
    printf '%s\n' 'remote build accepted a Cargo identity change after preflight' >&2
    exit 1
fi
[[ ! -e $temporary_root/build-ran ]]

rm -f -- "$temporary_root/build-ran"
prepare_remote_root
printf '%s\n' 'tamper' >>"$remote_root/source.tar"
if env PATH="$fake_bin:$PATH" \
    FAKE_BUILD_MARKER="$temporary_root/build-ran" \
    bash "$source_root/tools/reproducible_remote_build.sh" \
        "$remote_root" "$archive_sha256" "$rustc_b64" "$cargo_b64" \
        "$rustc_identity_b64" "$cargo_identity_b64" \
        x86_64-unknown-linux-gnu >"$output" 2>&1; then
    printf '%s\n' 'remote build accepted a source archive with a mismatched digest' >&2
    exit 1
fi
[[ ! -e $temporary_root/build-ran ]]

rm -f -- "$temporary_root/build-ran"
prepare_remote_root
if env PATH="$fake_bin:$PATH" \
    FAKE_FETCH_FAILURE=1 \
    FAKE_BUILD_MARKER="$temporary_root/build-ran" \
    bash "$source_root/tools/reproducible_remote_build.sh" \
        "$remote_root" "$archive_sha256" "$rustc_b64" "$cargo_b64" \
        "$rustc_identity_b64" "$cargo_identity_b64" \
        x86_64-unknown-linux-gnu >"$output" 2>&1; then
    printf '%s\n' 'remote build continued after locked dependency fetch failed' >&2
    exit 1
fi
grep -Fq 'no release build was produced' "$output"
[[ ! -e $temporary_root/build-ran ]]

printf '%s\n' 'remote reproducible build fixture verifies source digest, complete toolchain identity, locked fetch, and artifact hashes'
