#!/usr/bin/env bash
set -euo pipefail

readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
readonly temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-repro-preflight-test.XXXXXXXX")
trap 'python3 -c '\''import shutil,sys; shutil.rmtree(sys.argv[1])'\'' "$temporary_root"' EXIT
readonly fake_bin="$temporary_root/bin"
readonly output="$temporary_root/output.log"

mkdir -m 0700 -- "$fake_bin"

cat >"$fake_bin/rustc" <<'FAKE_RUSTC'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
    --version)
        printf '%s\n' 'rustc 1.97.1 (reproducible preflight test)'
        ;;
    -vV)
        printf '%s\n' 'rustc 1.97.1' 'host: x86_64-unknown-linux-gnu'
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
if [[ ${1:-} == --version ]]; then
    printf '%s\n' 'cargo 1.97.1 (reproducible preflight test)'
    exit 0
fi
: >"$CARGO_BUILD_MARKER"
printf '%s\n' 'the local Cargo build ran before the missing-remote-rustc preflight' >&2
exit 99
FAKE_CARGO

cat >"$fake_bin/ssh" <<'FAKE_SSH'
#!/usr/bin/env bash
set -euo pipefail
last_argument=''
for argument in "$@"; do
    last_argument=$argument
done
case "$last_argument" in
    'cat /etc/machine-id')
        printf '%s\n' "$FAKE_REMOTE_MACHINE_ID"
        ;;
    *'command -v rustc'*)
        if [[ $FAKE_MISSING_TOOL == rustc ]]; then
            printf '%s' '__MISSING_RUSTC__'
        else
            printf '%s\n' 'rustc 1.97.1 (reproducible preflight test)'
        fi
        ;;
    *'command -v cargo'*)
        if [[ $FAKE_MISSING_TOOL == cargo ]]; then
            printf '%s' '__MISSING_CARGO__'
        else
            printf '%s\n' 'cargo 1.97.1 (reproducible preflight test)'
        fi
        ;;
    *)
        printf 'unexpected fake SSH request: %s\n' "$last_argument" >&2
        exit 2
        ;;
esac
FAKE_SSH

chmod 0700 "$fake_bin/rustc" "$fake_bin/cargo" "$fake_bin/ssh"
local_machine_id=$(cat /etc/machine-id)
if [[ $local_machine_id == 00000000000000000000000000000000 ]]; then
    fake_remote_machine_id=11111111111111111111111111111111
else
    fake_remote_machine_id=00000000000000000000000000000000
fi

for missing_tool in rustc cargo; do
    compile_marker="$temporary_root/local-cargo-build-ran-$missing_tool"
    if PATH="$fake_bin:$PATH" \
        HOMEKHELPER_REPRODUCIBLE_SSH_TARGET=mock-builder \
        FAKE_REMOTE_MACHINE_ID="$fake_remote_machine_id" \
        FAKE_MISSING_TOOL="$missing_tool" \
        CARGO_BUILD_MARKER="$compile_marker" \
        bash "$source_root/tools/reproducible_build_check.sh" >"$output" 2>&1; then
        printf 'reproducibility checker unexpectedly accepted a remote without %s\n' \
            "$missing_tool" >&2
        cat -- "$output" >&2
        exit 1
    fi

    grep -Fq "remote builder mock-builder has no $missing_tool available" "$output"
    [[ ! -e $compile_marker ]]
done
printf '%s\n' 'reproducibility preflight rejects missing remote rustc or cargo before local compilation'
