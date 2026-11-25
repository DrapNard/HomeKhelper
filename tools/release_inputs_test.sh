#!/usr/bin/env bash
# Check privileged release-input bounds without allocating a large archive or using a VM.
set -Eeuo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-release-inputs.XXXXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT
# shellcheck source=../packaging/release-inputs.sh
source "$root_directory/packaging/release-inputs.sh"

# Fail with a package-specific message before copying files when minimal Debian is missing a verifier tool.
readonly prerequisite_bin="$temporary_directory/prerequisite-bin"
mkdir -- "$prerequisite_bin"
for required_tool in openssl sha256sum stat tar; do
    ln -s -- "$(command -v "$required_tool")" "$prerequisite_bin/$required_tool"
done
saved_path=$PATH
PATH=$prerequisite_bin
if homekhelper_require_release_tools > "$temporary_directory/missing-tool.out" 2>&1; then
    printf '%s\n' 'release tool preflight accepted a missing Python 3 runtime' >&2
    exit 1
fi
PATH=$saved_path
grep -Fxq 'HomeKhelper release installer: required command python3 is missing (install Debian package python3)' "$temporary_directory/missing-tool.out"

printf '1234567890' > "$temporary_directory/archive.tar"
printf 'format homekhelper-release-v1\n' > "$temporary_directory/release.manifest"
printf 'signature' > "$temporary_directory/release.sig"
homekhelper_validate_release_inputs \
    "$temporary_directory/archive.tar" \
    "$temporary_directory/release.manifest" \
    "$temporary_directory/release.sig"
homekhelper_validate_release_input "$temporary_directory/archive.tar" test-file 10
if homekhelper_validate_release_input "$temporary_directory/archive.tar" test-file 9 \
    > /dev/null 2>&1; then
    printf '%s\n' 'release input size validator accepted a file above its limit' >&2
    exit 1
fi
printf '0123456789abcdefghijklmnop' > "$temporary_directory/oversized-source"
if homekhelper_copy_release_input "$temporary_directory/oversized-source" \
    "$temporary_directory/bounded-copy" test-file 10 > /dev/null 2>&1; then
    printf '%s\n' 'bounded release-input copy accepted an oversized source' >&2
    exit 1
fi
[[ ! -e $temporary_directory/bounded-copy ]] \
    || { printf '%s\n' 'oversized source was staged before its size check' >&2; exit 1; }

# A caller can replace a checked path with a FIFO. The privileged copy must reject it without
# blocking, and must not leave a staged destination behind.
mkfifo "$temporary_directory/source.fifo"
if timeout 2s bash -c 'source "$1"; homekhelper_copy_release_input "$2" "$3" test-file 10' \
    _ "$root_directory/packaging/release-inputs.sh" "$temporary_directory/source.fifo" \
    "$temporary_directory/fifo-copy" > /dev/null 2>&1; then
    printf '%s\n' 'release-input copy accepted a FIFO source' >&2
    exit 1
fi
[[ ! -e $temporary_directory/fifo-copy ]] \
    || { printf '%s\n' 'rejected FIFO copy remained in staging' >&2; exit 1; }

if homekhelper_copy_release_input "$temporary_directory/archive-link.tar" \
    "$temporary_directory/symlink-copy" test-file 20 > /dev/null 2>&1; then
    printf '%s\n' 'release-input copy followed a symlink source' >&2
    exit 1
fi
[[ ! -e $temporary_directory/symlink-copy ]] \
    || { printf '%s\n' 'rejected symlink copy remained in staging' >&2; exit 1; }

head -c 10 "$temporary_directory/oversized-source" > "$temporary_directory/exact-size-source"
homekhelper_copy_release_input "$temporary_directory/exact-size-source" \
    "$temporary_directory/bounded-copy" test-file 10
[[ $(stat --format '%a' "$temporary_directory/bounded-copy") == 600 ]]
ln -s -- "$temporary_directory/archive.tar" "$temporary_directory/archive-link.tar"
if homekhelper_validate_release_input "$temporary_directory/archive-link.tar" test-file 20 \
    > /dev/null 2>&1; then
    printf '%s\n' 'release input size validator accepted a symlink' >&2
    exit 1
fi
head -c 65537 /dev/zero > "$temporary_directory/oversized.manifest"
if homekhelper_validate_release_input "$temporary_directory/oversized.manifest" manifest 65536 \
    > /dev/null 2>&1; then
    printf '%s\n' 'release input size validator accepted an oversized manifest' >&2
    exit 1
fi
head -c 4097 /dev/zero > "$temporary_directory/oversized.sig"
if homekhelper_validate_release_input "$temporary_directory/oversized.sig" signature 4096 \
    > /dev/null 2>&1; then
    printf '%s\n' 'release input size validator accepted an oversized signature' >&2
    exit 1
fi
printf '%s\n' 'verified installer input type and size bounds passed.'
