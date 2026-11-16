#!/usr/bin/env bash
# Check privileged release-input bounds without allocating a large archive or using a VM.
set -Eeuo pipefail

readonly root_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-release-inputs.XXXXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT
# shellcheck source=../packaging/release-inputs.sh
source "$root_directory/packaging/release-inputs.sh"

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

# Simulate a regular file growing after the privileged pre-copy stat. The helper reads at most
# one extra byte and must remove that rejected partial copy from its private staging directory.
printf '1234567890' > "$temporary_directory/racing-source"
printf 'oversized replacement data' > "$temporary_directory/racing-replacement"
racing_source="$temporary_directory/racing-source"
head() {
    if [[ ${1:-} == -c && ${4:-} == "$racing_source" ]]; then
        cp -- "$temporary_directory/racing-replacement" "$racing_source"
    fi
    command head "$@"
}
if homekhelper_copy_release_input "$racing_source" "$temporary_directory/racing-copy" \
    test-file 10 > /dev/null 2>&1; then
    printf '%s\n' 'release-input copy accepted a file that grew after its size check' >&2
    exit 1
fi
unset -f head
[[ ! -e $temporary_directory/racing-copy ]] \
    || { printf '%s\n' 'rejected racing copy remained in staging' >&2; exit 1; }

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
