#!/usr/bin/env bash
# Verify a signed Linux release, then safely extract it into an operator-provided private temp dir.
set -Eeuo pipefail

fail() { printf 'verified release: %s\n' "$1" >&2; exit 1; }
usage() {
    printf 'usage: %s ARCHIVE MANIFEST SIGNATURE TRUST_DIRECTORY PRIVATE_DESTINATION\n' "$0" >&2
    exit 2
}
[[ $# -eq 5 ]] || usage
readonly archive=$1 manifest=$2 signature=$3 trust_directory=$4 destination=$5
readonly script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly attester="$script_directory/homekhelper-release-attest.sh"

for file in "$archive" "$manifest" "$signature"; do
    [[ -f $file && ! -L $file ]] || fail "input must be a regular non-symlink file: $file"
done
[[ -d $trust_directory && ! -L $trust_directory ]] || fail 'trust directory must be a real directory'
[[ -f $attester && ! -L $attester && -x $attester ]] \
    || fail 'trusted release attestation tool is missing beside this helper'
[[ -d $destination && ! -L $destination ]] || fail 'destination must be a real directory'
[[ -z $(find "$destination" -mindepth 1 -maxdepth 1 -print -quit) ]] \
    || fail 'destination must be empty'
destination_owner=$(stat -c '%u' "$destination" 2>/dev/null || stat -f '%u' "$destination")
destination_mode=$(stat -c '%a' "$destination" 2>/dev/null || stat -f '%Lp' "$destination")
[[ $destination_owner == "$EUID" ]] || fail 'destination must be owned by the current user'
(( (8#$destination_mode & 0077) == 0 )) || fail 'destination must be private (mode 0700 or stricter)'

# Authenticate the exact archive bytes before inspecting or extracting any member.
"$attester" verify "$archive" "$manifest" "$signature" "$trust_directory" >/dev/null
mapfile -t manifest_fields < "$manifest"
[[ ${#manifest_fields[@]} -eq 6 && ${manifest_fields[0]} == 'format homekhelper-release-v1' ]] \
    || fail 'release manifest is malformed'
release_version=${manifest_fields[2]#version }
release_target=${manifest_fields[3]#target }
release_commit=${manifest_fields[4]#commit }
[[ ${manifest_fields[2]} == "version $release_version" \
    && ${manifest_fields[3]} == "target $release_target" \
    && ${manifest_fields[4]} == "commit $release_commit" ]] || fail 'release metadata is malformed'
[[ $release_version =~ ^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$ ]] || fail 'release version is invalid'
[[ $release_commit =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || fail 'release commit is invalid'
case "$(uname -m):$release_target" in
    x86_64:linux-x86_64|aarch64:linux-aarch64) ;;
    *) fail "release target $release_target does not match this Linux host ($(uname -m))" ;;
esac
readonly package_name="homekhelper-$release_version-$release_target"
readonly package_root="$destination/$package_name"

# The distribution generator emits only regular files and directories with simple relative names.
# Refuse links, special files, duplicate or escaping names before asking tar to write anything.
readonly member_list=$(mktemp "$destination/.homekhelper-members.XXXXXXXX")
readonly verbose_list=$(mktemp "$destination/.homekhelper-types.XXXXXXXX")
cleanup_lists() { rm -f -- "$member_list" "$verbose_list"; }
trap cleanup_lists EXIT
tar --list --file "$archive" > "$member_list" || fail 'release archive cannot be listed'
tar --list --verbose --file "$archive" > "$verbose_list" \
    || fail 'release archive file types cannot be listed'
declare -A seen_members=()
while IFS= read -r member; do
    member=${member%/}
    [[ -n $member && $member != /* && $member != *$'\\'* ]] \
        || fail 'archive contains an absolute, empty, or backslash path'
    # Validate the full key before using it as a Bash associative-array subscript. In particular,
    # this rejects whitespace/control characters and shell metacharacters in untrusted tar names.
    [[ $member =~ ^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$ ]] \
        || fail 'archive contains an invalid path character'
    [[ -z ${seen_members[$member]+x} ]] || fail 'archive contains duplicate members'
    seen_members[$member]=1
    [[ $member == "$package_name" || $member == "$package_name/"* ]] \
        || fail 'archive contains a path outside its release package root'
    relative=${member#"$package_name"}
    relative=${relative#/}
    if [[ -n $relative ]]; then
        IFS=/ read -r -a components <<< "$relative"
        for component in "${components[@]}"; do
            [[ $component =~ ^[A-Za-z0-9._@+-]+$ && $component != . && $component != .. ]] \
                || fail 'archive contains an unsafe path component'
        done
    fi
done < "$member_list"
while IFS= read -r listing; do
    entry_type=${listing:0:1}
    [[ $entry_type == - || $entry_type == d ]] \
        || fail 'archive may contain only regular files and directories'
done < "$verbose_list"
rm -- "$member_list" "$verbose_list"
trap - EXIT

extraction_started=false
extraction_complete=false
cleanup_partial_extraction() {
    local status=$?
    if [[ $extraction_started == true && $extraction_complete != true ]]; then
        rm -rf -- "$package_root"
    fi
    exit "$status"
}
trap cleanup_partial_extraction EXIT
extraction_started=true
tar --extract --file "$archive" --directory "$destination" \
    --no-same-owner --no-same-permissions
[[ -d $package_root && ! -L $package_root ]] || fail 'release package root is missing'
[[ -f $package_root/RELEASE-METADATA.txt && ! -L $package_root/RELEASE-METADATA.txt ]] \
    || fail 'release metadata is missing'
[[ -f $package_root/ARTIFACTS.sha256 && ! -L $package_root/ARTIFACTS.sha256 ]] \
    || fail 'artifact digest inventory is missing'

expected_metadata=$(printf 'format homekhelper-release-package-v1\nversion %s\ntarget %s\ncommit %s\ntag v%s' \
    "$release_version" "$release_target" "$release_commit" "$release_version")
actual_metadata=$(cat -- "$package_root/RELEASE-METADATA.txt")
[[ $actual_metadata == "$expected_metadata" ]] \
    || fail 'signed manifest metadata does not match the release package'

declare -A listed_artifacts=()
while read -r digest path; do
    [[ $digest =~ ^[0-9a-f]{64}$ && $path =~ ^artifacts/[A-Za-z0-9._+-]+$ ]] \
        || fail 'artifact digest inventory contains an unsafe entry'
    [[ -z ${listed_artifacts[$path]+x} ]] || fail 'artifact digest inventory contains a duplicate'
    listed_artifacts[$path]=$digest
done < "$package_root/ARTIFACTS.sha256"
for binary in homekhelperd homekhelper-privileged homekhelper-webdav \
    homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    [[ -n ${listed_artifacts[artifacts/$binary]+x} ]] \
        || fail "artifact digest inventory omits $binary"
    [[ -f $package_root/artifacts/$binary && ! -L $package_root/artifacts/$binary \
        && -x $package_root/artifacts/$binary ]] || fail "release artifact is missing or unsafe: $binary"
done
if [[ -n ${listed_artifacts[artifacts/homekhelper-wasm-component-worker]+x} ]]; then
    [[ -f $package_root/artifacts/homekhelper-wasm-component-worker \
        && ! -L $package_root/artifacts/homekhelper-wasm-component-worker \
        && -x $package_root/artifacts/homekhelper-wasm-component-worker ]] \
        || fail 'optional component worker artifact is missing or unsafe'
    (( ${#listed_artifacts[@]} == 8 )) \
        || fail 'artifact digest inventory must contain exactly eight binaries when the component worker is present'
else
    (( ${#listed_artifacts[@]} == 7 )) \
        || fail 'legacy artifact digest inventory must contain exactly seven binaries'
fi
worker_service="$package_root/packaging/systemd/homekhelper-wasm-component-worker.service"
worker_socket="$package_root/packaging/systemd/homekhelper-wasm-component-worker.socket"
if [[ -n ${listed_artifacts[artifacts/homekhelper-wasm-component-worker]+x} ]]; then
    [[ -f $worker_service && ! -L $worker_service && -f $worker_socket && ! -L $worker_socket ]] \
        || fail 'component worker binary requires both its service and socket units'
else
    [[ ! -e $worker_service && ! -L $worker_service && ! -e $worker_socket && ! -L $worker_socket ]] \
        || fail 'component worker service/socket units require the worker binary'
fi
(
    cd -- "$package_root"
    sha256sum --check --strict ARTIFACTS.sha256 >/dev/null
) || fail 'an extracted release artifact does not match its signed digest inventory'
[[ -f $package_root/packaging/install-debian.sh && ! -L $package_root/packaging/install-debian.sh ]] \
    || fail 'shared Debian/Fedora systemd installer is missing from the signed package'
[[ -f $package_root/packaging/install-fedora.sh \
    && ! -L $package_root/packaging/install-fedora.sh \
    && -x $package_root/packaging/install-fedora.sh ]] \
    || fail 'Fedora installer entry point is missing or not executable in the signed package'
[[ -f $package_root/packaging/install-from-url.sh \
    && ! -L $package_root/packaging/install-from-url.sh \
    && -x $package_root/packaging/install-from-url.sh ]] \
    || fail 'HTTPS release installer entry point is missing or not executable in the signed package'
[[ -f $package_root/packaging/recover-debian-install.sh \
    && ! -L $package_root/packaging/recover-debian-install.sh \
    && -x $package_root/packaging/recover-debian-install.sh ]] \
    || fail 'Debian installer recovery helper is missing or not executable'
[[ -f $package_root/packaging/systemd/homekhelperd.service \
    && ! -L $package_root/packaging/systemd/homekhelperd.service ]] \
    || fail 'daemon service unit is missing from the signed package'
[[ -f $package_root/packaging/systemd/homekhelper-buildd@.service \
    && ! -L $package_root/packaging/systemd/homekhelper-buildd@.service ]] \
    || fail 'signed-generation deployment worker unit is missing from the signed package'
[[ -f $package_root/packaging/systemd/homekhelper-builder.service \
    && ! -L $package_root/packaging/systemd/homekhelper-builder.service ]] \
    || fail 'remote plugin-builder service unit is missing from the signed package'
[[ -f $package_root/packaging/systemd/mnt-homekhelper-storage.mount \
    && ! -L $package_root/packaging/systemd/mnt-homekhelper-storage.mount ]] \
    || fail 'shared storage propagation mount unit is missing from the signed package'
[[ -f $package_root/packaging/systemd/homekhelper-luks-boot@.service \
    && ! -L $package_root/packaging/systemd/homekhelper-luks-boot@.service ]] \
    || fail 'TPM-backed LUKS boot unlock unit is missing from the signed package'
if [[ -n ${listed_artifacts[artifacts/homekhelper-wasm-component-worker]+x} ]]; then
    for unit in homekhelper-wasm-component-worker.service homekhelper-wasm-component-worker.socket; do
        [[ -f $package_root/packaging/systemd/$unit \
            && ! -L $package_root/packaging/systemd/$unit ]] \
            || fail "component worker unit is missing from the signed package: $unit"
    done
fi

printf '%s\n' "$package_root"
extraction_complete=true
trap - EXIT
