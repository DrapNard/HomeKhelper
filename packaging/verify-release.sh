#!/usr/bin/env bash
# Verify the GitHub Releases SHA-256, then safely extract into a private temp directory.
set -Eeuo pipefail

fail() { printf 'verified release: %s\n' "$1" >&2; exit 1; }
usage() {
    printf 'usage: %s ARCHIVE EXPECTED_SHA256 PRIVATE_DESTINATION\n' "$0" >&2
    exit 2
}
[[ $# -eq 3 ]] || usage
readonly archive=$1 expected_sha256=$2 destination=$3

[[ -f $archive && ! -L $archive ]] || fail "archive must be a regular non-symlink file: $archive"
[[ $expected_sha256 =~ ^[0-9a-f]{64}$ ]] || fail 'expected archive SHA-256 is malformed'
[[ -d $destination && ! -L $destination ]] || fail 'destination must be a real directory'
[[ -z $(find "$destination" -mindepth 1 -maxdepth 1 -print -quit) ]] \
    || fail 'destination must be empty'
destination_owner=$(stat -c '%u' "$destination" 2>/dev/null || stat -f '%u' "$destination")
destination_mode=$(stat -c '%a' "$destination" 2>/dev/null || stat -f '%Lp' "$destination")
[[ $destination_owner == "$EUID" ]] || fail 'destination must be owned by the current user'
(( (8#$destination_mode & 0077) == 0 )) || fail 'destination must be private (mode 0700 or stricter)'

# Verify the exact archive bytes against the digest supplied by the GitHub Releases API (online)
# or independently obtained by the operator (offline) before inspecting or extracting anything.
actual_sha256=$(sha256sum -- "$archive") || fail 'could not calculate release archive SHA-256'
actual_sha256=${actual_sha256%% *}
[[ $actual_sha256 == "$expected_sha256" ]] || fail 'release archive SHA-256 does not match expected digest'
archive_name=${archive##*/}
[[ $archive_name =~ ^homekhelper-v([0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?)-(linux-x86_64|linux-aarch64)\.tar$ ]] \
    || fail 'release archive filename does not match the supported release format'
release_version=${BASH_REMATCH[1]}
release_target=${BASH_REMATCH[3]}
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

[[ -f $package_root/RELEASE-METADATA.txt && ! -L $package_root/RELEASE-METADATA.txt ]] \
    || fail 'release metadata is missing'
mapfile -t release_metadata < "$package_root/RELEASE-METADATA.txt"
[[ ${#release_metadata[@]} -eq 5 \
    && ${release_metadata[0]} == 'format homekhelper-release-package-v1' \
    && ${release_metadata[1]} == "version $release_version" \
    && ${release_metadata[2]} == "target $release_target" \
    && ${release_metadata[3]} =~ ^commit\ ([0-9a-f]{40}|[0-9a-f]{64})$ \
    && ${release_metadata[4]} == "tag v$release_version" ]] || fail 'release metadata does not match the archive filename'
release_commit=${release_metadata[3]#commit }
expected_metadata=$(printf 'format homekhelper-release-package-v1\nversion %s\ntarget %s\ncommit %s\ntag v%s' \
    "$release_version" "$release_target" "$release_commit" "$release_version")
actual_metadata=$(cat -- "$package_root/RELEASE-METADATA.txt")
[[ $actual_metadata == "$expected_metadata" ]] \
    || fail 'release metadata is malformed'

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
) || fail 'an extracted release artifact does not match its digest inventory'
[[ -f $package_root/CORE-PAYLOADS.json && ! -L $package_root/CORE-PAYLOADS.json \
    && -d $package_root/web && ! -L $package_root/web \
    && -f $package_root/packaging/create_core_payload_manifest.py \
    && ! -L $package_root/packaging/create_core_payload_manifest.py ]] \
    || fail 'release core payload manifest or web payload is missing'
expected_core_payloads=$(python3 "$package_root/packaging/create_core_payload_manifest.py" \
    "$package_root" "v$release_version" "$release_version" "$release_target" "$release_commit") \
    || fail 'could not reconstruct release core payload manifest'
actual_core_payloads=$(cat -- "$package_root/CORE-PAYLOADS.json")
[[ $actual_core_payloads == "$expected_core_payloads" ]] \
    || fail 'release core payload manifest does not match its daemon and web files'
[[ -f $package_root/packaging/install-debian.sh && ! -L $package_root/packaging/install-debian.sh ]] \
    || fail 'shared Debian/Fedora systemd installer is missing from the release package'
[[ -f $package_root/packaging/install-fedora.sh \
    && ! -L $package_root/packaging/install-fedora.sh \
    && -x $package_root/packaging/install-fedora.sh ]] \
    || fail 'Fedora installer entry point is missing or not executable in the release package'
[[ -f $package_root/packaging/install-from-url.sh \
    && ! -L $package_root/packaging/install-from-url.sh \
    && -x $package_root/packaging/install-from-url.sh ]] \
    || fail 'HTTPS release installer entry point is missing or not executable in the release package'
[[ -f $package_root/packaging/github-release-download.py \
    && ! -L $package_root/packaging/github-release-download.py \
    && -x $package_root/packaging/github-release-download.py ]] \
    || fail 'GitHub release digest verifier is missing or not executable from the release package'
[[ -f $package_root/packaging/recover-debian-install.sh \
    && ! -L $package_root/packaging/recover-debian-install.sh \
    && -x $package_root/packaging/recover-debian-install.sh ]] \
    || fail 'Debian installer recovery helper is missing or not executable'
[[ -f $package_root/packaging/systemd/homekhelperd.service \
    && ! -L $package_root/packaging/systemd/homekhelperd.service ]] \
    || fail 'daemon service unit is missing from the release package'
[[ -f $package_root/packaging/systemd/homekhelper-buildd@.service \
    && ! -L $package_root/packaging/systemd/homekhelper-buildd@.service ]] \
    || fail 'signed-generation deployment worker unit is missing from the release package'
for refresh_unit in homekhelper-core-release-refresh@.service homekhelper-core-release-refresh-arm64@.service; do
    [[ -f $package_root/packaging/systemd/$refresh_unit \
        && ! -L $package_root/packaging/systemd/$refresh_unit ]] \
        || fail "isolated core release refresh unit is missing from the release package: $refresh_unit"
done
for prepare_unit in homekhelper-core-release-prepare@.service homekhelper-core-release-prepare-arm64@.service; do
    [[ -f $package_root/packaging/systemd/$prepare_unit \
        && ! -L $package_root/packaging/systemd/$prepare_unit ]] \
        || fail "isolated core release preparation unit is missing from the release package: $prepare_unit"
done
[[ -f $package_root/packaging/systemd/homekhelper-builder.service \
    && ! -L $package_root/packaging/systemd/homekhelper-builder.service ]] \
    || fail 'remote plugin-builder service unit is missing from the release package'
[[ -f $package_root/packaging/systemd/mnt-homekhelper-storage.mount \
    && ! -L $package_root/packaging/systemd/mnt-homekhelper-storage.mount ]] \
    || fail 'shared storage propagation mount unit is missing from the release package'
[[ -f $package_root/packaging/systemd/homekhelper-luks-boot@.service \
    && ! -L $package_root/packaging/systemd/homekhelper-luks-boot@.service ]] \
    || fail 'TPM-backed LUKS boot unlock unit is missing from the release package'
if [[ -n ${listed_artifacts[artifacts/homekhelper-wasm-component-worker]+x} ]]; then
    for unit in homekhelper-wasm-component-worker.service homekhelper-wasm-component-worker.socket; do
        [[ -f $package_root/packaging/systemd/$unit \
            && ! -L $package_root/packaging/systemd/$unit ]] \
            || fail "component worker unit is missing from the release package: $unit"
    done
fi

printf '%s\n' "$package_root"
extraction_complete=true
trap - EXIT
