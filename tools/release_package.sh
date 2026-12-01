#!/usr/bin/env bash
# Assemble a deterministic, source-free, target-specific release from a clean annotated tag.
set -Eeuo pipefail

fail() { printf 'release package: %s\n' "$1" >&2; exit 1; }
usage() {
    printf 'usage: %s ARTIFACT_DIRECTORY VERSION TARGET OUTPUT_ARCHIVE\n' "$0" >&2
    printf 'targets: linux-x86_64 linux-aarch64 macos-x86_64 macos-aarch64\n' >&2
    exit 2
}

[[ $# -eq 4 ]] || usage
readonly artifact_directory=$1
readonly version=$2
readonly target=$3
readonly output_archive=$4
readonly source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)

[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || fail 'version must be a stable version or prerelease identifier'
case "$target" in
    linux-x86_64|linux-aarch64|macos-x86_64|macos-aarch64) ;;
    *) fail "unsupported release target: $target" ;;
esac
[[ -d $artifact_directory && ! -L $artifact_directory ]] || fail 'artifact directory must be a real directory'
[[ ! -e $output_archive && ! -L $output_archive ]] || fail 'refusing to replace an existing archive'
command -v file >/dev/null 2>&1 || fail 'file utility is required for target verification'

git_root=$(git -C "$source_root" rev-parse --show-toplevel 2>/dev/null) || fail 'source tree is not a Git checkout'
[[ $(cd -- "$git_root" && pwd -P) == "$source_root" ]] || fail 'script must run from the repository root'
readonly tag="v$version"
[[ $(git -C "$source_root" cat-file -t "refs/tags/$tag" 2>/dev/null || true) == tag ]] \
    || fail "release requires an annotated tag: $tag"
readonly tag_commit=$(git -C "$source_root" rev-parse "$tag^{commit}")
readonly head_commit=$(git -C "$source_root" rev-parse HEAD)
[[ $tag_commit == "$head_commit" ]] || fail "tag $tag must point to the checked-out commit"
[[ -z $(git -C "$source_root" status --porcelain=v1 --untracked-files=all) ]] \
    || fail 'source tree has tracked or untracked changes; release packaging requires a clean checkout'

readonly stage_parent=$(cd -- "$(dirname -- "$output_archive")" 2>/dev/null && pwd -P) \
    || fail 'output directory does not exist'
[[ $stage_parent != "$source_root" && $stage_parent != "$source_root"/* ]] \
    || fail 'release archive must be written outside the source checkout'
readonly output_path="$stage_parent/$(basename -- "$output_archive")"
readonly package_name="homekhelper-$version-$target"
readonly stage_root=$(mktemp -d "$stage_parent/.homekhelper-release.XXXXXXXX")
readonly package_root="$stage_root/$package_name"
cleanup() { rm -rf -- "$stage_root"; }
trap cleanup EXIT
mkdir -p -- "$package_root/artifacts"
cp -- "$source_root/LICENSE" "$package_root/"

case "$target" in
    linux-*)
        binaries=(homekhelperd homekhelper-privileged homekhelper-webdav \
            homekhelper-generation-resolver homekhelper-buildd homectl corec)
        if [[ -e $artifact_directory/homekhelper-wasm-component-worker \
            || -L $artifact_directory/homekhelper-wasm-component-worker ]]; then
            binaries+=(homekhelper-wasm-component-worker)
        fi
        mkdir -p -- "$package_root/packaging/systemd"
        cp -- "$source_root/packaging/install-debian.sh" \
            "$source_root/packaging/install-fedora.sh" \
            "$source_root/packaging/install-verified-debian.sh" \
            "$source_root/packaging/install-from-url.sh" \
            "$source_root/packaging/github-release-download.py" \
            "$source_root/packaging/installer-health.sh" \
            "$source_root/packaging/release-inputs.sh" \
            "$source_root/packaging/recover-debian-install.sh" \
            "$source_root/packaging/verify-release.sh" \
            "$source_root/packaging/homekhelper-builder-setup.sh" \
            "$source_root/tools/create_core_payload_manifest.py" \
            "$package_root/packaging/"
        cp -- "$source_root/packaging/README.md" "$package_root/packaging/"
        mkdir -p -- "$package_root/packaging/reverse-proxy/nginx"
        cp -- "$source_root/packaging/reverse-proxy/nginx/homekhelper-builder.conf" \
            "$package_root/packaging/reverse-proxy/nginx/"
        cp -- "$source_root"/packaging/systemd/*.service "$package_root/packaging/systemd/"
        cp -- "$source_root"/packaging/systemd/*.socket "$package_root/packaging/systemd/"
        cp -- "$source_root"/packaging/systemd/*.mount "$package_root/packaging/systemd/"
        if [[ ! -e $artifact_directory/homekhelper-wasm-component-worker \
            && ! -L $artifact_directory/homekhelper-wasm-component-worker ]]; then
            rm -- "$package_root/packaging/systemd/homekhelper-wasm-component-worker.service" \
                "$package_root/packaging/systemd/homekhelper-wasm-component-worker.socket"
        fi
        ;;
    macos-*)
        binaries=(homekhelperd homekhelper-privileged homekhelper-generation-resolver \
            homekhelper-buildd homectl corec)
        mkdir -p -- "$package_root/packaging/launchd"
        cp -- "$source_root/packaging/install-macos.sh" "$package_root/packaging/"
        cp -- "$source_root/packaging/README.md" "$package_root/packaging/"
        cp -- "$source_root"/packaging/launchd/*.plist "$package_root/packaging/launchd/"
        ;;
esac
install -m 0755 -- "$source_root/tools/installed_diagnostics.sh" \
    "$package_root/packaging/homekhelper-diagnostics.sh"

for binary in "${binaries[@]}"; do
    candidate="$artifact_directory/$binary"
    [[ -f $candidate && ! -L $candidate && -x $candidate ]] || fail "missing executable artifact: $binary"
    description=$(file -b -- "$candidate")
    case "$target:$description" in
        linux-*:*ELF*) ;;
        macos-*:*Mach-O*) ;;
        *) fail "$binary is not a native executable for $target" ;;
    esac
    case "$target:$description" in
        *x86_64*:*x86-64*|*x86_64*:*x86_64*) ;;
        *aarch64*:*)
            [[ $description == *aarch64* || $description == *arm64* ]] \
                || fail "$binary architecture does not match $target: $description" ;;
        *x86_64*:*) fail "$binary architecture does not match $target: $description" ;;
        *) ;;
    esac
    install -m 0755 -- "$candidate" "$package_root/artifacts/$binary"
done

if [[ $target == linux-* ]]; then
    mkdir -p -- "$package_root/web"
    cp -R -- "$source_root/web/." "$package_root/web/"
    python3 "$package_root/packaging/create_core_payload_manifest.py" \
        "$package_root" "$tag" "$version" "$target" "$tag_commit" \
        > "$package_root/CORE-PAYLOADS.json"
fi

{
    printf 'format homekhelper-release-package-v1\n'
    printf 'version %s\n' "$version"
    printf 'target %s\n' "$target"
    printf 'commit %s\n' "$tag_commit"
    printf 'tag %s\n' "$tag"
} > "$package_root/RELEASE-METADATA.txt"
(
    cd -- "$package_root"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum artifacts/* > ARTIFACTS.sha256
    else
        shasum -a 256 artifacts/* > ARTIFACTS.sha256
    fi
)

if [[ $target == linux-* ]]; then
    readonly payload_manifest_output="${output_path%.tar}-core-payloads.json"
    [[ ! -e $payload_manifest_output && ! -L $payload_manifest_output ]] \
        || fail 'refusing to replace an existing core payload manifest'
    install -m 0644 -- "$package_root/CORE-PAYLOADS.json" "$payload_manifest_output"
fi

"$source_root/tools/reproducible_archive.sh" \
    "$stage_root" "$output_path" "$package_name"
printf 'Created %s for %s at commit %s\n' "$output_path" "$target" "$tag_commit"
