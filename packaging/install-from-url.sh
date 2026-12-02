#!/usr/bin/env bash
# Fetch and install a Linux release from the fixed public GitHub repository.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper online installer: %s\n' "$1" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage: sudo packaging/install-from-url.sh --version VERSION [--profile minimal|max] [--enable]
       packaging/install-from-url.sh --version VERSION --verify-only

Downloads the target-specific archive from the public DrapNard/HomeKhelper GitHub Release.
The archive SHA-256 must match the digest returned by GitHub's HTTPS Releases API before
the archive is staged or extracted. No release signing key or token is used.
--verify-only downloads and verifies the archive without requiring root or installing anything.
USAGE
}

version=''
enable_services=false
verify_only=false
plugin_profile=''
while (($#)); do
    case "$1" in
        --version) (($# >= 2)) || fail '--version requires a version'; version=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --profile) (($# >= 2)) || fail '--profile requires minimal or max'; plugin_profile=$2; shift 2 ;;
        --verify-only) verify_only=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done
[[ -z $plugin_profile || $plugin_profile == minimal || $plugin_profile == max ]] \
    || fail '--profile must be either minimal or max'
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] \
    || { usage >&2; fail 'provide a version such as 1.2.3'; }
[[ $verify_only == false || $enable_services == false ]] \
    || fail '--verify-only cannot be combined with --enable'
if [[ $verify_only == false && $EUID -ne 0 ]]; then
    fail 'run this installer as root'
fi
command -v python3 >/dev/null 2>&1 || fail 'python3 is required to check GitHub release metadata'

case "$(uname -m)" in
    x86_64) target=linux-x86_64 ;;
    aarch64|arm64) target=linux-aarch64 ;;
    *) fail "unsupported Linux architecture: $(uname -m)" ;;
esac
[[ $(uname -s) == Linux ]] || fail 'this online installer supports Linux hosts only'

script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
verified_installer="$script_directory/install-verified-debian.sh"
release_fetcher="$script_directory/github-release-download.py"
for path in "$verified_installer" "$release_fetcher"; do
    [[ -f $path && ! -L $path && -x $path ]] || fail "required release installer file is missing or not executable: $path"
done

work_directory=$(mktemp -d /var/tmp/homekhelper-online-install.XXXXXXXX)
chmod 0700 "$work_directory"
cleanup() { rm -rf -- "$work_directory"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

archive="$work_directory/homekhelper-v$version-$target.tar"
expected_sha256=$("$release_fetcher" "$version" "$target" "$archive") \
    || fail 'could not verify and download the GitHub release archive'
[[ $expected_sha256 =~ ^[0-9a-f]{64}$ ]] || fail 'GitHub release verifier returned an invalid digest'
install_arguments=(--archive "$archive" --expected-sha256 "$expected_sha256")
[[ -z $plugin_profile ]] || install_arguments+=(--profile "$plugin_profile")
[[ $enable_services == false ]] || install_arguments+=(--enable)
[[ $verify_only == false ]] || install_arguments+=(--verify-only)
"$verified_installer" "${install_arguments[@]}"
