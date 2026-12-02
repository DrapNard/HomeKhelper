#!/usr/bin/env bash
# Production/offline entry point: verify the caller-supplied archive SHA-256 before extraction.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper release installer: %s\n' "$1" >&2; exit 1; }
usage() {
    local status=${1:-2}
    local help
    help=$(cat <<'EOF'
Usage: sudo packaging/install-verified-debian.sh \
  --archive RELEASE.tar --expected-sha256 SHA256 [--enable] \
  [--profile minimal|max] [--allow-unsupported-filesystem] [--verify-only]

For online installs, the expected digest is obtained from the fixed GitHub Releases API over HTTPS.
For offline installs, obtain the expected digest independently and verify it before proceeding.
The archive is checked before extraction.
The verified package must contain an installer for Debian, Fedora or Arch Linux. This installer
fails closed under enforcing SELinux until a reviewed HomeKhelper policy is shipped.
The filesystem override is only for disposable integration tests and development systems.
--verify-only validates and extracts the release in a private temporary directory, then exits
without checking the host distribution or invoking its installer. It does not require root.
EOF
    )
    if [[ $status == 0 ]]; then printf '%s\n' "$help"; else printf '%s\n' "$help" >&2; fi
    exit "$status"
}

archive=''
expected_sha256=''
enable_services=false
allow_unsupported_filesystem=false
verify_only=false
plugin_profile=''
while (($#)); do
    case "$1" in
        --archive) (($# >= 2)) || fail '--archive requires a file'; archive=$2; shift 2 ;;
        --expected-sha256) (($# >= 2)) || fail '--expected-sha256 requires a SHA-256 digest'; expected_sha256=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --profile) (($# >= 2)) || fail '--profile requires minimal or max'; plugin_profile=$2; shift 2 ;;
        --allow-unsupported-filesystem) allow_unsupported_filesystem=true; shift ;;
        --verify-only) verify_only=true; shift ;;
        --help) usage 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done
[[ -z $plugin_profile || $plugin_profile == minimal || $plugin_profile == max ]] \
    || fail '--profile must be either minimal or max'

if [[ $verify_only == true ]]; then
    [[ $enable_services == false ]] || fail '--verify-only cannot be combined with --enable'
    [[ $allow_unsupported_filesystem == false ]] \
        || fail '--verify-only cannot be combined with --allow-unsupported-filesystem'
elif [[ $EUID -ne 0 ]]; then
    fail 'run this installer as root'
fi
[[ -n $archive && $expected_sha256 =~ ^[0-9a-f]{64}$ ]] || usage
[[ -f $archive && ! -L $archive ]] || fail "release archive must be a regular non-symlink file: $archive"

readonly script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly verify_helper="$script_directory/verify-release.sh"
readonly input_validator="$script_directory/release-inputs.sh"
[[ -f $verify_helper && ! -L $verify_helper && -x $verify_helper ]] \
    || fail 'verified extraction helper is missing beside this wrapper'
[[ -f $input_validator && ! -L $input_validator ]] \
    || fail 'release input size validator is missing beside this wrapper'
# Bound privileged temporary storage before copying any caller-provided archive.
# shellcheck source=packaging/release-inputs.sh
source "$input_validator"
homekhelper_require_release_tools \
    || fail 'install the listed release-verification tools before running the verified installer'
homekhelper_validate_release_inputs "$archive" \
    || fail 'release inputs failed type or size validation'

# Always create a root-owned private directory in the fixed system temp area. Do not honor TMPDIR
# from an untrusted caller and do not extract directly into the caller's download directory.
readonly work_directory=$(mktemp -d /var/tmp/homekhelper-install.XXXXXXXX)
chmod 0700 "$work_directory"
cleanup() { rm -rf -- "$work_directory"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

archive_basename=${archive##*/}
[[ $archive_basename =~ ^homekhelper-v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?-linux-(x86_64|aarch64)\.tar$ ]] \
    || fail 'archive filename does not match the supported release format'
homekhelper_copy_release_inputs \
    "$archive" \
    "$work_directory/$archive_basename" \
    || fail 'could not safely stage release inputs'
install --directory --mode 0700 "$work_directory/extracted"

package_root=$("$verify_helper" \
    "$work_directory/$archive_basename" \
    "$expected_sha256" \
    "$work_directory/extracted")
if [[ $verify_only == true ]]; then
    printf 'verified release archive %s (verification-only; no installation performed)\n' \
        "$archive_basename"
    exit 0
fi
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
else
    fail 'cannot determine the Linux distribution'
fi
case "${ID:-}" in
    debian) installer="$package_root/packaging/install-debian.sh" ;;
    fedora) installer="$package_root/packaging/install-fedora.sh" ;;
    arch) installer="$package_root/packaging/install-arch.sh" ;;
    *) fail "unsupported Linux distribution: ${ID:-unknown}; supported distributions are Debian 13, Fedora and Arch Linux" ;;
esac
artifacts="$package_root/artifacts"
[[ -f $installer && ! -L $installer && -x $installer ]] || fail 'verified installer for this distribution is missing'
[[ -d $artifacts && ! -L $artifacts ]] || fail 'verified artifact directory is missing'

if [[ $enable_services == true ]]; then
    if [[ $allow_unsupported_filesystem == true ]]; then
        installer_arguments=(--artifacts "$artifacts" --enable --allow-unsupported-filesystem)
    else
        installer_arguments=(--artifacts "$artifacts" --enable)
    fi
else
    if [[ $allow_unsupported_filesystem == true ]]; then
        installer_arguments=(--artifacts "$artifacts" --allow-unsupported-filesystem)
    else
        installer_arguments=(--artifacts "$artifacts")
    fi
fi
if [[ -n $plugin_profile ]] \
    && grep --fixed-strings --quiet -- '--profile)' "$installer"; then
    installer_arguments+=(--profile "$plugin_profile")
elif [[ $plugin_profile == minimal ]]; then
    fail "the selected release installer does not support the minimal plugin profile"
fi
"$installer" "${installer_arguments[@]}"
