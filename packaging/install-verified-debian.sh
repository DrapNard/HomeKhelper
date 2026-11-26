#!/usr/bin/env bash
# Production entry point: verify a signed release before extracting or installing it.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper release installer: %s\n' "$1" >&2; exit 1; }
usage() {
    local status=${1:-2}
    local help
    help=$(cat <<'EOF'
Usage: sudo packaging/install-verified-debian.sh \
  --archive RELEASE.tar --manifest RELEASE.manifest --signature RELEASE.sig \
  --trust-directory /etc/homekhelper/release-trust [--enable] \
  [--allow-unsupported-filesystem]

The public trust root must be provisioned out of band. The archive is verified before extraction.
The verified package must contain a Debian or Fedora installer. Fedora support requires a release
that includes a reviewed SELinux policy; until then this installer fails closed under enforcing SELinux.
The filesystem override is only for disposable integration tests and development systems.
EOF
    )
    if [[ $status == 0 ]]; then printf '%s\n' "$help"; else printf '%s\n' "$help" >&2; fi
    exit "$status"
}

archive=''
manifest=''
signature=''
trust_directory=''
enable_services=false
allow_unsupported_filesystem=false
while (($#)); do
    case "$1" in
        --archive) (($# >= 2)) || fail '--archive requires a file'; archive=$2; shift 2 ;;
        --manifest) (($# >= 2)) || fail '--manifest requires a file'; manifest=$2; shift 2 ;;
        --signature) (($# >= 2)) || fail '--signature requires a file'; signature=$2; shift 2 ;;
        --trust-directory) (($# >= 2)) || fail '--trust-directory requires a directory'; trust_directory=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --allow-unsupported-filesystem) allow_unsupported_filesystem=true; shift ;;
        --help) usage 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || fail 'run this installer as root'
[[ -n $archive && -n $manifest && -n $signature && -n $trust_directory ]] || usage
for input in "$archive" "$manifest" "$signature"; do
    [[ -f $input && ! -L $input ]] || fail "release input must be a regular non-symlink file: $input"
done
[[ -d $trust_directory && ! -L $trust_directory ]] || fail 'trust directory must be a real directory'

readonly script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly verify_helper="$script_directory/verify-release.sh"
readonly input_validator="$script_directory/release-inputs.sh"
[[ -f $verify_helper && ! -L $verify_helper && -x $verify_helper ]] \
    || fail 'verified extraction helper is missing beside this wrapper'
[[ -f $input_validator && ! -L $input_validator ]] \
    || fail 'release input size validator is missing beside this wrapper'
# Bound privileged temporary storage before copying any caller-provided archive or metadata.
# Signature verification still authenticates the copied bytes before extraction.
# shellcheck source=packaging/release-inputs.sh
source "$input_validator"
homekhelper_require_release_tools \
    || fail 'install the listed release-verification tools before running the verified installer'
homekhelper_validate_release_inputs "$archive" "$manifest" "$signature" \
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

homekhelper_copy_release_inputs \
    "$archive" "$manifest" "$signature" \
    "$work_directory/release.tar" \
    "$work_directory/release.manifest" \
    "$work_directory/release.sig" \
    || fail 'could not safely stage release inputs'
install --directory --mode 0700 "$work_directory/extracted"

package_root=$("$verify_helper" \
    "$work_directory/release.tar" \
    "$work_directory/release.manifest" \
    "$work_directory/release.sig" \
    "$trust_directory" \
    "$work_directory/extracted")
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
else
    fail 'cannot determine the Linux distribution'
fi
case "${ID:-}" in
    debian) installer="$package_root/packaging/install-debian.sh" ;;
    fedora) installer="$package_root/packaging/install-fedora.sh" ;;
    *) fail "unsupported Linux distribution: ${ID:-unknown}; supported distributions are Debian 13 and Fedora" ;;
esac
artifacts="$package_root/artifacts"
[[ -f $installer && ! -L $installer && -x $installer ]] || fail 'verified installer for this distribution is missing'
[[ -d $artifacts && ! -L $artifacts ]] || fail 'verified artifact directory is missing'

if [[ $enable_services == true ]]; then
    if [[ $allow_unsupported_filesystem == true ]]; then
        "$installer" --artifacts "$artifacts" --enable --allow-unsupported-filesystem
    else
        "$installer" --artifacts "$artifacts" --enable
    fi
else
    if [[ $allow_unsupported_filesystem == true ]]; then
        "$installer" --artifacts "$artifacts" --allow-unsupported-filesystem
    else
        "$installer" --artifacts "$artifacts"
    fi
fi
