#!/usr/bin/env bash
# Bootstrap HomeKhelper on Debian using the public GitHub Releases API digest.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper Debian bootstrap: %s\n' "$1" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage: sudo packaging/bootstrap-debian.sh --version VERSION [--enable]

Installs required Debian tools, then installs the matching release from the public
DrapNard/HomeKhelper GitHub repository. The archive SHA-256 is checked against GitHub's HTTPS
Releases API before extraction. No signing key, signature authority, or GitHub token is used.
Managed HomeKhelper state must already be on Btrfs.
USAGE
}

version=''
enable_services=false
while (($#)); do
    case "$1" in
        --version) (($# >= 2)) || fail '--version requires a version'; version=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || { usage >&2; exit 2; }
[[ -r /etc/os-release ]] || fail 'cannot identify the operating system'
# shellcheck source=/dev/null
source /etc/os-release
[[ ${ID:-} == debian ]] || fail 'this bootstrap supports Debian only'
state_filesystem=$(findmnt --noheadings --output FSTYPE --target /var/lib | tr -d '[:space:]') \
    || fail 'could not determine the filesystem backing /var/lib'
[[ $state_filesystem == btrfs ]] \
    || fail "HomeKhelper managed state requires Btrfs on /var/lib; found ${state_filesystem:-unknown}"
[[ $EUID -eq 0 ]] || fail 'run this bootstrap as root'

script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
online_installer="$script_directory/install-from-url.sh"
[[ -f $online_installer && ! -L $online_installer && -x $online_installer ]] \
    || fail 'GitHub release installer is missing beside this bootstrap'

missing_packages=()
for package in acl btrfs-progs python3; do
    if ! dpkg-query --show --showformat='${db:Status-Status}' "$package" 2>/dev/null \
        | grep -Fxq installed; then
        missing_packages+=("$package")
    fi
done
if ((${#missing_packages[@]})); then
    command -v apt-get >/dev/null 2>&1 || fail 'apt-get is required to install Debian prerequisites'
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install --yes --no-install-recommends "${missing_packages[@]}"
fi

install_arguments=(--version "$version")
[[ $enable_services == false ]] || install_arguments+=(--enable)
"$online_installer" "${install_arguments[@]}"
