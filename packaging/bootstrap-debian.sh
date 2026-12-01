#!/usr/bin/env bash
# Bootstrap HomeKhelper on Debian using the public GitHub Releases API digest.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper Debian bootstrap: %s\n' "$1" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage: sudo packaging/bootstrap-debian.sh --version VERSION [--enable]

One-line form from the public repository:
  curl --proto '=https' --proto-redir '=https' -fsSL \
    https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/bootstrap-debian.sh | \
    sudo bash -s -- --version VERSION --enable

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

bootstrap_source=${BASH_SOURCE[0]:-}
script_directory=''
if [[ -n $bootstrap_source && -f $bootstrap_source ]]; then
    script_directory=$(cd -- "$(dirname -- "$bootstrap_source")" && pwd -P)
fi
online_installer=''
if [[ -n $script_directory ]]; then
    online_installer="$script_directory/install-from-url.sh"
fi
bootstrap_work_directory=''
cleanup() {
    if [[ -n $bootstrap_work_directory ]]; then
        rm -rf -- "$bootstrap_work_directory"
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

missing_packages=()
for package in acl btrfs-progs ca-certificates curl python3; do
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

if [[ -z $script_directory || ! -f $online_installer || -L $online_installer || ! -x $online_installer \
    || ! -f $script_directory/install-verified-debian.sh \
    || ! -f $script_directory/github-release-download.py \
    || ! -f $script_directory/verify-release.sh \
    || ! -f $script_directory/release-inputs.sh ]]; then
    # A curl-piped invocation has no checkout next to it. Fetch the small installer front end
    # from the exact release tag; the release archive itself is still independently checked
    # against the SHA-256 digest returned by the fixed GitHub Releases API.
    bootstrap_work_directory=$(mktemp -d /var/tmp/homekhelper-bootstrap.XXXXXXXX)
    chmod 0700 "$bootstrap_work_directory"
    readonly raw_root="https://raw.githubusercontent.com/DrapNard/HomeKhelper/v$version/packaging"
    support_files=(install-from-url.sh install-verified-debian.sh github-release-download.py verify-release.sh release-inputs.sh)
    for support_file in "${support_files[@]}"; do
        curl --fail --silent --show-error --location \
            --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 3 --max-time 60 \
            --output "$bootstrap_work_directory/$support_file" \
            "$raw_root/$support_file" \
            || fail "could not fetch the tagged release installer component: $support_file"
        [[ -f $bootstrap_work_directory/$support_file && ! -L $bootstrap_work_directory/$support_file ]] \
            || fail "downloaded installer component is not a regular file: $support_file"
    done
    chmod 0700 "$bootstrap_work_directory/install-from-url.sh" \
        "$bootstrap_work_directory/install-verified-debian.sh" \
        "$bootstrap_work_directory/github-release-download.py" \
        "$bootstrap_work_directory/verify-release.sh"
    online_installer="$bootstrap_work_directory/install-from-url.sh"
    script_directory=$bootstrap_work_directory
fi

[[ -f $online_installer && ! -L $online_installer && -x $online_installer ]] \
    || fail 'GitHub release installer is missing beside this bootstrap'

install_arguments=(--version "$version")
[[ $enable_services == false ]] || install_arguments+=(--enable)
"$online_installer" "${install_arguments[@]}"
