#!/usr/bin/env bash
# Bootstrap a signed HomeKhelper release on Debian from an operator-pinned Ed25519 key.
set -Eeuo pipefail
umask 077

fail() {
    printf 'HomeKhelper Debian bootstrap: %s\n' "$1" >&2
    exit 1
}

usage() {
    cat <<'USAGE'
Usage: sudo packaging/bootstrap-debian.sh \
  --archive-url HTTPS_TAR_URL --public-key FILE --key-id ID \
  --fingerprint SHA256 [--enable]

The public-key fingerprint must be obtained over a separate trusted channel. The script installs
missing Debian prerequisites, pins the supplied Ed25519 key, then delegates artifact verification
and installation to install-from-url.sh. Managed HomeKhelper state must already be on Btrfs.
USAGE
}

archive_url=''
public_key=''
key_id=''
fingerprint=''
enable_services=false
while (($#)); do
    case "$1" in
        --archive-url) (($# >= 2)) || fail '--archive-url requires a URL'; archive_url=$2; shift 2 ;;
        --public-key) (($# >= 2)) || fail '--public-key requires a file'; public_key=$2; shift 2 ;;
        --key-id) (($# >= 2)) || fail '--key-id requires an identifier'; key_id=$2; shift 2 ;;
        --fingerprint) (($# >= 2)) || fail '--fingerprint requires a SHA-256 fingerprint'; fingerprint=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ -n $archive_url && -n $public_key && -n $key_id && -n $fingerprint ]] || { usage >&2; exit 2; }
[[ $archive_url =~ ^https://[A-Za-z0-9._~:/%-]+$ && $archive_url != *'@'* ]] \
    || fail 'archive URL must be HTTPS without credentials, query, or fragment'
[[ $key_id =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || fail 'key id is invalid'
[[ $fingerprint =~ ^[0-9a-f]{64}$ ]] || fail 'fingerprint must be 64 lowercase hexadecimal characters'
[[ -f $public_key && ! -L $public_key ]] || fail 'public key must be a regular, non-symlink file'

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
release_attest="$script_directory/../tools/release_attest.sh"
online_installer="$script_directory/install-from-url.sh"
[[ -f $release_attest && ! -L $release_attest && -x $release_attest ]] \
    || fail 'release key verifier is missing beside this bootstrap'
[[ -f $online_installer && ! -L $online_installer && -x $online_installer ]] \
    || fail 'signed online installer is missing beside this bootstrap'

missing_packages=()
for package in acl btrfs-progs curl python3; do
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

trust_directory=/etc/homekhelper/release-trust
if [[ -e $trust_directory || -L $trust_directory ]]; then
    [[ -d $trust_directory && ! -L $trust_directory ]] || fail 'release trust directory is not a real directory'
    [[ $(stat --format '%u' "$trust_directory") == 0 ]] \
        || fail 'release trust directory must be root-owned'
    trust_mode=$(stat --format '%a' "$trust_directory")
    (( (8#$trust_mode & 0022) == 0 )) || fail 'release trust directory must not be group/world writable'
else
    install --directory --owner root --group root --mode 0755 "$trust_directory"
fi

"$release_attest" trust-add "$public_key" "$key_id" "$trust_directory" "$fingerprint"
install_arguments=(--archive-url "$archive_url" --trust-directory "$trust_directory")
[[ $enable_services == false ]] || install_arguments+=(--enable)
"$online_installer" "${install_arguments[@]}"
