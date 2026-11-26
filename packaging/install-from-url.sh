#!/usr/bin/env bash
# Download and install one signed Linux release from an operator-selected HTTPS endpoint.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper online installer: %s\n' "$1" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage: sudo packaging/install-from-url.sh \
  (--archive-url HTTPS_TAR_URL | --base-url HTTPS_URL --version VERSION) \
  --trust-directory DIRECTORY [--enable]

Downloads the target-specific archive, manifest, and signature over HTTPS, then delegates all
trust checks and installation to install-verified-debian.sh. With --archive-url, the matching
manifest and signature are downloaded beside the archive. The public signing key must already be
provisioned in the trust directory through a separate trusted channel.
USAGE
}

base_url=''
archive_url=''
version=''
trust_directory=''
enable_services=false
while (($#)); do
    case "$1" in
        --base-url) (($# >= 2)) || fail '--base-url requires a URL'; base_url=$2; shift 2 ;;
        --archive-url) (($# >= 2)) || fail '--archive-url requires an HTTPS archive URL'; archive_url=$2; shift 2 ;;
        --version) (($# >= 2)) || fail '--version requires a version'; version=$2; shift 2 ;;
        --trust-directory) (($# >= 2)) || fail '--trust-directory requires a directory'; trust_directory=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ -n $trust_directory ]] || { usage >&2; exit 2; }
[[ -d $trust_directory && ! -L $trust_directory ]] \
    || fail 'trust directory must already exist as a real directory'

case "$(uname -m)" in
    x86_64) target=linux-x86_64 ;;
    aarch64|arm64) target=linux-aarch64 ;;
    *) fail "unsupported Linux architecture: $(uname -m)" ;;
esac
[[ $(uname -s) == Linux ]] || fail 'this online installer supports Linux hosts only'

if [[ -n $archive_url ]]; then
    [[ -z $base_url && -z $version ]] \
        || fail 'use --archive-url by itself, or use --base-url with --version'
    [[ $archive_url =~ ^https://[A-Za-z0-9._~:/%-]+$ && $archive_url != *'@'* ]] \
        || fail 'archive URL must be HTTPS without credentials, query, or fragment'
    archive_basename=${archive_url##*/}
    [[ $archive_basename =~ ^homekhelper-v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?-${target}\.tar$ ]] \
        || fail "archive URL must name a versioned $target release tar"
    release_name=${archive_basename%.tar}
    base_url=${archive_url%/*}
else
    [[ -n $base_url && -n $version ]] || { usage >&2; exit 2; }
    [[ $base_url =~ ^https://[A-Za-z0-9._~:/%-]+$ && $base_url != *'@'* ]] \
        || fail 'base URL must be an HTTPS URL without credentials, query, or fragment'
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] \
        || fail 'version must match the signed release version format'
    release_name="homekhelper-v$version-$target"
fi

[[ $EUID -eq 0 ]] || fail 'run this installer as root'
command -v curl >/dev/null 2>&1 || fail 'curl is required to download the signed release'

script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
verified_installer="$script_directory/install-verified-debian.sh"
[[ -f $verified_installer && ! -L $verified_installer && -x $verified_installer ]] \
    || fail 'signed release verifier is missing beside this entry point'

base_url=${base_url%/}
work_directory=$(mktemp -d /var/tmp/homekhelper-online-install.XXXXXXXX)
chmod 0700 "$work_directory"
cleanup() { rm -rf -- "$work_directory"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

download_release_file() {
    local suffix=$1 limit=$2
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' \
        --connect-timeout 15 --max-time 900 --max-filesize "$limit" \
        --output "$work_directory/$release_name.$suffix" \
        "$base_url/$release_name.$suffix" \
        || fail "could not download signed release .$suffix over HTTPS"
    [[ -f $work_directory/$release_name.$suffix && ! -L $work_directory/$release_name.$suffix ]] \
        || fail "downloaded release .$suffix is not a regular file"
}

download_release_file tar 4294967296
download_release_file manifest 65536
download_release_file sig 4096

install_arguments=(
    --archive "$work_directory/$release_name.tar"
    --manifest "$work_directory/$release_name.manifest"
    --signature "$work_directory/$release_name.sig"
    --trust-directory "$trust_directory"
)
[[ $enable_services == false ]] || install_arguments+=(--enable)
"$verified_installer" "${install_arguments[@]}"
