#!/usr/bin/env bash
# Short, interactive Linux installer. The tagged bootstrap handles distro-specific setup.
set -Eeuo pipefail
umask 077

readonly repository='DrapNard/HomeKhelper'
fail() { printf 'HomeKhelper installer: %s\n' "$1" >&2; exit 1; }
usage() {
    cat <<'USAGE'
HomeKhelper Linux installer

Usage: curl -fsSL https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/install.sh | sudo bash

Options:
  --version VERSION          Select a public release (default: newest GitHub release)
  --mode binary|source       Use prebuilt binaries or build from source (default: binary)
  --profile minimal|max      Select built-in modules (default: minimal)
  --build-jobs N|auto         Source builds only; default uses all available CPUs
  --disable-service          Install without enabling HomeKhelper services
  --non-interactive          Use the supplied options and defaults without prompting
  --help                     Show this help

The installer supports Debian 13, Fedora, and Arch Linux with systemd and Btrfs on /var/lib.
It does not format or convert disks. Fedora with enforcing SELinux is currently unsupported.
USAGE
}

version=''
mode=binary
profile=minimal
build_jobs=''
enable_services=true
non_interactive=false
while (($#)); do
    case "$1" in
        --version) (($# >= 2)) || fail '--version requires a version'; version=$2; shift 2 ;;
        --mode) (($# >= 2)) || fail '--mode requires binary or source'; mode=$2; shift 2 ;;
        --profile) (($# >= 2)) || fail '--profile requires minimal or max'; profile=$2; shift 2 ;;
        --build-jobs) (($# >= 2)) || fail '--build-jobs requires a positive number or auto'; build_jobs=$2; shift 2 ;;
        --disable-service) enable_services=false; shift ;;
        --non-interactive) non_interactive=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown option: $1" ;;
    esac
done

[[ $mode == binary || $mode == source ]] || fail '--mode must be binary or source'
[[ $profile == minimal || $profile == max ]] || fail '--profile must be minimal or max'
[[ -z $build_jobs || $build_jobs == auto || $build_jobs =~ ^[1-9][0-9]{0,3}$ ]] \
    || fail '--build-jobs must be auto or a positive integer no greater than 9999'
[[ -z $build_jobs || $mode == source ]] || fail '--build-jobs applies only to source builds'
[[ $EUID -eq 0 ]] || fail 'run the installer with sudo'

if [[ -z $version ]]; then
    command -v curl >/dev/null 2>&1 || fail 'curl is required to find and download a release'
    release_list=$(curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 3 --max-time 30 \
        -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/$repository/releases?per_page=1") \
        || fail 'could not query the public GitHub Releases API'
    version=$(printf '%s\n' "$release_list" \
        | sed -n 's/^[[:space:]]*"tag_name":[[:space:]]*"v\([^" ]*\)".*/\1/p' \
        | head -n 1)
fi
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] \
    || fail 'could not determine a valid public release version'

distribution=unknown
if [[ -r /etc/os-release ]]; then
    distribution=$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' \
        /etc/os-release | head -n 1)
    [[ -n $distribution ]] || distribution=Linux
fi

tty_available=false
if [[ $non_interactive == false && -r /dev/tty && -w /dev/tty ]]; then
    exec 3<>/dev/tty
    tty_available=true
fi

if [[ $tty_available == true ]]; then
    printf '\n  HomeKhelper · Linux setup\n' >&3
    printf '  Release  v%s\n  System   %s\n\n' "$version" "$distribution" >&3

    printf '  Installation type\n  [1] Prebuilt binaries (recommended)\n  [2] Build from source\n  Choose [1]: ' >&3
    read -r answer <&3 || answer=''
    case "$answer" in
        ''|1) mode=binary ;;
        2) mode=source ;;
        *) fail 'choose 1 or 2' ;;
    esac

    printf '\n  Built-in modules\n  [1] Minimal: system, apps, files, audit\n  [2] Full: all available built-in modules\n  Choose [1]: ' >&3
    read -r answer <&3 || answer=''
    case "$answer" in
        ''|1) profile=minimal ;;
        2) profile=max ;;
        *) fail 'choose 1 or 2' ;;
    esac

    printf '\n  Enable HomeKhelper services when installation finishes? [Y/n]: ' >&3
    read -r answer <&3 || answer=''
    case "$answer" in
        ''|y|Y|yes|YES) enable_services=true ;;
        n|N|no|NO) enable_services=false ;;
        *) fail 'answer yes or no' ;;
    esac
    printf '\n' >&3
fi

temporary_directory=$(mktemp -d /var/tmp/homekhelper-install.XXXXXXXX) \
    || fail 'could not create a private temporary directory'
chmod 0700 "$temporary_directory"
cleanup() {
    [[ -n ${temporary_directory:-} ]] || return 0
    rm -f -- "$temporary_directory/bootstrap-linux.sh"
    rmdir -- "$temporary_directory" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

bootstrap="$temporary_directory/bootstrap-linux.sh"
curl --fail --silent --show-error --location \
    --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 3 --max-time 60 \
    --output "$bootstrap" \
    "https://raw.githubusercontent.com/$repository/v$version/packaging/bootstrap-linux.sh" \
    || fail "could not download the Linux bootstrap for v$version"
[[ -f $bootstrap && ! -L $bootstrap ]] || fail 'downloaded bootstrap is not a regular file'
chmod 0700 "$bootstrap"

bootstrap_arguments=(--version "$version" --mode "$mode" --profile "$profile")
[[ -z $build_jobs ]] || bootstrap_arguments+=(--build-jobs "$build_jobs")
[[ $enable_services == false ]] || bootstrap_arguments+=(--enable)
printf 'Launching the %s installation for v%s (%s profile).\n' "$mode" "$version" "$profile"
"$bootstrap" "${bootstrap_arguments[@]}"
