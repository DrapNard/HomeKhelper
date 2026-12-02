#!/usr/bin/env bash
# Bootstrap HomeKhelper on Debian, Fedora or Arch from verified binaries or a GitHub source tag.
set -Eeuo pipefail
umask 077

fail() { printf 'HomeKhelper Linux bootstrap: %s\n' "$1" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage: sudo packaging/bootstrap-linux.sh --version VERSION [--mode binary|source] [--profile minimal|max] [--build-jobs N|auto] [--use-all-cpus] [--enable]

One-line form from the public repository:
  curl --proto '=https' --proto-redir '=https' -fsSL \
    https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/bootstrap-linux.sh | \
    sudo bash -s -- --version VERSION --mode binary --profile minimal --enable

`binary` downloads the matching public GitHub release and checks its SHA-256 against GitHub's
HTTPS Releases API. `source` compiles the exact public GitHub tag in an unprivileged temporary
account, using every CPU available by default. `--build-jobs N` sets a specific job limit.
`minimal` loads system.core, apps.core, files.core, and audit.core;
`max` keeps the full built-in plugin set available, subject to host support and explicit runtime
configuration. Optional providers are not installed or started automatically. External generation
plugins are available in either profile.
The bootstrap supports Debian 13, Fedora and Arch Linux with systemd and Btrfs on /var/lib.
No signing key, signature authority, or GitHub token is used. The managed Btrfs filesystem must
already exist. Arch package installation performs a full system sync/upgrade as pacman requires.
USAGE
}

version=''
mode=binary
plugin_profile=max
build_jobs=auto
build_jobs_explicit=false
enable_services=false
while (($#)); do
    case "$1" in
        --version) (($# >= 2)) || fail '--version requires a version'; version=$2; shift 2 ;;
        --mode) (($# >= 2)) || fail '--mode requires binary or source'; mode=$2; shift 2 ;;
        --profile) (($# >= 2)) || fail '--profile requires minimal or max'; plugin_profile=$2; shift 2 ;;
        --build-jobs) (($# >= 2)) || fail '--build-jobs requires a positive number or auto'; build_jobs=$2; build_jobs_explicit=true; shift 2 ;;
        --use-all-cpus) build_jobs=auto; build_jobs_explicit=true; shift ;;
        --enable) enable_services=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || { usage >&2; exit 2; }
[[ $mode == binary || $mode == source ]] || fail '--mode must be either binary or source'
[[ $plugin_profile == minimal || $plugin_profile == max ]] \
    || fail '--profile must be either minimal or max'
[[ $build_jobs == auto || $build_jobs =~ ^[1-9][0-9]{0,3}$ ]] \
    || fail '--build-jobs must be auto or a positive integer no greater than 9999'
if [[ $mode == binary && $build_jobs_explicit == true ]]; then
    fail '--build-jobs and --use-all-cpus apply only with --mode source'
fi
[[ -r /etc/os-release ]] || fail 'cannot identify the operating system'
# shellcheck source=/dev/null
source /etc/os-release
case "${ID:-}" in
    debian) [[ ${VERSION_ID:-} == 13* ]] || fail 'Debian 13 is required' ;;
    fedora) [[ ${VERSION_ID:-} =~ ^[0-9]+$ ]] || fail 'could not determine Fedora release version' ;;
    arch) ;;
    *) fail "supported distributions: Debian 13, Fedora, Arch Linux (found ${PRETTY_NAME:-unknown})" ;;
esac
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

compatibility_checker=''
package_manager_helper=''
if [[ -n $script_directory && -f $script_directory/check-compatibility.sh \
    && ! -L $script_directory/check-compatibility.sh \
    && -f $script_directory/linux-package-manager.sh \
    && ! -L $script_directory/linux-package-manager.sh ]]; then
    compatibility_checker="$script_directory/check-compatibility.sh"
    package_manager_helper="$script_directory/linux-package-manager.sh"
else
    if [[ -z $bootstrap_work_directory ]]; then
        bootstrap_work_directory=$(mktemp -d /var/tmp/homekhelper-bootstrap.XXXXXXXX)
        chmod 0700 "$bootstrap_work_directory"
    fi
    compatibility_checker="$bootstrap_work_directory/check-compatibility.sh"
    package_manager_helper="$bootstrap_work_directory/linux-package-manager.sh"
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 3 --max-time 60 \
        --output "$package_manager_helper" \
        'https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/linux-package-manager.sh' \
        || fail 'could not fetch the Linux package-manager helper from GitHub'
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 3 --max-time 60 \
        --output "$compatibility_checker" \
        'https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/check-compatibility.sh' \
        || fail 'could not fetch the Debian host compatibility checker from GitHub'
    chmod 0700 "$compatibility_checker" "$package_manager_helper"
fi
source "$package_manager_helper"
homekhelper_install_packages runtime || fail 'could not install the Linux runtime prerequisites'
"$compatibility_checker"

if [[ $mode == source ]]; then
    source_builder=''
    if [[ -n $script_directory && -f $script_directory/build-from-tag-linux.sh \
        && ! -L $script_directory/build-from-tag-linux.sh ]]; then
        source_builder="$script_directory/build-from-tag-linux.sh"
    else
        if [[ -z $bootstrap_work_directory ]]; then
            bootstrap_work_directory=$(mktemp -d /var/tmp/homekhelper-bootstrap.XXXXXXXX)
            chmod 0700 "$bootstrap_work_directory"
        fi
        source_builder="$bootstrap_work_directory/build-from-tag-linux.sh"
        curl --fail --silent --show-error --location \
            --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 3 --max-time 60 \
            --output "$source_builder" \
            'https://raw.githubusercontent.com/DrapNard/HomeKhelper/main/packaging/build-from-tag-linux.sh' \
            || fail 'could not fetch the Linux source-build helper from GitHub'
        chmod 0700 "$source_builder"
    fi
    source_arguments=("$version" "$plugin_profile" "$build_jobs")
    [[ $enable_services == false ]] || source_arguments+=(--enable)
    "$source_builder" "${source_arguments[@]}"
    exit 0
fi

if [[ -z $script_directory || ! -f $online_installer || -L $online_installer || ! -x $online_installer \
    || ! -f $script_directory/install-verified-debian.sh \
    || ! -f $script_directory/github-release-download.py \
    || ! -f $script_directory/verify-release.sh \
    || ! -f $script_directory/release-inputs.sh ]]; then
    # A curl-piped invocation has no checkout next to it. Fetch the small installer front end
    # from the exact release tag; the release archive itself is still independently checked
    # against the SHA-256 digest returned by the fixed GitHub Releases API.
    if [[ -z $bootstrap_work_directory ]]; then
        bootstrap_work_directory=$(mktemp -d /var/tmp/homekhelper-bootstrap.XXXXXXXX)
        chmod 0700 "$bootstrap_work_directory"
    fi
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
if grep --fixed-strings --quiet -- '--profile)' "$online_installer"; then
    install_arguments+=(--profile "$plugin_profile")
elif [[ $plugin_profile == minimal ]]; then
    fail "release v$version predates plugin profiles; install a newer tag or choose --profile max"
fi
[[ $enable_services == false ]] || install_arguments+=(--enable)
"$online_installer" "${install_arguments[@]}"
