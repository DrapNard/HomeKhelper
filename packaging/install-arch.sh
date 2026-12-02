#!/usr/bin/env bash
# Arch Linux entry point for the shared transactional systemd installer.
set -Eeuo pipefail

fail() { printf 'HomeKhelper Arch installer: %s\n' "$1" >&2; exit 1; }
[[ -r /etc/os-release ]] || fail '/etc/os-release is required'
# shellcheck source=/dev/null
source /etc/os-release
[[ ${ID:-} == arch ]] || fail 'this entry point supports Arch Linux only'

readonly script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly shared_installer="$script_directory/install-debian.sh"
[[ -f $shared_installer && ! -L $shared_installer && -x $shared_installer ]] \
    || fail 'shared systemd installer is missing beside this wrapper'
exec "$shared_installer" "$@"
