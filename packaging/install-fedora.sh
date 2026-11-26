#!/usr/bin/env bash
# Fedora entry point. The shared systemd installer owns the transactional install/rollback path.
set -Eeuo pipefail

fail() { printf 'HomeKhelper Fedora installer: %s\n' "$1" >&2; exit 1; }
[[ -r /etc/os-release ]] || fail '/etc/os-release is required'
# shellcheck disable=SC1091
. /etc/os-release
[[ ${ID:-} == fedora ]] || fail 'this entry point supports Fedora only'
if [[ -e /run/ostree-booted || -L /run/ostree-booted ]]; then
    fail 'Fedora Atomic/OSTree systems are not supported by this mutable installer; use a future OSTree-native HomeKhelper deployment method'
fi

readonly script_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly shared_installer="$script_directory/install-debian.sh"
[[ -f $shared_installer && ! -L $shared_installer && -x $shared_installer ]] \
    || fail 'shared systemd installer is missing beside this wrapper'
exec "$shared_installer" "$@"
