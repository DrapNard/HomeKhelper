#!/usr/bin/env bash
# Install pre-built HomeKhelper artifacts on Debian 13. It never builds software,
# formats disks, installs providers, or exposes a network listener.
set -euo pipefail
umask 022

readonly service_user='homekhelper'
readonly service_group='homekhelper'
readonly state_directory='/var/lib/homekhelper'
readonly generation_directory='/var/lib/homekhelper-generations'
readonly share_directory='/srv/homekhelper/shares'
readonly unit_directory='/etc/systemd/system'
readonly binary_directory='/usr/bin'
artifacts=''
enable_services=false
allow_unsupported_filesystem=false

usage() {
    cat <<'USAGE'
Usage: sudo packaging/install-debian.sh --artifacts DIRECTORY [--enable] [--allow-unsupported-filesystem]

DIRECTORY must contain executable homekhelperd, homekhelper-privileged,
homekhelper-webdav, homekhelper-generation-resolver, homekhelper-buildd, homectl, and corec binaries built for this
host.
USAGE
}

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        --artifacts) (($# >= 2)) || fail '--artifacts requires a directory'; artifacts=$2; shift 2 ;;
        --enable) enable_services=true; shift ;;
        --allow-unsupported-filesystem) allow_unsupported_filesystem=true; shift ;;
        --help) usage; exit 0 ;;
        *) fail "unknown argument: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || fail 'run this installer as root'
[[ -n $artifacts && -d $artifacts && ! -L $artifacts ]] || fail '--artifacts must be a non-symbolic-link directory'
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    [[ ${ID:-} == debian && ${VERSION_ID:-} == 13* ]] || fail 'this installer supports Debian 13 only'
fi
command -v systemctl >/dev/null || fail 'systemd is required'
command -v systemd-analyze >/dev/null || fail 'systemd-analyze is required'
command -v findmnt >/dev/null || fail 'findmnt is required'

filesystem=$(findmnt --noheadings --output FSTYPE --target "$(dirname "$state_directory")" | tr -d '[:space:]')
if [[ $filesystem != btrfs && $allow_unsupported_filesystem != true ]]; then
    fail "HomeKhelper managed state requires Btrfs; found ${filesystem:-unknown}. Use --allow-unsupported-filesystem only for development/testing."
fi
if [[ $filesystem == btrfs ]]; then
    command -v btrfs >/dev/null || fail 'btrfs-progs is required for a Btrfs installation'
    if [[ -e $state_directory ]] && ! btrfs subvolume show "$state_directory" >/dev/null 2>&1; then
        fail "$state_directory exists but is not a Btrfs subvolume; migrate it deliberately before installation"
    fi
fi
for binary in homekhelperd homekhelper-privileged homekhelper-webdav homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    candidate="$artifacts/$binary"
    [[ -f $candidate && ! -L $candidate && -x $candidate ]] || fail "missing executable artifact: $candidate"
done

template_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for unit in homekhelperd.service homekhelper-privileged.service homekhelper-webdav.service homekhelper-buildd@.service homekhelper-openvpn@.service homekhelper-openvpn-client@.service; do
    [[ -f "$template_directory/systemd/$unit" && ! -L "$template_directory/systemd/$unit" ]] || fail "missing service template: $unit"
done

if ! getent group "$service_group" >/dev/null; then groupadd --system "$service_group"; fi
if ! id --user "$service_user" >/dev/null 2>&1; then
    useradd --system --gid "$service_group" --home-dir /nonexistent --shell /usr/sbin/nologin "$service_user"
fi
id --groups --name "$service_user" | tr ' ' '\n' | grep --fixed-strings --quiet "$service_group" || usermod --append --groups "$service_group" "$service_user"

if [[ $filesystem == btrfs ]]; then
    if [[ ! -e $state_directory ]]; then
        btrfs subvolume create "$state_directory"
    fi
fi
install --directory --owner "$service_user" --group "$service_group" --mode 0700 "$state_directory"
install --directory --owner "$service_user" --group "$service_group" --mode 0700 "$state_directory/files"
install --directory --owner "$service_user" --group "$service_group" --mode 0700 "$state_directory/build-inbox"
# This directory is deliberately outside the daemon's write surface. The privileged helper
# derives all container bind-mount sources below it, so a compromised daemon cannot replace a
# managed volume with a symlink to an arbitrary host path.
install --directory --owner root --group root --mode 0700 "$state_directory/privileged-containers"
install --directory --owner root --group root --mode 0755 "$generation_directory"
install --directory --owner "$service_user" --group "$service_group" --mode 0750 "$share_directory"
install --directory --owner root --group "$service_group" --mode 0750 /etc/homekhelper
# These typed provider include directories must exist before the privileged helper starts: its
# systemd sandbox permits only these paths and rejects missing ReadWritePaths at namespace setup.
install --directory --owner root --group root --mode 0755 /etc/samba/smb.conf.d /etc/exports.d
for binary in homekhelperd homekhelper-privileged homekhelper-webdav homekhelper-generation-resolver homekhelper-buildd homectl corec; do
    install --owner root --group root --mode 0755 "$artifacts/$binary" "$binary_directory/$binary"
done
for unit in homekhelperd.service homekhelper-privileged.service homekhelper-webdav.service homekhelper-buildd@.service homekhelper-openvpn@.service homekhelper-openvpn-client@.service; do
    install --owner root --group root --mode 0644 "$template_directory/systemd/$unit" "$unit_directory/$unit"
done

# OpenVPN is an optional provider. Its template units are installed so an explicit provider
# activation can use them later, but `systemd-analyze verify` resolves ExecStart eagerly and
# would otherwise reject a minimal installation where `/usr/sbin/openvpn` is intentionally
# absent. The mandatory daemon units are always verified; OpenVPN units are verified once their
# optional binary exists.
systemd-analyze verify "$unit_directory/homekhelperd.service" "$unit_directory/homekhelper-privileged.service" "$unit_directory/homekhelper-webdav.service"
if [[ -x /usr/sbin/openvpn ]]; then
    systemd-analyze verify "$unit_directory/homekhelper-openvpn@.service" "$unit_directory/homekhelper-openvpn-client@.service"
fi
systemctl daemon-reload
if [[ $enable_services == true ]]; then
    # `enable --now` starts an inactive unit but does not replace an already running process.
    # Artifacts were installed in place above, so restart in dependency order to guarantee the
    # active daemon and helper match this installation.
    systemctl enable homekhelper-privileged.service homekhelperd.service
    systemctl restart homekhelper-privileged.service
    systemctl restart homekhelperd.service
    systemctl is-active --quiet homekhelper-privileged.service
    systemctl is-active --quiet homekhelperd.service
fi
if [[ $filesystem != btrfs ]]; then
    printf '%s\n' "warning: installed on ${filesystem:-unknown}; SnapshotFS guarantees are unavailable." >&2
fi
printf '%s\n' 'HomeKhelper installation completed.'
