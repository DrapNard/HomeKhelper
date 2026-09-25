#!/usr/bin/env bash
# Run the Docker managed-volume coverage on an explicitly selected disposable Btrfs VM disk.
# The script will never format a host device, a mounted device, or the VM root device.
set -euo pipefail

: "${HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E:?set to 1 to permit the disposable Btrfs VM test}"
: "${HOMEKHELPER_BTRFS_VM_DEVICE:?set to the dedicated disposable VM disk, for example /dev/vdb}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly btrfs_device="$HOMEKHELPER_BTRFS_VM_DEVICE"

[[ $HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E must equal 1' >&2
    exit 2
}
[[ $btrfs_device =~ ^/dev/[A-Za-z0-9._-]+$ ]] || {
    printf '%s\n' 'HOMEKHELPER_BTRFS_VM_DEVICE must be a direct /dev path' >&2
    exit 2
}

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}

cleanup() {
    # The mount hides a directory created by the installer; do not remove that directory or
    # touch another mount if setup never completed.
    ssh_vm "bash -s -- '$btrfs_device'" <<'REMOTE' || true
set -euo pipefail
device=$1
root=/var/lib/homekhelper/privileged-containers
if findmnt --mountpoint "$root" --noheadings --output SOURCE 2>/dev/null | grep --fixed-strings --quiet "$device"; then
  umount "$root"
fi
REMOTE
}
trap cleanup EXIT

ssh_vm "bash -s -- '$btrfs_device'" <<'REMOTE'
set -euo pipefail
device=$1
root=/var/lib/homekhelper/privileged-containers

[[ $device =~ ^/dev/[A-Za-z0-9._-]+$ ]]
test -b "$device"
test "$(findmnt --noheadings --output SOURCE /)" != "$device"
! findmnt --source "$device" --noheadings --output TARGET | grep --quiet .
install --directory --owner root --group root --mode 0700 "$root"
test -z "$(find "$root" -mindepth 1 -maxdepth 1 -print -quit)"

export DEBIAN_FRONTEND=noninteractive
apt-get update --quiet
apt-get install --yes --quiet btrfs-progs
mkfs.btrfs --force --quiet "$device"
mount -t btrfs -o nosuid,nodev "$device" "$root"
test "$(findmnt --mountpoint "$root" --noheadings --output FSTYPE)" = btrfs
chown root:root "$root"
chmod 0700 "$root"
REMOTE

tools/docker_vm_e2e.sh
printf '%s\n' 'Container Btrfs lifecycle VM integration test passed.'
