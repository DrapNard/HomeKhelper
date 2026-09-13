#!/usr/bin/env bash
# Exercise Btrfs snapshots only on a disposable file-backed filesystem inside the test VM.
# This never formats or mounts a host device.
set -euo pipefail

: "${HOMEKHELPER_RUN_BTRFS_VM_E2E:?set to 1 to run the disposable Btrfs VM test}"
[[ $HOMEKHELPER_RUN_BTRFS_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_BTRFS_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
# Empty (the default) uses a disposable loop-backed file. Supplying a device is deliberately
# opt-in and is intended only for the additional QCOW2 disk created by the VM provisioner.
readonly btrfs_device="${HOMEKHELPER_BTRFS_VM_DEVICE:-}"
if [[ -n $btrfs_device && ! $btrfs_device =~ ^/dev/[A-Za-z0-9._-]+$ ]]; then
    printf '%s\n' 'HOMEKHELPER_BTRFS_VM_DEVICE must be a simple /dev device path' >&2
    exit 2
fi

cargo test -p homekhelper-snapshotfs --test btrfs_integration --no-run
test_binary=''
for candidate in target/debug/deps/btrfs_integration-*; do
    if [[ -f $candidate && -x $candidate ]]; then
        test_binary=$candidate
    fi
done
[[ -n $test_binary && -x $test_binary ]] || {
    printf '%s\n' 'could not locate the compiled Btrfs integration test binary' >&2
    exit 1
}

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$test_binary" "$ssh_target:/tmp/homekhelper-btrfs-integration-test"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "bash -s -- '$btrfs_device'" <<'REMOTE'
set -euo pipefail
readonly requested_device=$1

command -v btrfs >/dev/null || {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update >/dev/null
  apt-get install --yes btrfs-progs >/dev/null
}

readonly test_root=$(mktemp -d /var/tmp/homekhelper-btrfs-e2e.XXXXXX)
readonly image="$test_root/filesystem.img"
readonly mount_root="$test_root/mount"
mounted=false
cleanup() {
  if [ "$mounted" = true ]; then
    umount "$mount_root" 2>/dev/null || true
  fi
  rm -rf -- "$test_root"
}
trap cleanup EXIT

install --directory --mode 0700 "$mount_root"
if [ -n "$requested_device" ]; then
  # This path is never inferred. It must be an unmounted non-root virtual disk explicitly named
  # by the caller, normally the `btrfs-test.qcow2` disk attached to this disposable VM.
  test "$(lsblk --nodeps --noheadings --output TYPE "$requested_device" | tr -d '[:space:]')" = disk
  test -z "$(lsblk --noheadings --output MOUNTPOINT "$requested_device" | tr -d '[:space:]')"
  root_source=$(findmnt --noheadings --output SOURCE --target / | tr -d '[:space:]')
  root_disk=$(lsblk --noheadings --output PKNAME "$root_source" | tr -d '[:space:]')
  test "$(basename "$requested_device")" != "$root_disk"
  mkfs.btrfs --force --quiet "$requested_device"
  mount "$requested_device" "$mount_root"
else
  # `image` is a new regular file under the VM-only temporary directory. Formatting it cannot
  # affect the VM root filesystem or any host block device.
  truncate --size 1G "$image"
  mkfs.btrfs --force --quiet "$image"
  mount --options loop "$image" "$mount_root"
fi
mounted=true

HOMEKHELPER_RUN_BTRFS_INTEGRATION=1 \
HOMEKHELPER_BTRFS_TEST_ROOT="$mount_root" \
/tmp/homekhelper-btrfs-integration-test --exact creates_restores_and_deletes_a_real_btrfs_subvolume_snapshot
REMOTE

printf '%s\n' 'Btrfs SnapshotFS VM integration test passed.'
