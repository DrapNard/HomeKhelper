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
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" 'bash -s' <<'REMOTE'
set -euo pipefail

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

# `image` is a new regular file under the VM-only temporary directory. Formatting it cannot
# affect the VM root filesystem or any host block device.
truncate --size 1G "$image"
mkfs.btrfs --force --quiet "$image"
install --directory --mode 0700 "$mount_root"
mount --options loop "$image" "$mount_root"
mounted=true

HOMEKHELPER_RUN_BTRFS_INTEGRATION=1 \
HOMEKHELPER_BTRFS_TEST_ROOT="$mount_root" \
/tmp/homekhelper-btrfs-integration-test --exact creates_restores_and_deletes_a_real_btrfs_subvolume_snapshot
REMOTE

printf '%s\n' 'Btrfs SnapshotFS VM integration test passed.'
