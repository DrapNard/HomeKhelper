#!/usr/bin/env bash
# Exercise the guarded storage formatter solely through a disposable loop device inside the
# Debian test VM. It never formats, mounts, or repartitions a host disk.
set -euo pipefail

: "${HOMEKHELPER_RUN_STORAGE_FORMAT_VM_E2E:?set to 1 to run the disposable VM test}"
[[ $HOMEKHELPER_RUN_STORAGE_FORMAT_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_STORAGE_FORMAT_VM_E2E must be 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13-v4}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"

# The acceptance orchestrator has already built and hashed this exact candidate during the
# installer gate. Do not rebuild it here: later gates must exercise byte-identical runtime tools.
scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    target/debug/homekhelper-privileged "$ssh_target:/tmp/homekhelper-privileged-format-e2e"

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    'bash -s' <<'REMOTE'
set -euo pipefail

command -v /usr/sbin/mkfs.btrfs >/dev/null
image=$(mktemp /var/tmp/homekhelper-format-e2e.XXXXXX)
loop=''
cleanup() {
  if [[ -n $loop ]]; then
    losetup --detach "$loop" || true
  fi
  rm -f -- "$image"
}
trap cleanup EXIT

truncate --size 256M "$image"
loop=$(losetup --find --show "$image")
[[ $loop =~ ^/dev/[A-Za-z0-9_-]+$ ]]

# An incorrect repeated confirmation must fail before the helper ever invokes mkfs.
if printf '%s' "{\"format_storage\":{\"command\":{\"device\":\"$loop\",\"filesystem\":\"btrfs\",\"confirmation\":\"ERASE /dev/other\"}}}" \
  | /tmp/homekhelper-privileged-format-e2e apply; then
  printf '%s\n' 'storage formatter accepted an incorrect confirmation' >&2
  exit 1
fi

printf '%s' "{\"format_storage\":{\"command\":{\"device\":\"$loop\",\"filesystem\":\"btrfs\",\"label\":\"hk-e2e\",\"confirmation\":\"ERASE $loop\"}}}" \
  | /tmp/homekhelper-privileged-format-e2e apply

[[ $(blkid --output value --match-tag LABEL "$loop") == hk-e2e ]]
[[ $(blkid --output value --match-tag TYPE "$loop") == btrfs ]]
REMOTE

printf '%s\n' 'Storage format VM integration test passed.'
