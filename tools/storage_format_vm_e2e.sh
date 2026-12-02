#!/usr/bin/env bash
# Exercise the guarded storage formatter solely through a disposable loop device inside the
# Debian test VM. It never formats, mounts, or repartitions a host disk.
set -euo pipefail

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)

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

readonly local_stage=$(mktemp -d "${TMPDIR:-/tmp}/homekhelper-storage-format-helper.XXXXXXXX")
readonly helper_binary="$local_stage/homekhelper-privileged"
cleanup_local() {
    [[ -d $local_stage && ! -L $local_stage ]] && rm -rf -- "$local_stage"
}
trap cleanup_local EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -n ${HOMEKHELPER_SIGNED_CANDIDATE_DIR:-} ]]; then
    [[ -d $HOMEKHELPER_SIGNED_CANDIDATE_DIR && ! -L $HOMEKHELPER_SIGNED_CANDIDATE_DIR ]] || {
        printf '%s\n' 'verified candidate directory must be a real directory' >&2
        exit 2
    }
    readonly candidate_directory=$(cd -- "$HOMEKHELPER_SIGNED_CANDIDATE_DIR" && pwd -P)
    "$project_root/tools/candidate_artifact.sh" verify "$candidate_directory"
    tar --extract --to-stdout --file "$candidate_directory/candidate-artifact.tar" \
        -- target/debug/homekhelper-privileged > "$helper_binary"
    chmod 0755 "$helper_binary"
else
    [[ -f $project_root/target/debug/homekhelper-privileged \
        && -x $project_root/target/debug/homekhelper-privileged ]] || {
        printf '%s\n' 'helper binary is missing; run the project build first' >&2
        exit 1
    }
    install --mode 0755 "$project_root/target/debug/homekhelper-privileged" "$helper_binary"
fi

scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" \
    "$helper_binary" "$ssh_target:/tmp/homekhelper-privileged-format-e2e"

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
