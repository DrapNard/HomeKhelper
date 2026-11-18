#!/usr/bin/env bash
# Run Docker and Podman managed-volume coverage on an explicitly selected disposable Btrfs VM disk.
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
readonly skip_apt_update="${HOMEKHELPER_VM_SKIP_APT_UPDATE:-0}"
readonly test_image="${HOMEKHELPER_VM_TEST_IMAGE:-docker.io/library/busybox:1.36.1}"
readonly test_image_base64=$(printf '%s' "$test_image" | base64 | tr -d '\n')
readonly registered_root_mount='/mnt/homekhelper-storage-root-e2e'
readonly registered_root_subvolume='homekhelper-storage-root-e2e'

[[ $skip_apt_update == 0 || $skip_apt_update == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_SKIP_APT_UPDATE must be 0 or 1' >&2
    exit 2
}
export HOMEKHELPER_VM_SKIP_APT_UPDATE="$skip_apt_update"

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

ensure_integration_admin() {
    local remote_script
    remote_script=$(cat <<'REMOTE'
set -euo pipefail
IFS= read -r -d '' password
payload=$(printf '%s' "$password" | python3 -c \
  'import json,sys; print(json.dumps({"username":"integration-admin","display_name":"Disposable Btrfs E2E Administrator","password":sys.stdin.read()}))')
login_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$payload" \
  http://127.0.0.1:9080/api/v1/auth/login)
if [ "$login_status" = 200 ]; then
  exit 0
fi
if [ "$login_status" != 401 ]; then
  printf 'Existing integration-admin login returned unexpected HTTP %s\n' "$login_status" >&2
  exit 1
fi
bootstrap_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$payload" \
  http://127.0.0.1:9080/api/v1/auth/bootstrap)
if [ "$bootstrap_status" = 201 ]; then
  printf 'Integration administrator was bootstrapped.\n'
else
  # Reused disposable VMs may have this dedicated integration account already. Reset only that
  # account through the local recovery CLI; never clear or replace the VM's state database.
  if ! printf '%s' "$password" | /usr/bin/homectl recovery reset-password \
    integration-admin --i-understand-this-resets-local-access >/dev/null; then
    printf 'Integration-admin bootstrap returned HTTP %s and local recovery failed.\n' \
      "$bootstrap_status" >&2
    exit 1
  fi
  printf '%s\n' 'Existing integration administrator password was reset locally.'
fi
login_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --header 'content-type: application/json' --data "$payload" \
  http://127.0.0.1:9080/api/v1/auth/login)
if [ "$login_status" != 200 ]; then
  printf 'Integration-admin login after setup HTTP %s returned HTTP %s\n' \
    "$bootstrap_status" "$login_status" >&2
  exit 1
fi
printf 'Integration administrator is ready after setup HTTP %s (login HTTP 200).\n' \
  "$bootstrap_status"
REMOTE
)
    ssh_vm "umask 077; cat > /run/homekhelper-storage-e2e-auth.sh" <<<"$remote_script"
    if ! printf '%s\0' "$HOMEKHELPER_VM_ADMIN_PASSWORD" \
        | ssh_vm 'bash /run/homekhelper-storage-e2e-auth.sh'; then
        ssh_vm 'rm -f -- /run/homekhelper-storage-e2e-auth.sh' || true
        return 1
    fi
    ssh_vm 'rm -f -- /run/homekhelper-storage-e2e-auth.sh'
}

cleanup() {
    # The mount hides a directory created by the installer; do not remove that directory or
    # touch another mount if setup never completed.
    ssh_vm "bash -s -- '$btrfs_device' '$registered_root_mount' '$registered_root_subvolume'" <<'REMOTE' || true
set -euo pipefail
trap 'status=$?; printf "Container Btrfs VM E2E failed at line %s (status %s)\\n" "$LINENO" "$status" >&2; exit "$status"' ERR
device=$1
registered_mount=$2
registered_subvolume=$3
root=/var/lib/homekhelper-privileged/containers
if findmnt --mountpoint "$registered_mount" --noheadings >/dev/null 2>&1; then
  umount "$registered_mount"
fi
if btrfs subvolume show "$root/$registered_subvolume" >/dev/null 2>&1; then
  btrfs subvolume delete "$root/$registered_subvolume"
fi
rmdir "$registered_mount" 2>/dev/null || true
if findmnt --mountpoint "$root" --noheadings --output SOURCE 2>/dev/null | grep --fixed-strings --quiet "$device"; then
  umount "$root"
fi
REMOTE
}
trap cleanup EXIT

ensure_integration_admin

# The guest network is deliberately isolated. Do not let a missing runtime package or image
# trigger an apt/registry request, and run Podman only when its binary and image are already
# available inside this disposable guest.
runtime_preflight=$(ssh_vm "HOMEKHELPER_E2E_TEST_IMAGE_BASE64='$test_image_base64' bash -s" <<'REMOTE'
set -euo pipefail
image=$(printf '%s' "$HOMEKHELPER_E2E_TEST_IMAGE_BASE64" | base64 --decode)
command -v docker >/dev/null 2>&1 || { echo 'Docker is not installed in the guest' >&2; exit 1; }
command -v btrfs >/dev/null 2>&1 || { echo 'btrfs-progs is not installed in the guest' >&2; exit 1; }
command -v mkfs.btrfs >/dev/null 2>&1 || { echo 'mkfs.btrfs is not installed in the guest' >&2; exit 1; }
docker image inspect "$image" >/dev/null 2>&1 || {
  echo "Docker test image is not cached in the guest: $image" >&2
  exit 1
}
printf '%s\n' 'docker-ready'
if command -v podman >/dev/null 2>&1 && podman image inspect "$image" >/dev/null 2>&1; then
  printf '%s\n' 'podman-ready'
else
  printf '%s\n' 'podman-skipped'
fi
REMOTE
)
[[ $runtime_preflight == *docker-ready* ]] || {
  printf '%s\n' 'Container Btrfs VM E2E preflight did not confirm cached Docker image' >&2
  exit 1
}

ssh_vm "HOMEKHELPER_VM_SKIP_APT_UPDATE='$skip_apt_update' bash -s -- '$btrfs_device' '$registered_root_mount' '$registered_root_subvolume'" <<'REMOTE'
set -euo pipefail
device=$1
registered_mount=$2
registered_subvolume=$3
root=/var/lib/homekhelper-privileged/containers

[[ $device =~ ^/dev/[A-Za-z0-9._-]+$ ]]
test -b "$device"
test "$(lsblk --nodeps --noheadings --output TYPE "$device" | tr -d '[:space:]')" = disk
# Formatting is permitted only for a whole, empty guest disk. Reject partitions and mounted
# descendants so an accidentally selected VM OS disk is never formatted.
test "$(lsblk --noheadings --raw --output NAME "$device" | wc -l | tr -d '[:space:]')" = 1
test -z "$(lsblk --noheadings --raw --output MOUNTPOINTS "$device" | tr -d '[:space:]')"
test "$(findmnt --noheadings --output SOURCE /)" != "$device"
! findmnt --source "$device" --noheadings --output TARGET | grep --quiet .
! findmnt --mountpoint "$root" --noheadings >/dev/null 2>&1
! findmnt --mountpoint "$registered_mount" --noheadings >/dev/null 2>&1
test ! -e "$registered_mount"
test ! -e "$root/$registered_subvolume"
install --directory --owner root --group root --mode 0700 "$root"
test -z "$(find "$root" -mindepth 1 -maxdepth 1 -print -quit)"

export DEBIAN_FRONTEND=noninteractive
if ! command -v btrfs >/dev/null 2>&1; then
  if [ "${HOMEKHELPER_VM_SKIP_APT_UPDATE:-0}" != 1 ]; then
    apt-get update --quiet
  fi
  apt-get install --yes --quiet btrfs-progs
fi
device_filesystem=$(blkid --match-tag TYPE --output value "$device" 2>/dev/null || true)
if [ -z "$device_filesystem" ]; then
  mkfs.btrfs --force --quiet "$device"
elif [ "$device_filesystem" != btrfs ]; then
  printf 'Refusing to format guest device with existing filesystem type: %s\\n' "$device_filesystem" >&2
  exit 1
fi
mount -t btrfs -o nosuid,nodev "$device" "$root"
test "$(findmnt --mountpoint "$root" --noheadings --output FSTYPE)" = btrfs
chown root:root "$root"
chmod 0700 "$root"
btrfs subvolume create "$root/$registered_subvolume" >/dev/null
install --directory --owner root --group root --mode 0755 "$registered_mount"
mount -t btrfs -o "nosuid,nodev,subvol=$registered_subvolume" "$device" "$registered_mount"
test "$(findmnt --mountpoint "$registered_mount" --noheadings --output FSTYPE)" = btrfs
REMOTE

HOMEKHELPER_BTRFS_VM_DEVICE="$btrfs_device" tools/docker_vm_e2e.sh
if [[ $runtime_preflight == *podman-ready* ]]; then
  HOMEKHELPER_BTRFS_VM_DEVICE="$btrfs_device" tools/podman_vm_e2e.sh
else
  printf '%s\n' 'Podman Btrfs lifecycle skipped: Podman or the test image is not cached in the guest.'
fi
printf '%s\n' 'Container Btrfs real-device lifecycle gate passed for available runtimes.'
