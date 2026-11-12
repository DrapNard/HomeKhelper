#!/usr/bin/env bash
# Exercise HomeKhelper's typed systemd-backed mount protocol only on a sparse loop image inside
# the explicitly selected disposable Debian VM. This script never opens a host block device.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_STORAGE_MOUNT_VM_E2E:?set to 1 to run the disposable VM test}"
[[ $HOMEKHELPER_RUN_STORAGE_MOUNT_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_STORAGE_MOUNT_VM_E2E must be 1' >&2
    exit 2
}

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-final-vm}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly storage_filesystem="${HOMEKHELPER_STORAGE_MOUNT_FS:-ext4}"
readonly token="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
readonly remote_root="/var/lib/homekhelper-storage-mount-e2e-${token}"

[[ $storage_filesystem == ext4 || $storage_filesystem == btrfs || $storage_filesystem == ntfs3 ]] || {
    printf 'unsupported storage mount E2E filesystem: %s\n' "$storage_filesystem" >&2
    exit 2
}

[[ -r $ssh_key && -r $ssh_known_hosts ]] || {
    printf 'missing disposable VM SSH key or known-hosts file under %s\n' "$vm_root" >&2
    exit 2
}

ssh_vm() {
    ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" "$@"
}

scp_vm() {
    scp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -P "$ssh_port" "$@"
}

nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 cargo build --offline --locked --jobs 1 \
    --manifest-path "$project_root/Cargo.toml" -p homekhelper-privileged

ssh_vm "install -d -o root -g root -m 0700 '$remote_root'"
scp_vm "$project_root/target/debug/homekhelper-privileged" "$ssh_target:$remote_root/helper"

ssh_vm "bash -s -- '$remote_root' '$token' '$storage_filesystem'" <<'REMOTE'
set -euo pipefail
umask 077

readonly stage_root=$1
readonly token=$2
readonly filesystem=$3
readonly helper="$stage_root/helper"
readonly registry='/etc/homekhelper/storage-mounts.json'
readonly lock_file='/etc/homekhelper/.storage-mounts.lock'
readonly mount_root='/mnt/homekhelper/storage'
readonly mount_id="e2e-${token}"
readonly mount_target="$mount_root/$mount_id"
readonly image="/var/tmp/homekhelper-storage-mount-e2e-${token}.img"
readonly request="$stage_root/request.json"
readonly registry_backup="$stage_root/registry.backup"
readonly lock_backup="$stage_root/lock.backup"
readonly unit_prefix="homekhelper-storage-mount-e2e-${token}"
readonly fstab_sha_before=$(sha256sum /etc/fstab | cut -d ' ' -f 1)

[[ -x $helper ]]
system_state=$(systemctl is-system-running 2>/dev/null || true)
[[ $system_state == running || $system_state == degraded ]]
command -v systemd-mount >/dev/null
command -v udevadm >/dev/null
if [[ $filesystem == ntfs3 ]]; then
    command -v mkfs.ntfs >/dev/null
else
    command -v "mkfs.$filesystem" >/dev/null
fi
command -v losetup >/dev/null
[[ -d /etc/homekhelper && ! -L /etc/homekhelper ]]

registry_existed=false
lock_existed=false
mount_root_existed=false
mount_parent_existed=false
target_existed=false
loop=''
mount_is_active=false
completed=false
request_number=0
if [[ -e $registry || -L $registry ]]; then
    [[ -f $registry && ! -L $registry ]] || { printf 'unsafe existing mount registry\n' >&2; exit 1; }
    cp -a -- "$registry" "$registry_backup"
    registry_existed=true
fi
if [[ -e $lock_file || -L $lock_file ]]; then
    [[ -f $lock_file && ! -L $lock_file ]] || { printf 'unsafe existing mount lock\n' >&2; exit 1; }
    cp -a -- "$lock_file" "$lock_backup"
    lock_existed=true
fi
[[ -d $mount_root ]] && mount_root_existed=true
[[ -d /mnt/homekhelper ]] && mount_parent_existed=true
[[ -d $mount_target ]] && target_existed=true
[[ ! -e $mount_target || -d $mount_target ]] || { printf 'unsafe test mountpoint\n' >&2; exit 1; }

cleanup() {
    status=$?
    trap - EXIT
    set +e
    if mountpoint -q "$mount_target" 2>/dev/null; then mount_is_active=true; fi
    if [[ $completed == true && $mount_is_active == false ]]; then
        [[ -e $image ]] && rm -f -- "$image"
        [[ -n $loop ]] && losetup --detach "$loop" >/dev/null 2>&1
        if [[ $registry_existed == true ]]; then mv -fT -- "$registry_backup" "$registry"; else rm -f -- "$registry"; fi
        if [[ $lock_existed == true ]]; then mv -fT -- "$lock_backup" "$lock_file"; else rm -f -- "$lock_file"; fi
        [[ $target_existed == true ]] || rmdir -- "$mount_target" >/dev/null 2>&1
        [[ $mount_root_existed == true ]] || rmdir -- "$mount_root" >/dev/null 2>&1
        if [[ $mount_parent_existed == false ]]; then rmdir /mnt/homekhelper >/dev/null 2>&1; fi
        rm -rf -- "$stage_root"
    else
        printf 'Storage mount VM E2E stopped with guest artifacts preserved at %s\n' "$stage_root" >&2
    fi
    exit "$status"
}
trap cleanup EXIT

truncate --size 256M "$image"
loop=$(losetup --find --show "$image")
[[ $loop =~ ^/dev/[A-Za-z0-9._-]+$ ]]
if [[ $filesystem == ext4 ]]; then
    mkfs.ext4 -F -L "hkh-${token}" "$loop" >/dev/null
elif [[ $filesystem == btrfs ]]; then
    mkfs.btrfs -f -L "hkh-${token}" "$loop" >/dev/null
else
    mkfs.ntfs --force --quick --label "hkh-${token}" "$loop" >/dev/null
    modprobe ntfs3
fi
filesystem_uuid=$(blkid --output value --match-tag UUID "$loop")
[[ $filesystem_uuid =~ ^[A-Za-z0-9-]{8,64}$ ]]
# mkfs changes the loop device's filesystem identity after udev's initial add event. Re-run the
# block-device rules so systemd-mount can resolve the same UUID path a real newly formatted disk
# exposes, then wait for udev to finish before exercising the privileged protocol.
udevadm trigger --action=change --subsystem-match=block --sysname-match="${loop##*/}"
udevadm settle --timeout=10
[[ $(readlink -f "/dev/disk/by-uuid/$filesystem_uuid") == "$loop" ]]

mount_request() {
    request_number=$((request_number + 1))
    printf '{"mount_storage":{"command":{"id":"%s","filesystem_uuid":"%s","filesystem":"%s"}}}' \
        "$mount_id" "$filesystem_uuid" "$filesystem" >"$request"
    systemd-run --quiet --wait --pipe --collect --unit="${unit_prefix}-request-${request_number}" \
        --property=PrivateDevices=yes --property=ProtectProc=invisible \
        --property=RestrictAddressFamilies=AF_UNIX --property=User=root --property=Group=root \
        "$helper" apply <"$request"
}

unmount_request() {
    request_number=$((request_number + 1))
    printf '{"unmount_storage":{"command":{"id":"%s"}}}' "$1" >"$request"
    systemd-run --quiet --wait --pipe --collect --unit="${unit_prefix}-request-${request_number}" \
        --property=PrivateDevices=yes --property=ProtectProc=invisible \
        --property=RestrictAddressFamilies=AF_UNIX --property=User=root --property=Group=root \
        "$helper" apply <"$request"
}

recover_request() {
    request_number=$((request_number + 1))
    printf '{"recover_storage_mount":{"command":{"id":"%s"}}}' "$1" >"$request"
    systemd-run --quiet --wait --pipe --collect --unit="${unit_prefix}-request-${request_number}" \
        --property=PrivateDevices=yes --property=ProtectProc=invisible \
        --property=RestrictAddressFamilies=AF_UNIX --property=User=root --property=Group=root \
        "$helper" apply <"$request"
}

list_request() {
    request_number=$((request_number + 1))
    printf '%s' '"list_storage_mounts"' >"$request"
    systemd-run --quiet --wait --pipe --collect --unit="${unit_prefix}-request-${request_number}" \
        --property=PrivateDevices=yes --property=ProtectProc=invisible \
        --property=RestrictAddressFamilies=AF_UNIX --property=User=root --property=Group=root \
        "$helper" apply <"$request"
}

mount_response=$(mount_request)
printf '%s' "$mount_response" | python3 -c \
    'import json,sys; r=json.load(sys.stdin); assert r["storage_mounted"]["id"] == sys.argv[1]; assert r["storage_mounted"]["mount_path"] == sys.argv[2]' \
    "$mount_id" "$mount_target"
mount_is_active=true
list_response=$(list_request)
printf '%s' "$list_response" | python3 -c \
    'import json,sys; r=json.load(sys.stdin); m=r["storage_mounts"]["mounts"]; assert len(m) == 1; assert m[0]["id"] == sys.argv[1]; assert m[0]["filesystem"] == sys.argv[3]; assert m[0]["mount_path"] == sys.argv[2]; assert m[0]["mounted"] is True' \
    "$mount_id" "$mount_target" "$filesystem"
findmnt --mountpoint "$mount_target" --noheadings --output FSTYPE,OPTIONS | \
    python3 -c 'import sys; v=sys.stdin.read().split(); assert v[0] == sys.argv[1]; o=set(v[1].split(",")); assert {"rw","nosuid","nodev","noexec"} <= o' "$filesystem"
printf '%s\n' "storage mount payload ${token}" >"$mount_target/payload.txt"

# A repeated mount with the same identity must be idempotent and preserve the data.
mount_request >/dev/null
[[ $(cat "$mount_target/payload.txt") == "storage mount payload ${token}" ]]

# Simulate systemd dropping the transient mount unit while leaving HomeKhelper's root-owned
# identity record intact. Explicit recovery must prove the same UUID, fs type, major:minor,
# fixed target, unit metadata, and restricted options before mounting it again.
mount_unit=$(systemd-escape --path --suffix=mount "$mount_target")
systemctl stop "$mount_unit"
mount_is_active=false
! mountpoint -q "$mount_target"
list_response=$(list_request)
printf '%s' "$list_response" | python3 -c \
    'import json,sys; m=json.load(sys.stdin)["storage_mounts"]["mounts"]; assert len(m) == 1 and m[0]["id"] == sys.argv[1] and m[0]["mounted"] is False' \
    "$mount_id"
# This is the exact hook run by homekhelper-privileged.service at startup. It must leave
# unregistered or identity-mismatched filesystems alone, and restore this registered guest disk.
"$helper" restore-storage-mounts
mount_is_active=true
mountpoint -q "$mount_target"
[[ $(cat "$mount_target/payload.txt") == "storage mount payload ${token}" ]]
findmnt --mountpoint "$mount_target" --noheadings --output FSTYPE,OPTIONS | \
    python3 -c 'import sys; v=sys.stdin.read().split(); assert v[0] == sys.argv[1]; o=set(v[1].split(",")); assert {"rw","nosuid","nodev","noexec"} <= o' "$filesystem"
recover_response=$(recover_request "$mount_id")
printf '%s' "$recover_response" | python3 -c \
    'import json,sys; assert json.load(sys.stdin)["storage_mount_recovered"]["already_mounted"] is True'

# A different, unregistered id must not detach the active filesystem.
unmount_request "unrelated-${token}" >/dev/null
mountpoint -q "$mount_target"

unmount_response=$(unmount_request "$mount_id")
printf '%s' "$unmount_response" | python3 -c \
    'import json,sys; r=json.load(sys.stdin); assert r["storage_unmounted"]["already_unmounted"] is False'
mount_is_active=false
! mountpoint -q "$mount_target"
list_response=$(list_request)
printf '%s' "$list_response" | python3 -c \
    'import json,sys; assert json.load(sys.stdin)["storage_mounts"]["mounts"] == []'

# The sparse guest image is still intact and may be mounted again using the same stable UUID.
mount_request >/dev/null
mount_is_active=true
[[ $(cat "$mount_target/payload.txt") == "storage mount payload ${token}" ]]
unmount_request "$mount_id" >/dev/null
mount_is_active=false
[[ $(blkid --output value --match-tag UUID "$loop") == "$filesystem_uuid" ]]
[[ $(sha256sum /etc/fstab | cut -d ' ' -f 1) == "$fstab_sha_before" ]]
completed=true
printf 'Storage %s mount/unmount VM integration test passed.\n' "$filesystem"
REMOTE
