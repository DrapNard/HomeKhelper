#!/usr/bin/env bash
# Validate a real cross-filesystem Btrfs workload-volume copy using QCOW2 images attached to
# guest-only NBD devices inside a disposable Debian VM. No host block device is opened or modified.
set -euo pipefail
umask 077

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly runtime_module="$project_root/tools/storage_migration_runtime.py"
readonly runtime="$(python3 "$runtime_module" resolve "${HOMEKHELPER_STORAGE_MIGRATION_RUNTIME:-}")"
readonly helper_bin="${HOMEKHELPER_STORAGE_MIGRATION_HELPER_BIN:-$project_root/target/debug/homekhelper-privileged}"

: "${HOMEKHELPER_RUN_STORAGE_MIGRATION_VM_E2E:?set to 1 to run the disposable VM migration test}"
[[ $HOMEKHELPER_RUN_STORAGE_MIGRATION_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_STORAGE_MIGRATION_VM_E2E must be 1' >&2
    exit 2
}
readonly run_orphan_recovery_e2e="${HOMEKHELPER_RUN_BACKUP_SNAPSHOT_ORPHAN_VM_E2E:-0}"
[[ $run_orphan_recovery_e2e == 0 || $run_orphan_recovery_e2e == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_BACKUP_SNAPSHOT_ORPHAN_VM_E2E must be 0 or 1' >&2
    exit 2
}

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
[[ -d $vm_root && ! -L $vm_root ]] || {
    printf 'storage migration requires an existing disposable Debian QCOW2 VM root: %s\n' "$vm_root" >&2
    exit 2
}
readonly vm_root_real=$(cd -- "$vm_root" && pwd -P)
[[ $(stat -f -c %T -- "$vm_root_real") != tmpfs && $(stat -f -c %T -- "$vm_root_real") != ramfs ]] || {
    printf 'refusing a disposable VM root on memory-backed storage: %s\n' "$vm_root_real" >&2
    exit 2
}
shopt -s nullglob
vm_images=("$vm_root_real"/*.qcow2)
shopt -u nullglob
if ((${#vm_images[@]} == 0)); then
    printf 'no existing disposable QCOW2 VM image was found under %s; no VM will be created\n' "$vm_root_real" >&2
    exit 2
fi
for vm_image in "${vm_images[@]}"; do
    [[ -f $vm_image && ! -L $vm_image ]] || {
        printf 'refusing a non-regular or symlinked VM image: %s\n' "$vm_image" >&2
        exit 2
    }
    # The selected disposable VM may be running and may have a dedicated scratch QCOW2 disk
    # attached. `--force-share` keeps this metadata-only check read-only while allowing QEMU's
    # existing writer lock to remain in place; the test never opens or changes that host image.
    qemu-img info --force-share --output=json -- "$vm_image" | python3 -c 'import json,sys; info=json.load(sys.stdin); sys.exit(0 if info.get("format")=="qcow2" else 1)' || {
        printf 'refusing a VM image that is not valid QCOW2: %s\n' "$vm_image" >&2
        exit 2
    }
done
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly token="$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
readonly remote_root="/var/tmp/homekhelper-storage-copy-${token}"

if [[ $ssh_host != 127.0.0.1 || $ssh_target != root@127.0.0.1 ]]; then
    printf '%s\n' 'storage migration E2E only supports root SSH through the disposable VM loopback port-forward' >&2
    exit 2
fi
if [[ ! $ssh_port =~ ^[0-9]+$ ]] || ((ssh_port < 1 || ssh_port > 65535)); then
    printf '%s\n' 'HOMEKHELPER_VM_SSH_PORT must be a valid TCP port' >&2
    exit 2
fi

[[ -r $ssh_key && -r $ssh_known_hosts ]] || {
    printf 'missing disposable VM SSH key or known-hosts file under %s\n' "$vm_root" >&2
    exit 2
}
[[ -f $helper_bin && ! -L $helper_bin && -x $helper_bin ]] || {
    printf 'migration helper must be an executable regular file: %s\n' "$helper_bin" >&2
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

# Refuse non-VM or non-Debian targets before compiling or copying any helper. All Btrfs format,
# mount and migration operations below use private QCOW2 files created in the guest stage and
# verified NBD attachments. The gate has no external-network operations or host block-device path.
ssh_vm "bash -s -- '$runtime'" <<'PREFLIGHT'
set -euo pipefail
runtime=$1
  virtualization=$(systemd-detect-virt --vm)
  [[ $virtualization == qemu || $virtualization == kvm ]]
  . /etc/os-release
  [[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]]
  [[ -x /usr/bin/homekhelper-privileged ]]
  command -v qemu-img >/dev/null
  command -v qemu-nbd >/dev/null
  command -v modprobe >/dev/null
  command -v blockdev >/dev/null
  command -v mkfs.btrfs >/dev/null
  command -v btrfs >/dev/null
  command -v "$runtime" >/dev/null
  command -v setfacl >/dev/null
  if [[ $runtime == docker ]]; then
    [[ -S /var/run/docker.sock ]]
    env -u DOCKER_CONTEXT DOCKER_HOST=unix:///var/run/docker.sock docker info >/dev/null 2>&1
  else
    env -u DOCKER_CONTEXT -u DOCKER_HOST -u CONTAINER_HOST podman info >/dev/null 2>&1
  fi
  [[ $(df -Pk /var/tmp | awk "NR == 2 {print \$4}") -ge 131072 ]]
  [[ ! -L /var/tmp ]]
PREFLIGHT
ssh_vm "! '$runtime' container inspect 'copy-e2e-$token' >/dev/null 2>&1 && ! '$runtime' image inspect 'homekhelper-storage-copy-e2e:$token' >/dev/null 2>&1"

if [[ -z ${HOMEKHELPER_STORAGE_MIGRATION_HELPER_BIN:-} ]]; then
    nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 cargo build --offline --locked --jobs 1 \
        --manifest-path "$project_root/Cargo.toml" -p homekhelper-privileged --bin homekhelper-privileged
fi

ssh_vm "test ! -e '$remote_root' && install -d -o root -g root -m 0700 '$remote_root'"
scp_vm "$helper_bin" "$ssh_target:$remote_root/helper"
scp_vm "$runtime_module" "$ssh_target:$remote_root/runtime.py"
ssh_vm "bash -s -- '$remote_root' '$token' '$run_orphan_recovery_e2e' '$runtime'" <<'REMOTE'
set -euo pipefail
umask 077
trap 'status=$?; printf "storage migration guest failed: %s (status %s)\\n" "$BASH_COMMAND" "$status" >&2' ERR
stage=$1
token=$2
run_orphan_recovery_e2e=$3
runtime=$4
[[ $token =~ ^[a-f0-9]{12}$ && $stage == "/var/tmp/homekhelper-storage-copy-$token" ]]
[[ $runtime == docker || $runtime == podman ]]
if [[ $runtime == docker ]]; then
  unset DOCKER_CONTEXT
  export DOCKER_HOST=unix:///var/run/docker.sock
else
  unset DOCKER_CONTEXT DOCKER_HOST CONTAINER_HOST
fi
if [[ $run_orphan_recovery_e2e == 1 ]]; then
  guest_virtualization=$(systemd-detect-virt --vm)
  [[ $guest_virtualization == qemu || $guest_virtualization == kvm ]]
  . /etc/os-release
  [[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]]
fi
readonly helper="$stage/helper"
readonly runtime_config="$stage/runtime.py"
readonly work="$stage/data"
readonly registry=/etc/homekhelper/container-volume-roots.json
readonly lock=/etc/homekhelper/.container-volume-roots.lock
readonly operation_lock_prefix="/etc/homekhelper/.container-volume-operation-copy-e2e-${token}"
readonly registry_backup="$stage/registry.backup"
readonly lock_backup="$stage/lock.backup"
readonly source_image="$work/source.qcow2"
readonly target_image="$work/target.qcow2"
readonly source_mount="$work/source-mount"
readonly target_mount="$work/target-mount"
readonly source_root_id="copy-src-$token"
readonly target_root_id="copy-dst-$token"
readonly container_id="copy-e2e-$token"
readonly runtime_image="homekhelper-storage-copy-e2e:$token"
readonly volume_name=config
readonly source_data="$source_mount/.homekhelper/containers/$container_id/$volume_name"
readonly target_data="$target_mount/.homekhelper/containers/$container_id/$volume_name"
readonly retirement_container_id="${container_id}-retire"
readonly retirement_source_data="$source_mount/.homekhelper/containers/$retirement_container_id/$volume_name"
readonly retirement_target_data="$target_mount/.homekhelper/containers/$retirement_container_id/$volume_name"
readonly source_failure_data="$source_mount/.homekhelper/containers/$container_id/failure-data"
readonly target_failure_data="$target_mount/.homekhelper/containers/$container_id/failure-data"
readonly backup_snapshot_source="$source_mount/.homekhelper/containers/$container_id/backup-test"
registry_saved=false
lock_saved=false
operation_locks_owned=false
registry_written=false
mounted_source=false
mounted_target=false
source_nbd=''
target_nbd=''
source_nbd_attached=false
target_nbd_attached=false
guest_clock_changed=false
guest_original_epoch=''
readonly default_volume_state=/var/lib/homekhelper-privileged
readonly default_volume_root=$default_volume_state/containers
default_volume_state_created=false
default_volume_root_created=false

normalize_request_runtime() {
  local request=$1 normalized
  normalized="${request}.runtime-normalized"
  python3 "$runtime_config" rewrite "$runtime" "$request" > "$normalized"
  mv -fT -- "$normalized" "$request"
}

apply_helper_request() {
  local request=$1
  normalize_request_runtime "$request"
  "$helper" apply < "$request"
}

cleanup() {
  status=$?
  preserve_stage=false
  trap - EXIT
  set +e
  if [[ $guest_clock_changed == true ]]; then
    if ! date --set="@$guest_original_epoch" >/dev/null 2>&1; then
      printf '%s\n' 'could not restore the disposable guest clock; preserving the guest stage' >&2
      status=1
      preserve_stage=true
    fi
    guest_clock_changed=false
  fi
  "$runtime" rm --force "$container_id" >/dev/null 2>&1
  "$runtime" image rm "homekhelper-storage-copy-e2e:$token" >/dev/null 2>&1
  if [[ $mounted_target == true ]]; then umount "$target_mount" || status=1; fi
  if [[ $mounted_source == true ]]; then umount "$source_mount" || status=1; fi
  if [[ $registry_saved == true ]]; then
    mv -fT -- "$registry_backup" "$registry"
  elif [[ $registry_written == true ]]; then
    rm -f -- "$registry"
  fi
  if [[ $lock_saved == true ]]; then
    mv -fT -- "$lock_backup" "$lock"
  elif [[ -e $lock && -f $lock ]]; then
    rm -f -- "$lock"
  fi
  if [[ $operation_locks_owned == true ]]; then
    shopt -s nullglob
    test_operation_locks=("${operation_lock_prefix}"*.lock)
    shopt -u nullglob
    for runtime_lock in "${test_operation_locks[@]}"; do
      if [[ -f $runtime_lock && ! -L $runtime_lock ]]; then
        rm -f -- "$runtime_lock" || { status=1; preserve_stage=true; }
      else
        printf 'refusing to remove unexpected storage-migration lock path: %s\n' "$runtime_lock" >&2
        status=1
        preserve_stage=true
      fi
    done
  fi
  if [[ $default_volume_root_created == true ]]; then
    if rmdir -- "$default_volume_root"; then
      default_volume_root_created=false
    else
      status=1
      preserve_stage=true
    fi
  fi
  if [[ $default_volume_state_created == true ]]; then
    if rmdir -- "$default_volume_state"; then
      default_volume_state_created=false
    else
      status=1
      preserve_stage=true
    fi
  fi
  if [[ -d $stage && ! -L $stage && $stage == "/var/tmp/homekhelper-storage-copy-$token" ]]; then
    local_mounts=''
    if mountpoint -q "$target_mount" || mountpoint -q "$source_mount"; then
      local_mounts=mounted
    fi
    if [[ -z $local_mounts && $target_nbd_attached == true ]]; then
      if disconnect_owned_nbd "$target_nbd" "$target_image"; then
        target_nbd_attached=false
      else
        local_mounts=nbd-attached
      fi
    fi
    if [[ -z $local_mounts && $source_nbd_attached == true ]]; then
      if disconnect_owned_nbd "$source_nbd" "$source_image"; then
        source_nbd_attached=false
      else
        local_mounts=nbd-attached
      fi
    fi
    if [[ -z $local_mounts && $preserve_stage == false ]]; then
      rm -rf -- "$stage"
    else
      printf 'preserving guest stage because cleanup was incomplete: %s (%s)\n' \
        "$stage" "${local_mounts:-guest clock restoration failed}" >&2
      status=1
    fi
  fi
  exit "$status"
}
trap cleanup EXIT

shopt -s nullglob
preexisting_operation_locks=("${operation_lock_prefix}"*.lock)
shopt -u nullglob
((${#preexisting_operation_locks[@]} == 0)) || {
  printf 'refusing token collision with pre-existing managed-volume operation lock: %s\n' \
    "${preexisting_operation_locks[0]}" >&2
  exit 1
}
operation_locks_owned=true

disconnect_owned_nbd() {
  local device=$1 image=$2 block_name sysfs pid command_line
  [[ -b $device ]] || return 1
  block_name=${device##*/}
  sysfs="/sys/block/$block_name"
  [[ -r $sysfs/pid && -r $sysfs/size ]] || return 1
  pid=$(<"$sysfs/pid")
  if [[ $pid == 0 && $(<"$sysfs/size") == 0 ]]; then
    return 0
  fi
  [[ $pid =~ ^[1-9][0-9]*$ && -r /proc/$pid/cmdline ]] || return 1
  command_line=$(tr '\0' ' ' < "/proc/$pid/cmdline")
  [[ $command_line == *"$image"* ]] || return 1
  qemu-nbd --disconnect "$device"
}

[[ -x $helper && -d /etc/homekhelper && ! -L /etc/homekhelper ]]
command -v setfacl >/dev/null
command -v runuser >/dev/null
id homekhelper >/dev/null
# A freshly provisioned Debian guest does not have the installer-created default managed-volume
# root. The helper's orphan inventory always checks that root before considering named roots, so
# create the same root-owned private directory tree the package installer provides.
for directory in "$default_volume_state" "$default_volume_root"; do
  directory_mode=700
  [[ $directory != "$default_volume_state" ]] || directory_mode=710
  if [[ ! -e $directory && ! -L $directory ]]; then
    install -d -o root -g root -m "$directory_mode" -- "$directory"
    if [[ $directory == "$default_volume_root" ]]; then
      default_volume_root_created=true
    else
      default_volume_state_created=true
      setfacl -m u:homekhelper:--x -- "$directory"
    fi
  fi
  [[ -d $directory && ! -L $directory && $(stat -c '%u:%g:%a' -- "$directory") == "0:0:$directory_mode" ]]
  if [[ $directory == "$default_volume_state" ]]; then
    getfacl -cp -- "$directory" | grep -Fxq 'user:homekhelper:--x'
  fi
done
[[ ! -e $work && ! -L $work ]]
install -d -o root -g root -m 0700 "$work" "$source_mount" "$target_mount"
# The fixture's parent directories are intentionally private. Grant only traversal to the
# service identity for the duration of this guest test so its snapshot-read assertion exercises
# the exact service-only ACL path without opening the source roots themselves.
setfacl -m u:homekhelper:--x "$stage" "$work"
if [[ -e $registry ]]; then
  [[ -f $registry && ! -L $registry ]]
  cp -a -- "$registry" "$registry_backup"
  registry_saved=true
fi
if [[ -e $lock ]]; then
  [[ -f $lock && ! -L $lock ]]
  cp -a -- "$lock" "$lock_backup"
  lock_saved=true
fi
# Both QCOW2 files live inside this uniquely named guest-only stage. Never choose a connected NBD
# device: the guest kernel must report zero capacity. Kernels that expose an NBD `pid` attribute
# must report no owner as well; Debian's current cloud kernel omits that optional attribute.
modprobe nbd max_part=0
udevadm settle
find_free_nbd_device() {
  local exclude=${1:-} sysfs block_name device
  for sysfs in /sys/block/nbd[0-9]*; do
    [[ -r $sysfs/size && $(<"$sysfs/size") == 0 ]] || continue
    if [[ -r $sysfs/pid ]]; then
      [[ $(<"$sysfs/pid") == 0 ]] || continue
    fi
    block_name=${sysfs##*/}
    device="/dev/$block_name"
    [[ $device != "$exclude" ]] || continue
    [[ -b $device ]] || continue
    printf '%s\n' "$device"
    return 0
  done
  return 1
}
source_nbd=$(find_free_nbd_device)
target_nbd=$(find_free_nbd_device "$source_nbd")
[[ -n $source_nbd && -n $target_nbd && $source_nbd != "$target_nbd" ]]
[[ ! -e $source_image && ! -L $source_image && ! -e $target_image && ! -L $target_image ]]
qemu-img create --quiet -f qcow2 "$source_image" 320M
qemu-img create --quiet -f qcow2 "$target_image" 320M
python3 - "$source_image" "$target_image" <<'PY'
import json
import subprocess
import sys

for image in sys.argv[1:]:
    info = json.loads(subprocess.check_output(["qemu-img", "info", "--output=json", image]))
    if (
        info.get("format") != "qcow2"
        or info.get("virtual-size") != 320 * 1024 * 1024
        or info.get("backing-filename") is not None
    ):
        raise SystemExit(f"test image is not the expected 320 MiB QCOW2: {image}")
PY
source_nbd_attached=true
qemu-nbd --connect="$source_nbd" --format=qcow2 "$source_image"
target_nbd_attached=true
qemu-nbd --connect="$target_nbd" --format=qcow2 "$target_image"
udevadm settle
for device in "$source_nbd" "$target_nbd"; do
  block_name=${device##*/}
  device_image=$source_image
  [[ $device == "$source_nbd" ]] || device_image=$target_image
  [[ $(blockdev --getsize64 "$device") == 335544320 ]]
  device_pid=$(<"/sys/block/$block_name/pid")
  [[ $device_pid =~ ^[1-9][0-9]*$ && -r /proc/$device_pid/cmdline ]]
  tr '\0' ' ' < "/proc/$device_pid/cmdline" | grep --fixed-strings --quiet -- "$device_image"
done
mkfs.btrfs --force --quiet "$source_nbd"
mkfs.btrfs --force --quiet "$target_nbd"
mount -t btrfs -o nosuid,nodev,noexec "$source_nbd" "$source_mount"
mounted_source=true
mount -t btrfs -o nosuid,nodev,noexec "$target_nbd" "$target_mount"
mounted_target=true
chmod 0700 "$source_mount" "$target_mount"
install -d -o root -g root -m 0700 "$source_mount/.homekhelper/containers" \
  "$target_mount/.homekhelper/containers"
chmod 0700 "$source_mount/.homekhelper" "$target_mount/.homekhelper"
# Mounting the guest-only Btrfs filesystems replaces the underlying directories and their ACLs.
# Reapply traversal grants afterwards so the daemon can reach the narrowly ACL-authorized lease.
setfacl -m u:homekhelper:--x "$stage" "$work" "$source_mount" "$target_mount"
btrfs subvolume create "$source_mount/.homekhelper/containers/$container_id" >/dev/null
btrfs subvolume create "$source_data" >/dev/null
printf 'homekhelper btrfs migration fixture %s\n' "$token" > "$source_data/config.txt"
chmod 0640 "$source_data/config.txt"
ln -s config.txt "$source_data/current"
ln "$source_data/config.txt" "$source_data/config-hardlink"
btrfs subvolume create "$source_failure_data" >/dev/null
printf 'failure cleanup fixture %s\n' "$token" > "$source_failure_data/sentinel.txt"
btrfs subvolume create "$backup_snapshot_source" >/dev/null
printf 'before snapshot %s\n' "$token" > "$backup_snapshot_source/payload.txt"
python3 - "$source_data/config.txt" <<'PY'
import os
import struct
import sys

os.setxattr(sys.argv[1], "user.homekhelper-migration-test", b"xattr-preserved")

undefined_id = 0xFFFFFFFF

def acl_entry(tag, permission, identifier=undefined_id):
    return struct.pack("<HHI", tag, permission, identifier)

version = struct.pack("<I", 2)
access_acl = version + b"".join(
    [
        acl_entry(0x01, 0x06),  # ACL_USER_OBJ: rw-
        acl_entry(0x02, 0x04, 12345),  # ACL_USER: r--
        acl_entry(0x04, 0x00),  # ACL_GROUP_OBJ: ---
        acl_entry(0x10, 0x04),  # ACL_MASK: r--
        acl_entry(0x20, 0x00),  # ACL_OTHER: ---
    ]
)
default_acl = version + b"".join(
    [
        acl_entry(0x01, 0x07),  # ACL_USER_OBJ: rwx
        acl_entry(0x02, 0x05, 12345),  # ACL_USER: r-x
        acl_entry(0x04, 0x05),  # ACL_GROUP_OBJ: r-x
        acl_entry(0x10, 0x05),  # ACL_MASK: r-x
        acl_entry(0x20, 0x00),  # ACL_OTHER: ---
    ]
)
os.setxattr(sys.argv[1], "system.posix_acl_access", access_acl)
os.setxattr(os.path.dirname(sys.argv[1]), "system.posix_acl_default", default_acl)
PY

registry_written=true
printf '%s\n' 'Checking managed-root directory ownership before helper invocation:'
stat --format='%a:%u:%g %n' "$source_mount" "$source_mount/.homekhelper" \
  "$source_mount/.homekhelper/containers" "$target_mount" "$target_mount/.homekhelper" \
  "$target_mount/.homekhelper/containers"
python3 - "$registry" "$source_root_id" "$target_root_id" "$source_mount" "$target_mount" "$token" <<'PY'
import json
import os
import sys

path, source_id, target_id, source_mount, target_mount, token = sys.argv[1:]
roots = json.load(open(path, encoding="utf-8"))["roots"] if os.path.exists(path) else {}
if source_id in roots or target_id in roots:
    raise SystemExit("temporary root identifier unexpectedly already exists")
roots[source_id] = os.path.join(source_mount, ".homekhelper", "containers")
roots[target_id] = os.path.join(target_mount, ".homekhelper", "containers")
temporary = f"{path}.storage-copy-e2e-{token}.tmp"
descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as registry:
    json.dump({"roots": roots}, registry, separators=(",", ":"))
    registry.flush()
    os.fsync(registry.fileno())
os.replace(temporary, path)
directory_fd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
os.fsync(directory_fd)
os.close(directory_fd)
PY

python3 - "$stage/request.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

path, container, source, target = sys.argv[1:]
request = {
    "copy_managed_volume": {
        "copy": {
            "runtime": "docker",
            "container": container,
            "volume": "config",
            "source_root": source,
            "target_root": target,
            "compression": "zstd",
            "confirmation": f"COPY MANAGED VOLUME {container}/config FROM {source} TO {target}",
        }
    }
}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
python3 - "$stage/failure-request.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

path, container, source, target = sys.argv[1:]
request = {
    "copy_managed_volume": {
        "copy": {
            "runtime": "docker",
            "container": container,
            "volume": "failure-data",
            "source_root": source,
            "target_root": target,
            "confirmation": f"COPY MANAGED VOLUME {container}/failure-data FROM {source} TO {target}",
        }
    }
}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
python3 - "$stage/interrupted-request.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

path, container, source, target = sys.argv[1:]
request = {
    "copy_managed_volume": {
        "copy": {
            "runtime": "docker",
            "container": container,
            "volume": "interrupted-data",
            "source_root": source,
            "target_root": target,
            "confirmation": f"COPY MANAGED VOLUME {container}/interrupted-data FROM {source} TO {target}",
        }
    }
}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
printf '%s\n' 'Applying managed-volume copy request.'
apply_helper_request "$stage/request.json" > "$stage/response.json"
cat -- "$stage/response.json"
copy_receipt=$(python3 - "$stage/response.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

raw = open(sys.argv[1], encoding="utf-8").read()
lines = [line for line in raw.splitlines() if line.strip()]
if not lines:
    raise SystemExit("migration helper returned an empty response")
response = json.loads(lines[-1])
expected = {
    "managed_volume_copied": {
        "container": sys.argv[2],
        "volume": "config",
        "source_root": sys.argv[3],
        "target_root": sys.argv[4],
    }
}
actual = response.get("managed_volume_copied") if isinstance(response, dict) else None
if not isinstance(actual, dict) or any(actual.get(key) != value for key, value in expected["managed_volume_copied"].items()):
    raise SystemExit(f"unexpected migration result: {response!r}")
receipt = actual.get("target_subvolume_uuid")
if not isinstance(receipt, str):
    raise SystemExit("migration result omitted its target subvolume UUID receipt")
print(receipt)
PY
)
[[ $copy_receipt =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]

test -f "$source_data/config.txt"
test -f "$target_data/config.txt"
cmp -- "$source_data/config.txt" "$target_data/config.txt"
test "$(stat --format='%a' "$target_data/config.txt")" = 640
test "$(stat --format='%u:%g' "$target_data/config.txt")" = 0:0
test "$(stat --format='%i' "$target_data/config.txt")" = "$(stat --format='%i' "$target_data/config-hardlink")"
test "$(readlink -- "$target_data/current")" = config.txt
python3 - "$target_data/config.txt" <<'PY'
import os
import struct
import sys

if os.getxattr(sys.argv[1], "user.homekhelper-migration-test") != b"xattr-preserved":
    raise SystemExit("user xattr was not preserved")

undefined_id = 0xFFFFFFFF

def acl_entry(tag, permission, identifier=undefined_id):
    return struct.pack("<HHI", tag, permission, identifier)

version = struct.pack("<I", 2)
expected_access_acl = version + b"".join(
    [
        acl_entry(0x01, 0x06),
        acl_entry(0x02, 0x04, 12345),
        acl_entry(0x04, 0x00),
        acl_entry(0x10, 0x04),
        acl_entry(0x20, 0x00),
    ]
)
expected_default_acl = version + b"".join(
    [
        acl_entry(0x01, 0x07),
        acl_entry(0x02, 0x05, 12345),
        acl_entry(0x04, 0x05),
        acl_entry(0x10, 0x05),
        acl_entry(0x20, 0x00),
    ]
)
if os.getxattr(sys.argv[1], "system.posix_acl_access") != expected_access_acl:
    raise SystemExit("POSIX access ACL was not preserved")
if os.getxattr(os.path.dirname(sys.argv[1]), "system.posix_acl_default") != expected_default_acl:
    raise SystemExit("POSIX default ACL was not preserved")
PY
btrfs subvolume show "$source_data" >/dev/null
btrfs subvolume show "$target_data" >/dev/null
test "$(btrfs property get "$target_data" ro | cut -d= -f2)" = false
test "$(btrfs property get "$target_data" compression | cut -d= -f2)" = zstd
test "$(find "$source_mount/.homekhelper/containers/$container_id" -maxdepth 1 -name 'homekhelper-copy-*' | wc -l)" = 0
test "$(find "$target_mount/.homekhelper/containers/$container_id" -maxdepth 1 -name 'homekhelper-copy-*' | wc -l)" = 0

# A receipt-bound rollback must refuse an active workload and a substituted target UUID, retain
# the source in both cases, and delete only the exact copied destination after confirmation.
mkdir "$work/runtime-root"
printf 'local rollback test image %s\n' "$token" > "$work/runtime-root/marker"
tar --create --file "$work/runtime-image.tar" --directory "$work/runtime-root" .
"$runtime" import "$work/runtime-image.tar" "$runtime_image" >/dev/null
"$runtime" create --name "$container_id" --network none --restart=no "$runtime_image" \
  /bin/sh -c 'sleep 600' >/dev/null
if [[ ${copy_receipt: -1} == 0 ]]; then
  wrong_receipt="${copy_receipt%?}1"
else
  wrong_receipt="${copy_receipt%?}0"
fi
[[ $wrong_receipt != "$copy_receipt" ]]
python3 - "$stage/rollback-active-request.json" "$container_id" "$source_root_id" "$target_root_id" "$wrong_receipt" <<'PY'
import json
import sys

path, container, source, target, receipt = sys.argv[1:]
rollback = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "target_subvolume_uuid": receipt,
    "confirmation": f"ROLL BACK MANAGED VOLUME COPY {container}/config FROM {source} TO {target} UUID {receipt}",
}
with open(path, "x", encoding="utf-8") as output:
    json.dump({"rollback_managed_volume_copy": {"rollback": rollback}}, output, separators=(",", ":"))
PY
if apply_helper_request "$stage/rollback-active-request.json" > "$stage/rollback-active-response.json" 2>&1; then
  echo 'managed-volume rollback unexpectedly removed a destination with a matching live workload' >&2
  exit 1
fi
test -f "$source_data/config.txt"
test -f "$target_data/config.txt"
"$runtime" rm "$container_id" >/dev/null
python3 - "$stage/rollback-wrong-receipt-request.json" "$container_id" "$source_root_id" "$target_root_id" "$wrong_receipt" <<'PY'
import json
import sys

path, container, source, target, receipt = sys.argv[1:]
rollback = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "target_subvolume_uuid": receipt,
    "confirmation": f"ROLL BACK MANAGED VOLUME COPY {container}/config FROM {source} TO {target} UUID {receipt}",
}
with open(path, "x", encoding="utf-8") as output:
    json.dump({"rollback_managed_volume_copy": {"rollback": rollback}}, output, separators=(",", ":"))
PY
if apply_helper_request "$stage/rollback-wrong-receipt-request.json" > "$stage/rollback-wrong-receipt-response.json" 2>&1; then
  echo 'managed-volume rollback unexpectedly accepted a different destination UUID' >&2
  exit 1
fi
test -f "$source_data/config.txt"
test -f "$target_data/config.txt"
python3 - "$stage/rollback-request.json" "$container_id" "$source_root_id" "$target_root_id" "$copy_receipt" <<'PY'
import json
import sys

path, container, source, target, receipt = sys.argv[1:]
rollback = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "target_subvolume_uuid": receipt,
    "confirmation": f"ROLL BACK MANAGED VOLUME COPY {container}/config FROM {source} TO {target} UUID {receipt}",
}
with open(path, "x", encoding="utf-8") as output:
    json.dump({"rollback_managed_volume_copy": {"rollback": rollback}}, output, separators=(",", ":"))
PY
printf '%s\n' 'Applying receipt-bound rollback request.'
apply_helper_request "$stage/rollback-request.json" > "$stage/rollback-response.json"
cat -- "$stage/rollback-response.json"
python3 - "$stage/rollback-response.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))
expected = {
    "managed_volume_copy_rolled_back": {
        "container": sys.argv[2],
        "volume": "config",
        "source_root": sys.argv[3],
        "target_root": sys.argv[4],
        "already_rolled_back": False,
    }
}
if response != expected:
    raise SystemExit(f"unexpected managed-volume rollback result: {response!r}")
PY
test -f "$source_data/config.txt"
test ! -e "$target_data"

# Replace a copied destination at the same path with a new subvolume. Both destructive requests
# must compare the receipt with the live Btrfs UUID and preserve the replacement and source.
readonly replacement_container_id="${container_id}-replace"
readonly replacement_source_container="$source_mount/.homekhelper/containers/$replacement_container_id"
readonly replacement_target_container="$target_mount/.homekhelper/containers/$replacement_container_id"
readonly replacement_source_data="$replacement_source_container/$volume_name"
readonly replacement_target_data="$replacement_target_container/$volume_name"
btrfs subvolume create "$replacement_source_container" >/dev/null
btrfs subvolume create "$replacement_target_container" >/dev/null
btrfs subvolume create "$replacement_source_data" >/dev/null
printf 'receipt replacement fixture %s\n' "$token" > "$replacement_source_data/original.txt"
python3 - "$stage/replacement-copy-request.json" "$replacement_container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

path, container, source, target = sys.argv[1:]
copy = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "confirmation": f"COPY MANAGED VOLUME {container}/config FROM {source} TO {target}",
}
with open(path, "x", encoding="utf-8") as output:
    json.dump({"copy_managed_volume": {"copy": copy}}, output, separators=(",", ":"))
PY
apply_helper_request "$stage/replacement-copy-request.json" > "$stage/replacement-copy-response.json"
replacement_receipt=$(python3 - "$stage/replacement-copy-response.json" "$replacement_container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))
result = response.get("managed_volume_copied")
if not isinstance(result, dict) or any(
    result.get(key) != value
    for key, value in zip(("container", "source_root", "target_root"), sys.argv[2:])
):
    raise SystemExit(f"unexpected replacement fixture copy result: {response!r}")
receipt = result.get("target_subvolume_uuid")
if not isinstance(receipt, str):
    raise SystemExit("replacement fixture copy omitted its UUID receipt")
print(receipt)
PY
)
[[ $replacement_receipt =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]
btrfs subvolume delete "$replacement_target_data" >/dev/null
btrfs subvolume create "$replacement_target_data" >/dev/null
printf 'replacement data must survive stale receipts %s\n' "$token" > "$replacement_target_data/replacement.txt"
replacement_uuid=$(btrfs subvolume show "$replacement_target_data" | awk '$1 == "UUID:" { print $2 }')
[[ $replacement_uuid =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]
[[ $replacement_uuid != "$replacement_receipt" ]]
python3 - "$stage" "$replacement_container_id" "$source_root_id" "$target_root_id" "$replacement_receipt" <<'PY'
import json
import sys

directory, container, source, target, receipt = sys.argv[1:]
rollback = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "target_subvolume_uuid": receipt,
    "confirmation": f"ROLL BACK MANAGED VOLUME COPY {container}/config FROM {source} TO {target} UUID {receipt}",
}
retirement = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "target_subvolume_uuid": receipt,
    "confirmation": f"RETIRE OLD MANAGED VOLUME {container}/config FROM {source} AFTER COPY TO {target} UUID {receipt}",
}
with open(f"{directory}/stale-rollback_managed_volume_copy-request.json", "x", encoding="utf-8") as output:
    json.dump({"rollback_managed_volume_copy": {"rollback": rollback}}, output, separators=(",", ":"))
with open(f"{directory}/stale-retire_managed_volume-request.json", "x", encoding="utf-8") as output:
    json.dump({"retire_managed_volume": {"retirement": retirement}}, output, separators=(",", ":"))
PY
for operation in rollback_managed_volume_copy retire_managed_volume; do
  case "$operation" in
    rollback_managed_volume_copy)
      expected_rejection='remove only the destination identified by the copy receipt'
      ;;
    retire_managed_volume)
      expected_rejection='retire old managed application volume after receipt-verified migration'
      ;;
  esac
  if apply_helper_request "$stage/stale-$operation-request.json" > "$stage/stale-$operation-response.json" 2>&1; then
    printf 'managed-volume %s unexpectedly accepted a receipt for a replaced target\n' "$operation" >&2
    exit 1
  fi
  # The helper exposes the outer operation context; its focused unit tests separately assert the
  # inner UUID-mismatch error. Here also prove the replacement reaches the destructive guard.
  if ! grep -Fq "$expected_rejection" "$stage/stale-$operation-response.json"; then
    printf 'managed-volume %s was rejected for an unexpected reason:\n' "$operation" >&2
    cat "$stage/stale-$operation-response.json" >&2
    exit 1
  fi
  test -f "$replacement_source_data/original.txt"
  test -f "$replacement_target_data/replacement.txt"
done
btrfs subvolume delete "$replacement_target_data" >/dev/null
btrfs subvolume delete "$replacement_source_data" >/dev/null
btrfs subvolume delete "$replacement_target_container" >/dev/null
btrfs subvolume delete "$replacement_source_container" >/dev/null

# A confirmed move may retire only the old source after the matching receipt is verified.
btrfs subvolume create "$source_mount/.homekhelper/containers/$retirement_container_id" >/dev/null
btrfs subvolume create "$target_mount/.homekhelper/containers/$retirement_container_id" >/dev/null
btrfs subvolume create "$retirement_source_data" >/dev/null
printf 'retirement receipt fixture %s\n' "$token" > "$retirement_source_data/config.txt"
python3 - "$stage/retirement-copy-request.json" "$retirement_container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

path, container, source, target = sys.argv[1:]
copy = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "compression": "zstd",
    "confirmation": f"COPY MANAGED VOLUME {container}/config FROM {source} TO {target}",
}
with open(path, "x", encoding="utf-8") as output:
    json.dump({"copy_managed_volume": {"copy": copy}}, output, separators=(",", ":"))
PY
apply_helper_request "$stage/retirement-copy-request.json" > "$stage/retirement-copy-response.json"
retirement_receipt=$(python3 - "$stage/retirement-copy-response.json" "$retirement_container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))
result = response.get("managed_volume_copied")
if not isinstance(result, dict) or any(
    result.get(key) != value
    for key, value in zip(("container", "source_root", "target_root"), sys.argv[2:])
):
    raise SystemExit(f"unexpected retirement copy result: {response!r}")
receipt = result.get("target_subvolume_uuid")
if not isinstance(receipt, str):
    raise SystemExit("retirement copy omitted its target subvolume UUID")
print(receipt)
PY
)
[[ $retirement_receipt =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]
if [[ ${retirement_receipt: -1} == 0 ]]; then
  wrong_retirement_receipt="${retirement_receipt%?}1"
else
  wrong_retirement_receipt="${retirement_receipt%?}0"
fi
[[ $wrong_retirement_receipt != "$retirement_receipt" ]]
python3 - "$stage/retirement-wrong-receipt-request.json" "$retirement_container_id" "$source_root_id" "$target_root_id" "$wrong_retirement_receipt" <<'PY'
import json
import sys

path, container, source, target, receipt = sys.argv[1:]
retirement = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "target_subvolume_uuid": receipt,
    "confirmation": f"RETIRE OLD MANAGED VOLUME {container}/config FROM {source} AFTER COPY TO {target} UUID {receipt}",
}
with open(path, "x", encoding="utf-8") as output:
    json.dump({"retire_managed_volume": {"retirement": retirement}}, output, separators=(",", ":"))
PY
if apply_helper_request "$stage/retirement-wrong-receipt-request.json" > "$stage/retirement-wrong-receipt-response.json" 2>&1; then
  echo 'managed-volume retirement unexpectedly accepted a substituted destination UUID' >&2
  exit 1
fi
test -f "$retirement_source_data/config.txt"
test -f "$retirement_target_data/config.txt"
python3 - "$stage/retirement-request.json" "$retirement_container_id" "$source_root_id" "$target_root_id" "$retirement_receipt" <<'PY'
import json
import sys

path, container, source, target, receipt = sys.argv[1:]
retirement = {
    "runtime": "docker",
    "container": container,
    "volume": "config",
    "source_root": source,
    "target_root": target,
    "target_subvolume_uuid": receipt,
    "confirmation": f"RETIRE OLD MANAGED VOLUME {container}/config FROM {source} AFTER COPY TO {target} UUID {receipt}",
}
with open(path, "x", encoding="utf-8") as output:
    json.dump({"retire_managed_volume": {"retirement": retirement}}, output, separators=(",", ":"))
PY
apply_helper_request "$stage/retirement-request.json" > "$stage/retirement-response.json"
python3 - "$stage/retirement-response.json" "$retirement_container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))
expected = {
    "managed_volume_retired": {
        "container": sys.argv[2],
        "volume": "config",
        "source_root": sys.argv[3],
        "target_root": sys.argv[4],
    }
}
if response != expected:
    raise SystemExit(f"unexpected managed-volume retirement result: {response!r}")
PY
test ! -e "$retirement_source_data"
test -f "$retirement_target_data/config.txt"
# Keep the retirement fixture separate from the later copy and occupied-target scenarios.
btrfs subvolume delete "$retirement_target_data" >/dev/null
btrfs subvolume delete "$target_mount/.homekhelper/containers/$retirement_container_id" >/dev/null

# A managed-volume backup lease gives the daemon one exact, read-only point-in-time tree. The
# source is deliberately changed while the lease exists to prove the snapshot remains stable.
python3 - "$stage/backup-snapshot-request.json" "$source_root_id" "$container_id" <<'PY'
import json
import sys
import uuid

path, root, app = sys.argv[1:]
request = {
    "create_managed_backup_snapshot": {
        "source": {
            "storage_root_id": root,
            "app_id": app,
            "volume_id": "backup-test",
        },
        "lease_id": str(uuid.uuid4()),
    }
}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
printf '%s\n' 'Creating managed backup snapshot lease.'
apply_helper_request "$stage/backup-snapshot-request.json" > "$stage/backup-snapshot-response.json"
cat -- "$stage/backup-snapshot-response.json"
read -r backup_lease_id backup_snapshot_path < <(python3 - "$stage/backup-snapshot-response.json" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))["managed_backup_snapshot_created"]["lease"]
print(response["lease_id"], response["snapshot_path"])
PY
)
[[ $backup_lease_id =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]
[[ $backup_snapshot_path == "$source_mount/.homekhelper/backup-snapshots/$backup_lease_id" ]]
test "$(btrfs property get "$backup_snapshot_path" ro | cut -d= -f2)" = true
[[ $(runuser -u homekhelper -- cat "$backup_snapshot_path/payload.txt") == "before snapshot ${token}" ]]
printf 'after snapshot %s\n' "$token" > "$backup_snapshot_source/payload.txt"
[[ $(cat "$backup_snapshot_source/payload.txt") == "after snapshot ${token}" ]]
[[ $(runuser -u homekhelper -- cat "$backup_snapshot_path/payload.txt") == "before snapshot ${token}" ]]
python3 - "$stage/backup-snapshot-release-request.json" "$backup_lease_id" <<'PY'
import json
import sys

path, lease_id = sys.argv[1:]
with open(path, "x", encoding="utf-8") as output:
    json.dump({"release_managed_backup_snapshot": {"lease_id": lease_id}}, output, separators=(",", ":"))
PY
apply_helper_request "$stage/backup-snapshot-release-request.json" > "$stage/backup-snapshot-release-response.json"
python3 - "$stage/backup-snapshot-release-response.json" "$backup_lease_id" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))["managed_backup_snapshot_released"]
if response != {"lease_id": sys.argv[2], "already_released": False}:
    raise SystemExit(f"unexpected snapshot release result: {response!r}")
PY
test ! -e "$backup_snapshot_path"
[[ $(cat "$backup_snapshot_source/payload.txt") == "after snapshot ${token}" ]]
apply_helper_request "$stage/backup-snapshot-release-request.json" > "$stage/backup-snapshot-release-retry.json"
python3 - "$stage/backup-snapshot-release-retry.json" "$backup_lease_id" <<'PY'
import json
import sys

response = json.load(open(sys.argv[1], encoding="utf-8"))["managed_backup_snapshot_released"]
if response != {"lease_id": sys.argv[2], "already_released": True}:
    raise SystemExit(f"snapshot release retry was not idempotent: {response!r}")
PY

btrfs subvolume create "$target_mount/.homekhelper/containers/$container_id" >/dev/null
btrfs subvolume create "$target_data" >/dev/null
printf 'occupied target %s\n' "$token" > "$target_data/marker.txt"
if apply_helper_request "$stage/request.json" >/dev/null 2>&1; then
  echo 'managed-volume copy unexpectedly replaced an existing destination' >&2
  exit 1
fi
test -f "$target_data/marker.txt"
btrfs subvolume delete "$target_data" >/dev/null
apply_helper_request "$stage/request.json" > "$stage/recreated-copy-response.json"
test -f "$target_data/config.txt"

stale_uuid="${token:0:8}-${token:8:4}-4000-8000-000000000001"
stale_name="homekhelper-copy-${stale_uuid}"
btrfs subvolume snapshot -r "$source_data" \
  "$source_mount/.homekhelper/containers/$container_id/$stale_name" >/dev/null
btrfs subvolume create \
  "$target_mount/.homekhelper/containers/$container_id/$stale_name" >/dev/null
malformed_name="homekhelper-copy-${token:0:8}-beef-4000-8000-000000000002"
ln -s /etc/passwd \
  "$target_mount/.homekhelper/containers/$container_id/$malformed_name"
python3 - "$stage/recovery-request.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

path, container, source, target = sys.argv[1:]
request = {
    "recover_managed_volume_copies": {
        "recovery": {
            "runtime": "docker",
            "container": container,
            "source_root": source,
            "target_root": target,
            "confirmation": f"RECOVER MANAGED VOLUME COPIES {container} FROM {source} TO {target}",
        }
    }
}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
if apply_helper_request "$stage/recovery-request.json" > "$stage/malformed-recovery-response.json" 2>&1; then
  echo 'managed-volume recovery unexpectedly accepted a symlink staging entry' >&2
  exit 1
fi
# Recovery must validate every candidate on both roots before deleting any staging subvolume.
test -d "$source_mount/.homekhelper/containers/$container_id/$stale_name"
test -d "$target_mount/.homekhelper/containers/$container_id/$stale_name"
test -L "$target_mount/.homekhelper/containers/$container_id/$malformed_name"
rm -- "$target_mount/.homekhelper/containers/$container_id/$malformed_name"
apply_helper_request "$stage/recovery-request.json" > "$stage/recovery-response.json"
python3 - "$stage/recovery-response.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

lines = [line for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
response = json.loads(lines[-1])
expected = {
    "managed_volume_copies_recovered": {
        "container": sys.argv[2],
        "source_root": sys.argv[3],
        "target_root": sys.argv[4],
        "removed_subvolumes": 2,
    }
}
if response != expected:
    raise SystemExit(f"unexpected migration recovery result: {response!r}")
PY
test ! -e "$source_mount/.homekhelper/containers/$container_id/$stale_name"
test ! -e "$target_mount/.homekhelper/containers/$container_id/$stale_name"

# Kill the helper and its Btrfs send/receive children after a real receive subvolume appears.
# A fresh helper invocation then exercises recovery from state left by abrupt process loss.
interrupted_source="$source_mount/.homekhelper/containers/$container_id/interrupted-data"
interrupted_target="$target_mount/.homekhelper/containers/$container_id/interrupted-data"
btrfs subvolume create "$interrupted_source" >/dev/null
python3 - "$interrupted_source/payload.bin" <<'PY'
import os
import sys

with open(sys.argv[1], "xb") as payload:
    remaining = 48 * 1024 * 1024
    while remaining:
        block = os.urandom(min(1024 * 1024, remaining))
        payload.write(block)
        remaining -= len(block)
PY
normalize_request_runtime "$stage/interrupted-request.json"
setsid "$helper" apply < "$stage/interrupted-request.json" > "$stage/interrupted-response.json" 2>&1 &
interrupted_pid=$!
interrupted_stage=''
for _ in $(seq 1 10000); do
  source_stage=$(find "$source_mount/.homekhelper/containers/$container_id" -maxdepth 1 \
    -type d -name 'homekhelper-copy-*' -print -quit)
  target_stage=$(find "$target_mount/.homekhelper/containers/$container_id" -maxdepth 1 \
    -type d -name 'homekhelper-copy-*' -print -quit)
  if [[ -n $source_stage && -n $target_stage ]]; then
    interrupted_stage=${target_stage##*/}
    break
  fi
  if ! kill -0 "$interrupted_pid" 2>/dev/null; then
    break
  fi
  sleep 0.001
done
if [[ -z $interrupted_stage ]]; then
  wait "$interrupted_pid" || true
  echo 'managed-volume copy completed or failed before an interrupted receive could be captured' >&2
  exit 1
fi
kill -KILL -- "-$interrupted_pid"
wait "$interrupted_pid" 2>/dev/null || true
test -f "$interrupted_source/payload.bin"
test ! -e "$interrupted_target"
test -e "$target_mount/.homekhelper/containers/$container_id/$interrupted_stage"
python3 - "$stage/interrupted-recovery-request.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

path, container, source, target = sys.argv[1:]
request = {
    "recover_managed_volume_copies": {
        "recovery": {
            "runtime": "docker",
            "container": container,
            "source_root": source,
            "target_root": target,
            "confirmation": f"RECOVER MANAGED VOLUME COPIES {container} FROM {source} TO {target}",
        }
    }
}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
apply_helper_request "$stage/interrupted-recovery-request.json" > "$stage/interrupted-recovery-response.json"
python3 - "$stage/interrupted-recovery-response.json" "$container_id" "$source_root_id" "$target_root_id" <<'PY'
import json
import sys

lines = [line for line in open(sys.argv[1], encoding="utf-8") if line.strip()]
response = json.loads(lines[-1])
expected = {
    "managed_volume_copies_recovered": {
        "container": sys.argv[2],
        "source_root": sys.argv[3],
        "target_root": sys.argv[4],
        "removed_subvolumes": 2,
    }
}
if response != expected:
    raise SystemExit(f"unexpected post-crash recovery result: {response!r}")
PY
test -f "$interrupted_source/payload.bin"
test ! -e "$interrupted_target"
test "$(find "$source_mount/.homekhelper/containers/$container_id" -maxdepth 1 -name 'homekhelper-copy-*' | wc -l)" = 0
test "$(find "$target_mount/.homekhelper/containers/$container_id" -maxdepth 1 -name 'homekhelper-copy-*' | wc -l)" = 0

if [[ $run_orphan_recovery_e2e == 1 ]]; then
  orphan_lease_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
  orphan_snapshot_path="$source_mount/.homekhelper/backup-snapshots/$orphan_lease_id"
  btrfs subvolume snapshot -r "$backup_snapshot_source" "$orphan_snapshot_path" >/dev/null
  python3 - "$stage/orphan-inventory.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, "x", encoding="utf-8") as output:
    json.dump("list_untracked_managed_backup_snapshots", output, separators=(",", ":"))
PY
  printf '%s\n' 'Checking path-free untracked backup snapshot inventory.'
  apply_helper_request "$stage/orphan-inventory.json" > "$stage/orphan-inventory-response.json"
  python3 - "$stage/orphan-inventory-response.json" "$source_mount" "$source_root_id" "$orphan_lease_id" <<'PY'
import json
import sys

response_path, host_root, root_id, lease_id = sys.argv[1:]
raw = open(response_path, encoding="utf-8").read()
if host_root in raw:
    raise SystemExit("orphan inventory exposed a host filesystem path")
response = json.loads(raw)
snapshots = response.get("managed_backup_snapshot_orphans", {}).get("snapshots")
if not isinstance(snapshots, list) or len(snapshots) != 1:
    raise SystemExit(f"orphan inventory did not return one fixture: {response!r}")
snapshot = snapshots[0]
if snapshot.get("lease_id") != lease_id or snapshot.get("storage_root_id") != root_id:
    raise SystemExit(f"orphan inventory did not identify the exact UUID/root: {response!r}")
if not isinstance(snapshot.get("changed_at_unix_seconds"), int):
    raise SystemExit("orphan inventory omitted the snapshot metadata time")
if any("path" in key.lower() for key in snapshot):
    raise SystemExit("orphan inventory included a path field")
PY

  python3 - "$stage/orphan-cleanup-request.json" "$source_root_id" "$orphan_lease_id" <<'PY'
import json
import sys

path, root_id, lease_id = sys.argv[1:]
request = {"cleanup_managed_backup_snapshot": {"cleanup": {
    "lease_id": lease_id,
    "storage_root_id": root_id,
    "confirmation": f"CLEAN UP STALE BACKUP SNAPSHOT {lease_id} ON ROOT {root_id}",
}}}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
  # Simulate a malformed orphan that is still UUID-named and read-only, but has a nested Btrfs
  # subvolume. Both inventory and cleanup must refuse it without deleting either level.
  btrfs property set "$orphan_snapshot_path" ro false
  btrfs subvolume create "$orphan_snapshot_path/nested-fixture" >/dev/null
  printf 'nested orphan must remain untouched\n' > "$orphan_snapshot_path/nested-fixture/keep"
  btrfs property set "$orphan_snapshot_path" ro true
  test "$(btrfs property get "$orphan_snapshot_path" ro | cut -d= -f2)" = true
  if apply_helper_request "$stage/orphan-inventory.json" \
    > "$stage/orphan-nested-inventory-response.json" 2>&1; then
    echo 'untracked backup snapshot inventory unexpectedly accepted a nested subvolume' >&2
    exit 1
  fi
  grep -Fq 'nested subvolumes' "$stage/orphan-nested-inventory-response.json"
  if apply_helper_request "$stage/orphan-cleanup-request.json" \
    > "$stage/orphan-nested-cleanup-response.json" 2>&1; then
    echo 'untracked backup snapshot cleanup unexpectedly accepted a nested subvolume' >&2
    exit 1
  fi
  grep -Fq 'nested subvolumes' "$stage/orphan-nested-cleanup-response.json"
  test -f "$orphan_snapshot_path/nested-fixture/keep"
  test "$(btrfs property get "$orphan_snapshot_path" ro | cut -d= -f2)" = true

  # Remove only the nested test subvolume, then restore the orphan's read-only state before
  # exercising the normal young-refusal and aged-cleanup path.
  btrfs property set "$orphan_snapshot_path" ro false
  btrfs subvolume delete "$orphan_snapshot_path/nested-fixture" >/dev/null
  btrfs property set "$orphan_snapshot_path" ro true
  test ! -e "$orphan_snapshot_path/nested-fixture"
  test "$(btrfs property get "$orphan_snapshot_path" ro | cut -d= -f2)" = true

  if apply_helper_request "$stage/orphan-cleanup-request.json" \
    > "$stage/orphan-young-cleanup-response.json" 2>&1; then
    echo 'untracked backup snapshot cleanup unexpectedly accepted a young snapshot' >&2
    exit 1
  fi
  grep -Fq 'less than 24 hours old' "$stage/orphan-young-cleanup-response.json"
  test -d "$orphan_snapshot_path"
  test "$(btrfs property get "$orphan_snapshot_path" ro | cut -d= -f2)" = true

  # Isolate time mutation to this disposable Debian QEMU/KVM guest. Do not use timedatectl here:
  # headless cloud guests may have no reachable system bus, and this test does not need to change
  # the guest's NTP configuration. Verify the clock stays advanced before relying on the age
  # assertion. The EXIT trap restores the recorded epoch even when an assertion or cleanup fails.
  guest_original_epoch=$(date +%s)
  guest_clock_changed=true
  date --set="@$((guest_original_epoch + 25 * 60 * 60))" >/dev/null
  [[ $(date +%s) -ge $((guest_original_epoch + 24 * 60 * 60)) ]]
  printf '%s\n' 'Cleaning the same orphan after advancing only the disposable guest clock.'
  apply_helper_request "$stage/orphan-cleanup-request.json" > "$stage/orphan-aged-cleanup-response.json"
  python3 - "$stage/orphan-aged-cleanup-response.json" "$source_root_id" "$orphan_lease_id" <<'PY'
import json
import sys

response_path, root_id, lease_id = sys.argv[1:]
response = json.load(open(response_path, encoding="utf-8"))
if response != {"managed_backup_snapshot_cleaned": {
        "lease_id": lease_id, "already_released": False}}:
    raise SystemExit(f"orphan cleanup did not confirm exact UUID/root {root_id}: {response!r}")
PY
  test ! -e "$orphan_snapshot_path"
  apply_helper_request "$stage/orphan-inventory.json" > "$stage/orphan-inventory-after-cleanup.json"
  python3 - "$stage/orphan-inventory-after-cleanup.json" "$orphan_lease_id" <<'PY'
import json
import sys

response_path, lease_id = sys.argv[1:]
response = json.load(open(response_path, encoding="utf-8"))
snapshots = response.get("managed_backup_snapshot_orphans", {}).get("snapshots")
if snapshots != []:
    raise SystemExit(f"cleaned orphan remains in inventory: {lease_id}: {response!r}")
PY
fi

# Explicit purge removes only the named volume beneath the selected registered root and leaves
# sibling data untouched. This exercises the helper boundary that Docker and Podman call.
purge_selected="$target_mount/.homekhelper/containers/$container_id/purge-selected"
purge_sibling="$target_mount/.homekhelper/containers/$container_id/purge-sibling"
btrfs subvolume create "$purge_selected" >/dev/null
btrfs subvolume create "$purge_sibling" >/dev/null
printf 'selected fixture %s\n' "$token" > "$purge_selected/marker.txt"
printf 'retained sibling %s\n' "$token" > "$purge_sibling/marker.txt"
python3 - "$stage/purge-request.json" "$container_id" "$target_root_id" <<'PY'
import json
import sys

path, container, root = sys.argv[1:]
request = {
    "container": {
        "runtime": "docker",
        "action": "purge_managed_volumes",
        "id": container,
        "volumes": [{"name": "purge-selected", "mount_path": "/selected", "storage_root": root}],
        "confirmation": f"PURGE MANAGED VOLUMES {container}",
    }
}
with open(path, "x", encoding="utf-8") as output:
    json.dump(request, output, separators=(",", ":"))
PY
apply_helper_request "$stage/purge-request.json" > "$stage/purge-response.json"
test ! -e "$purge_selected"
test -f "$purge_sibling/marker.txt"

test -f "$source_data/config.txt"
test -f "$target_data/config.txt"

# A read-only destination forces the receive command to fail after the source snapshot exists.
# The helper must remove temporary source state and leave both original data and destination intact.
mount -o remount,ro "$target_mount"
if apply_helper_request "$stage/failure-request.json" > "$stage/failure-response.json" 2>&1; then
  echo 'managed-volume copy unexpectedly succeeded with a read-only destination' >&2
  exit 1
fi
test -f "$source_failure_data/sentinel.txt"
test ! -e "$target_failure_data"
test "$(find "$source_mount/.homekhelper/containers/$container_id" -maxdepth 1 -name 'homekhelper-copy-*' | wc -l)" = 0
test "$(find "$target_mount/.homekhelper/containers/$container_id" -maxdepth 1 -name 'homekhelper-copy-*' | wc -l)" = 0
mount -o remount,rw "$target_mount"
printf '%s\n' 'Cross-filesystem Btrfs copy passed: data, POSIX access/default ACLs, xattrs and file metadata preserved; compression verified; source retained; workload-present and mismatched-receipt rollbacks refused; receipt-bound rollback removed only the copied target; occupied targets refused; scoped volume purge; failed receive cleanup; seeded staging recovery and helper-kill/restart recovery passed; guest images removed.'
REMOTE
