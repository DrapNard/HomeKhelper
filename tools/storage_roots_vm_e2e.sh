#!/usr/bin/env bash
# Exercise storage.core workload-root registration through the installed systemd services in
# one explicitly selected disposable Debian VM. The guest Btrfs device must already be formatted;
# this test never formats or auto-discovers a device.
set -euo pipefail
umask 077

: "${HOMEKHELPER_RUN_STORAGE_ROOTS_VM_E2E:?set to 1 to run the disposable VM test}"
: "${HOMEKHELPER_BTRFS_VM_DEVICE:?set to the dedicated guest Btrfs test device}"
[[ $HOMEKHELPER_RUN_STORAGE_ROOTS_VM_E2E == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_RUN_STORAGE_ROOTS_VM_E2E must be 1' >&2
    exit 2
}
[[ $HOMEKHELPER_BTRFS_VM_DEVICE =~ ^/dev/[A-Za-z0-9._-]+$ ]] || {
    printf '%s\n' 'HOMEKHELPER_BTRFS_VM_DEVICE must be an explicit simple /dev path' >&2
    exit 2
}

readonly project_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
readonly btrfs_device="$HOMEKHELPER_BTRFS_VM_DEVICE"
readonly token="$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
readonly remote_root="/var/lib/homekhelper-storage-roots-e2e-${token}"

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

remote_stage_created=false
remote_script_started=false
cleanup_upload() {
    if [[ $remote_stage_created == true && $remote_script_started != true ]]; then
        ssh_vm "test -d '$remote_root' && test ! -L '$remote_root' && rm -rf -- '$remote_root'" \
            >/dev/null 2>&1 || true
    elif [[ $remote_stage_created == true && $remote_script_started == true ]]; then
        if ssh_vm "test -d '$remote_root' && test ! -L '$remote_root'" >/dev/null 2>&1; then
            printf 'remote test started; preserving its stage directory for inspection: %s\n' \
                "$remote_root" >&2
        fi
    fi
}
trap cleanup_upload EXIT

# This opt-in integration gate is intentionally a single low-priority Cargo build on core 2.
nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 cargo build --offline --locked --jobs 1 \
    --manifest-path "$project_root/Cargo.toml" \
    -p homekhelperd -p homekhelper-privileged

ssh_vm "bash -s -- '$remote_root'" <<'REMOTE'
set -euo pipefail
stage_root=$1
[[ -d /var/lib && ! -L /var/lib ]]
[[ $(stat --format='%u' /var/lib) == 0 ]]
var_lib_mode=$(stat --format='%a' /var/lib)
(( (8#$var_lib_mode & 8#022) == 0 ))
[[ ! -e $stage_root && ! -L $stage_root ]]
install -d -o root -g root -m 0755 "$stage_root"
REMOTE
remote_stage_created=true
scp_vm "$project_root/target/debug/homekhelperd" \
    "$project_root/target/debug/homekhelper-privileged" \
    "$ssh_target:$remote_root/"

remote_script_started=true
ssh_vm "bash -s -- '$btrfs_device' '$remote_root' '$token'" <<'REMOTE'
set -euo pipefail
umask 077

readonly device=$1
readonly stage_root=$2
readonly token=$3
readonly daemon_dropin_dir='/etc/systemd/system/homekhelperd.service.d'
readonly helper_dropin_dir='/etc/systemd/system/homekhelper-privileged.service.d'
readonly daemon_dropin="$daemon_dropin_dir/storage-roots-e2e-$token.conf"
readonly helper_dropin="$helper_dropin_dir/storage-roots-e2e-$token.conf"
readonly registry='/etc/homekhelper/container-volume-roots.json'
readonly lock_file='/etc/homekhelper/.container-volume-roots.lock'
readonly registry_parent='/etc/homekhelper'
readonly registry_backup="$registry_parent/.storage-roots-e2e-$token.registry"
readonly lock_backup="$registry_parent/.storage-roots-e2e-$token.lock"
readonly work_root="/var/lib/homekhelper/storage-roots-e2e-$token"
readonly test_id="storage-e2e-$token"
readonly mount_path="/mnt/homekhelper-storage-roots-e2e-$token"
readonly top_mount="/mnt/homekhelper-storage-roots-top-e2e-$token"
readonly subvolume_name="homekhelper-storage-roots-e2e-$token"
readonly subvolume_path="$top_mount/$subvolume_name"
readonly managed_root="$mount_path/.homekhelper/containers"
readonly sentinel="$managed_root/storage-roots-e2e-sentinel"
readonly cookie_jar="$stage_root/session.cookies"
readonly listen_url='http://127.0.0.1:9080'

registry_saved=false
lock_saved=false
registry_touched=false
lock_touched=false
daemon_dropin_created=false
helper_dropin_created=false
daemon_dropin_dir_created=false
helper_dropin_dir_created=false
daemon_was_active=false
helper_was_active=false
services_touched=false
top_mounted=false
subvolume_creation_attempted=false
root_mounted=false
register_attempted=false
root_registered=false
cleanup_failed=false
registry_restore_failed=false
csrf=''
admin_password=''
registry_expected_sha=''
registry_expected_metadata=''
lock_expected_sha=''
lock_expected_metadata=''

fail() {
    printf 'storage-roots VM E2E: %s\n' "$*" >&2
    exit 1
}

restore_registry_file() {
    local target=$1 backup=$2 saved=$3
    if [[ $saved == true ]]; then
        [[ -f $backup && ! -L $backup ]] || {
            printf 'missing preserved registry backup: %s\n' "$backup" >&2
            cleanup_failed=true
            registry_restore_failed=true
            return
        }
        # mv replaces only the directory entry; it never follows a target symlink.
        if ! mv -fT -- "$backup" "$target"; then
            cleanup_failed=true
            registry_restore_failed=true
        fi
    elif [[ -e $target || -L $target ]]; then
        [[ ! -d $target ]] || {
            printf 'unexpected directory blocks registry restoration: %s\n' "$target" >&2
            cleanup_failed=true
            registry_restore_failed=true
            return
        }
        if ! rm -f -- "$target"; then
            cleanup_failed=true
            registry_restore_failed=true
        fi
    fi
}

verify_original_state() {
    local target=$1 saved=$2 expected_sha=$3 expected_metadata=$4
    if [[ $saved == true ]]; then
        [[ -f $target && ! -L $target ]] || {
            printf 'original helper state was not restored: %s\n' "$target" >&2
            cleanup_failed=true
            registry_restore_failed=true
            return
        }
        local actual_sha actual_metadata
        actual_sha=$(sha256sum -- "$target" | cut -d ' ' -f 1)
        actual_metadata=$(stat --format='%u:%g:%a' "$target")
        if [[ $actual_sha != "$expected_sha" || $actual_metadata != "$expected_metadata" ]]; then
            printf 'original helper state content or metadata changed: %s\n' "$target" >&2
            cleanup_failed=true
            registry_restore_failed=true
        fi
    elif [[ -e $target || -L $target ]]; then
        printf 'helper state created during E2E was not removed: %s\n' "$target" >&2
        cleanup_failed=true
        registry_restore_failed=true
    fi
}

staged_process_running() {
    local process executable
    for process in /proc/[0-9]*/exe; do
        [[ -e $process ]] || continue
        executable=$(readlink -- "$process" 2>/dev/null) || continue
        case "$executable" in
            "$stage_root"/*) return 0 ;;
        esac
    done
    return 1
}

cleanup() {
    local status=$?
    trap - EXIT
    set +e

    if [[ $register_attempted == true && $csrf != '' && -f $cookie_jar ]]; then
        local roots_status=''
        roots_status=$(curl -q --silent --show-error --fail-with-body \
            --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
            --header 'content-type: application/json' --data '{}' \
            "$listen_url/api/v1/plugins/storage.core/operations/list_workload_roots" \
            2>/dev/null)
        if printf '%s' "$roots_status" | python3 -c \
            'import json,sys; roots=json.load(sys.stdin); sys.exit(0 if any(item.get("id") == sys.argv[1] for item in roots) else 1)' \
            "$test_id"; then
            root_registered=true
        fi
    fi
    if [[ $root_registered == true && $csrf != '' && -f $cookie_jar ]]; then
        # Remove exactly the test-owned marker. Any other content is left untouched and causes
        # the helper's empty-root guard to preserve the managed directory.
        if [[ -f $sentinel && ! -L $sentinel ]]; then
            rm -f -- "$sentinel" || cleanup_failed=true
        fi
        local payload
        payload=$(python3 -c 'import json,sys; print(json.dumps({"id":sys.argv[1]}))' "$test_id")
        curl -q --silent --show-error --fail-with-body --output /dev/null \
            --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
            --header 'content-type: application/json' --data "$payload" \
            "$listen_url/api/v1/plugins/storage.core/operations/unregister_workload_root" \
            || cleanup_failed=true
    fi

    if [[ $services_touched == true ]]; then
        if systemctl is-active --quiet homekhelperd.service; then
            systemctl stop homekhelperd.service || cleanup_failed=true
        fi
        if systemctl is-active --quiet homekhelper-privileged.service; then
            systemctl stop homekhelper-privileged.service || cleanup_failed=true
        fi
    fi

    if [[ $root_mounted == true ]] && mountpoint -q "$mount_path"; then
        umount "$mount_path" || cleanup_failed=true
    fi
    if [[ $top_mounted == true ]] && mountpoint -q "$top_mount"; then
        umount "$top_mount" || cleanup_failed=true
    fi

    # Delete only the uniquely named, empty Btrfs subvolume created above. Never recurse through
    # test data if an unexpected writer has left entries behind.
    if [[ $subvolume_creation_attempted == true ]]; then
        if ! mountpoint -q "$top_mount" && [[ ! -L $top_mount ]]; then
            mount -t btrfs -o subvolid=5,nosuid,nodev "$device" "$top_mount" \
                && top_mounted=true || cleanup_failed=true
        fi
        if [[ $top_mounted == true && -d $subvolume_path && ! -L $subvolume_path ]]; then
            if [[ -z $(find "$subvolume_path" -mindepth 1 -maxdepth 1 -print -quit) ]] \
                && btrfs subvolume show "$subvolume_path" >/dev/null 2>&1; then
                btrfs subvolume delete "$subvolume_path" >/dev/null || cleanup_failed=true
            else
                printf 'leaving non-empty E2E Btrfs subvolume intact: %s\n' \
                    "$subvolume_path" >&2
                cleanup_failed=true
            fi
        fi
        if [[ $top_mounted == true ]] && mountpoint -q "$top_mount"; then
            umount "$top_mount" || cleanup_failed=true
        fi
    fi
    [[ ! -d $mount_path || -L $mount_path ]] || rmdir "$mount_path" || cleanup_failed=true
    [[ ! -d $top_mount || -L $top_mount ]] || rmdir "$top_mount" || cleanup_failed=true

    [[ $daemon_dropin_created != true ]] || rm -f -- "$daemon_dropin" || cleanup_failed=true
    [[ $helper_dropin_created != true ]] || rm -f -- "$helper_dropin" || cleanup_failed=true
    [[ $daemon_dropin_dir_created != true ]] || rmdir "$daemon_dropin_dir" 2>/dev/null || true
    [[ $helper_dropin_dir_created != true ]] || rmdir "$helper_dropin_dir" 2>/dev/null || true

    if [[ $registry_touched == true ]]; then
        if [[ $registry_saved == true ]]; then
            # Discard the registry generated solely for this test before atomically putting the
            # original inode and bytes back in place.
            [[ ! -e $registry && ! -L $registry ]] || {
                [[ ! -d $registry ]] && rm -f -- "$registry"
            }
        fi
        restore_registry_file "$registry" "$registry_backup" "$registry_saved"
        verify_original_state "$registry" "$registry_saved" \
            "$registry_expected_sha" "$registry_expected_metadata"
    fi
    if [[ $lock_touched == true ]]; then
        if [[ $lock_saved == true ]]; then
            [[ ! -e $lock_file && ! -L $lock_file ]] || {
                [[ ! -d $lock_file ]] && rm -f -- "$lock_file"
            }
        fi
        restore_registry_file "$lock_file" "$lock_backup" "$lock_saved"
        verify_original_state "$lock_file" "$lock_saved" \
            "$lock_expected_sha" "$lock_expected_metadata"
    fi

    if [[ $services_touched == true ]]; then
        systemctl daemon-reload || cleanup_failed=true
        if [[ $helper_was_active == true ]]; then
            if [[ $registry_restore_failed != true ]]; then
                systemctl start homekhelper-privileged.service || cleanup_failed=true
            else
                cleanup_failed=true
            fi
        fi
        if [[ $daemon_was_active == true ]]; then
            if [[ $registry_restore_failed != true ]]; then
                systemctl start homekhelperd.service || cleanup_failed=true
            else
                cleanup_failed=true
            fi
        fi
    fi

    rm -f -- "$cookie_jar"
    if ! staged_process_running; then
        rm -rf -- "$work_root"
        [[ ! -f $stage_root/homekhelperd ]] || rm -f -- "$stage_root/homekhelperd"
        [[ ! -f $stage_root/homekhelper-privileged ]] || rm -f -- "$stage_root/homekhelper-privileged"
        rmdir "$stage_root" 2>/dev/null || cleanup_failed=true
    else
        printf 'leaving staged state and binaries in place because an E2E executable is still running: %s\n' \
            "$stage_root" >&2
        cleanup_failed=true
    fi

    if [[ $cleanup_failed == true ]]; then
        printf '%s\n' 'storage-roots VM E2E cleanup was incomplete; inspect the guest before retrying.' >&2
        exit 1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

[[ $token =~ ^[0-9a-f]{12}$ ]] || fail 'invalid unique test token'
[[ $device =~ ^/dev/[A-Za-z0-9._-]+$ && -b $device && ! -L $device ]] \
    || fail 'explicit test device is missing, not a block device, or a symlink'
[[ $(lsblk --nodeps --noheadings --output TYPE "$device" | tr -d '[:space:]') == disk ]] \
    || fail 'explicit test device must be a whole guest disk'
[[ -z $(findmnt --source "$device" --noheadings --output TARGET | tr -d '[:space:]') ]] \
    || fail 'explicit Btrfs test device is mounted already'
device_mounts=$(lsblk --noheadings --output MOUNTPOINTS "$device" | sed '/^[[:space:]]*$/d')
[[ -z $device_mounts ]] || fail 'explicit guest disk or one of its partitions is mounted'
root_source=$(findmnt --noheadings --output SOURCE --target / | sed 's/\[.*$//')
root_source_name=${root_source##*/}
root_parent=$(lsblk --nodeps --noheadings --output PKNAME "$root_source" | tr -d '[:space:]')
root_disk=${root_parent:-$root_source_name}
[[ $root_source_name =~ ^[A-Za-z0-9._-]+ && $root_disk =~ ^[A-Za-z0-9._-]+ ]] \
    || fail 'could not identify the guest root disk safely'
[[ $(basename "$device") != "$root_disk" ]] || fail 'refusing the guest root device'
[[ $(blkid --probe --output value --match-tag TYPE "$device" 2>/dev/null) == btrfs ]] \
    || fail 'explicit guest test device is not already formatted as Btrfs; refusing to format it'
[[ ! -e $mount_path && ! -L $mount_path && ! -e $top_mount && ! -L $top_mount ]] \
    || fail 'unique mount paths unexpectedly exist'
[[ -d /mnt && ! -L /mnt ]] || fail 'guest /mnt is not a real directory'

[[ -x $stage_root/homekhelperd && ! -L $stage_root/homekhelperd ]] \
    || fail 'staged daemon binary is missing or a symlink'
[[ -x $stage_root/homekhelper-privileged && ! -L $stage_root/homekhelper-privileged ]] \
    || fail 'staged helper binary is missing or a symlink'
[[ -d $stage_root && ! -L $stage_root && $(stat --format='%u:%a' "$stage_root") == '0:755' ]] \
    || fail 'staging directory has unexpected owner or permissions'
[[ -d /var/lib/homekhelper && ! -L /var/lib/homekhelper ]] \
    || fail 'daemon StateDirectory is missing or symlinked'
[[ $(stat --format='%u' /var/lib/homekhelper) == "$(id -u homekhelper)" ]] \
    || fail 'daemon StateDirectory is not owned by the service account'
[[ -d $registry_parent && ! -L $registry_parent ]] \
    || fail 'helper configuration directory is missing or a symlink'
[[ $(stat --format='%u' "$registry_parent") == 0 ]] \
    || fail 'helper configuration directory is not root-owned'
registry_parent_mode=$(stat --format='%a' "$registry_parent")
(( (8#$registry_parent_mode & 8#022) == 0 )) \
    || fail 'helper configuration directory is group- or world-writable'
for path in "$registry" "$lock_file"; do
    [[ ! -L $path ]] || fail "refusing symlinked helper state: $path"
    if [[ -e $path ]]; then
        [[ -f $path && $(stat --format='%u' "$path") == 0 ]] \
            || fail "helper state is not a regular root-owned file: $path"
        (( (8#$(stat --format='%a' "$path") & 8#077) == 0 )) \
            || fail "helper state permissions are too broad: $path"
    fi
done
if [[ -e $registry ]]; then
    registry_expected_sha=$(sha256sum -- "$registry" | cut -d ' ' -f 1)
    registry_expected_metadata=$(stat --format='%u:%g:%a' "$registry")
fi
if [[ -e $lock_file ]]; then
    lock_expected_sha=$(sha256sum -- "$lock_file" | cut -d ' ' -f 1)
    lock_expected_metadata=$(stat --format='%u:%g:%a' "$lock_file")
fi
[[ ! -e $registry_backup && ! -L $registry_backup \
    && ! -e $lock_backup && ! -L $lock_backup ]] || fail 'backup path unexpectedly exists'
[[ ! -e $work_root && ! -L $work_root ]] || fail 'temporary daemon state path already exists'
for path in "$daemon_dropin" "$helper_dropin"; do
    [[ ! -e $path && ! -L $path ]] || fail "temporary service override already exists: $path"
done
for path in "$daemon_dropin_dir" "$helper_dropin_dir"; do
    [[ ! -L $path ]] || fail "refusing symlinked systemd drop-in directory: $path"
    if [[ -e $path ]]; then
        [[ -d $path && $(stat --format='%u' "$path") == 0 ]] \
            || fail "systemd drop-in path is not a root-owned directory: $path"
        mode=$(stat --format='%a' "$path")
        (( (8#$mode & 8#022) == 0 )) || fail "systemd drop-in directory is writable by others: $path"
    fi
done

if systemctl is-active --quiet homekhelperd.service; then daemon_was_active=true; fi
if systemctl is-active --quiet homekhelper-privileged.service; then helper_was_active=true; fi
services_touched=true
systemctl stop homekhelperd.service
systemctl stop homekhelper-privileged.service

registry_touched=true
if [[ -e $registry ]]; then
    registry_saved=true
    mv -T -- "$registry" "$registry_backup"
fi
lock_touched=true
if [[ -e $lock_file ]]; then
    lock_saved=true
    mv -T -- "$lock_file" "$lock_backup"
fi

if [[ ! -d $daemon_dropin_dir ]]; then
    install -d -o root -g root -m 0755 "$daemon_dropin_dir"
    daemon_dropin_dir_created=true
fi
if [[ ! -d $helper_dropin_dir ]]; then
    install -d -o root -g root -m 0755 "$helper_dropin_dir"
    helper_dropin_dir_created=true
fi
install -o root -g root -m 0644 /dev/null "$daemon_dropin"
daemon_dropin_created=true
cat > "$daemon_dropin" <<UNIT
[Service]
ExecStartPre=
ExecStart=
ExecStart=$stage_root/homekhelperd
Environment=HOMEKHELPER_LISTEN=127.0.0.1:9080
Environment=HOMEKHELPER_STATE_PATH=$work_root/homekhelper.db
Environment=HOMEKHELPER_MANAGED_SHARE_ROOT=$work_root/shares
Environment=HOMEKHELPER_PRIVILEGED_SOCKET=/run/homekhelper/privileged.sock
UNIT
install -o root -g root -m 0644 /dev/null "$helper_dropin"
helper_dropin_created=true
cat > "$helper_dropin" <<UNIT
[Service]
ExecStart=
ExecStart=$stage_root/homekhelper-privileged serve --socket /run/homekhelper/privileged.sock --allowed-user homekhelper
UNIT
chmod 0644 "$daemon_dropin" "$helper_dropin"

install -d -o homekhelper -g homekhelper -m 0700 "$work_root" "$work_root/shares"
chown root:root "$stage_root/homekhelperd" "$stage_root/homekhelper-privileged"
chmod 0755 "$stage_root/homekhelperd" "$stage_root/homekhelper-privileged"
install -d -o root -g root -m 0700 "$top_mount" "$mount_path"

# The test device is already Btrfs. Create one uniquely named guest subvolume and mount it at an
# exact path; no formatting or device discovery occurs in this script.
[[ $(blockdev --getro "$device") == 0 ]] || fail 'explicit guest Btrfs device is read-only'
top_mounted=true
mount -t btrfs -o rw,subvolid=5,nosuid,nodev "$device" "$top_mount"
[[ ! -e $subvolume_path && ! -L $subvolume_path ]] || fail 'unique Btrfs subvolume exists already'
subvolume_creation_attempted=true
btrfs subvolume create "$subvolume_path" >/dev/null
sync -f "$top_mount"
umount "$top_mount"
top_mounted=false
root_mounted=true
mount -t btrfs -o "rw,subvol=$subvolume_name,nosuid,nodev" "$device" "$mount_path"
[[ $(findmnt --mountpoint "$mount_path" --noheadings --output FSTYPE) == btrfs ]] \
    || fail 'mounted fixture is not Btrfs'

systemctl daemon-reload
systemctl start homekhelper-privileged.service
systemctl restart homekhelperd.service
for attempt in $(seq 1 100); do
    curl -q --silent --fail "$listen_url/api/v1/health" >/dev/null && break
    sleep 0.1
done
curl -q --silent --fail "$listen_url/api/v1/health" >/dev/null \
    || fail 'temporary daemon did not become healthy'

admin_password=$(openssl rand -hex 24)
bootstrap_payload=$(printf '%s' "$admin_password" | python3 -c \
    'import json,sys; print(json.dumps({"username":"storage-roots-e2e-admin","display_name":"Storage roots E2E","password":sys.stdin.read()}))')
bootstrap_status=$(printf '%s' "$bootstrap_payload" | curl -q --silent --show-error \
    --output /dev/null --write-out '%{http_code}' --header 'content-type: application/json' \
    --data-binary @- "$listen_url/api/v1/auth/bootstrap")
[[ $bootstrap_status == 201 ]] || fail "temporary administrator bootstrap returned HTTP $bootstrap_status"

login_payload=$(printf '%s' "$admin_password" | python3 -c \
    'import json,sys; print(json.dumps({"username":"storage-roots-e2e-admin","password":sys.stdin.read()}))')
login_response=$(printf '%s' "$login_payload" | curl -q --silent --show-error --fail-with-body \
    --cookie-jar "$cookie_jar" --header 'content-type: application/json' --data-binary @- \
    "$listen_url/api/v1/auth/login")
csrf=$(printf '%s' "$login_response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
[[ -n $csrf ]] || fail 'temporary administrator session did not return a CSRF token'

invoke_storage() {
    local operation=$1 payload=$2
    printf '%s' "$payload" | curl -q --silent --show-error --fail-with-body \
        --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
        --header 'content-type: application/json' --data-binary @- \
        "$listen_url/api/v1/plugins/storage.core/operations/$operation"
}

roots_before=$(invoke_storage list_workload_roots '{}')
printf '%s' "$roots_before" | python3 -c \
    'import json,sys; roots=json.load(sys.stdin); assert isinstance(roots,list); assert all(item.get("id") != sys.argv[1] for item in roots)' \
    "$test_id"

register_payload=$(python3 - "$test_id" "$mount_path" <<'PY'
import json
import sys
print(json.dumps({"id": sys.argv[1], "mount_path": sys.argv[2]}))
PY
)
register_attempted=true
registered=$(invoke_storage register_workload_root "$register_payload")
root_registered=true
REGISTERED_ROOT_JSON="$registered" python3 - "$test_id" "$mount_path" "$managed_root" <<'PY'
import json
import os
import sys
root = json.loads(os.environ["REGISTERED_ROOT_JSON"])
assert root["id"] == sys.argv[1]
assert root["mount_path"] == sys.argv[2]
assert root["directory"] == sys.argv[3]
PY
[[ -d $managed_root && ! -L $managed_root ]] || fail 'helper did not create the fixed managed directory'
[[ $(stat --format='%u:%a' "$managed_root") == '0:700' ]] \
    || fail 'managed directory is not root-owned mode 0700'

roots_after=$(invoke_storage list_workload_roots '{}')
printf '%s' "$roots_after" | python3 -c \
    'import json,sys; roots=json.load(sys.stdin); assert any(item.get("id") == sys.argv[1] for item in roots)' \
    "$test_id"

printf '%s\n' 'keep until the explicit empty-root unregister check' > "$sentinel"
unregister_payload=$(python3 - "$test_id" <<'PY'
import json
import sys
print(json.dumps({"id": sys.argv[1]}))
PY
)
unregister_status=$(printf '%s' "$unregister_payload" | curl -q --silent --show-error \
    --output /dev/null --write-out '%{http_code}' --cookie "$cookie_jar" \
    --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data-binary @- "$listen_url/api/v1/plugins/storage.core/operations/unregister_workload_root")
[[ $unregister_status =~ ^4[0-9][0-9]$ ]] \
    || fail "non-empty root unregister returned unexpected HTTP $unregister_status"
[[ -f $sentinel && ! -L $sentinel ]] || fail 'non-empty unregister removed the sentinel'
rm -f -- "$sentinel"
invoke_storage unregister_workload_root "$unregister_payload" >/dev/null
root_registered=false
[[ ! -e $managed_root && ! -L $managed_root ]] \
    || fail 'empty-root unregister did not remove the managed directory'
[[ -d $mount_path/.homekhelper && ! -L $mount_path/.homekhelper ]] \
    || fail 'unregister unexpectedly removed the reserved parent directory'
rmdir "$mount_path/.homekhelper"
roots_final=$(invoke_storage list_workload_roots '{}')
printf '%s' "$roots_final" | python3 -c \
    'import json,sys; roots=json.load(sys.stdin); assert all(item.get("id") != sys.argv[1] for item in roots)' \
    "$test_id"

printf '%s\n' 'Storage workload-root registration/unregistration API E2E passed.'
REMOTE

remote_stage_created=false
printf '%s\n' 'Storage roots VM E2E passed; existing helper registry and service configuration were restored.'
