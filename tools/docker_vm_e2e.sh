#!/usr/bin/env bash
# Exercise Docker and managed-root operations in the disposable VM only. The Btrfs fixture is a
# loop image on the guest; this script never formats a host or VM block device or reaches a host
# Docker daemon.
set -euo pipefail

readonly vm_root="${HOMEKHELPER_VM_ROOT:-/tmp/homekhelper-debian13}"
readonly ssh_key="${HOMEKHELPER_VM_SSH_KEY:-${vm_root}/id_ed25519}"
readonly ssh_port="${HOMEKHELPER_VM_SSH_PORT:-2222}"
readonly ssh_host="${HOMEKHELPER_VM_SSH_HOST:-127.0.0.1}"
readonly ssh_target="${HOMEKHELPER_VM_SSH_TARGET:-root@${ssh_host}}"
readonly ssh_known_hosts="${HOMEKHELPER_VM_KNOWN_HOSTS:-${vm_root}/known_hosts}"
: "${HOMEKHELPER_VM_ADMIN_PASSWORD:?set the VM integration administrator password}"
readonly test_image="${HOMEKHELPER_VM_TEST_IMAGE:-docker.io/library/busybox:1.36.1}"
readonly test_image_base64=$(printf '%s' "$test_image" | base64 | tr -d '\n')
readonly btrfs_vm_device="${HOMEKHELPER_BTRFS_VM_DEVICE:-}"
readonly btrfs_vm_device_base64=$(printf '%s' "$btrfs_vm_device" | base64 | tr -d '\n')
readonly skip_apt_update="${HOMEKHELPER_VM_SKIP_APT_UPDATE:-0}"
[[ $skip_apt_update == 0 || $skip_apt_update == 1 ]] || {
    printf '%s\n' 'HOMEKHELPER_VM_SKIP_APT_UPDATE must be 0 or 1' >&2
    exit 2
}

# Keep credentials out of the remote command source. The generated value is test-only and is
# discarded when this command exits.
readonly admin_password_base64=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | base64 | tr -d '\n')
readonly admin_password_sha256=$(printf '%s' "$HOMEKHELPER_VM_ADMIN_PASSWORD" | sha256sum | awk '{print $1}')

ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile="$ssh_known_hosts" -i "$ssh_key" -p "$ssh_port" "$ssh_target" \
    "HOMEKHELPER_E2E_PASSWORD_BASE64='$admin_password_base64' HOMEKHELPER_E2E_PASSWORD_SHA256='$admin_password_sha256' HOMEKHELPER_E2E_TEST_IMAGE_BASE64='$test_image_base64' HOMEKHELPER_E2E_BTRFS_DEVICE_BASE64='$btrfs_vm_device_base64' HOMEKHELPER_VM_SKIP_APT_UPDATE='$skip_apt_update' bash -s" <<'REMOTE'
set -euo pipefail
step() {
  printf 'Docker VM E2E: %s\n' "$*"
}

readonly admin_password_base64="${HOMEKHELPER_E2E_PASSWORD_BASE64:?missing test password}"
readonly admin_password_sha256="${HOMEKHELPER_E2E_PASSWORD_SHA256:?missing test password digest}"
readonly override_directory='/etc/systemd/system/homekhelperd.service.d'
readonly override_file="$override_directory/docker-e2e.conf"
readonly container_name='homekhelper-docker-e2e'
readonly port_container_name='homekhelper-docker-port-e2e'
readonly volume_container_name='homekhelper-docker-volume-e2e'
readonly rollback_volume_container_name='homekhelper-docker-volume-rollback-e2e'
readonly shared_volume_scope="homekhelper-docker-shared-e2e-$$"
readonly shared_volume_name='shared-data'
readonly shared_volume_consumer_one="homekhelper-docker-shared-consumer-one-e2e-$$"
readonly shared_volume_consumer_two="homekhelper-docker-shared-consumer-two-e2e-$$"
readonly shared_backup_job_id="docker-shared-volume-backup-e2e-$$"
readonly shared_backup_destination="$shared_backup_job_id"
readonly restricted_username="docker-backup-acl-e2e-$$"
readonly restricted_restore_rule="docker-backup-restore-e2e-$$"
readonly allowed_storage_rule="docker-volume-allow-e2e-$$"
readonly denied_storage_rule="docker-volume-deny-e2e-$$"
readonly backup_data_root='/var/lib/homekhelper/data'
readonly network_name='homekhelper-network-e2e'
readonly secondary_network_name='homekhelper-network-e2e-secondary'
readonly stack_network_name='homekhelper-stack-network-e2e'
readonly cli_container_name='homekhelper-cli-deploy-e2e'
readonly cli_network_name='homekhelper-cli-stack-network-e2e'
readonly cli_stack_id='homekhelper-cli-stack-e2e'
readonly cli_failed_deploy_id='homekhelper-cli-failed-deploy-e2e'
readonly workload_storage_root_id='docker-e2e-storage-root'
readonly workload_storage_root_mount='/mnt/homekhelper-storage-root-e2e'
readonly workload_storage_root_directory="$workload_storage_root_mount/.homekhelper/containers"
readonly workload_storage_marker="$workload_storage_root_directory/storage-root-e2e-marker"
readonly workload_storage_root_image='/var/lib/homekhelper/docker-e2e-workload-root.img'
readonly managed_volume_root='/var/lib/homekhelper-privileged/containers'
readonly managed_volume_subvolume_name=".homekhelper-docker-e2e-root-$$"
readonly managed_volume_subvolume_path="/var/lib/$managed_volume_subvolume_name"
readonly var_lib_mode_before=$(stat -c '%a' /var/lib)
readonly btrfs_image='/var/lib/homekhelper/docker-e2e-btrfs.img'
readonly image=$(printf '%s' "${HOMEKHELPER_E2E_TEST_IMAGE_BASE64:?missing test image}" | base64 --decode)
readonly btrfs_vm_device=$(printf '%s' "${HOMEKHELPER_E2E_BTRFS_DEVICE_BASE64:-}" | base64 --decode)
readonly skip_apt_update="${HOMEKHELPER_VM_SKIP_APT_UPDATE:-0}"
readonly cookie_jar=$(mktemp)
readonly restricted_cookie_jar=$(mktemp)
csrf=''
api_token=''
host_access_token=''
workload_storage_root_registered=false
workload_storage_root_register_attempted=false
workload_storage_root_state_verified=false
workload_storage_mount_owned=false
managed_volume_mount_owned=false
managed_volume_subvolume_owned=false
managed_volume_image_owned=false
managed_volume_mount_temporarily_removed=false
shared_backup_job_created=false

cleanup() {
  if [ "$managed_volume_mount_temporarily_removed" = true ]; then
    mount -t btrfs -o "subvol=$managed_volume_subvolume_name,nosuid,nodev" \
      "$btrfs_vm_device" "$managed_volume_root" || true
    if findmnt --mountpoint "$managed_volume_root" >/dev/null 2>&1; then
      managed_volume_mount_temporarily_removed=false
    fi
  fi
  if [ "$workload_storage_root_register_attempted" = true ]; then
    local roots
    if roots=$(curl --silent --show-error --fail-with-body --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data '{}' \
      "http://127.0.0.1:9080/api/v1/plugins/storage.core/operations/list_workload_roots" \
      2>/dev/null); then
      workload_storage_root_state_verified=true
      if printf '%s' "$roots" | python3 -c \
        'import json,sys; sys.exit(0 if any(item.get("id") == sys.argv[1] for item in json.load(sys.stdin)) else 1)' \
        "$workload_storage_root_id" 2>/dev/null; then
        workload_storage_root_registered=true
      else
        workload_storage_root_state_verified=false
      fi
    fi
  fi
  if [ "$workload_storage_root_registered" = true ]; then
    if [ -f "$workload_storage_marker" ] && [ ! -L "$workload_storage_marker" ]; then
      rm -f -- "$workload_storage_marker"
    fi
    if curl --silent --show-error --fail-with-body --output /dev/null --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
      --data "{\"id\":\"$workload_storage_root_id\"}" \
      "http://127.0.0.1:9080/api/v1/plugins/storage.core/operations/unregister_workload_root" \
      2>/dev/null; then
      workload_storage_root_registered=false
      rmdir "$workload_storage_root_directory" 2>/dev/null || true
      rmdir "$(dirname "$workload_storage_root_directory")" 2>/dev/null || true
    fi
  fi
  if [ "$workload_storage_mount_owned" = true ] \
      && [ "$workload_storage_root_registered" = false ] \
      && { [ "$workload_storage_root_register_attempted" = false ] \
        || [ "$workload_storage_root_state_verified" = true ]; }; then
    if findmnt --mountpoint "$workload_storage_root_mount" >/dev/null 2>&1; then
      umount "$workload_storage_root_mount" || true
    fi
    if ! findmnt --mountpoint "$workload_storage_root_mount" >/dev/null 2>&1; then
      rm -f -- "$workload_storage_root_image"
      rmdir "$workload_storage_root_mount" 2>/dev/null || true
    fi
  fi
  docker rm --force "$container_name" >/dev/null 2>&1 || true
  docker rm --force "$port_container_name" >/dev/null 2>&1 || true
  docker rm --force "$volume_container_name" >/dev/null 2>&1 || true
  docker rm --force "$rollback_volume_container_name" >/dev/null 2>&1 || true
  for id in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
    if [ -n "$csrf" ]; then
      curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
        --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
        --data "{\"id\":\"$id\"}" \
        http://127.0.0.1:9080/api/v1/plugins/containers.docker/operations/remove || true
    fi
    systemctl stop "homekhelper-container-$id.service" >/dev/null 2>&1 || true
    systemctl reset-failed "homekhelper-container-$id.service" >/dev/null 2>&1 || true
  done
  docker rm --force "$shared_volume_consumer_one" >/dev/null 2>&1 || true
  docker rm --force "$shared_volume_consumer_two" >/dev/null 2>&1 || true
  docker rm --force "$cli_container_name" >/dev/null 2>&1 || true
  btrfs subvolume delete "$managed_volume_root/$volume_container_name/app-data" >/dev/null 2>&1 || true
  btrfs subvolume delete "$managed_volume_root/$volume_container_name/retained-data" >/dev/null 2>&1 || true
  btrfs subvolume delete "$managed_volume_root/$volume_container_name" >/dev/null 2>&1 || rmdir "$managed_volume_root/$volume_container_name" >/dev/null 2>&1 || true
  btrfs subvolume delete "$managed_volume_root/$rollback_volume_container_name/app-data" >/dev/null 2>&1 || true
  btrfs subvolume delete "$managed_volume_root/$rollback_volume_container_name" >/dev/null 2>&1 || rmdir "$managed_volume_root/$rollback_volume_container_name" >/dev/null 2>&1 || true
  docker network rm "$network_name" >/dev/null 2>&1 || true
  docker network rm "$secondary_network_name" >/dev/null 2>&1 || true
  docker network rm "$stack_network_name" >/dev/null 2>&1 || true
  docker network rm "$cli_network_name" >/dev/null 2>&1 || true
  if [ -n "$api_token" ]; then
    curl --silent --output /dev/null --request DELETE --header "authorization: Bearer $api_token" \
      http://127.0.0.1:9080/api/v1/auth/tokens/current || true
  fi
  if [ -n "$host_access_token" ] && [ -n "$csrf" ]; then
    curl --silent --output /dev/null --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" \
      --header "x-homekhelper-host-access-token: $host_access_token" \
      --request DELETE http://127.0.0.1:9080/api/v1/auth/host-access-token || true
  fi
  if [ "$shared_backup_job_created" = true ] && [ -n "$csrf" ]; then
    for rule in "$restricted_restore_rule" "$allowed_storage_rule" "$denied_storage_rule"; do
      curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
        --header "x-csrf-token: $csrf" --request DELETE \
        "http://127.0.0.1:9080/api/v1/policy/rules/$rule" || true
    done
    curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" --request DELETE \
      "http://127.0.0.1:9080/api/v1/users/$restricted_username" || true
    curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
      --data "{\"id\":\"$shared_backup_job_id\"}" \
      http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/remove || true
    rm -rf -- "$backup_data_root/backups/$shared_backup_destination"
  fi
  btrfs subvolume delete "$managed_volume_root/.homekhelper-shared/$shared_volume_scope/$shared_volume_name" >/dev/null 2>&1 || true
  rmdir "$managed_volume_root/.homekhelper-shared/$shared_volume_scope" >/dev/null 2>&1 || true
  rm -f -- "$override_file" "$cookie_jar" "$restricted_cookie_jar"
  if [ "$managed_volume_mount_owned" = true ] \
      && findmnt --mountpoint "$managed_volume_root" >/dev/null 2>&1; then
    umount "$managed_volume_root" || true
  fi
  if [ "$managed_volume_subvolume_owned" = true ] \
      && ! findmnt --mountpoint "$managed_volume_root" >/dev/null 2>&1; then
    btrfs subvolume delete "$managed_volume_subvolume_path" >/dev/null 2>&1 || true
  fi
  if [ "$(stat -c '%a' /var/lib)" != "$var_lib_mode_before" ]; then
    printf 'Docker VM E2E changed /var/lib mode from %s; restoring it.\n' \
      "$var_lib_mode_before" >&2
    chmod "$var_lib_mode_before" /var/lib || true
  fi
  test "$(stat -c '%a' /var/lib)" = "$var_lib_mode_before"
  if [ "$managed_volume_image_owned" = true ]; then
    rm -f -- "$btrfs_image"
  fi
  rmdir "$override_directory" 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart homekhelperd.service || true
}
trap cleanup EXIT

export DEBIAN_FRONTEND=noninteractive
missing_packages=()
command -v docker >/dev/null 2>&1 || missing_packages+=(docker.io)
command -v btrfs >/dev/null 2>&1 || missing_packages+=(btrfs-progs)
if ((${#missing_packages[@]} > 0)); then
  if [ "$skip_apt_update" != 1 ]; then
    apt-get update --quiet
  fi
  apt-get install --yes --quiet "${missing_packages[@]}"
fi
systemctl enable --now docker.service
docker info >/dev/null

# Use the already-mounted, explicitly provisioned QCOW2 Btrfs scratch disk when the parent
# container Btrfs gate is running. Standalone runs create a guest-local loop image instead.
install --directory --mode 0700 "$managed_volume_root"
if [ -n "$btrfs_vm_device" ]; then
  # Explicit-device mode is only for a preformatted Btrfs disk attached to this disposable VM.
  # Never format or otherwise initialize a device in this acceptance harness.
  test "$btrfs_vm_device" = /dev/vdb
  test -b "$btrfs_vm_device"
  test "$(findmnt --target / --noheadings --output SOURCE)" != "$btrfs_vm_device"
  test "$(findmnt --target /var/lib --noheadings --output FSTYPE)" = btrfs
  varlib_source=$(findmnt --target /var/lib --noheadings --output SOURCE)
  test "${varlib_source%%\[*}" = "$btrfs_vm_device"
  test "$(blkid --match-tag TYPE --output value "$btrfs_vm_device")" = btrfs
  ! findmnt --mountpoint "$managed_volume_root" --noheadings >/dev/null 2>&1
  test ! -e "$btrfs_image" && test ! -L "$btrfs_image"
  test -z "$(find "$managed_volume_root" -mindepth 1 -maxdepth 1 -print -quit)"
  managed_volume_mount_owned=true
  test ! -e "$managed_volume_subvolume_path" && test ! -L "$managed_volume_subvolume_path"
  btrfs subvolume create "$managed_volume_subvolume_path" >/dev/null
  managed_volume_subvolume_owned=true
  mount -t btrfs -o "subvol=$managed_volume_subvolume_name,nosuid,nodev" \
    "$btrfs_vm_device" "$managed_volume_root"
elif findmnt --mountpoint "$managed_volume_root" --noheadings >/dev/null 2>&1; then
  test "$(findmnt --mountpoint "$managed_volume_root" --noheadings --output FSTYPE)" = btrfs
else
  test ! -e "$btrfs_image" && test ! -L "$btrfs_image"
  managed_volume_image_owned=true
  managed_volume_mount_owned=true
  truncate --size=768M "$btrfs_image"
  mkfs.btrfs --force "$btrfs_image" >/dev/null
  mount -o loop "$btrfs_image" "$managed_volume_root"
fi
chown root:root "$managed_volume_root"
chmod 0700 "$managed_volume_root"
test "$(stat -c '%a' /var/lib)" = "$var_lib_mode_before"

# This image and container live only in the disposable test VM. Network access is disabled for
# the workload itself; Docker pulls the explicitly versioned test image before it is created.
docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet "$image"

# The standalone Docker gate owns its own disposable mount fixture. When invoked from the
# container-Btrfs gate, reuse that gate's already-mounted fixture and leave its cleanup to the
# caller. The standalone path formats only this guest-local image file, never a block device.
if findmnt --mountpoint "$workload_storage_root_mount" --noheadings >/dev/null 2>&1; then
  test "$(findmnt --mountpoint "$workload_storage_root_mount" --noheadings --output FSTYPE)" = btrfs
else
  test ! -e "$workload_storage_root_mount" && test ! -L "$workload_storage_root_mount"
  test ! -e "$workload_storage_root_image" && test ! -L "$workload_storage_root_image"
  workload_storage_mount_owned=true
  install --directory --owner root --group root --mode 0755 "$workload_storage_root_mount"
  truncate --size=256M "$workload_storage_root_image"
  mkfs.btrfs --force --quiet "$workload_storage_root_image"
  mount -t btrfs -o loop,nosuid,nodev "$workload_storage_root_image" \
    "$workload_storage_root_mount"
fi
docker rm --force "$container_name" >/dev/null 2>&1 || true
docker rm --force "$port_container_name" >/dev/null 2>&1 || true
docker rm --force "$volume_container_name" >/dev/null 2>&1 || true
docker rm --force "$rollback_volume_container_name" >/dev/null 2>&1 || true
docker create --name "$container_name" --network none --restart=no "$image" sleep 600 >/dev/null

admin_password=$(printf '%s' "$admin_password_base64" | base64 --decode)
test "$(printf '%s' "$admin_password" | sha256sum | awk '{print $1}')" = "$admin_password_sha256"
printf '%s\n' 'Docker VM E2E: establishing initial browser session'
login_payload=$(printf '%s' "$admin_password" | python3 -c \
  'import json, sys; print(json.dumps({"username": "integration-admin", "password": sys.stdin.read()}))')
login=$(curl --fail --silent --show-error --cookie-jar "$cookie_jar" \
  --header 'content-type: application/json' --data "$login_payload" \
  http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$csrf"

# Disabled plugins must not leak into the shell/API before explicit administrator activation.
plugins_before=$(curl --fail --silent --show-error --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/plugins)
! printf '%s' "$plugins_before" | grep --fixed-strings --quiet 'containers.docker'

install --directory --mode 0755 "$override_directory"
printf '[Service]\nEnvironment=HOMEKHELPER_DOCKER_RUNTIME=true\nEnvironment=HOMEKHELPER_BACKUP_APP_VOLUME_SNAPSHOTS=true\n' > "$override_file"
systemctl daemon-reload
systemctl restart homekhelperd.service
systemctl is-active --quiet homekhelperd.service

plugins_after=
for attempt in 1 2 3 4 5; do
  plugins_after=$(curl --fail --silent --cookie "$cookie_jar" http://127.0.0.1:9080/api/v1/plugins || true)
  printf '%s' "$plugins_after" | grep --fixed-strings --quiet 'containers.docker' && break
  sleep 1
done
printf '%s' "$plugins_after" | grep --fixed-strings --quiet 'containers.docker'

# Restarting the daemon invalidates browser sessions. Obtain a fresh CSRF-bound session before
# executing typed lifecycle operations.
rm -f -- "$cookie_jar"
touch "$cookie_jar"
printf '%s\n' 'Docker VM E2E: establishing session after daemon restart'
login=$(curl --fail --silent --show-error --cookie-jar "$cookie_jar" \
  --header 'content-type: application/json' --data "$login_payload" \
  http://127.0.0.1:9080/api/v1/auth/login)
csrf=$(printf '%s' "$login" | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
test -n "$csrf"

invoke() {
  local response
  if ! response=$(curl --fail-with-body --silent --show-error --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/containers.docker/operations/$1"); then
    printf 'Docker operation failed: %s: %s\n' "$1" "$response" >&2
    return 1
  fi
  printf '%s' "$response"
}

assert_supervised_container_state() {
  local id=$1
  local expected=$2
  local unit="homekhelper-container-${id}.service"
  local actual
  local runtime_id
  actual=$(systemctl show --property=ActiveState --value "$unit")
  if [ "$actual" != "$expected" ]; then
    printf 'Expected %s to be %s, found %s\n' "$unit" "$expected" "$actual" >&2
    systemctl status --no-pager "$unit" >&2 || true
    return 1
  fi
  if [ "$expected" = active ]; then
    runtime_id=$(docker inspect --format '{{.Id}}' "$id")
    [[ $runtime_id =~ ^[0-9a-f]{64}$ ]]
    systemctl cat "$unit" | grep --fixed-strings --quiet \
      "ExecStart=/usr/bin/docker start $runtime_id"
    systemctl cat "$unit" | grep --fixed-strings --quiet \
      "ExecStop=/usr/bin/docker stop --time 10 $runtime_id"
  fi
}

invoke_apps() {
  local response
  if ! response=$(curl --fail-with-body --silent --show-error --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/apps.core/operations/$1"); then
    printf 'Apps operation failed: %s: %s\n' "$1" "$response" >&2
    return 1
  fi
  printf '%s' "$response"
}

ensure_host_access_token() {
  if [ -z "$host_access_token" ]; then
    local response
    response=$(curl --fail-with-body --silent --show-error --cookie "$cookie_jar" \
      --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
      --data "$login_payload" \
      http://127.0.0.1:9080/api/v1/auth/host-access-token/challenge)
    host_access_token=$(printf '%s' "$response" | python3 -c \
      'import json,sys; print(json.load(sys.stdin)["token"])')
    test -n "$host_access_token"
  fi
}

retire_catalog_volume() {
  local app_id=$1
  local volume_name=$2
  local expected_entry request_payload response
  ensure_host_access_token
  expected_entry=$(invoke_apps list_catalog '{}' | python3 -c \
    'import json,sys; app_id=sys.argv[1]; matches=[entry for entry in json.load(sys.stdin) if entry.get("id") == app_id]; assert len(matches) == 1; print(json.dumps(matches[0], separators=(",", ":")))' \
    "$app_id")
  request_payload=$(HOMEKHELPER_E2E_APP_ID="$app_id" \
    HOMEKHELPER_E2E_VOLUME_NAME="$volume_name" \
    HOMEKHELPER_E2E_EXPECTED_ENTRY="$expected_entry" python3 - <<'PY'
import json
import os
import uuid

app_id = os.environ['HOMEKHELPER_E2E_APP_ID']
volume_name = os.environ['HOMEKHELPER_E2E_VOLUME_NAME']
print(json.dumps({
    'request_id': str(uuid.uuid4()),
    'expected_entry': json.loads(os.environ['HOMEKHELPER_E2E_EXPECTED_ENTRY']),
    'confirmation': f'RETIRE MANAGED VOLUME {app_id}/{volume_name}',
}))
PY
  )
  response=$(curl --fail-with-body --silent --show-error --cookie "$cookie_jar" \
    --header "x-csrf-token: $csrf" \
    --header "x-homekhelper-host-access-token: $host_access_token" \
    --header 'content-type: application/json' --data "$request_payload" \
    "http://127.0.0.1:9080/api/v1/apps/catalog/$app_id/volumes/$volume_name/retire") || {
      printf 'Catalog volume retirement failed: %s/%s: %s\n' \
        "$app_id" "$volume_name" "$response" >&2
      return 1
    }
  printf '%s' "$response" | grep --fixed-strings --quiet '"phase":"complete"'
}

invoke_storage() {
  local response
  if ! response=$(curl --fail-with-body --silent --show-error --cookie "$cookie_jar" \
    --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data "$2" \
    "http://127.0.0.1:9080/api/v1/plugins/storage.core/operations/$1"); then
    printf 'Storage operation failed: %s: %s\n' "$1" "$response" >&2
    return 1
  fi
  printf '%s' "$response"
}

backup_invoke() {
  local response status body
  response=$(curl --silent --show-error --cookie "$cookie_jar" \
    --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
    --data "$2" --write-out $'\n%{http_code}' \
    "http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/$1")
  status=${response##*$'\n'}
  body=${response%$'\n'*}
  if [[ $status != 2* ]]; then
    printf 'Docker backup operation %s failed with HTTP %s: %s\n' \
      "$1" "$status" "$body" >&2
    return 1
  fi
  printf '%s' "$body"
}

# The storage provider exposes mount-root management only when the restricted helper is present.
# This fixture is a separate Btrfs subvolume mounted inside the disposable VM, never a host disk.
storage_roots=$(invoke_storage list_workload_roots '{}')
! printf '%s' "$storage_roots" | grep --fixed-strings --quiet "$workload_storage_root_id"
workload_storage_root_register_attempted=true
registered_root=$(invoke_storage register_workload_root \
  "{\"id\":\"$workload_storage_root_id\",\"mount_path\":\"$workload_storage_root_mount\"}")
workload_storage_root_registered=true
registered_directory=$(printf '%s' "$registered_root" | python3 -c \
  'import json,sys; print(json.load(sys.stdin)["directory"])')
test "$registered_directory" = "$workload_storage_root_directory"
test -d "$registered_directory"
test "$(stat -c '%U:%a' "$registered_directory")" = 'root:700'
printf '%s\n' 'preserve this file until explicit deletion' > "$workload_storage_marker"
unregister_status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
  --header 'content-type: application/json' --data "{\"id\":\"$workload_storage_root_id\"}" \
  http://127.0.0.1:9080/api/v1/plugins/storage.core/operations/unregister_workload_root)
test "$unregister_status" -ge 400
test -f "$workload_storage_marker"
rm -f -- "$workload_storage_marker"
invoke_storage unregister_workload_root "{\"id\":\"$workload_storage_root_id\"}" >/dev/null
workload_storage_root_registered=false
workload_storage_root_register_attempted=false
workload_storage_root_state_verified=true
test ! -e "$workload_storage_root_directory"
rmdir "$(dirname "$workload_storage_root_directory")"

list_output=$(invoke list '{}')
printf '%s' "$list_output" | grep --fixed-strings --quiet "$container_name"
image_digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$image")
test -n "$image_digest"
# A crafted volume name must be rejected before it can escape the managed Btrfs root.
if invoke create "{\"id\":\"$rollback_volume_container_name\",\"image\":\"$image_digest\",\"volumes\":[{\"name\":\"../../homekhelper-confinement-escape\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"}]}" >/dev/null 2>&1; then
  printf '%s\n' 'Docker accepted a managed volume path traversal' >&2
  exit 1
fi
test ! -e /var/lib/homekhelper-privileged/homekhelper-confinement-escape
# Image acquisition is a dedicated typed operation; `create` itself remains `--pull never`.
invoke pull_image "{\"image\":\"$image_digest\"}" >/dev/null

# Compose is parsed by apps.core and saved only as declarative catalog metadata; it never reaches
# a Docker command. The same bounded contract is accepted for Apple Container catalog entries,
# despite this being a Linux-only VM. Remove both records so the VM returns to its starting state.
compose_payload=$(HOMEKHELPER_E2E_IMAGE="$image_digest" python3 - <<'PY'
import json
import os

document = "services:\n  web:\n    image: " + os.environ['HOMEKHELPER_E2E_IMAGE'] + "\n    ports:\n      - '18080:8080'\n    volumes:\n      - app-data:/var/lib/web:ro\nvolumes:\n  app-data: {}\n"
print(json.dumps({'runtime': 'docker', 'prefix': 'e2e', 'document': document}))
PY
)
compose_import=$(invoke_apps import_compose "$compose_payload")
printf '%s' "$compose_import" | grep --fixed-strings --quiet 'e2e-web'
catalog=$(invoke_apps list_catalog '{}')
printf '%s' "$catalog" | grep --fixed-strings --quiet 'e2e-web'
printf '%s' "$catalog" | grep --fixed-strings --quiet 'app-data'
printf '%s' "$catalog" | grep --fixed-strings --quiet 'e2e-default'
retire_catalog_volume 'e2e-web' 'app-data'
invoke_apps remove_catalog '{"id":"e2e-web"}' >/dev/null
apple_compose_payload=$(HOMEKHELPER_E2E_IMAGE="$image_digest" python3 - <<'PY'
import json
import os

document = "services:\n  web:\n    image: " + os.environ['HOMEKHELPER_E2E_IMAGE'] + "\n"
print(json.dumps({'runtime': 'apple_container', 'prefix': 'e2e-apple', 'document': document}))
PY
)
apple_compose_import=$(invoke_apps import_compose "$apple_compose_payload")
printf '%s' "$apple_compose_import" | grep --fixed-strings --quiet 'e2e-apple-web'
printf '%s' "$apple_compose_import" | grep --fixed-strings --quiet 'e2e-apple-default'
invoke_apps remove_catalog '{"id":"e2e-apple-web"}' >/dev/null

invoke start "{\"id\":\"$container_name\"}" >/dev/null
test "$(docker inspect --format '{{.State.Running}}' "$container_name")" = true
invoke restart "{\"id\":\"$container_name\"}" >/dev/null
test "$(docker inspect --format '{{.State.Running}}' "$container_name")" = true
invoke stop "{\"id\":\"$container_name\"}" >/dev/null
test "$(docker inspect --format '{{.State.Running}}' "$container_name")" = false

invoke ensure_network "{\"id\":\"$network_name\"}" >/dev/null
docker network inspect "$network_name" >/dev/null
invoke list_networks '{}' | grep --fixed-strings --quiet "$network_name"
# Stack/application deployment may retry this operation. It must remain an idempotent ensure,
# not surface Docker's "already exists" error to the browser.
invoke ensure_network "{\"id\":\"$network_name\"}" >/dev/null
invoke remove_network "{\"id\":\"$network_name\"}" >/dev/null
! docker network inspect "$network_name" >/dev/null 2>&1

# A typed port mapping reaches Docker as a fixed --publish argument. The test uses the image
# already pulled above and confirms Docker received both the mapping and an explicit second
# isolated network attachment.
invoke ensure_network "{\"id\":\"$network_name\"}" >/dev/null
invoke ensure_network "{\"id\":\"$secondary_network_name\"}" >/dev/null
invoke create "{\"id\":\"$port_container_name\",\"image\":\"$image_digest\",\"network\":\"$network_name\",\"ports\":[{\"host_port\":18080,\"container_port\":8080,\"protocol\":\"tcp\"}]}" >/dev/null
invoke connect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
# Stack creation may be retried after a response loss. The typed helper must treat an already
# attached runtime network as success rather than forwarding Docker's duplicate error.
invoke connect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
docker inspect --format '{{json .HostConfig.PortBindings}}' "$port_container_name" | grep --fixed-strings --quiet '8080/tcp'
docker inspect --format '{{json .NetworkSettings.Networks}}' "$port_container_name" | grep --fixed-strings --quiet "$secondary_network_name"
invoke disconnect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
invoke disconnect_network "{\"id\":\"$port_container_name\",\"network\":\"$secondary_network_name\"}" >/dev/null
! docker inspect --format '{{json .NetworkSettings.Networks}}' "$port_container_name" | grep --fixed-strings --quiet "$secondary_network_name"

# A persisted stack is more than a label: its member is attached to the shared typed network.
# Removing only its metadata must not sever a workload that remains managed by the runtime.
stack_catalog_payload=$(HOMEKHELPER_E2E_IMAGE="$image_digest" python3 - <<'PY'
import json
import os

print(json.dumps({
    'manifest_version': 1,
    'id': 'homekhelper-docker-port-e2e',
    'name': 'Docker stack member',
    'runtime': 'docker',
    'description': 'Disposable stack member',
    'package': {'format_version': 1, 'image': os.environ['HOMEKHELPER_E2E_IMAGE']},
}))
PY
)
invoke_apps upsert_catalog "$stack_catalog_payload" >/dev/null
invoke_apps upsert '{"id":"homekhelper-docker-port-e2e","name":"Docker stack member","url":"https://stack.example","embed_url":null,"icon":null,"enabled":true}' >/dev/null
invoke ensure_network "{\"id\":\"$stack_network_name\"}" >/dev/null
invoke connect_network "{\"id\":\"$port_container_name\",\"network\":\"$stack_network_name\"}" >/dev/null
invoke_apps upsert_stack '{"manifest_version":1,"id":"homekhelper-stack-e2e","name":"Docker E2E stack","runtime":"docker","app_ids":["homekhelper-docker-port-e2e"],"network":"homekhelper-stack-network-e2e","enabled":true}' >/dev/null
docker inspect --format '{{json .NetworkSettings.Networks}}' "$port_container_name" | grep --fixed-strings --quiet "$stack_network_name"
invoke_apps remove_stack '{"id":"homekhelper-stack-e2e"}' >/dev/null
docker inspect --format '{{json .NetworkSettings.Networks}}' "$port_container_name" | grep --fixed-strings --quiet "$stack_network_name"
invoke_apps remove '{"id":"homekhelper-docker-port-e2e"}' >/dev/null
invoke_apps remove_catalog '{"id":"homekhelper-docker-port-e2e"}' >/dev/null

# A `homectl app deploy` is a complete declarative deployment, rather than merely a runtime
# container creation: it must persist stack-compatible package metadata. Reusing the requested
# network for the subsequent stack also verifies that typed network attachment is retry-safe.
token_response=$(curl --fail --silent --show-error --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' --data '{}' \
  http://127.0.0.1:9080/api/v1/auth/tokens)
api_token=$(printf '%s' "$token_response" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
test -n "$api_token"
# A catalog record is staged before a runtime pull so stack validation sees the full deployment.
# The CLI must remove that record when the typed pull rejects a digest that cannot exist.
missing_digest="${image_digest%@*}@sha256:$(printf '%064d' 0)"
if HOMEKHELPER_API_TOKEN="$api_token" /usr/bin/homectl app deploy docker "$cli_failed_deploy_id" \
  'CLI failed deploy E2E' "$missing_digest" 'https://cli-deploy.example' >/dev/null 2>&1; then
  printf '%s\n' 'CLI deployment unexpectedly accepted a nonexistent digest' >&2
  exit 1
fi
! invoke_apps list_catalog '{}' | grep --fixed-strings --quiet "$cli_failed_deploy_id"
HOMEKHELPER_API_TOKEN="$api_token" /usr/bin/homectl app deploy docker "$cli_container_name" \
  'CLI deploy E2E' "$image_digest" 'https://cli-deploy.example' --network "$cli_network_name" >/dev/null
invoke_apps list_catalog '{}' | grep --fixed-strings --quiet "$cli_container_name"
HOMEKHELPER_API_TOKEN="$api_token" /usr/bin/homectl app stack create docker "$cli_stack_id" \
  'CLI stack E2E' "$cli_network_name" --apps "$cli_container_name" >/dev/null
invoke_apps list_stacks '{}' | grep --fixed-strings --quiet "$cli_stack_id"
docker inspect --format '{{json .NetworkSettings.Networks}}' "$cli_container_name" \
  | grep --fixed-strings --quiet "$cli_network_name"
HOMEKHELPER_API_TOKEN="$api_token" /usr/bin/homectl app stack remove "$cli_stack_id" >/dev/null
invoke_apps remove "{\"id\":\"$cli_container_name\"}" >/dev/null
invoke_apps remove_catalog "{\"id\":\"$cli_container_name\"}" >/dev/null
invoke remove "{\"id\":\"$cli_container_name\"}" >/dev/null
invoke remove_network "{\"id\":\"$cli_network_name\"}" >/dev/null
HOMEKHELPER_API_TOKEN="$api_token" /usr/bin/homectl logout >/dev/null
api_token=''

# The helper derives the source itself below a root-only directory. On the Btrfs-backed test VM,
# the data path is a real subvolume and its requested per-volume compression is visible.
# Purging is authorized against the app catalog declaration at the API boundary. Register the
# exact typed volume plan for this disposable workload so this exercise tests the permitted path
# rather than an undeclared request rejected before reaching the helper.
volume_catalog_payload=$(HOMEKHELPER_VOLUME_IMAGE="$image_digest" python3 - <<'PY'
import json
import os

print(json.dumps({
    'manifest_version': 1,
    'id': 'homekhelper-docker-volume-e2e',
    'name': 'Docker managed volume E2E',
    'runtime': 'docker',
    'description': 'Disposable managed-volume integration workload',
    'package': {
        'format_version': 1,
        'image': os.environ['HOMEKHELPER_VOLUME_IMAGE'],
        'deployment': {
            'volumes': [
                {'name': 'app-data', 'mount_path': '/var/lib/app'},
                {'name': 'retained-data', 'mount_path': '/var/lib/retained'},
            ],
        },
    },
}))
PY
)
invoke_apps upsert_catalog "$volume_catalog_payload" >/dev/null
invoke create "{\"id\":\"$volume_container_name\",\"image\":\"$image_digest\",\"command\":[\"sleep\",\"600\"],\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"},{\"name\":\"retained-data\",\"mount_path\":\"/var/lib/retained\"}]}" >/dev/null
volume_path="/var/lib/homekhelper-privileged/containers/$volume_container_name/app-data"
retained_volume_path="/var/lib/homekhelper-privileged/containers/$volume_container_name/retained-data"
btrfs subvolume show "$volume_path" >/dev/null
btrfs subvolume show "$retained_volume_path" >/dev/null
printf '%s' 'preserve-this-sibling-volume' > "$retained_volume_path/purge-sibling-marker"
retained_volume_sha256=$(sha256sum "$retained_volume_path/purge-sibling-marker" | awk '{print $1}')
btrfs property get "$volume_path" compression | grep --fixed-strings --quiet 'compression=zstd'
docker inspect --format '{{json .Mounts}}' "$volume_container_name" | grep --fixed-strings --quiet "$volume_path"
if [ -n "$btrfs_vm_device" ]; then
  # Exercise a live start/restart against the real guest QCOW2 Btrfs device. The volume path
  # remains a Btrfs subvolume and the marker remains visible after the runtime reattaches it.
  invoke start "{\"id\":\"$volume_container_name\"}" >/dev/null
  test "$(docker inspect --format '{{.State.Running}}' "$volume_container_name")" = true
  assert_supervised_container_state "$volume_container_name" active
  docker exec "$volume_container_name" sh -c 'printf %s btrfs-live-mount > /var/lib/app/live-mount-marker'
  live_marker_sha256=$(sha256sum "$volume_path/live-mount-marker" | awk '{print $1}')
  invoke restart "{\"id\":\"$volume_container_name\"}" >/dev/null
  test "$(docker inspect --format '{{.State.Running}}' "$volume_container_name")" = true
  assert_supervised_container_state "$volume_container_name" active
  test "$(sha256sum "$volume_path/live-mount-marker" | awk '{print $1}')" = "$live_marker_sha256"

  # Simulate a missing managed mount while the stopped container still declares this bind.
  # The privileged start path must reject the operation before Docker can create the source
  # directory under the underlying root filesystem.
  invoke stop "{\"id\":\"$volume_container_name\"}" >/dev/null
  test "$(findmnt --mountpoint "$managed_volume_root" --noheadings --output FSTYPE)" = btrfs
  mount_source=$(findmnt --mountpoint "$managed_volume_root" --noheadings --output SOURCE)
  test "${mount_source%%[*}" = "$btrfs_vm_device"
  umount "$managed_volume_root"
  managed_volume_mount_temporarily_removed=true
  test -z "$(find "$managed_volume_root" -mindepth 1 -maxdepth 1 -print -quit)"
  if invoke start "{\"id\":\"$volume_container_name\"}" >/dev/null 2>&1; then
    printf '%s\n' 'Docker start unexpectedly succeeded without its managed Btrfs mount' >&2
    exit 1
  fi
  test "$(docker inspect --format '{{.State.Running}}' "$volume_container_name")" = false
  assert_supervised_container_state "$volume_container_name" inactive
  test -z "$(find "$managed_volume_root" -mindepth 1 -maxdepth 1 -print -quit)"
  mount -t btrfs -o "subvol=$managed_volume_subvolume_name,nosuid,nodev" \
    "$btrfs_vm_device" "$managed_volume_root"
  managed_volume_mount_temporarily_removed=false
  test "$(findmnt --mountpoint "$managed_volume_root" --noheadings --output FSTYPE)" = btrfs
  btrfs subvolume show "$volume_path" >/dev/null
  test "$(sha256sum "$volume_path/live-mount-marker" | awk '{print $1}')" = "$live_marker_sha256"
  invoke start "{\"id\":\"$volume_container_name\"}" >/dev/null
  test "$(docker inspect --format '{{.State.Running}}' "$volume_container_name")" = true
  assert_supervised_container_state "$volume_container_name" active
  invoke stop "{\"id\":\"$volume_container_name\"}" >/dev/null
  assert_supervised_container_state "$volume_container_name" inactive
fi
dd if=/dev/zero of="$volume_path/recompress-fixture" bs=1M count=2 status=none
fixture_sha256=$(sha256sum "$volume_path/recompress-fixture" | awk '{print $1}')
# Even a stopped-but-existing container must be removed before its volume can be recompressed.
if invoke recompress_managed_volume "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"}],\"confirmation\":\"RECOMPRESS MANAGED VOLUME $volume_container_name/app-data zstd\"}" >/dev/null 2>&1; then
  printf '%s\n' 'Docker managed-volume recompression unexpectedly succeeded while the container existed' >&2
  exit 1
fi

# Runtime removal deliberately keeps data. The distinct purge operation needs the repeated
# identifier-bound phrase and refuses to operate until the runtime no longer owns the workload.
invoke remove "{\"id\":\"$volume_container_name\"}" >/dev/null
test -d "$volume_path"
# A retained Btrfs subvolume can be tuned only after the workload is gone. The helper must
# accept exactly one named volume plus the repeated policy phrase, then apply the property to
# that existing subvolume without creating another path.
invoke set_managed_volume_compression "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"SET MANAGED VOLUME COMPRESSION $volume_container_name/app-data lzo\"}" >/dev/null
btrfs property get "$volume_path" compression | grep --fixed-strings --quiet 'compression=lzo'
invoke recompress_managed_volume "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"RECOMPRESS MANAGED VOLUME $volume_container_name/app-data lzo\"}" >/dev/null
btrfs property get "$volume_path" compression | grep --fixed-strings --quiet 'compression=lzo'
test "$(sha256sum "$volume_path/recompress-fixture" | awk '{print $1}')" = "$fixture_sha256"
invoke set_managed_volume_compression "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\"}],\"confirmation\":\"SET MANAGED VOLUME COMPRESSION $volume_container_name/app-data default\"}" >/dev/null
# Clearing the local override makes `btrfs property get` succeed with no output on current
# btrfs-progs; inherited/default compression must therefore mean that no local property exists.
test -z "$(btrfs property get "$volume_path" compression)"
invoke purge_managed_volumes "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"PURGE MANAGED VOLUMES $volume_container_name\"}" >/dev/null
# A retry after a lost success response is safe, and an exact-volume purge must preserve every
# unselected sibling subvolume and its contents.
! test -e "$volume_path"
btrfs subvolume show "$retained_volume_path" >/dev/null
test "$(sha256sum "$retained_volume_path/purge-sibling-marker" | awk '{print $1}')" = "$retained_volume_sha256"
test "$(find "/var/lib/homekhelper-privileged/containers/$volume_container_name" -mindepth 1 -maxdepth 1 -printf '%f\n')" = retained-data
invoke purge_managed_volumes "{\"id\":\"$volume_container_name\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"lzo\"}],\"confirmation\":\"PURGE MANAGED VOLUMES $volume_container_name\"}" >/dev/null
! test -e "$volume_path"
btrfs subvolume show "$retained_volume_path" >/dev/null
test "$(sha256sum "$retained_volume_path/purge-sibling-marker" | awk '{print $1}')" = "$retained_volume_sha256"
retire_catalog_volume "$volume_container_name" 'app-data'
retire_catalog_volume "$volume_container_name" 'retained-data'
invoke_apps remove_catalog "{\"id\":\"$volume_container_name\"}" >/dev/null

# The runtime create itself can still fail after the helper has created a bind-mount source.
# That source is a transaction participant: a failed request must remove only the newly-created
# Btrfs subvolume, without touching already-existing application data.
docker create --name "$rollback_volume_container_name" --network none --restart=no "$image" sleep 600 >/dev/null
if invoke create "{\"id\":\"$rollback_volume_container_name\",\"image\":\"$image_digest\",\"volumes\":[{\"name\":\"app-data\",\"mount_path\":\"/var/lib/app\",\"btrfs_compression\":\"zstd\"}]}" >/dev/null 2>&1; then
  printf '%s\n' 'duplicate Docker create unexpectedly succeeded' >&2
  exit 1
fi
! test -e "/var/lib/homekhelper-privileged/containers/$rollback_volume_container_name/app-data"

step 'backup and restore one shared Docker volume for two running consumers'
shared_volume_path="$managed_volume_root/.homekhelper-shared/$shared_volume_scope/$shared_volume_name"
test ! -e "$shared_volume_path" && test ! -L "$shared_volume_path"
test ! -e "$backup_data_root/backups/$shared_backup_destination"
test ! -L "$backup_data_root/backups/$shared_backup_destination"
if backup_invoke list '{}' | python3 -c \
  'import json,sys; raise SystemExit(0 if any(job.get("id") == sys.argv[1] for job in json.load(sys.stdin)) else 1)' \
  "$shared_backup_job_id"; then
  printf 'Docker E2E backup job id is already in use: %s\n' "$shared_backup_job_id" >&2
  exit 1
fi
shared_volume_spec="[{\"name\":\"$shared_volume_name\",\"mount_path\":\"/var/lib/shared\",\"shared_scope\":\"$shared_volume_scope\"}]"
for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
  invoke create "{\"id\":\"$shared_consumer\",\"image\":\"$image_digest\",\"command\":[\"sh\",\"-c\",\"trap 'exit 0' TERM; while true; do sleep 1; done\"],\"volumes\":$shared_volume_spec}" >/dev/null
done
btrfs subvolume show "$shared_volume_path" >/dev/null
invoke start "{\"id\":\"$shared_volume_consumer_one\"}" >/dev/null
invoke start "{\"id\":\"$shared_volume_consumer_two\"}" >/dev/null
for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
  test "$(docker inspect --format '{{.State.Running}}' "$shared_consumer")" = true
  docker inspect --format '{{json .Mounts}}' "$shared_consumer" \
    | grep --fixed-strings --quiet "$shared_volume_path"
done
docker exec "$shared_volume_consumer_one" sh -c \
  'printf %s docker-shared-original > /var/lib/shared/restore-marker'
test "$(docker exec "$shared_volume_consumer_two" cat /var/lib/shared/restore-marker)" = \
  docker-shared-original

shared_backup_job_created=true
backup_invoke upsert "{\"id\":\"$shared_backup_job_id\",\"name\":\"Docker shared-volume restore E2E\",\"source\":\"shared-volumes/default/$shared_volume_scope/$shared_volume_name\",\"destination\":\"$shared_backup_destination\",\"enabled\":true,\"keep_versions\":2}" >/dev/null
shared_backup_result=$(backup_invoke run "{\"id\":\"$shared_backup_job_id\"}")
shared_backup_version=$(printf '%s' "$shared_backup_result" | python3 -c \
  'import json,sys; print(json.load(sys.stdin)["version"])')
[[ $shared_backup_version =~ ^[0-9]{20}$ ]]
test "$(cat "$backup_data_root/backups/$shared_backup_destination/$shared_backup_version/restore-marker")" = \
  docker-shared-original
for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
  test "$(docker inspect --format '{{.State.Running}}' "$shared_consumer")" = true
done

docker exec "$shared_volume_consumer_one" sh -c \
  'printf %s docker-shared-modified > /var/lib/shared/restore-marker'
test "$(docker exec "$shared_volume_consumer_two" cat /var/lib/shared/restore-marker)" = \
  docker-shared-modified
shared_restore_confirmation="RESTORE BACKUP $shared_backup_job_id VERSION $shared_backup_version TO VOLUME-SHARED:default/$shared_volume_scope/$shared_volume_name"
shared_restore_payload=$(HOMEKHELPER_E2E_JOB="$shared_backup_job_id" \
  HOMEKHELPER_E2E_VERSION="$shared_backup_version" \
  HOMEKHELPER_E2E_SCOPE="$shared_volume_scope" \
  HOMEKHELPER_E2E_VOLUME="$shared_volume_name" \
  HOMEKHELPER_E2E_CONFIRMATION="$shared_restore_confirmation" python3 - <<'PY'
import json
import os

print(json.dumps({
    'id': os.environ['HOMEKHELPER_E2E_JOB'],
    'version': os.environ['HOMEKHELPER_E2E_VERSION'],
    'destination': 'volume-shared:default/' + os.environ['HOMEKHELPER_E2E_SCOPE'] + '/' + os.environ['HOMEKHELPER_E2E_VOLUME'],
    'runtime': 'docker',
    'confirmation': os.environ['HOMEKHELPER_E2E_CONFIRMATION'],
}))
PY
)

# An invalid destructive confirmation must be rejected without touching data or consumers.
bad_shared_restore_payload=$(printf '%s' "$shared_restore_payload" | python3 -c \
  'import json,sys; data=json.load(sys.stdin); data["confirmation"]="wrong confirmation phrase"; print(json.dumps(data))')
bad_shared_restore_status=$(curl --silent --show-error --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
  --data "$bad_shared_restore_payload" --write-out $'\n%{http_code}' \
  http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/restore)
bad_shared_restore_status=${bad_shared_restore_status##*$'\n'}
test "$bad_shared_restore_status" -ge 400
test "$(cat "$shared_volume_path/restore-marker")" = docker-shared-modified
for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
  test "$(docker inspect --format '{{.State.Running}}' "$shared_consumer")" = true
done

# Explicit storage.manage deny wins for a user granted backup.restore on this backup job. This
# verifies the central ACL gate on the real Docker volume destination before admin restore.
restricted_password=$(openssl rand -hex 24)
restricted_user_payload=$(HOMEKHELPER_E2E_USERNAME="$restricted_username" \
  HOMEKHELPER_E2E_RESTRICTED_PASSWORD="$restricted_password" python3 - <<'PY'
import json
import os

print(json.dumps({
    'username': os.environ['HOMEKHELPER_E2E_USERNAME'],
    'display_name': 'Docker shared restore ACL E2E',
    'password': os.environ['HOMEKHELPER_E2E_RESTRICTED_PASSWORD'],
    'administrator': False,
}))
PY
)
restricted_user_status=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
  --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
  --header 'content-type: application/json' --data "$restricted_user_payload" \
  http://127.0.0.1:9080/api/v1/users)
test "$restricted_user_status" = 201
for rule in "$restricted_restore_rule" "$allowed_storage_rule" "$denied_storage_rule"; do
  if [ "$rule" = "$restricted_restore_rule" ]; then
    rule_resource="backup:$shared_backup_job_id"
    rule_action='backup.restore'
    rule_effect='allow'
  elif [ "$rule" = "$allowed_storage_rule" ]; then
    rule_resource="storage:workload-volume/$shared_volume_scope/$shared_volume_name"
    rule_action='storage.manage'
    rule_effect='allow'
  else
    rule_resource="storage:workload-volume/$shared_volume_scope/$shared_volume_name"
    rule_action='storage.manage'
    rule_effect='deny'
  fi
  rule_payload=$(HOMEKHELPER_E2E_RULE_ID="$rule" \
    HOMEKHELPER_E2E_USERNAME="$restricted_username" \
    HOMEKHELPER_E2E_RESOURCE="$rule_resource" \
    HOMEKHELPER_E2E_ACTION="$rule_action" \
    HOMEKHELPER_E2E_EFFECT="$rule_effect" python3 - <<'PY'
import json
import os

print(json.dumps({
    'id': os.environ['HOMEKHELPER_E2E_RULE_ID'],
    'priority': 100,
    'subject': {'user': os.environ['HOMEKHELPER_E2E_USERNAME']},
    'resource': os.environ['HOMEKHELPER_E2E_RESOURCE'],
    'action': os.environ['HOMEKHELPER_E2E_ACTION'],
    'effect': os.environ['HOMEKHELPER_E2E_EFFECT'],
}))
PY
  )
  rule_status=$(curl --silent --show-error --output /dev/null --write-out '%{http_code}' \
    --cookie "$cookie_jar" --header "x-csrf-token: $csrf" \
    --header 'content-type: application/json' --data "$rule_payload" \
    http://127.0.0.1:9080/api/v1/policy/rules)
  test "$rule_status" = 200
done
restricted_login_payload=$(HOMEKHELPER_E2E_USERNAME="$restricted_username" \
  HOMEKHELPER_E2E_RESTRICTED_PASSWORD="$restricted_password" python3 - <<'PY'
import json
import os

print(json.dumps({
    'username': os.environ['HOMEKHELPER_E2E_USERNAME'],
    'password': os.environ['HOMEKHELPER_E2E_RESTRICTED_PASSWORD'],
}))
PY
)
restricted_login=$(curl --fail --silent --show-error --cookie-jar "$restricted_cookie_jar" \
  --header 'content-type: application/json' --data "$restricted_login_payload" \
  http://127.0.0.1:9080/api/v1/auth/login)
restricted_csrf=$(printf '%s' "$restricted_login" | python3 -c \
  'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
restricted_restore_response=$(curl --silent --show-error --cookie "$restricted_cookie_jar" \
  --header "x-csrf-token: $restricted_csrf" --header 'content-type: application/json' \
  --data "$shared_restore_payload" --write-out $'\n%{http_code}' \
  http://127.0.0.1:9080/api/v1/plugins/backup.core/operations/restore)
restricted_restore_status=${restricted_restore_response##*$'\n'}
restricted_restore_body=${restricted_restore_response%$'\n'*}
test "$restricted_restore_status" = 400
printf '%s' "$restricted_restore_body" | grep --fixed-strings --quiet 'storage.manage denied'
test "$(cat "$shared_volume_path/restore-marker")" = docker-shared-modified
for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
  test "$(docker inspect --format '{{.State.Running}}' "$shared_consumer")" = true
done
curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --request DELETE \
  "http://127.0.0.1:9080/api/v1/policy/rules/$restricted_restore_rule"
curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --request DELETE \
  "http://127.0.0.1:9080/api/v1/policy/rules/$allowed_storage_rule"
curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --request DELETE \
  "http://127.0.0.1:9080/api/v1/policy/rules/$denied_storage_rule"
curl --silent --show-error --output /dev/null --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --request DELETE \
  "http://127.0.0.1:9080/api/v1/users/$restricted_username"

shared_restore_result=$(backup_invoke restore "$shared_restore_payload")
shared_restore_id=$(printf '%s' "$shared_restore_result" | python3 -c \
  'import json,sys; result=json.load(sys.stdin); assert result["published"] is True; print(result["restore_id"])')
test -n "$shared_restore_id"
test "$(cat "$shared_volume_path/restore-marker")" = docker-shared-original
for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
  test "$(docker exec "$shared_consumer" cat /var/lib/shared/restore-marker)" = \
    docker-shared-original
  test "$(docker inspect --format '{{.State.Running}}' "$shared_consumer")" = true
done
if [ -d "$managed_volume_root/.homekhelper-backup-snapshots" ]; then
  test ! -e "$managed_volume_root/.homekhelper-backup-snapshots/restore-$shared_restore_id"
  test ! -e "$managed_volume_root/.homekhelper-backup-snapshots/restore-$shared_restore_id.previous"
fi
backup_invoke finalize_volume_restore \
  "{\"id\":\"$shared_backup_job_id\",\"destination\":\"volume-shared:default/$shared_volume_scope/$shared_volume_name\",\"runtime\":\"docker\",\"restore_id\":\"$shared_restore_id\"}" >/dev/null
backup_invoke resume_volume_restore \
  "{\"destination\":\"volume-shared:default/$shared_volume_scope/$shared_volume_name\",\"runtime\":\"docker\",\"restore_id\":\"$shared_restore_id\"}" >/dev/null
recoveries=$(backup_invoke list_volume_restore_recoveries '{}')
! printf '%s' "$recoveries" | grep --fixed-strings --quiet "$shared_restore_id"
for shared_consumer in "$shared_volume_consumer_one" "$shared_volume_consumer_two"; do
  test "$(docker inspect --format '{{.State.Running}}' "$shared_consumer")" = true
done

# The plugin rejects argument-shaped input before it crosses the privileged Unix socket.
unsafe_status=$(curl --silent --output /dev/null --write-out '%{http_code}' --cookie "$cookie_jar" \
  --header "x-csrf-token: $csrf" --header 'content-type: application/json' \
  --data '{"id":"homekhelper-docker-e2e;shutdown"}' \
  http://127.0.0.1:9080/api/v1/plugins/containers.docker/operations/start)
test "$unsafe_status" = 400
REMOTE

printf '%s\n' 'Docker plugin VM integration test passed.'
